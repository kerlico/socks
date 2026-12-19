//! SOCKS5 UDP ASSOCIATE relay (RFC 1928 §7). One control connection owns a
//! bound UDP socket (IPv4 or IPv6); each client datagram carries the SOCKS5
//! UDP header (RSV FRAG ATYP DST.ADDR DST.PORT). One Handoff per target:
//! client payloads queue on the flow, replies re-wrap to the association
//! endpoint, and the outbound module dials the target like any UDP destination.

#include "socks.hpp"
#include "socks_wire.hpp"

#include <arpa/inet.h>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <string_view>

namespace kerlico {

namespace {

using socks_wire::format_udp_header;
using socks_wire::kMaxUdpHeaderLen;
using socks_wire::parse_udp_header;
using socks_wire::send_udp_datagram;
using socks_wire::set_socket_nosigpipe;
using socks_wire::strip_brackets;

constexpr size_t kMaxTargetQueueBytes = 256 * 1024;
constexpr size_t kMaxTargetQueuePackets = 256;
constexpr size_t kMaxUdpTargets = 1024;

bool same_sockaddr(const sockaddr_storage& a, const sockaddr_storage& b) {
    if (a.ss_family != b.ss_family) return false;
    if (a.ss_family == AF_INET) {
        const auto* a4 = reinterpret_cast<const sockaddr_in*>(&a);
        const auto* b4 = reinterpret_cast<const sockaddr_in*>(&b);
        return a4->sin_port == b4->sin_port && a4->sin_addr.s_addr == b4->sin_addr.s_addr;
    }
    if (a.ss_family == AF_INET6) {
        const auto* a6 = reinterpret_cast<const sockaddr_in6*>(&a);
        const auto* b6 = reinterpret_cast<const sockaddr_in6*>(&b);
        return a6->sin6_port == b6->sin6_port &&
               std::memcmp(&a6->sin6_addr, &b6->sin6_addr, sizeof(in6_addr)) == 0;
    }
    return false;
}

/// One per-target UDP flow. Client payloads for this target queue here (bounded
/// by kMaxTargetQueueBytes / kMaxTargetQueuePackets so VmRSS stays capped under
/// UDP floods); the outbound's copy loop reads them, and its replies arrive
/// through `write`.
class UdpTargetStream : public InboundStream {
public:
    UdpTargetStream() = default;

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        ready_.wait(lock, [&] { return !pending_.empty() || closed_; });
        if (pending_.empty()) return 0;
        auto pkt = std::move(pending_.front());
        pending_.pop_front();
        queued_bytes_ -= pkt.size();
        lock.unlock();

        size_t n = std::min(capacity, pkt.size());
        if (n > 0) {
            std::memcpy(buffer, pkt.data(), n);
        }
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (on_reply_) on_reply_(data, length);
        return length;
    }

    void push(const uint8_t* data, size_t length) {
        if (length > kMaxTargetQueueBytes) return;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_ || pending_.size() >= kMaxTargetQueuePackets ||
                queued_bytes_ + length > kMaxTargetQueueBytes) {
                return;
            }
            queued_bytes_ += length;
            pending_.emplace_back(data, data + length);
        }
        ready_.notify_one();
    }

    void close_input() {
        std::deque<std::vector<uint8_t>> drained;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
            drained.swap(pending_);
            queued_bytes_ = 0;
        }
        ready_.notify_all();
    }

    void set_reply(std::function<void(const uint8_t*, size_t)> on_reply) {
        on_reply_ = std::move(on_reply);
    }

    void report_connect(bool) override {}

private:
    std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<std::vector<uint8_t>> pending_;
    size_t queued_bytes_{0};
    bool closed_{false};
    std::function<void(const uint8_t*, size_t)> on_reply_;
};

}  // namespace

struct UdpAssociate::State {
    int relay_fd{-1};
    std::atomic<bool> stopping{false};

    std::mutex endpoint_mutex;
    sockaddr_storage client{};
    socklen_t client_len{0};
    bool has_client{false};

    std::mutex targets_mutex;
    std::map<std::string, std::shared_ptr<UdpTargetStream>, std::less<>> targets;
};

void UdpAssociate::handle_client_packet(const uint8_t* data, size_t length) {
    auto header = parse_udp_header(data, length);
    if (!header.has_value() || header->port == 0 || header->host.size() > 255) return;

    char key_buf[272];
    std::memcpy(key_buf, header->host.data(), header->host.size());
    int suffix_len = std::snprintf(key_buf + header->host.size(),
                                   sizeof(key_buf) - header->host.size(), "|%u",
                                   static_cast<unsigned>(header->port));
    if (suffix_len <= 0) return;
    std::string_view key_sv(key_buf, header->host.size() + static_cast<size_t>(suffix_len));
    auto state = state_;

    std::shared_ptr<UdpTargetStream> stream;
    {
        std::lock_guard<std::mutex> lock(state->targets_mutex);
        if (state->stopping.load()) return;
        auto it = state->targets.find(key_sv);
        if (it == state->targets.end()) {
            if (state->targets.size() >= kMaxUdpTargets) return;
            std::string key(key_sv);
            stream = std::make_shared<UdpTargetStream>();
            stream->set_reply([state, host = header->host, port = header->port](
                                  const uint8_t* payload, size_t payload_length) {
                uint8_t hdr[kMaxUdpHeaderLen];
                size_t hdr_len = format_udp_header(host, port, hdr);
                if (hdr_len == 0) return;
                std::lock_guard<std::mutex> lock(state->endpoint_mutex);
                if (state->stopping.load() || !state->has_client || state->relay_fd < 0) return;
                (void)send_udp_datagram(state->relay_fd, hdr, hdr_len, payload, payload_length,
                                        reinterpret_cast<const sockaddr*>(&state->client),
                                        state->client_len);
            });
            state->targets.emplace(key, stream);

            Handoff flow{node_tag_, email_,
                         Destination{header->host, header->port, Transport::Udp}, stream};
            Outbound* outbound_ptr = &outbound_;
            Stats* stats_ptr = &stats_;
            std::thread([state, outbound_ptr, stats_ptr, flow = std::move(flow),
                         key = std::move(key)]() mutable {
                if (!state->stopping.load()) {
                    std::vector<Rule> no_rules;
                    outbound_ptr->dispatch(std::move(flow), no_rules, OutboundChoice::Default,
                                           *stats_ptr, std::nullopt);
                }
                std::lock_guard<std::mutex> lock(state->targets_mutex);
                auto erase_it = state->targets.find(key);
                if (erase_it != state->targets.end()) state->targets.erase(erase_it);
            }).detach();
        } else {
            stream = it->second;
        }
    }

    stream->push(data + header->payload_offset, length - header->payload_offset);
}

void UdpAssociate::receive_loop() {
    uint8_t buffer[65'535];
    while (!state_->stopping.load()) {
        sockaddr_storage from{};
        socklen_t from_length = sizeof(from);
        ssize_t n = ::recvfrom(state_->relay_fd, buffer, sizeof(buffer), 0,
                               reinterpret_cast<sockaddr*>(&from), &from_length);
        if (n <= 0) {
            if (state_->stopping.load()) break;
            continue;
        }

        // First valid source becomes the association endpoint (RFC 1928):
        // later packets from other addresses are dropped.
        {
            std::lock_guard<std::mutex> lock(state_->endpoint_mutex);
            if (!state_->has_client) {
                state_->client = from;
                state_->client_len = from_length;
                state_->has_client = true;
            } else if (!same_sockaddr(state_->client, from)) {
                continue;
            }
        }

        handle_client_packet(buffer, static_cast<size_t>(n));
    }
}

UdpAssociate::UdpAssociate(int control_fd, std::string email, Outbound& outbound,
                           Stats& stats, std::string node_tag)
    : control_fd_(control_fd),
      email_(std::move(email)),
      node_tag_(std::move(node_tag)),
      outbound_(outbound),
      stats_(stats),
      state_(std::make_shared<State>()) {}

UdpAssociate::~UdpAssociate() {
    state_->stopping.store(true);
    {
        std::lock_guard<std::mutex> lock(state_->targets_mutex);
        for (auto& [key, target] : state_->targets) {
            (void)key;
            if (target) target->close_input();
        }
        state_->targets.clear();
    }
    int rfd = -1;
    {
        std::lock_guard<std::mutex> lock(state_->endpoint_mutex);
        rfd = state_->relay_fd;
        state_->relay_fd = -1;
    }
    if (rfd >= 0) {
        ::shutdown(rfd, SHUT_RDWR);
        ::close(rfd);
    }
    if (reply_thread_.joinable()) reply_thread_.join();
    if (control_fd_ >= 0) ::close(control_fd_);
}

uint16_t UdpAssociate::relay_port() const {
    std::lock_guard<std::mutex> lock(state_->endpoint_mutex);
    if (state_->relay_fd < 0) return 0;
    sockaddr_storage bound{};
    socklen_t length = sizeof(bound);
    if (::getsockname(state_->relay_fd, reinterpret_cast<sockaddr*>(&bound), &length) < 0) {
        return 0;
    }
    if (bound.ss_family == AF_INET) {
        return ntohs(reinterpret_cast<const sockaddr_in*>(&bound)->sin_port);
    }
    if (bound.ss_family == AF_INET6) {
        return ntohs(reinterpret_cast<const sockaddr_in6*>(&bound)->sin6_port);
    }
    return 0;
}

bool UdpAssociate::start(uint32_t client_ip) {
    in_addr addr{};
    addr.s_addr = client_ip;
    char text[INET_ADDRSTRLEN];
    if (::inet_ntop(AF_INET, &addr, text, sizeof(text)) == nullptr) return false;
    return start(std::string(text));
}

bool UdpAssociate::start(const std::string& bind_host) {
    std::string clean = strip_brackets(bind_host);
    in_addr v4{};
    if (::inet_pton(AF_INET, clean.c_str(), &v4) == 1) {
        int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0) return false;
        set_socket_nosigpipe(fd, /*tcp=*/false);
        sockaddr_in bind_addr{};
        bind_addr.sin_family = AF_INET;
        bind_addr.sin_addr = v4;
        bind_addr.sin_port = 0;
        if (::bind(fd, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)) < 0) {
            ::close(fd);
            return false;
        }
        state_->relay_fd = fd;
        reply_thread_ = std::thread([this]() { receive_loop(); });
        return true;
    }

    in6_addr v6{};
    if (::inet_pton(AF_INET6, clean.c_str(), &v6) == 1) {
        int fd = ::socket(AF_INET6, SOCK_DGRAM, 0);
        if (fd < 0) return false;
        set_socket_nosigpipe(fd, /*tcp=*/false);
        int yes = 1;
        if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes)) < 0) {
            ::close(fd);
            return false;
        }
        sockaddr_in6 bind_addr{};
        bind_addr.sin6_family = AF_INET6;
        bind_addr.sin6_addr = v6;
        bind_addr.sin6_port = 0;
        if (::bind(fd, reinterpret_cast<const sockaddr*>(&bind_addr), sizeof(bind_addr)) < 0) {
            ::close(fd);
            return false;
        }
        state_->relay_fd = fd;
        reply_thread_ = std::thread([this]() { receive_loop(); });
        return true;
    }

    return false;
}

}  // namespace kerlico
