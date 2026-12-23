//! SOCKS5 UDP ASSOCIATE relay (RFC 1928 §7). One control connection owns a
//! bound UDP socket (IPv4 or IPv6); each client datagram carries the SOCKS5
//! UDP header (RSV FRAG ATYP DST.ADDR DST.PORT). One Handoff per target:
//! client payloads queue on the flow, replies re-wrap to the association
//! endpoint, and the outbound module dials the target like any UDP destination.

#include "socks.hpp"
#include "socks_wire.hpp"

#include <arpa/inet.h>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <list>
#include <poll.h>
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
constexpr auto kUdpTargetIdleTimeout = std::chrono::seconds(300);

int64_t steady_now_sec() noexcept {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

bool extract_ip_addr(const sockaddr_storage& ss, bool& is_v4, uint32_t& v4, in6_addr& v6) {
    if (ss.ss_family == AF_INET) {
        is_v4 = true;
        v4 = reinterpret_cast<const sockaddr_in*>(&ss)->sin_addr.s_addr;
        return true;
    }
    if (ss.ss_family == AF_INET6) {
        const auto& a6 = reinterpret_cast<const sockaddr_in6*>(&ss)->sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(&a6)) {
            is_v4 = true;
            std::memcpy(&v4, &a6.s6_addr[12], 4);
            return true;
        }
        is_v4 = false;
        v6 = a6;
        return true;
    }
    return false;
}

bool same_ip(const sockaddr_storage& a, const sockaddr_storage& b) {
    bool a_v4 = false, b_v4 = false;
    uint32_t a4 = 0, b4 = 0;
    in6_addr a6{}, b6{};
    if (!extract_ip_addr(a, a_v4, a4, a6) || !extract_ip_addr(b, b_v4, b4, b6)) {
        return false;
    }
    if (a_v4 != b_v4) return false;
    if (a_v4) return a4 == b4;
    return std::memcmp(&a6, &b6, sizeof(in6_addr)) == 0;
}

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
/// through `write`. Idle targets expire after kUdpTargetIdleTimeout so the
/// per-association target table cannot be permanently exhausted.
class UdpTargetStream : public InboundStream {
public:
    explicit UdpTargetStream(std::chrono::milliseconds idle_timeout = kUdpTargetIdleTimeout)
        : idle_timeout_(idle_timeout) {}

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        bool ready = ready_.wait_for(lock, idle_timeout_,
                                     [&] { return !pending_.empty() || closed_; });
        if (!ready || pending_.empty()) {
            closed_ = true;
            return 0;
        }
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

    bool push(const uint8_t* data, size_t length) {
        if (length > kMaxTargetQueueBytes) return true;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_) return false;
            if (pending_.size() >= kMaxTargetQueuePackets ||
                queued_bytes_ + length > kMaxTargetQueueBytes) {
                return true;
            }
            queued_bytes_ += length;
            pending_.emplace_back(data, data + length);
        }
        ready_.notify_one();
        return true;
    }

    bool is_closed() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return closed_;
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
    std::chrono::milliseconds idle_timeout_;
    mutable std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<std::vector<uint8_t>> pending_;
    size_t queued_bytes_{0};
    bool closed_{false};
    std::function<void(const uint8_t*, size_t)> on_reply_;
};

}  // namespace

struct UdpAssociate::State {
    struct WorkerEntry {
        std::atomic<bool> done{false};
        std::thread thread;
    };

    int relay_fd{-1};
    std::atomic<bool> stopping{false};
    std::atomic<int64_t> last_activity_sec{steady_now_sec()};

    sockaddr_storage control_peer{};
    bool has_control_peer{false};

    std::mutex endpoint_mutex;
    sockaddr_storage client{};
    socklen_t client_len{0};
    bool has_client{false};

    std::mutex targets_mutex;
    std::map<std::string, std::shared_ptr<UdpTargetStream>, std::less<>> targets;

    std::mutex workers_mutex;
    std::list<std::unique_ptr<WorkerEntry>> workers;
};

void UdpAssociate::handle_parsed_packet(const std::string& host, uint16_t port,
                                        const uint8_t* payload, size_t payload_length) {
    char key_buf[272];
    std::memcpy(key_buf, host.data(), host.size());
    int suffix_len = std::snprintf(key_buf + host.size(), sizeof(key_buf) - host.size(), "|%u",
                                   static_cast<unsigned>(port));
    if (suffix_len <= 0) return;
    std::string_view key_sv(key_buf, host.size() + static_cast<size_t>(suffix_len));
    auto state = state_;

    std::shared_ptr<UdpTargetStream> stream;
    bool spawn_worker = false;
    std::string key_for_worker;
    {
        std::lock_guard<std::mutex> lock(state->targets_mutex);
        if (state->stopping.load()) return;
        auto it = state->targets.find(key_sv);
        if (it != state->targets.end() && it->second && !it->second->is_closed()) {
            stream = it->second;
        } else {
            if (it != state->targets.end()) {
                state->targets.erase(it);
            }
            if (state->targets.size() >= kMaxUdpTargets) {
                for (auto prune = state->targets.begin(); prune != state->targets.end();) {
                    if (!prune->second || prune->second->is_closed()) {
                        prune = state->targets.erase(prune);
                    } else {
                        ++prune;
                    }
                }
                if (state->targets.size() >= kMaxUdpTargets) return;
            }
            key_for_worker.assign(key_sv);
            stream = std::make_shared<UdpTargetStream>();
            stream->set_reply([state, host, port](const uint8_t* reply_payload,
                                                  size_t reply_length) {
                uint8_t hdr[kMaxUdpHeaderLen];
                size_t hdr_len = format_udp_header(host, port, hdr);
                if (hdr_len == 0) return;
                std::lock_guard<std::mutex> elock(state->endpoint_mutex);
                if (state->stopping.load() || !state->has_client || state->relay_fd < 0) return;
                if (send_udp_datagram(state->relay_fd, hdr, hdr_len, reply_payload, reply_length,
                                      reinterpret_cast<const sockaddr*>(&state->client),
                                      state->client_len) >= 0) {
                    state->last_activity_sec.store(steady_now_sec(), std::memory_order_relaxed);
                }
            });
            state->targets.emplace(key_for_worker, stream);
            spawn_worker = true;
        }
    }

    if (spawn_worker) {
        Handoff flow{node_tag_, email_, Destination{host, port, Transport::Udp}, stream};
        Outbound* outbound_ptr = &outbound_;
        Stats* stats_ptr = &stats_;
        std::lock_guard<std::mutex> wlock(state->workers_mutex);
        // Reap finished target workers before appending a new one.
        for (auto wit = state->workers.begin(); wit != state->workers.end();) {
            if ((*wit)->done.load(std::memory_order_acquire)) {
                if ((*wit)->thread.joinable()) (*wit)->thread.join();
                wit = state->workers.erase(wit);
            } else {
                ++wit;
            }
        }
        if (state->stopping.load()) {
            stream->close_input();
            return;
        }
        auto entry = std::make_unique<State::WorkerEntry>();
        auto* entry_ptr = entry.get();
        entry->thread = std::thread([state, entry_ptr, outbound_ptr, stats_ptr,
                                     flow = std::move(flow), key = std::move(key_for_worker),
                                     stream]() mutable {
            if (!state->stopping.load()) {
                std::vector<Rule> no_rules;
                outbound_ptr->dispatch(std::move(flow), no_rules, OutboundChoice::Default,
                                       *stats_ptr, std::nullopt);
            }
            {
                std::lock_guard<std::mutex> tlock(state->targets_mutex);
                auto erase_it = state->targets.find(key);
                if (erase_it != state->targets.end() && erase_it->second == stream) {
                    state->targets.erase(erase_it);
                }
            }
            entry_ptr->done.store(true, std::memory_order_release);
        });
        state->workers.push_back(std::move(entry));
    }

    (void)stream->push(payload, payload_length);
}

void UdpAssociate::receive_loop() {
    int rfd;
    {
        std::lock_guard<std::mutex> lock(state_->endpoint_mutex);
        rfd = state_->relay_fd;
    }
    if (rfd < 0) return;
    uint8_t buffer[65'535];
    while (!state_->stopping.load()) {
        pollfd pfd{rfd, POLLIN, 0};
        int pr = ::poll(&pfd, 1, 200);
        if (pr < 0) {
            if (errno == EINTR) continue;
            if (state_->stopping.load()) break;
            continue;
        }
        if (pr == 0) continue;
        if (state_->stopping.load()) break;

        sockaddr_storage from{};
        socklen_t from_length = sizeof(from);
        ssize_t n = ::recvfrom(rfd, buffer, sizeof(buffer), 0,
                               reinterpret_cast<sockaddr*>(&from), &from_length);
        if (n <= 0) {
            if (state_->stopping.load()) break;
            continue;
        }

        // RFC 1928 §7: verify packet comes from the same client IP as the TCP
        // control connection before parsing or latching the client endpoint.
        if (state_->has_control_peer && !same_ip(state_->control_peer, from)) {
            continue;
        }

        // If already latched, drop packets from any other source address/port.
        bool already_latched = false;
        {
            std::lock_guard<std::mutex> lock(state_->endpoint_mutex);
            if (state_->has_client) {
                if (!same_sockaddr(state_->client, from)) continue;
                already_latched = true;
            }
        }

        // Parse & validate SOCKS5 UDP header BEFORE latching `state_->client` so
        // stray/malformed packets cannot poison the association endpoint.
        auto header = parse_udp_header(buffer, static_cast<size_t>(n));
        if (!header.has_value() || header->port == 0 || header->host.size() > 255) {
            continue;
        }

        if (!already_latched) {
            std::lock_guard<std::mutex> lock(state_->endpoint_mutex);
            if (!state_->has_client) {
                state_->client = from;
                state_->client_len = from_length;
                state_->has_client = true;
            } else if (!same_sockaddr(state_->client, from)) {
                continue;
            }
        }

        state_->last_activity_sec.store(steady_now_sec(), std::memory_order_relaxed);
        handle_parsed_packet(header->host, header->port, buffer + header->payload_offset,
                             static_cast<size_t>(n) - header->payload_offset);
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
    // A receiver returning from poll may still use rfd. Keep the descriptor
    // reserved until it exits so it cannot consume a new socket's datagram.
    if (rfd >= 0) ::shutdown(rfd, SHUT_RDWR);
    if (reply_thread_.joinable()) reply_thread_.join();
    if (rfd >= 0) ::close(rfd);

    // Join all per-target worker threads before returning so none outlive
    // `&outbound_` / `&stats_` during `~SocksInbound()`.
    std::list<std::unique_ptr<State::WorkerEntry>> to_join;
    {
        std::lock_guard<std::mutex> wlock(state_->workers_mutex);
        to_join.swap(state_->workers);
    }
    for (auto& entry : to_join) {
        if (entry && entry->thread.joinable()) {
            entry->thread.join();
        }
    }

    if (control_fd_ >= 0) ::close(control_fd_);
}

int64_t UdpAssociate::last_activity_steady_sec() const noexcept {
    return state_ ? state_->last_activity_sec.load(std::memory_order_relaxed) : 0;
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
    if (control_fd_ >= 0) {
        sockaddr_storage peer{};
        socklen_t peer_len = sizeof(peer);
        if (::getpeername(control_fd_, reinterpret_cast<sockaddr*>(&peer), &peer_len) == 0) {
            state_->control_peer = peer;
            state_->has_control_peer = true;
        }
    }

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
