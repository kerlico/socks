//! SOCKS5 UDP ASSOCIATE relay (RFC 1928 §7). One control connection owns a
//! bound UDP socket; each client datagram carries the 10-byte header (RSV FRAG
//! ATYP DST.ADDR DST.PORT). One Handoff per target: client payloads queue on
//! the flow, replies re-wrap to the association endpoint, and the outbound
//! module dials the target like any UDP destination.

#include "socks.hpp"

#include <arpa/inet.h>
#include <condition_variable>
#include <deque>

namespace kerlico {

namespace {

struct UdpHeader {
    std::string host;
    uint16_t port;
    size_t payload;
};

std::optional<UdpHeader> parse_udp_header(const uint8_t* data, size_t length) {
    if (length < 4 || data[0] != 0 || data[1] != 0) return std::nullopt;
    if (data[2] != 0) return std::nullopt;  // fragmentation is refused
    size_t at = 3;
    std::string host;
    switch (data[at]) {
        case 1: {
            if (length < at + 1 + 4 + 2) return std::nullopt;
            char text[INET_ADDRSTRLEN];
            ::inet_ntop(AF_INET, data + at + 1, text, sizeof(text));
            host = text;
            at += 1 + 4;
            break;
        }
        case 3: {
            uint8_t name_length = data[at + 1];
            if (length < at + 2 + name_length + 2) return std::nullopt;
            host.assign(reinterpret_cast<const char*>(data) + at + 2, name_length);
            at += 2 + name_length;
            break;
        }
        case 4: {
            if (length < at + 1 + 16 + 2) return std::nullopt;
            char text[INET6_ADDRSTRLEN];
            ::inet_ntop(AF_INET6, data + at + 1, text, sizeof(text));
            host = text;
            at += 1 + 16;
            break;
        }
        default:
            return std::nullopt;
    }
    uint16_t port = (uint16_t(data[at]) << 8) | data[at + 1];
    at += 2;
    return UdpHeader{std::move(host), port, at};
}

std::vector<uint8_t> wrap_udp_header(const std::string& host, uint16_t port,
                                     const uint8_t* payload, size_t length) {
    std::vector<uint8_t> out;
    out.reserve(length + 22);
    out.push_back(0);
    out.push_back(0);
    out.push_back(0);
    uint8_t address[16];
    if (host.find(':') == std::string::npos) {
        out.push_back(1);
        ::inet_pton(AF_INET, host.c_str(), address);
        out.insert(out.end(), address, address + 4);
    } else {
        out.push_back(4);
        ::inet_pton(AF_INET6, host.c_str(), address);
        out.insert(out.end(), address, address + 16);
    }
    out.push_back(uint8_t(port >> 8));
    out.push_back(uint8_t(port));
    out.insert(out.end(), payload, payload + length);
    return out;
}

}  // namespace

/// One per-target UDP flow. Client payloads for this target queue here; the
/// outbound's copy loop reads them, and its replies arrive through `write`.
class UdpTargetStream : public InboundStream {
public:
    UdpTargetStream() = default;

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock<std::mutex> lock(mutex_);
        ready_.wait(lock, [&] { return !pending_.empty() || closed_; });
        if (pending_.empty()) return 0;
        size_t n = std::min(capacity, pending_.front().size());
        std::memcpy(buffer, pending_.front().data(), n);
        pending_.pop_front();
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        on_reply_(data, length);
        return length;
    }

    void push(std::vector<uint8_t> payload) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            pending_.push_back(std::move(payload));
        }
        ready_.notify_all();
    }

    void close_input() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
        }
        ready_.notify_all();
    }

    // Installs the reply callback: wraps and sends the datagram to the client.
    void set_reply(std::function<void(const uint8_t*, size_t)> on_reply) {
        on_reply_ = std::move(on_reply);
    }

    void report_connect(bool) override {}

private:
    std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<std::vector<uint8_t>> pending_;
    bool closed_{false};
    std::function<void(const uint8_t*, size_t)> on_reply_;
};

void UdpAssociate::handle_client_packet(const uint8_t* data, size_t length,
                                        const sockaddr_in& from) {
    auto header = parse_udp_header(data, length);
    if (!header.has_value() || header->port == 0) return;
    (void)from;

    std::string key = header->host + ":" + std::to_string(header->port);

    std::shared_ptr<UdpTargetStream> stream;
    {
        std::lock_guard<std::mutex> lock(targets_mutex_);
        auto it = targets_.find(key);
        if (it == targets_.end()) {
            stream = std::make_shared<UdpTargetStream>();
            auto relay_fd = relay_fd_;
            auto self = this;
            stream->set_reply([self, relay_fd, host = header->host, port = header->port](
                                  const uint8_t* payload, size_t payload_length) {
                std::lock_guard<std::mutex> lock(self->endpoint_mutex_);
                if (!self->has_client_) return;
                auto packet = wrap_udp_header(host, port, payload, payload_length);
                ::sendto(relay_fd, packet.data(), packet.size(), 0,
                         reinterpret_cast<sockaddr*>(&self->client_), sizeof(self->client_));
            });
            targets_[key] = stream;

            Handoff flow{node_tag_, email_,
                         Destination{header->host, header->port, Transport::Udp}, stream};
            std::thread([this, flow = std::move(flow), key]() mutable {
                std::vector<Rule> no_rules;
                outbound_.dispatch(std::move(flow), no_rules, OutboundChoice::Default, stats_,
                                   std::nullopt);
                // The copy loop ended (idle target). Drop the flow so the
                // next packet for this target opens a fresh one.
                std::lock_guard<std::mutex> lock(targets_mutex_);
                auto it = targets_.find(key);
                if (it != targets_.end()) targets_.erase(it);
            }).detach();
        } else {
            stream = it->second;
        }
    }

    std::vector<uint8_t> payload(data + header->payload, data + length);
    stream->push(std::move(payload));
}

void UdpAssociate::receive_loop() {
    uint8_t buffer[65'535];
    while (!stopping_.load()) {
        sockaddr_in from{};
        socklen_t from_length = sizeof(from);
        ssize_t n = ::recvfrom(relay_fd_, buffer, sizeof(buffer), 0,
                               reinterpret_cast<sockaddr*>(&from), &from_length);
        if (n <= 0) {
            if (stopping_.load()) break;
            continue;
        }

        // First valid source becomes the association endpoint (RFC 1928):
        // later packets from other addresses are dropped.
        {
            std::lock_guard<std::mutex> lock(endpoint_mutex_);
            if (!has_client_) {
                client_ = from;
                has_client_ = true;
            } else if (client_.sin_addr.s_addr != from.sin_addr.s_addr ||
                       client_.sin_port != from.sin_port) {
                continue;
            }
        }

        handle_client_packet(buffer, static_cast<size_t>(n), from);
    }
}

UdpAssociate::UdpAssociate(int control_fd, std::string email, Outbound& outbound,
                           Stats& stats, std::string node_tag)
    : control_fd_(control_fd), email_(std::move(email)), node_tag_(std::move(node_tag)),
      outbound_(outbound), stats_(stats) {}

UdpAssociate::~UdpAssociate() {
    stopping_.store(true);
    if (relay_fd_ >= 0) {
        ::shutdown(relay_fd_, SHUT_RDWR);
        ::close(relay_fd_);
    }
    if (reply_thread_.joinable()) reply_thread_.join();
    ::close(control_fd_);
}

uint16_t UdpAssociate::relay_port() const {
    sockaddr_in bound{};
    socklen_t length = sizeof(bound);
    if (::getsockname(relay_fd_, reinterpret_cast<sockaddr*>(&bound), &length) < 0) return 0;
    return ntohs(bound.sin_port);
}

bool UdpAssociate::start(uint32_t client_ip) {
    relay_fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (relay_fd_ < 0) return false;
    sockaddr_in bind_addr{};
    bind_addr.sin_family = AF_INET;
    // Bind on the address the client reached us on; port 0 picks a free one.
    bind_addr.sin_addr.s_addr = client_ip;
    bind_addr.sin_port = 0;
    if (::bind(relay_fd_, reinterpret_cast<sockaddr*>(&bind_addr), sizeof(bind_addr)) < 0) {
        return false;
    }
    reply_thread_ = std::thread([this]() { receive_loop(); });
    return true;
}

}  // namespace kerlico
