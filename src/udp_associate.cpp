//! SOCKS5 UDP ASSOCIATE relay (RFC 1928 §7). One control connection owns a
//! bound UDP socket (IPv4 or IPv6); each client datagram carries the SOCKS5
//! UDP header (RSV FRAG ATYP DST.ADDR DST.PORT). One Handoff per target:
//! client payloads queue on the flow, replies re-wrap to the association
//! endpoint, and the outbound module dials the target like any UDP destination.

#include "socks.hpp"
#include "socks_wire.hpp"
#include "kerlico/core/fast_containers.hpp"

#include <arpa/inet.h>
#include <chrono>
#include <condition_variable>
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

// One target worker runs dispatch. While dialing or using a landing the
// bounded FIFO owns the payloads. After native adoption only the association
// receiver sends, and the dispatch worker itself receives the replies.
class UdpTargetStream final : public InboundStream {
public:
    UdpTargetStream(std::string_view key, int relay, const sockaddr_storage& client,
                    socklen_t client_len, std::atomic<int64_t>& activity,
                    const std::atomic<bool>& stopping, const socks_wire::UdpHeader& header)
        : key_(key), relay_(relay), client_(client), client_len_(client_len),
          activity_(activity), stopping_(stopping),
          header_size_(format_udp_header(header.host, header.port, header_)) {}

    std::string_view key() const { return key_; }

    size_t read(uint8_t* buffer, size_t capacity) override {
        std::unique_lock lock(mutex_);
        while (!closed_ && pending_.empty()) {
            auto deadline = last_active_ + kUdpTargetIdleTimeout;
            if (ready_.wait_until(lock, deadline) == std::cv_status::timeout &&
                pending_.empty() && std::chrono::steady_clock::now() >=
                    last_active_ + kUdpTargetIdleTimeout) closed_ = true;
        }
        if (closed_) return 0;
        auto pkt = std::move(pending_.front());
        pending_.pop_front();
        queued_bytes_ -= pkt.size();
        lock.unlock();
        size_t n = std::min(capacity, pkt.size());
        if (n) std::memcpy(buffer, pkt.data(), n);
        return n;
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (reply(data, length)) {
            std::lock_guard lock(mutex_);
            last_active_ = std::chrono::steady_clock::now();
        }
        // The stream relay treats a short write as terminal. Consume a dropped
        // UDP reply without tearing down the landing and its pinned route.
        return length;
    }

    bool push(const uint8_t* data, size_t length) {
        std::lock_guard lock(mutex_);
        if (closed_) return false;
        if (native_fd_ >= 0) {
            send_native(data, length);
        } else if (pending_.size() < kMaxTargetQueuePackets &&
                   queued_bytes_ + length <= kMaxTargetQueueBytes) {
            queued_bytes_ += length;
            pending_.emplace_back(data, data + length);
            last_active_ = std::chrono::steady_clock::now();
            if (pending_.size() == 1) ready_.notify_all();
        }
        return true;
    }

    bool try_adopt_native_udp_fd(int fd, const TrafficCounters& counters, int timeout,
                                 const uint8_t* first, size_t first_len) override {
        // A bounded receive timeout also covers platforms where shutdown of a
        // datagram socket leaves a blocked recv asleep. Fall back before commit.
        const timeval slice{0, 200000};
        if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &slice, sizeof(slice)) < 0) return false;
        {
            std::lock_guard lock(mutex_);
            if (closed_ || stopping_) {
                ::close(fd);
                return true;
            }
            native_fd_ = fd;
            counters_ = counters;
            // Publish the connected fd only after draining earlier packets.
            if (first) send_native(first, first_len);
            for (const auto& pkt : pending_) send_native(pkt.data(), pkt.size());
            pending_.clear();
            pending_.shrink_to_fit();
            queued_bytes_ = 0;
        }

        uint8_t buffer[65535];
        auto last_reply = std::chrono::steady_clock::now();
        while (!stopping_) {
            ssize_t n = ::recv(fd, buffer, sizeof(buffer), 0);
            if (stopping_) break;
            if (n >= 0) {
                if (reply(buffer, size_t(n))) {
                    credit(counters_.downlink, size_t(n));
                    last_reply = std::chrono::steady_clock::now();
                }
                continue;
            }
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK) break;
            std::lock_guard lock(mutex_);
            if (std::chrono::steady_clock::now() - std::max(last_active_, last_reply) >=
                std::chrono::seconds(timeout)) {
                closed_ = true;
                break;
            }
        }
        // This worker is the only reader. Retire the fd under the same lock as
        // sends and shutdown, then release its number once all I/O has stopped.
        {
            std::lock_guard lock(mutex_);
            closed_ = true;
            native_fd_ = -1;
        }
        ::close(fd);
        return true;
    }

    void abort() override {
        std::lock_guard lock(mutex_);
        closed_ = true;
        pending_.clear();
        if (native_fd_ >= 0) ::shutdown(native_fd_, SHUT_RDWR);
        ready_.notify_all();
    }

private:
    static void credit(const std::shared_ptr<std::atomic<uint64_t>> (&handles)[3], size_t n) {
        for (const auto& handle : handles) handle->fetch_add(n, std::memory_order_relaxed);
    }

    void send_native(const uint8_t* data, size_t size) {
        ssize_t sent;
        do {
            sent = ::send(native_fd_, data, size, MSG_DONTWAIT | socks_wire::send_flags());
        } while (sent < 0 && errno == EINTR);
        if (sent >= 0) {
            credit(counters_.uplink, size_t(sent));
            last_active_ = std::chrono::steady_clock::now();
        }
    }

    bool reply(const uint8_t* data, size_t length) {
        if (stopping_ || !header_size_) return false;
        if (send_udp_datagram(relay_, header_, header_size_, data, length,
                              reinterpret_cast<const sockaddr*>(&client_), client_len_) < 0) {
            return false;
        }
        activity_.store(steady_now_sec(), std::memory_order_relaxed);
        return true;
    }

    const std::string key_;
    const int relay_;
    const sockaddr_storage client_;
    const socklen_t client_len_;
    std::atomic<int64_t>& activity_;
    const std::atomic<bool>& stopping_;
    uint8_t header_[kMaxUdpHeaderLen];
    const size_t header_size_;
    std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<std::vector<uint8_t>> pending_;
    size_t queued_bytes_{0};
    bool closed_{false};
    int native_fd_{-1};
    TrafficCounters counters_;
    std::chrono::steady_clock::time_point last_active_{std::chrono::steady_clock::now()};
};

}  // namespace

struct UdpAssociate::State {
    struct Worker {
        std::shared_ptr<UdpTargetStream> stream;
        std::atomic<bool> done{false};
        CompactThread thread;
    };

    int relay_fd{-1};
    std::atomic<bool> stopping{false};
    std::atomic<int64_t> last_activity_sec{steady_now_sec()};
    sockaddr_storage control_peer{};
    bool has_control_peer{false};
    sockaddr_storage client{};
    socklen_t client_len{0};

    // Only the receiver mutates the index. Its keys borrow immutable storage
    // from the workers, erased along with the MRU before freeing the stream.
    FlatHashMap<std::string_view, UdpTargetStream*> targets;
    UdpTargetStream* recent{};
    std::list<Worker> workers;

    void reap() {
        for (auto it = workers.begin(); it != workers.end();) {
            if (!it->done.load(std::memory_order_acquire)) {
                ++it;
                continue;
            }
            it->thread.join();
            if (recent == it->stream.get()) recent = nullptr;
            auto* hit = targets.find(it->stream->key());
            if (hit && *hit == it->stream.get()) targets.erase(it->stream->key());
            it = workers.erase(it);
        }
    }
};

void UdpAssociate::receive_loop() {
    auto& s = *state_;
    uint8_t buffer[65535];
    const timeval slice{0, 200000};
    const bool timed = ::setsockopt(s.relay_fd, SOL_SOCKET, SO_RCVTIMEO, &slice, sizeof(slice)) == 0;
    while (!s.stopping) {
        if (!timed) {
            pollfd pfd{s.relay_fd, POLLIN, 0};
            if (::poll(&pfd, 1, 200) <= 0) continue;
        }
        sockaddr_storage from{};
        socklen_t from_length = sizeof(from);
        ssize_t n = ::recvfrom(s.relay_fd, buffer, sizeof(buffer), timed ? 0 : MSG_DONTWAIT,
                               reinterpret_cast<sockaddr*>(&from), &from_length);
        if (s.stopping) break;
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) s.reap();
            continue;
        }
        if (s.client_len ? !same_sockaddr(s.client, from)
                         : s.has_control_peer && !same_ip(s.control_peer, from)) continue;

        auto offset = socks_wire::udp_payload_offset(buffer, size_t(n));
        if (!offset || (buffer[*offset - 2] == 0 && buffer[*offset - 1] == 0)) continue;
        if (!s.client_len) {
            s.client = from;
            s.client_len = from_length;
        }
        s.last_activity_sec.store(steady_now_sec(), std::memory_order_relaxed);
        // ATYP, address (including the domain length), and big-endian port.
        std::string_view key(reinterpret_cast<const char*>(buffer + 3), *offset - 3);
        if (!s.recent || s.recent->key() != key) {
            auto hit = s.targets.find(key);
            s.recent = hit ? *hit : nullptr;
        }
        auto* payload = buffer + *offset;
        size_t length = size_t(n) - *offset;
        if (s.recent) {
            if (s.recent->push(payload, length)) continue;
            // A closed worker may still be unwinding dispatch. Drop the index
            // now so this datagram can start a new flow without waiting.
            s.targets.erase(key);
            s.recent = nullptr;
        }

        s.reap();
        if (s.workers.size() >= kMaxUdpTargets) continue;
        auto header = parse_udp_header(buffer, size_t(n));
        if (!header) continue;
        auto stream = std::make_shared<UdpTargetStream>(key, s.relay_fd, s.client, s.client_len,
                                                        s.last_activity_sec, s.stopping, *header);
        stream->push(payload, length);
        Handoff flow{node_tag_, email_, Destination{header->host, header->port, Transport::Udp}, stream};
        auto& worker = s.workers.emplace_back();
        worker.stream = stream;
        try {
            s.targets.try_emplace(stream->key(), stream.get());
            socks_before_thread_start();
            worker.thread = CompactThread([this, &worker, flow = std::move(flow)]() mutable {
                if (!state_->stopping) {
                    outbound_.dispatch(std::move(flow), {}, OutboundChoice::Default, stats_,
                                       std::nullopt);
                }
                worker.stream->abort();
                worker.done.store(true, std::memory_order_release);
            });
            s.recent = stream.get();
        } catch (...) {
            // The key borrows storage from the stream. Remove it before the
            // worker, then let the next datagram retry this destination.
            s.targets.erase(stream->key());
            s.workers.pop_back();
        }
    }
}

UdpAssociate::UdpAssociate(int control_fd, std::string email, Outbound& outbound,
                           Stats& stats, std::string node_tag)
    : control_fd_(control_fd),
      email_(std::move(email)),
      node_tag_(std::move(node_tag)),
      outbound_(outbound),
      stats_(stats),
      state_(std::make_unique<State>()) {}

UdpAssociate::~UdpAssociate() {
    state_->stopping.store(true);
    if (state_->relay_fd >= 0) ::shutdown(state_->relay_fd, SHUT_RDWR);
    if (receiver_.joinable()) receiver_.join();
    for (auto& worker : state_->workers) worker.stream->abort();
    for (auto& worker : state_->workers) worker.thread.join();
    if (state_->relay_fd >= 0) ::close(state_->relay_fd);
    if (control_fd_ >= 0) ::close(control_fd_);
}

int64_t UdpAssociate::last_activity_steady_sec() const noexcept {
    return state_ ? state_->last_activity_sec.load(std::memory_order_relaxed) : 0;
}

uint16_t UdpAssociate::relay_port() const {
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

bool UdpAssociate::start_receiver(int fd) {
    state_->relay_fd = fd;
    try {
        socks_before_thread_start();
        receiver_ = std::thread([this]() { receive_loop(); });
    } catch (...) {
        ::close(fd);
        state_->relay_fd = -1;
        return false;
    }
    return true;
}

bool UdpAssociate::start(uint32_t client_ip) {
    in_addr addr{};
    addr.s_addr = client_ip;
    char text[INET_ADDRSTRLEN];
    if (::inet_ntop(AF_INET, &addr, text, sizeof(text)) == nullptr) return false;
    return start(std::string(text));
}

bool UdpAssociate::start(const std::string& bind_host) {
    if (state_->relay_fd >= 0) return false;
    if (control_fd_ >= 0) {
        sockaddr_storage peer{};
        socklen_t peer_len = sizeof(peer);
        if (::getpeername(control_fd_, reinterpret_cast<sockaddr*>(&peer), &peer_len) < 0) {
            return false;
        }
        state_->control_peer = peer;
        state_->has_control_peer = true;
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
        return start_receiver(fd);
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
        return start_receiver(fd);
    }

    return false;
}

}  // namespace kerlico
