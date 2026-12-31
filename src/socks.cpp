#include "socks.hpp"
#include "socks_reactor.hpp"
#include "socks_wire.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <poll.h>
#include <sys/time.h>

namespace kerlico {

namespace {

using socks_wire::append_address;
using socks_wire::encode_address_to;
using socks_wire::format_udp_header;
using socks_wire::kMaxEncodedAddressLen;
using socks_wire::kMaxUdpHeaderLen;
using socks_wire::read_address;
using socks_wire::read_exact;
using socks_wire::send_flags;
using socks_wire::send_udp_datagram;
using socks_wire::set_socket_nosigpipe;
using socks_wire::strip_brackets;
using socks_wire::write_all;

std::pair<std::string, uint16_t> local_socket_endpoint(int fd) {
    sockaddr_storage ss{};
    socklen_t len = sizeof(ss);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &len) == 0) {
        if (ss.ss_family == AF_INET) {
            const auto* sin = reinterpret_cast<const sockaddr_in*>(&ss);
            char text[INET_ADDRSTRLEN];
            if (::inet_ntop(AF_INET, &sin->sin_addr, text, sizeof(text)) != nullptr) {
                return {text, ntohs(sin->sin_port)};
            }
        } else if (ss.ss_family == AF_INET6) {
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ss);
            char text[INET6_ADDRSTRLEN];
            if (::inet_ntop(AF_INET6, &sin6->sin6_addr, text, sizeof(text)) != nullptr) {
                return {text, ntohs(sin6->sin6_port)};
            }
        }
    }
    return {"127.0.0.1", 0};
}

void write_reply(int fd, uint8_t status, const std::string& host, uint16_t port) {
    uint8_t reply[3 + kMaxEncodedAddressLen];
    reply[0] = 5;
    reply[1] = status;
    reply[2] = 0;
    size_t addr_len = encode_address_to(host, port, reply + 3);
    if (addr_len == 0) {
        uint8_t fallback[] = {5, status, 0, 1, 0, 0, 0, 0, 0, 0};
        write_all(fd, fallback, sizeof(fallback));
        return;
    }
    write_all(fd, reply, 3 + addr_len);
}

/// The client's TCP control flow handed to the outbound module. The SOCKS
/// reply is sent by report_connect once the dial result is known.
class SocksTcpStream : public InboundStream,
                       public std::enable_shared_from_this<SocksTcpStream> {
public:
    SocksTcpStream(int fd, SocksInbound* owner, SocksRelayReactor& reactor)
        : owner_(owner), reactor_(reactor), fd_(fd), peer_port_(0) {}

    ~SocksTcpStream() override {
        if (fd_ >= 0) ::close(fd_);
    }

    void report_connect(bool ok) override {
        if (reply_started_.exchange(true, std::memory_order_acq_rel)) return;
        if (ok) {
            write_reply(fd_, 0, local_host_, peer_port_);
        } else {
            const std::string zero_host =
                (local_host_.find(':') != std::string::npos) ? "::" : "0.0.0.0";
            write_reply(fd_, 3, zero_host, 0);
        }
    }

    bool needs_connect_reply_before_sniff() const override { return true; }

    int64_t read_sniff(uint8_t* buffer, size_t capacity, int timeout_ms) override {
        if (fd_ < 0 || capacity == 0) return 0;
        auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        for (;;) {
            int rem_ms = 0;
            if (timeout_ms > 0) {
                auto now = std::chrono::steady_clock::now();
                if (now >= deadline) return -1;
                rem_ms = static_cast<int>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
                if (rem_ms <= 0) rem_ms = 1;
            }
            pollfd pfd{fd_, POLLIN, 0};
            int pr = ::poll(&pfd, 1, rem_ms);
            if (pr < 0) {
                if (errno == EINTR) continue;
                return 0;
            }
            if (pr == 0) return -1;
            ssize_t n = ::recv(fd_, buffer, capacity, 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) return -1;
                return 0;
            }
            return static_cast<int64_t>(n);
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        for (;;) {
            if (aborted_.load(std::memory_order_acquire)) return 0;
            ssize_t n = ::recv(fd_, buffer, capacity, 0);
            if (aborted_.load(std::memory_order_acquire)) return 0;
            if (n < 0 && errno == EINTR) continue;
            auto now = SocksRelayReactor::now_sec();
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) &&
                now - last_active_.load(std::memory_order_relaxed) < 300) continue;
            if (n > 0) last_active_.store(now, std::memory_order_relaxed);
            return n <= 0 ? 0 : static_cast<size_t>(n);
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (aborted_.load(std::memory_order_acquire)) return 0;
        size_t done = 0;
        while (done < length) {
            ssize_t n = ::send(fd_, data + done, length - done, send_flags());
            if (n < 0 && errno == EINTR && !aborted_.load(std::memory_order_acquire)) continue;
            if (n <= 0) return done;
            last_active_.store(SocksRelayReactor::now_sec(), std::memory_order_relaxed);
            done += static_cast<size_t>(n);
        }
        return length;
    }

    void close_write() override {
        if (fd_ >= 0) ::shutdown(fd_, SHUT_WR);
    }

    void abort() override {
        aborted_.store(true, std::memory_order_release);
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
    }

    int splice_read_fd() const override { return -1; }
    int splice_write_fd() const override { return -1; }

    bool try_adopt_native_tcp_fd(int target, const TrafficCounters& counters, int timeout,
                                 const uint8_t* first, size_t length) override {
        SocksRelayReactor::Shard* shard;
        try {
            shard = &reactor_.shard(owner_);
        } catch (...) {
            return false;
        }
        int flags = ::fcntl(fd_, F_GETFL);
        if (flags < 0 || ::fcntl(fd_, F_SETFL, flags | O_NONBLOCK) != 0) return false;
        if (!SocksRelayReactor::nonblocking(target)) {
            ::fcntl(fd_, F_SETFL, flags);
            return false;
        }
        shard->add_tcp(owner_, std::make_shared<SocksTcpPair>(fd_, target, shared_from_this(),
                                                               counters, timeout, first, length));
        return true;
    }

    void note_bound(const std::string& host, uint16_t port) {
        local_host_ = host;
        peer_port_ = port;
    }

private:
    SocksInbound* owner_;
    SocksRelayReactor& reactor_;
    std::atomic<int64_t> last_active_{SocksRelayReactor::now_sec()};
    int fd_;
    std::string local_host_{"0.0.0.0"};
    uint16_t peer_port_;
    std::atomic<bool> reply_started_{false};
    std::atomic<bool> aborted_{false};
};

// -------------------- SOCKS5 Landing Client Helpers -------------------------

constexpr int kLandingTimeoutMs = 10'000;

void set_socket_timeouts(int fd, int timeout_ms) {
    struct timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

bool parse_ip_sockaddr(const std::string& raw_ip, uint16_t port, sockaddr_storage& ss,
                       socklen_t& ss_len, int& family) {
    std::string ip = strip_brackets(raw_ip);
    std::memset(&ss, 0, sizeof(ss));
    in_addr v4{};
    if (::inet_pton(AF_INET, ip.c_str(), &v4) == 1) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        sin->sin_addr = v4;
        ss_len = sizeof(sockaddr_in);
        family = AF_INET;
        return true;
    }
    in6_addr v6{};
    if (::inet_pton(AF_INET6, ip.c_str(), &v6) == 1) {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        sin6->sin6_addr = v6;
        ss_len = sizeof(sockaddr_in6);
        family = AF_INET6;
        return true;
    }
    return false;
}

bool is_unspecified_ip(const std::string& raw_host) {
    std::string host = strip_brackets(raw_host);
    if (host.empty()) return true;
    in_addr v4{};
    if (::inet_pton(AF_INET, host.c_str(), &v4) == 1) {
        return v4.s_addr == htonl(INADDR_ANY);
    }
    in6_addr v6{};
    if (::inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
        return IN6_IS_ADDR_UNSPECIFIED(&v6);
    }
    return false;
}

std::vector<std::string> resolve_endpoint_ips(const std::string& raw_address,
                                              const std::shared_ptr<DnsResolver>& dns) {
    std::string host = strip_brackets(raw_address);
    if (host.empty()) return {};
    in_addr v4{};
    in6_addr v6{};
    if (::inet_pton(AF_INET, host.c_str(), &v4) == 1 ||
        ::inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
        return {host};
    }
    if (dns) return dns->lookup(host);
    DnsResolver fallback;
    return fallback.lookup(host);
}

int connect_tcp_timeout(const std::string& ip, uint16_t port, int timeout_ms, int& out_family) {
    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;
    if (!parse_ip_sockaddr(ip, port, ss, ss_len, family)) return -1;

    int fd = ::socket(family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    set_socket_nosigpipe(fd, /*tcp=*/true);

    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        ::close(fd);
        return -1;
    }

    int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len);
    if (rc < 0) {
        if (errno != EINPROGRESS) {
            ::close(fd);
            return -1;
        }
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        int prc = 0;
        do {
            prc = ::poll(&pfd, 1, timeout_ms);
        } while (prc < 0 && errno == EINTR);
        if (prc <= 0) {
            ::close(fd);
            return -1;
        }
        int so_err = 0;
        socklen_t err_len = sizeof(so_err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) < 0 || so_err != 0) {
            ::close(fd);
            return -1;
        }
    }

    if (::fcntl(fd, F_SETFL, flags) < 0) {
        ::close(fd);
        return -1;
    }
    set_socket_timeouts(fd, timeout_ms);
    out_family = family;
    return fd;
}

bool socks_client_authenticate(int fd, const std::string& user, const std::string& pass) {
    if (user.size() > 255 || pass.size() > 255) return false;
    if (user.empty()) {
        const uint8_t hello[] = {0x05, 0x01, 0x00};
        if (!write_all(fd, hello, sizeof(hello))) return false;
        uint8_t method_reply[2];
        if (!read_exact(fd, method_reply, 2)) return false;
        return method_reply[0] == 0x05 && method_reply[1] == 0x00;
    }

    const uint8_t hello[] = {0x05, 0x02, 0x00, 0x02};
    if (!write_all(fd, hello, sizeof(hello))) return false;
    uint8_t method_reply[2];
    if (!read_exact(fd, method_reply, 2) || method_reply[0] != 0x05) return false;
    if (method_reply[1] == 0x00) return true;
    if (method_reply[1] != 0x02) return false;

    uint8_t auth[3 + 255 + 255];
    size_t auth_len = 0;
    auth[auth_len++] = 0x01;
    auth[auth_len++] = static_cast<uint8_t>(user.size());
    std::memcpy(auth + auth_len, user.data(), user.size());
    auth_len += user.size();
    auth[auth_len++] = static_cast<uint8_t>(pass.size());
    if (!pass.empty()) {
        std::memcpy(auth + auth_len, pass.data(), pass.size());
        auth_len += pass.size();
    }
    if (!write_all(fd, auth, auth_len)) return false;

    uint8_t auth_reply[2];
    if (!read_exact(fd, auth_reply, 2)) return false;
    return auth_reply[0] == 0x01 && auth_reply[1] == 0x00;
}

class SocksTcpLandingStream : public InboundStream {
public:
    explicit SocksTcpLandingStream(int fd) : fd_(fd) {}

    ~SocksTcpLandingStream() override {
        abort();
        if (fd_ >= 0) ::close(fd_);
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        for (;;) {
            if (aborted_.load(std::memory_order_acquire)) return 0;
            ssize_t n = ::recv(fd_, buffer, capacity, 0);
            if (aborted_.load(std::memory_order_acquire)) return 0;
            if (n < 0) {
                if (errno == EINTR) continue;
                throw OpenError(OpenError::Kind::Transport);
            }
            return static_cast<size_t>(n);
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (aborted_.load(std::memory_order_acquire) ||
            write_closed_.load(std::memory_order_acquire)) {
            throw OpenError(OpenError::Kind::Transport);
        }
        if (length == 0) return 0;
        size_t done = 0;
        while (done < length) {
            ssize_t n = ::send(fd_, data + done, length - done, send_flags());
            if (n < 0) {
                if (errno == EINTR && !aborted_.load(std::memory_order_acquire)) continue;
                throw OpenError(OpenError::Kind::Transport);
            }
            if (n == 0) throw OpenError(OpenError::Kind::Transport);
            done += static_cast<size_t>(n);
        }
        return length;
    }

    void close_write() override {
        if (write_closed_.exchange(true, std::memory_order_acq_rel)) return;
        if (fd_ >= 0) ::shutdown(fd_, SHUT_WR);
    }

    void abort() override {
        write_closed_.store(true, std::memory_order_release);
        if (aborted_.exchange(true, std::memory_order_acq_rel)) return;
        if (fd_ >= 0) ::shutdown(fd_, SHUT_RDWR);
    }

    int splice_read_fd() const override { return fd_; }

    int splice_write_fd() const override { return fd_; }

private:
    int fd_;
    std::atomic<bool> write_closed_{false};
    std::atomic<bool> aborted_{false};
};

class SocksUdpLandingStream : public InboundStream {
public:
    SocksUdpLandingStream(int control_fd, int udp_fd, sockaddr_storage relay_addr,
                          socklen_t relay_len, Destination destination)
        : control_fd_(control_fd),
          udp_fd_(udp_fd),
          relay_addr_(relay_addr),
          relay_len_(relay_len),
          header_len_(format_udp_header(destination.host, destination.port, header_)),
          last_activity_sec_(now_steady_sec()) {
        (void)stop_.open();
    }

    ~SocksUdpLandingStream() override {
        abort();
        if (udp_fd_ >= 0) ::close(udp_fd_);
        if (control_fd_ >= 0) ::close(control_fd_);
    }

    void close_write() override {
        write_closed_.store(true, std::memory_order_release);
    }

    void abort() override {
        write_closed_.store(true, std::memory_order_release);
        if (closed_.exchange(true, std::memory_order_acq_rel)) return;
        stop_.signal();
        if (udp_fd_ >= 0) ::shutdown(udp_fd_, SHUT_RDWR);
        if (control_fd_ >= 0) ::shutdown(control_fd_, SHUT_RDWR);
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        static constexpr int64_t kUdpIdleTimeoutSec = 300;
        static constexpr int kPollSliceMs = 500;
        for (;;) {
            if (closed_.load(std::memory_order_acquire)) return 0;
            if (now_steady_sec() - last_activity_sec_.load(std::memory_order_relaxed) >=
                kUdpIdleTimeoutSec) {
                return 0;  // 300s idle UDP timeout
            }

            pollfd pfds[3]{};
            nfds_t nfds = 2;
            pfds[0].fd = udp_fd_;
            pfds[0].events = POLLIN;
            pfds[1].fd = control_fd_;
            pfds[1].events = POLLIN;
            if (stop_.fd() >= 0) {
                pfds[2].fd = stop_.fd();
                pfds[2].events = POLLIN;
                nfds = 3;
            }

            int prc = ::poll(pfds, nfds, kPollSliceMs);
            if (closed_.load(std::memory_order_acquire)) return 0;
            if (prc < 0) {
                if (errno == EINTR) continue;
                return 0;
            }
            if (prc == 0) {
                continue;
            }
            if (nfds == 3 && pfds[2].revents != 0) {
                return 0;
            }
            if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
                uint8_t dummy = 0;
                ssize_t cn = ::recv(control_fd_, &dummy, 1, 0);
                if (cn <= 0 && !(cn < 0 && errno == EINTR)) {
                    return 0;  // control connection closed
                }
            }
            if (!(pfds[0].revents & (POLLIN | POLLERR | POLLHUP))) {
                continue;
            }

            sockaddr_storage from{};
            socklen_t from_len = sizeof(from);
            ssize_t n = ::recvfrom(udp_fd_, rx_buf_.data(), rx_buf_.capacity(), 0,
                                   reinterpret_cast<sockaddr*>(&from), &from_len);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
                if (closed_.load(std::memory_order_acquire)) return 0;
                throw OpenError(OpenError::Kind::Transport);
            }
            if (!socks_wire::same_endpoint(from, from_len, relay_addr_, relay_len_)) {
                continue;
            }
            if (n == 0) continue;

            auto offset = socks_wire::udp_payload_offset(rx_buf_.data(), static_cast<size_t>(n));
            if (!offset.has_value()) continue;
            last_activity_sec_.store(now_steady_sec(), std::memory_order_relaxed);
            size_t payload_len = static_cast<size_t>(n) - *offset;
            size_t copy_len = std::min(capacity, payload_len);
            if (copy_len > 0) {
                std::memcpy(buffer, rx_buf_.data() + *offset, copy_len);
            }
            return copy_len;
        }
    }

    size_t write(const uint8_t* data, size_t length) override {
        if (closed_.load(std::memory_order_acquire) ||
            write_closed_.load(std::memory_order_acquire) || header_len_ == 0) {
            throw OpenError(OpenError::Kind::Transport);
        }
        if (send_udp_datagram(udp_fd_, header_, header_len_, data, length,
                              reinterpret_cast<const sockaddr*>(&relay_addr_), relay_len_) < 0) {
            throw OpenError(OpenError::Kind::Transport);
        }
        last_activity_sec_.store(now_steady_sec(), std::memory_order_relaxed);
        return length;
    }

private:
    static int64_t now_steady_sec() noexcept {
        return std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::steady_clock::now().time_since_epoch())
            .count();
    }

    int control_fd_;
    int udp_fd_;
    sockaddr_storage relay_addr_;
    socklen_t relay_len_;
    StopPipe stop_;
    uint8_t header_[kMaxUdpHeaderLen];
    size_t header_len_{0};
    AlignedRawBuf rx_buf_{65535};
    std::atomic<bool> write_closed_{false};
    std::atomic<bool> closed_{false};
    std::atomic<int64_t> last_activity_sec_{0};
};

}  // namespace

struct SocksInbound::ClientGuard {
    SocksInbound* owner;
    int fd;
    bool tracked{true};
    bool close_on_destroy{true};

    ClientGuard(SocksInbound* o, int f) noexcept : owner(o), fd(f) {}
    ClientGuard(const ClientGuard&) = delete;
    ClientGuard& operator=(const ClientGuard&) = delete;

    void disarm_close() noexcept { close_on_destroy = false; }

    void untrack() noexcept {
        if (tracked) {
            tracked = false;
            owner->untrack_fd(fd);
        }
    }

    ~ClientGuard() {
        untrack();
        if (close_on_destroy && fd >= 0) ::close(fd);
    }
};

SocksInbound::SocksInbound(std::string tag, Outbound& outbound, Stats& stats)
    : tag_(std::move(tag)), outbound_(outbound), stats_(stats),
      require_password_(false), auth_explicit_(false) {}

SocksInbound::SocksInbound(std::string tag, Outbound& outbound, Stats& stats,
                           bool require_password)
    : tag_(std::move(tag)), outbound_(outbound), stats_(stats),
      require_password_(require_password), auth_explicit_(true) {}

SocksInbound::~SocksInbound() {
    stopping_.store(true, std::memory_order_release);
    stop_.signal();
    if (accept_thread_.joinable()) accept_thread_.join();
    if (listen_fd_ >= 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
    }

    {
        std::lock_guard<std::mutex> lock(conn_mutex_);
        for (int fd : active_fds_) {
            ::shutdown(fd, SHUT_RDWR);
        }
    }
    workers_.shutdown();
    if (reactor_) reactor_->close_owner_sync(this);
}

void SocksInbound::untrack_fd(int fd) {
    std::lock_guard<std::mutex> lock(conn_mutex_);
    active_fds_.erase(fd);
}

bool SocksInbound::listen(const std::string& address, uint16_t port) {
    if (listen_fd_ >= 0) return false;
    std::string clean_addr = strip_brackets(address);
    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;
    if (!parse_ip_sockaddr(clean_addr, port, ss, ss_len, family)) {
        return false;
    }

    int fd = ::socket(family, SOCK_STREAM, 0);
    if (fd < 0) return false;
    int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (family == AF_INET6) {
        if (::setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes)) < 0) {
            ::close(fd);
            return false;
        }
    }
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len) < 0 ||
        ::listen(fd, 64) < 0 || !prepare_listener(fd) || !stop_.open()) {
        ::close(fd);
        return false;
    }
    listen_fd_ = fd;
    try {
        socks_before_thread_start();
        reactor_ = SocksRelayReactor::acquire();
        accept_thread_ = CompactThread([this]() { serve(); });
    } catch (...) {
        ::close(listen_fd_);
        listen_fd_ = -1;
        reactor_.reset();
        stop_.reset();
        return false;
    }
    return true;
}

uint16_t SocksInbound::bound_port() const {
    if (listen_fd_ < 0) return 0;
    return local_socket_endpoint(listen_fd_).second;
}

void SocksInbound::add_user(const SocksAccount& account) {
    std::lock_guard<std::mutex> lock(users_mutex_);
    by_name_[account.user] = account;
}

bool SocksInbound::remove_user(const std::string& email) {
    std::lock_guard<std::mutex> lock(users_mutex_);
    bool removed = false;
    for (auto it = by_name_.begin(); it != by_name_.end();) {
        if (it->second.email == email) {
            it = by_name_.erase(it);
            removed = true;
        } else {
            ++it;
        }
    }
    return removed;
}

void SocksInbound::serve() {
    while (!stopping_.load(std::memory_order_acquire)) {
        int fd = accept_client(listen_fd_, stop_);
        if (fd < 0) break;
        tune_tcp_socket(fd);
        std::shared_ptr<ClientGuard> guard;
        {
            std::lock_guard lock(conn_mutex_);
            if (stopping_.load(std::memory_order_acquire)) {
                ::close(fd);
                break;
            }
            if (active_fds_.size() >= kMaxPendingClients) {
                ::close(fd);
                continue;
            }
            try {
                socks_before_thread_start();
                active_fds_.insert(fd);
                guard = std::make_shared<ClientGuard>(this, fd);
            } catch (...) {
                active_fds_.erase(fd);
                ::close(fd);
                continue;
            }
        }
        workers_.submit([this, guard = std::move(guard)]() {
            handle_connection(*guard);
        });
    }
}

bool SocksInbound::password_required() {
    if (auth_explicit_) return require_password_;
    std::lock_guard<std::mutex> lock(users_mutex_);
    return !by_name_.empty();
}

bool SocksInbound::authenticate(int fd, std::string& email) {
    uint8_t header[2];
    if (!read_exact(fd, header, 2) || header[0] != 5 || header[1] == 0) return false;
    uint8_t methods[255];
    if (!read_exact(fd, methods, header[1])) return false;

    bool offers_noauth = false, offers_password = false;
    for (uint8_t i = 0; i < header[1]; ++i) {
        offers_noauth |= methods[i] == 0;
        offers_password |= methods[i] == 2;
    }

    if (!password_required() && offers_noauth) {
        uint8_t method[] = {5, 0};
        if (!write_all(fd, method, sizeof(method))) return false;
        email = "socks";
        return true;
    }
    if (offers_password) {
        uint8_t method[] = {5, 2};
        if (!write_all(fd, method, sizeof(method))) return false;
        uint8_t version = 0;
        if (!read_exact(fd, &version, 1) || version != 1) return false;
        uint8_t user_length = 0;
        if (!read_exact(fd, &user_length, 1)) return false;
        std::string user(user_length, '\0');
        if (user_length > 0 &&
            !read_exact(fd, reinterpret_cast<uint8_t*>(user.data()), user_length)) {
            return false;
        }
        uint8_t pass_length = 0;
        if (!read_exact(fd, &pass_length, 1)) return false;
        std::string pass(pass_length, '\0');
        if (pass_length > 0 &&
            !read_exact(fd, reinterpret_cast<uint8_t*>(pass.data()), pass_length)) {
            return false;
        }

        std::lock_guard<std::mutex> lock(users_mutex_);
        auto it = by_name_.find(user);
        if (it == by_name_.end() || it->second.pass != pass) {
            uint8_t failure[] = {1, 1};
            write_all(fd, failure, sizeof(failure));
            return false;
        }
        email = it->second.email;
        uint8_t success[] = {1, 0};
        return write_all(fd, success, sizeof(success));
    }
    uint8_t refused[] = {5, 0xff};
    write_all(fd, refused, sizeof(refused));
    return false;
}

void SocksInbound::handle_connection(ClientGuard& guard) {
    if (stopping_.load(std::memory_order_acquire)) return;
    const int fd = guard.fd;
    // Enforce a 15s deadline on SOCKS5 authentication + request header so slow
    // or abandoned connections never pin a worker thread indefinitely.
    set_tcp_socket_timeouts(fd, 15'000, 15'000);
    std::string email;
    if (!authenticate(fd, email)) return;

    uint8_t request[4];
    if (!read_exact(fd, request, 4) || request[0] != 5 || request[2] != 0) return;
    auto address = read_address(fd, request[3]);
    if (!address.has_value()) return;

    // Blocking landing reads periodically recheck the bidirectional idle limit.
    set_tcp_socket_timeouts(fd, 30'000, 300'000);
    const auto& [host, port] = *address;
    const auto [local_host, local_port] = local_socket_endpoint(fd);
    (void)local_port;
    const std::string zero_host =
        (local_host.find(':') != std::string::npos) ? "::" : "0.0.0.0";

    switch (request[1]) {
        case 1:  // CONNECT
            if (port == 0) {
                write_reply(fd, 8, zero_host, 0);
                return;
            }
            handle_connect(guard, Destination{host, port, Transport::Tcp}, email, local_host);
            return;
        case 3:  // UDP ASSOCIATE
            handle_associate(guard, host, port, email, local_host);
            return;
        default:
            write_reply(fd, 7, zero_host, 0);
            return;
    }
}

void SocksInbound::handle_connect(ClientGuard& guard, const Destination& destination,
                                  const std::string& email, const std::string& local_host) {
    const int fd = guard.fd;
    auto stream = std::make_shared<SocksTcpStream>(fd, this, *reactor_);
    // `SocksTcpStream` now owns closing `fd`; untrack before `stream` expires so
    // descriptor reuse cannot erase a newer connection from `active_fds_`.
    guard.disarm_close();
    struct UntrackBeforeClose {
        ClientGuard& g;
        ~UntrackBeforeClose() { g.untrack(); }
    } untrack_guard{guard};

    stream->note_bound(local_host, 0);
    Handoff flow{tag_, email, destination, stream};

    std::vector<Rule> no_rules;
    outbound_.dispatch(std::move(flow), no_rules, OutboundChoice::Default, stats_, std::nullopt);
}

void SocksInbound::handle_associate(ClientGuard& guard, const std::string& client_host,
                                    uint16_t client_port, const std::string& email,
                                    const std::string& local_host) {
    const int fd = guard.fd;
    const std::string zero_host =
        (local_host.find(':') != std::string::npos) ? "::" : "0.0.0.0";

    sockaddr_storage expected_ip{};
    socklen_t expected_ip_len = 0;
    bool has_expected_ip = false;
    if (!is_unspecified_ip(client_host)) {
        int expected_family = 0;
        if (!parse_ip_sockaddr(client_host, client_port, expected_ip, expected_ip_len,
                               expected_family)) {
            write_reply(fd, 8, zero_host, 0);
            return;
        }
        has_expected_ip = true;
    }

    UdpAssociate association(fd, email, outbound_, stats_, tag_);
    guard.disarm_close();
    if (has_expected_ip) {
        association.pin_client_ip(expected_ip, expected_ip_len);
    }
    if (client_port != 0) {
        association.pin_client_port(client_port);
    }
    if (!association.bind_relay(local_host, false)) {
        write_reply(fd, 1, zero_host, 0);
        guard.untrack();
        return;  // UdpAssociate destructor closes fd
    }

    write_reply(fd, 0, local_host, association.relay_port());
    guard.untrack();
    association.attach_to_reactor(this, reactor_);
}

LandFn make_socks_landing(SocksLandingConfig config) {
    return [cfg = std::move(config)](const Destination& destination) -> std::shared_ptr<InboundStream> {
        if (cfg.address.empty() || cfg.port == 0 || destination.host.empty() ||
            destination.port == 0) {
            throw OpenError(OpenError::Kind::Transport);
        }

        auto candidates = resolve_endpoint_ips(cfg.address, cfg.dns);
        if (candidates.empty()) {
            throw OpenError(OpenError::Kind::Transport);
        }

        int control_fd = -1;
        int control_family = 0;
        std::string server_ip;
        for (const auto& ip : candidates) {
            int fam = 0;
            int fd = connect_tcp_timeout(ip, cfg.port, kLandingTimeoutMs, fam);
            if (fd >= 0) {
                control_fd = fd;
                control_family = fam;
                server_ip = ip;
                break;
            }
        }
        if (control_fd < 0) {
            throw OpenError(OpenError::Kind::Transport);
        }

        if (!socks_client_authenticate(control_fd, cfg.user, cfg.pass)) {
            ::close(control_fd);
            throw OpenError(OpenError::Kind::Transport);
        }

        if (destination.transport == Transport::Tcp) {
            std::vector<uint8_t> req{0x05, 0x01, 0x00};
            if (!append_address(destination.host, destination.port, req) ||
                !write_all(control_fd, req.data(), req.size())) {
                ::close(control_fd);
                throw OpenError(OpenError::Kind::Transport);
            }

            uint8_t reply_hdr[4];
            if (!read_exact(control_fd, reply_hdr, 4) || reply_hdr[0] != 0x05 ||
                reply_hdr[1] != 0x00) {
                ::close(control_fd);
                throw OpenError(OpenError::Kind::Transport);
            }
            if (!read_address(control_fd, reply_hdr[3]).has_value()) {
                ::close(control_fd);
                throw OpenError(OpenError::Kind::Transport);
            }

            // Clear receive timeout for steady-state TCP relay.
            struct timeval zero_tv{};
            ::setsockopt(control_fd, SOL_SOCKET, SO_RCVTIMEO, &zero_tv, sizeof(zero_tv));
            return std::make_shared<SocksTcpLandingStream>(control_fd);
        }

        // Transport::Udp: negotiate UDP ASSOCIATE on the TCP control channel.
        std::vector<uint8_t> req{0x05, 0x03, 0x00};
        const std::string zero_bind = (control_family == AF_INET6) ? "::" : "0.0.0.0";
        if (!append_address(zero_bind, 0, req) ||
            !write_all(control_fd, req.data(), req.size())) {
            ::close(control_fd);
            throw OpenError(OpenError::Kind::Transport);
        }

        uint8_t reply_hdr[4];
        if (!read_exact(control_fd, reply_hdr, 4) || reply_hdr[0] != 0x05 ||
            reply_hdr[1] != 0x00) {
            ::close(control_fd);
            throw OpenError(OpenError::Kind::Transport);
        }
        auto bound = read_address(control_fd, reply_hdr[3]);
        if (!bound.has_value() || bound->second == 0) {
            ::close(control_fd);
            throw OpenError(OpenError::Kind::Transport);
        }

        std::string relay_host = strip_brackets(bound->first);
        if (is_unspecified_ip(relay_host)) {
            relay_host = server_ip;
        }

        sockaddr_storage relay_addr{};
        socklen_t relay_len = 0;
        int relay_family = 0;
        if (!parse_ip_sockaddr(relay_host, bound->second, relay_addr, relay_len, relay_family)) {
            auto relay_ips = resolve_endpoint_ips(relay_host, cfg.dns);
            bool ok = false;
            for (const auto& rip : relay_ips) {
                if (parse_ip_sockaddr(rip, bound->second, relay_addr, relay_len, relay_family)) {
                    ok = true;
                    break;
                }
            }
            if (!ok) {
                ::close(control_fd);
                throw OpenError(OpenError::Kind::Transport);
            }
        }

        if (relay_family == AF_INET6 &&
            IN6_IS_ADDR_V4MAPPED(&reinterpret_cast<const sockaddr_in6*>(&relay_addr)->sin6_addr)) {
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&relay_addr);
            in_addr v4{};
            std::memcpy(&v4, &sin6->sin6_addr.s6_addr[12], 4);
            const uint16_t port_be = sin6->sin6_port;
            std::memset(&relay_addr, 0, sizeof(relay_addr));
            auto* sin = reinterpret_cast<sockaddr_in*>(&relay_addr);
            sin->sin_family = AF_INET;
            sin->sin_addr = v4;
            sin->sin_port = port_be;
            relay_len = sizeof(sockaddr_in);
            relay_family = AF_INET;
        }

        int udp_fd = ::socket(relay_family, SOCK_DGRAM, 0);
        if (udp_fd < 0) {
            ::close(control_fd);
            throw OpenError(OpenError::Kind::Transport);
        }
        set_socket_nosigpipe(udp_fd, /*tcp=*/false);
        if (relay_family == AF_INET6) {
            int yes = 1;
            ::setsockopt(udp_fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
            sockaddr_in6 local6{};
            local6.sin6_family = AF_INET6;
            local6.sin6_addr = in6addr_any;
            local6.sin6_port = 0;
            if (::bind(udp_fd, reinterpret_cast<const sockaddr*>(&local6), sizeof(local6)) < 0) {
                ::close(udp_fd);
                ::close(control_fd);
                throw OpenError(OpenError::Kind::Transport);
            }
        } else {
            sockaddr_in local4{};
            local4.sin_family = AF_INET;
            local4.sin_addr.s_addr = htonl(INADDR_ANY);
            local4.sin_port = 0;
            if (::bind(udp_fd, reinterpret_cast<const sockaddr*>(&local4), sizeof(local4)) < 0) {
                ::close(udp_fd);
                ::close(control_fd);
                throw OpenError(OpenError::Kind::Transport);
            }
        }

        return std::make_shared<SocksUdpLandingStream>(control_fd, udp_fd, relay_addr, relay_len,
                                                       destination);
    };
}

}  // namespace kerlico
