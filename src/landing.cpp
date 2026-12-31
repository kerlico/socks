#include "socks.hpp"
#include "socks_wire.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <poll.h>
#include <sys/time.h>
#include <utility>

namespace kerlico {

namespace {

using socks_wire::append_address;
using socks_wire::format_udp_header;
using socks_wire::is_unspecified_ip;
using socks_wire::parse_ip_sockaddr;
using socks_wire::kMaxUdpHeaderLen;
using socks_wire::read_address;
using socks_wire::read_exact;
using socks_wire::send_flags;
using socks_wire::send_udp_datagram;
using socks_wire::set_socket_nosigpipe;
using socks_wire::strip_brackets;
using socks_wire::write_all;

constexpr int kLandingTimeoutMs = 10'000;

void set_socket_timeouts(int fd, int timeout_ms) {
    struct timeval tv{};
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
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

// Handshake failures release descriptors here. Once connected, the stream
// can shut down a socket without recycling its descriptor during a read.
class LandingSocket {
public:
    explicit LandingSocket(int fd) noexcept : fd_(fd) {}
    LandingSocket(const LandingSocket&) = delete;
    LandingSocket& operator=(const LandingSocket&) = delete;
    LandingSocket(LandingSocket&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    ~LandingSocket() {
        if (fd_ >= 0) ::close(fd_);
    }

    int get() const noexcept { return fd_; }

private:
    int fd_;
};

std::optional<LandingSocket> connect_tcp_timeout(
    const std::string& ip, uint16_t port, int timeout_ms, int& out_family) {
    sockaddr_storage ss{};
    socklen_t ss_len = 0;
    int family = 0;
    if (!parse_ip_sockaddr(ip, port, ss, ss_len, family)) return std::nullopt;

    LandingSocket socket(::socket(family, SOCK_STREAM, 0));
    const int fd = socket.get();
    if (fd < 0) return std::nullopt;
    set_socket_nosigpipe(fd, /*tcp=*/true);

    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return std::nullopt;
    }

    int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&ss), ss_len);
    if (rc < 0) {
        if (errno != EINPROGRESS) {
            return std::nullopt;
        }
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        int prc = 0;
        do {
            prc = ::poll(&pfd, 1, timeout_ms);
        } while (prc < 0 && errno == EINTR);
        if (prc <= 0) {
            return std::nullopt;
        }
        int so_err = 0;
        socklen_t err_len = sizeof(so_err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) < 0 || so_err != 0) {
            return std::nullopt;
        }
    }

    if (::fcntl(fd, F_SETFL, flags) < 0) {
        return std::nullopt;
    }
    set_socket_timeouts(fd, timeout_ms);
    out_family = family;
    return socket;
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
    explicit SocksTcpLandingStream(LandingSocket fd) : fd_(std::move(fd)) {}

    ~SocksTcpLandingStream() override { abort(); }

    size_t read(uint8_t* buffer, size_t capacity) override {
        for (;;) {
            if (aborted_.load(std::memory_order_acquire)) return 0;
            ssize_t n = ::recv(fd_.get(), buffer, capacity, 0);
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
            ssize_t n = ::send(fd_.get(), data + done, length - done, send_flags());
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
        ::shutdown(fd_.get(), SHUT_WR);
    }

    void abort() override {
        write_closed_.store(true, std::memory_order_release);
        if (aborted_.exchange(true, std::memory_order_acq_rel)) return;
        ::shutdown(fd_.get(), SHUT_RDWR);
    }

    int splice_read_fd() const override { return fd_.get(); }

    int splice_write_fd() const override { return fd_.get(); }

private:
    LandingSocket fd_;
    std::atomic<bool> write_closed_{false};
    std::atomic<bool> aborted_{false};
};

// TCP keeps the UDP association alive. abort() wakes the reader without
// releasing either descriptor while poll() may still hold its number.
class SocksUdpLandingStream : public InboundStream {
public:
    SocksUdpLandingStream(LandingSocket control_fd, LandingSocket udp_fd,
                          sockaddr_storage relay_addr, socklen_t relay_len,
                          const Destination& destination)
        : control_fd_(std::move(control_fd)),
          udp_fd_(std::move(udp_fd)),
          relay_addr_(relay_addr),
          relay_len_(relay_len),
          header_len_(format_udp_header(destination.host, destination.port, header_)),
          last_activity_sec_(now_steady_sec()) {
        (void)stop_.open();
    }

    ~SocksUdpLandingStream() override { abort(); }

    void close_write() override {
        write_closed_.store(true, std::memory_order_release);
    }

    void abort() override {
        write_closed_.store(true, std::memory_order_release);
        if (closed_.exchange(true, std::memory_order_acq_rel)) return;
        stop_.signal();
        ::shutdown(udp_fd_.get(), SHUT_RDWR);
        ::shutdown(control_fd_.get(), SHUT_RDWR);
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
            pfds[0].fd = udp_fd_.get();
            pfds[0].events = POLLIN;
            pfds[1].fd = control_fd_.get();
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
                ssize_t cn = ::recv(control_fd_.get(), &dummy, 1, 0);
                if (cn <= 0 && !(cn < 0 && errno == EINTR)) {
                    return 0;  // control connection closed
                }
            }
            if (!(pfds[0].revents & (POLLIN | POLLERR | POLLHUP))) {
                continue;
            }

            sockaddr_storage from{};
            socklen_t from_len = sizeof(from);
            ssize_t n = ::recvfrom(udp_fd_.get(), rx_buf_.data(), rx_buf_.capacity(), 0,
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
        if (send_udp_datagram(udp_fd_.get(), header_, header_len_, data, length,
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

    LandingSocket control_fd_;
    LandingSocket udp_fd_;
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

std::pair<std::string, uint16_t> request_bound_endpoint(
    int fd, uint8_t command, const std::string& host, uint16_t port) {
    std::vector<uint8_t> request{0x05, command, 0x00};
    if (!append_address(host, port, request) || !write_all(fd, request.data(), request.size())) {
        throw OpenError(OpenError::Kind::Transport);
    }

    uint8_t header[4];
    if (!read_exact(fd, header, sizeof(header)) || header[0] != 0x05 || header[1] != 0x00) {
        throw OpenError(OpenError::Kind::Transport);
    }
    auto bound = read_address(fd, header[3]);
    if (!bound) throw OpenError(OpenError::Kind::Transport);
    return std::move(*bound);
}

struct RelayEndpoint {
    sockaddr_storage address{};
    socklen_t length = 0;
    int family = 0;
};

RelayEndpoint resolve_relay(const std::string& host, uint16_t port, const std::string& server_ip,
                            const std::shared_ptr<DnsResolver>& dns) {
    if (port == 0) throw OpenError(OpenError::Kind::Transport);
    std::string relay_host = strip_brackets(host);
    if (is_unspecified_ip(relay_host)) relay_host = server_ip;

    RelayEndpoint relay;
    auto parse = [&](const std::string& ip) {
        return parse_ip_sockaddr(ip, port, relay.address, relay.length, relay.family);
    };
    if (!parse(relay_host)) {
        for (const auto& ip : resolve_endpoint_ips(relay_host, dns)) {
            if (parse(ip)) break;
        }
        if (!relay.length) throw OpenError(OpenError::Kind::Transport);
    }

    if (relay.family == AF_INET6) {
        const auto* addr = reinterpret_cast<const sockaddr_in6*>(&relay.address);
        if (IN6_IS_ADDR_V4MAPPED(&addr->sin6_addr)) {
            sockaddr_in v4{};
            v4.sin_family = AF_INET;
            v4.sin_port = addr->sin6_port;
            std::memcpy(&v4.sin_addr, &addr->sin6_addr.s6_addr[12], sizeof(v4.sin_addr));
            relay.address = {};
            std::memcpy(&relay.address, &v4, sizeof(v4));
            relay.length = sizeof(v4);
            relay.family = AF_INET;
        }
    }
    return relay;
}

LandingSocket bind_udp_socket(int family) {
    LandingSocket socket(::socket(family, SOCK_DGRAM, 0));
    if (socket.get() < 0) throw OpenError(OpenError::Kind::Transport);
    set_socket_nosigpipe(socket.get(), /*tcp=*/false);
    if (family == AF_INET6) {
        int yes = 1;
        ::setsockopt(socket.get(), IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
    }
    sockaddr_storage local{};
    local.ss_family = family;
    const socklen_t len = family == AF_INET6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in);
    if (::bind(socket.get(), reinterpret_cast<const sockaddr*>(&local), len) < 0) {
        throw OpenError(OpenError::Kind::Transport);
    }
    return socket;
}

}  // namespace

LandFn make_socks_landing(SocksLandingConfig config) {
    return [cfg = std::move(config)](const Destination& destination) -> std::shared_ptr<InboundStream> {
        if (cfg.address.empty() || cfg.port == 0 || destination.host.empty() ||
            destination.port == 0) {
            throw OpenError(OpenError::Kind::Transport);
        }

        for (const auto& ip : resolve_endpoint_ips(cfg.address, cfg.dns)) {
            int family = 0;
            auto control = connect_tcp_timeout(ip, cfg.port, kLandingTimeoutMs, family);
            if (!control) continue;

            // Only connection attempts may fall back to the next address.
            const int fd = control->get();
            if (!socks_client_authenticate(fd, cfg.user, cfg.pass)) {
                throw OpenError(OpenError::Kind::Transport);
            }
            if (destination.transport == Transport::Tcp) {
                request_bound_endpoint(fd, 0x01, destination.host, destination.port);
                // The outbound relay owns idle detection after the handshake.
                struct timeval zero_tv{};
                ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &zero_tv, sizeof(zero_tv));
                return std::make_shared<SocksTcpLandingStream>(std::move(*control));
            }

            const auto* wildcard = family == AF_INET6 ? "::" : "0.0.0.0";
            auto [host, port] = request_bound_endpoint(fd, 0x03, wildcard, 0);
            const auto relay = resolve_relay(host, port, ip, cfg.dns);
            return std::make_shared<SocksUdpLandingStream>(std::move(*control),
                                                           bind_udp_socket(relay.family),
                                                           relay.address, relay.length, destination);
        }
        throw OpenError(OpenError::Kind::Transport);
    };
}

}  // namespace kerlico
