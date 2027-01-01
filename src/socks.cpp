#include "socks.hpp"
#include "socks_reactor.hpp"
#include "socks_wire.hpp"
#include "kerlico/core/socket_tune.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <openssl/crypto.h>
#include <poll.h>

namespace kerlico {

namespace {

using socks_wire::encode_address_to;
using socks_wire::is_unspecified_ip;
using socks_wire::parse_ip_sockaddr;
using socks_wire::kMaxEncodedAddressLen;
using socks_wire::read_address;
using socks_wire::read_exact;
using socks_wire::send_flags;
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

bool write_reply(int fd, uint8_t status, const std::string& host, uint16_t port) {
    uint8_t reply[3 + kMaxEncodedAddressLen];
    reply[0] = 5;
    reply[1] = status;
    reply[2] = 0;
    size_t addr_len = encode_address_to(host, port, reply + 3);
    if (addr_len == 0) {
        uint8_t fallback[] = {5, status, 0, 1, 0, 0, 0, 0, 0, 0};
        return write_all(fd, fallback, sizeof(fallback));
    }
    return write_all(fd, reply, 3 + addr_len);
}

// Outbound may acknowledge CONNECT before sniffing. Only the first
// report_connect call may write a reply, even if the subsequent dial fails.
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
            if (owner_->is_stopping()) throw OpenError(OpenError::Kind::Transport);
            if (aborted_.load(std::memory_order_acquire)) return 0;
            ssize_t n = ::recv(fd_, buffer, capacity, 0);
            if (owner_->is_stopping()) throw OpenError(OpenError::Kind::Transport);
            if (aborted_.load(std::memory_order_acquire)) return 0;
            if (n < 0) {
                if (errno == EINTR) continue;
                auto now = SocksRelayReactor::now_sec();
                if ((errno == EAGAIN || errno == EWOULDBLOCK) &&
                    now - last_active_.load(std::memory_order_relaxed) < 300) {
                    continue;
                }
                throw OpenError(OpenError::Kind::Transport);
            }
            if (n == 0) return 0;
            last_active_.store(SocksRelayReactor::now_sec(), std::memory_order_relaxed);
            return static_cast<size_t>(n);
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
        if (aborted_.load(std::memory_order_acquire) || owner_->is_stopping()) return false;
        SocksRelayReactor::Shard* shard;
        try {
            shard = &reactor_.shard(owner_);
        } catch (...) {
            return false;
        }
        int flags = ::fcntl(fd_, F_GETFL);
        if (flags < 0 || ::fcntl(fd_, F_SETFL, flags | O_NONBLOCK) != 0) return false;
        int target_flags = ::fcntl(target, F_GETFL);
        if (target_flags < 0 || ::fcntl(target, F_SETFL, target_flags | O_NONBLOCK) != 0) {
            ::fcntl(fd_, F_SETFL, flags);
            return false;
        }
        std::shared_ptr<SocksTcpPair> pair;
        try {
            pair = std::make_shared<SocksTcpPair>(fd_, target, shared_from_this(),
                                                  counters, timeout, first, length);
            shard->add_tcp(owner_, pair);
        } catch (...) {
            if (pair) (void)pair->release_target();
            ::fcntl(target, F_SETFL, target_flags);
            ::fcntl(fd_, F_SETFL, flags);
            return false;
        }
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

}  // namespace

struct SocksInbound::ClientGuard {
    SocksInbound* owner;
    int fd;
    bool tracked{true};
    bool close_on_destroy{true};

    ClientGuard(SocksInbound* o, int f) noexcept : owner(o), fd(f) {}
    ClientGuard(const ClientGuard&) = delete;
    ClientGuard& operator=(const ClientGuard&) = delete;

    // Construct after the new socket owner. Unregister before that owner's
    // destructor can close the descriptor, including on an early return.
    struct HandoffGuard {
        explicit HandoffGuard(ClientGuard& guard) noexcept : client(guard) {
            client.close_on_destroy = false;
        }
        ~HandoffGuard() { client.untrack(); }
        HandoffGuard(const HandoffGuard&) = delete;
        HandoffGuard& operator=(const HandoffGuard&) = delete;
        ClientGuard& client;
    };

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
    // Workers can still transfer sockets to the reactor until they exit.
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
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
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
    if (account.user.empty() || account.user.size() > 255 ||
        account.pass.empty() || account.pass.size() > 255) {
        return;
    }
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
    for (size_t i = 0; i < header[1]; ++i) {
        offers_noauth |= methods[i] == 0;
        offers_password |= methods[i] == 2;
    }

    const bool need_password = password_required();
    if (!need_password && offers_noauth) {
        uint8_t method[] = {5, 0};
        if (!write_all(fd, method, sizeof(method))) return false;
        email = "socks";
        return true;
    }
    if (need_password && offers_password) {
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
        uint8_t pass_padded[255]{};
        if (pass_length > 0 && !read_exact(fd, pass_padded, pass_length)) {
            OPENSSL_cleanse(pass_padded, sizeof(pass_padded));
            return false;
        }

        uint8_t expected_padded[255]{};
        size_t expected_len = 0;
        bool user_found = false;
        std::string matched_email;
        if (user_length > 0) {
            std::lock_guard<std::mutex> lock(users_mutex_);
            auto it = by_name_.find(user);
            if (it != by_name_.end() && !it->second.pass.empty() &&
                it->second.pass.size() <= sizeof(expected_padded)) {
                user_found = true;
                expected_len = it->second.pass.size();
                std::memcpy(expected_padded, it->second.pass.data(), expected_len);
                matched_email = it->second.email;
            }
        }
        const int diff = CRYPTO_memcmp(expected_padded, pass_padded, sizeof(expected_padded));
        const size_t len_diff = expected_len ^ static_cast<size_t>(pass_length);
        const bool valid_lengths = (user_length != 0) & (pass_length != 0);
        const bool ok = valid_lengths & user_found & (len_diff == 0) & (diff == 0);
        OPENSSL_cleanse(expected_padded, sizeof(expected_padded));
        OPENSSL_cleanse(pass_padded, sizeof(pass_padded));
        if (!ok) {
            uint8_t failure[] = {1, 1};
            write_all(fd, failure, sizeof(failure));
            return false;
        }
        email = std::move(matched_email);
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
    // The handshake timeout applies per socket operation. Relay timeouts begin after parsing.
    set_tcp_socket_timeouts(fd, 15'000, 15'000);
    std::string email;
    if (!authenticate(fd, email)) return;

    uint8_t request[4];
    if (!read_exact(fd, request, 4) || request[0] != 5 || request[2] != 0) return;
    const auto [local_host, local_port] = local_socket_endpoint(fd);
    const std::string zero_host =
        (local_host.find(':') != std::string::npos) ? "::" : "0.0.0.0";
    if (request[3] != 0x01 && request[3] != 0x03 && request[3] != 0x04) {
        write_reply(fd, 8, zero_host, 0);
        return;
    }
    auto address = read_address(fd, request[3]);
    if (!address.has_value()) return;

    // Blocking landing reads periodically recheck the bidirectional idle limit.
    set_tcp_socket_timeouts(fd, 30'000, 300'000);
    const auto& [host, port] = *address;

    switch (request[1]) {
        case 1:  // CONNECT
            if (port == 0) {
                write_reply(fd, 8, zero_host, 0);
                return;
            }
            handle_connect(guard, Destination{host, port, Transport::Tcp}, email,
                           local_host, local_port);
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
                                  const std::string& email, const std::string& local_host,
                                  uint16_t local_port) {
    const int fd = guard.fd;
    auto stream = std::make_shared<SocksTcpStream>(fd, this, *reactor_);
    ClientGuard::HandoffGuard handoff(guard);

    stream->note_bound(local_host, local_port);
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
    ClientGuard::HandoffGuard handoff(guard);
    if (has_expected_ip) {
        association.pin_client_ip(expected_ip, expected_ip_len);
    }
    if (client_port != 0) {
        association.pin_client_port(client_port);
    }
    if (!association.bind_relay(local_host, false)) {
        write_reply(fd, 1, zero_host, 0);
        return;
    }

    if (!write_reply(fd, 0, local_host, association.relay_port())) {
        return;
    }
    // The reactor may close the control socket before registration returns.
    guard.untrack();
    association.attach_to_reactor(this, reactor_);
}

}  // namespace kerlico
