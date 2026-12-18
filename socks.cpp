#include "socks.hpp"

#include <arpa/inet.h>

namespace kerlico {

namespace {

bool read_exact(int fd, uint8_t* buffer, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::recv(fd, buffer + done, length - done, 0);
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool write_all(int fd, const uint8_t* data, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::send(fd, data + done, length - done, 0);
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

// Reads a SOCKS5 address body: host + port. `atyp` was already consumed by
// the caller's request header (VER CMD RSV ATYP).
std::optional<std::pair<std::string, uint16_t>> read_address(int fd, uint8_t atyp) {
    std::string host;
    if (atyp == 1) {
        uint8_t ip[4];
        if (!read_exact(fd, ip, 4)) return std::nullopt;
        char text[INET_ADDRSTRLEN];
        ::inet_ntop(AF_INET, ip, text, sizeof(text));
        host = text;
    } else if (atyp == 4) {
        uint8_t ip[16];
        if (!read_exact(fd, ip, 16)) return std::nullopt;
        char text[INET6_ADDRSTRLEN];
        ::inet_ntop(AF_INET6, ip, text, sizeof(text));
        host = text;
    } else if (atyp == 3) {
        uint8_t length = 0;
        if (!read_exact(fd, &length, 1)) return std::nullopt;
        host.resize(length);
        if (!read_exact(fd, reinterpret_cast<uint8_t*>(host.data()), length)) return std::nullopt;
    } else {
        return std::nullopt;
    }
    uint8_t port_bytes[2];
    if (!read_exact(fd, port_bytes, 2)) return std::nullopt;
    uint16_t port = (uint16_t(port_bytes[0]) << 8) | port_bytes[1];
    return std::make_pair(std::move(host), port);
}

void write_reply(int fd, uint8_t status, const std::string& host, uint16_t port) {
    std::vector<uint8_t> reply{5, status, 0};
    if (host.find(':') != std::string::npos) {
        reply.push_back(4);
        in6_addr addr{};
        ::inet_pton(AF_INET6, host.c_str(), &addr);
        reply.insert(reply.end(), reinterpret_cast<uint8_t*>(&addr),
                     reinterpret_cast<uint8_t*>(&addr) + 16);
    } else {
        reply.push_back(1);
        in_addr addr{};
        ::inet_pton(AF_INET, host.c_str(), &addr);
        reply.insert(reply.end(), reinterpret_cast<uint8_t*>(&addr),
                     reinterpret_cast<uint8_t*>(&addr) + 4);
    }
    reply.push_back(uint8_t(port >> 8));
    reply.push_back(uint8_t(port));
    write_all(fd, reply.data(), reply.size());
}

/// The client's TCP control flow handed to the outbound module. The SOCKS
/// reply is sent by report_connect once the dial result is known.
class SocksTcpStream : public InboundStream {
public:
    SocksTcpStream(int fd) : fd_(fd), peer_port_(0) {}

    ~SocksTcpStream() override {
        if (fd_ >= 0) ::close(fd_);
    }

    void report_connect(bool ok) override {
        if (replied_.exchange(true)) return;
        if (ok) {
            std::vector<uint8_t> reply{5, 0, 0, 1};
            in_addr addr{};
            ::inet_pton(AF_INET, local_host_.c_str(), &addr);
            reply.insert(reply.end(), reinterpret_cast<uint8_t*>(&addr),
                         reinterpret_cast<uint8_t*>(&addr) + 4);
            reply.push_back(uint8_t(peer_port_ >> 8));
            reply.push_back(uint8_t(peer_port_));
            write_all(fd_, reply.data(), reply.size());
        } else {
            uint8_t failure[] = {5, 3, 0, 1, 0, 0, 0, 0, 0, 0};
            write_all(fd_, failure, sizeof(failure));
        }
    }

    size_t read(uint8_t* buffer, size_t capacity) override {
        ssize_t n = ::recv(fd_, buffer, capacity, 0);
        return n <= 0 ? 0 : static_cast<size_t>(n);
    }

    size_t write(const uint8_t* data, size_t length) override {
        size_t done = 0;
        while (done < length) {
            ssize_t n = ::send(fd_, data + done, length - done, 0);
            if (n <= 0) return done;
            done += static_cast<size_t>(n);
        }
        return length;
    }

    // The SOCKS reply reports the socket's own address.
    void note_bound(const std::string& host, uint16_t port) {
        local_host_ = host;
        peer_port_ = port;
    }

private:
    int fd_;
    std::string local_host_{"0.0.0.0"};
    uint16_t peer_port_;
    std::atomic<bool> replied_{false};
};

}  // namespace

SocksInbound::SocksInbound(std::string tag, Outbound& outbound, Stats& stats,
                           bool require_password)
    : tag_(std::move(tag)), outbound_(outbound), stats_(stats),
      require_password_(require_password) {}

SocksInbound::~SocksInbound() {
    stopping_.store(true);
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
    }
    if (accept_thread_.joinable()) accept_thread_.join();
}

bool SocksInbound::listen(const std::string& address, uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    int yes = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    sockaddr_in bind_addr{};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_port = htons(port);
    if (::inet_pton(AF_INET, address.c_str(), &bind_addr.sin_addr) != 1 ||
        ::bind(fd, reinterpret_cast<sockaddr*>(&bind_addr), sizeof(bind_addr)) < 0 ||
        ::listen(fd, 64) < 0) {
        ::close(fd);
        return false;
    }
    listen_fd_ = fd;
    accept_thread_ = std::thread([this]() { serve(); });
    return true;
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
    while (!stopping_.load()) {
        int fd = ::accept(listen_fd_, nullptr, nullptr);
        if (fd < 0) {
            if (stopping_.load()) break;
            continue;
        }
        std::thread([this, fd]() { handle_connection(fd); }).detach();
    }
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

    if (!require_password_ && offers_noauth) {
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
        if (!read_exact(fd, reinterpret_cast<uint8_t*>(user.data()), user_length)) return false;
        uint8_t pass_length = 0;
        if (!read_exact(fd, &pass_length, 1)) return false;
        std::string pass(pass_length, '\0');
        if (!read_exact(fd, reinterpret_cast<uint8_t*>(pass.data()), pass_length)) return false;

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

void SocksInbound::handle_connection(int fd) {
    std::string email;
    if (!authenticate(fd, email)) {
        ::close(fd);
        return;
    }

    uint8_t request[4];
    if (!read_exact(fd, request, 4) || request[0] != 5 || request[2] != 0) {
        ::close(fd);
        return;
    }
    auto address = read_address(fd, request[3]);
    if (!address.has_value()) {
        ::close(fd);
        return;
    }
    const auto& [host, port] = *address;

    switch (request[1]) {
        case 1:  // CONNECT
            if (port == 0) {
                write_reply(fd, 8, "0.0.0.0", 0);
                ::close(fd);
                return;
            }
            handle_connect(fd, Destination{host, port, Transport::Tcp}, email);
            return;
        case 3:  // UDP ASSOCIATE
            handle_associate(fd, Destination{host, port, Transport::Udp}, email);
            return;
        default:
            write_reply(fd, 7, "0.0.0.0", 0);
            ::close(fd);
            return;
    }
}

void SocksInbound::handle_connect(int fd, const Destination& destination,
                                  const std::string& email) {
    auto stream = std::make_shared<SocksTcpStream>(fd);
    stream->note_bound("127.0.0.1", 0);
    Handoff flow{tag_, email, destination, stream};

    std::vector<Rule> no_rules;
    outbound_.dispatch(std::move(flow), no_rules, OutboundChoice::Default, stats_, std::nullopt);
}

void SocksInbound::handle_associate(int fd, const Destination& source,
                                    const std::string& email) {
    // RFC 1928 UDP ASSOCIATE: reply with the relay endpoint, then keep the
    // control connection open while the association lives.
    sockaddr_in peer{};
    socklen_t peer_length = sizeof(peer);
    ::getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &peer_length);
    (void)source;

    UdpAssociate association(fd, email, outbound_, stats_, tag_);
    if (!association.start(peer.sin_addr.s_addr)) {
        write_reply(fd, 1, "0.0.0.0", 0);
        ::close(fd);
        return;
    }

    // The reply carries the relay address; the client sends UDP there.
    write_reply(fd, 0, "127.0.0.1", association.relay_port());

    // Hold the control connection until the client closes it, then the
    // association destructor stops the relay.
    uint8_t byte;
    while (::recv(fd, &byte, 1, 0) > 0) {
    }
}

}  // namespace kerlico
