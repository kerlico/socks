#pragma once

/// Internal RFC 1928 wire helpers shared by SOCKS5 inbound, UDP ASSOCIATE,
/// and the SOCKS5 landing dialer.

#include <arpa/inet.h>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <optional>
#include <string>
#include <sys/socket.h>
#include <utility>
#include <vector>

namespace kerlico::socks_wire {

inline int send_flags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

inline void set_socket_nosigpipe(int fd, bool tcp) {
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    if (tcp) {
        int nodelay = 1;
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    }
}

inline std::string strip_brackets(const std::string& host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

inline bool read_exact(int fd, uint8_t* buffer, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::recv(fd, buffer + done, length - done, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

inline bool write_all(int fd, const uint8_t* data, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::send(fd, data + done, length - done, send_flags());
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

// Appends [ATYP, ADDR..., PORT_BE(2)] preserving domain names as ATYP=0x03.
inline bool append_address(const std::string& raw_host, uint16_t port, std::vector<uint8_t>& out) {
    std::string host = strip_brackets(raw_host);
    in_addr v4{};
    if (::inet_pton(AF_INET, host.c_str(), &v4) == 1) {
        out.push_back(0x01);
        const auto* bytes = reinterpret_cast<const uint8_t*>(&v4);
        out.insert(out.end(), bytes, bytes + 4);
    } else {
        in6_addr v6{};
        if (::inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
            out.push_back(0x04);
            const auto* bytes = reinterpret_cast<const uint8_t*>(&v6);
            out.insert(out.end(), bytes, bytes + 16);
        } else {
            if (host.empty() || host.size() > 255) return false;
            out.push_back(0x03);
            out.push_back(static_cast<uint8_t>(host.size()));
            out.insert(out.end(), host.begin(), host.end());
        }
    }
    out.push_back(static_cast<uint8_t>(port >> 8));
    out.push_back(static_cast<uint8_t>(port & 0xFF));
    return true;
}

inline std::optional<std::pair<std::string, uint16_t>> read_address(int fd, uint8_t atyp) {
    std::string host;
    if (atyp == 0x01) {
        uint8_t ip[4];
        if (!read_exact(fd, ip, 4)) return std::nullopt;
        char text[INET_ADDRSTRLEN];
        if (::inet_ntop(AF_INET, ip, text, sizeof(text)) == nullptr) return std::nullopt;
        host = text;
    } else if (atyp == 0x04) {
        uint8_t ip[16];
        if (!read_exact(fd, ip, 16)) return std::nullopt;
        char text[INET6_ADDRSTRLEN];
        if (::inet_ntop(AF_INET6, ip, text, sizeof(text)) == nullptr) return std::nullopt;
        host = text;
    } else if (atyp == 0x03) {
        uint8_t length = 0;
        if (!read_exact(fd, &length, 1) || length == 0) return std::nullopt;
        host.resize(length);
        if (!read_exact(fd, reinterpret_cast<uint8_t*>(host.data()), length)) return std::nullopt;
    } else {
        return std::nullopt;
    }
    uint8_t port_bytes[2];
    if (!read_exact(fd, port_bytes, 2)) return std::nullopt;
    uint16_t port = static_cast<uint16_t>((uint16_t(port_bytes[0]) << 8) | port_bytes[1]);
    return std::make_pair(std::move(host), port);
}

struct UdpHeader {
    std::string host;
    uint16_t port{};
    size_t payload_offset{};
};

inline std::optional<UdpHeader> parse_udp_header(const uint8_t* data, size_t length) {
    if (length < 4 || data[0] != 0 || data[1] != 0) return std::nullopt;
    if (data[2] != 0) return std::nullopt;  // fragmentation is refused
    size_t at = 3;
    std::string host;
    switch (data[at]) {
        case 0x01: {
            if (length < at + 1 + 4 + 2) return std::nullopt;
            char text[INET_ADDRSTRLEN];
            if (::inet_ntop(AF_INET, data + at + 1, text, sizeof(text)) == nullptr) {
                return std::nullopt;
            }
            host = text;
            at += 1 + 4;
            break;
        }
        case 0x03: {
            if (length < at + 2) return std::nullopt;
            uint8_t name_length = data[at + 1];
            if (name_length == 0 || length < at + 2 + name_length + 2) return std::nullopt;
            host.assign(reinterpret_cast<const char*>(data) + at + 2, name_length);
            at += 2 + name_length;
            break;
        }
        case 0x04: {
            if (length < at + 1 + 16 + 2) return std::nullopt;
            char text[INET6_ADDRSTRLEN];
            if (::inet_ntop(AF_INET6, data + at + 1, text, sizeof(text)) == nullptr) {
                return std::nullopt;
            }
            host = text;
            at += 1 + 16;
            break;
        }
        default:
            return std::nullopt;
    }
    uint16_t port = static_cast<uint16_t>((uint16_t(data[at]) << 8) | data[at + 1]);
    at += 2;
    return UdpHeader{std::move(host), port, at};
}

inline std::optional<std::vector<uint8_t>> wrap_udp_header(const std::string& host, uint16_t port,
                                                           const uint8_t* payload, size_t length) {
    std::vector<uint8_t> out;
    out.reserve(length + 24);
    out.push_back(0);
    out.push_back(0);
    out.push_back(0);
    if (!append_address(host, port, out)) return std::nullopt;
    if (length > 0 && payload != nullptr) {
        out.insert(out.end(), payload, payload + length);
    }
    return out;
}

}  // namespace kerlico::socks_wire
