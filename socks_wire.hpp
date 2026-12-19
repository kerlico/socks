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
#include <string_view>
#include <sys/socket.h>
#include <sys/uio.h>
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

inline constexpr size_t kMaxEncodedAddressLen = 1 + 1 + 255 + 2;  // 259 bytes
inline constexpr size_t kMaxUdpHeaderLen = 3 + kMaxEncodedAddressLen;  // 262 bytes

inline std::string_view strip_brackets_sv(std::string_view host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

inline std::string strip_brackets(const std::string& host) {
    auto stripped = strip_brackets_sv(host);
    return std::string(stripped);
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

// Encodes [ATYP, ADDR..., PORT_BE(2)] into `out` (up to kMaxEncodedAddressLen bytes),
// preserving domain names as ATYP=0x03. Returns bytes written, or 0 on invalid host.
inline size_t encode_address_to(std::string_view raw_host, uint16_t port, uint8_t* out) {
    std::string_view host = strip_brackets_sv(raw_host);
    if (host.empty() || host.size() > 255) return 0;
    if (std::memchr(host.data(), '\0', host.size()) != nullptr) return 0;

    char cstr[256];
    std::memcpy(cstr, host.data(), host.size());
    cstr[host.size()] = '\0';

    size_t pos = 0;
    in_addr v4{};
    if (host.size() < INET_ADDRSTRLEN && ::inet_pton(AF_INET, cstr, &v4) == 1) {
        out[pos++] = 0x01;
        std::memcpy(out + pos, &v4, 4);
        pos += 4;
    } else {
        in6_addr v6{};
        if (host.size() < INET6_ADDRSTRLEN && ::inet_pton(AF_INET6, cstr, &v6) == 1) {
            out[pos++] = 0x04;
            std::memcpy(out + pos, &v6, 16);
            pos += 16;
        } else {
            out[pos++] = 0x03;
            out[pos++] = static_cast<uint8_t>(host.size());
            std::memcpy(out + pos, host.data(), host.size());
            pos += host.size();
        }
    }
    out[pos++] = static_cast<uint8_t>(port >> 8);
    out[pos++] = static_cast<uint8_t>(port & 0xFF);
    return pos;
}

// Appends [ATYP, ADDR..., PORT_BE(2)] preserving domain names as ATYP=0x03.
inline bool append_address(const std::string& raw_host, uint16_t port, std::vector<uint8_t>& out) {
    uint8_t buf[kMaxEncodedAddressLen];
    size_t n = encode_address_to(raw_host, port, buf);
    if (n == 0) return false;
    out.insert(out.end(), buf, buf + n);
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
        if (std::memchr(host.data(), '\0', length) != nullptr) return std::nullopt;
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
            if (std::memchr(data + at + 2, '\0', name_length) != nullptr) return std::nullopt;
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

// Formats [RSV(2)=0, FRAG=0, ATYP, ADDR..., PORT_BE(2)] onto a stack buffer (<= 262 bytes).
// Returns header length, or 0 on invalid host.
inline size_t format_udp_header(std::string_view raw_host, uint16_t port,
                                uint8_t out[kMaxUdpHeaderLen]) {
    out[0] = 0;
    out[1] = 0;
    out[2] = 0;
    size_t addr_len = encode_address_to(raw_host, port, out + 3);
    return addr_len == 0 ? 0 : (3 + addr_len);
}

// Sends [header, payload] in a single scatter-gather ::sendmsg syscall without copying payload.
inline ssize_t send_udp_datagram(int fd, const uint8_t* header, size_t header_len,
                                 const uint8_t* payload, size_t payload_len,
                                 const sockaddr* dst, socklen_t dst_len) {
    iovec iov[2]{};
    iov[0].iov_base = const_cast<uint8_t*>(header);
    iov[0].iov_len = header_len;
    size_t iov_cnt = 1;
    if (payload_len > 0 && payload != nullptr) {
        iov[1].iov_base = const_cast<uint8_t*>(payload);
        iov[1].iov_len = payload_len;
        iov_cnt = 2;
    }

    msghdr msg{};
    if (dst != nullptr && dst_len > 0) {
        msg.msg_name = const_cast<sockaddr*>(dst);
        msg.msg_namelen = dst_len;
    }
    msg.msg_iov = iov;
    msg.msg_iovlen = static_cast<decltype(msg.msg_iovlen)>(iov_cnt);

    for (;;) {
        ssize_t n = ::sendmsg(fd, &msg, send_flags());
        if (n < 0 && errno == EINTR) continue;
        return n;
    }
}

inline std::optional<std::vector<uint8_t>> wrap_udp_header(const std::string& host, uint16_t port,
                                                           const uint8_t* payload, size_t length) {
    uint8_t hdr[kMaxUdpHeaderLen];
    size_t hdr_len = format_udp_header(host, port, hdr);
    if (hdr_len == 0) return std::nullopt;
    std::vector<uint8_t> out;
    out.reserve(hdr_len + length);
    out.insert(out.end(), hdr, hdr + hdr_len);
    if (length > 0 && payload != nullptr) {
        out.insert(out.end(), payload, payload + length);
    }
    return out;
}

}  // namespace kerlico::socks_wire
