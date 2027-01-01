#pragma once

#include "kerlico/core/socket_tune.hpp"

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
    if (tcp) {
        kerlico::tune_tcp_socket(fd);
        return;
    }
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
}

inline constexpr size_t kMaxEncodedAddressLen = 1 + 1 + 255 + 2;  // 259 bytes
inline constexpr size_t kMaxUdpHeaderLen = 3 + kMaxEncodedAddressLen;  // 262 bytes

struct NormalizedEndpoint {
    bool is_v4{false};
    uint32_t v4{0};    // network byte order
    in6_addr v6{};
    uint16_t port{0};  // network byte order
};

inline bool extract_endpoint(const sockaddr_storage& ss, socklen_t len,
                             NormalizedEndpoint& out) noexcept {
    if (ss.ss_family == AF_INET) {
        if (len < static_cast<socklen_t>(sizeof(sockaddr_in))) return false;
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&ss);
        out.is_v4 = true;
        out.v4 = sin->sin_addr.s_addr;
        out.port = sin->sin_port;
        return true;
    }
    if (ss.ss_family == AF_INET6) {
        if (len < static_cast<socklen_t>(sizeof(sockaddr_in6))) return false;
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        out.port = sin6->sin6_port;
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            out.is_v4 = true;
            std::memcpy(&out.v4, &sin6->sin6_addr.s6_addr[12], 4);
        } else {
            out.is_v4 = false;
            out.v6 = sin6->sin6_addr;
        }
        return true;
    }
    return false;
}

inline bool same_ip(const sockaddr_storage& a, socklen_t a_len,
                    const sockaddr_storage& b, socklen_t b_len) noexcept {
    NormalizedEndpoint ea{}, eb{};
    if (!extract_endpoint(a, a_len, ea) || !extract_endpoint(b, b_len, eb)) return false;
    if (ea.is_v4 != eb.is_v4) return false;
    return ea.is_v4 ? (ea.v4 == eb.v4)
                    : (std::memcmp(&ea.v6, &eb.v6, sizeof(in6_addr)) == 0);
}

inline bool same_endpoint(const sockaddr_storage& a, socklen_t a_len,
                          const sockaddr_storage& b, socklen_t b_len) noexcept {
    NormalizedEndpoint ea{}, eb{};
    if (!extract_endpoint(a, a_len, ea) || !extract_endpoint(b, b_len, eb)) return false;
    if (ea.port != eb.port || ea.is_v4 != eb.is_v4) return false;
    return ea.is_v4 ? (ea.v4 == eb.v4)
                    : (std::memcmp(&ea.v6, &eb.v6, sizeof(in6_addr)) == 0);
}

inline uint16_t endpoint_port(const sockaddr_storage& ss, socklen_t len) noexcept {
    NormalizedEndpoint ep{};
    return extract_endpoint(ss, len, ep) ? ep.port : 0;
}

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

inline bool parse_ip_sockaddr(const std::string& raw_ip, uint16_t port, sockaddr_storage& ss,
                              socklen_t& ss_len, int& family) {
    std::string ip = strip_brackets(raw_ip);
    if (ip.empty() || ip.find('\0') != std::string::npos) return false;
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

inline bool is_unspecified_ip(const std::string& raw_host) {
    std::string host = strip_brackets(raw_host);
    if (host.empty()) return true;
    if (host.find('\0') != std::string::npos) return false;
    in_addr v4{};
    if (::inet_pton(AF_INET, host.c_str(), &v4) == 1) {
        return v4.s_addr == htonl(INADDR_ANY);
    }
    in6_addr v6{};
    if (::inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
        if (IN6_IS_ADDR_V4MAPPED(&v6)) {
            uint32_t mapped_v4 = 0;
            std::memcpy(&mapped_v4, &v6.s6_addr[12], 4);
            return mapped_v4 == htonl(INADDR_ANY);
        }
        return IN6_IS_ADDR_UNSPECIFIED(&v6);
    }
    return false;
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

// Validate the complete wire address without allocating or formatting an IP.
inline std::optional<size_t> udp_payload_offset(const uint8_t* data, size_t length) {
    if (length < 4 || data[0] || data[1] || data[2]) return std::nullopt;
    size_t end;
    switch (data[3]) {
        case 0x01: end = 10; break;
        case 0x04: end = 22; break;
        case 0x03:
            if (length < 5 || !data[4]) return std::nullopt;
            end = 7 + data[4];
            if (length < end || std::memchr(data + 5, 0, data[4])) return std::nullopt;
            break;
        default: return std::nullopt;
    }
    if (length < end) return std::nullopt;
    return end;
}

inline std::optional<UdpHeader> parse_udp_header(const uint8_t* data, size_t length) {
    auto end = udp_payload_offset(data, length);
    if (!end) return std::nullopt;
    std::string host;
    if (data[3] == 0x03) {
        host.assign(reinterpret_cast<const char*>(data + 5), data[4]);
    } else {
        char text[INET6_ADDRSTRLEN];
        int family = data[3] == 0x01 ? AF_INET : AF_INET6;
        if (!::inet_ntop(family, data + 4, text, sizeof(text))) return std::nullopt;
        host = text;
    }
    uint16_t port = (uint16_t(data[*end - 2]) << 8) | data[*end - 1];
    return UdpHeader{std::move(host), port, *end};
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
