// SOCKS5 UDP ASSOCIATE end to end: the client sends a wrapped datagram to a
// UDP echo server through the relay; the echo comes back re-wrapped.

#include "socks.hpp"
#include "socks_wire.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace kerlico;

namespace {

// Bind synchronously and join on exit, including after a zero-byte datagram.
class Echo {
public:
    Echo() {
        assert(fd_ >= 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t length = sizeof(addr);
        assert(::bind(fd_, reinterpret_cast<sockaddr*>(&addr), length) == 0);
        assert(::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &length) == 0);
        port = ntohs(addr.sin_port);
        assert(stop_.open());
        thread_ = std::thread([this] {
            while (stop_.wait_readable(fd_) == 1) {
                uint8_t buffer[8192];
                sockaddr_in from{};
                socklen_t length = sizeof(from);
                ssize_t n = ::recvfrom(fd_, buffer, sizeof(buffer), MSG_DONTWAIT,
                                       reinterpret_cast<sockaddr*>(&from), &length);
                if (n >= 0) {
                    ::sendto(fd_, buffer, n, 0, reinterpret_cast<sockaddr*>(&from), length);
                }
            }
        });
    }
    ~Echo() {
        stop_.signal();
        thread_.join();
        ::close(fd_);
    }
    uint16_t port{};
private:
    int fd_{::socket(AF_INET, SOCK_DGRAM, 0)};
    StopPipe stop_;
    std::thread thread_;
};

bool send_all(int fd, const uint8_t* data, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::send(fd, data + done, length - done, 0);
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool recv_exact(int fd, uint8_t* buffer, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = ::recv(fd, buffer + done, length - done, 0);
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

bool can_bind_ipv4(uint32_t addr_be) {
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;
    sockaddr_in sin{};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = addr_be;
    sin.sin_port = 0;
    bool ok = (::bind(fd, reinterpret_cast<const sockaddr*>(&sin), sizeof(sin)) == 0);
    ::close(fd);
    return ok;
}

// Finds a bindable local IPv4 distinct from 127.0.0.1 (e.g. 127.0.0.2 on Linux
// or an active interface address on macOS/BSD), or 0 if none is configured.
uint32_t find_secondary_local_ipv4() {
    const uint32_t lo2 = htonl(0x7F000002u);
    if (can_bind_ipv4(lo2)) return lo2;
    ifaddrs* ifa_list = nullptr;
    if (::getifaddrs(&ifa_list) != 0 || !ifa_list) return 0;
    uint32_t found = 0;
    for (ifaddrs* ifa = ifa_list; ifa != nullptr; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        if ((ifa->ifa_flags & IFF_UP) == 0) continue;
        const uint32_t ip = reinterpret_cast<const sockaddr_in*>(ifa->ifa_addr)->sin_addr.s_addr;
        if (ip == htonl(INADDR_ANY) || ip == htonl(INADDR_LOOPBACK)) continue;
        if ((ntohl(ip) & 0xFFFF0000u) == 0xA9FE0000u) continue;  // skip 169.254.0.0/16
        if (can_bind_ipv4(ip)) {
            found = ip;
            break;
        }
    }
    ::freeifaddrs(ifa_list);
    return found;
}

}  // namespace

int main() {
    Echo first, other;
    uint16_t echo_port = first.port;

    Stats stats;
    Outbound outbound;
    SocksInbound socks("udp-node", outbound, stats, false);
    assert(socks.listen("127.0.0.1", 0));
    uint16_t socks_port = socks.bound_port();

    // SOCKS handshake + UDP ASSOCIATE.
    int control = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(socks_port);
    assert(::connect(control, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);

    uint8_t hello[] = {5, 1, 0};
    assert(send_all(control, hello, sizeof(hello)));
    uint8_t method[2];
    assert(recv_exact(control, method, 2));
    assert(method[1] == 0);

    uint8_t request[] = {5, 3, 0, 1, 0, 0, 0, 0, 0, 0};
    assert(send_all(control, request, sizeof(request)));
    uint8_t reply[10];
    assert(recv_exact(control, reply, 10));
    assert(reply[1] == 0);
    uint16_t relay_port = (uint16_t(reply[8]) << 8) | reply[9];
    assert(relay_port != 0);

    // A UDP socket the client sends from; the relay learns the association
    // endpoint from the first VALID packet from the control peer's IP.
    sockaddr_in relay{};
    relay.sin_family = AF_INET;
    relay.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    relay.sin_port = htons(relay_port);

    // Regression 1: malformed packets (and ATYP=0x03 with embedded NUL) sent from
    // another socket MUST be dropped without latching the association endpoint.
    {
        const uint8_t nul_udp[] = {0, 0, 0, 3, 5, 'a', '\0', 'b', 'c', 'd', 0, 53, 'h', 'i'};
        assert(!socks_wire::parse_udp_header(nul_udp, sizeof(nul_udp)).has_value());

        int rogue = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in raddr{};
        raddr.sin_family = AF_INET;
        raddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        raddr.sin_port = 0;
        ::bind(rogue, reinterpret_cast<sockaddr*>(&raddr), sizeof(raddr));
        // Send a truncated/malformed packet + a NUL-domain packet from rogue port.
        const uint8_t garbage[] = {0xFF, 0xFF, 0x01};
        (void)::sendto(rogue, garbage, sizeof(garbage), 0,
                       reinterpret_cast<sockaddr*>(&relay), sizeof(relay));
        (void)::sendto(rogue, nul_udp, sizeof(nul_udp), 0,
                       reinterpret_cast<sockaddr*>(&relay), sizeof(relay));

        // If 127.0.0.2 is bindable (e.g. Linux), verify mismatched source IP is also rejected.
        int wrong_ip = ::socket(AF_INET, SOCK_DGRAM, 0);
        sockaddr_in waddr{};
        waddr.sin_family = AF_INET;
        waddr.sin_addr.s_addr = htonl(0x7F000002u);  // 127.0.0.2 != 127.0.0.1
        waddr.sin_port = 0;
        if (::bind(wrong_ip, reinterpret_cast<sockaddr*>(&waddr), sizeof(waddr)) == 0) {
            const uint8_t valid_from_wrong_ip[] = {0, 0, 0, 1, 127, 0, 0, 1,
                                                   uint8_t(echo_port >> 8), uint8_t(echo_port),
                                                   'b', 'a', 'd'};
            (void)::sendto(wrong_ip, valid_from_wrong_ip, sizeof(valid_from_wrong_ip), 0,
                           reinterpret_cast<sockaddr*>(&relay), sizeof(relay));
        }
        ::close(wrong_ip);
        ::close(rogue);
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
    }

    int udp = ::socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in udp_addr{};
    udp_addr.sin_family = AF_INET;
    udp_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    udp_addr.sin_port = 0;
    ::bind(udp, reinterpret_cast<sockaddr*>(&udp_addr), sizeof(udp_addr));

    // Wrapped datagram: RSV(2) FRAG ATYP(1) 127.0.0.1 port payload.
    const char* payload = "udp ping";
    std::vector<uint8_t> packet = {0, 0, 0, 1, 127, 0, 0, 1,
                                  uint8_t(echo_port >> 8), uint8_t(echo_port)};
    packet.insert(packet.end(), payload, payload + std::strlen(payload));

    assert(::sendto(udp, packet.data(), packet.size(), 0,
                    reinterpret_cast<sockaddr*>(&relay), sizeof(relay)) ==
           static_cast<ssize_t>(packet.size()));

    // The echo comes back wrapped with the same target header.
    struct timeval tv{3, 0};
    ::setsockopt(udp, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t buffer[512];
    sockaddr_in from{};
    socklen_t from_length = sizeof(from);
    ssize_t n = ::recvfrom(udp, buffer, sizeof(buffer), 0,
                           reinterpret_cast<sockaddr*>(&from), &from_length);
    assert(n == static_cast<ssize_t>(packet.size()));
    assert(std::memcmp(buffer, packet.data(), n) == 0);

    // A second datagram to the same target reuses the flow (no reply check
    // needed; the first one proved the data path).
    packet.resize(packet.size() - std::strlen(payload));
    const char* second = "second";
    packet.insert(packet.end(), second, second + std::strlen(second));
    assert(::sendto(udp, packet.data(), packet.size(), 0,
                    reinterpret_cast<sockaddr*>(&relay), sizeof(relay)) ==
           static_cast<ssize_t>(packet.size()));

    n = ::recvfrom(udp, buffer, sizeof(buffer), 0,
                   reinterpret_cast<sockaddr*>(&from), &from_length);
    assert(n == static_cast<ssize_t>(packet.size()));
    assert(std::memcmp(buffer, packet.data(), n) == 0);

    // Recheck every length boundary without reading past the received bytes.
    for (std::string host : {std::string("127.0.0.1"), std::string("::1"), std::string(255, 'a')}) {
        auto wrapped = socks_wire::wrap_udp_header(host, echo_port, nullptr, 0);
        assert(wrapped);
        for (size_t len = 0; len < wrapped->size(); ++len) {
            assert(!socks_wire::parse_udp_header(wrapped->data(), len));
        }
        auto decoded = socks_wire::parse_udp_header(wrapped->data(), wrapped->size());
        assert(decoded && decoded->host == host && decoded->payload_offset == wrapped->size());
        for (size_t field : {0, 1, 2, 3}) {
            auto bad = *wrapped;
            bad[field] = 0xff;
            assert(!socks_wire::parse_udp_header(bad.data(), bad.size()));
        }
    }

    // Neither another source port nor invalid frames can use a warm target.
    int rogue = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(rogue >= 0);
    auto send_packet = [&](int fd, const std::vector<uint8_t>& data) {
        assert(::sendto(fd, data.data(), data.size(), 0,
                        reinterpret_cast<sockaddr*>(&relay), sizeof(relay)) == ssize_t(data.size()));
    };
    send_packet(rogue, packet);
    auto invalid = packet;
    invalid[2] = 1;
    send_packet(udp, invalid);
    ::close(rogue);

    // A burst arriving while the second target dials must drain in FIFO order.
    // Alternate targets afterwards, including empty and near-MTU datagrams.
    auto second_port = other.port;
    uint64_t bytes = std::strlen(payload) + std::strlen(second);
    std::vector<std::vector<uint8_t>> burst;
    for (uint8_t id = 0; id < 16; ++id) {
        burst.push_back(*socks_wire::wrap_udp_header("127.0.0.1", second_port, &id, 1));
        send_packet(udp, burst.back());
        ++bytes;
    }
    auto expect = [&](const std::vector<uint8_t>& data) {
        uint8_t result[8192];
        assert(::recv(udp, result, sizeof(result), 0) == ssize_t(data.size()));
        assert(std::memcmp(result, data.data(), data.size()) == 0);
    };
    for (const auto& data : burst) expect(data);
    for (size_t length : {0, 1, 1400, 1450, 0, 17}) {
        for (auto port : {echo_port, second_port}) {
            std::vector<uint8_t> data(length, uint8_t(length));
            auto wrapped = socks_wire::wrap_udp_header("127.0.0.1", port, data.data(), length);
            assert(wrapped);
            send_packet(udp, *wrapped);
            expect(*wrapped);
            bytes += length;
        }
    }
    // A domain that looks like an IP keeps its original wire address. A
    // datagram above the fast receive size can appear anywhere in a batch.
    std::vector<uint8_t> domain{0, 0, 0, 3, 9, '1', '2', '7', '.', '0', '.', '0', '.', '1',
                                uint8_t(echo_port >> 8), uint8_t(echo_port)};
    burst.clear();
    for (size_t n : {0, 1, 4096, 2048, 0, 2049}) {
        auto raw = domain;
        raw.resize(raw.size() + n, uint8_t(n + 1));
        send_packet(udp, raw);
        burst.push_back(std::move(raw));
        bytes += n;
    }
    for (const auto& data : burst) expect(data);
    // Successful sends count application payload only, once in each direction.
    for (const auto* direction : {"uplink", "downlink"}) {
        for (const auto* prefix : {"user>>>socks", "inbound>>>udp-node", "outbound>>>native-v4"}) {
            auto name = std::string(prefix) + ">>>traffic>>>" + direction;
            for (int i = 0; i < 100 && stats.get(name) < bytes; ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            assert(stats.get(name) == bytes);
        }
    }

    ::close(udp);
    ::close(control);

    // Regression: close UDP associations abruptly while target dispatch and
    // replies are still in flight (exercises AssocSignal lifetime decoupling).
    for (int round = 0; round < 16; ++round) {
        int c = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(c >= 0 && ::connect(c, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        assert(send_all(c, hello, sizeof(hello)));
        assert(recv_exact(c, method, 2) && method[1] == 0);
        assert(send_all(c, request, sizeof(request)));
        assert(recv_exact(c, reply, 10) && reply[1] == 0);
        sockaddr_in r{};
        r.sin_family = AF_INET;
        r.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        r.sin_port = htons((uint16_t(reply[8]) << 8) | reply[9]);
        int u = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(u >= 0);
        const uint8_t d[] = {uint8_t(round)};
        auto w1 = socks_wire::wrap_udp_header("127.0.0.1", echo_port, d, 1);
        auto w2 = socks_wire::wrap_udp_header("127.0.0.1", second_port, d, 1);
        (void)::sendto(u, w1->data(), w1->size(), 0, reinterpret_cast<sockaddr*>(&r), sizeof(r));
        (void)::sendto(u, w2->data(), w2->size(), 0, reinterpret_cast<sockaddr*>(&r), sizeof(r));
        ::close(c);
        ::close(u);
    }

    // Regression: RFC 1928 §7 client peer IP & DST.ADDR/DST.PORT pinning.
    // 1. Non-zero DST.PORT in UDP ASSOCIATE pins the expected client UDP port
    //    immediately so an unpinned local port cannot hijack the association.
    {
        int pinned_udp = ::socket(AF_INET, SOCK_DGRAM, 0);
        int unpinned_udp = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(pinned_udp >= 0 && unpinned_udp >= 0);
        sockaddr_in paddr{};
        paddr.sin_family = AF_INET;
        paddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        paddr.sin_port = 0;
        socklen_t plen = sizeof(paddr);
        assert(::bind(pinned_udp, reinterpret_cast<sockaddr*>(&paddr), plen) == 0);
        assert(::getsockname(pinned_udp, reinterpret_cast<sockaddr*>(&paddr), &plen) == 0);
        const uint16_t pinned_port = ntohs(paddr.sin_port);

        sockaddr_in uaddr{};
        uaddr.sin_family = AF_INET;
        uaddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        uaddr.sin_port = 0;
        assert(::bind(unpinned_udp, reinterpret_cast<sockaddr*>(&uaddr), sizeof(uaddr)) == 0);

        int c = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(c >= 0 && ::connect(c, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        assert(send_all(c, hello, sizeof(hello)));
        assert(recv_exact(c, method, 2) && method[1] == 0);
        const uint8_t pin_req[] = {5, 3, 0, 1, 127, 0, 0, 1,
                                   static_cast<uint8_t>(pinned_port >> 8),
                                   static_cast<uint8_t>(pinned_port & 0xFF)};
        assert(send_all(c, pin_req, sizeof(pin_req)));
        uint8_t pin_rep[10]{};
        assert(recv_exact(c, pin_rep, 10) && pin_rep[1] == 0);
        sockaddr_in r{};
        r.sin_family = AF_INET;
        r.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        r.sin_port = htons((uint16_t(pin_rep[8]) << 8) | pin_rep[9]);

        // Race a valid packet from `unpinned_udp` BEFORE `pinned_udp` sends anything.
        int sink = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(sink >= 0);
        sockaddr_in saddr{};
        saddr.sin_family = AF_INET;
        saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        saddr.sin_port = 0;
        socklen_t slen = sizeof(saddr);
        assert(::bind(sink, reinterpret_cast<sockaddr*>(&saddr), slen) == 0);
        assert(::getsockname(sink, reinterpret_cast<sockaddr*>(&saddr), &slen) == 0);
        const uint16_t sink_port = ntohs(saddr.sin_port);

        const uint8_t bad_tag = 0xEE;
        auto bad_pkt = socks_wire::wrap_udp_header("127.0.0.1", sink_port, &bad_tag, 1);
        assert(::sendto(unpinned_udp, bad_pkt->data(), bad_pkt->size(), 0,
                        reinterpret_cast<const sockaddr*>(&r), sizeof(r)) ==
               static_cast<ssize_t>(bad_pkt->size()));
        pollfd spfd{sink, POLLIN, 0};
        assert(::poll(&spfd, 1, 40) == 0);  // unpinned port packet was dropped!

        const uint8_t ok_tag = 0x42;
        auto ok_pkt = socks_wire::wrap_udp_header("127.0.0.1", sink_port, &ok_tag, 1);
        assert(::sendto(pinned_udp, ok_pkt->data(), ok_pkt->size(), 0,
                        reinterpret_cast<const sockaddr*>(&r), sizeof(r)) ==
               static_cast<ssize_t>(ok_pkt->size()));
        assert(::poll(&spfd, 1, 2000) == 1);
        uint8_t got = 0;
        assert(::recv(sink, &got, 1, 0) == 1 && got == ok_tag);

        ::close(sink);
        ::close(c);
        ::close(unpinned_udp);
        ::close(pinned_udp);
    }

    // 2. Unauthorized source IP rejection:
    //    (a) A packet whose source IP mismatches a non-zero DST.ADDR in UDP ASSOCIATE
    //        is dropped without reaching the target.
    //    (b) On hosts with a second local IPv4 (127.0.0.2 on Linux or an active NIC IP
    //        on macOS/Linux), a datagram sent from an IP different from the TCP control
    //        connection peer IP is dropped even when DST.ADDR is 0.0.0.0:0.
    {
        int sink = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(sink >= 0);
        sockaddr_in saddr{};
        saddr.sin_family = AF_INET;
        saddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        saddr.sin_port = 0;
        socklen_t slen = sizeof(saddr);
        assert(::bind(sink, reinterpret_cast<sockaddr*>(&saddr), slen) == 0);
        assert(::getsockname(sink, reinterpret_cast<sockaddr*>(&saddr), &slen) == 0);
        const uint16_t sink_port = ntohs(saddr.sin_port);

        int c = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(c >= 0 && ::connect(c, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        assert(send_all(c, hello, sizeof(hello)));
        assert(recv_exact(c, method, 2) && method[1] == 0);
        // Pin DST.ADDR to 127.0.0.2 while control peer is 127.0.0.1.
        const uint8_t mismatch_req[] = {5, 3, 0, 1, 127, 0, 0, 2, 0, 0};
        assert(send_all(c, mismatch_req, sizeof(mismatch_req)));
        uint8_t mrep[10]{};
        assert(recv_exact(c, mrep, 10) && mrep[1] == 0);
        sockaddr_in r{};
        r.sin_family = AF_INET;
        r.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        r.sin_port = htons((uint16_t(mrep[8]) << 8) | mrep[9]);

        int u = ::socket(AF_INET, SOCK_DGRAM, 0);
        assert(u >= 0);
        const uint8_t tag = 0x99;
        auto pkt = socks_wire::wrap_udp_header("127.0.0.1", sink_port, &tag, 1);
        assert(::sendto(u, pkt->data(), pkt->size(), 0,
                        reinterpret_cast<const sockaddr*>(&r), sizeof(r)) ==
               static_cast<ssize_t>(pkt->size()));
        pollfd spfd{sink, POLLIN, 0};
        assert(::poll(&spfd, 1, 40) == 0);
        ::close(u);
        ::close(c);

        const uint32_t alt_ip = find_secondary_local_ipv4();
        if (alt_ip != 0) {
            SocksInbound wild("udp-wild", outbound, stats, false);
            assert(wild.listen("0.0.0.0", 0));
            const uint16_t wild_port = wild.bound_port();

            // Authenticate TCP control connection from `alt_ip` -> `alt_ip:wild_port`.
            int wc = ::socket(AF_INET, SOCK_STREAM, 0);
            assert(wc >= 0);
            sockaddr_in cbind{};
            cbind.sin_family = AF_INET;
            cbind.sin_addr.s_addr = alt_ip;
            cbind.sin_port = 0;
            sockaddr_in wdst{};
            wdst.sin_family = AF_INET;
            wdst.sin_addr.s_addr = alt_ip;
            wdst.sin_port = htons(wild_port);
            if (::bind(wc, reinterpret_cast<const sockaddr*>(&cbind), sizeof(cbind)) == 0 &&
                ::connect(wc, reinterpret_cast<const sockaddr*>(&wdst), sizeof(wdst)) == 0) {
                assert(send_all(wc, hello, sizeof(hello)));
                assert(recv_exact(wc, method, 2) && method[1] == 0);
                assert(send_all(wc, request, sizeof(request)));
                uint8_t wrep[10]{};
                assert(recv_exact(wc, wrep, 10) && wrep[1] == 0);

                sockaddr_in wrelay{};
                wrelay.sin_family = AF_INET;
                wrelay.sin_addr.s_addr = alt_ip;
                wrelay.sin_port = htons((uint16_t(wrep[8]) << 8) | wrep[9]);

                // Send from unauthorized source IP 127.0.0.1 (!= control peer `alt_ip`).
                int unauth_udp = ::socket(AF_INET, SOCK_DGRAM, 0);
                assert(unauth_udp >= 0);
                sockaddr_in lo_bind{};
                lo_bind.sin_family = AF_INET;
                lo_bind.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                lo_bind.sin_port = 0;
                assert(::bind(unauth_udp, reinterpret_cast<const sockaddr*>(&lo_bind),
                              sizeof(lo_bind)) == 0);
                const uint8_t bad_b = 0x77;
                auto bad_w = socks_wire::wrap_udp_header("127.0.0.1", sink_port, &bad_b, 1);
                (void)::sendto(unauth_udp, bad_w->data(), bad_w->size(), 0,
                               reinterpret_cast<const sockaddr*>(&wrelay), sizeof(wrelay));
                assert(::poll(&spfd, 1, 40) == 0);  // dropped!

                // Now send from authorized source IP `alt_ip`: must forward cleanly.
                int auth_udp = ::socket(AF_INET, SOCK_DGRAM, 0);
                assert(auth_udp >= 0);
                assert(::bind(auth_udp, reinterpret_cast<const sockaddr*>(&cbind),
                              sizeof(cbind)) == 0);
                const uint8_t good_b = 0x55;
                auto good_w = socks_wire::wrap_udp_header("127.0.0.1", sink_port, &good_b, 1);
                assert(::sendto(auth_udp, good_w->data(), good_w->size(), 0,
                                reinterpret_cast<const sockaddr*>(&wrelay), sizeof(wrelay)) ==
                       static_cast<ssize_t>(good_w->size()));
                assert(::poll(&spfd, 1, 2000) == 1);
                uint8_t got = 0;
                assert(::recv(sink, &got, 1, 0) == 1 && got == good_b);

                ::close(auth_udp);
                ::close(unauth_udp);
            }
            ::close(wc);
        }
        ::close(sink);
    }

    std::printf("socks udp associate end-to-end test ok\n");
    return 0;
}
