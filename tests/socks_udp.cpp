// SOCKS5 UDP ASSOCIATE end to end: the client sends a wrapped datagram to a
// UDP echo server through the relay; the echo comes back re-wrapped.

#include "../socks.hpp"
#include "../socks_wire.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace kerlico;

namespace {

uint16_t free_port() {
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    ::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    sockaddr_in bound{};
    socklen_t length = sizeof(bound);
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &length);
    uint16_t port = ntohs(bound.sin_port);
    ::close(fd);
    return port;
}

uint16_t start_udp_echo() {
    uint16_t port = free_port();
    std::thread([port]() {
        int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        int yes = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
            ::close(fd);
            return;
        }
        for (;;) {
            uint8_t buffer[2048];
            sockaddr_in from{};
            socklen_t from_length = sizeof(from);
            ssize_t n = ::recvfrom(fd, buffer, sizeof(buffer), 0,
                                   reinterpret_cast<sockaddr*>(&from), &from_length);
            if (n <= 0) break;
            ::sendto(fd, buffer, n, 0, reinterpret_cast<sockaddr*>(&from), from_length);
        }
        ::close(fd);
    }).detach();
    return port;
}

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

}  // namespace

int main() {
    uint16_t echo_port = start_udp_echo();
    uint16_t socks_port = free_port();

    Stats stats;
    Outbound outbound;
    SocksInbound socks("udp-node", outbound, stats, false);
    assert(socks.listen("127.0.0.1", socks_port));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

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

    ::close(udp);
    ::close(control);
    std::printf("socks udp associate end-to-end test ok\n");
    return 0;
}
