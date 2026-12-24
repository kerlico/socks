#include "socks.hpp"
#include "socks_wire.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <cstdio>
#include <fcntl.h>

using namespace kerlico;

namespace {
int fd_count() {
    int count = 0;
    for (int fd = 0; fd < 1024; ++fd) count += ::fcntl(fd, F_GETFD) >= 0;
    return count;
}

int connect_client(uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    assert(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    set_tcp_socket_timeouts(fd, 3000, 3000);
    return fd;
}

// Keep native UDP targets active while the node stops. A completed round must
// release every fd before the next round reuses them.
void active_associations(Outbound& outbound, Stats& stats) {
    int target = ::socket(AF_INET, SOCK_DGRAM, 0);
    assert(target >= 0);
    sockaddr_in endpoint{};
    endpoint.sin_family = AF_INET;
    endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(endpoint);
    assert(::bind(target, reinterpret_cast<sockaddr*>(&endpoint), len) == 0);
    assert(::getsockname(target, reinterpret_cast<sockaddr*>(&endpoint), &len) == 0);
    set_tcp_socket_timeouts(target, 3000, 3000);
    std::vector<int> clients;
    {
        SocksInbound node("active", outbound, stats);
        assert(node.listen("127.0.0.1", 0));
        for (uint8_t id = 1; id <= 6; ++id) {
            int control = connect_client(node.bound_port());
            uint8_t req[] = {5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0};
            assert(socks_wire::write_all(control, req, sizeof(req)));
            uint8_t reply[12];
            assert(socks_wire::read_exact(control, reply, sizeof(reply)));
            assert(reply[1] == 0 && reply[3] == 0);
            auto relay = endpoint;
            std::memcpy(&relay.sin_port, reply + 10, 2);
            int udp = ::socket(AF_INET, SOCK_DGRAM, 0);
            auto packet = socks_wire::wrap_udp_header("127.0.0.1", ntohs(endpoint.sin_port), &id, 1);
            assert(packet);
            assert(::sendto(udp, packet->data(), packet->size(), 0,
                            reinterpret_cast<sockaddr*>(&relay), len) == ssize_t(packet->size()));
            uint8_t got;
            assert(::recv(target, &got, 1, 0) == 1 && got == id);
            if (id % 2 == 0) ::close(control);
            else clients.push_back(control);
            clients.push_back(udp);
        }
    }
    for (auto fd : clients) ::close(fd);
    ::close(target);
}
}  // namespace

int main() {
    Stats stats;
    Outbound outbound;
    const int before = fd_count();
    for (int round = 0; round < 10; ++round) {
        std::vector<int> pending;
        {
            SocksInbound inbound("shutdown", outbound, stats);
            assert(inbound.listen("127.0.0.1", 0));
            assert(!inbound.listen("127.0.0.1", 0));
            const auto port = inbound.bound_port();
            for (int i = 0; i < 24; ++i) {
                int fd = connect_client(port);
                if (i % 3 == 0) {
                    ::close(fd);
                    continue;
                }
                const uint8_t hello[] = {5, 1, 0};
                assert(socks_wire::write_all(fd, hello, sizeof(hello)));
                uint8_t method[2];
                assert(socks_wire::read_exact(fd, method, sizeof(method)));
                assert(method[0] == 5 && method[1] == 0);
                pending.push_back(fd);
            }
            pending.push_back(connect_client(port));
        }
        for (int fd : pending) {
            uint8_t byte;
            auto n = ::recv(fd, &byte, 1, 0);
            assert(n == 0 || (n < 0 && errno == ECONNRESET));
            ::close(fd);
        }
        active_associations(outbound, stats);
        assert(fd_count() == before);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    std::printf("SOCKS shutdown fd count %d -> %d\n", before, fd_count());
}
