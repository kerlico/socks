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
        assert(fd_count() == before);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    std::printf("SOCKS shutdown fd count %d -> %d\n", before, fd_count());
}
