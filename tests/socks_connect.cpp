#include "../socks.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace kerlico;

namespace {

uint16_t free_port() {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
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

// A small TCP echo server for one connection.
uint16_t start_echo() {
    uint16_t port = free_port();
    std::thread([port]() {
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        int yes = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0 ||
            ::listen(fd, 1) < 0) {
            ::close(fd);
            return;
        }
        int client = ::accept(fd, nullptr, nullptr);
        if (client < 0) {
            ::close(fd);
            return;
        }
        uint8_t buffer[1024];
        for (;;) {
            ssize_t n = ::recv(client, buffer, sizeof(buffer), 0);
            if (n <= 0) break;
            size_t done = 0;
            while (done < static_cast<size_t>(n)) {
                ssize_t w = ::send(client, buffer + done, n - done, 0);
                if (w <= 0) break;
                done += static_cast<size_t>(w);
            }
        }
        ::close(client);
        ::close(fd);
    }).detach();
    return port;
}

// A minimal blocking SOCKS5 client used by the test.
struct SocksClient {
    int fd;

    explicit SocksClient(uint16_t port) {
        fd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    }

    ~SocksClient() { ::close(fd); }

    bool greet_noauth() {
        uint8_t hello[] = {5, 1, 0};
        if (::send(fd, hello, sizeof(hello), 0) != 3) return false;
        uint8_t reply[2];
        if (::recv(fd, reply, 2, 0) != 2) return false;
        return reply[0] == 5 && reply[1] == 0;
    }

    bool connect_target(uint16_t port) {
        uint8_t request[] = {5, 1, 0, 1, 127, 0, 0, 1,
                             uint8_t(port >> 8), uint8_t(port)};
        if (::send(fd, request, sizeof(request), 0) != 10) return false;
        uint8_t reply[10];
        if (::recv(fd, reply, 10, 0) != 10) return false;
        return reply[1] == 0;
    }

    bool send(const char* data, size_t length) {
        return ::send(fd, data, length, 0) == static_cast<ssize_t>(length);
    }

    size_t receive(uint8_t* buffer, size_t capacity) {
        return static_cast<size_t>(::recv(fd, buffer, capacity, 0));
    }
};

}  // namespace

int main() {
    uint16_t echo_port = start_echo();
    uint16_t socks_port = free_port();

    Stats stats;
    Outbound outbound;
    SocksInbound socks("socks-node", outbound, stats, /*require_password=*/false);
    assert(socks.listen("127.0.0.1", socks_port));

    // Let the accept loop start.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    SocksClient client(socks_port);
    assert(client.greet_noauth());
    assert(client.connect_target(echo_port));

    const char* payload = "ping over socks";
    assert(client.send(payload, std::strlen(payload)));

    uint8_t reply[64];
    size_t n = client.receive(reply, sizeof(reply));
    assert(n == std::strlen(payload));
    assert(std::memcmp(reply, payload, n) == 0);

    std::printf("socks connect end-to-end test ok\n");
    return 0;
}
