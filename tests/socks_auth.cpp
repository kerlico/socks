// Password-authenticated SOCKS5 CONNECT end to end: wrong credentials are
// refused, correct credentials reach the echo target through the outbound.

#include "../socks.hpp"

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

int connect_to(uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(fd);
        return -1;
    }
    return fd;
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
    uint16_t echo_port = start_echo();
    uint16_t socks_port = free_port();

    Stats stats;
    Outbound outbound;
    SocksInbound socks("auth-node", outbound, stats, /*require_password=*/true);
    socks.add_user({"alice@example", "alice", "secret"});
    assert(socks.listen("127.0.0.1", socks_port));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    // A client offering only no-auth is refused.
    {
        int fd = connect_to(socks_port);
        assert(fd >= 0);
        uint8_t hello[] = {5, 1, 0};
        assert(send_all(fd, hello, sizeof(hello)));
        uint8_t reply[2];
        assert(recv_exact(fd, reply, 2));
        assert(reply[0] == 5 && reply[1] == 0xff);
        ::close(fd);
    }

    // Wrong password is refused at the sub-negotiation step.
    {
        int fd = connect_to(socks_port);
        assert(fd >= 0);
        uint8_t hello[] = {5, 1, 2};
        assert(send_all(fd, hello, sizeof(hello)));
        uint8_t method[2];
        assert(recv_exact(fd, method, 2));
        assert(method[0] == 5 && method[1] == 2);

        const std::string user = "alice", wrong = "nope";
        std::vector<uint8_t> auth{1, uint8_t(user.size())};
        auth.insert(auth.end(), user.begin(), user.end());
        auth.push_back(uint8_t(wrong.size()));
        auth.insert(auth.end(), wrong.begin(), wrong.end());
        assert(send_all(fd, auth.data(), auth.size()));

        uint8_t status[2];
        assert(recv_exact(fd, status, 2));
        assert(status[0] == 1 && status[1] != 0);
        ::close(fd);
    }

    // Correct credentials relay through to the echo target.
    {
        int fd = connect_to(socks_port);
        assert(fd >= 0);
        uint8_t hello[] = {5, 1, 2};
        assert(send_all(fd, hello, sizeof(hello)));
        uint8_t method[2];
        assert(recv_exact(fd, method, 2));
        assert(method[1] == 2);

        const std::string user = "alice", pass = "secret";
        std::vector<uint8_t> auth{1, uint8_t(user.size())};
        auth.insert(auth.end(), user.begin(), user.end());
        auth.push_back(uint8_t(pass.size()));
        auth.insert(auth.end(), pass.begin(), pass.end());
        assert(send_all(fd, auth.data(), auth.size()));
        uint8_t status[2];
        assert(recv_exact(fd, status, 2));
        assert(status[0] == 1 && status[1] == 0);

        uint8_t request[] = {5, 1, 0, 1, 127, 0, 0, 1, uint8_t(echo_port >> 8),
                             uint8_t(echo_port)};
        assert(send_all(fd, request, sizeof(request)));
        uint8_t reply[10];
        assert(recv_exact(fd, reply, 10));
        assert(reply[1] == 0);

        const char* payload = "auth ping";
        assert(send_all(fd, reinterpret_cast<const uint8_t*>(payload), std::strlen(payload)));
        uint8_t echoed[64];
        assert(recv_exact(fd, echoed, std::strlen(payload)));
        assert(std::memcmp(echoed, payload, std::strlen(payload)) == 0);
        ::close(fd);
    }

    // The account's traffic was counted under its email.
    assert(stats.get("user>>>alice@example>>>traffic>>>uplink") >= std::strlen("auth ping"));
    assert(stats.get("outbound>>>native-v4>>>traffic>>>uplink") >= std::strlen("auth ping"));

    std::printf("socks password auth end-to-end test ok\n");
    return 0;
}
