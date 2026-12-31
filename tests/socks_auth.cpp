// Password-authenticated SOCKS5 CONNECT end to end: wrong credentials are
// refused, correct credentials reach the echo target through the outbound.

#include "kerlico/module/module.hpp"
#include "socks.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace kerlico::modules {
const ProtocolModule& socks();
}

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

class TcpEchoServer {
public:
    TcpEchoServer() {
        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        assert(fd_ >= 0);
        int yes = 1;
        ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        socklen_t len = sizeof(addr);
        assert(::bind(fd_, reinterpret_cast<sockaddr*>(&addr), len) == 0);
        assert(::listen(fd_, 16) == 0);
        assert(::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
        port = ntohs(addr.sin_port);
        assert( prepare_listener(fd_) && stop_.open() );
        thread_ = std::thread([this]() {
            while (int client = accept_client(fd_, stop_)) {
                if (client < 0) break;
                uint8_t buffer[1024];
                for (;;) {
                    ssize_t n = ::recv(client, buffer, sizeof(buffer), 0);
                    if (n <= 0) break;
                    size_t done = 0;
                    while (done < static_cast<size_t>(n)) {
                        ssize_t w = ::send(client, buffer + done, static_cast<size_t>(n) - done, 0);
                        if (w <= 0) break;
                        done += static_cast<size_t>(w);
                    }
                }
                ::close(client);
            }
        });
    }

    ~TcpEchoServer() {
        stop_.signal();
        if (thread_.joinable()) thread_.join();
        if (fd_ >= 0) ::close(fd_);
    }

    uint16_t port{0};

private:
    int fd_{-1};
    StopPipe stop_;
    std::thread thread_;
};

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
    TcpEchoServer echo_srv;
    uint16_t echo_port = echo_srv.port;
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

    // Regression: omitting `"auth"` in `settings` when `users` (`spec.accounts`)
    // is non-empty MUST default to `"password"` authentication, not `"noauth"`.
    {
        uint16_t mod_port = free_port();
        InboundSpec spec;
        spec.tag = "implicit-password-node";
        spec.protocol = "socks";
        spec.listen = "127.0.0.1";
        spec.port = mod_port;
        spec.settings = json::object();  // `"auth"` intentionally omitted
        spec.accounts.push_back(ModuleAccount{
            "bob@example",
            "s3cr3t",
            json{{"email", "bob@example"}, {"user", "bob"}, {"pass", "s3cr3t"}},
        });
        spec.accounts_external = true;

        std::string err;
        auto node = modules::socks().make_inbound(spec, outbound, stats, err);
        assert(node != nullptr && err.empty());

        // 1. Client offering only no-auth MUST be refused (0xFF).
        {
            int fd = connect_to(mod_port);
            assert(fd >= 0);
            uint8_t hello[] = {5, 1, 0};
            assert(send_all(fd, hello, sizeof(hello)));
            uint8_t reply[2]{};
            assert(recv_exact(fd, reply, 2));
            assert(reply[0] == 5 && reply[1] == 0xff);
            ::close(fd);
        }

        // 2. Client offering both no-auth and password MUST be forced into password auth (0x02).
        {
            int fd = connect_to(mod_port);
            assert(fd >= 0);
            uint8_t hello[] = {5, 2, 0, 2};
            assert(send_all(fd, hello, sizeof(hello)));
            uint8_t method[2]{};
            assert(recv_exact(fd, method, 2));
            assert(method[0] == 5 && method[1] == 2);

            const std::string user = "bob", pass = "s3cr3t";
            std::vector<uint8_t> auth{1, uint8_t(user.size())};
            auth.insert(auth.end(), user.begin(), user.end());
            auth.push_back(uint8_t(pass.size()));
            auth.insert(auth.end(), pass.begin(), pass.end());
            assert(send_all(fd, auth.data(), auth.size()));
            uint8_t status[2]{};
            assert(recv_exact(fd, status, 2));
            assert(status[0] == 1 && status[1] == 0);

            uint8_t request[] = {5, 1, 0, 1, 127, 0, 0, 1, uint8_t(echo_port >> 8),
                                 uint8_t(echo_port)};
            assert(send_all(fd, request, sizeof(request)));
            uint8_t reply[10]{};
            assert(recv_exact(fd, reply, 10) && reply[1] == 0);

            const char* payload = "implicit auth ok";
            assert(send_all(fd, reinterpret_cast<const uint8_t*>(payload), std::strlen(payload)));
            uint8_t echoed[64]{};
            assert(recv_exact(fd, echoed, std::strlen(payload)));
            assert(std::memcmp(echoed, payload, std::strlen(payload)) == 0);
            ::close(fd);
        }
        assert(stats.get("user>>>bob@example>>>traffic>>>uplink") >=
               std::strlen("implicit auth ok"));
    }

    // Regression: `"auth": "password"` with empty `spec.accounts` and
    // `!spec.accounts_external` MUST be rejected at startup.
    {
        InboundSpec bad;
        bad.tag = "empty-password-node";
        bad.protocol = "socks";
        bad.listen = "127.0.0.1";
        bad.port = free_port();
        bad.settings = json{{"auth", "password"}};
        bad.accounts_external = false;

        std::string err;
        auto node = modules::socks().make_inbound(bad, outbound, stats, err);
        assert(node == nullptr && !err.empty());
    }

    // Regression: `"auth": "password"` with `spec.accounts_external == true` (e.g. `"users": []`)
    // remains allowed for dynamic `UserOps` management, and explicit `"auth": "noauth"` works.
    {
        uint16_t dyn_port = free_port();
        InboundSpec dyn;
        dyn.tag = "dynamic-users-node";
        dyn.protocol = "socks";
        dyn.listen = "127.0.0.1";
        dyn.port = dyn_port;
        dyn.settings = json{{"auth", "password"}};
        dyn.accounts_external = true;

        std::string err;
        auto node = modules::socks().make_inbound(dyn, outbound, stats, err);
        assert(node != nullptr && err.empty());
        auto ops = node->user_ops();
        assert(ops.add && ops.remove);
        assert(ops.add("carol@example", {{"user", "carol"}, {"pass", "dynpass"}}));

        int fd = connect_to(dyn_port);
        assert(fd >= 0);
        uint8_t hello[] = {5, 1, 2};
        assert(send_all(fd, hello, sizeof(hello)));
        uint8_t method[2]{};
        assert(recv_exact(fd, method, 2) && method[1] == 2);
        const uint8_t auth[] = {1, 5, 'c', 'a', 'r', 'o', 'l', 7, 'd', 'y', 'n', 'p', 'a', 's', 's'};
        assert(send_all(fd, auth, sizeof(auth)));
        uint8_t status[2]{};
        assert(recv_exact(fd, status, 2) && status[0] == 1 && status[1] == 0);
        ::close(fd);
    }
    {
        uint16_t noauth_port = free_port();
        InboundSpec plain;
        plain.tag = "explicit-noauth-node";
        plain.protocol = "socks";
        plain.listen = "127.0.0.1";
        plain.port = noauth_port;
        plain.settings = json{{"auth", "noauth"}};
        plain.accounts.push_back(ModuleAccount{
            "ignored@example",
            "pw",
            json{{"email", "ignored@example"}, {"user", "u"}, {"pass", "pw"}},
        });

        std::string err;
        auto node = modules::socks().make_inbound(plain, outbound, stats, err);
        assert(node != nullptr && err.empty());
        int fd = connect_to(noauth_port);
        assert(fd >= 0);
        uint8_t hello[] = {5, 1, 0};
        assert(send_all(fd, hello, sizeof(hello)));
        uint8_t method[2]{};
        assert(recv_exact(fd, method, 2) && method[0] == 5 && method[1] == 0);
        ::close(fd);
    }

    std::printf("socks password auth end-to-end test ok\n");
    return 0;
}
