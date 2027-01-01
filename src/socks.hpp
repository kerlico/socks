#pragma once

/// SOCKS5 inbound node and landing client dialer (RFC 1928 / RFC 1929):
/// no-auth or username/password auth, CONNECT and UDP ASSOCIATE over IPv4/IPv6.
/// The inbound node authenticates and hands each flow to the outbound module.

#include "kerlico/core/domain.hpp"
#include "kerlico/core/fast_containers.hpp"
#include "kerlico/core/listener.hpp"
#include "kerlico/dns/dns.hpp"
#include "kerlico/outbound/outbound.hpp"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <optional>
#include <set>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace kerlico {

// The shutdown test builds its own copy of the worker launch sites.
#ifdef KERLICO_SOCKS_TEST_STARTUP
void socks_before_thread_start();
void socks_before_relay_flow();
#else
inline void socks_before_thread_start() noexcept {}
#endif

class SocksRelayReactor;

struct SocksAccount {
    std::string email;
    std::string user;
    std::string pass;
};

/// A UDP relay association: the control TCP connection and a bound UDP relay
/// socket. Each client datagram is unwrapped and sent on a per-target flow;
/// replies are re-wrapped to the association endpoint (RFC 1928 §7).
class UdpAssociate {
public:
    UdpAssociate(int control_fd, std::string email, Outbound& outbound, Stats& stats,
                 std::string node_tag);
    ~UdpAssociate();

    // Starts the relay threads on an IPv4 interface address (network byte order).
    bool start(uint32_t client_ip);
    // Starts the relay threads on an IPv4 or IPv6 local bind address.
    bool start(const std::string& bind_host);

    // The relay port reported to the client in the SOCKS reply.
    uint16_t relay_port() const;
    // Steady-clock seconds of the most recent valid UDP rx/tx packet on this association.
    int64_t last_activity_steady_sec() const noexcept;

private:
    friend class SocksInbound;
#ifdef KERLICO_SOCKS_TEST_STARTUP
    friend struct SocksUdpHandoffTest;
#endif
    struct State;
    void pin_client_ip(const sockaddr_storage& addr, socklen_t len);
    void pin_client_port(uint16_t host_order_port);
    bool bind_relay(const std::string& host, bool threaded);
    bool start_receiver(int fd, bool threaded);
    bool attach_to_reactor(const void* owner, const std::shared_ptr<SocksRelayReactor>& reactor);
    void receive_loop();
    int control_fd_;
    std::string email_;
    std::string node_tag_;
    Outbound& outbound_;
    Stats& stats_;
    std::shared_ptr<SocksRelayReactor> reactor_;
    std::unique_ptr<State> state_;
    std::thread receiver_;
};

class SocksInbound {
public:
    SocksInbound(std::string tag, Outbound& outbound, Stats& stats);
    SocksInbound(std::string tag, Outbound& outbound, Stats& stats, bool require_password);
    ~SocksInbound();

    bool listen(const std::string& address, uint16_t port);
    uint16_t bound_port() const;
    bool is_stopping() const noexcept { return stopping_.load(std::memory_order_acquire); }
    void add_user(const SocksAccount& account);
    bool remove_user(const std::string& email);

private:
    struct ClientGuard;
    static constexpr size_t kMaxClientWorkers = 64;
    static constexpr size_t kMaxPendingClients = 1024;

    void serve();
    void handle_connection(ClientGuard& guard);
    bool authenticate(int fd, std::string& email);
    bool password_required();
    void handle_connect(ClientGuard& guard, const Destination& destination,
                        const std::string& email, const std::string& local_host,
                        uint16_t local_port);
    void handle_associate(ClientGuard& guard, const std::string& client_host,
                          uint16_t client_port, const std::string& email,
                          const std::string& local_host);
    void untrack_fd(int fd);

    std::string tag_;
    Outbound& outbound_;
    Stats& stats_;
    bool require_password_{false};
    bool auth_explicit_{false};
    StopPipe stop_;
    std::shared_ptr<SocksRelayReactor> reactor_;
    int listen_fd_{-1};
    CompactThread accept_thread_;
    std::atomic<bool> stopping_{false};
    std::mutex conn_mutex_;
    std::set<int> active_fds_;
    CompactWorkerPool workers_{kMaxClientWorkers};
    std::mutex users_mutex_;
    std::map<std::string, SocksAccount> by_name_;  // user -> account
};

struct SocksLandingConfig {
    std::string address;
    uint16_t port{};
    std::string user;  // Empty offers only noauth. Otherwise offer both methods.
    std::string pass;
    std::shared_ptr<DnsResolver> dns;  // Resolves the proxy and any domain in a UDP relay reply.
};

LandFn make_socks_landing(SocksLandingConfig config);

}  // namespace kerlico
