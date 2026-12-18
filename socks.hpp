#pragma once

/// SOCKS5 inbound node (RFC 1928): no-auth or username/password auth, CONNECT
/// and UDP ASSOCIATE. The node authenticates, then hands each flow to the
/// outbound module; it never dials.

#include "../core/domain.hpp"
#include "../outbound/outbound.hpp"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <optional>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace kerlico {

struct SocksAccount {
    std::string email;
    std::string user;
    std::string pass;
};

/// A UDP relay association: the control TCP connection and a bound UDP relay
/// socket. Each client datagram is unwrapped and queued on a per-target flow;
/// replies are re-wrapped to the association endpoint (RFC 1928 §7).
class UdpAssociate {
public:
    UdpAssociate(int control_fd, std::string email, Outbound& outbound, Stats& stats,
                 std::string node_tag);
    ~UdpAssociate();

    // Starts the relay threads. Returns false when the relay socket cannot bind.
    bool start(uint32_t client_ip);

    // The relay port reported to the client in the SOCKS reply.
    uint16_t relay_port() const;

private:
    void receive_loop();
    void handle_client_packet(const uint8_t* data, size_t length, const sockaddr_in& from);

    int control_fd_;
    int relay_fd_{-1};
    std::string email_;
    std::string node_tag_;
    Outbound& outbound_;
    Stats& stats_;
    std::thread reply_thread_;
    std::atomic<bool> stopping_{false};
    // The association endpoint: first valid source that sent a packet.
    std::mutex endpoint_mutex_;
    sockaddr_in client_{};
    bool has_client_{false};
    // Live per-target flows keyed by "host:port".
    std::mutex targets_mutex_;
    std::map<std::string, std::shared_ptr<class UdpTargetStream>> targets_;
};

class SocksInbound {
public:
    SocksInbound(std::string tag, Outbound& outbound, Stats& stats,
                 bool require_password = false);
    ~SocksInbound();

    bool listen(const std::string& address, uint16_t port);
    void add_user(const SocksAccount& account);
    bool remove_user(const std::string& email);

private:
    void serve();
    void handle_connection(int fd);
    bool authenticate(int fd, std::string& email);
    void handle_connect(int fd, const Destination& destination, const std::string& email);
    void handle_associate(int fd, const Destination& source, const std::string& email);

    std::string tag_;
    Outbound& outbound_;
    Stats& stats_;
    bool require_password_;
    int listen_fd_{-1};
    std::thread accept_thread_;
    std::atomic<bool> stopping_{false};
    std::mutex users_mutex_;
    std::map<std::string, SocksAccount> by_name_;  // user -> account
};

}  // namespace kerlico
