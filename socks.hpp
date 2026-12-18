#pragma once

/// SOCKS5 inbound node (RFC 1928): no-auth or username/password auth, CONNECT
/// and UDP ASSOCIATE. The node authenticates, then hands each flow to the
/// outbound module; it never dials.

#include "../core/domain.hpp"
#include "../outbound/outbound.hpp"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <map>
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

class SocksInbound {
public:
    SocksInbound(std::string tag, Outbound& outbound, Stats& stats,
                 bool require_password = false);
    ~SocksInbound();

    bool listen(const std::string& address, uint16_t port);
    void add_user(const SocksAccount& account);
    void remove_user(const std::string& email);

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
