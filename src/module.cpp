// SOCKS5 module entry point: turns node / landing JSON into SocksInbound and
// the SOCKS5 landing dialer. See docs/architecture.md.

#include "kerlico/module/module.hpp"
#include "socks.hpp"

namespace kerlico::modules {

namespace {

using namespace kerlico::modjson;

std::unique_ptr<InboundNode> make_inbound(const InboundSpec& spec, Outbound& outbound,
                                          Stats& stats, std::string& error) {
    // SOCKS historically reads `settings.accounts` before `settings.users`.
    std::vector<ModuleAccount> accounts = spec.accounts;
    if (!spec.accounts_external && spec.settings.is_object() &&
        spec.settings.contains("accounts") && spec.settings["accounts"].is_array()) {
        accounts.clear();
        for (const auto& user : spec.settings["accounts"]) {
            if (user.is_object()) accounts.push_back({user.value("email", std::string()), {}, user});
        }
    }

    bool is_password = !accounts.empty();
    if (spec.settings.is_object() && spec.settings.contains("auth")) {
        if (!spec.settings["auth"].is_string()) {
            error = "socks auth must be 'noauth' or 'password'";
            return nullptr;
        }
        const std::string auth = spec.settings["auth"].get<std::string>();
        if (auth == "password") {
            is_password = true;
        } else if (auth == "noauth") {
            is_password = false;
        } else {
            error = "socks auth must be 'noauth' or 'password'";
            return nullptr;
        }
    }

    if (is_password && accounts.empty() && !spec.accounts_external) {
        error = "socks password auth requires users";
        return nullptr;
    }

    auto inbound = std::make_unique<SocksInbound>(spec.tag, outbound, stats, is_password);
    if (is_password) {
        size_t idx = 1;
        for (const auto& account : accounts) {
            SocksAccount a;
            a.email = account.email.empty() ? "socks-user-" + std::to_string(idx) : account.email;
            ++idx;
            a.user = str(account.fields, "user", "username");
            a.pass = str(account.fields, "pass", "password");
            if (a.user.empty() || a.pass.empty()) {
                error = "socks user requires non-empty user and pass";
                return nullptr;
            }
            inbound->add_user(a);
        }
    }
    if (!inbound->listen(spec.listen, spec.port)) {
        error = "listen failed";
        return nullptr;
    }
    SocksInbound* ptr = inbound.get();
    UserOps ops;
    if (is_password) {
        ops.add = [ptr](const std::string& email, const Settings& s) {
            std::string u = setting(s, "user", "username");
            std::string p = setting(s, "pass", "password");
            if (u.empty() || p.empty()) return false;
            ptr->add_user(SocksAccount{email, std::move(u), std::move(p)});
            return true;
        };
        ops.remove = [ptr](const std::string& email) { return ptr->remove_user(email); };
    }
    return std::make_unique<OwnedInboundNode<SocksInbound>>(std::move(inbound), std::move(ops));
}

LandFn make_landing(const LandingSpec& spec, std::string&) {
    SocksLandingConfig cfg;
    cfg.address = spec.address;
    cfg.port = spec.port;
    cfg.user = str(spec.settings, "user", "username");
    cfg.pass = str(spec.settings, "pass", "password");
    cfg.dns = spec.dns;
    return make_socks_landing(std::move(cfg));
}

}  // namespace

const ProtocolModule& socks() {
    static const ProtocolModule module{"socks", {"socks", "socks5"}, make_inbound, make_landing};
    return module;
}

}  // namespace kerlico::modules
