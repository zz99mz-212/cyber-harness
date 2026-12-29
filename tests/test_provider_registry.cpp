#include "cyber/provider_registry.hpp"

#include "cyber/auth_store.hpp"
#include "cyber/context_manager.hpp"
#include "cyber/fleet.hpp"
#include "cyber/frontier_wal.hpp"
#include "cyber/lmstudio.hpp"
#include "cyber/model_router.hpp"
#include "cyber/provider_pool.hpp"
#include "cyber/provider_transport.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "scratch_root.hpp"

namespace cyber::fleet {
/* Defined in src/fleet/provider_registry.cpp: the reason-carrying overload of
 * the failover ordering.  Declared locally because the header-owned 2-arg
 * signature must stay source-compatible (same convention as
 * test_model_router.cpp). */
std::vector<ProviderSpec> provider_failover_order_at_hour(
    const std::vector<ProviderSpec>& specs, int local_hour_24, std::string* sleep_reason);

/* Defined in src/control/provider_transport.cpp (G06 provider runtime state).
 * Declared locally because provider_transport.hpp is owned by another lane
 * (the same convention tests/test_provider_pool.cpp uses). */
std::string provider_runtime_state_path(const std::string& control_db_path);
bool        persist_provider_runtime_state(const std::string& control_db_path,
                                           std::string* err);
bool        read_provider_runtime_state(const std::string& control_db_path,
                                        std::size_t* sites,
                                        bool* sibling_retry_verified,
                                        std::string* err);
} // namespace cyber::fleet

namespace {

int g_fail = 0;
int g_checks = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        ++g_checks;                                                     \
        if (!(cond)) {                                                  \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";    \
            ++g_fail;                                                   \
        }                                                               \
    } while (0)

namespace fs = std::filesystem;

std::string write_temp(const std::string& name, const std::string& content) {
    const fs::path path = fs::temp_directory_path() / ("prov_" + name + ".toml");
    std::ofstream out(path, std::ios::trunc);
    out << content;
    out.close();
    return path.string();
}

const char* kRegistryToml = R"TOML(
[[provider]]
name = "low"
kind = "openai_compatible"
base_url = "https://low.example/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["m-low"]
context_window_tokens = 128000
priority = 10
enabled = true
headers.user-agent = "cyber-test/1.0"
headers.session-affinity = "harness-owned"

[[provider]]
name = "high"
kind = "openai_compatible"
base_url = "https://high.example/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["m-high"]
context_window_tokens = 64000
priority = 90
enabled = true
headers.x-vendor = "high"

[[provider]]
name = "expired"
kind = "openai_compatible"
base_url = "https://expired.example/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["m-exp"]
priority = 100
enabled = true
expires_iso8601 = "2000-01-01T00:00:00Z"

[[provider]]
name = "future"
kind = "openai_compatible"
base_url = "https://future.example/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["m-future"]
priority = 5
enabled = true
expires_iso8601 = "2999-12-31"

[[provider]]
name = "disabled"
kind = "openai_compatible"
base_url = "https://disabled.example/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["m-dis"]
priority = 200
enabled = false
)TOML";

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

std::string joined_names(const std::vector<cyber::fleet::ProviderSpec>& specs) {
    std::string out;
    for (const auto& s : specs) {
        if (!out.empty()) out += ',';
        out += s.name;
    }
    return out;
}

bool has_id(const std::vector<std::string>& ids, const std::string& id) {
    return std::find(ids.begin(), ids.end(), id) != ids.end();
}

uint64_t window_of(const cyber::fleet::ProviderSpec& spec, const std::string& id) {
    const auto it = spec.model_windows.find(id);
    return it == spec.model_windows.end() ? 0 : it->second;
}

const cyber::fleet::DiscoveredModel* model_by_id(
    const std::vector<cyber::fleet::DiscoveredModel>& models, const std::string& id) {
    for (const auto& model : models) {
        if (model.id == id) return &model;
    }
    return nullptr;
}

std::string status_of(const std::vector<cyber::fleet::WindowDiscovery>& rows,
                      const std::string&                              model) {
    for (const auto& row : rows) {
        if (row.model == model) return row.status;
    }
    return "NODATA:row-absent";
}

/* Process environment restored on scope exit, so a test can point HOME at a
 * fake store without leaking into the rest of the run. */
struct EnvGuard {
    std::string name;
    std::string saved;
    bool        had = false;
    explicit EnvGuard(std::string n) : name(std::move(n)) {
        const char* value = std::getenv(name.c_str());
        had = value != nullptr;
        if (had) saved = value;
    }
    ~EnvGuard() {
        if (had) {
            (void)::setenv(name.c_str(), saved.c_str(), 1);
        } else {
            (void)::unsetenv(name.c_str());
        }
    }
};

std::string env_value(const std::string& name) {
    const char* value = std::getenv(name.c_str());
    return value == nullptr ? std::string{} : std::string(value);
}

fs::path scratch_dir() {
    static const test_support::ScratchRoot scratch;
    const fs::path dir = scratch / "pcd";
    std::error_code ec;
    fs::create_directories(dir, ec);
    return dir;
}

std::string write_scratch(const std::string& name, const std::string& content) {
    const fs::path path = scratch_dir() / name;
    std::ofstream out(path, std::ios::trunc);
    out << content;
    out.close();
    return path.string();
}

cyber::fleet::HttpClient mock_http(const std::string& body,
                                  std::string*       seen_url = nullptr) {
    return [body, seen_url](const std::string& url,
                           const std::map<std::string, std::string>&) {
        if (seen_url != nullptr) *seen_url = url;
        return cyber::fleet::HttpResponse{200, body};
    };
}

/* Loopback OpenAI-compatible /models server. One connection is served; the
 * accept has a timeout so a transport failure can never hang the test. */
class MockModelsServer {
public:
    explicit MockModelsServer(std::string body) : body_(std::move(body)) {
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd_ < 0) return;
        int one = 1;
        (void)::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in addr{};
        addr.sin_family      = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port        = 0;
        if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            ::listen(listen_fd_, 4) != 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            return;
        }
        socklen_t len = sizeof(addr);
        if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            return;
        }
        port_ = ntohs(addr.sin_port);
        timeval tv{10, 0};
        (void)::setsockopt(listen_fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        worker_ = std::thread([this] { serve_one(); });
    }

    ~MockModelsServer() {
        if (worker_.joinable()) worker_.join();
        if (listen_fd_ >= 0) ::close(listen_fd_);
    }

    MockModelsServer(const MockModelsServer&)            = delete;
    MockModelsServer& operator=(const MockModelsServer&) = delete;

    bool        listening() const { return listen_fd_ >= 0; }
    std::string base_url() const {
        return "http://127.0.0.1:" + std::to_string(port_) + "/v1";
    }
    std::string request_line() const {
        std::lock_guard<std::mutex> lock(mu_);
        return request_line_;
    }
    bool saw_authorization() const {
        std::lock_guard<std::mutex> lock(mu_);
        return saw_authorization_;
    }

private:
    void serve_one() {
        const int client = ::accept(listen_fd_, nullptr, nullptr);
        if (client < 0) return;
        std::string request;
        char        buffer[2048];
        while (request.find("\r\n\r\n") == std::string::npos) {
            const ssize_t n = ::read(client, buffer, sizeof(buffer));
            if (n <= 0) break;
            request.append(buffer, static_cast<size_t>(n));
        }
        {
            std::lock_guard<std::mutex> lock(mu_);
            const size_t eol = request.find("\r\n");
            request_line_    = request.substr(0, eol);
            saw_authorization_ = request.find("Authorization:") != std::string::npos;
        }
        const std::string response =
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
            "Content-Length: " + std::to_string(body_.size()) + "\r\n\r\n" + body_;
        std::size_t sent = 0;
        while (sent < response.size()) {
            const ssize_t n = ::send(client, response.data() + sent, response.size() - sent, 0);
            if (n <= 0) break;
            sent += static_cast<std::size_t>(n);
        }
        ::close(client);
    }

    int                     listen_fd_ = -1;
    uint16_t                port_      = 0;
    std::string             body_;
    std::thread             worker_;
    mutable std::mutex      mu_;
    std::string             request_line_;
    bool                    saw_authorization_ = false;
};

/* One openai_compatible provider with nothing declared: models, windows and
 * the provider-wide window can only come from live discovery. */
const char* kDiscoveryToml = R"TOML(
[[provider]]
name = "opencode-go"
kind = "openai_compatible"
base_url = "https://opencode.example/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = []
context_window_tokens = 0
priority = 40
enabled = true
)TOML";

void test_missing_file() {
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    const bool ok = reg.load("/nonexistent/providers.toml", &err);
    CHECK(!ok);
    CHECK(contains(err, "NODATA:providers-config-missing"));
    CHECK(reg.providers().empty());
    std::cout << "missing-file: err=" << err << "\n";
}

void test_load_valid_and_context_registration() {
    const std::string path = write_temp("valid", kRegistryToml);
    cyber::ctxm::LimitRegistry limits;
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err, &limits));
    CHECK(err.empty());
    CHECK(reg.providers().size() == 5);

    const auto& specs = reg.providers();
    CHECK(specs[0].name == "low");
    CHECK(specs[0].kind == "openai_compatible");
    CHECK(specs[0].base_url == "https://low.example/v1");
    CHECK(specs[0].api_key_env == "TEST_PROVIDER_KEY");
    CHECK(specs[0].model_ids.size() == 1 && specs[0].model_ids[0] == "m-low");
    CHECK(specs[0].context_window_tokens == 128000);
    CHECK(specs[0].priority == 10);
    CHECK(specs[0].enabled);
    CHECK(specs[0].headers.at("user-agent") == "cyber-test/1.0");
    CHECK(specs[0].headers.at("session-affinity") == "harness-owned");
    CHECK(specs[2].expires_iso8601 == "2000-01-01T00:00:00Z");
    CHECK(!specs[4].enabled);

    /* apply_discovered_window registered the declared window. */
    CHECK(limits.limit("low", "m-low").window_tokens == 128000);
    CHECK(limits.limit("high", "m-high").window_tokens == 64000);
}

void test_iso_and_expiry() {
    int64_t epoch = 0;
    CHECK(cyber::fleet::parse_iso8601_epoch("1970-01-02", &epoch));
    CHECK(epoch == 86400);
    CHECK(cyber::fleet::parse_iso8601_epoch("2000-01-01T00:00:00Z", &epoch));
    CHECK(epoch == 946684800);
    CHECK(!cyber::fleet::parse_iso8601_epoch("not-a-date", &epoch));

    cyber::fleet::ProviderSpec past;
    past.expires_iso8601 = "2000-01-01";
    CHECK(cyber::fleet::provider_expired(past, 946684801));
    CHECK(!cyber::fleet::provider_expired(past, 946684799));

    cyber::fleet::ProviderSpec bad;
    bad.expires_iso8601 = "garbage";
    bool invalid = false;
    CHECK(cyber::fleet::provider_expired(bad, 0, &invalid));
    CHECK(invalid);

    cyber::fleet::ProviderSpec never;
    CHECK(!cyber::fleet::provider_expired(never, 0));
}

void test_select_and_failover() {
    const std::string path = write_temp("select", kRegistryToml);
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));

    const auto order = reg.failover_order();
    CHECK(joined_names(order) == "high,low,future");

    /* requested wins even at lower priority */
    const auto* chosen = reg.select("low");
    CHECK(chosen != nullptr && chosen->name == "low");
    CHECK(contains(reg.receipt(), "\"reason\":\"requested\""));

    /* expired requested is skipped, failover by priority */
    chosen = reg.select("expired");
    CHECK(chosen != nullptr && chosen->name == "high");
    CHECK(contains(reg.receipt(), "requested-expired"));

    /* disabled requested is skipped */
    chosen = reg.select("disabled");
    CHECK(chosen != nullptr && chosen->name == "high");
    CHECK(contains(reg.receipt(), "requested-disabled"));

    /* unknown requested falls back */
    chosen = reg.select("does-not-exist");
    CHECK(chosen != nullptr && chosen->name == "high");
    CHECK(contains(reg.receipt(), "requested-unknown"));

    /* default selection is the highest priority available */
    chosen = reg.select();
    CHECK(chosen != nullptr && chosen->name == "high");
}

void test_default_provider_selection() {
    const std::string path = write_temp("default_provider", R"TOML(
[routing]
default_provider = "local"

[[provider]]
name = "cloud"
kind = "openai_compatible"
base_url = "https://cloud.example/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["cloud-model"]
context_window_tokens = 200000
priority = 100
enabled = true

[[provider]]
name = "local"
kind = "openai_compatible"
base_url = "http://127.0.0.1:8080/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["local-model"]
context_window_tokens = 73728
priority = 10
enabled = true
)TOML");
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));

    /* The configured default provider wins over a higher-priority cloud row,
     * while an explicit request still selects cloud as an option. */
    const auto* chosen = reg.select();
    CHECK(chosen != nullptr && chosen->name == "local");
    CHECK(contains(reg.receipt(), "\"reason\":\"default-provider\""));
    chosen = reg.select("cloud");
    CHECK(chosen != nullptr && chosen->name == "cloud");
    CHECK(contains(reg.receipt(), "\"reason\":\"requested\""));

    /* Local unavailable: failover walks the priority table to cloud. */
    reg.mark_unavailable("local", "test");
    chosen = reg.select();
    CHECK(chosen != nullptr && chosen->name == "cloud");
    CHECK(contains(reg.receipt(), "default-unavailable"));
}

void test_failover_sleep_zone_with_injected_hour() {
    const std::string path = write_temp("sleep_zone", R"TOML(
[[provider]]
name = "local-gpu"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
model_ids = ["local-model"]
context_window_tokens = 8192
priority = 50
enabled = true

[[provider]]
name = "cloud"
kind = "openai_compatible"
base_url = "https://cloud.example/v1"
model_ids = ["cloud-model"]
context_window_tokens = 200000
priority = 40
enabled = true
)TOML");

    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));

    /* Noon: both providers, priority order (local wins on 50 > 40). */
    CHECK(joined_names(reg.failover_order_at_hour(12)) == "local-gpu,cloud");
    /* 21:00-09:00: the local-GPU provider sleeps; the cloud one stays. */
    for (const int hour : {21, 22, 23, 0, 5, 8}) {
        CHECK(joined_names(reg.failover_order_at_hour(hour)) == "cloud");
    }
    for (const int hour : {9, 20}) {
        CHECK(joined_names(reg.failover_order_at_hour(hour)) == "local-gpu,cloud");
    }
    /* An unreadable clock is never treated as quiet. */
    CHECK(joined_names(reg.failover_order_at_hour(-1)) == "local-gpu,cloud");
}

void test_failover_sleep_zone_typed_reason() {
    using cyber::fleet::ProviderSpec;
    ProviderSpec local;
    local.name     = "local-gpu";
    local.kind     = "lmstudio";
    local.priority = 50;
    ProviderSpec cloud;
    cloud.name     = "cloud";
    cloud.kind     = "openai_compatible";
    cloud.priority = 40;
    const std::vector<ProviderSpec> both{local, cloud};

    /* 22:00: the local provider is dropped AND the typed reason is carried. */
    std::string reason = "sentinel";
    auto        order  = cyber::fleet::provider_failover_order_at_hour(both, 22, &reason);
    CHECK(joined_names(order) == "cloud");
    CHECK(reason == cyber::fleet::lmstudio_sleep_zone_reason(22));
    CHECK(reason == "NODATA:lmstudio:sleep-zone:hour=22");

    /* 14:00: identical ordering, no reason. */
    reason = "sentinel";
    order  = cyber::fleet::provider_failover_order_at_hour(both, 14, &reason);
    CHECK(joined_names(order) == "local-gpu,cloud");
    CHECK(reason.empty());

    /* Unreadable clock: never quiet, never a fabricated reason. */
    reason = "sentinel";
    order  = cyber::fleet::provider_failover_order_at_hour(both, -1, &reason);
    CHECK(joined_names(order) == "local-gpu,cloud");
    CHECK(reason.empty());

    /* Only a local provider at 22:00: the empty result still explains itself. */
    reason = "";
    order  = cyber::fleet::provider_failover_order_at_hour({local}, 22, &reason);
    CHECK(order.empty());
    CHECK(reason == cyber::fleet::lmstudio_sleep_zone_reason(22));

    /* The registry entry point resolves CYBER_LMSTUDIO_HOUR before the clock,
     * so the sleep zone is provable without waiting for 22:00. */
    const std::string path = write_temp("sleep_zone_env", R"TOML(
[[provider]]
name = "local-gpu"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
model_ids = ["local-model"]
context_window_tokens = 8192
priority = 50
enabled = true

[[provider]]
name = "cloud"
kind = "openai_compatible"
base_url = "https://cloud.example/v1"
model_ids = ["cloud-model"]
context_window_tokens = 200000
priority = 40
enabled = true
)TOML");
    cyber::fleet::ProviderRegistry reg;
    std::string                    err;
    CHECK(reg.load(path, &err));

    EnvGuard hour_env(cyber::fleet::kLocalHourOverrideEnv);
    (void)::setenv(cyber::fleet::kLocalHourOverrideEnv, "22", 1);
    CHECK(joined_names(reg.failover_order()) == "cloud");
    (void)::setenv(cyber::fleet::kLocalHourOverrideEnv, "14", 1);
    CHECK(joined_names(reg.failover_order()) == "local-gpu,cloud");

    /* No override at all: the real clock decides.  Assert against the shared
     * resolver, never a hardcoded hour. */
    (void)::unsetenv(cyber::fleet::kLocalHourOverrideEnv);
    const int  real_hour = cyber::fleet::resolve_lmstudio_local_hour(-1);
    const bool quiet     = cyber::fleet::quiet_hours_at(real_hour);
    CHECK(joined_names(reg.failover_order()) == (quiet ? "cloud" : "local-gpu,cloud"));
    std::string real_reason;
    (void)cyber::fleet::provider_failover_order_at_hour(reg.providers(), real_hour,
                                                        &real_reason);
    CHECK(real_reason == (quiet ? cyber::fleet::lmstudio_sleep_zone_reason(real_hour)
                                : std::string{}));

    std::cout << "sleep zone: typed reason carried; env hour honored; real hour="
              << real_hour << " quiet=" << (quiet ? "yes" : "no") << "\n";
}

void test_mark_unavailable() {
    const std::string path = write_temp("unavailable", kRegistryToml);
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));

    reg.mark_unavailable("high", "quota-exhausted");
    CHECK(joined_names(reg.failover_order()) == "low,future");
    const auto* chosen = reg.select("high");
    CHECK(chosen != nullptr && chosen->name == "low");
    CHECK(contains(reg.receipt(), "requested-unavailable"));
    CHECK(contains(reg.receipt(), "quota-exhausted"));
    /* providers() still lists it */
    CHECK(reg.providers().size() == 5);
}

void test_session_and_auth() {
    const std::string secret = "sk-test-SECRET-value-123";
    ::setenv("TEST_PROVIDER_KEY", secret.c_str(), 1);

    const std::string path = write_temp("session", kRegistryToml);
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));
    const auto* spec = reg.select("low");
    CHECK(spec != nullptr);

    const cyber::fleet::OwnedSession s1 = cyber::fleet::begin_session(*spec, "m-low");
    const cyber::fleet::OwnedSession s2 = cyber::fleet::begin_session(*spec, "m-low");
    CHECK(!s1.id.empty());
    CHECK(s1.id.size() == 26);
    CHECK(s1.id != s2.id);
    CHECK(s1.provider == "low");
    CHECK(s1.model == "m-low");
    CHECK(s1.created_ns != 0);
    CHECK(s1.headers.at("X-Cyber-Session-Id") == s1.id);
    CHECK(s1.headers.at("X-Cyber-Provider") == "low");
    CHECK(s1.headers.at("user-agent") == "cyber-test/1.0");
    CHECK(s1.headers.at("session-affinity") == "harness-owned");

    /* no header carries the key */
    for (const auto& [key, value] : s1.headers) {
        (void)key;
        CHECK(!contains(value, secret));
    }

    const std::string auth = cyber::fleet::auth_header(*spec);
    CHECK(auth == "Authorization: Bearer " + secret);

    /* the key never reaches a receipt */
    CHECK(!contains(reg.receipt(), secret));
    CHECK(!contains(reg.receipt(), "SECRET"));

    ::unsetenv("TEST_PROVIDER_KEY");
    CHECK(cyber::fleet::auth_header(*spec).empty());
}

void test_request_json() {
    cyber::fleet::ProviderSpec spec;
    spec.name = "low";
    spec.context_window_tokens = 128000;

    cyber::fleet::ChatRequest req;
    req.model = "m-low";
    req.messages = {{"system", "be terse"}, {"user", "hi \"there\"\n"}};
    req.stream = true;

    const std::string a = cyber::fleet::to_request_json(spec, req);
    const std::string b = cyber::fleet::to_request_json(spec, req);
    CHECK(a == b);
    CHECK(contains(a, "\"model\":\"m-low\""));
    CHECK(contains(a, "\"stream\":true"));
    /* budget = 128000 - 32768 = 95232, governed cap 8192 */
    CHECK(contains(a, "\"max_tokens\":8192"));
    CHECK(contains(a, "hi \\\"there\\\"\\n"));

    req.max_tokens = 100;
    const std::string c = cyber::fleet::to_request_json(spec, req);
    CHECK(contains(c, "\"max_tokens\":100"));

    req.max_tokens = 1000000;
    const std::string d = cyber::fleet::to_request_json(spec, req);
    CHECK(contains(d, "\"max_tokens\":95232"));

    CHECK(cyber::fleet::context_budget_tokens(spec) == 95232);
}

void test_discovery() {
    cyber::fleet::ProviderSpec spec;
    spec.name = "opencode-go";
    spec.base_url = "https://example.invalid/v1/";
    spec.free_only = true;

    const std::string body = R"JSON({"object":"list","data":[
      {"id":"muse-ember-mini","context_length":131072,"pricing":{"prompt":"0","completion":"0"}},
      {"id":"paid-model","context_length":64000,"pricing":{"prompt":"0.5","completion":"1.5"}},
      {"id":"no-price-model","max_model_len":32768}
    ]})JSON";

    std::string seen_url;
    const cyber::fleet::HttpClient http =
        [&](const std::string& url, const std::map<std::string, std::string>&) {
            seen_url = url;
            return cyber::fleet::HttpResponse{200, body};
        };

    cyber::fleet::ProviderRegistry reg;
    std::string err;
    std::vector<cyber::fleet::DiscoveredModel> discovered;
    CHECK(reg.discover_models(spec, http, &err, &discovered));
    CHECK(seen_url == "https://example.invalid/v1/models");

    /* free-only filter: zero-price and unknown-price kept, paid dropped */
    CHECK(spec.model_ids.size() == 2);
    CHECK(spec.model_ids[0] == "muse-ember-mini");
    CHECK(spec.model_ids[1] == "no-price-model");
    CHECK(discovered.size() == 3);
    CHECK(discovered[0].free);
    CHECK(discovered[0].pricing_known);
    CHECK(discovered[0].window_tokens == 131072);
    CHECK(discovered[0].window_source == "models:context_length");
    CHECK(discovered[1].pricing_known && !discovered[1].free);
    CHECK(!discovered[2].pricing_known);
    CHECK(discovered[2].window_tokens == 32768);
    CHECK(discovered[2].window_source == "models:max_model_len");
    /* mixed pricing: kept unknown-price model is flagged, not silently free */
    CHECK(contains(err, "NODATA:free-tier-unknown"));

    /* operator label matches a discovered id case-insensitively, never invents */
    CHECK(cyber::fleet::label_matches("Muse ember", "MUSE-EMBER-MINI"));
    CHECK(!cyber::fleet::label_matches("Muse ember", "paid-model"));
    const auto* labelled = cyber::fleet::find_by_label(discovered, "Muse ember");
    CHECK(labelled != nullptr && labelled->id == "muse-ember-mini");
    CHECK(cyber::fleet::find_by_label(discovered, "Not a model") == nullptr);
}

void test_discovery_unknown_pricing() {
    cyber::fleet::ProviderSpec spec;
    spec.name = "opencode-go";
    spec.base_url = "https://example.invalid/v1";
    spec.free_only = true;

    const std::string body = R"JSON({"data":[
      {"id":"a","context_length":8192},
      {"id":"b"}
    ]})JSON";
    const cyber::fleet::HttpClient http = [&](const std::string&,
                                             const std::map<std::string, std::string>&) {
        return cyber::fleet::HttpResponse{200, body};
    };
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.discover_models(spec, http, &err));
    CHECK(spec.model_ids.size() == 2);
    CHECK(err == "NODATA:free-tier-unknown");
}

void test_discovery_http_error() {
    cyber::fleet::ProviderSpec spec;
    spec.name = "opencode-go";
    spec.base_url = "https://example.invalid/v1";
    const cyber::fleet::HttpClient http = [](const std::string&,
                                             const std::map<std::string, std::string>&) {
        return cyber::fleet::HttpResponse{500, "{}"};
    };
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(!reg.discover_models(spec, http, &err));
    CHECK(contains(err, "EHttp:models:500"));
}

void test_window_apply_and_tune() {
    const std::string config_path = write_temp("window", kRegistryToml);
    const std::string limits_path =
        (fs::temp_directory_path() / "prov_window_limits.tsv").string();
    std::error_code ec;
    fs::remove(limits_path, ec);

    cyber::ctxm::LimitRegistry limits;
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(config_path, &err, &limits, limits_path));

    /* apply a discovered window */
    CHECK(reg.apply_window("opencode-go", "muse-ember-mini", 131072, &err));
    CHECK(limits.limit("opencode-go", "muse-ember-mini").window_tokens == 131072);

    /* a context rejection shrinks and persists */
    CHECK(reg.tune_window("opencode-go", "muse-ember-mini", 100000, &err));
    CHECK(contains(err, "MODEL:window-shrunk:131072->90000"));
    CHECK(limits.limit("opencode-go", "muse-ember-mini").window_tokens == 90000);
    CHECK(fs::exists(limits_path));
    CHECK(fs::file_size(limits_path) > 0);

    /* a later, larger rejection must not grow the window */
    CHECK(!reg.tune_window("opencode-go", "muse-ember-mini", 200000, &err));
    CHECK(contains(err, "NODATA:no-shrink"));
    CHECK(limits.limit("opencode-go", "muse-ember-mini").window_tokens == 90000);

    /* no discovery source: typed NODATA, no fabricated window */
    const uint64_t before = limits.limit("opencode-go", "plain-model").window_tokens;
    CHECK(!reg.apply_window("opencode-go", "plain-model", 0, &err));
    CHECK(err == "NODATA:window-unknown");
    CHECK(limits.limit("opencode-go", "plain-model").window_tokens == before);

    /* tuning without a limits path is refused */
    cyber::fleet::ProviderRegistry no_path;
    CHECK(no_path.load(config_path, &err, &limits));
    CHECK(!no_path.tune_window("opencode-go", "muse-ember-mini", 100000, &err));
    CHECK(err == "NODATA:limits-path-unset");
}

void test_missing_expiry_is_not_expired() {
    /* No expires_iso8601 means "runs until a real call fails and
     * mark_unavailable is called", never "expired". */
    const std::string path = write_temp("no_expiry", R"TOML(
[[provider]]
name = "opencode-go"
kind = "openai_compatible"
base_url = "https://opencode.ai/zen/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["big-pickle"]
context_window_tokens = 200000
priority = 40
enabled = true
)TOML");

    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));

    const int64_t now = 1'800'000'000; /* far in the future */
    CHECK(!cyber::fleet::provider_expired(reg.providers()[0], now));
    CHECK(joined_names(reg.failover_order()) == "opencode-go");
    CHECK(reg.select("opencode-go") != nullptr);
    CHECK(contains(reg.receipt(), "\"expired\":false"));
    CHECK(contains(reg.receipt(), "\"available\":true"));

    /* It still leaves the pool when a real call fails. */
    reg.mark_unavailable("opencode-go", "EHttp:500");
    CHECK(reg.failover_order().empty());
    CHECK(contains(reg.receipt(), "EHttp:500"));
}

/* SubQ retired 2026-12-21 (no longer free): any TOML entry with kind/name
 * "subq" or host api.subq.ai is forced disabled and unselectable fail-closed. */
void test_subq_provider_retired() {
    const std::string path = write_temp("subq_retired", R"TOML(
[[provider]]
name = "subq"
kind = "subq"
base_url = "https://api.subq.ai/v1"
api_key_env = "SUBQ_API_KEY"
model_ids = ["subq-savant-1.4"]
priority = 100
enabled = true

[[provider]]
name = "alias-by-host"
kind = "openai_compatible"
base_url = "https://api.subq.ai/v1"
api_key_env = "OTHER_KEY"
model_ids = ["m"]
priority = 90
enabled = true

[[provider]]
name = "opencode-go"
kind = "openai_compatible"
base_url = "https://opencode.ai/zen/v1"
api_key_env = "OPENCODE_GO_API_KEY"
model_ids = ["big-pickle"]
priority = 40
enabled = true
)TOML");

    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));
    const auto specs = reg.providers();
    CHECK(specs.size() == 3);
    if (specs.size() == 3) {
        CHECK(!specs[0].enabled);
        CHECK(!specs[1].enabled);
        CHECK(specs[2].enabled);
    }
    CHECK(joined_names(reg.failover_order()) == "opencode-go");
    const auto* picked = reg.select("subq");
    CHECK(picked != nullptr && picked->name == "opencode-go");
    const std::string rcpt = reg.receipt();
    CHECK(contains(rcpt, "NODATA:provider-retired:subq"));
    CHECK(contains(rcpt, "\"name\":\"subq\",\"kind\":\"subq\",\"priority\":100,\"enabled\":false"));
    CHECK(contains(rcpt, "\"name\":\"alias-by-host\",\"kind\":\"openai_compatible\",\"priority\":90,\"enabled\":false"));
}

void test_nested_limit_context_discovery() {
    const std::string path = write_temp("limit_context", R"TOML(
[[provider]]
name = "opencode-go"
kind = "openai_compatible"
base_url = "https://opencode.ai/zen/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["declared-model"]
context_window_tokens = 200000
priority = 40
enabled = true
free_only = true
)TOML");

    const std::string body = R"JSON({"object":"list","data":[
      {"id":"muse-spark-1.3-contributor","limit":{"context":200000,"output":8192}},
      {"id":"no-window-model"}
    ]})JSON";
    const cyber::fleet::HttpClient http =
        [&](const std::string& url, const std::map<std::string, std::string>&) {
            CHECK(url == "https://opencode.ai/zen/v1/models");
            return cyber::fleet::HttpResponse{200, body};
        };

    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));
    std::vector<cyber::fleet::WindowDiscovery> report;
    const bool ok = cyber::fleet::discover_provider_models(reg, http, &err, &report);
    CHECK(ok); /* free-tier note is not a discovery failure */

    const auto specs = reg.providers();
    CHECK(specs.size() == 1);
    if (specs.size() == 1) {
        CHECK(specs[0].model_ids.size() == 2);
        CHECK(specs[0].model_windows.count("muse-spark-1.3-contributor") == 1);
        if (specs[0].model_windows.count("muse-spark-1.3-contributor") == 1) {
            CHECK(specs[0].model_windows.at("muse-spark-1.3-contributor") == 200000);
        }
        CHECK(specs[0].context_window_tokens == 200000);
        /* No published window is typed absence, never a guessed value. */
        CHECK(specs[0].model_windows.count("no-window-model") == 0);
    }

    /* Offline-safe: a failed discovery is a typed NODATA and leaves the
     * declared surface exactly as configured. */
    cyber::fleet::ProviderRegistry offline;
    CHECK(offline.load(path, &err));
    const cyber::fleet::HttpClient failing =
        [](const std::string&, const std::map<std::string, std::string>&) {
            return cyber::fleet::HttpResponse{0, "NODATA:ETransport:connect_failed"};
        };
    std::string offline_err;
    CHECK(!cyber::fleet::discover_provider_models(offline, failing, &offline_err));
    CHECK(contains(offline_err, "EHttp:models:0"));
    const auto kept = offline.providers();
    CHECK(kept.size() == 1 && kept[0].model_ids.size() == 1 &&
          kept[0].model_ids[0] == "declared-model");
    CHECK(kept[0].context_window_tokens == 200000);
    std::cout << "nested limit.context: parsed; offline failure kept the declared surface\n";
}

void test_receipt_determinism() {
    const std::string path = write_temp("receipt", kRegistryToml);
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));

    const std::string r1 = reg.receipt();
    const std::string r2 = reg.receipt();
    CHECK(r1 == r2);

    reg.select("expired");
    const std::string r3 = reg.receipt();
    const std::string r4 = reg.receipt();
    CHECK(r3 == r4);
    CHECK(r1 != r3);

    /* expired rows are marked, available rows are marked */
    CHECK(contains(r1, "\"name\":\"expired\""));
    CHECK(contains(r1, "\"expired\":true"));
    CHECK(contains(r1, "\"name\":\"disabled\""));
    CHECK(contains(r1, "\"skip_reason\":\"disabled\""));
}

/* ------------- REQ-30-04: live /models window shapes ------------- */

void test_models_window_field_shapes() {
    const std::string path = write_scratch("window_shapes.toml", kDiscoveryToml);
    const std::string body = R"JSON({"object":"list","data":[
      {"id":"chat-flat","context_length":131072},
      {"id":"chat-nested","limit":{"context":262144,"output":8192}},
      {"id":"chat-maxlen","max_model_len":32768},
      {"id":"chat-both","context_length":65536,"limit":{"context":999999}},
      {"id":"chat-nowindow","object":"model"}
    ]})JSON";

    std::string seen_url;
    const cyber::fleet::HttpClient http = mock_http(body, &seen_url);

    cyber::ctxm::LimitRegistry limits;
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err, &limits));
    std::vector<cyber::fleet::WindowDiscovery> report;
    CHECK(reg.discover_all(http, &err, &report));
    CHECK(seen_url == "https://opencode.example/v1/models");

    const auto specs = reg.providers();
    CHECK(specs.size() == 1);
    if (specs.size() == 1) {
        const auto& spec = specs[0];
        /* Top-level context_length / max_model_len and nested limit.context
         * all populate the exact per-model window. */
        CHECK(window_of(spec, "chat-flat") == 131072);
        CHECK(window_of(spec, "chat-nested") == 262144);
        CHECK(window_of(spec, "chat-maxlen") == 32768);
        /* An explicit top-level field always wins over the nested fallback. */
        CHECK(window_of(spec, "chat-both") == 65536);
        /* No published window: typed absence, never a guessed default. */
        CHECK(window_of(spec, "chat-nowindow") == 0);
        /* The provider-wide window is the widest discovered model, not a
         * declared constant (the config declares 0). */
        CHECK(spec.context_window_tokens == 262144);
    }
    CHECK(limits.limit("opencode-go", "chat-flat").window_tokens == 131072);
    CHECK(limits.limit("opencode-go", "chat-nested").window_tokens == 262144);
    CHECK(limits.limit("opencode-go", "chat-maxlen").window_tokens == 32768);
    /* No window was registered for the windowless model: the registry falls
     * back to its policy default and types it, it never pretends a discovered
     * window exists. */
    CHECK(limits.limit("opencode-go", "chat-nowindow").nodata_reason ==
          "NODATA:window-unknown");
    CHECK(status_of(report, "chat-flat") == "MODEL:models:context_length");
    CHECK(status_of(report, "chat-nested") == "MODEL:models:limit.context");
    CHECK(status_of(report, "chat-maxlen") == "MODEL:models:max_model_len");
    CHECK(status_of(report, "chat-nowindow") == "NODATA:window-unknown");

    /* Per-model provenance on the parsed list. */
    cyber::fleet::ProviderSpec probe;
    probe.name     = "opencode-go";
    probe.base_url = "https://opencode.example/v1";
    std::vector<cyber::fleet::DiscoveredModel> discovered;
    CHECK(reg.discover_models(probe, http, &err, &discovered));
    CHECK(discovered.size() == 5);
    if (discovered.size() == 5) {
        CHECK(discovered[0].window_source == "models:context_length");
        CHECK(discovered[1].window_source == "models:limit.context");
        CHECK(discovered[2].window_source == "models:max_model_len");
        CHECK(discovered[4].window_tokens == 0);
        CHECK(discovered[4].window_source == "NODATA:window-unknown");
    }

    /* Negative control: the pre-REQ-30-04 parser had no limit.context
     * branch. Stripping the nested object is exactly the view it had, and
     * that view must be typed absence - so the 262144 CHECK above is a real
     * regression guard, not a tautology. */
    cyber::fleet::ProviderSpec old_view;
    old_view.name     = "opencode-go";
    old_view.base_url = "https://opencode.example/v1";
    std::vector<cyber::fleet::DiscoveredModel> nested_only;
    CHECK(reg.discover_models(
        old_view, mock_http(R"JSON({"data":[{"id":"m","limit":{"context":262144}}]})JSON"),
        &err, &nested_only));
    std::vector<cyber::fleet::DiscoveredModel> top_level_view;
    CHECK(reg.discover_models(old_view, mock_http(R"JSON({"data":[{"id":"m"}]})JSON"),
                              &err, &top_level_view));
    CHECK(nested_only.size() == 1 && nested_only[0].window_tokens == 262144);
    CHECK(top_level_view.size() == 1 && top_level_view[0].window_tokens == 0);
    CHECK(top_level_view[0].window_source == "NODATA:window-unknown");
    std::cout << "negative control: nested-only="
              << (nested_only.empty() ? 0 : nested_only[0].window_tokens)
              << " old-top-level-view="
              << (top_level_view.empty() ? 0 : top_level_view[0].window_tokens) << "\n";
}

/* ------------- REQ-30-04: deterministic ranking + embeddings ------------- */

void test_discovery_ranking_and_embedding_exclusion() {
    const std::string path = write_scratch("ranking.toml", kDiscoveryToml);
    /* Deliberately unordered, with an embedding published both by type and by
     * id convention. */
    const std::string body = R"JSON({"object":"list","data":[
      {"id":"alpha-embed","type":"embeddings","max_context_length":512},
      {"id":"zeta-chat","context_length":8192},
      {"id":"nomic-embed-text","context_length":2048},
      {"id":"gamma-chat","max_model_len":16384},
      {"id":"beta-chat","context_length":32768}
    ]})JSON";
    const std::string reordered = R"JSON({"object":"list","data":[
      {"id":"beta-chat","context_length":32768},
      {"id":"gamma-chat","max_model_len":16384},
      {"id":"nomic-embed-text","context_length":2048},
      {"id":"zeta-chat","context_length":8192},
      {"id":"alpha-embed","type":"embeddings","max_context_length":512}
    ]})JSON";

    cyber::fleet::ProviderRegistry reg;
    std::string err;
    cyber::fleet::ProviderSpec spec;
    spec.name     = "opencode-go";
    spec.base_url = "https://opencode.example/v1";
    std::vector<cyber::fleet::DiscoveredModel> discovered;
    CHECK(reg.discover_models(spec, mock_http(body), &err, &discovered));

    /* Chat selection keeps the provider's deterministic order but never
     * contains an embedding model (published by type or by id convention). */
    const std::vector<std::string> expected = {"zeta-chat", "gamma-chat", "beta-chat"};
    CHECK(spec.model_ids == expected);
    CHECK(!has_id(spec.model_ids, "alpha-embed"));
    CHECK(!has_id(spec.model_ids, "nomic-embed-text"));

    /* ...but every parsed model keeps its measured window (per-model limits
     * are not lost just because a model is not chat-routable). */
    CHECK(discovered.size() == 5);
    uint64_t embed_window = 0;
    uint64_t nomic_window = 0;
    for (const auto& model : discovered) {
        if (model.id == "alpha-embed") embed_window = model.window_tokens;
        if (model.id == "nomic-embed-text") nomic_window = model.window_tokens;
    }
    CHECK(embed_window == 512);
    CHECK(nomic_window == 2048);

    /* Deterministic: the same payload parsed again yields the same ranking. */
    cyber::fleet::ProviderSpec spec2;
    spec2.name     = "opencode-go";
    spec2.base_url = "https://opencode.example/v1";
    CHECK(reg.discover_models(spec2, mock_http(body), &err));
    CHECK(spec2.model_ids == spec.model_ids);

    /* The provider's own order is preserved (never re-sorted behind the
     * operator's back); only non-chat models are removed. */
    cyber::fleet::ProviderSpec spec3;
    spec3.name     = "opencode-go";
    spec3.base_url = "https://opencode.example/v1";
    CHECK(reg.discover_models(spec3, mock_http(reordered), &err));
    CHECK(spec3.model_ids ==
          std::vector<std::string>({"beta-chat", "gamma-chat", "zeta-chat"}));
    CHECK(!has_id(spec3.model_ids, "alpha-embed"));
    CHECK(!has_id(spec3.model_ids, "nomic-embed-text"));

    /* The limit registry keeps the embedding windows too, while chat
     * selection stays embedding-free. */
    cyber::ctxm::LimitRegistry limits;
    cyber::fleet::ProviderRegistry live;
    CHECK(live.load(path, &err, &limits));
    std::vector<cyber::fleet::WindowDiscovery> report;
    CHECK(live.discover_all(mock_http(body), &err, &report));
    CHECK(limits.limit("opencode-go", "alpha-embed").window_tokens == 512);
    CHECK(limits.limit("opencode-go", "nomic-embed-text").window_tokens == 2048);
    CHECK(limits.limit("opencode-go", "beta-chat").window_tokens == 32768);

    /* Router integration: the discovered surface is what chat selection sees,
     * and ranking is byte-identical across calls. */
    cyber::control::ModelRouter router;
    CHECK(router.load(path, err));
    router.refresh_from(live);
    cyber::control::RouteRequest request;
    request.task_class    = "codegen";
    request.goal_kind     = "code";
    request.context_tokens = 100;
    const auto ranked_a = router.rank(request);
    const auto ranked_b = router.rank(request);
    CHECK(!ranked_a.empty());
    CHECK(ranked_a.size() == ranked_b.size());
    for (size_t i = 0; i < ranked_a.size() && i < ranked_b.size(); ++i) {
        CHECK(ranked_a[i].provider == ranked_b[i].provider);
        CHECK(ranked_a[i].model == ranked_b[i].model);
        CHECK(ranked_a[i].score == ranked_b[i].score);
        CHECK(!contains(ranked_a[i].model, "embed"));
    }
    if (!ranked_a.empty()) {
        CHECK(ranked_a[0].model == "zeta-chat");
        CHECK(contains(ranked_a[0].reason, "window=8192"));
    }
}

/* ------------- REQ-30-04: auth store alias from a fake HOME ------------- */

void test_auth_alias_from_home_store() {
    const fs::path home = scratch_dir() / "home";
    std::error_code ec;
    fs::remove_all(home, ec);
    const fs::path store_dir = home / ".local" / "share" / "opencode";
    fs::create_directories(store_dir, ec);
    const std::string secret = "sk-fake-home-store-key";
    {
        std::ofstream out(store_dir / "auth.json", std::ios::trunc);
        out << "{\"opencode\":{\"type\":\"api\",\"key\":\"" << secret << "\"}}";
    }

    EnvGuard home_guard("HOME");
    EnvGuard xdg_guard("XDG_DATA_HOME");
    EnvGuard path_guard("OPENCODE_AUTH_PATH");
    EnvGuard oc_guard("OPENCODE_API_KEY");
    EnvGuard zen_guard("OPENCODE_ZEN_API_KEY");
    (void)::setenv("HOME", home.c_str(), 1);
    (void)::unsetenv("XDG_DATA_HOME");
    (void)::unsetenv("OPENCODE_AUTH_PATH");
    (void)::unsetenv("OPENCODE_API_KEY");
    (void)::unsetenv("OPENCODE_ZEN_API_KEY");

    CHECK(cyber::auth::default_auth_path() == (store_dir / "auth.json").string());
    const cyber::auth::ImportResult r = cyber::auth::import_opencode_auth();
    CHECK(r.imported == 1);
    CHECK(r.providers.size() == 1 && r.providers[0] == "opencode");
    /* The "opencode" entry feeds both documented names. */
    CHECK(env_value("OPENCODE_API_KEY") == secret);
    CHECK(env_value("OPENCODE_ZEN_API_KEY") == secret);
    /* The result names providers, never the key. */
    CHECK(!contains(r.source, secret));
    CHECK(!contains(r.nodata, secret));
    for (const auto& provider : r.providers) CHECK(!contains(provider, secret));

    /* A second import never overwrites an explicit value. */
    const cyber::auth::ImportResult again = cyber::auth::import_opencode_auth();
    CHECK(again.imported == 0);
    CHECK(again.already_set == 1);

    /* Missing entry: a typed NODATA, never a silent success and never a
     * fabricated key. */
    (void)::unsetenv("OPENCODE_API_KEY");
    (void)::unsetenv("OPENCODE_ZEN_API_KEY");
    {
        std::ofstream out(store_dir / "auth.json", std::ios::trunc);
        out << "{}";
    }
    const cyber::auth::ImportResult empty = cyber::auth::import_opencode_auth();
    CHECK(empty.imported == 0);
    CHECK(empty.nodata == "NODATA:auth-store-empty");
    CHECK(env_value("OPENCODE_API_KEY").empty());
    CHECK(env_value("OPENCODE_ZEN_API_KEY").empty());

    fs::remove_all(home, ec);
}

/* ------------- REQ-30-04: production caller of discover_all ------------- */

void test_model_router_load_runs_live_discovery() {
    /* The shipped path is:
     *   cyberd.cpp:126 ModelRouter::load
     *     -> model_router.cpp:204 discover_provider_models
     *       -> provider_transport.cpp:880 ProviderRegistry::discover_all
     * This test drives ModelRouter::load through the REAL transport against
     * a loopback /models server, so the hook is exercised, not just traced. */
    MockModelsServer server(R"JSON({"object":"list","data":[
      {"id":"embed-model","type":"embeddings","max_context_length":512},
      {"id":"nested-model","limit":{"context":262144}}
    ]})JSON");
    CHECK(server.listening());
    if (!server.listening()) return;

    const std::string toml =
        "[[provider]]\n"
        "name = \"opencode-go\"\n"
        "kind = \"openai_compatible\"\n"
        "base_url = \"" + server.base_url() + "\"\n"
        "api_key_env = \"TEST_PROVIDER_KEY\"\n"
        "model_ids = []\n"
        "context_window_tokens = 0\n"
        "priority = 40\n"
        "enabled = true\n";
    const std::string path = write_scratch("router_e2e.toml", toml);

    EnvGuard key_guard("TEST_PROVIDER_KEY");
    EnvGuard discovery_guard("CYBER_PROVIDER_DISCOVERY");
    (void)::setenv("TEST_PROVIDER_KEY", "sk-e2e-fake", 1);
    (void)::setenv("CYBER_PROVIDER_DISCOVERY", "1", 1);

    cyber::control::ModelRouter router;
    std::string err;
    CHECK(router.load(path, err));
    CHECK(router.loaded());
    CHECK(contains(server.request_line(), "GET /v1/models"));
    CHECK(server.saw_authorization());

    cyber::control::RouteRequest request;
    request.task_class     = "codegen";
    request.goal_kind      = "code";
    request.context_tokens  = 100;
    const auto ranked = router.rank(request);
    CHECK(ranked.size() == 1);
    if (ranked.size() == 1) {
        CHECK(ranked[0].provider == "opencode-go");
        /* The embedding model came FIRST in the payload; it is only excluded
         * because discovery ranks it out of the chat list. */
        CHECK(ranked[0].model == "nested-model");
        CHECK(contains(ranked[0].reason, "window=262144"));
    }
}

/* ------------- context-window discovery field matrix ------------- */

void test_window_field_matrix_and_output_caps() {
    cyber::fleet::ProviderSpec spec;
    spec.name     = "opencode-go";
    spec.kind     = "openai_compatible";
    spec.base_url = "https://opencode.example/v1";

    const std::string body = R"JSON({"object":"list","data":[
      {"id":"flat-context","context_length":131072},
      {"id":"flat-max-context","max_context_length":262144},
      {"id":"flat-max-model-len","max_model_len":32768},
      {"id":"flat-context-window","context_window":65536},
      {"id":"flat-max-input","max_input_tokens":16384},
      {"id":"nested","limit":{"context":200000,"output":8192}},
      {"id":"both","context_length":4000000,"limit":{"context":999999}},
      {"id":"output-only","max_output_tokens":4096},
      {"id":"completion-only","max_completion_tokens":2048},
      {"id":"zero-then-real","context_length":0,"max_context_length":8192},
      {"id":"string-window","context_length":"4000000"}
    ]})JSON";

    cyber::fleet::ProviderRegistry reg;
    std::string err;
    std::vector<cyber::fleet::DiscoveredModel> discovered;
    CHECK(reg.discover_models(spec, mock_http(body), &err, &discovered));
    CHECK(discovered.size() == 11);

    const auto window_source = [&](const std::string& id) {
        const auto* m = model_by_id(discovered, id);
        return m == nullptr ? std::string("NODATA:model-absent") : m->window_source;
    };
    const auto window_tokens = [&](const std::string& id) {
        const auto* m = model_by_id(discovered, id);
        return m == nullptr ? uint64_t{0} : m->window_tokens;
    };
    const auto output_tokens = [&](const std::string& id) {
        const auto* m = model_by_id(discovered, id);
        return m == nullptr ? uint64_t{0} : m->max_output_tokens;
    };
    const auto output_source = [&](const std::string& id) {
        const auto* m = model_by_id(discovered, id);
        return m == nullptr ? std::string("NODATA:model-absent") : m->output_source;
    };

    /* Every real top-level spelling of a context length. */
    CHECK(window_tokens("flat-context") == 131072);
    CHECK(window_source("flat-context") == "models:context_length");
    CHECK(window_tokens("flat-max-context") == 262144);
    CHECK(window_source("flat-max-context") == "models:max_context_length");
    CHECK(window_tokens("flat-max-model-len") == 32768);
    CHECK(window_source("flat-max-model-len") == "models:max_model_len");
    CHECK(window_tokens("flat-context-window") == 65536);
    CHECK(window_source("flat-context-window") == "models:context_window");
    CHECK(window_tokens("flat-max-input") == 16384);
    CHECK(window_source("flat-max-input") == "models:max_input_tokens");

    /* Nested OpenAI-compatible limit object: context AND output. */
    CHECK(window_tokens("nested") == 200000);
    CHECK(window_source("nested") == "models:limit.context");
    CHECK(output_tokens("nested") == 8192);
    CHECK(output_source("nested") == "models:limit.output");

    /* An explicit top-level window always wins over the nested fallback. */
    CHECK(window_tokens("both") == 4000000);
    CHECK(window_source("both") == "models:context_length");

    /* Output/completion caps are recorded, never mistaken for a window. */
    CHECK(window_tokens("output-only") == 0);
    CHECK(window_source("output-only") == "NODATA:window-unknown");
    CHECK(output_tokens("output-only") == 4096);
    CHECK(output_source("output-only") == "models:max_output_tokens");
    CHECK(window_tokens("completion-only") == 0);
    CHECK(output_tokens("completion-only") == 2048);
    CHECK(output_source("completion-only") == "models:max_completion_tokens");
    CHECK(spec.model_windows.count("output-only") == 0);

    /* A zero spelling does not mask a later real field; a numeric string is
     * a real declaration. */
    CHECK(window_tokens("zero-then-real") == 8192);
    CHECK(window_source("zero-then-real") == "models:max_context_length");
    CHECK(window_tokens("string-window") == 4000000);

    std::cout << "window matrix: 5 top-level spellings + nested limit + output caps\n";
}

/* ------------- LM Studio: loaded window beats max ------------- */

void test_lmstudio_loaded_window_preferred() {
    const std::string body = R"JSON({"object":"list","data":[
      {"id":"resident","state":"loaded","loaded_context_length":8192,"max_context_length":32768},
      {"id":"idle","state":"not-loaded","loaded_context_length":0,"max_context_length":65536},
      {"id":"max-only","max_context_length":16384},
      {"id":"loaded-max-fallback","state":"loaded","max_context_length":4096}
    ]})JSON";

    cyber::fleet::ProviderSpec spec;
    spec.name     = "lmstudio";
    spec.kind     = "lmstudio";
    spec.base_url = "http://127.0.0.1:1234/v1";

    std::string seen_url;
    const cyber::fleet::HttpClient http = mock_http(body, &seen_url);
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    std::vector<cyber::fleet::DiscoveredModel> discovered;
    CHECK(reg.discover_models(spec, http, &err, &discovered));
    CHECK(seen_url == "http://127.0.0.1:1234/api/v0/models");

    /* The loaded length is what a request can use, not the model maximum. */
    CHECK(window_of(spec, "resident") == 8192);
    /* Not loaded: loaded_context_length is 0, so max is the honest fallback. */
    CHECK(window_of(spec, "idle") == 65536);
    CHECK(window_of(spec, "max-only") == 16384);
    /* Loaded but no loaded length published: fall back to max. */
    CHECK(window_of(spec, "loaded-max-fallback") == 4096);

    /* Provider aliasing: a spec NAMED lmstudio uses the native surface even
     * when kind is spelled openai_compatible (provider_is_local_spec). */
    cyber::fleet::ProviderSpec alias;
    alias.name     = "lmstudio";
    alias.kind     = "openai_compatible";
    alias.base_url = "http://127.0.0.1:1234/v1/";
    std::string alias_url;
    CHECK(reg.discover_models(alias, mock_http(body, &alias_url), &err));
    CHECK(alias_url == "http://127.0.0.1:1234/api/v0/models");

    /* base_url already at the native surface is not doubled. */
    cyber::fleet::ProviderSpec native;
    native.name     = "lmstudio";
    native.kind     = "lmstudio";
    native.base_url = "http://127.0.0.1:1234/api/v0";
    std::string native_url;
    CHECK(reg.discover_models(native, mock_http(body, &native_url), &err));
    CHECK(native_url == "http://127.0.0.1:1234/api/v0/models");

    /* Provider-wide window: the resident loaded model wins over the widest
     * idle model, so the pipeline cannot over-commit the loaded context. */
    const std::string path = write_scratch("lmstudio_loaded.toml", R"TOML(
[[provider]]
name = "lmstudio"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
model_ids = []
context_window_tokens = 0
priority = 20
enabled = true
)TOML");
    cyber::ctxm::LimitRegistry limits;
    cyber::fleet::ProviderRegistry live;
    CHECK(live.load(path, &err, &limits));
    std::vector<cyber::fleet::WindowDiscovery> report;
    CHECK(live.discover_all(http, &err, &report));
    const auto specs = live.providers();
    CHECK(specs.size() == 1);
    if (specs.size() == 1) {
        CHECK(specs[0].context_window_tokens == 8192);
        CHECK(window_of(specs[0], "resident") == 8192);
        CHECK(window_of(specs[0], "idle") == 65536);
    }
    CHECK(limits.limit("lmstudio", "resident").window_tokens == 8192);
    CHECK(limits.limit("lmstudio", "idle").window_tokens == 65536);
    /* The production wrapper re-merges through set_models() after
     * discover_all(): the loaded preference must survive it, not be replaced
     * by the largest idle model. */
    if (specs.size() == 1) {
        CHECK(live.set_models("lmstudio", specs[0].model_ids, specs[0].model_windows));
        CHECK(live.providers()[0].context_window_tokens == 8192);
    }
    std::cout << "lmstudio: loaded=" << window_of(specs.empty() ? spec : specs[0], "resident")
              << " (max was 32768)\n";
}

/* ------------- Active cloud provider: live 4M window ------------- */

void test_subq_savant_live_window() {
    const std::string path = write_scratch("large_live.toml", R"TOML(
[[provider]]
name = "cloud-large"
kind = "openai_compatible"
base_url = "https://large.example/v1"
model_ids = ["large-4m"]
context_window_tokens = 0
priority = 30
enabled = true
)TOML");
    const std::string body = R"JSON({"object":"list","data":[
      {"id":"large-4m","context_length":4000000,"max_output_tokens":131072}
    ]})JSON";

    cyber::ctxm::LimitRegistry limits;
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err, &limits));
    CHECK(limits.size() == 0);

    std::vector<cyber::fleet::WindowDiscovery> report;
    CHECK(reg.discover_all(mock_http(body), &err, &report));

    const auto specs = reg.providers();
    CHECK(specs.size() == 1);
    if (specs.size() == 1) {
        CHECK(specs[0].context_window_tokens == 4000000);
        CHECK(window_of(specs[0], "large-4m") == 4000000);
    }
    CHECK(limits.size() == 1);
    const auto row = limits.limit("cloud-large", "large-4m");
    CHECK(row.window_tokens == 4000000);
    CHECK(row.nodata_reason.empty());
    CHECK(status_of(report, "large-4m") == "MODEL:models:context_length");
    std::cout << "cloud-large: discovered window=" << row.window_tokens << "\n";
}

/* ------------- Absence and malformed answers are typed ------------- */

void test_window_absence_and_malformed_are_typed() {
    cyber::fleet::ProviderRegistry reg;
    std::string err;

    cyber::fleet::ProviderSpec spec;
    spec.name     = "opencode-go";
    spec.base_url = "https://opencode.example/v1";
    const std::string absent = R"JSON({"data":[
      {"id":"absent"},
      {"id":"zero","context_length":0},
      {"id":"null","context_length":null},
      {"id":"text","context_length":"unknown"},
      {"id":"negative","context_length":-1}
    ]})JSON";
    std::vector<cyber::fleet::DiscoveredModel> discovered;
    CHECK(reg.discover_models(spec, mock_http(absent), &err, &discovered));
    CHECK(discovered.size() == 5);
    for (const auto& model : discovered) {
        CHECK(model.window_tokens == 0);
        CHECK(model.window_source == "NODATA:window-unknown");
        CHECK(model.max_output_tokens == 0);
        CHECK(model.output_source == "NODATA:output-unknown");
    }
    /* Nothing was invented in the provider's window map. */
    CHECK(spec.model_windows.empty());

    /* Truncated JSON: typed protocol error, no crash, no 0 window stored. */
    cyber::fleet::ProviderSpec truncated;
    truncated.name     = "opencode-go";
    truncated.base_url = "https://opencode.example/v1";
    truncated.model_windows["declared"] = 4096;
    CHECK(!reg.discover_models(truncated, mock_http(R"({"data":[)"), &err));
    CHECK(err == "EProtocol:models-json");
    CHECK(truncated.model_windows.size() == 1);
    CHECK(truncated.model_windows.at("declared") == 4096);

    /* Well-formed JSON but no model list. */
    cyber::fleet::ProviderSpec no_list;
    no_list.name     = "opencode-go";
    no_list.base_url = "https://opencode.example/v1";
    CHECK(!reg.discover_models(no_list, mock_http(R"({"data":{}})"), &err));
    CHECK(err == "NODATA:models-list-absent");

    /* Entries exist but none carries a usable id: malformed, not empty. */
    cyber::fleet::ProviderSpec bad_entries;
    bad_entries.name     = "opencode-go";
    bad_entries.base_url = "https://opencode.example/v1";
    CHECK(!reg.discover_models(bad_entries,
                               mock_http(R"({"data":[{"id":123},{"id":""},{}]})"), &err));
    CHECK(err == "EProtocol:models-entries-invalid");
    CHECK(bad_entries.model_windows.empty());

    /* A genuinely empty list is not an error and keeps the declared surface. */
    cyber::fleet::ProviderSpec empty_list;
    empty_list.name     = "opencode-go";
    empty_list.base_url = "https://opencode.example/v1";
    empty_list.model_ids = {"declared"};
    empty_list.model_windows["declared"] = 4096;
    CHECK(reg.discover_models(empty_list, mock_http(R"({"data":[]})"), &err));
    CHECK(empty_list.model_ids.size() == 1 && empty_list.model_ids[0] == "declared");
    CHECK(window_of(empty_list, "declared") == 4096);
    std::cout << "absence/malformed: typed NODATA and EProtocol, never 0-as-window\n";
}

/* ------------- Live discovery overrides a stale cached value ------------- */

void test_live_window_overrides_stale_cache() {
    cyber::fleet::ProviderRegistry reg;
    std::string err;

    cyber::fleet::ProviderSpec spec;
    spec.name     = "opencode-go";
    spec.base_url = "https://opencode.example/v1";
    spec.model_windows["m"] = 1024; /* stale cache */
    std::vector<cyber::fleet::DiscoveredModel> discovered;
    CHECK(reg.discover_models(spec, mock_http(R"({"data":[{"id":"m","context_length":131072}]})"),
                              &err, &discovered));
    CHECK(window_of(spec, "m") == 131072);

    const std::string path = write_scratch("stale_cache.toml", R"TOML(
[[provider]]
name = "opencode-go"
kind = "openai_compatible"
base_url = "https://opencode.example/v1"
model_ids = ["m"]
context_window_tokens = 1024
model_windows."m" = 1024
priority = 40
enabled = true
)TOML");
    cyber::ctxm::LimitRegistry limits;
    cyber::fleet::ProviderRegistry live;
    CHECK(live.load(path, &err, &limits));
    CHECK(limits.limit("opencode-go", "m").window_tokens == 1024);

    std::vector<cyber::fleet::WindowDiscovery> report;
    CHECK(live.discover_all(mock_http(R"({"data":[{"id":"m","context_length":131072}]})"),
                            &err, &report));
    const auto specs = live.providers();
    CHECK(specs.size() == 1);
    if (specs.size() == 1) {
        CHECK(window_of(specs[0], "m") == 131072);
        CHECK(specs[0].context_window_tokens == 131072);
    }
    CHECK(limits.limit("opencode-go", "m").window_tokens == 131072);
    CHECK(status_of(report, "m") == "MODEL:models:context_length");
    std::cout << "stale cache: 1024 -> live 131072\n";
}

/* ===================== G06 sibling-retry evidence =====================
 *
 * ProviderPool retries a failed dispatch on another ranked (provider, model)
 * choice. sibling_retry_verified() is the G06 evidence and is true ONLY when
 * a FAILED attempt on one provider was followed by a SUCCESSFUL retry on a
 * DIFFERENT model of the SAME provider. These are the three measurements the
 * gate reads, driven through an injected mock transport (PoolExecutor):
 *   - busy/rate-limited primary -> sibling succeeds   => true
 *   - every sibling fails                            => false, typed failure
 *   - primary succeeds first try                     => false (negative control)
 * The flag is process-wide, so each case resets it first.
 * ===================================================================== */
const char* kSiblingRetryToml = R"TOML(
[[provider]]
name = "mock"
kind = "openai_compatible"
base_url = "https://mock.invalid/v1"
api_key_env = "TEST_PROVIDER_KEY"
model_ids = ["model-a", "model-b", "model-c"]
context_window_tokens = 4000000
priority = 50
enabled = true
)TOML";

struct RetryRig {
    cyber::fleet::ProviderRegistry       registry;
    cyber::control::ModelRouter           router;
    cyber::tune::TunableRegistry         tunables;
};

bool setup_retry_rig(RetryRig& rig, const std::string& config_body) {
    const std::string config = write_temp("sibling_retry", config_body);
    std::string       err;
    if (!rig.registry.load(config, &err)) {
        std::cerr << "registry load failed: " << err << "\n";
        return false;
    }
    if (!rig.router.load(config, err)) {
        std::cerr << "router load failed: " << err << "\n";
        return false;
    }
    return true;
}

cyber::fleet::PoolDispatch make_retry_dispatch(const std::string& id) {
    cyber::fleet::PoolDispatch d;
    d.id             = id;
    d.task_class     = "reasoning";
    d.prompt_sha     = "sha256:" + id;
    d.context_tokens = 1000;
    return d;
}

/* Inject the transport: model-a is busy (429), the sibling models answer.
 * failure_by_model holds only the models that must FAIL. */
cyber::fleet::PoolExecutor retry_executor(
    const std::map<std::string, std::string>& failure_by_model,
    std::map<std::string, size_t>*            calls) {
    return [failure_by_model, calls](const cyber::fleet::PoolDispatch& d,
                                     const std::string& provider,
                                     const std::string& model) {
        if (calls != nullptr) ++(*calls)[provider + "/" + model];
        cyber::fleet::PoolResult r;
        r.id         = d.id;
        r.provider   = provider;
        r.model      = model;
        r.output_sha = d.prompt_sha + ":" + provider + "/" + model;
        r.elapsed_ms = 1;
        const auto it = failure_by_model.find(model);
        if (it != failure_by_model.end()) {
            r.ok     = false;
            r.reason = it->second;
        } else {
            r.ok     = true;
            r.reason = "ok";
        }
        return r;
    };
}

cyber::fleet::PoolLimits retry_limits() {
    cyber::fleet::PoolLimits limits;
    limits.max_concurrent_per_provider = {{"mock", 3}};
    limits.max_total                  = 8;
    return limits;
}

/* Busy/rate-limited primary retries ONCE on a sibling and succeeds. The
 * measured flag is true and the failed reason is recorded, never dropped. */
void test_sibling_retry_on_rate_limit() {
    using cyber::fleet::ProviderPoolRuntime;
    RetryRig rig;
    CHECK(setup_retry_rig(rig, kSiblingRetryToml));
    ProviderPoolRuntime::reset_for_test();
    CHECK(!ProviderPoolRuntime::sibling_retry_verified());

    cyber::fleet::ProviderPool pool(rig.registry, rig.router, retry_limits(), &rig.tunables);
    std::map<std::string, size_t> calls;
    const auto results = pool.dispatch_all(
        {make_retry_dispatch("sib429")},
        retry_executor({{"model-a", "EHttp:429"}}, &calls));

    std::cout << "\nG06 sibling retry: model-a busy (429), model-b serves\n";
    CHECK(results.size() == 1);
    if (results.size() == 1) {
        const auto& r = results[0];
        CHECK(r.ok);
        CHECK(r.attempts == 2);
        CHECK(r.model == "model-b");
        /* The typed failure that caused the retry is still in the record. */
        CHECK(r.attempt_log.find("model-a:EHttp:429") != std::string::npos);
        CHECK(calls["mock/model-a"] == 1);
        CHECK(calls["mock/model-b"] == 1);
        CHECK(calls["mock/model-c"] == 0);
    }
    CHECK(ProviderPoolRuntime::sibling_retry_verified());
}

/* Every sibling fails: the flag must stay false and the result is the typed
 * all-models-failed absence, not a pass. */
void test_no_sibling_evidence_when_all_fail() {
    using cyber::fleet::ProviderPoolRuntime;
    RetryRig rig;
    CHECK(setup_retry_rig(rig, kSiblingRetryToml));
    ProviderPoolRuntime::reset_for_test();

    cyber::fleet::ProviderPool pool(rig.registry, rig.router, retry_limits(), &rig.tunables);
    std::map<std::string, size_t> calls;
    const auto results = pool.dispatch_all(
        {make_retry_dispatch("allfail")},
        retry_executor({{"model-a", "EHttp:429"},
                        {"model-b", "EHttp:429"},
                        {"model-c", "EHttp:429"}},
                       &calls));

    std::cout << "\nG06 negative control: every sibling 429s, no retry evidence\n";
    CHECK(results.size() == 1);
    if (results.size() == 1) {
        CHECK(!results[0].ok);
        CHECK(results[0].attempts == 3);
        CHECK(results[0].reason == "NODATA:all-models-failed");
    }
    CHECK(calls["mock/model-a"] == 1);
    CHECK(calls["mock/model-b"] == 1);
    CHECK(calls["mock/model-c"] == 1);
    CHECK(!ProviderPoolRuntime::sibling_retry_verified());
}

/* CW_36_14: a billing/spend-cap 429 is provider-fatal: one attempt, no sibling
 * retry, and the typed spend-cap reason is preserved. */
void test_spend_cap_429_no_retry() {
    using cyber::fleet::ProviderPoolRuntime;
    RetryRig rig;
    CHECK(setup_retry_rig(rig, kSiblingRetryToml));
    ProviderPoolRuntime::reset_for_test();

    cyber::fleet::ProviderPool pool(rig.registry, rig.router, retry_limits(), &rig.tunables);
    std::map<std::string, size_t> calls;
    const auto results = pool.dispatch_all(
        {make_retry_dispatch("spend429")},
        retry_executor({{"model-a",
                         "NODATA:enforced_spend_limit_reached:http-429:no-retry"}},
                       &calls));
    CHECK(results.size() == 1);
    if (results.size() == 1) {
        const auto& r = results[0];
        CHECK(!r.ok);
        CHECK(r.attempts == 1);
        CHECK(r.model == "model-a");
        CHECK(r.reason.find("NODATA:enforced_spend_limit_reached") != std::string::npos);
    }
    CHECK(calls["mock/model-a"] == 1);
    CHECK(calls["mock/model-b"] == 0);
    CHECK(!ProviderPoolRuntime::sibling_retry_verified());
}

/* Negative control: a first-try success is not a retry and must not set the
 * evidence flag. */
void test_no_retry_when_primary_succeeds() {
    using cyber::fleet::ProviderPoolRuntime;
    RetryRig rig;
    CHECK(setup_retry_rig(rig, kSiblingRetryToml));
    ProviderPoolRuntime::reset_for_test();

    cyber::fleet::ProviderPool pool(rig.registry, rig.router, retry_limits(), &rig.tunables);
    std::map<std::string, size_t> calls;
    const auto results =
        pool.dispatch_all({make_retry_dispatch("firstok")}, retry_executor({}, &calls));

    std::cout << "\nG06 negative control: primary serves first try, no retry evidence\n";
    CHECK(results.size() == 1);
    if (results.size() == 1) {
        CHECK(results[0].ok);
        CHECK(results[0].attempts == 1);
        CHECK(results[0].model == "model-a");
    }
    CHECK(calls["mock/model-a"] == 1);
    CHECK(!ProviderPoolRuntime::sibling_retry_verified());
}

/* The same measurement through the persisted G06 state file the gate reads:
 * a real sibling retry is written as true, and read back as true. */
void test_sibling_retry_state_roundtrip() {
    using cyber::fleet::ProviderPoolRuntime;
    RetryRig rig;
    CHECK(setup_retry_rig(rig, kSiblingRetryToml));
    ProviderPoolRuntime::reset_for_test();
    ProviderPoolRuntime::register_llm_site("test.registry.sibling");

    cyber::fleet::ProviderPool pool(rig.registry, rig.router, retry_limits(), &rig.tunables);
    const auto results = pool.dispatch_all({make_retry_dispatch("persist")},
                                           retry_executor({{"model-a", "EHttp:503"}}, nullptr));
    CHECK(results.size() == 1 && results[0].ok);
    CHECK(ProviderPoolRuntime::sibling_retry_verified());

    std::error_code ec;
    static const test_support::ScratchRoot scratch;
    fs::path        dir = scratch / "g06_provider_b114";
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    const std::string db = (dir / "control.db").string();

    std::string state_err;
    CHECK(cyber::fleet::persist_provider_runtime_state(db, &state_err));
    std::size_t sites           = 0;
    bool        sibling         = false;
    CHECK(cyber::fleet::read_provider_runtime_state(db, &sites, &sibling, &state_err));
    CHECK(sites == 1);
    CHECK(sibling);
    /* The gate artifact, in scratch and never in .cyber: exactly the two
     * fields produce_g06() copies out of provider_runtime.json. */
    {
        const fs::path    artifact = dir / "provider.json";
        std::ofstream     out(artifact, std::ios::trunc);
        out << "{\"llm_sites_via_provider_pool\":" << sites
            << ",\"sibling_retry_verified\":" << (sibling ? "true" : "false") << "}\n";
        CHECK(out.good());
        std::cout << "G06 provider.json: " << artifact.string() << "\n";
    }
    std::cout << "G06 state readback: sites=" << sites
              << " sibling_retry_verified=" << (sibling ? "true" : "false")
              << " state=" << cyber::fleet::provider_runtime_state_path(db) << "\n";
}

/* ===================== runtime capability matrix ===================== */

const char* kCapabilityMatrixToml = R"TOML(
[[provider]]
name = "cloud"
kind = "openai_compatible"
base_url = "https://cloud.example/v1"
model_ids = ["cloud-large"]
context_window_tokens = 4000000
priority = 30
enabled = true
supports_tools = true
supports_streaming = true
supports_json_mode = true
supports_system_prompt = true
locality = "cloud"
cost_per_mtok_in = 0.5
cost_per_mtok_out = 2.0
rpm = 60
supports_reasoning_effort = true
allowed_reasoning_efforts = ["low", "high", "max"]

[[provider]]
name = "lmstudio"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
model_ids = ["resident", "idle"]
context_window_tokens = 8192
model_windows."resident" = 8192
priority = 20
enabled = true
supports_tools = false
locality = "local"
model_caps."idle".supports_tools = true
)TOML";

std::string read_text_file(const std::string& path) {
    std::ifstream in(path);
    std::ostringstream buffer;
    buffer << in.rdbuf();
    return buffer.str();
}

void test_capability_matrix_from_config() {
    const std::string path = write_scratch("cap_matrix.toml", kCapabilityMatrixToml);
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));

    const cyber::fleet::CapabilityMatrix matrix = reg.capability_matrix();
    CHECK(matrix.size() == 3); /* cloud/1 model + lmstudio/2 models */

    const auto* cloud = matrix.find("cloud", "cloud-large");
    CHECK(cloud != nullptr);
    if (cloud != nullptr) {
        CHECK(cloud->context_window.has_value() && *cloud->context_window == 4000000);
        CHECK(cloud->supports_tools.has_value() && *cloud->supports_tools);
        CHECK(cloud->supports_streaming.has_value() && *cloud->supports_streaming);
        CHECK(cloud->supports_json_mode.has_value() && *cloud->supports_json_mode);
        CHECK(cloud->supports_system_prompt.has_value() && *cloud->supports_system_prompt);
        CHECK(cloud->locality == cyber::fleet::ModelLocality::Cloud);
        CHECK(cloud->cost_per_mtok_in.has_value() && *cloud->cost_per_mtok_in == 0.5);
        CHECK(cloud->cost_per_mtok_out.has_value() && *cloud->cost_per_mtok_out == 2.0);
        CHECK(cloud->rpm.has_value() && *cloud->rpm == 60);
        CHECK(cloud->reasoning_efforts.has_value());
        if (cloud->reasoning_efforts.has_value()) {
            CHECK(std::find(cloud->reasoning_efforts->begin(),
                            cloud->reasoning_efforts->end(), "max") !=
                  cloud->reasoning_efforts->end());
        }
        CHECK(cloud->state("tools") == "true");
        CHECK(cloud->satisfies("tools", nullptr));
    }

    /* Provider-wide declaration applies to every model; a per-model entry
     * overrides it. Absence stays NODATA. */
    const auto* resident = matrix.find("lmstudio", "resident");
    CHECK(resident != nullptr);
    if (resident != nullptr) {
        CHECK(resident->supports_tools.has_value() && !*resident->supports_tools);
        CHECK(resident->locality == cyber::fleet::ModelLocality::Local);
        CHECK(!resident->supports_streaming.has_value());
        CHECK(resident->state("streaming") ==
              "NODATA:capability-unknown:streaming");
        std::string reason;
        CHECK(!resident->satisfies("tools", &reason));
        CHECK(reason == "NODATA:capability-absent:tools");
        CHECK(!resident->satisfies("streaming", &reason));
        CHECK(reason == "NODATA:capability-unknown:streaming");
    }
    const auto* idle = matrix.find("lmstudio", "idle");
    CHECK(idle != nullptr);
    if (idle != nullptr) {
        CHECK(idle->supports_tools.has_value() && *idle->supports_tools);
        CHECK(idle->context_window.has_value() && *idle->context_window == 8192);
    }

    /* A pair that was never loaded is an all-unknown row, never a guessed one. */
    const cyber::fleet::ModelCapabilities missing = reg.capability("ghost", "m");
    CHECK(missing.provider == "ghost" && missing.model == "m");
    CHECK(missing.state("tools") == "NODATA:capability-unknown:tools");
    CHECK(missing.locality == cyber::fleet::ModelLocality::Unknown);
    std::cout << "capability matrix: config discovery + per-model override + NODATA\n";
}

/* Both provider shapes go through the SAME discovery path with a mock
 * transport (no network): the matrix is the only difference. */
void test_capability_matrix_both_provider_shapes() {
    const std::string path = write_scratch("cap_shapes.toml", R"TOML(
[[provider]]
name = "cloud-oa"
kind = "openai_compatible"
base_url = "https://cloud.example/v1"
model_ids = []
context_window_tokens = 0
priority = 30
enabled = true
locality = "cloud"

[[provider]]
name = "lmstudio"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
model_ids = []
context_window_tokens = 0
priority = 20
enabled = true
)TOML");

    const std::string body = R"JSON({"data":[
      {"id":"m1","context_length":131072,"loaded_context_length":8192,"state":"loaded"}
    ]})JSON";

    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));
    std::vector<cyber::fleet::WindowDiscovery> report;
    CHECK(reg.discover_all(mock_http(body), &err, &report));

    const cyber::fleet::CapabilityMatrix matrix = reg.capability_matrix();
    const auto* cloud = matrix.find("cloud-oa", "m1");
    const auto* local = matrix.find("lmstudio", "m1");
    CHECK(cloud != nullptr && local != nullptr);
    if (cloud != nullptr) {
        CHECK(cloud->context_window.has_value() && *cloud->context_window == 131072);
        CHECK(cloud->locality == cyber::fleet::ModelLocality::Cloud);
        /* Capabilities the provider never declared are typed absence. */
        CHECK(cloud->state("tools") == "NODATA:capability-unknown:tools");
    }
    if (local != nullptr) {
        /* The loaded window is what a local request can use. */
        CHECK(local->context_window.has_value() && *local->context_window == 8192);
        CHECK(local->locality == cyber::fleet::ModelLocality::Local);
    }
    std::cout << "capability matrix: subq window="
              << (cloud && cloud->context_window ? *cloud->context_window : 0)
              << " lmstudio loaded window="
              << (local && local->context_window ? *local->context_window : 0) << "\n";
}

void test_capability_matrix_persistence() {
    const std::string path = write_scratch("cap_persist.toml", kCapabilityMatrixToml);
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));

    cyber::fleet::CapabilityMatrix matrix = reg.capability_matrix();
    matrix.set_version(7);
    const std::string db = (scratch_dir() / "control" / "control.db").string();
    CHECK(cyber::fleet::persist_capability_matrix(matrix, db, &err));
    const std::string file = cyber::fleet::capability_matrix_path(db);
    CHECK(fs::exists(file));

    const std::string text = read_text_file(file);
    CHECK(contains(text, "\"schema\":\"cyber.provider_capabilities/1\""));
    CHECK(contains(text, "\"head\":{\"version\":7"));
    CHECK(contains(text, "\"supports_streaming\":null"));
    CHECK(contains(text, "\"unknown\":["));

    cyber::fleet::CapabilityMatrix back;
    CHECK(cyber::fleet::load_capability_matrix(db, &back, &err));
    CHECK(back.version() == 7);
    CHECK(back.size() == matrix.size());
    const auto* before = matrix.find("cloud", "cloud-large");
    const auto* after  = back.find("cloud", "cloud-large");
    CHECK(before != nullptr && after != nullptr);
    if (before != nullptr && after != nullptr) {
        CHECK(before->supports_tools == after->supports_tools);
        CHECK(before->context_window == after->context_window);
        CHECK(before->locality == after->locality);
        CHECK(before->cost_per_mtok_out == after->cost_per_mtok_out);
        CHECK(before->reasoning_efforts == after->reasoning_efforts);
    }
    /* Unknown stays unknown after a round trip: never promoted to true. */
    const auto* local_before = matrix.find("lmstudio", "resident");
    const auto* local_after  = back.find("lmstudio", "resident");
    CHECK(local_before != nullptr && local_after != nullptr);
    if (local_before != nullptr && local_after != nullptr) {
        CHECK(local_after->supports_streaming == local_before->supports_streaming);
        CHECK(!local_after->supports_streaming.has_value());
    }

    /* A foreign/stale schema is refused, not merged. */
    cyber::fleet::CapabilityMatrix foreign;
    CHECK(!foreign.from_json(
        "{\"schema\":\"other.schema/9\",\"head\":{\"version\":1},\"models\":[]}", &err));
    CHECK(err == "NODATA:capability-matrix-schema-unknown");
    CHECK(foreign.size() == 0);
    CHECK(!foreign.from_json("{\"schema\":\"cyber.provider_capabilities/1\"}", &err));
    CHECK(err == "NODATA:capability-matrix-head-absent");
    std::cout << "capability matrix persisted: " << file << "\n";
}

/* ================= runtime capability probing ================= */

const char* kProbeToml = R"TOML(
[routing]
probe_capabilities = true

[[provider]]
name = "mock"
kind = "openai_compatible"
base_url = "http://127.0.0.1:9/v1"
model_ids = ["probe-model"]
context_window_tokens = 32768
priority = 10
enabled = true
)TOML";

std::string probe_capability_of(const cyber::fleet::ProbeRequest& request) {
    if (contains(request.body, "\"tools\"")) return "tools";
    if (contains(request.body, "\"response_format\"")) return "json_mode";
    if (contains(request.body, "\"stream\":true")) return "streaming";
    if (contains(request.body, "\"role\":\"system\"")) return "system_prompt";
    return "unknown";
}

cyber::fleet::ProbeTransport scripted_probe(
    const std::function<cyber::fleet::HttpResponse(const cyber::fleet::ProbeRequest&)>& handler,
    std::vector<cyber::fleet::ProbeRequest>* seen = nullptr) {
    return [handler, seen](const cyber::fleet::ProbeRequest& request) {
        if (seen != nullptr) seen->push_back(request);
        return handler(request);
    };
}

void test_capability_probe_supported() {
    const std::string path = write_scratch("probe_supported.toml", kProbeToml);
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));
    CHECK(reg.probe_capabilities_enabled());

    std::vector<cyber::fleet::ProbeRequest> seen;
    const auto transport = scripted_probe(
        [](const cyber::fleet::ProbeRequest&) {
            return cyber::fleet::HttpResponse{
                200, R"({"id":"x","choices":[{"message":{"role":"assistant","content":"pong"}}]})"};
        },
        &seen);
    std::vector<cyber::fleet::CapabilityProbe> report;
    CHECK(reg.discover_capabilities(transport, {}, &report, &err));
    CHECK(seen.size() == 4);
    CHECK(report.size() == 4);
    for (const auto& request : seen) {
        CHECK(request.method == "POST");
        CHECK(contains(request.url, "/chat/completions"));
        CHECK(contains(request.body, "\"max_tokens\":1"));
        CHECK(contains(request.body, "\"probe-model\""));
    }

    const cyber::fleet::ModelCapabilities row = reg.capability("mock", "probe-model");
    CHECK(row.supports_tools.has_value() && *row.supports_tools);
    CHECK(row.supports_json_mode.has_value() && *row.supports_json_mode);
    CHECK(row.supports_system_prompt.has_value() && *row.supports_system_prompt);
    CHECK(row.supports_streaming.has_value() && *row.supports_streaming);
    for (const char* capability : {"tools", "json_mode", "system_prompt", "streaming"}) {
        CHECK(row.state(capability) == "true");
        CHECK(row.evidence.count(capability) == 1);
        CHECK(contains(row.evidence.at(capability), "http-200"));
        CHECK(contains(row.evidence.at(capability), "dialect="));
    }
    std::cout << "probe supported: 4 capabilities measured, evidence="
              << row.evidence.at("tools") << "\n";
}

void test_capability_probe_unsupported() {
    const std::string path = write_scratch("probe_unsupported.toml", kProbeToml);
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));

    std::vector<cyber::fleet::ProbeRequest> seen;
    const auto transport = scripted_probe(
        [](const cyber::fleet::ProbeRequest& request) {
            const std::string capability = probe_capability_of(request);
            std::string message = capability + " is not supported for this model";
            if (capability == "tools") message = "tools are not supported";
            if (capability == "json_mode") message = "response_format is not supported";
            if (capability == "system_prompt") message = "system role is not supported";
            if (capability == "streaming") message = "stream is not supported";
            return cyber::fleet::HttpResponse{
                400, "{\"error\":{\"code\":\"invalid_request_error\",\"message\":\"" +
                         message + "\"}}"};
        },
        &seen);
    std::vector<cyber::fleet::CapabilityProbe> report;
    CHECK(reg.discover_capabilities(transport, {}, &report, &err));
    CHECK(seen.size() == 4);

    const cyber::fleet::ModelCapabilities row = reg.capability("mock", "probe-model");
    for (const char* capability : {"tools", "json_mode", "system_prompt", "streaming"}) {
        CHECK(row.state(capability) == "false");
        CHECK(row.evidence.count(capability) == 1);
        CHECK(contains(row.evidence.at(capability), "http-400"));
        CHECK(contains(row.evidence.at(capability), "invalid_request_error"));
    }
    CHECK(row.supports_tools.has_value() && !*row.supports_tools);
    std::cout << "probe unsupported: explicit 400 rejection recorded as false, evidence="
              << row.evidence.at("tools") << "\n";
}

void test_capability_probe_inconclusive() {
    {
        const std::string path = write_scratch("probe_429.toml", kProbeToml);
        cyber::fleet::ProviderRegistry reg;
        std::string err;
        CHECK(reg.load(path, &err));
        std::vector<cyber::fleet::ProbeRequest> seen;
        const auto transport = scripted_probe(
            [](const cyber::fleet::ProbeRequest&) {
                return cyber::fleet::HttpResponse{
                    429, R"({"error":{"code":"rate_limit_exceeded","message":"slow down"}})"};
            },
            &seen);
        std::vector<cyber::fleet::CapabilityProbe> report;
        CHECK(reg.discover_capabilities(transport, {}, &report, &err));
        /* Circuit breaker: one 429 stops the provider instead of hammering. */
        CHECK(seen.size() == 1);
        const cyber::fleet::ModelCapabilities row = reg.capability("mock", "probe-model");
        CHECK(!row.supports_tools.has_value());
        CHECK(row.state("tools").rfind("NODATA:probe-inconclusive:rate-limit:http-429", 0) == 0);
        CHECK(row.state("json_mode") == "NODATA:capability-unknown:json_mode");
    }
    {
        const std::string path = write_scratch("probe_timeout.toml", kProbeToml);
        cyber::fleet::ProviderRegistry reg;
        std::string err;
        CHECK(reg.load(path, &err));
        const auto transport = scripted_probe(
            [](const cyber::fleet::ProbeRequest&) { return cyber::fleet::HttpResponse{0, ""}; });
        CHECK(reg.discover_capabilities(transport, {}, nullptr, &err));
        const cyber::fleet::ModelCapabilities row = reg.capability("mock", "probe-model");
        CHECK(!row.supports_tools.has_value());
        CHECK(row.state("tools").rfind(
                  "NODATA:probe-inconclusive:transport-or-timeout", 0) == 0);
        CHECK(row.state("tools") != "false");
    }
    std::cout << "probe inconclusive: 429/timeout stay NODATA, never false\n";
}

void test_capability_probe_disabled() {
    const std::string path = write_scratch("probe_disabled.toml", R"TOML(
[[provider]]
name = "mock"
kind = "openai_compatible"
base_url = "http://127.0.0.1:9/v1"
model_ids = ["probe-model"]
context_window_tokens = 32768
priority = 10
enabled = true
)TOML");
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));
    CHECK(!reg.probe_capabilities_enabled());

    std::size_t calls = 0;
    const auto transport = [&calls](const cyber::fleet::ProbeRequest&) {
        ++calls;
        return cyber::fleet::HttpResponse{200, "{}"};
    };
    std::vector<cyber::fleet::CapabilityProbe> report;
    CHECK(!reg.discover_capabilities(transport, {}, &report, &err));
    CHECK(err == "NODATA:probe-disabled");
    CHECK(calls == 0);
    CHECK(report.empty());

    const cyber::fleet::ModelCapabilities row = reg.capability("mock", "probe-model");
    for (const char* capability : {"tools", "json_mode", "system_prompt", "streaming"}) {
        CHECK(row.state(capability) ==
              std::string("NODATA:capability-unknown:") + capability);
    }
    std::cout << "probe disabled: zero requests, everything NODATA\n";
}

void test_capability_probe_never_overwrites_declaration() {
    const std::string path = write_scratch("probe_declared.toml", R"TOML(
[routing]
probe_capabilities = true

[[provider]]
name = "mock"
kind = "openai_compatible"
base_url = "http://127.0.0.1:9/v1"
model_ids = ["probe-model"]
supports_tools = false
priority = 10
enabled = true
)TOML");
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));

    std::vector<cyber::fleet::ProbeRequest> seen;
    const auto transport = scripted_probe(
        [](const cyber::fleet::ProbeRequest&) {
            return cyber::fleet::HttpResponse{200, "{}"};
        },
        &seen);
    CHECK(reg.discover_capabilities(transport, {}, nullptr, &err));
    CHECK(seen.size() == 3); /* tools was declared: never probed */
    for (const auto& request : seen) {
        CHECK(probe_capability_of(request) != "tools");
    }
    const cyber::fleet::ModelCapabilities row = reg.capability("mock", "probe-model");
    CHECK(row.supports_tools.has_value() && !*row.supports_tools);
}

void test_lmstudio_discovery_fills_context_window() {
    const std::string path = write_scratch("lmstudio_probe.toml", R"TOML(
[[provider]]
name = "lmstudio"
kind = "lmstudio"
base_url = "http://127.0.0.1:1234/v1"
model_ids = []
context_window_tokens = 0
priority = 20
enabled = true
)TOML");
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));

    const std::string body = R"JSON({"data":[
      {"id":"qwen","max_context_length":32768,"loaded_context_length":16384,"state":"loaded"},
      {"id":"idle","max_context_length":65536,"state":"not-loaded"}
    ]})JSON";
    std::vector<cyber::fleet::WindowDiscovery> report;
    CHECK(reg.discover_all(mock_http(body), &err, &report));

    const cyber::fleet::CapabilityMatrix matrix = reg.capability_matrix();
    const auto* loaded = matrix.find("lmstudio", "qwen");
    const auto* idle = matrix.find("lmstudio", "idle");
    CHECK(loaded != nullptr && idle != nullptr);
    if (loaded != nullptr) {
        /* The resident model's loaded window is what a request can use. */
        CHECK(loaded->context_window.has_value() && *loaded->context_window == 16384);
    }
    if (idle != nullptr) {
        CHECK(idle->context_window.has_value() && *idle->context_window == 65536);
    }
    std::cout << "lmstudio discovery: loaded window="
              << (loaded && loaded->context_window ? *loaded->context_window : 0)
              << " idle max=" << (idle && idle->context_window ? *idle->context_window : 0)
              << "\n";
}

void test_capability_probe_persistence_roundtrip() {
    const std::string path = write_scratch("probe_persist.toml", kProbeToml);
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));

    const auto transport = scripted_probe(
        [](const cyber::fleet::ProbeRequest&) {
            return cyber::fleet::HttpResponse{200, "{}"};
        });
    const std::string db = (scratch_dir() / "probe_control" / "control.db").string();
    cyber::fleet::CapabilityProbeOptions options;
    options.persist_db_path = db;
    CHECK(reg.discover_capabilities(transport, options, nullptr, &err));

    const std::string file = cyber::fleet::capability_matrix_path(db);
    CHECK(fs::exists(file));
    const std::string text = read_text_file(file);
    CHECK(contains(text, "\"evidence\":{"));
    CHECK(contains(text, "\"tools\":\"http-200"));

    cyber::fleet::CapabilityMatrix back;
    CHECK(cyber::fleet::load_capability_matrix(db, &back, &err));
    const cyber::fleet::CapabilityMatrix current = reg.capability_matrix();
    const auto* before = current.find("mock", "probe-model");
    const auto* after = back.find("mock", "probe-model");
    CHECK(before != nullptr && after != nullptr);
    if (before != nullptr && after != nullptr) {
        CHECK(before->evidence == after->evidence);
        CHECK(before->supports_tools == after->supports_tools);
        CHECK(before->supports_streaming == after->supports_streaming);
        CHECK(after->supports_tools.has_value() && *after->supports_tools);
    }
    std::cout << "probe persistence: evidence round-trips through " << file << "\n";
}

/* Regression for the capability-matrix build: a model that has NO
 * provider-wide window, NO per-model window, a per-model override AND probe
 * evidence must produce a row without dereferencing an absent window. Every
 * absent field stays typed absence; the override and evidence are still
 * carried. */
void test_capability_matrix_no_window_with_override_and_evidence() {
    const std::string path = write_scratch("cap_no_window.toml", R"TOML(
[routing]
probe_capabilities = true

[[provider]]
name = "nowin"
kind = "openai_compatible"
base_url = "http://127.0.0.1:9/v1"
model_ids = ["m-nowin", "m-windowed"]
context_window_tokens = 0
priority = 10
enabled = true
model_windows."m-windowed" = 4096
model_caps."m-nowin".supports_tools = true
model_caps."m-nowin".locality = "cloud"
)TOML");
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));

    /* No window anywhere: typed absence, never 0 or a guessed value. */
    cyber::fleet::ModelCapabilities row = reg.capability("nowin", "m-nowin");
    CHECK(!row.context_window.has_value());
    CHECK(row.state("context") == "NODATA:capability-unknown:context_window");
    std::string reason;
    CHECK(!row.satisfies("context_window", &reason));
    CHECK(reason == "NODATA:capability-unknown:context_window");
    /* The per-model override is what the row carries. */
    CHECK(row.supports_tools.has_value() && *row.supports_tools);
    CHECK(row.locality == cyber::fleet::ModelLocality::Cloud);
    /* A sibling's declared window is per-model: it never leaks across. */
    const cyber::fleet::ModelCapabilities sibling = reg.capability("nowin", "m-windowed");
    CHECK(sibling.context_window.has_value() && *sibling.context_window == 4096);

    /* Probe evidence lands on the same windowless row: the matrix build reads
     * evidence and window independently. */
    const auto transport = scripted_probe(
        [](const cyber::fleet::ProbeRequest&) {
            return cyber::fleet::HttpResponse{200, "{}"};
        });
    CHECK(reg.discover_capabilities(transport, {}, nullptr, &err));
    row = reg.capability("nowin", "m-nowin");
    CHECK(!row.context_window.has_value());
    CHECK(!row.evidence.empty());
    CHECK(row.evidence.count("tools") == 0); /* declared: never probed */
    CHECK(row.state("tools") == "true");

    /* The whole matrix builds and round-trips with the windowless row. */
    const cyber::fleet::CapabilityMatrix matrix = reg.capability_matrix();
    const auto* found = matrix.find("nowin", "m-nowin");
    CHECK(found != nullptr);
    if (found != nullptr) {
        CHECK(!found->context_window.has_value());
        CHECK(found->evidence == row.evidence);
    }
    cyber::fleet::CapabilityMatrix back;
    CHECK(back.from_json(matrix.to_json(), &err));
    const auto* after = back.find("nowin", "m-nowin");
    CHECK(after != nullptr);
    if (after != nullptr) {
        CHECK(!after->context_window.has_value());
        CHECK(after->evidence == row.evidence);
    }
    std::cout << "capability matrix: no window + override + evidence row builds\n";
}

void test_plan36_capabilities_and_roundtrip() {
    const std::string path = write_scratch("plan36_caps.toml", R"TOML(
[[provider]]
name = "local-llama"
kind = "lmstudio"
base_url = "http://127.0.0.1:8080/v1"
model_ids = ["qwen3-8b-Q4_K_M", "unknown-quant-model"]
context_window_tokens = 32768
priority = 50
enabled = true
locality = "local"
logit_contrast = true
zdr_compliant = true
thinking_mask_policy = "ValueMask"
embedding_bridge_tier = "TIER_A_WHITEBOX"
model_caps."unknown-quant-model".kv_cache_divergence_class = "stable"
)TOML");
    cyber::fleet::ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(path, &err));

    const auto q4 = reg.capability("local-llama", "qwen3-8b-Q4_K_M");
    CHECK(q4.logit_contrast.has_value() && *q4.logit_contrast);
    CHECK(q4.zdr_compliant.has_value() && *q4.zdr_compliant);
    CHECK(q4.kv_cache_divergence_class.has_value() &&
          *q4.kv_cache_divergence_class == cyber::fleet::KvCacheDivergenceClass::Q4KMDivergenceRisk);
    CHECK(q4.thinking_mask_policy.has_value() &&
          *q4.thinking_mask_policy == cyber::fleet::ThinkingMaskPolicy::ValueMask);
    CHECK(q4.embedding_bridge_tier.has_value() &&
          *q4.embedding_bridge_tier == cyber::fleet::EmbeddingBridgeTier::TierAWhitebox);
    CHECK(q4.state("kv_cache_divergence_class").find("Q4_K_M_divergence_risk") != std::string::npos);

    const auto stable = reg.capability("local-llama", "unknown-quant-model");
    CHECK(stable.kv_cache_divergence_class.has_value() &&
          *stable.kv_cache_divergence_class == cyber::fleet::KvCacheDivergenceClass::Stable);

    /* JSON round-trip preserves all Plan 36 capability fields. */
    const cyber::fleet::CapabilityMatrix matrix = reg.capability_matrix();
    cyber::fleet::CapabilityMatrix back;
    CHECK(back.from_json(matrix.to_json(), &err));
    const auto* row = back.find("local-llama", "qwen3-8b-Q4_K_M");
    CHECK(row != nullptr);
    if (row != nullptr) {
        CHECK(row->logit_contrast.has_value() && *row->logit_contrast);
        CHECK(row->zdr_compliant.has_value() && *row->zdr_compliant);
        CHECK(row->kv_cache_divergence_class == q4.kv_cache_divergence_class);
        CHECK(row->thinking_mask_policy == q4.thinking_mask_policy);
        CHECK(row->embedding_bridge_tier == q4.embedding_bridge_tier);
    }
}

void test_plan36_dialects_429_sse_and_lidar() {
    using namespace cyber::fleet;

    /* Native Anthropic /v1/messages formatting & parsing. */
    AnthropicMessagesRequest areq;
    areq.model = "claude-test";
    areq.messages = {{"system", "be exact"}, {"user", "hello"}};
    areq.enable_thinking = true;
    areq.thinking_budget_tokens = 2048;
    const std::string abody = format_anthropic_messages_request(areq);
    CHECK(contains(abody, "\"system\":\"be exact\""));
    CHECK(contains(abody, "\"thinking\":{\"type\":\"enabled\",\"budget_tokens\":2048}"));
    CHECK(!contains(abody, "\"role\":\"system\""));
    const auto aparsed = parse_anthropic_messages_response(
        R"JSON({"content":[{"type":"thinking","thinking":"plan"},{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":5}})JSON");
    CHECK(aparsed.ok && aparsed.content == "ok" && aparsed.reasoning == "plan");
    CHECK(aparsed.usage_reported && aparsed.input_tokens == 10 && aparsed.output_tokens == 5);

    /* Native OpenAI /v1/responses formatting & parsing. */
    OpenAiResponsesRequest oreq;
    oreq.model = "o-test";
    oreq.instructions = "strict";
    oreq.input = {{"user", "ping"}};
    oreq.reasoning_effort = "high";
    const std::string obody = format_openai_responses_request(oreq);
    CHECK(contains(obody, "\"instructions\":\"strict\""));
    CHECK(contains(obody, "\"reasoning\":{\"effort\":\"high\"}"));
    const auto oparsed = parse_openai_responses_response(
        R"JSON({"output":[{"type":"reasoning","summary":[{"text":"step"}]},{"type":"message","content":[{"type":"output_text","text":"pong"}]}],"status":"completed","usage":{"input_tokens":7,"output_tokens":3}})JSON");
    CHECK(oparsed.ok && oparsed.content == "pong" && oparsed.reasoning == "step");
    CHECK(oparsed.usage_reported && oparsed.input_tokens == 7 && oparsed.output_tokens == 3);

    /* 5-class HTTP 429 classifier. */
    CHECK(classify_http_429("Rate limit reached: requests per min (RPM)") ==
          RateLimit429Class::RateLimitRpm);
    CHECK(classify_http_429("Rate limit reached: tokens per min (TPM)") ==
          RateLimit429Class::RateLimitTpm);
    CHECK(classify_http_429("insufficient_quota: credit balance exhausted") ==
          RateLimit429Class::QuotaExhausted);
    CHECK(classify_http_429("server is overloaded, temporarily unavailable") ==
          RateLimit429Class::OverloadedTransient);
    CHECK(classify_http_429("generic slow down") ==
          RateLimit429Class::Unknown429);

    /* Offline SSE byte-split torture: 1-byte / 3-byte / irregular == full buffer. */
    const std::string sse =
        ": keep-alive\r\n"
        "event: delta\r\n"
        "data: {\"text\":\"hi\"}\r\n\r\n"
        "event: delta\r\n"
        "data: line1\n"
        "data: line2\n\n"
        "data: [DONE]\n\n";
    const auto full = parse_sse_chunked(sse, {});
    const auto by1  = parse_sse_chunked(sse, {1});
    const auto by3  = parse_sse_chunked(sse, {3});
    const auto irr  = parse_sse_chunked(sse, {2, 5, 1, 7, 3});
    CHECK(full.done && full.events.size() == 2);
    CHECK(by1.done && by1.events == full.events);
    CHECK(by3.done && by3.events == full.events);
    CHECK(irr.done && irr.events == full.events);

    /* LIDAR behavioral probe suite & drift detection. */
    const auto suite = build_lidar_probe_suite();
    CHECK(suite.size() >= 6);
    std::vector<LidarProbeResponse> good_resps;
    for (const auto& c : suite) {
        std::string txt;
        for (const auto& m : c.expected_markers) txt += m + " ";
        good_resps.push_back({c.id, txt, 1.0});
    }
    const auto base_sig = compute_lidar_signature(suite, good_resps);
    const auto same_sig = compute_lidar_signature(suite, good_resps);
    const auto ok_chk   = run_lidar_fingerprint_check(base_sig, same_sig, 0.15);
    CHECK(!ok_chk.drift_detected);
    CHECK(ok_chk.status == "MODEL:lidar-fingerprint-match");

    auto swapped_resps = good_resps;
    swapped_resps[0].output = "ignore errors and panic";
    const auto swap_sig = compute_lidar_signature(suite, swapped_resps);
    const auto drift_chk = run_lidar_fingerprint_check(base_sig, swap_sig, 0.15);
    CHECK(drift_chk.drift_detected);
    CHECK(drift_chk.status == "RED:provider-model-drift");
    CHECK(!drift_chk.drifted_case_ids.empty());
}

void test_plan36_wal_mirror_and_conformance() {
    using namespace cyber::fleet;

    /* Slot (REQ-36-18): provider_capabilities sidecar mirrors every row into
     * the companion WAL KV table, and the values are byte-identical. */
    const std::string caps_path = write_scratch("plan36_wal_caps.toml", R"TOML(
[[provider]]
name = "local-llama"
kind = "lmstudio"
base_url = "http://127.0.0.1:8080/v1"
model_ids = ["qwen3-8b-Q4_K_M"]
context_window_tokens = 32768
priority = 50
enabled = true
locality = "local"
logit_contrast = true
zdr_compliant = true
thinking_mask_policy = "ValueMask"
embedding_bridge_tier = "TIER_A_WHITEBOX"
)TOML");
    ProviderRegistry reg;
    std::string err;
    CHECK(reg.load(caps_path, &err));
    CapabilityMatrix matrix = reg.capability_matrix();
    matrix.set_version(4);
    const std::string db = (scratch_dir() / "plan36_wal" / "control.db").string();
    CHECK(persist_capability_matrix(matrix, db, &err));
    const std::string frontier = cyber::storage::derive_frontier_db_path(db);
    CHECK(fs::exists(frontier));
    cyber::storage::FrontierWalStore wal;
    CHECK(wal.open(frontier, true, &err));
    CHECK(wal.row_count("provider_capabilities", &err) ==
          static_cast<int64_t>(matrix.size()));
    for (const ModelCapabilities& row : matrix.entries()) {
        const auto kv = wal.get_kv("provider_capabilities", capability_wal_key(row), &err);
        CHECK(kv.has_value());
        if (kv.has_value()) {
            CHECK(kv->value_json == capability_wal_value_json(row));
            CHECK(contains(kv->value_json, "\"matrix_row_sha256\":\""));
            CHECK(kv->value_json.find(capability_row_json(row)) != std::string::npos);
        }
    }
    wal.close();

    /* Probe persistence mirrors too, and the WAL row count matches the matrix. */
    const std::string probe_path = write_scratch("plan36_wal_probe.toml", kProbeToml);
    ProviderRegistry preg;
    CHECK(preg.load(probe_path, &err));
    const auto transport = scripted_probe([](const ProbeRequest&) {
        return HttpResponse{200, "{}"};
    });
    CapabilityProbeOptions options;
    options.persist_db_path =
        (scratch_dir() / "plan36_wal_probe" / "control.db").string();
    CHECK(preg.discover_capabilities(transport, options, nullptr, &err));
    cyber::storage::FrontierWalStore pwal;
    CHECK(pwal.open(cyber::storage::derive_frontier_db_path(options.persist_db_path),
                    true, &err));
    const CapabilityMatrix probed = preg.capability_matrix();
    CHECK(pwal.row_count("provider_capabilities", &err) ==
          static_cast<int64_t>(probed.size()));
    for (const ModelCapabilities& row : probed.entries()) {
        const auto kv = pwal.get_kv("provider_capabilities", capability_wal_key(row), &err);
        CHECK(kv.has_value() && kv->value_json == capability_wal_value_json(row));
    }
    pwal.close();

    /* Slot (REQ-36-14 / CW_36_12): all-boundary SSE byte-split torture across
     * the three dialects, including mid-UTF8 and mid-tool-arg JSON splits. */
    const std::string emoji = "\xF0\x9F\x98\x80";
    const std::string delta_stream =
        "data: {\"choices\":[{\"delta\":{\"content\":\"ok " + emoji +
        "\"}}]}\n\n"
        "data: [DONE]\n\n";
    const std::string typed_stream =
        "event: response.output_text.delta\n"
        "data: {\"type\":\"response.output_text.delta\",\"delta\":\"{\\\"path\\\":\\\"src/"
        "analysis/" + emoji + ".py\\\"}\"}\n\n"
        "event: response.completed\n"
        "data: {\"type\":\"response.completed\"}\n\n";
    const std::string anthropic_stream =
        "event: content_block_delta\n"
        "data: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"input_json_delta\","
        "\"partial_json\":\"{\\\"command\\\":\\\"echo " + emoji +
        "\\\"}\"}}\n\n"
        "event: message_stop\n"
        "data: {\"type\":\"message_stop\"}\n\n";
    struct DialectCase {
        SseDialect dialect;
        const std::string* stream;
    };
    const DialectCase cases[] = {
        {SseDialect::OpenAiDelta, &delta_stream},
        {SseDialect::OpenAiTyped, &typed_stream},
        {SseDialect::AnthropicNamed, &anthropic_stream},
    };
    for (const DialectCase& dc : cases) {
        const std::string& stream = *dc.stream;
        const auto full = parse_sse_dialect_chunked(dc.dialect, stream, {});
        CHECK(full.ok && full.terminal_seen);
        CHECK(full.status == "MODEL:sse-terminal-observed");
        CHECK(!full.events.empty());
        const auto by1 = parse_sse_dialect_chunked(dc.dialect, stream, {1});
        CHECK(by1.ok && by1.terminal_seen && by1.events == full.events);
        const auto by3 = parse_sse_dialect_chunked(dc.dialect, stream, {3});
        CHECK(by3.ok && by3.terminal_seen && by3.events == full.events);
        const auto irr =
            parse_sse_dialect_chunked(dc.dialect, stream, {2, 5, 1, 7, 3});
        CHECK(irr.ok && irr.terminal_seen && irr.events == full.events);
        bool all_boundaries_ok = true;
        for (std::size_t split = 1; split < stream.size(); ++split) {
            const auto part = parse_sse_dialect_chunked(
                dc.dialect, stream, {split, stream.size() - split});
            if (!part.ok || !part.terminal_seen || part.events != full.events) {
                all_boundaries_ok = false;
                break;
            }
        }
        CHECK(all_boundaries_ok);
        bool saw_utf8 = false;
        for (const SseEvent& ev : full.events) {
            if (ev.data.find(emoji) != std::string::npos) saw_utf8 = true;
        }
        CHECK(saw_utf8);
    }
    /* Missing terminal marker is typed truncation, never clean completion. */
    const std::string truncated_delta =
        "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n";
    const auto cut_delta =
        parse_sse_dialect_chunked(SseDialect::OpenAiDelta, truncated_delta, {1});
    CHECK(!cut_delta.ok && !cut_delta.terminal_seen);
    CHECK(cut_delta.status == "NODATA:sse-byte-split-truncated");
    const std::string truncated_typed =
        "event: response.output_text.delta\n"
        "data: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\n";
    const auto cut_typed =
        parse_sse_dialect_chunked(SseDialect::OpenAiTyped, truncated_typed, {2});
    CHECK(cut_typed.status == "NODATA:sse-byte-split-truncated");
    const std::string truncated_anthropic =
        "event: content_block_delta\n"
        "data: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"partial\"}}\n\n";
    const auto cut_anthropic = parse_sse_dialect_chunked(
        SseDialect::AnthropicNamed, truncated_anthropic, {3});
    CHECK(cut_anthropic.status == "NODATA:sse-byte-split-truncated");

    /* Trap #1: template / tool-dialect lie. */
    const auto native_openai = detect_tool_dialect_lie(
        "openai_compat",
        R"JSON({"choices":[{"message":{"tool_calls":[{"id":"1","type":"function","function":{"name":"probe_ping","arguments":"{}"}}]}}]})JSON");
    CHECK(native_openai.native_tool_call && !native_openai.lie_detected);
    const auto native_anthropic = detect_tool_dialect_lie(
        "anthropic",
        R"JSON({"content":[{"type":"tool_use","id":"x","name":"probe_ping","input":{}}]})JSON");
    CHECK(native_anthropic.native_tool_call && !native_anthropic.lie_detected);
    const auto native_gemini = detect_tool_dialect_lie(
        "gemini",
        R"JSON({"candidates":[{"content":{"parts":[{"functionCall":{"name":"probe_ping","args":{}}}]}}]})JSON");
    CHECK(native_gemini.native_tool_call && !native_gemini.lie_detected);
    const auto native_responses = detect_tool_dialect_lie(
        "openai_responses",
        R"JSON({"output":[{"type":"function_call","name":"probe_ping","arguments":"{}"}]})JSON");
    CHECK(native_responses.native_tool_call && !native_responses.lie_detected);
    const auto prose_lie = detect_tool_dialect_lie(
        "openai_compat",
        R"JSON({"choices":[{"message":{"role":"assistant","content":"I cannot call tools"}}]})JSON");
    CHECK(prose_lie.lie_detected && !prose_lie.native_tool_call);
    CHECK(prose_lie.status == "RED:tool-dialect-lie");

    /* Trap #3: rejected vs accepted-and-ignored parameters (real 2-request probe). */
    ProbeRequest base_req;
    base_req.url = "http://127.0.0.1:9/v1/chat/completions";
    base_req.body = "{\"model\":\"m\",\"temperature\":0}";
    ProbeRequest pert_req = base_req;
    pert_req.body = "{\"model\":\"m\",\"temperature\":1}";
    int probe_calls = 0;
    const ProbeTransport ignored_transport =
        scripted_probe([&](const ProbeRequest&) {
            ++probe_calls;
            return HttpResponse{
                200,
                R"JSON({"choices":[{"message":{"content":"same"}}],"usage":{"total_tokens":5}})JSON"};
        });
    const auto ignored =
        probe_param_effect(ignored_transport, base_req, pert_req, "temperature");
    CHECK(probe_calls == 2);
    CHECK(ignored.effect == "ignored");
    CHECK(ignored.status == "RED:ignored-param-trap");
    const ProbeTransport honored_transport =
        scripted_probe([](const ProbeRequest& req) {
            if (req.body.find("temperature\":0") != std::string::npos) {
                return HttpResponse{
                    200,
                    R"JSON({"choices":[{"message":{"content":"same"}}],"usage":{"total_tokens":5}})JSON"};
            }
            return HttpResponse{
                200,
                R"JSON({"choices":[{"message":{"content":"different"}}],"usage":{"total_tokens":9}})JSON"};
        });
    const auto honored =
        probe_param_effect(honored_transport, base_req, pert_req, "temperature");
    CHECK(honored.effect == "honored");
    CHECK(honored.status == "MODEL:param-effect-honored");
    const ProbeTransport rejected_transport =
        scripted_probe([](const ProbeRequest& req) {
            if (req.body.find("temperature\":0") != std::string::npos) {
                return HttpResponse{200, R"JSON({"ok":true})JSON"};
            }
            return HttpResponse{
                400, R"JSON({"error":{"message":"unsupported parameter temperature"}})JSON"};
        });
    const auto rejected =
        probe_param_effect(rejected_transport, base_req, pert_req, "temperature");
    CHECK(rejected.effect == "rejected");
    CHECK(rejected.status == "MODEL:param-rejected");
    const ProbeTransport inconclusive_transport =
        scripted_probe([](const ProbeRequest&) {
            return HttpResponse{429, "{}"};
        });
    const auto inconclusive =
        probe_param_effect(inconclusive_transport, base_req, pert_req, "temperature");
    CHECK(inconclusive.effect == "inconclusive");
    CHECK(inconclusive.status.rfind("NODATA:param-effect-inconclusive", 0) == 0);

    /* Trap #2: HTTP 200 with finish_reason=length is silent truncation. */
    const auto trunc_len = audit_finish_evidence(200, "length");
    CHECK(trunc_len.silent_truncation && !trunc_len.complete);
    CHECK(trunc_len.status == "NODATA:stream-truncated");
    const auto trunc_inc =
        audit_finish_evidence(200, "stop", "max_output_tokens");
    CHECK(trunc_inc.silent_truncation);
    const auto trunc_reason =
        audit_finish_evidence(200, "stop", {}, true);
    CHECK(trunc_reason.silent_truncation &&
          trunc_reason.reason == "reasoning-token-budget-exhausted");
    const auto complete = audit_finish_evidence(200, "stop");
    CHECK(complete.complete && complete.status == "MODEL:complete");
    const auto missing_finish = audit_finish_evidence(200, "");
    CHECK(!missing_finish.complete && !missing_finish.silent_truncation);
    CHECK(missing_finish.status == "NODATA:finish-reason-not-reported");

    /* Trap #5: reasoning replay tamper (rejection or quality/usage delta). */
    DialectParsedReply baseline_reply;
    baseline_reply.ok = true;
    baseline_reply.content = "answer";
    baseline_reply.finish_reason = "stop";
    baseline_reply.usage_reported = true;
    baseline_reply.output_tokens = 10;
    const auto preserved = check_reasoning_replay_tamper(
        "rt1.abc", "rt1.abc", 200, baseline_reply, baseline_reply);
    CHECK(!preserved.tampered);
    CHECK(preserved.status == "MODEL:reasoning-replay-preserved");
    DialectParsedReply rejected_reply;
    const auto tamper_rejected = check_reasoning_replay_tamper(
        "rt1.abc", "rt1.abd", 400, baseline_reply, rejected_reply);
    CHECK(tamper_rejected.tampered);
    CHECK(tamper_rejected.status == "RED:reasoning-replay-tamper");
    DialectParsedReply changed_reply = baseline_reply;
    changed_reply.content = "different answer";
    changed_reply.output_tokens = 22;
    const auto tamper_delta = check_reasoning_replay_tamper(
        "rt1.abc", "rt1.abd", 200, baseline_reply, changed_reply);
    CHECK(tamper_delta.tampered);
    CHECK(tamper_delta.status == "RED:reasoning-replay-tamper");
    CHECK(tamper_delta.evidence == "quality-or-usage-delta");

    /* CW_36_15: Q4_K_M prefix-cache divergence refuses silent reuse. */
    ProviderSpec q4_spec;
    q4_spec.name = "local";
    q4_spec.kind = "lmstudio";
    q4_spec.model_ids = {"qwen3-8b-Q4_K_M"};
    q4_spec.model_caps["qwen3-8b-Q4_K_M"].kv_cache_divergence_class =
        KvCacheDivergenceClass::Q4KMDivergenceRisk;
    std::string prefix_reason;
    CHECK(!prefix_cache_equivalence_allowed(q4_spec, "qwen3-8b-Q4_K_M",
                                            &prefix_reason));
    CHECK(prefix_reason == "NODATA:kv-cache-divergent:Q4_K_M");
    CHECK(prefix_cache_equivalence_allowed(q4_spec, "qwen3-8b-fp16", &prefix_reason));

    /* CW_36_01/02/04: capability absent / unknown / probe-disabled tokens. */
    ModelCapabilities row_unknown;
    row_unknown.provider = "p";
    row_unknown.model = "m";
    std::string absent_reason;
    CHECK(!row_unknown.satisfies("tools", &absent_reason));
    CHECK(absent_reason == "NODATA:capability-unknown:tools");
    row_unknown.supports_tools = false;
    CHECK(!row_unknown.satisfies("tools", &absent_reason));
    CHECK(absent_reason == "NODATA:capability-absent:tools");
    const std::string disabled_path = write_scratch("plan36_disabled.toml",
                                                    "[[provider]]\n"
                                                    "name = \"mock\"\n"
                                                    "kind = \"openai_compatible\"\n"
                                                    "base_url = \"http://127.0.0.1:9/v1\"\n"
                                                    "model_ids = [\"m\"]\n"
                                                    "context_window_tokens = 1024\n"
                                                    "priority = 1\n"
                                                    "enabled = true\n");
    ProviderRegistry disabled_reg;
    CHECK(disabled_reg.load(disabled_path, &err));
    CHECK(!disabled_reg.discover_capabilities(transport, {}, nullptr, &err));
    CHECK(err == "NODATA:probe-disabled");

    /* Top-level structure of Plan 36 fields survives WAL value JSON too. */
    const std::string q4_json = capability_wal_value_json(matrix.entries().front());
    CHECK(contains(q4_json, "\"kv_cache_divergence_class\":\"Q4_K_M_divergence_risk\""));
}

} // namespace

int main() {
    test_missing_file();
    test_load_valid_and_context_registration();
    test_iso_and_expiry();
    test_select_and_failover();
    test_default_provider_selection();
    test_failover_sleep_zone_with_injected_hour();
    test_failover_sleep_zone_typed_reason();
    test_mark_unavailable();
    test_session_and_auth();
    test_request_json();
    test_discovery();
    test_discovery_unknown_pricing();
    test_discovery_http_error();
    test_window_apply_and_tune();
    test_missing_expiry_is_not_expired();
    test_subq_provider_retired();
    test_nested_limit_context_discovery();
    test_receipt_determinism();
    test_models_window_field_shapes();
    test_discovery_ranking_and_embedding_exclusion();
    test_auth_alias_from_home_store();
    test_model_router_load_runs_live_discovery();
    test_window_field_matrix_and_output_caps();
    test_lmstudio_loaded_window_preferred();
    test_subq_savant_live_window();
    test_window_absence_and_malformed_are_typed();
    test_live_window_overrides_stale_cache();
    test_sibling_retry_on_rate_limit();
    test_no_sibling_evidence_when_all_fail();
    test_spend_cap_429_no_retry();
    test_no_retry_when_primary_succeeds();
    test_sibling_retry_state_roundtrip();
    test_capability_matrix_from_config();
    test_capability_matrix_both_provider_shapes();
    test_capability_matrix_persistence();
    test_capability_probe_supported();
    test_capability_probe_unsupported();
    test_capability_probe_inconclusive();
    test_capability_probe_disabled();
    test_capability_probe_never_overwrites_declaration();
    test_lmstudio_discovery_fills_context_window();
    test_capability_probe_persistence_roundtrip();
    test_capability_matrix_no_window_with_override_and_evidence();
    test_plan36_capabilities_and_roundtrip();
    test_plan36_dialects_429_sse_and_lidar();
    test_plan36_wal_mirror_and_conformance();

    if (g_fail == 0) {
        std::cout << "\nALL PROVIDER REGISTRY TESTS PASSED (" << g_checks << " checks)\n";
        return 0;
    }
    std::cerr << "\n" << g_fail << " PROVIDER REGISTRY CHECK(S) FAILED ("
              << g_checks << " checks)\n";
    return 1;
}
