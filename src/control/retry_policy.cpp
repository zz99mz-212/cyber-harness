#include "cyber/retry_policy.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstddef>
#include <limits>
#include <sstream>
#include <string_view>
#include <utility>

namespace cyber::retry {
namespace {

std::string normalize_diagnostics(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    bool pending_space = false;
    for (unsigned char ch : s) {
        if (std::isspace(ch) != 0) {
            pending_space = !out.empty();
            continue;
        }
        if (pending_space) {
            out.push_back(' ');
            pending_space = false;
        }
        out.push_back(static_cast<char>(std::tolower(ch)));
    }
    return out;
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    for (unsigned char ch : s) {
        switch (ch) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (ch < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(ch >> 4) & 0x0f]);
                    out.push_back(kHex[ch & 0x0f]);
                } else {
                    out.push_back(static_cast<char>(ch));
                }
        }
    }
    return out;
}

std::string json_uint(uint64_t v) { return std::to_string(v); }

std::string json_double(double v) {
    char buf[64];
    auto res = std::to_chars(buf, buf + sizeof(buf), v);
    if (res.ec != std::errc{}) return "0";
    return std::string(buf, res.ptr);
}

uint64_t splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ull;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
    return x ^ (x >> 31);
}

uint64_t sat_add_u64(uint64_t a, uint64_t b) {
    if (a > std::numeric_limits<uint64_t>::max() - b) return std::numeric_limits<uint64_t>::max();
    return a + b;
}

std::string attempt_payload(const Attempt& a) {
    std::string out;
    out += std::to_string(a.n);
    out.push_back('|');
    out += a.instruction;
    out.push_back('|');
    out += a.diagnostics;
    out.push_back('|');
    out += attempt_outcome_name(a.outcome);
    out.push_back('|');
    out += std::to_string(a.elapsed_ms);
    return out;
}

std::string instruction_delta(const std::string& previous, const std::string& current) {
    if (previous.empty()) return current;
    size_t p = 0;
    const size_t limit = std::min(previous.size(), current.size());
    while (p < limit && previous[p] == current[p]) ++p;
    if (p == current.size()) return "<no-change>";
    return current.substr(p);
}

} // namespace

const char* attempt_outcome_name(AttemptOutcome outcome) noexcept {
    switch (outcome) {
        case AttemptOutcome::Success:    return "Success";
        case AttemptOutcome::Retryable:  return "Retryable";
        case AttemptOutcome::Fatal:      return "Fatal";
        case AttemptOutcome::NoProgress: return "NoProgress";
    }
    return "Unknown";
}

/* Typed HTTP taxonomy shared by every provider transport (PRV-08).
 *
 * Only 429, 408 (timeout) and 5xx are worth retrying on the SAME endpoint:
 * the provider asked us to slow down, timed out, or failed transiently.
 * Every other status (and 0, "no HTTP status observed") is Fatal for the
 * transport attempt: a 400/401/403/404 will not change on a retry, and the
 * pool's own failover is what tries a sibling model or provider. Keeping the
 * taxonomy here means the bearer and LM Studio transports classify
 * identically. */
RetryClass classify_http_status(int http_status) noexcept {
    RetryClass c;
    if (http_status <= 0) {
        c.outcome = AttemptOutcome::Fatal;
        c.reason  = "no-http-status";
        return c;
    }
    c.reason = "http:" + std::to_string(http_status);
    if (http_status == 429 || http_status == 408 ||
        (http_status >= 500 && http_status <= 599)) {
        c.outcome        = AttemptOutcome::Retryable;
        c.extra_attempts = 1;
    } else {
        c.outcome        = AttemptOutcome::Fatal;
        c.extra_attempts = 0;
    }
    return c;
}

RetryClass classify_transport(int http_status, bool timed_out) noexcept {
    if (timed_out) {
        RetryClass c;
        c.outcome        = AttemptOutcome::Retryable;
        c.extra_attempts = 1;
        c.reason         = "timeout";
        return c;
    }
    return classify_http_status(http_status);
}

AttemptOutcome http_attempt_outcome(int http_status) noexcept {
    return classify_http_status(http_status).outcome;
}

std::vector<std::string> default_option_ladder() {
    return {"retry",          "narrow-scope", "alternate-approach", "decompose",
            "reformulate",    "new-oracle",   "escalate"};
}

RetryController::RetryController(RetryPolicy policy, RetryBudget budget, uint64_t seed)
    : policy_(policy), budget_(budget), seed_(seed) {
    for (auto& name : default_option_ladder()) {
        Option option;
        option.name = std::move(name);
        options_.push_back(std::move(option));
    }
}

uint32_t RetryController::allowed_attempts() const {
    const uint64_t floor = std::max<uint64_t>(policy_.max_attempts, options_.size());
    const uint64_t total = floor + extra_attempts_;
    if (total >= std::numeric_limits<uint32_t>::max()) {
        return std::numeric_limits<uint32_t>::max();
    }
    return static_cast<uint32_t>(total);
}

uint64_t RetryController::backoff_ms(uint32_t attempt_number) const {
    if (attempt_number <= 1) return 0;
    uint64_t delay = policy_.backoff_base_ms;
    for (uint32_t i = 1; i < attempt_number - 1; ++i) {
        if (delay >= policy_.backoff_max_ms) break;
        if (delay > policy_.backoff_max_ms / 2) {
            delay = policy_.backoff_max_ms;
            break;
        }
        delay *= 2;
    }
    delay = std::min(delay, policy_.backoff_max_ms);
    if (policy_.jitter > 0.0 && delay > 0) {
        const uint64_t h = splitmix64(seed_ ^ (0x9e3779b97f4a7c15ull * attempt_number));
        const double unit = static_cast<double>(h >> 11) * (1.0 / 9007199254740992.0);
        const double frac = (unit * 2.0 - 1.0) * policy_.jitter;
        double jittered = static_cast<double>(delay) * (1.0 + frac);
        if (jittered < 1.0) jittered = 1.0;
        const double cap = static_cast<double>(policy_.backoff_max_ms);
        if (jittered > cap) jittered = cap;
        delay = static_cast<uint64_t>(jittered + 0.5);
    }
    return delay;
}

uint32_t RetryController::streak(const Attempt& a) const {
    const std::string d = normalize_diagnostics(a.diagnostics);
    uint32_t count = 1;
    for (auto it = history_.rbegin(); it != history_.rend(); ++it) {
        if (it->n == a.n) continue;
        if (normalize_diagnostics(it->diagnostics) != d) break;
        ++count;
    }
    return count;
}

bool RetryController::should_retry(const Attempt& a, std::string* why) const {
    auto stop = [why](std::string reason) {
        if (why) *why = std::move(reason);
        return false;
    };
    auto go = [why] {
        if (why) why->clear();
        return true;
    };

    if (a.outcome == AttemptOutcome::Fatal) return stop("fatal-outcome");
    if (a.outcome == AttemptOutcome::Success) return stop("success");
    if (options_exhausted()) return stop("NODATA:options-exhausted");

    const bool already_recorded = !history_.empty() && history_.back().n == a.n;
    uint64_t used = history_.size();
    if (!already_recorded) used = sat_add_u64(used, 1);
    if (used >= budget_.max_total_attempts) return stop("NODATA:retry-budget-exhausted");
    if (a.n >= allowed_attempts()) return stop("max-attempts");

    uint64_t elapsed = a.elapsed_ms;
    for (const auto& h : history_) {
        if (h.n != a.n) elapsed = sat_add_u64(elapsed, h.elapsed_ms);
    }
    if (budget_.max_total_ms > 0 && elapsed >= budget_.max_total_ms) {
        return stop("NODATA:retry-budget-exhausted");
    }
    return go();
}

std::string RetryController::next_instruction(const Attempt& a) const {
    std::string rung;
    for (const auto& option : options_) {
        if (option.status == Option::Status::Pending) {
            rung = option.name;
            break;
        }
    }
    if (rung.empty()) {
        rung = options_.empty() ? "none" : options_.back().name + "+exhausted";
    }

    std::string diag = normalize_diagnostics(a.diagnostics);
    static constexpr size_t kMaxDiag = 240;
    if (diag.size() > kMaxDiag) {
        diag.resize(kMaxDiag);
        diag += "...";
    }

    const uint32_t repeats = streak(a);
    std::string out = a.instruction.empty() ? std::string("continue-task") : a.instruction;
    out += " | strategy=";
    out += rung;
    out += " | attempt=";
    out += std::to_string(a.n + 1);
    if (repeats > 1) {
        out += " | repeated-diagnostics=";
        out += std::to_string(repeats - 1);
    }
    if (!diag.empty()) {
        out += " | diagnostics: ";
        out += diag;
    }
    if (!history_.empty() && out == history_.back().instruction) {
        out += " | variant=2";
    }
    return out;
}

bool RetryController::record(Attempt a) {
    if (a.n == 0) a.n = history_.empty() ? 1 : history_.back().n + 1;
    if (!history_.empty() && a.n <= history_.back().n) return false;
    if (a.sha256.empty()) a.sha256 = cyber::core::sha256_hex(attempt_payload(a));
    mark_attempt(a.n, a.instruction);
    history_.push_back(std::move(a));
    return true;
}

RetryController::Option* RetryController::find_pending(std::string_view name) {
    for (auto& option : options_) {
        if (option.status == Option::Status::Pending && std::string_view(option.name) == name) {
            return &option;
        }
    }
    return nullptr;
}

void RetryController::mark_attempt(uint32_t n, const std::string& instruction) {
    std::string rung;
    static constexpr std::string_view kKey = "| strategy=";
    const size_t pos = instruction.find(kKey);
    if (pos != std::string::npos) {
        const size_t start = pos + kKey.size();
        const size_t end = instruction.find(" |", start);
        rung = instruction.substr(start, end == std::string::npos ? std::string::npos : end - start);
    }

    Option* target = rung.empty() ? nullptr : find_pending(rung);
    if (target == nullptr) {
        for (auto& option : options_) {
            if (option.status == Option::Status::Pending) {
                target = &option;
                break;
            }
        }
    }
    if (target != nullptr) {
        target->status = Option::Status::Attempted;
        target->attempt = n;
    }
}

void RetryController::extend_options(std::vector<std::string> names) {
    for (auto& name : names) {
        if (name.empty()) continue;
        bool exists = false;
        for (const auto& option : options_) {
            if (option.name == name) {
                exists = true;
                break;
            }
        }
        if (exists) continue;
        Option option;
        option.name = std::move(name);
        options_.push_back(std::move(option));
    }
}

bool RetryController::rule_out_option(std::string_view name, std::string reason) {
    for (auto& option : options_) {
        if (std::string_view(option.name) != name) continue;
        if (option.status != Option::Status::Pending) return false;
        option.status = Option::Status::RuledOut;
        option.reason = std::move(reason);
        return true;
    }
    return false;
}

bool RetryController::options_exhausted() const {
    for (const auto& option : options_) {
        if (option.status == Option::Status::Pending) return false;
    }
    return true;
}

void RetryController::extend(uint32_t extra_attempts, std::string reason) {
    if (extra_attempts_ > std::numeric_limits<uint32_t>::max() - extra_attempts) {
        extra_attempts_ = std::numeric_limits<uint32_t>::max();
    } else {
        extra_attempts_ += extra_attempts;
    }
    extensions_.push_back(Extension{extra_attempts, std::move(reason)});
}

void RetryController::reconfigure(RetryPolicy policy) { policy_ = policy; }

std::vector<Attempt> RetryController::history() const { return history_; }

std::string RetryController::receipt() const {
    std::ostringstream os;
    os << '{';
    os << "\"allowed_attempts\":" << allowed_attempts();
    os << ",\"attempts\":[";
    for (size_t i = 0; i < history_.size(); ++i) {
        if (i != 0) os << ',';
        const Attempt& a = history_[i];
        const std::string delta =
            instruction_delta(i == 0 ? std::string() : history_[i - 1].instruction, a.instruction);
        os << "{\"backoff_next_ms\":" << backoff_ms(a.n + 1);
        os << ",\"diagnostics\":" << '"' << json_escape(a.diagnostics) << '"';
        os << ",\"elapsed_ms\":" << json_uint(a.elapsed_ms);
        os << ",\"instruction\":" << '"' << json_escape(a.instruction) << '"';
        os << ",\"instruction_delta\":" << '"' << json_escape(delta) << '"';
        os << ",\"n\":" << json_uint(a.n);
        os << ",\"outcome\":" << '"' << attempt_outcome_name(a.outcome) << '"';
        os << ",\"sha256\":" << '"' << json_escape(a.sha256) << '"';
        os << '}';
    }
    os << ']';
    os << ",\"budget\":{\"max_total_attempts\":" << json_uint(budget_.max_total_attempts)
       << ",\"max_total_ms\":" << json_uint(budget_.max_total_ms) << '}';
    os << ",\"decision\":{";
    bool retry = false;
    std::string why;
    if (history_.empty()) {
        why = options_exhausted() ? "NODATA:options-exhausted" : "no-attempts";
    } else {
        retry = should_retry(history_.back(), &why);
    }
    os << "\"reason\":" << '"' << json_escape(why) << '"';
    os << ",\"retry\":" << (retry ? "true" : "false") << '}';
    os << ",\"extensions\":[";
    for (size_t i = 0; i < extensions_.size(); ++i) {
        if (i != 0) os << ',';
        os << "{\"extra\":" << json_uint(extensions_[i].extra)
           << ",\"reason\":" << '"' << json_escape(extensions_[i].reason) << '"' << '}';
    }
    os << ']';
    os << ",\"options\":[";
    for (size_t i = 0; i < options_.size(); ++i) {
        if (i != 0) os << ',';
        const Option& option = options_[i];
        os << "{\"name\":" << '"' << json_escape(option.name) << '"';
        os << ",\"outcome\":";
        switch (option.status) {
            case Option::Status::Attempted:
                os << '"' << "attempted:" << option.attempt << '"';
                break;
            case Option::Status::RuledOut:
                os << '"' << "ruled-out:" << json_escape(option.reason) << '"';
                break;
            case Option::Status::Pending:
                os << "\"pending\"";
                break;
        }
        os << '}';
    }
    os << ']';
    os << ",\"options_exhausted\":" << (options_exhausted() ? "true" : "false");
    os << ",\"policy\":{";
    os << "\"backoff_base_ms\":" << json_uint(policy_.backoff_base_ms);
    os << ",\"backoff_max_ms\":" << json_uint(policy_.backoff_max_ms);
    os << ",\"escalate_on_repeat\":" << (policy_.escalate_on_repeat ? "true" : "false");
    os << ",\"jitter\":" << json_double(policy_.jitter);
    os << ",\"max_attempts\":" << json_uint(policy_.max_attempts);
    os << ",\"no_progress_limit\":" << json_uint(policy_.no_progress_limit);
    os << '}';
    os << ",\"seed\":" << json_uint(seed_);
    os << '}';
    return os.str();
}

RetryRunResult execute_with_retry(const RetryPolicy& policy, uint64_t seed,
                                  const RetryAttemptFn& attempt) {
    RetryRunResult result;
    const uint32_t max_attempts = std::max<uint32_t>(1, policy.max_attempts);
    RetryController controller(policy, RetryBudget{}, seed);
    for (uint32_t n = 1; n <= max_attempts; ++n) {
        const RetryStepResult step = attempt(n);
        result.attempts = n;
        result.outcome  = step.outcome;
        if (step.outcome == AttemptOutcome::Success) {
            result.last_error.clear();
            return result;
        }
        result.last_error =
            step.error.empty() ? attempt_outcome_name(step.outcome) : step.error;
        /* Fatal / NoProgress are terminal: never retried. */
        if (step.outcome != AttemptOutcome::Retryable) return result;
        /* Hard bound: no delay is recorded after the final attempt. */
        if (n == max_attempts) return result;
        const uint64_t delay = controller.backoff_ms(n + 1);
        result.delays_ms.push_back(delay);
        result.delay_sum_ms = sat_add_u64(result.delay_sum_ms, delay);
    }
    return result;
}

} // namespace cyber::retry
