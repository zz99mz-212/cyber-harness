#include "cyber/speculative_nextgen.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstring>
#include <limits>
#include <unordered_set>

namespace cyber::spec::nextgen {

namespace {

/* ---- Self-contained FIPS 180-4 SHA-256 ---------------------------------- */
class Sha256 {
  public:
    Sha256() { reset(); }
    void update(const uint8_t * data, size_t len) {
        if (data == nullptr || len == 0) return;
        total_bytes_ += static_cast<uint64_t>(len);
        size_t offset = 0;
        if (buffer_len_ > 0) {
            const size_t need = 64u - buffer_len_;
            const size_t take = len < need ? len : need;
            std::memcpy(buffer_ + buffer_len_, data, take);
            buffer_len_ += take;
            offset += take;
            if (buffer_len_ == 64u) {
                transform(buffer_);
                buffer_len_ = 0;
            }
        }
        while (offset + 64u <= len) {
            transform(data + offset);
            offset += 64u;
        }
        if (offset < len) {
            const size_t rem = len - offset;
            std::memcpy(buffer_, data + offset, rem);
            buffer_len_ = rem;
        }
    }
    std::string hex() {
        uint8_t out[32];
        final(out);
        static const char * digits = "0123456789abcdef";
        std::string s;
        s.resize(64);
        for (size_t i = 0; i < 32; ++i) {
            s[2 * i] = digits[(out[i] >> 4) & 0x0f];
            s[2 * i + 1] = digits[out[i] & 0x0f];
        }
        return s;
    }

  private:
    void reset() {
        state_ = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                  0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
        std::memset(buffer_, 0, sizeof(buffer_));
        buffer_len_ = 0;
        total_bytes_ = 0;
    }
    static uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }
    void transform(const uint8_t block[64]) {
        static const uint32_t k[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
            0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
            0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
            0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
            0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
            0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
            0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
            0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
            0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};
        uint32_t w[64];
        for (size_t i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[4 * i]) << 24) |
                   (static_cast<uint32_t>(block[4 * i + 1]) << 16) |
                   (static_cast<uint32_t>(block[4 * i + 2]) << 8) |
                   static_cast<uint32_t>(block[4 * i + 3]);
        }
        for (size_t i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];
        for (size_t i = 0; i < 64; ++i) {
            const uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = h + s1 + ch + k[i] + w[i];
            const uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = s0 + maj;
            h = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
        state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
    }
    void final(uint8_t out[32]) {
        const uint64_t bit_len = total_bytes_ * 8u;
        buffer_[buffer_len_++] = 0x80u;
        if (buffer_len_ > 56u) {
            while (buffer_len_ < 64u) buffer_[buffer_len_++] = 0u;
            transform(buffer_);
            buffer_len_ = 0u;
        }
        while (buffer_len_ < 56u) buffer_[buffer_len_++] = 0u;
        for (size_t i = 0; i < 8u; ++i) {
            buffer_[56u + i] = static_cast<uint8_t>((bit_len >> (8u * (7u - i))) & 0xffu);
        }
        transform(buffer_);
        for (size_t i = 0; i < 8u; ++i) {
            out[4u * i] = static_cast<uint8_t>((state_[i] >> 24) & 0xffu);
            out[4u * i + 1u] = static_cast<uint8_t>((state_[i] >> 16) & 0xffu);
            out[4u * i + 2u] = static_cast<uint8_t>((state_[i] >> 8) & 0xffu);
            out[4u * i + 3u] = static_cast<uint8_t>(state_[i] & 0xffu);
        }
    }
    std::array<uint32_t, 8> state_{};
    uint8_t buffer_[64] = {};
    size_t buffer_len_ = 0;
    uint64_t total_bytes_ = 0;
};

bool valid_distribution_vec(const std::vector<double>& p) noexcept {
    if (p.empty()) return false;
    double sum = 0.0;
    for (double v : p) {
        if (!std::isfinite(v) || v < 0.0) return false;
        sum += v;
    }
    return std::isfinite(sum) && sum > 0.0;
}

Status invalid_distribution_status(const std::vector<double>& p) noexcept {
    for (double v : p) {
        if (!std::isfinite(v)) return Status::NoDataNonFinite;
    }
    return Status::NoDataInvalidConfig;
}

} // namespace

const char * status_token(Status status) noexcept {
    switch (status) {
        case Status::Ok: return "OK";
        case Status::NoDataInvalidConfig: return "NODATA:invalid-config";
        case Status::NoDataEmpty: return "NODATA:empty";
        case Status::NoDataNonFinite: return "NODATA:non-finite";
        case Status::RedMismatch: return "RED:mismatch";
        case Status::RedTamper: return "RED:tamper";
    }
    return "NODATA:unknown";
}

bool status_is_ok(Status status) noexcept { return status == Status::Ok; }

std::string sha256_hex(std::string_view data) {
    Sha256 h;
    h.update(reinterpret_cast<const uint8_t *>(data.data()), data.size());
    return h.hex();
}

std::string tokens_digest(const std::vector<uint32_t>& tokens) {
    std::string bytes;
    bytes.reserve(8 + tokens.size() * 4);
    const uint64_t n = static_cast<uint64_t>(tokens.size());
    for (size_t i = 0; i < 8; ++i) {
        bytes.push_back(static_cast<char>((n >> (8 * i)) & 0xffu));
    }
    for (uint32_t t : tokens) {
        bytes.push_back(static_cast<char>(t & 0xffu));
        bytes.push_back(static_cast<char>((t >> 8) & 0xffu));
        bytes.push_back(static_cast<char>((t >> 16) & 0xffu));
        bytes.push_back(static_cast<char>((t >> 24) & 0xffu));
    }
    return sha256_hex(bytes);
}

SplitMix64::SplitMix64(uint64_t seed) noexcept : state_(seed) {}
uint64_t SplitMix64::next_u64() noexcept {
    uint64_t z = (state_ += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}
double SplitMix64::uniform01() noexcept {
    return static_cast<double>(next_u64() >> 11) * (1.0 / 9007199254740992.0);
}
uint32_t SplitMix64::uniform_bounded(uint32_t bound) noexcept {
    if (bound == 0) return 0;
    // rejection for unbiased range
    const uint64_t limit = (1ull << 32) - ((1ull << 32) % bound);
    for (;;) {
        const uint32_t x = static_cast<uint32_t>(next_u64() >> 32);
        if (static_cast<uint64_t>(x) < limit) return x % bound;
    }
}

Status validate_options(const SpecOptions& o) noexcept {
    if (o.draft_k > kHardMaxDraftK) return Status::NoDataInvalidConfig;
    if (o.window == 0 || o.window > kHardMaxWindow) return Status::NoDataInvalidConfig;
    if (o.tree_branches == 0 || o.tree_branches > kHardMaxTreeBranches)
        return Status::NoDataInvalidConfig;
    if (o.adaptive == AdaptiveMode::Aimd) {
        if (o.min_k == 0 || o.min_k > o.max_k || o.max_k > kHardMaxDraftK)
            return Status::NoDataInvalidConfig;
        if (o.init_k < o.min_k || o.init_k > o.max_k) return Status::NoDataInvalidConfig;
        if (!std::isfinite(o.aimd_increase_threshold) ||
            !std::isfinite(o.aimd_decrease_threshold) ||
            o.aimd_increase_threshold < 0.0 || o.aimd_increase_threshold > 1.0 ||
            o.aimd_decrease_threshold < 0.0 || o.aimd_decrease_threshold > 1.0 ||
            o.aimd_decrease_threshold > o.aimd_increase_threshold)
            return Status::NoDataInvalidConfig;
        if (!std::isfinite(o.aimd_decrease_factor) || o.aimd_decrease_factor <= 0.0 ||
            o.aimd_decrease_factor > 1.0)
            return Status::NoDataInvalidConfig;
    } else if (o.adaptive == AdaptiveMode::Confidence) {
        if (o.min_k == 0 || o.min_k > o.max_k || o.max_k > kHardMaxDraftK)
            return Status::NoDataInvalidConfig;
        if (!std::isfinite(o.confidence_threshold) || o.confidence_threshold < 0.0 ||
            o.confidence_threshold > 1.0)
            return Status::NoDataInvalidConfig;
    } else if (o.adaptive != AdaptiveMode::None) {
        return Status::NoDataInvalidConfig;
    }
    if (!std::isfinite(o.retire_draft_cost_ratio) || o.retire_draft_cost_ratio < 0.0)
        return Status::NoDataInvalidConfig;
    return Status::Ok;
}

double SpecCounters::acceptance_rate() const noexcept {
    if (draft_proposed == 0) return 0.0;
    return static_cast<double>(draft_accepted) / static_cast<double>(draft_proposed);
}
double SpecCounters::node_acceptance_rate() const noexcept {
    if (draft_nodes == 0) return 0.0;
    return static_cast<double>(draft_accepted) / static_cast<double>(draft_nodes);
}
double SpecCounters::tokens_per_target_call() const noexcept {
    if (target_calls == 0) return 0.0;
    return static_cast<double>(tokens_emitted) / static_cast<double>(target_calls);
}
double SpecCounters::tokens_per_target_position() const noexcept {
    if (target_positions == 0) return 0.0;
    return static_cast<double>(tokens_emitted) / static_cast<double>(target_positions);
}
double SpecCounters::target_call_reduction() const noexcept {
    if (target_calls == 0) return 0.0;
    return static_cast<double>(tokens_emitted) / static_cast<double>(target_calls);
}

double expected_speedup(double a, double r) noexcept {
    if (!std::isfinite(a) || !std::isfinite(r) || r < 0.0) return 0.0;
    a = std::clamp(a, 0.0, 0.999);
    const double denom = (1.0 - a) + r * a;
    if (denom <= 0.0) return 0.0;
    return 1.0 / denom;
}

double expected_speedup_finite(double a, double r, size_t k) noexcept {
    if (!std::isfinite(a) || !std::isfinite(r) || r < 0.0 || k == 0) return 0.0;
    a = std::clamp(a, 0.0, 1.0);
    double tokens = 1.0;
    double term = 1.0;
    for (size_t j = 0; j < k; ++j) {
        term *= a;
        tokens += term;
    }
    const double time = 1.0 + static_cast<double>(k) * r;
    if (time <= 0.0) return 0.0;
    return tokens / time;
}

SpecRunResult run_greedy_spec(const std::vector<uint32_t>& prompt, size_t max_new,
                              const DraftFn& draft, const TargetContFn& target,
                              const SpecOptions& options, const ConfidenceFn& confidence) {
    SpecRunResult result;
    const Status opt_status = validate_options(options);
    if (opt_status != Status::Ok) {
        result.status = opt_status;
        result.sha256 = tokens_digest(result.tokens);
        return result;
    }
    if (max_new == 0) {
        result.status = Status::NoDataEmpty;
        result.sha256 = tokens_digest(result.tokens);
        return result;
    }
    if (!target) {
        result.status = Status::NoDataInvalidConfig;
        result.sha256 = tokens_digest(result.tokens);
        return result;
    }
    if (options.adaptive == AdaptiveMode::Confidence && !confidence) {
        result.status = Status::NoDataInvalidConfig;
        result.sha256 = tokens_digest(result.tokens);
        return result;
    }

    std::vector<uint32_t> seq = prompt;
    result.tokens.reserve(max_new);
    size_t cur_k = options.init_k;
    std::vector<uint32_t> window_permille;
    uint64_t window_sum = 0;
    uint64_t round_idx = 0;

    while (result.tokens.size() < max_new) {
        const size_t remaining = max_new - result.tokens.size();
        size_t k = 0;
        bool retired_now = false;

        if (result.counters.retired) {
            k = 0;
            result.counters.retired_rounds++;
        } else {
            if (options.collapse_retire && draft &&
                result.counters.draft_proposed >= options.retire_min_proposals) {
                const double rate = result.counters.acceptance_rate();
                if (expected_speedup_finite(rate, options.retire_draft_cost_ratio,
                                             std::max<size_t>(1, options.draft_k)) <= 1.0) {
                    result.counters.retired = true;
                    retired_now = true;
                    k = 0;
                    result.counters.retired_rounds++;
                }
            }
            if (k == 0 && !retired_now) {
                if (options.adaptive == AdaptiveMode::None) {
                    k = std::min(options.draft_k, remaining);
                } else if (options.adaptive == AdaptiveMode::Aimd) {
                    k = std::min(cur_k, remaining);
                } else {
                    const double conf = confidence(seq);
                    if (!std::isfinite(conf)) {
                        result.status = Status::NoDataNonFinite;
                        break;
                    }
                    if (conf < 0.0 || conf > 1.0) {
                        result.status = Status::NoDataInvalidConfig;
                        break;
                    }
                    if (conf < options.confidence_threshold) {
                        k = 0;
                    } else {
                        const long long proposed_k =
                            static_cast<long long>(std::llround(conf * static_cast<double>(options.max_k)));
                        size_t kk = static_cast<size_t>(std::max<long long>(0, proposed_k));
                        if (kk < options.min_k) kk = options.min_k;
                        if (kk > options.max_k) kk = options.max_k;
                        k = std::min(kk, remaining);
                    }
                }
            }
        }

        RoundLog log;
        log.round = round_idx++;
        log.seq_len_before = seq.size();
        log.draft_requested = k;
        log.retired_now = retired_now;

        if (k == 0 || !draft) {
            std::vector<uint32_t> t = target(seq, 1);
            result.counters.target_calls++;
            const size_t pos = t.empty() ? 0 : t.size();
            result.counters.target_positions += pos;
            log.target_calls = 1;
            log.target_positions = pos;
            if (t.empty()) {
                log.tokens_emitted = 0;
                result.rounds.push_back(log);
                result.draft_k_schedule.push_back(0);
                break;
            }
            const uint32_t tok = t.front();
            result.tokens.push_back(tok);
            seq.push_back(tok);
            result.counters.tokens_emitted = result.tokens.size();
            result.counters.no_draft_rounds++;
            result.counters.rounds++;
            log.tokens_emitted = 1;
            log.target_correction = true;
            log.drafted = false;
            result.rounds.push_back(log);
            result.draft_k_schedule.push_back(0);
            continue;
        }

        std::vector<uint32_t> drafts = draft(seq, k);
        result.counters.draft_calls++;
        if (drafts.size() > k) drafts.resize(k);
        size_t proposed = drafts.size();
        result.counters.draft_proposed += proposed;
        result.counters.draft_nodes += proposed;
        log.draft_proposed = proposed;
        log.draft_nodes = proposed;

        if (proposed == 0) {
            // Empty draft: target-only step, counted honestly.
            std::vector<uint32_t> t = target(seq, 1);
            result.counters.target_calls++;
            const size_t pos = t.empty() ? 0 : t.size();
            result.counters.target_positions += pos;
            log.target_calls = 1;
            log.target_positions = pos;
            if (!t.empty()) {
                const uint32_t tok = t.front();
                result.tokens.push_back(tok);
                seq.push_back(tok);
                result.counters.tokens_emitted = result.tokens.size();
                result.counters.no_draft_rounds++;
                log.tokens_emitted = 1;
                log.target_correction = true;
            }
            log.drafted = false;
            result.counters.rounds++;
            result.rounds.push_back(log);
            result.draft_k_schedule.push_back(0);
            if (log.tokens_emitted == 0) break;
            continue;
        }

        std::vector<uint32_t> t = target(seq, proposed + 1);
        result.counters.target_calls++;
        // Batched verification feeds the `proposed` draft tokens through the
        // target: `proposed` new target positions yield target greedy tokens
        // for every draft position plus the bonus/correction token (the
        // prompt-prefix logits are cached and shared with the baseline).
        const size_t target_pos = t.empty() ? 0 : proposed;
        result.counters.target_positions += target_pos;
        log.target_calls = 1;
        log.target_positions = target_pos;
        log.drafted = true;

        if (t.empty()) {
            // No target output: emit nothing (never fabricate).
            result.counters.rounds++;
            result.rounds.push_back(log);
            result.draft_k_schedule.push_back(static_cast<size_t>(k));
            break;
        }

        size_t accepted = 0;
        while (accepted < proposed && accepted < t.size() && drafts[accepted] == t[accepted]) {
            ++accepted;
        }
        const bool mismatch = accepted < proposed;
        const size_t rejected = proposed - accepted;
        result.counters.draft_accepted += accepted;
        result.counters.draft_rejected += rejected;
        log.accepted = accepted;

        size_t emitted_round = 0;
        size_t draft_emitted = 0;
        for (size_t j = 0; j < accepted && result.tokens.size() < max_new; ++j) {
            result.tokens.push_back(drafts[j]);
            seq.push_back(drafts[j]);
            ++emitted_round;
            ++draft_emitted;
        }
        bool correction = false;
        if (result.tokens.size() < max_new) {
            const size_t idx = mismatch ? accepted : proposed;
            if (idx < t.size()) {
                const uint32_t tok = t[idx];
                result.tokens.push_back(tok);
                seq.push_back(tok);
                ++emitted_round;
                correction = true;
            }
        }
        result.counters.tokens_emitted = result.tokens.size();
        log.tokens_emitted = emitted_round;
        log.draft_tokens_emitted = draft_emitted;
        log.target_correction = correction;
        result.counters.rounds++;
        result.rounds.push_back(log);
        result.draft_k_schedule.push_back(static_cast<size_t>(k));

        if (options.adaptive == AdaptiveMode::Aimd && proposed > 0) {
            const uint32_t permille =
                static_cast<uint32_t>(std::lround(1000.0 * static_cast<double>(accepted) /
                                                  static_cast<double>(proposed)));
            window_permille.push_back(permille);
            window_sum += permille;
            if (window_permille.size() > options.window) {
                window_sum -= window_permille.front();
                window_permille.erase(window_permille.begin());
            }
            const double mean = window_permille.empty()
                                    ? 0.0
                                    : static_cast<double>(window_sum) /
                                          (1000.0 * static_cast<double>(window_permille.size()));
            if (mean >= options.aimd_increase_threshold) {
                if (cur_k < options.max_k) ++cur_k;
            } else if (mean <= options.aimd_decrease_threshold) {
                if (cur_k > options.min_k) {
                    size_t next = static_cast<size_t>(
                        std::floor(static_cast<double>(cur_k) * options.aimd_decrease_factor));
                    if (next >= cur_k) next = cur_k - 1;
                    if (next < options.min_k) next = options.min_k;
                    cur_k = next;
                }
            }
        }

        if (emitted_round == 0) break;
    }

    result.sha256 = tokens_digest(result.tokens);
    return result;
}

SpecRunResult greedy_reference(const std::vector<uint32_t>& prompt, size_t max_new,
                               const TargetContFn& target) {
    SpecRunResult result;
    if (max_new == 0) {
        result.status = Status::NoDataEmpty;
        result.sha256 = tokens_digest(result.tokens);
        return result;
    }
    if (!target) {
        result.status = Status::NoDataInvalidConfig;
        result.sha256 = tokens_digest(result.tokens);
        return result;
    }
    std::vector<uint32_t> seq = prompt;
    result.tokens.reserve(max_new);
    uint64_t round_idx = 0;
    while (result.tokens.size() < max_new) {
        std::vector<uint32_t> t = target(seq, 1);
        result.counters.target_calls++;
        const size_t pos = t.empty() ? 0 : t.size();
        result.counters.target_positions += pos;
        RoundLog log;
        log.round = round_idx++;
        log.seq_len_before = seq.size();
        log.target_calls = 1;
        log.target_positions = pos;
        if (t.empty()) {
            result.counters.rounds++;
            result.rounds.push_back(log);
            result.draft_k_schedule.push_back(0);
            break;
        }
        const uint32_t tok = t.front();
        result.tokens.push_back(tok);
        seq.push_back(tok);
        log.tokens_emitted = 1;
        log.target_correction = true;
        result.counters.tokens_emitted = result.tokens.size();
        result.counters.rounds++;
        result.rounds.push_back(log);
        result.draft_k_schedule.push_back(0);
    }
    result.sha256 = tokens_digest(result.tokens);
    return result;
}

SpecRunResult run_tree_greedy_spec(const std::vector<uint32_t>& prompt, size_t max_new,
                                   const TreeDraftFn& draft, const TargetContFn& target,
                                   const SpecOptions& options) {
    SpecRunResult result;
    Status opt_status = validate_options(options);
    if (opt_status == Status::Ok && options.adaptive != AdaptiveMode::None)
        opt_status = Status::NoDataInvalidConfig;
    if (opt_status != Status::Ok) {
        result.status = opt_status;
        result.sha256 = tokens_digest(result.tokens);
        return result;
    }
    if (max_new == 0) {
        result.status = Status::NoDataEmpty;
        result.sha256 = tokens_digest(result.tokens);
        return result;
    }
    if (!target || !draft) {
        result.status = Status::NoDataInvalidConfig;
        result.sha256 = tokens_digest(result.tokens);
        return result;
    }
    std::vector<uint32_t> seq = prompt;
    result.tokens.reserve(max_new);
    const size_t branches_requested = options.tree ? options.tree_branches : 1;
    uint64_t round_idx = 0;

    while (result.tokens.size() < max_new) {
        const size_t remaining = max_new - result.tokens.size();
        const size_t k = std::min(options.draft_k, remaining);
        RoundLog log;
        log.round = round_idx++;
        log.seq_len_before = seq.size();
        log.draft_requested = k;

        std::vector<std::vector<uint32_t>> branches;
        if (k > 0) {
            branches = draft(seq, k, branches_requested);
            result.counters.draft_calls++;
            if (branches.size() > branches_requested) branches.resize(branches_requested);
            for (auto & b : branches) {
                if (b.size() > k) b.resize(k);
            }
            branches.erase(std::remove_if(branches.begin(), branches.end(),
                                          [](const std::vector<uint32_t>& b) { return b.empty(); }),
                           branches.end());
        }

        size_t nodes = 0;
        size_t max_len = 0;
        for (const auto & b : branches) {
            nodes += b.size();
            max_len = std::max(max_len, b.size());
        }
        result.counters.draft_nodes += nodes;
        result.counters.draft_proposed += nodes;
        log.draft_nodes = nodes;
        log.draft_proposed = nodes;

        if (branches.empty()) {
            std::vector<uint32_t> t = target(seq, 1);
            result.counters.target_calls++;
            log.target_calls = 1;
            const size_t pos = t.empty() ? 0 : t.size();
            result.counters.target_positions += pos;
            log.target_positions = pos;
            if (!t.empty()) {
                const uint32_t tok = t.front();
                result.tokens.push_back(tok);
                seq.push_back(tok);
                result.counters.tokens_emitted = result.tokens.size();
                result.counters.no_draft_rounds++;
                log.tokens_emitted = 1;
                log.target_correction = true;
            }
            log.drafted = false;
            result.counters.rounds++;
            result.rounds.push_back(log);
            result.draft_k_schedule.push_back(0);
            if (log.tokens_emitted == 0) break;
            continue;
        }

        std::vector<uint32_t> t = target(seq, max_len + 1);
        result.counters.target_calls++;
        // Parallel tree verification evaluates all candidate nodes in one
        // batched target forward; modeled positions = tree nodes.
        const size_t target_pos = t.empty() ? 0 : nodes;
        result.counters.target_positions += target_pos;
        log.target_calls = 1;
        log.target_positions = target_pos;
        log.drafted = true;
        if (t.empty()) {
            result.counters.rounds++;
            result.rounds.push_back(log);
            result.draft_k_schedule.push_back(k);
            break;
        }

        size_t accepted = 0;
        for (const auto & b : branches) {
            size_t lcp = 0;
            while (lcp < b.size() && lcp < t.size() && b[lcp] == t[lcp]) ++lcp;
            accepted = std::max(accepted, lcp);
        }
        if (accepted > max_len) accepted = max_len;
        const size_t rejected = nodes > accepted ? nodes - accepted : 0;
        result.counters.draft_accepted += accepted;
        result.counters.draft_rejected += rejected;
        log.accepted = accepted;

        size_t emitted_round = 0;
        for (size_t j = 0; j < accepted && result.tokens.size() < max_new; ++j) {
            result.tokens.push_back(t[j]);
            seq.push_back(t[j]);
            ++emitted_round;
        }
        bool correction = false;
        if (result.tokens.size() < max_new && accepted < t.size()) {
            const uint32_t tok = t[accepted];
            result.tokens.push_back(tok);
            seq.push_back(tok);
            ++emitted_round;
            correction = true;
        }
        result.counters.tokens_emitted = result.tokens.size();
        log.tokens_emitted = emitted_round;
        log.draft_tokens_emitted = std::min(accepted, emitted_round);
        log.target_correction = correction;
        result.counters.rounds++;
        result.rounds.push_back(log);
        result.draft_k_schedule.push_back(k);
        if (emitted_round == 0) break;
    }

    result.sha256 = tokens_digest(result.tokens);
    return result;
}

EquivalenceReport verify_greedy_equivalence(const SpecRunResult& spec,
                                            const SpecRunResult& ref) {
    EquivalenceReport report;
    if (spec.status != Status::Ok) {
        report.status = spec.status;
        report.spec_sha256 = spec.sha256;
        report.ref_sha256 = ref.sha256;
        report.identical = false;
        return report;
    }
    if (ref.status != Status::Ok) {
        report.status = ref.status;
        report.spec_sha256 = spec.sha256;
        report.ref_sha256 = ref.sha256;
        report.identical = false;
        return report;
    }
    const std::string actual_spec = tokens_digest(spec.tokens);
    const std::string actual_ref = tokens_digest(ref.tokens);
    report.spec_sha256 = actual_spec;
    report.ref_sha256 = actual_ref;
    if (spec.sha256 != actual_spec || ref.sha256 != actual_ref || spec.sha256.empty() ||
        ref.sha256.empty()) {
        report.status = Status::RedTamper;
        report.identical = false;
        return report;
    }
    if (spec.tokens != ref.tokens || spec.sha256 != ref.sha256) {
        report.status = Status::RedMismatch;
        report.identical = false;
        return report;
    }
    report.status = Status::Ok;
    report.identical = true;
    return report;
}

/* ---- Distribution sampling ---------------------------------------------- */
bool normalize_distribution(std::vector<double> * p) {
    if (p == nullptr || p->empty()) return false;
    double sum = 0.0;
    for (double v : *p) {
        if (!std::isfinite(v) || v < 0.0) return false;
        sum += v;
    }
    if (!std::isfinite(sum) || sum <= 0.0) return false;
    for (double & v : *p) v /= sum;
    return true;
}

bool distribution_valid(const std::vector<double>& p) noexcept {
    if (p.empty()) return false;
    double sum = 0.0;
    for (double v : p) {
        if (!std::isfinite(v) || v < 0.0) return false;
        sum += v;
    }
    return std::isfinite(sum) && std::abs(sum - 1.0) <= 1e-6;
}

uint32_t sample_from(const std::vector<double>& normalized_p, SplitMix64 & rng) {
    if (normalized_p.empty()) return 0;
    const double u = rng.uniform01();
    double cdf = 0.0;
    for (size_t i = 0; i < normalized_p.size(); ++i) {
        cdf += normalized_p[i];
        if (u < cdf && normalized_p[i] > 0.0) return static_cast<uint32_t>(i);
    }
    for (size_t i = normalized_p.size(); i > 0; --i) {
        if (normalized_p[i - 1] > 0.0) return static_cast<uint32_t>(i - 1);
    }
    return 0;
}

SampleStep speculative_sample_step(const std::vector<double>& target_p,
                                   const std::vector<double>& draft_q,
                                   SplitMix64 & rng, SampleCounters & counters) {
    SampleStep out;
    if (target_p.size() != draft_q.size() || target_p.empty()) {
        out.status = Status::NoDataInvalidConfig;
        return out;
    }
    if (!valid_distribution_vec(target_p)) {
        out.status = invalid_distribution_status(target_p);
        return out;
    }
    if (!valid_distribution_vec(draft_q)) {
        out.status = invalid_distribution_status(draft_q);
        return out;
    }
    if (!distribution_valid(target_p) || !distribution_valid(draft_q)) {
        out.status = Status::NoDataInvalidConfig;
        return out;
    }
    counters.steps++;
    counters.draft_samples++;
    counters.draft_positions_modeled++;
    counters.target_positions_modeled++;
    const uint32_t x = sample_from(draft_q, rng);
    const double qx = draft_q[x];
    const double px = target_p[x];
    const double accept_prob = qx > 0.0 ? std::min(1.0, px / qx) : 0.0;
    if (rng.uniform01() < accept_prob) {
        out.token = x;
        out.accepted = true;
        out.resampled = false;
        counters.accepted++;
        return out;
    }
    counters.rejected++;
    std::vector<double> residual(target_p.size(), 0.0);
    double mass = 0.0;
    for (size_t i = 0; i < target_p.size(); ++i) {
        residual[i] = std::max(target_p[i] - draft_q[i], 0.0);
        mass += residual[i];
    }
    if (mass > 0.0 && std::isfinite(mass)) {
        for (double & v : residual) v /= mass;
        out.token = sample_from(residual, rng);
    } else {
        out.token = sample_from(target_p, rng);
    }
    out.accepted = false;
    out.resampled = true;
    counters.residual_samples++;
    return out;
}

SampleStep naive_draft_sample_step(const std::vector<double>& draft_q,
                                   SplitMix64 & rng, SampleCounters & counters) {
    SampleStep out;
    if (!valid_distribution_vec(draft_q)) {
        out.status = draft_q.empty() ? Status::NoDataInvalidConfig
                                     : invalid_distribution_status(draft_q);
        return out;
    }
    if (!distribution_valid(draft_q)) {
        out.status = Status::NoDataInvalidConfig;
        return out;
    }
    counters.steps++;
    counters.draft_samples++;
    counters.draft_positions_modeled++;
    out.token = sample_from(draft_q, rng);
    out.accepted = false;
    out.resampled = false;
    return out;
}

TreeSampleStep tree_speculative_sample_step(const std::vector<double>& target_p,
                                            const std::vector<double>& draft_q,
                                            const std::vector<size_t>& candidates,
                                            SplitMix64 & rng, SampleCounters & counters) {
    TreeSampleStep out;
    if (target_p.size() != draft_q.size() || target_p.empty()) {
        out.status = Status::NoDataInvalidConfig;
        return out;
    }
    if (!valid_distribution_vec(target_p)) {
        out.status = invalid_distribution_status(target_p);
        return out;
    }
    if (!valid_distribution_vec(draft_q)) {
        out.status = invalid_distribution_status(draft_q);
        return out;
    }
    if (!distribution_valid(target_p) || !distribution_valid(draft_q)) {
        out.status = Status::NoDataInvalidConfig;
        return out;
    }
    if (candidates.empty() || candidates.size() > target_p.size()) {
        out.status = Status::NoDataInvalidConfig;
        return out;
    }
    std::unordered_set<size_t> seen;
    seen.reserve(candidates.size() * 2);
    for (size_t c : candidates) {
        if (c >= target_p.size() || !seen.insert(c).second) {
            out.status = Status::NoDataInvalidConfig;
            return out;
        }
    }

    counters.steps++;
    counters.draft_samples++;
    counters.draft_positions_modeled++;
    const size_t b = candidates.size();
    counters.target_positions_modeled += b; // batched evaluation of b candidates
    const uint32_t x = sample_from(draft_q, rng);
    const bool in_batch = seen.find(x) != seen.end();
    const double qx = draft_q[x];
    if (in_batch) {
        out.used_batch_candidate = true;
    } else {
        out.fallback_full_target = true;
        counters.target_positions_modeled += 1;
    }
    const double px = target_p[x];
    const double accept_prob = qx > 0.0 ? std::min(1.0, px / qx) : 0.0;
    out.candidates_evaluated = b;
    out.target_positions_modeled = b + (in_batch ? 0 : 1);
    if (rng.uniform01() < accept_prob) {
        out.token = x;
        out.accepted = true;
        out.resampled = false;
        counters.accepted++;
        return out;
    }
    counters.rejected++;
    // Residual needs full target support; if the batch was sufficient before
    // (in_batch), charge one full target evaluation for the residual.
    if (in_batch) {
        out.fallback_full_target = true;
        counters.target_positions_modeled += 1;
        out.target_positions_modeled += 1;
    }
    std::vector<double> residual(target_p.size(), 0.0);
    double mass = 0.0;
    for (size_t i = 0; i < target_p.size(); ++i) {
        residual[i] = std::max(target_p[i] - draft_q[i], 0.0);
        mass += residual[i];
    }
    if (mass > 0.0 && std::isfinite(mass)) {
        for (double & v : residual) v /= mass;
        out.token = sample_from(residual, rng);
    } else {
        out.token = sample_from(target_p, rng);
    }
    out.accepted = false;
    out.resampled = true;
    counters.residual_samples++;
    return out;
}

/* ---- Early exit / compute allocation helpers ---------------------------- */
double contraction_residual_bound(double init_step_norm, double lipschitz,
                                  int depth) noexcept {
    if (!std::isfinite(init_step_norm) || !std::isfinite(lipschitz) || depth < 0)
        return std::numeric_limits<double>::infinity();
    if (init_step_norm < 0.0) return std::numeric_limits<double>::infinity();
    if (lipschitz <= 0.0 || lipschitz >= 1.0) return std::numeric_limits<double>::infinity();
    const double ld = std::pow(lipschitz, static_cast<double>(depth));
    const double bound = (ld / (1.0 - lipschitz)) * init_step_norm;
    if (!std::isfinite(bound)) return std::numeric_limits<double>::infinity();
    return bound;
}

bool certify_top1_margin(double margin, double readout_op_norm,
                         double residual_bound) noexcept {
    if (!std::isfinite(margin) || !std::isfinite(readout_op_norm) ||
        !std::isfinite(residual_bound))
        return false;
    if (margin <= 0.0 || readout_op_norm < 0.0 || residual_bound < 0.0) return false;
    return margin > 2.0 * readout_op_norm * residual_bound;
}

ThresholdCalibration calibrate_threshold(const std::vector<double>& scores,
                                         const std::vector<bool>& good,
                                         double min_good_rate,
                                         bool higher_is_safer) noexcept {
    ThresholdCalibration out;
    if (scores.empty() || scores.size() != good.size() || !std::isfinite(min_good_rate) ||
        min_good_rate < 0.0 || min_good_rate > 1.0) {
        return out;
    }
    for (double s : scores) {
        if (!std::isfinite(s)) return out;
    }
    std::vector<size_t> order(scores.size());
    for (size_t i = 0; i < order.size(); ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        if (scores[a] == scores[b]) return a < b;
        return higher_is_safer ? scores[a] > scores[b] : scores[a] < scores[b];
    });
    size_t best_good = 0;
    size_t best_count = 0;
    double best_threshold = 0.0;
    double best_quality = 0.0;
    size_t count = 0;
    size_t good_count = 0;
    size_t i = 0;
    while (i < order.size()) {
        const double threshold = scores[order[i]];
        // Include all tied scores at this threshold.
        while (i < order.size() && scores[order[i]] == threshold) {
            ++count;
            if (good[order[i]]) ++good_count;
            ++i;
        }
        const double quality = static_cast<double>(good_count) / static_cast<double>(count);
        if (quality >= min_good_rate) {
            if (count > best_count) {
                best_count = count;
                best_good = good_count;
                best_threshold = threshold;
                best_quality = quality;
            }
        }
    }
    if (best_count == 0) {
        out.ok = false;
        return out;
    }
    out.ok = true;
    out.threshold = best_threshold;
    out.dev_quality = best_quality;
    out.selected_count = best_good;
    return out;
}

/* ---- Modeled cost accounting -------------------------------------------- */
CostEstimate estimate_cost_from_rounds(const std::vector<RoundLog>& rounds,
                                       const CostModelConfig& config) {
    CostEstimate out;
    for (const RoundLog & r : rounds) {
        const size_t new_pos = r.target_positions;
        const size_t seq_before = r.seq_len_before;
        const double draft_nodes = static_cast<double>(
            r.draft_nodes > 0 ? r.draft_nodes : r.draft_proposed);
        const bool drafted_round = r.drafted && draft_nodes > 0.0;

        double round_positions = 0.0;
        double round_calls = 0.0;
        double kv_read_tokens = 0.0;
        double kv_write_tokens = 0.0;

        if (!config.incremental_cache) {
            round_positions = static_cast<double>(seq_before + new_pos);
            round_calls = config.batched_verify
                              ? static_cast<double>(std::max<size_t>(1, r.target_calls))
                              : static_cast<double>(std::max<size_t>(1, seq_before + new_pos));
            kv_read_tokens = static_cast<double>(seq_before + new_pos);
            kv_write_tokens = static_cast<double>(seq_before + new_pos);
        } else if (config.batched_verify) {
            round_positions = static_cast<double>(new_pos);
            round_calls = static_cast<double>(r.target_calls);
            kv_read_tokens = static_cast<double>(seq_before + new_pos);
            kv_write_tokens = static_cast<double>(new_pos);
        } else {
            // Sequential verification: each new position is its own target call,
            // reading the growing context (seq_before + j).
            const size_t n = new_pos;
            round_positions = static_cast<double>(n);
            if (r.target_calls > 0 && n > 0) {
                round_calls = static_cast<double>(n);
                double sum = 0.0;
                for (size_t j = 1; j <= n; ++j) {
                    sum += static_cast<double>(seq_before + j);
                }
                kv_read_tokens = sum;
                kv_write_tokens = static_cast<double>(n);
            } else {
                round_calls = static_cast<double>(r.target_calls);
                kv_read_tokens = 0.0;
                kv_write_tokens = 0.0;
            }
        }

        out.target_positions += round_positions;
        out.target_calls += round_calls;
        out.draft_tokens += drafted_round ? draft_nodes : 0.0;
        out.draft_calls += drafted_round ? static_cast<double>(r.draft_proposed > 0 || draft_nodes > 0 ? 1 : 0)
                                         : 0.0;
        out.tokens_emitted += static_cast<double>(r.tokens_emitted);

        const double w_t = config.target_params * config.weight_bytes_per_param;
        const double w_d = config.draft_params * config.weight_bytes_per_param;
        out.target_linear_flops += 2.0 * config.target_params * round_positions;
        out.draft_linear_flops +=
            2.0 * config.draft_params * (drafted_round ? draft_nodes : 0.0);
        out.target_weight_bytes_read += round_calls * w_t;
        out.draft_weight_bytes_read +=
            (drafted_round ? 1.0 : 0.0) * w_d;
        out.target_kv_bytes_read += kv_read_tokens * config.kv_bytes_per_token;
        out.target_kv_bytes_written += kv_write_tokens * config.kv_bytes_per_token;
    }
    out.total_linear_flops = out.target_linear_flops + out.draft_linear_flops;
    out.total_bytes = out.target_weight_bytes_read + out.draft_weight_bytes_read +
                      out.target_kv_bytes_read + out.target_kv_bytes_written;
    if (out.tokens_emitted > 0.0) {
        out.flops_per_token = out.total_linear_flops / out.tokens_emitted;
        out.bytes_per_token = out.total_bytes / out.tokens_emitted;
    }
    return out;
}

} // namespace cyber::spec::nextgen
