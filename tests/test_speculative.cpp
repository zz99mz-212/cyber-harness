#include "cyber/speculative.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using cyber::spec::DecodeMeasurement;
using cyber::spec::DraftFn;
using cyber::spec::SpecResult;
using cyber::spec::TargetFn;

namespace {

int g_fail = 0;

#define CHECK(cond)                                                  \
    do {                                                             \
        if (!(cond)) {                                               \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n"; \
            ++g_fail;                                                \
        }                                                            \
    } while (0)

constexpr uint32_t kVocab = 64;

/* Deterministic toy target model: next token is a hash of the whole prefix. */
uint32_t next_token(const std::vector<uint32_t>& prefix) {
    uint64_t h = 1469598103934665603ull;
    for (uint32_t t : prefix) {
        h ^= t;
        h *= 1099511628211ull;
    }
    h ^= static_cast<uint64_t>(prefix.size()) * 1315423911ull;
    return static_cast<uint32_t>(h % kVocab);
}

/* Greedy continuation of length n. */
std::vector<uint32_t> continuation(std::vector<uint32_t> prefix, size_t n) {
    std::vector<uint32_t> out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const uint32_t t = next_token(prefix);
        out.push_back(t);
        prefix.push_back(t);
    }
    return out;
}

/* Target with a healthy continuation window (one call verifies k drafts). */
TargetFn target_model() {
    return [](const std::vector<uint32_t>& prefix) { return continuation(prefix, 16); };
}

/* Target that only ever returns one token: correctness must survive, but the
 * verifier has to pay one call per verified position. */
TargetFn target_short() {
    return [](const std::vector<uint32_t>& prefix) {
        return std::vector<uint32_t>{next_token(prefix)};
    };
}

/* Draft policies with controlled per-token agreement. */
DraftFn draft_perfect() {
    return [](const std::vector<uint32_t>& prefix, size_t n) { return continuation(prefix, n); };
}

DraftFn draft_adversarial() {
    return [](const std::vector<uint32_t>& prefix, size_t n) {
        std::vector<uint32_t> d = continuation(prefix, n);
        for (uint32_t& x : d) x = (x + 1) % kVocab;
        return d;
    };
}

DraftFn draft_half() {
    return [](const std::vector<uint32_t>& prefix, size_t n) {
        std::vector<uint32_t> d = continuation(prefix, n);
        for (size_t j = n / 2; j < d.size(); ++j) d[j] = (d[j] + 1) % kVocab;
        return d;
    };
}

/* Agrees on the first draft position only: measured acceptance ~ 1/k. */
DraftFn draft_quarter() {
    return [](const std::vector<uint32_t>& prefix, size_t n) {
        std::vector<uint32_t> d = continuation(prefix, n);
        for (size_t j = 1; j < d.size(); ++j) d[j] = (d[j] + 1) % kVocab;
        return d;
    };
}

/* Deliberately poisoned drafter: the first proposal is never the target's
 * choice (a negative control for the verifier). */
DraftFn draft_poison_first() {
    return [](const std::vector<uint32_t>& prefix, size_t n) {
        std::vector<uint32_t> d = continuation(prefix, n);
        if (!d.empty()) d[0] = (d[0] + 1) % kVocab;
        return d;
    };
}

/* Mostly-correct drafter whose LAST proposal is always wrong: acceptance stays
 * high enough that the retire gate keeps it, so the verifier is exercised for
 * the whole run. */
DraftFn draft_poison_last() {
    return [](const std::vector<uint32_t>& prefix, size_t n) {
        std::vector<uint32_t> d = continuation(prefix, n);
        if (!d.empty()) d.back() = (d.back() + 1) % kVocab;
        return d;
    };
}

struct Rng {
    uint64_t s;
    uint64_t next() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        return s;
    }
    uint32_t token() { return static_cast<uint32_t>(next() % kVocab); }
};

std::vector<uint32_t> random_prompt(uint64_t seed, size_t len) {
    Rng rng{seed * 2862933555777941757ull + 3037000493ull};
    std::vector<uint32_t> p;
    p.reserve(len);
    for (size_t i = 0; i < len; ++i) p.push_back(rng.token());
    return p;
}

/* Independent re-statement of the documented receipt: SHA-256 over the token
 * stream as uint32 little-endian. */
std::string digest(const std::vector<uint32_t>& tokens) {
    std::string bytes;
    for (uint32_t t : tokens) {
        bytes.push_back(static_cast<char>(t & 0xffu));
        bytes.push_back(static_cast<char>((t >> 8) & 0xffu));
        bytes.push_back(static_cast<char>((t >> 16) & 0xffu));
        bytes.push_back(static_cast<char>((t >> 24) & 0xffu));
    }
    return cyber::core::sha256_hex(std::string_view(bytes));
}

bool approx(double a, double b, double eps) { return std::fabs(a - b) <= eps; }

struct Policy {
    std::string name;
    DraftFn     draft;
    double      expected_rate; /* per-token agreement */
};

std::vector<Policy> policies() {
    return {
        {"perfect(100%)", draft_perfect(), 1.0},
        {"half(50%)", draft_half(), 0.5},
        {"adversarial(0%)", draft_adversarial(), 0.0},
    };
}

/* Correctness invariant: identical to greedy for random prompts, all rates. */
void test_identity_random() {
    const TargetFn target = target_model();
    size_t checked = 0;
    for (uint64_t seed = 1; seed <= 8; ++seed) {
        const std::vector<uint32_t> prompt = random_prompt(seed, 1 + seed % 7);
        const std::vector<uint32_t> greedy = cyber::spec::greedy_decode(prompt, 48, target);
        for (const auto& p : policies()) {
            const SpecResult r = cyber::spec::speculate(prompt, 48, 4, p.draft, target);
            CHECK(r.tokens == greedy);
            CHECK(r.sha256 == digest(r.tokens));
            CHECK(r.sha256 == digest(greedy));
            CHECK(r.sha256.size() == 64);
            ++checked;
        }
    }
    std::cout << "identity vs greedy: " << checked << " runs identical\n";
}

/* Measured acceptance rate tracks the draft policy. */
void test_acceptance_measured() {
    const TargetFn target = target_model();
    const std::vector<uint32_t> prompt = random_prompt(42, 5);
    for (const auto& p : policies()) {
        const SpecResult r = cyber::spec::speculate(prompt, 64, 4, p.draft, target);
        CHECK(approx(r.acceptance_rate, p.expected_rate, 0.05));
        CHECK(r.draft_proposed > 0);
        CHECK(r.draft_accepted <= r.draft_proposed);
        CHECK(r.tokens.size() == 64);
    }
}

/* Target-call accounting: 100% acceptance saves ~k per round, 0% never costs
 * more than plain decoding. */
void test_target_calls() {
    const TargetFn target = target_model();
    const std::vector<uint32_t> prompt = random_prompt(7, 4);
    constexpr size_t kMaxNew = 40;
    constexpr size_t kDraft = 4;

    size_t plain_calls = 0;
    const std::vector<uint32_t> greedy =
        cyber::spec::greedy_decode(prompt, kMaxNew, target, &plain_calls);
    CHECK(plain_calls == kMaxNew);

    const SpecResult perfect =
        cyber::spec::speculate(prompt, kMaxNew, kDraft, draft_perfect(), target);
    CHECK(perfect.tokens == greedy);
    /* Each round emits k+1 tokens with one target call. */
    CHECK(perfect.target_calls == kMaxNew / (kDraft + 1));

    const SpecResult adversarial =
        cyber::spec::speculate(prompt, kMaxNew, kDraft, draft_adversarial(), target);
    CHECK(adversarial.tokens == greedy);
    /* One rejected draft + one correction token per round: exactly the
     * baseline, never more. */
    CHECK(adversarial.target_calls == plain_calls);

    /* The 0% bound in general: no round may cost more than one extra call over
     * plain decoding. */
    CHECK(adversarial.target_calls <= plain_calls + kMaxNew / 1);
}

/* A target with a one-token window: still correct, and the verifier honestly
 * falls back to one call per verified position. */
void test_short_target_window() {
    const TargetFn short_target = target_short();
    const std::vector<uint32_t> prompt = random_prompt(11, 3);
    size_t plain_calls = 0;
    const std::vector<uint32_t> greedy =
        cyber::spec::greedy_decode(prompt, 24, short_target, &plain_calls);
    const SpecResult r = cyber::spec::speculate(prompt, 24, 4, draft_perfect(), short_target);
    CHECK(r.tokens == greedy);
    CHECK(r.target_calls >= plain_calls); /* no free lunch from a short window */
    CHECK(r.target_calls <= plain_calls + 4); /* at most the window tail */
}

/* sha determinism: same inputs -> same receipt. */
void test_sha_determinism() {
    const TargetFn target = target_model();
    const std::vector<uint32_t> prompt = random_prompt(99, 6);
    const SpecResult a = cyber::spec::speculate(prompt, 32, 4, draft_half(), target);
    const SpecResult b = cyber::spec::speculate(prompt, 32, 4, draft_half(), target);
    CHECK(a.sha256 == b.sha256);
    CHECK(a.tokens == b.tokens);
    CHECK(a.draft_proposed == b.draft_proposed);
    CHECK(a.target_calls == b.target_calls);

    const SpecResult other =
        cyber::spec::speculate(random_prompt(100, 6), 32, 4, draft_half(), target);
    CHECK(other.sha256 != a.sha256);
}

/* MODEL formula: documented limits and monotonicity. */
void test_speedup_model() {
    using cyber::spec::expected_speedup;

    /* No acceptance: speedup is exactly 1 (no tokens saved, no draft cost at
     * r = 0). */
    CHECK(approx(expected_speedup(0.0, 0.0), 1.0, 1e-12));

    /* Finite window, 100% acceptance, free drafts: the target-call reduction
     * is exactly k + 1. */
    CHECK(approx(expected_speedup(1.0, 0.0, 4), 5.0, 1e-12));
    CHECK(approx(expected_speedup(1.0, 0.0, 1), 2.0, 1e-12));

    /* Draft cost can only hurt. */
    CHECK(expected_speedup(0.5, 0.1, 4) > expected_speedup(0.5, 0.5, 4));

    /* More acceptance can only help. */
    double prev = -1.0;
    for (double a = 0.0; a <= 1.0; a += 0.1) {
        const double s = expected_speedup(a, 0.1, 4);
        CHECK(s >= prev);
        prev = s;
    }

    /* Unbounded-window model is clamped at a = 1 and stays finite/positive. */
    const double clamped = expected_speedup(1.0, 0.1);
    CHECK(std::isfinite(clamped));
    CHECK(clamped > 1.0);
    CHECK(approx(expected_speedup(0.0, 0.1), 1.0, 1e-12));
}

/* ==========================================================================
 * SYN-06 end-to-end lane: sampled target, accounted verifier, retire gate,
 * negative control and seeded determinism.
 * ========================================================================== */

/* ---- A fixed-seed categorical target -------------------------------------
 *
 * The TargetFn contract is "the target's own next tokens for prefix", so a
 * sampled mode is expressed as a stateless sampler: the token at a position is
 * drawn from a categorical distribution that depends only on (prefix content,
 * seed).  That is a real fixed-seed sampler (not argmax), and because it is a
 * pure function of the prefix, target-alone decoding and speculative decoding
 * must agree token for token.
 */
constexpr uint32_t kSampleVocab = 8;

uint32_t mix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ull;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
    return static_cast<uint32_t>((x ^ (x >> 31)) >> 32);
}

uint32_t sampled_token(const std::vector<uint32_t>& prefix, uint64_t seed) {
    uint64_t h = seed * 0x9e3779b97f4a7c15ull + 0x2545f4914f6cdd1dull;
    for (uint32_t t : prefix) h = h * 6364136223846793005ull + t + 1442695040888963407ull;
    h ^= static_cast<uint64_t>(prefix.size()) * 0xff51afd7ed558ccdull;

    uint64_t w[kSampleVocab];
    uint64_t total = 0;
    for (uint32_t i = 0; i < kSampleVocab; ++i) {
        h = mix64(h + i);
        w[i] = (h >> 32) + 1; /* strictly positive weight */
        total += w[i];
    }
    uint64_t pick = mix64(h) % total;
    uint64_t acc = 0;
    for (uint32_t i = 0; i < kSampleVocab; ++i) {
        acc += w[i];
        if (pick < acc) return i;
    }
    return kSampleVocab - 1;
}

TargetFn target_sampled(uint64_t seed) {
    return [seed](const std::vector<uint32_t>& prefix) {
        std::vector<uint32_t> out;
        out.reserve(16);
        std::vector<uint32_t> p = prefix;
        for (size_t i = 0; i < 16; ++i) {
            const uint32_t t = sampled_token(p, seed);
            out.push_back(t);
            p.push_back(t);
        }
        return out;
    };
}

/* Drafter that follows the same sampler for its first `faithful` proposals and
 * then perturbs (agreement decays with the window). */
DraftFn draft_sampled(uint64_t seed, size_t faithful) {
    return [seed, faithful](const std::vector<uint32_t>& prefix, size_t n) {
        std::vector<uint32_t> d;
        d.reserve(n);
        std::vector<uint32_t> p = prefix;
        for (size_t i = 0; i < n; ++i) {
            uint32_t t = sampled_token(p, seed);
            if (i >= faithful) t = (t + 1) % kSampleVocab;
            d.push_back(t);
            p.push_back(t);
        }
        return d;
    };
}

/* ---- Instrumented trace + independent accounting ------------------------ */

struct TargetCallRecord {
    size_t                prefix_len;
    std::vector<uint32_t> pred;
};
struct DraftCallRecord {
    size_t                prefix_len;
    std::vector<uint32_t> tokens;
};
struct Trace {
    std::vector<TargetCallRecord> target;
    std::vector<DraftCallRecord>  draft;
};

TargetFn traced_target(TargetFn inner, Trace& tr) {
    return [inner = std::move(inner), &tr](const std::vector<uint32_t>& prefix) {
        std::vector<uint32_t> r = inner(prefix);
        tr.target.push_back(TargetCallRecord{prefix.size(), r});
        return r;
    };
}

DraftFn traced_draft(DraftFn inner, Trace& tr) {
    return [inner = std::move(inner), &tr](const std::vector<uint32_t>& prefix, size_t n) {
        std::vector<uint32_t> r = inner(prefix, n);
        tr.draft.push_back(DraftCallRecord{prefix.size(), r});
        return r;
    };
}

struct AcceptedToken {
    size_t   index;
    uint32_t token;
};
struct RejectedDraft {
    size_t   index;
    size_t   position; /* j within the draft window */
    uint32_t draft;
    uint32_t target;
};
struct EmittedToken {
    size_t   index;
    uint32_t token;
};

/* Counts reconstructed from the recorded calls, independently of the library's
 * counters.  `not_accepted` is every proposed draft that was not accepted
 * (the mismatch and the unevaluated tail of that window). */
struct ReplayCounts {
    size_t rounds        = 0;
    size_t accepted      = 0;
    size_t not_accepted  = 0;
    size_t bonus         = 0;
    size_t corrections   = 0;
    size_t target_calls  = 0;
    bool   trace_consistent = true;

    std::vector<uint32_t>      tokens;
    std::vector<AcceptedToken> accepted_tokens;
    std::vector<RejectedDraft> rejected_drafts;
    std::vector<EmittedToken>  bonus_tokens;
    std::vector<EmittedToken>  correction_tokens;
};

ReplayCounts replay(const std::vector<uint32_t>& prompt, size_t max_new, size_t draft_k,
                    const Trace& tr) {
    ReplayCounts c;
    std::vector<uint32_t> seq = prompt;
    size_t ti = 0;
    size_t di = 0;

    while (c.tokens.size() < max_new) {
        ++c.rounds;
        /* The prediction window is per round: the library re-fetches it after
         * every emitted token, so a stale window from the previous round must
         * never satisfy a lookup. */
        std::vector<uint32_t> pred;
        size_t pred_from = 0;
        const size_t remaining = max_new - c.tokens.size();
        const size_t k         = std::min(draft_k, remaining);

        std::vector<uint32_t> drafts;
        if (di < tr.draft.size() && tr.draft[di].prefix_len == seq.size()) {
            drafts = tr.draft[di].tokens;
            ++di;
        }
        if (drafts.size() > k) drafts.resize(k);

        auto pred_at = [&](size_t pos) -> std::optional<uint32_t> {
            if (pos >= pred_from && pos - pred_from < pred.size()) return pred[pos - pred_from];
            if (ti >= tr.target.size() || tr.target[ti].prefix_len != seq.size() + pos) {
                c.trace_consistent = false;
                return std::nullopt;
            }
            pred = tr.target[ti].pred;
            pred_from = pos;
            ++ti;
            ++c.target_calls;
            if (pred.empty()) return std::nullopt;
            return pred.front();
        };

        size_t   accepted      = 0;
        bool     rejected      = false;
        bool     have_correction = false;
        uint32_t correction    = 0;
        for (size_t j = 0; j < drafts.size(); ++j) {
            const std::optional<uint32_t> t = pred_at(j);
            if (!t) {
                rejected = true;
                break;
            }
            if (drafts[j] != *t) {
                rejected = true;
                correction = *t;
                have_correction = true;
                c.rejected_drafts.push_back(
                    RejectedDraft{c.tokens.size() + accepted, j, drafts[j], *t});
                break;
            }
            ++accepted;
        }

        std::optional<uint32_t> bonus;
        if (!rejected && c.tokens.size() + accepted < max_new) bonus = pred_at(accepted);

        for (size_t j = 0; j < accepted; ++j) {
            c.accepted_tokens.push_back(AcceptedToken{c.tokens.size(), drafts[j]});
            seq.push_back(drafts[j]);
            c.tokens.push_back(drafts[j]);
        }
        c.accepted += accepted;
        c.not_accepted += drafts.size() - accepted;

        if (rejected) {
            if (have_correction && c.tokens.size() < max_new) {
                c.correction_tokens.push_back(EmittedToken{c.tokens.size(), correction});
                seq.push_back(correction);
                c.tokens.push_back(correction);
                ++c.corrections;
            }
        } else if (bonus && c.tokens.size() < max_new) {
            c.bonus_tokens.push_back(EmittedToken{c.tokens.size(), *bonus});
            seq.push_back(*bonus);
            c.tokens.push_back(*bonus);
            ++c.bonus;
        }
    }
    return c;
}

/* Cross-check the reconstructed accounting against the library's own
 * counters and against the emitted stream. */
void check_accounting(const std::vector<uint32_t>& prompt, size_t max_new, size_t draft_k,
                      const SpecResult& r, const Trace& tr, const std::vector<uint32_t>& alone,
                      size_t& accepted_positions_checked) {
    const ReplayCounts c = replay(prompt, max_new, draft_k, tr);

    CHECK(c.trace_consistent);
    CHECK(c.target_calls == r.target_calls);
    CHECK(c.tokens == r.tokens);

    /* Deliverable 2: accepted / not-accepted / bonus / correction accounting. */
    CHECK(c.accepted == r.draft_accepted);
    CHECK(c.accepted + c.not_accepted == r.draft_proposed);
    CHECK(c.accepted + c.bonus + c.corrections == r.tokens.size());
    CHECK(r.acceptance_rate ==
          static_cast<double>(r.draft_accepted) / static_cast<double>(r.draft_proposed));

    /* Deliverable 1: every ACCEPTED token equals what the target alone chose. */
    for (const AcceptedToken& a : c.accepted_tokens) {
        CHECK(a.token == alone[a.index]);
        CHECK(r.tokens[a.index] == alone[a.index]);
        ++accepted_positions_checked;
    }
    /* A rejected draft is never accepted, and the emitted token at its slot is
     * the target's own fallback token. */
    for (const RejectedDraft& rej : c.rejected_drafts) {
        CHECK(rej.draft != rej.target);
        if (rej.index < r.tokens.size()) CHECK(r.tokens[rej.index] == rej.target);
    }
    /* Bonus and correction tokens are target tokens too. */
    for (const EmittedToken& b : c.bonus_tokens) CHECK(r.tokens[b.index] == alone[b.index]);
    for (const EmittedToken& e : c.correction_tokens) CHECK(r.tokens[e.index] == alone[e.index]);
}

/* Deliverables 1, 2 and 4 at scale: >= 500 tokens per mode, greedy and a
 * fixed-seed sampled target, with exact per-accepted-position equality. */
void test_accepted_positions_match_target() {
    struct Mode {
        std::string name;
        TargetFn    target;
        DraftFn     draft;
    };
    const uint64_t sample_seed = 0xc0ffeeull;
    std::vector<Mode> modes = {
        {"greedy/perfect", target_model(), draft_perfect()},
        {"greedy/half", target_model(), draft_half()},
        {"sampled/faithful2", target_sampled(sample_seed), draft_sampled(sample_seed, 2)},
        {"sampled/faithful4", target_sampled(sample_seed), draft_sampled(sample_seed, 4)},
    };

    constexpr size_t kMaxNew = 512;
    constexpr size_t kDraft = 4;
    size_t total_tokens = 0;
    size_t total_accepted_positions = 0;

    for (uint64_t seed = 1; seed <= 2; ++seed) {
        const std::vector<uint32_t> prompt = random_prompt(seed, 3 + seed % 5);
        std::cout << "scale check seed=" << seed << " prompt_len=" << prompt.size() << "\n";
        for (const Mode& m : modes) {
            const std::vector<uint32_t> alone =
                cyber::spec::greedy_decode(prompt, kMaxNew, m.target);
            Trace tr;
            const SpecResult r = cyber::spec::speculate(
                prompt, kMaxNew, kDraft, traced_draft(m.draft, tr), traced_target(m.target, tr));

            CHECK(r.tokens == alone); /* speculative == target alone */
            CHECK(r.tokens.size() == kMaxNew);
            CHECK(r.sha256 == digest(r.tokens));

            size_t accepted_positions = 0;
            check_accounting(prompt, kMaxNew, kDraft, r, tr, alone, accepted_positions);
            CHECK(accepted_positions > 0);

            std::cout << "  " << m.name << ": tokens=" << r.tokens.size()
                      << " accepted=" << r.draft_accepted << " proposed=" << r.draft_proposed
                      << " target_calls=" << r.target_calls
                      << " rate=" << r.acceptance_rate << "\n";
            total_tokens += r.tokens.size();
            total_accepted_positions += accepted_positions;
        }
    }
    CHECK(total_tokens >= 500);
    std::cout << "scale check: " << total_tokens << " tokens, " << total_accepted_positions
              << " accepted positions matched target-alone exactly\n";
}

/* Deliverable 4: a drafter that proposes a token the target would not choose
 * must be rejected, never accepted. */
void test_negative_control() {
    const TargetFn target = target_model();
    const std::vector<uint32_t> prompt = random_prompt(21, 5);
    constexpr size_t kMaxNew = 128;
    constexpr size_t kDraft = 4;
    const std::vector<uint32_t> alone = cyber::spec::greedy_decode(prompt, kMaxNew, target);

    struct Case {
        std::string name;
        DraftFn     draft;
        bool        expect_retire;
    };
    std::vector<Case> cases = {
        {"adversarial(+1 everywhere)", draft_adversarial(), true},
        {"poison(first proposal)", draft_poison_first(), true},
        {"poison(last proposal)", draft_poison_last(), false},
    };
    for (const Case& cs : cases) {
        Trace tr;
        const SpecResult r = cyber::spec::speculate(
            prompt, kMaxNew, kDraft, traced_draft(cs.draft, tr), traced_target(target, tr));
        CHECK(r.tokens == alone);

        const ReplayCounts c = replay(prompt, kMaxNew, kDraft, tr);
        CHECK(c.trace_consistent);
        CHECK(!c.rejected_drafts.empty());
        for (const RejectedDraft& rej : c.rejected_drafts) CHECK(rej.draft != rej.target);

        if (cs.expect_retire) {
            /* Collapsed: the wrong proposal is never accepted. */
            CHECK(r.draft_accepted == 0);
            CHECK(c.accepted == 0);
        } else {
            /* Kept: the poisoned last proposal is rejected every round, while
             * the earlier ones are accepted, and none of them is ever the
             * target's token at the poisoned position. */
            CHECK(r.draft_accepted > 0);
            CHECK(c.accepted == r.draft_accepted);
            for (const RejectedDraft& rej : c.rejected_drafts) {
                CHECK(rej.position + 1 == kDraft);
                CHECK(rej.draft != rej.target);
            }
        }
        std::cout << "negative control " << cs.name << ": accepted=" << r.draft_accepted
                  << " rejected=" << c.rejected_drafts.size()
                  << " output_identical=" << (r.tokens == alone ? "yes" : "NO") << "\n";
    }
}

/* Deliverable 3: the collapse retire gate.
 *
 * Degraded drafters (measured acceptance below the speedup breakeven) must be
 * retired: the drafter stops being called, the proposal count plateaus, and
 * the loop continues with the target alone, producing exactly the target-only
 * text.  A healthy drafter is kept and the target is called strictly fewer
 * times for the same output. */
void test_collapse_retire_gate() {
    const TargetFn target = target_model();
    const std::vector<uint32_t> prompt = random_prompt(7, 4);
    constexpr size_t kMaxNew = 64;
    constexpr size_t kDraft = 4;

    size_t plain_calls = 0;
    const std::vector<uint32_t> alone =
        cyber::spec::greedy_decode(prompt, kMaxNew, target, &plain_calls);
    CHECK(plain_calls == kMaxNew);

    size_t draft_calls = 0;
    auto counting = [&draft_calls](DraftFn inner) {
        return [&draft_calls, inner = std::move(inner)](const std::vector<uint32_t>& p, size_t n) {
            ++draft_calls;
            return inner(p, n);
        };
    };

    struct Case {
        std::string name;
        DraftFn     draft;
        bool        expect_retire;
    };
    std::vector<Case> cases = {
        {"adversarial(0%)", draft_adversarial(), true},
        {"quarter(25%)", draft_quarter(), true},
        {"half(50%)", draft_half(), false},
        {"perfect(100%)", draft_perfect(), false},
    };

    std::cout << "\nretire gate (max_new=" << kMaxNew << ", draft_k=" << kDraft
              << ", plain target calls=" << plain_calls << ")\n";
    std::cout << "policy            retire  draft_calls  proposed  accepted  target_calls\n";

    for (const Case& cs : cases) {
        draft_calls = 0;
        const SpecResult r =
            cyber::spec::speculate(prompt, kMaxNew, kDraft, counting(cs.draft), target);

        /* Retiring changes no output token: the target stays the authority. */
        CHECK(r.tokens == alone);

        const bool retired = draft_calls == 3; /* 12 proposals / k=4 = 3 rounds */
        CHECK(retired == cs.expect_retire);

        std::cout << cs.name;
        for (size_t i = cs.name.size(); i < 18; ++i) std::cout << ' ';
        std::cout << (retired ? "yes  " : "no   ") << "     " << draft_calls << "          "
                  << r.draft_proposed << "       " << r.draft_accepted << "        "
                  << r.target_calls << "\n";

        if (cs.expect_retire) {
            /* Exactly the minimum sample: 12 proposals, then the plateau. */
            CHECK(r.draft_proposed == 12);
            CHECK(r.target_calls <= plain_calls);
        } else {
            CHECK(r.draft_proposed > 12);
            CHECK(draft_calls > 3);
        }
    }

    /* Concrete numbers: a healthy drafter beats target-only, a degraded one
     * never costs more. */
    const SpecResult good =
        cyber::spec::speculate(prompt, kMaxNew, kDraft, draft_perfect(), target);
    CHECK(good.target_calls == 13); /* ceil-ish: 12 rounds of 5 + one final round */
    CHECK(good.target_calls < plain_calls);

    const SpecResult degraded =
        cyber::spec::speculate(prompt, kMaxNew, kDraft, draft_adversarial(), target);
    CHECK(degraded.target_calls == plain_calls);
}

/* Deliverable 5: fixed seed -> identical token stream across runs. */
void test_seeded_determinism() {
    const uint64_t seed = 1234567ull;
    const TargetFn target = target_sampled(seed);
    const DraftFn draft = draft_sampled(seed, 2);
    const std::vector<uint32_t> prompt = random_prompt(5, 6);
    constexpr size_t kMaxNew = 256;
    constexpr size_t kDraft = 4;

    const SpecResult a = cyber::spec::speculate(prompt, kMaxNew, kDraft, draft, target);
    const SpecResult b = cyber::spec::speculate(prompt, kMaxNew, kDraft, draft, target);
    CHECK(a.tokens == b.tokens);
    CHECK(a.sha256 == b.sha256);
    CHECK(a.target_calls == b.target_calls);
    CHECK(a.draft_proposed == b.draft_proposed);
    CHECK(a.draft_accepted == b.draft_accepted);
    CHECK(a.acceptance_rate == b.acceptance_rate);
    CHECK(a.tokens.size() == kMaxNew);
    CHECK(a.sha256 == digest(a.tokens));

    /* A different seed is a different stream (the sampled target is not
     * degenerate), and the sampled target differs from the greedy one. */
    const SpecResult other =
        cyber::spec::speculate(prompt, kMaxNew, kDraft, draft, target_sampled(7654321ull));
    CHECK(other.sha256 != a.sha256);
    const SpecResult greedy =
        cyber::spec::speculate(prompt, kMaxNew, kDraft, draft, target_model());
    CHECK(greedy.sha256 != a.sha256);

    std::cout << "seeded determinism: sha=" << a.sha256.substr(0, 16)
              << "... runs identical, other-seed differs\n";
}

/* ---- Explicit draft/target fixtures --------------------------------------
 *
 * The target fixture is a tiny deterministic model; the draft fixture follows
 * it exactly except every third proposal, which is deliberately wrong.  The
 * target verifies the window, so an accepted token must be exactly the id the
 * target would have emitted alone, and the wrong proposal must be rejected.
 *
 * Note on logprobs: TargetFn carries token ids only - this ABI has no logprob
 * channel - so the verification is by id.  That is NODATA:target-logprobs-
 * not-exposed, not a silent substitution.
 */
uint32_t fixture_next(const std::vector<uint32_t>& prefix) {
    const uint32_t last = prefix.empty() ? 0u : prefix.back();
    return static_cast<uint32_t>((prefix.size() * 7u + last * 3u) % 16u);
}

TargetFn fixture_target() {
    return [](const std::vector<uint32_t>& prefix) {
        std::vector<uint32_t> out;
        std::vector<uint32_t> q = prefix;
        for (int i = 0; i < 8; ++i) {
            const uint32_t t = fixture_next(q);
            out.push_back(t);
            q.push_back(t);
        }
        return out;
    };
}

DraftFn fixture_draft() {
    return [](const std::vector<uint32_t>& prefix, size_t n) {
        std::vector<uint32_t> d;
        std::vector<uint32_t> q = prefix;
        for (size_t i = 0; i < n; ++i) {
            uint32_t t = fixture_next(q);
            if ((i + 1) % 3 == 0) t = (t + 5u) % 16u; /* deliberately wrong */
            d.push_back(t);
            q.push_back(t);
        }
        return d;
    };
}

void test_fixture_accepted_exact() {
    const TargetFn target = fixture_target();
    const DraftFn draft    = fixture_draft();
    const std::vector<uint32_t> prompt = {3, 1, 4, 1, 5};
    constexpr size_t kMaxNew = 96;
    constexpr size_t kDraft  = 4;

    const std::vector<uint32_t> alone =
        cyber::spec::greedy_decode(prompt, kMaxNew, target);

    Trace tr;
    const SpecResult r = cyber::spec::speculate(
        prompt, kMaxNew, kDraft, traced_draft(draft, tr), traced_target(target, tr));
    CHECK(r.tokens == alone);
    CHECK(r.sha256 == digest(r.tokens));

    const ReplayCounts c = replay(prompt, kMaxNew, kDraft, tr);
    CHECK(c.trace_consistent);
    CHECK(c.tokens == alone);
    CHECK(c.accepted == r.draft_accepted);
    CHECK(!c.accepted_tokens.empty());

    size_t accepted_checked = 0;
    for (const AcceptedToken& a : c.accepted_tokens) {
        CHECK(a.token == alone[a.index]);
        CHECK(r.tokens[a.index] == alone[a.index]);
        ++accepted_checked;
    }
    CHECK(!c.rejected_drafts.empty());
    for (const RejectedDraft& rej : c.rejected_drafts) {
        CHECK(rej.draft != rej.target); /* a wrong draft is never accepted */
        CHECK(r.tokens[rej.index] == rej.target);
    }
    for (const EmittedToken& b : c.bonus_tokens) CHECK(r.tokens[b.index] == alone[b.index]);
    for (const EmittedToken& e : c.correction_tokens) CHECK(r.tokens[e.index] == alone[e.index]);

    std::cout << "fixture: tokens=" << r.tokens.size()
              << " accepted_positions_matched=" << accepted_checked
              << " rejected=" << c.rejected_drafts.size()
              << " logprobs=NODATA:target-logprobs-not-exposed (TargetFn is id-only)\n";
}

/* ---- Collapse retire gate vs the measured speedup breakeven ---------------
 *
 * The gate retires the drafter when expected_speedup(measured_rate, r, k) <= 1
 * (source: speculative.cpp draft_collapsed).  Solve that boundary for
 * r = 0.10 and k = 4 and drive the loop with drafters whose per-round accepted
 * count is fixed, so the measured rate at the gate is exactly n/12 after three
 * rounds: 3/12 = 0.25 (below the breakeven -> retire) and 4/12 ~ 0.33 (above
 * -> keep).
 */
DraftFn draft_pattern(std::vector<size_t> pattern) {
    auto round = std::make_shared<size_t>(0);
    return [pattern = std::move(pattern), round](const std::vector<uint32_t>& prefix, size_t n) {
        std::vector<uint32_t> d = continuation(prefix, n);
        const size_t keep = pattern[(*round) % pattern.size()];
        ++*round;
        for (size_t j = keep; j < d.size(); ++j) d[j] = (d[j] + 1) % kVocab;
        return d;
    };
}

void test_retire_breakeven() {
    using cyber::spec::expected_speedup;
    constexpr double kDraftCost = 0.10; /* same constant as the gate */
    constexpr size_t kK         = 4;

    /* Bisect expected_speedup(a, r, k) == 1. */
    double lo = 0.0;
    double hi = 1.0;
    for (int i = 0; i < 80; ++i) {
        const double mid = 0.5 * (lo + hi);
        if (expected_speedup(mid, kDraftCost, kK) < 1.0) lo = mid; else hi = mid;
    }
    const double breakeven = 0.5 * (lo + hi);

    const double below = 0.25;        /* 3 accepted of 12 proposals */
    const double above = 4.0 / 12.0;  /* 4 accepted of 12 proposals */
    const double s_below = expected_speedup(below, kDraftCost, kK);
    const double s_above = expected_speedup(above, kDraftCost, kK);

    std::cout << "\nretire breakeven (finite-k model, draft_k=" << kK
              << ", draft_cost_ratio=" << kDraftCost << ")\n";
    std::cout << "  breakeven acceptance a* = " << breakeven
              << "  expected_speedup(a*,r,k) = " << expected_speedup(breakeven, kDraftCost, kK)
              << "\n";
    std::cout << "  a=0.25   -> modeled speedup " << s_below << " (<= 1: retire)\n";
    std::cout << "  a=0.3333 -> modeled speedup " << s_above << " (>  1: keep)\n";
    std::cout << "  unbounded model at a=0.25: " << expected_speedup(0.25, kDraftCost)
              << " (the gate correctly uses the finite-k model)\n";

    CHECK(s_below <= 1.0);
    CHECK(s_above > 1.0);
    CHECK(breakeven > below && breakeven < above);

    const TargetFn target = target_model();
    const std::vector<uint32_t> prompt = random_prompt(7, 4);
    constexpr size_t kMaxNew = 64;
    const std::vector<uint32_t> alone = cyber::spec::greedy_decode(prompt, kMaxNew, target);

    struct Case {
        std::string       name;
        std::vector<size_t> pattern;
        bool              expect_retire;
    };
    const std::vector<Case> cases = {
        {"measured 3/12=0.25 (below)", {1, 1, 1}, true},
        {"measured 4/12=0.33 (above)", {1, 2, 1}, false},
    };
    for (const Case& cs : cases) {
        size_t draft_calls = 0;
        DraftFn inner = draft_pattern(cs.pattern);
        DraftFn counted = [&draft_calls, inner](const std::vector<uint32_t>& p, size_t n) {
            ++draft_calls;
            return inner(p, n);
        };
        const SpecResult r = cyber::spec::speculate(prompt, kMaxNew, kK, counted, target);
        CHECK(r.tokens == alone); /* retiring never changes the stream */
        CHECK(r.retired == cs.expect_retire);
        if (cs.expect_retire) {
            CHECK(draft_calls == 3);
            CHECK(r.draft_proposed == 12);
        } else {
            CHECK(draft_calls > 3);
        }
        std::cout << "  " << cs.name << ": retired=" << (r.retired ? "yes" : "no")
                  << " draft_calls=" << draft_calls
                  << " proposed=" << r.draft_proposed
                  << " accepted=" << r.draft_accepted
                  << " measured_rate=" << r.acceptance_rate
                  << " target_calls=" << r.target_calls << "\n";
    }
}

void print_acceptance_table() {
    const TargetFn target = target_model();
    const std::vector<uint32_t> prompt = random_prompt(7, 4);
    constexpr size_t kMaxNew = 40;
    constexpr size_t kDraft = 4;

    std::cout << "\nacceptance table (max_new=" << kMaxNew << ", draft_k=" << kDraft
              << ", draft_cost_ratio=0.1)\n";
    std::cout << "policy            rate    target_calls(plain/spec)  reduction  modeled  identical\n";
    for (const auto& p : policies()) {
        const DecodeMeasurement m =
            cyber::spec::measure(prompt, kMaxNew, kDraft, p.draft, target, 0.1);
        std::cout << p.name;
        for (size_t i = p.name.size(); i < 18; ++i) std::cout << ' ';
        std::cout << "  " << m.acceptance_rate << "  " << m.plain_target_calls << "/"
                  << m.spec_target_calls << "                    "
                  << m.target_call_reduction << "     " << m.modeled_speedup << "     "
                  << (m.identical ? "yes" : "NO") << "\n";
        CHECK(m.identical);
    }
}

} // namespace

int main() {
    test_identity_random();
    test_acceptance_measured();
    test_target_calls();
    test_short_target_window();
    test_sha_determinism();
    test_speedup_model();
    test_accepted_positions_match_target();
    test_negative_control();
    test_collapse_retire_gate();
    test_fixture_accepted_exact();
    test_retire_breakeven();
    test_seeded_determinism();
    print_acceptance_table();

    if (g_fail != 0) {
        std::cerr << "\n" << g_fail << " speculative check(s) failed\n";
        return 1;
    }
    std::cout << "\nspeculative decoding: all checks passed\n";
    return 0;
}
