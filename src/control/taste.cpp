#include "cyber/taste.hpp"

#include "cyber/core.hpp"
#include "cyber/parity_graveyard.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::taste {
namespace {

constexpr std::array<std::string_view, kTasteAxisCount> kAxisNames = {
    "MechanicalSympathy",
    "MinimalDependencies",
    "ZeroCopy",
    "HonestEvidence",
    "BoundedMemory",
    "Deterministic",
    "ReceiptDiscipline",
    "RefactorNotAccrete",
    "MeasuredNotClaimed",
    "Simplicity",
    "WorkspaceReuse",
};

constexpr std::string_view kRationaleSuffix = ".rationale";

std::string ascii_lower(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c >= 'A' && c <= 'Z') {
            out.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
            out.push_back(c);
        }
    }
    return out;
}

std::string_view trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) {
        s.remove_suffix(1);
    }
    return s;
}

/* Shortest decimal that round-trips to the same double. */
std::string weight_repr(double w) {
    char       buf[64];
    const auto res = std::to_chars(buf, buf + sizeof(buf), w);
    if (res.ec != std::errc()) {
        return "0";
    }
    return std::string(buf, res.ptr);
}

double clamp_weight(double w) {
    if (!(w > 0.0)) { /* also maps NaN to 0 */
        return 0.0;
    }
    if (w > 2.0) {
        return 2.0;
    }
    return w;
}

std::string canonical_material(const TasteProfile& p) {
    std::string m;
    for (std::size_t i = 0; i < kTasteAxisCount; ++i) {
        const std::string_view name = kAxisNames[i];
        m.append(name);
        m.push_back('\x1f');
        m.append(weight_repr(clamp_weight(p.weight[i])));
        m.push_back('\x1f');
        m.append(std::to_string(p.rationale[i].size()));
        m.push_back('\x1f');
        m.append(p.rationale[i]);
        m.push_back('\x1e');
    }
    return m;
}

std::string escape_string(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    for (char c : s) {
        switch (c) {
            case '\\': out.append("\\\\"); break;
            case '"':  out.append("\\\""); break;
            case '\n': out.append("\\n"); break;
            case '\t': out.append("\\t"); break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

std::string_view strip_comment(std::string_view line) {
    bool in_string = false;
    bool escaped   = false;
    for (std::size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                in_string = false;
            }
        } else if (c == '"') {
            in_string = true;
        } else if (c == '#') {
            return line.substr(0, i);
        }
    }
    return line;
}

bool parse_weight(std::string_view v, double* out) {
    double     x  = 0.0;
    const auto res = std::from_chars(v.data(), v.data() + v.size(), x);
    if (res.ec != std::errc() || res.ptr != v.data() + v.size() || !std::isfinite(x)) {
        return false;
    }
    *out = clamp_weight(x);
    return true;
}

bool parse_quoted(std::string_view v, std::string* out) {
    if (v.size() < 2 || v.front() != '"') {
        return false;
    }
    std::string s;
    std::size_t i        = 1;
    bool        closed   = false;
    while (i < v.size()) {
        const char c = v[i++];
        if (c == '"') {
            closed = true;
            break;
        }
        if (c == '\\') {
            if (i >= v.size()) {
                return false;
            }
            const char e = v[i++];
            switch (e) {
                case '"':  s.push_back('"'); break;
                case '\\': s.push_back('\\'); break;
                case 'n':  s.push_back('\n'); break;
                case 't':  s.push_back('\t'); break;
                default:   return false;
            }
        } else {
            s.push_back(c);
        }
    }
    if (!closed || i != v.size()) {
        return false;
    }
    *out = std::move(s);
    return true;
}

struct Rule {
    TasteAxis                                   axis;
    bool                                        miss;
    std::vector<std::string_view>                phrases;
    std::vector<std::string_view>                suppress; /* a miss is skipped if any is present */
};

const std::vector<Rule>& rules() {
    static const std::vector<Rule> table = {
        /* mechanical sympathy: real hardware language */
        {TasteAxis::MechanicalSympathy, false,
         {"avx2", "avx-512", "avx512", "64-byte", "cache line", "cache-line", "cacheline",
          "alignment", "aligned", "simd", "vectorized", "vectorize", "fma", "branchless",
          "prefetch"},
         {}},
        {TasteAxis::MechanicalSympathy, true,
         {"scalar only", "ignore the cache", "ignore cache", "pointer chasing"},
         {}},

        /* minimal dependencies */
        {TasteAxis::MinimalDependencies, true,
         {"new dependency", "add dependency", "third-party", "third party", "fetchcontent",
          "new library", "add a library", "link against", "submodule", "vendor it"},
         {"no new dependency", "already vendored", "standard library", "stdlib", "header-only",
          "justified", "existing", "libcyber_harness"}},
        {TasteAxis::MinimalDependencies, false,
         {"no new dependency", "standard library", "stdlib", "header-only", "already vendored"},
         {}},

        /* zero copy */
        {TasteAxis::ZeroCopy, false,
         {"zero-copy", "zero copy", "no copy", "string_view", "std::span", "borrow", "mmap",
          "in-place", "in place"},
         {}},
        {TasteAxis::ZeroCopy, true,
         {"deep copy", "copy the string", "std::string copy", "copy everywhere"},
         {}},

        /* honest evidence vs unmeasured claims */
        {TasteAxis::HonestEvidence, false,
         {"measured", "receipt", "threshold", "benchmark", "baseline", "control", "ablation",
          "pre-registered", "kill line", "p50", "p99", "roofline", "canary"},
         {}},
        {TasteAxis::MeasuredNotClaimed, true,
         {"nodata", "no data needed", "obviously faster", "self-evident", "trust me"},
         {}},

        /* bounded memory */
        {TasteAxis::BoundedMemory, false,
         {"bounded", "fixed-size", "fixed size", "ring buffer", "memory cap", "arena",
          "no allocation", "allocation-free", "reserve"},
         {}},
        {TasteAxis::BoundedMemory, true,
         {"unbounded", "grow indefinitely", "memory leak"},
         {}},

        /* determinism */
        {TasteAxis::Deterministic, false,
         {"deterministic", "determinism", "byte-identical", "stable order", "sorted",
          "reproducible", "seeded"},
         {}},
        {TasteAxis::Deterministic, true,
         {"unordered_map", "nondeterministic", "non-deterministic", "race condition"},
         {}},

        /* receipts */
        {TasteAxis::ReceiptDiscipline, false,
         {"sha256", "sha-256", "receipt", "signed", "digest", "ledger", "wal", "provenance",
          "artifact"},
         {}},

        /* refactor, don't accrete */
        {TasteAxis::RefactorNotAccrete, true,
         {"new file", "new module", "brand new", "from scratch"},
         {"refactor", "reuse", "consolidate", "generalize", "replace", "extend"}},
        {TasteAxis::RefactorNotAccrete, false,
         {"refactor", "reuse existing", "consolidate", "generalize", "extend existing"},
         {}},

        /* simplicity */
        {TasteAxis::Simplicity, false,
         {"simple", "minimal", "small", "single file", "no abstraction", "less code",
          "straightforward"},
         {}},
        {TasteAxis::Simplicity, true,
         {"framework", "abstraction layer", "boilerplate", "over-engineered", "overengineered"},
         {}},

        /* reuse the workspace */
        {TasteAxis::WorkspaceReuse, false,
         {"reuse", "existing", "workspace", "already in the harness", "cyber::", "extend existing",
          "share", "common"},
         {}},
        {TasteAxis::WorkspaceReuse, true,
         {"reinvent", "greenfield"},
         {}},
    };
    return table;
}

bool find_phrase(std::string_view lowered,
                 const std::vector<std::string_view>& phrases,
                 std::string_view* matched,
                 std::size_t* position) {
    for (const std::string_view phrase : phrases) {
        if (phrase.empty()) {
            continue;
        }
        const std::size_t pos = lowered.find(phrase);
        if (pos != std::string_view::npos) {
            *matched  = phrase;
            *position = pos;
            return true;
        }
    }
    return false;
}

} // namespace

std::string_view axis_name(TasteAxis axis) noexcept {
    const std::size_t idx = static_cast<std::size_t>(axis);
    if (idx >= kTasteAxisCount) {
        return "Count";
    }
    return kAxisNames[idx];
}

bool parse_axis(std::string_view name, TasteAxis* out) noexcept {
    for (std::size_t i = 0; i < kTasteAxisCount; ++i) {
        if (kAxisNames[i] == name) {
            if (out != nullptr) {
                *out = static_cast<TasteAxis>(i);
            }
            return true;
        }
    }
    return false;
}

std::string taste_sha256(const TasteProfile& profile) {
    return cyber::core::sha256_hex(canonical_material(profile));
}

TasteProfile default_taste_profile() {
    TasteProfile p;
    const auto set = [&p](TasteAxis axis, double w, std::string why) {
        const std::size_t i = static_cast<std::size_t>(axis);
        p.weight[i]         = w;
        p.rationale[i]      = std::move(why);
    };
    set(TasteAxis::MechanicalSympathy, 2.0, "the baseline is AVX2; befriend the cache");
    set(TasteAxis::MinimalDependencies, 1.5, "stdlib and the harness, nothing else");
    set(TasteAxis::ZeroCopy, 1.2, "views over copies; mmap over read");
    set(TasteAxis::HonestEvidence, 2.0, "measure against a control before believing");
    set(TasteAxis::BoundedMemory, 1.3, "fixed budgets, no unbounded growth");
    set(TasteAxis::Deterministic, 1.5, "same input, byte-identical output");
    set(TasteAxis::ReceiptDiscipline, 2.0, "no claim without a SHA-bound receipt");
    set(TasteAxis::RefactorNotAccrete, 1.4, "extend the harness, do not bolt on a parallel copy");
    set(TasteAxis::MeasuredNotClaimed, 1.8, "NODATA is honest; a guess is not");
    set(TasteAxis::Simplicity, 1.0, "the smallest thing that is true");
    set(TasteAxis::WorkspaceReuse, 1.5, "the workspace already owns most of the answer");
    p.sha256 = taste_sha256(p);
    return p;
}

bool parse_taste(std::string_view text, TasteProfile* out, std::string* err) {
    const auto fail = [err](std::string e) {
        if (err != nullptr) {
            *err = std::move(e);
        }
        return false;
    };
    if (out == nullptr) {
        return fail("PARSE:null-output");
    }

    TasteProfile p = default_taste_profile();
    std::array<bool, kTasteAxisCount> seen_weight{};
    std::array<bool, kTasteAxisCount> seen_rationale{};
    bool        in_taste = false;
    std::size_t lineno   = 0;
    std::size_t pos      = 0;

    while (pos <= text.size()) {
        const std::size_t nl = text.find('\n', pos);
        std::string_view  raw =
            (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? text.size() + 1 : nl + 1;
        ++lineno;

        const std::string_view line = trim(strip_comment(raw));
        if (line.empty()) {
            continue;
        }
        if (line.front() == '[') {
            if (line.back() != ']') {
                return fail("PARSE:" + std::to_string(lineno) + ":bad-section");
            }
            const std::string_view name = trim(line.substr(1, line.size() - 2));
            if (name != "taste") {
                return fail("PARSE:" + std::to_string(lineno) + ":unknown-section:" +
                            std::string(name));
            }
            in_taste = true;
            continue;
        }
        if (!in_taste) {
            return fail("PARSE:" + std::to_string(lineno) + ":outside-[taste]");
        }
        const std::size_t eq = line.find('=');
        if (eq == std::string_view::npos) {
            return fail("PARSE:" + std::to_string(lineno) + ":missing-=");
        }
        const std::string_view key = trim(line.substr(0, eq));
        const std::string_view val = trim(line.substr(eq + 1));
        if (key.empty() || val.empty()) {
            return fail("PARSE:" + std::to_string(lineno) + ":empty-key-or-value");
        }

        const bool is_rationale = key.size() > kRationaleSuffix.size() &&
                                 key.substr(key.size() - kRationaleSuffix.size()) ==
                                     kRationaleSuffix;
        const std::string_view axis_text =
            is_rationale ? key.substr(0, key.size() - kRationaleSuffix.size()) : key;
        TasteAxis axis;
        if (!parse_axis(axis_text, &axis)) {
            return fail("PARSE:" + std::to_string(lineno) + ":unknown-key:" + std::string(key));
        }
        const std::size_t idx = static_cast<std::size_t>(axis);

        if (is_rationale) {
            if (seen_rationale[idx]) {
                return fail("PARSE:" + std::to_string(lineno) + ":duplicate-key:" +
                            std::string(key));
            }
            std::string s;
            if (!parse_quoted(val, &s)) {
                return fail("PARSE:" + std::to_string(lineno) + ":bad-string:" + std::string(key));
            }
            p.rationale[idx] = std::move(s);
            seen_rationale[idx] = true;
        } else {
            if (seen_weight[idx]) {
                return fail("PARSE:" + std::to_string(lineno) + ":duplicate-key:" +
                            std::string(key));
            }
            double w = 0.0;
            if (!parse_weight(val, &w)) {
                return fail("PARSE:" + std::to_string(lineno) + ":bad-weight:" + std::string(key));
            }
            p.weight[idx] = w;
            seen_weight[idx] = true;
        }
    }

    if (!in_taste) {
        return fail("PARSE:missing-[taste]");
    }

    p.sha256 = taste_sha256(p);
    *out     = std::move(p);
    if (err != nullptr) {
        err->clear();
    }
    return true;
}

bool load_taste(std::string_view path, TasteProfile* out, std::string* err) {
    std::ifstream in(std::string(path), std::ios::binary);
    if (!in) {
        if (err != nullptr) {
            *err = "NODATA:open-failed:" + std::string(path);
        }
        return false;
    }
    std::ostringstream buf;
    buf << in.rdbuf();
    if (in.bad()) {
        if (err != nullptr) {
            *err = "NODATA:read-failed:" + std::string(path);
        }
        return false;
    }
    return parse_taste(buf.str(), out, err);
}

std::string to_toml(const TasteProfile& profile) {
    std::string out = "[taste]\n";
    for (std::size_t i = 0; i < kTasteAxisCount; ++i) {
        out.append(kAxisNames[i]);
        out.append(" = ");
        out.append(weight_repr(clamp_weight(profile.weight[i])));
        out.push_back('\n');
    }
    for (std::size_t i = 0; i < kTasteAxisCount; ++i) {
        out.append(kAxisNames[i]);
        out.append(".rationale = \"");
        out.append(escape_string(profile.rationale[i]));
        out.append("\"\n");
    }
    return out;
}

TasteScore score_text(const TasteProfile& profile, std::string_view proposal_text) {
    TasteScore result;
    const std::string lowered = ascii_lower(proposal_text);
    double            raw     = 0.0;
    double            denom   = 0.0;

    for (const Rule& rule : rules()) {
        std::string_view matched;
        std::size_t      position = 0;
        if (!find_phrase(lowered, rule.phrases, &matched, &position)) {
            continue;
        }
        if (rule.miss && !rule.suppress.empty()) {
            std::string_view ignored;
            std::size_t      ignored_pos = 0;
            if (find_phrase(lowered, rule.suppress, &ignored, &ignored_pos)) {
                continue;
            }
        }

        const std::string cited(proposal_text.substr(position, matched.size()));
        std::string entry(axis_name(rule.axis));
        entry.append(rule.miss ? " miss \"" : " hit \"");
        entry.append(cited);
        entry.push_back('"');

        const double w = clamp_weight(profile.weight[static_cast<std::size_t>(rule.axis)]);
        denom += w;
        if (rule.miss) {
            raw -= w;
            result.misses.push_back(std::move(entry));
        } else {
            raw += w;
            result.hits.push_back(std::move(entry));
        }
    }

    result.score = (denom > 0.0) ? (raw / denom) : 0.0;
    char buf[128];
    std::snprintf(buf,
                  sizeof(buf),
                  "taste: %zu hits, %zu misses, score=%+.6f",
                  result.hits.size(),
                  result.misses.size(),
                  result.score);
    result.reason = buf;
    return result;
}

double rank(const TasteProfile& profile, const std::vector<TasteScore>& scores) {
    double total_weight = 0.0;
    for (const double w : profile.weight) {
        total_weight += clamp_weight(w);
    }
    if (scores.empty() || total_weight <= 0.0) {
        return 0.0;
    }
    double sum = 0.0;
    for (const TasteScore& s : scores) {
        double v = s.score;
        if (!(v > -1.0)) {
            v = -1.0;
        }
        if (v > 1.0) {
            v = 1.0;
        }
        sum += v;
    }
    const double mean = sum / static_cast<double>(scores.size());
    return std::round(mean * 1.0e6) / 1.0e6;
}

namespace {

/* Plan 30 §2.3 tie-break, made continuous.  A missing denominator is typed
 * absence: the ratio is undefined (0), not an infinite win. */
double tie_break_efficiency(const CandidateEvidence& c) {
    if (!(c.bytes > 0.0) || !(c.wall_clock > 0.0) || !(c.complexity > 0.0)) {
        return 0.0;
    }
    double numerator = 0.0;
    if (c.mde > 0.0) {
        numerator = std::clamp(c.effect / c.mde, 0.0, 1.0);
    } else if (c.effect > 0.0) {
        numerator = 1.0;
    }
    return numerator / (c.bytes * c.wall_clock * c.complexity);
}

bool clears_statistical_bar(const CandidateEvidence& c) {
    return c.tost_significant && c.effect >= c.mde;
}

bool has_usable_denominator(const CandidateEvidence& c) {
    return c.bytes > 0.0 && c.wall_clock > 0.0 && c.complexity > 0.0;
}

/* Plan 30 §2.3 verified WIN patterns (the loss entries live in the compiled
 * graveyard). Nothing else is promoted to a win here. */
constexpr std::array<std::string_view, 2> kVerifiedWinPatterns = {
    "contiguous-u32-slack-scan",
    "avx2-popcount-closure",
};

} // namespace

Selection select(const CandidateEvidence& a, const CandidateEvidence& b) {
    Selection out;
    out.efficiency_a = tie_break_efficiency(a);
    out.efficiency_b = tie_break_efficiency(b);

    const bool a_clear = clears_statistical_bar(a);
    const bool b_clear = clears_statistical_bar(b);

    /* A clear statistical winner is never flipped by taste. */
    if (a_clear != b_clear) {
        out.basis  = SelectionBasis::StatisticalWinner;
        out.a_wins = a_clear;
        out.reason = "statistical-winner: id=" + (a_clear ? a.id : b.id) +
                     " cleared TOST and effect>=MDE; taste ignored";
        return out;
    }
    /* Both cleared: the larger effect is still the statistical winner. An
     * exact effect tie is a statistical tie and falls through. */
    if (a_clear && b_clear && a.effect != b.effect) {
        out.basis  = SelectionBasis::StatisticalWinner;
        out.a_wins = a.effect > b.effect;
        out.reason = "statistical-winner: both cleared; larger effect id=" +
                     (out.a_wins ? a.id : b.id);
        return out;
    }

    /* Statistical tie: taste orders the pair by the §2.3 efficiency ratio. */
    if (out.efficiency_a != out.efficiency_b) {
        out.basis  = SelectionBasis::TasteTieBreak;
        out.a_wins = out.efficiency_a > out.efficiency_b;
        out.reason = "taste-tiebreak: efficiency " + a.id + "=" +
                     std::to_string(out.efficiency_a) + " vs " + b.id + "=" +
                     std::to_string(out.efficiency_b);
        return out;
    }

    /* Equal ratio: the lexical taste prior is the next tie-break. */
    if (a.taste_score != b.taste_score) {
        out.basis  = SelectionBasis::TasteTieBreak;
        out.a_wins = a.taste_score > b.taste_score;
        out.reason = "taste-tiebreak: equal efficiency; taste score " + a.id + "=" +
                     std::to_string(a.taste_score) + " vs " + b.id + "=" +
                     std::to_string(b.taste_score);
        return out;
    }

    /* Exact tie: a total order on the id keeps the result deterministic. */
    out.a_wins = a.id <= b.id;
    if (has_usable_denominator(a) || has_usable_denominator(b)) {
        out.basis  = SelectionBasis::TasteTieBreak;
        out.reason = "taste-tiebreak: equal efficiency and taste; id order resolved it";
    } else {
        out.basis  = SelectionBasis::NoEvidence;
        out.reason = "no-evidence: no statistical winner and no usable efficiency ratio";
    }
    return out;
}

PatternGateResult gate_pattern(std::string_view pattern_id) {
    PatternGateResult out;

    if (const parity::RetiredMechanism* entry = parity::find_entry(pattern_id)) {
        out.verdict = PatternVerdict::RejectedBanned;
        out.token   = "RED:graveyard-pattern-banned";
        out.reason  = "retired in the tess-dagsched loss ledger: " +
                     std::string(entry->description) + " [measured " +
                     std::to_string(entry->measured_value) + " < kill_line " +
                     std::to_string(entry->kill_line) + "]";
        return out;
    }

    for (const std::string_view win : kVerifiedWinPatterns) {
        if (win == pattern_id) {
            out.verdict = PatternVerdict::AcceptedWin;
            out.token   = "ACCEPTED:verified-win";
            out.reason  = "verified win in Plan 30 §2.3: " + std::string(win);
            return out;
        }
    }

    out.verdict = PatternVerdict::NoDataUnverified;
    out.token   = "NODATA:pattern-unverified";
    out.reason  = "id is neither retired nor on the verified-win list";
    return out;
}

} // namespace cyber::taste
