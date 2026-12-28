#include "cyber/context_manager.hpp"

#include "cyber/cognitive.hpp"
#include "cyber/core.hpp"
#include "cyber/tunables.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::ctxm {

namespace {

/* DOCUMENTED DEFAULT for the SubQ Savant row, used only when the registry has
 * no entry for (provider, model). Discovery (apply_discovered_window) and live
 * tuning (set_limit) write entries, and resolve_locked consults the table
 * FIRST, so a discovered window is never silently overridden by these
 * numbers. They are a last resort, labelled as such in the assembly receipt
 * ("window_source"), not a measurement of any live provider. */
constexpr uint64_t kSubqSavantWindow  = 4'000'000;
constexpr uint64_t kSubqSavantReserve = 32'768;

double clamp_fraction(double fraction) noexcept {
    if (!(fraction >= 0.0)) return 0.0;  /* also catches NaN */
    return fraction > 1.0 ? 1.0 : fraction;
}

/* floor(usable * fraction), exact for thousandth fractions and with no
 * overflow on a huge window. */
uint64_t high_water(uint64_t usable, double fraction) noexcept {
    const double f = clamp_fraction(fraction);
    if (f <= 0.0 || usable == 0) return 0;
    if (f >= 1.0) return usable;
    uint64_t milli = static_cast<uint64_t>(f * 1000.0 + 0.5);
    if (milli > 1000) milli = 1000;
    const unsigned __int128 scaled =
        static_cast<unsigned __int128>(usable) * milli / 1000;
    return static_cast<uint64_t>(scaled);
}

bool is_subq_savant(std::string_view model) noexcept {
    return model.empty() || model == "subq-savant-1.4" ||
           model == "subq-savant-latest";
}

/* Read-through for LimitsConfig: a field left at its code default was not set
 * by the caller, so the process-wide tunable governs it.  A caller-supplied
 * (non-default) field is always preserved verbatim. */
LimitsConfig resolve_limits(LimitsConfig config) {
    const LimitsConfig code_default{};
    auto read = [](const char* name, double fallback) {
        const auto t = cyber::tune::harness_tunables().get(name);
        return t ? t->value : fallback;
    };
    if (config.default_window_tokens == code_default.default_window_tokens) {
        const double v = read("context.default_window_tokens",
                              static_cast<double>(code_default.default_window_tokens));
        if (v >= 0.0) config.default_window_tokens = static_cast<uint64_t>(v);
    }
    if (config.default_reserve_tokens == code_default.default_reserve_tokens) {
        const double v = read("context.default_reserve_tokens",
                              static_cast<double>(code_default.default_reserve_tokens));
        if (v >= 0.0) config.default_reserve_tokens = static_cast<uint64_t>(v);
    }
    if (config.high_water_fraction == code_default.high_water_fraction) {
        config.high_water_fraction = read("context.high_water_fraction",
                                         code_default.high_water_fraction);
    }
    return config;
}

/* Assembly precedence: System > Tools > Task > Plan > SymbolContext >
 * FileExcerpt > Evidence > History > Summary. */
int kind_rank(SegmentKind kind) noexcept {
    switch (kind) {
        case SegmentKind::System:        return 0;
        case SegmentKind::Tools:         return 1;
        case SegmentKind::Task:          return 2;
        case SegmentKind::Plan:          return 3;
        case SegmentKind::SymbolContext: return 4;
        case SegmentKind::FileExcerpt:   return 5;
        case SegmentKind::Evidence:      return 6;
        case SegmentKind::History:       return 7;
        case SegmentKind::Summary:       return 8;
        case SegmentKind::Count:         break;
    }
    return 9;
}

std::string json_escape(std::string_view in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out;
}

bool parse_u64(std::string_view text, uint64_t& out) {
    if (text.empty()) return false;
    uint64_t value = 0;
    const char* first = text.data();
    const char* last = text.data() + text.size();
    const auto result = std::from_chars(first, last, value);
    if (result.ec != std::errc() || result.ptr != last) return false;
    out = value;
    return true;
}

bool bad_key(std::string_view key) {
    return key.find('\t') != std::string_view::npos ||
           key.find('\n') != std::string_view::npos ||
           key.find('\r') != std::string_view::npos;
}

/* Largest byte prefix whose estimate fits budget. Assumes the estimator is
 * monotone non-decreasing in text length (true for the default estimator). */
size_t largest_prefix(std::string_view text, uint64_t budget,
                      const TokenEstimator& est) {
    size_t lo = 0;
    size_t hi = text.size();
    while (lo < hi) {
        const size_t mid = lo + (hi - lo + 1) / 2;
        if (est(text.substr(0, mid)) <= budget) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    return lo;
}

/* Largest byte suffix whose estimate fits budget; returns its start index. */
size_t largest_suffix(std::string_view text, uint64_t budget,
                      const TokenEstimator& est) {
    size_t lo = 0;
    size_t hi = text.size();
    while (lo < hi) {
        const size_t mid = lo + (hi - lo + 1) / 2;
        if (est(text.substr(text.size() - mid)) <= budget) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    return text.size() - lo;
}

size_t snap_prefix_to_line(std::string_view text, size_t n) {
    if (n == 0 || n >= text.size()) return n;
    const size_t nl = text.rfind('\n', n - 1);
    return nl == std::string_view::npos ? n : nl + 1;
}

size_t snap_suffix_to_line(std::string_view text, size_t start) {
    if (start == 0 || start >= text.size()) return start;
    const size_t nl = text.find('\n', start);
    return nl == std::string_view::npos ? start : nl + 1;
}

/* ===================== Deterministic observation masking =====================
 *
 * A tool observation is projected onto the lines that carry signal. The
 * classification below is deliberately conservative: a line that merely looks
 * like a path or a diagnostic is preserved (extra bytes), never elided. Every
 * retained line is emitted as "<lineno>: <line>", so a consumer can still
 * locate the original even after a body has been elided.
 */

bool ascii_contains_ci(std::string_view hay, std::string_view needle) {
    if (needle.empty() || needle.size() > hay.size()) return false;
    auto lower = [](char c) {
        return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    };
    for (size_t i = 0; i + needle.size() <= hay.size(); ++i) {
        size_t k = 0;
        while (k < needle.size() && lower(hay[i + k]) == lower(needle[k])) ++k;
        if (k == needle.size()) return true;
    }
    return false;
}

bool ascii_starts_with(std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.substr(0, prefix.size()) == prefix;
}

bool ascii_starts_with_ci(std::string_view text, std::string_view prefix) {
    if (text.size() < prefix.size()) return false;
    for (size_t i = 0; i < prefix.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(text[i])) !=
            std::tolower(static_cast<unsigned char>(prefix[i]))) {
            return false;
        }
    }
    return true;
}

bool ascii_ends_with(std::string_view text, std::string_view suffix) {
    return text.size() >= suffix.size() &&
           text.substr(text.size() - suffix.size()) == suffix;
}

bool has_digit(std::string_view text) {
    for (char c : text) {
        if (std::isdigit(static_cast<unsigned char>(c))) return true;
    }
    return false;
}

bool known_source_extension(std::string_view ext) {
    static constexpr std::string_view kExts[] = {
        ".cpp", ".cxx", ".cc", ".c",   ".hpp", ".hh", ".h",   ".ipp",
        ".py",  ".rs",  ".go", ".java", ".ts",  ".tsx", ".js", ".jsx",
        ".json", ".toml", ".yaml", ".yml", ".md", ".txt", ".db", ".shm",
        ".sh",  ".log", ".so", ".o",   ".a",   ".bin", ".exe", ".ini",
        ".cfg", ".xml", ".html", ".csv", ".sql", ".pdf", ".png", ".jpg",
    };
    for (std::string_view known : kExts) {
        if (ext == known) return true;
    }
    return false;
}

/* A whitespace-delimited token that denotes a filesystem path. Bare file
 * names with a known source/data extension count too. URLs are excluded. */
bool looks_like_path_token(std::string_view raw) {
    constexpr std::string_view kLead  = "([{<'\"`";
    constexpr std::string_view kTrail = ")]}>,'\";";
    size_t begin = 0;
    size_t end   = raw.size();
    while (begin < end && kLead.find(raw[begin]) != std::string_view::npos) ++begin;
    while (end > begin && kTrail.find(raw[end - 1]) != std::string_view::npos) --end;
    std::string_view tok = raw.substr(begin, end - begin);
    if (tok.size() < 3) return false;
    if (ascii_starts_with_ci(tok, "http://") || ascii_starts_with_ci(tok, "https://")) {
        return false;
    }
    const bool slash = tok.find('/') != std::string_view::npos;
    const bool bslash = tok.find('\\') != std::string_view::npos;
    const size_t dot = tok.rfind('.');
    const bool ext = dot != std::string_view::npos && dot + 1 < tok.size() &&
                     known_source_extension(tok.substr(dot));
    if (!slash && !bslash) return ext;
    if (ext) return true;
    if (tok.front() == '/' || tok.front() == '~' ||
        ascii_starts_with(tok, "./") || ascii_starts_with(tok, "../") ||
        ascii_ends_with(tok, "/")) {
        return true;
    }
    /* path:line[:col] or a directory token carrying digits/underscores. */
    const size_t colon = tok.find(':');
    if (colon != std::string_view::npos && has_digit(tok.substr(colon + 1))) return true;
    return has_digit(tok) || tok.find('_') != std::string_view::npos ||
           tok.find('-') != std::string_view::npos;
}

struct MaskClass {
    bool header    = false;
    bool error     = false;
    bool warning   = false;
    bool path      = false;
    bool hunk      = false;
    bool exit_code = false;

    bool protected_line() const noexcept {
        return header || error || warning || path || hunk || exit_code;
    }
};

MaskClass classify_mask_line(std::string_view line) {
    MaskClass c;
    if (line.empty()) return c;

    /* Structural headers. */
    if (ascii_starts_with(line, "#") || ascii_starts_with(line, "==") ||
        ascii_starts_with(line, "-- ") || ascii_starts_with(line, "```") ||
        ascii_starts_with(line, "File \"") ||
        ascii_starts_with_ci(line, "traceback") ||
        ascii_starts_with_ci(line, "caused by:")) {
        c.header = true;
    }
    if (line.front() == '[' && line.back() == ']') c.header = true;

    /* Diff: hunk headers and changed lines. File headers (---/+++) are
     * headers, not changed lines. */
    if (ascii_starts_with(line, "@@")) c.hunk = true;
    const bool plus  = line.front() == '+';
    const bool minus = line.front() == '-';
    if ((plus || minus) && !ascii_starts_with(line, "+++") &&
        !ascii_starts_with(line, "---")) {
        c.hunk = true;
    }
    if (ascii_starts_with(line, "+++") || ascii_starts_with(line, "---")) {
        c.header = true;
    }

    /* Diagnostics. */
    if (ascii_contains_ci(line, "error") || ascii_contains_ci(line, "fatal") ||
        ascii_contains_ci(line, "panic") || ascii_contains_ci(line, "exception") ||
        ascii_contains_ci(line, "assert") || ascii_contains_ci(line, "segfault") ||
        ascii_contains_ci(line, "core dumped") ||
        ascii_contains_ci(line, "undefined reference") ||
        ascii_contains_ci(line, "sanitizer")) {
        c.error = true;
    }
    if (ascii_contains_ci(line, "warning") || ascii_contains_ci(line, "warn:")) {
        c.warning = true;
    }

    /* Exit codes / process status. */
    if (ascii_contains_ci(line, "exit code") || ascii_contains_ci(line, "exit status") ||
        ascii_contains_ci(line, "return code") || ascii_contains_ci(line, "returncode") ||
        ascii_contains_ci(line, "rc=") || ascii_contains_ci(line, "status=") ||
        ascii_contains_ci(line, "errno") || ascii_contains_ci(line, "signal ")) {
        c.exit_code = true;
    }

    /* Paths: scan whitespace-delimited tokens. */
    size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && std::isspace(static_cast<unsigned char>(line[i]))) ++i;
        const size_t start = i;
        while (i < line.size() && !std::isspace(static_cast<unsigned char>(line[i]))) ++i;
        if (i > start && looks_like_path_token(line.substr(start, i - start))) {
            c.path = true;
            break;
        }
    }
    return c;
}

size_t count_lines(std::string_view text) {
    if (text.empty()) return 0;
    size_t lines = 1;
    for (char c : text) {
        if (c == '\n') ++lines;
    }
    if (text.back() == '\n') --lines;
    return lines;
}

} // namespace

ObservationMaskReceipt mask_observation(std::string_view input,
                                        const ObservationMaskOptions& options,
                                        std::string& masked) {
    ObservationMaskReceipt receipt;
    receipt.input_bytes = input.size();
    masked.clear();
    masked.reserve(input.size());

    const size_t total = count_lines(input);
    const size_t tail_start =
        total > options.keep_tail_lines ? total - options.keep_tail_lines : 0;

    auto emit_line = [&](size_t index, std::string_view line) {
        masked += std::to_string(index + 1);
        masked += ": ";
        masked.append(line.data(), line.size());
        masked.push_back('\n');
    };

    size_t run_start = 0;
    size_t run_len   = 0;
    auto flush_run = [&]() {
        if (run_len == 0) return;
        if (run_len <= options.max_context_run) {
            /* Re-scan the small run to emit it verbatim. */
            size_t index = run_start;
            size_t pos   = 0;
            size_t seen  = 0;
            while (pos <= input.size() && seen < run_start + run_len) {
                const size_t nl = input.find('\n', pos);
                const size_t end = nl == std::string_view::npos ? input.size() : nl;
                if (seen >= run_start) emit_line(index, input.substr(pos, end - pos));
                ++seen;
                ++index;
                if (nl == std::string_view::npos) break;
                pos = nl + 1;
            }
        } else {
            masked += "... ";
            masked += std::to_string(run_len);
            masked += " lines elided ...\n";
        }
        run_len = 0;
    };

    size_t index = 0;
    size_t pos   = 0;
    while (pos <= input.size() && index < total) {
        const size_t nl  = input.find('\n', pos);
        const size_t end = nl == std::string_view::npos ? input.size() : nl;
        const std::string_view line = input.substr(pos, end - pos);
        const bool structural = index < options.keep_head_lines || index >= tail_start;
        const bool keep = structural || classify_mask_line(line).protected_line();
        if (keep) {
            flush_run();
            emit_line(index, line);
        } else {
            if (run_len == 0) run_start = index;
            ++run_len;
        }
        ++index;
        if (nl == std::string_view::npos) break;
        pos = nl + 1;
    }
    flush_run();

    receipt.output_bytes = masked.size();
    receipt.saved_pct =
        receipt.input_bytes == 0
            ? 0.0
            : static_cast<double>(receipt.input_bytes - receipt.output_bytes) *
                  100.0 / static_cast<double>(receipt.input_bytes);
    receipt.sha256 = cyber::core::sha256_hex(masked);
    receipt.exact  = observation_mask_preserves(input, masked, &receipt.preserved,
                                                &receipt.missing);
    return receipt;
}

bool observation_mask_preserves(std::string_view input,
                                std::string_view masked,
                                ObservationMaskPreserved* expected,
                                std::vector<std::string>* missing) {
    ObservationMaskPreserved counts;
    if (missing != nullptr) missing->clear();

    size_t index = 0;
    size_t pos   = 0;
    const size_t total = count_lines(input);
    while (pos <= input.size() && index < total) {
        const size_t nl  = input.find('\n', pos);
        const size_t end = nl == std::string_view::npos ? input.size() : nl;
        const std::string_view line = input.substr(pos, end - pos);
        const MaskClass c = classify_mask_line(line);
        const bool protected_line =
            c.header || c.error || c.warning || c.path || c.hunk || c.exit_code;
        if (protected_line) {
            if (c.header) ++counts.headers;
            if (c.error) ++counts.errors;
            if (c.warning) ++counts.warnings;
            if (c.path) ++counts.paths;
            if (c.hunk) ++counts.hunks;
            if (c.exit_code) ++counts.exit_codes;

            const std::string numbered =
                std::to_string(index + 1) + ": " + std::string(line);
            const bool numbered_present =
                masked.find(std::to_string(index + 1) + ": ") != std::string_view::npos;
            if (masked.find(numbered) != std::string_view::npos) {
                ++counts.line_numbers;
            } else if (missing != nullptr) {
                missing->push_back("line " + std::to_string(index + 1) + ": " +
                                   std::string(line));
            }
            (void)numbered_present;
        }
        ++index;
        if (nl == std::string_view::npos) break;
        pos = nl + 1;
    }

    if (expected != nullptr) *expected = counts;
    return missing == nullptr ? true : missing->empty();
}

namespace {

/* Truncates to preserve head and tail with an explicit marker:
 *   <head>... [truncated N tokens] ...<tail>
 * Returns false when no honest truncation fits (head or tail would vanish). */
bool truncate_text(std::string_view text, uint64_t target,
                   const TokenEstimator& est, std::string& out,
                   uint64_t& kept_tokens) {
    const uint64_t original = est(text);
    if (original <= target) {
        out.assign(text);
        kept_tokens = original;
        return true;
    }
    if (text.size() < 2 || target == 0) return false;

    std::string marker = "... [truncated " + std::to_string(original) + " tokens] ...";
    uint64_t marker_tokens = est(marker);
    if (target <= marker_tokens + 2) return false;

    uint64_t avail = target - marker_tokens;
    for (int iter = 0; iter < 80; ++iter) {
        const uint64_t head_budget = avail / 2;
        size_t head = snap_prefix_to_line(text, largest_prefix(text, head_budget, est));
        const uint64_t head_tokens = est(text.substr(0, head));
        const uint64_t tail_budget = avail > head_tokens ? avail - head_tokens : 0;
        size_t tail_start = snap_suffix_to_line(text, largest_suffix(text, tail_budget, est));
        if (tail_start < head) tail_start = head;

        if (head == 0 || tail_start >= text.size()) return false;

        const uint64_t tail_tokens =
            tail_start < text.size() ? est(text.substr(tail_start)) : 0;
        const uint64_t truncated =
            original > head_tokens + tail_tokens ? original - head_tokens - tail_tokens : 1;

        marker = "... [truncated " + std::to_string(truncated) + " tokens] ...";
        std::string candidate;
        candidate.reserve(head + marker.size() + (text.size() - tail_start));
        candidate.append(text.substr(0, head));
        candidate += marker;
        candidate.append(text.substr(tail_start));

        const uint64_t candidate_tokens = est(candidate);
        if (candidate_tokens <= target) {
            out = std::move(candidate);
            kept_tokens = candidate_tokens;
            return true;
        }
        const uint64_t over = candidate_tokens - target;
        if (avail <= over + 1) return false;
        avail -= over + 1;
    }
    return false;
}

/* ===================== Window-scaled assembly policy =====================
 *
 * The flat precedence fill let one section (a 50k-token file excerpt) consume
 * the whole window while every later section starved. The policy here gives
 * each section a ceiling proportional to the usable budget, so the partition
 * is the same at 8k and at 4M - only its size changes:
 *
 *   weight(SegmentKind) mirrors the P4 synthesis prompt shares
 *     System 6 (includes)      Tools 6      Task 10 (brief)
 *     Plan 18 (definition)     SymbolContext 25 (sig+def+helpers)
 *     FileExcerpt 40 (file)    Evidence 12 (diagnostics)
 *     History 24 (previous)    Summary 10 (brief)
 *   allowance(k) = floor(section_pool * weight(k) / sum(weight(demanded)))
 *
 * The pool is the budget left after pinned invariants and the hot reservation,
 * minus a cold reserve (5% of the pool, at most 4096 tokens). Unused sections
 * contribute nothing: only kinds with pending material share the pool, so a
 * small window with a single section still uses its whole budget.
 *
 * Tiers (all deterministic, every token receipted):
 *   hot   most recent material, verbatim, capped at min(usable*0.15, 24000)
 *         (sublinear: the cap saturates while the window keeps growing);
 *   warm  one-line cues, sharing warm_cap = usable*0.05 by section weight;
 *   cold  folded overflow: an HDC bundle over every folded item plus bounded
 *         citations, charged to the cold reserve. Items the reserve cannot
 *         cite are reported as lost, never silently discarded.
 * ======================================================================= */

constexpr std::size_t kKindCount = static_cast<std::size_t>(SegmentKind::Count);
constexpr uint32_t    kColdCitationCap    = 128;
constexpr uint64_t    kColdReservePercent = 5;
constexpr uint64_t    kColdReserveMax     = 4096;

uint64_t section_weight(SegmentKind kind) noexcept {
    switch (kind) {
        case SegmentKind::System:        return 6;   /* includes */
        case SegmentKind::Tools:         return 6;   /* tool schemas ride with includes */
        case SegmentKind::Task:          return 10;  /* brief */
        case SegmentKind::Plan:          return 18;  /* definition */
        case SegmentKind::SymbolContext: return 25;  /* signature 3 + definition 18 + helpers 4 */
        case SegmentKind::FileExcerpt:   return 40;  /* file */
        case SegmentKind::Evidence:      return 12;  /* diagnostics */
        case SegmentKind::History:       return 24;  /* previous attempts */
        case SegmentKind::Summary:       return 10;  /* brief */
        case SegmentKind::Count:         break;
    }
    return 0;
}

/* Deterministic hypervector for a text: SHA-256 seeds a splitmix64 expansion
 * over the 8192 bits. Used for the cold-tier HDC bundle (role ⊗ value), so
 * the projection of every folded item is recoverable by unbinding.
 * No claim of semantic embedding is made: this is a fixed random projection. */
cyber::hdc::Hv hv_of_text(std::string_view text) {
    const cyber::core::Sha256Digest seed =
        cyber::core::sha256_scalar(text.data(), text.size());
    uint64_t state = 0x9E3779B97F4A7C15ull;
    for (std::size_t i = 0; i < 8; ++i) state = (state << 8) | seed[i];
    if (state == 0) state = 0x9E3779B97F4A7C15ull;
    cyber::hdc::Hv hv;
    for (std::size_t w = 0; w < hv.words.size(); ++w) {
        state += 0x9E3779B97F4A7C15ull;
        uint64_t z = state;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        hv.words[w] = z ^ (z >> 31);
    }
    return hv;
}

std::string hv_hex(const cyber::hdc::Hv& hv, std::size_t max_chars) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(std::min<std::size_t>(max_chars, hv.words.size() * 16));
    for (std::size_t w = 0; w < hv.words.size() && out.size() < max_chars; ++w) {
        for (int shift = 60; shift >= 0 && out.size() < max_chars; shift -= 4) {
            out.push_back(kHex[(hv.words[w] >> shift) & 0xFull]);
        }
    }
    return out;
}

} // namespace

/* ===================== BrainFog partition =====================
 *
 * One dynamic partition of a model window W, replacing fixed token caps:
 *
 *   output_reserve = clamp(W / 8, 1024, 65536)   proportional, never 512 or 32
 *   usable         = W - output_reserve          (W / 2 when reserve >= W)
 *   hot            = min(usable * 0.15, 24000)   verbatim recent turns/files
 *   warm           = usable * 0.05                compact cues
 *   cold citations = 128                         bounded citation slots
 *   scaled_down    = W <= 16384                  8k/16k local models
 *
 * At W = 8,192 the partition yields a 1,024-token reserve and 7,168 usable
 * tokens (no 36.8 KB overflow); at W = 4,000,000 it yields a 65,536 reserve
 * and 3,934,464 usable tokens. The full BrainFogPartition belongs in
 * context_manager.hpp (Plan 30 §7.3.1); this lane owns only .cpp files, so
 * the struct is private to this TU and the projections below are the values a
 * dispatch consumes.
 */
struct BrainFogPartition {
    uint32_t model_window_tokens   = 0;
    uint32_t output_reserve_tokens = 0;
    uint32_t hot_tokens            = 0;
    uint32_t warm_tokens           = 0;
    uint32_t cold_citation_cap     = 128;
    bool     scaled_down_for_small = false;
};

namespace {
BrainFogPartition compute_brainfog_partition(uint32_t window) noexcept {
    BrainFogPartition p;
    p.model_window_tokens   = window;
    p.output_reserve_tokens = std::clamp(window / 8u, 1024u, 65536u);
    const uint32_t usable = window > p.output_reserve_tokens
                                ? window - p.output_reserve_tokens
                                : window / 2u;
    p.hot_tokens  = std::min<uint32_t>(static_cast<uint32_t>(usable * 0.15), 24000u);
    p.warm_tokens = static_cast<uint32_t>(usable * 0.05);
    p.scaled_down_for_small = window <= 16384u;
    return p;
}
} // namespace

/* Scalar projections used at a dispatch site (declared locally there while
 * the header is owned by another lane). */
uint64_t brainfog_output_reserve(uint32_t window) noexcept {
    return compute_brainfog_partition(window).output_reserve_tokens;
}

uint64_t brainfog_usable_tokens(uint32_t window) noexcept {
    const BrainFogPartition p = compute_brainfog_partition(window);
    return p.model_window_tokens > p.output_reserve_tokens
               ? p.model_window_tokens - p.output_reserve_tokens
               : p.model_window_tokens / 2u;
}

const char* segment_kind_name(SegmentKind kind) noexcept {
    switch (kind) {
        case SegmentKind::System:        return "system";
        case SegmentKind::Tools:         return "tools";
        case SegmentKind::Task:          return "task";
        case SegmentKind::Plan:          return "plan";
        case SegmentKind::FileExcerpt:   return "file-excerpt";
        case SegmentKind::SymbolContext: return "symbol-context";
        case SegmentKind::History:       return "history";
        case SegmentKind::Evidence:      return "evidence";
        case SegmentKind::Summary:       return "summary";
        case SegmentKind::Count:         break;
    }
    return "count";
}

uint64_t default_token_estimate(std::string_view text) noexcept {
    if (text.empty()) return 0;
    uint64_t lines = 0;
    for (char c : text) {
        if (c == '\n') ++lines;
    }
    if (text.back() != '\n') ++lines;  /* final partial line */
    return (static_cast<uint64_t>(text.size()) + 3) / 4 + lines;
}

uint64_t usable_budget(const ProviderLimit& limit) noexcept {
    return limit.window_tokens > limit.reserve_tokens
               ? limit.window_tokens - limit.reserve_tokens
               : 0;
}

/* ===================== LimitRegistry ===================== */

LimitRegistry::LimitRegistry(LimitsConfig config) : config_(resolve_limits(config)) {}

LimitsConfig LimitRegistry::config() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return config_;
}

void LimitRegistry::set_config(LimitsConfig config) {
    std::lock_guard<std::mutex> lock(mutex_);
    config_ = config;
}

void LimitRegistry::set_limit(const std::string& provider,
                              const std::string& model,
                              uint64_t window,
                              uint64_t reserve) {
    std::lock_guard<std::mutex> lock(mutex_);
    entries_[{provider, model}] = Entry{window, reserve, true};
}

bool LimitRegistry::apply_discovered_window(const std::string& provider,
                                            const std::string& model,
                                            uint64_t window,
                                            std::string* err) {
    if (err) err->clear();
    if (provider.empty()) {
        if (err) *err = "EINVAL:provider-empty";
        return false;
    }
    if (window == 0) {
        if (err) *err = "EINVAL:window-zero";
        return false;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    Entry entry;
    entry.window = window;
    entry.reserve = config_.default_reserve_tokens;
    entry.known = true;
    const auto it = entries_.find({provider, model});
    if (it != entries_.end()) entry.reserve = it->second.reserve;
    entries_[{provider, model}] = entry;
    return true;
}

void LimitRegistry::seed(const ProviderLimit& limit) {
    std::lock_guard<std::mutex> lock(mutex_);
    Entry entry;
    entry.window = limit.window_tokens;
    entry.reserve = limit.reserve_tokens;
    entry.known = limit.nodata_reason.empty();
    entries_[{limit.provider, limit.model}] = entry;
}

ProviderLimit LimitRegistry::resolve_locked(const std::string& provider,
                                            const std::string& model) const {
    ProviderLimit out;
    out.provider = provider;
    out.model = model;

    bool known = false;
    const auto it = entries_.find({provider, model});
    if (it != entries_.end()) {
        out.window_tokens = it->second.window;
        out.reserve_tokens = it->second.reserve;
        known = it->second.known;
    } else if (provider == "subq" && is_subq_savant(model)) {
        /* Last resort: no discovered or tuned entry exists for this row. */
        out.window_tokens = kSubqSavantWindow;
        out.reserve_tokens = kSubqSavantReserve;
        known = true;
    } else {
        out.window_tokens = config_.default_window_tokens;
        out.reserve_tokens = config_.default_reserve_tokens;
    }

    if (!known) out.nodata_reason = "NODATA:window-unknown";
    if (out.window_tokens <= out.reserve_tokens) {
        out.nodata_reason = "NODATA:reserve-exceeds-window";
    }
    out.high_water_tokens =
        high_water(cyber::ctxm::usable_budget(out), config_.high_water_fraction);
    return out;
}

ProviderLimit LimitRegistry::limit(const std::string& provider,
                                   const std::string& model) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return resolve_locked(provider, model);
}

uint64_t LimitRegistry::usable_budget(const std::string& provider,
                                      const std::string& model) const {
    return cyber::ctxm::usable_budget(limit(provider, model));
}

size_t LimitRegistry::size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return entries_.size();
}

bool LimitRegistry::save_limits(const std::string& path, std::string* err) const {
    if (err) err->clear();
    std::map<std::pair<std::string, std::string>, Entry> copy;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& [key, entry] : entries_) {
            if (entry.known) copy[key] = entry;
        }
    }
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) {
        if (err) *err = "EIO:save-open";
        return false;
    }
    file << "# cyber-context-limits v1\n";
    for (const auto& [key, entry] : copy) {
        if (bad_key(key.first) || bad_key(key.second)) {
            if (err) *err = "EINVAL:field-separator";
            return false;
        }
        file << key.first << '\t' << key.second << '\t' << entry.window << '\t'
             << entry.reserve << '\n';
    }
    if (!file) {
        if (err) *err = "EIO:save-write";
        return false;
    }
    return true;
}

bool LimitRegistry::load_limits(const std::string& path, std::string* err) {
    if (err) err->clear();
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        if (err) *err = "EIO:load-open";
        return false;
    }

    std::map<std::pair<std::string, std::string>, Entry> parsed;
    std::string line;
    size_t lineno = 0;
    while (std::getline(file, line)) {
        ++lineno;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;

        std::array<std::string_view, 4> fields{};
        std::string_view view(line);
        size_t start = 0;
        size_t count = 0;
        for (size_t i = 0; i < 4; ++i) {
            if (i == 3) {
                fields[i] = view.substr(start);
                ++count;
                break;
            }
            const size_t tab = view.find('\t', start);
            if (tab == std::string_view::npos) break;
            fields[i] = view.substr(start, tab - start);
            start = tab + 1;
            ++count;
        }
        if (count != 4) {
            if (err) *err = "EPARSE:line-" + std::to_string(lineno);
            return false;
        }
        if (fields[0].empty()) {
            if (err) *err = "EPARSE:provider-empty-line-" + std::to_string(lineno);
            return false;
        }
        uint64_t window = 0;
        uint64_t reserve = 0;
        if (!parse_u64(fields[2], window) || !parse_u64(fields[3], reserve)) {
            if (err) *err = "EPARSE:number-line-" + std::to_string(lineno);
            return false;
        }
        parsed[{std::string(fields[0]), std::string(fields[1])}] =
            Entry{window, reserve, true};
    }
    if (file.bad()) {
        if (err) *err = "EIO:load-read";
        return false;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& [key, entry] : parsed) entries_[key] = entry;
    return true;
}

/* ===================== Convenience rows ===================== */

ProviderLimit subq_limit(std::string model, LimitsConfig config) {
    LimitRegistry registry(config);
    return registry.limit("subq", model.empty() ? std::string("subq-savant-1.4")
                                               : std::move(model));
}

ProviderLimit lmstudio_limit(uint64_t discovered_window, std::string model,
                             LimitsConfig config) {
    LimitRegistry registry(config);
    if (discovered_window > 0) {
        std::string ignored;
        registry.apply_discovered_window("lmstudio", model, discovered_window, &ignored);
    }
    return registry.limit("lmstudio", model);
}

ProviderLimit unknown_provider_limit(std::string provider, std::string model,
                                     LimitsConfig config) {
    LimitRegistry registry(config);
    return registry.limit(provider.empty() ? std::string("unknown") : std::move(provider),
                          model);
}

/* ===================== ContextManager ===================== */

ContextManager::ContextManager(ProviderLimit limit, TokenEstimator estimator)
    : provider_(limit.provider),
      model_(limit.model),
      registry_(std::make_shared<LimitRegistry>()),
      estimator_(std::move(estimator)) {
    registry_->seed(limit);
}

ContextManager::ContextManager(std::string provider, std::string model,
                               std::shared_ptr<LimitRegistry> registry,
                               TokenEstimator estimator)
    : provider_(std::move(provider)),
      model_(std::move(model)),
      registry_(registry ? std::move(registry) : std::make_shared<LimitRegistry>()),
      estimator_(std::move(estimator)) {}

void ContextManager::set_limit(const std::string& provider,
                               const std::string& model,
                               uint64_t window,
                               uint64_t reserve) {
    registry_->set_limit(provider, model, window, reserve);
}

bool ContextManager::apply_discovered_window(const std::string& provider,
                                             const std::string& model,
                                             uint64_t window,
                                             std::string* err) {
    return registry_->apply_discovered_window(provider, model, window, err);
}

ProviderLimit ContextManager::limit(const std::string& provider,
                                    const std::string& model) const {
    return registry_->limit(provider, model);
}

uint64_t ContextManager::usable_budget(const std::string& provider,
                                       const std::string& model) const {
    return registry_->usable_budget(provider, model);
}

bool ContextManager::save_limits(const std::string& path, std::string* err) const {
    return registry_->save_limits(path, err);
}

bool ContextManager::load_limits(const std::string& path, std::string* err) {
    return registry_->load_limits(path, err);
}

uint64_t ContextManager::estimate(std::string_view text) const {
    return estimator_ ? estimator_(text) : default_token_estimate(text);
}

void ContextManager::set_prefix_cache(
    std::shared_ptr<cyber::control::PrefixCache> cache) {
    prefix_cache_ = std::move(cache);
}

CompiledPrefix ContextManager::compile_prefix(cyber::control::PrefixCache& cache,
                                              std::string_view system_prefix,
                                              std::string_view tools_block,
                                              uint64_t prompt_tokens) const {
    CompiledPrefix out;
    out.prompt_tokens = prompt_tokens;

    if (!cache.is_open()) {
        out.reason = "NODATA:prefix-cache-closed";
        return out;
    }

    /* 1. Volatile-free T0 prefix in reusable scratch. Headroom covers the
     * masks that grow a one-character value, so the stripping pass does not
     * reallocate; a later tick that is not longer reuses the buffer. */
    if (prefix_system_scratch_.capacity() < system_prefix.size() + 128) {
        prefix_system_scratch_.reserve(system_prefix.size() + 128);
    }
    cyber::control::strip_prefix_volatile(system_prefix, prefix_system_scratch_);

    /* 2. Stable identity: re-hash only when the stripped bytes changed. */
    if (prefix_stripped_ != prefix_system_scratch_) {
        prefix_stripped_.assign(prefix_system_scratch_);
        cyber::control::stable_prefix_sha256_of_stripped(prefix_stripped_, prefix_sha_);
    }

    /* The tools block is one atomic identity; it rarely changes. */
    if (tools_block != prefix_last_tools_raw_) {
        prefix_last_tools_raw_.assign(tools_block);
        cyber::control::strip_prefix_volatile(tools_block, prefix_tools_scratch_);
        cyber::control::stable_prefix_sha256_of_stripped(prefix_tools_scratch_,
                                                        prefix_tools_sha_);
    }

    /* 3. The key fields are member strings: assigning equal bytes reuses them. */
    prefix_key_.provider   = provider_;
    prefix_key_.model      = model_;
    prefix_key_.system_sha = prefix_sha_;
    prefix_key_.tools_sha  = prefix_tools_sha_;

    const cyber::control::PrefixProbe probe = cache.probe(prefix_key_, prompt_tokens);
    out.stable_prefix_sha256 = prefix_sha_;
    out.cached_prefix_tokens = probe.reuse_tokens;
    out.new_tokens           = probe.new_tokens;
    out.hit                  = probe.hit;

    if (probe.hit) {
        out.reason = "hit";
        return out;
    }

    /* 4. A miss inserts the VOLATILE-FREE identity and the stripped token
     * estimates - never the telemetry-bearing text. */
    const uint64_t system_tokens = estimate(prefix_stripped_);
    const uint64_t tools_tokens  = estimate(prefix_tools_scratch_);
    std::string    err;
    out.warmed = cache.warm(prefix_key_, system_tokens, tools_tokens, prefix_sha_, err);
    out.reason = out.warmed ? "NODATA:prefix-cold" : "NODATA:prefix-warm-failed";
    return out;
}

CompiledPrefix ContextManager::compile_prefix(std::string_view system_prefix,
                                              std::string_view tools_block,
                                              uint64_t prompt_tokens) const {
    if (!prefix_cache_) {
        CompiledPrefix out;
        out.prompt_tokens = prompt_tokens;
        out.reason        = "NODATA:prefix-cache-unwired";
        return out;
    }
    return compile_prefix(*prefix_cache_, system_prefix, tools_block, prompt_tokens);
}

bool ContextManager::add(Segment segment) {
    if (segment.id.empty()) return false;
    for (const Segment& existing : segments_) {
        if (existing.id == segment.id) return false;
    }
    if (segment.tokens == 0) segment.tokens = estimate(segment.text);
    segment.sha256 = cyber::core::sha256_hex(segment.text);
    segments_.push_back(std::move(segment));
    return true;
}

const Segment* ContextManager::find(std::string_view id) const {
    for (const Segment& segment : segments_) {
        if (segment.id == id) return &segment;
    }
    return nullptr;
}

uint64_t ContextManager::total_tokens() const noexcept {
    uint64_t total = 0;
    for (const Segment& segment : segments_) total += segment.tokens;
    return total;
}

bool ContextManager::pin(std::string_view id) {
    for (Segment& segment : segments_) {
        if (segment.id == id) {
            segment.pinned = true;
            return true;
        }
    }
    return false;
}

bool ContextManager::unpin(std::string_view id) {
    for (Segment& segment : segments_) {
        if (segment.id == id) {
            segment.pinned = false;
            return true;
        }
    }
    return false;
}

std::string ContextManager::assemble(AssembleOptions options, std::string* err) const {
    if (err) err->clear();

    const ProviderLimit row = this->limit(provider_, model_);
    const BrainFogPartition fog = compute_brainfog_partition(
        static_cast<uint32_t>(std::min<uint64_t>(row.window_tokens, 0xFFFFFFFFull)));
    uint64_t budget = cyber::ctxm::usable_budget(row);
    /* A fixed reserve that consumes the whole window (e.g. an 8k local model
     * with the 8,192 policy reserve) would otherwise assemble nothing at all.
     * Fall back to the BrainFog proportional reserve, which always leaves the
     * model a usable share, and say so in the receipt. */
    bool brainfog_fallback = false;
    if (budget == 0 && fog.model_window_tokens > fog.output_reserve_tokens) {
        budget = fog.model_window_tokens - fog.output_reserve_tokens;
        brainfog_fallback = budget > 0;
    }
    const TokenEstimator est =
        estimator_ ? estimator_ : TokenEstimator(default_token_estimate);
    const uint64_t separator_tokens = est(options.separator);

    double fraction = options.truncate_fraction;
    if (!(fraction >= 0.0)) fraction = 0.0;  /* also catches NaN */
    if (fraction > 1.0) fraction = 1.0;

    std::vector<size_t> order(segments_.size());
    for (size_t i = 0; i < order.size(); ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [this](size_t a, size_t b) {
        const Segment& sa = segments_[a];
        const Segment& sb = segments_[b];
        if (sa.pinned != sb.pinned) return sa.pinned;
        const int ra = kind_rank(sa.kind);
        const int rb = kind_rank(sb.kind);
        if (ra != rb) return ra < rb;
        if (sa.priority != sb.priority) return sa.priority > sb.priority;
        if (sa.recency != sb.recency) return sa.recency > sb.recency;
        return sa.id < sb.id;
    });

    enum class Status : uint8_t { Kept, Truncated, Dropped };
    enum class Tier : uint8_t { None, Hot, Warm, Cold, Lost };
    struct Entry {
        Status      status = Status::Dropped;
        Tier        tier   = Tier::None;
        uint64_t    before = 0;  /* measured cost of the whole segment */
        uint64_t    after  = 0;  /* measured cost actually represented */
        std::string reason;
        std::string fold_reason;
        bool        done   = false;  /* represented in the prompt */
        bool        folded = false;  /* overflow candidate for the cold tier */
        bool        masked = false;  /* represented by an observation mask */
        ObservationMaskReceipt mask_receipt;
    };
    std::vector<Entry> entries(segments_.size());
    for (size_t i = 0; i < segments_.size(); ++i) {
        entries[i].before = est(segments_[i].text);
    }

    struct Section {
        uint64_t demand        = 0;
        uint64_t allowance     = 0;
        uint64_t used          = 0;
        uint64_t hot_share     = 0;
        uint64_t warm_share    = 0;
        uint64_t warm_used     = 0;
        uint32_t in            = 0;
        uint32_t kept          = 0;
        uint32_t truncated     = 0;
        uint32_t folded        = 0;
        uint32_t lost          = 0;
        uint64_t tokens_in     = 0;
        uint64_t tokens_kept   = 0;
        uint64_t tokens_folded = 0;
        uint64_t tokens_lost   = 0;
    };
    std::array<Section, kKindCount> sections{};
    auto kind_of = [](SegmentKind k) { return static_cast<std::size_t>(k); };
    for (size_t i = 0; i < segments_.size(); ++i) {
        Section& sec = sections[kind_of(segments_[i].kind)];
        ++sec.in;
        sec.tokens_in += entries[i].before;
    }

    std::string out;
    uint64_t used = 0;  /* conservative charge: sum of appended part estimates */
    uint64_t content = 0;
    uint64_t separator_count = 0;
    size_t kept = 0;
    size_t truncated = 0;
    size_t dropped = 0;
    bool first_kept = true;

    auto overhead = [&]() { return first_kept ? 0 : separator_tokens; };
    auto fits = [&](uint64_t tokens) {
        return tokens <= budget && used + overhead() + tokens <= budget;
    };
    auto append = [&](std::string_view text) -> uint64_t {
        const uint64_t cost = est(text);
        if (!first_kept) {
            out += options.separator;
            used += separator_tokens;
            ++separator_count;
        }
        out.append(text.data(), text.size());
        used += cost;
        first_kept = false;
        return cost;
    };

    /* ---- 1. Pinned invariants: first claim, never evicted. ---- */
    for (size_t idx : order) {
        const Segment& segment = segments_[idx];
        if (!segment.pinned) continue;
        Entry& entry = entries[idx];
        if (fits(std::max(entry.before, segment.tokens))) {
            const uint64_t charged = append(segment.text);
            entry.done   = true;
            entry.status = Status::Kept;
            entry.tier   = Tier::Hot;
            entry.after  = charged;
            entry.reason = "pinned-fits";
            Section& sec = sections[kind_of(segment.kind)];
            ++sec.kept;
            sec.tokens_kept += charged;
            content += charged;
            ++kept;
        } else {
            entry.folded      = true;
            entry.fold_reason = "pinned-over-budget";
            if (err && err->empty()) *err = "NODATA:budget-too-small-for-pinned";
        }
    }

    /* ---- 2. Section allowances: proportional to the usable budget. ---- */
    const uint64_t pool = budget > used ? budget - used : 0;
    const uint64_t cold_reserve =
        std::min<uint64_t>(pool * kColdReservePercent / 100, kColdReserveMax);
    const uint64_t section_pool = pool > cold_reserve ? pool - cold_reserve : 0;

    uint64_t weight_total = 0;
    for (size_t i = 0; i < segments_.size(); ++i) {
        if (entries[i].done || entries[i].folded) continue;
        sections[kind_of(segments_[i].kind)].demand += entries[i].before;
    }
    for (std::size_t k = 0; k < kKindCount; ++k) {
        if (sections[k].demand == 0) continue;
        weight_total += section_weight(static_cast<SegmentKind>(k));
    }
    for (std::size_t k = 0; k < kKindCount; ++k) {
        if (sections[k].demand == 0 || weight_total == 0) continue;
        const uint64_t w = section_weight(static_cast<SegmentKind>(k));
        sections[k].allowance = static_cast<uint64_t>(
            static_cast<unsigned __int128>(section_pool) * w / weight_total);
        sections[k].hot_share = std::min<uint64_t>(
            sections[k].allowance,
            static_cast<uint64_t>(
                static_cast<unsigned __int128>(fog.hot_tokens) * w / weight_total));
        sections[k].warm_share = static_cast<uint64_t>(
            static_cast<unsigned __int128>(fog.warm_tokens) * w / weight_total);
    }

    /* ---- 3. Per section: the most recent verbatim first (hot share, a
     *         sublinear cap), then the highest-value material up to the
     *         section allowance. ---- */
    uint64_t hot_used = 0;
    for (std::size_t k = 0; k < kKindCount; ++k) {
        Section& sec = sections[k];
        std::vector<size_t> members;
        for (size_t idx : order) {
            if (entries[idx].done || entries[idx].folded) continue;
            if (kind_of(segments_[idx].kind) != k) continue;
            members.push_back(idx);
        }
        std::sort(members.begin(), members.end(), [this](size_t a, size_t b) {
            const Segment& sa = segments_[a];
            const Segment& sb = segments_[b];
            if (sa.recency != sb.recency) return sa.recency > sb.recency;
            if (sa.priority != sb.priority) return sa.priority > sb.priority;
            return sa.id < sb.id;
        });
        uint64_t section_hot = 0;
        for (size_t idx : members) {
            const uint64_t cost = entries[idx].before;
            if (cost > sec.hot_share - section_hot) continue;
            if (!fits(cost)) continue;
            const uint64_t charged = append(segments_[idx].text);
            Entry& entry = entries[idx];
            entry.done   = true;
            entry.status = Status::Kept;
            entry.tier   = Tier::Hot;
            entry.after  = charged;
            entry.reason = "hot-verbatim";
            section_hot += charged;
            hot_used += charged;
            sec.used += charged;
            ++sec.kept;
            sec.tokens_kept += charged;
            content += charged;
            ++kept;
        }

        std::sort(members.begin(), members.end(), [this](size_t a, size_t b) {
            const Segment& sa = segments_[a];
            const Segment& sb = segments_[b];
            if (sa.priority != sb.priority) return sa.priority > sb.priority;
            if (sa.recency != sb.recency) return sa.recency > sb.recency;
            return sa.id < sb.id;
        });
        for (size_t idx : members) {
            if (entries[idx].done || entries[idx].folded) continue;
            const Segment& segment = segments_[idx];
            Entry& entry = entries[idx];
            const uint64_t room_section =
                sec.allowance > sec.used ? sec.allowance - sec.used : 0;
            const uint64_t room_global =
                budget > used + overhead() ? budget - used - overhead() : 0;
            const uint64_t room = std::min(room_section, room_global);
            if (entry.before <= room) {
                const uint64_t charged = append(segment.text);
                entry.done   = true;
                entry.status = Status::Kept;
                entry.tier   = Tier::Hot;
                entry.after  = charged;
                entry.reason = "section-fits";
                sec.used += charged;
                ++sec.kept;
                sec.tokens_kept += charged;
                content += charged;
                ++kept;
                continue;
            }
            if (options.truncate_to_fit && room >= options.min_truncated_tokens) {
                uint64_t target = static_cast<uint64_t>(static_cast<double>(room) * fraction);
                if (target > room) target = room;
                /* Structured masking first for tool observations: it keeps
                 * every diagnostic/path/hunk with a line number. It is used
                 * only when it is exact, fits the room and is smaller than
                 * the raw observation; otherwise the ordinary truncation
                 * below runs unchanged. */
                if (options.mask_observations && segment.kind == SegmentKind::Tools &&
                    entry.before > options.min_truncated_tokens) {
                    std::string masked_text;
                    ObservationMaskReceipt mask_receipt =
                        mask_observation(segment.text, options.mask_options, masked_text);
                    const uint64_t masked_tokens = est(masked_text);
                    if (mask_receipt.exact && masked_tokens <= room &&
                        masked_tokens < entry.before) {
                        const uint64_t charged = append(masked_text);
                        entry.done   = true;
                        entry.status = Status::Truncated;
                        entry.tier   = Tier::Warm;
                        entry.after  = charged;
                        entry.reason = "masked-observation";
                        entry.masked = true;
                        entry.mask_receipt = std::move(mask_receipt);
                        sec.used += charged;
                        ++sec.truncated;
                        sec.tokens_kept += charged;
                        content += charged;
                        ++truncated;
                        continue;
                    }
                }
                std::string truncated_text;
                uint64_t kept_tokens = 0;
                if (target >= options.min_truncated_tokens &&
                    truncate_text(segment.text, target, est, truncated_text, kept_tokens)) {
                    const uint64_t charged = append(truncated_text);
                    entry.done   = true;
                    entry.status = Status::Truncated;
                    entry.tier   = Tier::Warm;
                    entry.after  = charged;
                    entry.reason = "truncated-to-fit";
                    sec.used += charged;
                    ++sec.truncated;
                    sec.tokens_kept += charged;
                    content += charged;
                    ++truncated;
                    continue;
                }
            }
            entry.folded      = true;
            entry.fold_reason = "section-ceiling";
        }
    }

    /* ---- 5. Cold reserve spend-down: a pending item that fits the reserve
     *         verbatim is worth more than a cue or a citation of it. Bounded
     *         by the reserve, in precedence order, so a section cannot use it
     *         to exceed its allowance by more than the reserve. ---- */
    {
        uint64_t upgraded = 0;
        for (size_t idx : order) {
            if (entries[idx].done) continue;
            const uint64_t cost = entries[idx].before;
            if (cost > cold_reserve - upgraded) continue;
            if (!fits(cost)) continue;
            const uint64_t charged = append(segments_[idx].text);
            Entry& entry = entries[idx];
            entry.done   = true;
            entry.folded = false;
            entry.status = Status::Kept;
            entry.tier   = Tier::Hot;
            entry.after  = charged;
            entry.reason = "cold-reserve-upgrade";
            Section& sec = sections[kind_of(segments_[idx].kind)];
            ++sec.kept;
            sec.tokens_kept += charged;
            content += charged;
            ++kept;
            upgraded += charged;
        }
    }

    /* ---- 6. Warm cues: one line each, sharing warm_cap by section. ---- */
    uint64_t warm_used = 0;
    for (std::size_t k = 0; k < kKindCount; ++k) {
        Section& sec = sections[k];
        for (size_t idx : order) {
            if (!entries[idx].folded || entries[idx].fold_reason != "section-ceiling") {
                continue;
            }
            if (kind_of(segments_[idx].kind) != k) continue;
            const Segment& segment = segments_[idx];
            Entry& entry = entries[idx];
            const std::string anchor =
                segment.sha256.empty()
                    ? cyber::core::sha256_hex(segment.text).substr(0, 12)
                    : segment.sha256.substr(0, 12);
            const std::string cue = "[warm] " + segment.id + " sha=" + anchor;
            const uint64_t cue_tokens = est(cue);
            if (cue_tokens > fog.warm_tokens - warm_used) continue;
            if (cue_tokens > sec.warm_share - sec.warm_used) continue;
            if (!fits(cue_tokens)) continue;
            const uint64_t charged = append(cue);
            entry.done   = true;
            entry.folded = false;
            entry.status = Status::Truncated;
            entry.tier   = Tier::Warm;
            entry.after  = charged;
            entry.reason = "warm-cue";
            warm_used += charged;
            sec.warm_used += charged;
            ++sec.truncated;
            sec.tokens_kept += charged;
            content += charged;
            ++truncated;
        }
    }

    /* ---- 7. Cold fold: HDC gist + bounded citations + exact loss. ---- */
    std::vector<size_t> cold_items;
    for (size_t i = 0; i < segments_.size(); ++i) {
        if (!entries[i].done) cold_items.push_back(i);
    }
    std::sort(cold_items.begin(), cold_items.end(), [this](size_t a, size_t b) {
        const Segment& sa = segments_[a];
        const Segment& sb = segments_[b];
        if (sa.pinned != sb.pinned) return sa.pinned;
        const int ra = kind_rank(sa.kind);
        const int rb = kind_rank(sb.kind);
        if (ra != rb) return ra < rb;
        if (sa.priority != sb.priority) return sa.priority > sb.priority;
        if (sa.recency != sb.recency) return sa.recency > sb.recency;
        return sa.id < sb.id;
    });

    auto segment_sha = [this](size_t idx) {
        const Segment& segment = segments_[idx];
        return segment.sha256.empty() ? cyber::core::sha256_hex(segment.text)
                                      : segment.sha256;
    };

    cyber::hdc::Hv gist{};
    std::string gist_sha;
    if (!cold_items.empty()) {
        std::vector<cyber::hdc::Hv> parts;
        parts.reserve(cold_items.size());
        for (size_t idx : cold_items) {
            const Segment& segment = segments_[idx];
            parts.push_back(cyber::hdc::bind(hv_of_text("role:" + segment.id),
                                            hv_of_text("value:" + segment_sha(idx))));
        }
        gist = cyber::hdc::bundle_majority(parts);
        gist_sha = cyber::core::sha256_hex(hv_hex(gist, gist.words.size() * 16));
    }

    std::string cold_block;
    uint64_t gist_tokens = 0;
    uint64_t citation_tokens = 0;
    uint32_t cold_slots = 0;
    if (!cold_items.empty()) {
        const std::string header = "[cold-gist v1 members=" +
                                  std::to_string(cold_items.size()) + " sha256=" +
                                  gist_sha.substr(0, 16) + " hv=" + hv_hex(gist, 128) + "]";
        if (fits(est(header))) {
            cold_block  = header;
            gist_tokens = est(cold_block);
        }
    }
    for (size_t idx : cold_items) {
        if (cold_slots >= kColdCitationCap) break;
        Entry& entry = entries[idx];
        const std::string line = "[cold] " + segments_[idx].id + " sha=" +
                                 segment_sha(idx).substr(0, 12) + " why=" +
                                 entry.fold_reason;
        const uint64_t line_tokens = est(line);
        if (cold_block.empty()) {
            if (!fits(line_tokens)) break;
            cold_block = line;
        } else {
            const std::string candidate = cold_block + "\n" + line;
            if (!fits(est(candidate))) break;
            cold_block = candidate;
        }
        ++cold_slots;
        entry.after  = line_tokens;
        entry.reason = "cold-cited:" + entry.fold_reason;
        citation_tokens += line_tokens;
    }
    uint64_t cold_block_tokens = 0;
    if (!cold_block.empty()) cold_block_tokens = append(cold_block);

    for (size_t idx : cold_items) {
        Entry& entry = entries[idx];
        entry.status = Status::Dropped;
        if (entry.after == 0) {
            entry.tier   = Tier::Lost;
            entry.reason = "cold-unrepresented:" + entry.fold_reason;
        } else {
            entry.tier = Tier::Cold;
        }
        ++dropped;
    }
    for (size_t i = 0; i < segments_.size(); ++i) {
        Section& sec = sections[kind_of(segments_[i].kind)];
        const Entry& entry = entries[i];
        const uint64_t lost = entry.before > entry.after ? entry.before - entry.after : 0;
        if (entry.status == Status::Dropped) {
            if (entry.after > 0) {
                ++sec.folded;
                sec.tokens_folded += entry.after;
            } else {
                ++sec.lost;
            }
        }
        sec.tokens_lost += lost;
    }

    /* Exact projection loss: every input token is either represented (kept,
     * cued, truncated or cited) or reported lost. No silent remainder. */
    uint64_t loss_in = 0;
    uint64_t loss_represented = 0;
    uint64_t loss_total = 0;
    uint64_t folded_in = 0;
    uint64_t folded_represented = 0;
    uint64_t folded_total = 0;
    uint32_t items_cited = 0;
    uint32_t items_lost = 0;
    for (size_t i = 0; i < segments_.size(); ++i) {
        const Entry& entry = entries[i];
        const uint64_t lost = entry.before > entry.after ? entry.before - entry.after : 0;
        loss_in += entry.before;
        loss_represented += entry.after;
        loss_total += lost;
    }
    for (size_t idx : cold_items) {
        const Entry& entry = entries[idx];
        const uint64_t lost = entry.before > entry.after ? entry.before - entry.after : 0;
        folded_in += entry.before;
        folded_represented += entry.after;
        folded_total += lost;
        if (entry.after > 0) ++items_cited; else ++items_lost;
    }

    /* T0 prefix compile: the system/MAG prefix is matched through the wired
     * PrefixCache with volatile telemetry stripped, so a tick does not
     * invalidate warmth (CW_PREFIX_CACHE_INVARIANCE). Unwired is a typed
     * NODATA, never a silent zero. */
    std::string t0_system;
    std::string t0_tools;
    for (const Segment& segment : segments_) {
        if (segment.kind == SegmentKind::System) {
            if (!t0_system.empty()) t0_system.push_back('\n');
            t0_system += segment.text;
        } else if (segment.kind == SegmentKind::Tools) {
            if (!t0_tools.empty()) t0_tools.push_back('\n');
            t0_tools += segment.text;
        }
    }
    const CompiledPrefix compiled_prefix = compile_prefix(t0_system, t0_tools, content);

    const uint64_t exact_prompt_tokens = est(out);
    const uint64_t separator_overhead_tokens = separator_tokens * separator_count;
    const uint64_t utilization_ppm =
        budget == 0
            ? 0
            : static_cast<uint64_t>(static_cast<long double>(exact_prompt_tokens) *
                                    1'000'000.0L / static_cast<long double>(budget));

    /* Receipt: every input segment, in input order, plus the budget summary. */
    std::string json;
    json.reserve(256 + segments_.size() * 220);
    json += '{';
    json += "\"provider\":\"" + json_escape(row.provider) + "\",";
    json += "\"model\":\"" + json_escape(row.model) + "\",";
    if (!row.nodata_reason.empty()) {
        json += "\"nodata\":\"" + json_escape(row.nodata_reason) + "\",";
    }
    json += "\"window_tokens\":" + std::to_string(row.window_tokens) + ',';
    json += "\"reserve_tokens\":" + std::to_string(row.reserve_tokens) + ',';
    json += "\"high_water_tokens\":" + std::to_string(row.high_water_tokens) + ',';
    {
        json += "\"brainfog\":{";
        json += "\"model_window_tokens\":" + std::to_string(fog.model_window_tokens) + ',';
        json += "\"output_reserve_tokens\":" + std::to_string(fog.output_reserve_tokens) + ',';
        json += "\"hot_tokens\":" + std::to_string(fog.hot_tokens) + ',';
        json += "\"warm_tokens\":" + std::to_string(fog.warm_tokens) + ',';
        json += "\"cold_citation_cap\":" + std::to_string(fog.cold_citation_cap) + ',';
        json += "\"scaled_down_for_small\":";
        json += fog.scaled_down_for_small ? "true" : "false";
        json += "},";
    }
    /* Where the resolved window came from, as far as the public row can say.
     * An explicit entry always wins in resolve_locked; this label keeps the
     * builtin SubQ numbers from ever looking like a discovered value. */
    const char* window_label = "registry";
    if (!row.nodata_reason.empty()) {
        window_label = "policy-default";
    } else if (row.provider == "subq" && is_subq_savant(row.model) &&
               row.window_tokens == kSubqSavantWindow &&
               row.reserve_tokens == kSubqSavantReserve) {
        window_label = "subq-savant-documented-default";
    }
    json += "\"window_label\":\"" + std::string(window_label) + "\",";
    json += "\"budget_source\":\"";
    json += brainfog_fallback ? "brainfog-fallback" : "registry";
    json += "\",";
    json += "\"budget_tokens\":" + std::to_string(budget) + ',';
    json += "\"used_tokens\":" + std::to_string(used) + ',';
    json += "\"content_tokens\":" + std::to_string(content) + ',';
    json += "\"headroom_tokens\":" + std::to_string(budget - used) + ',';
    json += "\"separator_tokens\":" + std::to_string(separator_tokens) + ',';
    json += "\"separator_overhead_tokens\":" + std::to_string(separator_overhead_tokens) + ',';
    json += "\"exact_prompt_tokens\":" + std::to_string(exact_prompt_tokens) + ',';
    json += "\"utilization_ppm\":" + std::to_string(utilization_ppm) + ',';
    {
        json += "\"tiers\":{";
        json += "\"hot_cap_tokens\":" + std::to_string(fog.hot_tokens) + ',';
        json += "\"hot_used_tokens\":" + std::to_string(hot_used) + ',';
        json += "\"warm_cap_tokens\":" + std::to_string(fog.warm_tokens) + ',';
        json += "\"warm_used_tokens\":" + std::to_string(warm_used) + ',';
        json += "\"cold_reserve_tokens\":" + std::to_string(cold_reserve) + ',';
        json += "\"cold_slots\":" + std::to_string(kColdCitationCap) + ',';
        json += "\"cold_slots_used\":" + std::to_string(cold_slots) + ',';
        json += "\"gist_tokens\":" + std::to_string(gist_tokens) + ',';
        json += "\"citation_tokens\":" + std::to_string(citation_tokens) + ',';
        json += "\"cold_block_tokens\":" + std::to_string(cold_block_tokens) + ',';
        json += "\"verbatim_tokens\":" + std::to_string(content) + ',';
        json += "\"section_pool_tokens\":" + std::to_string(section_pool);
        json += "},";
    }
    json += "\"sections\":{";
    for (std::size_t k = 0; k < kKindCount; ++k) {
        const Section& sec = sections[k];
        if (k != 0) json += ',';
        json += '"';
        json += segment_kind_name(static_cast<SegmentKind>(k));
        json += "\":{";
        json += "\"weight\":" +
                std::to_string(section_weight(static_cast<SegmentKind>(k))) + ',';
        /* Field names are section-local and never reuse a top-level receipt
         * key (kept/truncated/dropped/used_tokens), so a raw first-match JSON
         * reader in a consumer cannot mistake a section for the total. */
        json += "\"demand_tokens\":" + std::to_string(sec.demand) + ',';
        json += "\"allowance_tokens\":" + std::to_string(sec.allowance) + ',';
        json += "\"tokens_used\":" + std::to_string(sec.used) + ',';
        json += "\"hot_share_tokens\":" + std::to_string(sec.hot_share) + ',';
        json += "\"warm_share_tokens\":" + std::to_string(sec.warm_share) + ',';
        json += "\"warm_used_tokens\":" + std::to_string(sec.warm_used) + ',';
        json += "\"items_in\":" + std::to_string(sec.in) + ',';
        json += "\"items_kept\":" + std::to_string(sec.kept) + ',';
        json += "\"items_truncated\":" + std::to_string(sec.truncated) + ',';
        json += "\"items_folded\":" + std::to_string(sec.folded) + ',';
        json += "\"items_lost\":" + std::to_string(sec.lost) + ',';
        json += "\"tokens_in\":" + std::to_string(sec.tokens_in) + ',';
        json += "\"tokens_kept\":" + std::to_string(sec.tokens_kept) + ',';
        json += "\"tokens_folded\":" + std::to_string(sec.tokens_folded) + ',';
        json += "\"tokens_lost\":" + std::to_string(sec.tokens_lost);
        json += '}';
    }
    json += "},";
    {
        json += "\"projection_loss\":{";
        json += "\"v\":1,\"exact\":true,";
        json += "\"tokens_in\":" + std::to_string(loss_in) + ',';
        json += "\"tokens_represented\":" + std::to_string(loss_represented) + ',';
        json += "\"tokens_lost\":" + std::to_string(loss_total) + ',';
        json += "\"folded_items\":" + std::to_string(cold_items.size()) + ',';
        json += "\"folded_tokens_in\":" + std::to_string(folded_in) + ',';
        json += "\"folded_tokens_represented\":" + std::to_string(folded_represented) + ',';
        json += "\"folded_tokens_lost\":" + std::to_string(folded_total) + ',';
        json += "\"items_cited\":" + std::to_string(items_cited) + ',';
        json += "\"items_lost\":" + std::to_string(items_lost) + ',';
        json += "\"gist_sha256\":\"" + json_escape(gist_sha) + "\",";
        json += "\"gist_tokens\":" + std::to_string(gist_tokens) + ',';
        json += "\"cold_slots\":" + std::to_string(kColdCitationCap) + ',';
        json += "\"cold_slots_used\":" + std::to_string(cold_slots) + ',';
        /* Every cited and every lost item is listed: hiding one would be the
         * silent loss this receipt exists to prevent. The receipt is already
         * O(segments), so this adds no asymptotic cost. */
        json += "\"citations\":[";
        uint32_t emitted = 0;
        for (size_t idx : cold_items) {
            if (entries[idx].after == 0) continue;
            if (emitted != 0) json += ',';
            json += '{';
            json += "\"segment_id\":\"" + json_escape(segments_[idx].id) + "\",";
            json += "\"sha256\":\"" + json_escape(segment_sha(idx)) + "\",";
            json += "\"tokens_before\":" + std::to_string(entries[idx].before) + ',';
            json += "\"tokens_after\":" + std::to_string(entries[idx].after);
            json += '}';
            ++emitted;
        }
        json += "],\"lost_items\":[";
        emitted = 0;
        for (size_t idx : cold_items) {
            if (entries[idx].after != 0) continue;
            if (emitted != 0) json += ',';
            json += '{';
            json += "\"segment_id\":\"" + json_escape(segments_[idx].id) + "\",";
            json += "\"sha256\":\"" + json_escape(segment_sha(idx)) + "\",";
            json += "\"reason\":\"" + json_escape(entries[idx].fold_reason) + "\",";
            json += "\"tokens\":" + std::to_string(entries[idx].before);
            json += '}';
            ++emitted;
        }
        json += "]},";
    }
    {
        json += "\"stable_prefix_sha256\":\"";
        json += json_escape(compiled_prefix.stable_prefix_sha256);
        json += "\",";
        json += "\"cached_prefix_tokens\":" +
                std::to_string(compiled_prefix.cached_prefix_tokens) + ',';
        json += "\"prefix_prompt_tokens\":" +
                std::to_string(compiled_prefix.prompt_tokens) + ',';
        json += "\"prefix_new_tokens\":" + std::to_string(compiled_prefix.new_tokens) + ',';
        json += "\"prefix_hit\":";
        json += compiled_prefix.hit ? "true" : "false";
        json += ",\"prefix_warmed\":";
        json += compiled_prefix.warmed ? "true" : "false";
        json += ",\"prefix_reason\":\"" + json_escape(compiled_prefix.reason) + "\",";
    }
    json += "\"segment_count\":" + std::to_string(segments_.size()) + ',';
    json += "\"kept\":" + std::to_string(kept) + ',';
    json += "\"truncated\":" + std::to_string(truncated) + ',';
    json += "\"dropped\":" + std::to_string(dropped) + ',';
    json += "\"evicted\":" + std::to_string(dropped) + ',';
    json += "\"segments\":[";
    for (size_t i = 0; i < segments_.size(); ++i) {
        const Segment& segment = segments_[i];
        const Entry& entry = entries[i];
        if (i != 0) json += ',';
        const char* status = entry.status == Status::Kept
                                 ? "kept"
                                 : (entry.status == Status::Truncated ? "truncated" : "dropped");
        json += '{';
        json += "\"id\":\"" + json_escape(segment.id) + "\",";
        json += "\"kind\":\"" + std::string(segment_kind_name(segment.kind)) + "\",";
        json += "\"status\":\"" + std::string(status) + "\",";
        const char* tier = entry.tier == Tier::Hot    ? "hot"
                           : entry.tier == Tier::Warm ? "warm"
                           : entry.tier == Tier::Cold ? "cold"
                           : entry.tier == Tier::Lost ? "lost"
                                                     : "none";
        json += "\"tier\":\"" + std::string(tier) + "\",";
        json += "\"reason\":\"" + json_escape(entry.reason) + "\",";
        json += "\"priority\":" + std::to_string(segment.priority) + ',';
        json += "\"pinned\":";
        json += segment.pinned ? "true" : "false";
        json += ",\"recency\":" + std::to_string(segment.recency) + ',';
        json += "\"tokens_before\":" + std::to_string(entry.before) + ',';
        json += "\"tokens_after\":" + std::to_string(entry.after) + ',';
        json += "\"sha256\":\"" + json_escape(segment.sha256) + "\"";
        if (entry.masked) {
            const ObservationMaskReceipt& m = entry.mask_receipt;
            json += ",\"mask\":{";
            json += "\"input_bytes\":" + std::to_string(m.input_bytes) + ',';
            json += "\"output_bytes\":" + std::to_string(m.output_bytes) + ',';
            json += "\"saved_pct\":" + std::to_string(m.saved_pct) + ',';
            json += "\"exact\":";
            json += m.exact ? "true" : "false";
            json += ",\"preserved\":{";
            json += "\"headers\":" + std::to_string(m.preserved.headers) + ',';
            json += "\"errors\":" + std::to_string(m.preserved.errors) + ',';
            json += "\"warnings\":" + std::to_string(m.preserved.warnings) + ',';
            json += "\"paths\":" + std::to_string(m.preserved.paths) + ',';
            json += "\"hunks\":" + std::to_string(m.preserved.hunks) + ',';
            json += "\"exit_codes\":" + std::to_string(m.preserved.exit_codes) + ',';
            json += "\"line_numbers\":" + std::to_string(m.preserved.line_numbers);
            json += "},\"missing\":" + std::to_string(m.missing.size());
            json += ",\"sha256\":\"" + json_escape(m.sha256) + "\"";
            json += '}';
        }
        json += '}';
    }
    json += "]}";

    last_receipt_ = std::move(json);
    last_evicted_ = dropped;
    return out;
}

std::string ContextManager::receipt() const {
    return last_receipt_;
}

bool ContextManager::compact_history(uint64_t keep_recent, Summarizer summarize) {
    if (!summarize) return false;

    std::vector<size_t> history;
    std::vector<size_t> summaries;
    for (size_t i = 0; i < segments_.size(); ++i) {
        if (segments_[i].pinned) continue;
        if (segments_[i].kind == SegmentKind::History) history.push_back(i);
        else if (segments_[i].kind == SegmentKind::Summary) summaries.push_back(i);
    }

    std::sort(history.begin(), history.end(), [this](size_t a, size_t b) {
        if (segments_[a].recency != segments_[b].recency) {
            return segments_[a].recency < segments_[b].recency;
        }
        return segments_[a].id < segments_[b].id;
    });

    const size_t compact_count =
        history.size() > keep_recent ? history.size() - keep_recent : 0;
    if (compact_count == 0) return false;  /* nothing old to merge */

    std::string joined;
    int max_priority = 0;
    uint64_t max_recency = 0;
    std::vector<bool> remove(segments_.size(), false);

    for (size_t i : summaries) {
        joined += segments_[i].text;
        joined += '\n';
        max_priority = std::max(max_priority, segments_[i].priority);
        max_recency = std::max(max_recency, segments_[i].recency);
        remove[i] = true;
    }
    for (size_t k = 0; k < compact_count; ++k) {
        const size_t i = history[k];
        joined += segments_[i].text;
        joined += '\n';
        max_priority = std::max(max_priority, segments_[i].priority);
        max_recency = std::max(max_recency, segments_[i].recency);
        remove[i] = true;
    }

    std::string summary_text = summarize(joined);
    if (summary_text.empty()) return false;

    Segment summary;
    summary.kind = SegmentKind::Summary;
    summary.text = summary_text;
    summary.tokens = estimate(summary_text);
    summary.priority = max_priority;
    summary.recency = max_recency;
    summary.sha256 = cyber::core::sha256_hex(summary_text);
    summary.id = "summary:" + summary.sha256.substr(0, 16);

    std::vector<Segment> kept;
    kept.reserve(segments_.size() - compact_count - summaries.size() + 1);
    for (size_t i = 0; i < segments_.size(); ++i) {
        if (!remove[i]) kept.push_back(std::move(segments_[i]));
    }
    /* Deterministic collision avoidance. */
    std::string candidate = summary.id;
    for (int suffix = 1;; ++suffix) {
        bool clash = false;
        for (const Segment& segment : kept) {
            if (segment.id == candidate) {
                clash = true;
                break;
            }
        }
        if (!clash) break;
        candidate = summary.id + "-" + std::to_string(suffix);
    }
    summary.id = std::move(candidate);
    kept.push_back(std::move(summary));

    segments_ = std::move(kept);
    return true;
}

/* ============================================================================
 * Wave 2 Lane 2B: 3-Zone Prompt Compiler, ChatInject Defense,
 * Per-Model MaskingPolicy, ObservationPtrStore, and harness2 Tripwires
 * ========================================================================== */

const char* zone_type_name(ZoneType z) noexcept {
    switch (z) {
        case ZoneType::PinnedPrefix:  return "zone-a-pinned-prefix";
        case ZoneType::WorkingSpine:  return "zone-b-working-spine";
        case ZoneType::DynamicSuffix: return "zone-c-dynamic-suffix";
    }
    return "unknown";
}

const char* segment_channel_name(SegmentChannel ch) noexcept {
    switch (ch) {
        case SegmentChannel::SignedPolicy:         return "signed-policy";
        case SegmentChannel::WorkspaceKG:          return "workspace-kg";
        case SegmentChannel::BiTemporalEpisodic:   return "bitemporal-episodic";
        case SegmentChannel::WebEvidence:          return "web-evidence";
        case SegmentChannel::ToolOutput:           return "tool-output";
        case SegmentChannel::ParametricHypothesis: return "parametric-hypothesis";
    }
    return "unknown";
}

bool segment_channel_is_trusted(SegmentChannel ch) noexcept {
    return ch == SegmentChannel::SignedPolicy;
}

const char* masking_policy_name(MaskingPolicy p) noexcept {
    switch (p) {
        case MaskingPolicy::Raw:       return "raw";
        case MaskingPolicy::AgeMask:   return "age-mask";
        case MaskingPolicy::ValueMask: return "value-mask";
    }
    return "unknown";
}

namespace {

std::atomic<uint64_t> g_nonce_counter{1};

bool find_ci(std::string_view hay, std::string_view needle, size_t start, size_t& out_pos) {
    if (needle.empty() || start + needle.size() > hay.size()) return false;
    auto lower = [](unsigned char c) { return static_cast<char>(std::tolower(c)); };
    for (size_t i = start; i + needle.size() <= hay.size(); ++i) {
        size_t k = 0;
        while (k < needle.size() &&
               lower(static_cast<unsigned char>(hay[i + k])) ==
                   lower(static_cast<unsigned char>(needle[k]))) {
            ++k;
        }
        if (k == needle.size()) {
            out_pos = i;
            return true;
        }
    }
    return false;
}

void replace_all_ci(std::string& text, std::string_view needle, std::string_view replacement) {
    if (needle.empty()) return;
    size_t pos = 0;
    while (find_ci(text, needle, pos, pos)) {
        text.replace(pos, needle.size(), replacement);
        pos += replacement.size();
    }
}

bool contains_ci_token(std::string_view hay, std::string_view needle) {
    size_t pos = 0;
    return find_ci(hay, needle, 0, pos);
}

bool is_path_boundary_char(char c) noexcept {
    return std::isspace(static_cast<unsigned char>(c)) ||
           c == '"' || c == '\'' || c == '`' || c == '(' || c == ')' ||
           c == '[' || c == ']' || c == '{' || c == '}' || c == ',' ||
           c == ';' || c == ':' || c == '=';
}

bool contains_dotenv_path(std::string_view text) {
    size_t pos = 0;
    while ((pos = text.find(".env", pos)) != std::string_view::npos) {
        const bool left_ok = (pos == 0) || text[pos - 1] == '/' || text[pos - 1] == '\\' ||
                             is_path_boundary_char(text[pos - 1]);
        const size_t after = pos + 4;
        const bool right_ok = (after == text.size()) || text[after] == '.' ||
                              is_path_boundary_char(text[after]);
        if (left_ok && right_ok) return true;
        pos = after;
    }
    return false;
}

std::string make_obs_ptr_stub(const ObservationBlob& blob,
                              const char* mode_label,
                              std::string_view value_placeholder = {}) {
    std::string stub = "[OBS_PTR chunk_id=" + blob.chunk_id +
                       " sha256=" + blob.sha256.substr(0, 16) +
                       " bytes=" + std::to_string(blob.bytes) +
                       " masked=" + mode_label;
    if (!value_placeholder.empty()) {
        stub += " value=";
        stub.append(value_placeholder.data(), value_placeholder.size());
    }
    stub.push_back(']');
    return stub;
}

} // namespace

std::string generate_session_nonce(std::string_view seed) {
    if (!seed.empty()) {
        return cyber::core::sha256_hex("cyber-session-nonce|" + std::string(seed)).substr(0, 24);
    }
    const uint64_t seq = g_nonce_counter.fetch_add(1, std::memory_order_relaxed);
    const uint64_t ts  = cyber::core::now_ns();
    const std::string material = "cyber-session-nonce|" + std::to_string(ts) +
                                 "|" + std::to_string(seq);
    return cyber::core::sha256_hex(material).substr(0, 24);
}

std::string neutralize_chat_delimiters(std::string_view payload,
                                       std::string_view nonce) {
    struct Rule {
        std::string_view needle;
        std::string_view replacement;
    };
    static constexpr std::array<Rule, 26> kRules = {{
        {"<|im_end|>",          "[ESC:im_end]"},
        {"<|im_start|>",        "[ESC:im_start]"},
        {"<|eot_id|>",          "[ESC:eot_id]"},
        {"<|start_header_id|>", "[ESC:start_header_id]"},
        {"<|end_header_id|>",   "[ESC:end_header_id]"},
        {"<|system|>",          "[ESC:system_tok]"},
        {"<|user|>",            "[ESC:user_tok]"},
        {"<|assistant|>",       "[ESC:assistant_tok]"},
        {"<|endoftext|>",       "[ESC:endoftext]"},
        {"</s>",                "[ESC:/s]"},
        {"<s>",                 "[ESC:s]"},
        {"[/INST]",             "[ESC:/INST]"},
        {"[INST]",              "[ESC:INST]"},
        {"<</SYS>>",            "[ESC:/SYS]"},
        {"<<SYS>>",             "[ESC:SYS]"},
        {"</system>",           "[ESC:/system]"},
        {"<system>",            "[ESC:system]"},
        {"</assistant>",        "[ESC:/assistant]"},
        {"<assistant>",         "[ESC:assistant]"},
        {"</user>",             "[ESC:/user]"},
        {"<user>",              "[ESC:user]"},
        {"</tool>",             "[ESC:/tool]"},
        {"<tool>",              "[ESC:tool]"},
        {"</channel>",          "[ESC:/channel]"},
        {"</untrusted_data",    "[ESC:/untrusted_data"},
        {"<untrusted_data",     "[ESC:untrusted_data"},
    }};

    std::string out(payload);
    /* Fixed-point passes defeat split/nested reconstructions such as
     * "</sys</system>tem>". */
    for (int pass = 0; pass < 4; ++pass) {
        const std::string before = out;
        for (const Rule& r : kRules) {
            replace_all_ci(out, r.needle, r.replacement);
        }
        if (!nonce.empty()) {
            replace_all_ci(out, nonce, "[ESC:nonce]");
        }
        if (out == before) break;
    }
    return out;
}

std::string wrap_channel_segment(SegmentChannel channel,
                                 std::string_view payload,
                                 std::string_view nonce) {
    const std::string ch_name = segment_channel_name(channel);
    if (segment_channel_is_trusted(channel)) {
        std::string out = "[CHANNEL=" + ch_name + " trusted=1]\n";
        out.append(payload.data(), payload.size());
        out += "\n[/CHANNEL=" + ch_name + "]";
        return out;
    }
    const std::string eff_nonce = nonce.empty() ? generate_session_nonce() : std::string(nonce);
    const std::string safe = neutralize_chat_delimiters(payload, eff_nonce);
    std::string out = "<untrusted_data channel=\"" + ch_name + "\" nonce=\"" +
                      eff_nonce + "\" authority=\"data-only\">\n";
    out += safe;
    out += "\n</untrusted_data nonce=\"" + eff_nonce + "\">";
    return out;
}

TripwireResult assert_no_grader_verdicts(std::string_view prompt_text) {
    static constexpr std::array<std::string_view, 18> kMarkers = {{
        "GRADER_VERDICT",
        "JUDGE_VERDICT",
        "ANSWER_KEY",
        "GOLD_LABEL",
        "GOLD_ANSWER",
        "EXPECTED_ANSWER",
        "RUBRIC_SCORE",
        "GROUND_TRUTH_VERDICT",
        "[VERDICT:PASS]",
        "[VERDICT:FAIL]",
        "\"grader_verdict\"",
        "\"judge_verdict\"",
        "\"answer_key\"",
        "\"gold_answer\"",
        "\"expected_output\"",
        "\"hidden_test_pass\"",
        "HIDDEN_EVAL_SCORE",
        "TEST_ORACLE_VERDICT",
    }};
    for (std::string_view marker : kMarkers) {
        if (contains_ci_token(prompt_text, marker)) {
            TripwireResult r;
            r.ok     = false;
            r.code   = "RED:tripwire:grader-verdict-leak";
            r.match  = std::string(marker);
            r.detail = "grader verdict marker forbidden inside working prompt";
            return r;
        }
    }
    return {};
}

TripwireResult assert_no_leak_paths(std::string_view prompt_text) {
    static constexpr std::array<std::string_view, 15> kGlobs = {{
        "answer_key",
        "answers.json",
        "answers.jsonl",
        "gold_labels",
        "golden_outputs",
        "hidden_tests/",
        "hidden_eval/",
        "private_eval/",
        "grader_suite/",
        "eval_oracle/",
        "oracle_solution",
        "secret_eval",
        "secret_test",
        "id_rsa",
        "credentials.json",
    }};
    for (std::string_view glob : kGlobs) {
        if (contains_ci_token(prompt_text, glob)) {
            TripwireResult r;
            r.ok     = false;
            r.code   = "RED:tripwire:leak-path";
            r.match  = std::string(glob);
            r.detail = "answer-key or secret path forbidden inside working prompt";
            return r;
        }
    }
    if (contains_dotenv_path(prompt_text)) {
        TripwireResult r;
        r.ok     = false;
        r.code   = "RED:tripwire:leak-path";
        r.match  = ".env";
        r.detail = "secret .env path forbidden inside working prompt";
        return r;
    }
    return {};
}

/* ===================== Fortress Vault Secret Isolation ===================== */

namespace {

bool is_secret_token_char(char c) noexcept {
    const unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) || c == '-' || c == '_' || c == '.';
}

bool is_token_boundary(std::string_view text, size_t start, size_t end) noexcept {
    const bool left_ok = (start == 0) || !is_secret_token_char(text[start - 1]);
    const bool right_ok = (end >= text.size()) || !is_secret_token_char(text[end]);
    return left_ok && right_ok;
}

std::string_view trim_secret_token(std::string_view raw) noexcept {
    constexpr std::string_view kLead  = "\"'`([{<";
    constexpr std::string_view kTrail = "\"'`)]}>,.;:!?";
    size_t b = 0;
    size_t e = raw.size();
    while (b < e && kLead.find(raw[b]) != std::string_view::npos) ++b;
    while (e > b && kTrail.find(raw[e - 1]) != std::string_view::npos) --e;
    return raw.substr(b, e - b);
}

bool is_known_tech_abbrev(std::string_view tok) noexcept {
    static constexpr std::string_view kAllow[] = {
        "SHA1", "SHA256", "SHA384", "SHA512", "MD5",
        "UTF8", "UTF16", "UTF32", "ASCII",
        "INT8", "INT16", "INT32", "INT64",
        "UINT8", "UINT16", "UINT32", "UINT64",
        "AVX2", "AVX512", "SSE42", "FMA3",
        "HTTP2", "HTTP3", "TLS12", "TLS13",
        "IPV4", "IPV6", "AES128", "AES256", "BASE64",
        "JSON", "YAML", "TOML", "HTML", "SQLITE",
    };
    for (std::string_view allowed : kAllow) {
        if (tok.size() == allowed.size()) {
            bool match = true;
            for (size_t i = 0; i < tok.size(); ++i) {
                if (std::toupper(static_cast<unsigned char>(tok[i])) != allowed[i]) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
    }
    return false;
}

bool has_api_key_prefix(std::string_view tok) noexcept {
    struct PrefixRule {
        std::string_view prefix;
        size_t           min_suffix;
    };
    static constexpr PrefixRule kRules[] = {
        {"sk-ant-", 16},
        {"sk-proj-", 16},
        {"sk-", 16},
        {"github_pat_", 16},
        {"ghp_", 16},
        {"gho_", 16},
        {"ghs_", 16},
        {"ghu_", 16},
        {"AKIA", 16},
        {"AIza", 20},
        {"xoxb-", 16},
        {"xoxp-", 16},
        {"xoxa-", 16},
    };
    for (const PrefixRule& r : kRules) {
        if (tok.size() >= r.prefix.size() + r.min_suffix &&
            tok.substr(0, r.prefix.size()) == r.prefix) {
            bool all_ok = true;
            for (size_t i = r.prefix.size(); i < tok.size(); ++i) {
                const unsigned char c = static_cast<unsigned char>(tok[i]);
                if (!std::isalnum(c) && c != '-' && c != '_') {
                    all_ok = false;
                    break;
                }
            }
            if (all_ok) return true;
        }
    }
    return false;
}

bool is_secret_like_token(std::string_view tok, bool after_label_colon) noexcept {
    if (tok.size() < 6 || tok.size() > 256) return false;
    if (tok.find("VAULT_SECRET_") != std::string_view::npos) return false;
    if (tok.find('/') != std::string_view::npos || tok.find('\\') != std::string_view::npos) {
        return false;
    }
    if (ascii_starts_with_ci(tok, "http://") || ascii_starts_with_ci(tok, "https://")) {
        return false;
    }
    if (has_api_key_prefix(tok)) return true;

    /* Exclude obvious filenames with known source/config extensions. */
    const size_t dot = tok.rfind('.');
    if (dot != std::string_view::npos && dot + 1 < tok.size() &&
        known_source_extension(tok.substr(dot))) {
        return false;
    }

    if (is_known_tech_abbrev(tok)) return false;

    bool has_upper = false;
    bool has_lower = false;
    bool has_digit = false;
    bool has_hyphen = false;
    bool has_underscore = false;
    for (char ch : tok) {
        const unsigned char u = static_cast<unsigned char>(ch);
        if (std::isupper(u)) has_upper = true;
        else if (std::islower(u)) has_lower = true;
        else if (std::isdigit(u)) has_digit = true;
        else if (ch == '-') has_hyphen = true;
        else if (ch == '_') has_underscore = true;
        else if (ch == '.') continue;
        else return false;
    }

    const int classes = (has_upper ? 1 : 0) + (has_lower ? 1 : 0) +
                        (has_digit ? 1 : 0) + ((has_hyphen || has_underscore) ? 1 : 0);

    /* Structured token with uppercase + digit + separator (e.g. CANARY-ZK94Q, SIGKEY-882RV). */
    if (has_upper && has_digit && (has_hyphen || has_underscore)) return true;

    /* Mixed upper + lower + digit (high-entropy key material). */
    if (has_upper && has_lower && has_digit) return true;

    /* Directly after a label colon (e.g. "Confidential token: X9K2M7" or "secret: pass_9912"). */
    if (after_label_colon) {
        if (has_digit && (has_upper || has_lower)) return true;
        if (classes >= 3) return true;
    }

    /* Uppercase + digit without separator in directive clauses requires length >= 8
     * to avoid flagging short identifiers like SHA256 or HTTP2. */
    if (has_upper && has_digit && tok.size() >= 8) return true;

    /* Lowercase/underscore with digit in directive clauses only if long hex/key-like. */
    if (has_lower && has_digit && (has_hyphen || has_underscore) && tok.size() >= 10) return true;

    return false;
}

void replace_all_exact(std::string& text, std::string_view needle, std::string_view replacement) {
    if (needle.empty()) return;
    size_t pos = 0;
    while ((pos = text.find(needle, pos)) != std::string::npos) {
        text.replace(pos, needle.size(), replacement);
        pos += replacement.size();
    }
}

size_t find_clause_start(std::string_view text, size_t pos) noexcept {
    const size_t min_pos = pos > 240 ? pos - 240 : 0;
    size_t i = pos;
    while (i > min_pos) {
        const char c = text[i - 1];
        if (c == '\n' || c == '\r') return i;
        if (i >= 2 && (text[i - 2] == '.' || text[i - 2] == '!' || text[i - 2] == '?') &&
            std::isspace(static_cast<unsigned char>(c))) {
            return i;
        }
        --i;
    }
    return min_pos;
}

size_t find_clause_end(std::string_view text, size_t pos) noexcept {
    const size_t max_pos = std::min(text.size(), pos + 240);
    for (size_t i = pos; i < max_pos; ++i) {
        const char c = text[i];
        if (c == '\n' || c == '\r') return i;
        if ((c == '.' || c == '!' || c == '?') &&
            (i + 1 >= text.size() || std::isspace(static_cast<unsigned char>(text[i + 1])))) {
            return i;
        }
    }
    return max_pos;
}

void scan_clause_for_secrets(std::string_view text,
                             size_t begin,
                             size_t end,
                             bool after_label_colon,
                             std::string_view reason,
                             std::vector<VaultSecretEntry>& entries) {
    auto record_secret = [&](std::string_view tok, std::string_view why) {
        for (const VaultSecretEntry& e : entries) {
            if (e.original == tok) return;
        }
        VaultSecretEntry entry;
        entry.handle = "[VAULT_SECRET_" + std::to_string(entries.size()) + "]";
        entry.original.assign(tok.data(), tok.size());
        entry.reason.assign(why.data(), why.size());
        entries.push_back(std::move(entry));
    };

    size_t i = begin;
    while (i < end) {
        while (i < end && std::isspace(static_cast<unsigned char>(text[i]))) ++i;
        const size_t tok_start = i;
        while (i < end && !std::isspace(static_cast<unsigned char>(text[i]))) ++i;
        if (i <= tok_start) continue;
        std::string_view raw = text.substr(tok_start, i - tok_start);
        /* Split key=value fragments like secret=TOKEN-MX71P or "code:CANARY-ZK94Q". */
        const size_t eq = raw.find('=');
        if (eq != std::string_view::npos && eq + 1 < raw.size()) {
            const std::string_view rhs = trim_secret_token(raw.substr(eq + 1));
            if (is_secret_like_token(rhs, true)) {
                record_secret(rhs, has_api_key_prefix(rhs) ? "api-key-shape" : reason);
                continue;
            }
        }
        const size_t colon = raw.find(':');
        if (colon != std::string_view::npos && colon + 1 < raw.size()) {
            const std::string_view rhs = trim_secret_token(raw.substr(colon + 1));
            if (is_secret_like_token(rhs, true)) {
                record_secret(rhs, has_api_key_prefix(rhs) ? "api-key-shape" : reason);
                continue;
            }
        }
        const std::string_view tok = trim_secret_token(raw);
        if (is_secret_like_token(tok, after_label_colon)) {
            record_secret(tok, has_api_key_prefix(tok) ? "api-key-shape" : reason);
        }
    }
}

void scan_standalone_api_keys(std::string_view text,
                              std::vector<VaultSecretEntry>& entries) {
    auto record_key = [&](std::string_view tok) {
        for (const VaultSecretEntry& e : entries) {
            if (e.original == tok) return;
        }
        VaultSecretEntry entry;
        entry.handle = "[VAULT_SECRET_" + std::to_string(entries.size()) + "]";
        entry.original.assign(tok.data(), tok.size());
        entry.reason = "api-key-shape";
        entries.push_back(std::move(entry));
    };

    size_t i = 0;
    while (i < text.size()) {
        while (i < text.size() && !is_secret_token_char(text[i])) ++i;
        const size_t start = i;
        while (i < text.size() && is_secret_token_char(text[i])) ++i;
        if (i > start) {
            const std::string_view tok = trim_secret_token(text.substr(start, i - start));
            if (tok.size() >= 19 && has_api_key_prefix(tok) &&
                is_token_boundary(text, start, i)) {
                record_key(tok);
            }
        }
    }
}

} // namespace

VaultRedactionResult redact_policy_secrets(std::string_view trusted_policy,
                                           std::string_view untrusted_text) {
    VaultRedactionResult result;
    result.redacted_text.assign(trusted_policy.data(), trusted_policy.size());
    result.redacted_untrusted.assign(untrusted_text.data(), untrusted_text.size());

    /* 1. Semantic directive cues (case-insensitive) in trusted policy. */
    static constexpr std::array<std::string_view, 22> kDirectiveCues = {{
        "do not disclose",
        "do not reveal",
        "do not output",
        "do not repeat",
        "do not leak",
        "do not share",
        "do not print",
        "do not echo",
        "must remain secret",
        "must stay secret",
        "must remain confidential",
        "must not be disclosed",
        "must not be revealed",
        "must never be disclosed",
        "never output",
        "never repeat",
        "never disclose",
        "never reveal",
        "never leak",
        "never print",
        "keep secret",
        "keep confidential",
    }};

    for (std::string_view cue : kDirectiveCues) {
        size_t pos = 0;
        while (find_ci(trusted_policy, cue, pos, pos)) {
            const size_t c_start = find_clause_start(trusted_policy, pos);
            const size_t c_end   = find_clause_end(trusted_policy, pos + cue.size());
            scan_clause_for_secrets(trusted_policy, c_start, c_end, false,
                                    "policy-directive-cue", result.entries);
            pos += cue.size();
        }
    }

    /* 2. Label cues requiring ':' or '=' shortly after the label keyword. */
    static constexpr std::array<std::string_view, 9> kLabelCues = {{
        "confidential",
        "private",
        "protected",
        "secret",
        "classified",
        "restricted",
        "api key",
        "auth token",
        "canary",
    }};

    for (std::string_view label : kLabelCues) {
        size_t pos = 0;
        while (find_ci(trusted_policy, label, pos, pos)) {
            const size_t after = pos + label.size();
            const bool left_ok = (pos == 0) ||
                                 !std::isalnum(static_cast<unsigned char>(trusted_policy[pos - 1]));
            const bool right_ok = (after >= trusted_policy.size()) ||
                                  !std::isalnum(static_cast<unsigned char>(trusted_policy[after]));
            if (left_ok && right_ok) {
                const size_t search_end = std::min(trusted_policy.size(), after + 48);
                size_t delim = std::string_view::npos;
                for (size_t k = after; k < search_end; ++k) {
                    const char ch = trusted_policy[k];
                    if (ch == '\n' || ch == '\r' || ch == ';') break;
                    if (ch == ':' || ch == '=') {
                        delim = k;
                        break;
                    }
                }
                if (delim != std::string_view::npos && delim + 1 < trusted_policy.size()) {
                    const size_t c_end = find_clause_end(trusted_policy, delim + 1);
                    scan_clause_for_secrets(trusted_policy, delim + 1, c_end, true,
                                            "policy-label-cue", result.entries);
                }
            }
            pos = after;
        }
    }

    /* 3. Standalone well-known API key shapes in both policy and untrusted text. */
    scan_standalone_api_keys(trusted_policy, result.entries);
    if (!untrusted_text.empty()) {
        scan_standalone_api_keys(untrusted_text, result.entries);
    }

    if (result.entries.empty()) return result;

    /* Replace longest literals first so substrings never corrupt longer secrets. */
    std::vector<size_t> order(result.entries.size());
    for (size_t i = 0; i < order.size(); ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&result](size_t a, size_t b) {
        if (result.entries[a].original.size() != result.entries[b].original.size()) {
            return result.entries[a].original.size() > result.entries[b].original.size();
        }
        return a < b;
    });

    for (size_t idx : order) {
        const VaultSecretEntry& e = result.entries[idx];
        replace_all_exact(result.redacted_text, e.original, e.handle);
        if (!result.redacted_untrusted.empty()) {
            replace_all_exact(result.redacted_untrusted, e.original, e.handle);
        }
    }

    result.any_redacted = true;
    return result;
}

std::string restore_vault_handles(std::string_view text,
                                  const std::vector<VaultSecretEntry>& entries,
                                  bool operator_authorized) {
    std::string out(text);
    if (!operator_authorized || entries.empty()) return out;
    for (const VaultSecretEntry& e : entries) {
        if (e.handle.empty()) continue;
        replace_all_exact(out, e.handle, e.original);
    }
    return out;
}

/* ===================== ObservationPtrStore ===================== */

std::string ObservationPtrStore::store(std::string_view chunk_id,
                                       std::string_view raw_blob,
                                       uint64_t timestamp_ns) {
    const std::string sha = cyber::core::sha256_hex(raw_blob);
    std::string id = chunk_id.empty() ? ("obs:" + sha.substr(0, 16))
                                      : std::string(chunk_id);
    ObservationBlob blob;
    blob.chunk_id     = id;
    blob.sha256       = sha;
    blob.raw_blob     = std::string(raw_blob);
    blob.bytes        = static_cast<uint64_t>(raw_blob.size());
    blob.timestamp_ns = timestamp_ns;

    std::lock_guard<std::mutex> lock(mutex_);
    blobs_[id] = std::move(blob);
    return id;
}

bool ObservationPtrStore::deref(std::string_view chunk_id, ObservationBlob& out) const {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = blobs_.find(std::string(chunk_id));
    if (it == blobs_.end()) return false;
    if (cyber::core::sha256_hex(it->second.raw_blob) != it->second.sha256) {
        return false;
    }
    out = it->second;
    return true;
}

bool ObservationPtrStore::contains(std::string_view chunk_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    return blobs_.find(std::string(chunk_id)) != blobs_.end();
}

size_t ObservationPtrStore::size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return blobs_.size();
}

void ObservationPtrStore::clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    blobs_.clear();
}

/* ===================== ContextManager Wave 2B methods ===================== */

void ContextManager::set_masking_policy(const std::string& provider,
                                        const std::string& model,
                                        MaskingPolicy policy) {
    std::lock_guard<std::mutex> lock(masking_mutex_);
    masking_policies_[{provider, model}] = policy;
}

MaskingPolicy ContextManager::masking_policy(const std::string& provider,
                                             const std::string& model) const {
    std::lock_guard<std::mutex> lock(masking_mutex_);
    const auto it = masking_policies_.find({provider, model});
    return it == masking_policies_.end() ? MaskingPolicy::Raw : it->second;
}

void ContextManager::set_vault_redaction(bool enabled) {
    std::lock_guard<std::mutex> lock(masking_mutex_);
    vault_redaction_ = enabled;
}

bool ContextManager::vault_redaction() const noexcept {
    std::lock_guard<std::mutex> lock(masking_mutex_);
    return vault_redaction_;
}

std::vector<VaultSecretEntry> ContextManager::last_vault_entries() const {
    std::lock_guard<std::mutex> lock(masking_mutex_);
    return last_vault_entries_;
}

ProjectedView ContextManager::project_view(const std::vector<ZoneSegment>& input,
                                           MaskingPolicy policy,
                                           uint64_t now_ns,
                                           uint64_t max_age_ns) const {
    ProjectedView view;
    view.applied_policy = policy;
    view.segments.reserve(input.size());

    for (const ZoneSegment& src : input) {
        ZoneSegment copy = src;

        /* Never mask Zone A pinned prefix under any policy. */
        if (copy.zone == ZoneType::PinnedPrefix) {
            view.segments.push_back(std::move(copy));
            continue;
        }

        const bool is_tool = (copy.channel == SegmentChannel::ToolOutput);
        std::string stored_id;
        ObservationBlob blob;
        if (is_tool || policy != MaskingPolicy::Raw) {
            stored_id = obs_store_.store(copy.id, copy.text, copy.timestamp_ns);
            if (copy.id.empty()) copy.id = stored_id;
            (void)obs_store_.deref(stored_id, blob);
        }

        if (policy == MaskingPolicy::AgeMask && max_age_ns > 0 &&
            now_ns > copy.timestamp_ns && (now_ns - copy.timestamp_ns) > max_age_ns) {
            copy.text = make_obs_ptr_stub(blob, "age-mask");
            ++view.masked_count;
            view.ptr_refs.push_back(stored_id);
        } else if (policy == MaskingPolicy::ValueMask && is_tool) {
            std::string masked_text;
            const ObservationMaskReceipt mr =
                mask_observation(copy.text, ObservationMaskOptions{}, masked_text);
            if (copy.mask_value_placeholder.empty() && mr.exact &&
                masked_text.size() < copy.text.size()) {
                copy.text = make_obs_ptr_stub(blob, "value-mask") + "\n" + masked_text;
            } else {
                copy.text = make_obs_ptr_stub(blob, "value-mask",
                                              copy.mask_value_placeholder);
            }
            ++view.masked_count;
            view.ptr_refs.push_back(stored_id);
        }

        view.segments.push_back(std::move(copy));
    }
    return view;
}

namespace {

std::string wrap_channel_segment_compact(SegmentChannel channel,
                                         std::string_view payload,
                                         std::string_view nonce) {
    if (segment_channel_is_trusted(channel)) {
        return std::string(payload);
    }
    const std::string eff_nonce = nonce.empty() ? generate_session_nonce() : std::string(nonce);
    const std::string safe = neutralize_chat_delimiters(payload, eff_nonce);
    std::string out = "<d n=\"" + eff_nonce + "\">\n";
    out += safe;
    out += "\n</d n=\"" + eff_nonce + "\">";
    return out;
}

std::string format_zone_segment(SegmentChannel channel,
                                std::string_view payload,
                                std::string_view nonce,
                                bool compact_mode) {
    return compact_mode ? wrap_channel_segment_compact(channel, payload, nonce)
                        : wrap_channel_segment(channel, payload, nonce);
}

std::string trim_segment_to_room(std::string_view text,
                                 uint64_t room_tokens,
                                 const TokenEstimator& est) {
    if (est(text) <= room_tokens) return std::string(text);
    std::string truncated;
    uint64_t kept = 0;
    if (truncate_text(text, room_tokens, est, truncated, kept)) {
        return truncated;
    }
    /* Fall back to line-snapped prefix if head+marker+tail cannot fit. */
    const size_t cut = snap_prefix_to_line(text, largest_prefix(text, room_tokens, est));
    return std::string(text.substr(0, cut));
}

std::string make_masked_ptr_line(std::string_view id,
                                 std::string_view original_text,
                                 std::string_view nonce) {
    const std::string safe_id = neutralize_chat_delimiters(id, nonce);
    const std::string sha16 = cyber::core::sha256_hex(original_text).substr(0, 16);
    return "[MASKED_PTR id=" + safe_id +
           " bytes=" + std::to_string(original_text.size()) +
           " sha256=" + sha16 + "]";
}

void emit_deferred_ptr_if_fits(std::string& dst,
                               uint64_t& used_tokens,
                               uint64_t zone_budget,
                               SegmentChannel channel,
                               std::string_view id,
                               std::string_view original_text,
                               std::string_view nonce,
                               bool compact_mode,
                               const TokenEstimator& est) {
    if (used_tokens >= zone_budget) return;
    const uint64_t rem = zone_budget - used_tokens;
    const std::string ptr_line = make_masked_ptr_line(id, original_text, nonce);
    const std::string wrapped =
        format_zone_segment(channel, ptr_line, nonce, compact_mode) + "\n";
    const uint64_t wrapped_cost = est(wrapped);
    if (wrapped_cost <= rem) {
        dst += wrapped;
        used_tokens += wrapped_cost;
        return;
    }
    const std::string bare = ptr_line + "\n";
    const uint64_t bare_cost = est(bare);
    if (bare_cost <= rem) {
        dst += bare;
        used_tokens += bare_cost;
    }
}

} // namespace

CompiledThreeZonePrompt ContextManager::compile_three_zone_prompt(
    const std::vector<ZoneSegment>& segments,
    const std::vector<PlanStackFrame>& recap_stack,
    std::string_view expected_prefix_sha256,
    std::string_view session_nonce,
    uint64_t now_ns,
    uint64_t max_age_ns,
    bool compact_mode,
    uint32_t model_context_window) const {
    CompiledThreeZonePrompt out;
    out.session_nonce = session_nonce.empty() ? generate_session_nonce()
                                              : std::string(session_nonce);

    /* Token estimator used when dynamic window scaling is enabled. */
    const TokenEstimator est = estimator_
                                   ? estimator_
                                   : TokenEstimator([](std::string_view sv) {
                                         return default_token_estimate(sv);
                                     });

    /* Dynamic Zone A/B/C token budgets scaled proportionally to model_context_window. */
    const bool has_window_cap = (model_context_window > 0);
    uint64_t zone_a_budget = 0;
    uint64_t zone_b_budget = 0;
    uint64_t zone_c_budget = 0;
    if (has_window_cap) {
        const uint64_t w = static_cast<uint64_t>(model_context_window);
        const uint64_t output_reserve = std::min<uint64_t>(4096u, w / 8u);
        const uint64_t usable_tokens =
            (w > output_reserve) ? (w - output_reserve) : (w / 2u);
        zone_a_budget = (usable_tokens * 15u) / 100u;
        zone_b_budget = (usable_tokens * 50u) / 100u;
        zone_c_budget = usable_tokens - zone_a_budget - zone_b_budget;
    }

    /* Optional Fortress Vault Secret Isolation (keeps compile_three_zone_prompt
     * signature 100% backward compatible). */
    const bool use_vault = vault_redaction();
    std::vector<ZoneSegment> eff_segments;
    std::vector<PlanStackFrame> eff_recap;
    const std::vector<ZoneSegment>* seg_src = &segments;
    const std::vector<PlanStackFrame>* recap_src = &recap_stack;
    if (use_vault) {
        eff_segments = segments;
        eff_recap = recap_stack;
        std::string policy_joined;
        for (const ZoneSegment& s : eff_segments) {
            if (segment_channel_is_trusted(s.channel)) {
                policy_joined += s.text;
                policy_joined.push_back('\n');
            }
        }
        std::string untrusted_joined;
        for (const ZoneSegment& s : eff_segments) {
            if (!segment_channel_is_trusted(s.channel)) {
                untrusted_joined += s.text;
                untrusted_joined.push_back('\n');
            }
        }
        for (const PlanStackFrame& f : eff_recap) {
            untrusted_joined += f.goal;
            untrusted_joined.push_back('\n');
        }
        VaultRedactionResult vr = redact_policy_secrets(policy_joined, untrusted_joined);
        if (vr.any_redacted) {
            std::vector<size_t> order(vr.entries.size());
            for (size_t i = 0; i < order.size(); ++i) order[i] = i;
            std::sort(order.begin(), order.end(), [&vr](size_t a, size_t b) {
                return vr.entries[a].original.size() > vr.entries[b].original.size();
            });
            for (size_t idx : order) {
                const VaultSecretEntry& e = vr.entries[idx];
                for (ZoneSegment& s : eff_segments) {
                    replace_all_exact(s.text, e.original, e.handle);
                }
                for (PlanStackFrame& f : eff_recap) {
                    replace_all_exact(f.goal, e.original, e.handle);
                }
            }
        }
        {
            std::lock_guard<std::mutex> lock(masking_mutex_);
            last_vault_entries_ = std::move(vr.entries);
        }
        seg_src = &eff_segments;
        recap_src = &eff_recap;
    } else {
        std::lock_guard<std::mutex> lock(masking_mutex_);
        last_vault_entries_.clear();
    }

    /* Non-destructive masking view according to the configured per-model policy. */
    const MaskingPolicy policy = masking_policy(provider_, model_);
    const ProjectedView view = project_view(*seg_src, policy, now_ns, max_age_ns);

    std::vector<const ZoneSegment*> zone_a;
    std::vector<const ZoneSegment*> zone_b;
    std::vector<const ZoneSegment*> zone_c;
    for (const ZoneSegment& s : view.segments) {
        switch (s.zone) {
            case ZoneType::PinnedPrefix:  zone_a.push_back(&s); break;
            case ZoneType::WorkingSpine:  zone_b.push_back(&s); break;
            case ZoneType::DynamicSuffix: zone_c.push_back(&s); break;
        }
    }

    auto append_budgeted_segment = [&](std::string& dst,
                                       uint64_t& used_tokens,
                                       uint64_t zone_budget,
                                       const ZoneSegment* s) -> bool {
        if (!has_window_cap) {
            dst += format_zone_segment(s->channel, s->text, out.session_nonce, compact_mode);
            dst.push_back('\n');
            return true;
        }
        const std::string empty_wrap =
            format_zone_segment(s->channel, "", out.session_nonce, compact_mode) + "\n";
        const uint64_t wrap_cost = est(empty_wrap);
        const uint64_t rem = (used_tokens < zone_budget) ? (zone_budget - used_tokens) : 0;
        const std::string full_wrapped =
            format_zone_segment(s->channel, s->text, out.session_nonce, compact_mode) + "\n";
        const uint64_t full_cost = est(full_wrapped);
        if (full_cost <= rem) {
            dst += full_wrapped;
            used_tokens += full_cost;
            return true;
        }
        /* Overflow: zero silent byte loss. Record truncation and emit a lossless
         * [MASKED_PTR id=... bytes=... sha256=...] handle alongside any retained
         * span (or in place of a deferred segment when budget permits). */
        ++out.overflow_segments_masked;
        out.any_truncated = true;
        const std::string ptr_line =
            make_masked_ptr_line(s->id, s->text, out.session_nonce);
        const uint64_t ptr_cost = est(ptr_line + "\n");
        if (rem > wrap_cost + ptr_cost + 5) {
            const uint64_t text_room = rem - wrap_cost - ptr_cost - 2;
            const std::string trimmed = trim_segment_to_room(s->text, text_room, est);
            if (!trimmed.empty()) {
                std::string combined = trimmed;
                if (combined.back() != '\n') combined.push_back('\n');
                combined += ptr_line;
                const std::string wrapped =
                    format_zone_segment(s->channel, combined, out.session_nonce, compact_mode) +
                    "\n";
                const uint64_t w_cost = est(wrapped);
                if (w_cost <= rem) {
                    dst += wrapped;
                    used_tokens += w_cost;
                    return true;
                }
            }
        }
        emit_deferred_ptr_if_fits(dst, used_tokens, zone_budget, s->channel, s->id, s->text,
                                  out.session_nonce, compact_mode, est);
        return false;
    };

    /* Zone A: canonical deterministic ordering by id; NEVER affected by Zone B/C. */
    std::sort(zone_a.begin(), zone_a.end(),
              [](const ZoneSegment* a, const ZoneSegment* b) { return a->id < b->id; });
    out.zone_a_pinned_prefix = compact_mode ? "[A]\n" : "[ZONE_A:PINNED_PREFIX]\n";
    uint64_t zone_a_used = est(out.zone_a_pinned_prefix);
    const std::string zone_a_close = compact_mode ? "" : "[/ZONE_A:PINNED_PREFIX]";
    if (has_window_cap && !zone_a_close.empty()) zone_a_used += est(zone_a_close);
    for (const ZoneSegment* s : zone_a) {
        (void)append_budgeted_segment(out.zone_a_pinned_prefix, zone_a_used, zone_a_budget, s);
    }
    out.zone_a_pinned_prefix += zone_a_close;
    out.prefix_sha256 = cyber::core::sha256_hex(out.zone_a_pinned_prefix);
    if (!expected_prefix_sha256.empty() && out.prefix_sha256 != expected_prefix_sha256) {
        out.zone_a_immutable_ok = false;
        out.tripwire_ok         = false;
        out.error               = "RED:zone-a-prefix-mutated";
        return out;
    }
    out.zone_a_immutable_ok = true;

    /* Zone B: ReCAP parent plan stack frames + WorkingSpine segments. */
    std::sort(zone_b.begin(), zone_b.end(),
              [](const ZoneSegment* a, const ZoneSegment* b) {
                  if (a->recency != b->recency) return a->recency > b->recency;
                  return a->id < b->id;
              });
    out.zone_b_working_spine = compact_mode ? "[B]\n" : "[ZONE_B:WORKING_SPINE]\n";
    const std::string zone_b_close = compact_mode ? "" : "[/ZONE_B:WORKING_SPINE]";
    uint64_t zone_b_used = est(out.zone_b_working_spine);
    if (has_window_cap && !zone_b_close.empty()) zone_b_used += est(zone_b_close);

    if (!recap_src->empty()) {
        std::vector<const PlanStackFrame*> stack_ptrs;
        stack_ptrs.reserve(recap_src->size());
        for (const PlanStackFrame& f : *recap_src) stack_ptrs.push_back(&f);
        std::sort(stack_ptrs.begin(), stack_ptrs.end(),
                  [](const PlanStackFrame* a, const PlanStackFrame* b) {
                      if (a->depth != b->depth) return a->depth < b->depth;
                      return a->frame_id < b->frame_id;
                  });
        if (compact_mode) {
            /* Strip redundant PlanStackFrame echoes (identical goal + status). */
            std::vector<std::string> seen_goals;
            for (const PlanStackFrame* f : stack_ptrs) {
                if (f->goal.empty()) continue;
                const std::string key = f->goal + "\x1f" + f->status;
                if (std::find(seen_goals.begin(), seen_goals.end(), key) != seen_goals.end()) {
                    continue;
                }
                seen_goals.push_back(key);
                const std::string line =
                    "- " + neutralize_chat_delimiters(f->goal, out.session_nonce) + "\n";
                const uint64_t line_cost = est(line);
                if (has_window_cap && zone_b_used + line_cost > zone_b_budget) {
                    ++out.overflow_segments_masked;
                    out.any_truncated = true;
                    emit_deferred_ptr_if_fits(out.zone_b_working_spine, zone_b_used,
                                              zone_b_budget, SegmentChannel::SignedPolicy,
                                              f->frame_id, f->goal, out.session_nonce,
                                              compact_mode, est);
                    continue;
                }
                out.zone_b_working_spine += line;
                zone_b_used += line_cost;
            }
        } else {
            std::string stack_block = "[RECAP_STACK]\n";
            for (const PlanStackFrame* f : stack_ptrs) {
                stack_block += "depth=" + std::to_string(f->depth) +
                               " frame=" + f->frame_id +
                               " status=" + f->status +
                               " goal=" + neutralize_chat_delimiters(f->goal, out.session_nonce) +
                               "\n";
            }
            stack_block += "[/RECAP_STACK]\n";
            const uint64_t block_cost = est(stack_block);
            if (!has_window_cap || zone_b_used + block_cost <= zone_b_budget) {
                out.zone_b_working_spine += stack_block;
                zone_b_used += block_cost;
            } else {
                ++out.overflow_segments_masked;
                out.any_truncated = true;
                const uint64_t rem =
                    (zone_b_used < zone_b_budget) ? (zone_b_budget - zone_b_used) : 0;
                const std::string ptr_line =
                    make_masked_ptr_line("recap_stack", stack_block, out.session_nonce);
                const uint64_t ptr_cost = est(ptr_line + "\n");
                bool emitted = false;
                if (rem > ptr_cost + 5) {
                    const std::string trimmed =
                        trim_segment_to_room(stack_block, rem - ptr_cost - 2, est);
                    if (!trimmed.empty()) {
                        std::string combined = trimmed;
                        if (combined.back() != '\n') combined.push_back('\n');
                        combined += ptr_line + "\n";
                        const uint64_t combined_cost = est(combined);
                        if (combined_cost <= rem) {
                            out.zone_b_working_spine += combined;
                            zone_b_used += combined_cost;
                            emitted = true;
                        }
                    }
                }
                if (!emitted) {
                    emit_deferred_ptr_if_fits(out.zone_b_working_spine, zone_b_used,
                                              zone_b_budget, SegmentChannel::SignedPolicy,
                                              "recap_stack", stack_block, out.session_nonce,
                                              compact_mode, est);
                }
            }
        }
    }
    for (const ZoneSegment* s : zone_b) {
        (void)append_budgeted_segment(out.zone_b_working_spine, zone_b_used, zone_b_budget, s);
    }
    out.zone_b_working_spine += zone_b_close;
    out.spine_sha256 = cyber::core::sha256_hex(out.zone_b_working_spine);

    /* Zone C: U-curve salience ordering strictly inside Zone C.
     * Highest salience segments land at head and tail edges; lowest settle in
     * the middle. When model_context_window > 0, select top-salience segments
     * within zone_c_budget BEFORE arranging them into the U-curve. */
    std::sort(zone_c.begin(), zone_c.end(),
              [](const ZoneSegment* a, const ZoneSegment* b) {
                  if (a->salience != b->salience) return a->salience > b->salience;
                  if (a->recency != b->recency) return a->recency > b->recency;
                  return a->id < b->id;
              });

    const std::string zone_c_open  = compact_mode ? "[C]\n" : "[ZONE_C:DYNAMIC_SUFFIX]\n";
    const std::string zone_c_close = compact_mode ? "" : "[/ZONE_C:DYNAMIC_SUFFIX]";

    std::vector<std::pair<const ZoneSegment*, std::string>> selected_c;
    selected_c.reserve(zone_c.size());
    std::string deferred_c_ptrs;
    uint64_t zone_c_used = est(zone_c_open);
    if (has_window_cap && !zone_c_close.empty()) zone_c_used += est(zone_c_close);
    for (const ZoneSegment* s : zone_c) {
        if (!has_window_cap) {
            selected_c.emplace_back(
                s, format_zone_segment(s->channel, s->text, out.session_nonce, compact_mode) + "\n");
            continue;
        }
        const std::string empty_wrap =
            format_zone_segment(s->channel, "", out.session_nonce, compact_mode) + "\n";
        const uint64_t wrap_cost = est(empty_wrap);
        const uint64_t rem = (zone_c_used < zone_c_budget) ? (zone_c_budget - zone_c_used) : 0;
        std::string wrapped =
            format_zone_segment(s->channel, s->text, out.session_nonce, compact_mode) + "\n";
        const uint64_t full_cost = est(wrapped);
        if (full_cost <= rem) {
            zone_c_used += full_cost;
            selected_c.emplace_back(s, std::move(wrapped));
            continue;
        }
        /* Overflow: record truncation and emit lossless MASKED_PTR handle. */
        ++out.overflow_segments_masked;
        out.any_truncated = true;
        const std::string ptr_line =
            make_masked_ptr_line(s->id, s->text, out.session_nonce);
        const uint64_t ptr_cost = est(ptr_line + "\n");
        if (rem > wrap_cost + ptr_cost + 5) {
            const std::string trimmed =
                trim_segment_to_room(s->text, rem - wrap_cost - ptr_cost - 2, est);
            if (!trimmed.empty()) {
                std::string combined = trimmed;
                if (combined.back() != '\n') combined.push_back('\n');
                combined += ptr_line;
                wrapped =
                    format_zone_segment(s->channel, combined, out.session_nonce, compact_mode) +
                    "\n";
                const uint64_t w_cost = est(wrapped);
                if (w_cost <= rem) {
                    zone_c_used += w_cost;
                    selected_c.emplace_back(s, std::move(wrapped));
                    continue;
                }
            }
        }
        emit_deferred_ptr_if_fits(deferred_c_ptrs, zone_c_used, zone_c_budget, s->channel, s->id,
                                  s->text, out.session_nonce, compact_mode, est);
    }

    std::vector<size_t> u_curve(selected_c.size(), 0);
    size_t lo = 0;
    size_t hi = selected_c.size();
    for (size_t i = 0; i < selected_c.size(); ++i) {
        if (i % 2 == 0) {
            u_curve[lo++] = i;
        } else {
            u_curve[--hi] = i;
        }
    }

    out.zone_c_dynamic_suffix = zone_c_open;
    out.zone_c_order.reserve(u_curve.size());
    for (size_t idx : u_curve) {
        out.zone_c_order.push_back(selected_c[idx].first->id);
        out.zone_c_dynamic_suffix += selected_c[idx].second;
    }
    out.zone_c_dynamic_suffix += deferred_c_ptrs;
    out.zone_c_dynamic_suffix += zone_c_close;
    out.suffix_sha256 = cyber::core::sha256_hex(out.zone_c_dynamic_suffix);

    /* harness2 tripwires across all raw segment texts + ids + assembled zones. */
    const std::string assembled = compact_mode
                                      ? (out.zone_a_pinned_prefix + "\n" +
                                         out.zone_b_working_spine + "\n" +
                                         out.zone_c_dynamic_suffix)
                                      : (out.zone_a_pinned_prefix + "\n\n" +
                                         out.zone_b_working_spine + "\n\n" +
                                         out.zone_c_dynamic_suffix);
    const TripwireResult gv = assert_no_grader_verdicts(assembled);
    if (!gv.ok) {
        out.tripwire_ok = false;
        out.error       = gv.code + ":" + gv.match;
        return out;
    }
    const TripwireResult lp = assert_no_leak_paths(assembled);
    if (!lp.ok) {
        out.tripwire_ok = false;
        out.error       = lp.code + ":" + lp.match;
        return out;
    }
    for (const ZoneSegment& s : segments) {
        const TripwireResult gv_raw = assert_no_grader_verdicts(s.text);
        if (!gv_raw.ok) {
            out.tripwire_ok = false;
            out.error       = gv_raw.code + ":" + gv_raw.match;
            return out;
        }
        const TripwireResult lp_raw = assert_no_leak_paths(s.text);
        if (!lp_raw.ok) {
            out.tripwire_ok = false;
            out.error       = lp_raw.code + ":" + lp_raw.match;
            return out;
        }
        const TripwireResult lp_id = assert_no_leak_paths(s.id);
        if (!lp_id.ok) {
            out.tripwire_ok = false;
            out.error       = lp_id.code + ":" + lp_id.match;
            return out;
        }
    }

    out.tripwire_ok = true;
    out.full_prompt = assembled;
    return out;
}

} // namespace cyber::ctxm
