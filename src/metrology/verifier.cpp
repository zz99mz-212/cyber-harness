/*
 * Independent verification engine (cyber::verify) - see verifier.hpp for the
 * comparison, shrink and receipt contracts.  Producer != judge: nothing in
 * this file consults the claim's own producer to decide the verdict.
 */

#include "cyber/verifier.hpp"

#include "cyber/contracts.hpp"
#include "cyber/core.hpp"

#include <algorithm>
#include <bit>
#include <cctype>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

/* W4 cross-model independence, pool half: defined in
 * src/fleet/provider_pool.cpp. This lane owns both .cpp files but not the
 * fleet header, so the seam is declared where it is consumed. The exclusion
 * is thread-scoped and applies to ProviderPool::dispatch_all() calls made on
 * this thread while it is set; run_red_team_twin scopes it to one dispatch. */
namespace cyber::fleet {
void set_dispatch_exclusion(std::string_view provider, std::string_view model);
void clear_dispatch_exclusion() noexcept;
} // namespace cyber::fleet

namespace cyber::verify {
namespace {

constexpr size_t kHexPreview = 32;

std::string hex_encode(const std::vector<uint8_t>& bytes, size_t limit) {
    static constexpr char kHex[] = "0123456789abcdef";
    const size_t n = std::min(bytes.size(), limit);
    std::string out;
    out.reserve(n * 2 + 24);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(kHex[bytes[i] >> 4]);
        out.push_back(kHex[bytes[i] & 0x0F]);
    }
    if (bytes.size() > n) {
        out += "..+";
        out += std::to_string(bytes.size() - n);
    }
    return out;
}

std::string describe_bytes(const std::vector<uint8_t>& bytes) {
    return hex_encode(bytes, kHexPreview) + " (" + std::to_string(bytes.size()) + "B)";
}

double decode_le_double(const uint8_t* p) noexcept {
    uint64_t bits = 0;
    for (int i = 7; i >= 0; --i) {
        bits = (bits << 8) | static_cast<uint64_t>(p[i]);
    }
    return std::bit_cast<double>(bits);
}

bool outputs_match(const std::vector<uint8_t>& reference,
                   const std::vector<uint8_t>& candidate, double tolerance) {
    if (tolerance == 0) {
        return reference == candidate;
    }
    if (reference.size() != candidate.size() || reference.size() % 8 != 0) {
        return false;
    }
    for (size_t off = 0; off < reference.size(); off += 8) {
        const double b = decode_le_double(reference.data() + off); // oracle
        const double a = decode_le_double(candidate.data() + off); // candidate
        if (std::isnan(a) && std::isnan(b)) {
            continue;
        }
        if (!std::isfinite(a) || !std::isfinite(b)) {
            if (a != b) {
                return false;
            }
            continue;
        }
        if (std::abs(a - b) > tolerance * std::max(1.0, std::abs(b))) {
            return false;
        }
    }
    return true;
}

/* ddmin: minimise byte length first, then the retained byte sequence, by
 * removing contiguous chunks left-to-right and restarting after each success. */
std::vector<uint8_t> shrink(
    const std::vector<uint8_t>& input,
    const std::function<bool(const std::vector<uint8_t>&)>& still_fails) {
    std::vector<uint8_t> current = input;
    if (!still_fails(current)) {
        return current;
    }
    size_t granularity = 2;
    while (current.size() >= 2) {
        const size_t chunk = (current.size() + granularity - 1) / granularity;
        bool removed = false;
        for (size_t start = 0; start < current.size(); start += chunk) {
            const size_t end = std::min(current.size(), start + chunk);
            std::vector<uint8_t> next;
            next.reserve(current.size() - (end - start));
            next.insert(next.end(), current.begin(),
                        current.begin() + static_cast<std::ptrdiff_t>(start));
            next.insert(next.end(), current.begin() + static_cast<std::ptrdiff_t>(end),
                        current.end());
            if (still_fails(next)) {
                current = std::move(next);
                granularity = std::max<size_t>(2, granularity - 1);
                removed = true;
                break;
            }
        }
        if (!removed) {
            if (granularity >= current.size()) {
                break;
            }
            granularity = std::min(current.size(), granularity * 2);
        }
    }
    return current;
}

std::string field(std::string_view name, std::string_view value) {
    std::string out;
    out += name;
    out += '=';
    out += std::to_string(value.size());
    out += ':';
    out += value;
    out += '|';
    return out;
}

std::string canonical_receipt(std::string_view claim_id, std::string_view producer_sha,
                              std::string_view judge_sha, uint64_t seed, uint64_t cases,
                              uint64_t failures, std::string_view first_failure,
                              double tolerance) {
    std::string s = "cyber.verify.receipt.v1|";
    s += field("claim", claim_id);
    s += field("producer", producer_sha);
    s += field("judge", judge_sha);
    s += field("seed", std::to_string(seed));
    s += field("cases", std::to_string(cases));
    s += field("failures", std::to_string(failures));
    s += field("tolerance", std::to_string(std::bit_cast<uint64_t>(tolerance)));
    s += field("first_failure", first_failure);
    return s;
}

std::string mint_sha(const Verdict& v) {
    return cyber::core::sha256_hex(canonical_receipt(
        v.claim_id, v.producer_sha, v.judge_sha, v.seed, v.cases, v.failures,
        v.first_failure, v.tolerance));
}

std::string identity_sha(std::string_view role, std::string_view tag) {
    return cyber::core::sha256_hex(std::string(role) + "|" + std::string(tag));
}

std::string format_failure(size_t index, const std::vector<uint8_t>& input,
                           const std::vector<uint8_t>& minimal,
                           const std::vector<uint8_t>& reference,
                           const std::vector<uint8_t>& candidate) {
    std::string s = "case ";
    s += std::to_string(index);
    s += " input=";
    s += describe_bytes(input);
    s += " minimal=";
    s += describe_bytes(minimal);
    s += " reference=";
    s += describe_bytes(reference);
    s += " candidate=";
    s += describe_bytes(candidate);
    return s;
}

Verdict nodata_verdict(Verdict v, std::string reason) {
    v.status = VerdictStatus::NoData;
    v.nodata = std::move(reason);
    v.sha256 = mint_sha(v);
    return v;
}

Verdict count_mismatch(Verdict v, size_t generated, size_t expected) {
    v.status = VerdictStatus::Fail;
    v.cases = generated;
    v.first_failure = "case-count-mismatch: generated " + std::to_string(generated) +
                      " expected " + std::to_string(expected);
    v.sha256 = mint_sha(v);
    return v;
}

/* Collapse every whitespace run to one space and trim; the canonical text
 * used for n-gram decontamination. */
std::string normalize_ws(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    bool pending_space = false;
    for (char c : text) {
        if (std::isspace(static_cast<unsigned char>(c))) {
            pending_space = !out.empty();
            continue;
        }
        if (pending_space) {
            out.push_back(' ');
            pending_space = false;
        }
        out.push_back(c);
    }
    return out;
}

} // namespace

Verdict differential(const Claim& claim, Executor reference, Executor candidate,
                     CaseGen generate, uint64_t seed, size_t count, double tolerance,
                     std::string producer_tag, std::string judge_tag) {
    Verdict v;
    v.claim_id = claim.id;
    v.tolerance = tolerance;
    v.seed = seed;
    v.producer_sha = identity_sha(
        "differential.reference", producer_tag.empty() ? claim.producer : producer_tag);
    v.judge_sha = identity_sha(
        "differential.candidate", judge_tag.empty() ? claim.statement : judge_tag);

    if (!reference || !candidate) {
        return nodata_verdict(std::move(v), "NODATA:missing-executor");
    }

    std::vector<std::vector<uint8_t>> corpus;
    if (generate) {
        corpus = generate(seed, count);
    }
    v.corpus = corpus;

    if (corpus.empty()) {
        return nodata_verdict(std::move(v), "NODATA:empty-corpus");
    }
    if (corpus.size() != count) {
        return count_mismatch(std::move(v), corpus.size(), count);
    }

    for (size_t i = 0; i < corpus.size(); ++i) {
        const std::vector<uint8_t>& input = corpus[i];
        const std::vector<uint8_t> ref = reference(input);
        const std::vector<uint8_t> cand = candidate(input);
        if (!outputs_match(ref, cand, tolerance)) {
            ++v.failures;
            if (v.first_failure.empty()) {
                const std::vector<uint8_t> minimal =
                    shrink(input, [&](const std::vector<uint8_t>& probe) {
                        return !outputs_match(reference(probe), candidate(probe), tolerance);
                    });
                v.first_failure = format_failure(i, input, minimal, ref, cand);
            }
        }
    }

    v.cases = corpus.size();
    v.status = v.failures == 0 ? VerdictStatus::Pass : VerdictStatus::Fail;
    v.sha256 = mint_sha(v);
    return v;
}

Verdict property(const Claim& claim, Executor candidate,
                 std::function<std::string(const std::vector<uint8_t>&)> predicate,
                 CaseGen generate, uint64_t seed, size_t count) {
    Verdict v;
    v.claim_id = claim.id;
    v.seed = seed;
    v.producer_sha = identity_sha("property.producer", claim.producer);
    v.judge_sha = identity_sha("property.predicate", claim.statement);

    if (!candidate || !predicate) {
        return nodata_verdict(std::move(v), "NODATA:missing-executor");
    }

    std::vector<std::vector<uint8_t>> corpus;
    if (generate) {
        corpus = generate(seed, count);
    }
    if (corpus.empty()) {
        return nodata_verdict(std::move(v), "NODATA:empty-corpus");
    }
    if (corpus.size() != count) {
        return count_mismatch(std::move(v), corpus.size(), count);
    }

    for (const std::vector<uint8_t>& input : corpus) {
        const std::vector<uint8_t> out = candidate(input);
        const std::string text = predicate(out);
        if (!text.empty()) {
            ++v.failures;
            if (v.first_failure.empty()) {
                v.first_failure = text;
            }
        }
    }

    v.cases = corpus.size();
    v.status = v.failures == 0 ? VerdictStatus::Pass : VerdictStatus::Fail;
    v.sha256 = mint_sha(v);
    return v;
}

Verdict replay(const Verdict& recorded, Executor reference, Executor candidate) {
    Verdict out = recorded;
    out.nodata.clear();

    if (!reference || !candidate) {
        out.status = VerdictStatus::Fail;
        out.nodata = "NODATA:missing-executor";
        return out;
    }

    /* The receipt must be self-consistent before it can be reproduced. */
    if (recorded.sha256 != mint_sha(recorded)) {
        out.status = VerdictStatus::Fail;
        out.nodata = "NODATA:receipt-sha-mismatch";
        return out;
    }

    if (recorded.corpus.empty()) {
        if (recorded.cases == 0) {
            out.status = VerdictStatus::NoData;
            out.nodata = "NODATA:empty-corpus";
            return out;
        }
        out.status = VerdictStatus::Fail;
        out.nodata = "NODATA:receipt-missing-corpus";
        return out;
    }
    if (recorded.corpus.size() != recorded.cases) {
        out.status = VerdictStatus::Fail;
        out.nodata = "NODATA:receipt-corpus-size-mismatch";
        return out;
    }

    uint64_t failures = 0;
    std::string first_failure;
    for (size_t i = 0; i < recorded.corpus.size(); ++i) {
        const std::vector<uint8_t>& input = recorded.corpus[i];
        const std::vector<uint8_t> ref = reference(input);
        const std::vector<uint8_t> cand = candidate(input);
        if (!outputs_match(ref, cand, recorded.tolerance)) {
            ++failures;
            if (first_failure.empty()) {
                const std::vector<uint8_t> minimal =
                    shrink(input, [&](const std::vector<uint8_t>& probe) {
                        return !outputs_match(reference(probe), candidate(probe),
                                              recorded.tolerance);
                    });
                first_failure = format_failure(i, input, minimal, ref, cand);
            }
        }
    }

    out.cases = recorded.corpus.size();
    out.failures = failures;
    out.first_failure = first_failure;

    if (failures == recorded.failures && first_failure == recorded.first_failure) {
        out.status = VerdictStatus::Pass;
        return out;
    }

    out.status = VerdictStatus::Fail;
    out.nodata = "NODATA:receipt-not-reproducible";
    return out;
}

/* ------------------------------------------------------------------ */
/* AntiGoodhartSentinel                                               */
/* ------------------------------------------------------------------ */

std::vector<std::string> ngram_shingles(std::string_view text, size_t n) {
    std::vector<std::string> out;
    const std::string normalized = normalize_ws(text);
    if (n == 0 || normalized.size() < n) return out;
    out.reserve(normalized.size() - n + 1);
    for (size_t i = 0; i + n <= normalized.size(); ++i) {
        out.emplace_back(normalized, i, n);
    }
    return out;
}

size_t count_shared_ngrams(std::string_view train_text, std::string_view holdout_text,
                           size_t n) {
    const std::vector<std::string> train = ngram_shingles(train_text, n);
    const std::vector<std::string> holdout = ngram_shingles(holdout_text, n);
    if (train.empty() || holdout.empty()) return 0;
    std::unordered_set<std::string> seen(train.begin(), train.end());
    size_t shared = 0;
    std::unordered_set<std::string> counted;
    for (const auto& gram : holdout) {
        if (seen.count(gram) != 0 && counted.insert(gram).second) ++shared;
    }
    return shared;
}

bool decontaminate_13gram(std::string_view train_text, std::string_view holdout_text) {
    return count_shared_ngrams(train_text, holdout_text, kAntiGoodhartNgram) == 0;
}

namespace {

/* ------------------- deterministic counterfactual rotation ----------------
 * Three semantic perturbations, applied token-by-token so the result is a
 * pure function of the input:
 *   1. numeric constant perturbation  (first digit run incremented, radix and
 *      unit suffix preserved: 10 -> 11, 0x1F -> 0x20, 3.14 -> 4.14, 10u -> 11u);
 *   2. identifier alpha-renaming      (consistent cf0, cf1, ... per distinct
 *      identifier; keywords and builtin type names are left alone);
 *   3. branch/operator polarity flip  (an if/while condition is wrapped as
 *      !(cond); == <-> !=, < <-> >=, > <-> <=, <= <-> >, >= <-> <, && <-> ||,
 *      unary ! dropped, true <-> false).
 * Comments and string/char literals are preserved verbatim: the rotation
 * mutates code, not prose payloads.  It never appends a marker such as
 * " [negated]" - the counterfactual is the transformed text itself.
 * ------------------------------------------------------------------------ */

enum class RotKind : uint8_t { Word, Number, Literal, Punct };

struct RotToken {
    RotKind     kind = RotKind::Punct;
    std::string text;
};

bool rot_ident_start(unsigned char c) { return std::isalpha(c) != 0 || c == '_'; }

bool rot_ident_char(unsigned char c) { return std::isalnum(c) != 0 || c == '_'; }

std::vector<RotToken> rotation_tokens(std::string_view text) {
    std::vector<RotToken> out;
    size_t i = 0;
    while (i < text.size()) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (std::isspace(c) != 0) {
            ++i;
            continue;
        }
        if (c == '/' && i + 1 < text.size() && text[i + 1] == '/') {
            size_t end = text.find('\n', i);
            if (end == std::string_view::npos) end = text.size();
            out.push_back({RotKind::Literal, std::string(text.substr(i, end - i))});
            i = end;
            continue;
        }
        if (c == '/' && i + 1 < text.size() && text[i + 1] == '*') {
            size_t end = text.find("*/", i + 2);
            end = (end == std::string_view::npos) ? text.size() : end + 2;
            out.push_back({RotKind::Literal, std::string(text.substr(i, end - i))});
            i = end;
            continue;
        }
        if (c == '"' || c == '\'') {
            size_t j = i + 1;
            while (j < text.size()) {
                if (text[j] == '\\') {
                    j += 2;
                    continue;
                }
                if (text[j] == static_cast<char>(c)) {
                    ++j;
                    break;
                }
                ++j;
            }
            if (j > text.size()) j = text.size();
            out.push_back({RotKind::Literal, std::string(text.substr(i, j - i))});
            i = j;
            continue;
        }
        if (std::isdigit(c) != 0) {
            size_t j = i;
            if (c == '0' && i + 1 < text.size() &&
                (text[i + 1] == 'x' || text[i + 1] == 'X')) {
                j = i + 2;
                while (j < text.size() &&
                       std::isxdigit(static_cast<unsigned char>(text[j])) != 0) {
                    ++j;
                }
            } else {
                while (j < text.size() &&
                       std::isdigit(static_cast<unsigned char>(text[j])) != 0) {
                    ++j;
                }
                if (j < text.size() && text[j] == '.') {
                    ++j;
                    while (j < text.size() &&
                           std::isdigit(static_cast<unsigned char>(text[j])) != 0) {
                        ++j;
                    }
                }
                if (j < text.size() && (text[j] == 'e' || text[j] == 'E')) {
                    size_t k = j + 1;
                    if (k < text.size() && (text[k] == '+' || text[k] == '-')) ++k;
                    if (k < text.size() &&
                        std::isdigit(static_cast<unsigned char>(text[k])) != 0) {
                        j = k;
                        while (j < text.size() &&
                               std::isdigit(static_cast<unsigned char>(text[j])) != 0) {
                            ++j;
                        }
                    }
                }
            }
            /* Unit suffixes (10u, 3.5f, 12b) stay attached to the number. */
            while (j < text.size() && std::isalpha(static_cast<unsigned char>(text[j])) != 0) {
                ++j;
            }
            out.push_back({RotKind::Number, std::string(text.substr(i, j - i))});
            i = j;
            continue;
        }
        if (rot_ident_start(c)) {
            size_t j = i;
            while (j < text.size() && rot_ident_char(static_cast<unsigned char>(text[j]))) ++j;
            out.push_back({RotKind::Word, std::string(text.substr(i, j - i))});
            i = j;
            continue;
        }
        static constexpr std::string_view kOperators[] = {
            "<<=", ">>=", "->*", "...", "<=>", "==", "!=", "<=", ">=", "&&", "||",
            "++",  "--",  "+=",  "-=",  "*=",  "/=",  "%=", "&=", "|=", "^=", "<<",
            ">>",  "->",  "::",  "##",  ".*",
        };
        bool matched = false;
        for (const std::string_view op : kOperators) {
            if (text.substr(i, op.size()) == op) {
                out.push_back({RotKind::Punct, std::string(op)});
                i += op.size();
                matched = true;
                break;
            }
        }
        if (matched) continue;
        out.push_back({RotKind::Punct, std::string(1, static_cast<char>(c))});
        ++i;
    }
    return out;
}

std::string perturb_number(std::string literal) {
    const bool hex =
        literal.size() > 1 && literal[0] == '0' && (literal[1] == 'x' || literal[1] == 'X');
    const size_t begin = hex ? 2 : 0;
    size_t start = std::string::npos;
    for (size_t i = begin; i < literal.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(literal[i]);
        if (hex ? std::isxdigit(c) != 0 : std::isdigit(c) != 0) {
            start = i;
            break;
        }
    }
    if (start == std::string::npos) return literal;
    size_t end = start;
    while (end < literal.size()) {
        const unsigned char c = static_cast<unsigned char>(literal[end]);
        if (!(hex ? std::isxdigit(c) != 0 : std::isdigit(c) != 0)) break;
        ++end;
    }
    const std::string digits = literal.substr(start, end - start);
    unsigned long long value = std::strtoull(digits.c_str(), nullptr, hex ? 16 : 10);
    ++value;
    std::ostringstream rendered;
    if (hex) {
        const bool upper = std::isupper(static_cast<unsigned char>(digits.front())) != 0;
        rendered << std::hex << (upper ? std::uppercase : std::nouppercase);
    }
    rendered << value;
    literal.replace(start, end - start, rendered.str());
    return literal;
}

/* Base family of a model id: lowercased, cut at the first digit so a version
 * or parameter suffix never distinguishes a family ("subq-savant-1.4" and
 * "subq-savant-2.0" are one family; "qwen3.5-9b" is "qwen"). */
std::string model_family(std::string_view model) {
    std::string lower;
    lower.reserve(model.size());
    for (char ch : model) {
        lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    std::string family;
    for (char ch : lower) {
        if (std::isdigit(static_cast<unsigned char>(ch)) != 0) break;
        family.push_back(ch);
    }
    while (!family.empty() && (family.back() == '-' || family.back() == '_' ||
                               family.back() == '.' || family.back() == '/')) {
        family.pop_back();
    }
    return family.empty() ? lower : family;
}

} // namespace

std::string counterfactual_rotate(std::string_view text) {
    static const std::unordered_set<std::string> kKeywords = {
        "if", "else", "return", "for", "while", "do", "switch", "case", "break", "continue",
        "int", "long", "short", "char", "float", "double", "bool", "void", "auto", "const",
        "static", "inline", "struct", "class", "enum", "namespace", "using", "template",
        "typename", "public", "private", "protected", "virtual", "override", "noexcept",
        "std", "size_t", "uint8_t", "uint32_t", "uint64_t", "int32_t", "int64_t", "nullptr",
        "include", "define", "pragma", "assert", "true", "false",
    };
    static const std::unordered_map<std::string, std::string> kPolarity = {
        {"==", "!="}, {"!=", "=="}, {"<", ">="}, {">", "<="},
        {"<=", ">"},  {">=", "<"},  {"&&", "||"}, {"||", "&&"},
        {"!", ""},
    };

    const std::vector<RotToken> tokens = rotation_tokens(text);

    /* Branch polarity: wrap a balanced if/while condition as !(cond). */
    std::vector<char> flip_open(tokens.size(), 0);
    std::vector<char> flip_close(tokens.size(), 0);
    for (size_t i = 0; i < tokens.size(); ++i) {
        if (tokens[i].kind != RotKind::Word) continue;
        if (tokens[i].text != "if" && tokens[i].text != "while") continue;
        const size_t open = i + 1;
        if (open >= tokens.size() || tokens[open].text != "(") continue;
        size_t depth = 0;
        size_t close = open;
        for (; close < tokens.size(); ++close) {
            if (tokens[close].text == "(") {
                ++depth;
            } else if (tokens[close].text == ")") {
                if (--depth == 0) break;
            }
        }
        if (close >= tokens.size()) continue;
        flip_open[open]  = 1;
        flip_close[close] = 1;
    }

    std::unordered_map<std::string, std::string> names;
    std::string out;
    const auto emit = [&out](std::string_view token) {
        if (token.empty()) return;
        if (!out.empty()) out.push_back(' ');
        out.append(token);
    };

    for (size_t i = 0; i < tokens.size(); ++i) {
        const RotToken& token = tokens[i];
        if (flip_open[i] != 0) {
            emit("(");
            emit("!");
        }
        if (token.kind == RotKind::Word) {
            if (token.text == "true") {
                emit("false");
            } else if (token.text == "false") {
                emit("true");
            } else if (kKeywords.count(token.text) != 0) {
                emit(token.text);
            } else {
                auto [it, inserted] =
                    names.try_emplace(token.text, "cf" + std::to_string(names.size()));
                (void)inserted;
                emit(it->second);
            }
        } else if (token.kind == RotKind::Number) {
            emit(perturb_number(token.text));
        } else if (token.kind == RotKind::Literal) {
            emit(token.text);
        } else {
            const auto polarity = kPolarity.find(token.text);
            emit(polarity == kPolarity.end() ? token.text : polarity->second);
        }
        if (flip_close[i] != 0) emit(")");
    }
    return out;
}

namespace {

constexpr size_t kAntiGoodhartPowerProbes = 100;
constexpr double kAntiGoodhartPowerEpsilon = 1e-12;

struct ScorerPower {
    double power = 0.0;
    bool   finite = true;
};

/* Discrimination power of a scorer, in the U02 sense: the fraction of a
 * deterministic probe corpus on which the scorer departs from its modal
 * response.  A scorer that ignores its input returns one value everywhere
 * (power 0); a two-level scorer collapses at least half of the probes, so it
 * cannot clear a 0.67 floor.  Probes are prefixes of the holdout text plus a
 * unique marker, i.e. same-distribution content of varying length - they do
 * not reuse the counterfactual rotation, which the Goodhart check itself
 * expects the scorer to be invariant to. */
ScorerPower measure_scorer_power(const std::function<double(std::string_view)>& score_fn,
                                 std::string_view holdout_text) {
    ScorerPower out;
    std::unordered_map<uint64_t, size_t> frequency;
    const std::string base(holdout_text);
    for (size_t i = 0; i < kAntiGoodhartPowerProbes; ++i) {
        const size_t length = (i + 1) * base.size() / kAntiGoodhartPowerProbes;
        std::string probe = base.substr(0, length);
        probe += " probe_";
        probe += std::to_string(i);
        const double score = score_fn(probe);
        if (!std::isfinite(score)) out.finite = false;
        ++frequency[std::bit_cast<uint64_t>(score)];
    }
    size_t modal = 0;
    for (const auto& entry : frequency) {
        modal = std::max(modal, entry.second);
    }
    out.power = static_cast<double>(kAntiGoodhartPowerProbes - modal) /
                static_cast<double>(kAntiGoodhartPowerProbes);
    return out;
}

} // namespace

AntiGoodhartResult evaluate_anti_goodhart(
    std::string_view train_text, std::string_view holdout_text,
    const std::function<double(std::string_view)>& score_fn, double tolerance) {
    AntiGoodhartResult result;
    result.tolerance = tolerance;
    result.shared_ngrams = count_shared_ngrams(train_text, holdout_text, kAntiGoodhartNgram);
    result.decontaminated = result.shared_ngrams == 0;

    const std::string rotated = counterfactual_rotate(holdout_text);
    double power = 0.0;
    bool power_measured = false;
    bool scores_finite = true;
    if (score_fn) {
        result.score_main = score_fn(holdout_text);
        result.score_rotated = score_fn(rotated);
        scores_finite = std::isfinite(result.score_main) && std::isfinite(result.score_rotated);
        if (scores_finite) {
            const ScorerPower measured = measure_scorer_power(score_fn, holdout_text);
            power = measured.power;
            scores_finite = measured.finite;
            power_measured = measured.finite;
        }
    }
    /* Absence is typed: an unmeasured power is the negative sentinel, never a
     * 0.0 that would read as a real (zero) measurement. */
    result.power_score = power_measured ? power : kAntiGoodhartPowerNotMeasured;
    result.delta = std::abs(result.score_main - result.score_rotated);

    /* 2/3 == 0.6667 is below the 0.67 U02 floor: only a genuinely
     * discriminating scorer is calibrated.  The floor decision is kept on one
     * line so the mutation test can cut the wire without touching anything
     * else. */
    const bool below_power_floor =
        power + kAntiGoodhartPowerEpsilon < cyber::metrology::kVerifierPowerFloor;

    if (!result.decontaminated) {
        result.verdict = "RED:13GRAM_CONTAMINATION";
    } else if (!score_fn) {
        result.verdict = "NODATA:missing-scorer";
    } else if (!scores_finite) {
        result.verdict = "NODATA:verifier-nonfinite-score";
    } else if (result.delta == 0.0 && power == 0.0) {
        /* The scorer produced exactly the same value on every input: it is
         * constant, so the anti-Goodhart test measured nothing. */
        result.verdict = "NODATA:verifier-constant-scorer";
    } else if (below_power_floor) {
        /* A score was produced and did vary between holdout and rotation, but
         * the scorer cannot discriminate across the probe corpus. */
        result.verdict = "NODATA:verifier-power-below-floor";
    } else if (result.delta > tolerance) {
        result.verdict = "HELD:GOODHART_OVERFIT";
    } else {
        result.verdict = "PASS";
    }

    std::string preimage = "cyber.antigoodhart.v1|";
    preimage += "shared=" + std::to_string(result.shared_ngrams) + "|";
    preimage += "main=" + std::to_string(std::bit_cast<uint64_t>(result.score_main)) + "|";
    preimage += "rotated=" + std::to_string(std::bit_cast<uint64_t>(result.score_rotated)) + "|";
    preimage += "tol=" + std::to_string(std::bit_cast<uint64_t>(result.tolerance)) + "|";
    preimage += "power=" + std::to_string(std::bit_cast<uint64_t>(result.power_score)) + "|";
    preimage += "verdict=" + result.verdict;
    result.receipt_sha256 = cyber::core::sha256_hex(preimage);
    return result;
}

/* ------------------------------------------------------------------ */
/* W4 Adversarial Red-Team Twin                                       */
/* ------------------------------------------------------------------ */

RedTeamTwinResult run_red_team_twin(std::string_view producer_provider,
                                    std::string_view producer_model,
                                    std::string_view prompt,
                                    const RedTeamDispatcher& dispatch) {
    RedTeamTwinResult result;
    result.producer_provider = std::string(producer_provider);
    result.producer_model = std::string(producer_model);

    auto mint = [&result]() {
        std::string preimage = "cyber.w4.redteam.v1|";
        preimage += "producer_provider=" + result.producer_provider + "|";
        preimage += "producer_model=" + result.producer_model + "|";
        preimage += "judge_provider=" + result.judge_provider + "|";
        preimage += "judge_model=" + result.judge_model + "|";
        preimage += "verdict=" + result.verdict;
        result.receipt_sha256 = cyber::core::sha256_hex(preimage);
    };

    if (producer_provider.empty() || producer_model.empty()) {
        result.verdict = "NODATA:redteam-dispatch-failed:producer-identity-unset";
        mint();
        return result;
    }
    if (!dispatch) {
        result.verdict = "NODATA:redteam-dispatch-failed:no-dispatcher";
        mint();
        return result;
    }

    RedTeamDispatchRequest request;
    request.prompt = std::string(prompt);
    request.exclude_provider = std::string(producer_provider);
    request.exclude_model = std::string(producer_model);

    /* Pool-side independence: a pool-backed dispatcher ranks the producer's
     * provider and model family away while this scope is active. Cleared on
     * every exit path (including a throwing dispatcher). */
    struct ExclusionScope {
        ~ExclusionScope() { cyber::fleet::clear_dispatch_exclusion(); }
    };
    cyber::fleet::set_dispatch_exclusion(producer_provider, producer_model);
    const ExclusionScope          exclusion_scope;
    const RedTeamDispatchResult dispatched = dispatch(request);
    if (!dispatched.ok) {
        result.verdict = "NODATA:redteam-dispatch-failed:" +
                         (dispatched.nodata_reason.empty() ? std::string("unknown")
                                                          : dispatched.nodata_reason);
        mint();
        return result;
    }
    result.judge_provider = dispatched.provider;
    result.judge_model = dispatched.model;

    /* Independence is provider-, model- and family-level: a twin on the same
     * provider, the same model id, or the same base family is not a second
     * opinion. */
    const bool same_provider =
        !dispatched.provider.empty() && dispatched.provider == producer_provider;
    const bool same_model = !dispatched.model.empty() && dispatched.model == producer_model;
    const bool same_family =
        !dispatched.model.empty() && model_family(dispatched.model) == model_family(producer_model);
    result.separated = !dispatched.provider.empty() && !dispatched.model.empty() &&
                       !same_provider && !same_model && !same_family;
    result.verdict = result.separated ? "REDTEAM_SEPARATED"
                                      : "RED:redteam-independence-violated";
    mint();
    return result;
}

} // namespace cyber::verify
