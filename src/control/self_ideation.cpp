#include "cyber/self_ideation.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <map>
#include <sstream>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <utility>

#include "cyber/core.hpp"

namespace cyber::invent {

/* ============================================================================
 * Scale and operator vocabulary
 * ========================================================================== */

const char* scale_name(Scale scale) noexcept {
    switch (scale) {
        case Scale::Plane:     return "Plane";
        case Scale::Plan:      return "Plan";
        case Scale::Section:   return "Section";
        case Scale::Component: return "Component";
        case Scale::Module:    return "Module";
        case Scale::File:      return "File";
        case Scale::Class:     return "Class";
        case Scale::Function:  return "Function";
        case Scale::Symbol:    return "Symbol";
        case Scale::Field:     return "Field";
        case Scale::ConfigKey: return "ConfigKey";
        case Scale::Route:     return "Route";
        case Scale::Table:     return "Table";
    }
    return "Unknown";
}

int scale_rank(Scale scale) noexcept {
    // The enum order is the decomposition order (documented in the header).
    return static_cast<int>(scale);
}

Scale scale_for_node_kind(arch::NodeKind kind) noexcept {
    switch (kind) {
        case arch::NodeKind::Plane:       return Scale::Plane;
        case arch::NodeKind::Plan:        return Scale::Plan;
        case arch::NodeKind::Requirement: return Scale::Plan;
        case arch::NodeKind::Goal:        return Scale::Plan;
        case arch::NodeKind::Component:   return Scale::Component;
        case arch::NodeKind::Capability:  return Scale::Component;
        case arch::NodeKind::Section:     return Scale::Section;
        case arch::NodeKind::WorkItem:    return Scale::Section;
        case arch::NodeKind::Module:      return Scale::Module;
        case arch::NodeKind::Namespace:   return Scale::Module;
        case arch::NodeKind::SourceUnit:  return Scale::File;
        case arch::NodeKind::Class:       return Scale::Class;
        case arch::NodeKind::Enum:        return Scale::Class;
        case arch::NodeKind::Struct:      return Scale::Class;
        case arch::NodeKind::Trait:       return Scale::Class;
        case arch::NodeKind::Function:    return Scale::Function;
        case arch::NodeKind::Test:        return Scale::Function;
        case arch::NodeKind::Macro:       return Scale::Function;
        case arch::NodeKind::Symbol:      return Scale::Symbol;
        case arch::NodeKind::Receipt:     return Scale::Symbol;
        case arch::NodeKind::Field:       return Scale::Field;
        case arch::NodeKind::Invariant:   return Scale::Field;
        case arch::NodeKind::ConfigKey:   return Scale::ConfigKey;
        case arch::NodeKind::Route:       return Scale::Route;
        case arch::NodeKind::Table:       return Scale::Table;
    }
    return Scale::Component;
}

bool is_macro_scale(Scale scale) noexcept {
    return scale == Scale::Plane || scale == Scale::Plan || scale == Scale::Component ||
           scale == Scale::Section;
}

bool is_file_scale(Scale scale) noexcept {
    return scale == Scale::Module || scale == Scale::File;
}

bool is_class_scale(Scale scale) noexcept { return scale == Scale::Class || scale == Scale::Table; }

bool is_unit_scale(Scale scale) noexcept {
    return scale == Scale::Function || scale == Scale::Symbol || scale == Scale::Field ||
           scale == Scale::ConfigKey || scale == Scale::Route;
}

const char* operator_name(Operator op) noexcept {
    switch (op) {
        case Operator::Invert:     return "INVERT";
        case Operator::Generalize: return "GENERALIZE";
        case Operator::Analogize:  return "ANALOGIZE";
        case Operator::Combine:    return "COMBINE";
        case Operator::Remove:     return "REMOVE";
        case Operator::Scale:      return "SCALE";
        case Operator::CloseLoop:  return "CLOSE-LOOP";
    }
    return "UNKNOWN";
}

namespace {

namespace fs = std::filesystem;

// Fixed scoring weights (documented in the header).
constexpr double kNoveltyWeight = 0.45;
constexpr double kValueWeight = 0.30;
constexpr double kFeasibilityWeight = 0.25;

double round6(double v) { return std::round(v * 1e6) / 1e6; }

double clamp01(double v) {
    if (v < 0.0) return 0.0;
    if (v > 1.0) return 1.0;
    return v;
}

std::string trim(std::string s) {
    const std::size_t first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const std::size_t last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}

bool is_stopword(std::string_view w) {
    static constexpr std::string_view kStop[] = {
        "the",  "and",  "for",  "with", "that", "this", "from", "into", "are",  "was",
        "not",  "but",  "its",  "can",  "all",  "any",  "per",  "via",  "use",  "using",
        "one",  "two",  "new",  "add",  "make", "must", "should", "will", "when", "then",
        "than", "each", "has",  "have", "been", "only", "also", "more", "most", "such",
        "same", "other", "over", "under", "target", "file", "test", "plan", "node", "seed",
        "candidate", "gap"};
    for (const std::string_view s : kStop) {
        if (s == w) return true;
    }
    return false;
}

// Lowercase alphanumeric tokens, length >= 3, stopwords removed, sorted unique.
std::vector<std::string> tokenize(std::string_view text) {
    std::vector<std::string> out;
    std::string cur;
    const auto flush = [&]() {
        if (cur.size() >= 3 && !is_stopword(cur)) out.push_back(cur);
        cur.clear();
    };
    for (const char ch : text) {
        const unsigned char uc = static_cast<unsigned char>(ch);
        if (std::isalnum(uc) != 0) {
            cur.push_back(static_cast<char>(std::tolower(uc)));
        } else {
            flush();
        }
    }
    flush();
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

double jaccard(const std::vector<std::string>& a, const std::vector<std::string>& b) {
    if (a.empty() || b.empty()) return 0.0;
    std::size_t inter = 0;
    std::size_t i = 0;
    std::size_t j = 0;
    while (i < a.size() && j < b.size()) {
        if (a[i] == b[j]) {
            ++inter;
            ++i;
            ++j;
        } else if (a[i] < b[j]) {
            ++i;
        } else {
            ++j;
        }
    }
    const std::size_t uni = a.size() + b.size() - inter;
    if (uni == 0) return 0.0;
    return static_cast<double>(inter) / static_cast<double>(uni);
}

/* Plan signatures are long (headings from multi-hundred-KB plans) and
 * ideation measures every candidate against all of them. Tokenizing each
 * signature per candidate made a 19k-seed run quadratic in corpus text; the
 * prepared index tokenizes each signature once and posts its tokens. */
struct PreparedSignatures {
    std::vector<std::string> raw;
    std::vector<std::vector<std::string>> tokens;
    std::unordered_map<std::string, std::vector<std::size_t>> postings;
    mutable std::unordered_map<std::string, std::vector<std::size_t>> scope_cache;
    mutable std::unordered_map<std::string, bool> exists_cache;

    explicit PreparedSignatures(const std::vector<std::string>& sigs) : raw(sigs) {
        tokens.reserve(raw.size());
        for (std::size_t i = 0; i < raw.size(); ++i) {
            tokens.push_back(tokenize(raw[i]));
            for (const std::string& tok : tokens.back()) postings[tok].push_back(i);
        }
    }

    std::size_t size() const { return raw.size(); }

    const std::vector<std::size_t>& all_indices() const {
        auto it = scope_cache.find("all");
        if (it != scope_cache.end()) return it->second;
        std::vector<std::size_t> out(raw.size());
        for (std::size_t i = 0; i < raw.size(); ++i) out[i] = i;
        return scope_cache.emplace("all", std::move(out)).first->second;
    }

    const std::vector<std::size_t>& cached_scope(
        const std::string& key,
        const std::function<bool(const std::string&)>& match) const {
        auto it = scope_cache.find(key);
        if (it != scope_cache.end()) return it->second;
        std::vector<std::size_t> out;
        for (std::size_t i = 0; i < raw.size(); ++i) {
            if (match(raw[i])) out.push_back(i);
        }
        return scope_cache.emplace(key, std::move(out)).first->second;
    }

    const std::vector<std::size_t>& scope_for(const Candidate& c) const {
        if (is_macro_scale(c.scale)) return all_indices();
        if (!c.plan.empty()) {
            const std::string prefix = c.plan + "-";
            const auto& m = cached_scope("p:" + c.plan, [&prefix](const std::string& sig) {
                return sig.rfind(prefix, 0) == 0;
            });
            if (!m.empty()) return m;
        }
        if (!c.target_file.empty()) {
            const std::string stem = fs::path(c.target_file).stem().string();
            if (!stem.empty()) {
                const auto& m = cached_scope("f:" + stem, [&stem](const std::string& sig) {
                    return sig.find(stem) != std::string::npos;
                });
                if (!m.empty()) return m;
            }
        }
        return all_indices();
    }
};

bool path_exists_cached(const PreparedSignatures& prep, const std::string& path) {
    auto it = prep.exists_cache.find(path);
    if (it != prep.exists_cache.end()) return it->second;
    std::error_code ec;
    const bool exists = fs::exists(fs::path(path), ec) && !ec;
    prep.exists_cache.emplace(path, exists);
    return exists;
}

struct NearestSignature {
    double jaccard = -1.0;
    std::string text;
};

NearestSignature nearest_signature(const PreparedSignatures& prep,
                                   const std::vector<std::string>& text,
                                   const std::vector<std::size_t>* scope) {
    NearestSignature out;
    if (prep.raw.empty()) return out;
    if (scope != nullptr && scope->empty()) return out;
    const bool subset = scope != nullptr && scope->size() != prep.raw.size();
    if (text.empty()) {
        out.jaccard = 0.0;
        out.text = subset ? prep.raw[(*scope)[0]] : prep.raw[0];
        return out;
    }
    if (subset) {
        for (const std::size_t idx : *scope) {
            const double j = jaccard(text, prep.tokens[idx]);
            if (j > out.jaccard) {
                out.jaccard = j;
                out.text = prep.raw[idx];
            }
        }
        return out;
    }
    std::vector<std::uint32_t> counts(prep.raw.size(), 0);
    std::vector<std::size_t> touched;
    for (const std::string& tok : text) {
        const auto it = prep.postings.find(tok);
        if (it == prep.postings.end()) continue;
        for (const std::size_t idx : it->second) {
            if (counts[idx] == 0) touched.push_back(idx);
            ++counts[idx];
        }
    }
    if (touched.empty()) {
        out.jaccard = 0.0;
        out.text = prep.raw[0];
        return out;
    }
    std::sort(touched.begin(), touched.end());
    for (const std::size_t idx : touched) {
        const double inter = static_cast<double>(counts[idx]);
        const double uni = static_cast<double>(text.size() + prep.tokens[idx].size()) - inter;
        const double j = uni > 0.0 ? inter / uni : 0.0;
        if (j > out.jaccard) {
            out.jaccard = j;
            out.text = prep.raw[idx];
        }
    }
    return out;
}

double novelty_measured_prepared(const std::string& text, const PreparedSignatures& prep,
                                 const std::vector<std::size_t>& scope, bool* measured) {
    *measured = !scope.empty();
    if (scope.empty()) return 0.0;
    const std::vector<std::string> tokens = tokenize(text);
    if (tokens.empty()) return 0.0;
    const NearestSignature nearest = nearest_signature(prep, tokens, &scope);
    const double max_j = std::max(0.0, nearest.jaccard);
    return round6(clamp01(1.0 - max_j));
}

std::string fmt6(double v) {
    std::ostringstream os;
    os << std::fixed << std::setprecision(6) << v;
    return os.str();
}

std::string join(const std::vector<std::string>& parts, std::string_view sep) {
    std::ostringstream os;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i != 0) os << sep;
        os << parts[i];
    }
    return os.str();
}

std::string slug(const std::string& text, std::size_t max_tokens = 4) {
    const std::vector<std::string> toks = tokenize(text);
    std::vector<std::string> take;
    for (const std::string& t : toks) {
        if (take.size() >= max_tokens) break;
        take.push_back(t);
    }
    if (take.empty()) return "topic";
    return join(take, "-");
}

std::string upper_tag(const std::string& text) {
    std::string out;
    for (const char ch : text) {
        const unsigned char uc = static_cast<unsigned char>(ch);
        if (std::isalnum(uc) != 0) {
            out.push_back(static_cast<char>(std::toupper(uc)));
        } else {
            out.push_back('_');
        }
    }
    return out.empty() ? std::string("IDEA") : out;
}

// Case/separator-insensitive scale name lookup. An unknown or empty name is
// Scale::Symbol: a proposal without an explicit scale is treated as a unit.
Scale scale_from_name(const std::string& name) {
    const auto normalize = [](const std::string& text) {
        std::string out;
        for (const char ch : text) {
            const unsigned char uc = static_cast<unsigned char>(ch);
            if (std::isalnum(uc) != 0) out.push_back(static_cast<char>(std::tolower(uc)));
        }
        return out;
    };
    const std::string wanted = normalize(name);
    if (!wanted.empty()) {
        for (const Scale s : kAllScales) {
            if (normalize(scale_name(s)) == wanted) return s;
        }
    }
    return Scale::Symbol;
}

std::string make_id(std::string_view prefix, const std::string& key) {
    return std::string(prefix) + cyber::core::sha256_hex(key).substr(0, 12);
}

bool valid_line(const std::string& line) {
    if (line.empty()) return false;
    for (const char c : line) {
        if (std::isdigit(static_cast<unsigned char>(c)) == 0) return false;
    }
    return true;
}

std::string attr_of(const arch::Node& node, std::string_view key) {
    const auto it = node.attrs.find(key);
    return it == node.attrs.end() ? std::string{} : it->second;
}

const arch::Node* find_node(const std::vector<arch::Node>& nodes, const std::string& id) {
    for (const arch::Node& n : nodes) {
        if (n.id == id) return &n;
    }
    return nullptr;
}

void sort_seeds(std::vector<Seed>& seeds) {
    std::sort(seeds.begin(), seeds.end(), [](const Seed& a, const Seed& b) {
        if (a.id != b.id) return a.id < b.id;
        return a.text < b.text;
    });
}

std::string line_from_evidence(const std::string& evidence) {
    const std::size_t pos = evidence.find_last_of(':');
    if (pos == std::string::npos || pos + 1 >= evidence.size()) return {};
    const std::string tail = evidence.substr(pos + 1);
    // Accept `path:77` and `path:77`` but never `MAG:N1` or `register:REQ-1`.
    std::size_t digits = 0;
    while (digits < tail.size() && std::isdigit(static_cast<unsigned char>(tail[digits])) != 0) {
        ++digits;
    }
    if (digits == 0) return {};
    for (std::size_t i = digits; i < tail.size(); ++i) {
        if (std::isalnum(static_cast<unsigned char>(tail[i])) != 0) return {};
    }
    return tail.substr(0, digits);
}

Operator primary_operator(const Seed& s) {
    if (s.kind == "gap") return Operator::CloseLoop;
    if (s.kind == "invariant") return Operator::Invert;
    if (s.kind == "capability") return Operator::Analogize;
    if (s.kind == "failure") return Operator::Remove;
    if (s.kind == "prompt-theme") return Operator::Generalize;
    // Unknown kind: state the assumption explicitly rather than guess a theme.
    return Operator::Invert;
}

std::string seed_label(const Seed& s) { return s.text.empty() ? s.id : s.text; }

std::string title_for(Operator op, const std::vector<const Seed*>& parents) {
    const Seed& a = *parents.front();
    switch (op) {
        case Operator::Invert:     return "Invert assumption: " + seed_label(a);
        case Operator::Generalize: return "Generalize mechanism: " + seed_label(a);
        case Operator::Analogize: {
            const std::string tag = a.evidence.empty() ? std::string("workspace") : a.evidence;
            return "Analogize from " + tag + ": " + seed_label(a);
        }
        case Operator::Combine: {
            const Seed& b = *parents[1];
            return "Combine: " + seed_label(a) + " + " + seed_label(b);
        }
        case Operator::Remove:    return "Remove dependency: " + seed_label(a);
        case Operator::Scale:     return "Scale 10x: " + seed_label(a);
        case Operator::CloseLoop: return "Close loop: " + seed_label(a);
    }
    return "Idea: " + seed_label(a);
}

std::string thesis_for(Operator op, const std::vector<const Seed*>& parents) {
    const Seed& a = *parents.front();
    const std::string where = a.target_file.empty()
                                  ? (a.plane.empty() ? std::string("the harness") : a.plane)
                                  : a.target_file;
    switch (op) {
        case Operator::Invert:
            return "The implicit assumption behind '" + seed_label(a) +
                   "' is that it holds. Reverse it: design and measure the failing branch in " +
                   where + " before trusting the claim.";
        case Operator::Generalize:
            return "Lift the specific observation '" + seed_label(a) +
                   "' into a general mechanism in " + where +
                   ", so the next instance is handled without a human naming it.";
        case Operator::Analogize:
            return "Map the mechanism tagged '" +
                   (a.evidence.empty() ? std::string("workspace") : a.evidence) + "' onto " + where +
                   ". Only the concept is borrowed; no code is copied, and rights stay default-deny.";
        case Operator::Combine: {
            const Seed& b = *parents[1];
            return "Fuse '" + seed_label(a) + "' with '" + seed_label(b) +
                   "': the shared failure mode is addressed once in " + where + ".";
        }
        case Operator::Remove:
            return "Drop the assumption or dependency that made '" + seed_label(a) +
                   "' fail, then re-measure " + where + " without it.";
        case Operator::Scale:
            return "What breaks at 10x for '" + seed_label(a) +
                   "'? Make the 10x limit explicit and measure where " + where + " saturates.";
        case Operator::CloseLoop:
            return "Turn the open observation '" + seed_label(a) +
                   "' into a measured control in " + where +
                   ": observe, compare to a control, and only then claim.";
    }
    return "Proposal for " + where;
}

std::vector<std::string> assumptions_for(Operator op, const std::vector<const Seed*>& parents) {
    const Seed& a = *parents.front();
    std::vector<std::string> out;
    out.push_back("the observation '" + seed_label(a) +
                  "' is still open and not closed by an existing receipt");
    out.push_back("a change at '" +
                  (a.target_file.empty() ? std::string("the named plane") : a.target_file) +
                  "' can move the acceptance metric without regressing the baseline");
    switch (op) {
        case Operator::Invert:
            out.push_back("the inverted branch is reachable in the shipped binary, not only in a unit test");
            break;
        case Operator::Analogize:
            out.push_back("the source theme is a concept only and its licence class permits a clean-room reimplementation");
            break;
        case Operator::Combine:
            out.push_back("the two seeds share one root cause rather than two independent ones");
            break;
        case Operator::Scale:
            out.push_back("the 10x workload fits the AVX2 baseline and the 256M daemon envelope");
            break;
        default:
            out.push_back("the acceptance test can run deterministically inside the sandbox");
            break;
    }
    return out;
}

std::string acceptance_test_for(const Candidate& c, const Seed& primary) {
    const std::string subject =
        !c.target_symbol.empty()
            ? c.target_symbol
            : (!c.target_file.empty() ? fs::path(c.target_file).stem().string()
                                      : slug(primary.text, 2));
    const std::string where = c.target_file.empty() ? subject : c.target_file;
    const std::string tag = upper_tag(slug(subject, 2));

    if (is_macro_scale(c.scale)) {
        return "metric=cut-wire CW_" + tag + " fires when " + where +
               " regresses; control=the same binary with the candidate disabled; "
               "threshold=0 fires on the control and >=1 on the candidate";
    }
    if (is_file_scale(c.scale)) {
        return "metric=compile and test of " + where +
               "; control=HEAD without the patch; threshold=compiles -Werror clean and the owning test binary passes";
    }
    if (is_class_scale(c.scale)) {
        return "metric=invariant INV_" + tag + " holds for every constructed " + subject +
               "; control=the invariant on HEAD; threshold=holds for all instances and a deliberate mutant violates it";
    }
    // Unit scale: a unit test or an exact behavioural check needs a target.
    if (c.target_file.empty() && c.target_symbol.empty()) return {};
    return "metric=unit test for exact expected outputs of " + subject +
           "; control=HEAD without the patch; threshold=all N cases pass and a mutant is killed";
}

double novelty_measured(const std::string& text, const std::vector<std::string>& sigs,
                        bool* measured) {
    *measured = !sigs.empty();
    if (sigs.empty()) return 0.0;
    const std::vector<std::string> tokens = tokenize(text);
    if (tokens.empty()) return 0.0;
    double max_j = 0.0;
    for (const std::string& sig : sigs) {
        max_j = std::max(max_j, jaccard(tokens, tokenize(sig)));
    }
    return round6(clamp01(1.0 - max_j));
}

std::string target_area(const Candidate& c) {
    if (!c.target_file.empty()) {
        const fs::path p(c.target_file);
        const std::string parent = p.parent_path().generic_string();
        return parent.empty() ? std::string(".") : parent;
    }
    if (!c.target_symbol.empty()) return c.target_symbol;
    return slug(c.title, 2);
}

std::string full_title_key(const std::string& title);

std::string candidate_target_signature(const Candidate& c) {
    const std::string line =
        c.target_line == "NODATA:line-unresolved" ? std::string{} : c.target_line;
    std::string sig = c.target_file + "|" + c.target_symbol + "|" + line + "|" + c.enclosing;
    /* A macro proposal has no target fields, so without a title component every
     * macro idea shares one "|||" signature.  The full title key keeps short
     * numeric tokens, so "Macro architecture idea 0" and "... idea 1" stay
     * distinct where a four-token slug would collide. */
    if (c.target_file.empty() && c.target_symbol.empty()) {
        sig += "|" + full_title_key(c.title);
    }
    return sig;
}

// Normalized identity of the target a candidate acts on. Cosmetic path noise
// (surrounding whitespace, "./" prefixes, "a//b", Windows separators) must not
// split one target into two identities. A missing target stays empty - never
// "." or "/" - so an absent target is typed absence, not a fake location.
std::string normalized_target_file(const std::string& file) {
    std::string text = trim(file);
    if (text.empty()) return {};
    std::replace(text.begin(), text.end(), '\\', '/');
    const std::string out = fs::path(text).lexically_normal().generic_string();
    return out == "." ? std::string{} : out;
}

// Full normalized title identity: every alphanumeric run, lowercased and
// dash-joined. Unlike slug() it neither drops short runs nor stops after four
// tokens, so two macro ideas that share a prefix ("Macro architecture idea 0"
// vs "... 1") stay distinct.
std::string full_title_key(const std::string& title) {
    std::string out;
    bool pending_dash = false;
    for (const char ch : title) {
        const unsigned char uc = static_cast<unsigned char>(ch);
        if (std::isalnum(uc) != 0) {
            if (pending_dash && !out.empty()) out.push_back('-');
            pending_dash = false;
            out.push_back(static_cast<char>(std::tolower(uc)));
        } else {
            pending_dash = true;
        }
    }
    return out.empty() ? std::string("topic") : out;
}

// Identity of an idea for pool dedupe. It keys on the REAL target - the
// normalized target file and symbol - never on the title: two proposals for the
// same target are one idea no matter how they are titled. A macro/architecture
// proposal has no target at all, so the FULL normalized title is used ONLY
// then, keeping distinct empty-target ideas from colliding on one "target||"
// key (or on a shared four-token slug).
std::string candidate_dedupe_key(const Candidate& c) {
    const std::string file = normalized_target_file(c.target_file);
    const std::string symbol = trim(c.target_symbol);
    if (file.empty() && symbol.empty()) return "macro|" + full_title_key(c.title);
    return "target|" + file + "|" + symbol;
}

std::string seed_target_signature(const Seed& s) {
    return s.target_file + "|" + s.target_symbol + "|" +
           (valid_line(s.target_line) ? s.target_line : std::string{}) + "|" + s.enclosing;
}

double feasibility_score(const Candidate& c, const PreparedSignatures& prep) {
    double f = 0.0;
    if (!c.target_file.empty()) {
        const bool exists = path_exists_cached(prep, c.target_file);
        f += exists ? 0.45 : 0.15;
    }
    if (!c.target_symbol.empty()) f += 0.15;
    int parts = 0;
    if (c.acceptance_test.find("metric=") != std::string::npos) ++parts;
    if (c.acceptance_test.find("control=") != std::string::npos) ++parts;
    if (c.acceptance_test.find("threshold=") != std::string::npos) ++parts;
    f += 0.10 * static_cast<double>(parts);
    if (!c.plane.empty()) f += 0.05;
    if (!c.plan.empty()) f += 0.05;
    return round6(clamp01(f));
}

double value_score(const std::vector<const Seed*>& parents) {
    if (parents.empty()) return 0.0;
    double weight = 0.0;
    std::size_t with_evidence = 0;
    for (const Seed* s : parents) {
        weight += static_cast<double>(s->weight);
        if (!s->evidence.empty()) ++with_evidence;
    }
    const double weight_factor = std::min(1.0, weight / 6.0);
    const double evidence_factor =
        static_cast<double>(with_evidence) / static_cast<double>(parents.size());
    const double multi_factor = std::min(1.0, static_cast<double>(parents.size()) / 2.0);
    return round6(clamp01(0.60 * weight_factor + 0.25 * evidence_factor + 0.15 * multi_factor));
}

void cross_critique_prepared(Candidate& candidate, const PreparedSignatures& prep);

Candidate make_candidate(Operator op, const std::vector<const Seed*>& parents,
                         const PreparedSignatures& prep) {
    Candidate c;
    c.operator_name = operator_name(op);
    c.origin = "template_fallback";
    const Seed& primary = *parents.front();
    c.scale = primary.scale;
    c.target_file = primary.target_file;
    c.target_symbol = primary.target_symbol;
    c.target_line = valid_line(primary.target_line) ? primary.target_line
                                                   : std::string("NODATA:line-unresolved");
    c.enclosing = primary.enclosing;
    c.plane = primary.plane;
    c.plan = primary.plan;
    for (const Seed* p : parents) c.parent_seeds.push_back(p->id);
    std::sort(c.parent_seeds.begin(), c.parent_seeds.end());
    c.parent_seeds.erase(std::unique(c.parent_seeds.begin(), c.parent_seeds.end()),
                         c.parent_seeds.end());
    c.title = title_for(op, parents);
    c.thesis = thesis_for(op, parents);
    c.assumptions = assumptions_for(op, parents);
    c.acceptance_test = acceptance_test_for(c, primary);

    bool measured = false;
    const std::vector<std::size_t>& scope = prep.scope_for(c);
    c.novelty = novelty_measured_prepared(c.title + " " + c.thesis, prep, scope, &measured);
    c.feasibility = feasibility_score(c, prep);
    c.value = value_score(parents);
    c.score = round6(kNoveltyWeight * c.novelty + kValueWeight * c.value +
                     kFeasibilityWeight * c.feasibility);
    c.verdict = measured ? "CANDIDATE" : "NODATA:no-plan-corpus";
    c.id = make_id("IDEA-", c.operator_name + "|" + scale_name(c.scale) + "|" +
                               join(c.parent_seeds, ",") + "|" + c.title);
    cross_critique_prepared(c, prep);
    return c;
}

std::string dedupe_key(const Candidate& c) {
    // A macro idea has no target signature, so its identity is the FULL title:
    // the token-joined title drops short tokens and would collapse
    // "Macro architecture idea 0" and "... 1" onto one "|||" key.
    const bool no_target = normalized_target_file(c.target_file).empty() &&
                           trim(c.target_symbol).empty();
    if (no_target) return "macro|" + full_title_key(c.title);
    return join(tokenize(c.title), " ") + "|" + candidate_target_signature(c);
}

bool better(const Candidate& a, const Candidate& b) {
    if (a.score != b.score) return a.score > b.score;
    return a.id < b.id;
}

std::vector<Candidate> dedupe_and_rank(std::vector<Candidate> in) {
    std::map<std::string, Candidate> best;
    for (const Candidate& c : in) {
        const std::string key = dedupe_key(c);
        const auto it = best.find(key);
        if (it == best.end() || better(c, it->second)) best[key] = c;
    }
    std::vector<Candidate> out;
    out.reserve(best.size());
    for (auto& entry : best) out.push_back(std::move(entry.second));
    std::sort(out.begin(), out.end(), better);
    return out;
}

// Append a typed reason, keeping every earlier one. Reasons are ';'-separated so
// a caller can match each with find().
void append_reason(std::string* nodata, const std::string& reason) {
    if (nodata == nullptr || reason.empty()) return;
    if (!nodata->empty()) *nodata += ";";
    *nodata += reason;
}

struct AcceptanceParts {
    std::string metric;
    std::string control;
    std::string threshold;
};

// Split "metric=...; control=...; threshold=..." into its named parts.
AcceptanceParts parse_acceptance(const std::string& text) {
    AcceptanceParts parts;
    std::size_t begin = 0;
    while (begin <= text.size()) {
        std::size_t end = text.find(';', begin);
        if (end == std::string::npos) end = text.size();
        const std::string part = trim(text.substr(begin, end - begin));
        const std::size_t eq = part.find('=');
        if (eq != std::string::npos) {
            const std::string key = trim(part.substr(0, eq));
            const std::string val = trim(part.substr(eq + 1));
            if (key == "metric") {
                parts.metric = val;
            } else if (key == "control") {
                parts.control = val;
            } else if (key == "threshold") {
                parts.threshold = val;
            }
        }
        if (end == text.size()) break;
        begin = end + 1;
    }
    return parts;
}

std::string acceptance_norm(const std::string& text) {
    std::string out;
    bool pending_space = false;
    for (const char ch : text) {
        const unsigned char uc = static_cast<unsigned char>(ch);
        if (std::isalnum(uc) != 0) {
            if (pending_space && !out.empty()) out.push_back(' ');
            pending_space = false;
            out.push_back(static_cast<char>(std::tolower(uc)));
        } else {
            pending_space = true;
        }
    }
    return out;
}

// A test that could not fail: no metric or threshold, no control, or a control
// that is the candidate itself (the metric, or the title).
bool acceptance_is_vacuous(const Candidate& c) {
    const std::string text = trim(c.acceptance_test);
    if (text.empty()) return true;
    const AcceptanceParts parts = parse_acceptance(text);
    if (parts.metric.empty() || parts.threshold.empty()) return true;
    if (parts.control.empty()) return true;
    const std::string control = acceptance_norm(parts.control);
    if (control == acceptance_norm(parts.metric)) return true;
    if (control == acceptance_norm(c.title)) return true;
    return false;
}

// Convert one proposal through the same measurement path as a template
// candidate. Returns false and sets `reason` when the proposal is rejected.
bool make_proposed_candidate(const ProposedIdea& idea, const std::vector<Seed>& seeds,
                             const PreparedSignatures& prep,
                             std::string& reason, Candidate& out) {
    Candidate c;
    c.operator_name = "PROPOSER";
    c.origin = trim(idea.origin).empty() ? std::string("llm_frontier") : trim(idea.origin);
    c.title = trim(idea.title);
    c.thesis = trim(idea.thesis);
    c.scale = scale_from_name(idea.scale);
    c.target_file = idea.target_file;
    c.target_symbol = idea.target_symbol;
    c.target_line = "NODATA:line-unresolved";
    c.acceptance_test = idea.acceptance_test;
    if (!trim(idea.rationale).empty()) c.assumptions.push_back(trim(idea.rationale));

    if (c.title.empty() || c.thesis.empty()) {
        reason = "NODATA:proposal:empty";
        return false;
    }
    if (acceptance_is_vacuous(c)) {
        reason = "NODATA:proposal:vacuous-acceptance";
        return false;
    }

    // Value is read from the seed the proposal targets, or from the proposal's
    // own fields when it names a new target.
    Seed synthetic;
    std::vector<const Seed*> parents;
    const Seed* match = nullptr;
    for (const Seed& s : seeds) {
        if ((!c.target_symbol.empty() && s.target_symbol == c.target_symbol) ||
            (!c.target_file.empty() && s.target_file == c.target_file)) {
            match = &s;
            break;
        }
    }
    if (match != nullptr) {
        parents.push_back(match);
        c.parent_seeds.push_back(match->id);
        c.plane = match->plane;
        c.plan = match->plan;
        c.enclosing = match->enclosing;
        if (valid_line(match->target_line)) c.target_line = match->target_line;
    } else {
        synthetic.id = "proposal:" + slug(c.title);
        synthetic.kind = "proposal";
        synthetic.text = c.thesis;
        synthetic.target_file = c.target_file;
        synthetic.target_symbol = c.target_symbol;
        synthetic.scale = c.scale;
        synthetic.evidence = trim(idea.rationale);
        synthetic.weight = 1;
        parents.push_back(&synthetic);
        c.parent_seeds.push_back(synthetic.id);
    }
    std::sort(c.parent_seeds.begin(), c.parent_seeds.end());
    c.parent_seeds.erase(std::unique(c.parent_seeds.begin(), c.parent_seeds.end()),
                         c.parent_seeds.end());

    bool measured = false;
    const std::vector<std::size_t>& scope = prep.scope_for(c);
    c.novelty = novelty_measured_prepared(c.title + " " + c.thesis, prep, scope, &measured);
    c.feasibility = feasibility_score(c, prep);
    c.value = value_score(parents);
    c.score = round6(kNoveltyWeight * c.novelty + kValueWeight * c.value +
                     kFeasibilityWeight * c.feasibility);
    c.verdict = measured ? "CANDIDATE" : "NODATA:no-plan-corpus";
    c.id = make_id("IDEA-", c.operator_name + "|" + scale_name(c.scale) + "|" +
                               join(c.parent_seeds, ",") + "|" + c.title);
    cross_critique_prepared(c, prep);
    if (c.verdict.rfind("NODATA:no-acceptance-test", 0) == 0 ||
        c.verdict.rfind("NODATA:test-unresolvable", 0) == 0) {
        reason = "NODATA:proposal:vacuous-acceptance";
        return false;
    }
    out = std::move(c);
    return true;
}

struct WorkItem {
    Operator op;
    std::vector<const Seed*> parents;
};

std::vector<WorkItem> build_work(const std::vector<Seed>& seeds) {
    std::vector<WorkItem> work;
    for (const Seed& s : seeds) {
        work.push_back({primary_operator(s), {&s}});
        if (s.weight >= 3) work.push_back({Operator::Scale, {&s}});
    }
    for (std::size_t i = 0; i + 1 < seeds.size(); i += 2) {
        work.push_back({Operator::Combine, {&seeds[i], &seeds[i + 1]}});
    }
    return work;
}

bool in_scope(const Candidate& parent, const Seed& s) {
    bool constrained = false;
    bool scope = false;
    if (!parent.plane.empty()) {
        constrained = true;
        if (s.plane == parent.plane) scope = true;
    }
    if (!parent.plan.empty()) {
        constrained = true;
        if (s.plan == parent.plan) scope = true;
    }
    if (!parent.target_file.empty()) {
        constrained = true;
        if (!s.target_file.empty() &&
            (s.target_file == parent.target_file ||
             parent.target_file.rfind(s.target_file, 0) == 0 ||
             s.target_file.rfind(parent.target_file, 0) == 0)) {
            scope = true;
        }
    }
    return constrained ? scope : true;
}

struct SeedPool {
    const std::vector<Seed>* seeds = nullptr;
    std::vector<std::string> target_sigs;
    std::vector<std::vector<const Seed*>> by_rank;

    explicit SeedPool(const std::vector<Seed>& in) : seeds(&in) {
        target_sigs.reserve(in.size());
        by_rank.resize(static_cast<std::size_t>(Scale::Table) + 1);
        for (const Seed& s : in) {
            target_sigs.push_back(seed_target_signature(s));
            const int rank = scale_rank(s.scale);
            if (rank >= 0 && static_cast<std::size_t>(rank) < by_rank.size()) {
                by_rank[static_cast<std::size_t>(rank)].push_back(&s);
            }
        }
    }

    const std::string& target_of(const Seed* s) const {
        return target_sigs[static_cast<std::size_t>(s - seeds->data())];
    }
};

// Recursively expand `node` with the nearest deeper in-scope seeds. Only the
// nearest scale present is used, so the tree follows the ladder Section ->
// File -> Class -> Function -> Symbol/Field (skipping absent scales).
std::size_t decompose(Candidate& node, const SeedPool& seed_pool,
                      const PreparedSignatures& prep, std::size_t depth,
                      std::size_t& budget, std::vector<std::string>& ancestors) {
    node.decomposition = "LEAF";
    if (budget == 0 || depth >= kMaxTreeDepth) return 0;
    // True leaves: nothing below them on the ladder. Function/Symbol still
    // decompose into Symbol/Field.
    if (node.scale == Scale::Field || node.scale == Scale::ConfigKey ||
        node.scale == Scale::Route || node.scale == Scale::Table) {
        return 0;
    }

    std::vector<const Seed*> picked;
    const std::string node_target = candidate_target_signature(node);
    const std::size_t start_rank = static_cast<std::size_t>(scale_rank(node.scale) + 1);
    for (std::size_t rank = start_rank; rank < seed_pool.by_rank.size(); ++rank) {
        for (const Seed* sp : seed_pool.by_rank[rank]) {
            const Seed& s = *sp;
            if (!in_scope(node, s)) continue;
            const std::string& target = seed_pool.target_of(sp);
            if (target == node_target) continue;
            if (std::find(ancestors.begin(), ancestors.end(), target) != ancestors.end()) continue;
            picked.push_back(sp);
        }
        if (!picked.empty()) break;
    }
    if (picked.empty()) {
        node.decomposition = "NODATA:no-granular-seeds";
        return 0;
    }
    std::sort(picked.begin(), picked.end(), [](const Seed* a, const Seed* b) {
        if (a->weight != b->weight) return a->weight > b->weight;
        return a->id < b->id;
    });

    std::size_t made = 0;
    for (const Seed* s : picked) {
        if (made >= kMaxChildrenPerScale || budget == 0) break;
        Candidate child = make_candidate(primary_operator(*s), {s}, prep);
        if (child.verdict != "CANDIDATE") continue;
        const std::string& target = seed_pool.target_of(s);
        if (std::find(ancestors.begin(), ancestors.end(), target) != ancestors.end()) continue;
        --budget;
        ancestors.push_back(target);
        decompose(child, seed_pool, prep, depth + 1, budget, ancestors);
        ancestors.pop_back();
        node.children.push_back(std::move(child));
        ++made;
    }
    node.decomposition =
        made == 0 ? std::string("NODATA:no-granular-seeds") : "DECOMPOSED:" + std::to_string(made);
    return made;
}

void prune_tree(Candidate& node) {
    for (Candidate& child : node.children) prune_tree(child);
    std::map<std::string, Candidate> best;
    for (Candidate& child : node.children) {
        if (child.verdict != "CANDIDATE" || child.acceptance_test.empty()) continue;
        const std::string key = cluster_key(child);
        const auto it = best.find(key);
        if (it == best.end() || better(child, it->second)) best[key] = std::move(child);
    }
    node.children.clear();
    for (auto& entry : best) node.children.push_back(std::move(entry.second));
}

void canonical_node(const Candidate& c, int depth, std::string& out) {
    out += std::to_string(depth) + "|" + c.id + "|" + c.operator_name + "|" + scale_name(c.scale) +
           "|" + c.plane + "|" + c.plan + "|" + c.target_file + "|" + c.target_symbol + "|" +
           c.target_line + "|" + c.enclosing + "|" + fmt6(c.score) + "|" + c.verdict + "\n";
    for (const Candidate& child : c.children) canonical_node(child, depth + 1, out);
}

struct LevelCount {
    std::size_t nodes = 0;
    std::map<std::string, std::size_t> scales;
};

void collect_levels(const Candidate& c, std::size_t depth,
                    std::map<std::size_t, LevelCount>& levels) {
    LevelCount& level = levels[depth];
    ++level.nodes;
    ++level.scales[scale_name(c.scale)];
    for (const Candidate& child : c.children) collect_levels(child, depth + 1, levels);
}

void print_node(const Candidate& c, std::size_t depth, std::ostringstream& os) {
    os << std::string(depth * 2, ' ') << "[" << depth << "] " << scale_name(c.scale) << " "
       << c.verdict << " score=" << fmt6(c.score) << " target="
       << (c.target_file.empty() ? std::string("-") : c.target_file);
    if (!c.target_symbol.empty()) os << ":" << c.target_symbol;
    os << " line=" << c.target_line;
    if (!c.enclosing.empty()) os << " enclosing=" << c.enclosing;
    os << " | " << c.title << "\n";
    for (const Candidate& child : c.children) print_node(child, depth + 1, os);
}

void cross_critique_prepared(Candidate& candidate, const PreparedSignatures& prep) {
    candidate.critique.clear();

    const std::string assumption = candidate.assumptions.empty()
                                       ? std::string("the gap is real")
                                       : candidate.assumptions.front();
    candidate.critique.push_back(
        "assumption: what must be true: " + assumption +
        "; it fails if an existing receipt already closes the gap.");

    const std::string metric =
        candidate.acceptance_test.empty()
            ? std::string("the acceptance metric")
            : candidate.acceptance_test.substr(0, candidate.acceptance_test.find(';'));
    candidate.critique.push_back("evidence: falsified if " + metric +
                                 " does not beat the control by the threshold; then retire the "
                                 "candidate.");

    const std::vector<std::string> text = tokenize(candidate.title + " " + candidate.thesis);
    const NearestSignature nearest_res = nearest_signature(prep, text, nullptr);
    const std::string& nearest = nearest_res.text;
    const double best = nearest_res.jaccard;
    const bool target_exists =
        !candidate.target_file.empty() && path_exists_cached(prep, candidate.target_file);
    if (target_exists) {
        candidate.critique.push_back(
            "reuse: existing component " + candidate.target_file +
            (nearest.empty() ? std::string{} : " and plan signature '" + nearest + "'") +
            " may already cover this; diff before building.");
    } else if (!nearest.empty()) {
        candidate.critique.push_back("reuse: closest existing plan signature is '" + nearest +
                                     "' (jaccard " + fmt6(best) +
                                     "); check it before adding a mechanism.");
    } else {
        candidate.critique.push_back(
            "reuse: no existing component named by the corpus; searched plan signatures only.");
    }

    if (candidate.acceptance_test.empty()) {
        if (candidate.target_file.empty() && candidate.target_symbol.empty()) {
            candidate.verdict =
                std::string("NODATA:test-unresolvable-at-scale:") + scale_name(candidate.scale);
        } else {
            candidate.verdict = "NODATA:no-acceptance-test";
        }
    } else if (candidate.verdict.empty()) {
        candidate.verdict = "CANDIDATE";
    }
}

} // namespace

/* ============================================================================
 * Collectors
 * ========================================================================== */

std::vector<Seed> collect_mag_seeds(const std::vector<arch::Node>& nodes,
                                   const std::vector<std::string>& contradiction_ids,
                                   const std::vector<std::string>& unwired_ids) {
    std::vector<Seed> out;
    for (const arch::Node& n : nodes) {
        if (n.evidence != arch::EvidenceState::NoData) continue;
        Seed s;
        s.id = "mag-nodata:" + n.id;
        s.kind = "gap";
        s.text = "MAG node " + (n.name.empty() ? n.id : n.name) + " is NoData: " +
                 (n.evidence_reason.empty() ? std::string("reason-absent") : n.evidence_reason);
        s.target_file = attr_of(n, "target_file");
        s.target_symbol = attr_of(n, "symbol");
        s.target_line = attr_of(n, "line");
        s.enclosing = attr_of(n, "enclosing");
        s.plane = n.master_plane;
        s.plan = n.owning_plan;
        s.evidence = "MAG:" + n.id;
        s.weight = 2;
        s.scale = scale_for_node_kind(n.kind);
        out.push_back(std::move(s));
    }
    for (const std::string& id : contradiction_ids) {
        Seed s;
        s.id = "mag-contradiction:" + id;
        s.kind = "invariant";
        s.text = "MAG reports a contradiction at " + id;
        s.evidence = "MAG:contradicts:" + id;
        s.weight = 3;
        if (const arch::Node* n = find_node(nodes, id)) {
            s.target_file = attr_of(*n, "target_file");
            s.target_symbol = attr_of(*n, "symbol");
            s.target_line = attr_of(*n, "line");
            s.enclosing = attr_of(*n, "enclosing");
            s.plane = n->master_plane;
            s.plan = n->owning_plan;
            s.scale = scale_for_node_kind(n->kind);
        } else {
            s.scale = Scale::Component;
        }
        out.push_back(std::move(s));
    }
    for (const std::string& id : unwired_ids) {
        Seed s;
        s.id = "mag-unwired:" + id;
        s.kind = "capability";
        s.text = "capability " + id + " is unwired (no Evidences or WiredTo edge)";
        s.evidence = "MAG:unwired:" + id;
        s.weight = 2;
        if (const arch::Node* n = find_node(nodes, id)) {
            s.target_file = attr_of(*n, "target_file");
            s.target_symbol = attr_of(*n, "symbol");
            s.target_line = attr_of(*n, "line");
            s.enclosing = attr_of(*n, "enclosing");
            s.plane = n->master_plane;
            s.plan = n->owning_plan;
            s.scale = scale_for_node_kind(n->kind);
        } else {
            s.scale = Scale::Component;
        }
        out.push_back(std::move(s));
    }
    sort_seeds(out);
    return out;
}

std::vector<Seed> collect_plan_gap_seeds(const std::vector<gaps::PlanGap>& gap_rows) {
    std::vector<Seed> out;
    for (const gaps::PlanGap& g : gap_rows) {
        if (g.status == "IMPLEMENTED") continue;
        Seed s;
        const std::string req = g.req_id.empty() ? g.id : g.req_id;
        s.id = "plan-gap:" + (req.empty() ? g.plan : req);
        s.kind = "gap";
        s.text = "plan " + g.plan + " requirement " + req + " is " + g.status +
                 (g.title.empty() ? std::string{} : ": " + g.title);
        s.target_file = g.target_file;
        s.target_symbol = g.target_symbol;
        s.target_line = line_from_evidence(g.evidence);
        s.plan = g.plan;
        s.evidence = g.evidence.empty() ? "register:" + g.id : g.evidence;
        s.weight = g.status == "TARGET" ? 3 : (g.status == "NODATA" ? 2 : 1);
        s.scale = !g.target_symbol.empty() ? Scale::Symbol
                  : !g.target_file.empty() ? Scale::File
                                           : Scale::Plan;
        out.push_back(std::move(s));
    }
    sort_seeds(out);
    return out;
}

std::vector<Seed> collect_prompt_theme_seeds(const std::vector<PromptTheme>& themes) {
    std::vector<Seed> out;
    for (std::size_t i = 0; i < themes.size(); ++i) {
        const PromptTheme& t = themes[i];
        Seed s;
        s.id = "prompt-theme:" + slug(t.title) + ":" + std::to_string(i);
        s.kind = "prompt-theme";
        s.text = t.title + (t.domain.empty() ? std::string{} : " [" + t.domain + "]");
        s.evidence = t.evidence;
        s.weight = 1;
        s.scale = Scale::Section;
        out.push_back(std::move(s));
    }
    sort_seeds(out);
    return out;
}

std::vector<Seed> collect_failure_seeds(const std::vector<FailureFamily>& families) {
    std::vector<Seed> out;
    for (const FailureFamily& f : families) {
        Seed s;
        const std::string fam = f.family.empty() ? f.kind : f.family;
        s.id = "failure:" + fam + ":" + f.kind;
        s.kind = "failure";
        s.text = "failure family " + fam + (f.kind.empty() ? std::string{} : " (" + f.kind + ")");
        s.target_file = f.target_file;
        s.target_symbol = f.target_symbol;
        s.evidence = f.evidence.empty() ? "ledger:" + fam : f.evidence;
        s.weight = std::min<std::uint32_t>(5, std::max<std::uint32_t>(1, f.count));
        s.scale = !f.target_symbol.empty() ? Scale::Symbol
                  : !f.target_file.empty() ? Scale::File
                                           : Scale::Component;
        out.push_back(std::move(s));
    }
    sort_seeds(out);
    return out;
}

std::vector<std::string> collect_plan_signatures(const std::string& plans_dir) {
    std::vector<std::string> out;
    std::error_code ec;
    if (!fs::is_directory(plans_dir, ec) || ec) return out;

    std::vector<fs::path> files;
    for (fs::recursive_directory_iterator it(plans_dir, ec), end; !ec && it != end;
         it.increment(ec)) {
        std::error_code fec;
        if (it->is_regular_file(fec) && !fec && it->path().extension() == ".md") {
            files.push_back(it->path());
        }
    }
    std::sort(files.begin(), files.end());

    for (const fs::path& p : files) {
        std::ifstream in(p);
        if (!in) continue;
        std::string sig = p.filename().string();
        std::string line;
        // No line ceiling: a plan's headings past the old 400-line cut are
        // still part of the corpus, and a fixed cut silently hid them.
        while (std::getline(in, line)) {
            if (!line.empty() && line.front() == '#') sig += " " + line;
        }
        out.push_back(std::move(sig));
    }
    return out;
}

/* ============================================================================
 * Candidate measurement and critique
 * ========================================================================== */

double novelty_distance(const std::string& text, const std::vector<std::string>& plan_signatures) {
    bool measured = false;
    return novelty_measured(text, plan_signatures, &measured);
}

std::string cluster_key(const Candidate& c) {
    const std::string plane = c.plane.empty() ? std::string("plane:NODATA") : c.plane;
    if (is_macro_scale(c.scale)) return plane + "|macro|" + target_area(c);
    return plane + "|" + scale_name(c.scale) + "|" + candidate_target_signature(c);
}

void cross_critique(Candidate& candidate, const std::vector<std::string>& plan_signatures) {
    const PreparedSignatures prep(plan_signatures);
    cross_critique_prepared(candidate, prep);
}

/* ============================================================================
 * Invent
 * ========================================================================== */

std::vector<Candidate> invent(const std::vector<Seed>& seeds,
                              const std::vector<std::string>& plan_signatures,
                              std::size_t max_candidates, std::string* nodata,
                              const IdeationProposer& proposer) {
    if (nodata != nullptr) nodata->clear();
    if (seeds.empty()) {
        if (nodata != nullptr) *nodata = "NODATA:no-seeds";
        return {};
    }

    std::vector<Seed> usable;
    for (const Seed& s : seeds) {
        if (!trim(s.text).empty()) usable.push_back(s);
    }
    if (usable.empty()) {
        if (nodata != nullptr) *nodata = "NODATA:no-seed-text";
        return {};
    }

    // The proposer runs FIRST and owns the field: a proposed idea claims its
    // target before any deterministic template can be built for that node, and
    // templates are only a FALLBACK for nodes no proposal covered.
    const PreparedSignatures prep(plan_signatures);
    const SeedPool seed_pool(usable);
    std::vector<std::string> taken;
    std::vector<std::string> covered_files;    // normalized target files
    std::vector<std::string> covered_symbols;  // trimmed target symbols
    std::vector<Candidate> proposed;
    if (proposer) {
        std::string proposer_nodata;
        const std::vector<ProposedIdea> ideas = proposer(usable, max_candidates, &proposer_nodata);
        append_reason(nodata, proposer_nodata);

        for (const ProposedIdea& idea : ideas) {
            Candidate c;
            std::string reason;
            if (!make_proposed_candidate(idea, usable, prep, reason, c)) {
                append_reason(nodata, reason);
                continue;
            }
            const std::string key = candidate_dedupe_key(c);
            const auto it = std::lower_bound(taken.begin(), taken.end(), key);
            if (it != taken.end() && *it == key) {
                append_reason(nodata, "NODATA:proposal:duplicate");
                continue;
            }
            taken.insert(it, key);
            const std::string file = normalized_target_file(c.target_file);
            if (!file.empty()) {
                covered_files.insert(std::lower_bound(covered_files.begin(),
                                                      covered_files.end(), file),
                                     file);
            }
            const std::string symbol = trim(c.target_symbol);
            if (!symbol.empty()) {
                covered_symbols.insert(std::lower_bound(covered_symbols.begin(),
                                                        covered_symbols.end(), symbol),
                                       symbol);
            }
            proposed.push_back(std::move(c));
        }
    }

    // A seed node is covered when a proposal already acts on its file or its
    // symbol. Templates never re-ideate a covered node.
    const auto covered = [&](const Seed& s) {
        const std::string file = normalized_target_file(s.target_file);
        if (!file.empty() &&
            std::binary_search(covered_files.begin(), covered_files.end(), file)) {
            return true;
        }
        const std::string symbol = trim(s.target_symbol);
        return !symbol.empty() &&
               std::binary_search(covered_symbols.begin(), covered_symbols.end(), symbol);
    };

    std::vector<Candidate> templated;
    for (const WorkItem& w : build_work(usable)) {
        // The candidate is built for w.parents.front(), so that PRIMARY node
        // must be uncovered. A COMBINE whose primary is covered is not built
        // even when its second parent is open: the template would act on the
        // node a proposal already claimed.
        if (w.parents.empty() || covered(*w.parents.front())) continue;
        Candidate c = make_candidate(w.op, w.parents, prep);
        const std::string key = candidate_dedupe_key(c);
        if (std::binary_search(taken.begin(), taken.end(), key)) continue;
        templated.push_back(std::move(c));
    }

    // Proposals outrank templates: each origin is ranked on its own and every
    // proposal is placed ahead of the first template, so a candidate cap can
    // only ever cut fallback templates - never a proposed idea.
    std::vector<Candidate> ranked = dedupe_and_rank(std::move(proposed));
    std::vector<Candidate> ranked_templates = dedupe_and_rank(std::move(templated));
    std::vector<std::string> proposal_keys;
    proposal_keys.reserve(ranked.size());
    for (const Candidate& c : ranked) proposal_keys.push_back(dedupe_key(c));
    std::sort(proposal_keys.begin(), proposal_keys.end());
    for (Candidate& c : ranked_templates) {
        if (std::binary_search(proposal_keys.begin(), proposal_keys.end(), dedupe_key(c))) {
            continue;
        }
        ranked.push_back(std::move(c));
    }
    if (max_candidates != 0 && ranked.size() > max_candidates) ranked.resize(max_candidates);

    for (Candidate& root : ranked) {
        std::size_t budget = kMaxTreeNodes - 1;
        std::vector<std::string> ancestors{candidate_target_signature(root)};
        decompose(root, seed_pool, prep, 0, budget, ancestors);
    }

    if (plan_signatures.empty()) append_reason(nodata, "NODATA:no-plan-corpus");
    return ranked;
}

/* ============================================================================
 * Unify
 * ========================================================================== */

ArchitectureDelta unify(const std::vector<Candidate>& candidates) {
    ArchitectureDelta delta;
    std::map<std::string, Candidate> best;
    for (const Candidate& c : candidates) {
        if (c.verdict != "CANDIDATE") continue;
        if (c.acceptance_test.empty()) continue;
        Candidate copy = c;
        prune_tree(copy);
        const std::string key = cluster_key(copy);
        const auto it = best.find(key);
        if (it == best.end() || better(copy, it->second)) best[key] = std::move(copy);
    }
    for (const auto& entry : best) delta.items.push_back(entry.second);

    std::string canonical = "DELTA\n";
    if (delta.items.empty()) {
        canonical += "NODATA:no-candidates\n";
    } else {
        for (const Candidate& c : delta.items) canonical_node(c, 0, canonical);
    }
    delta.delta_sha256 = cyber::core::sha256_hex(canonical);
    delta.id = "DELTA-" + delta.delta_sha256.substr(0, 12);

    if (delta.items.empty()) {
        delta.rationale = "NODATA:no-candidates";
        delta.plan_patch_summary = "NODATA:no-candidates";
        return delta;
    }

    std::size_t nodes = 0;
    std::size_t leaves = 0;
    for (const Candidate& c : delta.items) {
        std::vector<const Candidate*> stack{&c};
        while (!stack.empty()) {
            const Candidate* n = stack.back();
            stack.pop_back();
            ++nodes;
            if (n->children.empty()) ++leaves;
            for (const Candidate& ch : n->children) stack.push_back(&ch);
        }
    }

    std::ostringstream rationale;
    rationale << delta.items.size() << " top-level cluster(s), " << nodes << " candidate node(s), "
              << leaves << " leaf(ves); best per cluster at each level; this is a MAG/plan patch "
                 "summary, never applied by this module.";
    delta.rationale = rationale.str();

    std::ostringstream patch;
    for (const Candidate& c : delta.items) {
        patch << (c.plane.empty() ? "plane:NODATA" : c.plane) << " | "
              << (c.plan.empty() ? "plan:NODATA" : c.plan) << " | "
              << (c.target_file.empty() ? "target:NODATA" : c.target_file) << " | "
              << scale_name(c.scale) << " | " << c.title << " (score " << fmt6(c.score) << ")\n";
        for (const Candidate& ch : c.children) {
            patch << "  -> " << scale_name(ch.scale) << " "
                  << (ch.target_file.empty() ? "target:NODATA" : ch.target_file);
            if (!ch.target_symbol.empty()) patch << ":" << ch.target_symbol;
            patch << " | " << ch.title << " (score " << fmt6(ch.score) << ")\n";
        }
    }
    delta.plan_patch_summary = patch.str();
    return delta;
}

/* ============================================================================
 * Text tables
 * ========================================================================== */

std::string candidate_table(const std::vector<Candidate>& candidates) {
    std::ostringstream os;
    os << "operator | scale | score | verdict | title\n";
    for (const Candidate& c : candidates) {
        os << c.operator_name << " | " << scale_name(c.scale) << " | " << fmt6(c.score) << " | "
           << c.verdict << " | " << c.title << "\n";
    }
    return os.str();
}

std::string candidate_tree_table(const std::vector<Candidate>& roots) {
    std::map<std::size_t, LevelCount> levels;
    for (const Candidate& root : roots) collect_levels(root, 0, levels);

    std::ostringstream os;
    os << "level | nodes | scales\n";
    for (const auto& entry : levels) {
        os << entry.first << " | " << entry.second.nodes << " | ";
        bool first = true;
        for (const auto& scale : entry.second.scales) {
            if (!first) os << ", ";
            os << scale.first << ":" << scale.second;
            first = false;
        }
        os << "\n";
    }
    os << "\nnode detail:\n";
    for (const Candidate& root : roots) print_node(root, 0, os);
    return os.str();
}

std::string delta_summary(const ArchitectureDelta& delta) {
    std::ostringstream os;
    os << "delta " << delta.id << " sha256 " << delta.delta_sha256 << "\n";
    os << "rationale: " << delta.rationale << "\n";
    os << "patch summary:\n" << delta.plan_patch_summary;
    return os.str();
}

/* ============================================================================
 * Campaign portfolio
 * ========================================================================== */

const char* campaign_kind_name(CampaignKind kind) noexcept {
    switch (kind) {
        case CampaignKind::Kernel:       return "Kernel";
        case CampaignKind::Memory:       return "Memory";
        case CampaignKind::Verification: return "Verification";
        case CampaignKind::Discovery:    return "Discovery";
        case CampaignKind::Simulation:   return "Simulation";
        case CampaignKind::Architecture: return "Architecture";
        case CampaignKind::Audit:        return "Audit";
        case CampaignKind::Frontier:     return "Frontier";
        case CampaignKind::Count:        return "Count";
    }
    return "Unknown";
}

double campaign_kind_prior(CampaignKind kind) noexcept {
    switch (kind) {
        case CampaignKind::Kernel:       return 1.0;
        case CampaignKind::Memory:       return 0.9;
        case CampaignKind::Verification: return 0.9;
        case CampaignKind::Discovery:    return 0.85;
        case CampaignKind::Simulation:   return 0.7;
        case CampaignKind::Architecture: return 0.8;
        case CampaignKind::Audit:        return 0.6;
        case CampaignKind::Frontier:     return 0.5;
        case CampaignKind::Count:        return 0.0;
    }
    return 0.0;
}

namespace {

// Similarity at or above this is a near duplicate and is dropped.
constexpr double kDuplicateThreshold = 0.85;

std::string clip(std::string s, std::size_t n) {
    if (s.size() > n) {
        s.resize(n);
        s += "...";
    }
    return s;
}

// Ordered lowercase alphanumeric tokens (same filters as tokenize, no sort).
std::vector<std::string> token_sequence(std::string_view text) {
    std::vector<std::string> out;
    std::string cur;
    const auto flush = [&]() {
        if (cur.size() >= 3 && !is_stopword(cur)) out.push_back(cur);
        cur.clear();
    };
    for (const char ch : text) {
        const unsigned char uc = static_cast<unsigned char>(ch);
        if (std::isalnum(uc) != 0) {
            cur.push_back(static_cast<char>(std::tolower(uc)));
        } else {
            flush();
        }
    }
    flush();
    return out;
}

std::vector<std::string> unique_sorted(std::vector<std::string> v) {
    std::sort(v.begin(), v.end());
    v.erase(std::unique(v.begin(), v.end()), v.end());
    return v;
}

std::vector<std::string> bigrams(const std::vector<std::string>& seq) {
    std::vector<std::string> out;
    for (std::size_t i = 0; i + 1 < seq.size(); ++i) {
        out.push_back(seq[i] + " " + seq[i + 1]);
    }
    return unique_sorted(std::move(out));
}

double containment(const std::vector<std::string>& a, const std::vector<std::string>& b) {
    if (a.empty() || b.empty()) return 0.0;
    std::size_t inter = 0;
    std::size_t i = 0;
    std::size_t j = 0;
    while (i < a.size() && j < b.size()) {
        if (a[i] == b[j]) {
            ++inter;
            ++i;
            ++j;
        } else if (a[i] < b[j]) {
            ++i;
        } else {
            ++j;
        }
    }
    const std::size_t denom = std::min(a.size(), b.size());
    return denom == 0 ? 0.0 : static_cast<double>(inter) / static_cast<double>(denom);
}

double gram_similarity(const std::vector<std::string>& a, const std::vector<std::string>& b) {
    if (a.empty() || b.empty()) return 0.0;
    return 0.5 * jaccard(a, b) + 0.5 * containment(a, b);
}

// 0 = unrelated, 1 = identical. Unigrams and bigrams each contribute half; the
// bigram term is dropped when either text is too short to have one.
double text_similarity(std::string_view a, std::string_view b) {
    const std::vector<std::string> sa = token_sequence(a);
    const std::vector<std::string> sb = token_sequence(b);
    const double uni = gram_similarity(unique_sorted(sa), unique_sorted(sb));
    const std::vector<std::string> ba = bigrams(sa);
    const std::vector<std::string> bb = bigrams(sb);
    if (ba.empty() || bb.empty()) return round6(uni);
    return round6(0.5 * uni + 0.5 * gram_similarity(ba, bb));
}

std::string kind_mechanism(CampaignKind kind) {
    switch (kind) {
        case CampaignKind::Kernel:
            return "harden the build/kernel boundary and prove it with -Werror plus a killed mutant";
        case CampaignKind::Memory:
            return "reduce peak RSS or allocation churn and measure it against the 256M envelope";
        case CampaignKind::Verification:
            return "add an oracle that fails on HEAD and passes only with the change";
        case CampaignKind::Discovery:
            return "search the corpus for an unclaimed mechanism and pre-register a settling experiment";
        case CampaignKind::Simulation:
            return "build a matched-control simulation before touching the production path";
        case CampaignKind::Architecture:
            return "cut a new seam and prove it with a cut-wire";
        case CampaignKind::Audit:
            return "seed a known defect and prove the audit catches it";
        case CampaignKind::Frontier:
            return "enter only as a CPU-honest experiment with a pre-registered kill line";
        case CampaignKind::Count:
            break;
    }
    return "no mechanism template";
}

std::string canary_for(const InventionSeed& s) {
    const std::string tag = upper_tag(slug(s.title, 2));
    switch (s.kind) {
        case CampaignKind::Kernel:
            return "canary=CW_" + tag +
                   ": compile -Werror and run the owning test binary, then kill a seeded mutant; "
                   "falsified if the build fails or the mutant survives";
        case CampaignKind::Memory:
            return "canary=RSS_" + tag +
                   ": measure peak RSS and allocation churn under the 256M daemon envelope; "
                   "falsified if RSS exceeds 256M or the metric does not beat the matched control";
        case CampaignKind::Verification:
            return "canary=ORACLE_" + tag +
                   ": the new test fails on HEAD and passes only with the change; falsified if it "
                   "passes on HEAD";
        case CampaignKind::Discovery:
            return "canary=DISCOVER_" + tag +
                   ": re-run on a held-out corpus slice; falsified if no mechanism is found that the "
                   "baseline did not name";
        case CampaignKind::Simulation:
            return "canary=SIM_" + tag +
                   ": matched-control simulation with the same seed; falsified if the effect is "
                   "inside the control noise band";
        case CampaignKind::Architecture:
            return "canary=CUTWIRE_" + tag +
                   ": disable the component and require the cut-wire to fire; falsified if the "
                   "cut-wire stays silent";
        case CampaignKind::Audit:
            return "canary=AUDIT_" + tag +
                   ": seed a known defect and require the audit to find it; falsified if the seeded "
                   "defect is missed";
        case CampaignKind::Frontier:
            return "canary=FRONTIER_" + tag + ": pre-registered kill line" +
                   (trim(s.kill_line).empty() ? std::string(" (NODATA:no-kill-line)")
                                             : " (" + s.kill_line + ")") +
                   "; falsified if the kill line is crossed or the matched control shows no "
                   "separation";
        case CampaignKind::Count:
            break;
    }
    return "canary=NODATA:unknown-kind";
}

std::string retire_for(const InventionSeed& s) {
    std::string out =
        "retire after 3 consecutive cycles without beating the matched control by the "
        "pre-registered threshold, or when an existing receipt already covers the mechanism";
    if (s.kind == CampaignKind::Frontier) out += ", or when the kill line is crossed";
    return out;
}

void fill_campaign_meta(InventionSeed& s) {
    if (s.canary.empty()) s.canary = canary_for(s);
    if (s.retire.empty()) s.retire = retire_for(s);
}

InventionSeed synthesize(const InventionSeed& base, CampaignKind kind, std::size_t ordinal) {
    InventionSeed s;
    const std::string kname = campaign_kind_name(kind);
    s.id = make_id("CAMP-", kname + "|" + base.id + "|" + std::to_string(ordinal));
    s.title = kname + " campaign from " + (base.title.empty() ? base.id : base.title);
    s.mechanism = kind_mechanism(kind);
    if (!base.mechanism.empty()) s.mechanism += "; base mechanism: " + base.mechanism;
    s.why_now = base.why_now;
    s.source = base.source.empty() ? std::string("portfolio") : base.source + "/portfolio";
    s.kind = kind;
    s.evidence = base.evidence;
    s.kill_line = base.kill_line;
    return s;
}

bool campaign_better(const InventionSeed& a, const InventionSeed& b) {
    if (a.assessment.expected_value != b.assessment.expected_value) {
        return a.assessment.expected_value > b.assessment.expected_value;
    }
    if (a.assessment.novelty != b.assessment.novelty) {
        return a.assessment.novelty > b.assessment.novelty;
    }
    return a.id < b.id;
}

void read_markdown_corpus(const std::string& dir, const std::string& source,
                          ExistingCorpus& corpus) {
    std::error_code ec;
    if (!fs::is_directory(dir, ec) || ec) {
        corpus.missing_sources.push_back("NODATA:corpus-dir-unreadable:" + dir);
        return;
    }
    std::vector<fs::path> files;
    for (fs::recursive_directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        std::error_code fec;
        if (it->is_regular_file(fec) && !fec && it->path().extension() == ".md") {
            files.push_back(it->path());
        }
    }
    std::sort(files.begin(), files.end());
    corpus.read_sources.push_back(source + ":" + dir);
    for (const fs::path& p : files) {
        std::ifstream in(p);
        if (!in) {
            corpus.missing_sources.push_back("NODATA:corpus-file-unreadable:" + p.string());
            continue;
        }
        const std::string name = p.filename().string();
        std::string line;
        // No line ceiling: every heading (and every recon table row) of every
        // plan is corpus evidence, not just the first 400 lines.
        while (std::getline(in, line)) {
            const std::string t = trim(line);
            if (t.empty()) continue;
            if (t.front() == '#') {
                corpus.entries.push_back({source, name + " " + t});
            } else if (source == "recon" && t.front() == '|') {
                // Table rows carry the recon headline.
                corpus.entries.push_back({source, name + " " + clip(t, 240)});
            }
        }
    }
}

InventionSeed make_source_seed(const std::string& source, CampaignKind kind,
                               const std::string& text) {
    InventionSeed s;
    s.kind = kind;
    s.source = source;
    s.title = std::string(campaign_kind_name(kind)) + ": " + clip(text, 80);
    s.mechanism = kind_mechanism(kind);
    s.why_now = "observed in " + source;
    s.id = make_id("INV-",
                   std::string(campaign_kind_name(kind)) + "|" + source + "|" + text);
    s.evidence.push_back(source + ":" + text);
    return s;
}

} // namespace

ExistingCorpus load_existing_corpus(const CorpusPaths& paths) {
    ExistingCorpus corpus;
    if (!paths.plans_dir.empty()) read_markdown_corpus(paths.plans_dir, "plan", corpus);
    if (!paths.recon_dir.empty()) read_markdown_corpus(paths.recon_dir, "recon", corpus);
    if (!paths.kg_symbols_file.empty()) {
        std::ifstream in(paths.kg_symbols_file);
        if (!in) {
            corpus.missing_sources.push_back("NODATA:kg-file-unreadable:" + paths.kg_symbols_file);
        } else {
            corpus.read_sources.push_back("kg:" + paths.kg_symbols_file);
            std::string line;
            while (std::getline(in, line)) {
                const std::string t = trim(line);
                if (!t.empty()) corpus.entries.push_back({"kg", t});
            }
        }
    }
    if (corpus.entries.empty() && corpus.read_sources.empty()) {
        corpus.missing_sources.push_back("NODATA:no-corpus-paths");
    }
    return corpus;
}

NoveltyScore score(const InventionSeed& seed, const ExistingCorpus& corpus) {
    NoveltyScore out;
    const std::string full = seed.title + " " + seed.mechanism + " " + seed.why_now;
    if (trim(full).empty()) {
        out.reason = "NODATA:no-seed-text";
        return out;
    }

    const double evidence_factor =
        std::min(1.0, static_cast<double>(seed.evidence.size()) / 3.0);
    out.feasibility = round6(clamp01(
        0.40 * evidence_factor +
        0.25 * (trim(seed.mechanism).empty() ? 0.0 : 1.0) +
        0.20 * (trim(seed.why_now).empty() ? 0.0 : 1.0) +
        0.15 * (trim(seed.source).empty() ? 0.0 : 1.0)));

    if (corpus.entries.empty()) {
        out.reason = "NODATA:no-existing-corpus";
        return out;
    }

    struct Near {
        double similarity;
        const CorpusEntry* entry;
    };
    std::vector<Near> near;
    near.reserve(corpus.entries.size());
    for (const CorpusEntry& e : corpus.entries) {
        const double sim = std::max(text_similarity(seed.title, e.text),
                                    text_similarity(full, e.text));
        near.push_back({sim, &e});
    }
    std::sort(near.begin(), near.end(), [](const Near& a, const Near& b) {
        if (a.similarity != b.similarity) return a.similarity > b.similarity;
        if (a.entry->text != b.entry->text) return a.entry->text < b.entry->text;
        return a.entry->source < b.entry->source;
    });

    const double best = near.front().similarity;
    const CorpusEntry& nearest = *near.front().entry;
    for (const Near& n : near) {
        if (out.nearest_existing.size() >= 3) break;
        if (n.similarity <= 0.0) break;
        out.nearest_existing.push_back(n.entry->source + ":" + clip(n.entry->text, 120));
    }

    out.novelty = round6(clamp01(1.0 - best));
    const double impact = campaign_kind_prior(seed.kind) * (0.5 + 0.5 * evidence_factor);
    out.expected_value =
        round6(clamp01(out.novelty * (0.5 + 0.5 * out.feasibility) * impact));

    const std::string nearest_label = nearest.source + ":" + clip(nearest.text, 120);
    if (best >= kDuplicateThreshold) {
        out.reason = "DUPLICATE:max_similarity=" + fmt6(best) + " nearest=" + nearest_label;
    } else {
        out.reason = "MODEL:max_similarity=" + fmt6(best) + " nearest=" + nearest_label +
                     "; expected_value is an estimate, not a claim";
    }
    return out;
}

std::vector<InventionSeed> invent(const InventOptions& options) {
    if (options.seeds.empty()) return {};

    std::vector<InventionSeed> seeds = options.seeds;
    std::sort(seeds.begin(), seeds.end(), [](const InventionSeed& a, const InventionSeed& b) {
        if (a.id != b.id) return a.id < b.id;
        return a.title < b.title;
    });

    if (options.complete_portfolio) {
        std::vector<bool> present(static_cast<std::size_t>(CampaignKind::Count), false);
        for (const InventionSeed& s : seeds) {
            present[static_cast<std::size_t>(s.kind)] = true;
        }
        const InventionSeed base = seeds.front();
        for (const CampaignKind kind : kAllCampaignKinds) {
            if (present[static_cast<std::size_t>(kind)]) continue;
            seeds.push_back(synthesize(base, kind, static_cast<std::size_t>(kind)));
        }
    }

    std::vector<InventionSeed> scored;
    scored.reserve(seeds.size());
    for (InventionSeed s : seeds) {
        fill_campaign_meta(s);
        // No evidence is allowed only for a Frontier campaign with a
        // pre-registered kill line.
        if (s.evidence.empty() &&
            !(s.kind == CampaignKind::Frontier && !trim(s.kill_line).empty())) {
            continue;
        }
        s.assessment = score(s, options.corpus);
        if (s.assessment.reason.rfind("DUPLICATE:", 0) == 0) continue;
        scored.push_back(std::move(s));
    }

    std::map<std::string, InventionSeed> best;
    for (InventionSeed& s : scored) {
        const std::string key =
            std::string(campaign_kind_name(s.kind)) + "|" + join(tokenize(s.title), " ");
        const auto it = best.find(key);
        if (it == best.end() || campaign_better(s, it->second)) best[key] = std::move(s);
    }

    std::vector<InventionSeed> out;
    out.reserve(best.size());
    for (auto& entry : best) out.push_back(std::move(entry.second));
    std::sort(out.begin(), out.end(), campaign_better);
    if (options.max_campaigns != 0 && out.size() > options.max_campaigns) {
        out.resize(options.max_campaigns);
    }
    return out;
}

std::string campaign_table(const std::vector<InventionSeed>& campaigns) {
    std::ostringstream os;
    os << "kind | novelty | feasibility | expected value | title\n";
    for (const InventionSeed& c : campaigns) {
        os << campaign_kind_name(c.kind) << " | " << fmt6(c.assessment.novelty) << " | "
           << fmt6(c.assessment.feasibility) << " | " << fmt6(c.assessment.expected_value) << " | "
           << c.title << "\n";
    }
    return os.str();
}

std::vector<InventionSeed> collect_invention_seeds(const InventionSources& sources) {
    std::vector<InventionSeed> out;
    for (const std::string& t : sources.bottlenecks) {
        if (!trim(t).empty()) out.push_back(make_source_seed("bottleneck", CampaignKind::Memory, t));
    }
    for (const std::string& t : sources.recon_mechanisms) {
        if (!trim(t).empty()) out.push_back(make_source_seed("recon", CampaignKind::Discovery, t));
    }
    for (const std::string& t : sources.kg_gap_symbols) {
        if (!trim(t).empty()) {
            out.push_back(make_source_seed("kg-gap", CampaignKind::Verification, t));
        }
    }
    for (const std::string& t : sources.failed_builds) {
        if (!trim(t).empty()) out.push_back(make_source_seed("failed-build", CampaignKind::Kernel, t));
    }
    for (const std::string& t : sources.operator_prompts) {
        if (!trim(t).empty()) {
            out.push_back(make_source_seed("operator-prompt", CampaignKind::Architecture, t));
        }
    }
    std::sort(out.begin(), out.end(), [](const InventionSeed& a, const InventionSeed& b) {
        if (a.id != b.id) return a.id < b.id;
        return a.title < b.title;
    });
    out.erase(std::unique(out.begin(), out.end(),
                          [](const InventionSeed& a, const InventionSeed& b) {
                              return a.id == b.id;
                          }),
              out.end());
    return out;
}

} // namespace cyber::invent
