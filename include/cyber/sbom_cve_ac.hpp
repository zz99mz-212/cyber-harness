#pragma once

/*
 * sbom_cve_ac.hpp - Plan 31 Wave 14 L14.6 / CW_31_42 / REQ-31-61.
 *
 * Two independent, CPU-native security preflight facilities:
 *
 *  1. A C++23 Aho-Corasick multi-pattern scanner over a bundled catalogue of
 *     260+ secret shapes, PEM private-key block markers and dangerous API /
 *     shell tokens.  The catalogue is *shape-only*: a hit is reported as
 *     `{pattern_id, pattern_name, offset, redacted_length}`.  The matched
 *     bytes are never copied, owned or stored in the result (Match is
 *     trivially copyable and holds no owning string).  `pattern_name` points
 *     at the static catalogue, not at the scanned input.
 *
 *  2. An SBOM/CVE matcher over a simple component list `(name, version)`
 *     checked against a small bundled advisory table with semver range
 *     checks (`introduced <= version < fixed`).
 *
 * Typed absence: an unparsable component version is reported as
 * `NODATA:unparsable-version` (an absent one as `NODATA:missing-version`),
 * never silently treated as clean or as a match.
 *
 * Case handling: matching is byte-exact and CASE-SENSITIVE. There is no
 * folding pass: `AKIA` matches only uppercase, `subq_` only lowercase and
 * the PEM markers only uppercase. Any naive oracle used to check the
 * automaton must apply the same rule.
 *
 * Complexity: scanning performs exactly one dense-goto state transition per
 * input byte (O(n) in the input length, independent of the pattern count);
 * a state's output list is only visited when it is non-empty.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::fortress {

/* ------------------------------------------------------------------ */
/* Aho-Corasick secret / security scanner                              */
/* ------------------------------------------------------------------ */

enum class PatternKind : std::uint8_t {
    SecretPrefix = 0, /* sk-, ghp_, AKIA, Bearer, ... */
    PemBlock = 1,     /* -----BEGIN ... PRIVATE KEY----- */
    DangerousApi = 2, /* gets, strcpy, system, popen, ... */
    KeyFile = 3,      /* id_rsa, id_ed25519, ... private-key file names */
};

/* Character class accepted after a secret prefix. */
enum class SuffixClass : std::uint8_t {
    Alnum = 0,
    Token = 1,   /* alnum + _ - . */
    Base64 = 2,
    Hex = 3,
    NonSpace = 4,
};

struct PatternDef {
    std::uint32_t id = 0;
    std::string_view name{};
    PatternKind kind = PatternKind::SecretPrefix;
    std::string_view needle{};
    /* Minimum number of trailing shape characters for a secret hit. */
    std::uint32_t min_suffix = 0;
    SuffixClass suffix_class = SuffixClass::Alnum;
};

/* One automaton state. Dense 256-way goto for branchless scanning. */
struct AcNode {
    std::array<std::int32_t, 256> next{};
    std::int32_t fail = 0;
    std::vector<std::uint32_t> out; /* indices into AcAutomaton::patterns */
    AcNode();
};

struct AcAutomaton {
    std::vector<AcNode> nodes;
    std::vector<PatternDef> patterns;
    bool built = false;

    [[nodiscard]] std::size_t pattern_count() const noexcept { return patterns.size(); }
    [[nodiscard]] bool empty() const noexcept { return nodes.empty(); }
};

/*
 * Shape-only hit. Deliberately contains no owning string and no view into the
 * scanned buffer: only the static pattern name, the numeric id, the byte
 * offset and the length that was redacted.
 */
struct Match {
    std::uint32_t pattern_id = 0;
    std::string_view pattern_name{};
    std::size_t offset = 0;
    std::size_t redacted_length = 0;
};

struct ScanReport {
    std::vector<Match> matches;

    [[nodiscard]] bool clean() const noexcept { return matches.empty(); }
    [[nodiscard]] bool has(std::uint32_t pattern_id) const noexcept;
    [[nodiscard]] std::size_t count(std::uint32_t pattern_id) const noexcept;
};

/*
 * Instrumentation for the linear-time argument.  `transitions` counts DFA
 * state transitions (exactly one per input byte for the dense goto
 * machine), `output_visits` counts the states reached whose output list was
 * non-empty.  Neither depends on the pattern count.
 */
struct ScanStats {
    std::size_t bytes = 0;
    std::size_t transitions = 0;
    std::size_t output_visits = 0;
};

/* Builds the automaton from the bundled 260+ pattern catalogue. */
AcAutomaton build_automaton();

/* Builds from a caller-supplied catalogue (used by non-vacuity tests). */
AcAutomaton build_automaton(std::vector<PatternDef> patterns);

/* Process-wide immutable default automaton (thread-safe lazy init). */
const AcAutomaton& default_automaton();

ScanReport scan(const AcAutomaton& automaton, std::span<const std::byte> bytes);
ScanReport scan(const AcAutomaton& automaton, std::string_view text);
ScanReport scan(std::span<const std::byte> bytes);
ScanReport scan(std::string_view text);

/* Same scan, additionally filling `stats` (instrumented transition counts). */
ScanReport scan(const AcAutomaton& automaton, std::span<const std::byte> bytes,
                ScanStats& stats);
ScanReport scan(const AcAutomaton& automaton, std::string_view text, ScanStats& stats);

/* Returns the id of the first pattern with this name, if any. */
std::optional<std::uint32_t> find_pattern(const AcAutomaton& automaton,
                                          std::string_view name);

/* ------------------------------------------------------------------ */
/* SBOM / CVE matcher                                                 */
/* ------------------------------------------------------------------ */

struct Component {
    std::string name;
    std::string version;
};

struct Semver {
    std::uint32_t major = 0;
    std::uint32_t minor = 0;
    std::uint32_t patch = 0;
};

/* Parses `MAJOR.MINOR.PATCH`, tolerating a leading `v` and a trailing
 * pre-release/build suffix. Returns nullopt for anything shorter. */
std::optional<Semver> parse_semver(std::string_view text);
int compare_semver(const Semver& lhs, const Semver& rhs) noexcept;

struct Advisory {
    std::string_view id;
    std::string_view component;  /* lowercase package name */
    std::string_view introduced; /* inclusive lower bound */
    std::string_view fixed;      /* exclusive upper bound */
    std::string_view summary;
};

std::span<const Advisory> bundled_advisories();

struct SbomFinding {
    std::string component;
    std::string version;
    std::string advisory_id;
    std::string summary;
};

struct SbomReport {
    std::vector<SbomFinding> findings;
    /* `name@version:NODATA:<reason>` entries; typed absence, never a pass. */
    std::vector<std::string> nodata;

    [[nodiscard]] bool clean() const noexcept { return findings.empty(); }
    [[nodiscard]] bool has_advisory(std::string_view advisory_id) const;
};

SbomReport match_sbom(std::span<const Component> components);
SbomReport match_sbom(const std::vector<Component>& components);

/* Number of patterns in the bundled catalogue (>= 260 by contract). */
std::size_t bundled_pattern_count();

}  // namespace cyber::fortress
