/*
 * test_sbom_cve_ac.cpp - Plan 31 Wave 14 L14.6 / CW_31_42.
 *
 *   ./build/test_sbom_cve_ac --case catch_pem_and_verso_key
 *
 * Cases: catch_pem_and_verso_key, benign_password_prose, akia_token,
 *        cve_range, determinism, random_10k_bytes, non_vacuity,
 *        pattern_catalog.  With no --case every case runs.
 */

#include "cyber/sbom_cve_ac.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <random>
#include <set>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

using namespace cyber::fortress;

int g_pass = 0;
int g_fail = 0;

void check(bool condition, std::string_view name, std::string detail = {}) {
    if (condition) {
        ++g_pass;
        std::printf("[PASS] %.*s", static_cast<int>(name.size()), name.data());
    } else {
        ++g_fail;
        std::printf("[FAIL] %.*s", static_cast<int>(name.size()), name.data());
    }
    if (!detail.empty()) std::printf(" (%s)", detail.c_str());
    std::printf("\n");
}

bool has_name(const ScanReport& report, std::string_view name) {
    return std::any_of(report.matches.begin(), report.matches.end(),
                       [name](const Match& match) { return match.pattern_name == name; });
}

PatternKind kind_of(const AcAutomaton& automaton, const Match& match) {
    for (const PatternDef& pattern : automaton.patterns) {
        if (pattern.id == match.pattern_id) return pattern.kind;
    }
    return PatternKind::DangerousApi;
}

/* Renders only the fields Match actually carries (never the scanned bytes). */
std::string render_matches(const ScanReport& report) {
    std::string out;
    for (const Match& match : report.matches) {
        out += std::string(match.pattern_name);
        out += '@';
        out += std::to_string(match.offset);
        out += '+';
        out += std::to_string(match.redacted_length);
        out += ';';
    }
    return out;
}

bool has_finding(const SbomReport& report, std::string_view component,
                 std::string_view version, std::string_view advisory) {
    return std::any_of(report.findings.begin(), report.findings.end(),
                       [&](const SbomFinding& finding) {
                           return finding.component == component &&
                                  finding.version == version &&
                                  finding.advisory_id == advisory;
                       });
}

bool any_finding_for(const SbomReport& report, std::string_view component,
                     std::string_view version) {
    return std::any_of(report.findings.begin(), report.findings.end(),
                       [&](const SbomFinding& finding) {
                           return finding.component == component &&
                                  finding.version == version;
                       });
}

constexpr std::string_view kPem =
    "# fixture\n"
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEAx8f3kQ2mZ7pL9sV4tN1rB6cD8eF0gH2iJ4kL6mN8oP0qR2sT4uV6wX8yZ\n"
    "aB1cD3eF5gH7iJ9kL1mN3oP5qR7sT9uV1wX3yZ5aB7cD9eF1gH3iJ5kL7mN9oP1qR3sT\n"
    "-----END RSA PRIVATE KEY-----\n";

constexpr std::string_view kVerso = "token = verso.key_live_7f3a9c2e4b6d8a0f\n";
constexpr std::string_view kAkia = "aws = AKIAIOSFODNN7EXAMPLE\n";
constexpr std::string_view kBenignProse =
    "The password policy requires a password of at least 12 characters.\n"
    "Reset your password from the account portal if you forget it.\n";

/* ------------------------------------------------------------------ */

void case_catch_pem_and_verso_key() {
    /* The result type cannot own or copy the matched bytes. */
    static_assert(std::is_trivially_copyable_v<Match>,
                  "Match must stay a plain value type");
    static_assert(std::is_same_v<decltype(Match::pattern_name), std::string_view>,
                  "pattern_name is a view of the static catalogue");
    static_assert(!std::is_same_v<decltype(Match::pattern_name), std::string>,
                  "pattern_name must never own the matched bytes");

    const AcAutomaton& automaton = default_automaton();

    const ScanReport pem = scan(automaton, kPem);
    check(has_name(pem, "secret.pem_rsa_private_key"),
          "PEM RSA private-key block is caught by pattern name/id");
    const std::optional<std::uint32_t> pem_id =
        find_pattern(automaton, "secret.pem_rsa_private_key");
    check(pem_id.has_value() && pem.has(*pem_id),
          "PEM hit carries the stable numeric pattern id");

    check(render_matches(pem).find("MIIEowIBAAKCAQEA") == std::string::npos,
          "PEM body bytes are not retained in the match result");

    bool pem_span_ok = false;
    for (const Match& match : pem.matches) {
        if (match.pattern_name != "secret.pem_rsa_private_key") continue;
        pem_span_ok = match.offset + match.redacted_length <= kPem.size() &&
                      match.redacted_length > 64;
    }
    check(pem_span_ok, "PEM redacted length covers the block without exceeding input");

    const ScanReport verso = scan(automaton, kVerso);
    check(has_name(verso, "secret.verso_key"),
          "fake verso.key token is caught by pattern id");
    check(render_matches(verso).find("7f3a9c2e4b6d8a0f") == std::string::npos,
          "verso token bytes are not retained in the match result");
}

void case_benign_password_prose() {
    const AcAutomaton& automaton = default_automaton();
    const ScanReport report = scan(automaton, kBenignProse);

    bool secret_hit = false;
    for (const Match& match : report.matches) {
        const PatternKind kind = kind_of(automaton, match);
        if (kind == PatternKind::SecretPrefix || kind == PatternKind::PemBlock) {
            secret_hit = true;
        }
    }
    check(!secret_hit, "prose containing the word password is not flagged as a key");

    /* Control: the assignment shape *is* a secret shape. */
    const ScanReport assignment = scan(automaton, "password=correcthorsebattery\n");
    check(has_name(assignment, "secret.password_assign"),
          "password= assignment still trips the shape rule");
}

void case_akia_token() {
    const AcAutomaton& automaton = default_automaton();
    const ScanReport report = scan(automaton, kAkia);
    check(has_name(report, "secret.aws_access_key_id"),
          "AKIA + 16 alphanumerics is flagged");

    const ScanReport too_short = scan(automaton, "AKIA short\n");
    check(!has_name(too_short, "secret.aws_access_key_id"),
          "AKIA without the 16-char shape is not flagged");
}

void case_cve_range() {
    const std::vector<Component> components = {
        {"zlib", "1.2.0"},
        {"zlib", "1.1.9"},
        {"zlib", "1.2.11"},
        {"zlib", "1.3.1"},
        {"zlib", ""},
        {"openssl", "3.0.7"},
        {"openssl", "3.0.8"},
        {"xz", "5.6.1"},
        {"xz", "5.6.2"},
        {"unknown", "not-a-version"},
    };
    const SbomReport report = match_sbom(components);

    check(has_finding(report, "zlib", "1.2.0", "CVE-2018-25032"),
          "inclusive lower bound: zlib 1.2.0 is inside [1.2.0, 1.2.12)");
    check(!any_finding_for(report, "zlib", "1.1.9"),
          "CVE range miss: zlib 1.1.9 is below the introduced bound");
    check(has_finding(report, "zlib", "1.2.11", "CVE-2018-25032"),
          "CVE range hit: zlib 1.2.11 is inside [1.2.0, 1.2.12)");
    check(!any_finding_for(report, "zlib", "1.3.1"),
          "CVE range miss: zlib 1.3.1 is clean");
    check(!any_finding_for(report, "zlib", ""),
          "a missing version is never a match");
    check(std::none_of(report.findings.begin(), report.findings.end(),
                       [](const SbomFinding& finding) {
                           return finding.version.empty();
                       }),
          "no finding carries an empty version");
    check(has_finding(report, "openssl", "3.0.7", "CVE-2023-0286"),
          "openssl 3.0.7 is inside [3.0.0, 3.0.8)");
    check(!has_finding(report, "openssl", "3.0.8", "CVE-2023-0286"),
          "exclusive fixed bound: openssl 3.0.8 clears CVE-2023-0286");
    check(has_finding(report, "xz", "5.6.1", "CVE-2024-3094"),
          "xz 5.6.1 hits the backdoor advisory");
    check(!has_finding(report, "xz", "5.6.2", "CVE-2024-3094"),
          "xz 5.6.2 is at the fixed bound and clean");
    bool missing_nodata = false;
    bool unparsable_nodata = false;
    for (const std::string& entry : report.nodata) {
        if (entry.find("NODATA:missing-version") != std::string::npos) missing_nodata = true;
        if (entry.find("NODATA:unparsable-version") != std::string::npos) {
            unparsable_nodata = true;
        }
    }
    check(report.nodata.size() == 2 && missing_nodata && unparsable_nodata,
          "missing and unparsable versions are typed absence, not a pass",
          "nodata=" + std::to_string(report.nodata.size()));
}

void case_determinism() {
    const AcAutomaton first = build_automaton();
    const AcAutomaton second = build_automaton();
    const std::string sample = std::string(kPem) + std::string(kVerso) +
                               std::string(kAkia) + "system(\"id\"); gets(buf);";

    const ScanReport a = scan(first, sample);
    const ScanReport b = scan(second, sample);
    const ScanReport c = scan(first, sample);

    check(a.matches.size() == b.matches.size() && a.matches.size() == c.matches.size(),
          "independent automata produce the same hit count");
    bool identical = a.matches.size() == b.matches.size();
    for (std::size_t i = 0; identical && i < a.matches.size(); ++i) {
        identical = a.matches[i].pattern_id == b.matches[i].pattern_id &&
                    a.matches[i].pattern_name == b.matches[i].pattern_name &&
                    a.matches[i].offset == b.matches[i].offset &&
                    a.matches[i].redacted_length == b.matches[i].redacted_length;
    }
    check(identical, "independent automata produce identical ordered matches");
    check(render_matches(a) == render_matches(c),
          "repeated scans of one automaton are bit-identical");
}

void case_random_10k_bytes() {
    const AcAutomaton& automaton = default_automaton();
    std::mt19937 rng(0xC0FFEEu);
    std::uniform_int_distribution<int> dist(0, 255);
    std::vector<std::byte> data(10000);
    for (std::byte& byte : data) byte = static_cast<std::byte>(dist(rng));

    const ScanReport first = scan(automaton, data);
    const ScanReport second = scan(automaton, data);
    check(first.matches.size() <= data.size(),
          "10k random bytes scan terminates with a bounded hit count");
    check(first.matches.size() == second.matches.size(),
          "10k random bytes scan is deterministic");
}

void case_non_vacuity() {
    const AcAutomaton& base = default_automaton();
    check(has_name(scan(base, kPem), "secret.pem_rsa_private_key"),
          "control: bundled automaton catches the PEM fixture");
    check(has_name(scan(base, kAkia), "secret.aws_access_key_id"),
          "control: bundled automaton catches the AKIA fixture");

    std::vector<PatternDef> patterns = base.patterns;
    std::erase_if(patterns, [](const PatternDef& pattern) {
        return pattern.name == "secret.pem_rsa_private_key";
    });
    const AcAutomaton without_pem = build_automaton(patterns);
    check(!has_name(scan(without_pem, kPem), "secret.pem_rsa_private_key"),
          "removing the PEM pattern makes its positive miss");

    std::vector<PatternDef> patterns2 = base.patterns;
    std::erase_if(patterns2, [](const PatternDef& pattern) {
        return pattern.name == "secret.aws_access_key_id";
    });
    const AcAutomaton without_akia = build_automaton(patterns2);
    check(!has_name(scan(without_akia, kAkia), "secret.aws_access_key_id"),
          "removing the AKIA pattern makes its positive miss");
}

void case_pattern_catalog() {
    const AcAutomaton& automaton = default_automaton();
    check(automaton.pattern_count() >= 260,
          "bundled catalogue has 260+ patterns",
          "count=" + std::to_string(automaton.pattern_count()));
    check(bundled_pattern_count() == automaton.pattern_count(),
          "bundled_pattern_count() agrees with the default automaton");

    std::set<std::uint32_t> ids;
    std::set<std::string_view> names;
    std::set<std::string_view> needles;
    std::size_t secrets = 0;
    std::size_t pems = 0;
    std::size_t apis = 0;
    std::size_t keyfiles = 0;
    for (const PatternDef& pattern : automaton.patterns) {
        ids.insert(pattern.id);
        names.insert(pattern.name);
        needles.insert(pattern.needle);
        switch (pattern.kind) {
            case PatternKind::SecretPrefix: ++secrets; break;
            case PatternKind::PemBlock: ++pems; break;
            case PatternKind::DangerousApi: ++apis; break;
            case PatternKind::KeyFile: ++keyfiles; break;
        }
    }
    check(ids.size() == automaton.pattern_count(), "pattern ids are unique");
    check(names.size() == automaton.pattern_count(), "pattern names are unique");
    check(needles.size() == automaton.pattern_count(), "pattern needles are unique");
    check(secrets > 0 && pems > 0 && apis > 0 && keyfiles > 0,
          "catalogue covers secret, PEM, dangerous-API and key-file kinds",
          "secret=" + std::to_string(secrets) + " pem=" + std::to_string(pems) +
              " api=" + std::to_string(apis) + " keyfile=" + std::to_string(keyfiles));
    check(find_pattern(automaton, "secret.pem_rsa_private_key").has_value() &&
              find_pattern(automaton, "secret.verso_key").has_value() &&
              find_pattern(automaton, "secret.aws_access_key_id").has_value(),
          "named patterns used by the cut-wire are present");
}

/* ------------------------------------------------------------------ */
/* (a) Aho-Corasick exactness against a naive O(n*k) oracle           */
/* ------------------------------------------------------------------ */

bool is_id_byte(unsigned char ch) { return std::isalnum(ch) != 0 || ch == '_'; }

using MatchPair = std::pair<std::uint32_t, std::size_t>;
using MatchBag = std::multiset<MatchPair>;

MatchBag bag_of(const ScanReport& report) {
    MatchBag bag;
    for (const Match& match : report.matches) bag.emplace(match.pattern_id, match.offset);
    return bag;
}

/* Naive O(n*k) oracle: same byte-exact, case-sensitive token-boundary rule
 * the AC scanner applies to DangerousApi/KeyFile patterns. */
MatchBag naive_matches(const AcAutomaton& automaton, std::string_view text) {
    MatchBag bag;
    for (const PatternDef& pattern : automaton.patterns) {
        if (pattern.needle.empty()) continue;
        for (std::size_t pos = text.find(pattern.needle); pos != std::string_view::npos;
             pos = text.find(pattern.needle, pos + 1)) {
            const std::size_t end = pos + pattern.needle.size();
            if (is_id_byte(static_cast<unsigned char>(pattern.needle.front())) && pos > 0 &&
                is_id_byte(static_cast<unsigned char>(text[pos - 1]))) {
                continue;
            }
            if (end < text.size() && is_id_byte(static_cast<unsigned char>(text[end]))) {
                continue;
            }
            bag.emplace(pattern.id, pos);
        }
    }
    return bag;
}

void case_ac_exactness_vs_naive() {
    constexpr std::string_view kAlphabet = "abcde";

    /* Own the needle storage: PatternDef::needle is a view and must outlive
     * the automaton. 156 patterns (all 1/2/3-grams over a-e plus abcde),
     * which includes the overlapping "ab", "bcd" and "abcde". */
    std::vector<std::string> needles;
    for (const char a : kAlphabet) needles.emplace_back(1, a);
    for (const char a : kAlphabet) {
        for (const char b : kAlphabet) needles.emplace_back(std::string{a, b});
    }
    for (const char a : kAlphabet) {
        for (const char b : kAlphabet) {
            for (const char c : kAlphabet) needles.emplace_back(std::string{a, b, c});
        }
    }
    needles.emplace_back("abcde");

    std::vector<PatternDef> patterns;
    patterns.reserve(needles.size());
    for (std::size_t i = 0; i < needles.size(); ++i) {
        patterns.push_back(PatternDef{static_cast<std::uint32_t>(i + 1), needles[i],
                                      PatternKind::DangerousApi, needles[i], 0,
                                      SuffixClass::NonSpace});
    }
    const AcAutomaton automaton = build_automaton(std::move(patterns));

    std::mt19937 rng(0x5EED5EEDu);
    constexpr std::string_view kTextAlphabet = "abcdexyz019 _-./";
    std::uniform_int_distribution<std::size_t> char_dist(0, kTextAlphabet.size() - 1);
    std::uniform_int_distribution<std::size_t> len_dist(0, 255);

    std::size_t equal_texts = 0;
    std::size_t total_pairs = 0;
    for (int trial = 0; trial < 1000; ++trial) {
        const std::size_t length = len_dist(rng);
        std::string text(length, ' ');
        for (char& ch : text) ch = kTextAlphabet[char_dist(rng)];

        const ScanReport report = scan(automaton, text);
        const MatchBag ac = bag_of(report);
        const MatchBag naive = naive_matches(automaton, text);
        if (ac == naive) ++equal_texts;
        total_pairs += ac.size();
    }
    check(automaton.pattern_count() >= 50,
          "exactness pattern set has at least 50 patterns",
          "count=" + std::to_string(automaton.pattern_count()));
    check(equal_texts == 1000,
          "AC matches equal the naive O(n*k) oracle on 1000 random texts",
          "equal=" + std::to_string(equal_texts) + "/1000 pairs=" +
              std::to_string(total_pairs));
    check(total_pairs > 0, "exactness corpus is non-vacuous",
          "pairs=" + std::to_string(total_pairs));
}

/* ------------------------------------------------------------------ */
/* (b) Linear time and instrumented transition counts                 */
/* ------------------------------------------------------------------ */

std::string random_text(std::size_t length, std::uint32_t seed) {
    static constexpr std::string_view kAlphabet =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-./:=()[]";
    std::mt19937 rng(seed);
    std::uniform_int_distribution<std::size_t> dist(0, kAlphabet.size() - 1);
    std::string text(length, ' ');
    for (char& ch : text) ch = kAlphabet[dist(rng)];
    return text;
}

struct TimedPair {
    double ms_one = 1e300;
    double ms_ten = 1e300;
    std::size_t hits_one = 0;
    std::size_t hits_ten = 0;
};

/* Interleaved so both sizes see the same thermal/load conditions; the minimum
 * over repetitions discards scheduling spikes. */
TimedPair time_pair(const AcAutomaton& automaton, std::string_view one_mb,
                    std::string_view ten_mb, ScanStats& stats_one,
                    ScanStats& stats_ten, int reps) {
    using Clock = std::chrono::steady_clock;
    TimedPair out;
    for (int i = 0; i < reps; ++i) {
        Clock::time_point begin = Clock::now();
        const ScanReport small = scan(automaton, one_mb, stats_one);
        Clock::time_point end = Clock::now();
        out.hits_one += small.matches.size();
        out.ms_one = std::min(
            out.ms_one, std::chrono::duration<double, std::milli>(end - begin).count());

        begin = Clock::now();
        const ScanReport large = scan(automaton, ten_mb, stats_ten);
        end = Clock::now();
        out.hits_ten += large.matches.size();
        out.ms_ten = std::min(
            out.ms_ten, std::chrono::duration<double, std::milli>(end - begin).count());
    }
    return out;
}

void case_linear_time() {
    const AcAutomaton& automaton = default_automaton();
    constexpr std::size_t kOneMb = 1u << 20;
    const std::string one_mb = random_text(kOneMb, 0x1u);
    const std::string ten_mb = random_text(10 * kOneMb, 0xAu);

    ScanStats stats_one;
    ScanStats stats_ten;
    const TimedPair timed = time_pair(automaton, one_mb, ten_mb, stats_one, stats_ten, 7);
    const double ms_one = timed.ms_one;
    const double ms_ten = timed.ms_ten;
    const double ratio = ms_one > 0.0 ? ms_ten / ms_one : 1e300;

    std::printf("  timing: 1MB=%.3fms 10MB=%.3fms ratio=%.2f hits=%zu/%zu\n", ms_one,
                ms_ten, ratio, timed.hits_one, timed.hits_ten);
    std::printf("  transitions: 1MB=%zu 10MB=%zu output_visits=%zu/%zu\n",
                stats_one.transitions, stats_ten.transitions,
                stats_one.output_visits, stats_ten.output_visits);

    check(stats_one.bytes == kOneMb && stats_ten.bytes == 10 * kOneMb,
          "instrumented byte counts are exact");
    check(stats_one.transitions == kOneMb && stats_ten.transitions == 10 * kOneMb,
          "one state transition per byte: O(n), independent of pattern count",
          "k=" + std::to_string(automaton.pattern_count()));
    check(ratio <= 15.0, "10MB scan time is roughly linear in input size (ratio <= 15)",
          "ratio=" + std::to_string(ratio));
}

/* ------------------------------------------------------------------ */
/* (c) Case handling: byte-exact, case-sensitive                      */
/* ------------------------------------------------------------------ */

void case_case_sensitivity() {
    const AcAutomaton& automaton = default_automaton();

    check(has_name(scan(automaton, "aws = AKIAIOSFODNN7EXAMPLE\n"),
                   "secret.aws_access_key_id"),
          "uppercase AKIA shape is caught (case-sensitive)");
    check(!has_name(scan(automaton, "aws = akiaiosfodnn7example\n"),
                    "secret.aws_access_key_id"),
          "lowercase akia is not folded into the AKIA shape");

    check(has_name(scan(automaton, "key = subq_abcdefghijklmnopqrst\n"), "secret.subq"),
          "lowercase subq_ shape is caught");
    check(!has_name(scan(automaton, "key = SUBQ_abcdefghijklmnopqrst\n"),
                    "secret.subq"),
          "uppercase SUBQ_ is not folded into subq_");

    check(has_name(scan(automaton, kPem), "secret.pem_rsa_private_key"),
          "uppercase PEM marker is caught");
    check(!has_name(scan(automaton, "-----begin rsa private key-----"),
                    "secret.pem_rsa_private_key"),
          "lowercase PEM marker is not folded");

    check(has_name(scan(automaton, "openai = sk-abcdefghijklmnopqrst\n"),
                   "secret.openai_sk"),
          "lowercase sk- shape is caught");
    check(!has_name(scan(automaton, "openai = SK-abcdefghijklmnopqrst\n"),
                    "secret.openai_sk"),
          "uppercase SK- is not folded into sk-");
}

/* ------------------------------------------------------------------ */
/* (d) Secret shapes, redaction, and benign false positives           */
/* ------------------------------------------------------------------ */

void case_secret_shapes() {
    const AcAutomaton& automaton = default_automaton();
    const std::string text =
        std::string(kPem) +
        "openai = sk-fakefakefakefake1234\n"
        "subq = subq_fakefakefakefake1234\n"
        "aws = AKIAFAKEFAKEFAKE1234\n"
        "keyfile = /home/dev/.ssh/id_rsa\n";
    const ScanReport report = scan(automaton, text);

    check(has_name(report, "secret.pem_rsa_private_key"),
          "PEM private key header is flagged");
    check(has_name(report, "secret.openai_sk"), "sk-... token is flagged");
    check(has_name(report, "secret.subq"), "subq_... token is flagged");
    check(has_name(report, "secret.aws_access_key_id"), "AKIA... token is flagged");
    check(has_name(report, "secret.key_file_id_rsa"), "id_rsa key file name is flagged");

    check(!has_name(scan(automaton, "my_id_rsa_backup"), "secret.key_file_id_rsa"),
          "key file name requires a token boundary");
    check(!has_name(scan(automaton, "KEYFILE = ID_RSA"), "secret.key_file_id_rsa"),
          "key file name is case-sensitive");

    const std::string rendered = render_matches(report);
    check(rendered.find("fakefake") == std::string::npos &&
              rendered.find("FAKEFAKE") == std::string::npos &&
              rendered.find("MIIEowIBAAKCAQEA") == std::string::npos,
          "findings never contain the matched secret value");
}

void case_benign_corpus() {
    const AcAutomaton& automaton = default_automaton();
    static constexpr std::string_view kSubjects[] = {
        "the build cache",       "the metrics pipeline",
        "the artifact registry", "the CI runner",
        "the package mirror",    "the session store",
        "the message queue",     "the feature flag service",
        "the backup vault",      "the edge gateway",
    };
    static constexpr std::string_view kTemplates[] = {
        "Rotate the %s secret every 90 days and record the audit entry.",
        "The token bucket for %s refills at 100 requests per second.",
        "Store the %s key in the platform keystore, never in the repository.",
        "A leaked secret should be revoked, not just deleted from %s.",
        "The token for %s expires after 15 minutes.",
        "The signing key for %s is held in hardware and never exported.",
        "Document how %s rotates its secret and token material.",
        "If the key is lost, %s must re-enroll before the next deployment.",
        "The %s API token is scoped to read-only access.",
        "Audit logs redact the secret value before writing %s records.",
    };

    std::size_t checked = 0;
    std::size_t word_hits = 0;
    std::size_t flagged = 0;
    for (const std::string_view subject : kSubjects) {
        for (const std::string_view tmpl : kTemplates) {
            std::string text(tmpl);
            text.replace(text.find("%s"), 2, subject);
            if (text.find("secret") != std::string::npos ||
                text.find("token") != std::string::npos ||
                text.find("key") != std::string::npos) {
                ++word_hits;
            }
            const ScanReport report = scan(automaton, text);
            for (const Match& match : report.matches) {
                const PatternKind kind = kind_of(automaton, match);
                if (kind == PatternKind::SecretPrefix || kind == PatternKind::PemBlock ||
                    kind == PatternKind::KeyFile) {
                    ++flagged;
                }
            }
            ++checked;
        }
    }
    check(checked == 100, "benign corpus contains 100 technical strings",
          "checked=" + std::to_string(checked));
    check(word_hits == 100, "every benign string mentions secret, token or key",
          "word_hits=" + std::to_string(word_hits));
    check(flagged == 0, "0 false positives on the benign corpus",
          "flagged=" + std::to_string(flagged));
}

struct Case {
    std::string_view name;
    void (*run)();
};

constexpr Case kCases[] = {
    {"catch_pem_and_verso_key", case_catch_pem_and_verso_key},
    {"benign_password_prose", case_benign_password_prose},
    {"akia_token", case_akia_token},
    {"cve_range", case_cve_range},
    {"determinism", case_determinism},
    {"random_10k_bytes", case_random_10k_bytes},
    {"non_vacuity", case_non_vacuity},
    {"pattern_catalog", case_pattern_catalog},
    {"ac_exactness_vs_naive", case_ac_exactness_vs_naive},
    {"linear_time", case_linear_time},
    {"case_sensitivity", case_case_sensitivity},
    {"secret_shapes", case_secret_shapes},
    {"benign_corpus", case_benign_corpus},
};

bool run_case(std::string_view name) {
    for (const Case& test_case : kCases) {
        if (test_case.name == name) {
            test_case.run();
            return true;
        }
    }
    return false;
}

}  // namespace

int main(int argc, char** argv) {
    std::string_view wanted = "all";
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--case") == 0 && i + 1 < argc) {
            wanted = argv[++i];
        }
    }

    if (wanted == "all") {
        for (const Case& test_case : kCases) test_case.run();
    } else if (!run_case(wanted)) {
        std::printf("[FAIL] unknown case: %.*s\n", static_cast<int>(wanted.size()),
                    wanted.data());
        return 2;
    }

    std::printf("test_sbom_cve_ac: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
