#pragma once

/*
 * Multi-project foundation: one isolated context per project.
 *
 * Each project owns its workspace attachment, ledger, quota and quarantine
 * rights.  There is deliberately no process-global registry: every
 * `ProjectRegistry` instance is fully self-contained, so two registries in one
 * process can never observe or mutate each other's state.
 *
 * Ledger isolation invariant:
 *   <ledger_dir>/<id>/meta_ledger.jsonl
 * A project can only ever append to its own file; `record_cycle` resolves the
 * path from the registered context, never from a caller-supplied path.
 *
 * Rights are provenance, not a blanket block.  A work present locally under
 * the operator's workspace roots and owned by him is usable for every purpose
 * (index, analysis, build, study, transfer, train, pack, copy, export,
 * publish): the licence class is recorded, and no authorization step gates a
 * local work.  The single hard boundary is material whose rights are genuinely
 * unknown and which is not locally owned; it stays quarantined.
 *
 * A missing or unwritable provenance ledger does not block a locally-owned
 * work.  It is recorded as a typed `NODATA:<reason>` in `meta_ledger_path`.
 *
 * The registry's in-memory logic is header-only (all definitions are
 * `inline`).  The durable W10 portfolio store lives in
 * `src/control/project_context.cpp`, which is part of the shared-library
 * source list; `ProjectRegistry` holds it behind a `shared_ptr` so this
 * header never exposes the SQLite API.  `cyberd` and the unit test link
 * against `libcyber_harness.so`, which carries that store.
 */

#include "cyber/domain_pack_abi.hpp" // CYBER_DOMAIN_PACK_ABI_V1 + safe loader
#include "cyber/platform.hpp"         // OS seams: /proc status, executable path, fsync
#include "cyber/transfer_ledger.hpp" // operator rights policy + provenance labels

#include <algorithm>
#include <cctype>
#include <chrono>
#include <climits>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::project {

// A zero bound means unbounded.
struct ProjectQuota {
    uint64_t max_cycles  = 0;
    uint64_t max_rss_mib = 0;
};

// One goal declared by a project's project.toml ([[goals]] table).
struct ProjectGoal {
    std::string id;
    std::string statement;
    std::string target_file;
    std::string target_symbol;
    std::string plan_id;
    std::string master_plane;
    std::string owning_plan;
};

/*
 * [envelope] from a V1 project descriptor (Plan 30 §12.3).  `present` records
 * that the section was declared at all; every numeric field keeps its declared
 * value (zero is a declared zero, never "missing").
 */
struct ProjectEnvelope {
    bool        present = false;
    double      ram_target_gib = 0.0;
    double      ram_ceiling_gib = 0.0;
    double      storage_ceiling_gib = 0.0;
    uint64_t    vram_ceiling_mib = 0;
    std::string quiet_hours_local; // "HH:MM-HH:MM"
};

struct ProjectContext {
    std::string              id;
    std::string              root;             // primary root (== roots.front() once loaded)
    std::vector<std::string> roots;            // primary first, alias roots after
    std::string              ledger_dir;
    std::string              meta_ledger_path; // derived: <ledger_dir>/<id>/meta_ledger.jsonl
    std::string              workspace_db_path;
    std::string              rights;           // "owned" | "authorized" | other
    std::string              rights_class;      // recorded RightsClass name
    std::string              rights_decision;   // recorded local-purpose decision
    std::string              privacy = "private";
    ProjectQuota             quota;
    uint64_t                 cycles_used = 0;
    bool                     operator_stop = false;
    std::vector<std::string> goals;

    /* ---- W10 portfolio state (persisted to .cyber/portfolio.db) ----------
     * `cycles_used` and `sla_deadline_ns` are durable: a `rc=42` restart
     * reloads them from the portfolio row instead of resetting to zero.
     * `state` is one of ACTIVE | QUEUED | PREEMPTED | COMPLETED | PARKED. */
    std::string state           = "ACTIVE";
    std::string depends_on_id;                 // V1-first dependency edge
    int         priority_rank   = 0;
    uint64_t    sla_duration_s  = 0;
    uint64_t    sla_started_ns  = 0;
    uint64_t    sla_deadline_ns = 0;            // wall clock; survives rc=42
    uint64_t    cycles_sealed   = 0;            // milestones sealed (burn-rate numerator)
    uint64_t    milestones_total = 0;           // 0 => goals.size() (burn-rate denominator)
    std::string v1_gate_receipt;
    double      evi_score       = 0.0;          // U05 estimated value of information
    bool        evi_calibrated  = false;         // a U05 belief exists for this project

    /* ---- V1 descriptor (Plan 30 §12.3) ----------------------------------
     * `rights_basis` is the declared provenance of the material
     * (operator_owned | PERMISSIVE_OSS | QUARANTINE).  It is authoritative
     * over the legacy `rights` key: a declared QUARANTINE is never promoted
     * to operator-owned just because the root is local. */
    std::string              rights_basis;      // canonical token, empty = legacy `rights`
    workspace::RightsClass   rights_basis_class = workspace::RightsClass::UnknownQuarantine;
    bool                     rights_operator_owned = false;
    bool                     rights_owner_authorized = false;
    bool                     rights_third_party = false;
    bool                     rights_quarantined = false;
    std::vector<std::string> domain_packs;       // declared by domain_packs = [...]
    std::vector<std::string> loaded_domain_packs; // manifest pack_ids actually loaded
    std::string              domain_pack_receipt; // OK:<id>|... or typed NODATA
    ProjectEnvelope          envelope;
    bool                     sla_enabled = false;
    bool                     sla_present = false;
    bool                     quota_max_cycles_declared = false;
};

/*
 * Burn-rate watchdog verdict (Plan 30 §5.10).  A project is behind when more
 * than 30% of its SLA wall clock has elapsed while fewer than 10% of its
 * milestones are sealed; the two thresholds are named here so the rule has
 * one definition.
 */
inline constexpr double kBurnElapsedThreshold   = 0.30;
inline constexpr double kBurnMilestoneThreshold = 0.10;

struct BurnCheckpoint {
    bool     alert            = false;
    double   elapsed_frac     = 0.0;
    uint64_t milestones_done  = 0;
    uint64_t milestones_total = 0;
};

namespace detail {

namespace fs = std::filesystem;

inline constexpr const char* kOwned      = "owned";
inline constexpr const char* kAuthorized = "authorized";
inline constexpr const char* kPermissive = "permissive";

// Map the project's declared rights string onto the registry licence class.
// An unknown/empty string is UnknownQuarantine, never an implicit grant.
inline workspace::RightsClass rights_class_from_string(const std::string& rights) {
    if (rights == kOwned || rights == kAuthorized) {
        return workspace::RightsClass::OwnerAuthorized;
    }
    if (rights == kPermissive) return workspace::RightsClass::Permissive;
    return workspace::RightsClass::UnknownQuarantine;
}

// Minimal JSON string escaping for the project id, enough to keep the ledger
// one record per line even if an id contains a quote or control character.
inline std::string json_escape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (const char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    out += ' ';
                } else {
                    out += c;
                }
        }
    }
    return out;
}

// Fold raw newlines so a multi-line decision can never forge a second ledger
// record; the decision text is embedded verbatim otherwise.
inline std::string one_line(const std::string& in) {
    std::string out = in;
    for (char& c : out) {
        if (c == '\n' || c == '\r') c = ' ';
    }
    return out;
}

inline std::string trim_copy(std::string s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b])) != 0) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1])) != 0) --e;
    return s.substr(b, e - b);
}

// Drops a trailing `#` comment that is not inside a double-quoted string.
inline std::string strip_comment(const std::string& line) {
    bool in_str = false;
    for (size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (in_str && c == '\\') { ++i; continue; }
        if (c == '"') in_str = !in_str;
        else if (c == '#' && !in_str) return line.substr(0, i);
    }
    return line;
}

inline bool parse_quoted(const std::string& raw, std::string* out) {
    const std::string t = trim_copy(raw);
    if (t.size() < 2 || t.front() != '"' || t.back() != '"') return false;
    std::string v;
    for (size_t i = 1; i + 1 < t.size(); ++i) {
        const char c = t[i];
        if (c == '\\' && i + 2 < t.size()) {
            const char n = t[++i];
            switch (n) {
                case 'n':  v += '\n'; break;
                case 't':  v += '\t'; break;
                case 'r':  v += '\r'; break;
                case '"':  v += '"';  break;
                case '\\': v += '\\'; break;
                default:   v += n;    break;
            }
        } else {
            v += c;
        }
    }
    *out = std::move(v);
    return true;
}

// Parses a TOML array of basic strings: ["/a", "/b"]. Trailing commas and
// whitespace are tolerated; anything else is a typed refusal.
inline bool parse_string_array(const std::string& raw, std::vector<std::string>* out) {
    const std::string t = trim_copy(raw);
    if (t.size() < 2 || t.front() != '[' || t.back() != ']') return false;
    std::vector<std::string> vals;
    const size_t end = t.size() - 1;
    size_t i = 1;
    while (i < end) {
        while (i < end && (std::isspace(static_cast<unsigned char>(t[i])) != 0 || t[i] == ',')) {
            ++i;
        }
        if (i >= end) break;
        if (t[i] != '"') return false;
        ++i;
        std::string elem;
        bool closed = false;
        while (i < end) {
            const char c = t[i++];
            if (c == '\\' && i < end) {
                const char n = t[i++];
                switch (n) {
                    case 'n':  elem += '\n'; break;
                    case 't':  elem += '\t'; break;
                    case 'r':  elem += '\r'; break;
                    case '"':  elem += '"';  break;
                    case '\\': elem += '\\'; break;
                    default:   elem += n;    break;
                }
                continue;
            }
            if (c == '"') { closed = true; break; }
            elem += c;
        }
        if (!closed) return false;
        vals.push_back(std::move(elem));
        while (i < end && std::isspace(static_cast<unsigned char>(t[i])) != 0) ++i;
        if (i < end && t[i] != ',') return false;
    }
    *out = std::move(vals);
    return true;
}

inline std::string strip_trailing_sep(std::string s) {
    while (s.size() > 1 && s.back() == '/') s.pop_back();
    return s;
}

// True when `path` is `root` itself or lies below it on a path-separator
// boundary. `/a/root2` is NOT under `/a/root`; `/a/root/x` is.
inline bool path_under_root(std::string_view path, std::string_view root) {
    if (path.empty() || root.empty()) return false;
    const std::string p = strip_trailing_sep(std::string(path));
    const std::string r = strip_trailing_sep(std::string(root));
    if (r.empty()) return false;
    if (r == "/") return !p.empty() && p.front() == '/';
    if (p == r) return true;
    if (p.size() <= r.size()) return false;
    if (p.compare(0, r.size(), r) != 0) return false;
    return p[r.size()] == '/';
}

inline bool parse_u64(const std::string& raw, uint64_t* out) {
    const std::string t = trim_copy(raw);
    if (t.empty()) return false;
    for (const char c : t) {
        if (std::isdigit(static_cast<unsigned char>(c)) == 0) return false;
    }
    try {
        *out = std::stoull(t);
    } catch (...) {
        return false;
    }
    return true;
}

// TOML float or integer literal, fully consumed, finite and non-negative.
// A malformed or negative envelope bound is refused, never clamped to zero.
inline bool parse_nonneg_double(const std::string& raw, double* out) {
    const std::string t = trim_copy(raw);
    if (t.empty()) return false;
    char* end = nullptr;
    const double v = std::strtod(t.c_str(), &end);
    if (end == nullptr || *end != '\0') return false;
    if (!std::isfinite(v) || v < 0.0) return false;
    *out = v;
    return true;
}

inline bool parse_bool(const std::string& raw, bool* out) {
    const std::string t = trim_copy(raw);
    if (t == "true")  { *out = true;  return true; }
    if (t == "false") { *out = false; return true; }
    return false;
}

// Signed integer, fully consumed.  Used by [sla].priority_rank.
inline bool parse_i64(const std::string& raw, int64_t* out) {
    const std::string t = trim_copy(raw);
    if (t.empty()) return false;
    char* end = nullptr;
    const long long v = std::strtoll(t.c_str(), &end, 10);
    if (end == nullptr || *end != '\0') return false;
    *out = static_cast<int64_t>(v);
    return true;
}

inline bool all_digits(std::string_view s) {
    if (s.empty()) return false;
    for (const char c : s) {
        if (std::isdigit(static_cast<unsigned char>(c)) == 0) return false;
    }
    return true;
}

// "HH:MM-HH:MM", 24-hour local quiet hours.  Both endpoints must be real
// clock times; anything else is a typed refusal at the field.
inline bool valid_quiet_hours(const std::string& v) {
    if (v.size() != 11 || v[2] != ':' || v[5] != '-' || v[8] != ':') return false;
    const std::string_view h1(v.data(), 2), m1(v.data() + 3, 2);
    const std::string_view h2(v.data() + 6, 2), m2(v.data() + 9, 2);
    if (!all_digits(h1) || !all_digits(m1) || !all_digits(h2) || !all_digits(m2)) return false;
    const int hh1 = std::stoi(std::string(h1)), mm1 = std::stoi(std::string(m1));
    const int hh2 = std::stoi(std::string(h2)), mm2 = std::stoi(std::string(m2));
    return hh1 < 24 && mm1 < 60 && hh2 < 24 && mm2 < 60;
}

// Canonical rights_basis token, or "" when the value is not one of the three
// declared bases.  Case-insensitive spelling, canonical stored form.
inline std::string normalize_rights_basis(const std::string& raw) {
    const std::string t = trim_copy(raw);
    std::string lower;
    lower.reserve(t.size());
    for (const char c : t) lower += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (lower == "operator_owned" || lower == "operator-owned") return "operator_owned";
    if (lower == "permissive_oss" || lower == "permissive-oss") return "PERMISSIVE_OSS";
    if (lower == "quarantine") return "QUARANTINE";
    return {};
}

inline uint64_t wall_now_ns() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                     std::chrono::system_clock::now().time_since_epoch())
                                     .count());
}

// Resident set size in MiB, or false when the platform seam cannot measure it.
// Never returns a guessed zero: an unmeasurable envelope is refused, not
// treated as a pass.  /proc is Linux-specific, so the read goes through
// cyber/platform.hpp (typed NODATA on an OS without the pseudo-file).
inline bool read_rss_mib(uint64_t* out) {
    std::uint64_t kib = 0;
    std::string reason;
    if (!platform::self_status_kib("VmRSS", &kib, &reason)) return false;
    *out = kib / 1024;
    return true;
}

} // namespace detail

// A project matches a directory when the directory is under its primary root
// or under any alias root, on a path-separator boundary.
inline bool project_matches(const ProjectContext& ctx, std::string_view dir) {
    if (!ctx.root.empty() && detail::path_under_root(dir, ctx.root)) return true;
    for (const auto& r : ctx.roots) {
        if (detail::path_under_root(dir, r)) return true;
    }
    return false;
}

// Purpose decision for one registered project, from the basis recorded by
// ProjectRegistry::open().  QUARANTINE is denied for every purpose; an
// operator-owned local work is allowed for every purpose.
inline workspace::RightsDecision project_use_decision(const ProjectContext& ctx,
                                                      workspace::UsePurpose purpose) {
    workspace::RightsBasis basis;
    basis.cls                 = ctx.rights_basis_class;
    basis.operator_owned      = ctx.rights_operator_owned;
    basis.owner_authorized    = ctx.rights_owner_authorized;
    basis.third_party_license = ctx.rights_third_party;
    return cyber::kg::decide_provenance_use(basis, purpose);
}

/*
 * Strictness of a descriptor load.  The legacy helper keeps its documented
 * fallback/default when a policy flag is false; the V1 project init path sets
 * both flags so an absent required field is a typed refusal, never a silent
 * default.
 */
struct ProjectLoadPolicy {
    bool require_root       = false; // no fallback: root must be declared/supplied
    bool require_max_cycles = false; // no silent unbounded run
};

/*
 * Minimal TOML reader for a project descriptor. Supported shape:
 *
 *   [project]
 *   id = "A"                  # optional; must match the registry id
 *   root = "/abs/workspace"    # primary root; defaults to fallback_root
 *   roots = ["/abs/workspace", "/abs/alias"]  # optional; primary first
 *   rights = "owned"          # "owned" | "authorized"; absent => default-deny
 *   privacy = "private"
 *
 *   [quota]
 *   max_cycles = 2            # 0/absent = unbounded
 *   max_rss_mib = 256
 *
 *   [[goals]]
 *   id = "g1"
 *   statement = "..."
 *   target_file = "src/core/core.cpp"
 *   target_symbol = "generate_ulid"
 *   plan_id = "PLAN-001"
 *   master_plane = "L4"
 *
 * Unknown keys are ignored; a malformed line is a typed refusal, never a
 * silent default. `goals` may be null when the caller only needs the context.
 *
 * V1 descriptor keys (Plan 30 §12.3) are parsed exactly:
 *   [project] depends_on / rights_basis / domain_packs / repo_root (alias of root)
 *   [envelope] ram_target_gib / ram_ceiling_gib / storage_ceiling_gib /
 *              vram_ceiling_mib / quiet_hours_local
 *   [sla] enabled / duration_s / priority_rank
 * A malformed or unknown value is a typed refusal naming the exact field.
 */
inline bool load_project_config(const std::string& path, const std::string& fallback_root,
                                ProjectContext* ctx, std::vector<ProjectGoal>* goals,
                                std::string* err,
                                const ProjectLoadPolicy& policy = ProjectLoadPolicy{}) {
    const auto fail = [err](const std::string& reason) {
        if (err != nullptr) *err = reason;
        return false;
    };
    if (ctx == nullptr) return fail("NODATA:null-context");
    // A caller-supplied root is authoritative; fallback_root is never applied
    // before the descriptor has been read (a silent fallback is a refusal in
    // strict V1 mode).
    const std::string caller_root = ctx->root;

    std::ifstream in(path);
    if (!in) return fail("NODATA:project-toml-unreadable:" + path);

    std::string section = "project";
    bool goals_table = false;
    std::string declared_root;
    std::vector<std::string> declared_roots;
    bool max_cycles_declared = false;
    bool envelope_present = false;
    bool sla_present = false;
    std::string line;
    uint64_t lineno = 0;
    while (std::getline(in, line)) {
        ++lineno;
        const std::string text = detail::trim_copy(detail::strip_comment(line));
        if (text.empty()) continue;

        if (text.front() == '[') {
            const bool array = text.rfind("[[", 0) == 0;
            const std::string close_tok = array ? "]]" : "]";
            const size_t close = text.find(close_tok);
            if (close == std::string::npos) {
                return fail("NODATA:project-toml-bad-header:" + std::to_string(lineno));
            }
            section = detail::trim_copy(
                text.substr(array ? 2 : 1, close - (array ? 2 : 1)));
            goals_table = array && section == "goals";
            if (goals_table && goals != nullptr) goals->push_back(ProjectGoal{});
            continue;
        }

        const size_t eq = text.find('=');
        if (eq == std::string::npos) {
            return fail("NODATA:project-toml-bad-line:" + std::to_string(lineno));
        }
        const std::string key = detail::trim_copy(text.substr(0, eq));
        const std::string val = detail::trim_copy(text.substr(eq + 1));

        if (section == "project") {
            if (key == "roots") {
                std::vector<std::string> roots;
                if (!detail::parse_string_array(val, &roots) || roots.empty()) {
                    return fail("NODATA:project-toml-bad-value:roots");
                }
                declared_roots = std::move(roots);
            } else if (key == "root" || key == "repo_root") {
                std::string sval;
                if (!detail::parse_quoted(val, &sval) || sval.empty()) {
                    return fail("NODATA:project-toml-bad-value:" + key);
                }
                if (!declared_root.empty() && declared_root != sval) {
                    return fail("NODATA:project-toml-conflicting-field:repo_root");
                }
                declared_root = sval;
            } else if (key == "rights" || key == "privacy" || key == "id") {
                std::string sval;
                if (!detail::parse_quoted(val, &sval)) {
                    return fail("NODATA:project-toml-bad-value:" + key);
                }
                if (key == "rights") ctx->rights = sval;
                else if (key == "privacy") ctx->privacy = sval;
                else if (key == "id" && !ctx->id.empty() && ctx->id != sval) {
                    return fail("NODATA:project-id-mismatch");
                }
            } else if (key == "depends_on") {
                std::string sval;
                if (!detail::parse_quoted(val, &sval) || detail::trim_copy(sval).empty()) {
                    return fail("NODATA:project-toml-bad-value:depends_on");
                }
                ctx->depends_on_id = sval;
            } else if (key == "rights_basis") {
                std::string sval;
                if (!detail::parse_quoted(val, &sval)) {
                    return fail("NODATA:project-toml-bad-value:rights_basis");
                }
                const std::string canonical = detail::normalize_rights_basis(sval);
                if (canonical.empty()) {
                    return fail("NODATA:project-toml-bad-value:rights_basis:" + sval);
                }
                ctx->rights_basis = canonical;
            } else if (key == "domain_packs") {
                std::vector<std::string> packs;
                if (!detail::parse_string_array(val, &packs)) {
                    return fail("NODATA:project-toml-bad-value:domain_packs");
                }
                for (const auto& pack : packs) {
                    if (detail::trim_copy(pack).empty()) {
                        return fail("NODATA:project-toml-bad-value:domain_packs");
                    }
                }
                ctx->domain_packs = std::move(packs);
            }
        } else if (section == "quota") {
            if (key == "max_cycles" || key == "max_rss_mib") {
                uint64_t uval = 0;
                if (!detail::parse_u64(val, &uval)) {
                    return fail("NODATA:project-toml-bad-value:" + key);
                }
                if (key == "max_cycles") {
                    ctx->quota.max_cycles = uval;
                    max_cycles_declared = true;
                } else {
                    ctx->quota.max_rss_mib = uval;
                }
            }
        } else if (section == "envelope") {
            envelope_present = true;
            if (key == "ram_target_gib" || key == "ram_ceiling_gib" ||
                key == "storage_ceiling_gib") {
                double dval = 0.0;
                if (!detail::parse_nonneg_double(val, &dval)) {
                    return fail("NODATA:project-toml-bad-value:" + key);
                }
                if (key == "ram_target_gib") ctx->envelope.ram_target_gib = dval;
                else if (key == "ram_ceiling_gib") ctx->envelope.ram_ceiling_gib = dval;
                else ctx->envelope.storage_ceiling_gib = dval;
            } else if (key == "vram_ceiling_mib") {
                uint64_t uval = 0;
                if (!detail::parse_u64(val, &uval)) {
                    return fail("NODATA:project-toml-bad-value:vram_ceiling_mib");
                }
                ctx->envelope.vram_ceiling_mib = uval;
            } else if (key == "quiet_hours_local") {
                std::string sval;
                if (!detail::parse_quoted(val, &sval) || !detail::valid_quiet_hours(sval)) {
                    return fail("NODATA:project-toml-bad-value:quiet_hours_local");
                }
                ctx->envelope.quiet_hours_local = sval;
            } else {
                return fail("NODATA:project-toml-unknown-key:envelope:" + key);
            }
        } else if (section == "sla") {
            sla_present = true;
            if (key == "enabled") {
                bool bval = false;
                if (!detail::parse_bool(val, &bval)) {
                    return fail("NODATA:project-toml-bad-value:enabled");
                }
                ctx->sla_enabled = bval;
            } else if (key == "duration_s") {
                uint64_t uval = 0;
                if (!detail::parse_u64(val, &uval)) {
                    return fail("NODATA:project-toml-bad-value:duration_s");
                }
                ctx->sla_duration_s = uval;
            } else if (key == "priority_rank") {
                int64_t ival = 0;
                if (!detail::parse_i64(val, &ival) || ival < 0 || ival > INT_MAX) {
                    return fail("NODATA:project-toml-bad-value:priority_rank");
                }
                ctx->priority_rank = static_cast<int>(ival);
            } else {
                return fail("NODATA:project-toml-unknown-key:sla:" + key);
            }
        } else if (section == "goals" && goals_table && goals != nullptr && !goals->empty()) {
            ProjectGoal& g = goals->back();
            if (key == "id" || key == "statement" || key == "target_file" ||
                key == "target_symbol" || key == "plan_id" || key == "master_plane" ||
                key == "owning_plan") {
                std::string sval;
                if (!detail::parse_quoted(val, &sval)) {
                    return fail("NODATA:project-toml-bad-value:" + key);
                }
                if (key == "id") g.id = sval;
                else if (key == "statement") g.statement = sval;
                else if (key == "target_file") g.target_file = sval;
                else if (key == "target_symbol") g.target_symbol = sval;
                else if (key == "plan_id") g.plan_id = sval;
                else if (key == "master_plane") g.master_plane = sval;
                else if (key == "owning_plan") g.owning_plan = sval;
            }
        }
    }

    ctx->envelope.present = envelope_present;
    ctx->sla_present = sla_present;
    ctx->quota_max_cycles_declared = max_cycles_declared;
    if (ctx->sla_enabled && ctx->sla_duration_s == 0) {
        return fail("NODATA:project-toml-bad-value:sla.duration_s");
    }
    if (policy.require_max_cycles && !max_cycles_declared) {
        return fail("NODATA:project-toml-missing-field:max_cycles");
    }

    // Assemble the root list. `roots` is authoritative when present; `root` is
    // the primary root and is prepended if it is not already listed.
    if (!declared_roots.empty()) {
        if (!declared_root.empty() &&
            std::find(declared_roots.begin(), declared_roots.end(), declared_root) ==
                declared_roots.end()) {
            declared_roots.insert(declared_roots.begin(), declared_root);
        }
        ctx->roots = std::move(declared_roots);
        ctx->root  = ctx->roots.front();
    } else if (!declared_root.empty()) {
        ctx->root = declared_root;
        ctx->roots.assign(1, declared_root);
    } else if (!caller_root.empty()) {
        ctx->root = caller_root;
        ctx->roots.assign(1, caller_root);
    } else if (!fallback_root.empty() && !policy.require_root) {
        ctx->root = fallback_root;
        ctx->roots.assign(1, fallback_root);
    } else {
        // Absent root is a typed refusal naming the field: a fallback path is
        // never adopted silently by the strict V1 init path.
        return fail("NODATA:project-toml-missing-field:root");
    }
    if (ctx->roots.empty()) ctx->roots.assign(1, ctx->root);

    // Wire every declared domain pack through the shipped safe loader.  A pack
    // that cannot be resolved is a typed NODATA receipt, not a silent load; a
    // pack that resolves but fails a gate is a hard refusal naming the field.
    if (!ctx->domain_packs.empty()) {
        std::string receipt;
        const std::filesystem::path descriptor_dir =
            std::filesystem::path(path).parent_path();
        for (const std::string& name : ctx->domain_packs) {
            std::filesystem::path candidate(name);
            std::error_code ec;
            if (!candidate.is_absolute()) candidate = descriptor_dir / "packs" / name;
            if (!std::filesystem::exists(candidate, ec) && candidate.extension().empty()) {
                candidate += ".so";
            }
            if (!std::filesystem::exists(candidate, ec) || ec) {
                receipt += (receipt.empty() ? "" : ";") +
                           std::string("NODATA:domain-pack-not-found:") + name;
                continue;
            }
            std::string pin;
            {
                std::ifstream pin_in(candidate.string() + ".sha256");
                if (pin_in) pin_in >> pin;
            }
            if (pin.empty()) return fail("NODATA:domain-pack-sha256-missing:" + name);
            cyber::domain::LoadedDomainPack pack =
                cyber::domain::load_native_domain_pack(candidate, pin, {}, ctx->root);
            if (!pack.load_error.empty()) {
                return fail("NODATA:domain-pack-load:" + name + ":" + pack.load_error);
            }
            const std::string pack_id =
                pack.manifest.pack_id != nullptr ? pack.manifest.pack_id : name;
            ctx->loaded_domain_packs.push_back(pack_id);
            receipt += (receipt.empty() ? "" : ";") + std::string("OK:") + pack_id;
        }
        ctx->domain_pack_receipt = receipt;
    }

    if (err != nullptr) err->clear();
    return true;
}

// Strict V1 descriptor load used by the project init path: no root fallback
// and no silently unbounded cycle budget.
inline bool load_project_descriptor(const std::string& path, ProjectContext* ctx,
                                    std::vector<ProjectGoal>* goals, std::string* err) {
    ProjectLoadPolicy policy;
    policy.require_root = true;
    policy.require_max_cycles = true;
    return load_project_config(path, {}, ctx, goals, err, policy);
}

/* ---------------------------------------------------------- portfolio ---
 * W10 persistence lives in src/control/project_context.cpp behind this
 * forward declaration so the header stays free of the SQLite API.  The
 * registry owns a shared handle: two views of one .cyber/portfolio.db see one
 * connection, and a default-constructed registry has none (in-memory only,
 * exactly the historical behaviour).
 */
namespace detail {

class PortfolioDb;

bool portfolio_open(std::shared_ptr<PortfolioDb>* db, const std::string& path,
                    std::string* err);
bool portfolio_restore(const std::shared_ptr<PortfolioDb>& db, ProjectContext* ctx,
                       std::string* err);
bool portfolio_upsert(const std::shared_ptr<PortfolioDb>& db, const ProjectContext& ctx,
                      std::string* err);
bool portfolio_record_burn(const std::shared_ptr<PortfolioDb>& db,
                           const std::string& project_id, const BurnCheckpoint& checkpoint,
                           uint64_t ts_ns, std::string* err);
bool portfolio_checkpoint(const std::shared_ptr<PortfolioDb>& db, std::string* err);

} // namespace detail

class ProjectRegistry {
public:
    // Rejects an empty or duplicate id, a missing root, and rights outside
    // {"owned", "authorized"}.  On failure `*err` is a typed "NODATA:<reason>".
    inline bool open(ProjectContext ctx, std::string* err) {
        const auto fail = [err](const char* reason) {
            if (err != nullptr) *err = reason;
            return false;
        };

        if (ctx.id.empty()) return fail("NODATA:empty-id");
        if (projects_.find(ctx.id) != projects_.end()) return fail("NODATA:duplicate-id");

        if (ctx.root.empty()) return fail("NODATA:missing-root");
        {
            std::error_code ec;
            if (!detail::fs::exists(detail::fs::path(ctx.root), ec) || ec) {
                return fail("NODATA:missing-root");
            }
        }
        // The primary root is always first; alias roots follow it.
        ctx.roots.erase(std::remove(ctx.roots.begin(), ctx.roots.end(), ctx.root),
                        ctx.roots.end());
        ctx.roots.insert(ctx.roots.begin(), ctx.root);

        // Rights are provenance, not a blanket block.  A declared V1
        // `rights_basis` is authoritative: a local root is NOT silently
        // promoted to operator-owned when the descriptor says QUARANTINE.  The
        // legacy `rights` key keeps its historical behaviour (a local root is
        // ownership) only when no basis was declared.
        workspace::RightsBasis basis;
        if (!ctx.rights_basis.empty()) {
            if (ctx.rights_basis == "operator_owned") {
                basis.cls              = workspace::RightsClass::OwnerAuthorized;
                basis.operator_owned   = true;
                basis.owner_authorized = true;
            } else if (ctx.rights_basis == "PERMISSIVE_OSS") {
                basis.cls                 = workspace::RightsClass::Permissive;
                basis.third_party_license = true;
            } else if (ctx.rights_basis == "QUARANTINE") {
                basis.cls = workspace::RightsClass::UnknownQuarantine;
            } else {
                const std::string reason = "NODATA:rights-basis-invalid:" + ctx.rights_basis;
                return fail(reason.c_str());
            }
        } else {
            basis.cls = detail::rights_class_from_string(ctx.rights);
            basis.operator_owned = true;
            basis.owner_authorized = ctx.rights == detail::kOwned ||
                                     ctx.rights == detail::kAuthorized;
            basis.third_party_license = ctx.rights == detail::kPermissive;
        }
        basis.reason = cyber::kg::rights_provenance_name(basis);
        ctx.rights_basis_class     = basis.cls;
        ctx.rights_operator_owned  = basis.operator_owned;
        ctx.rights_owner_authorized = basis.owner_authorized;
        ctx.rights_third_party     = basis.third_party_license;
        ctx.rights_quarantined     = ctx.rights_basis == "QUARANTINE";
        const workspace::UsePurpose purpose = workspace::UsePurpose::LocalAnalysis;
        const workspace::RightsDecision decision =
            cyber::kg::decide_provenance_use(basis, purpose);
        ctx.rights_class = workspace::rights_class_name(basis.cls);
        ctx.rights_decision = workspace::rights_decision_name(decision);
        // A declared QUARANTINE is registered so it can be held and inspected,
        // but every use is refused (admit() and authorize_use()).
        if (decision == workspace::RightsDecision::Deny && !ctx.rights_quarantined) {
            const std::string reason = std::string("NODATA:rights-denied:") +
                                       ctx.rights_class + ":" +
                                       workspace::use_purpose_name(purpose);
            return fail(reason.c_str());
        }

        // The provenance ledger is attribution, not a gate.  A missing or
        // unwritable ledger never blocks a locally-owned work; the provenance
        // path is recorded as a typed NODATA instead.
        if (ctx.ledger_dir.empty()) {
            ctx.meta_ledger_path = "NODATA:missing-ledger-dir";
        } else {
            // Derive the ledger path here; callers cannot point a project at
            // another project's ledger.
            const detail::fs::path project_dir = detail::fs::path(ctx.ledger_dir) / ctx.id;
            std::error_code ec;
            detail::fs::create_directories(project_dir, ec);
            if (ec) {
                ctx.meta_ledger_path = "NODATA:ledger-unwritable";
            } else {
                ctx.meta_ledger_path = (project_dir / "meta_ledger.jsonl").string();
                // Touch the ledger so an opened project always has its own file.
                std::ofstream probe(ctx.meta_ledger_path, std::ios::app);
                if (!probe) ctx.meta_ledger_path = "NODATA:ledger-unwritable";
            }
        }

        // A fresh registration starts with a zero cycle counter; an operator
        // stop carried in by the caller is preserved (it is durable state).
        ctx.cycles_used = 0;

        // W10: with a portfolio attached, a `rc=42` restart restores the
        // durable SLA and cycle counters for THIS project id only.  No row is
        // a fresh project (counters stay zero), never an error.
        if (portfolio_ != nullptr) {
            std::string perr;
            if (!detail::portfolio_restore(portfolio_, &ctx, &perr)) {
                return fail(perr.c_str());
            }
        }

        // [sla] enabled in the descriptor starts a wall-clock SLA, unless the
        // portfolio restored a persisted deadline (which is never extended).
        if (ctx.sla_enabled && ctx.sla_duration_s > 0 && ctx.sla_deadline_ns == 0) {
            ctx.sla_started_ns = detail::wall_now_ns();
            ctx.sla_deadline_ns = ctx.sla_started_ns + ctx.sla_duration_s * 1000000000ull;
        }

        // Bind the id to this root in the durable store immediately: a second
        // registry can then never re-point an existing project id at another
        // root (repo_root is UNIQUE, and portfolio_restore refuses a mismatch)
        // and a fresh project's counters/deadline are durable from open on.
        if (portfolio_ != nullptr) {
            std::string perr;
            if (!detail::portfolio_upsert(portfolio_, ctx, &perr)) return fail(perr.c_str());
        }

        projects_.emplace(ctx.id, std::move(ctx));

        if (err != nullptr) err->clear();
        return true;
    }

    inline void close(const std::string& id) { projects_.erase(id); }

    // Borrowed pointer into the registry; null when the id is not open.
    inline ProjectContext* get(const std::string& id) {
        auto it = projects_.find(id);
        return it == projects_.end() ? nullptr : &it->second;
    }

    /*
     * Purpose gate for one registered project.  Export/Transfer/Pack of a
     * declared QUARANTINE project is refused here (the root being local is not
     * an implicit ownership grant).  On refusal `*why` is typed:
     *   NODATA:rights-denied:<class>:<purpose>:<decision>
     */
    inline bool authorize_use(const std::string& id, workspace::UsePurpose purpose,
                              std::string* why) const {
        auto it = projects_.find(id);
        if (it == projects_.end()) {
            if (why != nullptr) *why = "NODATA:unknown-project";
            return false;
        }
        const ProjectContext& ctx = it->second;
        const workspace::RightsDecision decision = project_use_decision(ctx, purpose);
        if (decision != workspace::RightsDecision::Allow) {
            if (why != nullptr) {
                *why = std::string("NODATA:rights-denied:") + ctx.rights_class + ":" +
                       workspace::use_purpose_name(purpose) + ":" +
                       workspace::rights_decision_name(decision);
            }
            return false;
        }
        if (why != nullptr) why->clear();
        return true;
    }

    // Sorted project ids.
    inline std::vector<std::string> list() const {
        std::vector<std::string> ids;
        ids.reserve(projects_.size());
        for (const auto& [id, ctx] : projects_) {
            (void)ctx;
            ids.push_back(id);
        }
        return ids; // std::map iteration is already sorted
    }

    /* ------------------------------------------------------ portfolio ----
     * W10 multi-project SLA persistence.  Without `attach_portfolio` the
     * registry is in-memory only (historical behaviour).  Once attached,
     * every open/cycle/state change is mirrored to .cyber/portfolio.db so an
     * `rc=42` restart reloads the same counters and deadlines per project.
     */

    inline bool attach_portfolio(const std::string& db_path, std::string* err) {
        return detail::portfolio_open(&portfolio_, db_path, err);
    }

    inline void detach_portfolio() { portfolio_.reset(); }

    inline bool has_portfolio() const noexcept { return portfolio_ != nullptr; }

    // Persist one open project's row now.
    inline bool persist(const std::string& id, std::string* err) {
        if (portfolio_ == nullptr) {
            if (err != nullptr) *err = "NODATA:portfolio-not-attached";
            return false;
        }
        auto it = projects_.find(id);
        if (it == projects_.end()) {
            if (err != nullptr) *err = "NODATA:unknown-project";
            return false;
        }
        return detail::portfolio_upsert(portfolio_, it->second, err);
    }

    // U09 drain-and-checkpoint: persist every open project, then truncate the
    // WAL so a restart reads a clean durable snapshot.
    inline bool checkpoint(std::string* err) {
        if (portfolio_ == nullptr) {
            if (err != nullptr) *err = "NODATA:portfolio-not-attached";
            return false;
        }
        for (const auto& [id, ctx] : projects_) {
            std::string perr;
            if (!detail::portfolio_upsert(portfolio_, ctx, &perr)) {
                if (err != nullptr) *err = id + ":" + perr;
                return false;
            }
        }
        return detail::portfolio_checkpoint(portfolio_, err);
    }

    // State transition (ACTIVE | QUEUED | PREEMPTED | COMPLETED | PARKED),
    // persisted immediately when a portfolio is attached.
    inline bool set_state(const std::string& id, const std::string& state, std::string* err) {
        auto it = projects_.find(id);
        if (it == projects_.end()) {
            if (err != nullptr) *err = "NODATA:unknown-project";
            return false;
        }
        if (state.empty()) {
            if (err != nullptr) *err = "NODATA:empty-state";
            return false;
        }
        it->second.state = state;
        return sync_portfolio(it->second, err);
    }

    // Record a wall-clock SLA: the deadline is computed once and persisted, so
    // a restart can never extend it.
    inline bool set_sla(const std::string& id, uint64_t started_ns, uint64_t duration_s,
                        std::string* err) {
        auto it = projects_.find(id);
        if (it == projects_.end()) {
            if (err != nullptr) *err = "NODATA:unknown-project";
            return false;
        }
        ProjectContext& ctx = it->second;
        ctx.sla_started_ns = started_ns;
        ctx.sla_duration_s = duration_s;
        ctx.sla_deadline_ns = started_ns + duration_s * 1000000000ull;
        return sync_portfolio(ctx, err);
    }

    // Seal one verified milestone: advances cycles_sealed (the burn-rate
    // numerator) and persists it, so the count survives a restart.
    inline bool seal_milestone(const std::string& id, std::string* err) {
        auto it = projects_.find(id);
        if (it == projects_.end()) {
            if (err != nullptr) *err = "NODATA:unknown-project";
            return false;
        }
        ++it->second.cycles_sealed;
        return sync_portfolio(it->second, err);
    }

    /* Plan 30 §5.10 burn-rate watchdog.  Evaluates this project's SLA wall
     * clock against its sealed-milestone fraction and appends one row to
     * portfolio_burn_checkpoints (the alert's receipt).
     *
     *   elapsed_frac = (now - sla_started_ns) / (sla_duration_s * 1e9)
     *   sealed_frac  = cycles_sealed / (milestones_total or goals.size())
     *   alert        = elapsed_frac > 30% && sealed_frac < 10%
     *
     * A project with no SLA or no milestones is a typed NODATA, never a
     * silent pass; an alert is a successful evaluation (`out->alert`). */
    inline bool evaluate_burn(const std::string& id, uint64_t now_ns,
                              BurnCheckpoint* out, std::string* err) {
        if (out != nullptr) *out = BurnCheckpoint{};
        auto it = projects_.find(id);
        if (it == projects_.end()) {
            if (err != nullptr) *err = "NODATA:unknown-project";
            return false;
        }
        const ProjectContext& ctx = it->second;
        if (ctx.sla_duration_s == 0 || ctx.sla_started_ns == 0) {
            if (err != nullptr) *err = "NODATA:no-sla";
            return false;
        }
        const uint64_t total =
            ctx.milestones_total != 0 ? ctx.milestones_total
                                      : static_cast<uint64_t>(ctx.goals.size());
        if (total == 0) {
            if (err != nullptr) *err = "NODATA:no-milestones";
            return false;
        }
        if (portfolio_ == nullptr) {
            if (err != nullptr) *err = "NODATA:portfolio-not-attached";
            return false;
        }

        const uint64_t window_ns = ctx.sla_duration_s * 1000000000ull;
        const uint64_t elapsed_ns =
            now_ns > ctx.sla_started_ns ? now_ns - ctx.sla_started_ns : 0;
        BurnCheckpoint cp;
        cp.elapsed_frac =
            static_cast<double>(elapsed_ns) / static_cast<double>(window_ns);
        cp.milestones_done  = ctx.cycles_sealed;
        cp.milestones_total = total;
        const double sealed_frac = static_cast<double>(cp.milestones_done) /
                                   static_cast<double>(cp.milestones_total);
        cp.alert = cp.elapsed_frac > kBurnElapsedThreshold &&
                   sealed_frac < kBurnMilestoneThreshold;

        std::string perr;
        if (!detail::portfolio_record_burn(portfolio_, ctx.id, cp, detail::wall_now_ns(),
                                           &perr)) {
            if (err != nullptr) *err = perr;
            return false;
        }
        if (out != nullptr) *out = cp;
        if (err != nullptr) err->clear();
        return true;
    }

    /* P1 EDF+EVI selection: among ACTIVE, dependency-satisfied, admissible
     * projects pick (earliest sla_deadline_ns, then highest U05 evi_score,
     * then lowest priority_rank, then id).  A zero deadline means "no SLA" and
     * sorts last.  Returns "" with `why = NODATA:no-admissible-project`.
     *
     * EVI is only a tie-break when both sides carry a calibrated U05 belief
     * (`evi_calibrated`).  When a deadline tie is broken by priority_rank
     * instead, the selection is still returned but `why` is the typed
     * `NODATA:evi-uncalibrated` - never a silent 0.0 pretending to be EVI. */
    inline std::string select_next_edf_evi(std::string* why) const {
        const ProjectContext* best = nullptr;
        bool uncalibrated_tie = false;
        for (const auto& [id, ctx] : projects_) {
            (void)id;
            if (ctx.state != "ACTIVE") continue;
            if (!ctx.depends_on_id.empty()) {
                auto dep = projects_.find(ctx.depends_on_id);
                if (dep != projects_.end() && dep->second.state != "COMPLETED") continue;
            }
            std::string refusal;
            if (!admit(ctx.id, &refusal)) continue;
            if (best == nullptr) {
                best = &ctx;
                continue;
            }
            if (edf_before(ctx, *best)) {
                if (effective_deadline(ctx) == effective_deadline(*best)) {
                    if (!(ctx.evi_calibrated && best->evi_calibrated)) {
                        uncalibrated_tie = true;
                    }
                } else {
                    // A strictly earlier deadline replaces the tie group.
                    uncalibrated_tie = false;
                }
                best = &ctx;
            }
        }
        if (best == nullptr) {
            if (why != nullptr) *why = "NODATA:no-admissible-project";
            return {};
        }
        if (why != nullptr) *why = uncalibrated_tie ? "NODATA:evi-uncalibrated" : "";
        return best->id;
    }

    /* Preempt at a DAG node boundary when the EDF winner's slack is below
     * `slack_threshold_ns`: every other ACTIVE project becomes PREEMPTED and is
     * persisted.  Returns the preempted ids (empty when no preemption). */
    inline std::vector<std::string> preempt_for_deadline(uint64_t now_ns,
                                                        uint64_t slack_threshold_ns,
                                                        std::string* err) {
        std::vector<std::string> preempted;
        const ProjectContext* winner = nullptr;
        for (const auto& [id, ctx] : projects_) {
            (void)id;
            if (ctx.state != "ACTIVE" || ctx.sla_deadline_ns == 0) continue;
            if (winner == nullptr || edf_before(ctx, *winner)) winner = &ctx;
        }
        if (winner == nullptr) {
            if (err != nullptr) err->clear();
            return preempted;
        }
        const uint64_t slack =
            winner->sla_deadline_ns > now_ns ? winner->sla_deadline_ns - now_ns : 0;
        if (slack >= slack_threshold_ns) {
            if (err != nullptr) err->clear();
            return preempted;
        }
        const std::string winner_id = winner->id;
        for (auto& [id, ctx] : projects_) {
            if (id == winner_id || ctx.state != "ACTIVE") continue;
            ctx.state = "PREEMPTED";
            preempted.push_back(id);
            std::string perr;
            if (!sync_portfolio(ctx, &perr)) {
                if (err != nullptr) *err = id + ":" + perr;
                return preempted;
            }
        }
        if (err != nullptr) err->clear();
        return preempted;
    }

    // Read-only preflight: the same operator-stop / cycle / rss envelope that
    // record_cycle enforces, without writing anything. Lets a caller refuse a
    // cycle BEFORE running it instead of overshooting the quota by one.
    inline bool admit(const std::string& id, std::string* why) const {
        const auto fail = [why](const char* reason) {
            if (why != nullptr) *why = reason;
            return false;
        };
        auto it = projects_.find(id);
        if (it == projects_.end()) return fail("NODATA:unknown-project");
        const ProjectContext& ctx = it->second;
        if (ctx.rights_quarantined) return fail("NODATA:rights-quarantined");
        if (ctx.operator_stop) return fail("NODATA:operator-stop");
        if (ctx.quota.max_cycles != 0 && ctx.cycles_used >= ctx.quota.max_cycles) {
            return fail("NODATA:quota-exhausted");
        }
        if (ctx.quota.max_rss_mib != 0) {
            uint64_t rss = 0;
            if (!detail::read_rss_mib(&rss)) return fail("NODATA:rss-unmeasurable");
            if (rss > ctx.quota.max_rss_mib) return fail("NODATA:rss-quota-exceeded");
        }
        if (why != nullptr) why->clear();
        return true;
    }

    /* CW_M_PROJECT_STATE_BLEED guard.  Resolve a caller-supplied write target
     * for `id` and refuse it when it lands inside any OTHER registered
     * project's root or ledger tree.  A project may only write inside its own
     * roots (or its own provenance ledger).  Refusals are typed:
     *   NODATA:project-state-bleed:<other-id>  cross-project write
     *   NODATA:outside-project-root            not inside this project's tree
     *   NODATA:unknown-project                 unknown id
     * The path is lexically normalized first, so `../<other-root>/x` cannot
     * hide a bleed behind a relative escape. */
    inline bool guard_write(const std::string& id, const std::string& target,
                            std::string* why) const {
        const auto refuse = [why](const std::string& reason) {
            if (why != nullptr) *why = reason;
            return false;
        };
        auto it = projects_.find(id);
        if (it == projects_.end()) return refuse("NODATA:unknown-project");
        const std::string resolved =
            detail::fs::path(target).lexically_normal().string();
        for (const auto& [other_id, other] : projects_) {
            if (other_id == id) continue;
            bool inside = false;
            for (const auto& r : other.roots) {
                inside = inside || detail::path_under_root(resolved, r);
            }
            if (other.meta_ledger_path.rfind("NODATA:", 0) != 0) {
                inside = inside ||
                         detail::path_under_root(
                             resolved,
                             detail::fs::path(other.meta_ledger_path).parent_path().string());
            }
            if (inside) return refuse("NODATA:project-state-bleed:" + other_id);
        }
        bool own = false;
        for (const auto& r : it->second.roots) {
            own = own || detail::path_under_root(resolved, r);
        }
        if (it->second.meta_ledger_path.rfind("NODATA:", 0) != 0) {
            own = own || detail::path_under_root(
                             resolved,
                             detail::fs::path(it->second.meta_ledger_path).parent_path().string());
        }
        if (!own) return refuse("NODATA:outside-project-root");
        if (why != nullptr) why->clear();
        return true;
    }

    /* Write one file on behalf of `id`, relative to its primary root.  The
     * target is guarded (guard_write) before anything is created, so a
     * `..`-escaped or absolute path into another project's tree is refused
     * with a typed reason and nothing is written.  This is the production call
     * path for the isolation guard. */
    inline bool write_project_file(const std::string& id, const std::string& rel_path,
                                   const std::string& bytes, std::string* why) {
        auto it = projects_.find(id);
        if (it == projects_.end()) {
            if (why != nullptr) *why = "NODATA:unknown-project";
            return false;
        }
        const detail::fs::path target =
            (detail::fs::path(it->second.root) / rel_path).lexically_normal();
        if (!guard_write(id, target.string(), why)) return false;
        std::error_code ec;
        detail::fs::create_directories(target.parent_path(), ec);
        if (ec) {
            if (why != nullptr) *why = "NODATA:write-dir-unwritable";
            return false;
        }
        std::ofstream out(target, std::ios::app | std::ios::binary);
        if (!out) {
            if (why != nullptr) *why = "NODATA:write-unwritable";
            return false;
        }
        out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        if (!out) {
            if (why != nullptr) *why = "NODATA:write-unwritable";
            return false;
        }
        if (why != nullptr) why->clear();
        return true;
    }

    // Enforces operator stop and the cycle quota, appends exactly one line to
    // this project's own ledger and increments its own counter.  On refusal
    // `*why` is a typed "NODATA:<reason>" and nothing is written.
    //
    // When the provenance ledger is unavailable the locally-owned work is not
    // blocked: the cycle counts and returns true with
    // `*why` = "NODATA:ledger-unavailable" (a provenance notice, not a
    // refusal).  Rights never gate the cycle; quota and operator stop do.
    inline bool record_cycle(const std::string& id, const std::string& decision_json,
                             std::string* why) {
        const auto fail = [why](const char* reason) {
            if (why != nullptr) *why = reason;
            return false;
        };

        auto it = projects_.find(id);
        if (it == projects_.end()) return fail("NODATA:unknown-project");

        std::string refusal;
        if (!admit(id, &refusal)) return fail(refusal.c_str());

        ProjectContext& ctx = it->second;

        // The ledger is provenance, not a gate.  When it is unavailable the
        // cycle still counts and runs; `*why` carries the typed NODATA notice
        // (a non-empty `why` on a true return is provenance, not a refusal).
        if (ctx.meta_ledger_path.rfind("NODATA:", 0) == 0) {
            ++ctx.cycles_used;
            if (!sync_portfolio(ctx, why)) return false;
            if (why != nullptr) *why = "NODATA:ledger-unavailable";
            return true;
        }

        // Append exactly one line to this project's own ledger.
        std::ofstream out(ctx.meta_ledger_path, std::ios::app);
        if (!out) {
            // The use is permitted; only its provenance is unavailable.
            ++ctx.cycles_used;
            if (!sync_portfolio(ctx, why)) return false;
            if (why != nullptr) *why = "NODATA:ledger-unavailable";
            return true;
        }

        const uint64_t cycle = ctx.cycles_used + 1;
        out << "{\"project\":\"" << detail::json_escape(ctx.id) << "\",\"cycle\":" << cycle
            << ",\"decision\":" << detail::one_line(decision_json) << "}\n";
        out.flush();
        if (!out) return fail("NODATA:ledger-unwritable");

        ++ctx.cycles_used;
        if (!sync_portfolio(ctx, why)) return false;
        if (why != nullptr) why->clear();
        return true;
    }

private:
    // A zero deadline is "no SLA" and sorts last.
    static uint64_t effective_deadline(const ProjectContext& c) noexcept {
        constexpr uint64_t kNoDeadline = std::numeric_limits<uint64_t>::max();
        return c.sla_deadline_ns == 0 ? kNoDeadline : c.sla_deadline_ns;
    }

    // EDF first, then U05 EVI (descending, only when both beliefs are
    // calibrated), then priority_rank (ascending), then the stable id.
    static bool edf_before(const ProjectContext& a, const ProjectContext& b) noexcept {
        const uint64_t da = effective_deadline(a);
        const uint64_t db = effective_deadline(b);
        if (da != db) return da < db;
        if (a.evi_calibrated && b.evi_calibrated && a.evi_score != b.evi_score) {
            return a.evi_score > b.evi_score;
        }
        if (a.priority_rank != b.priority_rank) return a.priority_rank < b.priority_rank;
        return a.id < b.id;
    }

    // Mirror one project row into the portfolio DB when attached.
    inline bool sync_portfolio(const ProjectContext& ctx, std::string* why) {
        if (portfolio_ == nullptr) return true;
        std::string perr;
        if (!detail::portfolio_upsert(portfolio_, ctx, &perr)) {
            if (why != nullptr) *why = perr;
            return false;
        }
        return true;
    }

    std::map<std::string, ProjectContext> projects_;
    std::shared_ptr<detail::PortfolioDb> portfolio_;
};

} // namespace cyber::project
