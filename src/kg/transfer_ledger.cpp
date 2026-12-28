#include "cyber/transfer_ledger.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace cyber::kg {

namespace {

using cyber::sqlite::Api;

/* ---------------------------------------------------------------------------
 * String helpers
 * ------------------------------------------------------------------------- */

std::string to_lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

std::string_view trim_view(std::string_view s) noexcept {
    std::size_t begin = 0;
    std::size_t end   = s.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(s[begin]))) ++begin;
    while (end > begin && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(begin, end - begin);
}

std::string trim(std::string_view s) { return std::string(trim_view(s)); }

bool ieq(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        const auto ca = static_cast<unsigned char>(a[i]);
        const auto cb = static_cast<unsigned char>(b[i]);
        if (std::tolower(ca) != std::tolower(cb)) return false;
    }
    return true;
}

bool contains_ci(std::string_view hay, std::string_view needle) {
    if (needle.empty()) return true;
    return to_lower(hay).find(to_lower(needle)) != std::string::npos;
}

bool starts_with_ci(std::string_view s, std::string_view prefix) noexcept {
    if (s.size() < prefix.size()) return false;
    return ieq(s.substr(0, prefix.size()), prefix);
}

bool is_nodata(std::string_view s) {
    const auto t = trim_view(s);
    return t.empty() || starts_with_ci(t, "nodata");
}

bool is_quarantine(std::string_view verdict) {
    return ieq(trim_view(verdict), "quarantine");
}

bool is_authorized_copy(std::string_view verdict) {
    return ieq(trim_view(verdict), "authorized-copy");
}

bool is_shipped(std::string_view verdict) {
    const auto t = trim_view(verdict);
    return !ieq(t, "quarantine") && !ieq(t, "reject");
}

/*
 * Locality means the source lies under the operator's workspace roots.
 *
 * This build has no registry-supplied root list for the ledger, so the
 * operator's root is $HOME (documented, not guessed): a source repo that
 * resolves to an existing directory under $HOME is material the operator
 * already holds. Mere existence is not ownership - an arbitrary directory
 * such as /tmp/foo is NOT operator-owned, so unknown-rights material there
 * stays under the quarantine boundary for every purpose. Paths are compared
 * after weakly_canonical resolution, component by component (never by string
 * prefix), so ".." traversal and sibling directory names do not masquerade
 * as the operator's root.
 */
bool path_is_under(const std::filesystem::path& child, const std::filesystem::path& parent) {
    if (parent.empty()) return false;
    auto cit = child.begin();
    for (auto pit = parent.begin(); pit != parent.end(); ++pit, ++cit) {
        if (cit == child.end() || *pit != *cit) return false;
    }
    return true;
}

/* Exact directory-component exclusions for ownership: source inside a
 * dependency cache or VCS metadata directory is not the operator's own work.
 * Component-wise (never a substring), so "vendorlib" is not "vendor". */
bool is_excluded_component(const std::filesystem::path& p) {
    for (const auto& part : p) {
        const std::string c = to_lower(part.string());
        if (c == "node_modules" || c == "vendor" || c == "third_party" || c == "third-party" ||
            c == ".nuget" || c == ".git") {
            return true;
        }
    }
    return false;
}

/* A source locator resolved to a real root.  `rights` stays
 * UnknownQuarantine unless a WorkspaceRegistry measured a licence for it. */
struct SourceResolution {
    std::filesystem::path  root;
    bool                   present = false;
    workspace::RightsClass rights  = workspace::RightsClass::UnknownQuarantine;
    std::string            repo_uid;
};

std::optional<SourceResolution> match_registry_entry(
        const workspace::WorkspaceRegistry& reg, std::string_view token) {
    const std::string name(token);
    /* repo_uid is identity: an exact uid wins even after the repo moved. */
    for (const auto& e : reg.entries()) {
        if (e.repo_uid == name) {
            return SourceResolution{e.root_path, e.present, e.rights, e.repo_uid};
        }
    }
    /* A root_path locator is matched exactly. */
    for (const auto& e : reg.entries()) {
        if (e.root_path == name) {
            return SourceResolution{e.root_path, e.present, e.rights, e.repo_uid};
        }
    }
    /* A bare repo *name* is the basename of a present root; never for a
     * path-shaped locator, which must not be guessed onto another repo. */
    if (token.find('/') == std::string_view::npos) {
        for (const auto& e : reg.entries()) {
            if (e.present && std::filesystem::path(e.root_path).filename().string() == name) {
                return SourceResolution{e.root_path, e.present, e.rights, e.repo_uid};
            }
        }
    }
    return std::nullopt;
}

std::vector<std::filesystem::path> registry_candidates() {
    std::vector<std::filesystem::path> out;
    if (const char* env = std::getenv("CYBER_WORKSPACE_REGISTRY"); env != nullptr && env[0] != '\0') {
        out.emplace_back(env);
        return out;
    }
    if (const char* home = std::getenv("HOME"); home != nullptr && home[0] != '\0') {
        out.emplace_back(std::filesystem::path(home) / ".cyber" / "workspace_registry.json");
        out.emplace_back(std::filesystem::path(home) / ".cyber" / "workspace.json");
    }
    out.emplace_back(".cyber/workspace_registry.json");
    out.emplace_back(".cyber/workspace.json");
    return out;
}

/* Last resort for a bare repo name/uid: measure the local workspace once with
 * WorkspaceRegistry.  Root is $CYBER_WORKSPACE_ROOT, else
 * $HOME/Documents/Github when it exists, else $HOME.  Cached for the process;
 * the scan itself is bounded by ScanLimits. */
const std::vector<SourceResolution>& scanned_workspace() {
    static const std::vector<SourceResolution> entries = [] {
        std::vector<SourceResolution> out;
        std::filesystem::path root;
        if (const char* env = std::getenv("CYBER_WORKSPACE_ROOT");
            env != nullptr && env[0] != '\0') {
            root = env;
        } else if (const char* home = std::getenv("HOME"); home != nullptr && home[0] != '\0') {
            root = std::filesystem::path(home) / "Documents" / "Github";
            std::error_code ec;
            if (!std::filesystem::is_directory(root, ec) || ec) root = home;
        }
        std::error_code ec;
        if (root.empty() || !std::filesystem::is_directory(root, ec) || ec) return out;
        workspace::WorkspaceRegistry reg;
        workspace::ScanLimits limits;
        limits.max_depth = 5;
        reg.merge(reg.scan(root, limits));
        for (const auto& e : reg.entries()) {
            out.push_back(SourceResolution{e.root_path, e.present, e.rights, e.repo_uid});
        }
        return out;
    }();
    return entries;
}

std::optional<SourceResolution> registry_resolve(std::string_view token) {
    for (const auto& path : registry_candidates()) {
        std::error_code ec;
        if (!std::filesystem::is_regular_file(path, ec) || ec) continue;
        workspace::WorkspaceRegistry reg;
        if (!reg.load(path)) continue;
        if (auto hit = match_registry_entry(reg, token); hit.has_value()) return hit;
    }
    const std::vector<SourceResolution>& scanned = scanned_workspace();
    for (const auto& e : scanned) {
        if (e.repo_uid == token) return e;
    }
    if (token.find('/') == std::string_view::npos) {
        const std::string name(token);
        for (const auto& e : scanned) {
            if (e.present && std::filesystem::path(e.root).filename().string() == name) return e;
        }
    }
    return std::nullopt;
}

SourceResolution resolve_source(std::string_view source_repo) {
    SourceResolution out;
    if (source_repo.empty()) return out;

    std::error_code ec;
    const std::filesystem::path direct{std::string(source_repo)};
    if (std::filesystem::is_directory(direct, ec) && !ec) {
        const std::filesystem::path canon = std::filesystem::weakly_canonical(direct, ec);
        out.root = ec ? direct : canon;
        out.present = true;
        return out;
    }
    /* A path-shaped locator that does not exist stays unknown: it must never
     * be guessed onto a registry repo that happens to share its basename. */
    if (source_repo.find('/') != std::string_view::npos) return out;

    const std::optional<SourceResolution> hit = registry_resolve(source_repo);
    if (!hit.has_value()) return out;
    const std::filesystem::path canon = std::filesystem::weakly_canonical(hit->root, ec);
    if (ec || !std::filesystem::is_directory(canon, ec) || ec) return out;
    out.root = canon;
    out.present = true;
    out.rights = hit->rights;
    out.repo_uid = hit->repo_uid;
    return out;
}

bool source_is_local(const SourceResolution& src) {
    if (!src.present) return false;

    /* A repo_uid is identity, not a filesystem path: resolve it through the
     * registry and judge locality from the registered root.  A uid that no
     * longer resolves is not local; when the registry is unavailable the root
     * already resolved by resolve_source is still usable. */
    std::filesystem::path root = src.root;
    if (!src.repo_uid.empty()) {
        const std::optional<SourceResolution> hit = registry_resolve(src.repo_uid);
        if (hit.has_value()) {
            if (!hit->present) return false;
            root = hit->root;
        } else if (root.empty()) {
            return false;
        }
    }
    if (root.empty()) return false;

    const char* home_env = std::getenv("HOME");
    if (home_env == nullptr || home_env[0] == '\0') return false;

    std::error_code ec;
    root = std::filesystem::weakly_canonical(root, ec);
    if (ec) return false;
    const std::filesystem::path canonical_home =
        std::filesystem::weakly_canonical(std::filesystem::path(home_env), ec);
    if (ec) return false;
    if (!path_is_under(root, canonical_home)) return false;
    /* $HOME containment alone is not ownership: dependency and VCS subtrees
     * are excluded component by component. */
    return !is_excluded_component(root);
}

bool is_third_party_path(std::string_view path) {
    const std::string p = to_lower(path);
    return p.find("node_modules") != std::string::npos ||
           p.find("/vendor/") != std::string::npos ||
           p.rfind("vendor/", 0) == 0 ||
           p.find("third_party") != std::string::npos ||
           p.find("third-party") != std::string::npos ||
           p.find(".nuget") != std::string::npos;
}

/* A vendored/third-party locator: either the path inside the repo or the repo
 * root itself can name a dependency cache, VCS metadata or vendor tree. */
bool has_vendored_path(const TransferRow& r) {
    return is_third_party_path(r.source_path) || is_third_party_path(r.source_repo);
}

/* The row claims the work as the owner's own: an owner-authorization licence
 * or an owner-authorization provenance string. */
bool is_owner_claim(const TransferRow& r) {
    return classify_license(r.source_license) == LicenseClass::OwnerAuthorized ||
           contains_ci(r.operator_authorization, "owner-authorization") ||
           contains_ci(r.operator_authorization, "owner authorization");
}

/* Neutral provenance labels. A rights class is attribution, never a gate. */
const char* rights_class_name(std::string_view license) {
    switch (classify_license(license)) {
        case LicenseClass::OwnerAuthorized:  return "RIGHTS:operator-owned";
        case LicenseClass::Permissive:       return "RIGHTS:permissive";
        case LicenseClass::ThirdParty:       return "RIGHTS:third-party";
        case LicenseClass::UnknownQuarantine: break;
    }
    return "RIGHTS:unknown-quarantine";
}

/* Measured basis for one ledger row: what the licence says about the work and
 * whether the operator already holds the source locally. */
workspace::RightsBasis rights_basis_for(const TransferRow& r) {
    workspace::RightsBasis basis;
    const SourceResolution src = resolve_source(r.source_repo);
    switch (classify_license(r.source_license)) {
        case LicenseClass::OwnerAuthorized:
            basis.cls = workspace::RightsClass::OwnerAuthorized;
            basis.owner_authorized = true;
            break;
        case LicenseClass::Permissive:
        case LicenseClass::ThirdParty:
            basis.cls = workspace::RightsClass::Permissive;
            basis.third_party_license = true;
            break;
        case LicenseClass::UnknownQuarantine:
            basis.cls = workspace::RightsClass::UnknownQuarantine;
            break;
    }
    /* A NODATA licence on a registry-measured repo inherits the measured
     * class as provenance. Ownership is decided separately below. */
    if (basis.cls == workspace::RightsClass::UnknownQuarantine && src.present) {
        switch (src.rights) {
            case workspace::RightsClass::OwnerAuthorized:
                basis.cls = workspace::RightsClass::OwnerAuthorized;
                basis.owner_authorized = true;
                break;
            case workspace::RightsClass::Permissive:
                basis.cls = workspace::RightsClass::Permissive;
                basis.third_party_license = true;
                break;
            case workspace::RightsClass::UnknownQuarantine:
                break;
        }
    }
    basis.operator_owned = source_is_local(src);
    basis.reason = rights_provenance_name(basis);
    return basis;
}

/* ---------------------------------------------------------------------------
 * Canonical JSON
 * ------------------------------------------------------------------------- */

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    for (char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(static_cast<unsigned char>(c) >> 4) & 0xF]);
                    out.push_back(kHex[static_cast<unsigned char>(c) & 0xF]);
                } else {
                    out.push_back(c);
                }
        }
    }
    return out;
}

void add_str(std::string& out, bool& first, std::string_view key, std::string_view value) {
    if (!first) out.push_back(',');
    first = false;
    out.push_back('"');
    out += key;
    out += "\":\"";
    out += json_escape(value);
    out.push_back('"');
}

void add_num(std::string& out, bool& first, std::string_view key, uint64_t value) {
    if (!first) out.push_back(',');
    first = false;
    out.push_back('"');
    out += key;
    out += "\":";
    out += std::to_string(value);
}

std::string canonical_row_json(const TransferRow& r) {
    std::string out;
    out.push_back('{');
    bool first = true;
    add_str(out, first, "transfer_id", r.transfer_id);
    add_str(out, first, "source_repo", r.source_repo);
    add_str(out, first, "source_path", r.source_path);
    add_str(out, first, "source_commit", r.source_commit);
    add_str(out, first, "source_license", r.source_license);
    add_str(out, first, "source_sha256", r.source_sha256);
    add_str(out, first, "concept_summary", r.concept_summary);
    add_str(out, first, "target_plan", r.target_plan);
    add_str(out, first, "target_path", r.target_path);
    add_num(out, first, "copied_lines", r.copied_lines);
    add_num(out, first, "longest_copied_run", r.longest_copied_run);
    add_str(out, first, "clearance_sha256", r.clearance_sha256);
    add_str(out, first, "operator_authorization", r.operator_authorization);
    add_str(out, first, "reviewer_plane", r.reviewer_plane);
    add_str(out, first, "verdict", r.verdict);
    add_num(out, first, "timestamp", r.timestamp);
    out.push_back('}');
    return out;
}

/* ---------------------------------------------------------------------------
 * SQLite plumbing
 * ------------------------------------------------------------------------- */

constexpr const char* kColumns =
    "transfer_id, source_repo, source_path, source_commit, source_license, "
    "source_sha256, concept_summary, target_plan, target_path, clearance_sha256, "
    "operator_authorization, reviewer_plane, verdict, copied_lines, "
    "longest_copied_run, timestamp";

constexpr const char* kSchema =
    "CREATE TABLE IF NOT EXISTS transfer_ledger ("
    " transfer_id TEXT PRIMARY KEY NOT NULL,"
    " source_repo TEXT NOT NULL,"
    " source_path TEXT NOT NULL,"
    " source_commit TEXT NOT NULL,"
    " source_license TEXT NOT NULL,"
    " source_sha256 TEXT NOT NULL,"
    " concept_summary TEXT NOT NULL,"
    " target_plan TEXT NOT NULL,"
    " target_path TEXT NOT NULL,"
    " clearance_sha256 TEXT NOT NULL,"
    " operator_authorization TEXT NOT NULL,"
    " reviewer_plane TEXT NOT NULL,"
    " verdict TEXT NOT NULL,"
    " copied_lines INTEGER NOT NULL,"
    " longest_copied_run INTEGER NOT NULL,"
    " timestamp INTEGER NOT NULL"
    ");";

struct Stmt final {
    sqlite3_stmt* s = nullptr;

    Stmt() = default;
    explicit Stmt(sqlite3_stmt* stmt) : s(stmt) {}
    ~Stmt() { if (s) Api::get().finalize(s); }

    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
    Stmt(Stmt&& other) noexcept : s(other.s) { other.s = nullptr; }
    Stmt& operator=(Stmt&& other) noexcept {
        if (this != &other) {
            if (s) Api::get().finalize(s);
            s = other.s;
            other.s = nullptr;
        }
        return *this;
    }

    sqlite3_stmt* get() const noexcept { return s; }
};

void exec_sql(sqlite3* db, const char* sql) {
    const auto& api = Api::get();
    char* errmsg = nullptr;
    if (api.exec(db, sql, nullptr, nullptr, &errmsg) != SQLITE_OK) {
        std::string msg = errmsg ? std::string(errmsg)
                                 : (db ? std::string(api.errmsg(db)) : std::string("sqlite exec failed"));
        if (errmsg) api.free(errmsg);
        throw std::runtime_error("transfer_ledger sqlite exec failed: " + msg);
    }
    if (errmsg) api.free(errmsg);
}

void bind_text(sqlite3_stmt* stmt, int index, std::string_view value) {
    Api::get().bind_text(stmt, index, value.data(), static_cast<int>(value.size()),
                         CYBER_SQLITE_TRANSIENT);
}

std::string column_text(sqlite3_stmt* stmt, int column) {
    const auto& api = Api::get();
    const unsigned char* txt = api.column_text(stmt, column);
    if (!txt) return {};
    const int n = api.column_bytes(stmt, column);
    return std::string(reinterpret_cast<const char*>(txt), static_cast<std::size_t>(n));
}

TransferRow read_row(sqlite3_stmt* stmt) {
    const auto& api = Api::get();
    TransferRow r;
    r.transfer_id            = column_text(stmt, 0);
    r.source_repo            = column_text(stmt, 1);
    r.source_path            = column_text(stmt, 2);
    r.source_commit          = column_text(stmt, 3);
    r.source_license         = column_text(stmt, 4);
    r.source_sha256          = column_text(stmt, 5);
    r.concept_summary        = column_text(stmt, 6);
    r.target_plan            = column_text(stmt, 7);
    r.target_path            = column_text(stmt, 8);
    r.clearance_sha256       = column_text(stmt, 9);
    r.operator_authorization = column_text(stmt, 10);
    r.reviewer_plane         = column_text(stmt, 11);
    r.verdict                = column_text(stmt, 12);
    r.copied_lines           = static_cast<uint32_t>(api.column_int64(stmt, 13));
    r.longest_copied_run     = static_cast<uint32_t>(api.column_int64(stmt, 14));
    r.timestamp              = static_cast<uint64_t>(api.column_int64(stmt, 15));
    return r;
}

void insert_row(sqlite3* db, const TransferRow& r) {
    const auto& api = Api::get();
    const std::string sql =
        std::string("INSERT INTO transfer_ledger (") + kColumns + ") VALUES "
        "(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)";
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(db, sql.c_str(), -1, &raw, nullptr) != SQLITE_OK) {
        throw std::runtime_error(std::string("transfer_ledger prepare failed: ") + api.errmsg(db));
    }
    Stmt stmt(raw);
    bind_text(stmt.get(), 1, r.transfer_id);
    bind_text(stmt.get(), 2, r.source_repo);
    bind_text(stmt.get(), 3, r.source_path);
    bind_text(stmt.get(), 4, r.source_commit);
    bind_text(stmt.get(), 5, r.source_license);
    bind_text(stmt.get(), 6, r.source_sha256);
    bind_text(stmt.get(), 7, r.concept_summary);
    bind_text(stmt.get(), 8, r.target_plan);
    bind_text(stmt.get(), 9, r.target_path);
    bind_text(stmt.get(), 10, r.clearance_sha256);
    bind_text(stmt.get(), 11, r.operator_authorization);
    bind_text(stmt.get(), 12, r.reviewer_plane);
    bind_text(stmt.get(), 13, r.verdict);
    api.bind_int64(stmt.get(), 14, static_cast<int64_t>(r.copied_lines));
    api.bind_int64(stmt.get(), 15, static_cast<int64_t>(r.longest_copied_run));
    api.bind_int64(stmt.get(), 16, static_cast<int64_t>(r.timestamp));
    if (api.step(stmt.get()) != SQLITE_DONE) {
        throw std::runtime_error(std::string("transfer_ledger insert failed: ") + api.errmsg(db));
    }
}

void validate_for_write(const TransferLedger& ledger, const TransferRow& r) {
    if (trim_view(r.transfer_id).empty()) {
        throw std::invalid_argument("transfer_ledger: transfer_id is required");
    }
    if (ledger.get(r.transfer_id).has_value()) {
        throw std::invalid_argument("transfer_ledger: duplicate transfer_id " + r.transfer_id);
    }
    if (trim_view(r.source_license).empty()) {
        throw std::invalid_argument("transfer_ledger: source_license must never be empty");
    }
    const bool authorized = is_authorized_copy(r.verdict);
    if (authorized && is_nodata(r.source_commit)) {
        /* Provenance is what remains: a copy with no attributable source
         * commit cannot be recorded honestly. */
        throw std::invalid_argument(
            "transfer_ledger: authorized-copy requires a real source_commit");
    }
    /* Operator authorization is provenance, not a gate: a NODATA value is
     * recorded verbatim on the row instead of refusing the use.  The one hard
     * boundary is rights that are genuinely unknown and not locally owned. */
    const auto basis = rights_basis_for(r);
    if (decide_provenance_use(basis, workspace::UsePurpose::Transfer) ==
            workspace::RightsDecision::Deny &&
        !is_quarantine(r.verdict)) {
        throw std::invalid_argument(
            "transfer_ledger: RIGHTS:unknown-quarantine requires verdict=quarantine");
    }
    if (has_vendored_path(r) && !is_quarantine(r.verdict) && is_owner_claim(r)) {
        throw std::invalid_argument(
            "transfer_ledger: RED:vendored-as-owned: a vendored/third-party path "
            "cannot be claimed as owner-authored");
    }
}

/* ---------------------------------------------------------------------------
 * Exact longest common substring: suffix automaton
 * ------------------------------------------------------------------------- */

struct SamState {
    int link = -1;
    int len  = 0;
    std::vector<std::pair<unsigned char, int>> next;
};

int sam_next(const std::vector<SamState>& states, int state, unsigned char c) {
    for (const auto& [ch, to] : states[static_cast<std::size_t>(state)].next) {
        if (ch == c) return to;
    }
    return -1;
}

void sam_set_next(std::vector<SamState>& states, int state, unsigned char c, int to) {
    auto& edges = states[static_cast<std::size_t>(state)].next;
    for (auto& [ch, dst] : edges) {
        if (ch == c) {
            dst = to;
            return;
        }
    }
    edges.emplace_back(c, to);
}

} // namespace

/* ---------------------------------------------------------------------------
 * Licence classification
 * ------------------------------------------------------------------------- */

LicenseClass classify_license(std::string_view license_text) {
    const std::string s = to_lower(trim_view(license_text));
    if (s.empty()) return LicenseClass::UnknownQuarantine;

    /* A package manifest is not a licence, even when it has a "license" key. */
    if (s.front() == '{') return LicenseClass::UnknownQuarantine;

    const auto has = [&s](std::string_view needle) {
        return s.find(needle) != std::string::npos;
    };

    /* An explicit owner grant outranks the underlying "all rights reserved". */
    if (has("owner-authoriz") || has("owner authoriz") ||
        has("authorized by the owner") || has("owner grants") || has("owner grant")) {
        return LicenseClass::OwnerAuthorized;
    }

    /* SPDX identifier lines. */
    const auto spdx_pos = s.find("spdx-license-identifier:");
    if (spdx_pos != std::string::npos) {
        const std::string id = trim(std::string_view(s).substr(spdx_pos + 23));
        if (id.find("mit") != std::string::npos || id.find("apache") != std::string::npos ||
            id.find("bsd") != std::string::npos || id.find("isc") != std::string::npos) {
            return LicenseClass::Permissive;
        }
        if (id.find("owner") != std::string::npos) {
            return LicenseClass::OwnerAuthorized;
        }
    }

    /* Bare SPDX ids are accepted as licence evidence. */
    static constexpr std::string_view kPermissiveIds[] = {
        "mit", "apache-2.0", "apache 2.0", "bsd", "bsd-2-clause", "bsd-3-clause",
        "isc", "0bsd",
    };
    for (const auto id : kPermissiveIds) {
        if (s == id) return LicenseClass::Permissive;
    }

    /* Full licence text. */
    if (has("permission is hereby granted, free of charge") || has("mit license")) {
        return LicenseClass::Permissive;
    }
    if (has("apache license") && (has("version 2.0") || has("2.0"))) {
        return LicenseClass::Permissive;
    }
    if (has("redistribution and use in source and binary forms")) {
        return LicenseClass::Permissive;
    }
    if (has("isc license") || has("permission to use, copy, modify, and/or distribute")) {
        return LicenseClass::Permissive;
    }

    /* Explicit third-party / vendored marker without a recognised licence. */
    if (has("third-party") || has("third party") || has("vendored")) {
        return LicenseClass::ThirdParty;
    }

    /* All-rights-reserved and everything unrecognised: default deny. */
    return LicenseClass::UnknownQuarantine;
}

/* ---------------------------------------------------------------------------
 * Exact run length
 * ------------------------------------------------------------------------- */

std::size_t longest_copied_run(std::string_view source, std::string_view target) {
    if (source.empty() || target.empty()) return 0;

    std::vector<SamState> states;
    states.reserve(source.size() * 2 + 1);
    states.emplace_back();
    int last = 0;

    for (const unsigned char c : source) {
        const int cur = static_cast<int>(states.size());
        states.emplace_back();
        states[static_cast<std::size_t>(cur)].len =
            states[static_cast<std::size_t>(last)].len + 1;

        int p = last;
        while (p != -1 && sam_next(states, p, c) == -1) {
            sam_set_next(states, p, c, cur);
            p = states[static_cast<std::size_t>(p)].link;
        }
        if (p == -1) {
            states[static_cast<std::size_t>(cur)].link = 0;
        } else {
            const int q = sam_next(states, p, c);
            if (states[static_cast<std::size_t>(p)].len + 1 ==
                states[static_cast<std::size_t>(q)].len) {
                states[static_cast<std::size_t>(cur)].link = q;
            } else {
                const int clone = static_cast<int>(states.size());
                states.push_back(states[static_cast<std::size_t>(q)]);
                states[static_cast<std::size_t>(clone)].len =
                    states[static_cast<std::size_t>(p)].len + 1;
                while (p != -1 && sam_next(states, p, c) == q) {
                    sam_set_next(states, p, c, clone);
                    p = states[static_cast<std::size_t>(p)].link;
                }
                states[static_cast<std::size_t>(q)].link   = clone;
                states[static_cast<std::size_t>(cur)].link = clone;
            }
        }
        last = cur;
    }

    std::size_t best = 0;
    int v = 0;
    int l = 0;
    for (const unsigned char c : target) {
        while (v != -1 && sam_next(states, v, c) == -1) {
            v = states[static_cast<std::size_t>(v)].link;
            if (v != -1) {
                l = std::min(l, states[static_cast<std::size_t>(v)].len);
            }
        }
        if (v == -1) {
            v = 0;
            l = 0;
            continue;
        }
        v = sam_next(states, v, c);
        ++l;
        best = std::max(best, static_cast<std::size_t>(l));
    }
    return best;
}

/* ---------------------------------------------------------------------------
 * Clearance and receipt block
 * ------------------------------------------------------------------------- */

std::string compute_clearance_sha256(const TransferRow& row) {
    std::string canon;
    const auto append = [&canon](std::string_view v) {
        canon += std::to_string(v.size());
        canon.push_back(':');
        canon.append(v);
        canon.push_back(';');
    };
    append(row.source_sha256);
    append(row.target_path);
    append(std::to_string(row.longest_copied_run));
    append(row.reviewer_plane);
    append(row.verdict);
    return cyber::core::sha256_hex(canon);
}

const char* rights_receipt_name(const TransferRow& row) {
    /* Attribution first: a vendored/third-party locator claimed as the owner's
     * own is a rights contradiction, whatever the verdict. */
    if (has_vendored_path(row) && is_owner_claim(row)) return "RED:vendored-as-owned";
    /* Unknown rights that are not locally owned are the quarantine boundary. */
    if (classify_license(row.source_license) == LicenseClass::UnknownQuarantine &&
        !source_is_local(resolve_source(row.source_repo))) {
        return "RED:RIGHTS_UNKNOWN";
    }
    return rights_class_name(row.source_license);
}

std::string receipt_transfer_block(const TransferRow& row) {
    std::string out;
    out.push_back('{');
    bool first = true;
    add_str(out, first, "transfer_id", row.transfer_id);
    add_str(out, first, "source_repo", row.source_repo);
    add_str(out, first, "source_commit", row.source_commit);
    add_str(out, first, "source_sha256", row.source_sha256);
    add_str(out, first, "source_license", row.source_license);
    add_str(out, first, "rights_class", rights_receipt_name(row));
    add_num(out, first, "longest_copied_run", row.longest_copied_run);
    add_str(out, first, "clearance_sha256", row.clearance_sha256);
    add_str(out, first, "operator_authorization", row.operator_authorization);
    add_str(out, first, "reviewer_plane", row.reviewer_plane);
    add_str(out, first, "tost_verdict", "NODATA:unbuilt");
    add_str(out, first, "verdict", row.verdict);
    out.push_back('}');
    return out;
}

/* ---------------------------------------------------------------------------
 * TransferLedger
 * ------------------------------------------------------------------------- */

struct TransferLedger::Impl {
    sqlite3* db = nullptr;
};

TransferLedger::TransferLedger(std::string db_path) : impl_(std::make_unique<Impl>()) {
    const auto& api = Api::get();
    const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
    if (api.open_v2(db_path.c_str(), &impl_->db, flags, nullptr) != SQLITE_OK) {
        std::string msg = impl_->db ? std::string(api.errmsg(impl_->db))
                                    : std::string("sqlite3_open_v2 failed");
        if (impl_->db) {
            api.close_v2(impl_->db);
            impl_->db = nullptr;
        }
        throw std::runtime_error("transfer_ledger open failed: " + msg);
    }
    api.busy_timeout(impl_->db, 5000);
    exec_sql(impl_->db, "PRAGMA journal_mode=WAL;");
    exec_sql(impl_->db, kSchema);
}

TransferLedger::~TransferLedger() {
    if (impl_ && impl_->db) {
        Api::get().close_v2(impl_->db);
        impl_->db = nullptr;
    }
}

void TransferLedger::add(const TransferRow& row) {
    validate_for_write(*this, row);
    insert_row(impl_->db, row);
}

void TransferLedger::import_row(const TransferRow& row) {
    if (trim_view(row.transfer_id).empty()) {
        throw std::invalid_argument("transfer_ledger: transfer_id is required");
    }
    if (get(row.transfer_id).has_value()) {
        throw std::invalid_argument("transfer_ledger: duplicate transfer_id " + row.transfer_id);
    }
    insert_row(impl_->db, row);
}

std::optional<TransferRow> TransferLedger::get(std::string_view transfer_id) const {
    const auto& api = Api::get();
    const std::string sql =
        std::string("SELECT ") + kColumns + " FROM transfer_ledger WHERE transfer_id=?1";
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(impl_->db, sql.c_str(), -1, &raw, nullptr) != SQLITE_OK) {
        throw std::runtime_error(std::string("transfer_ledger prepare failed: ") +
                                 api.errmsg(impl_->db));
    }
    Stmt stmt(raw);
    bind_text(stmt.get(), 1, transfer_id);
    const int rc = api.step(stmt.get());
    if (rc == SQLITE_ROW) return read_row(stmt.get());
    if (rc != SQLITE_DONE) {
        throw std::runtime_error(std::string("transfer_ledger select failed: ") +
                                 api.errmsg(impl_->db));
    }
    return std::nullopt;
}

std::vector<TransferRow> TransferLedger::all() const {
    const auto& api = Api::get();
    const std::string sql =
        std::string("SELECT ") + kColumns + " FROM transfer_ledger ORDER BY transfer_id";
    sqlite3_stmt* raw = nullptr;
    if (api.prepare_v2(impl_->db, sql.c_str(), -1, &raw, nullptr) != SQLITE_OK) {
        throw std::runtime_error(std::string("transfer_ledger prepare failed: ") +
                                 api.errmsg(impl_->db));
    }
    Stmt stmt(raw);
    std::vector<TransferRow> rows;
    int rc = api.step(stmt.get());
    while (rc == SQLITE_ROW) {
        rows.push_back(read_row(stmt.get()));
        rc = api.step(stmt.get());
    }
    if (rc != SQLITE_DONE) {
        throw std::runtime_error(std::string("transfer_ledger select failed: ") +
                                 api.errmsg(impl_->db));
    }
    return rows;
}

std::string TransferLedger::to_canonical_json() const {
    const auto rows = all();
    std::string out;
    out.push_back('[');
    bool first = true;
    for (const auto& row : rows) {
        if (!first) out.push_back(',');
        first = false;
        out += canonical_row_json(row);
    }
    out.push_back(']');
    return out;
}

std::string TransferLedger::sha256_hex() const {
    return cyber::core::sha256_hex(to_canonical_json());
}

/* ---------------------------------------------------------------------------
 * Audit
 * ------------------------------------------------------------------------- */

AuditResult audit(const TransferLedger& ledger) {
    AuditResult result;
    for (const auto& row : ledger.all()) {
        const std::string& id = row.transfer_id;
        const bool authorized = is_authorized_copy(row.verdict);
        const bool shipped    = is_shipped(row.verdict);

        if (row.longest_copied_run >= kMaxUnlicensedCopiedRun && !authorized) {
            result.violations.push_back(
                "CW_TRANSFER_COPY_40CHAR_NO_ROW:" + id + ":run=" +
                std::to_string(row.longest_copied_run));
        }

        /* Operator authorization is provenance, not a cut-wire: a NODATA
         * value stays visible on the row and is not a rights violation. */

        if (shipped &&
            decide_provenance_use(rights_basis_for(row), workspace::UsePurpose::Export) ==
                workspace::RightsDecision::Deny) {
            result.violations.push_back(
                "CW_TRANSFER_LICENSE_UNKNOWN_SHIPPED:" + id + ":" + row.source_license);
        }

        /* CW_TRANSFER_VENDORED_AS_OWNED: a vendored/third-party locator may
         * never be promoted under an owner-authored claim.  The writer gate
         * refuses add(); this catches rows imported from external receipts. */
        if (!is_quarantine(row.verdict) && has_vendored_path(row) && is_owner_claim(row)) {
            result.violations.push_back(
                "CW_TRANSFER_VENDORED_AS_OWNED:" + id +
                ":RED:vendored-as-owned:source=" +
                (is_third_party_path(row.source_path) ? row.source_path
                                                     : row.source_repo));
        }

        const bool copied = row.copied_lines > 0 || row.longest_copied_run > 0 || authorized;
        if (copied && is_nodata(row.source_commit)) {
            result.violations.push_back("CW_TRANSFER_NO_COMMIT:" + id);
        }

        const std::string expected = compute_clearance_sha256(row);
        if (id.empty() || row.clearance_sha256 != expected) {
            result.violations.push_back(
                "CW_TRANSFER_RECEIPT_MISMATCH:" + id + ":expected=" + expected);
        }
    }
    return result;
}

} // namespace cyber::kg
