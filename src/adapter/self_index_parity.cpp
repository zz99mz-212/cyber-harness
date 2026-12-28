#include "cyber/self_index_parity.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/workspace.hpp"
#include "cyber/workspace_index.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <unistd.h>

namespace cyber::workspace {
namespace {

constexpr std::string_view kParityDomain = "self-index-parity-v1";

json::Value jstr(std::string_view s) {
    json::Value v;
    v.kind = json::Value::Kind::String;
    v.text = std::string(s);
    return v;
}

json::Value jbool(bool b) {
    json::Value v;
    v.kind = json::Value::Kind::Bool;
    v.boolean = b;
    return v;
}

json::Value ju64(std::uint64_t n) {
    json::Value v;
    v.kind = json::Value::Kind::Number;
    v.literal = std::to_string(n);
    v.number = static_cast<double>(n);
    return v;
}

void add_field(json::Value& obj, std::string_view key, json::Value value) {
    obj.fields.emplace_back(std::string(key), std::move(value));
}

std::string serialize_or_empty(const json::Value& v) {
    std::string out;
    if (!json::serialize(v, &out)) out.clear();
    return out;
}

std::string trim_copy(std::string_view s) {
    std::size_t a = 0;
    std::size_t b = s.size();
    while (a < b && std::isspace(static_cast<unsigned char>(s[a])) != 0) ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1])) != 0) --b;
    return std::string(s.substr(a, b - a));
}

/* Blank C/C++ comments and string/char literals while preserving newlines so
 * line numbers stay exact. */
std::string scrub_cpp(std::string_view src) {
    std::string out;
    out.reserve(src.size());
    bool line_comment = false;
    bool block_comment = false;
    bool in_string = false;
    bool in_char = false;
    bool escape = false;
    for (std::size_t i = 0; i < src.size(); ++i) {
        const char c = src[i];
        const char n = (i + 1 < src.size()) ? src[i + 1] : '\0';
        if (line_comment) {
            if (c == '\n') {
                line_comment = false;
                out.push_back('\n');
            } else {
                out.push_back(' ');
            }
        } else if (block_comment) {
            if (c == '*' && n == '/') {
                out.push_back(' ');
                out.push_back(' ');
                ++i;
                block_comment = false;
            } else {
                out.push_back(c == '\n' ? '\n' : ' ');
            }
        } else if (in_string) {
            if (escape) {
                escape = false;
                out.push_back(' ');
            } else if (c == '\\') {
                escape = true;
                out.push_back(' ');
            } else if (c == '"') {
                in_string = false;
                out.push_back(' ');
            } else {
                out.push_back(c == '\n' ? '\n' : ' ');
            }
        } else if (in_char) {
            if (escape) {
                escape = false;
                out.push_back(' ');
            } else if (c == '\\') {
                escape = true;
                out.push_back(' ');
            } else if (c == '\'') {
                in_char = false;
                out.push_back(' ');
            } else {
                out.push_back(c == '\n' ? '\n' : ' ');
            }
        } else if (c == '/' && n == '/') {
            line_comment = true;
            out.push_back(' ');
            out.push_back(' ');
            ++i;
        } else if (c == '/' && n == '*') {
            block_comment = true;
            out.push_back(' ');
            out.push_back(' ');
            ++i;
        } else if (c == '"') {
            in_string = true;
            out.push_back(' ');
        } else if (c == '\'') {
            in_char = true;
            out.push_back(' ');
        } else {
            out.push_back(c);
        }
    }
    return out;
}

bool line_has_self_root_special_case(std::string_view code_line) {
    std::string compact;
    compact.reserve(code_line.size());
    for (char c : code_line) {
        if (std::isspace(static_cast<unsigned char>(c)) != 0) continue;
        compact.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    if (compact.empty()) return false;
    if (compact.find("is_self") != std::string::npos ||
        compact.find("isself") != std::string::npos ||
        compact.find("self_root") != std::string::npos ||
        compact.find("selfroot") != std::string::npos) {
        return true;
    }
    const bool has_eq = compact.find("==") != std::string::npos ||
                        compact.find("!=") != std::string::npos;
    if (!has_eq) return false;
    const bool has_self = compact.find("self") != std::string::npos;
    const bool has_root = compact.find("root") != std::string::npos;
    const bool has_path = compact.find("path") != std::string::npos;
    const bool has_repo = compact.find("repo") != std::string::npos;
    const bool has_harness = compact.find("harness") != std::string::npos;
    if (has_self && (has_root || has_path || has_repo || has_harness)) return true;
    if (has_root && has_harness) return true;
    return false;
}

void remove_db_family(const std::filesystem::path& db) {
    std::error_code ec;
    const std::string base = db.string();
    std::filesystem::remove(base, ec);
    ec.clear();
    std::filesystem::remove(base + "-wal", ec);
    ec.clear();
    std::filesystem::remove(base + "-shm", ec);
}

bool write_text_file(const std::filesystem::path& p, std::string_view text) {
    std::error_code ec;
    std::filesystem::create_directories(p.parent_path(), ec);
    if (ec) return false;
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
    return static_cast<bool>(out);
}

bool read_text_file(const std::filesystem::path& p, std::string& out) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return false;
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return !in.bad();
}

struct TempDir {
    std::filesystem::path path;
    bool owned = false;
    ~TempDir() {
        if (owned && !path.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    }
};

bool ensure_temp_dir(TempDir& tmp, const std::filesystem::path& requested, std::string& err) {
    if (!requested.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(requested, ec);
        if (ec || !std::filesystem::is_directory(requested, ec) || ec) {
            err = "NODATA:indexing-unavailable:scratch-unwritable";
            return false;
        }
        tmp.path = requested;
        tmp.owned = false;
        return true;
    }
    const char* tmpbase = std::getenv("TMPDIR");
    std::filesystem::path base = (tmpbase != nullptr && tmpbase[0] != '\0')
                                     ? std::filesystem::path(tmpbase)
                                     : std::filesystem::path("/tmp/opencode");
    std::error_code ec;
    std::filesystem::create_directories(base, ec);
    std::string tmpl = (base / "cyber_self_index_XXXXXX").string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    if (::mkdtemp(buf.data()) == nullptr) {
        err = "NODATA:indexing-unavailable:scratch-unwritable";
        return false;
    }
    tmp.path = std::filesystem::path(buf.data());
    tmp.owned = true;
    return true;
}

struct SideResult {
    bool ok = false;
    std::string digest;
    std::size_t files = 0;
    std::size_t symbols = 0;
    std::string error;
};

SideResult index_side(const std::filesystem::path& db, const std::filesystem::path& repo,
                      const char* label) {
    SideResult s;
    try {
        WorkspaceIndexer idx(db);
        const IndexResult ir = idx.index(repo, IndexLimits{});
        if (ir.truncated) {
            s.error = std::string("NODATA:indexing-unavailable:truncated-") + label;
            return s;
        }
        WorkspaceStats ws;
        if (!idx.stats(ws, 0)) {
            s.error = std::string("NODATA:indexing-unavailable:stats-") + label;
            return s;
        }
        s.digest = idx.digest();
        if (s.digest.size() != 64) {
            s.error = std::string("NODATA:indexing-unavailable:digest-") + label;
            return s;
        }
        s.files = static_cast<std::size_t>(ws.files);
        s.symbols = static_cast<std::size_t>(ws.symbols);
        s.ok = true;
    } catch (const std::exception&) {
        s.error = std::string("NODATA:indexing-unavailable:exception-") + label;
    } catch (...) {
        s.error = std::string("NODATA:indexing-unavailable:exception-") + label;
    }
    return s;
}

void fill_provenance(SelfIndexProvenance& p, const std::filesystem::path& repo,
                     const std::string& rights_basis, const std::string& privacy) {
    p.rights_basis = rights_basis;
    p.privacy = privacy;
    p.is_private = (privacy == "PRIVATE" || privacy == "private");
    p.export_eligible = false;
    std::error_code ec;
    if (!repo.empty() && std::filesystem::is_directory(repo, ec) && !ec) {
        try {
            p.measured_rights_class = rights_class_name(classify_rights(repo));
        } catch (...) {
            p.measured_rights_class = "NODATA:rights-unmeasurable";
        }
    } else {
        p.measured_rights_class = "NODATA:repo-missing";
    }
}

json::Value provenance_value(const SelfIndexProvenance& p) {
    json::Value obj;
    obj.kind = json::Value::Kind::Object;
    add_field(obj, "rights_basis", jstr(p.rights_basis));
    add_field(obj, "privacy", jstr(p.privacy));
    add_field(obj, "private", jbool(p.is_private));
    add_field(obj, "is_private", jbool(p.is_private));
    add_field(obj, "measured_rights_class", jstr(p.measured_rights_class));
    add_field(obj, "export_eligible", jbool(p.export_eligible));
    add_field(obj, "state", jstr(p.state()));
    return obj;
}

json::Value hit_value(const SelfIndexSpecialCaseHit& h) {
    json::Value obj;
    obj.kind = json::Value::Kind::Object;
    add_field(obj, "file", jstr(h.file));
    add_field(obj, "line", ju64(h.line));
    add_field(obj, "text", jstr(h.text));
    return obj;
}

json::Value parity_base_value(const SelfIndexParityResult& r) {
    json::Value obj;
    obj.kind = json::Value::Kind::Object;
    add_field(obj, "schema", jstr(kParityDomain));
    add_field(obj, "state", jstr(r.state));
    add_field(obj, "checked", jbool(r.checked));
    add_field(obj, "equal", jbool(r.equal));
    add_field(obj, "special_case_found", jbool(r.special_case_found));
    add_field(obj, "rejected", jbool(r.rejected));
    add_field(obj, "incremental_sha256", jstr(r.incremental_sha256));
    add_field(obj, "full_sha256", jstr(r.full_sha256));
    add_field(obj, "canonical_sha256", jstr(r.canonical_sha256));
    add_field(obj, "nodata_reason", jstr(r.nodata_reason));
    add_field(obj, "incremental_files", ju64(r.incremental_files));
    add_field(obj, "full_files", ju64(r.full_files));
    add_field(obj, "incremental_symbols", ju64(r.incremental_symbols));
    add_field(obj, "full_symbols", ju64(r.full_symbols));
    add_field(obj, "provenance", provenance_value(r.provenance));
    json::Value hits;
    hits.kind = json::Value::Kind::Array;
    for (const SelfIndexSpecialCaseHit& h : r.special_case_hits) {
        hits.items.push_back(hit_value(h));
    }
    add_field(obj, "special_case_hits", std::move(hits));
    return obj;
}

void set_provenance_rejection(SelfIndexParityResult& r) {
    r.provenance.is_private = (r.provenance.privacy == "PRIVATE" ||
                               r.provenance.privacy == "private");
    if (r.provenance.rights_basis.empty()) {
        r.state = "NODATA:no-rights-basis";
        r.nodata_reason = r.state;
        r.rejected = true;
    } else if (r.provenance.privacy.empty()) {
        r.state = "NODATA:no-privacy-basis";
        r.nodata_reason = r.state;
        r.rejected = true;
    }
}

} // namespace

/* ============================================================================
 * Provenance
 * ========================================================================== */

std::string SelfIndexProvenance::state() const {
    if (rights_basis.empty()) return "NODATA:no-rights-basis";
    if (privacy.empty()) return "NODATA:no-privacy-basis";
    if (!is_private) return "NODATA:privacy-not-private";
    return "OK:rights-basis-recorded";
}

std::string SelfIndexProvenance::to_json() const {
    return serialize_or_empty(provenance_value(*this));
}

/* ============================================================================
 * Special-case scan
 * ========================================================================== */

std::string SelfIndexSpecialCaseHit::to_json() const {
    return serialize_or_empty(hit_value(*this));
}

std::vector<SelfIndexSpecialCaseHit> scan_self_root_special_cases(
    std::string_view source, std::string_view label) {
    std::vector<SelfIndexSpecialCaseHit> hits;
    const std::string scrubbed = scrub_cpp(source);
    std::size_t line_no = 0;
    std::size_t pos = 0;
    while (pos <= scrubbed.size()) {
        const std::size_t nl = scrubbed.find('\n', pos);
        const std::size_t end = nl == std::string::npos ? scrubbed.size() : nl;
        ++line_no;
        const std::string_view code_line(scrubbed.data() + pos, end - pos);
        if (line_has_self_root_special_case(code_line)) {
            const std::size_t orig_end = nl == std::string::npos ? source.size() : nl;
            std::string text = trim_copy(source.substr(pos, orig_end - pos));
            hits.push_back(SelfIndexSpecialCaseHit{std::string(label), line_no, std::move(text)});
        }
        if (nl == std::string::npos) break;
        pos = nl + 1;
    }
    return hits;
}

/* ============================================================================
 * Result JSON / receipt
 * ========================================================================== */

std::string SelfIndexParityResult::receipt_sha256() const {
    const std::string body = serialize_or_empty(parity_base_value(*this));
    if (body.empty()) return {};
    return core::sha256_hex(std::string(kParityDomain) + "\n" + body);
}

std::string SelfIndexParityResult::to_json() const {
    json::Value obj = parity_base_value(*this);
    add_field(obj, "receipt_sha256", jstr(receipt_sha256()));
    return serialize_or_empty(obj);
}

/* ============================================================================
 * Parity harness
 * ========================================================================== */

SelfIndexParityResult check_self_index_parity(const std::filesystem::path& repo_root,
                                              const std::filesystem::path& scratch_root,
                                              const std::filesystem::path& incremental_db) {
    SelfIndexParityResult out;
    fill_provenance(out.provenance, repo_root, "owner-authorized", "PRIVATE");
    set_provenance_rejection(out);
    if (!out.nodata_reason.empty()) return out;

    std::error_code ec;
    if (repo_root.empty() || !std::filesystem::is_directory(repo_root, ec) || ec) {
        out.state = "NODATA:indexing-unavailable:repo-missing";
        out.nodata_reason = out.state;
        return out;
    }
    if (!std::filesystem::create_directories(scratch_root, ec) && ec) {
        out.state = "NODATA:indexing-unavailable:scratch-unwritable";
        out.nodata_reason = out.state;
        return out;
    }
    if (!std::filesystem::is_directory(scratch_root, ec) || ec) {
        out.state = "NODATA:indexing-unavailable:scratch-unwritable";
        out.nodata_reason = out.state;
        return out;
    }

    // Do not mutate the environment between the incremental and full passes:
    // indexer options are part of the ledger state and changing them would
    // make the comparison depend on the caller's timing rather than parity.
    const std::filesystem::path inc_db = incremental_db.empty()
                                             ? scratch_root / "incremental.db"
                                             : incremental_db;
    const std::filesystem::path full_db = scratch_root / "full.db";

    SideResult inc;
    if (incremental_db.empty()) {
        remove_db_family(inc_db);
        // Baseline build, then a warm incremental run over the same tree.
        SideResult baseline = index_side(inc_db, repo_root, "incremental-baseline");
        if (!baseline.ok) {
            out.state = baseline.error;
            out.nodata_reason = out.state;
            return out;
        }
        inc = index_side(inc_db, repo_root, "incremental-update");
    } else {
        inc = index_side(inc_db, repo_root, "incremental-update");
    }
    if (!inc.ok) {
        out.state = inc.error;
        out.nodata_reason = out.state;
        return out;
    }

    remove_db_family(full_db);
    const SideResult full = index_side(full_db, repo_root, "full-rebuild");
    if (!full.ok) {
        out.state = full.error;
        out.nodata_reason = out.state;
        return out;
    }

    out.checked = true;
    out.incremental_sha256 = inc.digest;
    out.full_sha256 = full.digest;
    out.incremental_files = inc.files;
    out.full_files = full.files;
    out.incremental_symbols = inc.symbols;
    out.full_symbols = full.symbols;
    out.equal = (out.incremental_sha256 == out.full_sha256);
    if (out.equal) {
        out.canonical_sha256 = out.incremental_sha256;
        out.state = "OK:self-index-parity";
    } else {
        out.state = "RED:CW_A26_SELF_INDEX_PARITY_MISMATCH";
        out.rejected = true;
    }
    return out;
}

SelfIndexParityResult run_self_index_parity(const SelfIndexParityOptions& options) {
    SelfIndexParityResult out;
    fill_provenance(out.provenance, options.repo_root, options.rights_basis, options.privacy);
    set_provenance_rejection(out);
    if (!out.nodata_reason.empty()) return out;

    // Source scan runs before any indexing: a root==self branch rejects the
    // self-index outright (CW_A26_SELF_INDEX_SPECIAL_CASE).
    std::vector<std::pair<std::string, std::filesystem::path>> scan_targets;
    if (!options.source_root.empty()) {
        static constexpr const char* kSources[] = {
            "src/adapter/workspace_index.cpp",
            "src/kg/mag_builder.cpp",
            "src/kg/macro_graph.cpp",
            "src/kg/plan_ingestor.cpp"};
        for (const char* rel : kSources) {
            scan_targets.emplace_back(rel, options.source_root / rel);
        }
    }
    for (const std::filesystem::path& extra : options.extra_source_files) {
        scan_targets.emplace_back(extra.filename().string(), extra);
    }
    if (!scan_targets.empty()) {
        for (const auto& [label, path] : scan_targets) {
            std::error_code ec;
            if (!std::filesystem::is_regular_file(path, ec) || ec) {
                out.state = "NODATA:source-missing:" + label;
                out.nodata_reason = out.state;
                return out;
            }
            std::string text;
            if (!read_text_file(path, text)) {
                out.state = "NODATA:source-unreadable:" + label;
                out.nodata_reason = out.state;
                return out;
            }
            std::vector<SelfIndexSpecialCaseHit> hits =
                scan_self_root_special_cases(text, label);
            for (SelfIndexSpecialCaseHit& h : hits) {
                out.special_case_hits.push_back(std::move(h));
            }
        }
        if (!out.special_case_hits.empty()) {
            out.special_case_found = true;
            out.rejected = true;
            out.state = "RED:CW_A26_SELF_INDEX_SPECIAL_CASE";
            return out;
        }
    }

    TempDir tmp;
    std::string scratch_err;
    if (!ensure_temp_dir(tmp, options.scratch_root, scratch_err)) {
        out.state = scratch_err;
        out.nodata_reason = out.state;
        return out;
    }

    std::filesystem::path repo = options.repo_root;
    std::filesystem::path inc_db = options.incremental_db;
    if (repo.empty()) {
        repo = tmp.path / "self_fixture";
        std::error_code ec;
        std::filesystem::remove_all(repo, ec);
        std::filesystem::create_directories(repo / "include", ec);
        std::filesystem::create_directories(repo / "src", ec);
        if (ec ||
            !write_text_file(repo / "CMakeLists.txt",
                             "cmake_minimum_required(VERSION 3.25)\nproject(self_fixture)\n") ||
            !write_text_file(repo / "include" / "a.hpp", "#pragma once\nint a();\nint b();\n") ||
            !write_text_file(repo / "src" / "a.cpp",
                             "#include \"a.hpp\"\nint a() { return 1; }\nint b() { return 2; }\n")) {
            out.state = "NODATA:indexing-unavailable:fixture-create-failed";
            out.nodata_reason = out.state;
            return out;
        }
        inc_db = tmp.path / "incremental.db";
        remove_db_family(inc_db);
        const SideResult baseline = index_side(inc_db, repo, "incremental-baseline");
        if (!baseline.ok) {
            out.state = baseline.error;
            out.nodata_reason = out.state;
            return out;
        }
        // Real incremental update: modify one file and add another.
        const bool mutated =
            write_text_file(repo / "src" / "a.cpp",
                            "#include \"a.hpp\"\nint a() { return 11; }\nint b() { return 2; }\n") &&
            write_text_file(repo / "src" / "c.cpp", "int c() { return 3; }\n");
        if (!mutated) {
            out.state = "NODATA:indexing-unavailable:fixture-mutate-failed";
            out.nodata_reason = out.state;
            return out;
        }
    }

    SelfIndexParityResult parity = check_self_index_parity(repo, tmp.path, inc_db);
    // Preserve the caller's requested provenance (check defaults to Plan 26).
    parity.provenance = out.provenance;
    std::error_code ec;
    if (!repo.empty() && std::filesystem::is_directory(repo, ec) && !ec) {
        try {
            parity.provenance.measured_rights_class = rights_class_name(classify_rights(repo));
        } catch (...) {
            parity.provenance.measured_rights_class = "NODATA:rights-unmeasurable";
        }
    }
    return parity;
}

} // namespace cyber::workspace
