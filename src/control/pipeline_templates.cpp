#include "cyber/pipeline_templates.hpp"

#include "cyber/core.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <iterator>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::templates {

namespace {

/* ------------------------------------------------------------------------- */
/* Dependency-free flat-JSON scanner (no regex, no JSON library).            */
/* ------------------------------------------------------------------------- */

void skip_ws(std::string_view s, std::size_t& i) {
    while (i < s.size()) {
        const char c = s[i];
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n') break;
        ++i;
    }
}

int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

void append_utf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

bool parse_u4(std::string_view s, std::size_t& i, uint32_t& out) {
    if (i + 4 > s.size()) return false;
    uint32_t v = 0;
    for (int k = 0; k < 4; ++k) {
        const int h = hex_value(s[i + static_cast<std::size_t>(k)]);
        if (h < 0) return false;
        v = (v << 4) | static_cast<uint32_t>(h);
    }
    i += 4;
    out = v;
    return true;
}

bool parse_string(std::string_view s, std::size_t& i, std::string& out) {
    if (i >= s.size() || s[i] != '"') return false;
    ++i;
    out.clear();
    while (i < s.size()) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (c == '"') {
            ++i;
            return true;
        }
        if (c < 0x20) return false; /* raw control character */
        if (c == '\\') {
            ++i;
            if (i >= s.size()) return false;
            const char e = s[i++];
            switch (e) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    uint32_t cp = 0;
                    if (!parse_u4(s, i, cp)) return false;
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        if (i + 1 >= s.size() || s[i] != '\\' || s[i + 1] != 'u') return false;
                        i += 2;
                        uint32_t lo = 0;
                        if (!parse_u4(s, i, lo)) return false;
                        if (lo < 0xDC00 || lo > 0xDFFF) return false;
                        cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        return false; /* lone low surrogate */
                    }
                    append_utf8(out, cp);
                    break;
                }
                default: return false;
            }
        } else {
            out.push_back(static_cast<char>(c));
            ++i;
        }
    }
    return false;
}

enum class JType { Str, Int, Bool, Null };

struct JValue {
    JType       type = JType::Null;
    std::string text;
    bool        boolean = false;
};

bool parse_value(std::string_view s, std::size_t& i, JValue& v) {
    if (i >= s.size()) return false;
    const char c = s[i];
    if (c == '"') {
        v.type = JType::Str;
        return parse_string(s, i, v.text);
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        const std::size_t start = i;
        if (s[i] == '-') ++i;
        if (i >= s.size() || s[i] < '0' || s[i] > '9') return false;
        if (s[i] == '0') {
            ++i;
            if (i < s.size() && s[i] >= '0' && s[i] <= '9') return false;
        } else {
            while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
        }
        if (i < s.size() && (s[i] == '.' || s[i] == 'e' || s[i] == 'E')) return false;
        v.type = JType::Int;
        v.text = std::string(s.substr(start, i - start));
        return true;
    }
    if (s.substr(i, 4) == "true") {
        i += 4;
        v.type = JType::Bool;
        v.boolean = true;
        return true;
    }
    if (s.substr(i, 5) == "false") {
        i += 5;
        v.type = JType::Bool;
        v.boolean = false;
        return true;
    }
    if (s.substr(i, 4) == "null") {
        i += 4;
        v.type = JType::Null;
        return true;
    }
    return false;
}

bool parse_flat_object(std::string_view s, std::map<std::string, JValue>& fields) {
    std::size_t i = 0;
    skip_ws(s, i);
    if (i >= s.size() || s[i] != '{') return false;
    ++i;
    skip_ws(s, i);
    if (i < s.size() && s[i] == '}') {
        ++i;
        skip_ws(s, i);
        return i == s.size();
    }
    while (true) {
        skip_ws(s, i);
        std::string key;
        if (!parse_string(s, i, key)) return false;
        skip_ws(s, i);
        if (i >= s.size() || s[i] != ':') return false;
        ++i;
        skip_ws(s, i);
        JValue v;
        if (!parse_value(s, i, v)) return false;
        if (!fields.emplace(std::move(key), std::move(v)).second) return false;
        skip_ws(s, i);
        if (i >= s.size()) return false;
        if (s[i] == ',') {
            ++i;
            continue;
        }
        if (s[i] == '}') {
            ++i;
            skip_ws(s, i);
            return i == s.size();
        }
        return false;
    }
}

bool read_uint64(std::string_view text, uint64_t& out) {
    if (text.empty() || text[0] == '-') return false;
    uint64_t v = 0;
    for (const char c : text) {
        if (c < '0' || c > '9') return false;
        const uint64_t d = static_cast<uint64_t>(c - '0');
        if (v > (UINT64_MAX - d) / 10) return false; /* overflow */
        v = v * 10 + d;
    }
    out = v;
    return true;
}

bool field_string(const std::map<std::string, JValue>& fields, const char* key,
                  std::string& out) {
    const auto it = fields.find(key);
    if (it == fields.end()) return true;
    if (it->second.type != JType::Str) return false;
    out = it->second.text;
    return true;
}

/* ------------------------------------------------------------------------- */
/* Signature helpers.                                                        */
/* ------------------------------------------------------------------------- */

std::string lower_ascii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

std::string sanitize_token(const std::string& in, const char* fallback) {
    if (in.empty()) return fallback;
    std::string out;
    out.reserve(in.size());
    for (const char c : in) {
        if (c == '|' || c == '\n' || c == '\r') {
            out.push_back('_');
        } else {
            out.push_back(c);
        }
    }
    return out;
}

std::string target_kind(const UsageEvent& e) {
    if (!e.target_file.empty()) {
        std::string base = e.target_file;
        const std::size_t slash = base.find_last_of("/\\");
        if (slash != std::string::npos) base = base.substr(slash + 1);
        const std::size_t dot = base.find_last_of('.');
        if (dot != std::string::npos && dot + 1 < base.size()) {
            std::string ext = lower_ascii(base.substr(dot + 1));
            if (ext == "cc" || ext == "cxx" || ext == "c++") ext = "cpp";
            if (ext == "hh" || ext == "hxx" || ext == "h++") ext = "hpp";
            return ext;
        }
        return "file";
    }
    if (!e.target_symbol.empty()) return "symbol";
    return "none";
}

bool is_rejected(const UsageEvent& e) {
    if (e.sealed) return false;
    if (e.action == "escalate" || e.action == "abandon") return true;
    return e.reason.rfind("RED", 0) == 0;
}

std::string pattern_evidence(const PipelinePattern& p) {
    std::string canon = "cyber.pattern.v1\n";
    canon += "signature=" + p.signature + "\n";
    canon += "occurrences=" + std::to_string(p.occurrences) + "\n";
    canon += "sealed=" + std::to_string(p.sealed) + "\n";
    canon += "rejected=" + std::to_string(p.rejected) + "\n";
    canon += "examples=";
    for (std::size_t i = 0; i < p.example_work_ids.size(); ++i) {
        if (i != 0) canon.push_back(',');
        canon += p.example_work_ids[i];
    }
    canon.push_back('\n');
    return cyber::core::sha256_hex(canon);
}

PipelinePattern build_pattern(const std::string& signature, uint32_t occurrences,
                              uint32_t sealed, uint32_t rejected,
                              const std::map<std::string, bool>& examples) {
    PipelinePattern p;
    p.signature = signature;
    p.occurrences = occurrences;
    p.sealed = sealed;
    p.rejected = rejected;
    p.success_rate = occurrences == 0
                         ? 0.0
                         : static_cast<double>(sealed) /
                               static_cast<double>(occurrences);
    p.example_work_ids.reserve(examples.size());
    for (const auto& kv : examples) p.example_work_ids.push_back(kv.first);
    p.evidence_sha256 = pattern_evidence(p);
    return p;
}

/* ------------------------------------------------------------------------- */
/* SQLite helpers (mirrors the GoalStore pattern).                           */
/* ------------------------------------------------------------------------- */

bool sql_exec(sqlite3* db, const std::string& sql, std::string* err) {
    const auto& api = cyber::sqlite::Api::get();
    char* msg = nullptr;
    const int rc = api.exec(db, sql.c_str(), nullptr, nullptr, &msg);
    if (rc != SQLITE_OK) {
        if (err != nullptr) {
            *err = msg != nullptr ? std::string(msg) : std::string(api.errmsg(db));
        }
        if (msg != nullptr) api.free(msg);
        return false;
    }
    return true;
}

void set_err(std::string* err, const std::string& msg) {
    if (err != nullptr) *err = msg;
}

std::string column_text(sqlite3_stmt* stmt, int col) {
    const auto& api = cyber::sqlite::Api::get();
    const unsigned char* p = api.column_text(stmt, col);
    const int n = api.column_bytes(stmt, col);
    if (p == nullptr || n <= 0) return {};
    return std::string(reinterpret_cast<const char*>(p), static_cast<std::size_t>(n));
}

bool bind_text(sqlite3_stmt* stmt, int idx, const std::string& v) {
    const auto& api = cyber::sqlite::Api::get();
    return api.bind_text(stmt, idx, v.c_str(), static_cast<int>(v.size()),
                         CYBER_SQLITE_TRANSIENT) == SQLITE_OK;
}

std::string join_phases(const std::vector<std::string>& phases) {
    std::string out;
    for (std::size_t i = 0; i < phases.size(); ++i) {
        if (i != 0) out.push_back('\x1f');
        out += phases[i];
    }
    return out;
}

std::vector<std::string> split_phases(const std::string& text) {
    std::vector<std::string> out;
    if (text.empty()) return out;
    std::string cur;
    for (const char c : text) {
        if (c == '\x1f') {
            out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    out.push_back(cur);
    return out;
}

const char* kTemplateColumns =
    "id, name, owning_plan, signature, phases, compile_cmd, test_cmd, bench_cmd, "
    "uses, successes, t_ost_lower, state, evidence_sha256, created_ns, updated_ns";

PipelineTemplate read_template(sqlite3_stmt* stmt) {
    const auto& api = cyber::sqlite::Api::get();
    PipelineTemplate t;
    int c = 0;
    t.id             = column_text(stmt, c++);
    t.name           = column_text(stmt, c++);
    t.owning_plan    = column_text(stmt, c++);
    t.signature      = column_text(stmt, c++);
    t.phases         = split_phases(column_text(stmt, c++));
    t.compile_cmd    = column_text(stmt, c++);
    t.test_cmd       = column_text(stmt, c++);
    t.bench_cmd      = column_text(stmt, c++);
    t.uses           = static_cast<uint32_t>(api.column_int64(stmt, c++));
    t.successes      = static_cast<uint32_t>(api.column_int64(stmt, c++));
    t.t_ost_lower    = api.column_double(stmt, c++);
    t.state          = column_text(stmt, c++);
    t.evidence_sha256 = column_text(stmt, c++);
    t.created_ns     = column_text(stmt, c++);
    t.updated_ns     = column_text(stmt, c++);
    return t;
}

bool valid_state(const std::string& state) {
    return state == "candidate" || state == "promoted" || state == "retired";
}

} // namespace

/* ========================================================================= */
/* parse_ledger_line                                                         */
/* ========================================================================= */

bool parse_ledger_line(std::string_view json, UsageEvent* out) {
    if (out == nullptr) return false;
    std::map<std::string, JValue> fields;
    if (!parse_flat_object(json, fields)) return false;

    const auto action_it = fields.find("action");
    if (action_it == fields.end() || action_it->second.type != JType::Str) return false;

    UsageEvent e;
    e.action = action_it->second.text;
    if (!field_string(fields, "goal_id", e.goal_id)) return false;
    if (!field_string(fields, "work_id", e.work_id)) return false;
    if (!field_string(fields, "reason", e.reason)) return false;
    if (!field_string(fields, "target_file", e.target_file)) return false;
    if (!field_string(fields, "target_symbol", e.target_symbol)) return false;
    if (!field_string(fields, "owning_plan", e.owning_plan)) return false;

    const auto ts_it = fields.find("ts_ns");
    if (ts_it != fields.end()) {
        if (ts_it->second.type != JType::Int) return false;
        if (!read_uint64(ts_it->second.text, e.ts_ns)) return false;
    }

    const auto receipt_it = fields.find("receipt_sha");
    if (receipt_it != fields.end()) {
        if (receipt_it->second.type != JType::Str) return false;
        if (!receipt_it->second.text.empty()) e.sealed = true;
    }
    const auto closure_it = fields.find("closure");
    if (closure_it != fields.end()) {
        if (closure_it->second.type != JType::Bool) return false;
        if (closure_it->second.boolean) e.sealed = true;
    }

    *out = std::move(e);
    return true;
}

/* ========================================================================= */
/* UsageMiner                                                                */
/* ========================================================================= */

void UsageMiner::observe(const UsageEvent& event) {
    const std::string sig = sanitize_token(event.owning_plan, "unknown") + "|" +
                            target_kind(event) + "|" +
                            sanitize_token(event.action, "none");
    Accum& a = groups_[sig];
    ++a.occurrences;
    if (event.sealed) ++a.sealed;
    if (is_rejected(event)) ++a.rejected;
    if (!event.work_id.empty()) {
        a.examples.emplace(event.work_id, true);
        if (a.examples.size() > 3) a.examples.erase(std::prev(a.examples.end()));
    }
}

std::vector<PipelinePattern> UsageMiner::patterns(std::size_t min_occurrences) const {
    std::vector<PipelinePattern> out;
    for (const auto& kv : groups_) {
        if (kv.second.occurrences < min_occurrences) continue;
        out.push_back(build_pattern(kv.first, kv.second.occurrences, kv.second.sealed,
                                    kv.second.rejected, kv.second.examples));
    }
    return out;
}

std::string UsageMiner::digest() const {
    std::string canon = "cyber.usage_miner.v1\n";
    for (const auto& kv : groups_) {
        canon += build_pattern(kv.first, kv.second.occurrences, kv.second.sealed,
                               kv.second.rejected, kv.second.examples)
                     .evidence_sha256;
        canon.push_back('\n');
    }
    return cyber::core::sha256_hex(canon);
}

/* ========================================================================= */
/* TemplateStore                                                             */
/* ========================================================================= */

struct TemplateStore::Impl {
    sqlite3* db = nullptr;
};

TemplateStore::TemplateStore(std::string path)
    : path_(std::move(path)), impl_(std::make_unique<Impl>()) {}

TemplateStore::~TemplateStore() {
    if (impl_ && impl_->db != nullptr) {
        const auto& api = cyber::sqlite::Api::get();
        (void)api.close_v2(impl_->db);
        impl_->db = nullptr;
    }
}

bool TemplateStore::open(std::string* err) {
    if (impl_->db != nullptr) return true;
    try {
        const auto& api = cyber::sqlite::Api::get();
        sqlite3* db = nullptr;
        const int rc = api.open_v2(
            path_.c_str(), &db,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
            nullptr);
        if (rc != SQLITE_OK || db == nullptr) {
            set_err(err, db != nullptr ? std::string(api.errmsg(db))
                                       : std::string("sqlite-open-failed"));
            if (db != nullptr) (void)api.close_v2(db);
            return false;
        }
        impl_->db = db;
        (void)api.busy_timeout(db, 5000);
        if (!sql_exec(db, "PRAGMA journal_mode=WAL;", err)) {
            (void)api.close_v2(db);
            impl_->db = nullptr;
            return false;
        }
        const char* ddl =
            "CREATE TABLE IF NOT EXISTS pipeline_templates("
            "id TEXT PRIMARY KEY, name TEXT NOT NULL, owning_plan TEXT,"
            "signature TEXT NOT NULL, phases TEXT,"
            "compile_cmd TEXT, test_cmd TEXT, bench_cmd TEXT,"
            "uses INTEGER NOT NULL DEFAULT 0,"
            "successes INTEGER NOT NULL DEFAULT 0,"
            "t_ost_lower REAL NOT NULL DEFAULT 0,"
            "state TEXT NOT NULL, evidence_sha256 TEXT,"
            "created_ns TEXT, updated_ns TEXT, retire_reason TEXT);";
        if (!sql_exec(db, ddl, err)) {
            (void)api.close_v2(db);
            impl_->db = nullptr;
            return false;
        }
        if (!sql_exec(db,
                      "CREATE UNIQUE INDEX IF NOT EXISTS pipeline_templates_signature "
                      "ON pipeline_templates(signature);",
                      err)) {
            (void)api.close_v2(db);
            impl_->db = nullptr;
            return false;
        }
        return true;
    } catch (const std::exception& ex) {
        set_err(err, ex.what());
        return false;
    }
}

bool TemplateStore::save(const PipelineTemplate& t, std::string* err) {
    if (impl_->db == nullptr) {
        set_err(err, "store-not-open");
        return false;
    }
    if (t.id.empty() || t.signature.empty()) {
        set_err(err, "refuse:empty-id-or-signature");
        return false;
    }
    if (!valid_state(t.state)) {
        set_err(err, "refuse:invalid-state:" + t.state);
        return false;
    }

    sqlite3* db = impl_->db;
    const auto& api = cyber::sqlite::Api::get();
    if (!sql_exec(db, "BEGIN IMMEDIATE;", err)) return false;

    auto rollback = [&]() { (void)sql_exec(db, "ROLLBACK;", nullptr); };

    /* Existing row for this id? A promoted row is never displaced by a weaker
     * candidate; a retired row is terminal. */
    std::string existing_state;
    std::string existing_created;
    uint32_t existing_uses = 0;
    uint32_t existing_successes = 0;
    bool exists = false;
    {
        sqlite3_stmt* stmt = nullptr;
        const char* sql =
            "SELECT state, created_ns, uses, successes FROM pipeline_templates WHERE id=?;";
        if (api.prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK || stmt == nullptr) {
            set_err(err, api.errmsg(db));
            rollback();
            return false;
        }
        (void)bind_text(stmt, 1, t.id);
        if (api.step(stmt) == SQLITE_ROW) {
            exists = true;
            existing_state = column_text(stmt, 0);
            existing_created = column_text(stmt, 1);
            existing_uses = static_cast<uint32_t>(api.column_int64(stmt, 2));
            existing_successes = static_cast<uint32_t>(api.column_int64(stmt, 3));
        }
        (void)api.finalize(stmt);
    }
    if (exists) {
        if (existing_state == "retired") {
            set_err(err, "refuse:retired");
            rollback();
            return false;
        }
        if (existing_state == "promoted" && t.state != "promoted") {
            set_err(err, "refuse:promoted-not-displaced");
            rollback();
            return false;
        }
        /* uses/successes are measured evidence: a save must never lower them
         * (that would let a promoted row keep its label while losing its
         * receipts). */
        if (t.uses < existing_uses || t.successes < existing_successes) {
            set_err(err, "refuse:counter-regression");
            rollback();
            return false;
        }
    }

    /* A signature may only belong to one template. */
    {
        sqlite3_stmt* stmt = nullptr;
        const char* sql = "SELECT id FROM pipeline_templates WHERE signature=? AND id<>?;";
        if (api.prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK || stmt == nullptr) {
            set_err(err, api.errmsg(db));
            rollback();
            return false;
        }
        (void)bind_text(stmt, 1, t.signature);
        (void)bind_text(stmt, 2, t.id);
        const bool conflict = api.step(stmt) == SQLITE_ROW;
        (void)api.finalize(stmt);
        if (conflict) {
            set_err(err, "refuse:signature-exists");
            rollback();
            return false;
        }
    }

    const std::string now = std::to_string(cyber::core::now_ns());
    const std::string created = exists && !existing_created.empty()
                                    ? existing_created
                                    : (t.created_ns.empty() ? now : t.created_ns);
    const std::string updated = t.updated_ns.empty() ? now : t.updated_ns;
    bool ok = true;
    {
        sqlite3_stmt* stmt = nullptr;
        const char* sql =
            exists
                ? "UPDATE pipeline_templates SET name=?, owning_plan=?, signature=?, "
                  "phases=?, compile_cmd=?, test_cmd=?, bench_cmd=?, uses=?, successes=?, "
                  "t_ost_lower=?, state=?, evidence_sha256=?, updated_ns=? WHERE id=?;"
                : "INSERT INTO pipeline_templates("
                  "id, name, owning_plan, signature, phases, compile_cmd, test_cmd, "
                  "bench_cmd, uses, successes, t_ost_lower, state, evidence_sha256, "
                  "created_ns, updated_ns) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);";
        if (api.prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK || stmt == nullptr) {
            set_err(err, api.errmsg(db));
            rollback();
            return false;
        }
        int i = 1;
        if (exists) {
            ok = bind_text(stmt, i++, t.name) &&
                 bind_text(stmt, i++, t.owning_plan) &&
                 bind_text(stmt, i++, t.signature) &&
                 bind_text(stmt, i++, join_phases(t.phases)) &&
                 bind_text(stmt, i++, t.compile_cmd) &&
                 bind_text(stmt, i++, t.test_cmd) &&
                 bind_text(stmt, i++, t.bench_cmd);
            (void)api.bind_int64(stmt, i++, static_cast<int64_t>(t.uses));
            (void)api.bind_int64(stmt, i++, static_cast<int64_t>(t.successes));
            (void)api.bind_double(stmt, i++, t.t_ost_lower);
            ok = ok && bind_text(stmt, i++, t.state) &&
                 bind_text(stmt, i++, t.evidence_sha256) &&
                 bind_text(stmt, i++, updated) &&
                 bind_text(stmt, i++, t.id);
        } else {
            ok = bind_text(stmt, i++, t.id) &&
                 bind_text(stmt, i++, t.name) &&
                 bind_text(stmt, i++, t.owning_plan) &&
                 bind_text(stmt, i++, t.signature) &&
                 bind_text(stmt, i++, join_phases(t.phases)) &&
                 bind_text(stmt, i++, t.compile_cmd) &&
                 bind_text(stmt, i++, t.test_cmd) &&
                 bind_text(stmt, i++, t.bench_cmd);
            (void)api.bind_int64(stmt, i++, static_cast<int64_t>(t.uses));
            (void)api.bind_int64(stmt, i++, static_cast<int64_t>(t.successes));
            (void)api.bind_double(stmt, i++, t.t_ost_lower);
            ok = ok && bind_text(stmt, i++, t.state) &&
                 bind_text(stmt, i++, t.evidence_sha256) &&
                 bind_text(stmt, i++, created) &&
                 bind_text(stmt, i++, updated);
        }
        if (ok && api.step(stmt) != SQLITE_DONE) {
            ok = false;
            set_err(err, api.errmsg(db));
        }
        (void)api.finalize(stmt);
    }
    if (!ok) {
        rollback();
        return false;
    }
    if (!sql_exec(db, "COMMIT;", err)) {
        rollback();
        return false;
    }
    return true;
}

std::optional<PipelineTemplate> TemplateStore::get(const std::string& id) const {
    if (impl_->db == nullptr) return std::nullopt;
    const auto& api = cyber::sqlite::Api::get();
    const std::string sql =
        std::string("SELECT ") + kTemplateColumns + " FROM pipeline_templates WHERE id=?;";
    sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(impl_->db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK ||
        stmt == nullptr) {
        return std::nullopt;
    }
    std::optional<PipelineTemplate> out;
    (void)bind_text(stmt, 1, id);
    if (api.step(stmt) == SQLITE_ROW) out = read_template(stmt);
    (void)api.finalize(stmt);
    return out;
}

std::vector<PipelineTemplate> TemplateStore::all() const {
    std::vector<PipelineTemplate> out;
    if (impl_->db == nullptr) return out;
    const auto& api = cyber::sqlite::Api::get();
    const std::string sql =
        std::string("SELECT ") + kTemplateColumns +
        " FROM pipeline_templates ORDER BY id;";
    sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(impl_->db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK ||
        stmt == nullptr) {
        return out;
    }
    while (api.step(stmt) == SQLITE_ROW) out.push_back(read_template(stmt));
    (void)api.finalize(stmt);
    return out;
}

bool TemplateStore::record_use(const std::string& id, bool success) {
    if (impl_->db == nullptr) return false;
    const auto& api = cyber::sqlite::Api::get();
    const std::string now = std::to_string(cyber::core::now_ns());
    const char* sql =
        "UPDATE pipeline_templates SET uses=uses+1, successes=successes+?, "
        "updated_ns=? WHERE id=?;";
    sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(impl_->db, sql, -1, &stmt, nullptr) != SQLITE_OK || stmt == nullptr) {
        return false;
    }
    (void)api.bind_int(stmt, 1, success ? 1 : 0);
    (void)bind_text(stmt, 2, now);
    (void)bind_text(stmt, 3, id);
    const bool ok = api.step(stmt) == SQLITE_DONE && api.changes(impl_->db) > 0;
    (void)api.finalize(stmt);
    return ok;
}

bool TemplateStore::record_selection(const std::string& id) {
    if (impl_->db == nullptr) return false;
    const auto& api = cyber::sqlite::Api::get();
    const std::string now = std::to_string(cyber::core::now_ns());
    const char* sql = "UPDATE pipeline_templates SET uses=uses+1, updated_ns=? WHERE id=?;";
    sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(impl_->db, sql, -1, &stmt, nullptr) != SQLITE_OK || stmt == nullptr) {
        return false;
    }
    (void)bind_text(stmt, 1, now);
    (void)bind_text(stmt, 2, id);
    const bool ok = api.step(stmt) == SQLITE_DONE && api.changes(impl_->db) > 0;
    (void)api.finalize(stmt);
    return ok;
}

bool TemplateStore::promote(const std::string& id, double min_success,
                            uint32_t min_uses, std::string* err) {
    const std::optional<PipelineTemplate> t = get(id);
    if (!t.has_value()) {
        set_err(err, "refuse:not-found");
        return false;
    }
    if (t->state == "retired") {
        set_err(err, "refuse:retired");
        return false;
    }
    if (t->state == "promoted") return true;
    if (t->uses < min_uses) {
        set_err(err, "refuse:insufficient-uses:" + std::to_string(t->uses) + "/" +
                         std::to_string(min_uses));
        return false;
    }
    const double rate = t->uses == 0
                            ? 0.0
                            : static_cast<double>(t->successes) /
                                  static_cast<double>(t->uses);
    if (rate < min_success) {
        /* 64-bit arithmetic: successes*1000 overflows uint32 for large counters. */
        const uint64_t permille =
            t->uses == 0 ? 0
                         : (static_cast<uint64_t>(t->successes) * 1000u) /
                               static_cast<uint64_t>(t->uses);
        uint64_t min_permille = 0;
        if (min_success > 0.0) {
            const double scaled = min_success * 1000.0;
            min_permille = scaled >= static_cast<double>(UINT64_MAX)
                               ? UINT64_MAX
                               : static_cast<uint64_t>(scaled);
        }
        set_err(err, "refuse:success-rate:" + std::to_string(permille) + "permille/" +
                         std::to_string(min_permille) + "permille");
        return false;
    }
    const auto& api = cyber::sqlite::Api::get();
    const std::string now = std::to_string(cyber::core::now_ns());
    const char* sql = "UPDATE pipeline_templates SET state='promoted', updated_ns=? WHERE id=?;";
    sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(impl_->db, sql, -1, &stmt, nullptr) != SQLITE_OK || stmt == nullptr) {
        set_err(err, api.errmsg(impl_->db));
        return false;
    }
    (void)bind_text(stmt, 1, now);
    (void)bind_text(stmt, 2, id);
    const bool ok = api.step(stmt) == SQLITE_DONE && api.changes(impl_->db) > 0;
    (void)api.finalize(stmt);
    if (!ok) set_err(err, "promote-update-failed");
    return ok;
}

bool TemplateStore::retire(const std::string& id, std::string reason) {
    if (impl_->db == nullptr) return false;
    const auto& api = cyber::sqlite::Api::get();
    const std::string now = std::to_string(cyber::core::now_ns());
    const char* sql =
        "UPDATE pipeline_templates SET state='retired', retire_reason=?, updated_ns=? "
        "WHERE id=?;";
    sqlite3_stmt* stmt = nullptr;
    if (api.prepare_v2(impl_->db, sql, -1, &stmt, nullptr) != SQLITE_OK || stmt == nullptr) {
        return false;
    }
    (void)bind_text(stmt, 1, reason);
    (void)bind_text(stmt, 2, now);
    (void)bind_text(stmt, 3, id);
    const bool ok = api.step(stmt) == SQLITE_DONE && api.changes(impl_->db) > 0;
    (void)api.finalize(stmt);
    return ok;
}

/* ========================================================================= */
/* synthesize_templates                                                      */
/* ========================================================================= */

std::vector<PipelineTemplate> synthesize_templates(
    const std::vector<PipelinePattern>& patterns,
    const std::string& owning_plan,
    std::size_t max_new) {
    std::vector<PipelineTemplate> out;
    std::set<std::string> seen;
    std::vector<const PipelinePattern*> ordered;
    ordered.reserve(patterns.size());
    for (const PipelinePattern& p : patterns) ordered.push_back(&p);
    std::sort(ordered.begin(), ordered.end(),
              [](const PipelinePattern* a, const PipelinePattern* b) {
                  return a->signature < b->signature;
              });

    for (const PipelinePattern* p : ordered) {
        if (out.size() >= max_new) break;
        /* Evidence bar: a pattern with too few observations or no sealed
         * evidence stays NODATA:insufficient-evidence. */
        if (p->occurrences < 3 || p->sealed == 0) continue;
        if (!seen.insert(p->signature).second) continue;

        PipelineTemplate t;
        t.id = "tpl-" +
               cyber::core::sha256_hex("template.v1|" + owning_plan + "|" + p->signature)
                   .substr(0, 16);
        t.name = "auto:" + p->signature;
        t.owning_plan = owning_plan;
        t.signature = p->signature;
        {
            std::string cur;
            for (const char c : p->signature) {
                if (c == '|') {
                    t.phases.push_back(cur);
                    cur.clear();
                } else {
                    cur.push_back(c);
                }
            }
            t.phases.push_back(cur);
        }
        t.state = "candidate";
        t.t_ost_lower = 0.0; /* NODATA: no benchmark has been measured */
        t.evidence_sha256 = cyber::core::sha256_hex(
            "template-evidence.v1\n" + p->evidence_sha256 + "\nplan=" + owning_plan);
        /* created_ns/updated_ns stay empty: synthesis is a pure function of its
         * inputs; TemplateStore::save stamps persistence time. */
        out.push_back(std::move(t));
    }
    return out;
}

TemplateResolution resolve_active_template(const std::string& store_path,
                                           const std::string& signature,
                                           bool record_use) {
    TemplateResolution out;
    if (store_path.empty()) {
        out.status = "NODATA:template-store-unconfigured";
        return out;
    }
    if (signature.empty()) {
        out.status = "NODATA:template-signature-empty";
        return out;
    }
    std::error_code ec;
    if (!std::filesystem::exists(store_path, ec) || ec) {
        out.status = "NODATA:template-store-absent";
        return out;
    }

    TemplateStore store(store_path);
    std::string err;
    if (!store.open(&err)) {
        out.status = "NODATA:template-store-open:" + err;
        return out;
    }

    bool saw_unpromoted = false;
    /* all() is ordered by id: the first promoted row for a signature wins. */
    for (const auto& t : store.all()) {
        if (t.signature != signature) continue;
        if (t.state != "promoted") {
            saw_unpromoted = true;
            continue;
        }
        out.found = true;
        out.template_info = t;
        out.status = "resolved";
        if (record_use) (void)store.record_selection(t.id);
        return out;
    }
    out.status = saw_unpromoted ? "NODATA:template-not-promoted" : "NODATA:template-not-found";
    return out;
}

} // namespace cyber::templates
