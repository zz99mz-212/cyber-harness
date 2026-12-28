#include "cyber/bridge_judge.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace cyber::metrology {

namespace {

using cyber::json::Value;

/* ------------------------------------------------------------------------- */
/* Exact canonical primitives (spec-level reimplementation, independent of    */
/* bridge_certify.cpp and frontier_wal.cpp).                                  */
/* ------------------------------------------------------------------------- */

std::string fmt_double_exact(double v) {
    if (!std::isfinite(v)) return "null";
    char buf[64]{};
    const auto res = std::to_chars(buf, buf + sizeof(buf), v, std::chars_format::general, 17);
    if (res.ec != std::errc{}) return "0";
    return std::string(buf, res.ptr);
}

std::string json_quote(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (const unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0xF]);
                    out.push_back(kHex[c & 0xF]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

void sort_keys(Value& v) {
    if (v.kind == Value::Kind::Object) {
        for (auto& f : v.fields) sort_keys(f.second);
        std::sort(v.fields.begin(), v.fields.end(),
                  [](const auto& a, const auto& b) { return a.first < b.first; });
    } else if (v.kind == Value::Kind::Array) {
        for (auto& item : v.items) sort_keys(item);
    }
}

bool parse_object(const std::string& raw, Value* out, std::string* err) {
    const auto parsed = cyber::json::parse(raw, 64);
    if (!parsed.ok) {
        if (err) *err = std::string("json-parse-error:") + cyber::json::parse_error_name(parsed.error) +
                       "@" + std::to_string(parsed.offset);
        return false;
    }
    if (parsed.value.kind != Value::Kind::Object) {
        if (err) *err = "json-not-object";
        return false;
    }
    *out = parsed.value;
    return true;
}

bool is_sha256_hex64(std::string_view s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Check accumulation                                                         */
/* ------------------------------------------------------------------------- */

struct CheckList {
    std::vector<JudgeCheck> checks;

    void add(std::string id, std::string status, std::string detail) {
        checks.push_back({std::move(id), std::move(status), std::move(detail)});
    }
    void pass(const std::string& id, std::string detail = "") { add(id, "PASS", std::move(detail)); }
    void fail(const std::string& id, std::string detail) { add(id, "FAIL", std::move(detail)); }
    void nodata(const std::string& id, std::string detail) { add(id, "NODATA", std::move(detail)); }

    bool any_fail() const {
        for (const auto& c : checks)
            if (c.status == "FAIL") return true;
        return false;
    }
    std::string first_nodata() const {
        for (const auto& c : checks)
            if (c.status == "NODATA") return c.check_id + ":" + c.detail;
        return {};
    }
    std::string aggregate() const {
        if (any_fail()) return "FAIL";
        const std::string nd = first_nodata();
        if (!nd.empty()) return "NODATA:" + nd;
        return "PASS";
    }
    uint64_t count(const char* status) const {
        uint64_t n = 0;
        for (const auto& c : checks)
            if (c.status == status) ++n;
        return n;
    }
};

/* ------------------------------------------------------------------------- */
/* Read-only SQLite access (own SQL path, never FrontierWalStore)              */
/* ------------------------------------------------------------------------- */

class ReadOnlyDb {
public:
    ~ReadOnlyDb() { close(); }

    bool open(const std::string& path, std::string* err) {
        const auto& api = cyber::sqlite::Api::get();
        if (api.open_v2(path.c_str(), &db_, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK || !db_) {
            if (err) *err = db_ ? api.errmsg(db_) : "open-failed";
            close();
            return false;
        }
        api_ = &api;
        return true;
    }
    void close() noexcept {
        if (db_ && api_) api_->close_v2(db_);
        db_ = nullptr;
    }
    sqlite3* raw() const { return db_; }
    const cyber::sqlite::Api& api() const { return *api_; }

    bool table_exists(const std::string& name, bool* exists, std::string* err) const {
        const auto& a = api();
        sqlite3_stmt* st = nullptr;
        if (a.prepare_v2(db_, "SELECT 1 FROM sqlite_master WHERE type='table' AND name=? LIMIT 1;",
                         -1, &st, nullptr) != SQLITE_OK || !st) {
            if (err) *err = a.errmsg(db_);
            return false;
        }
        a.bind_text(st, 1, name.c_str(), static_cast<int>(name.size()), CYBER_SQLITE_TRANSIENT);
        *exists = (a.step(st) == SQLITE_ROW);
        a.finalize(st);
        return true;
    }

    std::set<std::string> columns(const std::string& table, std::string* err) const {
        std::set<std::string> out;
        const auto& a = api();
        const std::string sql = "PRAGMA table_info(" + table + ");";
        sqlite3_stmt* st = nullptr;
        if (a.prepare_v2(db_, sql.c_str(), -1, &st, nullptr) != SQLITE_OK || !st) {
            if (err) *err = a.errmsg(db_);
            return out;
        }
        while (a.step(st) == SQLITE_ROW) {
            const unsigned char* name = a.column_text(st, 1);
            if (name) out.emplace(reinterpret_cast<const char*>(name));
        }
        a.finalize(st);
        return out;
    }

    std::string text(sqlite3_stmt* st, int col) const {
        const unsigned char* t = api().column_text(st, col);
        if (!t) return {};
        return std::string(reinterpret_cast<const char*>(t),
                          static_cast<size_t>(api().column_bytes(st, col)));
    }
    double number(sqlite3_stmt* st, int col) const { return api().column_double(st, col); }
    int64_t integer(sqlite3_stmt* st, int col) const { return api().column_int64(st, col); }

private:
    sqlite3* db_ = nullptr;
    const cyber::sqlite::Api* api_ = nullptr;
};

/* ------------------------------------------------------------------------- */
/* File binding                                                              */
/* ------------------------------------------------------------------------- */

bool sha256_file(const std::string& path, std::string* sha, uint64_t* bytes) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (!in.eof() && in.fail()) return false;
    *sha = cyber::core::sha256_hex(data);
    *bytes = static_cast<uint64_t>(data.size());
    return true;
}

/* ------------------------------------------------------------------------- */
/* Bridge eval receipt judging                                               */
/* ------------------------------------------------------------------------- */

struct EvalRowRaw {
    int64_t seq = 0;
    std::string id, prev, chain_sha, payload;
    int64_t ts_ns = 0;
    std::string cal, task, task_class, control;
    double rmsnorm = 0.0, ood = 0.0, conservation = 0.0, latency = 0.0;
    bool ood_abstained = false;
    int64_t bus_bytes = 0;
    std::string gates_json, receipt_json, verdict, producer, judge;
    std::string producer_agent, judge_agent, ts_utc;
};

/* Independent reconstruction of the typed provenance envelope that the WAL
 * chain digest covers. */
std::string eval_payload(const EvalRowRaw& r) {
    std::string out;
    out.reserve(512 + r.receipt_json.size());
    out += "{\"bridge_cal_sha256\":" + json_quote(r.cal);
    out += ",\"control_id\":" + json_quote(r.control);
    out += ",\"conservation_res\":" + fmt_double_exact(r.conservation);
    out += ",\"gates_json\":" + (r.gates_json.empty() ? std::string("{}") : r.gates_json);
    out += ",\"judge_plane\":" + json_quote(r.judge);
    out += ",\"latency_ms\":" + fmt_double_exact(r.latency);
    out += ",\"ood_abstained\":" + std::string(r.ood_abstained ? "true" : "false");
    out += ",\"ood_score\":" + fmt_double_exact(r.ood);
    out += ",\"producer_plane\":" + json_quote(r.producer);
    out += ",\"receipt_json\":" + (r.receipt_json.empty() ? std::string("{}") : r.receipt_json);
    out += ",\"rmsnorm_ratio\":" + fmt_double_exact(r.rmsnorm);
    out += ",\"task_class\":" + json_quote(r.task_class);
    out += ",\"task_sha256\":" + json_quote(r.task);
    out += ",\"ts_utc\":" + json_quote(r.ts_utc);
    out += ",\"verdict\":" + json_quote(r.verdict);
    out.push_back('}');
    return out;
}

std::string chain_digest(const std::string& id, const std::string& prev, int64_t ts_ns,
                         const std::string& payload) {
    std::string material = "bridge_eval_receipts|";
    material += id;
    material += '|';
    material += prev;
    material += '|';
    material += std::to_string(ts_ns);
    material += '|';
    material += payload;
    return cyber::core::sha256_hex(material);
}

const std::array<const char*, 7> kGateIds = {
    "G1_NORM", "G2_NO_HARM", "G3_DIFF_SENS", "G4_BEAT_TEXT",
    "G5_INVARIANT", "G6_CALIBRATION", "G7_ROOFLINE",
};

struct ReceiptView {
    std::string canonical;
    std::string seal;
    std::string bridge_id;
    std::string producer;
    std::string judge;
    std::string verdict;
    bool has_gates = false;
    bool has_metrics = false;
    bool metrics_usable = false; /* metrics parsed AND n_samples > 0 */
    uint32_t gate_count = 0;
    uint32_t control_count = 0;
    double metric_max_rms_ratio = 0.0;
    double metric_max_invariant_drift = 0.0;
    double metric_max_overhead_ms = 0.0;
};

/* Re-derives the canonical receipt, its seal, and its internal consistency.
 * `strict_gates` is set for CERTIFIED/REJECTED verdicts where the 7 gates are
 * mandatory; otherwise missing gates are typed NODATA, never a pass. */
bool judge_receipt_json(const std::string& raw, bool strict_gates, ReceiptView* view,
                        CheckList& cl, const std::string& subject) {
    Value root;
    std::string err;
    if (!parse_object(raw, &root, &err)) {
        cl.fail(subject, "receipt is not a JSON object: " + err);
        return false;
    }
    /* The claimed seal is the only field the producer appends outside its
     * canonical receipt; strip it before canonicalization. */
    std::string claimed_seal;
    if (const Value* seal = root.find("receipt_sha256"); seal && seal->kind == Value::Kind::String) {
        claimed_seal = seal->text;
    }
    root.fields.erase(std::remove_if(root.fields.begin(), root.fields.end(),
                                    [](const auto& f) {
                                        return f.first == "receipt_sha256" ||
                                               f.first == "wal_status" ||
                                               f.first == "chain_sha256";
                                    }),
                      root.fields.end());
    sort_keys(root);
    std::string canonical;
    if (!cyber::json::serialize(root, &canonical)) {
        cl.fail(subject, "canonicalization failed (non-finite number)");
        return false;
    }
    view->canonical = canonical;
    view->seal = cyber::core::sha256_hex(canonical);
    if (!claimed_seal.empty()) {
        if (claimed_seal == view->seal) {
            cl.pass(subject + ":seal", view->seal);
        } else {
            cl.fail(subject + ":seal",
                    "claimed " + claimed_seal + " != recomputed " + view->seal);
        }
    } else {
        cl.pass(subject + ":seal",
                "recomputed " + view->seal +
                    " (no separate producer claim persisted; the WAL chain binds receipt_json)");
    }

    if (cyber::json::read_string(root, "bridge_id", &view->bridge_id) && !view->bridge_id.empty()) {
        cl.pass(subject + ":bridge_id", view->bridge_id);
    } else {
        cl.fail(subject + ":bridge_id", "missing bridge_id");
    }
    const bool planes_ok =
        cyber::json::read_string(root, "producer_plane", &view->producer) &&
        cyber::json::read_string(root, "judge_plane", &view->judge) &&
        !view->producer.empty() && !view->judge.empty();
    if (!planes_ok) {
        cl.fail(subject + ":planes", "missing producer/judge plane identity");
    } else if (view->producer == view->judge) {
        cl.fail(subject + ":planes", "RED:PRODUCER_IS_JUDGE");
    } else {
        cl.pass(subject + ":planes", view->producer + " -> " + view->judge);
    }
    if (!cyber::json::read_string(root, "verdict", &view->verdict) || view->verdict.empty()) {
        cl.fail(subject + ":verdict", "missing verdict");
        view->verdict = "NODATA:missing-verdict";
    }

    /* REQ-39-10: W4A8 / MQuant bridge math is forbidden anywhere in the
     * producer-sealed receipt. The positive FP32|FP16 tag is not persisted
     * by the real BridgeTransform serialization, so it stays NODATA. */
    if (canonical.find("W4A8") != std::string::npos ||
        canonical.find("w4a8") != std::string::npos ||
        canonical.find("MQuant") != std::string::npos) {
        cl.fail(subject + ":precision", "W4A8/MQuant bridge math is forbidden");
    }

    const Value* controls = root.find("matched_controls");
    if (controls && controls->kind == Value::Kind::Array) {
        std::set<std::string> uniq;
        for (const auto& c : controls->items) {
            if (c.kind == Value::Kind::String) uniq.insert(c.text);
        }
        view->control_count = static_cast<uint32_t>(controls->items.size());
        if (controls->items.size() == 4 && uniq.size() == 4) {
            cl.pass(subject + ":controls", "4 unique matched controls");
        } else {
            cl.fail(subject + ":controls",
                    "expected 4 unique matched controls, got " +
                        std::to_string(controls->items.size()) + " (" +
                        std::to_string(uniq.size()) + " unique)");
        }
    } else {
        view->control_count = 0;
        if (strict_gates) cl.fail(subject + ":controls", "missing matched_controls");
        else cl.nodata(subject + ":controls", "matched_controls not emitted");
    }

    const Value* gates = root.find("gates");
    std::map<std::string, bool> gate_pass;
    if (gates && gates->kind == Value::Kind::Array && !gates->items.empty()) {
        view->has_gates = true;
        view->gate_count = static_cast<uint32_t>(gates->items.size());
        bool shape_ok = true;
        for (const auto& g : gates->items) {
            std::string gid;
            bool passed = false;
            if (g.kind != Value::Kind::Object ||
                !cyber::json::read_string(g, "gate_id", &gid) ||
                !cyber::json::read_bool(g, "passed", &passed) || gid.empty()) {
                shape_ok = false;
                continue;
            }
            if (!gate_pass.emplace(gid, passed).second) shape_ok = false;
        }
        if (!shape_ok) {
            cl.fail(subject + ":gates", "malformed or duplicate gate entries");
        } else if (gate_pass.size() != kGateIds.size()) {
            cl.fail(subject + ":gates",
                    "expected 7 distinct gates, got " + std::to_string(gate_pass.size()));
        } else {
            bool all_named = true;
            for (const char* id : kGateIds) {
                if (gate_pass.find(id) == gate_pass.end()) all_named = false;
            }
            if (!all_named) cl.fail(subject + ":gates", "gate id set mismatch");
            else cl.pass(subject + ":gates", "G1..G7 present");
        }
    } else if (strict_gates) {
        cl.fail(subject + ":gates", "CERTIFIED/REJECTED receipt without gate results");
    } else {
        cl.nodata(subject + ":gates", "gate results not emitted");
    }

    const Value* metrics = root.find("metrics");
    std::map<std::string, double> metric;
    if (metrics && metrics->kind == Value::Kind::Object) {
        static constexpr const char* kNames[] = {
            "min_rms_ratio", "max_rms_ratio", "delta_no_harm", "delta_diff_sens",
            "delta_beat_text", "max_invariant_drift", "unverified_writes_accepted",
            "max_overhead_ms", "ece", "conformal_coverage", "n_samples",
        };
        bool ok = true;
        for (const char* name : kNames) {
            double v = 0.0;
            if (cyber::json::read_number(*metrics, name, &v)) metric[name] = v;
            else ok = false;
        }
        view->has_metrics = ok;
        if (!ok) {
            cl.nodata(subject + ":metrics", "metrics object incomplete");
        } else if (metric["n_samples"] <= 0.0) {
            cl.nodata(subject + ":metrics", "zero samples");
        } else {
            view->metrics_usable = true;
            view->metric_max_rms_ratio = metric["max_rms_ratio"];
            view->metric_max_invariant_drift = metric["max_invariant_drift"];
            view->metric_max_overhead_ms = metric["max_overhead_ms"];
            cl.pass(subject + ":metrics", "n_samples=" + fmt_double_exact(metric["n_samples"]));
        }
    } else if (strict_gates) {
        cl.fail(subject + ":metrics", "missing metrics");
    } else {
        cl.nodata(subject + ":metrics", "metrics not emitted");
    }

    if (view->has_metrics && !gate_pass.empty() && gate_pass.size() == kGateIds.size()) {
        auto check_gate = [&](const char* id, bool expected) {
            const auto it = gate_pass.find(id);
            if (it == gate_pass.end()) return;
            if (it->second != expected) {
                cl.fail(subject + ":gate_recompute:" + std::string(id),
                        std::string("recorded=") + (it->second ? "true" : "false") +
                            " recomputed=" + (expected ? "true" : "false"));
            } else {
                cl.pass(subject + ":gate_recompute:" + std::string(id),
                        expected ? "pass" : "fail");
            }
        };
        check_gate("G1_NORM", metric["min_rms_ratio"] >= 0.85 && metric["max_rms_ratio"] <= 1.15);
        check_gate("G2_NO_HARM", metric["delta_no_harm"] >= -0.01);
        check_gate("G3_DIFF_SENS", metric["delta_diff_sens"] >= 0.03);
        check_gate("G4_BEAT_TEXT", metric["delta_beat_text"] >= 0.0);
        check_gate("G5_INVARIANT", metric["max_invariant_drift"] <= 1e-12 &&
                                        metric["unverified_writes_accepted"] == 0.0);
        check_gate("G6_CALIBRATION", metric["ece"] <= 0.05 &&
                                         metric["conformal_coverage"] >= 0.90);
        check_gate("G7_ROOFLINE", metric["max_overhead_ms"] <= 1.0);
    }

    if (!gate_pass.empty()) {
        bool all_pass = true;
        bool any_fail = false;
        for (const auto& [id, passed] : gate_pass) {
            if (!passed) {
                all_pass = false;
                any_fail = true;
            }
        }
        if (view->verdict == "CERTIFIED" && !all_pass) {
            cl.fail(subject + ":verdict_consistency", "CERTIFIED with a failing gate");
        } else if (view->verdict == "REJECTED" && !any_fail) {
            cl.fail(subject + ":verdict_consistency", "REJECTED with all gates passing");
        } else if (view->verdict.rfind("RED:", 0) != 0 && view->verdict.rfind("NODATA:", 0) != 0 &&
                   view->verdict != "PASS" && view->verdict != "CERTIFIED" &&
                   view->verdict != "REJECTED") {
            cl.fail(subject + ":verdict_consistency", "unknown verdict: " + view->verdict);
        } else {
            cl.pass(subject + ":verdict_consistency", view->verdict);
        }
    }
    return true;
}

bool parse_object_or_array(const std::string& raw, Value* out, std::string* err);

void judge_bridge_eval_rows(ReadOnlyDb& db, const BridgeJudgeConfig& cfg, CheckList& cl,
                            BridgeJudgeReceipt& rep) {
    const auto& a = db.api();
    sqlite3_stmt* st = nullptr;
    const char* sql =
        "SELECT seq,id,prev_sha256,receipt_sha256,payload_json,ts_ns,bridge_cal_sha256,"
        "task_sha256,task_class,control_id,rmsnorm_ratio,ood_score,ood_abstained,"
        "conservation_res,bus_bytes_q8,latency_ms,gates_json,receipt_json,verdict,"
        "producer_plane,judge_plane,producer_agent,judge_agent,ts_utc "
        "FROM bridge_eval_receipts ORDER BY seq ASC;";
    std::string err;
    if (a.prepare_v2(db.raw(), sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        cl.nodata("bridge:rows", "prepare failed: " + std::string(a.errmsg(db.raw())));
        return;
    }
    std::vector<EvalRowRaw> rows;
    while (a.step(st) == SQLITE_ROW) {
        EvalRowRaw r;
        r.seq = db.integer(st, 0);
        r.id = db.text(st, 1);
        r.prev = db.text(st, 2);
        r.chain_sha = db.text(st, 3);
        r.payload = db.text(st, 4);
        r.ts_ns = db.integer(st, 5);
        r.cal = db.text(st, 6);
        r.task = db.text(st, 7);
        r.task_class = db.text(st, 8);
        r.control = db.text(st, 9);
        r.rmsnorm = db.number(st, 10);
        r.ood = db.number(st, 11);
        r.ood_abstained = db.integer(st, 12) != 0;
        r.conservation = db.number(st, 13);
        r.bus_bytes = db.integer(st, 14);
        r.latency = db.number(st, 15);
        r.gates_json = db.text(st, 16);
        r.receipt_json = db.text(st, 17);
        r.verdict = db.text(st, 18);
        r.producer = db.text(st, 19);
        r.judge = db.text(st, 20);
        r.producer_agent = db.text(st, 21);
        r.judge_agent = db.text(st, 22);
        r.ts_utc = db.text(st, 23);
        rows.push_back(std::move(r));
    }
    a.finalize(st);
    rep.bridge_eval_rows = rows.size();
    if (rows.empty()) {
        cl.nodata("bridge:rows", "no bridge_eval_receipts rows");
        return;
    }
    cl.pass("bridge:rows", std::to_string(rows.size()) + " row(s)");

    std::string expected_prev(64, '0');
    std::unordered_map<std::string, int64_t> seal_first_seen;
    std::unordered_map<std::string, int64_t> key_first_seen;
    std::unordered_set<std::string> row_ids;
    int64_t last_seq = -1;

    std::map<std::string, std::string> cal_tiers;
    {
        sqlite3_stmt* cst = nullptr;
        if (a.prepare_v2(db.raw(), "SELECT calibration_sha256,tier FROM bridge_calibrations;",
                         -1, &cst, nullptr) == SQLITE_OK && cst) {
            while (a.step(cst) == SQLITE_ROW) cal_tiers.emplace(db.text(cst, 0), db.text(cst, 1));
        }
        if (cst) a.finalize(cst);
    }

    for (const auto& r : rows) {
        const std::string subject = "bridge:row:" + std::to_string(r.seq);

        /* Row identity: seq strictly increasing (append-only) and id unique. */
        if (r.seq <= last_seq) {
            cl.fail(subject + ":seq", "seq not strictly increasing (previous " +
                                          std::to_string(last_seq) + ")");
        }
        last_seq = r.seq;
        if (r.id.empty()) {
            cl.fail(subject + ":id", "empty row id");
        } else if (!row_ids.insert(r.id).second) {
            cl.fail(subject + ":id", "duplicate row id: " + r.id);
        }

        if (r.producer.empty() || r.judge.empty()) {
            cl.fail(subject + ":row_planes", "missing plane identity");
        } else if (r.producer == r.judge) {
            cl.fail(subject + ":row_planes", "RED:PRODUCER_IS_JUDGE");
        } else if (r.producer == cfg.judge_plane) {
            cl.fail(subject + ":row_planes", "judge process is the producer: " + cfg.judge_plane);
        } else if (!cfg.expected_producer_plane.empty() &&
                   r.producer != cfg.expected_producer_plane) {
            cl.fail(subject + ":row_planes",
                    "producer " + r.producer + " != expected " + cfg.expected_producer_plane);
        } else {
            cl.pass(subject + ":row_planes", r.producer + " -> " + r.judge);
        }
        if (!r.producer_agent.empty() && r.producer_agent == r.judge_agent) {
            cl.fail(subject + ":agents", "RED:PRODUCER_AGENT_IS_JUDGE");
        }

        /* Chain: genesis prev, then the exact digest over (id, prev, ts, payload). */
        if (r.prev != expected_prev) {
            cl.fail(subject + ":chain_prev", "expected " + expected_prev + " got " + r.prev);
        } else {
            cl.pass(subject + ":chain_prev", r.prev);
        }
        const std::string recomputed = chain_digest(r.id, r.prev, r.ts_ns, r.payload);
        if (recomputed != r.chain_sha) {
            cl.fail(subject + ":chain_digest",
                    "recorded " + r.chain_sha + " != recomputed " + recomputed);
            ++rep.rows_tampered;
        } else {
            cl.pass(subject + ":chain_digest", r.chain_sha);
        }
        expected_prev = r.chain_sha;

        /* The typed envelope must equal what the typed columns imply. */
        const std::string rebuilt = eval_payload(r);
        if (rebuilt != r.payload) {
            cl.fail(subject + ":typed_payload", "payload_json != typed-column envelope");
            ++rep.rows_tampered;
        } else {
            cl.pass(subject + ":typed_payload", "envelope re-derived");
        }

        /* Receipt canonical form, seal, and semantics. */
        const bool strict = (r.verdict == "CERTIFIED" || r.verdict == "REJECTED");
        ReceiptView view;
        if (judge_receipt_json(r.receipt_json, strict, &view, cl, subject)) {
            if (view.verdict != r.verdict) {
                cl.fail(subject + ":verdict_column",
                        "receipt " + view.verdict + " != column " + r.verdict);
            }
            if (!view.producer.empty() && view.producer != r.producer) {
                cl.fail(subject + ":producer_column", "receipt != column producer");
            }
            if (!view.judge.empty() && view.judge != r.judge) {
                cl.fail(subject + ":judge_column", "receipt != column judge");
            }
            if (view.producer == view.judge && !view.producer.empty()) {
                cl.fail(subject + ":receipt_planes", "RED:PRODUCER_IS_JUDGE");
            }
            if (!r.gates_json.empty()) {
                Value gates;
                std::string gerr;
                if (parse_object_or_array(r.gates_json, &gates, &gerr)) {
                    Value copy = gates;
                    sort_keys(copy);
                    std::string gcanon;
                    cyber::json::serialize(copy, &gcanon);
                    std::string rcanon;
                    std::string rerr;
                    Value rroot;
                    if (parse_object(r.receipt_json, &rroot, &rerr)) {
                        const Value* rg = rroot.find("gates");
                        if (rg) {
                            Value rcopy = *rg;
                            sort_keys(rcopy);
                            cyber::json::serialize(rcopy, &rcanon);
                            if (gcanon != rcanon) {
                                cl.fail(subject + ":gates_column",
                                        "gates_json != receipt gates");
                            } else {
                                cl.pass(subject + ":gates_column", "gates match");
                            }
                        }
                    }
                } else {
                    cl.fail(subject + ":gates_column", "malformed gates_json: " + gerr);
                }
            }
            /* Typed columns must equal the sealed receipt metrics. The WAL
             * chain is unkeyed, so a column rewrite can recompute it; the
             * producer-sealed receipt_json is the independent reference. */
            if (view.metrics_usable) {
                const auto check_metric = [&](const char* name, double column, double sealed) {
                    const std::string id = subject + ":metric_column:" + name;
                    if (std::isfinite(column) && std::isfinite(sealed) && column == sealed) {
                        cl.pass(id, fmt_double_exact(column));
                    } else {
                        cl.fail(id, "column " + fmt_double_exact(column) + " != receipt " +
                                       fmt_double_exact(sealed));
                    }
                };
                check_metric("rmsnorm", r.rmsnorm, view.metric_max_rms_ratio);
                check_metric("conservation", r.conservation, view.metric_max_invariant_drift);
                check_metric("latency", r.latency, view.metric_max_overhead_ms);
            }
            /* Replay: a producer receipt seal may appear exactly once. */
            const auto [it, inserted] = seal_first_seen.emplace(view.seal, r.seq);
            if (!inserted) {
                cl.fail(subject + ":replay",
                        "duplicate producer receipt seal (first seq " +
                            std::to_string(it->second) + ")");
                ++rep.rows_replayed;
            } else {
                cl.pass(subject + ":replay", view.seal.substr(0, 16));
            }
        }

        const std::string key =
            r.cal + "|" + r.task + "|" + r.control + "|" + std::to_string(r.ts_ns);
        const auto [kit, kinserted] = key_first_seen.emplace(key, r.seq);
        if (!kinserted) {
            cl.fail(subject + ":replay_key",
                    "duplicate (cal,task,control,ts) tuple (first seq " +
                        std::to_string(kit->second) + ")");
            ++rep.rows_replayed;
        }

        /* REQ-39-01: tier tag is only resolvable through the calibration row. */
        const auto cal_it = cal_tiers.find(r.cal);
        if (cal_it == cal_tiers.end()) {
            cl.nodata(subject + ":tier",
                      "no bridge_calibrations row for cal sha (no tier column on eval receipts)");
        } else if (cal_it->second.empty()) {
            cl.nodata(subject + ":tier", "calibration row present but tier tag missing");
        } else {
            cl.pass(subject + ":tier", "calibration tier " + cal_it->second);
        }

        /* REQ-39-08: OOD is only real when measured AND acted on. A measured
         * score with no abstention decision and no persisted threshold cannot
         * be judged, so it is NODATA - never a pass (an injected OOD vector
         * must not slip through as green). */
        if (r.ood_abstained) {
            if (r.ood > 0.0) {
                cl.pass(subject + ":ood", "abstained at score " + fmt_double_exact(r.ood));
            } else {
                cl.nodata(subject + ":ood", "abstained without a measured OOD score");
            }
        } else if (r.ood > 0.0) {
            cl.nodata(subject + ":ood",
                      "measured score " + fmt_double_exact(r.ood) +
                          " not acted on (no abstention, no persisted threshold)");
        } else {
            cl.nodata(subject + ":ood", "unmeasured (score 0, no abstention)");
        }

        /* REQ-39-14: roofline. Unmeasured values are NODATA, never a pass. */
        if (r.bus_bytes <= 0) {
            cl.nodata(subject + ":roofline_bus", "bus bytes unmeasured (0 persisted)");
        } else if (static_cast<double>(r.bus_bytes) > cfg.bus_max_bytes_q8) {
            cl.fail(subject + ":roofline_bus",
                    "bus bytes " + std::to_string(r.bus_bytes) + " > cap " +
                        fmt_double_exact(cfg.bus_max_bytes_q8));
        } else {
            cl.pass(subject + ":roofline_bus", std::to_string(r.bus_bytes) + " bytes");
        }
        if (r.latency <= 0.0) {
            cl.nodata(subject + ":roofline_overhead", "latency unmeasured (0 persisted)");
        } else if (cfg.decode_ms > 0.0) {
            const double frac = r.latency / cfg.decode_ms;
            if (frac > cfg.overhead_max_frac) {
                cl.fail(subject + ":roofline_overhead",
                        "latency " + fmt_double_exact(r.latency) + " ms = " +
                            fmt_double_exact(frac) + " of decode > " +
                            fmt_double_exact(cfg.overhead_max_frac));
            } else {
                cl.pass(subject + ":roofline_overhead", fmt_double_exact(frac));
            }
        } else {
            cl.nodata(subject + ":roofline_overhead", "decode baseline not supplied");
        }
    }
}

bool parse_object_or_array(const std::string& raw, Value* out, std::string* err) {
    const auto parsed = cyber::json::parse(raw, 64);
    if (!parsed.ok) {
        if (err) *err = std::string("json-parse-error:") +
                        cyber::json::parse_error_name(parsed.error);
        return false;
    }
    if (parsed.value.kind != Value::Kind::Object && parsed.value.kind != Value::Kind::Array) {
        if (err) *err = "json-not-object-or-array";
        return false;
    }
    *out = parsed.value;
    return true;
}

/* ------------------------------------------------------------------------- */
/* KV checkpoint judging                                                     */
/* ------------------------------------------------------------------------- */

std::string kv_digest(const std::string& host, const std::string& cal, const std::string& parent,
                      const std::string& prefix, bool bos, int64_t segments,
                      const std::string& cvec, int64_t bytes, const std::string& blob) {
    std::string m = "bridge_kv_checkpoint.v1|";
    m += host;
    m += '|';
    m += cal;
    m += '|';
    m += parent;
    m += '|';
    m += prefix;
    m += '|';
    m += bos ? '1' : '0';
    m += '|';
    m += std::to_string(segments);
    m += '|';
    m += cvec;
    m += '|';
    m += std::to_string(bytes);
    m += '|';
    m += blob;
    return cyber::core::sha256_hex(m);
}

void judge_kv_rows(ReadOnlyDb& db, CheckList& cl, BridgeJudgeReceipt& rep) {
    const auto& a = db.api();
    const auto cols = db.columns("bridge_kv_checkpoints", nullptr);
    static constexpr const char* kRequired[] = {
        "checkpoint_sha256", "model_id", "prefix_key", "seq_bytes", "disk_path",
        "last_used_ns", "bridge_cal_sha256", "parent_checkpoint_sha256",
        "bos_pos_zero", "segment_count", "cvec_sha256",
    };
    for (const char* c : kRequired) {
        if (cols.count(c) == 0) {
            cl.nodata("kv:schema", std::string("missing companion column: ") + c);
            return;
        }
    }
    sqlite3_stmt* st = nullptr;
    const char* sql =
        "SELECT checkpoint_sha256,model_id,prefix_key,seq_bytes,disk_path,last_used_ns,"
        "bridge_cal_sha256,parent_checkpoint_sha256,bos_pos_zero,segment_count,cvec_sha256 "
        "FROM bridge_kv_checkpoints ORDER BY rowid ASC;";
    if (a.prepare_v2(db.raw(), sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        cl.nodata("kv:rows", "prepare failed");
        return;
    }
    std::unordered_set<std::string> seen;
    std::unordered_map<std::string, int64_t> ts_by_sha;
    std::unordered_map<std::string, std::string> key_owner;
    uint64_t n = 0;
    while (a.step(st) == SQLITE_ROW) {
        ++n;
        const std::string sha = db.text(st, 0);
        const std::string host = db.text(st, 1);
        const std::string prefix = db.text(st, 2);
        const int64_t bytes = db.integer(st, 3);
        const std::string blob = db.text(st, 4);
        const int64_t ts = db.integer(st, 5);
        const std::string cal = db.text(st, 6);
        const std::string parent = db.text(st, 7);
        const bool bos = db.integer(st, 8) != 0;
        const int64_t segments = db.integer(st, 9);
        const std::string cvec = db.text(st, 10);
        const std::string subject = "kv:" + sha.substr(0, 12);

        if (!seen.insert(sha).second) {
            cl.fail(subject + ":replay", "duplicate checkpoint sha");
            ++rep.rows_replayed;
            continue;
        }
        const std::string digest =
            kv_digest(host, cal, parent, prefix, bos, segments, cvec, bytes, blob);
        if (digest != sha) {
            cl.fail(subject + ":digest", "recorded " + sha + " != recomputed " + digest);
            ++rep.rows_tampered;
        } else {
            cl.pass(subject + ":digest", sha);
        }
        if (!bos) {
            cl.fail(subject + ":bos_pos_zero", "NODATA:bos-pos-zero-missing");
        } else {
            cl.pass(subject + ":bos_pos_zero", "true");
        }
        if (!parent.empty()) {
            const auto pit = ts_by_sha.find(parent);
            if (pit == ts_by_sha.end()) {
                cl.fail(subject + ":parent", "NODATA:missing-parent-checkpoint:" + parent.substr(0, 12));
            } else if (ts < pit->second) {
                cl.fail(subject + ":parent", "non-monotonic checkpoint ts");
            } else {
                cl.pass(subject + ":parent", parent.substr(0, 12));
            }
        }
        if (parent == sha) cl.fail(subject + ":self_parent", "checkpoint is its own parent");
        const std::string key = host + "|" + cal + "|" + prefix;
        const auto [kit, inserted] = key_owner.emplace(key, sha);
        if (!inserted) {
            cl.fail(subject + ":key", "duplicate (model,cal,prefix) key; first " +
                                          kit->second.substr(0, 12));
            ++rep.rows_replayed;
        }
        ts_by_sha.emplace(sha, ts);
    }
    a.finalize(st);
    rep.kv_rows = n;
    if (n == 0) {
        cl.nodata("kv:rows", "no bridge_kv_checkpoints rows");
    } else {
        cl.pass("kv:rows", std::to_string(n) + " row(s)");
    }
}

/* ------------------------------------------------------------------------- */
/* GitHarness DAG judging                                                    */
/* ------------------------------------------------------------------------- */

struct DagRowRaw {
    std::string sha, parents_joined, mode, phase, kind, belief, receipt, provenance;
    std::string hypothesis, payload;
    int64_t ts_ns = 0;
};

std::string dag_node_tuple(const DagRowRaw& r) {
    std::string m = "git_harness_node.v1|";
    m += r.kind;
    m += '|';
    m += r.mode;
    m += '|';
    m += r.phase;
    m += '|';
    m += r.parents_joined;
    m += '|';
    m += r.belief;
    m += '|';
    m += r.receipt;
    m += '|';
    m += r.provenance;
    m += '|';
    m += r.hypothesis;
    m += '|';
    m += r.payload;
    return m;
}

std::vector<std::string> split_csv(std::string_view joined) {
    std::vector<std::string> out;
    size_t start = 0;
    while (start <= joined.size()) {
        const size_t comma = joined.find(',', start);
        const size_t end = (comma == std::string_view::npos) ? joined.size() : comma;
        if (end > start) out.emplace_back(joined.substr(start, end - start));
        if (comma == std::string_view::npos) break;
        start = comma + 1;
    }
    return out;
}

void judge_dag_rows(ReadOnlyDb& db, const BridgeJudgeConfig& cfg, CheckList& cl,
                    BridgeJudgeReceipt& rep) {
    const auto& a = db.api();
    sqlite3_stmt* st = nullptr;
    const char* sql =
        "SELECT node_sha256,parent_sha256,mode,phase,kind,belief_diff_sha256,receipt_sha256,"
        "provenance_channel,hypothesis_id,payload_json,ts_ns FROM git_harness_nodes "
        "ORDER BY rowid ASC;";
    if (a.prepare_v2(db.raw(), sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        cl.nodata("dag:rows", "prepare failed");
        return;
    }
    std::vector<DagRowRaw> rows;
    while (a.step(st) == SQLITE_ROW) {
        DagRowRaw r;
        r.sha = db.text(st, 0);
        r.parents_joined = db.text(st, 1);
        r.mode = db.text(st, 2);
        r.phase = db.text(st, 3);
        r.kind = db.text(st, 4);
        r.belief = db.text(st, 5);
        r.receipt = db.text(st, 6);
        r.provenance = db.text(st, 7);
        r.hypothesis = db.text(st, 8);
        r.payload = db.text(st, 9);
        r.ts_ns = db.integer(st, 10);
        rows.push_back(std::move(r));
    }
    a.finalize(st);
    rep.dag_nodes = rows.size();
    if (rows.empty()) {
        cl.nodata("dag:rows", "no git_harness_nodes rows");
        return;
    }
    cl.pass("dag:rows", std::to_string(rows.size()) + " node(s)");

    std::unordered_map<std::string, size_t> index;
    std::unordered_set<std::string> aborted;
    size_t root_count = 0;
    for (size_t i = 0; i < rows.size(); ++i) {
        const DagRowRaw& r = rows[i];
        const std::string subject = "dag:" + r.sha.substr(0, 12);
        if (r.sha.empty() || !is_sha256_hex64(r.sha)) {
            cl.fail(subject + ":sha", "malformed node sha");
            continue;
        }
        if (index.count(r.sha) != 0) {
            cl.fail(subject + ":replay", "duplicate node sha");
            ++rep.rows_replayed;
            continue;
        }

        std::vector<std::string> parents = split_csv(r.parents_joined);
        std::vector<std::string> sorted = parents;
        std::sort(sorted.begin(), sorted.end());
        sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
        if (sorted != parents) {
            cl.fail(subject + ":parents_canonical", "parents are not sorted/unique");
        }

        DagRowRaw canon = r;
        canon.parents_joined.clear();
        for (size_t p = 0; p < sorted.size(); ++p) {
            if (p) canon.parents_joined.push_back(',');
            canon.parents_joined += sorted[p];
        }
        const std::string recomputed = cyber::core::sha256_hex(dag_node_tuple(canon));
        if (recomputed != r.sha) {
            cl.fail(subject + ":hash", "recorded " + r.sha + " != recomputed " + recomputed);
            ++rep.rows_tampered;
        } else {
            cl.pass(subject + ":hash", r.sha);
        }

        if (r.kind == "root") {
            ++root_count;
            if (!parents.empty()) cl.fail(subject + ":root", "root has parents");
        } else if (parents.empty()) {
            cl.fail(subject + ":parent", "NODATA:missing-parent");
        }
        bool row_aborted = (r.kind == "abort");
        for (const auto& p : parents) {
            const auto pit = index.find(p);
            if (p == r.sha) {
                cl.fail(subject + ":self_parent", "node is its own parent");
            } else if (pit == index.end()) {
                cl.fail(subject + ":parent", "NODATA:missing-parent:" + p.substr(0, 12));
            } else if (aborted.count(p) != 0) {
                cl.fail(subject + ":aborted_descendant", "parent branch was aborted");
                row_aborted = true;
            }
        }
        if (row_aborted) aborted.insert(r.sha);

        if (r.kind == "merge") {
            if (parents.size() < 2) {
                cl.fail(subject + ":merge", "merge with < 2 parents");
            }
            if (r.receipt.empty()) {
                cl.fail(subject + ":merge_receipt", "NODATA:missing-merge-receipt");
            }
            Value payload;
            std::string perr;
            if (!parse_object_or_array(r.payload, &payload, &perr) ||
                payload.kind != Value::Kind::Object) {
                cl.fail(subject + ":merge_payload", "malformed merge payload");
            } else {
                std::string producer, judge, verdict;
                const bool has_producer =
                    cyber::json::read_string(payload, "producer_plane", &producer);
                const bool has_judge = cyber::json::read_string(payload, "judge_plane", &judge);
                cyber::json::read_string(payload, "verdict", &verdict);
                if (!has_producer || !has_judge) {
                    cl.nodata(subject + ":merge_planes",
                              "plane identity not persisted on this merge node");
                } else if (producer.empty() || judge.empty()) {
                    cl.fail(subject + ":merge_planes", "empty plane identity");
                } else if (producer == judge) {
                    cl.fail(subject + ":merge_planes", "RED:PRODUCER_IS_JUDGE");
                } else if (producer == cfg.judge_plane) {
                    cl.fail(subject + ":merge_planes", "judge process is the merge producer");
                } else if (verdict != "VERIFIED" && verdict != "CERTIFIED") {
                    cl.fail(subject + ":merge_verdict", "unverified merge verdict: " + verdict);
                } else {
                    cl.pass(subject + ":merge_planes", producer + " -> " + judge);
                }
            }
        }
        if (r.kind == "abort") aborted.insert(r.sha);
        index.emplace(r.sha, i);
    }
    if (root_count != 1) {
        cl.fail("dag:root_count", "expected exactly one root, got " + std::to_string(root_count));
    } else {
        cl.pass("dag:root_count", "1");
    }
}

/* ------------------------------------------------------------------------- */
/* Independent calibration seal re-derivation                                */
/* ------------------------------------------------------------------------- */
/* weights_json is the documented BridgeTransform serialization (fixed keys and
 * fixed little-endian byte layout of the seal material). The judge rebuilds
 * that byte stream from the persisted JSON with its own code and hashes it, so
 * calibration_sha256 is verified without calling the producer's sealing
 * function. A JSON document missing any sealed field is typed NODATA (never a
 * pass), because it cannot be a complete calibration artifact.               */

void seal_u32(std::string& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xFFu));
}
void seal_u64(std::string& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xFFu));
}
void seal_str(std::string& out, std::string_view s) {
    seal_u64(out, static_cast<uint64_t>(s.size()));
    out.append(s.data(), s.size());
}
void seal_dvec(std::string& out, const std::vector<double>& v) {
    seal_u64(out, static_cast<uint64_t>(v.size()));
    for (const double x : v) seal_u64(out, std::bit_cast<uint64_t>(x));
}
void seal_fvec(std::string& out, const std::vector<float>& v) {
    seal_u64(out, static_cast<uint64_t>(v.size()));
    for (const float x : v) seal_u32(out, std::bit_cast<uint32_t>(x));
}

struct SealQ8Block {
    std::array<int8_t, 32> qs{};
    float scale = 0.0f;
};

void seal_q8vec(std::string& out, const std::vector<SealQ8Block>& v) {
    seal_u64(out, static_cast<uint64_t>(v.size()));
    for (const auto& b : v) {
        seal_u32(out, std::bit_cast<uint32_t>(b.scale));
        for (const int8_t q : b.qs) out.push_back(static_cast<char>(q));
    }
}

bool read_seal_dvec(const Value& root, const char* key, std::vector<double>* out) {
    const Value* v = root.find(key);
    if (!v || v->kind != Value::Kind::Array) return false;
    out->clear();
    for (const auto& item : v->items) {
        if (item.kind != Value::Kind::Number) return false;
        out->push_back(item.number);
    }
    return true;
}

bool read_seal_fvec(const Value& root, const char* key, std::vector<float>* out) {
    const Value* v = root.find(key);
    if (!v || v->kind != Value::Kind::Array) return false;
    out->clear();
    for (const auto& item : v->items) {
        if (item.kind != Value::Kind::Number) return false;
        out->push_back(static_cast<float>(item.number));
    }
    return true;
}

bool read_seal_q8vec(const Value& root, const char* key, std::vector<SealQ8Block>* out) {
    const Value* v = root.find(key);
    if (!v || v->kind != Value::Kind::Array) return false;
    out->clear();
    for (const auto& item : v->items) {
        if (item.kind != Value::Kind::Object) return false;
        const Value* q = item.find("q");
        double s = 0.0;
        if (!q || q->kind != Value::Kind::Array || q->items.size() != 32 ||
            !cyber::json::read_number(item, "s", &s)) {
            return false;
        }
        SealQ8Block block;
        block.scale = static_cast<float>(s);
        for (size_t k = 0; k < 32; ++k) {
            if (q->items[k].kind != Value::Kind::Number) return false;
            block.qs[k] = static_cast<int8_t>(static_cast<int>(q->items[k].number));
        }
        out->push_back(block);
    }
    return true;
}

int seal_tier_code(const std::string& s) {
    if (s == "TierA_WhiteBox") return 0;
    if (s == "TierB_GrayBox") return 1;
    if (s == "TierC_BlackBox") return 2;
    return -1;
}

int seal_geometry_code(const std::string& s) {
    if (s == "EuclideanProcrustes") return 0;
    if (s == "RidgeLinearWa") return 1;
    if (s == "UnbalancedGW_OT") return 2;
    if (s == "PoincareTangent") return 3;
    if (s == "FisherWhitened") return 4;
    if (s == "BottleneckMlpQ8") return 5;
    return -1;
}

/* Returns the recomputed seal, or "" when the document is not a complete
 * BridgeTransform (typed NODATA by the caller). */
std::string recompute_calibration_seal(const Value& w) {
    std::string bridge_id, src_model_id, dst_model_id, tier, geometry;
    uint64_t d_src = 0, d_dst = 0, anchor_count = 0;
    double global_scale = 0.0, fit_residual = 0.0;
    if (!cyber::json::read_string(w, "bridge_id", &bridge_id) ||
        !cyber::json::read_string(w, "src_model_id", &src_model_id) ||
        !cyber::json::read_string(w, "dst_model_id", &dst_model_id) ||
        !cyber::json::read_string(w, "tier", &tier) ||
        !cyber::json::read_string(w, "geometry", &geometry) ||
        !cyber::json::read_uint64(w, "d_src", &d_src) ||
        !cyber::json::read_uint64(w, "d_dst", &d_dst) ||
        !cyber::json::read_uint64(w, "anchor_count", &anchor_count) ||
        !cyber::json::read_number(w, "global_scale", &global_scale) ||
        !cyber::json::read_number(w, "fit_residual", &fit_residual)) {
        return {};
    }
    const int tier_code = seal_tier_code(tier);
    const int geometry_code = seal_geometry_code(geometry);
    if (tier_code < 0 || geometry_code < 0) return {};

    std::vector<double> mu_src, mu_dst, whiten_src, fisher_inv_sqrt, matrix, bias, vocab_anchors;
    if (!read_seal_dvec(w, "mu_src", &mu_src) || !read_seal_dvec(w, "mu_dst", &mu_dst) ||
        !read_seal_dvec(w, "whiten_src", &whiten_src) ||
        !read_seal_dvec(w, "fisher_inv_sqrt", &fisher_inv_sqrt) ||
        !read_seal_dvec(w, "matrix", &matrix) || !read_seal_dvec(w, "bias", &bias) ||
        !read_seal_dvec(w, "vocab_anchors", &vocab_anchors)) {
        return {};
    }

    const Value* mlp = w.find("mlp_q8");
    if (!mlp || mlp->kind != Value::Kind::Object) return {};
    uint64_t m_d_src = 0, m_hidden = 0, m_d_dst = 0;
    std::vector<SealQ8Block> w1, w2;
    std::vector<float> b1, b2;
    if (!cyber::json::read_uint64(*mlp, "d_src", &m_d_src) ||
        !cyber::json::read_uint64(*mlp, "hidden", &m_hidden) ||
        !cyber::json::read_uint64(*mlp, "d_dst", &m_d_dst) ||
        !read_seal_q8vec(*mlp, "w1", &w1) || !read_seal_q8vec(*mlp, "w2", &w2) ||
        !read_seal_fvec(*mlp, "b1", &b1) || !read_seal_fvec(*mlp, "b2", &b2)) {
        return {};
    }

    const Value* env = w.find("envelope");
    if (!env || env->kind != Value::Kind::Object) return {};
    double target_rms = 0.0, rho_min = 0.0, rho_max = 0.0, max_outlier_sigma = 0.0,
           vocab_anchor_alpha = 0.0;
    bool enable_rmsnorm = false, enable_outlier = false, fail_on_outlier = false;
    if (!cyber::json::read_number(*env, "target_rms", &target_rms) ||
        !cyber::json::read_number(*env, "rho_min", &rho_min) ||
        !cyber::json::read_number(*env, "rho_max", &rho_max) ||
        !cyber::json::read_number(*env, "max_outlier_sigma", &max_outlier_sigma) ||
        !cyber::json::read_number(*env, "vocab_anchor_alpha", &vocab_anchor_alpha) ||
        !cyber::json::read_bool(*env, "enable_rmsnorm_calibration", &enable_rmsnorm) ||
        !cyber::json::read_bool(*env, "enable_outlier_check", &enable_outlier) ||
        !cyber::json::read_bool(*env, "fail_on_outlier", &fail_on_outlier)) {
        return {};
    }

    std::string buf;
    seal_str(buf, "cyber.bridge.v1");
    seal_str(buf, bridge_id);
    seal_str(buf, src_model_id);
    seal_str(buf, dst_model_id);
    buf.push_back(static_cast<char>(tier_code));
    buf.push_back(static_cast<char>(geometry_code));
    seal_u32(buf, static_cast<uint32_t>(d_src));
    seal_u32(buf, static_cast<uint32_t>(d_dst));
    seal_u32(buf, static_cast<uint32_t>(anchor_count));
    seal_u64(buf, std::bit_cast<uint64_t>(global_scale));
    seal_dvec(buf, mu_src);
    seal_dvec(buf, mu_dst);
    seal_dvec(buf, whiten_src);
    seal_dvec(buf, fisher_inv_sqrt);
    seal_dvec(buf, matrix);
    seal_dvec(buf, bias);
    seal_dvec(buf, vocab_anchors);
    seal_u32(buf, static_cast<uint32_t>(m_d_src));
    seal_u32(buf, static_cast<uint32_t>(m_hidden));
    seal_u32(buf, static_cast<uint32_t>(m_d_dst));
    seal_q8vec(buf, w1);
    seal_fvec(buf, b1);
    seal_q8vec(buf, w2);
    seal_fvec(buf, b2);
    seal_u64(buf, std::bit_cast<uint64_t>(target_rms));
    seal_u64(buf, std::bit_cast<uint64_t>(rho_min));
    seal_u64(buf, std::bit_cast<uint64_t>(rho_max));
    seal_u64(buf, std::bit_cast<uint64_t>(max_outlier_sigma));
    seal_u64(buf, std::bit_cast<uint64_t>(vocab_anchor_alpha));
    buf.push_back(enable_rmsnorm ? 1 : 0);
    buf.push_back(enable_outlier ? 1 : 0);
    buf.push_back(fail_on_outlier ? 1 : 0);
    seal_u64(buf, std::bit_cast<uint64_t>(fit_residual));
    return cyber::core::sha256_hex(buf);
}

/* ------------------------------------------------------------------------- */
/* Calibration judging: tier tags, precision, RMSNorm, gallery watchdog       */
/* ------------------------------------------------------------------------- */

void judge_calibration_rows(ReadOnlyDb& db, const BridgeJudgeConfig& cfg, CheckList& cl,
                            BridgeJudgeReceipt& rep) {
    const auto& a = db.api();
    sqlite3_stmt* st = nullptr;
    const char* sql =
        "SELECT bridge_id,tier,geometry_kind,source_space_id,target_model_id,d_src,d_dst,"
        "n_anchors,target_radius_mean,calibration_sha256,weights_json,created_ts_ns "
        "FROM bridge_calibrations ORDER BY bridge_id ASC;";
    if (a.prepare_v2(db.raw(), sql, -1, &st, nullptr) != SQLITE_OK || !st) {
        cl.nodata("cal:rows", "prepare failed");
        return;
    }
    const uint64_t now_ns =
        cfg.gallery_now_ns != 0 ? cfg.gallery_now_ns : cyber::core::now_ns();
    std::unordered_set<std::string> cal_shas;
    uint64_t n = 0;
    while (a.step(st) == SQLITE_ROW) {
        ++n;
        const std::string bridge_id = db.text(st, 0);
        const std::string tier = db.text(st, 1);
        const std::string geometry = db.text(st, 2);
        const int64_t d_src = db.integer(st, 5);
        const int64_t d_dst = db.integer(st, 6);
        const int64_t n_anchors = db.integer(st, 7);
        const double target_radius = db.number(st, 8);
        const std::string cal_sha = db.text(st, 9);
        const std::string weights = db.text(st, 10);
        const int64_t created = db.integer(st, 11);
        const std::string subject = "cal:" + (bridge_id.empty() ? cal_sha.substr(0, 12) : bridge_id);

        if (tier.empty()) {
            cl.nodata(subject + ":tier", "tier tag missing");
        } else {
            cl.pass(subject + ":tier", tier);
        }
        if (!is_sha256_hex64(cal_sha)) {
            cl.fail(subject + ":cal_sha", "malformed calibration sha");
        } else if (!cal_shas.insert(cal_sha).second) {
            cl.fail(subject + ":replay", "duplicate calibration sha");
            ++rep.rows_replayed;
        }

        Value wroot;
        std::string werr;
        if (!weights.empty() && parse_object(weights, &wroot, &werr)) {
            std::string json_tier;
            if (cyber::json::read_string(wroot, "tier", &json_tier) && !json_tier.empty() &&
                !tier.empty() && json_tier != tier) {
                cl.fail(subject + ":tier_consistency",
                        "column " + tier + " != weights_json " + json_tier);
            }
            std::string json_geometry, json_bridge_id;
            if (cyber::json::read_string(wroot, "geometry", &json_geometry) &&
                !json_geometry.empty() && !geometry.empty() && json_geometry != geometry) {
                cl.fail(subject + ":geometry_consistency",
                        "column " + geometry + " != weights_json " + json_geometry);
            }
            if (cyber::json::read_string(wroot, "bridge_id", &json_bridge_id) &&
                !json_bridge_id.empty() && !bridge_id.empty() && json_bridge_id != bridge_id) {
                cl.fail(subject + ":bridge_id_consistency",
                        "column " + bridge_id + " != weights_json " + json_bridge_id);
            }
            uint64_t j_d_src = 0, j_d_dst = 0, j_anchors = 0;
            if (cyber::json::read_uint64(wroot, "d_src", &j_d_src) &&
                cyber::json::read_uint64(wroot, "d_dst", &j_d_dst) &&
                cyber::json::read_uint64(wroot, "anchor_count", &j_anchors)) {
                if (static_cast<int64_t>(j_d_src) != d_src ||
                    static_cast<int64_t>(j_d_dst) != d_dst ||
                    static_cast<int64_t>(j_anchors) != n_anchors) {
                    cl.fail(subject + ":dims_consistency",
                            "columns (" + std::to_string(d_src) + "," +
                                std::to_string(d_dst) + "," + std::to_string(n_anchors) +
                                ") != weights_json (" + std::to_string(j_d_src) + "," +
                                std::to_string(j_d_dst) + "," + std::to_string(j_anchors) + ")");
                } else {
                    cl.pass(subject + ":dims_consistency",
                            std::to_string(d_src) + "x" + std::to_string(d_dst) + " anchors=" +
                                std::to_string(n_anchors));
                }
            } else {
                cl.nodata(subject + ":dims_consistency", "dims missing from weights_json");
            }
            const Value* wenv = wroot.find("envelope");
            double json_target_rms = 0.0;
            if (wenv && wenv->kind == Value::Kind::Object &&
                cyber::json::read_number(*wenv, "target_rms", &json_target_rms)) {
                if (std::abs(target_radius - json_target_rms) > 1e-12) {
                    cl.fail(subject + ":radius_consistency",
                            "column " + fmt_double_exact(target_radius) +
                                " != weights_json envelope.target_rms " +
                                fmt_double_exact(json_target_rms));
                } else {
                    cl.pass(subject + ":radius_consistency",
                            fmt_double_exact(json_target_rms));
                }
            }
            /* Independent seal: rebuild the sealed byte stream from the
             * persisted JSON and compare with the claimed calibration sha. */
            const std::string recomputed_seal = recompute_calibration_seal(wroot);
            std::string json_seal;
            cyber::json::read_string(wroot, "calibration_sha256", &json_seal);
            if (recomputed_seal.empty()) {
                cl.nodata(subject + ":seal_recompute",
                          "weights_json is not a complete BridgeTransform");
            } else if (!json_seal.empty() && json_seal != recomputed_seal) {
                cl.fail(subject + ":seal_recompute",
                        "weights_json seal " + json_seal + " != recomputed " +
                            recomputed_seal);
            } else if (!cal_sha.empty() && cal_sha != recomputed_seal) {
                cl.fail(subject + ":seal_recompute",
                        "column " + cal_sha + " != recomputed " + recomputed_seal);
            } else {
                cl.pass(subject + ":seal_recompute", recomputed_seal);
            }
            /* REQ-39-10: W4A8 is forbidden for bridge math. */
            if (weights.find("W4A8") != std::string::npos ||
                weights.find("w4a8") != std::string::npos) {
                cl.fail(subject + ":precision", "W4A8 bridge math is forbidden");
            } else if (weights.find("FP32") != std::string::npos ||
                       weights.find("FP16") != std::string::npos) {
                cl.pass(subject + ":precision", "FP32/FP16");
            } else {
                cl.nodata(subject + ":precision", "precision tag not emitted");
            }
            const Value* env = wroot.find("envelope");
            double target_rms = 0.0;
            if (env && env->kind == Value::Kind::Object &&
                cyber::json::read_number(*env, "target_rms", &target_rms) && target_rms > 0.0) {
                cl.pass(subject + ":rmsnorm", fmt_double_exact(target_rms));
            } else {
                cl.nodata(subject + ":rmsnorm", "RMSNorm target not calibrated");
            }
        } else if (weights.empty()) {
            cl.nodata(subject + ":weights", "weights_json empty");
        } else {
            cl.fail(subject + ":weights", "malformed weights_json: " + werr);
        }

        /* REQ-39-09 gallery-decay watchdog. */
        if (cfg.gallery_max_ticks == 0) {
            cl.nodata(subject + ":gallery", "gallery window not supplied");
        } else {
            const uint64_t tick_ns = cfg.gallery_tick_ms * 1000000ull;
            const uint64_t age_ticks =
                (created > 0 && now_ns > static_cast<uint64_t>(created) && tick_ns > 0)
                    ? (now_ns - static_cast<uint64_t>(created)) / tick_ns
                    : 0;
            if (age_ticks > cfg.gallery_max_ticks) {
                cl.fail(subject + ":gallery",
                        "expired: age " + std::to_string(age_ticks) + " > max " +
                            std::to_string(cfg.gallery_max_ticks) + " ticks");
            } else {
                cl.pass(subject + ":gallery",
                        "age " + std::to_string(age_ticks) + " <= " +
                            std::to_string(cfg.gallery_max_ticks));
            }
        }
    }
    a.finalize(st);
    rep.calibration_rows = n;
    if (n == 0) cl.nodata("cal:rows", "no bridge_calibrations rows");
    else cl.pass("cal:rows", std::to_string(n) + " row(s)");
}

/* ------------------------------------------------------------------------- */
/* External producer receipt                                                 */
/* ------------------------------------------------------------------------- */

void judge_external_receipt(const BridgeJudgeConfig& cfg, CheckList& cl) {
    if (cfg.producer_receipt_json.empty()) return;
    ReceiptView view;
    judge_receipt_json(cfg.producer_receipt_json, true, &view, cl, "receipt");
    if (!cfg.expected_producer_plane.empty() && !view.producer.empty() &&
        view.producer != cfg.expected_producer_plane) {
        cl.fail("receipt:expected_producer",
                view.producer + " != " + cfg.expected_producer_plane);
    }
    if (!view.producer.empty() && view.producer == cfg.judge_plane) {
        cl.fail("receipt:producer_is_judge_process",
                "judge plane " + cfg.judge_plane + " is the producer plane");
    }
    if (!view.judge.empty() && view.judge == cfg.judge_plane) {
        cl.pass("receipt:judge_identity", "receipt already judged by " + cfg.judge_plane);
    }
}

} // namespace

/* ------------------------------------------------------------------------- */
/* Sealing                                                                   */
/* ------------------------------------------------------------------------- */

std::string judge_checks_json(const BridgeJudgeReceipt& receipt) {
    std::string out = "[";
    for (size_t i = 0; i < receipt.checks.size(); ++i) {
        if (i != 0) out.push_back(',');
        const auto& c = receipt.checks[i];
        out += "{\"check_id\":" + json_quote(c.check_id);
        out += ",\"detail\":" + json_quote(c.detail);
        out += ",\"status\":" + json_quote(c.status);
        out.push_back('}');
    }
    out.push_back(']');
    return out;
}

namespace {

std::string judge_body(const BridgeJudgeReceipt& r, bool include_payload) {
    uint64_t pass = 0, fail = 0, nodata = 0;
    for (const auto& c : r.checks) {
        if (c.status == "PASS") ++pass;
        else if (c.status == "FAIL") ++fail;
        else ++nodata;
    }
    std::string limits = "[";
    for (size_t i = 0; i < r.limits.size(); ++i) {
        if (i) limits.push_back(',');
        limits += json_quote(r.limits[i]);
    }
    limits.push_back(']');

    std::string out;
    out.reserve(2048);
    out += "{\"checks\":" + judge_checks_json(r);
    out += ",\"counts\":{\"bridge_eval_rows\":" + std::to_string(r.bridge_eval_rows);
    out += ",\"calibrations\":" + std::to_string(r.calibration_rows);
    out += ",\"checks_fail\":" + std::to_string(fail);
    out += ",\"checks_nodata\":" + std::to_string(nodata);
    out += ",\"checks_pass\":" + std::to_string(pass);
    out += ",\"dag_nodes\":" + std::to_string(r.dag_nodes);
    out += ",\"kv_rows\":" + std::to_string(r.kv_rows);
    out += ",\"rows_replayed\":" + std::to_string(r.rows_replayed);
    out += ",\"rows_tampered\":" + std::to_string(r.rows_tampered);
    out += '}';
    out += ",\"db_bytes\":" + std::to_string(r.db_bytes);
    out += ",\"db_sha256\":" + json_quote(r.db_sha256);
    out += ",\"judge_plane\":" + json_quote(r.judge_plane);
    out += ",\"limits\":" + limits;
    if (include_payload) {
        out += ",\"payload_sha256\":" + json_quote(r.payload_sha256);
    }
    out += ",\"schema\":" + json_quote(r.schema);
    out += ",\"verdict\":" + json_quote(r.verdict);
    out += ",\"wal_bytes\":" + std::to_string(r.wal_bytes);
    out += ",\"wal_sha256\":" + json_quote(r.wal_sha256);
    out.push_back('}');
    return out;
}

} // namespace

void seal_judge_receipt(BridgeJudgeReceipt& receipt) {
    std::sort(receipt.checks.begin(), receipt.checks.end(),
              [](const JudgeCheck& a, const JudgeCheck& b) { return a.check_id < b.check_id; });
    BridgeJudgeReceipt tmp = receipt;
    tmp.payload_sha256.clear();
    receipt.payload_sha256 = cyber::core::sha256_hex(judge_body(tmp, false));
    receipt.canonical_json = judge_body(receipt, true);
}

bool canonicalize_json_object(const std::string& raw, std::string* out) {
    Value root;
    std::string err;
    if (!parse_object(raw, &root, &err)) return false;
    sort_keys(root);
    return cyber::json::serialize(root, out);
}

BridgeJudgeReceipt run_bridge_judge(const BridgeJudgeConfig& cfg) {
    BridgeJudgeReceipt rep;
    rep.judge_plane = cfg.judge_plane;
    CheckList cl;

    if (cfg.judge_plane.empty()) {
        cl.fail("judge:plane", "judge plane identity is empty");
    }

    judge_external_receipt(cfg, cl);

    if (!cfg.db_path.empty()) {
        ReadOnlyDb db;
        std::string err;
        if (!db.open(cfg.db_path, &err)) {
            cl.nodata("wal:open", cfg.db_path + ": " + err);
        } else {
            if (sha256_file(cfg.db_path, &rep.db_sha256, &rep.db_bytes)) {
                cl.pass("wal:db_binding", rep.db_sha256);
            } else {
                cl.nodata("wal:db_binding", "could not hash db file");
            }
            const std::string wal_path = cfg.db_path + "-wal";
            if (sha256_file(wal_path, &rep.wal_sha256, &rep.wal_bytes)) {
                cl.pass("wal:wal_binding", rep.wal_sha256);
            } else {
                rep.wal_sha256.clear();
                rep.wal_bytes = 0;
                cl.pass("wal:wal_binding", "no -wal sidecar");
            }

            bool exists = false;
            if (cfg.judge_bridge_eval) {
                if (db.table_exists("bridge_eval_receipts", &exists, &err) && exists) {
                    judge_bridge_eval_rows(db, cfg, cl, rep);
                } else {
                    cl.nodata("bridge:table", "bridge_eval_receipts missing");
                }
            }
            if (cfg.judge_kv) {
                if (db.table_exists("bridge_kv_checkpoints", &exists, &err) && exists) {
                    judge_kv_rows(db, cl, rep);
                } else {
                    cl.nodata("kv:table", "bridge_kv_checkpoints missing");
                }
            }
            if (cfg.judge_dag) {
                if (db.table_exists("git_harness_nodes", &exists, &err) && exists) {
                    judge_dag_rows(db, cfg, cl, rep);
                } else {
                    cl.nodata("dag:table", "git_harness_nodes missing");
                }
            }
            if (cfg.judge_calibrations) {
                if (db.table_exists("bridge_calibrations", &exists, &err) && exists) {
                    judge_calibration_rows(db, cfg, cl, rep);
                } else {
                    cl.nodata("cal:table", "bridge_calibrations missing");
                }
            }
            db.close();
        }
    }

    if (cl.checks.empty()) {
        cl.nodata("judge:input", "no database and no producer receipt supplied");
    }
    rep.verdict = cl.aggregate();
    rep.checks = std::move(cl.checks);

    rep.limits = {
        "bridge_eval_receipts persists only the WAL chain digest in receipt_sha256; the "
        "producer's own receipt seal is recomputed from receipt_json and replay-bound, but "
        "cannot be compared with a producer-claimed value from the WAL alone.",
        "no tier column exists on bridge_eval_receipts: tier is resolved from "
        "bridge_calibrations when present, else NODATA (REQ-39-01 partial).",
        "no gallery_max_ticks column exists: the gallery watchdog is enforced only when the "
        "caller supplies a window (REQ-39-09 partial).",
        "OOD has no persisted threshold: a measured score without an abstention decision is "
        "NODATA, and CLI-produced rows persist score 0 (REQ-39-08 partial).",
        "unmeasured bus bytes and latency are NODATA, never a pass; the p95 overhead "
        "fraction is checked only when --decode-ms is supplied (REQ-39-14 partial).",
        "the calibration seal is re-derived from weights_json; a weights document that is "
        "not a complete BridgeTransform stays typed NODATA.",
        "cross-database atomicity is not claimed: conversation_turns (conversation DB) and "
        "git_harness_nodes (frontier WAL) are separate SQLite databases and the judge verifies "
        "one database per invocation (P39-CROSS-DB).",
        "merge plane identity is persisted only for merge nodes created with the v2 payload; "
        "older merge nodes are typed NODATA.",
        "the judge receipt binds the database file (and -wal sidecar when present) by SHA-256 "
        "at judge time; a later WAL mutation makes the receipt stale, not wrong.",
    };
    seal_judge_receipt(rep);
    return rep;
}

} // namespace cyber::metrology
