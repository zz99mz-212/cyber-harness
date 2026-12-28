#include "cyber/gap_ledger.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/macro_graph.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <string>
#include <utility>

namespace cyber::arch {
namespace {

constexpr std::string_view kRecordDomain = "gap-record-v1";

bool plane_valid(std::string_view p) {
    // Exactly the master's vocabulary: L0..L10, canonical decimal, no padding.
    if (p.size() < 2 || p[0] != 'L') return false;
    unsigned n = 0;
    for (std::size_t i = 1; i < p.size(); ++i) {
        if (p[i] < '0' || p[i] > '9') return false;
        n = n * 10 + static_cast<unsigned>(p[i] - '0');
        if (n > 1000) return false;
    }
    if (n > 10) return false;
    return p == "L" + std::to_string(n);
}

bool plan_token_valid(std::string_view p) {
    // One exact plan key/filename: non-empty, no path, no whitespace/control.
    if (p.empty()) return false;
    for (char c : p) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (u <= 0x20 || u == 0x7F) return false;
        if (c == '/' || c == '\\') return false;
    }
    return true;
}

bool is_sha256_hex(std::string_view s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

/* --- canonical JSON value construction (json_lite) ------------------------ */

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

void field(json::Value& obj, std::string_view key, json::Value value) {
    obj.fields.emplace_back(std::string(key), std::move(value));
}

std::string severity_name(GapSeverity s) { return std::string(to_string(s)); }
std::string disposition_name(GapDisposition d) { return std::string(to_string(d)); }

/* The record body in fixed field order, everything the chain hash covers
 * except `record_sha256` itself. */
std::string body_json(const GapRecord& r) {
    json::Value obj;
    obj.kind = json::Value::Kind::Object;
    field(obj, "id", jstr(r.id));
    field(obj, "master_plane", jstr(r.master_plane));
    field(obj, "owning_plan", jstr(r.owning_plan));
    field(obj, "description", jstr(r.description));
    field(obj, "severity", jstr(severity_name(r.severity)));
    field(obj, "evidence_sha256", jstr(r.evidence_sha256));
    field(obj, "disposition", jstr(disposition_name(r.disposition)));
    field(obj, "reopen", jbool(r.reopen));
    field(obj, "supersedes", jstr(r.supersedes));
    field(obj, "reopen_condition", jstr(r.reopen_condition));
    field(obj, "retire_reason", jstr(r.retire_reason));
    field(obj, "retire_receipt_sha256", jstr(r.retire_receipt_sha256));
    field(obj, "received_ns", ju64(r.received_ns));
    field(obj, "seq", ju64(r.seq));
    field(obj, "prev_sha256", jstr(r.prev_sha256));
    std::string out;
    if (!json::serialize(obj, &out)) out.clear();
    return out;
}

std::string seal_record(const GapRecord& r) {
    const std::string body = body_json(r);
    if (body.empty()) return {};
    return core::sha256_hex(std::string(kRecordDomain) + "\n" + body);
}

bool read_field(const json::Value& obj, std::string_view key, std::string& out) {
    return json::read_string(obj, key, &out);
}

} // namespace

/* ============================================================================
 * Vocabulary
 * ========================================================================== */

const char* to_string(GapSeverity s) noexcept {
    switch (s) {
        case GapSeverity::Low:      return "low";
        case GapSeverity::Medium:   return "medium";
        case GapSeverity::High:     return "high";
        case GapSeverity::Critical: return "critical";
    }
    return "medium";
}

bool parse_gap_severity(std::string_view s, GapSeverity& out) noexcept {
    for (GapSeverity v : {GapSeverity::Low, GapSeverity::Medium, GapSeverity::High,
                          GapSeverity::Critical}) {
        if (s == to_string(v)) { out = v; return true; }
    }
    return false;
}

const char* to_string(GapDisposition d) noexcept {
    switch (d) {
        case GapDisposition::Planned:     return "planned";
        case GapDisposition::Quarantined: return "quarantined";
        case GapDisposition::Retired:     return "retired";
    }
    return "planned";
}

bool parse_gap_disposition(std::string_view s, GapDisposition& out) noexcept {
    for (GapDisposition v : {GapDisposition::Planned, GapDisposition::Quarantined,
                             GapDisposition::Retired}) {
        if (s == to_string(v)) { out = v; return true; }
    }
    return false;
}

/* ============================================================================
 * GapRecord
 * ========================================================================== */

std::string GapRecord::evidence_state() const {
    if (evidence_sha256.empty()) return "NODATA:no-receipt";
    if (!is_sha256_hex(evidence_sha256)) return "NODATA:evidence-sha-invalid";
    return "OK:" + evidence_sha256;
}

std::string GapRecord::to_json() const {
    json::Value obj;
    obj.kind = json::Value::Kind::Object;
    field(obj, "id", jstr(id));
    field(obj, "master_plane", jstr(master_plane));
    field(obj, "owning_plan", jstr(owning_plan));
    field(obj, "description", jstr(description));
    field(obj, "severity", jstr(severity_name(severity)));
    field(obj, "evidence_sha256", jstr(evidence_sha256));
    field(obj, "disposition", jstr(disposition_name(disposition)));
    field(obj, "reopen", jbool(reopen));
    field(obj, "supersedes", jstr(supersedes));
    field(obj, "reopen_condition", jstr(reopen_condition));
    field(obj, "retire_reason", jstr(retire_reason));
    field(obj, "retire_receipt_sha256", jstr(retire_receipt_sha256));
    field(obj, "received_ns", ju64(received_ns));
    field(obj, "seq", ju64(seq));
    field(obj, "prev_sha256", jstr(prev_sha256));
    field(obj, "record_sha256", jstr(record_sha256));
    std::string out;
    if (!json::serialize(obj, &out)) return {};
    return out;
}

bool GapRecord::from_json(std::string_view text, GapRecord& out, std::string& err) {
    const json::ParseResult parsed = json::parse(text);
    if (!parsed.ok) {
        err = std::string("gap-ledger:parse:") + json::parse_error_name(parsed.error) + "@" +
              std::to_string(parsed.offset);
        return false;
    }
    const json::Value& obj = parsed.value;
    if (obj.kind != json::Value::Kind::Object) {
        err = "gap-ledger:not-object";
        return false;
    }

    static constexpr std::string_view kKeys[] = {
        "id", "master_plane", "owning_plan", "description", "severity",
        "evidence_sha256", "disposition", "reopen", "supersedes",
        "reopen_condition", "retire_reason", "retire_receipt_sha256",
        "received_ns", "seq", "prev_sha256", "record_sha256"};
    for (const auto& [key, value] : obj.fields) {
        (void)value;
        bool known = false;
        for (std::string_view k : kKeys) {
            if (key == k) { known = true; break; }
        }
        if (!known) {
            err = "gap-ledger:unknown-key:" + key;
            return false;
        }
    }
    for (std::string_view k : kKeys) {
        if (obj.find(k) == nullptr) {
            err = "gap-ledger:missing-key:" + std::string(k);
            return false;
        }
    }

    GapRecord r;
    if (!read_field(obj, "id", r.id) ||
        !read_field(obj, "master_plane", r.master_plane) ||
        !read_field(obj, "owning_plan", r.owning_plan) ||
        !read_field(obj, "description", r.description) ||
        !read_field(obj, "evidence_sha256", r.evidence_sha256) ||
        !read_field(obj, "supersedes", r.supersedes) ||
        !read_field(obj, "reopen_condition", r.reopen_condition) ||
        !read_field(obj, "retire_reason", r.retire_reason) ||
        !read_field(obj, "retire_receipt_sha256", r.retire_receipt_sha256) ||
        !read_field(obj, "prev_sha256", r.prev_sha256) ||
        !read_field(obj, "record_sha256", r.record_sha256)) {
        err = "gap-ledger:bad-field:string";
        return false;
    }
    std::string severity;
    std::string disposition;
    if (!read_field(obj, "severity", severity) ||
        !parse_gap_severity(severity, r.severity)) {
        err = "gap-ledger:bad-severity:" + severity;
        return false;
    }
    if (!read_field(obj, "disposition", disposition) ||
        !parse_gap_disposition(disposition, r.disposition)) {
        err = "gap-ledger:bad-disposition:" + disposition;
        return false;
    }
    if (!json::read_bool(obj, "reopen", &r.reopen)) {
        err = "gap-ledger:bad-field:reopen";
        return false;
    }
    if (!json::read_uint64(obj, "received_ns", &r.received_ns) ||
        !json::read_uint64(obj, "seq", &r.seq)) {
        err = "gap-ledger:bad-field:uint64";
        return false;
    }
    out = std::move(r);
    err.clear();
    return true;
}

/* ============================================================================
 * Admission
 * ========================================================================== */

GapAdmission admit_gap_record(const GapRecord& r) {
    if (r.id.empty()) return {false, "NODATA:missing-id"};
    if (r.master_plane.empty()) {
        return {false, "CW_A26_ORPHAN_PROPOSAL:master_plane"};
    }
    if (!plane_valid(r.master_plane)) {
        return {false, "CW_A26_TWELFTH_PLANE:" + r.master_plane};
    }
    if (r.owning_plan.empty()) {
        return {false, "CW_A26_ORPHAN_PROPOSAL:owning_plan"};
    }
    if (!plan_token_valid(r.owning_plan)) {
        return {false, "CW_A26_ORPHAN_PROPOSAL:owning_plan:" + r.owning_plan};
    }
    if (!r.evidence_sha256.empty() && !is_sha256_hex(r.evidence_sha256)) {
        return {false, "NODATA:evidence-sha-invalid"};
    }
    if (r.disposition == GapDisposition::Quarantined && r.reopen_condition.empty()) {
        return {false, "CW_A26_GAP_LOST:no-reopen-condition"};
    }
    if (r.disposition == GapDisposition::Retired) {
        if (r.retire_reason.empty()) {
            return {false, "CW_A26_GAP_LOST:retired-without-reason"};
        }
        if (!is_sha256_hex(r.retire_receipt_sha256)) {
            return {false, "CW_A26_GAP_LOST:retired-without-receipt"};
        }
    }
    if (r.reopen) {
        if (r.supersedes.empty()) return {false, "NODATA:reopen-without-target"};
        if (r.disposition == GapDisposition::Retired) {
            return {false, "NODATA:reopen-disposition-retired"};
        }
    } else if (!r.supersedes.empty()) {
        return {false, "NODATA:supersedes-without-reopen"};
    }
    return {true, ""};
}

/* ============================================================================
 * GapLedger
 * ========================================================================== */

struct GapLedger::Impl {
    std::string path;
    std::ofstream out;
    bool is_open = false;
    std::vector<GapRecord> records;
    std::map<std::string, std::size_t, std::less<>> by_id;
    std::set<std::string, std::less<>> superseded; // target ids reopened once
    std::set<std::string, std::less<>> known_plans;
};

GapLedger::GapLedger() : impl_(std::make_unique<Impl>()) {}
GapLedger::~GapLedger() = default;
GapLedger::GapLedger(GapLedger&&) noexcept = default;
GapLedger& GapLedger::operator=(GapLedger&&) noexcept = default;

bool GapLedger::open(const std::string& path, std::string& err) {
    if (impl_->is_open) {
        err = "NODATA:ledger-already-open";
        return false;
    }
    if (path.empty()) {
        err = "NODATA:ledger-unwritable:";
        return false;
    }
    // Opening a different file would silently discard an in-memory ledger
    // (or a ledger of another file). Reopening the same path is a reload.
    if (!impl_->records.empty() && impl_->path != path) {
        err = "NODATA:ledger-nonempty";
        return false;
    }

    std::vector<GapRecord> loaded;
    std::map<std::string, std::size_t, std::less<>> ids;
    std::set<std::string, std::less<>> reopened;
    {
        std::ifstream in(path, std::ios::binary);
        if (in) {
            std::string line;
            std::size_t ln = 0;
            while (std::getline(in, line)) {
                ++ln;
                if (!line.empty() && line.back() == '\r') line.pop_back();
                if (line.empty()) continue;
                GapRecord r;
                std::string perr;
                if (!GapRecord::from_json(line, r, perr)) {
                    err = "NODATA:gap-ledger-malformed:" + std::to_string(ln) + ":" + perr;
                    return false;
                }
                const std::uint64_t expect_seq = loaded.size() + 1;
                if (r.seq != expect_seq) {
                    err = "NODATA:gap-ledger-replay:" + std::to_string(ln) + ":seq";
                    return false;
                }
                const std::string prev = loaded.empty()
                                             ? std::string(kGapGenesisPrev)
                                             : loaded.back().record_sha256;
                if (r.prev_sha256 != prev) {
                    err = "NODATA:gap-ledger-replay:" + std::to_string(ln) + ":prev";
                    return false;
                }
                if (r.record_sha256.empty() || r.record_sha256 != seal_record(r)) {
                    err = "NODATA:gap-ledger-tamper:" + std::to_string(ln);
                    return false;
                }
                if (ids.contains(r.id)) {
                    err = "NODATA:gap-ledger-replay:" + std::to_string(ln) +
                          ":duplicate-id:" + r.id;
                    return false;
                }
                const GapAdmission adm = admit_gap_record(r);
                if (!adm.admitted) {
                    err = "NODATA:gap-ledger-malformed:" + std::to_string(ln) + ":" + adm.reason;
                    return false;
                }
                if (r.reopen) {
                    const auto target = ids.find(r.supersedes);
                    if (target == ids.end()) {
                        err = "NODATA:gap-ledger-replay:" + std::to_string(ln) +
                              ":reopen-unknown:" + r.supersedes;
                        return false;
                    }
                    if (reopened.contains(r.supersedes)) {
                        err = "NODATA:gap-ledger-replay:" + std::to_string(ln) +
                              ":reopen-already:" + r.supersedes;
                        return false;
                    }
                    if (loaded[target->second].disposition == GapDisposition::Planned) {
                        err = "NODATA:gap-ledger-replay:" + std::to_string(ln) +
                              ":reopen-not-quarantined:" + r.supersedes;
                        return false;
                    }
                    reopened.insert(r.supersedes);
                }
                ids.emplace(r.id, loaded.size());
                loaded.push_back(std::move(r));
            }
            if (in.bad()) {
                err = "NODATA:gap-ledger-unreadable:" + path;
                return false;
            }
        }
    }

    std::error_code ec;
    const std::filesystem::path parent = std::filesystem::path(path).parent_path();
    if (!parent.empty()) std::filesystem::create_directories(parent, ec);
    std::ofstream out(path, std::ios::app | std::ios::binary);
    if (!out) {
        err = "NODATA:ledger-unwritable:" + path;
        return false;
    }

    impl_->path = path;
    impl_->out = std::move(out);
    impl_->is_open = true;
    impl_->records = std::move(loaded);
    impl_->by_id = std::move(ids);
    impl_->superseded = std::move(reopened);
    err.clear();
    return true;
}

void GapLedger::close() {
    if (impl_->out.is_open()) {
        impl_->out.flush();
        impl_->out.close();
    }
    impl_->is_open = false;
}

bool GapLedger::is_open() const { return impl_->is_open; }

const std::string& GapLedger::path() const { return impl_->path; }

void GapLedger::set_known_plans(std::vector<std::string> plans) {
    impl_->known_plans.clear();
    for (std::string& p : plans) impl_->known_plans.insert(std::move(p));
}

bool GapLedger::append(GapRecord record, GapRecord* stored, std::string& err) {
    const GapAdmission adm = admit_gap_record(record);
    if (!adm.admitted) {
        err = adm.reason;
        return false;
    }
    if (!impl_->known_plans.empty() && !impl_->known_plans.contains(record.owning_plan)) {
        err = "CW_A26_ORPHAN_PROPOSAL:owning_plan:" + record.owning_plan;
        return false;
    }
    if (impl_->by_id.contains(record.id)) {
        err = "NODATA:gap-ledger-duplicate-id:" + record.id;
        return false;
    }
    if (record.reopen) {
        const auto it = impl_->by_id.find(record.supersedes);
        if (it == impl_->by_id.end()) {
            err = "NODATA:reopen-unknown:" + record.supersedes;
            return false;
        }
        if (impl_->superseded.contains(record.supersedes)) {
            err = "NODATA:reopen-already:" + record.supersedes;
            return false;
        }
        if (impl_->records[it->second].disposition == GapDisposition::Planned) {
            err = "NODATA:reopen-not-quarantined:" + record.supersedes;
            return false;
        }
    }

    record.seq = impl_->records.size() + 1;
    record.prev_sha256 = impl_->records.empty() ? std::string(kGapGenesisPrev)
                                               : impl_->records.back().record_sha256;
    record.record_sha256 = seal_record(record);
    if (record.record_sha256.empty()) {
        err = "NODATA:gap-ledger-seal";
        return false;
    }

    if (impl_->is_open) {
        impl_->out << record.to_json() << '\n';
        impl_->out.flush();
        if (!impl_->out) {
            err = "NODATA:ledger-unwritable:" + impl_->path;
            return false;
        }
    }

    impl_->by_id.emplace(record.id, impl_->records.size());
    if (record.reopen) impl_->superseded.insert(record.supersedes);
    impl_->records.push_back(record);
    if (stored != nullptr) *stored = record;
    err.clear();
    return true;
}

bool GapLedger::reopen_gap(std::string_view id, std::uint64_t received_ns,
                           const std::string& note, GapRecord* stored, std::string& err) {
    const GapRecord* target = find(id);
    if (target == nullptr) {
        err = "NODATA:reopen-unknown:" + std::string(id);
        return false;
    }
    if (impl_->superseded.contains(std::string(id))) {
        err = "NODATA:reopen-already:" + std::string(id);
        return false;
    }
    if (target->disposition == GapDisposition::Planned) {
        err = "NODATA:reopen-not-quarantined:" + std::string(id);
        return false;
    }
    GapRecord r;
    r.id = std::string(id) + "#reopen:" + std::to_string(next_seq());
    r.master_plane = target->master_plane;
    r.owning_plan = target->owning_plan;
    r.description = note.empty() ? target->description : note;
    r.severity = target->severity;
    r.evidence_sha256 = target->evidence_sha256;
    r.disposition = GapDisposition::Planned;
    r.reopen = true;
    r.supersedes = std::string(id);
    r.reopen_condition = target->reopen_condition;
    r.received_ns = received_ns;
    return append(std::move(r), stored, err);
}

bool GapLedger::verify_chain(std::string& err) const {
    std::string prev(kGapGenesisPrev);
    for (std::size_t i = 0; i < impl_->records.size(); ++i) {
        const GapRecord& r = impl_->records[i];
        if (r.seq != i + 1) {
            err = "NODATA:gap-ledger-replay:" + std::to_string(i + 1) + ":seq";
            return false;
        }
        if (r.prev_sha256 != prev) {
            err = "NODATA:gap-ledger-replay:" + std::to_string(i + 1) + ":prev";
            return false;
        }
        if (r.record_sha256.empty() || r.record_sha256 != seal_record(r)) {
            err = "NODATA:gap-ledger-tamper:" + std::to_string(i + 1);
            return false;
        }
        prev = r.record_sha256;
    }
    err.clear();
    return true;
}

std::vector<GapRecord> GapLedger::records() const { return impl_->records; }

std::vector<GapRecord> GapLedger::by_plane(std::string_view plane) const {
    std::vector<GapRecord> out;
    for (const GapRecord& r : impl_->records) {
        if (r.master_plane == plane) out.push_back(r);
    }
    return out;
}

std::vector<GapRecord> GapLedger::by_plan(std::string_view plan) const {
    std::vector<GapRecord> out;
    for (const GapRecord& r : impl_->records) {
        if (r.owning_plan == plan) out.push_back(r);
    }
    return out;
}

const GapRecord* GapLedger::find(std::string_view id) const {
    const auto it = impl_->by_id.find(id);
    if (it == impl_->by_id.end()) return nullptr;
    return &impl_->records[it->second];
}

bool GapLedger::reopened(std::string_view id) const {
    return impl_->superseded.contains(std::string(id));
}

std::size_t GapLedger::size() const { return impl_->records.size(); }

std::uint64_t GapLedger::next_seq() const {
    return static_cast<std::uint64_t>(impl_->records.size()) + 1;
}

std::string GapLedger::head_sha256() const {
    if (impl_->records.empty()) return std::string(kGapGenesisPrev);
    return impl_->records.back().record_sha256;
}

GapLedgerSummary GapLedger::summary() const {
    GapLedgerSummary s;
    s.records = impl_->records.size();
    for (const GapRecord& r : impl_->records) {
        ++s.by_plane[r.master_plane];
        ++s.by_plan[r.owning_plan];
        if (r.reopen) ++s.reopened;
        if (r.evidence_sha256.empty()) ++s.no_receipt;
    }

    // Latest row per reopen root: a chain counts once, at its newest row.
    const auto root_of = [this](const std::string& id) {
        std::string cur = id;
        std::set<std::string, std::less<>> seen;
        for (;;) {
            const GapRecord* r = find(cur);
            if (r == nullptr || !r->reopen) return cur;
            if (!seen.insert(cur).second) return cur;
            cur = r->supersedes;
        }
    };
    std::map<std::string, const GapRecord*, std::less<>> latest;
    for (const GapRecord& r : impl_->records) latest[root_of(r.id)] = &r;
    s.gaps = latest.size();
    for (const auto& [root, r] : latest) {
        (void)root;
        switch (r->disposition) {
            case GapDisposition::Planned:     ++s.planned; break;
            case GapDisposition::Quarantined: ++s.quarantined; break;
            case GapDisposition::Retired:     ++s.retired; break;
        }
    }
    return s;
}

std::string GapLedgerSummary::to_text() const {
    std::string out;
    out += "records=" + std::to_string(records);
    out += " gaps=" + std::to_string(gaps);
    out += " reopened=" + std::to_string(reopened);
    out += " planned=" + std::to_string(planned);
    out += " quarantined=" + std::to_string(quarantined);
    out += " retired=" + std::to_string(retired);
    out += " no_receipt=" + std::to_string(no_receipt);
    out += '\n';
    for (const auto& [plane, n] : by_plane) {
        out += "plane " + plane + " " + std::to_string(n) + '\n';
    }
    for (const auto& [plan, n] : by_plan) {
        out += "plan " + plan + " " + std::to_string(n) + '\n';
    }
    return out;
}

/* ============================================================================
 * MAG harvest
 * ========================================================================== */

GapHarvestStats harvest_gaps(const MacroArchGraph& g, GapLedger& ledger,
                             std::uint64_t received_ns) {
    GapHarvestStats stats;
    for (const Node* n : g.nodes()) {
        ++stats.inspected;
        if (n->evidence != EvidenceState::NoData) continue;
        GapRecord r;
        r.id = "mag:" + n->id + ":" + core::sha256_hex(n->evidence_reason).substr(0, 16);
        r.master_plane = n->master_plane;
        r.owning_plan = n->owning_plan;
        r.description = n->evidence_reason.empty() ? "NODATA:no-receipt" : n->evidence_reason;
        r.severity = (n->kind == NodeKind::Requirement || n->kind == NodeKind::Invariant)
                         ? GapSeverity::High
                         : GapSeverity::Medium;
        if (const auto it = n->attrs.find("evidence_sha256"); it != n->attrs.end()) {
            r.evidence_sha256 = it->second;
        }
        r.reopen_condition = "reopen when " + n->id + " carries a receipt";
        r.received_ns = received_ns;
        std::string err;
        if (ledger.append(std::move(r), nullptr, err)) {
            ++stats.harvested;
        } else if (err.rfind("NODATA:gap-ledger-duplicate-id:", 0) == 0) {
            ++stats.duplicate;
        } else {
            ++stats.refused;
            stats.refusals.push_back(std::move(err));
        }
    }
    if (stats.inspected == 0) stats.nodata_reason = "NODATA:empty-mag";
    return stats;
}

} // namespace cyber::arch
