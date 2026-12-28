#include "cyber/lab_gap_record.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <set>
#include <string>
#include <utility>

namespace cyber::arch {
namespace {

constexpr std::string_view kRecordDomain = "lab-gap-record-v1";
constexpr std::string_view kLedgerDomain = "lab-gap-ledger-v1";
constexpr std::string_view kPlanMapDomain = "plan-map-v1";

bool is_sha256_hex(std::string_view s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

bool is_digit(char c) { return c >= '0' && c <= '9'; }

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

json::Value record_value(const LabGapRecord& r, bool include_sha, std::string* body_out) {
    json::Value obj;
    obj.kind = json::Value::Kind::Object;
    add_field(obj, "id", jstr(r.id));
    add_field(obj, "master_plane", jstr(r.master_plane));
    add_field(obj, "owning_plan", jstr(r.owning_plan));
    add_field(obj, "description", jstr(r.description));
    add_field(obj, "evidence_sha256", jstr(r.evidence_sha256));
    add_field(obj, "severity", jstr(to_string(r.severity)));
    add_field(obj, "disposition", jstr(to_string(r.disposition)));
    add_field(obj, "reopen_condition", jstr(r.reopen_condition));
    add_field(obj, "retire_reason", jstr(r.retire_reason));
    add_field(obj, "retire_receipt_sha256", jstr(r.retire_receipt_sha256));
    add_field(obj, "reopen", jbool(r.reopen));
    add_field(obj, "supersedes", jstr(r.supersedes));
    add_field(obj, "nodata_source", jbool(r.nodata_source));
    add_field(obj, "unsealed_source", jbool(r.unsealed_source));
    add_field(obj, "observed_ns", ju64(r.observed_ns));
    if (body_out != nullptr) {
        // Body excludes record_sha256; capture it before appending the seal.
        *body_out = serialize_or_empty(obj);
    }
    if (include_sha) {
        const std::string body = serialize_or_empty(obj);
        add_field(obj, "record_sha256",
                  jstr(core::sha256_hex(std::string(kRecordDomain) + "\n" + body)));
    }
    return obj;
}

bool read_string_field(const json::Value& obj, std::string_view key, std::string& out) {
    return json::read_string(obj, key, &out);
}

std::string joined_filenames_sha(const std::vector<std::string>& names) {
    std::string material(kPlanMapDomain);
    material.push_back('\n');
    for (const std::string& n : names) {
        material += n;
        material.push_back('\n');
    }
    return core::sha256_hex(material);
}

} // namespace

/* ============================================================================
 * Vocabulary
 * ========================================================================== */

const char* to_string(LabGapDisposition d) noexcept {
    switch (d) {
        case LabGapDisposition::None:        return "none";
        case LabGapDisposition::Planned:     return "planned";
        case LabGapDisposition::Quarantined: return "quarantined";
        case LabGapDisposition::Retired:     return "retired";
    }
    return "none";
}

bool parse_lab_gap_disposition(std::string_view s, LabGapDisposition& out) noexcept {
    for (LabGapDisposition d : {LabGapDisposition::None, LabGapDisposition::Planned,
                                LabGapDisposition::Quarantined, LabGapDisposition::Retired}) {
        if (s == to_string(d)) {
            out = d;
            return true;
        }
    }
    return false;
}

/* ============================================================================
 * LabGapRecord
 * ========================================================================== */

std::string LabGapRecord::evidence_state() const {
    if (evidence_sha256.empty()) return "NODATA:no-receipt";
    if (!is_sha256_hex(evidence_sha256)) return "NODATA:evidence-sha-invalid";
    return "OK:" + evidence_sha256;
}

std::string LabGapRecord::canonical_body_json() const {
    std::string body;
    (void)record_value(*this, false, &body);
    return body;
}

std::string LabGapRecord::record_sha256() const {
    const std::string body = canonical_body_json();
    if (body.empty()) return {};
    return core::sha256_hex(std::string(kRecordDomain) + "\n" + body);
}

std::string LabGapRecord::to_json() const {
    return serialize_or_empty(record_value(*this, true, nullptr));
}

bool LabGapRecord::from_json(std::string_view text, LabGapRecord& out, std::string& err) {
    const json::ParseResult parsed = json::parse(text);
    if (!parsed.ok) {
        err = std::string("lab-gap:parse:") + json::parse_error_name(parsed.error) + "@" +
              std::to_string(parsed.offset);
        return false;
    }
    const json::Value& obj = parsed.value;
    if (obj.kind != json::Value::Kind::Object) {
        err = "lab-gap:not-object";
        return false;
    }

    static constexpr std::string_view kKeys[] = {
        "id", "master_plane", "owning_plan", "description", "evidence_sha256",
        "severity", "disposition", "reopen_condition", "retire_reason",
        "retire_receipt_sha256", "reopen", "supersedes", "nodata_source",
        "unsealed_source", "observed_ns", "record_sha256"};
    for (const auto& [key, value] : obj.fields) {
        (void)value;
        bool known = false;
        for (std::string_view k : kKeys) {
            if (key == k) {
                known = true;
                break;
            }
        }
        if (!known) {
            err = "lab-gap:unknown-key:" + key;
            return false;
        }
    }
    for (std::string_view k : kKeys) {
        if (obj.find(k) == nullptr) {
            err = "lab-gap:missing-key:" + std::string(k);
            return false;
        }
    }

    LabGapRecord r;
    if (!read_string_field(obj, "id", r.id) ||
        !read_string_field(obj, "master_plane", r.master_plane) ||
        !read_string_field(obj, "owning_plan", r.owning_plan) ||
        !read_string_field(obj, "description", r.description) ||
        !read_string_field(obj, "evidence_sha256", r.evidence_sha256) ||
        !read_string_field(obj, "reopen_condition", r.reopen_condition) ||
        !read_string_field(obj, "retire_reason", r.retire_reason) ||
        !read_string_field(obj, "retire_receipt_sha256", r.retire_receipt_sha256) ||
        !read_string_field(obj, "supersedes", r.supersedes)) {
        err = "lab-gap:bad-field:string";
        return false;
    }
    std::string severity;
    std::string disposition;
    std::string stored_sha;
    if (!read_string_field(obj, "severity", severity) ||
        !parse_gap_severity(severity, r.severity)) {
        err = "lab-gap:bad-severity:" + severity;
        return false;
    }
    if (!read_string_field(obj, "disposition", disposition) ||
        !parse_lab_gap_disposition(disposition, r.disposition)) {
        err = "lab-gap:bad-disposition:" + disposition;
        return false;
    }
    if (!json::read_bool(obj, "reopen", &r.reopen) ||
        !json::read_bool(obj, "nodata_source", &r.nodata_source) ||
        !json::read_bool(obj, "unsealed_source", &r.unsealed_source)) {
        err = "lab-gap:bad-field:bool";
        return false;
    }
    if (!json::read_uint64(obj, "observed_ns", &r.observed_ns)) {
        err = "lab-gap:bad-field:observed_ns";
        return false;
    }
    if (!read_string_field(obj, "record_sha256", stored_sha)) {
        err = "lab-gap:bad-field:record_sha256";
        return false;
    }
    if (stored_sha != r.record_sha256()) {
        err = "lab-gap:record-sha-mismatch";
        return false;
    }
    out = std::move(r);
    err.clear();
    return true;
}

/* ============================================================================
 * PlanMap
 * ========================================================================== */

bool PlanMap::load(const std::filesystem::path& plans_dir, PlanMap& out, std::string& err) {
    std::error_code ec;
    if (!std::filesystem::exists(plans_dir, ec) || ec ||
        !std::filesystem::is_directory(plans_dir, ec) || ec) {
        err = "NODATA:plan-map-unreadable:" + plans_dir.string();
        return false;
    }
    std::vector<std::string> names;
    std::filesystem::directory_iterator it(plans_dir, ec);
    if (ec) {
        err = "NODATA:plan-map-unreadable:" + plans_dir.string();
        return false;
    }
    const std::filesystem::directory_iterator end;
    for (; it != end; it.increment(ec)) {
        if (ec) {
            err = "NODATA:plan-map-unreadable:" + plans_dir.string();
            return false;
        }
        std::error_code fec;
        if (!it->is_regular_file(fec) || fec) continue;
        const std::string name = it->path().filename().string();
        if (it->path().extension() != ".md") continue;
        if (name.empty()) continue;
        names.push_back(name);
    }
    if (ec) {
        err = "NODATA:plan-map-unreadable:" + plans_dir.string();
        return false;
    }
    std::sort(names.begin(), names.end());
    names.erase(std::unique(names.begin(), names.end()), names.end());
    if (names.empty()) {
        err = "NODATA:plan-map-empty:" + plans_dir.string();
        return false;
    }
    out.directory_ = plans_dir;
    out.filenames_ = std::move(names);
    err.clear();
    return true;
}

bool PlanMap::contains(std::string_view filename) const {
    const std::string key(filename);
    return std::binary_search(filenames_.begin(), filenames_.end(), key);
}

std::string PlanMap::sha256() const { return joined_filenames_sha(filenames_); }

std::string PlanMap::to_json() const {
    json::Value obj;
    obj.kind = json::Value::Kind::Object;
    add_field(obj, "schema", jstr("plan-map-v1"));
    add_field(obj, "count", ju64(filenames_.size()));
    json::Value arr;
    arr.kind = json::Value::Kind::Array;
    for (const std::string& name : filenames_) arr.items.push_back(jstr(name));
    add_field(obj, "plans", std::move(arr));
    add_field(obj, "sha256", jstr(sha256()));
    return serialize_or_empty(obj);
}

/* ============================================================================
 * Admission
 * ========================================================================== */

bool lab_gap_plane_valid(std::string_view p) noexcept {
    if (p.size() < 2 || p[0] != 'L') return false;
    unsigned n = 0;
    for (std::size_t i = 1; i < p.size(); ++i) {
        if (!is_digit(p[i])) return false;
        n = n * 10 + static_cast<unsigned>(p[i] - '0');
        if (n > 1000) return false;
    }
    if (n > 10) return false;
    return p == "L" + std::to_string(n);
}

bool lab_gap_plan_filename_valid(std::string_view p) noexcept {
    if (p.empty()) return false;
    for (char c : p) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (u <= 0x20 || u == 0x7F) return false;
        if (c == '/' || c == '\\') return false;
    }
    if (p.find("..") != std::string_view::npos) return false;
    return p.size() > 3 && p.substr(p.size() - 3) == ".md";
}

bool lab_gap_has_iso_date(std::string_view text) noexcept {
    for (std::size_t i = 0; i + 10 <= text.size(); ++i) {
        if (!is_digit(text[i]) || !is_digit(text[i + 1]) || !is_digit(text[i + 2]) ||
            !is_digit(text[i + 3]))
            continue;
        if (text[i + 4] != '-' || text[i + 7] != '-') continue;
        if (!is_digit(text[i + 5]) || !is_digit(text[i + 6]) ||
            !is_digit(text[i + 8]) || !is_digit(text[i + 9]))
            continue;
        const int month = (text[i + 5] - '0') * 10 + (text[i + 6] - '0');
        const int day = (text[i + 8] - '0') * 10 + (text[i + 9] - '0');
        if (month >= 1 && month <= 12 && day >= 1 && day <= 31) return true;
    }
    return false;
}

namespace {

LabGapAdmission admit_impl(const LabGapRecord& r, const PlanMap* plans) {
    if (r.id.empty()) return {false, "NODATA:missing-id"};
    if (r.master_plane.empty()) {
        return {false, "RED:CW_A26_ORPHAN_PROPOSAL:master_plane"};
    }
    if (!lab_gap_plane_valid(r.master_plane)) {
        return {false, "RED:CW_A26_TWELFTH_PLANE:" + r.master_plane};
    }
    if (r.owning_plan.empty()) {
        return {false, "RED:CW_A26_ORPHAN_PROPOSAL:owning_plan"};
    }
    if (!lab_gap_plan_filename_valid(r.owning_plan)) {
        return {false, "RED:CW_A26_ORPHAN_PROPOSAL:owning_plan:" + r.owning_plan};
    }
    if (plans != nullptr && !plans->contains(r.owning_plan)) {
        return {false, "RED:CW_A26_ORPHAN_PROPOSAL:unknown-plan:" + r.owning_plan};
    }
    if (!r.evidence_sha256.empty() && !is_sha256_hex(r.evidence_sha256)) {
        return {false, "NODATA:evidence-sha-invalid"};
    }
    if (r.disposition == LabGapDisposition::None) {
        return {false, "NODATA:CW_A26_GAP_LOST:no-disposition"};
    }
    if (r.disposition == LabGapDisposition::Quarantined) {
        if (r.reopen_condition.empty()) {
            return {false, "NODATA:CW_A26_GAP_LOST:no-reopen-condition"};
        }
        if (!lab_gap_has_iso_date(r.reopen_condition)) {
            return {false, "NODATA:CW_A26_GAP_LOST:reopen-not-dated"};
        }
    }
    if (r.disposition == LabGapDisposition::Retired) {
        if (r.retire_reason.empty()) {
            return {false, "NODATA:CW_A26_GAP_LOST:retired-without-reason"};
        }
        if (!is_sha256_hex(r.retire_receipt_sha256)) {
            return {false, "NODATA:CW_A26_GAP_LOST:retired-without-receipt"};
        }
    }
    if (r.reopen) {
        if (r.supersedes.empty()) {
            return {false, "NODATA:CW_A26_GAP_LOST:reopen-without-target"};
        }
        if (r.disposition == LabGapDisposition::Retired) {
            return {false, "NODATA:CW_A26_GAP_LOST:reopen-disposition-retired"};
        }
    } else if (!r.supersedes.empty()) {
        return {false, "NODATA:CW_A26_GAP_LOST:supersedes-without-reopen"};
    }
    return {true, ""};
}

json::Value validation_base_value(const LabGapLedgerValidation& v) {
    json::Value obj;
    obj.kind = json::Value::Kind::Object;
    add_field(obj, "schema", jstr(kLedgerDomain));
    add_field(obj, "plans_sha256", jstr(v.plans_sha256));
    add_field(obj, "source_rows", ju64(v.source_rows));
    add_field(obj, "admitted_rows", ju64(v.admitted_rows));
    add_field(obj, "rejected_rows", ju64(v.rejected_rows));
    add_field(obj, "orphans", ju64(v.orphans));
    add_field(obj, "missing_disposition_rows", ju64(v.missing_disposition_rows));
    add_field(obj, "total", jbool(v.total()));
    add_field(obj, "ok", jbool(v.ok()));
    json::Value records;
    records.kind = json::Value::Kind::Array;
    for (const LabGapRecord& r : v.admitted) {
        records.items.push_back(record_value(r, true, nullptr));
    }
    add_field(obj, "admitted", std::move(records));
    json::Value refusals;
    refusals.kind = json::Value::Kind::Array;
    for (const LabGapRefusal& r : v.refusals) {
        json::Value item;
        item.kind = json::Value::Kind::Object;
        add_field(item, "index", ju64(r.index));
        add_field(item, "id", jstr(r.id));
        add_field(item, "reason", jstr(r.reason));
        refusals.items.push_back(std::move(item));
    }
    add_field(obj, "refusals", std::move(refusals));
    return obj;
}

} // namespace

LabGapAdmission admit_lab_gap_record(const LabGapRecord& record, const PlanMap& plans) {
    return admit_impl(record, &plans);
}

LabGapAdmission admit_lab_gap_record(const LabGapRecord& record) {
    return admit_impl(record, nullptr);
}

std::string LabGapRefusal::to_json() const {
    json::Value item;
    item.kind = json::Value::Kind::Object;
    add_field(item, "index", ju64(index));
    add_field(item, "id", jstr(id));
    add_field(item, "reason", jstr(reason));
    return serialize_or_empty(item);
}

/* ============================================================================
 * Total ledger validation
 * ========================================================================== */

LabGapLedgerValidation validate_lab_gap_ledger(const std::vector<LabGapRecord>& rows,
                                               const PlanMap& plans) {
    LabGapLedgerValidation out;
    out.source_rows = rows.size();
    out.plans_sha256 = plans.sha256();

    std::set<std::string, std::less<>> accepted_ids;
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const LabGapRecord& r = rows[i];
        const LabGapAdmission adm = admit_lab_gap_record(r, plans);
        if (!adm.admitted) {
            ++out.rejected_rows;
            if (adm.reason.find("CW_A26_ORPHAN_PROPOSAL") != std::string::npos ||
                adm.reason.find("CW_A26_TWELFTH_PLANE") != std::string::npos) {
                ++out.orphans;
            }
            if (adm.reason.find("CW_A26_GAP_LOST:no-disposition") != std::string::npos) {
                ++out.missing_disposition_rows;
            }
            out.refusals.push_back(LabGapRefusal{i, r.id, adm.reason});
            continue;
        }
        if (!accepted_ids.insert(r.id).second) {
            ++out.rejected_rows;
            out.refusals.push_back(
                LabGapRefusal{i, r.id, "NODATA:CW_A26_GAP_LOST:duplicate-id:" + r.id});
            continue;
        }
        ++out.admitted_rows;
        out.admitted.push_back(r);
    }
    return out;
}

std::string LabGapLedgerValidation::receipt_sha256() const {
    const std::string body = serialize_or_empty(validation_base_value(*this));
    if (body.empty()) return {};
    return core::sha256_hex(std::string(kLedgerDomain) + "\n" + body);
}

std::string LabGapLedgerValidation::to_json() const {
    json::Value obj = validation_base_value(*this);
    const std::string receipt = receipt_sha256();
    add_field(obj, "receipt_sha256", jstr(receipt));
    return serialize_or_empty(obj);
}

} // namespace cyber::arch
