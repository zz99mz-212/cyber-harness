/* Plan 14 matched-control trial probe.
 *
 * Independent verification surface for P14-MATCHED-CONTROLS.  It reads the
 * shipped Plan 14 engine catalog through the public frontier_arena API,
 * registers every row, runs one deterministic matched-control trial per
 * engine, and emits JSON with the raw per-engine measurements (effect, SESOI,
 * TOST p-value, oracle/null gate booleans, receipt SHA and decision) plus the
 * negative-control refusals.  It never edits receipts, never fabricates a
 * missing hook, and links only against a caller-supplied private build of
 * libcyber_harness.so.
 */
#include "cyber/frontier_arena.hpp"

#include <cmath>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

using cyber::frontier::ArenaReceipt;
using cyber::frontier::ArenaTrialConfig;
using cyber::frontier::FrontierArena;
using cyber::frontier::FrontierEngineRegistration;
using cyber::frontier::FrontierRegistrationReport;
using cyber::frontier::arena_status_name;
using cyber::frontier::frontier_engine_catalog;
using cyber::frontier::register_frontier_engine_catalog;
using cyber::frontier::verify_frontier_engine_catalog;

std::string esc(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    std::ostringstream o;
                    o << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                      << static_cast<unsigned>(c);
                    out += o.str();
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

std::string q(std::string_view s) { return "\"" + esc(s) + "\""; }

std::string b(bool v) { return v ? "true" : "false"; }

std::string num(double v) {
    if (!std::isfinite(v)) return "null";
    std::ostringstream o;
    o << std::setprecision(17) << v;
    return o.str();
}

std::string u64(unsigned long long v) { return std::to_string(v); }

struct EngineTrialRow {
    FrontierEngineRegistration reg;
    cyber::frontier::ArenaTrialResult trial;
    cyber::frontier::ArenaDecision decision;
    std::string receipt_sha256;
    std::string receipt_json;
    bool ran = false;
    std::string nodata;
};

EngineTrialRow run_one(FrontierArena& arena, const FrontierEngineRegistration& reg,
                       const ArenaTrialConfig& cfg) {
    EngineTrialRow row;
    row.reg = reg;
    const std::size_t before = arena.receipts().size();
    const auto out = arena.run_registered(reg.engine_id, cfg);
    row.ran = out.ran;
    row.nodata = out.nodata;
    row.decision = out.decision;
    if (out.ran && arena.receipts().size() == before + 1) {
        const ArenaReceipt& receipt = arena.receipts().back();
        row.trial = receipt.trial;
        row.decision = receipt.decision;
        row.receipt_sha256 = receipt.receipt_sha256;
        row.receipt_json = receipt.to_json();
    } else if (out.ran) {
        row.ran = false;
        row.nodata = "NODATA:receipt-not-recorded";
    }
    return row;
}

std::string trial_row_json(const EngineTrialRow& row) {
    const auto& reg = row.reg;
    const auto& t = row.trial;
    std::ostringstream o;
    o << "{";
    o << "\"engine_id\":" << q(reg.engine_id);
    o << ",\"engine_name\":" << q(reg.engine_name);
    o << ",\"mathematical_family\":" << q(reg.mathematical_family);
    o << ",\"module_header\":" << q(reg.module_header);
    o << ",\"test_binary\":" << q(reg.test_binary);
    o << ",\"matched_control_id\":" << q(reg.matched_control_id);
    o << ",\"sesoi\":"
      << (reg.sesoi.has_value() ? num(*reg.sesoi) : std::string("null"));
    o << ",\"sesoi_source\":" << q(reg.sesoi_source);
    o << ",\"module_self_check\":" << q(reg.module_self_check);
    o << ",\"runnable\":" << b(reg.runnable);
    o << ",\"scalar_oracle_available\":" << b(reg.scalar_oracle_available);
    o << ",\"null_ablation_available\":" << b(reg.null_ablation_available);
    o << ",\"hooks_nodata\":" << q(reg.hooks_nodata);
    o << ",\"ran\":" << b(row.ran);
    o << ",\"nodata\":" << q(row.nodata);
    o << ",\"effect_vs_control\":" << num(t.effect_vs_control);
    o << ",\"sesoi_threshold\":" << num(t.sesoi_threshold);
    o << ",\"tost_p_value\":" << num(t.tost_p_value);
    o << ",\"scalar_oracle_ok\":" << b(t.scalar_oracle_ok);
    o << ",\"null_ablation_ok\":" << b(t.null_ablation_ok);
    o << ",\"sanitizer_clean\":" << b(t.sanitizer_clean);
    o << ",\"execution_class\":" << q(t.execution_class);
    o << ",\"classical_only_tag\":" << q(t.classical_only_tag);
    o << ",\"kill_line\":" << q(t.kill_line);
    o << ",\"decision_status\":" << q(arena_status_name(row.decision.next_status));
    o << ",\"decision_reason\":" << q(row.decision.reason);
    o << ",\"receipt_sha256\":" << q(row.receipt_sha256);
    o << "}";
    return o.str();
}

struct NegativeControl {
    std::string name;
    std::string engine_id;
    std::string configured_control;
    bool ran = false;
    std::string nodata;
    std::size_t receipts_before = 0;
    std::size_t receipts_after = 0;
};

std::string negative_json(const NegativeControl& n) {
    std::ostringstream o;
    o << "{\"name\":" << q(n.name) << ",\"engine_id\":" << q(n.engine_id)
      << ",\"configured_control\":" << q(n.configured_control)
      << ",\"ran\":" << b(n.ran) << ",\"nodata\":" << q(n.nodata)
      << ",\"receipts_before\":" << n.receipts_before
      << ",\"receipts_after\":" << n.receipts_after << "}";
    return o.str();
}

} // namespace

int main() {
    const auto& catalog = frontier_engine_catalog();
    const FrontierRegistrationReport catalog_report =
        verify_frontier_engine_catalog();

    FrontierArena arena;
    const std::size_t registered = register_frontier_engine_catalog(arena);
    const std::size_t duplicate_registered = register_frontier_engine_catalog(arena);
    const FrontierRegistrationReport arena_report_before =
        arena.verify_engine_registration();
    const auto rows_before = arena.list_registered_engines();

    ArenaTrialConfig cfg;
    cfg.seed = 7;
    cfg.sesoi = 0.05;

    std::vector<EngineTrialRow> trials;
    trials.reserve(catalog.size());
    for (const auto& reg : catalog) {
        trials.push_back(run_one(arena, reg, cfg));
    }
    const FrontierRegistrationReport arena_report_after =
        arena.verify_engine_registration();
    const auto rows_after = arena.list_registered_engines();

    /* Fresh arena determinism check: same config -> identical receipt SHAs. */
    FrontierArena replay;
    const std::size_t replay_registered = register_frontier_engine_catalog(replay);
    std::size_t deterministic_matches = 0;
    bool deterministic_all = replay_registered == registered;
    for (const auto& row : trials) {
        const auto replay_out = replay.run_registered(row.reg.engine_id, cfg);
        if (!replay_out.ran || replay.receipts().empty()) {
            deterministic_all = false;
            continue;
        }
        const std::string& replayed_sha = replay.receipts().back().receipt_sha256;
        if (replayed_sha == row.receipt_sha256) ++deterministic_matches;
        else deterministic_all = false;
    }

    /* Matched-control enforcement negative controls: must refuse with typed
     * NODATA and record nothing. */
    FrontierArena neg_arena;
    register_frontier_engine_catalog(neg_arena);
    std::vector<NegativeControl> negatives;
    auto check_negative = [&](std::string name, std::string control) {
        NegativeControl n;
        n.name = std::move(name);
        n.engine_id = "F14-CTQW";
        n.configured_control = control;
        n.receipts_before = neg_arena.receipts().size();
        ArenaTrialConfig bad = cfg;
        bad.matched_control_id = control;
        const auto out = neg_arena.run_registered(n.engine_id, bad);
        n.ran = out.ran;
        n.nodata = out.nodata;
        n.receipts_after = neg_arena.receipts().size();
        negatives.push_back(std::move(n));
    };
    check_negative("unsupported-matched-control", "not_a_real_control");
    check_negative("no-matched-control-token", "NODATA:no-matched-control");

    std::size_t runnable = 0;
    std::size_t oracle = 0;
    std::size_t null_hook = 0;
    for (const auto& r : catalog) {
        if (r.runnable) ++runnable;
        if (r.scalar_oracle_available) ++oracle;
        if (r.null_ablation_available) ++null_hook;
    }

    std::cout << "{";
    std::cout << "\"schema\":\"cyber.plan14_matched_control_probe.v1\"";
    std::cout << ",\"seed\":" << u64(cfg.seed);
    std::cout << ",\"sesoi\":" << num(cfg.sesoi);
    std::cout << ",\"catalog_engines\":" << catalog.size();
    std::cout << ",\"catalog_runnable\":" << runnable;
    std::cout << ",\"catalog_scalar_oracle_available\":" << oracle;
    std::cout << ",\"catalog_null_ablation_available\":" << null_hook;
    std::cout << ",\"registered\":" << registered;
    std::cout << ",\"duplicate_registration_refused\":"
              << b(duplicate_registered == 0);
    std::cout << ",\"catalog_report\":" << catalog_report.to_json();
    std::cout << ",\"arena_report_before\":" << arena_report_before.to_json();
    std::cout << ",\"arena_report_after\":" << arena_report_after.to_json();
    std::cout << ",\"list_rows_before\":[";
    for (std::size_t i = 0; i < rows_before.size(); ++i) {
        if (i) std::cout << ",";
        std::cout << rows_before[i].to_json();
    }
    std::cout << "],\"list_rows_after\":[";
    for (std::size_t i = 0; i < rows_after.size(); ++i) {
        if (i) std::cout << ",";
        std::cout << rows_after[i].to_json();
    }
    std::cout << "]";
    std::cout << ",\"engines\":[";
    for (std::size_t i = 0; i < trials.size(); ++i) {
        if (i) std::cout << ",";
        std::cout << trial_row_json(trials[i]);
    }
    std::cout << "]";
    std::cout << ",\"determinism\":{\"fresh_arena_registered\":" << replay_registered
              << ",\"matched_receipts\":" << deterministic_matches
              << ",\"engine_count\":" << trials.size()
              << ",\"all_match\":" << b(deterministic_all) << "}";
    std::cout << ",\"negative_controls\":[";
    for (std::size_t i = 0; i < negatives.size(); ++i) {
        if (i) std::cout << ",";
        std::cout << negative_json(negatives[i]);
    }
    std::cout << "]}";
    std::cout << "\n";
    return 0;
}
