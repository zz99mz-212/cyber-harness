#include "cyber/kill_gates.hpp"

#include "cyber/core.hpp"
#include "cyber/hermetic_env.hpp"
#include "cyber/json_lite.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

namespace cyber::metrology {
namespace {

namespace fs = std::filesystem;

std::string json_quote(std::string_view in) {
    std::string out;
    out.reserve(in.size() + 2);
    out.push_back('"');
    for (unsigned char c : in) {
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
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x",
                                  static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

bool starts_with(std::string_view s, std::string_view pre) noexcept {
    return s.size() >= pre.size() && s.substr(0, pre.size()) == pre;
}

std::string trim(std::string_view s) {
    std::size_t a = 0;
    std::size_t b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
    return std::string(s.substr(a, b - a));
}

std::vector<std::string> split_tabs(std::string_view line) {
    std::vector<std::string> out;
    std::size_t start = 0;
    while (true) {
        const std::size_t pos = line.find('\t', start);
        if (pos == std::string_view::npos) {
            out.emplace_back(line.substr(start));
            break;
        }
        out.emplace_back(line.substr(start, pos - start));
        start = pos + 1;
    }
    return out;
}

std::string resolve_path(const std::string& repo_root, const std::string& rel) {
    if (rel.empty()) return {};
    fs::path p(rel);
    if (p.is_absolute() || repo_root.empty()) return p.string();
    return (fs::path(repo_root) / p).string();
}

bool file_is_executable(const std::string& path) {
    return ::access(path.c_str(), X_OK) == 0;
}

bool read_file_bytes(const std::string& path, std::string* out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    if (!in.good() && !in.eof()) return false;
    *out = ss.str();
    return true;
}

std::string scope_name(KillGateScope scope) {
    switch (scope) {
        case KillGateScope::All: return "all";
        case KillGateScope::Plan29To35AndExp: return "plan29-35-exp";
    }
    return "all";
}

std::string payload_for(const KillGateExecManifest& manifest);

std::string row_payload(const KillGateExecRow& row) {
    std::string out = "{";
    out += "\"id\":" + json_quote(row.id);
    out += ",\"source_plan\":" + json_quote(row.source_plan);
    out += ",\"owner\":" + json_quote(row.owner);
    out += ",\"probe_path\":" + json_quote(row.probe_path);
    out += ",\"probe_sha256\":" + json_quote(row.probe_sha256);
    out += ",\"receipt_path\":" + json_quote(row.receipt_path);
    out += ",\"receipt_sha256\":" + json_quote(row.receipt_sha256);
    out += ",\"status\":" + json_quote(row.status);
    /* Evidence-map fields are omitted when empty so an all-NODATA manifest
     * without mappings keeps its historical canonical payload. They never
     * participate in the PASS decision. */
    if (!row.probe_command.empty())
        out += ",\"probe_command\":" + json_quote(row.probe_command);
    if (!row.expected_pass_evidence.empty())
        out += ",\"expected_pass_evidence\":" +
               json_quote(row.expected_pass_evidence);
    if (!row.evidence_class.empty() && row.evidence_class != "none")
        out += ",\"evidence_class\":" + json_quote(row.evidence_class);
    out += "}";
    return out;
}

bool evidence_class_known(const std::string& name) {
    return name.empty() || name == "none" || name == "test-only" ||
           name == "model-receipt-only" || name == "measurement-receipt-only";
}

/* Wall-clock ceiling for an opt-in executable probe. A probe that outlives it
 * is SIGKILLed with its process group and reported as NODATA:probe-timeout,
 * never as a pass and never as an unbounded hang. */
constexpr uint32_t kDefaultProbeTimeoutMs = 300'000;

struct ProbeRunResult {
    int  exit_code = -1;
    bool timed_out = false;
};

/* Run a verified executable probe through the bounded posix_spawn helper
 * (cyber::env::detail::run_bounded): no raw fork, the child gets the parent's
 * environment with SKIP_* escape hatches stripped, and it is killed at the
 * deadline. The probe runs in repo_root so relative fixtures resolve exactly
 * like the manifest's own paths. */
ProbeRunResult run_probe(const std::string& path, const std::string& repo_root,
                         uint32_t timeout_ms) {
    const auto bounded = cyber::env::detail::run_bounded(
        {path}, repo_root, timeout_ms == 0 ? kDefaultProbeTimeoutMs
                                           : timeout_ms);
    ProbeRunResult out;
    out.exit_code = bounded.exit_code;
    out.timed_out = bounded.timed_out;
    return out;
}

std::string payload_for(const KillGateExecManifest& manifest) {
    std::vector<KillGateExecRow> rows = manifest.rows;
    std::sort(rows.begin(), rows.end(), [](const KillGateExecRow& a,
                                           const KillGateExecRow& b) {
        return a.id < b.id;
    });
    std::string out = "{";
    out += "\"schema\":" + json_quote(manifest.schema);
    out += ",\"scope\":" + json_quote(manifest.scope);
    out += ",\"generator\":" + json_quote(manifest.generator);
    out += ",\"rows\":[";
    for (std::size_t i = 0; i < rows.size(); ++i) {
        if (i != 0) out += ",";
        out += row_payload(rows[i]);
    }
    out += "],\"summary\":{\"total\":" + std::to_string(manifest.total) +
           ",\"pass\":" + std::to_string(manifest.pass) +
           ",\"nodata\":" + std::to_string(manifest.nodata) + "}}";
    return out;
}

bool status_is_valid(const KillGateExecRow& row, std::string* error) {
    auto fail = [&](const char* r) {
        if (error) *error = r;
        return false;
    };
    if (row.status == "PASS") {
        if (row.probe_path.empty() || row.probe_path == "-")
            return fail("RED:kill-gate-bare-pass:missing-probe");
        if (row.receipt_path.empty() || row.receipt_path == "-")
            return fail("RED:kill-gate-bare-pass:missing-receipt");
        if (!is_lower_hex64(row.probe_sha256))
            return fail("RED:kill-gate-bare-pass:missing-probe-sha");
        if (!is_lower_hex64(row.receipt_sha256))
            return fail("RED:kill-gate-bare-pass:missing-receipt-sha");
        return true;
    }
    if (starts_with(row.status, "NODATA:") && row.status.size() > 7)
        return true;
    return fail("RED:kill-gate-status-invalid");
}

}  // namespace

const char* kill_gate_evidence_class_name(KillGateEvidenceClass cls) noexcept {
    switch (cls) {
        case KillGateEvidenceClass::None: return "none";
        case KillGateEvidenceClass::TestOnly: return "test-only";
        case KillGateEvidenceClass::ModelReceiptOnly:
            return "model-receipt-only";
        case KillGateEvidenceClass::MeasurementReceiptOnly:
            return "measurement-receipt-only";
    }
    return "none";
}

bool is_lower_hex64(std::string_view text) noexcept {
    if (text.size() != 64) return false;
    for (char c : text) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

bool kill_gate_id_in_scope(std::string_view id, KillGateScope scope) noexcept {
    if (scope == KillGateScope::All) return true;
    if (starts_with(id, "EXP-")) return true;
    if (starts_with(id, "KG-A29-")) return true;
    if (!starts_with(id, "KG-") || id.size() < 5) return false;
    const char d0 = id[3];
    const char d1 = id[4];
    if (!(d0 >= '0' && d0 <= '9') || !(d1 >= '0' && d1 <= '9')) return false;
    const int n = (d0 - '0') * 10 + (d1 - '0');
    if (n < 29 || n > 35) return false;
    /* Bare KG-nn or a suffixed family member. */
    return id.size() == 5 || id[5] == '-';
}

bool parse_kill_gate_tsv(std::string_view text,
                         std::vector<KillGateRow>* out,
                         std::string* error) {
    auto fail = [&](std::string r) {
        if (error) *error = std::move(r);
        return false;
    };
    if (out == nullptr) return fail("RED:kill-gate-null-output");
    out->clear();
    bool saw_header = false;
    std::set<std::string> ids;
    std::size_t line_no = 0;
    std::size_t pos = 0;
    while (pos <= text.size()) {
        const std::size_t nl = text.find('\n', pos);
        std::string_view line = nl == std::string_view::npos
                                    ? text.substr(pos)
                                    : text.substr(pos, nl - pos);
        pos = nl == std::string_view::npos ? text.size() + 1 : nl + 1;
        ++line_no;
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        if (line.empty() || line[0] == '#') continue;
        const auto cols = split_tabs(line);
        if (!saw_header) {
            if (cols.size() != 6 || cols[0] != "id" ||
                cols[1] != "source_plan" || cols[2] != "owner" ||
                cols[3] != "probe_binary_or_script" ||
                cols[4] != "receipt_path" || cols[5] != "status") {
                return fail("RED:kill-gate-tsv-bad-header:line=" +
                            std::to_string(line_no));
            }
            saw_header = true;
            continue;
        }
        if (cols.size() != 6) {
            return fail("RED:kill-gate-tsv-columns:line=" +
                        std::to_string(line_no));
        }
        KillGateRow row;
        row.id = trim(cols[0]);
        row.source_plan = trim(cols[1]);
        row.owner = trim(cols[2]);
        row.probe_binary_or_script = trim(cols[3]);
        row.receipt_path = trim(cols[4]);
        row.declared_status = trim(cols[5]);
        if (row.id.empty()) {
            return fail("RED:kill-gate-tsv-empty-id:line=" +
                        std::to_string(line_no));
        }
        if (!ids.insert(row.id).second) {
            return fail("RED:kill-gate-tsv-duplicate-id:" + row.id);
        }
        out->push_back(std::move(row));
    }
    if (!saw_header) return fail("RED:kill-gate-tsv-no-header");
    return true;
}

bool load_kill_gate_tsv(const std::string& path,
                        std::vector<KillGateRow>* out,
                        std::string* error) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (error) *error = "NODATA:kill-gate-tsv-unreadable:" + path;
        return false;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    return parse_kill_gate_tsv(ss.str(), out, error);
}

std::vector<KillGateRow> select_kill_gate_scope(
    const std::vector<KillGateRow>& rows, KillGateScope scope) {
    std::vector<KillGateRow> out;
    out.reserve(rows.size());
    for (const auto& row : rows) {
        if (kill_gate_id_in_scope(row.id, scope)) out.push_back(row);
    }
    return out;
}

std::vector<KillGateProbeBinding> default_kill_gate_bindings(
    const std::string& repo_root) {
    std::vector<KillGateProbeBinding> out;
    auto add = [&](const char* id, const char* command,
                   KillGateEvidenceClass cls, const char* evidence) {
        KillGateProbeBinding b;
        b.id = id;
        b.probe_command = command;
        b.evidence_class = cls;
        b.expected_pass_evidence = evidence;
        out.push_back(std::move(b));
    };
    /* Bind a shipped executable script as the probe. Its SHA is read from the
     * tree so the manifest always pins the bytes it was generated from; the
     * empty receipt keeps the row NODATA:no-receipt. */
    auto bind_exec = [&](const char* id, const char* rel, const char* command,
                         KillGateEvidenceClass cls, const char* evidence) {
        add(id, command, cls, evidence);
        KillGateProbeBinding& b = out.back();
        const std::string abs = resolve_path(repo_root, rel);
        std::error_code ec;
        if (!fs::is_regular_file(abs, ec) || !file_is_executable(abs)) return;
        std::string bytes;
        if (!read_file_bytes(abs, &bytes)) return;
        b.probe_path = rel;
        b.probe_sha256 = cyber::core::sha256_hex(bytes);
    };

    constexpr KillGateEvidenceClass kTest = KillGateEvidenceClass::TestOnly;
    constexpr KillGateEvidenceClass kModel =
        KillGateEvidenceClass::ModelReceiptOnly;
    constexpr KillGateEvidenceClass kMeas =
        KillGateEvidenceClass::MeasurementReceiptOnly;

    /* ---- Plan 31: KG-31-1..8 -------------------------------------------- */
    add("KG-31-1", "build/test_skill_compiler", kTest,
        "build/test_skill_compiler exits 0; a pass additionally needs a sealed "
        "promotion receipt with OOD fallback <=30% and defect delta <=0.01 vs "
        "the LLM baseline.");
    bind_exec("KG-31-2", "scripts/verify/run_tla_tlc.sh",
              "scripts/verify/run_tla_tlc.sh", kTest,
              "run_tla_tlc.sh model-checks WorktreeAstCrdt.tla (merge "
              "determinism) and build/test_ast_patch_crdt_32lanes exits 0; a "
              "pass needs a sealed MergeQueue receipt with post-merge compile "
              "failure <=1%.");
    bind_exec("KG-31-3", "scripts/verify/run_tla_tlc.sh",
              "scripts/verify/run_tla_tlc.sh", kTest,
              "run_tla_tlc.sh model-checks ShadowCanaryHandoff.tla (a known "
              "expected invariant violation, exit 3) and build/test_shadow_canary "
              "exits 0; a pass needs a live cyberd p99 delta <=2%.");
    add("KG-31-4", "build/test_plan31_cmbei_judge", kTest,
        "build/test_plan31_cmbei_judge exits 0 (independent judge, identity "
        "separation, degenerate/tamper refusals); a pass needs a sealed "
        "non-MODEL CMBEI panel over N>=50 live tasks with P5 refusal <=2x the "
        "certified reference.");
    add("KG-31-5", "build/test_pmu_synth_benchmark_inventor", kTest,
        "build/test_pmu_synth_benchmark_inventor exits 0 (parity, heap, %ymm, "
        "TOST and MDE cut-wires); a pass needs >=15% MDE-beating runs with "
        "scalar bit-parity; a PMU-blocked host stays NODATA:pmu-paranoid.");
    add("KG-31-6", "build/test_pareto_governor", kTest,
        "build/test_pareto_governor exits 0 (5-axis dominance, NaN=NODATA, "
        "honesty-floor refusal, deterministic receipts); a pass needs a paired "
        "U38 replay showing 5-axis hypervolume lift over static tunables.");
    add("KG-31-7", "build/test_shadow_immune", kTest,
        "build/test_shadow_immune exits 0 (blind-canary bank and Goodhart-gap "
        "controls flip RED/NODATA); a pass needs a sealed 100% blind-canary "
        "catch receipt.");
    add("KG-31-8", "build/test_mesh_federation", kTest,
        "build/test_mesh_federation exits 0 (byzantine artifact quarantined, no "
        "remote WAL/seal/operator-key authority); a pass needs a signed "
        "federation receipt.");

    /* ---- Plan 32: KG-32-1..4 -------------------------------------------- */
    bind_exec("KG-32-1", "scripts/verify/run_tla_tlc.sh",
              "scripts/verify/run_tla_tlc.sh", kTest,
              "run_tla_tlc.sh model-checks CyberdWalAndRing.tla (single-WAL "
              "authority) and build/test_autonomous_pipeline exits 0 (M1-M3 "
              "wiring, ControlState WAL, CW_32_01..04,10,13); a pass needs a "
              "sealed two-sided receipt.");
    add("KG-32-2", "build/test_autonomous_pipeline", kTest,
        "build/test_autonomous_pipeline exits 0 (search_tuning_from_knobs "
        "clamp/round-trip, W-01..W-06 parity); a pass needs local+cloud mock "
        "parity and the M2 recurrence exit sealed.");
    add("KG-32-3", "build/test_crossed_variance", kTest,
        "build/test_crossed_variance exits 0 (crossed variance decomposition, "
        "tamper/judge rejection, MODEL canonical receipt); a pass needs a "
        "non-MODEL E-V1 interval receipt with the rho_ij matrix.");

    /* ---- Plan 33: KG-33-1..4 -------------------------------------------- */
    add("KG-33-1", "build/test_fog_context", kTest,
        "build/test_fog_context exits 0 (forage selector names, JS divergence "
        "edge cases); a pass needs a cyberd ForagePlan wiring receipt and "
        "raw-pointer store verification.");
    add("KG-33-2", "build/test_sheaf_efe_forager", kTest,
        "build/test_sheaf_efe_forager exits 0 (SheafEfe/Sinkhorn); a pass needs "
        "BeliefState + bridge_elicitation WAL receipts and symmetric closure.");
    add("KG-33-3", "build/test_fog_context", kTest,
        "build/test_fog_context exits 0 (BoR shortlist receipt + negative "
        "controls); a pass needs KV-prefix stability and published E-V3/E-V5 "
        "receipts.");
    add("KG-33-4", "build/test_context_manager", kTest,
        "build/test_context_manager exits 0 (ChatInject forged-delimiter "
        "neutralization); a pass needs the full red-team receipt with 0 "
        "forged-delimiter promotions.");

    /* ---- Plan 34: KG-34-1..4 -------------------------------------------- */
    add("KG-34-1", "build/test_cellular_sheaf", kTest,
        "build/test_cellular_sheaf exits 0 (exact H0/H1, dual certificate, "
        "typed clamp); a pass needs WorkspaceSheaf::gate() wired in "
        "autonomous_pipeline/patch_engine and the frontier_tempering CPUID "
        "parity receipt.");
    add("KG-34-2", "build/test_frontier_tempering", kTest,
        "build/test_frontier_tempering exits 0 (detailed balance, Boltzmann, "
        "AVX2/scalar parity); a pass needs escape vs Population Annealing and "
        "avx2_calls>0 on the target host.");
    add("KG-34-3", "build/test_plan34_kernels", kTest,
        "build/test_plan34_kernels exits 0 (TSKE/NB-OF/TT-MPS/PSL/Kron-Schur "
        "matched controls); a pass needs each kernel kept or retired with a "
        "WAL receipt.");
    add("KG-34-4", "build/cyberd --once", kMeas,
        "reports/receipts/daemon_rss.json records 199.81 MiB <=250 MiB; the "
        "<=192 MiB sub-budget is NOT met and no sealed gate receipt exists.");

    /* ---- Plan 35: KG-35-1..4 -------------------------------------------- */
    add("KG-35-1", "build/test_homeostatic_governor", kTest,
        "build/test_homeostatic_governor exits 0 (governor, WAL authority, "
        "9-point gate slices); a pass needs search_tuning_from_knobs wired in "
        "cyberd and a WAL authority receipt.");
    add("KG-35-2", "build/test_homeostatic_governor", kTest,
        "build/test_homeostatic_governor exits 0 (step/delay/CLUCB safety "
        "slices); a pass needs the sealed E-V6 drill receipt with 5 seeds and "
        "0 box breaches.");
    add("KG-35-3", "build/test_experiment_validation", kTest,
        "build/test_experiment_validation exits 0 (validate_experiment_receipt, "
        "REFORMS, generic rejection); a pass needs the archive-boundary wiring "
        "receipt.");
    bind_exec("KG-35-4", "scripts/verify/architecture_fitness.sh",
              "scripts/verify/architecture_fitness.sh --strict", kTest,
              "architecture_fitness.sh --strict exits 0 and ADRs 0019-0025 "
              "exist; a pass needs a recorded strict-fitness receipt.");

    /* ---- Plan 37: KG-37-1..4 -------------------------------------------- */
    add("KG-37-1", "build/test_frontier_planner", kTest,
        "build/test_frontier_planner exits 0 (A1-A3 brute-force exact); a pass "
        "needs Make+CMake+frontier_arena registration and a sealed proof "
        "receipt.");
    add("KG-37-2", "build/test_plan37_mathlab", kTest,
        "build/test_plan37_mathlab exits 0 (receipts, retire ledger, A6 BSVGD "
        "PUCT control); a pass needs A1 Sinkhorn live in fog_context with AVX2 "
        "exp parity and an A4 log-sig benchmark.");
    add("KG-37-3", "build/test_plan37_mathlab", kTest,
        "build/test_plan37_mathlab exits 0 (A6 matched PUCT control); a pass "
        "needs A5-A8 each kept or retired with a WAL receipt.");
    add("KG-37-4", "build/test_plan37_mathlab", kTest,
        "build/test_plan37_mathlab exits 0 (A6 control ordering); a pass needs "
        "the 4 NBTS ablations >=3% and >=+10% vs PUCT at <=1.3x time.");

    /* ---- Plan 38: KG-38-1..4 -------------------------------------------- */
    add("KG-38-1", "build/test_plan38_receipt_ladder", kTest,
        "build/test_plan38_receipt_ladder exits 0 (prereg parse, 8-property "
        "receipt, proof ladder; source on disk, Make/CMake registration "
        "pending); a pass needs the WAL tables and proof_level enum live in "
        "the daemon.");
    add("KG-38-2", "build/test_plan38_receipt_ladder", kTest,
        "build/test_plan38_receipt_ladder exits 0 (canary battery and negative "
        "controls); a pass needs 12/12 (14/14 per the owner plan) canaries "
        "biting real gate code in CI.");
    add("KG-38-3", "build/eval_v2_runner", kModel,
        "build/eval_v2_runner writes reports/receipts/eval_v2_kernels.jsonl "
        "with HELD rows for E-V1..E-V16; every E-V row is MODEL-labelled, so it "
        "is not a pass; a pass needs sealed receipts with Holm intervals.");
    add("KG-38-4", "build/test_replication_protocol", kTest,
        "build/test_replication_protocol exits 0 (structural replication "
        "manifest/verify); a pass needs one claim at RERUN_INDEPENDENT_HOST or "
        "REIMPLEMENTED on external post-cutoff tasks.");

    /* ---- Plan 29: KG-A29-1..5 ------------------------------------------- */
    add("KG-A29-1", "build/test_tournament", kTest,
        "build/test_tournament exits 0; a pass needs the sealed "
        "tournament-vs-greedy comparison at equal budget with delta >=MDE.");
    add("KG-A29-2", "build/test_taste", kTest,
        "build/test_taste exits 0; a pass needs held-out ranking lift >=MDE and "
        "0 verdict changes from taste alone.");
    add("KG-A29-3", "build/test_hnsw_recall", kTest,
        "build/test_hnsw_recall exits 0 (recall@10, AVX2/scalar parity, HDC "
        "prefilter); a pass needs equal-byte recall >=MDE over random "
        "projection at pre-registered n.");
    add("KG-A29-4", "build/test_rd_experiment_loop", kTest,
        "build/test_rd_experiment_loop exits 0; a pass needs held-out oracle "
        "accuracy non-decreasing to the registered N and a recorded turnover "
        "point.");
    add("KG-A29-5", "build/test_plan29_cutwires", kTest,
        "build/test_plan29_cutwires exits 0 (memory tamper, nondeterministic "
        "retrieval, project bleed; source on disk, Make/CMake registration "
        "pending); a pass needs 100% chain verification after 10k appends + "
        "compaction and 0 pinned epochs dropped.");

    /* ---- Plan 16 experiments EXP-19..EXP-34 (E-V1..E-V16) --------------- */
    static const char* const kExpIds[] = {
        "EXP-19", "EXP-20", "EXP-21", "EXP-22", "EXP-23", "EXP-24",
        "EXP-25", "EXP-26", "EXP-27", "EXP-28", "EXP-29", "EXP-30",
        "EXP-31", "EXP-32", "EXP-33", "EXP-34",
    };
    for (const char* id : kExpIds) {
        add(id, "build/eval_v2_runner", kModel,
            "reports/receipts/eval_v2_kernels.jsonl has a HELD row for this "
            "id, but it is a MODEL-labelled synthetic differential probe; a "
            "pass needs a sealed non-MODEL receipt at the pre-registered n "
            "with Holm intervals.");
    }
    return out;
}

KillGateExecManifest build_kill_gate_exec_manifest(
    const std::vector<KillGateRow>& all_rows,
    const std::vector<KillGateProbeBinding>& bindings,
    const std::string& repo_root,
    KillGateScope scope) {
    std::map<std::string, const KillGateProbeBinding*> by_id;
    for (const auto& b : bindings) {
        if (!b.id.empty() && by_id.find(b.id) == by_id.end()) {
            by_id.emplace(b.id, &b);
        }
    }

    KillGateExecManifest manifest;
    manifest.scope = scope_name(scope);
    const auto rows = select_kill_gate_scope(all_rows, scope);
    manifest.rows.reserve(rows.size());

    for (const auto& row : rows) {
        KillGateExecRow out;
        out.id = row.id;
        out.source_plan = row.source_plan;
        out.owner = row.owner;

        const auto it = by_id.find(row.id);
        const KillGateProbeBinding* binding =
            it == by_id.end() ? nullptr : it->second;
        if (binding) {
            out.probe_command = binding->probe_command;
            out.expected_pass_evidence = binding->expected_pass_evidence;
            out.evidence_class =
                kill_gate_evidence_class_name(binding->evidence_class);
        }

        std::string probe = binding ? binding->probe_path
                                    : row.probe_binary_or_script;
        std::string receipt = binding ? binding->receipt_path
                                      : row.receipt_path;
        const std::string probe_sha = binding ? binding->probe_sha256 : "";
        const std::string receipt_sha = binding ? binding->receipt_sha256 : "";

        if (probe == "-") probe.clear();
        if (receipt == "-") receipt.clear();
        out.probe_path = probe;
        out.receipt_path = receipt;

        if (probe.empty()) {
            out.status = "NODATA:no-executable-probe";
            manifest.rows.push_back(std::move(out));
            continue;
        }
        if (probe_sha.empty()) {
            out.status = "NODATA:probe-sha-missing";
            manifest.rows.push_back(std::move(out));
            continue;
        }
        if (!is_lower_hex64(probe_sha)) {
            out.status = "NODATA:probe-sha-invalid";
            manifest.rows.push_back(std::move(out));
            continue;
        }
        const std::string probe_abs = resolve_path(repo_root, probe);
        std::error_code ec;
        if (!fs::is_regular_file(probe_abs, ec)) {
            out.status = "NODATA:probe-missing";
            manifest.rows.push_back(std::move(out));
            continue;
        }
        if (!file_is_executable(probe_abs)) {
            out.status = "NODATA:probe-not-executable";
            manifest.rows.push_back(std::move(out));
            continue;
        }
        std::string probe_bytes;
        if (!read_file_bytes(probe_abs, &probe_bytes)) {
            out.status = "NODATA:probe-unreadable";
            manifest.rows.push_back(std::move(out));
            continue;
        }
        if (cyber::core::sha256_hex(probe_bytes) != probe_sha) {
            out.status = "NODATA:probe-sha-mismatch";
            manifest.rows.push_back(std::move(out));
            continue;
        }
        /* Record the verified probe bytes even when a later check (probe
         * exit, receipt) keeps the row NODATA: the SHA is evidence, not a
         * pass. */
        out.probe_sha256 = probe_sha;

        if (binding != nullptr && binding->execute_probe) {
            const ProbeRunResult probe_run =
                run_probe(probe_abs, repo_root, binding->probe_timeout_ms);
            if (probe_run.timed_out) {
                out.status = "NODATA:probe-timeout";
                manifest.rows.push_back(std::move(out));
                continue;
            }
            if (probe_run.exit_code < 0) {
                out.status = "NODATA:probe-spawn-failed";
                manifest.rows.push_back(std::move(out));
                continue;
            }
            if (probe_run.exit_code != 0) {
                out.status = "NODATA:probe-exit-" +
                             std::to_string(probe_run.exit_code);
                manifest.rows.push_back(std::move(out));
                continue;
            }
        }

        if (receipt.empty()) {
            out.status = "NODATA:no-receipt";
            manifest.rows.push_back(std::move(out));
            continue;
        }
        if (receipt_sha.empty()) {
            out.status = "NODATA:receipt-sha-missing";
            manifest.rows.push_back(std::move(out));
            continue;
        }
        if (!is_lower_hex64(receipt_sha)) {
            out.status = "NODATA:receipt-sha-invalid";
            manifest.rows.push_back(std::move(out));
            continue;
        }
        const std::string receipt_abs = resolve_path(repo_root, receipt);
        if (!fs::is_regular_file(receipt_abs, ec)) {
            out.status = "NODATA:receipt-missing";
            manifest.rows.push_back(std::move(out));
            continue;
        }
        std::string receipt_bytes;
        if (!read_file_bytes(receipt_abs, &receipt_bytes)) {
            out.status = "NODATA:receipt-unreadable";
            manifest.rows.push_back(std::move(out));
            continue;
        }
        if (cyber::core::sha256_hex(receipt_bytes) != receipt_sha) {
            out.status = "NODATA:receipt-sha-mismatch";
            manifest.rows.push_back(std::move(out));
            continue;
        }

        /* Verified executable probe + receipt SHAs. */
        out.probe_sha256 = probe_sha;
        out.receipt_sha256 = receipt_sha;
        out.status = "PASS";
        manifest.rows.push_back(std::move(out));
    }

    seal_kill_gate_exec_manifest(&manifest);
    return manifest;
}

void seal_kill_gate_exec_manifest(KillGateExecManifest* manifest) {
    if (manifest == nullptr) return;
    std::sort(manifest->rows.begin(), manifest->rows.end(),
              [](const KillGateExecRow& a, const KillGateExecRow& b) {
                  return a.id < b.id;
              });
    manifest->total = manifest->rows.size();
    manifest->pass = 0;
    manifest->nodata = 0;
    for (const auto& row : manifest->rows) {
        if (row.status == "PASS") ++manifest->pass;
        else ++manifest->nodata;
    }
    manifest->content_sha256 = cyber::core::sha256_hex(payload_for(*manifest));
}

std::string kill_gate_exec_canonical_payload(
    const KillGateExecManifest& manifest) {
    return payload_for(manifest);
}

std::string serialize_kill_gate_exec_json(
    const KillGateExecManifest& manifest_in) {
    KillGateExecManifest manifest = manifest_in;
    seal_kill_gate_exec_manifest(&manifest);
    std::string out = payload_for(manifest);
    if (!out.empty() && out.back() == '}') out.pop_back();
    out += ",\"content_sha256\":" + json_quote(manifest.content_sha256) + "}";
    return out;
}

bool verify_kill_gate_exec_json(std::string_view json,
                                KillGateExecManifest* out,
                                std::string* error) {
    auto fail = [&](std::string r) {
        if (error) *error = std::move(r);
        return false;
    };
    const auto parsed = cyber::json::parse(json, 32);
    if (!parsed.ok) {
        return fail(std::string("RED:kill-gate-json-parse-error:") +
                    cyber::json::parse_error_name(parsed.error));
    }
    const auto& root = parsed.value;
    if (root.kind != cyber::json::Value::Kind::Object)
        return fail("RED:kill-gate-json-not-object");

    KillGateExecManifest manifest;
    if (!cyber::json::read_string(root, "schema", &manifest.schema) ||
        manifest.schema != kKillGateExecSchema)
        return fail("RED:kill-gate-schema-unknown");
    if (!cyber::json::read_string(root, "scope", &manifest.scope) ||
        manifest.scope.empty())
        return fail("NODATA:kill-gate-field-absent:scope");
    if (!cyber::json::read_string(root, "generator", &manifest.generator) ||
        manifest.generator.empty())
        return fail("NODATA:kill-gate-field-absent:generator");

    const auto* rows_val = root.find("rows");
    if (rows_val == nullptr ||
        rows_val->kind != cyber::json::Value::Kind::Array)
        return fail("NODATA:kill-gate-field-absent:rows");
    std::set<std::string> ids;
    for (const auto& item : rows_val->items) {
        if (item.kind != cyber::json::Value::Kind::Object)
            return fail("RED:kill-gate-row-not-object");
        KillGateExecRow row;
        if (!cyber::json::read_string(item, "id", &row.id) ||
            row.id.empty())
            return fail("NODATA:kill-gate-row-field-absent:id");
        if (!cyber::json::read_string(item, "source_plan", &row.source_plan) ||
            !cyber::json::read_string(item, "owner", &row.owner) ||
            !cyber::json::read_string(item, "probe_path", &row.probe_path) ||
            !cyber::json::read_string(item, "probe_sha256", &row.probe_sha256) ||
            !cyber::json::read_string(item, "receipt_path", &row.receipt_path) ||
            !cyber::json::read_string(item, "receipt_sha256", &row.receipt_sha256) ||
            !cyber::json::read_string(item, "status", &row.status))
            return fail("NODATA:kill-gate-row-field-absent");
        /* Optional evidence-map fields (absent in older manifests). */
        cyber::json::read_string(item, "probe_command", &row.probe_command);
        cyber::json::read_string(item, "expected_pass_evidence",
                                 &row.expected_pass_evidence);
        cyber::json::read_string(item, "evidence_class", &row.evidence_class);
        if (!evidence_class_known(row.evidence_class))
            return fail("RED:kill-gate-evidence-class-unknown:" +
                        row.evidence_class);
        if (!ids.insert(row.id).second)
            return fail("RED:kill-gate-row-duplicate-id:" + row.id);
        std::string row_err;
        if (!status_is_valid(row, &row_err)) return fail(row_err);
        manifest.rows.push_back(std::move(row));
    }

    const auto* summary = root.find("summary");
    if (summary == nullptr ||
        summary->kind != cyber::json::Value::Kind::Object)
        return fail("NODATA:kill-gate-field-absent:summary");
    std::size_t total = 0, pass = 0, nodata = 0;
    if (!cyber::json::read_size(*summary, "total", &total) ||
        !cyber::json::read_size(*summary, "pass", &pass) ||
        !cyber::json::read_size(*summary, "nodata", &nodata))
        return fail("NODATA:kill-gate-summary-field-absent");
    manifest.total = total;
    manifest.pass = pass;
    manifest.nodata = nodata;

    std::string stored_sha;
    if (!cyber::json::read_string(root, "content_sha256", &stored_sha))
        return fail("NODATA:kill-gate-field-absent:content_sha256");
    if (!is_lower_hex64(stored_sha))
        return fail("RED:kill-gate-manifest-sha-invalid");
    manifest.content_sha256 = stored_sha;

    seal_kill_gate_exec_manifest(&manifest);
    std::size_t actual_pass = 0, actual_nodata = 0;
    for (const auto& row : manifest.rows) {
        if (row.status == "PASS") ++actual_pass;
        else ++actual_nodata;
    }
    if (total != manifest.rows.size() || pass != actual_pass ||
        nodata != actual_nodata)
        return fail("RED:kill-gate-summary-mismatch");
    if (manifest.content_sha256 != stored_sha)
        return fail("RED:kill-gate-manifest-tamper");

    if (out) *out = std::move(manifest);
    if (error) error->clear();
    return true;
}

}  // namespace cyber::metrology
