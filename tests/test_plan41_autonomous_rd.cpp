#include "cyber/plan41_autonomous_rd.hpp"

#include <cmath>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <span>
#include <string>
#include <vector>

using namespace cyber::plan41::rdloop;
namespace fs = std::filesystem;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const std::string& name) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "FAIL: " << name << "\n";
    }
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

std::string read_text(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream oss;
    oss << in.rdbuf();
    return oss.str();
}

bool write_text(const fs::path& p, const std::string& data) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
    return out.good();
}

bool replace_once(std::string& s, const std::string& needle, const std::string& repl) {
    const std::size_t at = s.find(needle);
    if (at == std::string::npos) return false;
    s.replace(at, needle.size(), repl);
    return true;
}

std::string file_sha(const fs::path& p) {
    return cyber::core::sha256_hex(read_text(p));
}

ExperimentSpec make_spec(const std::string& id = "test-lh41",
                         std::uint32_t max_cycles = 2,
                         std::uint32_t per_cycle = 8,
                         std::uint32_t min_trials = 16) {
    ExperimentSpec s;
    s.campaign_id = id;
    s.hypothesis_id = "LH41-CARRYOVER-TEST";
    s.max_horizon_rounds = max_cycles;
    s.trials_per_cycle = per_cycle;
    s.min_trials = min_trials;
    s.token_budget = 100000;
    s.base_seed = 41001;
    s.corpus_paths = {
        "include/cyber/long_horizon_ledger.hpp",
        "src/control/long_horizon_ledger.cpp",
        "include/cyber/rd_experiment_loop.hpp",
        "src/control/rd_experiment_loop.cpp",
        "include/cyber/export_rights_guard.hpp",
        "include/cyber/experiment_receipt.hpp",
    };
    s.symbols = {"LongHorizonLedger", "evaluate_campaign", "decide_export", "KV", "LH-24"};
    return s;
}

CampaignOptions make_opts(const std::string& repo_root, const fs::path& dir,
                          const std::string& id = "test-lh41") {
    CampaignOptions o;
    o.repo_root = repo_root;
    o.dir = dir.string();
    o.spec = make_spec(id);
    return o;
}

void test_spec_freeze_and_control(const std::string& repo) {
    ExperimentSpec s = make_spec();
    check(seal_spec(s), "spec seals");
    check(verify_spec(s), "sealed spec verifies");
    s.min_lift_pp = 1.0; /* post-registration threshold edit */
    std::string reason;
    check(!verify_spec(s, &reason), "mutated threshold fails verify");
    check(contains(reason, "RED:spec-hash-mismatch"), "mutation reason typed: " + reason);

    ExperimentSpec bad = make_spec();
    bad.matched_control_id = bad.knob_name;
    seal_spec(bad);
    std::string breason;
    check(!verify_spec(bad, &breason), "treatment-as-control rejected");
    check(contains(breason, "matched-control-equals-treatment"),
          "treatment-as-control typed: " + breason);

    ExperimentSpec no_control = make_spec();
    no_control.matched_control_id.clear();
    seal_spec(no_control);
    check(!verify_spec(no_control, &breason), "missing matched control rejected");

    /* Parse mutation: flip a threshold in serialized JSON without re-sealing. */
    ExperimentSpec good = make_spec();
    seal_spec(good);
    std::string text = serialize_spec_json(good);
    check(replace_once(text, "\"min_lift_pp\":\"5.000000\"",
                       "\"min_lift_pp\":\"1.000000\""),
          "mutate serialized spec");
    ExperimentSpec parsed;
    std::string perr;
    check(!parse_spec_json(text, parsed, &perr), "tampered spec parse rejected");
    check(contains(perr, "RED:spec-hash-mismatch"), "tampered spec reason: " + perr);

    /* Producer != judge cut-wire. */
    const auto same = check_producer_judge("L2-executor", "L2-executor");
    check(!same.ok && same.reason == "FAIL:producer-is-judge",
          "producer==judge fails closed: " + same.reason);
    const auto diff = check_producer_judge("L2-executor", "L5-verifier");
    check(diff.ok && diff.reason == "PASS:producer!=judge", "producer!=judge accepted");

    /* Shared strict experiment receipt validator also rejects self-grading. */
    cyber::experiment::ExperimentReceipt probe;
    probe.experiment_id = "self-judge-probe";
    probe.hypothesis = "probe";
    probe.metric = "lift";
    probe.direction = "maximize";
    probe.decision_rule = "PROMOTE iff lift>0";
    probe.baseline_id = "control";
    probe.seeds = {1, 2};
    probe.producer_plane = "L2-plane";
    probe.judge_plane = "L2-plane";
    probe.code_sha256 = cyber::core::sha256_hex("probe");
    probe.config_sha256 = cyber::core::sha256_hex("config");
    probe.model_sha256 = "NODATA:no-live-model";
    probe.harness_sha256 = cyber::core::sha256_hex("harness");
    probe.training_cutoff = "NODATA:no-live-model";
    probe.contamination_probe = "NODATA:no-live-model";
    probe.proof_level = "N0_SCHEMA_ONLY";
    probe.surface_a_accepted = true;
    probe.surface_b_bound = true;
    probe.surface_c_hidden_tests_passed = false;
    probe.correction_tag = "NONE";
    const auto chk = cyber::experiment::validate_experiment_receipt_strict(probe);
    check(!chk.ok && chk.reason == "RED:producer-is-judge",
          "strict receipt self-judge rejected: " + chk.reason);

    /* Null/positive verdict mapping. */
    std::vector<cyber::rd::TrialObservation> null_trials;
    for (int i = 0; i < 20; ++i) {
        cyber::rd::TrialObservation t;
        t.family = "f";
        t.task_id = "n" + std::to_string(i);
        t.on_pass = true;
        t.off_pass = true;
        t.receipt_sha256 = cyber::core::sha256_hex("n" + std::to_string(i));
        null_trials.push_back(t);
    }
    cyber::rd::PreRegisteredHypothesis h;
    h.id = "H";
    h.knob_name = "k";
    h.matched_control = "off";
    h.min_trials = 20;
    const auto r_null = cyber::rd::evaluate_campaign(h, null_trials);
    check(r_null.verdict != cyber::rd::CampaignVerdict::PROMOTE,
          "null stream never promotes");
    check(map_campaign_verdict(r_null.verdict) != LoopVerdict::Adopt,
          "null stream maps away from ADOPT");
    const ExperimentSpec ev_spec = make_spec();
    const EValueState ev_state = e_value_state_from_report(ev_spec, r_null);
    check(ev_state.e_value == 1.0 && !ev_state.passed && ev_state.n_trials == 20 &&
              ev_state.discordant_wins == 0 && ev_state.discordant_losses == 0 &&
              ev_state.verdict == "KILL_AND_RETIRE",
          "e-value state carries null H0 measurement");
    Verdict alias_v = map_campaign_verdict(r_null.verdict);
    check(alias_v == LoopVerdict::RetireKill, "Verdict alias maps retire");
    (void)repo;
}

void test_corpus_and_trials(const std::string& repo) {
    ExperimentSpec spec = make_spec();
    CorpusSnapshot snap;
    std::string err;
    check(build_corpus_snapshot(repo, spec.corpus_paths, spec.symbols, &snap, &err),
          "corpus snapshot builds: " + err);
    check(snap.files.size() == spec.corpus_paths.size(), "corpus file count");
    check(!snap.payload_sha256.empty(), "corpus snapshot sealed");
    const std::string snap_text = serialize_corpus_snapshot_json(snap);
    CorpusSnapshot parsed;
    check(parse_corpus_snapshot_json(snap_text, parsed, &err),
          "corpus snapshot roundtrip: " + err);
    check(parsed.payload_sha256 == snap.payload_sha256, "corpus snapshot sha roundtrip");
    check(verify_corpus_against_disk(repo, parsed, &err),
          "corpus snapshot matches disk: " + err);

    std::string tampered_snap = snap_text;
    replace_once(tampered_snap, "\"pragma_once\":true", "\"pragma_once\":false");
    CorpusSnapshot bad;
    std::string perr;
    check(!parse_corpus_snapshot_json(tampered_snap, bad, &perr),
          "tampered corpus snapshot rejected");

    spec.corpus_snapshot_sha256 = snap.payload_sha256;
    check(seal_spec(spec), "spec seal with snapshot");
    std::vector<TrialTask> tasks1;
    std::vector<TrialTask> tasks2;
    check(generate_tasks(spec, snap, &tasks1, &err), "generate tasks: " + err);
    check(generate_tasks(spec, snap, &tasks2, &err), "generate tasks repeat: " + err);
    check(tasks1.size() == static_cast<std::size_t>(spec.max_horizon_rounds) *
                                 spec.trials_per_cycle,
          "task plan size");
    bool identical = tasks1.size() == tasks2.size();
    for (std::size_t i = 0; identical && i < tasks1.size(); ++i) {
        identical = tasks1[i].task_id == tasks2[i].task_id &&
                    tasks1[i].key == tasks2[i].key &&
                    tasks1[i].expected_value == tasks2[i].expected_value &&
                    tasks1[i].introduced_at == tasks2[i].introduced_at &&
                    tasks1[i].queried_at == tasks2[i].queried_at &&
                    tasks1[i].delayed == tasks2[i].delayed;
    }
    check(identical, "task generation deterministic");
    std::string vreason;
    for (std::size_t i = 0; i < tasks1.size(); ++i) {
        const TrialTask& t = tasks1[i];
        TrialRecord r;
        check(execute_trial(t, spec.context_window, false, &r, &err),
              "execute trial " + t.task_id + ": " + err);
        check(verify_trial_record(t, r, snap, spec.context_window, false, &vreason),
              "verify trial " + t.task_id + ": " + vreason);
        if (t.delayed) {
            check(r.on_pass && !r.off_pass, "delayed recall on>off " + t.task_id);
        } else {
            check(r.on_pass && r.off_pass, "in-window recall both pass " + t.task_id);
        }
        TrialRecord r2;
        check(execute_trial(t, spec.context_window, false, &r2, &err),
              "execute trial repeat " + t.task_id);
        check(r.receipt_sha256 == r2.receipt_sha256, "trial deterministic sha " + t.task_id);
        TrialRecord nullr;
        check(execute_trial(t, spec.context_window, true, &nullr, &err),
              "execute null trial " + t.task_id);
        check(nullr.on_pass == nullr.off_pass && nullr.on_answer == nullr.off_answer,
              "null control arms identical " + t.task_id);
        check(verify_trial_record(t, nullr, snap, spec.context_window, true, &vreason),
              "verify null trial " + t.task_id + ": " + vreason);
    }

    /* Tamper controls on one trial record. */
    TrialRecord rec;
    execute_trial(tasks1[0], spec.context_window, false, &rec, &err);
    TrialRecord tampered = rec;
    tampered.on_pass = !tampered.on_pass;
    tampered.receipt_sha256 = cyber::core::sha256_hex("x");
    check(!verify_trial_record(tasks1[0], tampered, snap, spec.context_window, false,
                               &vreason),
          "tampered trial claim rejected");
    check(contains(vreason, "RED:trial-verifier"), "tampered trial typed: " + vreason);

    std::string tline = serialize_trial_json(rec);
    TrialRecord parsed_rec;
    check(parse_trial_json(tline, parsed_rec, &err), "trial json roundtrip: " + err);
    check(parsed_rec.receipt_sha256 == rec.receipt_sha256, "trial json sha");
    std::string tampered_line = tline;
    replace_once(tampered_line, "\"on_pass\":true", "\"on_pass\":false");
    TrialRecord bad_rec;
    check(!parse_trial_json(tampered_line, bad_rec, &perr),
          "tampered trial line rejected");
    check(contains(perr, "trial-receipt-sha-mismatch"), "tampered trial line typed");
}

void test_rights_controls() {
    const std::string good_sha = cyber::core::sha256_hex("artifact");
    const std::string prov_sha = cyber::core::sha256_hex("provenance");
    const auto unknown = gate_export("m1", good_sha, prov_sha,
                                     cyber::export_rights::MaterialRights::UnknownQuarantine,
                                     false, false, 0, true);
    check(!unknown.allowed && contains(unknown.state, "rights-unknown-quarantine"),
          "UnknownQuarantine export refused: " + unknown.state);
    const auto no_grant = gate_export("m2", good_sha, prov_sha,
                                      cyber::export_rights::MaterialRights::OwnerAuthorized,
                                      false, false, 0, false);
    check(!no_grant.allowed && contains(no_grant.state, "grant-missing"),
          "OwnerAuthorized without grant refused: " + no_grant.state);
    const auto granted = gate_export("m3", good_sha, prov_sha,
                                     cyber::export_rights::MaterialRights::OwnerAuthorized,
                                     true, false, 0, true);
    check(granted.allowed && granted.state == "ADMIT:OwnerAuthorized",
          "OwnerAuthorized with grant admitted: " + granted.state);
    const auto secret = gate_export("m4", good_sha, prov_sha,
                                    cyber::export_rights::MaterialRights::OperatorOwned,
                                    true, true, 2, true);
    check(!secret.allowed && contains(secret.state, "secret-material-present"),
          "secret findings refuse export: " + secret.state);
    const auto bad_sha = gate_export("m5", "not-a-sha", prov_sha,
                                     cyber::export_rights::MaterialRights::OperatorOwned,
                                     true, true, 0, true);
    check(!bad_sha.allowed && contains(bad_sha.state, "content-sha"),
          "invalid content digest refused: " + bad_sha.state);

    cyber::export_rights::ExportEvidence e;
    e.repo_uid = "repo";
    e.material_id = "m";
    e.rights = cyber::export_rights::MaterialRights::OperatorOwned;
    e.licence = "OperatorOwned";
    e.operator_owned = true;
    e.owner_grant = true;
    e.attribution_present = true;
    e.content_sha256 = good_sha;
    e.provenance_sha256 = prov_sha;
    const auto manifest = cyber::export_rights::assemble_export_manifest(
        std::span<const cyber::export_rights::ExportEvidence>(&e, 1),
        cyber::export_rights::ExportPurpose::Export, cyber::export_rights::DestinationRights::Closed);
    check(manifest.ok(), "owned artifact manifest passes");
    check(cyber::export_rights::verify_export_manifest(manifest.manifest_json),
          "manifest seal verifies");
    std::string tampered = manifest.manifest_json;
    replace_once(tampered, "\"admitted\":1", "\"admitted\":2");
    check(!cyber::export_rights::verify_export_manifest(tampered),
          "tampered manifest rejected");
}

void test_campaign_promote_and_resume(const std::string& repo, const fs::path& scratch) {
    const fs::path full = scratch / "full";
    const fs::path split = scratch / "split";
    fs::remove_all(full);
    fs::remove_all(split);

    CampaignOptions fo = make_opts(repo, full, "test-full");
    std::string err;
    const CampaignResult fr = run_autonomous_campaign(fo, &err);
    check(fr.ok && fr.status == "promoted", "full campaign promotes: " + fr.status + " " + fr.reason);
    check(fr.plan41_verdict == "ADOPT", "full campaign ADOPT");
    check(fr.cycles_completed == 2, "full campaign two cycles");
    check(fr.n_trials == 16, "full campaign trials");
    check(fr.ledger_epochs == 2, "full campaign two ledger epochs");
    check(fr.e_value >= 10.0 && fr.lift_pp > 5.0, "full campaign lift/e-value");
    for (const auto& rel : {"spec.json", "corpus_snapshot.json", "state.json",
                            "ledger.jsonl", "trials.jsonl", "result.json",
                            "cycles/cycle-01/planner.json",
                            "cycles/cycle-01/executor.json",
                            "cycles/cycle-01/verifier.json",
                            "cycles/cycle-01/memory.json",
                            "cycles/cycle-01/export_manifest.json",
                            "cycles/cycle-02/verifier.json"}) {
        check(fs::exists(full / rel), std::string("artifact exists ") + rel);
    }
    cyber::horizon::LongHorizonLedger ledger;
    std::string lerr;
    check(ledger.load_jsonl_file((full / "ledger.jsonl").string(), &lerr),
          "full campaign ledger loads: " + lerr);
    check(ledger.verify_chain(&lerr), "full campaign ledger chain verifies: " + lerr);
    check(!ledger.epochs().empty() &&
              ledger.epochs().back().receipt_sha256 == fr.ledger_tip_sha256,
          "full campaign tip matches ledger");
    const std::string ver_text = read_text(full / "cycles/cycle-02/verifier.json");
    check(contains(ver_text, "\"plan41_verdict\":\"ADOPT\""),
          "verifier artifact records ADOPT");
    check(contains(ver_text, "\"self_judge_probe_reason\":\"RED:producer-is-judge\""),
          "verifier records self-judge cutwire");

    /* Split run: process A pauses after cycle 1, process B resumes to promotion. */
    CampaignOptions a = make_opts(repo, split, "test-full");
    a.cycles_this_process = 1;
    const CampaignResult ar = run_autonomous_campaign(a, &err);
    check(ar.ok && ar.status == "paused:cycle-limit",
          "split process A pauses: " + ar.status + " " + ar.reason);
    check(ar.cycles_completed == 1, "split process A completes one cycle");
    CampaignOptions b = make_opts(repo, split, "test-full");
    b.resume = true;
    const CampaignResult br = run_autonomous_campaign(b, &err);
    check(br.ok && br.status == "promoted",
          "split process B resumes to promoted: " + br.status + " " + br.reason);
    check(br.resumed, "split result resumed flag");
    check(br.cycles_completed == 2 && br.n_trials == 16, "split final counts");
    check(br.ledger_tip_sha256 == fr.ledger_tip_sha256,
          "split ledger tip equals full tip");
    check(br.trials_sha256 == fr.trials_sha256, "split trials sha equals full");
    for (const auto& rel : {"state.json", "ledger.jsonl", "trials.jsonl",
                            "cycles/cycle-01/verifier.json",
                            "cycles/cycle-02/verifier.json",
                            "cycles/cycle-02/memory.json"}) {
        check(file_sha(full / rel) == file_sha(split / rel),
              std::string("split identical ") + rel);
    }
}

void test_tamper_and_controls(const std::string& repo, const fs::path& scratch) {
    std::string err;
    /* Self-graded run fails before any cycle. */
    {
        const fs::path d = scratch / "selfjudge";
        fs::remove_all(d);
        CampaignOptions o = make_opts(repo, d, "test-selfjudge");
        o.producer_plane = "same-plane";
        o.judge_plane = "same-plane";
        const CampaignResult r = run_autonomous_campaign(o, &err);
        check(!r.ok && r.reason == "FAIL:producer-is-judge",
              "self-graded campaign fails closed: " + r.reason);
        check(!fs::exists(d / "state.json"), "self-graded campaign creates no state");
    }

    /* Null control: no lift -> retire/prune branch, never promote. */
    {
        const fs::path d = scratch / "null";
        fs::remove_all(d);
        CampaignOptions o = make_opts(repo, d, "test-null");
        o.null_control = true;
        const CampaignResult r = run_autonomous_campaign(o, &err);
        check(r.ok && r.status == "retired", "null control retires: " + r.status + " " + r.reason);
        check(r.plan41_verdict == "RETIRE_KILL", "null control RETIRE_KILL");
        check(std::fabs(r.lift_pp) < 1e-9, "null control lift zero");
        check(!r.verdict.empty() && r.verdict == "KILL_AND_RETIRE",
              "null control raw KILL_AND_RETIRE");
        cyber::horizon::LongHorizonLedger ledger;
        std::string lerr;
        check(ledger.load_jsonl_file((d / "ledger.jsonl").string(), &lerr),
              "null control ledger loads: " + lerr);
        check(ledger.verify_chain(&lerr), "null control pruned chain verifies: " + lerr);
        check(ledger.is_branch_pruned("main"), "null control branch pruned");
        bool dead_recorded = false;
        for (const auto& ep : ledger.epochs()) {
            for (const auto& dead : ep.falsified_dead_ends) {
                if (contains(dead, "no-lift")) dead_recorded = true;
            }
        }
        check(dead_recorded, "null control records falsified dead end");
    }

    /* Budget stop: first cycle fits, second does not -> typed honest stop. */
    {
        const fs::path d = scratch / "budget";
        fs::remove_all(d);
        ExperimentSpec spec = make_spec("test-budget", 2, 8, 16);
        CorpusSnapshot snap;
        check(build_corpus_snapshot(repo, spec.corpus_paths, spec.symbols, &snap, &err),
              "budget fixture snapshot");
        std::vector<TrialTask> tasks;
        check(generate_tasks(spec, snap, &tasks, &err), "budget fixture tasks");
        std::uint64_t cycle1 = 0;
        for (std::size_t i = 0; i < spec.trials_per_cycle; ++i) {
            cycle1 += 8ULL + static_cast<std::uint64_t>(tasks[i].queried_at + 1U) * 4ULL +
                      static_cast<std::uint64_t>(tasks[i].expected_value.size());
        }
        spec.token_budget = cycle1 + 1;
        CampaignOptions o;
        o.repo_root = repo;
        o.dir = d.string();
        o.spec = spec;
        const CampaignResult r = run_autonomous_campaign(o, &err);
        check(r.ok && r.status == "budget-exhausted",
              "budget stop typed: " + r.status + " " + r.reason);
        check(r.cycles_completed == 1, "budget stop after one cycle");
        check(r.verdict != "PROMOTE" && r.plan41_verdict != "ADOPT",
              "budget stop never promotes");
        check(r.tokens_spent <= r.tokens_budget &&
                  r.tokens_spent + cycle1 > r.tokens_budget,
              "budget stop respects bound");
    }

    /* Persistence tamper controls on a paused checkpoint. */
    {
        const fs::path base = scratch / "tamper_base";
        fs::remove_all(base);
        CampaignOptions o = make_opts(repo, base, "test-tamper");
        o.cycles_this_process = 1;
        const CampaignResult r = run_autonomous_campaign(o, &err);
        check(r.status == "paused:cycle-limit", "tamper fixture paused");

        auto expect_resume_fails = [&](const std::string& label,
                                       const std::string& file,
                                       const std::string& needle,
                                       const std::string& repl,
                                       const std::string& want) {
            const fs::path d = scratch / ("tamper_" + label);
            fs::remove_all(d);
            fs::copy(base, d, fs::copy_options::recursive);
            std::string text = read_text(d / file);
            const bool edited = replace_once(text, needle, repl);
            check(edited, "tamper edit applied " + label);
            check(write_text(d / file, text), "tamper write " + label);
            CampaignOptions ro = make_opts(repo, d, "test-tamper");
            ro.resume = true;
            std::string rerr;
            const CampaignResult rr = run_autonomous_campaign(ro, &rerr);
            check(!rr.ok, "tamper resume rejected " + label);
            check(contains(rr.reason, want),
                  "tamper reason " + label + ": " + rr.reason);
        };
        expect_resume_fails("spec", "spec.json",
                            "\"min_lift_pp\":\"5.000000\"",
                            "\"min_lift_pp\":\"1.000000\"",
                            "RED:spec-hash-mismatch");
        expect_resume_fails("ledger", "ledger.jsonl",
                            "campaign:context_window=8",
                            "campaign:context_window=9",
                            "RED:ledger-tamper-or-unreadable");
        expect_resume_fails("state", "state.json",
                            "\"cycles_completed\":1",
                            "\"cycles_completed\":2",
                            "RED:payload-sha-mismatch");
        expect_resume_fails("trials", "trials.jsonl",
                            "\"on_pass\":true",
                            "\"on_pass\":false",
                            "trial-receipt-sha-mismatch");
    }
}

} // namespace

int main(int argc, char** argv) {
    const std::string repo = argc > 1 ? argv[1] : ".";
    const fs::path scratch = "/tmp/cyber_harness_test_scratch";
    std::error_code ec;
    fs::remove_all(scratch, ec);
    fs::create_directories(scratch, ec);

    test_spec_freeze_and_control(repo);
    test_corpus_and_trials(repo);
    test_rights_controls();
    test_campaign_promote_and_resume(repo, scratch);
    test_tamper_and_controls(repo, scratch);

    fs::remove_all(scratch, ec);
    std::cout << "SUMMARY passed=" << g_passed << " failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}
