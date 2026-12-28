/* Daemon-level coverage of the explicit --offline-synth path.
 *
 * The deterministic offline proposer itself is tested with the pipeline
 * library in test_autonomous_pipeline. This file drives the SHIPPED daemon
 * helper (run_pipeline_cycle_once) so the wiring - provider "offline" ->
 * CycleRequest::offline_deterministic_synth with NO synthesizer override - is
 * what gets exercised:
 *
 *   1. a rule candidate seals through P0..P6 with producer != judge and an
 *      HMAC-verified private independent ledger;
 *   2. a compile-failing target is rejected with a typed reason and no seal;
 *   3. a judge that shares the producer identity is a hard refusal;
 *   4. the offline path records only offline attempts and never a live model.
 *
 * Every fixture lives under /tmp/opencode; the repository's own
 * .cyber/p6_independent_receipts.jsonl is never touched. */

#define main cyberd_entry_point_for_test
#include "../src/surfaces/cyberd.cpp"
#undef main

#include <cstdio>
#include <fstream>
#include <string>

#include "scratch_root.hpp"

namespace fs = std::filesystem;

/* The private pipeline internals this test exercises, declared exactly where
 * the shipped library defines them (the public header is not widened). */
namespace cyber::pipeline::detail {
bool verify_independent_receipt_ledger(const std::string& ledger_path,
                                       const std::string& judge_identity,
                                       std::string* detail_out);
bool seal_receipt_chain_independent(const std::vector<ReceiptV2>& receipts,
                                    const std::string& ledger_path,
                                    const std::string& judge_identity,
                                    bool enforce_independent_verify,
                                    std::string* detail_out,
                                    const std::string& chain_origin = std::string());
} // namespace cyber::pipeline::detail

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool ok, const std::string& what) {
    if (ok) {
        ++g_pass;
    } else {
        ++g_fail;
        std::cerr << "[FAIL] " << what << "\n";
    }
}

bool write_file(const fs::path& p, const std::string& text) {
    std::error_code ec;
    if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs << text;
    return ofs.good();
}

std::vector<std::string> ledger_lines(const fs::path& p) {
    std::vector<std::string> lines;
    std::ifstream ifs(p);
    std::string line;
    while (std::getline(ifs, line)) {
        if (!line.empty()) lines.push_back(line);
    }
    return lines;
}

int run_cmd(const std::string& cmd) { return std::system(cmd.c_str()); }

/* The P0 recon probe reads the harness build artifact from the executable's
 * directory and the test-status marker from <repo>/build. The marker is a
 * real statement: it is written only after the fixture's baseline actually
 * compiles and its test exits 0. It carries no git_rev/lib binding, which the
 * probe reports as `:unbound` legacy green rather than a fabricated binding. */
bool baseline_is_green_and_marked(const fs::path& repo, const std::string& target,
                                 const std::string& test_src) {
    const fs::path bin = repo / "build" / "fixture_bin";
    std::error_code ec;
    fs::create_directories(bin.parent_path(), ec);
    const std::string compile = "g++ -std=c++23 -O2 '" + (repo / target).string() +
                                "' '" + (repo / test_src).string() + "' -o '" +
                                bin.string() + "'";
    if (run_cmd(compile) != 0) return false;
    if (run_cmd("'" + bin.string() + "'") != 0) return false;
    const fs::path exe_lib = fs::read_symlink("/proc/self/exe", ec).parent_path() / "libcyber_harness.so";
    if (!ec && fs::is_regular_file(exe_lib, ec)) {
        fs::remove(repo / "build" / "libcyber_harness.so", ec);
        ec.clear();
        fs::create_symlink(exe_lib, repo / "build" / "libcyber_harness.so", ec);
        if (ec) return false;
    }
    return write_file(repo / "build/test-status.json",
                      "{\"status\":\"pass\",\"passed\":true,\"rc\":0}\n");
}

/* A tiny real repository: git provenance, a target with one rule-matchable
 * body, and an oracle test that also prints the bench contract line. */
void make_seal_fixture(const fs::path& repo) {
    std::error_code ec;
    fs::remove_all(repo, ec);
    fs::create_directories(repo / "src", ec);
    fs::create_directories(repo / "tests", ec);

    write_file(repo / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.20)\n"
               "project(offline_rule CXX)\n"
               "add_executable(test_scale tests/test_scale.cpp src/scale.cpp)\n");
    write_file(repo / "src/scale.cpp",
               "#include <cstdint>\n"
               "int64_t scale(int64_t x) {\n"
               "    return x * 2;\n"
               "}\n");
    write_file(repo / "tests/test_scale.cpp",
               "#include <cstdint>\n"
               "#include <cstdio>\n"
               "int64_t scale(int64_t x);\n"
               "int main() {\n"
               "    if (scale(3) != 6) return 1;\n"
               "    if (scale(-4) != -8) return 2;\n"
               "    if (scale(0) != 0) return 3;\n"
               "    if (scale(21) != 42) return 4;\n"
               "    std::printf(\"metric_ns=100.0\\n\");\n"
               "    return 0;\n"
               "}\n");
    (void)baseline_is_green_and_marked(repo, "src/scale.cpp", "tests/test_scale.cpp");
    (void)run_cmd("git -C '" + repo.string() + "' init -q");
    (void)run_cmd("git -C '" + repo.string() + "' config user.name 'LaneB57'");
    (void)run_cmd("git -C '" + repo.string() + "' config user.email 'b57@localhost'");
    (void)run_cmd("git -C '" + repo.string() + "' add -A");
    (void)run_cmd("git -C '" + repo.string() + "' commit -q -m 'offline synth fixture'");
}

PipelineCycleOptions offline_options(const fs::path& repo, const fs::path& scratch) {
    PipelineCycleOptions o;
    o.target          = "src/scale.cpp";
    o.symbol          = "scale";
    o.plan_id         = "PLAN-B57";
    o.pillar          = "core";
    o.provider        = "offline";
    o.offline_synth   = true;
    o.allow_unsealed  = false;
    o.allow_no_oracle = false;
    o.db_path         = (scratch / "cycle.db").string();
    o.shm_path        = (scratch / "cycle.shm").string();
    o.repo_root       = repo.string();
    o.build_dir       = (repo / "build").string();
    o.compile_cmd     = "g++ -std=c++23 -O2 {SRC} " +
                        (repo / "tests/test_scale.cpp").string() + " -o {BIN}";
    o.test_cmd        = "{BIN}";
    o.bench_cmd       = "{BIN}";
    o.tost_bench_runs = 4;
    o.context_budget.usable_tokens = 32'768;
    return o;
}

/* 1 + 4: the offline path seals the deterministic candidate and contacts no
 * live model. */
void test_offline_synth_seals(const fs::path& base) {
    const fs::path repo = base / "seal_repo";
    const fs::path scratch = base / "seal_scratch";
    std::error_code ec;
    fs::remove_all(scratch, ec);
    fs::create_directories(scratch, ec);
    make_seal_fixture(repo);

    const fs::path key = base / "operator.key";
    write_file(key, std::string(32, 'K'));
    fs::permissions(key, fs::perms::owner_read | fs::perms::owner_write,
                    fs::perm_options::replace);
    const char* prior_key = std::getenv("CYBER_OPERATOR_KEY_FILE");
    const std::string prior = prior_key != nullptr ? prior_key : std::string();
    ::setenv("CYBER_OPERATOR_KEY_FILE", key.c_str(), 1);

    /* With a key configured a live provider COULD be reached; the offline
     * path must still record only offline attempts. */
    const char* prior_api = std::getenv("SUBQ_API_KEY");
    const std::string prior_api_value = prior_api != nullptr ? prior_api : std::string();
    ::setenv("SUBQ_API_KEY", "test-only-not-a-real-key", 1);

    PipelineCycleOptions o = offline_options(repo, scratch);
    cyber::pipeline::CycleResult res;
    const int rc = run_pipeline_cycle_once(o, "test_cyberd_offline_synth", &res);
    std::cout << "--- offline seal rc=" << rc << " error=" << res.error_message
              << " sealed=" << res.sealed << " ---\n";

    check(rc == 0, "offline synth: the daemon helper returns 0");
    check(res.sealed, "offline synth: the deterministic candidate sealed [" +
                          (res.error_message.empty() ? std::string("sealed")
                                                     : res.error_message) +
                          "]");

    bool offline_accepted = false;
    bool saw_live_attempt = false;
    for (const auto& a : res.synthesis_attempts) {
        if (a.provider == "offline" && a.outcome == "accepted") offline_accepted = true;
        if (a.provider.rfind("subq", 0) == 0 || a.provider.rfind("lmstudio", 0) == 0) {
            saw_live_attempt = true;
        }
    }
    check(offline_accepted, "offline synth: the accepted attempt is the offline proposer");
    check(!saw_live_attempt && !res.lmstudio_live_used,
          "offline synth: no live model was contacted (zero transport-backed attempts)");

    const auto& receipts = res.cycle_receipts;
    check(!receipts.empty() && receipts.back().phase == "P6" &&
              receipts.back().verdict == "MEASURED:seal-verified" &&
              receipts.back().producer_plane == "engine_a_sealer" &&
              receipts.back().judge_plane == "wal_eye_stop_verifier" &&
              receipts.back().producer_plane != receipts.back().judge_plane,
          "offline synth: the head receipt is P6/MEASURED:seal-verified with producer != judge");

    const fs::path ledger = repo / ".cyber" / "p6_independent_receipts.jsonl";
    const std::vector<std::string> lines = ledger_lines(ledger);
    check(!lines.empty() &&
              lines.back().find("|P6|engine_a_sealer|wal_eye_stop_verifier|") !=
                  std::string::npos,
          "offline synth: the private ledger's head line is the P6 seal");
    check(!lines.empty() &&
              lines.back().find("\"hmac_sha256_hex\":\"") != std::string::npos,
          "offline synth: the P6 ledger line is HMAC-signed");
    std::string verify_detail;
    const bool hmac_ok = cyber::pipeline::detail::verify_independent_receipt_ledger(
        ledger.string(), "independent_receipt_verifier", &verify_detail);
    check(hmac_ok && verify_detail.rfind("MEASURED:independent-replay:", 0) == 0,
          "offline synth: the independent judge verifies the HMAC chain [" +
              verify_detail + "]");

    if (prior_api_value.empty()) ::unsetenv("SUBQ_API_KEY");
    else ::setenv("SUBQ_API_KEY", prior_api_value.c_str(), 1);
    if (prior.empty()) ::unsetenv("CYBER_OPERATOR_KEY_FILE");
    else ::setenv("CYBER_OPERATOR_KEY_FILE", prior.c_str(), 1);
}

/* 5: the daemon's P5 adoption is the seal policy, and a Performance goal can
 * never be waived by mutation counts. The fixture's bench is flat, so a
 * semantics-preserving candidate shows no measurable improvement: the cycle
 * must end in the typed TOST refusal, never a seal. */
void test_performance_goal_refuses_without_improvement(const fs::path& base) {
    const fs::path repo = base / "perf_repo";
    const fs::path scratch = base / "perf_scratch";
    std::error_code ec;
    fs::remove_all(repo, ec);
    fs::remove_all(scratch, ec);
    fs::create_directories(scratch, ec);
    make_seal_fixture(repo);

    const fs::path key = base / "perf_operator.key";
    write_file(key, std::string(32, 'K'));
    fs::permissions(key, fs::perms::owner_read | fs::perms::owner_write,
                    fs::perm_options::replace);
    const char* prior_key = std::getenv("CYBER_OPERATOR_KEY_FILE");
    const std::string prior = prior_key != nullptr ? prior_key : std::string();
    ::setenv("CYBER_OPERATOR_KEY_FILE", key.c_str(), 1);

    PipelineCycleOptions o = offline_options(repo, scratch);
    o.plan_id = "PLAN-PERF"; /* classifies the goal as Performance */
    cyber::pipeline::CycleResult res;
    const int rc = run_pipeline_cycle_once(o, "test_cyberd_offline_synth", &res);
    std::cout << "--- performance refusal rc=" << rc << " error=" << res.error_message
              << " verdict=" << res.tost_decision.verdict << " ---\n";

    check(rc != 0, "performance goal: the daemon helper does not claim success");
    check(!res.sealed, "performance goal: a non-improving candidate is not sealed");
    check(res.tost_decision.goal_kind == cyber::metrology::GoalKind::Performance,
          "performance goal: the TOST decision records Performance");
    check(res.error_message.find("tost-not-adopted") != std::string::npos ||
              res.tost_decision.verdict.find("UNRESOLVED") != std::string::npos,
          "performance goal: the refusal is the typed TOST verdict [" + res.error_message +
              "]");
    check(res.seal_tost_waiver.empty(), "performance goal: no TOST waiver is claimed");

    if (prior.empty()) ::unsetenv("CYBER_OPERATOR_KEY_FILE");
    else ::setenv("CYBER_OPERATOR_KEY_FILE", prior.c_str(), 1);
}

/* 2: the baseline is valid, but the deterministic rule's rewrite is not
 * type-correct (Doubler has operator* but no operator+), so the candidate
 * fails the real compiler: typed rejection, no seal. */
void test_compile_failing_candidate_is_typed_no_seal(const fs::path& base) {
    const fs::path repo = base / "broken_repo";
    const fs::path scratch = base / "broken_scratch";
    std::error_code ec;
    fs::remove_all(repo, ec);
    fs::remove_all(scratch, ec);
    fs::create_directories(repo / "src", ec);
    fs::create_directories(repo / "tests", ec);
    fs::create_directories(scratch, ec);

    write_file(repo / "src/uses.cpp",
               "#include <cstdint>\n"
               "struct Doubler { int64_t v; };\n"
               "Doubler operator*(Doubler d, int) { return Doubler{d.v * 2}; }\n"
               "int64_t uses(Doubler d) {\n"
               "    return (d * 2).v;\n"
               "}\n");
    write_file(repo / "tests/test_uses.cpp",
               "#include <cstdint>\n"
               "struct Doubler { int64_t v; };\n"
               "Doubler operator*(Doubler d, int);\n"
               "int64_t uses(Doubler d);\n"
               "int main() { return uses(Doubler{3}) == 6 ? 0 : 1; }\n");
    /* The baseline really is green; only the proposed rewrite breaks it. */
    check(baseline_is_green_and_marked(repo, "src/uses.cpp", "tests/test_uses.cpp"),
          "compile-failing candidate: the fixture baseline compiles and passes");
    (void)run_cmd("git -C '" + repo.string() + "' init -q");
    (void)run_cmd("git -C '" + repo.string() + "' config user.name 'LaneB57'");
    (void)run_cmd("git -C '" + repo.string() + "' config user.email 'b57@localhost'");
    (void)run_cmd("git -C '" + repo.string() + "' add -A");
    (void)run_cmd("git -C '" + repo.string() + "' commit -q -m 'broken fixture'");

    PipelineCycleOptions o = offline_options(repo, scratch);
    o.target      = "src/uses.cpp";
    o.symbol      = "uses";
    o.compile_cmd = "g++ -std=c++23 -O2 {SRC} " +
                    (repo / "tests/test_uses.cpp").string() + " -o {BIN}";
    o.bench_cmd.clear();
    o.tost_bench_runs = 0;
    o.allow_no_oracle = true; /* keep the failure at the real compile gate */

    cyber::pipeline::CycleResult res;
    const int rc = run_pipeline_cycle_once(o, "test_cyberd_offline_synth", &res);
    std::cout << "--- broken candidate rc=" << rc << " error=" << res.error_message
              << " baseline=" << res.baseline.reason << " ---\n";
    (void)rc;
    check(!res.sealed, "compile-failing candidate: no seal");
    const std::string reason =
        !res.error_message.empty() ? res.error_message : res.baseline.reason;
    check(!reason.empty(), "compile-failing candidate: a typed reason is recorded [" +
                               reason + "]");
    check(reason.find("compile") != std::string::npos ||
              reason.find("REJECTED") != std::string::npos ||
              reason.rfind("RED", 0) == 0 || reason.rfind("NODATA:", 0) == 0,
          "compile-failing candidate: the reason is typed, not silent [" + reason + "]");

    const std::vector<std::string> lines =
        ledger_lines(repo / ".cyber" / "p6_independent_receipts.jsonl");
    bool any_p6_seal = false;
    for (const auto& l : lines) {
        if (l.find("|P6|") != std::string::npos) {
            any_p6_seal = true;
        }
    }
    check(!any_p6_seal, "compile-failing target: no P6 seal line was appended");
}

/* 3: a judge that shares the producer identity is refused as a hard error. */
void test_producer_is_judge_is_refused(const fs::path& base) {
    const fs::path dir = base / "producer_is_judge";
    std::error_code ec;
    fs::create_directories(dir, ec);

    cyber::pipeline::ReceiptChainEmitter emitter;
    std::vector<cyber::pipeline::ReceiptV2> chain;
    std::string err;
    const std::string hns = cyber::core::generate_hns_id();
    for (uint64_t seq = 1; seq <= 2; ++seq) {
        cyber::pipeline::ReceiptV2 r;
        r.lamport_seq      = seq;
        r.project_id       = "b57_producer_is_judge";
        r.git_rev          = std::string(40, 'a');
        r.hns_id           = hns;
        r.phase            = seq == 2 ? "P6" : "P5";
        r.producer_plane   = "engine_a_sealer";
        r.judge_plane      = "wal_eye_stop_verifier";
        r.producer_sha256  = std::string(64, 'b');
        r.verdict          = "MEASURED:seal-verified";
        const auto emitted = emitter.emit(std::move(r), &err);
        if (!emitted.has_value()) break;
        chain.push_back(*emitted);
    }
    check(chain.size() == 2, "producer==judge: a two-receipt chain was emitted [" + err + "]");

    std::string detail;
    const bool refused = !cyber::pipeline::detail::seal_receipt_chain_independent(
        chain, (dir / "producer_is_judge.jsonl").string(), "engine_a_sealer", true,
        &detail);
    check(refused && detail.find("PRODUCER_IS_JUDGE") != std::string::npos,
          "producer==judge: the judge is a hard refusal [" + detail + "]");
}

/* 4: WorkItem goal contract -> PipelineCycleOptions -> CycleRequest ->
 * classify_goal_kind. The WorkItem carries the statement/plan/plane from the
 * meta goal store; the pure transfer helper copies them and falls back to the
 * Goal when an older WorkItem has only goal_id. */
void test_work_contract_to_options() {
    cyber::meta::Goal g;
    g.id = "g-refactor";
    g.statement = "refactor scale preserving exact output";
    g.owning_plan = "07";
    g.master_plane = "L4";

    PipelineCycleOptions from_work;
    from_work.brief = "global brief";
    from_work.plan_id = "PLAN-001";
    cyber::meta::WorkItem w;
    w.id = "w1";
    w.goal_id = "g-refactor";
    w.statement = g.statement;
    w.owning_plan = g.owning_plan;
    w.master_plane = g.master_plane;
    apply_work_contract_to_options(w, {g}, from_work);
    check(from_work.goal == g.statement, "contract: WorkItem statement reaches options.goal");
    check(from_work.goal_id == "g-refactor", "contract: WorkItem goal_id reaches options");
    check(from_work.plan_id == "07", "contract: owning plan reaches options.plan_id");
    check(from_work.master_plane == "L4", "contract: master plane reaches options");
    check(from_work.brief.find("GOAL (g-refactor): " + g.statement) != std::string::npos,
          "contract: statement is still appended to the bounded brief");

    PipelineCycleOptions from_goal;
    cyber::meta::WorkItem bare;
    bare.id = "w2";
    bare.goal_id = "g-refactor";
    apply_work_contract_to_options(bare, {g}, from_goal);
    check(from_goal.goal == g.statement && from_goal.plan_id == "07" &&
              from_goal.master_plane == "L4",
          "contract: bare WorkItem falls back to the matching Goal");
}

/* 5: the daemon helper carries options.goal/plan_id into CycleRequest, where
 * classify_goal_kind selects Refactor (the goal statement, not the plan id,
 * decides) and the P4 receipt records the goal kind. */
void test_goal_statement_propagates(const fs::path& base) {
    const fs::path repo = base / "goal_repo";
    const fs::path scratch_dir_path = base / "goal_scratch";
    std::error_code ec;
    fs::remove_all(repo, ec);
    fs::remove_all(scratch_dir_path, ec);
    fs::create_directories(scratch_dir_path, ec);
    make_seal_fixture(repo);

    const fs::path key = base / "goal_operator.key";
    write_file(key, std::string(32, 'K'));
    fs::permissions(key, fs::perms::owner_read | fs::perms::owner_write,
                    fs::perm_options::replace);
    const char* prior_key = std::getenv("CYBER_OPERATOR_KEY_FILE");
    const std::string prior = prior_key != nullptr ? prior_key : std::string();
    ::setenv("CYBER_OPERATOR_KEY_FILE", key.c_str(), 1);

    PipelineCycleOptions o = offline_options(repo, scratch_dir_path);
    o.plan_id = "PLAN-001";
    o.goal = "refactor scale preserving exact output";
    o.goal_id = "g-refactor";
    o.master_plane = "L4";
    cyber::pipeline::CycleResult res;
    const int rc = run_pipeline_cycle_once(o, "test_cyberd_offline_synth", &res);
    std::cout << "--- goal propagation rc=" << rc << " error=" << res.error_message
              << " goal_kind=" << cyber::metrology::to_string(res.tost_decision.goal_kind)
              << " ---\n";
    check(res.tost_decision.goal_kind == cyber::metrology::GoalKind::Refactor,
          "propagation: goal statement drives cycle goal kind = Refactor");
    bool goal_kind_recorded = false;
    for (const auto& r : res.cycle_receipts) {
        for (const auto& m : r.metrics) {
            if (m.metric == "verify.goal_kind" && m.state == "refactor") {
                goal_kind_recorded = true;
            }
        }
    }
    check(goal_kind_recorded, "propagation: P5 receipt records verify.goal_kind=refactor");

    if (prior.empty()) ::unsetenv("CYBER_OPERATOR_KEY_FILE");
    else ::setenv("CYBER_OPERATOR_KEY_FILE", prior.c_str(), 1);
}

/* 6: harness config/runtime root is separated from an external --repo target
 * root. When the target repo has no config/providers.toml the resolver finds
 * the harness root (cwd or executable source root) instead of leaving the
 * provider registry empty. Explicit --harness-root always wins. */
void test_harness_root_resolution(const fs::path& base) {
    const fs::path repo = base / "hr_repo";
    const fs::path harness = base / "hr_harness";
    const fs::path cwd = base / "hr_cwd";
    const fs::path exe = base / "hr_exe";
    const fs::path bare = base / "hr_bare";
    const fs::path empty_exe = base / "hr_empty_exe";
    std::error_code ec;
    for (const fs::path& d : {repo, harness, cwd, exe, bare, empty_exe}) {
        fs::remove_all(d, ec);
        fs::create_directories(d, ec);
    }
    const std::string provider_toml =
        "[[provider]]\n"
        "name = \"mock\"\n"
        "kind = \"openai_compatible\"\n"
        "base_url = \"http://127.0.0.1:9/v1\"\n"
        "api_key_env = \"HR_TEST_KEY\"\n"
        "model_ids = [\"mock-model\"]\n"
        "context_window_tokens = 8192\n"
        "priority = 10\n"
        "enabled = true\n";
    write_file(harness / "config" / "providers.toml", provider_toml);

    check(resolve_harness_root(repo.string(), "", cwd.string(), harness.string()) ==
              harness.string(),
          "harness root: repo without config resolves to executable source root");
    write_file(cwd / "config" / "providers.toml", provider_toml);
    check(resolve_harness_root(repo.string(), "", cwd.string(), harness.string()) ==
              cwd.string(),
          "harness root: cwd config is preferred before executable root");
    check(resolve_harness_root(repo.string(), exe.string(), cwd.string(),
                               harness.string()) == exe.string(),
          "harness root: explicit --harness-root wins");
    write_file(repo / "config" / "providers.toml", provider_toml);
    check(resolve_harness_root(repo.string(), "", cwd.string(), harness.string()) ==
              repo.string(),
          "harness root: target repo with config preserves default behaviour");

    check(resolve_harness_root(bare.string(), "", "", empty_exe.string()) ==
              bare.string(),
          "harness root: no config anywhere falls back to repo for typed NODATA");

    const std::string resolved =
        resolve_harness_root(repo.string(), harness.string(), cwd.string(), exe.string());
    cyber::fleet::ProviderRegistry reg;
    cyber::ctxm::LimitRegistry limits;
    std::string err;
    check(reg.load(provider_config_path(resolved), &err, &limits) &&
              !reg.providers().empty(),
          "harness root: provider config loads from the resolved harness root [" + err + "]");
}

/* 7: the shared oracle options builder roots relative targets at the external
 * target repo, and a meta run configured with those options dispatches a TSV
 * goal from that repo instead of parking it on NODATA:no-oracle. */
void test_meta_oracle_options_target_root(const fs::path& base) {
    const fs::path repo = base / "oracle_ext_repo";
    const fs::path scratch = base / "oracle_ext_scratch";
    std::error_code ec;
    fs::remove_all(repo, ec);
    fs::remove_all(scratch, ec);
    fs::create_directories(repo / "src", ec);
    fs::create_directories(repo / "tests", ec);
    fs::create_directories(scratch, ec);
    write_file(repo / "src" / "targets.cpp",
               "int covered_fn(int x) { return x + 1; }\n");
    write_file(repo / "tests" / "test_targets.cpp",
               "int covered_fn(int x);\n"
               "int main() { return covered_fn(1) == 2 ? 0 : 1; }\n");

    const fs::path exe_dir = fs::read_symlink("/proc/self/exe", ec).parent_path();
    const std::string build_dir = exe_dir.empty() ? std::string("build") : exe_dir.string();
    const cyber::oracle::OracleOptions opt =
        build_target_oracle_options(repo.string(), build_dir);
    check(fs::weakly_canonical(fs::path(opt.repo_root)) == fs::weakly_canonical(repo),
          "oracle options: repo_root is the target repo root");
    check(opt.tests_dir == "tests", "oracle options: tests_dir is tests");
    check(opt.build_dir == build_dir, "oracle options: build_dir is preserved");
    check(opt.compile_flags.find((fs::path(opt.repo_root) / "include").string()) !=
              std::string::npos,
          "oracle options: compile flags include the target repo include path");
    check(fs::path(opt.scratch_dir) ==
              fs::path(opt.repo_root) / ".cyber" / "oracle",
          "oracle options: scratch is rooted under the target repo");
    check(opt.corpus_cases == 1024, "oracle options: corpus_cases is 1024");

    const fs::path tsv = base / "oracle_ext_goals.tsv";
    write_file(tsv,
               "g-ext\tL4\t07\tsrc/targets.cpp\tcovered_fn\tdo the work\t"
               "make\tmake test\tmake bench\n");
    const std::string store_path = (scratch / "goals.db").string();
    cyber::meta::GoalStore store(store_path);
    std::string err;
    check(store.open(&err), "oracle ext: goal store opens");
    check(store.import_tsv(tsv.string(), &err, repo.string(), ""),
          "oracle ext: TSV imports relative to target repo [" + err + "]");
    cyber::meta::WorldState state;
    check(store.load(state, &err), "oracle ext: goal loads");
    check(state.goals.size() == 1 && state.queue.size() == 1,
          "oracle ext: one goal and one work item queued");
    cyber::meta::MetaOrchestrator orch;
    orch.set_oracle_options(opt);
    bool ran = false;
    const cyber::meta::MetaDecision d = orch.run_once(
        state,
        [&](const cyber::meta::WorkItem& w) {
            ran = true;
            check(w.goal_id == "g-ext", "oracle ext: runner sees the imported goal");
            cyber::meta::MetaCycleOutcome out;
            out.sealed = true;
            out.receipt_sha = "ext-receipt";
            out.reason = "sealed";
            return out;
        },
        {}, nullptr, 800);
    const std::string park_reason =
        state.goals.empty() ? std::string("no-goal") : state.goals[0].park_reason;
    check(!state.goals.empty() &&
              (park_reason.empty() || park_reason == "sealed"),
          "oracle ext: meta does not park the external-repo goal [" + park_reason + "]");
    check(ran && d.action == cyber::meta::MetaAction::Dispatch,
          "oracle ext: meta dispatches the goal instead of parking it");
    (void)store.close();
}

} // namespace

int main() {
    test_support::ScratchRoot scratch;
    const fs::path base = scratch.path() / "cyberd_offline_synth_test";
    std::error_code ec;
    fs::remove_all(base, ec);
    fs::create_directories(base, ec);

    test_offline_synth_seals(base);
    test_performance_goal_refuses_without_improvement(base);
    test_compile_failing_candidate_is_typed_no_seal(base);
    test_producer_is_judge_is_refused(base);
    test_work_contract_to_options();
    test_goal_statement_propagates(base);
    test_harness_root_resolution(base);
    test_meta_oracle_options_target_root(base);

    std::cout << "test_cyberd_offline_synth: pass=" << g_pass << " fail=" << g_fail
              << "\n";
    return g_fail == 0 ? 0 : 1;
}
