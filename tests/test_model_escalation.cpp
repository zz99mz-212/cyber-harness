#include "cyber/meta_orchestrator.hpp"
#include "cyber/model_escalation.hpp"

#include <unistd.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using cyber::meta::CatalogModel;
using cyber::meta::EscalationConfig;
using cyber::meta::EscalationEntry;
using cyber::meta::Goal;
using cyber::meta::GoalState;
using cyber::meta::MetaAction;
using cyber::meta::MetaCycleOutcome;
using cyber::meta::MetaDecision;
using cyber::meta::MetaOrchestrator;
using cyber::meta::WorkItem;
using cyber::meta::WorkState;
using cyber::meta::WorldState;

namespace {

int g_fail = 0;
int g_checks = 0;

#define CHECK(cond)                                                   \
    do {                                                              \
        ++g_checks;                                                   \
        if (!(cond)) {                                                \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n"; \
            ++g_fail;                                                 \
        }                                                             \
    } while (0)

fs::path scratch_dir(const std::string& name) {
    const fs::path dir = fs::temp_directory_path() /
                         ("cyber_model_escalation_" + name + "_" +
                          std::to_string(static_cast<long long>(::getpid())));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

void write_file(const fs::path& p, const std::string& text) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out << text;
}

WorkItem item(std::string id, std::string goal_id, WorkState st) {
    WorkItem w;
    w.id = std::move(id);
    w.goal_id = std::move(goal_id);
    w.state = st;
    w.statement = "do " + w.id;
    w.owning_plan = "02";
    w.master_plane = "L2";
    return w;
}

Goal goal(std::string id) {
    Goal g;
    g.id = std::move(id);
    g.statement = "do " + g.id;
    g.owning_plan = "02";
    g.master_plane = "L2";
    g.compile_cmd = "make";
    g.test_cmd = "make test";
    g.bench_cmd = "make bench";
    return g;
}

void test_catalog_and_selection() {
    const fs::path dir = scratch_dir("catalog");
    const fs::path path = dir / "models.tsv";
    write_file(path,
               "# comment\n"
               "small\tcyber_llama\t10\t100000\tsmall\n"
               "qwen\tcyber_llama\t50\t80000\tmain\n"
               "mid_ctx\tcyber_llama\t60\t4096\tsmall ctx\n"
               "next\tcyber_llama\t70\t90000\tnext rung\n"
               "top\tcyber_llama\t90\t90000\tlast rung\n");
    std::vector<CatalogModel> catalog;
    std::string err;
    CHECK(cyber::meta::load_model_catalog(path.string(), &catalog, &err));
    CHECK(err.empty());
    CHECK(catalog.size() == 5);
    CHECK(catalog[1].name == "qwen" && catalog[1].rank == 50 &&
          catalog[1].context_tokens == 80000);

    std::string nodata;
    CHECK(cyber::meta::select_next_catalog_model(catalog, "qwen", 50000, &nodata) ==
          "next");
    CHECK(nodata.empty());
    /* Lowest rank above current that fits: mid_ctx at 60 when context allows. */
    CHECK(cyber::meta::select_next_catalog_model(catalog, "qwen", 1000, &nodata) ==
          "mid_ctx");
    CHECK(cyber::meta::select_next_catalog_model(catalog, "top", 1000, &nodata).empty());
    CHECK(nodata == "NODATA:no-better-catalog-model:top");
    CHECK(cyber::meta::select_next_catalog_model(catalog, "ghost", 1000, &nodata).empty());
    CHECK(nodata == "NODATA:model-not-in-catalog:ghost");
    CHECK(cyber::meta::select_next_catalog_model(catalog, "", 1000, &nodata).empty());
    CHECK(nodata == "NODATA:current-model-unset");

    /* Long-context escalation never selects a slow partial-offload rung. */
    {
        const fs::path slow_path = dir / "slow.tsv";
        write_file(slow_path,
                   "fast\tcyber_llama\t50\t90000\tfast base\tcode\n"
                   "slow_rung\tcyber_llama\t70\t90000\tslow rung\tslow,architecture\n"
                   "next_fast\tcyber_llama\t80\t90000\tnext fast\tcode\n");
        std::vector<CatalogModel> slow_catalog;
        CHECK(cyber::meta::load_model_catalog(slow_path.string(), &slow_catalog, &err));
        CHECK(cyber::meta::select_next_catalog_model(slow_catalog, "fast", 50000, &nodata) ==
              "next_fast");
        CHECK(cyber::meta::select_next_catalog_model(slow_catalog, "fast", 1000, &nodata) ==
              "slow_rung");
    }

    /* Optional 6th column carries comma-separated roles with trimmed tokens;
     * 4/5-column rows keep roles empty. */
    const fs::path roles_path = dir / "roles.tsv";
    write_file(roles_path,
               "four\tcyber_llama\t10\t100000\n"
               "five\tcyber_llama\t20\t100000\tnotes only\n"
               "six\tcyber_llama\t30\t128000\tcode writer\t code , repair , fast \n");
    std::vector<CatalogModel> roles_catalog;
    CHECK(cyber::meta::load_model_catalog(roles_path.string(), &roles_catalog, &err));
    CHECK(err.empty());
    CHECK(roles_catalog.size() == 3);
    if (roles_catalog.size() == 3) {
        CHECK(roles_catalog[0].roles.empty());
        CHECK(roles_catalog[1].roles.empty());
        CHECK(roles_catalog[1].notes == "notes only");
        CHECK(roles_catalog[2].notes == "code writer");
        CHECK(roles_catalog[2].roles.size() == 3);
        if (roles_catalog[2].roles.size() == 3) {
            CHECK(roles_catalog[2].roles[0] == "code");
            CHECK(roles_catalog[2].roles[1] == "repair");
            CHECK(roles_catalog[2].roles[2] == "fast");
        }
    }

    /* Missing and malformed catalogs are typed, never silently empty. */
    CHECK(!cyber::meta::load_model_catalog((dir / "missing.tsv").string(), &catalog, &err));
    CHECK(err.rfind("NODATA:model-catalog-unavailable:", 0) == 0);
    const fs::path bad = dir / "bad.tsv";
    write_file(bad, "only-two-cols\tcyber_llama\n");
    CHECK(!cyber::meta::load_model_catalog(bad.string(), &catalog, &err));
    CHECK(err.rfind("NODATA:model-catalog-malformed:line=1", 0) == 0);
}

void test_queue_roundtrip() {
    const fs::path dir = scratch_dir("queue");
    const fs::path path = dir / "escalations.tsv";
    std::vector<EscalationEntry> entries;
    std::string err;
    /* Missing queue is an empty queue, not an error. */
    CHECK(cyber::meta::load_escalation_queue(path.string(), &entries, &err));
    CHECK(entries.empty());

    EscalationEntry e;
    e.id = "g1|w1";
    e.goal_id = "g1";
    e.work_id = "w1";
    e.target_file = "src/control/meta_orchestrator.cpp";
    e.target_symbol = "MetaOrchestrator::run_once";
    e.statement = "line1\nline2\twith tab \\ backslash";
    e.owning_plan = "02";
    e.master_plane = "L2";
    e.compile_cmd = "make";
    e.test_cmd = "make test";
    e.bench_cmd = "make bench";
    e.status = "claimed";
    e.current_model = "qwen";
    e.requested_model = "better";
    e.reason = "attempts-exhausted: rate=0.42\t[n=7]";
    e.receipt_sha = "deadbeef";
    e.attempts = 5;
    e.created_ns = 100;
    e.updated_ns = 200;
    entries.push_back(e);
    CHECK(cyber::meta::save_escalation_queue(path.string(), entries, &err));
    std::vector<EscalationEntry> loaded;
    CHECK(cyber::meta::load_escalation_queue(path.string(), &loaded, &err));
    CHECK(loaded.size() == 1);
    if (!loaded.empty()) {
        CHECK(loaded[0].id == e.id && loaded[0].goal_id == e.goal_id &&
              loaded[0].work_id == e.work_id);
        CHECK(loaded[0].statement == e.statement);
        CHECK(loaded[0].reason == e.reason);
        CHECK(loaded[0].status == "claimed" &&
              loaded[0].current_model == "qwen" &&
              loaded[0].requested_model == "better");
        CHECK(loaded[0].receipt_sha == "deadbeef" && loaded[0].attempts == 5 &&
              loaded[0].created_ns == 100 && loaded[0].updated_ns == 200);
    }
    const fs::path bad = dir / "bad.tsv";
    write_file(bad, "too\tfew\n");
    CHECK(!cyber::meta::load_escalation_queue(bad.string(), &loaded, &err));
    CHECK(err.rfind("NODATA:escalation-queue-malformed:line=1", 0) == 0);
}

EscalationConfig enabled_config(const fs::path& dir, const std::string& catalog_text) {
    const fs::path catalog = dir / "catalog.tsv";
    write_file(catalog, catalog_text);
    EscalationConfig cfg;
    cfg.enabled = true;
    cfg.catalog_path = catalog.string();
    cfg.queue_path = (dir / "escalations.tsv").string();
    cfg.current_model = "qwen";
    cfg.min_context_tokens = 10000;
    return cfg;
}

void test_escalation_requeue_and_seal() {
    const fs::path dir = scratch_dir("flow");
    const EscalationConfig cfg = enabled_config(
        dir, "qwen\tcyber_llama\t50\t80000\nbetter\tcyber_llama\t60\t80000\tbetter\n");
    MetaOrchestrator o;
    std::string err;
    CHECK(o.set_escalation_config(cfg, &err));

    WorldState s;
    s.goals = {goal("g1")};
    WorkItem w = item("w1", "g1", WorkState::FailedNodata);
    w.attempts = 5;
    w.last_reason = "T4_CLAIM_SYNTH_REJECTED";
    s.queue = {w};

    bool runner_called = false;
    const MetaDecision d1 = o.run_once(s, [&](const WorkItem&) {
        runner_called = true;
        return MetaCycleOutcome{};
    });
    CHECK(!runner_called);
    CHECK(d1.action == MetaAction::Escalate);
    CHECK(d1.reason.rfind("escalated-model:better:from=qwen:", 0) == 0);
    CHECK(s.queue.size() == 1);
    CHECK(s.queue[0].state == WorkState::Pending);
    CHECK(s.queue[0].model_override == "better");
    CHECK(s.queue[0].attempts == 0);
    CHECK(s.queue[0].repeated_failures == 0);
    CHECK(!s.goals[0].parked && s.goals[0].state == GoalState::Active);
    std::vector<EscalationEntry> entries;
    CHECK(cyber::meta::load_escalation_queue(cfg.queue_path, &entries, &err));
    CHECK(entries.size() == 1);
    if (!entries.empty()) {
        CHECK(entries[0].status == "claimed");
        CHECK(entries[0].current_model == "qwen");
        CHECK(entries[0].requested_model == "better");
        CHECK(entries[0].attempts == 5);
        CHECK(entries[0].reason.find("attempts-exhausted") != std::string::npos);
    }

    std::string ran_model = "NONE";
    const MetaDecision d2 = o.run_once(s, [&](const WorkItem& snapshot) {
        ran_model = snapshot.model_override;
        MetaCycleOutcome out;
        out.sealed = true;
        out.receipt_sha = "receipt-abc123";
        out.reason = "sealed";
        return out;
    });
    CHECK(ran_model == "better");
    CHECK(d2.action == MetaAction::Dispatch);
    CHECK(d2.closure);
    CHECK(s.queue[0].state == WorkState::Sealed);
    CHECK(s.goals[0].state == GoalState::Retired);
    CHECK(s.goals[0].receipt_sha == "receipt-abc123");

    /* The next cycle observes the sealed outcome and closes the queue entry. */
    (void)o.run_once(s, [&](const WorkItem&) {
        MetaCycleOutcome out;
        out.sealed = true;
        out.receipt_sha = "receipt-abc123";
        return out;
    });
    CHECK(cyber::meta::load_escalation_queue(cfg.queue_path, &entries, &err));
    CHECK(entries.size() == 1);
    if (!entries.empty()) {
        CHECK(entries[0].status == "sealed");
        CHECK(entries[0].requested_model == "better");
        CHECK(entries[0].receipt_sha == "receipt-abc123");
    }
}

void test_exhausted_queue_promotes_on_catalog_update() {
    const fs::path dir = scratch_dir("promote");
    EscalationConfig cfg = enabled_config(dir, "qwen\tcyber_llama\t50\t80000\n");
    MetaOrchestrator o;
    std::string err;
    CHECK(o.set_escalation_config(cfg, &err));

    WorldState s;
    s.goals = {goal("g1")};
    WorkItem w = item("w1", "g1", WorkState::FailedNodata);
    w.attempts = 5;
    w.last_reason = "T4_CLAIM_SYNTH_REJECTED";
    s.queue = {w};

    const MetaDecision d1 = o.run_once(s, [](const WorkItem&) {
        return MetaCycleOutcome{};
    });
    CHECK(d1.action == MetaAction::Escalate);
    CHECK(d1.reason.find("NODATA:no-better-catalog-model:qwen") != std::string::npos);
    CHECK(s.queue[0].state == WorkState::Escalated);
    CHECK(s.queue[0].model_override.empty());
    CHECK(s.goals[0].parked);
    CHECK(s.goals[0].park_reason.find("escalation-queued:") == 0);
    std::vector<EscalationEntry> entries;
    CHECK(cyber::meta::load_escalation_queue(cfg.queue_path, &entries, &err));
    CHECK(entries.size() == 1);
    if (!entries.empty()) {
        CHECK(entries[0].status == "exhausted");
        CHECK(entries[0].requested_model.empty());
        CHECK(entries[0].current_model == "qwen");
    }

    /* Operator adds a stronger rung and the restarted orchestrator loads the
     * queue: the exhausted entry promotes and the work runs on the new model. */
    write_file(cfg.catalog_path,
               "qwen\tcyber_llama\t50\t80000\nstronger\tcyber_llama\t60\t90000\n");
    MetaOrchestrator o2;
    CHECK(o2.set_escalation_config(cfg, &err));
    CHECK(o2.escalations().size() == 1);
    std::string ran_model = "NONE";
    const MetaDecision d2 = o2.run_once(s, [&](const WorkItem& snapshot) {
        ran_model = snapshot.model_override;
        MetaCycleOutcome out;
        out.sealed = true;
        out.receipt_sha = "receipt-promoted";
        out.reason = "sealed";
        return out;
    });
    CHECK(ran_model == "stronger");
    CHECK(d2.action == MetaAction::Dispatch);
    CHECK(s.queue[0].state == WorkState::Sealed);
    CHECK(s.goals[0].state == GoalState::Retired);
    CHECK(cyber::meta::load_escalation_queue(cfg.queue_path, &entries, &err));
    CHECK(entries.size() == 1 && entries[0].status == "claimed" &&
          entries[0].requested_model == "stronger");
}

void test_rights_denial_not_escalated() {
    const fs::path dir = scratch_dir("rights");
    const EscalationConfig cfg = enabled_config(
        dir, "qwen\tcyber_llama\t50\t80000\nbetter\tcyber_llama\t60\t80000\n");
    MetaOrchestrator o;
    std::string err;
    CHECK(o.set_escalation_config(cfg, &err));
    WorldState s;
    s.goals = {goal("g1")};
    WorkItem w = item("w1", "g1", WorkState::FailedNodata);
    w.attempts = 1;
    w.last_reason = "RIGHTS_DENIED:unknown-license";
    s.queue = {w};
    const MetaDecision d = o.run_once(s, [](const WorkItem&) {
        return MetaCycleOutcome{};
    });
    CHECK(d.action == MetaAction::Abandon);
    CHECK(s.queue[0].state == WorkState::Abandoned);
    CHECK(s.queue[0].model_override.empty());
    CHECK(o.escalations().empty());
}

void test_cloud_fallback_is_sparse_and_local_first() {
    const fs::path dir = scratch_dir("cloud");
    EscalationConfig cfg = enabled_config(dir, "qwen\tcyber_llama\t50\t80000\n");
    cfg.cloud_fallback_enabled = true;
    cfg.cloud_fallback_credentials_available = true;
    cfg.cloud_fallback_provider = "opencode-go";
    cfg.cloud_fallback_model = "deepseek-v4.1-flash";
    cfg.cloud_max_active = 1;
    cfg.cloud_max_total = 2;

    MetaOrchestrator o;
    std::string err;
    CHECK(o.set_escalation_config(cfg, &err));

    WorldState s;
    s.goals = {goal("g1")};
    WorkItem w1 = item("w1", "g1", WorkState::FailedNodata);
    w1.attempts = 5;
    w1.last_reason = "T4_CLAIM_SYNTH_REJECTED";
    s.queue = {w1};

    /* Local ladder exhausted (qwen is the only rung) and a credential is
     * available -> cloud fallback is queued sparingly with a typed reason. */
    const MetaDecision d1 = o.run_once(s, [](const WorkItem&) {
        return MetaCycleOutcome{};
    });
    CHECK(d1.action == MetaAction::Escalate);
    CHECK(d1.reason.rfind(
              "escalated-cloud:opencode-go/deepseek-v4.1-flash:from=qwen:", 0) == 0);
    CHECK(s.queue[0].state == WorkState::Pending);
    CHECK(s.queue[0].model_override == "deepseek-v4.1-flash");
    std::vector<EscalationEntry> entries;
    CHECK(cyber::meta::load_escalation_queue(cfg.queue_path, &entries, &err));
    CHECK(entries.size() == 1);
    if (!entries.empty()) {
        CHECK(entries[0].status == "claimed");
        CHECK(entries[0].requested_model == "deepseek-v4.1-flash");
        CHECK(entries[0].reason.rfind("cloud-fallback:", 0) == 0);
    }

    /* Seal the first cloud-assisted work item. */
    (void)o.run_once(s, [&](const WorkItem&) {
        MetaCycleOutcome out;
        out.sealed = true;
        out.receipt_sha = "cloud-receipt-1";
        out.reason = "sealed";
        return out;
    });
    (void)o.run_once(s, [](const WorkItem&) { return MetaCycleOutcome{}; });

    /* A second failed work item may use the second (last) cloud slot. */
    s.goals.push_back(goal("g2"));
    WorkItem w2 = item("w2", "g2", WorkState::FailedNodata);
    w2.attempts = 5;
    w2.last_reason = "T4_CLAIM_SYNTH_REJECTED";
    s.queue.push_back(w2);
    const MetaDecision d2 = o.run_once(s, [](const WorkItem&) { return MetaCycleOutcome{}; });
    CHECK(d2.action == MetaAction::Escalate);
    CHECK(d2.reason.rfind("escalated-cloud:opencode-go/deepseek-v4.1-flash:", 0) == 0);
    (void)o.run_once(s, [&](const WorkItem&) {
        MetaCycleOutcome out;
        out.sealed = true;
        out.receipt_sha = "cloud-receipt-2";
        out.reason = "sealed";
        return out;
    });
    (void)o.run_once(s, [](const WorkItem&) { return MetaCycleOutcome{}; });

    /* Third work item: cloud total cap is reached -> typed exhausted, no
     * further cloud call. */
    s.goals.push_back(goal("g3"));
    WorkItem w3 = item("w3", "g3", WorkState::FailedNodata);
    w3.attempts = 5;
    w3.last_reason = "T4_CLAIM_SYNTH_REJECTED";
    s.queue.push_back(w3);
    const MetaDecision d3 = o.run_once(s, [](const WorkItem&) { return MetaCycleOutcome{}; });
    CHECK(d3.action == MetaAction::Escalate);
    CHECK(d3.reason.find("escalated-cloud:") == std::string::npos);
    CHECK(d3.reason.find("NODATA:no-better-catalog-model:qwen") != std::string::npos);

    /* Without a credential the same local exhaustion never selects cloud. */
    EscalationConfig no_cred = enabled_config(scratch_dir("cloud_nocred"),
                                               "qwen\tcyber_llama\t50\t80000\n");
    no_cred.cloud_fallback_enabled = true;
    no_cred.cloud_fallback_credentials_available = false;
    MetaOrchestrator o2;
    CHECK(o2.set_escalation_config(no_cred, &err));
    WorldState s2;
    s2.goals = {goal("g4")};
    WorkItem w4 = item("w4", "g4", WorkState::FailedNodata);
    w4.attempts = 5;
    w4.last_reason = "T4_CLAIM_SYNTH_REJECTED";
    s2.queue = {w4};
    const MetaDecision d4 = o2.run_once(s2, [](const WorkItem&) { return MetaCycleOutcome{}; });
    CHECK(d4.action == MetaAction::Escalate);
    CHECK(d4.reason.find("escalated-cloud:") == std::string::npos);
    CHECK(d4.reason.find("NODATA:no-better-catalog-model:qwen") != std::string::npos);
}

void test_missing_catalog_keeps_legacy_policy() {
    const fs::path dir = scratch_dir("nocatalog");
    EscalationConfig cfg;
    cfg.enabled = true;
    cfg.catalog_path = (dir / "missing.tsv").string();
    cfg.queue_path = (dir / "escalations.tsv").string();
    cfg.current_model = "qwen";
    MetaOrchestrator o;
    std::string err;
    CHECK(!o.set_escalation_config(cfg, &err));
    CHECK(err.rfind("NODATA:model-catalog-unavailable:", 0) == 0);
    CHECK(!o.escalation_config().enabled);

    WorldState s;
    s.goals = {goal("g1")};
    WorkItem w = item("w1", "g1", WorkState::FailedNodata);
    w.attempts = 5;
    w.last_reason = "T4_CLAIM_SYNTH_REJECTED";
    s.queue = {w};
    const MetaDecision d = o.run_once(s, [](const WorkItem&) {
        return MetaCycleOutcome{};
    });
    CHECK(d.action == MetaAction::Abandon);
    CHECK(d.reason.rfind("attempts-exhausted", 0) == 0);
    CHECK(s.queue[0].state == WorkState::Abandoned);
}

void test_conductor_dag_escalates_failed_nodes() {
    const fs::path dir = scratch_dir("conductor");
    const EscalationConfig cfg = enabled_config(
        dir, "qwen\tcyber_llama\t50\t80000\nbetter\tcyber_llama\t60\t80000\tbetter\n");
    MetaOrchestrator o;
    std::string err;
    CHECK(o.set_escalation_config(cfg, &err));

    cyber::meta::ConductorDagLimits limits;
    limits.max_nodes = 8;
    limits.max_parallel = 1;
    o.set_conductor_dag(true, (dir / "conductor.db").string(), limits);

    WorldState s;
    s.goals = {goal("g1")};
    s.queue = {item("w1", "g1", WorkState::Pending)};

    std::vector<std::string> models_seen;
    const MetaDecision d = o.run_once(s, [&](const WorkItem& snapshot) {
        models_seen.push_back(snapshot.model_override);
        MetaCycleOutcome out;
        if (snapshot.model_override == "better") {
            out.sealed = true;
            out.receipt_sha = "conductor-receipt-1";
            out.reason = "sealed";
        } else {
            out.reason = "RED:MUTATION_BELOW_85PCT";
        }
        return out;
    });
    CHECK(d.reason.rfind("conductor-dag", 0) == 0);
    CHECK(models_seen.size() >= 2);
    CHECK(models_seen.size() >= 2 && models_seen[0].empty());
    CHECK(models_seen.size() >= 2 && models_seen[1] == "better");
    CHECK(s.queue[0].state == WorkState::Sealed);
    std::vector<EscalationEntry> entries;
    CHECK(cyber::meta::load_escalation_queue(cfg.queue_path, &entries, &err));
    CHECK(entries.size() == 1);
    if (!entries.empty()) {
        CHECK(entries[0].status == "claimed");
        CHECK(entries[0].requested_model == "better");
    }

    /* A non-model-fixable failure (unresolvable oracle) never consumes an
     * escalation rung or promotes onto another model. */
    const fs::path dir2 = scratch_dir("conductor_no_oracle");
    const EscalationConfig cfg2 = enabled_config(
        dir2, "qwen\tcyber_llama\t50\t80000\nbetter\tcyber_llama\t60\t80000\tbetter\n");
    MetaOrchestrator o2;
    CHECK(o2.set_escalation_config(cfg2, &err));
    o2.set_conductor_dag(true, (dir2 / "conductor.db").string(), limits);
    WorldState s2;
    s2.goals = {goal("g2")};
    s2.queue = {item("w2", "g2", WorkState::Pending)};
    std::vector<std::string> models2;
    (void)o2.run_once(s2, [&](const WorkItem& snapshot) {
        models2.push_back(snapshot.model_override);
        MetaCycleOutcome out;
        out.reason = "NODATA:no-oracle:SomeTarget";
        return out;
    });
    const bool any_override =
        std::any_of(models2.begin(), models2.end(),
                    [](const std::string& m) { return !m.empty(); });
    CHECK(!any_override);
    CHECK(o2.escalations().empty());
}

} // namespace

int main() {
    test_catalog_and_selection();
    test_queue_roundtrip();
    test_escalation_requeue_and_seal();
    test_exhausted_queue_promotes_on_catalog_update();
    test_cloud_fallback_is_sparse_and_local_first();
    test_rights_denial_not_escalated();
    test_missing_catalog_keeps_legacy_policy();
    test_conductor_dag_escalates_failed_nodes();
    std::cout << "test_model_escalation checks=" << g_checks << " fail=" << g_fail
              << "\n";
    return g_fail == 0 ? 0 : 1;
}
