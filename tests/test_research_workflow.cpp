#include "cyber/research_workflow.hpp"
#include "cyber/session_bus.hpp"
#include "cyber/theory_space.hpp"
#include "cyber/universal_memory.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <iostream>
#include <map>
#include <string>
#include <vector>

namespace {

int g_fail = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";    \
            ++g_fail;                                                   \
        }                                                               \
    } while (0)

void cleanup(const std::string& path) {
    std::remove(path.c_str());
    std::remove((path + "-wal").c_str());
    std::remove((path + "-shm").c_str());
}

/* One per-process root shared by every case in this binary. */
std::string scratch(const std::string& name) {
    static const test_support::ScratchRoot root;
    return (root.path() / name).string();
}

bool contains(const std::vector<std::string>& hay, const std::string& needle) {
    return std::find(hay.begin(), hay.end(), needle) != hay.end();
}

const cyber::research::ResearchArtifact* find_artifact(
    const cyber::research::ResearchReport& report, const std::string& hypothesis_id) {
    for (const auto& a : report.artifacts) {
        if (a.hypothesis_id == hypothesis_id) return &a;
    }
    return nullptr;
}

const cyber::umem::SolvedUnit* find_unit(const std::vector<cyber::umem::SolvedUnit>& units,
                                         const std::string& project) {
    for (const auto& u : units) {
        if (u.project == project) return &u;
    }
    return nullptr;
}

/* A deterministic fake research fixture: h1 is SUPPORTED by the verifier, h2 is
 * REFUTED. The hooks are stateless so they are safe to run concurrently. */
cyber::research::Hooks make_hooks(cyber::umem::UniversalMemory* memory, bool with_experiment,
                                 bool with_verify) {
    cyber::research::Hooks hooks;
    hooks.memory = memory;

    hooks.hypothesize = [](const cyber::research::ResearchQuestion& q) {
        std::vector<cyber::invent::InventionSeed> seeds;
        cyber::invent::InventionSeed h1;
        h1.id        = "h1";
        h1.title     = "energy cap on the arena";
        h1.mechanism = "cap the bump arena at the working set";
        h1.source    = "question:" + q.id;
        h1.kind      = cyber::invent::CampaignKind::Memory;
        seeds.push_back(h1);

        cyber::invent::InventionSeed h2;
        h2.id        = "h2";
        h2.title     = "lock contention in the WAL";
        h2.mechanism = "shard the single writer";
        h2.source    = "question:" + q.id;
        h2.kind      = cyber::invent::CampaignKind::Kernel;
        seeds.push_back(h2);
        return seeds;
    };

    if (with_experiment) {
        hooks.experiment = [](const cyber::tour::Hypothesis& hyp) {
            cyber::tour::PrototypeResult r;
            r.ok               = true;
            r.primary_metric   = hyp.id == "h1" ? 2.0 : 1.0;
            r.secondary_metric = hyp.id == "h1" ? 8.0 : 16.0;
            r.artifact_sha     = "artifact-" + hyp.id;
            return r;
        };
    }

    if (with_verify) {
        hooks.verify = [](const cyber::verify::Claim& claim, const std::string& method) {
            cyber::verify::Verdict v;
            (void)method;
            v.claim_id = claim.id;
            v.cases    = 3;
            if (claim.id.find(":h1") != std::string::npos) {
                v.status = cyber::verify::VerdictStatus::Pass;
                v.sha256 = "1111111111111111111111111111111111111111111111111111111111111111";
            } else {
                v.status      = cyber::verify::VerdictStatus::Fail;
                v.failures    = 1;
                v.sha256      = "2222222222222222222222222222222222222222222222222222222222222222";
                v.first_failure = "lock held twice";
            }
            return v;
        };
    }
    return hooks;
}

cyber::research::ResearchQuestion make_question() {
    cyber::research::ResearchQuestion q;
    q.id          = "RQ-1";
    q.text        = "reduce memory pressure in the arena and the WAL";
    q.project     = "project-a";
    q.constraints = {"no regression"};
    q.focus       = cyber::invent::CampaignKind::Memory;
    return q;
}

cyber::research::ResearchConfig make_config(const std::string& project) {
    cyber::research::ResearchConfig cfg;
    cfg.project        = project;
    cfg.max_hypotheses = 6;
    cfg.max_experiments = 4;
    cfg.max_parallel   = 2;
    return cfg;
}

/* ---- 1. full run: one SUPPORTED promoted, one REFUTED kept Candidate ---- */
void test_full_run() {
    const std::string db = scratch("research_full.db");
    cleanup(db);
    cyber::umem::UniversalMemory memory;
    std::string err;
    CHECK(memory.open(db, err));

    auto wf = cyber::research::ResearchWorkflow(make_config("project-a"),
                                               make_hooks(&memory, true, true));
    const auto report = wf.run(make_question());

    CHECK(report.artifacts.size() == 2);
    CHECK(report.published == 1);
    CHECK(memory.count(cyber::umem::UnitState::Verified) == 1);
    CHECK(memory.count(cyber::umem::UnitState::Candidate) == 1);
    CHECK(!report.sha256.empty());

    const auto* a1 = find_artifact(report, "h1");
    const auto* a2 = find_artifact(report, "h2");
    CHECK(a1 != nullptr && a1->verdict == "SUPPORTED" && a1->state == "Verified");
    CHECK(a2 != nullptr && a2->verdict == "REFUTED" && a2->state == "Candidate");
    CHECK(a1 != nullptr && !a1->evidence.empty());

    const auto refuted = memory.recall("lock contention", 5);
    CHECK(!refuted.empty());
    CHECK(!refuted.empty() && refuted[0].state == cyber::umem::UnitState::Candidate);

    std::cout << "\n[full run] artifact table\n" << cyber::research::artifact_table(report);
    std::cout << "[full run] report sha " << report.sha256 << "\n";
    std::cout << "[full run] steps:";
    for (const auto& s : report.steps) std::cout << " " << s;
    std::cout << "\n";
    memory.close();
    cleanup(db);
}

/* ---- 2. missing experiment hook: NODATA and no promotion ---------------- */
void test_missing_experiment_hook() {
    const std::string db = scratch("research_noexp.db");
    cleanup(db);
    cyber::umem::UniversalMemory memory;
    std::string err;
    CHECK(memory.open(db, err));

    auto wf = cyber::research::ResearchWorkflow(make_config("project-a"),
                                               make_hooks(&memory, false, true));
    const auto report = wf.run(make_question());

    CHECK(report.artifacts.empty());
    CHECK(contains(report.nodata, "NODATA:no-experiment-hook"));
    CHECK(report.published == 0);
    CHECK(memory.count(cyber::umem::UnitState::Verified) == 0);
    CHECK(memory.count(cyber::umem::UnitState::Candidate) == 0);
    memory.close();
    cleanup(db);
}

/* ---- 3. deadline cancels cleanly ---------------------------------------- */
void test_deadline() {
    const std::string db = scratch("research_deadline.db");
    cleanup(db);
    cyber::umem::UniversalMemory memory;
    std::string err;
    CHECK(memory.open(db, err));

    auto cfg        = make_config("project-a");
    cfg.deadline_ns = 1; /* one nanosecond: the budget is already spent */
    auto       wf     = cyber::research::ResearchWorkflow(cfg, make_hooks(&memory, true, true));
    const auto report = wf.run(make_question());

    CHECK(report.artifacts.empty());
    CHECK(contains(report.nodata, "NODATA:deadline-exceeded"));
    CHECK(report.published == 0);
    CHECK(memory.count(cyber::umem::UnitState::Verified) == 0);
    memory.close();
    cleanup(db);
}

/* ---- 4. determinism: equal inputs => equal digests ----------------------- */
void test_determinism() {
    const std::string db1 = scratch("research_det1.db");
    const std::string db2 = scratch("research_det2.db");
    cleanup(db1);
    cleanup(db2);

    cyber::research::ResearchReport r1;
    cyber::research::ResearchReport r2;
    {
        cyber::umem::UniversalMemory memory;
        std::string err;
        CHECK(memory.open(db1, err));
        auto wf = cyber::research::ResearchWorkflow(make_config("project-a"),
                                                   make_hooks(&memory, true, true));
        r1 = wf.run(make_question());
        memory.close();
    }
    {
        cyber::umem::UniversalMemory memory;
        std::string err;
        CHECK(memory.open(db2, err));
        auto wf = cyber::research::ResearchWorkflow(make_config("project-a"),
                                                   make_hooks(&memory, true, true));
        r2 = wf.run(make_question());
        memory.close();
    }

    CHECK(!r1.sha256.empty());
    CHECK(r1.sha256 == r2.sha256);
    CHECK(r1.artifacts.size() == r2.artifacts.size());
    for (std::size_t i = 0; i < r1.artifacts.size() && i < r2.artifacts.size(); ++i) {
        CHECK(r1.artifacts[i].sha256 == r2.artifacts[i].sha256);
        CHECK(r1.artifacts[i].hypothesis_id == r2.artifacts[i].hypothesis_id);
    }
    cleanup(db1);
    cleanup(db2);
}

/* ---- 5. memory dedupe across two runs ----------------------------------- */
void test_memory_dedupe() {
    const std::string db = scratch("research_dedupe.db");
    cleanup(db);
    cyber::umem::UniversalMemory memory;
    std::string err;
    CHECK(memory.open(db, err));

    auto wf = cyber::research::ResearchWorkflow(make_config("project-a"),
                                               make_hooks(&memory, true, true));
    const auto first = wf.run(make_question());
    CHECK(first.published == 1);
    CHECK(memory.count(cyber::umem::UnitState::Verified) == 1);
    CHECK(memory.count(cyber::umem::UnitState::Candidate) == 1);

    const auto second = wf.run(make_question());
    CHECK(second.published == 1); /* promote is idempotent */
    CHECK(memory.count(cyber::umem::UnitState::Verified) == 1);
    CHECK(memory.count(cyber::umem::UnitState::Candidate) == 1);
    CHECK(memory.count(cyber::umem::UnitState::Count) == 2);
    memory.close();
    cleanup(db);
}

/* ---- 6. project A's result is recalled from project B ------------------- */
void test_cross_project_recall() {
    const std::string db = scratch("research_cross.db");
    cleanup(db);
    {
        cyber::umem::UniversalMemory memory;
        std::string err;
        CHECK(memory.open(db, err));
        auto wf = cyber::research::ResearchWorkflow(make_config("project-a"),
                                                   make_hooks(&memory, true, true));
        const auto report = wf.run(make_question());
        CHECK(report.published == 1);
        memory.close();
    }
    {
        cyber::umem::UniversalMemory memory;
        std::string err;
        CHECK(memory.open(db, err));
        const auto units = memory.recall("energy cap arena", 5);
        const auto* unit = find_unit(units, "project-a");
        CHECK(unit != nullptr);
        CHECK(unit != nullptr && unit->state == cyber::umem::UnitState::Verified);
        CHECK(unit != nullptr &&
              std::find(unit->tags.begin(), unit->tags.end(), "shared") != unit->tags.end());
        std::cout << "\n[cross-project] project-b recall of project-a: "
                  << (unit != nullptr ? unit->problem : std::string("<none>")) << "\n";
        memory.close();
    }
    cleanup(db);
}

/* ---- 7. the workflow consults the bus at Survey and publishes at Publish -- */
void test_bus_and_memory_sinks() {
    const std::string db = scratch("research_sinks.db");
    const std::string bus_db = scratch("research_sinks_bus.db");
    cleanup(db);
    cleanup(bus_db);

    cyber::umem::UniversalMemory memory;
    cyber::bus::SessionBus bus;
    std::string err;
    CHECK(memory.open(db, err));
    CHECK(bus.open(bus_db, err));

    auto hooks = make_hooks(&memory, true, true);
    hooks.bus = &bus;
    auto wf = cyber::research::ResearchWorkflow(make_config("project-a"), hooks);

    const auto report = wf.run(make_question());
    CHECK(report.artifacts.size() == 2);
    CHECK(report.published == 1);
    CHECK(memory.count(cyber::umem::UnitState::Verified) == 1);
    CHECK(memory.count(cyber::umem::UnitState::Candidate) == 1);
    CHECK(bus.count() == 2); /* h1 Discovery + h2 Failure */
    CHECK(contains(report.steps, "Survey:bus=0"));
    CHECK(contains(report.steps, "Publish:bus=2"));

    /* The sealed (SUPPORTED) artifact is a Discovery on the bus. */
    const auto findings = bus.subscribe("project-a", 0, static_cast<std::size_t>(-1));
    std::size_t discoveries = 0;
    std::size_t failures = 0;
    for (const auto& f : findings) {
        if (f.kind == cyber::bus::FindingKind::Discovery) ++discoveries;
        if (f.kind == cyber::bus::FindingKind::Failure) ++failures;
    }
    CHECK(discoveries == 1);
    CHECK(failures == 1);

    /* A re-run surveys the bus and dedupes its own findings. */
    const auto second = wf.run(make_question());
    CHECK(contains(second.steps, "Survey:bus=2"));
    CHECK(bus.count() == 2);
    CHECK(memory.count(cyber::umem::UnitState::Count) == 2);

    std::cout << "\n[bus/memory after 2 cycles]\n";
    std::cout << "memory: verified=" << memory.count(cyber::umem::UnitState::Verified)
              << " candidate=" << memory.count(cyber::umem::UnitState::Candidate)
              << " total=" << memory.count(cyber::umem::UnitState::Count) << "\n";
    std::cout << "bus: findings=" << bus.count() << "\n";
    std::cout << "id            kind        topic                     text\n";
    for (const auto& f : bus.subscribe("project-a", 0, static_cast<std::size_t>(-1))) {
        std::cout << f.id.substr(0, 12) << "  " << cyber::bus::to_string(f.kind);
        for (std::size_t i = std::string(cyber::bus::to_string(f.kind)).size(); i < 12; ++i) {
            std::cout << ' ';
        }
        std::cout << f.topic;
        for (std::size_t i = f.topic.size(); i < 26; ++i) std::cout << ' ';
        std::cout << f.text << "\n";
    }

    /* A correction supersedes the discovery without editing it. */
    cyber::bus::BusSink sink(bus);
    const std::string original_id = findings.empty() ? std::string() : findings[0].id;
    cyber::umem::ResearchRecord correction;
    correction.session = "research:RQ-1";
    correction.project = "project-a";
    correction.question_id = "RQ-1";
    correction.hypothesis_id = "h1";
    correction.method = "prototype:energy-cap";
    correction.result = "corrected: the control also improved";
    correction.verdict = "INCONCLUSIVE";
    const std::string correction_id = sink.record_correction(correction, original_id, err);
    CHECK(!correction_id.empty());
    {
        const auto rows = bus.subscribe("project-a", 0, static_cast<std::size_t>(-1));
        const cyber::bus::Finding* original = nullptr;
        const cyber::bus::Finding* fixed = nullptr;
        for (const auto& f : rows) {
            if (f.id == original_id) original = &f;
            if (f.id == correction_id) fixed = &f;
        }
        CHECK(original != nullptr && fixed != nullptr);
        if (original && fixed) {
            CHECK(original->supersedes.empty()); /* never edited */
            CHECK(fixed->kind == cyber::bus::FindingKind::Correction);
            CHECK(fixed->supersedes == original_id);
        }
    }

    /* Project B's Survey recalls project A's units from the shared store. */
    {
        auto hooks_b = make_hooks(&memory, false, false);
        hooks_b.bus = &bus;
        auto wf_b = cyber::research::ResearchWorkflow(make_config("project-b"), hooks_b);
        const auto report_b = wf_b.run(make_question());
        CHECK(contains(report_b.steps, "Survey:recalled=2"));
        const auto hits = memory.recall("energy cap arena", 5);
        CHECK(!hits.empty());
        if (!hits.empty()) CHECK(hits[0].project == "project-a");
    }

    bus.close();
    memory.close();
    cleanup(db);
    cleanup(bus_db);
}

/* ====================================================================== */
/* Campaign director tests                                                */
/* ====================================================================== */

cyber::research::ResearchCampaign make_campaign(const std::string& id,
                                                const std::string& question) {
    cyber::research::ResearchCampaign campaign;
    campaign.id = id;
    campaign.question = question;
    campaign.project = "project-c";
    campaign.rounds = 3;
    campaign.breadth = 4;
    campaign.require_control = true;
    campaign.max_expansions = 4;
    campaign.max_depth = 2;
    return campaign;
}

cyber::invent::InventionSeed make_seed(const std::string& id, const std::string& mechanism) {
    cyber::invent::InventionSeed seed;
    seed.id = id;
    seed.title = "axis " + id;
    seed.mechanism = mechanism;
    seed.source = "campaign";
    seed.kind = cyber::invent::CampaignKind::Discovery;
    return seed;
}

cyber::research::Hooks base_campaign_hooks(cyber::umem::UniversalMemory* memory) {
    cyber::research::Hooks hooks;
    hooks.memory = memory;
    hooks.experiment = [](const cyber::tour::Hypothesis& h) {
        cyber::tour::PrototypeResult r;
        r.ok = true;
        r.primary_metric = 2.0;
        r.secondary_metric = 1.0;
        r.artifact_sha = "artifact-" + h.id;
        return r;
    };
    hooks.control = [](const cyber::tour::Hypothesis&) {
        cyber::tour::PrototypeResult r;
        r.ok = true;
        r.primary_metric = 1.0;
        return r;
    };
    hooks.verify = [](const cyber::verify::Claim& claim, const std::string&) {
        cyber::verify::Verdict v;
        v.claim_id = claim.id;
        v.cases = 1;
        if (claim.id.find("-alt") != std::string::npos) {
            v.status = cyber::verify::VerdictStatus::NoData;
            v.nodata = "NODATA:oracle-inconclusive";
        } else if (claim.id.find("-narrow") != std::string::npos) {
            v.status = cyber::verify::VerdictStatus::Fail;
            v.failures = 1;
            v.sha256 = std::string(64, '2');
            v.first_failure = "narrow rejected";
        } else {
            v.status = cyber::verify::VerdictStatus::Pass;
            v.sha256 = std::string(64, '1');
        }
        return v;
    };
    return hooks;
}

/* ---- 7. multi-round campaign expands from the previous round ------------ */
void test_campaign_multi_round() {
    const std::string db = scratch("research_campaign_rounds.db");
    cleanup(db);
    cyber::umem::UniversalMemory memory;
    std::string err;
    CHECK(memory.open(db, err));

    std::vector<std::vector<std::string>> rounds;
    auto hooks = base_campaign_hooks(&memory);
    hooks.verify = [](const cyber::verify::Claim& claim, const std::string&) {
        cyber::verify::Verdict v;
        v.claim_id = claim.id;
        v.cases = 1;
        if (claim.id.find("-alt") != std::string::npos) {
            v.status = cyber::verify::VerdictStatus::NoData;
            v.nodata = "NODATA:oracle-inconclusive";
        } else if (claim.id.find("-narrow") != std::string::npos ||
                   claim.id.find(":a2") != std::string::npos) {
            v.status = cyber::verify::VerdictStatus::Fail;
            v.failures = 1;
            v.sha256 = std::string(64, '2');
            v.first_failure = "rejected";
        } else {
            v.status = cyber::verify::VerdictStatus::Pass;
            v.sha256 = std::string(64, '1');
        }
        return v;
    };
    hooks.expand = [&rounds](const cyber::research::ResearchCampaign&, std::size_t,
                             const std::vector<cyber::research::ResearchArtifact>& previous) {
        std::vector<cyber::invent::InventionSeed> out;
        if (previous.empty()) {
            out.push_back(make_seed("a1", "m1"));
            out.push_back(make_seed("a2", "m2"));
        } else {
            for (const auto& a : previous) {
                const std::string suffix = a.verdict == "SUPPORTED"   ? "-refine"
                                           : a.verdict == "REFUTED"    ? "-alt"
                                                                      : "-narrow";
                out.push_back(make_seed(a.hypothesis_id + suffix, "m:" + suffix));
            }
        }
        std::vector<std::string> ids;
        for (const auto& s : out) ids.push_back(s.id);
        rounds.push_back(ids);
        return out;
    };

    auto wf = cyber::research::ResearchWorkflow(make_config("project-c"), hooks);
    const auto report =
        wf.run_campaign(make_campaign("CAMP-1", "does the arena energy cap reduce memory pressure"));

    CHECK(report.rounds_run == 3);
    CHECK(report.axes_explored == 6);
    CHECK(report.unique_axes == report.axes_explored);
    CHECK(report.stop_reason == "Completed");
    CHECK(!report.sha256.empty());
    CHECK(report.information_gain_bits > 0.0);
    CHECK(rounds.size() == 3);
    if (rounds.size() >= 2) {
        bool new_in_round2 = false;
        for (const auto& id : rounds[1]) {
            if (std::find(rounds[0].begin(), rounds[0].end(), id) == rounds[0].end()) {
                new_in_round2 = true;
            }
        }
        CHECK(new_in_round2);
    }
    CHECK(memory.count(cyber::umem::UnitState::Verified) >= 1);
    CHECK(memory.count(cyber::umem::UnitState::Candidate) >= 1);

    std::cout << "\n[campaign rounds] axis table\n";
    for (std::size_t i = 0; i < rounds.size(); ++i) {
        std::cout << "  round " << (i + 1) << ":";
        for (const auto& id : rounds[i]) std::cout << " " << id;
        std::cout << "\n";
    }
    std::cout << "  info_gain=" << report.information_gain_bits
              << " bits, unique_axes=" << report.unique_axes
              << ", axes_explored=" << report.axes_explored << "\n";
    memory.close();
    cleanup(db);
}

/* ---- 8. no control: INCONCLUSIVE, never promoted ------------------------ */
void test_campaign_missing_control() {
    const std::string db = scratch("research_campaign_nocontrol.db");
    cleanup(db);
    cyber::umem::UniversalMemory memory;
    std::string err;
    CHECK(memory.open(db, err));

    int verify_calls = 0;
    auto hooks = base_campaign_hooks(&memory);
    hooks.control = {};
    hooks.expand = [](const cyber::research::ResearchCampaign&, std::size_t,
                      const std::vector<cyber::research::ResearchArtifact>&) {
        return std::vector<cyber::invent::InventionSeed>{make_seed("c1", "m1")};
    };
    hooks.verify = [&verify_calls](const cyber::verify::Claim& claim, const std::string&) {
        ++verify_calls;
        cyber::verify::Verdict v;
        v.claim_id = claim.id;
        v.status = cyber::verify::VerdictStatus::Pass;
        v.sha256 = std::string(64, '1');
        return v;
    };

    auto campaign = make_campaign("CAMP-NC", "does the arena energy cap reduce memory pressure");
    campaign.rounds = 1;
    campaign.breadth = 1;
    auto wf = cyber::research::ResearchWorkflow(make_config("project-c"), hooks);
    const auto report = wf.run_campaign(campaign);

    CHECK(report.rounds_run == 1);
    CHECK(verify_calls == 0);
    CHECK(memory.count(cyber::umem::UnitState::Verified) == 0);
    CHECK(memory.count(cyber::umem::UnitState::Candidate) == 1);

    bool saw_nodata = false;
    for (const auto& unit : memory.recall("arena energy cap", 5)) {
        if (unit.result.find("NODATA:no-control") != std::string::npos ||
            unit.evidence.find("NODATA:no-control") != std::string::npos) {
            saw_nodata = true;
        }
    }
    CHECK(saw_nodata);
    memory.close();
    cleanup(db);
}

/* ---- 9. a kill line stops the campaign at round 1 ----------------------- */
void test_campaign_kill_line() {
    const std::string db = scratch("research_campaign_kill.db");
    cleanup(db);
    cyber::umem::UniversalMemory memory;
    std::string err;
    CHECK(memory.open(db, err));

    auto hooks = base_campaign_hooks(&memory);
    hooks.expand = [](const cyber::research::ResearchCampaign&, std::size_t,
                      const std::vector<cyber::research::ResearchArtifact>&) {
        return std::vector<cyber::invent::InventionSeed>{make_seed("k1", "m1")};
    };
    hooks.experiment = [](const cyber::tour::Hypothesis&) {
        cyber::tour::PrototypeResult r;
        r.ok = false;
        r.nodata = "kill-me";
        return r;
    };

    auto campaign = make_campaign("CAMP-KILL", "kill line campaign");
    campaign.pre_registered_kill_lines = {"kill-me"};
    auto wf = cyber::research::ResearchWorkflow(make_config("project-c"), hooks);
    const auto report = wf.run_campaign(campaign);

    CHECK(report.rounds_run == 1);
    CHECK(report.stop_reason.rfind("Killed:kill-me", 0) == 0);
    std::cout << "\n[campaign kill] stop_reason: " << report.stop_reason << "\n";
    memory.close();
    cleanup(db);
}

/* ---- 10. simulation without an observation is INCONCLUSIVE ------------- */
void test_campaign_simulation() {
    const std::string db = scratch("research_campaign_sim_nobs.db");
    cleanup(db);
    cyber::umem::UniversalMemory memory;
    std::string err;
    CHECK(memory.open(db, err));

    int verify_calls = 0;
    auto hooks = base_campaign_hooks(&memory);
    hooks.experiment = {};
    hooks.control = [](const cyber::tour::Hypothesis&) {
        cyber::tour::PrototypeResult r;
        r.ok = true;
        r.primary_metric = 0.0;
        return r;
    };
    hooks.simulate = [](const cyber::tour::Hypothesis&) {
        cyber::research::SimulationProbe p;
        p.has_observation = false;
        return p;
    };
    hooks.verify = [&verify_calls](const cyber::verify::Claim&, const std::string&) {
        ++verify_calls;
        cyber::verify::Verdict v;
        v.status = cyber::verify::VerdictStatus::Pass;
        v.sha256 = std::string(64, '1');
        return v;
    };
    hooks.expand = [](const cyber::research::ResearchCampaign&, std::size_t,
                      const std::vector<cyber::research::ResearchArtifact>&) {
        return std::vector<cyber::invent::InventionSeed>{make_seed("s1", "m1")};
    };

    auto campaign = make_campaign("CAMP-SIM", "simulation without observation");
    campaign.rounds = 1;
    campaign.breadth = 1;
    auto wf = cyber::research::ResearchWorkflow(make_config("project-c"), hooks);
    const auto report = wf.run_campaign(campaign);

    CHECK(report.rounds_run == 1);
    CHECK(verify_calls == 0);
    CHECK(memory.count(cyber::umem::UnitState::Verified) == 0);
    CHECK(memory.count(cyber::umem::UnitState::Candidate) == 1);

    /* And a theory-space prediction WITH an observation can be supported. */
    const std::string db2 = scratch("research_campaign_sim_obs.db");
    cleanup(db2);
    cyber::umem::UniversalMemory memory2;
    CHECK(memory2.open(db2, err));

    cyber::theory::Expr symbol;
    symbol.kind = cyber::theory::Expr::Kind::Symbol;
    symbol.symbol = "x";
    cyber::theory::Expr two;
    two.kind = cyber::theory::Expr::Kind::Number;
    two.number = 2.0;
    cyber::theory::Expr product;
    product.kind = cyber::theory::Expr::Kind::Mul;
    product.args = {two, symbol};
    std::map<std::string, double> env{{"x", 3.0}};
    const double predicted = cyber::theory::eval(product, env);

    auto hooks2 = base_campaign_hooks(&memory2);
    hooks2.experiment = {};
    hooks2.control = [](const cyber::tour::Hypothesis&) {
        cyber::tour::PrototypeResult r;
        r.ok = true;
        r.primary_metric = 0.0;
        return r;
    };
    hooks2.simulate = [predicted](const cyber::tour::Hypothesis&) {
        cyber::research::SimulationProbe p;
        p.has_observation = true;
        p.predicted = predicted; /* 2 * x at x = 3 */
        p.observed = 6.2;
        p.sigma = 0.5;
        return p;
    };
    hooks2.expand = [](const cyber::research::ResearchCampaign&, std::size_t,
                       const std::vector<cyber::research::ResearchArtifact>&) {
        return std::vector<cyber::invent::InventionSeed>{make_seed("s2", "m2")};
    };
    auto campaign2 = make_campaign("CAMP-SIM2", "theory prediction with observation");
    campaign2.rounds = 1;
    campaign2.breadth = 1;
    auto wf2 = cyber::research::ResearchWorkflow(make_config("project-c"), hooks2);
    const auto report2 = wf2.run_campaign(campaign2);
    CHECK(report2.rounds_run == 1);
    CHECK(memory2.count(cyber::umem::UnitState::Verified) == 1);
    std::cout << "\n[campaign simulation] predicted=" << predicted
              << " observed=6.2 sigma=0.5 -> verified="
              << memory2.count(cyber::umem::UnitState::Verified) << "\n";
    memory.close();
    memory2.close();
    cleanup(db);
    cleanup(db2);
}

/* ---- 11. information gain is computed and reproducible ------------------ */
void test_campaign_information_gain() {
    auto run_once = [](const std::string& db) {
        cyber::umem::UniversalMemory memory;
        std::string err;
        CHECK(memory.open(db, err));
        auto hooks = base_campaign_hooks(&memory);
        hooks.expand = [](const cyber::research::ResearchCampaign&, std::size_t,
                          const std::vector<cyber::research::ResearchArtifact>&) {
            return std::vector<cyber::invent::InventionSeed>{make_seed("g1", "m1"),
                                                            make_seed("g2", "m2")};
        };
        auto campaign = make_campaign("CAMP-GAIN", "information gain campaign");
        campaign.rounds = 1;
        auto wf = cyber::research::ResearchWorkflow(make_config("project-c"), hooks);
        const auto report = wf.run_campaign(campaign);
        memory.close();
        return report;
    };
    const std::string db1 = scratch("research_campaign_gain1.db");
    const std::string db2 = scratch("research_campaign_gain2.db");
    cleanup(db1);
    cleanup(db2);
    const auto r1 = run_once(db1);
    const auto r2 = run_once(db2);

    CHECK(r1.sha256 == r2.sha256);
    CHECK(r1.information_gain_bits == r2.information_gain_bits);
    /* Two axes, both SUPPORTED: H1 = 0, so gain = 2 * log2(3), rounded to 6. */
    const double expected = std::round(2.0 * std::log2(3.0) * 1e6) / 1e6;
    CHECK(std::abs(r1.information_gain_bits - expected) < 1e-9);
    std::cout << "\n[campaign gain] gain=" << r1.information_gain_bits
              << " expected=" << expected << " sha=" << r1.sha256 << "\n";
    cleanup(db1);
    cleanup(db2);
}

/* ---- 12. no oracle -> Oracle child -> parent resumes to SUPPORTED ------- */
void test_campaign_scope_oracle() {
    const std::string db = scratch("research_campaign_oracle.db");
    cleanup(db);
    cyber::umem::UniversalMemory memory;
    std::string err;
    CHECK(memory.open(db, err));

    bool oracle_ready = false;
    auto hooks = base_campaign_hooks(&memory);
    hooks.expand = [](const cyber::research::ResearchCampaign&, std::size_t,
                      const std::vector<cyber::research::ResearchArtifact>&) {
        return std::vector<cyber::invent::InventionSeed>{make_seed("o1", "m1")};
    };
    hooks.verify = [&oracle_ready](const cyber::verify::Claim& claim, const std::string&) {
        cyber::verify::Verdict v;
        v.claim_id = claim.id;
        v.cases = 1;
        if (!oracle_ready) {
            v.status = cyber::verify::VerdictStatus::NoData;
            v.nodata = "NODATA:oracle-inconclusive";
        } else {
            v.status = cyber::verify::VerdictStatus::Pass;
            v.sha256 = std::string(64, '3');
        }
        return v;
    };
    hooks.scope = [&oracle_ready](const cyber::research::ResearchCampaign&,
                                 const cyber::research::ResearchArtifact& artifact, std::size_t) {
        cyber::research::ScopeExpansion expansion;
        if (!oracle_ready) {
            cyber::research::ScopeNeed need;
            need.kind = cyber::research::NeedKind::Oracle;
            need.what = "oracle for " + artifact.hypothesis_id;
            need.why = "no oracle receipt";
            need.evidence = artifact.result;
            need.priority = 0.9;
            expansion.needs.push_back(need);
            expansion.new_sub_questions.push_back("build an oracle for o1");
            expansion.expanded = true;
        }
        return expansion;
    };
    hooks.build_scope = [&oracle_ready](const cyber::research::ScopeNeed& need, std::size_t) {
        cyber::research::ScopeOutcome outcome;
        if (need.kind == cyber::research::NeedKind::Oracle) {
            oracle_ready = true;
            outcome.built = true;
            outcome.result = "oracle:o1:built";
            outcome.sha256 = std::string(64, '4');
        }
        return outcome;
    };

    auto campaign = make_campaign("CAMP-ORACLE", "oracle expansion campaign");
    campaign.rounds = 1;
    campaign.breadth = 1;
    auto wf = cyber::research::ResearchWorkflow(make_config("project-c"), hooks);
    const auto report = wf.run_campaign(campaign);

    CHECK(!report.expansions.empty());
    if (!report.expansions.empty()) {
        CHECK(report.expansions[0].need.kind == cyber::research::NeedKind::Oracle);
        CHECK(report.expansions[0].built);
        CHECK(report.expansions[0].resumed == "SUPPORTED");
    }
    CHECK(report.expansions_built == 1);
    CHECK(memory.count(cyber::umem::UnitState::Verified) == 1);
    CHECK(memory.count(cyber::umem::UnitState::Candidate) == 0);

    std::cout << "\n[campaign oracle] parent o1 -> Oracle child -> "
              << (report.expansions.empty() ? std::string("<none>")
                                            : report.expansions[0].resumed)
              << "\n";
    memory.close();
    cleanup(db);
}

/* ---- 13. missing simulation -> Simulation child ------------------------- */
void test_campaign_scope_simulation() {
    const std::string db = scratch("research_campaign_simscope.db");
    cleanup(db);
    cyber::umem::UniversalMemory memory;
    std::string err;
    CHECK(memory.open(db, err));

    bool simulation_ready = false;
    auto hooks = base_campaign_hooks(&memory);
    hooks.experiment = {};
    hooks.control = [](const cyber::tour::Hypothesis&) {
        cyber::tour::PrototypeResult r;
        r.ok = true;
        r.primary_metric = 0.0;
        return r;
    };
    hooks.simulate = [&simulation_ready](const cyber::tour::Hypothesis&) {
        cyber::research::SimulationProbe p;
        if (simulation_ready) {
            p.has_observation = true;
            p.predicted = 2.0;
            p.observed = 2.1;
            p.sigma = 0.5;
        }
        return p;
    };
    hooks.expand = [](const cyber::research::ResearchCampaign&, std::size_t,
                      const std::vector<cyber::research::ResearchArtifact>&) {
        return std::vector<cyber::invent::InventionSeed>{make_seed("m1", "m1")};
    };
    hooks.scope = [&simulation_ready](const cyber::research::ResearchCampaign&,
                                     const cyber::research::ResearchArtifact& artifact,
                                     std::size_t) {
        cyber::research::ScopeExpansion expansion;
        if (!simulation_ready) {
            cyber::research::ScopeNeed need;
            need.kind = cyber::research::NeedKind::Simulation;
            need.what = "simulation for " + artifact.hypothesis_id;
            need.why = "no simulation for the mechanism";
            need.evidence = artifact.result;
            need.priority = 0.8;
            expansion.needs.push_back(need);
            expansion.expanded = true;
        }
        return expansion;
    };
    hooks.build_scope = [&simulation_ready](const cyber::research::ScopeNeed&, std::size_t) {
        cyber::research::ScopeOutcome outcome;
        simulation_ready = true;
        outcome.built = true;
        outcome.result = "simulation:m1:built";
        return outcome;
    };

    auto campaign = make_campaign("CAMP-SIMSCOPE", "simulation expansion campaign");
    campaign.rounds = 1;
    campaign.breadth = 1;
    auto wf = cyber::research::ResearchWorkflow(make_config("project-c"), hooks);
    const auto report = wf.run_campaign(campaign);

    CHECK(!report.expansions.empty());
    if (!report.expansions.empty()) {
        CHECK(report.expansions[0].need.kind == cyber::research::NeedKind::Simulation);
        CHECK(report.expansions[0].built);
        CHECK(report.expansions[0].resumed == "SUPPORTED");
    }
    CHECK(memory.count(cyber::umem::UnitState::Verified) == 1);
    memory.close();
    cleanup(db);
}

/* ---- 14. an insufficient audit is upgraded, not duplicated ------------- */
void test_campaign_scope_upgrade() {
    const std::string db = scratch("research_campaign_upgrade.db");
    cleanup(db);
    cyber::umem::UniversalMemory memory;
    std::string err;
    CHECK(memory.open(db, err));

    auto hooks = base_campaign_hooks(&memory);
    hooks.expand = [](const cyber::research::ResearchCampaign&, std::size_t,
                      const std::vector<cyber::research::ResearchArtifact>&) {
        return std::vector<cyber::invent::InventionSeed>{make_seed("u1", "m1")};
    };
    hooks.verify = [](const cyber::verify::Claim& claim, const std::string&) {
        cyber::verify::Verdict v;
        v.claim_id = claim.id;
        v.status = cyber::verify::VerdictStatus::NoData;
        v.nodata = "NODATA:oracle-inconclusive";
        return v;
    };
    hooks.scope = [](const cyber::research::ResearchCampaign&,
                     const cyber::research::ResearchArtifact&, std::size_t) {
        cyber::research::ScopeExpansion expansion;
        cyber::research::ScopeNeed fresh;
        fresh.kind = cyber::research::NeedKind::Audit;
        fresh.what = "audit-suite";
        fresh.why = "unclassified failure";
        fresh.priority = 0.5;
        expansion.needs.push_back(fresh);
        cyber::research::ScopeNeed upgrade;
        upgrade.kind = cyber::research::NeedKind::Audit;
        upgrade.what = "audit-suite";
        upgrade.why = "upgrade:audit-suite";
        upgrade.priority = 0.5;
        expansion.needs.push_back(upgrade);
        expansion.expanded = true;
        return expansion;
    };
    hooks.build_scope = [](const cyber::research::ScopeNeed&, std::size_t) {
        cyber::research::ScopeOutcome outcome;
        outcome.built = true;
        outcome.result = "audit-suite:upgraded";
        return outcome;
    };

    auto campaign = make_campaign("CAMP-UPGRADE", "upgrade campaign");
    campaign.rounds = 1;
    campaign.breadth = 1;
    campaign.max_depth = 1;
    auto wf = cyber::research::ResearchWorkflow(make_config("project-c"), hooks);
    const auto report = wf.run_campaign(campaign);

    CHECK(report.expansions.size() == 1); /* deduped: upgrade supersedes fresh */
    if (!report.expansions.empty()) {
        CHECK(report.expansions[0].need.why == "upgrade:audit-suite");
    }
    std::cout << "\n[campaign upgrade] needs=" << report.expansions.size()
              << " why=" << (report.expansions.empty() ? std::string("<none>")
                                                       : report.expansions[0].need.why)
              << "\n";
    memory.close();
    cleanup(db);
}

/* ---- 15. max_expansions truncation is typed ---------------------------- */
void test_campaign_scope_truncation() {
    const std::string db = scratch("research_campaign_truncate.db");
    cleanup(db);
    cyber::umem::UniversalMemory memory;
    std::string err;
    CHECK(memory.open(db, err));

    auto hooks = base_campaign_hooks(&memory);
    hooks.expand = [](const cyber::research::ResearchCampaign&, std::size_t,
                      const std::vector<cyber::research::ResearchArtifact>&) {
        return std::vector<cyber::invent::InventionSeed>{make_seed("t1", "m1")};
    };
    hooks.verify = [](const cyber::verify::Claim& claim, const std::string&) {
        cyber::verify::Verdict v;
        v.claim_id = claim.id;
        v.status = cyber::verify::VerdictStatus::NoData;
        v.nodata = "NODATA:oracle-inconclusive";
        return v;
    };
    hooks.scope = [](const cyber::research::ResearchCampaign&,
                     const cyber::research::ResearchArtifact&, std::size_t) {
        cyber::research::ScopeExpansion expansion;
        cyber::research::ScopeNeed oracle;
        oracle.kind = cyber::research::NeedKind::Oracle;
        oracle.what = "oracle-a";
        oracle.why = "no oracle";
        oracle.priority = 0.9;
        expansion.needs.push_back(oracle);
        cyber::research::ScopeNeed audit;
        audit.kind = cyber::research::NeedKind::Audit;
        audit.what = "audit-b";
        audit.why = "unclassified failure";
        audit.priority = 0.5;
        expansion.needs.push_back(audit);
        expansion.expanded = true;
        return expansion;
    };
    hooks.build_scope = [](const cyber::research::ScopeNeed&, std::size_t) {
        cyber::research::ScopeOutcome outcome;
        outcome.built = true;
        outcome.result = "built";
        return outcome;
    };

    auto campaign = make_campaign("CAMP-TRUNC", "truncation campaign");
    campaign.rounds = 1;
    campaign.breadth = 1;
    campaign.max_depth = 1;
    campaign.max_expansions = 1;
    auto wf = cyber::research::ResearchWorkflow(make_config("project-c"), hooks);
    const auto report = wf.run_campaign(campaign);

    bool truncated = false;
    for (const auto& record : report.expansions) {
        if (record.outcome == "NODATA:max-expansions") truncated = true;
    }
    CHECK(truncated);
    bool audit_listed = false;
    for (const auto& sub : report.sub_questions) {
        if (sub.find("audit-b") != std::string::npos) audit_listed = true;
    }
    CHECK(audit_listed);

    std::cout << "\n[campaign truncation] expansions=" << report.expansions.size()
              << " built=" << report.expansions_built
              << " sub_questions=" << report.sub_questions.size() << "\n";
    memory.close();
    cleanup(db);
}

/* ---- 16. a NODATA axis never stops the rest of the campaign ------------- */
void test_campaign_axis_nodata_isolated() {
    const std::string db = scratch("research_campaign_axis_nodata.db");
    cleanup(db);
    cyber::umem::UniversalMemory memory;
    std::string err;
    CHECK(memory.open(db, err));

    auto hooks = base_campaign_hooks(&memory);
    hooks.expand = [](const cyber::research::ResearchCampaign&, std::size_t,
                      const std::vector<cyber::research::ResearchArtifact>&) {
        return std::vector<cyber::invent::InventionSeed>{make_seed("web-search", "web"),
                                                        make_seed("local-axis", "local")};
    };
    /* The web-search axis has no network; the local axis is unaffected. */
    hooks.experiment = [](const cyber::tour::Hypothesis& h) {
        cyber::tour::PrototypeResult r;
        if (h.mechanism == "web") {
            r.ok = false;
            r.nodata = "NODATA:no-network";
        } else {
            r.ok = true;
            r.primary_metric = 2.0;
            r.secondary_metric = 1.0;
            r.artifact_sha = "artifact-" + h.id;
        }
        return r;
    };

    auto campaign = make_campaign("CAMP-NODATA", "web and local research axes");
    campaign.rounds = 1;
    campaign.breadth = 2;
    auto wf = cyber::research::ResearchWorkflow(make_config("project-c"), hooks);
    const auto report = wf.run_campaign(campaign);

    CHECK(report.rounds_run == 1);
    CHECK(report.stop_reason == "Completed");
    CHECK(report.axes_explored == 2); /* both axes produced an artifact */
    CHECK(memory.count(cyber::umem::UnitState::Verified) == 1);
    CHECK(memory.count(cyber::umem::UnitState::Candidate) == 1);

    bool saw_network_nodata = false;
    for (const auto& unit : memory.recall(campaign.question, 16)) {
        if (unit.result.find("NODATA:no-network") != std::string::npos ||
            unit.evidence.find("NODATA:no-network") != std::string::npos) {
            saw_network_nodata = true;
        }
    }
    CHECK(saw_network_nodata);
    std::cout << "\n[campaign axis nodata] axes=" << report.axes_explored
              << " verified=" << memory.count(cyber::umem::UnitState::Verified)
              << " candidate=" << memory.count(cyber::umem::UnitState::Candidate) << "\n";
    memory.close();
    cleanup(db);
}

/* ---- 17. ScopeNeed recursion is bounded by max_depth ------------------- */
void test_campaign_scope_depth_bound() {
    const std::string db = scratch("research_campaign_depth.db");
    cleanup(db);
    cyber::umem::UniversalMemory memory;
    std::string err;
    CHECK(memory.open(db, err));

    auto hooks = base_campaign_hooks(&memory);
    hooks.expand = [](const cyber::research::ResearchCampaign&, std::size_t,
                      const std::vector<cyber::research::ResearchArtifact>&) {
        return std::vector<cyber::invent::InventionSeed>{make_seed("d1", "m1")};
    };
    hooks.verify = [](const cyber::verify::Claim& claim, const std::string&) {
        cyber::verify::Verdict v;
        v.claim_id = claim.id;
        v.status = cyber::verify::VerdictStatus::NoData;
        v.nodata = "NODATA:oracle-inconclusive";
        return v;
    };
    /* The oracle is never satisfied: without the depth bound this would
     * recurse forever. */
    hooks.scope = [](const cyber::research::ResearchCampaign&,
                     const cyber::research::ResearchArtifact& artifact, std::size_t depth) {
        cyber::research::ScopeExpansion expansion;
        cyber::research::ScopeNeed need;
        need.kind = cyber::research::NeedKind::Oracle;
        need.what = "missing-oracle-d" + std::to_string(depth);
        need.why = "no oracle receipt at depth " + std::to_string(depth);
        need.evidence = artifact.result;
        need.priority = 0.9;
        expansion.needs.push_back(need);
        expansion.expanded = true;
        return expansion;
    };
    hooks.build_scope = [](const cyber::research::ScopeNeed& need, std::size_t depth) {
        cyber::research::ScopeOutcome outcome;
        outcome.built = true;
        outcome.result = "built:" + need.what + ":depth=" + std::to_string(depth);
        return outcome;
    };

    auto campaign = make_campaign("CAMP-DEPTH", "bounded scope recursion");
    campaign.rounds = 1;
    campaign.breadth = 1;
    campaign.max_depth = 2;
    campaign.max_expansions = 8;
    auto wf = cyber::research::ResearchWorkflow(make_config("project-c"), hooks);
    const auto report = wf.run_campaign(campaign);

    CHECK(report.expansions.size() == 2); /* depth 1 and depth 2, then stop */
    CHECK(report.expansions_built == 2);
    if (report.expansions.size() == 2) {
        CHECK(report.expansions[0].depth == 1);
        CHECK(report.expansions[1].depth == 2);
        CHECK(report.expansions[0].need.kind == cyber::research::NeedKind::Oracle);
    }
    bool pruned = false;
    for (const auto& followup : report.followups) {
        if (followup.find("prerequisite:Oracle:missing-oracle-d") != std::string::npos) {
            pruned = true;
        }
    }
    CHECK(pruned);
    /* The axis is kept (consolidated), never silently dropped. */
    CHECK(memory.count(cyber::umem::UnitState::Candidate) == 1);
    std::cout << "\n[campaign depth bound] expansions=" << report.expansions.size()
              << " built=" << report.expansions_built << "\n";
    memory.close();
    cleanup(db);
}

/* ---- 18. a REFUTED axis seeds an alternative mechanism next round ------ */
void test_campaign_refuted_alt_mechanism() {
    const std::string db = scratch("research_campaign_alt.db");
    cleanup(db);
    cyber::umem::UniversalMemory memory;
    std::string err;
    CHECK(memory.open(db, err));

    auto hooks = base_campaign_hooks(&memory);
    hooks.expand = [](const cyber::research::ResearchCampaign&, std::size_t round,
                      const std::vector<cyber::research::ResearchArtifact>&) {
        std::vector<cyber::invent::InventionSeed> out;
        out.push_back(make_seed("r1", "m1")); /* same axis every round */
        if (round >= 2) out.push_back(make_seed("new2", "m2"));
        return out;
    };
    hooks.verify = [](const cyber::verify::Claim& claim, const std::string&) {
        cyber::verify::Verdict v;
        v.claim_id = claim.id;
        v.cases = 1;
        if (claim.id.size() >= 3 && claim.id.compare(claim.id.size() - 3, 3, ":r1") == 0) {
            v.status = cyber::verify::VerdictStatus::Fail;
            v.failures = 1;
            v.sha256 = std::string(64, '2');
            v.first_failure = "mechanism m1 rejected";
        } else {
            v.status = cyber::verify::VerdictStatus::Pass;
            v.sha256 = std::string(64, '1');
        }
        return v;
    };

    auto campaign = make_campaign("CAMP-ALT", "negative baseline campaign");
    campaign.rounds = 2;
    campaign.breadth = 4;
    campaign.max_depth = 0;
    auto wf = cyber::research::ResearchWorkflow(make_config("project-c"), hooks);
    const auto report = wf.run_campaign(campaign);

    CHECK(report.rounds_run == 2);
    CHECK(report.axes_explored == 3); /* r1, new2, r1-alt-r2 */
    bool synthesized = false;
    for (const auto& followup : report.followups) {
        if (followup == "alt-mechanism:r1:synthesized") synthesized = true;
    }
    CHECK(synthesized);
    bool alt_recorded = false;
    for (const auto& unit : memory.recall(campaign.question, 16)) {
        if (unit.problem.find("alternative mechanism for r1") != std::string::npos) {
            alt_recorded = true;
        }
    }
    CHECK(alt_recorded);
    std::cout << "\n[campaign alt-mechanism] axes=" << report.axes_explored
              << " followups=" << report.followups.size() << "\n";
    memory.close();
    cleanup(db);
}

} // namespace

int main() {
    test_full_run();
    test_missing_experiment_hook();
    test_deadline();
    test_determinism();
    test_memory_dedupe();
    test_cross_project_recall();
    test_bus_and_memory_sinks();

    test_campaign_multi_round();
    test_campaign_missing_control();
    test_campaign_kill_line();
    test_campaign_simulation();
    test_campaign_information_gain();
    test_campaign_scope_oracle();
    test_campaign_scope_simulation();
    test_campaign_scope_upgrade();
    test_campaign_scope_truncation();
    test_campaign_axis_nodata_isolated();
    test_campaign_scope_depth_bound();
    test_campaign_refuted_alt_mechanism();

    if (g_fail == 0) {
        std::cout << "\nall research workflow tests passed\n";
        return 0;
    }
    std::cerr << g_fail << " check(s) failed\n";
    return 1;
}
