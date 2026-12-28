#include "cyber/research_workflow.hpp"

#include "cyber/core.hpp"
#include "cyber/session_bus.hpp"
#include "cyber/universal_memory.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <future>
#include <map>
#include <memory>
#include <set>
#include <string_view>
#include <utility>

namespace cyber::research {

const char* research_step_name(ResearchStep step) noexcept {
    switch (step) {
        case ResearchStep::Frame: return "Frame";
        case ResearchStep::Survey: return "Survey";
        case ResearchStep::Hypothesize: return "Hypothesize";
        case ResearchStep::Experiment: return "Experiment";
        case ResearchStep::Verify: return "Verify";
        case ResearchStep::Consolidate: return "Consolidate";
        case ResearchStep::Publish: return "Publish";
        case ResearchStep::Count: break;
    }
    return "Count";
}

namespace {

/* Length-prefixed canonical field: unambiguous for any byte content. */
void field(std::string& out, std::string_view key, std::string_view value) {
    out += key;
    out += '=';
    out += std::to_string(value.size());
    out += ':';
    out.append(value.data(), value.size());
    out += '\n';
}

std::string canonical_artifact(const ResearchArtifact& a) {
    std::string t = "research-artifact-v1\n";
    field(t, "question", a.question_id);
    field(t, "hypothesis", a.hypothesis_id);
    field(t, "method", a.method);
    field(t, "evidence", a.evidence);
    field(t, "result", a.result);
    field(t, "verdict", a.verdict);
    field(t, "state", a.state);
    return t;
}

std::string report_sha(const ResearchQuestion& q, const ResearchReport& r) {
    std::string t = "research-report-v1\n";
    field(t, "question_id", q.id);
    field(t, "question", q.text);
    field(t, "project", q.project);
    for (const auto& c : q.constraints) field(t, "constraint", c);
    field(t, "focus", invent::campaign_kind_name(q.focus));
    for (const auto& a : r.artifacts) field(t, "artifact", a.sha256);
    for (const auto& n : r.nodata) field(t, "nodata", n);
    return core::sha256_hex(t);
}

std::string metric_text(double primary, double secondary, double secondary2) {
    return "primary=" + std::to_string(primary) + ";secondary=" + std::to_string(secondary) +
           ";secondary2=" + std::to_string(secondary2);
}

bool contains(const std::vector<std::string>& hay, const std::string& needle) {
    return std::find(hay.begin(), hay.end(), needle) != hay.end();
}

} // namespace

std::string artifact_sha256(const ResearchArtifact& artifact) {
    return core::sha256_hex(canonical_artifact(artifact));
}

std::string artifact_table(const ResearchReport& report) {
    std::string out = "hypothesis | verdict | state | method | result\n";
    for (const auto& a : report.artifacts) {
        out += a.hypothesis_id;
        out += " | ";
        out += a.verdict;
        out += " | ";
        out += a.state;
        out += " | ";
        out += a.method;
        out += " | ";
        out += a.result;
        out += '\n';
    }
    return out;
}

ResearchWorkflow::ResearchWorkflow(ResearchConfig config, Hooks hooks)
    : config_(std::move(config)), hooks_(std::move(hooks)) {}

ResearchReport ResearchWorkflow::run(const ResearchQuestion& question) {
    ResearchReport report;
    const auto     start = std::chrono::steady_clock::now();
    auto elapsed_ns = [&start]() -> std::uint64_t {
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now() - start)
                .count());
    };
    auto deadline_hit = [&]() {
        return config_.deadline_ns != 0 && elapsed_ns() >= config_.deadline_ns;
    };

    std::set<std::string> nodata_seen;
    auto nodata = [&](std::string reason) {
        if (nodata_seen.insert(reason).second) report.nodata.push_back(std::move(reason));
    };

    /* ---- Frame ---------------------------------------------------------- */
    report.steps.push_back(research_step_name(ResearchStep::Frame));
    if (question.id.empty() || question.text.empty()) {
        nodata("NODATA:empty-question");
        report.sha256 = report_sha(question, report);
        return report;
    }

    /* Memory resolution: an injected store wins; otherwise the configured DB
     * is opened for the duration of the run. */
    std::unique_ptr<umem::UniversalMemory> owned_memory;
    umem::UniversalMemory*                memory = hooks_.memory;
    if (memory == nullptr && !config_.memory_db.empty()) {
        owned_memory = std::make_unique<umem::UniversalMemory>();
        std::string err;
        if (!owned_memory->open(config_.memory_db, err)) {
            nodata("NODATA:memory-open-failed:" + err);
            owned_memory.reset();
        } else {
            memory = owned_memory.get();
        }
    }

    /* ---- Survey: existing corpus + memory recall ------------------------ */
    report.steps.push_back(research_step_name(ResearchStep::Survey));
    const std::string survey_project =
        config_.project.empty() ? question.project : config_.project;
    std::vector<umem::SolvedUnit> recalled;
    if (memory != nullptr && memory->is_open()) {
        recalled = memory->recall(question.text, 8);
        report.steps.push_back("Survey:recalled=" + std::to_string(recalled.size()));
    } else {
        report.steps.push_back("Survey:NODATA:no-memory");
    }
    if (hooks_.bus != nullptr) {
        if (!hooks_.bus->is_open()) {
            report.steps.push_back("Survey:bus=NODATA:not-open");
        } else {
            const bus::BusSink bus_sink(*hooks_.bus);
            const std::string scope = survey_project.empty() ? question.id : survey_project;
            const auto findings = bus_sink.survey(scope, 0, 8);
            report.steps.push_back("Survey:bus=" + std::to_string(findings.size()));
            for (const auto& finding : findings) {
                report.steps.push_back(std::string("Survey:bus-finding:") +
                                       bus::to_string(finding.kind) + ":" +
                                       finding.id.substr(0, 12));
            }
        }
    }

    /* ---- Hypothesize: the self-ideation portfolio ----------------------- */
    std::vector<invent::InventionSeed> hypotheses;
    if (!hooks_.hypothesize) {
        nodata("NODATA:no-hypothesize-hook");
    } else {
        std::vector<invent::InventionSeed> seeds;
        try {
            seeds = hooks_.hypothesize(question);
        } catch (const std::exception& e) {
            nodata(std::string("NODATA:hypothesize-exception:") + e.what());
        } catch (...) {
            nodata("NODATA:hypothesize-exception");
        }
        /* Deduplicate by id (first wins) then order by id for determinism. */
        std::map<std::string, invent::InventionSeed> unique;
        for (const auto& s : seeds) {
            if (s.id.empty()) {
                nodata("NODATA:seed-without-id");
                continue;
            }
            unique.emplace(s.id, s);
        }
        for (const auto& [id, seed] : unique) {
            (void)id;
            if (config_.max_hypotheses != 0 && hypotheses.size() >= config_.max_hypotheses) break;
            hypotheses.push_back(seed);
        }
        if (hypotheses.empty()) nodata("NODATA:no-hypotheses");
    }
    report.steps.push_back("Hypothesize:" + std::to_string(hypotheses.size()));

    /* ---- Experiment + Verify + Consolidate ------------------------------ */
    std::size_t launched = 0;
    std::size_t supported = 0;
    std::size_t refuted = 0;
    std::size_t inconclusive = 0;
    std::map<std::string, std::string> hypothesis_titles;

    auto process = [&](const invent::InventionSeed& seed, const tour::PrototypeResult& result) {
        hypothesis_titles[seed.id] = seed.title;
        ResearchArtifact artifact;
        artifact.question_id   = question.id;
        artifact.hypothesis_id = seed.id;
        artifact.method = result.artifact_sha.empty() ? std::string("NODATA:no-artifact-sha")
                                                      : ("prototype:" + result.artifact_sha);
        artifact.state = "Candidate";

        if (!result.ok) {
            artifact.result = result.nodata.empty() ? "NODATA:prototype-failed" : result.nodata;
            artifact.verdict = "INCONCLUSIVE";
            if (result.nodata.empty()) nodata("NODATA:prototype-failed:" + seed.id);
        } else {
            artifact.result = "ok;" + metric_text(result.primary_metric, result.secondary_metric,
                                                  result.secondary_metric2);

            if (!hooks_.verify) {
                artifact.verdict = "INCONCLUSIVE";
                nodata("NODATA:no-verify-hook");
            } else {
                verify::Claim claim;
                claim.id        = question.id + ":" + seed.id;
                claim.producer  = "research-workflow";
                claim.statement = seed.title.empty() ? question.text : seed.title;
                claim.unit      = artifact.method;

                verify::Verdict verdict;
                try {
                    verdict = hooks_.verify(claim, artifact.method);
                } catch (const std::exception& e) {
                    verdict = verify::Verdict{};
                    verdict.nodata = std::string("NODATA:verify-exception:") + e.what();
                } catch (...) {
                    verdict = verify::Verdict{};
                    verdict.nodata = "NODATA:verify-exception";
                }

                artifact.evidence = "verifier_sha=" + verdict.sha256 +
                                    ";cases=" + std::to_string(verdict.cases) +
                                    ";failures=" + std::to_string(verdict.failures);
                if (verdict.status == verify::VerdictStatus::Pass) {
                    /* A Pass without a receipt digest is not support. */
                    if (verdict.sha256.empty()) {
                        artifact.verdict = "INCONCLUSIVE";
                        nodata("NODATA:verifier-receipt-missing:" + seed.id);
                    } else {
                        artifact.verdict = "SUPPORTED";
                    }
                } else if (verdict.status == verify::VerdictStatus::Fail) {
                    artifact.verdict = "REFUTED";
                } else {
                    artifact.verdict = "INCONCLUSIVE";
                    if (!verdict.nodata.empty()) artifact.evidence += ";" + verdict.nodata;
                }
            }
        }

        if (artifact.verdict == "SUPPORTED") {
            ++supported;
        } else if (artifact.verdict == "REFUTED") {
            ++refuted;
        } else {
            ++inconclusive;
        }

        artifact.sha256 = artifact_sha256(artifact);
        report.artifacts.push_back(std::move(artifact));
    };

    if (!hooks_.experiment) {
        nodata("NODATA:no-experiment-hook");
    } else if (!hypotheses.empty()) {
        const std::size_t parallel = std::max<std::size_t>(1, config_.max_parallel);
        struct Pending {
            invent::InventionSeed            seed;
            std::future<tour::PrototypeResult> future;
        };
        std::vector<Pending> inflight;
        bool                 deadline_stopped = false;

        auto drain_front = [&]() {
            Pending pending = std::move(inflight.front());
            inflight.erase(inflight.begin());
            tour::PrototypeResult result;
            try {
                result = pending.future.get();
            } catch (const std::exception& e) {
                result        = tour::PrototypeResult{};
                result.nodata = std::string("NODATA:experiment-exception:") + e.what();
            } catch (...) {
                result        = tour::PrototypeResult{};
                result.nodata = "NODATA:experiment-exception";
            }
            process(pending.seed, result);
        };

        for (const auto& seed : hypotheses) {
            if (config_.max_experiments != 0 && launched >= config_.max_experiments) break;
            if (deadline_hit()) {
                nodata("NODATA:deadline-exceeded");
                deadline_stopped = true;
                break;
            }
            tour::Hypothesis hyp;
            hyp.id        = seed.id;
            hyp.thesis    = seed.title;
            hyp.mechanism = seed.mechanism;
            hyp.source    = seed.source;
            hyp.prior     = seed.assessment.feasibility;

            inflight.push_back(Pending{
                seed, std::async(std::launch::async,
                                 [hook = hooks_.experiment, hyp]() mutable { return hook(hyp); })});
            ++launched;
            while (inflight.size() >= parallel) drain_front();
        }
        while (!inflight.empty()) drain_front();
        if (!deadline_stopped && deadline_hit()) nodata("NODATA:deadline-exceeded");
    }
    report.steps.push_back("Experiment:launched=" + std::to_string(launched));
    report.steps.push_back("Verify:supported=" + std::to_string(supported) +
                           ",refuted=" + std::to_string(refuted) +
                           ",inconclusive=" + std::to_string(inconclusive));

    /* ---- Consolidate + Publish: every artifact goes through the sinks ---- */
    const std::string project =
        config_.project.empty() ? question.project : config_.project;
    std::size_t bus_published = 0;
    for (auto& artifact : report.artifacts) {
        umem::ResearchRecord record;
        record.session      = "research:" + question.id;
        record.project      = project;
        record.question_id  = artifact.question_id;
        record.question_text = question.text;
        record.hypothesis_id = artifact.hypothesis_id;
        record.hypothesis_title = hypothesis_titles.count(artifact.hypothesis_id)
                                      ? hypothesis_titles[artifact.hypothesis_id]
                                      : artifact.hypothesis_id;
        record.method       = artifact.method;
        record.evidence     = artifact.evidence;
        record.result       = artifact.result;
        record.verdict      = artifact.verdict;
        record.sha256       = artifact.sha256;
        record.shared       = config_.publish_shared;

        if (memory != nullptr && memory->is_open()) {
            umem::MemorySink sink(*memory);
            std::string merr;
            const umem::MemoryWrite write = sink.record_artifact(record, merr);
            if (write.id.empty()) {
                nodata("NODATA:memory-remember-failed:" + merr);
            } else if (write.verified) {
                artifact.state = "Verified";
                if (config_.publish_shared) ++report.published;
            }
        } else {
            nodata("NODATA:no-memory");
        }

        if (hooks_.bus != nullptr && hooks_.bus->is_open()) {
            bus::BusSink sink(*hooks_.bus);
            std::string berr;
            if (!sink.record_artifact(record, berr).empty()) {
                ++bus_published;
            } else if (!berr.empty()) {
                nodata("NODATA:bus-publish-failed:" + berr);
            }
        }

        /* The state is final now, so the digest covers it. */
        artifact.sha256 = artifact_sha256(artifact);
    }

    const auto count_state = [&report](const char* state) {
        return static_cast<std::size_t>(std::count_if(
            report.artifacts.begin(), report.artifacts.end(),
            [state](const ResearchArtifact& a) { return a.state == state; }));
    };
    report.steps.push_back("Consolidate:verified=" + std::to_string(count_state("Verified")) +
                           ",candidate=" + std::to_string(count_state("Candidate")));

    /* ---- Publish -------------------------------------------------------- */
    report.steps.push_back(research_step_name(ResearchStep::Publish));
    report.steps.push_back("Publish:shared=" + std::to_string(report.published));
    report.steps.push_back("Publish:bus=" + std::to_string(bus_published));
    if (report.published == 0 && !contains(report.nodata, "NODATA:no-memory")) {
        /* Nothing to publish is not an error, but it must be visible. */
        report.steps.push_back("Publish:nothing-supported");
    }

    report.sha256 = report_sha(question, report);
    return report;
}

const char* need_kind_name(NeedKind kind) noexcept {
    switch (kind) {
        case NeedKind::Simulation: return "Simulation";
        case NeedKind::Tooling: return "Tooling";
        case NeedKind::Audit: return "Audit";
        case NeedKind::Benchmark: return "Benchmark";
        case NeedKind::Dataset: return "Dataset";
        case NeedKind::Oracle: return "Oracle";
        case NeedKind::Count: break;
    }
    return "Count";
}

namespace {

double round6(double value) { return std::round(value * 1e6) / 1e6; }

std::string fixed6(double value) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.6f", value);
    return std::string(buf);
}

/* Shannon entropy in bits of a 3-symbol verdict distribution. */
double entropy_bits(std::size_t supported, std::size_t refuted, std::size_t inconclusive) {
    const double n = static_cast<double>(supported + refuted + inconclusive);
    if (n <= 0.0) return 0.0;
    double h = 0.0;
    for (const std::size_t count : {supported, refuted, inconclusive}) {
        if (count == 0) continue;
        const double p = static_cast<double>(count) / n;
        h -= p * std::log2(p);
    }
    return h;
}

bool all_inconclusive(const std::vector<ResearchArtifact>& artifacts) {
    for (const auto& artifact : artifacts) {
        if (artifact.verdict != "INCONCLUSIVE") return false;
    }
    return true;
}

int verdict_rank(const std::string& verdict) {
    if (verdict == "SUPPORTED") return 2;
    if (verdict == "REFUTED") return 1;
    return 0;
}

/* Strips one trailing round qualifier ("@rN" or "-alt-rN") from an axis id. */
bool strip_round_suffix(std::string& id, std::string_view marker) {
    const auto pos = id.rfind(marker);
    if (pos == std::string::npos || pos == 0) return false;
    const std::size_t digits_at = pos + marker.size();
    if (digits_at >= id.size()) return false;
    for (std::size_t i = digits_at; i < id.size(); ++i) {
        if (std::isdigit(static_cast<unsigned char>(id[i])) == 0) return false;
    }
    id.resize(pos);
    return true;
}

/* The originating axis of an id this director qualified for a later round. */
std::string axis_base(std::string id) {
    while (strip_round_suffix(id, "@r") || strip_round_suffix(id, "-alt-r")) {
    }
    return id;
}

/* True when seed_id is the axis itself or a descendant this director named
 * from it (base@rN, base-alt-rN, base-<suffix>). Guards against "a2" matching
 * an unrelated "a20". */
bool axis_covers(const std::string& seed_id, const std::string& base) {
    if (seed_id == base) return true;
    if (seed_id.rfind(base, 0) != 0 || seed_id.size() == base.size()) return false;
    const char next = seed_id[base.size()];
    return next == '-' || next == '@';
}

bool is_upgrade(const ScopeNeed& need) { return need.why.rfind("upgrade:", 0) == 0; }

double need_priority(NeedKind kind) {
    switch (kind) {
        case NeedKind::Oracle: return 0.9;
        case NeedKind::Simulation: return 0.8;
        case NeedKind::Tooling: return 0.7;
        case NeedKind::Benchmark: return 0.6;
        case NeedKind::Audit: return 0.5;
        case NeedKind::Dataset: return 0.4;
        case NeedKind::Count: break;
    }
    return 0.0;
}

/* Turns a typed NODATA on an artifact into the capabilities it is missing. */
ScopeExpansion derive_scope_needs(const ResearchArtifact& artifact) {
    ScopeExpansion expansion;
    const std::string haystack = artifact.result + ";" + artifact.evidence;
    auto add = [&](NeedKind kind, std::string what, std::string why) {
        ScopeNeed need;
        need.kind = kind;
        need.what = std::move(what);
        need.why = std::move(why);
        need.evidence = artifact.hypothesis_id + ":" + artifact.verdict + ":" + artifact.result;
        need.priority = need_priority(kind);
        expansion.needs.push_back(std::move(need));
    };
    if (haystack.find("NODATA:no-control") != std::string::npos ||
        haystack.find("NODATA:no-control-separation") != std::string::npos) {
        add(NeedKind::Tooling, "control/baseline prototype for " + artifact.hypothesis_id,
            "missing control separation");
    }
    if (haystack.find("NODATA:no-observation") != std::string::npos ||
        haystack.find("NODATA:no-experiment-hook") != std::string::npos ||
        haystack.find("NODATA:prediction-rejected") != std::string::npos) {
        add(NeedKind::Simulation, "deterministic simulation for " + artifact.hypothesis_id,
            "no simulation/experiment for the mechanism");
    }
    if (haystack.find("NODATA:no-verify-hook") != std::string::npos ||
        haystack.find("NODATA:verifier-receipt-missing") != std::string::npos ||
        haystack.find("oracle-inconclusive") != std::string::npos) {
        add(NeedKind::Oracle, "independent oracle for " + artifact.hypothesis_id,
            "no oracle receipt");
    }
    if (haystack.find("audit") != std::string::npos) {
        add(NeedKind::Audit, "audit suite for " + artifact.hypothesis_id,
            "unclassified failure class");
    }
    if (haystack.find("benchmark") != std::string::npos ||
        haystack.find("latency") != std::string::npos ||
        haystack.find("throughput") != std::string::npos) {
        add(NeedKind::Benchmark, "benchmark for " + artifact.hypothesis_id,
            "performance claim without measurement");
    }
    if (haystack.find("dataset") != std::string::npos ||
        haystack.find("insufficient-data") != std::string::npos) {
        add(NeedKind::Dataset, "dataset for " + artifact.hypothesis_id, "insufficient data");
    }
    expansion.expanded = !expansion.needs.empty();
    return expansion;
}

/* One entry per (kind, what): an upgrade supersedes a duplicate new build. */
void dedupe_needs(std::vector<ScopeNeed>& needs) {
    std::map<std::string, std::size_t> index;
    std::vector<ScopeNeed> out;
    for (auto& need : needs) {
        const std::string key = std::string(need_kind_name(need.kind)) + "|" + need.what;
        const auto it = index.find(key);
        if (it == index.end()) {
            index.emplace(key, out.size());
            out.push_back(std::move(need));
        } else if (is_upgrade(need) && !is_upgrade(out[it->second])) {
            out[it->second].why = need.why;
            out[it->second].priority = std::max(out[it->second].priority, need.priority);
        }
    }
    needs = std::move(out);
}

void dedupe_strings(std::vector<std::string>& values) {
    std::set<std::string> seen;
    std::vector<std::string> out;
    for (auto& value : values) {
        if (seen.insert(value).second) out.push_back(std::move(value));
    }
    values = std::move(out);
}

/* The deadline and wall-clock are deliberately excluded: they only stop work. */
std::string campaign_sha(const ResearchCampaign& campaign, const CampaignReport& report,
                         const std::vector<ResearchArtifact>& artifacts) {
    std::string text = "research-campaign-v2\n";
    field(text, "id", campaign.id);
    field(text, "question", campaign.question);
    field(text, "project", campaign.project);
    field(text, "rounds", std::to_string(campaign.rounds));
    field(text, "breadth", std::to_string(campaign.breadth));
    field(text, "require_control", campaign.require_control ? "1" : "0");
    field(text, "max_expansions", std::to_string(campaign.max_expansions));
    field(text, "max_depth", std::to_string(campaign.max_depth));
    for (const auto& line : campaign.pre_registered_kill_lines) field(text, "kill_line", line);
    field(text, "rounds_run", std::to_string(report.rounds_run));
    field(text, "axes_explored", std::to_string(report.axes_explored));
    field(text, "unique_axes", std::to_string(report.unique_axes));
    field(text, "information_gain_bits", fixed6(report.information_gain_bits));
    field(text, "stop_reason", report.stop_reason);
    field(text, "expansions_built", std::to_string(report.expansions_built));
    for (const auto& expansion : report.expansions) {
        field(text, "expansion",
              std::to_string(expansion.depth) + "|" + expansion.requester + "|" +
                  need_kind_name(expansion.need.kind) + "|" + expansion.need.what + "|" +
                  expansion.need.why + "|" + (expansion.built ? "1" : "0") + "|" +
                  expansion.outcome + "|" + expansion.resumed);
    }
    for (const auto& sub : report.sub_questions) field(text, "sub_question", sub);
    for (const auto& followup : report.followups) field(text, "followup", followup);
    for (const auto& artifact : artifacts) field(text, "artifact", artifact.sha256);
    return core::sha256_hex(text);
}

} // namespace

CampaignReport ResearchWorkflow::run_campaign(const ResearchCampaign& campaign) {
    CampaignReport report;
    std::vector<ResearchArtifact> artifacts;

    if (campaign.id.empty() || campaign.question.empty()) {
        report.stop_reason = "NODATA:empty-campaign";
        report.sha256 = campaign_sha(campaign, report, artifacts);
        return report;
    }

    std::unique_ptr<umem::UniversalMemory> owned_memory;
    umem::UniversalMemory* memory = hooks_.memory;
    if (memory == nullptr && !config_.memory_db.empty()) {
        owned_memory = std::make_unique<umem::UniversalMemory>();
        std::string err;
        if (!owned_memory->open(config_.memory_db, err)) {
            owned_memory.reset();
        } else {
            memory = owned_memory.get();
        }
    }
    const std::string project = config_.project.empty() ? campaign.project : config_.project;

    /* One axis -> one artifact. Pure with respect to the campaign state: the
     * expansion resume may call it again after a prerequisite is built. */
    auto evaluate_axis = [&](const invent::InventionSeed& seed) -> ResearchArtifact {
        tour::Hypothesis hypothesis;
        hypothesis.id = seed.id;
        hypothesis.thesis = seed.title;
        hypothesis.mechanism = seed.mechanism;
        hypothesis.source = seed.source;
        hypothesis.prior = seed.assessment.feasibility;

        ResearchArtifact artifact;
        artifact.question_id = campaign.id;
        artifact.hypothesis_id = seed.id;
        artifact.state = "Candidate";

        tour::PrototypeResult result;
        bool ran = false;
        if (hooks_.simulate) {
            ran = true;
            SimulationProbe probe;
            try {
                probe = hooks_.simulate(hypothesis);
            } catch (const std::exception& e) {
                probe = SimulationProbe{};
                probe.note = std::string("NODATA:simulate-exception:") + e.what();
            } catch (...) {
                probe = SimulationProbe{};
                probe.note = "NODATA:simulate-exception";
            }
            if (!probe.has_observation) {
                result.ok = false;
                result.nodata = probe.note.empty() ? "NODATA:no-observation" : probe.note;
            } else {
                const double sigma = probe.sigma > 0.0 ? probe.sigma : 1.0;
                const double residual = std::abs(probe.predicted - probe.observed) / sigma;
                result.ok = residual <= kSimulationResidualThreshold;
                result.primary_metric = 1.0 / (1.0 + residual);
                result.secondary_metric = residual;
                result.artifact_sha = core::sha256_hex(
                    "simulation-v1\npredicted=" + fixed6(probe.predicted) +
                    "\nobserved=" + fixed6(probe.observed) + "\nsigma=" + fixed6(sigma));
                if (!result.ok) result.nodata = "NODATA:prediction-rejected";
            }
        } else if (hooks_.experiment) {
            ran = true;
            try {
                result = hooks_.experiment(hypothesis);
            } catch (const std::exception& e) {
                result = tour::PrototypeResult{};
                result.nodata = std::string("NODATA:experiment-exception:") + e.what();
            } catch (...) {
                result = tour::PrototypeResult{};
                result.nodata = "NODATA:experiment-exception";
            }
        }
        if (!ran) {
            result.ok = false;
            result.nodata = "NODATA:no-experiment-hook";
        }

        artifact.method = result.artifact_sha.empty()
                              ? std::string("NODATA:no-artifact-sha")
                              : ("prototype:" + result.artifact_sha);

        if (!result.ok) {
            artifact.result = result.nodata.empty() ? "NODATA:prototype-failed" : result.nodata;
            artifact.verdict = "INCONCLUSIVE";
            return artifact;
        }

        artifact.result = "ok;" + metric_text(result.primary_metric, result.secondary_metric,
                                              result.secondary_metric2);

        bool have_control = false;
        tour::PrototypeResult control;
        if (hooks_.control) {
            try {
                control = hooks_.control(hypothesis);
                have_control = control.ok;
            } catch (...) {
                have_control = false;
            }
        }
        double separation = 0.0;
        bool separated = false;
        if (have_control) {
            const double denominator = std::max(1.0, std::abs(control.primary_metric));
            separation = (result.primary_metric - control.primary_metric) / denominator;
            separated = separation >= kControlSeparationMargin;
            artifact.evidence = "control_primary=" + fixed6(control.primary_metric) +
                                ";separation=" + fixed6(separation);
        }

        if (!have_control) {
            artifact.result += campaign.require_control ? ";NODATA:no-control"
                                                        : ";NODATA:no-control-separation";
            artifact.verdict = "INCONCLUSIVE";
            return artifact;
        }
        if (!separated) {
            artifact.result += ";NODATA:no-control-separation";
            artifact.verdict = "INCONCLUSIVE";
            return artifact;
        }
        if (!hooks_.verify) {
            artifact.result += ";NODATA:no-verify-hook";
            artifact.verdict = "INCONCLUSIVE";
            return artifact;
        }

        verify::Claim claim;
        claim.id = campaign.id + ":" + seed.id;
        claim.producer = "research-campaign";
        claim.statement = seed.title.empty() ? campaign.question : seed.title;
        claim.unit = artifact.method;

        verify::Verdict verdict;
        try {
            verdict = hooks_.verify(claim, artifact.method);
        } catch (const std::exception& e) {
            verdict = verify::Verdict{};
            verdict.nodata = std::string("NODATA:verify-exception:") + e.what();
        } catch (...) {
            verdict = verify::Verdict{};
            verdict.nodata = "NODATA:verify-exception";
        }
        artifact.evidence += (artifact.evidence.empty() ? "" : ";") + std::string("verifier_sha=") +
                             verdict.sha256 + ";cases=" + std::to_string(verdict.cases) +
                             ";failures=" + std::to_string(verdict.failures);
        if (verdict.status == verify::VerdictStatus::Pass) {
            if (verdict.sha256.empty()) {
                artifact.verdict = "INCONCLUSIVE";
                artifact.evidence += ";NODATA:verifier-receipt-missing";
            } else {
                artifact.verdict = "SUPPORTED";
            }
        } else if (verdict.status == verify::VerdictStatus::Fail) {
            artifact.verdict = "REFUTED";
            if (!verdict.first_failure.empty()) {
                artifact.evidence += ";first_failure=" + verdict.first_failure;
            }
        } else {
            artifact.verdict = "INCONCLUSIVE";
            if (!verdict.nodata.empty()) artifact.evidence += ";" + verdict.nodata;
        }
        return artifact;
    };

    auto consolidate = [&](const invent::InventionSeed& seed, std::size_t round,
                           ResearchArtifact& artifact) {
        if (memory == nullptr || !memory->is_open()) return;
        umem::SolvedUnit unit;
        unit.project = project;
        unit.problem = campaign.question + " :: " + (seed.title.empty() ? seed.id : seed.title);
        unit.approach = artifact.method;
        unit.result = artifact.result;
        unit.tags = {"research",        "project:" + project,  "question:" + campaign.id,
                     "campaign:" + campaign.id, "round:" + std::to_string(round),
                     "verdict:" + artifact.verdict};
        if (config_.publish_shared) unit.tags.push_back("shared");
        if (artifact.verdict == "SUPPORTED") {
            unit.evidence = "verdict=SUPPORTED;" + artifact.evidence + ";result=" + artifact.result;
        } else {
            unit.evidence = "verdict=" + artifact.verdict + ";reason=" + artifact.result;
            if (!artifact.evidence.empty()) unit.evidence += ";" + artifact.evidence;
            if (artifact.verdict == "REFUTED") unit.tags.push_back("do-not-repeat");
        }
        std::string err;
        const std::string id = memory->remember(unit, err);
        if (!id.empty() && artifact.verdict == "SUPPORTED") {
            if (memory->promote(id, unit.evidence, err)) artifact.state = "Verified";
        }
    };

    std::map<std::string, std::string> axis_evidence; /* base axis -> evidence text */
    std::set<std::string> explored_axes;
    std::set<std::string> previous_axes;
    std::vector<ResearchArtifact> previous;
    std::size_t expansions = 0;
    bool truncation_recorded = false;

    for (std::size_t round = 1; round <= campaign.rounds; ++round) {
        const auto round_start = std::chrono::steady_clock::now();
        auto round_elapsed_ns = [&round_start]() -> std::uint64_t {
            return static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::nanoseconds>(
                    std::chrono::steady_clock::now() - round_start)
                    .count());
        };
        auto round_deadline_hit = [&]() {
            return campaign.round_deadline_ns != 0 &&
                   round_elapsed_ns() >= campaign.round_deadline_ns;
        };

        if (!hooks_.expand) {
            report.stop_reason = "NODATA:no-expand-hook";
            break;
        }
        ++report.rounds_run;

        std::vector<invent::InventionSeed> seeds;
        try {
            seeds = hooks_.expand(campaign, round, previous);
        } catch (const std::exception& e) {
            report.stop_reason = std::string("NODATA:expand-exception:") + e.what();
            break;
        } catch (...) {
            report.stop_reason = "NODATA:expand-exception";
            break;
        }
        std::sort(seeds.begin(), seeds.end(),
                  [](const invent::InventionSeed& a, const invent::InventionSeed& b) {
                      return a.id < b.id;
                  });

        const bool previous_decisive = !all_inconclusive(previous);
        std::vector<invent::InventionSeed> round_seeds;
        std::set<std::string> round_axes;
        for (auto seed : seeds) {
            if (seed.id.empty()) continue;
            if (campaign.breadth != 0 && round_seeds.size() >= campaign.breadth) break;
            const std::string base = seed.id;
            const std::string evidence = seed.mechanism + "|" + seed.source;
            const auto it = axis_evidence.find(base);
            if (it != axis_evidence.end() && it->second == evidence) continue;
            if (it != axis_evidence.end()) seed.id = base + "@r" + std::to_string(round);
            axis_evidence[base] = evidence;
            round_axes.insert(base);
            round_seeds.push_back(std::move(seed));
        }

        /* Keep the space expanding: a decisive round must lead to at least one
         * axis the previous round did not have. */
        if (round > 1 && previous_decisive) {
            bool has_new = false;
            for (const auto& axis : round_axes) {
                if (previous_axes.find(axis) == previous_axes.end()) {
                    has_new = true;
                    break;
                }
            }
            if (!has_new) {
                for (const auto& artifact : previous) {
                    if (artifact.verdict == "INCONCLUSIVE") continue;
                    invent::InventionSeed seed;
                    seed.id = artifact.hypothesis_id + "-expand-r" + std::to_string(round);
                    seed.title = "expand " + artifact.hypothesis_id;
                    seed.mechanism = "expand:" + artifact.verdict + ":" + artifact.method;
                    seed.source = "campaign:" + campaign.id;
                    seed.kind = invent::CampaignKind::Discovery;
                    axis_evidence[seed.id] = seed.mechanism + "|" + seed.source;
                    round_axes.insert(seed.id);
                    if (campaign.breadth == 0 || round_seeds.size() < campaign.breadth) {
                        round_seeds.push_back(std::move(seed));
                    }
                    break;
                }
            }
        }

        /* Negative baseline: a REFUTED axis is a seed, never a dead end. The
         * next round must contain an alternative-mechanism axis for it. The
         * expand hook may provide one (an id derived from the refuted axis);
         * otherwise the director synthesises one deterministically. */
        if (round > 1) {
            for (const auto& artifact : previous) {
                if (artifact.verdict != "REFUTED") continue;
                const std::string base = axis_base(artifact.hypothesis_id);
                bool covered = false;
                for (const auto& seed : round_seeds) {
                    if (axis_covers(seed.id, base)) {
                        covered = true;
                        break;
                    }
                }
                if (covered) {
                    report.followups.push_back("alt-mechanism:" + base + ":provided");
                    continue;
                }
                invent::InventionSeed seed;
                seed.id = base + "-alt-r" + std::to_string(round);
                seed.title = "alternative mechanism for " + base;
                seed.mechanism = "alt-mechanism:refuted:" + artifact.result;
                seed.source = "campaign:" + campaign.id + ":negative-baseline";
                if (!artifact.evidence.empty()) seed.evidence.push_back(artifact.evidence);
                seed.kind = invent::CampaignKind::Discovery;
                axis_evidence[seed.id] = seed.mechanism + "|" + seed.source;
                round_axes.insert(seed.id);
                std::string reason = "alt-mechanism:" + base + ":synthesized";
                if (campaign.breadth == 0 || round_seeds.size() < campaign.breadth) {
                    round_seeds.push_back(std::move(seed));
                } else {
                    reason += ":NODATA:breadth";
                }
                report.followups.push_back(std::move(reason));
            }
        }

        if (round_seeds.empty()) {
            report.stop_reason = "NODATA:no-new-axes";
            break;
        }

        std::vector<ResearchArtifact> current;
        bool deadline_stopped = false;
        for (const auto& seed : round_seeds) {
            if (round_deadline_hit()) {
                deadline_stopped = true;
                break;
            }

            ResearchArtifact artifact = evaluate_axis(seed);

            /* ---- Scope expansion: build what the evidence says is missing --- */
            std::size_t depth = 0;
            while (artifact.verdict == "INCONCLUSIVE" && depth < campaign.max_depth) {
                ScopeExpansion proposed;
                if (hooks_.scope) {
                    try {
                        proposed = hooks_.scope(campaign, artifact, depth);
                    } catch (...) {
                        proposed = ScopeExpansion{};
                    }
                }
                if (proposed.needs.empty()) proposed = derive_scope_needs(artifact);
                for (const auto& sub : proposed.new_sub_questions) {
                    report.sub_questions.push_back(sub);
                }
                if (proposed.needs.empty()) break;
                dedupe_needs(proposed.needs);
                std::sort(proposed.needs.begin(), proposed.needs.end(),
                          [](const ScopeNeed& a, const ScopeNeed& b) {
                              if (a.priority != b.priority) return a.priority > b.priority;
                              if (a.kind != b.kind) return a.kind < b.kind;
                              return a.what < b.what;
                          });

                bool any_built = false;
                bool cap_hit = false;
                for (const auto& need : proposed.needs) {
                    report.sub_questions.push_back(std::string("build:") +
                                                   need_kind_name(need.kind) + ":" + need.what);
                    if (expansions >= campaign.max_expansions) {
                        cap_hit = true;
                        if (!truncation_recorded) {
                            ScopeExpansionRecord record;
                            record.depth = depth + 1;
                            record.requester = seed.id;
                            record.need = need;
                            record.built = false;
                            record.outcome = "NODATA:max-expansions";
                            report.followups.push_back(
                                std::string("prerequisite:") + need_kind_name(need.kind) +
                                ":" + need.what + ":depth=" + std::to_string(depth + 1) +
                                ":outcome=" + record.outcome);
                            report.expansions.push_back(std::move(record));
                            truncation_recorded = true;
                        }
                        continue;
                    }
                    ++expansions;
                    ScopeExpansionRecord record;
                    record.depth = depth + 1;
                    record.requester = seed.id;
                    record.need = need;
                    ScopeOutcome outcome;
                    if (!hooks_.build_scope) {
                        outcome.result = "NODATA:no-scope-builder";
                    } else {
                        try {
                            outcome = hooks_.build_scope(need, depth + 1);
                        } catch (const std::exception& e) {
                            outcome = ScopeOutcome{};
                            outcome.result =
                                std::string("NODATA:scope-builder-exception:") + e.what();
                        } catch (...) {
                            outcome = ScopeOutcome{};
                            outcome.result = "NODATA:scope-builder-exception";
                        }
                    }
                    if (outcome.result.empty()) {
                        outcome.result = outcome.built ? "built" : "NODATA:scope-build-failed";
                    }
                    record.built = outcome.built;
                    record.outcome = outcome.result;
                    report.followups.push_back(
                        std::string("prerequisite:") + need_kind_name(need.kind) + ":" +
                        need.what + ":depth=" + std::to_string(depth + 1) +
                        ":outcome=" + record.outcome);
                    report.expansions.push_back(std::move(record));
                    if (outcome.built) {
                        any_built = true;
                        ++report.expansions_built;
                    }
                }

                if (!any_built) break; /* cannot build: keep the remaining axes */
                /* Resume the parent with the new capability. */
                ResearchArtifact resumed = evaluate_axis(seed);
                if (verdict_rank(resumed.verdict) > verdict_rank(artifact.verdict)) {
                    artifact = resumed;
                }
                for (auto& record : report.expansions) {
                    if (record.requester == seed.id && record.resumed.empty()) {
                        record.resumed = artifact.verdict;
                    }
                }
                if (cap_hit) break;
                ++depth;
            }

            consolidate(seed, round, artifact);
            artifact.sha256 = artifact_sha256(artifact);
            std::string base = artifact.hypothesis_id;
            const auto at = base.find("@r");
            if (at != std::string::npos) base.resize(at);
            explored_axes.insert(base);
            current.push_back(std::move(artifact));
        }

        for (const auto& artifact : current) artifacts.push_back(artifact);

        if (deadline_stopped) {
            report.stop_reason = "NODATA:round-deadline";
            break;
        }

        /* ---- Kill lines ------------------------------------------------ */
        bool killed = false;
        for (const auto& line : campaign.pre_registered_kill_lines) {
            if (line.empty()) continue;
            for (const auto& artifact : current) {
                const std::string haystack = artifact.verdict + ";" + artifact.result + ";" +
                                             artifact.evidence + ";" + artifact.method;
                if (haystack.find(line) != std::string::npos) {
                    report.stop_reason = "Killed:" + line + ";evidence=" +
                                         artifact.hypothesis_id + ":" + artifact.verdict +
                                         ":" + artifact.result;
                    killed = true;
                    break;
                }
            }
            if (killed) break;
        }
        if (killed) break;

        previous_axes = std::move(round_axes);
        previous = std::move(current);
    }

    report.axes_explored = artifacts.size();
    report.unique_axes = explored_axes.size();

    std::size_t supported = 0;
    std::size_t refuted = 0;
    std::size_t inconclusive = 0;
    for (const auto& artifact : artifacts) {
        if (artifact.verdict == "SUPPORTED") ++supported;
        else if (artifact.verdict == "REFUTED") ++refuted;
        else ++inconclusive;
    }
    const double h0 = std::log2(3.0);
    const double h1 = entropy_bits(supported, refuted, inconclusive);
    const double n = static_cast<double>(artifacts.size());
    report.information_gain_bits = round6(n * (h0 - h1));

    dedupe_strings(report.sub_questions);
    if (report.stop_reason.empty()) report.stop_reason = "Completed";
    report.sha256 = campaign_sha(campaign, report, artifacts);

    if (owned_memory) owned_memory->close();
    return report;
}

} // namespace cyber::research
