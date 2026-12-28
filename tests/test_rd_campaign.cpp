// R&D campaign engine tests: criterion honesty, canonical persistence,
// falsification -> mechanism change, success only from a valid satisfying
// measurement, typed budget exhaustion, determinism, and the measured runner.

#include "cyber/rd_campaign.hpp"

#include "scratch_root.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

using cyber::rd::CampaignState;
using cyber::rd::Criterion;
using cyber::rd::Experiment;
using cyber::rd::Hypothesis;
using cyber::rd::Measurement;
using cyber::rd::StepResult;

namespace {

test_support::ScratchRoot g_scratch;
const std::string kScratch = g_scratch.path().string();

int g_failed = 0;

#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - "        \
                      << (msg) << "\n";                                          \
            ++g_failed;                                                           \
        }                                                                         \
    } while (0)

bool is_hex64(std::string_view s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}

std::string clip(const std::string& s, std::size_t n) {
    if (s.size() <= n) return s;
    return s.substr(0, n - 1) + "~";
}

Criterion make_criterion(Criterion::Kind kind, double threshold, const std::string& id) {
    Criterion c;
    c.id = id;
    c.kind = kind;
    c.threshold = threshold;
    c.description = "test criterion";
    return c;
}

Experiment make_experiment(const std::string& id, const std::string& hypothesis_id,
                           const std::string& configuration) {
    Experiment e;
    e.id = id;
    e.hypothesis_id = hypothesis_id;
    e.configuration = configuration;
    e.control = "x=0 (null parameter, matched procedure, no effect expected)";
    return e;
}

Measurement make_measurement(const std::string& experiment_id, double value, bool valid = true,
                             const std::string& nodata = "") {
    Measurement m;
    m.experiment_id = experiment_id;
    m.value = value;
    m.samples = {value};
    m.unit = "u";
    m.valid = valid;
    m.nodata_reason = nodata;
    return m;
}

CampaignState base_state() {
    CampaignState s;
    s.campaign_id = "test-campaign";
    s.target = "synthetic";
    s.criterion_json = cyber::rd::criterion_to_json(
        make_criterion(Criterion::Kind::AboveThreshold, 7.0, "c1"));
    Hypothesis h;
    h.id = "H1";
    h.statement = "seed hypothesis";
    h.rationale = "seed";
    h.mechanism = "grid:lo=0:hi=10:step=0.5";
    h.prior = 0.8;
    s.hypotheses.push_back(h);
    s.status = "running";
    return s;
}

/* ==========================================================================
 * 1. Criterion semantics
 * ========================================================================== */

void test_criterion_semantics() {
    const std::vector<double> none;
    const double nan = std::nan("");

    const Criterion below = make_criterion(Criterion::Kind::BelowThreshold, 1.0, "below");
    CHECK(below.satisfied(0.5, none), "below: 0.5 < 1");
    CHECK(!below.satisfied(1.0, none), "below: at the threshold is not below");
    CHECK(!below.satisfied(2.0, none), "below: 2 > 1");
    CHECK(!below.satisfied(0.5, {nan}), "below: a NaN sample invalidates");
    CHECK(!below.satisfied(nan, none), "below: a NaN measurement is not a pass");

    const Criterion above = make_criterion(Criterion::Kind::AboveThreshold, 1.0, "above");
    CHECK(above.satisfied(2.0, none), "above: 2 > 1");
    CHECK(!above.satisfied(1.0, none), "above: at the threshold is not above");

    const Criterion equals = make_criterion(Criterion::Kind::Equals, 1.0, "equals");
    CHECK(equals.satisfied(1.0 + 1e-12, none), "equals: within relative epsilon");
    CHECK(!equals.satisfied(1.1, none), "equals: outside epsilon");

    const Criterion interval = make_criterion(Criterion::Kind::IntervalClearOfZero, 0.0, "interval");
    CHECK(interval.satisfied(1.0, {1.0, 1.1, 0.9, 1.05, 0.95}), "interval: positive CI clear of zero");
    CHECK(interval.satisfied(-1.0, {-1.0, -1.1, -0.9, -1.05, -0.95}), "interval: negative CI clear of zero");
    CHECK(!interval.satisfied(0.0, {-0.1, 0.1}), "interval: CI containing zero is not clear");
    CHECK(!interval.satisfied(1.0, {1.0}), "interval: a single sample has no CI");
    CHECK(!interval.satisfied(1.0, {}), "interval: no samples, no CI");
    CHECK(!interval.satisfied(5.0, {1.0, 1.1, 0.9, 1.05, 0.95}), "interval: measured outside the CI");
    CHECK(!interval.satisfied(1.0, {1.0, nan, 0.9}), "interval: a NaN sample invalidates");

    const Criterion test = make_criterion(Criterion::Kind::TestPasses, 0.0, "test");
    CHECK(test.satisfied(1.0, {1.0, 1.0}), "test: all boolean samples pass");
    CHECK(!test.satisfied(1.0, {1.0, 0.0}), "test: one boolean failure fails");
    CHECK(!test.satisfied(1.0, {}), "test: no boolean sample is not a pass");
    CHECK(!test.satisfied(1.0, {2.0}), "test: a non-boolean sample is not a pass");
    CHECK(!test.satisfied(0.0, {1.0}), "test: measured below 0.5 fails");

    const Measurement nodata = make_measurement("E1", 100.0, true, "probe-timeout");
    CHECK(!nodata.usable(), "a measurement with a NODATA reason is unusable");
    CHECK(nodata.status() == "NODATA:probe-timeout", "status carries the typed reason");
    const Measurement invalid = make_measurement("E1", 100.0, false);
    CHECK(!invalid.usable(), "an invalid measurement is unusable");
    CHECK(invalid.status() == "NODATA:invalid", "invalid without reason is NODATA:invalid");
    CHECK(make_measurement("E1", 1.0).status() == "TARGET", "a valid measurement is TARGET");
}

/* ==========================================================================
 * 2. Persistence
 * ========================================================================== */

void test_persistence_roundtrip(const CampaignState& state, const std::string& path) {
    std::string err;
    CHECK(cyber::rd::save(path, state, &err), "save succeeds: " + err);

    CampaignState loaded;
    CHECK(cyber::rd::load(path, &loaded, &err), "load succeeds: " + err);
    CHECK(cyber::rd::to_canonical_json(loaded) == cyber::rd::to_canonical_json(state),
          "round-trip is byte-identical");
    CHECK(loaded.status == state.status, "status round-trips");
    CHECK(loaded.ledger_sha256 == state.ledger_sha256, "receipt round-trips");
    CHECK(loaded.hypotheses.size() == state.hypotheses.size(), "hypotheses round-trip");
    CHECK(loaded.experiments.size() == state.experiments.size(), "experiments round-trip");
    CHECK(loaded.measurements.size() == state.measurements.size(), "measurements round-trip");

    CampaignState missing;
    CHECK(!cyber::rd::load(path + ".does-not-exist", &missing, &err), "missing file fails");
    CHECK(err.rfind("rd-campaign:open-failed", 0) == 0, "missing file is a typed error: " + err);

    CampaignState bad = state;
    bad.best_value = std::nan("");
    CHECK(!cyber::rd::save(path, bad, &err), "non-finite value is refused");
    CHECK(err.rfind("rd-campaign:non-finite", 0) == 0, "non-finite is a typed error: " + err);
}

/* ==========================================================================
 * 3. Falsification changes the mechanism
 * ========================================================================== */

void test_falsified_yields_new_mechanism() {
    CampaignState s = base_state();
    s.experiments.push_back(make_experiment("E1", "H1", "x=0.5"));
    s.experiments.push_back(make_experiment("E2", "H1", "x=1"));
    s.measurements.push_back(make_measurement("E1", 3.0));
    s.measurements.push_back(make_measurement("E2", 4.0));

    const StepResult r = cyber::rd::step(s);
    CHECK(r.action == "analyze", "falsification is an analyze step");
    CHECK(!r.done, "falsification does not end the campaign");
    CHECK(r.next_hypothesis.mechanism != s.hypotheses.front().mechanism,
          "the new hypothesis changes the mechanism");
    CHECK(r.next_hypothesis.mechanism == "grid:lo=0:hi=10:step=0.25",
          "the mechanism ladder halves the grid step");
    CHECK(r.next_hypothesis.rationale.find("falsified H1") != std::string::npos,
          "the falsification is recorded as rationale");
    CHECK(s.hypotheses.size() == 2, "the new hypothesis is appended");
    CHECK(s.status == "running", "the campaign keeps running");

    CHECK(cyber::rd::next_mechanism("grid:lo=0:hi=10:step=1") == "grid:lo=0:hi=10:step=0.5",
          "ladder: 1 -> 0.5");
    CHECK(cyber::rd::next_mechanism("grid:lo=0:hi=10:step=0.25") == "bisect:lo=0:hi=10",
          "ladder: 0.25 -> bisect");
    CHECK(cyber::rd::next_mechanism("bisect:lo=0:hi=10").empty(), "ladder: bisect is terminal");
    CHECK(cyber::rd::next_mechanism("garbage").empty(), "ladder: unknown mechanism is terminal");
}

/* ==========================================================================
 * 4. Success requires a usable, satisfying measurement
 * ========================================================================== */

void test_success_requires_valid_measurement() {
    /* A NODATA measurement whose nominal value would pass must not succeed. */
    CampaignState s = base_state();
    s.max_rounds = 0; /* force the typed budget stop after analysis */
    s.experiments.push_back(make_experiment("E1", "H1", "x=5"));
    s.measurements.push_back(make_measurement("E1", 100.0, false, "probe-timeout"));
    StepResult r = cyber::rd::step(s);
    CHECK(s.status != "succeeded", "a NODATA measurement never succeeds");
    CHECK(s.ledger_sha256.empty(), "no receipt without a measurement");
    CHECK(r.done, "the campaign stops");
    CHECK(r.reason.rfind("round-budget-exhausted", 0) == 0, "typed budget stop: " + r.reason);

    /* The same value, valid, succeeds and mints a receipt. */
    CampaignState good = base_state();
    good.experiments.push_back(make_experiment("E1", "H1", "x=5"));
    good.measurements.push_back(make_measurement("E1", 8.0));
    good.measurements.push_back(make_measurement("E1.control", 0.0));
    r = cyber::rd::step(good);
    CHECK(good.status == "succeeded", "a valid satisfying measurement succeeds");
    CHECK(r.done && r.action == "conclude", "success concludes");
    CHECK(r.reason.rfind("criterion-satisfied", 0) == 0, "success carries a typed reason");
    CHECK(is_hex64(good.ledger_sha256), "success mints a 64-hex receipt");
    CHECK(good.best_config == "x=5", "best configuration is recorded");
    CHECK(std::abs(good.best_value - 8.0) < 1e-12, "best value is the measured value");

    /* A matched control that also satisfies makes the success non-attributable. */
    CampaignState contended = base_state();
    contended.experiments.push_back(make_experiment("E1", "H1", "x=5"));
    contended.measurements.push_back(make_measurement("E1", 8.0));
    contended.measurements.push_back(make_measurement("E1.control", 9.0));
    r = cyber::rd::step(contended);
    CHECK(contended.status != "succeeded", "a contending control blocks success");
    CHECK(r.reason.rfind("control-contends", 0) == 0, "contending control is typed: " + r.reason);
}

/* ==========================================================================
 * 5. Typed budget exhaustion
 * ========================================================================== */

void test_budget_exhaustion_is_typed() {
    CampaignState s = base_state();
    s.max_rounds = 1;
    StepResult r = cyber::rd::step(s);
    CHECK(r.action == "propose", "first step proposes");
    CHECK(s.round == 1, "the round counter advances");

    s.measurements.push_back(make_measurement(r.next_experiment.id, 3.0));
    r = cyber::rd::step(s);
    CHECK(r.done, "budget stop is terminal");
    CHECK(s.status == "budget-exhausted", "status is budget-exhausted");
    CHECK(r.reason.rfind("round-budget-exhausted", 0) == 0, "typed reason: " + r.reason);
    CHECK(s.ledger_sha256.empty(), "budget exhaustion mints no success receipt");

    /* Terminal states are stable: another step concludes without changing them. */
    const StepResult again = cyber::rd::step(s);
    CHECK(again.done && again.reason == "terminal:budget-exhausted", "terminal state is stable");
}

/* ==========================================================================
 * 6. Malformed input is a typed error
 * ========================================================================== */

void test_malformed_json_typed_error() {
    CampaignState out;
    std::string err;

    CHECK(!cyber::rd::parse_campaign("{ not json", out, &err), "malformed JSON fails");
    CHECK(err.rfind("rd-campaign:", 0) == 0, "malformed JSON is typed: " + err);

    CHECK(!cyber::rd::parse_campaign("{} garbage", out, &err), "trailing data fails");
    CHECK(err.rfind("rd-campaign:parse-error:trailing-data", 0) == 0, "trailing data is typed: " + err);

    CHECK(!cyber::rd::parse_campaign(
              R"({"schema":"other","version":1,"criterion":{"id":"c","kind":"Equals"},"hypotheses":[]})",
              out, &err),
          "schema mismatch fails");
    CHECK(err.rfind("rd-campaign:schema-mismatch", 0) == 0, "schema mismatch is typed: " + err);

    CHECK(!cyber::rd::parse_campaign(
              R"({"schema":"cyber.rd.campaign","version":1,"hypotheses":[]})", out, &err),
          "missing criterion fails");
    CHECK(err.find("criterion") != std::string::npos, "missing criterion is named: " + err);

    CHECK(!cyber::rd::parse_campaign(
              R"({"schema":"cyber.rd.campaign","version":1,"criterion":{"id":"c","kind":"Nonsense"},"hypotheses":[]})",
              out, &err),
          "unknown criterion kind fails");
    CHECK(err.rfind("rd-campaign:bad-kind", 0) == 0, "bad kind is typed: " + err);

    CHECK(!cyber::rd::parse_campaign(
              R"({"schema":"cyber.rd.campaign","version":1,"criterion":{"id":"c","kind":"Equals"},"hypotheses":[{"id":3,"mechanism":"x"}]})",
              out, &err),
          "a wrongly typed field fails");
    CHECK(err.rfind("rd-campaign:type", 0) == 0, "type error is typed: " + err);

    Criterion c;
    CHECK(!cyber::rd::criterion_from_json("{\"id\":\"c\",\"kind\":\"Equals\"", c, &err),
          "truncated criterion JSON fails");
    CHECK(err.rfind("rd-campaign:criterion:parse-error", 0) == 0, "criterion parse error is typed: " + err);
}

/* ==========================================================================
 * 7. The measured campaign runner (demonstration)
 * ========================================================================== */

double response(double x) { return 10.0 * x / (1.0 + x); }
double wobble(double x, int k) { return 0.15 * std::sin(7.0 * x + 0.9 * static_cast<double>(k)); }

Measurement measure_at(const std::string& experiment_id, double x, int seed) {
    Measurement m;
    m.experiment_id = experiment_id;
    m.unit = "throughput";
    double sum = 0.0;
    for (int k = 0; k < 5; ++k) {
        const double v = response(x) + wobble(x, k + seed);
        m.samples.push_back(v);
        sum += v;
    }
    m.value = sum / 5.0;
    m.valid = true;
    return m;
}

CampaignState run_demo(bool print) {
    CampaignState s;
    s.campaign_id = "demo-throughput";
    s.target = "synthetic saturating throughput response 10x/(1+x), noisy";
    const Criterion criterion = make_criterion(Criterion::Kind::AboveThreshold, 7.0, "throughput>=7");
    s.criterion_json = cyber::rd::criterion_to_json(criterion);
    s.max_rounds = 8;
    s.status = "running";

    Hypothesis h;
    h.id = "H1";
    h.statement = "a coarse grid finds a parameter value above the throughput criterion";
    h.rationale = "seed: the response is monotone, so a coarse sweep is cheap";
    h.mechanism = "grid:lo=0:hi=10:step=0.5";
    h.prior = 0.8;
    s.hypotheses.push_back(h);

    if (print) {
        std::printf("\n");
        std::printf("+-------+-----+------------------------------+-----+----------+----------------------------------+-----------+-----------+----------+\n");
        std::printf("| %5s | %-3s | %-28s | %-3s | %-8s | %-32s | %9s | %-9s | %8s |\n",
                    "round", "hyp", "mechanism", "exp", "config", "matched control", "measured",
                    "criterion", "control");
        std::printf("+-------+-----+------------------------------+-----+----------+----------------------------------+-----------+-----------+----------+\n");
    }

    StepResult r;
    std::uint32_t guard = 0;
    while (guard++ < 64) {
        r = cyber::rd::step(s);
        if (r.action == "propose") {
            const Experiment& e = r.next_experiment;
            const double x = std::strtod(e.configuration.c_str() + 2, nullptr);
            const Measurement m = measure_at(e.id, x, static_cast<int>(s.round));
            const Measurement cm = measure_at(e.id + ".control", 0.0, 0);
            s.measurements.push_back(m);
            s.measurements.push_back(cm);
            if (print) {
                std::printf("| %5u | %-3s | %-28s | %-3s | %-8s | %-32s | %9.4f | %-9s | %8.4f |\n",
                            static_cast<unsigned>(s.round), s.hypotheses.back().id.c_str(),
                            clip(s.hypotheses.back().mechanism, 28).c_str(), e.id.c_str(),
                            e.configuration.c_str(), clip(e.control, 32).c_str(), m.value,
                            criterion.satisfied(m.value, m.samples) ? "SATISFIED" : "fails", cm.value);
            }
        } else if (r.action == "analyze") {
            if (print) {
                std::printf("| %5s | %-3s | %-28s | %-3s | %-8s | %-32s | %9s | %-9s | %8s |\n", "-",
                            r.next_hypothesis.id.c_str(), clip(r.next_hypothesis.mechanism, 28).c_str(),
                            "-", "-", "falsified -> new mechanism", "-", "analyze", "-");
            }
        } else if (r.done) {
            if (print) {
                std::printf("+-------+-----+------------------------------+-----+----------+----------------------------------+-----------+-----------+----------+\n");
                std::printf("conclude: status=%s\n", s.status.c_str());
                std::printf("          reason=%s\n", r.reason.c_str());
                std::printf("          best_config=%s best_value=%.4f\n", s.best_config.c_str(),
                            s.best_value);
                std::printf("          ledger_sha256=%s\n", s.ledger_sha256.c_str());
            }
            break;
        }
    }
    return s;
}

void test_campaign_runner_demo() {
    const CampaignState s = run_demo(true);
    const Criterion criterion = make_criterion(Criterion::Kind::AboveThreshold, 7.0, "throughput>=7");

    CHECK(s.status == "succeeded", "the campaign ultimately succeeds");
    CHECK(s.hypotheses.size() == 3, "three hypotheses were explored (two falsified)");
    CHECK(is_hex64(s.ledger_sha256), "the success is receipted");
    CHECK(criterion.satisfied(s.best_value, {}), "the best value really satisfies the criterion");

    /* The first two hypotheses never had a satisfying measurement: the engine
     * did not stop at the first failure and did not claim success early. */
    for (std::size_t i = 0; i + 1 < s.hypotheses.size(); ++i) {
        bool satisfied = false;
        for (const Experiment& e : s.experiments) {
            if (e.hypothesis_id != s.hypotheses[i].id) continue;
            for (const Measurement& m : s.measurements) {
                if (m.experiment_id == e.id && m.usable() &&
                    criterion.satisfied(m.value, m.samples)) {
                    satisfied = true;
                }
            }
        }
        CHECK(!satisfied, "a falsified hypothesis never satisfied the criterion");
    }
    CHECK(s.hypotheses[2].mechanism.rfind("bisect", 0) == 0,
          "the successful mechanism is the bisection rung");

    /* Determinism: two runs produce identical bytes and identical receipts. */
    const CampaignState a = run_demo(false);
    const CampaignState b = run_demo(false);
    CHECK(cyber::rd::to_canonical_json(a) == cyber::rd::to_canonical_json(b),
          "two runs are byte-identical");
    CHECK(a.ledger_sha256 == b.ledger_sha256, "two runs mint the same receipt");
}

} // namespace

int main() {
    test_criterion_semantics();
    test_falsified_yields_new_mechanism();
    test_success_requires_valid_measurement();
    test_budget_exhaustion_is_typed();
    test_malformed_json_typed_error();
    test_campaign_runner_demo();
    test_persistence_roundtrip(run_demo(false), kScratch + "/rd_campaign_test.json");

    if (g_failed == 0) {
        std::printf("\nall rd_campaign tests passed\n");
        return 0;
    }
    std::printf("\n%d rd_campaign test(s) failed\n", g_failed);
    return 1;
}
