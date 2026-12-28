/*
 * Standalone tests for cyber::physics.
 *
 * Build:
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_physics.cpp \
 *       src/cognitive/physics.cpp src/cognitive/science.cpp \
 *       -o /tmp/opencode/physics_test && /tmp/opencode/physics_test
 */

#include "cyber/physics.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name) {
    if (cond) {
        ++g_pass;
        std::printf("[PASS] %s\n", name);
    } else {
        ++g_fail;
        std::printf("[FAIL] %s\n", name);
    }
}

bool near(double a, double b, double tol) {
    return std::isfinite(a) && std::isfinite(b) && std::abs(a - b) <= tol;
}

bool drift_ok(const cyber::physics::SimulationResult& r,
              const std::string& name, double tol) {
    const auto it = r.invariant_drift.find(name);
    return it != r.invariant_drift.end() && std::isfinite(it->second) &&
           it->second < tol;
}

/* A theory the engine has never seen: dy/dt = -rate * y. */
class CustomDecay final : public cyber::physics::TheoryModel {
public:
    std::string name() const override { return "custom-exponential-decay"; }

    std::vector<cyber::physics::FieldSpec> fields() const override {
        return {{"y", cyber::physics::Dimension{}, 1}};
    }

    std::vector<cyber::physics::ParameterSpec> parameters() const override {
        return {{"rate", 0.5, cyber::physics::kTime * -1}};
    }

    std::vector<double> derivative(
        double, const std::vector<double>& state) const override {
        if (state.size() != 1) return {};
        return {-0.5 * state[0]};
    }

    std::vector<cyber::physics::Quantity> observables(
        const std::vector<double>& state) const override {
        if (state.size() != 1) return {};
        return {{state[0], cyber::physics::Dimension{}}};
    }
};

/*
 * Planted anharmonic oscillator: m x'' = -k x - c x^3. Its force law is
 * nonlinear in displacement, so it must break a "linearity" assumption while
 * still being a perfectly good *candidate*.
 */
class CubicOscillator final : public cyber::physics::TheoryModel {
public:
    CubicOscillator(double k = 1.0, double c = 0.5, double m = 1.0)
        : k_(k), c_(c), m_(m) {}

    std::string name() const override { return "cubic-oscillator"; }

    std::vector<cyber::physics::FieldSpec> fields() const override {
        return {{"x", cyber::physics::kLength, 1},
                {"v", cyber::physics::kVelocity, 1}};
    }

    std::vector<cyber::physics::ParameterSpec> parameters() const override {
        return {{"k", k_, cyber::physics::Dimension{}},
                {"c", c_, cyber::physics::Dimension{}},
                {"m", m_, cyber::physics::Dimension{}}};
    }

    std::vector<double> derivative(
        double, const std::vector<double>& state) const override {
        if (state.size() != 2) return {};
        const double x = state[0];
        return {state[1], -(k_ / m_) * x - (c_ / m_) * x * x * x};
    }

    std::vector<cyber::physics::Quantity> observables(
        const std::vector<double>& state) const override {
        if (state.size() != 2) return {};
        const double e = 0.5 * m_ * state[1] * state[1] +
                         0.5 * k_ * state[0] * state[0] +
                         0.25 * c_ * state[0] * state[0] * state[0] *
                             state[0];
        return {{state[0], cyber::physics::kLength},
                {state[1], cyber::physics::kVelocity},
                {e, cyber::physics::kEnergy}};
    }

    std::map<std::string, double> invariants(
        const std::vector<double>& state) const override {
        if (state.size() != 2) return {};
        return {{"energy", 0.5 * m_ * state[1] * state[1] +
                              0.5 * k_ * state[0] * state[0] +
                              0.25 * c_ * state[0] * state[0] * state[0] *
                                  state[0]}};
    }

    std::vector<cyber::physics::TunableParameter> tunables() const override {
        return {{"k", k_, 0.1, 10.0},
                {"c", c_, 0.0, 5.0},
                {"m", m_, 0.1, 10.0}};
    }

    std::shared_ptr<cyber::physics::TheoryModel> with_parameters(
        const std::map<std::string, double>& params) const override {
        double k = k_, c = c_, m = m_;
        if (const auto it = params.find("k"); it != params.end()) k = it->second;
        if (const auto it = params.find("c"); it != params.end()) c = it->second;
        if (const auto it = params.find("m"); it != params.end()) m = it->second;
        return std::make_shared<CubicOscillator>(k, c, m);
    }

private:
    double k_, c_, m_;
};

/* Two models with identical predictions: the second carries a dead knob. */
class DecayOne final : public cyber::physics::TheoryModel {
public:
    explicit DecayOne(double rate = 0.5) : rate_(rate) {}
    std::string name() const override { return "decay-one"; }
    std::vector<cyber::physics::FieldSpec> fields() const override {
        return {{"y", cyber::physics::Dimension{}, 1}};
    }
    std::vector<cyber::physics::ParameterSpec> parameters() const override {
        return {{"rate", rate_, cyber::physics::kTime * -1}};
    }
    std::vector<double> derivative(
        double, const std::vector<double>& state) const override {
        if (state.size() != 1) return {};
        return {-rate_ * state[0]};
    }
    std::vector<cyber::physics::Quantity> observables(
        const std::vector<double>& state) const override {
        if (state.size() != 1) return {};
        return {{state[0], cyber::physics::Dimension{}}};
    }
    std::vector<cyber::physics::TunableParameter> tunables() const override {
        return {{"rate", rate_, 0.1, 2.0}};
    }
    std::shared_ptr<cyber::physics::TheoryModel> with_parameters(
        const std::map<std::string, double>& params) const override {
        double rate = rate_;
        if (const auto it = params.find("rate"); it != params.end())
            rate = it->second;
        return std::make_shared<DecayOne>(rate);
    }

private:
    double rate_;
};

class DecayTwo final : public cyber::physics::TheoryModel {
public:
    explicit DecayTwo(double rate = 0.5, double dead = 0.5)
        : rate_(rate), dead_(dead) {}
    std::string name() const override { return "decay-two"; }
    std::vector<cyber::physics::FieldSpec> fields() const override {
        return {{"y", cyber::physics::Dimension{}, 1}};
    }
    std::vector<cyber::physics::ParameterSpec> parameters() const override {
        return {{"rate", rate_, cyber::physics::kTime * -1},
                {"dead", dead_, cyber::physics::Dimension{}}};
    }
    std::vector<double> derivative(
        double, const std::vector<double>& state) const override {
        if (state.size() != 1) return {};
        /* `dead_` is deliberately unused: equal fit, one extra parameter. */
        return {-rate_ * state[0]};
    }
    std::vector<cyber::physics::Quantity> observables(
        const std::vector<double>& state) const override {
        if (state.size() != 1) return {};
        return {{state[0], cyber::physics::Dimension{}}};
    }
    std::vector<cyber::physics::TunableParameter> tunables() const override {
        return {{"rate", rate_, 0.1, 2.0}, {"dead", dead_, 0.0, 1.0}};
    }
    std::shared_ptr<cyber::physics::TheoryModel> with_parameters(
        const std::map<std::string, double>& params) const override {
        double rate = rate_, dead = dead_;
        if (const auto it = params.find("rate"); it != params.end())
            rate = it->second;
        if (const auto it = params.find("dead"); it != params.end())
            dead = it->second;
        return std::make_shared<DecayTwo>(rate, dead);
    }

private:
    double rate_;
    double dead_;
};

/* A decay model that falsely claims y itself is conserved. */
class BogusConserved final : public cyber::physics::TheoryModel {
public:
    explicit BogusConserved(double rate = 0.5) : rate_(rate) {}
    std::string name() const override { return "bogus-conserved"; }
    std::vector<cyber::physics::FieldSpec> fields() const override {
        return {{"y", cyber::physics::Dimension{}, 1}};
    }
    std::vector<cyber::physics::ParameterSpec> parameters() const override {
        return {{"rate", rate_, cyber::physics::kTime * -1}};
    }
    std::vector<double> derivative(
        double, const std::vector<double>& state) const override {
        if (state.size() != 1) return {};
        return {-rate_ * state[0]};
    }
    std::vector<cyber::physics::Quantity> observables(
        const std::vector<double>& state) const override {
        if (state.size() != 1) return {};
        return {{state[0], cyber::physics::Dimension{}}};
    }
    std::map<std::string, double> invariants(
        const std::vector<double>& state) const override {
        if (state.size() != 1) return {};
        return {{"y", state[0]}}; /* false claim: y decays */
    }
    std::vector<cyber::physics::TunableParameter> tunables() const override {
        return {{"rate", rate_, 0.1, 2.0}};
    }
    std::shared_ptr<cyber::physics::TheoryModel> with_parameters(
        const std::map<std::string, double>& params) const override {
        double rate = rate_;
        if (const auto it = params.find("rate"); it != params.end())
            rate = it->second;
        return std::make_shared<BogusConserved>(rate);
    }

private:
    double rate_;
};

/*
 * A theory with an arbitrary ontology tag and an arbitrary state/parameter
 * layout: 3 state components across two fields, 2 parameters. It exists to
 * prove the engine has no two-paradigm assumption baked in.
 */
class ArbitraryOntologyTheory final : public cyber::physics::TheoryModel {
public:
    std::string name() const override { return "arbitrary-ontology"; }

    std::vector<cyber::physics::FieldSpec> fields() const override {
        return {{"a", cyber::physics::kLength, 2},
                {"b", cyber::physics::kMass, 1}};
    }

    std::vector<cyber::physics::ParameterSpec> parameters() const override {
        return {{"alpha", 1.0, cyber::physics::kTime * -1},
                {"beta", 0.5, cyber::physics::kTime * -1}};
    }

    std::vector<double> derivative(
        double, const std::vector<double>& state) const override {
        if (state.size() != 3) return {};
        return {alpha_ * state[1], -alpha_ * state[0], -beta_ * state[2]};
    }

    std::vector<cyber::physics::Quantity> observables(
        const std::vector<double>& state) const override {
        if (state.size() != 3) return {};
        return {{state[0], cyber::physics::kLength},
                {state[1], cyber::physics::kLength},
                {state[2], cyber::physics::kMass}};
    }

    std::map<std::string, double> invariants(
        const std::vector<double>& state) const override {
        if (state.size() != 3) return {};
        return {{"circle", state[0] * state[0] + state[1] * state[1]}};
    }

    std::vector<cyber::physics::TunableParameter> tunables() const override {
        return {{"alpha", alpha_, 0.1, 5.0}, {"beta", beta_, 0.1, 5.0}};
    }

    std::shared_ptr<cyber::physics::TheoryModel> with_parameters(
        const std::map<std::string, double>& params) const override {
        auto copy = std::make_shared<ArbitraryOntologyTheory>();
        if (const auto it = params.find("alpha"); it != params.end())
            copy->alpha_ = it->second;
        if (const auto it = params.find("beta"); it != params.end())
            copy->beta_ = it->second;
        return copy;
    }

    std::vector<std::string> ontology() const override {
        return {"nonlocal", "dissipative", "novel-42"};
    }

private:
    double alpha_ = 1.0;
    double beta_ = 0.5;
};

/* Sample a theory's own trajectory into an observation. */
cyber::physics::Observation make_observation_from(
    const cyber::physics::TheoryModel& model, double t_end = 6.0,
    double sample_dt = 0.1, double h = 0.01) {
    using namespace cyber::physics;
    std::size_t size = 0;
    for (const FieldSpec& field : model.fields()) {
        size += static_cast<std::size_t>(field.components);
    }
    std::vector<double> y(size, 0.0);
    if (size > 0) y[0] = 1.0;
    const cyber::science::OdeFunc ode =
        [&model](double t, const std::vector<double>& s) {
            return model.derivative(t, s);
        };
    Observation obs;
    double t = 0.0;
    obs.t.push_back(t);
    obs.state.push_back(y);
    while (t + 1e-12 < t_end) {
        const auto r = cyber::science::rk4(ode, y, t, t + sample_dt, h);
        if (!r.ok) break;
        y = r.y;
        t += sample_dt;
        obs.t.push_back(t);
        obs.state.push_back(y);
    }
    return obs;
}

/* Sample x'' = -k x - c x^3 at the same step the fitter uses (h = 0.01). */
cyber::physics::Observation make_cubic_observation() {
    using cyber::physics::Observation;
    const double k = 1.0, c = 0.5, m = 1.0;
    const cyber::science::OdeFunc ode =
        [k, c, m](double, const std::vector<double>& s) {
            if (s.size() != 2) return std::vector<double>{};
            return std::vector<double>{
                s[1], -(k / m) * s[0] - (c / m) * s[0] * s[0] * s[0]};
        };
    Observation obs;
    std::vector<double> y{1.0, 0.0};
    double t = 0.0;
    obs.t.push_back(t);
    obs.state.push_back(y);
    for (int i = 0; i < 60; ++i) {
        const auto r = cyber::science::rk4(ode, y, t, t + 0.1, 0.01);
        y = r.y;
        t += 0.1;
        obs.t.push_back(t);
        obs.state.push_back(y);
    }
    return obs;
}

} // namespace

int main() {
    using namespace cyber::physics;
    using cyber::science::NoData;

    /* ---------------- dimensional algebra ---------------- */
    {
        check(kForce + kLength == kEnergy, "energy == force * length");
        check(kVelocity.to_string() == "L T^-1", "velocity prints L T^-1");
        check(kEnergy.to_string() == "M L^2 T^-2",
              "energy prints M L^2 T^-2");
        check((kLength * 2).to_string() == "L^2", "integer power doubles L");

        const auto mismatch =
            add(Quantity{1.0, kLength}, Quantity{1.0, kTime});
        check(!mismatch.ok, "mismatched add is refused");
        check(mismatch.code == NoData::DimensionMismatch,
              "mismatched add is typed DimensionMismatch");
        check(mismatch.nodata_reason.rfind("NODATA:", 0) == 0,
              "mismatched add carries a NODATA reason");

        const auto ordered =
            compare(Quantity{2.0, kMass}, Quantity{1.0, kMass});
        check(ordered.ok && ordered.value == 1, "same-dimension compare works");

        const Quantity product =
            mul(Quantity{2.0, kForce}, Quantity{3.0, kLength});
        check(product.dim == kEnergy && near(product.value, 6.0, 0.0),
              "quantity product combines dimensions");
    }

    TheoryRegistry registry = standard_registry();

    /* ---------------- built-in models conserve invariants ---------------- */
    {
        const SimulationRequest request{
            "harmonic-oscillator", {1.0, 0.0}, 0.0, 2.0 * M_PI, 1e-3};
        const SimulationResult r = simulate(registry, request);
        check(r.ok, "harmonic oscillator integrates");
        check(drift_ok(r, "energy", 1e-4),
              "harmonic oscillator conserves energy");
    }
    {
        /* Circular orbit: state (1, 0, 0, 1), mu = 1. */
        const SimulationRequest request{
            "kepler-two-body", {1.0, 0.0, 0.0, 1.0}, 0.0, 2.0 * M_PI, 1e-3};
        const SimulationResult r = simulate(registry, request);
        check(r.ok, "kepler two-body integrates");
        check(drift_ok(r, "energy", 1e-4), "kepler conserves energy");
        check(drift_ok(r, "angular_momentum", 1e-4),
              "kepler conserves angular momentum");
    }
    {
        const SimulationRequest request{"charged-particle-uniform-b",
                                        {0.0, 0.0, 1.0, 0.0},
                                        0.0,
                                        2.0 * M_PI,
                                        1e-3};
        const SimulationResult r = simulate(registry, request);
        check(r.ok, "charged particle integrates");
        check(drift_ok(r, "speed", 1e-4), "charged particle conserves speed");
        check(drift_ok(r, "kinetic_energy", 1e-4),
              "charged particle conserves kinetic energy");
    }
    {
        /* n = 8, dx = 0.1, mu = 1, tension = 1, smooth initial profile. */
        std::vector<double> state(16, 0.0);
        for (int i = 0; i < 8; ++i) {
            state[static_cast<std::size_t>(i)] =
                std::sin(2.0 * M_PI * double(i) / 8.0);
        }
        const SimulationRequest request{"scalar-wave-1d", state, 0.0, 1.0,
                                        1e-3};
        const SimulationResult r = simulate(registry, request);
        check(r.ok, "scalar wave integrates");
        check(drift_ok(r, "energy", 1e-4), "scalar wave conserves energy");
        check(drift_ok(r, "momentum", 1e-4),
              "scalar wave conserves total momentum");
    }

    /* ---------------- registry openness ---------------- */
    {
        check(registry.create("custom-decay") == nullptr,
              "unknown key is absent before registration");
        registry.register_model("custom-decay",
                                std::make_shared<CustomDecay>());
        const auto model = registry.create("custom-decay");
        check(model != nullptr, "custom model registers and creates");
        check(model && model->name() == "custom-exponential-decay",
              "custom model keeps its identity");

        const SimulationRequest request{
            "custom-decay", {1.0}, 0.0, 2.0, 1e-3};
        const SimulationResult r = simulate(registry, request);
        check(r.ok, "custom model simulates");
        check(!r.observables.empty() &&
                  near(r.observables.front().value, std::exp(-1.0), 1e-6),
              "custom model matches its analytic solution");

        bool listed = false;
        for (const std::string& key : registry.list()) {
            if (key == "custom-decay") listed = true;
        }
        check(listed, "registered model appears in list()");
    }

    /* ---------------- invariant verification ---------------- */
    {
        const SimulationRequest request{
            "harmonic-oscillator", {1.0, 0.0}, 0.0, 2.0 * M_PI, 1e-3};
        const InvariantCheck c = check_invariants(registry, request, 1e-4);
        check(c.ok, "harmonic invariant check runs");
        check(c.within_tolerance, "harmonic invariants within tolerance");
        check(std::isfinite(c.max_relative_drift) && c.max_relative_drift < 1e-4,
              "harmonic max relative drift is finite and small");

        const InvariantCheck bad =
            check_invariants(registry, request, -1.0);
        check(!bad.ok, "negative tolerance is refused");
        check(bad.nodata_reason.rfind("NODATA:", 0) == 0,
              "negative tolerance has a typed reason");
    }
    {
        const SimulationRequest request{"custom-decay", {1.0}, 0.0, 2.0, 1e-3};
        const InvariantCheck c = check_invariants(registry, request, 1e-3);
        check(!c.ok, "theory with no invariants is NODATA");
        check(c.nodata_reason.rfind("NODATA:", 0) == 0,
              "no-invariant reason is typed");
    }
    {
        const SimulationRequest request{
            "no-such-theory", {1.0}, 0.0, 1.0, 1e-3};
        const InvariantCheck c = check_invariants(registry, request, 1e-3);
        check(!c.ok, "unknown model invariant check is not ok");
        check(c.nodata_reason.rfind("NODATA:", 0) == 0,
              "unknown model invariant reason is typed");
    }

    /* ---------------- NODATA, never a fabricated state ---------------- */
    {
        const SimulationRequest request{
            "no-such-theory", {1.0, 0.0}, 0.0, 1.0, 1e-3};
        const SimulationResult r = simulate(registry, request);
        check(!r.ok, "unknown model is not ok");
        check(r.nodata_reason.rfind("NODATA:unsupported:unknown-model:", 0) ==
                  0,
              "unknown model has a typed NODATA reason");
        check(r.observables.empty(), "unknown model yields no observables");
        check(r.invariant_drift.empty(),
              "unknown model yields no invariant claims");
    }
    {
        const SimulationRequest request{
            "harmonic-oscillator", {1.0}, 0.0, 1.0, 1e-3};
        const SimulationResult r = simulate(registry, request);
        check(!r.ok, "wrong state size is not ok");
        check(r.nodata_reason.rfind("NODATA:invalid-input:state-size:", 0) == 0,
              "wrong state size has a typed NODATA reason");
        check(r.observables.empty(), "wrong state size yields no observables");
    }

    /* ---------------- theory discovery ---------------- */
    {
        /* Synthetic observation from the harmonic model with known k, m and
         * a tiny deterministic perturbation (no RNG). */
        const double k_true = 3.0;
        const double m_true = 2.0;
        const double omega = std::sqrt(k_true / m_true);
        Observation obs;
        for (int i = 0; i <= 60; ++i) {
            const double t = 0.1 * double(i);
            const double noise = 1e-4 * std::sin(13.0 * t);
            obs.t.push_back(t);
            obs.state.push_back({std::cos(omega * t) + noise,
                                 -omega * std::sin(omega * t) + noise});
        }

        const std::vector<CandidateTheory> found =
            discover_theories(standard_registry(), obs);
        check(!found.empty(), "discovery returns candidates");
        check(!found.empty() && found.front().key == "harmonic-oscillator",
              "harmonic family ranks first");

        bool harmonic_ok = false;
        bool recovered_ratio = false;
        bool no_proof_claims = true;
        for (const CandidateTheory& c : found) {
            if (c.verdict.rfind("PROVED", 0) == 0 ||
                c.verdict.rfind("THEOREM", 0) == 0) {
                no_proof_claims = false;
            }
            if (c.key != "harmonic-oscillator") continue;
            harmonic_ok = c.verdict == "CANDIDATE";
            const auto k_it = c.params.find("k");
            const auto m_it = c.params.find("m");
            if (harmonic_ok && k_it != c.params.end() &&
                m_it != c.params.end() && m_it->second > 0.0) {
                /* A free harmonic trajectory depends only on omega^2 = k/m;
                 * k and m are individually degenerate, so the identifiable
                 * combination is the ratio. */
                const double ratio = k_it->second / m_it->second;
                recovered_ratio =
                    std::abs(ratio - k_true / m_true) / (k_true / m_true) <
                    0.1;
            }
        }
        check(harmonic_ok, "harmonic discovery is a CANDIDATE");
        check(recovered_ratio,
              "discovery recovers the identifiable k/m ratio within 10%");
        check(no_proof_claims, "discovery never claims PROVED/THEOREM");

        bool ordered = true;
        for (std::size_t i = 1; i < found.size(); ++i) {
            if (found[i].score < found[i - 1].score) ordered = false;
        }
        check(ordered, "candidates are ordered by ascending score");

        const std::vector<CandidateTheory> again =
            discover_theories(standard_registry(), obs);
        bool identical = found.size() == again.size();
        for (std::size_t i = 0; identical && i < found.size(); ++i) {
            const bool same_rmse =
                (found[i].rmse == again[i].rmse) ||
                (std::isnan(found[i].rmse) && std::isnan(again[i].rmse));
            identical = found[i].key == again[i].key &&
                        found[i].verdict == again[i].verdict &&
                        found[i].params == again[i].params && same_rmse &&
                        found[i].score == again[i].score;
        }
        check(identical, "two discovery runs are identical");
    }
    {
        const std::vector<CandidateTheory> r =
            discover_theories(standard_registry(), Observation{});
        bool all_nodata = !r.empty();
        for (const CandidateTheory& c : r) {
            if (c.verdict.rfind("NODATA:", 0) != 0) all_nodata = false;
        }
        check(all_nodata, "empty observation is NODATA");

        Observation one;
        one.t = {0.0};
        one.state = {{1.0, 0.0}};
        const std::vector<CandidateTheory> r1 =
            discover_theories(standard_registry(), one);
        bool one_nodata = !r1.empty();
        for (const CandidateTheory& c : r1) {
            if (c.verdict.rfind("NODATA:", 0) != 0) one_nodata = false;
        }
        check(one_nodata, "one-point observation is NODATA");
    }

    /* ---------------- gnostic search ---------------- */
    {
        /* Planted anharmonic theory; the field assumption is linearity. */
        TheoryRegistry reg = standard_registry();
        reg.register_model("cubic-oscillator",
                           std::make_shared<CubicOscillator>());
        const Observation obs = make_cubic_observation();
        const std::vector<Assumption> field = {
            Assumption{"linearity", "force is linear in displacement", false}};
        const std::vector<GnosticCandidate> found =
            gnostic_search(reg, obs, field);

        std::printf("\nGnostic AIC ranking (planted cubic, n residual rows):\n");
        for (const GnosticCandidate& c : found) {
            std::printf("  %-26s AIC=%14.4f  proof=%-34s violated=",
                        c.theory_key.c_str(), c.aic,
                        c.proof_status.c_str());
            if (c.violated.empty()) std::printf("-");
            for (const std::string& v : c.violated) {
                std::printf("%s ", v.c_str());
            }
            std::printf("\n");
        }

        check(!found.empty() &&
                  found.front().theory_key == "cubic-oscillator",
              "planted nonlinear theory ranks first by AIC");

        bool cubic_candidate = false;
        bool cubic_breaks_linearity = false;
        bool cubic_proved = false;
        bool no_discovery_claim = true;
        for (const GnosticCandidate& c : found) {
            if (c.verdict == "DISCOVERED" ||
                c.verdict.rfind("PROVED", 0) == 0) {
                no_discovery_claim = false;
            }
            if (c.theory_key != "cubic-oscillator") continue;
            cubic_candidate = c.verdict == "CANDIDATE";
            cubic_breaks_linearity =
                std::find(c.violated.begin(), c.violated.end(), "linearity") !=
                c.violated.end();
            cubic_proved =
                c.proof_status.rfind("PROVED_RESTRICTED:", 0) == 0;
        }
        check(cubic_breaks_linearity,
              "planted theory lists the broken linearity assumption");
        check(cubic_candidate,
              "assumption-breaking theory is still only a CANDIDATE");
        check(cubic_proved,
              "restricted proof certifies invariants on the observed domain");
        check(no_discovery_claim,
              "gnostic search never labels a candidate as discovered physics");
    }
    {
        /* Equal fit, one extra dead parameter: AIC must prefer the simpler. */
        TheoryRegistry reg;
        reg.register_model("decay-one", std::make_shared<DecayOne>());
        reg.register_model("decay-two", std::make_shared<DecayTwo>());
        Observation obs;
        for (int i = 0; i <= 40; ++i) {
            const double t = 0.1 * double(i);
            obs.t.push_back(t);
            obs.state.push_back({std::exp(-0.7 * t)});
        }
        const std::vector<GnosticCandidate> found =
            gnostic_search(reg, obs, {});
        double aic_one = std::numeric_limits<double>::infinity();
        double aic_two = std::numeric_limits<double>::infinity();
        for (const GnosticCandidate& c : found) {
            if (c.theory_key == "decay-one") aic_one = c.aic;
            if (c.theory_key == "decay-two") aic_two = c.aic;
        }
        check(std::isfinite(aic_one) && std::isfinite(aic_two),
              "both equal-fit decay models fit");
        check(aic_one < aic_two,
              "equal fit with more parameters loses on AIC");
    }
    {
        /* A theory whose claimed invariant actually drifts is rejected. */
        TheoryRegistry reg;
        reg.register_model("bogus-conserved",
                           std::make_shared<BogusConserved>());
        Observation obs;
        for (int i = 0; i <= 40; ++i) {
            const double t = 0.1 * double(i);
            obs.t.push_back(t);
            obs.state.push_back({std::exp(-0.7 * t)});
        }
        const std::vector<GnosticCandidate> found =
            gnostic_search(reg, obs, {});
        bool rejected = false;
        bool refuted = false;
        for (const GnosticCandidate& c : found) {
            if (c.theory_key != "bogus-conserved") continue;
            rejected =
                c.verdict.rfind("NODATA:invariant-violated:", 0) == 0;
            refuted = c.proof_status == "REFUTED";
        }
        check(rejected,
              "invariant-violating theory is rejected with a typed reason");
        check(refuted,
              "invariant-violating theory is REFUTED by the proof audit");
    }
    {
        /* Insufficient data is NODATA for every theory, never a guess. */
        TheoryRegistry reg = standard_registry();
        reg.register_model("cubic-oscillator",
                           std::make_shared<CubicOscillator>());
        const std::vector<GnosticCandidate> found = gnostic_search(
            reg, Observation{},
            {Assumption{"linearity", "force is linear in displacement",
                        false}});
        bool all_nodata = !found.empty();
        bool proof_nodata = !found.empty();
        for (const GnosticCandidate& c : found) {
            if (c.verdict.rfind("NODATA:", 0) != 0) all_nodata = false;
            if (c.proof_status != "NODATA") proof_nodata = false;
        }
        check(all_nodata, "gnostic search with no data is NODATA");
        check(proof_nodata, "no-data proof status is NODATA");
    }
    {
        /* Determinism: identical inputs give identical ranked output. */
        TheoryRegistry reg = standard_registry();
        reg.register_model("cubic-oscillator",
                           std::make_shared<CubicOscillator>());
        const Observation obs = make_cubic_observation();
        const std::vector<Assumption> field = {
            Assumption{"linearity", "force is linear in displacement", false},
            Assumption{"time-invariance", "the force law is static", false}};
        const std::vector<GnosticCandidate> a =
            gnostic_search(reg, obs, field);
        const std::vector<GnosticCandidate> b =
            gnostic_search(reg, obs, field);
        bool identical = a.size() == b.size();
        for (std::size_t i = 0; identical && i < a.size(); ++i) {
            identical = a[i].theory_key == b[i].theory_key &&
                        a[i].aic == b[i].aic &&
                        a[i].verdict == b[i].verdict &&
                        a[i].proof_status == b[i].proof_status &&
                        a[i].violated == b[i].violated &&
                        a[i].conserved == b[i].conserved;
        }
        check(identical, "two gnostic-search runs are identical");
    }

    /* ---------------- open ontology space ---------------- */
    {
        TheoryRegistry reg;
        reg.register_model("arbitrary",
                           std::make_shared<ArbitraryOntologyTheory>());
        const auto model = reg.create("arbitrary");
        check(model && model->ontology() ==
                           std::vector<std::string>{"nonlocal", "dissipative",
                                                    "novel-42"},
              "arbitrary ontology tags are carried as data");
        const SimulationRequest request{
            "arbitrary", {1.0, 0.0, 2.0}, 0.0, 2.0, 1e-3};
        const SimulationResult r = simulate(reg, request);
        check(r.ok, "arbitrary-layout theory simulates");
        check(!r.observables.empty(),
              "arbitrary-layout theory yields observables");
        check(drift_ok(r, "circle", 1e-4),
              "arbitrary-layout theory conserves its declared invariant");
    }

    /* ---------------- generated theory space ---------------- */
    {
        TheoryRegistry base = standard_registry();
        base.register_model("cubic-oscillator",
                            std::make_shared<CubicOscillator>());
        TheoryGrammar grammar;
        grammar.field_components = {1};
        grammar.field_dimensions = {kLength};
        grammar.coefficient_dimensions = {Dimension{0, 0, -2, 0},
                                          Dimension{-2, 0, -2, 0}};
        grammar.derivative_order = 2;
        grammar.symmetry_class = "mixed";
        grammar.parameter_lower = 0.1;
        grammar.parameter_upper = 2.0;
        grammar.max_terms_per_output = 3;
        grammar.seed = 7;
        grammar.ontology_tags = {"generated", "anharmonic-family"};
        const std::vector<Assumption> field = {
            Assumption{"linearity", "force is linear in displacement", false}};

        /* The runtime-generated theory is simulated to produce its own
         * observation, then handed back to the generator/fitter pipeline. */
        const std::vector<GeneratedTheory> generated =
            generate_theories(grammar, 1);
        check(!generated.empty() && generated.front().model != nullptr,
              "generator synthesizes a runtime theory");
        const Observation obs =
            make_observation_from(*generated.front().model);

        const GenerationReport report =
            gnostic_generate(base, obs, grammar, 1, field);

        std::printf(
            "\nGenerated-theory table (seed=7): generated=%zu checked=%zu "
            "refuted=%zu consistent=%zu proved_restricted=%zu quarantined=%zu "
            "nodata=%zu\n",
            report.generated, report.checked, report.refuted,
            report.consistent, report.proved_restricted,
            report.quarantined, report.nodata);
        for (const GeneratedTheoryRecord& r : report.records) {
            std::printf("  %-22s verdict=%-38s AIC=%12.4f BIC=%12.4f "
                        "delta=",
                        r.theory_key.c_str(), r.verdict.c_str(), r.aic,
                        r.bic);
            if (r.assumption_delta.empty()) std::printf("-");
            for (const std::string& d : r.assumption_delta) {
                std::printf("%s ", d.c_str());
            }
            std::printf("\n");
        }

        check(report.generated == 1,
              "generator produced the requested theories");
        bool archived = false;
        bool proved = false;
        bool ontology_kept = false;
        for (const GeneratedTheoryRecord& r : report.records) {
            if (!r.candidate_id.empty()) archived = true;
            if (r.verdict.rfind("PROVED_RESTRICTED:", 0) == 0) proved = true;
            for (const std::string& tag : r.ontology) {
                if (tag == "anharmonic-family") ontology_kept = true;
            }
            if (r.verdict.rfind("QUARANTINED", 0) == 0) {
                std::printf("  quarantine reason: %s\n", r.verdict.c_str());
            }
        }
        check(archived,
              "a runtime-generated theory is created, fit and archived");
        check(proved,
              "a generated theory is proved only on the observed domain");
        check(ontology_kept,
              "generated theory keeps its free-form ontology tags");

        /* The production loop exercises the nonlinear theory-space fit and
         * every such receipt is graded MODEL, never PROVED. */
        bool theory_space_exercised = false;
        bool theory_space_model_grade = true;
        for (const GeneratedTheoryRecord& r : report.records) {
            if (r.certificate.find("theory_space:") == std::string::npos) {
                continue;
            }
            theory_space_exercised = true;
            std::printf("  theory-space receipt: %s\n", r.certificate.c_str());
            if (r.certificate.find("grade=MODEL") == std::string::npos ||
                r.certificate.find("PROVED") != std::string::npos) {
                theory_space_model_grade = false;
            }
        }
        check(theory_space_exercised,
              "the generated-theory loop exercises the theory-space nonlinear fit");
        check(theory_space_model_grade,
              "the theory-space fit receipt is MODEL, never PROVED");

        const GenerationReport again =
            gnostic_generate(base, obs, grammar, 1, field);
        bool identical = report.records.size() == again.records.size();
        for (std::size_t i = 0; identical && i < report.records.size(); ++i) {
            identical = report.records[i].theory_key ==
                            again.records[i].theory_key &&
                        report.records[i].verdict ==
                            again.records[i].verdict &&
                        report.records[i].aic == again.records[i].aic &&
                        report.records[i].candidate_id ==
                            again.records[i].candidate_id;
        }
        check(identical, "generated-theory runs are deterministic");
    }
    {
        /* A grammar whose coefficient dimensions cannot match the target
         * must be refused on dimensional grounds, not quietly fitted. */
        TheoryGrammar bad;
        bad.field_dimensions = {kLength};
        bad.coefficient_dimensions = {Dimension{}}; /* dimensionless only */
        bad.derivative_order = 2;
        bad.seed = 11;
        const std::vector<GeneratedTheory> gens = generate_theories(bad, 1);
        check(gens.size() == 1 && !gens.front().dimensionally_consistent,
              "dimensionally invalid grammar is refused");
        check(!gens.empty() &&
                  gens.front().nodata_reason.rfind(
                      "NODATA:dim-mismatch", 0) == 0,
              "dimension refusal is typed");

        const GenerationReport report = gnostic_generate(
            standard_registry(), make_cubic_observation(), bad, 1, {});
        bool quarantined = false;
        for (const GeneratedTheoryRecord& r : report.records) {
            if (r.verdict.rfind("QUARANTINED:dimension-mismatch", 0) == 0) {
                quarantined = true;
            }
        }
        check(quarantined,
              "dimensionally invalid generated theory is quarantined");
    }
    {
        /* No data: the generator must not invent a verdict. */
        TheoryGrammar grammar;
        const GenerationReport report =
            gnostic_generate(standard_registry(), Observation{}, grammar, 2);
        bool all_nodata = !report.records.empty();
        for (const GeneratedTheoryRecord& r : report.records) {
            if (r.verdict.rfind("NODATA:", 0) != 0) all_nodata = false;
        }
        check(all_nodata, "generated theories with no data are NODATA");
    }

    /* ---------------- N18 SI dimensional gate ---------------- */
    {
        std::map<std::string, DimensionSI> env;
        env["m"] = kMassSI;
        env["a"] = kAccelerationSI;
        env["F"] = kForceSI;
        env["E"] = kEnergySI;
        env["L"] = kLengthSI;

        /* A correct equation passes and records independent recomputation. */
        const SiExpr force = si_symbol("F");
        const SiExpr mass_times_accel =
            si_op(SiExpr::Kind::Mul, {si_symbol("m"), si_symbol("a")});
        const DimCheckReceipt good = check_dimensions(force, mass_times_accel, env);
        check(good.dimensionally_consistent, "N18 accepts F = m*a");
        check(good.identity_independently_recomputed,
              "a passing N18 receipt records identity_independently_recomputed");
        check(good.refusal_code.empty(), "a passing N18 receipt has no refusal code");

        const SiExpr force_times_length =
            si_op(SiExpr::Kind::Mul, {force, si_symbol("L")});
        const DimCheckReceipt energy_ok =
            check_dimensions(si_symbol("E"), force_times_length, env);
        check(energy_ok.dimensionally_consistent, "N18 accepts E = F*L");
        check(energy_ok.identity_independently_recomputed,
              "the E = F*L receipt is independently recomputed too");

        /* A dimensionally inconsistent equation is refused, typed. */
        const DimCheckReceipt bad = check_dimensions(si_symbol("E"), force, env);
        check(!bad.dimensionally_consistent, "N18 refuses E = F");
        check(bad.refusal_code == "NODATA:dim-mismatch",
              "the refusal is exactly NODATA:dim-mismatch");
        check(!bad.identity_independently_recomputed,
              "a refused identity is never marked independently recomputed");

        /* A stale cached exponent table cannot make a mismatch pass: the
         * second evaluator re-derives from the primitive table. */
        std::map<std::string, DimensionSI> stale = env;
        stale["F"] = kMassSI;
        const DimCheckReceipt disagree =
            check_dimensions(force, mass_times_accel, stale, env);
        check(!disagree.dimensionally_consistent,
              "a stale cache cannot turn a dimensional mismatch into a pass");
        check(disagree.refusal_code.rfind("NODATA:", 0) == 0,
              "cache disagreement is a typed refusal");
        check(!disagree.identity_independently_recomputed,
              "a cross-check disagreement is not independently recomputed");

        /* A transcendental of a dimensioned argument is refused. */
        const SiExpr sin_length = si_op(SiExpr::Kind::Sin, {si_symbol("L")});
        const DimCheckReceipt trans =
            check_dimensions(sin_length, si_number(1.0), env);
        check(!trans.dimensionally_consistent,
              "N18 refuses sin(L) (a dimensioned transcendental argument)");
        check(trans.refusal_code ==
                  "NODATA:dim-mismatch:transcendental-argument",
              "the transcendental refusal is typed");
    }

    /* ---------------- with_parameters boundary validation ---------------- */
    /*
     * The model boundary, not the caller, must enforce the declared tunable
     * range: known name only, finite value, [lower, upper] closed. Every
     * built-in theory that exposes a fitting hook is checked here.
     */
    {
        const double nan = std::numeric_limits<double>::quiet_NaN();
        const double inf = std::numeric_limits<double>::infinity();

        TheoryGrammar grammar;
        grammar.seed = 7;
        const std::vector<GeneratedTheory> gens = generate_theories(grammar, 1);
        check(!gens.empty() && gens.front().model != nullptr,
              "generated theory exists for boundary tests");

        std::vector<std::pair<std::string, std::shared_ptr<TheoryModel>>> models;
        models.emplace_back("harmonic-oscillator",
                            registry.create("harmonic-oscillator"));
        models.emplace_back("kepler-two-body",
                            registry.create("kepler-two-body"));
        models.emplace_back("charged-particle-uniform-b",
                            registry.create("charged-particle-uniform-b"));
        if (!gens.empty() && gens.front().model) {
            models.emplace_back(gens.front().key, gens.front().model);
        }

        for (const auto& [label, model] : models) {
            const std::string tag = "[" + label + "] ";
            check(model != nullptr, (tag + "model exists").c_str());
            if (!model) continue;
            const std::vector<TunableParameter> tunables = model->tunables();
            check(!tunables.empty(), (tag + "declares tunables").c_str());
            if (tunables.empty()) continue;

            const TunableParameter& t = tunables.front();
            const double span = t.upper - t.lower;
            const double above = t.upper + span + 1.0;
            const double below = t.lower - span - 1.0;
            const double mid = 0.5 * (t.lower + t.upper);
            const std::string unknown = "not-a-tunable";

            /* Out of range on both sides: refused, never instantiated. */
            check(model->with_parameters({{t.name, above}}) == nullptr,
                  (tag + "rejects above upper").c_str());
            check(model->with_parameters({{t.name, below}}) == nullptr,
                  (tag + "rejects below lower").c_str());
            /* NaN and infinities: refused even though comparisons are false. */
            check(model->with_parameters({{t.name, nan}}) == nullptr,
                  (tag + "rejects NaN").c_str());
            check(model->with_parameters({{t.name, inf}}) == nullptr,
                  (tag + "rejects +inf").c_str());
            check(model->with_parameters({{t.name, -inf}}) == nullptr,
                  (tag + "rejects -inf").c_str());
            /* Unknown names are never silently ignored. */
            check(model->with_parameters({{unknown, t.nominal}}) == nullptr,
                  (tag + "rejects unknown name").c_str());

            /* Closed boundaries and interior values are accepted. */
            check(model->with_parameters({{t.name, t.lower}}) != nullptr,
                  (tag + "accepts lower boundary").c_str());
            check(model->with_parameters({{t.name, t.upper}}) != nullptr,
                  (tag + "accepts upper boundary").c_str());
            check(model->with_parameters({{t.name, mid}}) != nullptr,
                  (tag + "accepts interior value").c_str());
            /* A partial map is legal; omitted tunables keep their value. */
            check(model->with_parameters({}) != nullptr,
                  (tag + "accepts empty request").c_str());

            /* A valid value is stored unchanged (no clamp, no rounding). */
            const std::shared_ptr<TheoryModel> tuned =
                model->with_parameters({{t.name, mid}});
            bool unchanged = false;
            if (tuned) {
                for (const TunableParameter& u : tuned->tunables()) {
                    if (u.name == t.name && u.nominal == mid) unchanged = true;
                }
            }
            check(unchanged, (tag + "keeps a valid value unchanged").c_str());

            /* Stable reason strings from the single authority. */
            check(tunable_parameter_violation(tunables, {{t.name, above}})
                          .rfind("parameter-out-of-range:", 0) == 0,
                  (tag + "range reason is stable").c_str());
            check(tunable_parameter_violation(tunables, {{t.name, nan}})
                          .rfind("non-finite-parameter:", 0) == 0,
                  (tag + "non-finite reason is stable").c_str());
            check(tunable_parameter_violation(tunables, {{unknown, 1.0}})
                          .rfind("unknown-parameter:", 0) == 0,
                  (tag + "unknown reason is stable").c_str());
            check(tunable_parameter_violation(tunables, {{t.name, t.upper}})
                          .empty(),
                  (tag + "boundary is legal to the authority").c_str());
        }

        /* Negative control for GeneratedPolynomialTheory: its old
         * with_parameters assigned every supplied value unconditionally, so
         * above-range was accepted. It is refused now, while the closed upper
         * boundary is still accepted - the refusal is the range gate, not a
         * blanket nullptr. */
        if (!gens.empty() && gens.front().model) {
            const TunableParameter t = gens.front().model->tunables().front();
            check(gens.front().model->with_parameters(
                      {{t.name, t.upper + 1.0}}) == nullptr,
                  "negative control: generated theory refuses out-of-range");
            check(gens.front().model->with_parameters({{t.name, t.upper}}) !=
                      nullptr,
                  "negative control: generated theory still accepts boundary");
        }

        /* ScalarWave1D exposes no tunables and no fitting hook: it refuses
         * reparameterization as a typed absence rather than a range gate. */
        const auto wave = registry.create("scalar-wave-1d");
        check(wave && wave->tunables().empty(),
              "scalar wave declares no tunables");
        check(wave && wave->with_parameters({{"mu", 1.0}}) == nullptr,
              "scalar wave refuses reparameterization");
    }

    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
