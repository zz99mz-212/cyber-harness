/*
 * Self-model tests: deterministic canonical identity, fact-sensitive sha,
 * sorted/escaped serialization, actionable gap derivation and the rendered
 * summary.
 */

#include "cyber/self_model.hpp"

#include "cyber/capability.hpp"
#include "cyber/core.hpp"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

using namespace cyber::self;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& message) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << message << '\n';
    }
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

/* One hand-built model with a fixed generated_ns so the sha is deterministic. */
SelfModel base_model() {
    SelfModel m;
    m.harness_root = "/repo";
    m.git_rev = "0123456789abcdef";
    m.generated_ns = "1700000000000000000";
    m.capabilities.total = 12;
    m.capabilities.admissible = 12;
    m.capabilities.nodata = 0;
    m.capabilities.registry_sha = "registry-sha";
    m.index_status = "MEASURED";
    m.index_files = 120;
    m.index_symbols = 340;
    m.index_age_s = 60;
    m.goals_active = 1;
    m.sessions_total = 1;
    m.sessions_sealed = 1;
    m.mutation_last_verdict = "GREEN";
    m.mutation_last_kill_rate = 0.95;
    m.mutation_last_mutants = 50;
    m.tunables = {{"tau", 1.0}};
    m.tunables_status = "MEASURED";
    return m;
}

void check_order(const std::string& doc, const char* what,
                 const std::vector<std::string>& keys) {
    std::size_t last = 0;
    bool first = true;
    for (const std::string& k : keys) {
        const std::string needle = "\"" + k + "\":";
        const std::size_t at = doc.find(needle);
        check(at != std::string::npos, std::string(what) + " emits " + k);
        if (at != std::string::npos && !first) {
            check(at > last, std::string(what) + " emits " + k + " after the previous key");
        }
        if (at != std::string::npos) last = at;
        first = false;
    }
}

bool has_gap(const std::vector<Gap>& gaps, const std::string& id) {
    for (const Gap& g : gaps) {
        if (g.id == id) return true;
    }
    return false;
}

bool has_gap_prefix(const std::vector<Gap>& gaps, const std::string& prefix) {
    for (const Gap& g : gaps) {
        if (g.id.rfind(prefix, 0) == 0) return true;
    }
    return false;
}

/* 1. Canonical form is deterministic and the sha is derived from it. */
void test_determinism() {
    const SelfModel m = base_model();
    const std::string c1 = canonical(m);
    const std::string c2 = canonical(m);
    check(c1 == c2, "canonical is byte-identical across calls");
    check(!contains(c1, "sha256"), "canonical never contains the sha256 field");

    const std::string sha = cyber::core::sha256_hex(c1);
    const std::string json = to_json(m);
    check(contains(json, sha), "to_json contains the sha");
    check(contains(json, "\"sha256\":\"" + sha + "\""),
          "to_json appends the sha over canonical");
    check(json.rfind(c1.substr(0, c1.size() - 1), 0) == 0,
          "to_json starts from the canonical body");
}

/* 2. One changed fact changes the sha; re-rendering does not. */
void test_identity() {
    SelfModel m = base_model();
    const std::string sha_a = cyber::core::sha256_hex(canonical(m));
    const std::string json_a = to_json(m);

    m.sessions_sealed += 1;
    const std::string sha_b = cyber::core::sha256_hex(canonical(m));
    check(sha_a != sha_b, "changing one fact changes the sha");

    const std::string json_b1 = to_json(m);
    const std::string json_b2 = to_json(m);
    check(json_b1 == json_b2, "re-rendering the same model is byte-identical");
    check(cyber::core::sha256_hex(canonical(m)) == sha_b,
          "re-rendering does not change the sha");
    check(json_a != json_b1, "the changed model serializes differently");
}

/* 3. Map keys are emitted sorted and strings are JSON-escaped. */
void test_serialization() {
    SelfModel m = base_model();
    m.p5_verdicts["RED:Z"] = 1;
    m.p5_verdicts["GREEN"] = 2;
    m.p5_verdicts["NODATA:X"] = 3;
    m.sabotage_vectors["zzz"] = 1;
    m.sabotage_vectors["aaa"] = 2;
    m.sabotage_vectors["mmm"] = 3;
    m.failure_reasons["timeout"] = 1;
    m.failure_reasons["abi"] = 2;
    m.failure_reasons["compile"] = 3;
    m.tunables = {{"alpha", 1.0}, {"beta", 2.0}, {"gamma", 3.0}};

    m.git_rev = "rev\"quote\nline";
    const std::string c = canonical(m);

    check_order(c, "p5_verdicts", {"GREEN", "NODATA:X", "RED:Z"});
    check_order(c, "sabotage_vectors", {"aaa", "mmm", "zzz"});
    check_order(c, "failure_reasons", {"abi", "compile", "timeout"});
    check_order(c, "tunables", {"alpha", "beta", "gamma"});

    check(contains(c, "\"git_rev\":\"rev\\\"quote\\nline\""),
          "quote and newline are escaped: " + c);
    check(c.find('\n') == std::string::npos, "canonical has no raw newline");
}

/* 4. derive_gaps turns typed gaps into concrete next actions. */
void test_derive_gaps() {
    SelfModel bad = base_model();
    bad.sessions_total = 4;
    bad.sessions_sealed = 0;
    bad.mutation_last_kill_rate = 0.63;
    bad.mutation_last_mutants = 40;
    bad.p5_verdicts["RED:SEAL_LEG_MISSING"] = 2;
    bad.capabilities.nodata = 3;
    bad.index_status = "MEASURED";
    bad.index_age_s = 8ull * 24ull * 3600ull;
    bad.goals_active = 0;
    bad.goals_parked = 0;

    const std::vector<Gap> gaps = derive_gaps(bad);
    check(has_gap(gaps, "seal:none"), "no sealed session yields seal:none");
    check(has_gap(gaps, "mutation:below-floor"), "mutation 0.63 yields mutation:below-floor");
    check(has_gap_prefix(gaps, "p5:RED"), "a RED p5 verdict yields p5:<verdict>");
    check(has_gap(gaps, "p5:RED:SEAL_LEG_MISSING"), "the p5 gap names the verdict");
    check(has_gap(gaps, "capability:unproved"), "nodata capabilities yield capability:unproved");
    check(has_gap(gaps, "index:stale"), "an 8-day-old index yields index:stale");
    for (const Gap& g : gaps) {
        check(!g.next_action.empty(), "gap " + g.id + " has a next action");
        check(!g.state.empty(), "gap " + g.id + " has a typed state");
    }

    SelfModel good = base_model();
    good.sessions_total = 4;
    good.sessions_sealed = 2;
    good.mutation_last_kill_rate = 0.95;
    good.p5_verdicts["GREEN"] = 4;
    good.capabilities.nodata = 0;
    good.index_status = "MEASURED";
    good.index_age_s = 60;
    good.goals_active = 3;

    const std::vector<Gap> none = derive_gaps(good);
    check(!has_gap(none, "seal:none"), "a sealed session removes seal:none");
    check(!has_gap(none, "mutation:below-floor"), "mutation 0.95 removes mutation:below-floor");
    check(!has_gap(none, "index:stale"), "a fresh index removes index:stale");
}

/* 5. render() names the sha, the sealed count and the gap count. */
void test_render() {
    SelfModel m = base_model();
    m.sessions_total = 9;
    m.sessions_sealed = 7;
    m.p5_verdicts["RED:TEST"] = 1;
    m.gaps = derive_gaps(m);
    m.sha256 = cyber::core::sha256_hex(canonical(m));

    check(!m.gaps.empty(), "the rendered model has at least one gap");
    const std::string r = render(m);
    check(contains(r, m.sha256), "render contains the sha");
    check(contains(r, "sealed=7"), "render contains the sealed count");
    check(contains(r, "gaps=" + std::to_string(m.gaps.size())),
          "render contains the gap count");
}

std::filesystem::path scratch_dir(const std::string& name) {
    std::error_code ec;
    std::filesystem::path base("/tmp/opencode");
    if (!std::filesystem::is_directory(base, ec)) {
        base = std::filesystem::temp_directory_path();
    }
    return base / ("cyber_self_model_test_" + name);
}

/* 6. The census repeats exactly what the probes returned. */
void test_census_from_probes() {
    std::vector<ProbeOutcome> outcomes;
    for (int i = 0; i < 26; ++i) {
        outcomes.push_back({"cap.exercised." + std::to_string(i), ProbeVerdict::Exercised, ""});
    }
    for (int i = 0; i < 3; ++i) {
        outcomes.push_back({"cap.observed." + std::to_string(i), ProbeVerdict::Observed, ""});
    }
    outcomes.push_back({"cap.nodata", ProbeVerdict::NoData, "NODATA:ring-not-attached"});

    const CapabilityCensus c = census_from_probe_outcomes(outcomes);
    check(c.total == 30, "26 Exercised + 3 Observed + 1 NoData is total 30");
    check(c.admissible == 29, "26 Exercised + 3 Observed is admissible 29 (got " +
                                  std::to_string(c.admissible) + ")");
    check(c.nodata == 1, "the NoData probe is nodata 1 (got " + std::to_string(c.nodata) + ")");
    check(c.failures == 0, "no probe failed: failures 0 (got " +
                              std::to_string(c.failures) + ")");
    check(c.nodata_entries.size() == 1 &&
              c.nodata_entries[0].capability_id == "cap.nodata",
          "the NoData entry names its capability");
    check(c.nodata_entries.size() == 1 &&
              c.nodata_entries[0].reason == "NODATA:ring-not-attached",
          "the NoData entry names its reason");

    // A failed probe is a failure, never NoData and never admissible.
    outcomes.push_back({"cap.failed", ProbeVerdict::Failed, "RED:probe-returned-false"});
    const CapabilityCensus cf = census_from_probe_outcomes(outcomes);
    check(cf.admissible == 29, "a failure is not folded into admissible");
    check(cf.nodata == 1, "a failure is not folded into NoData");
    check(cf.failures == 1, "a failed probe is recorded as a failure");
    check(cf.failure_entries.size() == 1 &&
              cf.failure_entries[0].reason == "RED:probe-returned-false",
          "the failure entry names its reason");

    // Deterministic: input order does not change the census.
    std::vector<ProbeOutcome> reversed(outcomes.rbegin(), outcomes.rend());
    const CapabilityCensus cr = census_from_probe_outcomes(reversed);
    check(cr.admissible == cf.admissible && cr.nodata == cf.nodata &&
              cr.failures == cf.failures,
          "census counts are independent of input order");
    check(cr.nodata_entries[0].capability_id == cf.nodata_entries[0].capability_id &&
              cr.failure_entries[0].capability_id == cf.failure_entries[0].capability_id,
          "census entries are sorted deterministically");

    // An unstated reason is typed, never empty.
    const CapabilityCensus cm =
        census_from_probe_outcomes({{"cap.x", ProbeVerdict::NoData, ""}});
    check(cm.nodata_entries.size() == 1 &&
              cm.nodata_entries[0].reason == "NODATA:reason-missing",
          "an unstated NoData reason becomes NODATA:reason-missing");
}

/* 7. NoData survives a save/reload; reload never upgrades it. */
void test_nodata_survives_reload() {
    const std::filesystem::path dir = scratch_dir("reload");
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);
    const std::filesystem::path path = dir / "capability_states.tsv";

    const std::vector<ProbeOutcome> saved = {
        {"cap.a", ProbeVerdict::Exercised, ""},
        {"cap.b", ProbeVerdict::NoData, "NODATA:model-unreachable"},
        {"cap.c", ProbeVerdict::Failed, "RED:vacuous-probe"},
    };
    std::string err;
    check(save_probe_outcomes(path.string(), saved, &err), "states save: " + err);

    std::vector<ProbeOutcome> loaded;
    check(load_probe_outcomes(path.string(), &loaded, &err), "states reload: " + err);
    const CapabilityCensus before = census_from_probe_outcomes(saved);
    const CapabilityCensus after = census_from_probe_outcomes(loaded);
    check(after.nodata == before.nodata && after.nodata == 1,
          "a NoData capability is still NoData after reload");
    check(after.admissible == before.admissible,
          "reload does not change the admissible count");
    check(after.failures == before.failures, "reload does not fold a failure away");
    bool kept = false;
    for (const ProbeOutcome& e : after.nodata_entries) {
        if (e.capability_id == "cap.b" && e.reason == "NODATA:model-unreachable") kept = true;
    }
    check(kept, "the reloaded NoData entry keeps its id and reason");
    check(after.nodata_entries[0].verdict == ProbeVerdict::NoData,
          "reload never promotes a NoData verdict");

    // A corrupt state file is a typed error, not a silent empty (which would
    // read as "nothing is NoData").
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out << "cap.a\texercised\n";
    }
    std::vector<ProbeOutcome> bad;
    check(!load_probe_outcomes(path.string(), &bad, &err),
          "a malformed state file is rejected");
    check(err.rfind("NODATA:", 0) == 0, "malformed state carries a typed reason: " + err);
    std::filesystem::remove_all(dir, ec);
}

/* 8. A vacuous probe is rejected; a probe that mutates state is accepted. */
void test_vacuous_probe_receipt() {
    int state = 0;
    auto digest = [&state]() {
        return cyber::core::sha256_hex("state=" + std::to_string(state));
    };

    const ProbeReceiptCheck fake = run_probe_with_receipt(digest, [digest]() {
        return digest(); // constant: returns a value without touching state
    });
    check(!fake.accepted, "a constant probe is rejected");
    check(fake.verdict == "RED:vacuous-probe",
          "an unchanged pre/post digest is RED:vacuous-probe: " + fake.verdict);

    const ProbeReceiptCheck real = run_probe_with_receipt(digest, [&state, digest]() {
        state += 1;
        return digest();
    });
    check(real.accepted, "a probe that mutates state is accepted: " + real.verdict);
    check(state == 1, "the real probe actually mutated state");

    const ProbeReceiptCheck stale = run_probe_with_receipt(digest, [&state]() {
        state += 1;
        return std::string(64, 'a'); // mutates but does not bind the post-state
    });
    check(!stale.accepted && stale.verdict == "RED:receipt-mismatch",
          "a stale receipt is RED:receipt-mismatch: " + stale.verdict);

    const ProbeReceiptCheck none =
        check_probe_receipt(std::string(64, 'a'), std::string(64, 'b'), "");
    check(!none.accepted && none.verdict == "NODATA:no-evidence-receipt",
          "a missing receipt is NODATA:no-evidence-receipt: " + none.verdict);
}

/* 9. The census is the live self-check census, not a second tally. */
std::string sibling_binary(const std::string& name) {
    std::error_code ec;
    const std::filesystem::path self = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (ec) return {};
    const std::filesystem::path candidate = self.parent_path() / name;
    if (!std::filesystem::is_regular_file(candidate, ec)) return {};
    return candidate.string();
}

bool run_capture(const std::string& cmd, std::string* out, int* rc) {
    std::FILE* pipe = ::popen(cmd.c_str(), "r");
    if (pipe == nullptr) return false;
    std::string text;
    char buf[4096];
    std::size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof(buf), pipe)) > 0) text.append(buf, n);
    const int status = ::pclose(pipe);
    if (rc != nullptr) *rc = status;
    if (out != nullptr) *out = std::move(text);
    return true;
}

std::optional<long long> json_int(const std::string& doc, const std::string& key) {
    const std::string needle = "\"" + key + "\":";
    std::size_t at = doc.find(needle);
    if (at == std::string::npos) return std::nullopt;
    at += needle.size();
    while (at < doc.size() && doc[at] == ' ') ++at;
    std::size_t end = at;
    while (end < doc.size() &&
           (std::isdigit(static_cast<unsigned char>(doc[end])) != 0 || doc[end] == '-')) {
        ++end;
    }
    if (end == at) return std::nullopt;
    return std::stoll(doc.substr(at, end - at));
}

void test_census_matches_live_self_check() {
    const std::string cyber = sibling_binary("cyber");
    if (cyber.empty()) {
        std::cout << "self_model: NODATA:self-check-binary-missing; live equality skipped\n";
        return;
    }
    std::string check_json;
    int rc = -1;
    const bool ran =
        run_capture("'" + cyber + "' self-check --json 2>/dev/null", &check_json, &rc);
    check(ran && rc == 0, "cyber self-check --json runs (rc=" + std::to_string(rc) + ")");
    if (!ran || rc != 0) return;

    const std::optional<long long> cli_admissible = json_int(check_json, "admissible");
    const std::optional<long long> cli_nodata = json_int(check_json, "nodata");
    check(cli_admissible.has_value(), "self-check JSON carries its admissible count");
    check(cli_nodata.has_value(), "self-check JSON carries its nodata count");

    std::vector<ProbeOutcome> live;
    std::string err;
    check(parse_self_check_outcomes(check_json, &live, &err),
          "the live self-check JSON parses into per-probe outcomes: " + err);
    const CapabilityCensus live_census = census_from_probe_outcomes(live);

    cyber::capability::SelfCheckReport report;
    report.total = live.size();
    report.admissible = static_cast<std::size_t>(live_census.admissible);
    report.nodata = static_cast<std::size_t>(live_census.nodata);
    for (const ProbeOutcome& o : live_census.failure_entries) {
        report.failures.push_back(o.capability_id);
    }
    report.json = check_json;

    const std::filesystem::path root = scratch_dir("live_root");
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    std::filesystem::create_directories(root, ec);
    Options opts;
    opts.harness_root = root.string();
    opts.capabilities_report = &report;
    const SelfModel model = assemble(opts);

    check(model.capabilities.total == live_census.total,
          "self_model total == live self-check total (" +
              std::to_string(model.capabilities.total) + ")");
    check(model.capabilities.admissible == live_census.admissible,
          "self_model admissible == live self-check admissible (" +
              std::to_string(model.capabilities.admissible) + ")");
    check(model.capabilities.nodata == live_census.nodata,
          "self_model nodata == live self-check nodata (" +
              std::to_string(model.capabilities.nodata) + ")");
    check(model.capabilities.failures == live_census.failures,
          "self_model failures == live self-check failures (" +
              std::to_string(model.capabilities.failures) + ")");
    check(model.capabilities.nodata_entries.size() == live_census.nodata,
          "every live NoData probe is named in the persisted model");
    if (cli_admissible.has_value()) {
        check(model.capabilities.admissible ==
                  static_cast<std::uint64_t>(*cli_admissible),
              "the census equals the number cyber self-check prints");
    }
    if (cli_nodata.has_value()) {
        check(model.capabilities.nodata == static_cast<std::uint64_t>(*cli_nodata),
              "the NoData census equals the number cyber self-check prints");
    }

    /* Both shipped producers must agree on the SAME live probe outcomes. */
    std::string self_json;
    int self_rc = -1;
    const bool self_ran =
        run_capture("'" + cyber + "' self-model --json 2>/dev/null", &self_json, &self_rc);
    check(self_ran && self_rc == 0,
          "cyber self-model --json runs (rc=" + std::to_string(self_rc) + ")");
    if (self_ran && self_rc == 0) {
        const std::optional<long long> sm_admissible =
            json_int(self_json, "capabilities_admissible");
        const std::optional<long long> sm_nodata = json_int(self_json, "capabilities_nodata");
        const std::optional<long long> sm_failures =
            json_int(self_json, "capabilities_failures");
        check(sm_admissible.has_value() && cli_admissible.has_value() &&
                  *sm_admissible == *cli_admissible,
              "cyber self-model admissible == cyber self-check admissible");
        check(sm_nodata.has_value() && cli_nodata.has_value() && *sm_nodata == *cli_nodata,
              "cyber self-model nodata == cyber self-check nodata");
        check(sm_failures.has_value() && *sm_failures == 0,
              "cyber self-model records zero failures on a clean check");
    }
    std::filesystem::remove_all(root, ec);
}

/* 10. Flipping one probe to NoData moves exactly one capability between the
 * buckets - the census is derived, not a constant. */
void test_probe_flip_changes_census() {
    std::vector<ProbeOutcome> outcomes;
    for (int i = 0; i < 29; ++i) {
        outcomes.push_back({"cap." + std::to_string(i), ProbeVerdict::Exercised, ""});
    }
    outcomes.push_back({"cap.nodata", ProbeVerdict::NoData, "NODATA:ring-not-attached"});

    const std::filesystem::path root = scratch_dir("flip");
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    std::filesystem::create_directories(root, ec);

    Options opts;
    opts.harness_root = root.string();
    opts.probe_outcomes = &outcomes;
    const SelfModel before = assemble(opts);
    check(before.capabilities.admissible == 29, "fixture starts at admissible 29 (got " +
                                                    std::to_string(before.capabilities.admissible) + ")");
    check(before.capabilities.nodata == 1, "fixture starts at nodata 1");
    check(before.capabilities.failures == 0, "fixture starts at failures 0");

    outcomes[3].verdict = ProbeVerdict::NoData;
    outcomes[3].reason = "NODATA:forced-flip";
    const SelfModel after = assemble(opts);
    check(after.capabilities.admissible == 28,
          "a flipped probe drops admissible to 28 (got " +
              std::to_string(after.capabilities.admissible) + ")");
    check(after.capabilities.nodata == 2,
          "a flipped probe raises nodata to 2 (got " +
              std::to_string(after.capabilities.nodata) + ")");
    check(after.capabilities.nodata_entries.size() == 2,
          "both NoData probes are named after the flip");
    check(after.capabilities.failures == 0, "the flip is not a failure");
    check(before.sha256 != after.sha256, "the flipped census changes the model digest");

    /* The serialized (persisted) document carries the same movement. */
    const std::string before_json = to_json(before);
    const std::string after_json = to_json(after);
    check(json_int(before_json, "capabilities_admissible") == 29,
          "the persisted document starts at admissible 29");
    check(json_int(after_json, "capabilities_admissible") == 28,
          "the persisted document flips to admissible 28");
    check(json_int(after_json, "capabilities_nodata") == 2,
          "the persisted document flips to nodata 2");
    std::filesystem::remove_all(root, ec);
}

/* 11. Tunables come from the TunableRegistry, the same source as
 * .cyber/tunables.tsv - every row of the document is reflected exactly. */
std::vector<std::pair<std::string, double>> write_tunables_fixture(
    const std::filesystem::path& root) {
    std::error_code ec;
    std::filesystem::create_directories(root / ".cyber", ec);
    const std::vector<std::pair<std::string, double>> rows = {
        {"conductor.max_parallel", 4.0},
        {"seal.repair_rounds", 4.0},
        {"seal.allow_unsealed", 1.0},
    };
    std::ofstream out(root / ".cyber" / "tunables.tsv", std::ios::binary | std::ios::trunc);
    out << "cyber-tunables\t1\n";
    for (const auto& [name, value] : rows) {
        out << name << '\t' << static_cast<long long>(value) << "\toperator\t1\n";
    }
    return rows;
}

std::optional<double> tunable(const SelfModel& model, const std::string& name) {
    for (const auto& [n, v] : model.tunables) {
        if (n == name) return v;
    }
    return std::nullopt;
}

void test_tunables_from_registry() {
    const std::filesystem::path root = scratch_dir("tunables");
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    const auto rows = write_tunables_fixture(root);

    std::vector<ProbeOutcome> outcomes;
    for (int i = 0; i < 29; ++i) {
        outcomes.push_back({"cap." + std::to_string(i), ProbeVerdict::Exercised, ""});
    }
    outcomes.push_back({"cap.nodata", ProbeVerdict::NoData, "NODATA:ring-not-attached"});

    Options opts;
    opts.harness_root = root.string();
    opts.probe_outcomes = &outcomes;
    const SelfModel model = assemble(opts);

    check(model.tunables_status == "MEASURED",
          "tunables status is MEASURED: " + model.tunables_status);
    for (const auto& [name, value] : rows) {
        const std::optional<double> got = tunable(model, name);
        check(got.has_value(), "the model carries " + name);
        check(got.has_value() && *got == value,
              name + " == the registry value " + std::to_string(value) + " (got " +
                  (got ? std::to_string(*got) : std::string("missing")) + ")");
    }
    /* A knob absent from the document keeps its declared code default. */
    const std::optional<double> tournament = tunable(model, "tournament.max_parallel");
    check(tournament.has_value() && *tournament == 2.0,
          "an undeclared row keeps the code default");
    std::filesystem::remove_all(root, ec);
}

/* 12. Writing the same model twice is byte-identical, digest included. */
void test_write_twice_is_idempotent() {
    const std::filesystem::path root = scratch_dir("idempotent");
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    (void)write_tunables_fixture(root);

    std::vector<ProbeOutcome> outcomes;
    for (int i = 0; i < 29; ++i) {
        outcomes.push_back({"cap." + std::to_string(i), ProbeVerdict::Exercised, ""});
    }
    outcomes.push_back({"cap.nodata", ProbeVerdict::NoData, "NODATA:ring-not-attached"});

    Options opts;
    opts.harness_root = root.string();
    opts.probe_outcomes = &outcomes;
    const SelfModel first = assemble(opts);
    const SelfModel second = assemble(opts);
    check(to_json(first) == to_json(second), "two writes are byte-identical");
    check(first.sha256 == second.sha256, "two writes carry the same digest");
    check(!first.sha256.empty(), "the model has a digest");
    std::filesystem::remove_all(root, ec);
}

/* 13. A no-report assemble runs a self-check and says it lacked the live probe
 * set instead of passing a smaller census off as the live one. */
void test_no_report_marks_missing_live_probes() {
    const std::filesystem::path root = scratch_dir("noreport");
    std::error_code ec;
    std::filesystem::remove_all(root, ec);
    std::filesystem::create_directories(root, ec);

    Options opts;
    opts.harness_root = root.string();
    const SelfModel model = assemble(opts);

    check(model.capabilities.total ==
              model.capabilities.admissible + model.capabilities.nodata +
                  model.capabilities.failures,
          "every probe lands in exactly one bucket");
    check(model.capabilities.total > 0, "the no-report path still measures the registry");
    check(has_gap(model.gaps, "capability:live-probes-missing"),
          "a self-check without the shipped probes is named, not hidden");
    check(!model.generated_ns.empty(), "the generation stamp is set");
    std::filesystem::remove_all(root, ec);
}

} // namespace

int main() {
    test_determinism();
    test_identity();
    test_serialization();
    test_derive_gaps();
    test_render();
    test_census_from_probes();
    test_nodata_survives_reload();
    test_vacuous_probe_receipt();
    test_census_matches_live_self_check();
    test_probe_flip_changes_census();
    test_tunables_from_registry();
    test_write_twice_is_idempotent();
    test_no_report_marks_missing_live_probes();

    std::cout << "self_model: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
