#include "cyber/pipeline_templates.hpp"

#include "scratch_root.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

using namespace cyber::templates;

namespace {

test_support::ScratchRoot g_scratch;
const std::string kScratch = g_scratch.path().string();

int g_failures = 0;

void check(bool cond, const char* what) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        ++g_failures;
    }
}

UsageEvent event(const std::string& action, const std::string& plan,
                 const std::string& file, bool sealed, const std::string& work_id,
                 const std::string& reason = {}) {
    UsageEvent e;
    e.action = action;
    e.owning_plan = plan;
    e.target_file = file;
    e.sealed = sealed;
    e.work_id = work_id;
    e.reason = reason;
    return e;
}

PipelinePattern pattern(const std::string& sig, uint32_t occ, uint32_t sealed) {
    PipelinePattern p;
    p.signature = sig;
    p.occurrences = occ;
    p.sealed = sealed;
    p.rejected = 0;
    p.success_rate = occ == 0 ? 0.0 : static_cast<double>(sealed) / occ;
    p.evidence_sha256 = "deadbeef";
    return p;
}

bool same_pattern(const PipelinePattern& a, const PipelinePattern& b) {
    return a.signature == b.signature && a.occurrences == b.occurrences &&
           a.sealed == b.sealed && a.rejected == b.rejected &&
           a.success_rate == b.success_rate &&
           a.example_work_ids == b.example_work_ids &&
           a.evidence_sha256 == b.evidence_sha256;
}

bool same_template(const PipelineTemplate& a, const PipelineTemplate& b) {
    return a.id == b.id && a.name == b.name && a.owning_plan == b.owning_plan &&
           a.signature == b.signature && a.phases == b.phases &&
           a.compile_cmd == b.compile_cmd && a.test_cmd == b.test_cmd &&
           a.bench_cmd == b.bench_cmd && a.uses == b.uses &&
           a.successes == b.successes && a.t_ost_lower == b.t_ost_lower &&
           a.state == b.state && a.evidence_sha256 == b.evidence_sha256 &&
           a.created_ns == b.created_ns && a.updated_ns == b.updated_ns;
}

std::string read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    std::string out((std::istreambuf_iterator<char>(in)),
                    std::istreambuf_iterator<char>());
    return out;
}

bool file_contains(const std::string& path, const std::string& needle) {
    return read_file(path).find(needle) != std::string::npos;
}

void remove_db(const std::string& path) {
    std::error_code ec;
    std::filesystem::remove(path, ec);
    std::filesystem::remove(path + "-wal", ec);
    std::filesystem::remove(path + "-shm", ec);
}

void test_parse() {
    UsageEvent e;
    const char* valid =
        "{\"seq\":7,\"goal_id\":\"g1\",\"work_id\":\"w1\",\"action\":\"dispatch\","
        "\"reason\":\"ok\",\"receipt_sha\":\"abc\",\"owning_plan\":\"07\","
        "\"target_file\":\"src/core/core.cpp\",\"target_symbol\":\"generate_ulid\","
        "\"ts_ns\":123}";
    check(parse_ledger_line(valid, &e), "parse valid line");
    check(e.goal_id == "g1" && e.work_id == "w1" && e.action == "dispatch", "parse core fields");
    check(e.owning_plan == "07" && e.target_file == "src/core/core.cpp", "parse plan/target");
    check(e.target_symbol == "generate_ulid" && e.ts_ns == 123, "parse symbol/ts");
    check(e.sealed, "receipt marks sealed");

    UsageEvent c;
    check(parse_ledger_line("{\"action\":\"dispatch\",\"closure\":true}", &c), "parse closure");
    check(c.sealed, "closure marks sealed");

    UsageEvent u;
    check(parse_ledger_line("{\"action\":\"dispatch\"}", &u), "parse minimal line");
    check(!u.sealed && u.goal_id.empty(), "minimal defaults");

    UsageEvent esc;
    check(parse_ledger_line("{\"action\":\"a\\\"b\\\\c\\u00e9\"}", &esc), "parse escapes");
    check(esc.action == "a\"b\\c\xC3\xA9", "escapes decoded");

    check(!parse_ledger_line("{\"action\":\"dispatch\"", &e), "reject missing brace");
    check(!parse_ledger_line("{action:\"dispatch\"}", &e), "reject unquoted key");
    check(!parse_ledger_line("{\"action\":\"dispatch\"}garbage", &e), "reject trailing garbage");
    check(!parse_ledger_line("{\"action\":123}", &e), "reject non-string action");
    check(!parse_ledger_line("{\"action\":\"dispatch\",\"action\":\"retry\"}", &e),
          "reject duplicate key");
    check(!parse_ledger_line("{\"action\":\"di\\qspatch\"}", &e), "reject bad escape");
    check(!parse_ledger_line("{\"action\":\"dispatch\",\"ts_ns\":-1}", &e),
          "reject negative ts");
    check(!parse_ledger_line(
              "{\"action\":\"dispatch\",\"ts_ns\":18446744073709551616}", &e),
          "reject ts overflow");
    check(!parse_ledger_line("{}", &e), "reject missing action");
    check(!parse_ledger_line("{\"action\":\"dispatch\",\"x\":{\"a\":1}}", &e),
          "reject nested value");
    check(!parse_ledger_line("{\"action\":\"dispatch\",\"closure\":\"yes\"}", &e),
          "reject non-bool closure");

    /* Typed absence: empty / whitespace / null output are rejected, and a
     * rejected line never mutates the caller's event. */
    check(!parse_ledger_line("", &e), "reject empty line");
    check(!parse_ledger_line("   \n\t ", &e), "reject whitespace-only line");
    check(!parse_ledger_line("{\"action\":\"dispatch\"}", nullptr),
          "reject null output pointer");
    UsageEvent sentinel;
    sentinel.action = "untouched";
    check(!parse_ledger_line("{\"action\":123}", &sentinel), "reject bad action type");
    check(sentinel.action == "untouched", "failed parse leaves output untouched");
}

void test_miner() {
    UsageMiner single;
    single.observe(event("dispatch", "07", "a.cpp", false, "w1"));
    check(single.patterns(3).empty(), "single occurrence is not a pattern");

    UsageMiner miner;
    for (int i = 0; i < 3; ++i) {
        miner.observe(event("dispatch", "07", "a.cpp", i == 0, "w" + std::to_string(i)));
    }
    miner.observe(event("dispatch", "07", "b.hpp", false, "other"));
    const std::vector<PipelinePattern> ps = miner.patterns(3);
    check(ps.size() == 1, "recurring pattern mined after 3 occurrences");
    check(ps[0].occurrences == 3 && ps[0].sealed == 1, "pattern evidence counts");
    check(ps[0].success_rate > 0.33 && ps[0].success_rate < 0.34, "success rate measured");
    check(ps[0].example_work_ids.size() == 3, "examples capped at three");
    check(ps[0].signature == "07|cpp|dispatch", "stable signature");

    /* Determinism: the miner is a function of the observed multiset, not of
     * the observation order. */
    std::vector<UsageEvent> events = {
        event("dispatch", "07", "a.cpp", true, "w3"),
        event("retry", "08", "b.hpp", false, "w1", "RED:test"),
        event("dispatch", "07", "a.cpp", false, "w1"),
        event("dispatch", "07", "a.cpp", true, "w2"),
        event("escalate", "08", "b.hpp", false, "w1", "RED:compile"),
    };
    UsageMiner fwd;
    UsageMiner rev;
    for (const auto& e : events) fwd.observe(e);
    for (auto it = events.rbegin(); it != events.rend(); ++it) rev.observe(*it);
    const auto pf = fwd.patterns(1);
    const auto pr = rev.patterns(1);
    bool identical = pf.size() == pr.size();
    for (std::size_t i = 0; identical && i < pf.size(); ++i) {
        identical = same_pattern(pf[i], pr[i]);
    }
    check(identical, "patterns independent of observation order");
    check(fwd.digest() == rev.digest(), "digest independent of observation order");

    /* Empty input: a documented empty result, not invented patterns. */
    UsageMiner empty;
    check(empty.patterns(0).empty(), "empty miner reports no patterns");
    check(empty.digest().size() == 64, "empty miner still has a sha256 digest");
    check(empty.digest() == UsageMiner{}.digest(), "empty miner digest is stable");
}

void test_digest() {
    UsageMiner a;
    UsageMiner b;
    const UsageEvent e = event("retry", "08", "x.hpp", true, "w1", "RED:compile");
    a.observe(e);
    b.observe(e);
    check(a.digest() == b.digest(), "identical miners share a digest");
    check(a.digest().size() == 64, "digest is a sha256 hex string");
    b.observe(event("escalate", "08", "x.hpp", false, "w2", "RED:test"));
    check(a.digest() != b.digest(), "different miners differ");
}

void test_store(const std::string& path) {
    remove_db(path);
    TemplateStore store(path);
    std::string err;
    check(store.open(&err), "store opens");

    PipelineTemplate t;
    t.id = "t1";
    t.name = "auto:07|cpp|dispatch";
    t.owning_plan = "07";
    t.signature = "07|cpp|dispatch";
    t.phases = {"07", "cpp", "dispatch"};
    t.compile_cmd = "make";
    t.test_cmd = "make test";
    t.bench_cmd = "make bench";
    t.state = "candidate";
    t.evidence_sha256 = "abcd";
    t.created_ns = "100";
    t.updated_ns = "100";
    check(store.save(t, &err), "save template");

    const auto got = store.get("t1");
    check(got.has_value(), "get saved template");
    check(got->signature == t.signature && got->phases == t.phases, "round-trip fields");
    check(store.all().size() == 1, "all returns one template");

    check(store.record_use("t1", true), "record successful use");
    check(store.record_use("t1", false), "record failed use");
    const auto used = store.get("t1");
    check(used->uses == 2 && used->successes == 1, "record_use updates counts");
    check(!store.record_use("missing", true), "record_use rejects unknown id");

    err.clear();
    check(!store.promote("t1", 0.9, 2, &err), "promote refuses below success bar");
    check(!err.empty() && err.rfind("refuse:", 0) == 0, "promotion refusal is typed");
    err.clear();
    check(store.promote("t1", 0.5, 2, &err), "promote succeeds above the bar");
    check(store.get("t1")->state == "promoted", "promoted state persisted");

    /* A weaker candidate must never displace a promoted template. */
    PipelineTemplate weaker = t;
    weaker.state = "candidate";
    weaker.uses = 0;
    weaker.successes = 0;
    err.clear();
    check(!store.save(weaker, &err), "promoted row refuses weaker candidate");
    check(err == "refuse:promoted-not-displaced", "displacement refusal is typed");
    check(store.get("t1")->state == "promoted", "promoted row intact");

    /* Measured counters are receipts: a save can never lower them. */
    PipelineTemplate regression = t;
    regression.state = "promoted";
    regression.uses = 1;
    regression.successes = 0;
    err.clear();
    check(!store.save(regression, &err), "counter regression refused");
    check(err == "refuse:counter-regression", "counter refusal is typed");
    const auto intact = store.get("t1");
    check(intact->uses == 2 && intact->successes == 1,
          "counters preserved after refused regression");

    /* A signature is owned by exactly one template. */
    PipelineTemplate dup = t;
    dup.id = "t2";
    dup.state = "candidate";
    err.clear();
    check(!store.save(dup, &err), "duplicate signature refused");
    check(err == "refuse:signature-exists", "signature refusal is typed");
    check(!store.get("t2").has_value(), "duplicate not inserted");

    check(store.retire("t1", "superseded"), "retire template");
    const auto retired = store.get("t1");
    check(retired.has_value() && retired->state == "retired", "retire keeps the row");
    check(store.all().size() == 1, "retired row still listed");
    err.clear();
    check(!store.save(t, &err), "retired row is terminal");
    check(err == "refuse:retired", "retired refusal is typed");

    /* The refusal diagnostic is 64-bit: successes*1000 must not wrap uint32. */
    PipelineTemplate big = t;
    big.id = "tbig";
    big.signature = "07|cpp|big";
    big.state = "candidate";
    big.uses = 5000000;
    big.successes = 4300000;
    err.clear();
    check(store.save(big, &err), "save large-counter template");
    err.clear();
    check(!store.promote("tbig", 0.9, 1, &err), "large-counter promotion refused");
    check(err == "refuse:success-rate:860permille/900permille",
          "permille diagnostic is exact (no uint32 wrap)");

    /* A template is never a sealed/completed work item: only the three
     * template states are accepted. */
    for (const char* bad : {"sealed", "done", "completed", ""}) {
        PipelineTemplate s = t;
        s.id = std::string("bad-") + bad;
        s.signature = std::string("sig-") + bad;
        s.state = bad;
        err.clear();
        check(!store.save(s, &err), "non-template state refused");
        check(err.rfind("refuse:invalid-state:", 0) == 0, "invalid state refusal is typed");
    }

    /* Persistence metadata is the store's job: a caller may leave the epoch
     * fields empty and the store stamps them. */
    PipelineTemplate unstamped = t;
    unstamped.id = "t3";
    unstamped.signature = "07|cpp|unstamped";
    unstamped.created_ns.clear();
    unstamped.updated_ns.clear();
    err.clear();
    check(store.save(unstamped, &err), "save unstamped template");
    const auto stamped = store.get("t3");
    check(stamped.has_value() && !stamped->created_ns.empty() &&
              !stamped->updated_ns.empty(),
          "store stamps persistence time");
}

void test_synthesize() {
    std::vector<PipelinePattern> patterns;
    for (int i = 0; i < 6; ++i) {
        patterns.push_back(pattern("07|cpp|action" + std::to_string(i), 3, 1));
    }
    const auto capped = synthesize_templates(patterns, "07", 4);
    check(capped.size() == 4, "synthesis respects the cap");
    for (const auto& t : capped) {
        check(t.state == "candidate", "synthesized template is a candidate");
        check(t.t_ost_lower == 0.0, "t_ost is NODATA (0.0)");
    }

    std::vector<PipelinePattern> dup = {pattern("07|cpp|same", 3, 1),
                                        pattern("07|cpp|same", 5, 2)};
    check(synthesize_templates(dup, "07").size() == 1, "synthesis dedups by signature");

    std::vector<PipelinePattern> weak = {pattern("07|cpp|weak", 2, 1)};
    check(synthesize_templates(weak, "07").empty(), "below-bar pattern is not synthesized");

    std::vector<PipelinePattern> unsealed = {pattern("07|cpp|unsealed", 5, 0)};
    check(synthesize_templates(unsealed, "07").empty(), "unsealed pattern is not synthesized");

    /* A template is a starting point, never a completed work item. */
    const auto bar = synthesize_templates({pattern("07|cpp|dispatch", 3, 1)}, "07");
    check(bar.size() == 1, "pattern at the evidence bar synthesizes");
    if (!bar.empty()) {
        check(bar[0].state == "candidate", "synthesized state is candidate, not sealed");
        check(bar[0].name.rfind("auto:", 0) == 0, "synthesized template is labelled auto");
        check(bar[0].phases.size() == 3 && bar[0].phases[2] == "dispatch",
              "signature phases are preserved");
        check(bar[0].created_ns.empty() && bar[0].updated_ns.empty(),
              "synthesis leaves clock fields empty");
    }

    /* Determinism: identical inputs produce identical templates (the store,
     * not synthesis, stamps time). */
    const auto a = synthesize_templates(patterns, "07", 4);
    const auto b = synthesize_templates(patterns, "07", 4);
    bool same = a.size() == b.size();
    for (std::size_t i = 0; same && i < a.size(); ++i) same = same_template(a[i], b[i]);
    check(same, "synthesis is deterministic");

    std::vector<PipelinePattern> reversed(patterns.rbegin(), patterns.rend());
    const auto c = synthesize_templates(reversed, "07", 4);
    same = c.size() == a.size();
    for (std::size_t i = 0; same && i < a.size(); ++i) same = same_template(a[i], c[i]);
    check(same, "synthesis is independent of pattern order");

    check(synthesize_templates({}, "07").empty(), "empty patterns synthesize nothing");
}

void test_no_secrets(const std::string& path) {
    remove_db(path);
    const std::string fake_key = "sk-FAKE-1234567890";
    UsageEvent e;
    check(parse_ledger_line("{\"action\":\"dispatch\",\"work_id\":\"w9\","
                            "\"receipt_sha\":\"r1\",\"reason\":\"key=" +
                                fake_key + "\"}",
                            &e),
          "parse line carrying a fake key");
    UsageMiner miner;
    for (int i = 0; i < 3; ++i) miner.observe(e);
    const auto patterns = miner.patterns(3);
    check(patterns.size() == 1, "key-bearing events still mine");
    const auto templates = synthesize_templates(patterns, "07");
    check(templates.size() == 1, "key-bearing pattern synthesizes");

    {
        TemplateStore store(path);
        std::string err;
        check(store.open(&err), "secret store opens");
        check(store.save(templates[0], &err), "save synthesized template");
        for (const auto& t : store.all()) {
            check(t.name.find(fake_key) == std::string::npos, "key absent from name");
            check(t.compile_cmd.find(fake_key) == std::string::npos, "key absent from commands");
            check(t.evidence_sha256.find(fake_key) == std::string::npos, "key absent from evidence");
        }
    }
    check(!file_contains(path, fake_key), "key absent from main db file");
    check(!file_contains(path + "-wal", fake_key), "key absent from wal file");
}

} // namespace

int main() {
    test_parse();
    test_miner();
    test_digest();
    test_store(kScratch + "/pt_store_test.db");
    test_synthesize();
    test_no_secrets(kScratch + "/pt_secret_test.db");

    if (g_failures != 0) {
        std::fprintf(stderr, "%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("pipeline_templates: all checks passed\n");
    return 0;
}
