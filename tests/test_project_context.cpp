#include "cyber/project_context.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;
using cyber::project::load_project_config;
using cyber::project::ProjectContext;
using cyber::project::ProjectGoal;
using cyber::project::ProjectQuota;
using cyber::project::ProjectRegistry;

int g_passed = 0;
int g_failed = 0;

bool check(bool cond, const char* msg) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << msg << "\n";
    }
    return cond;
}

uint64_t count_lines(const fs::path& p) {
    std::ifstream in(p);
    uint64_t n = 0;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty()) ++n;
    }
    return n;
}

std::string read_all(const fs::path& p) {
    std::ifstream in(p);
    std::string s((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return s;
}

struct Fixture {
    fs::path base;

    Fixture() {
        base = fs::temp_directory_path() / "cyber_project_context_test";
        std::error_code ec;
        fs::remove_all(base, ec);
        fs::create_directories(base / "ledger");
        fs::create_directories(base / "root_a");
        fs::create_directories(base / "root_b");
    }
    ~Fixture() {
        std::error_code ec;
        fs::remove_all(base, ec);
    }

    ProjectContext make(const std::string& id, const std::string& root = "root_a",
                        const std::string& rights = "owned") const {
        ProjectContext ctx;
        ctx.id               = id;
        ctx.root             = (base / root).string();
        ctx.ledger_dir       = (base / "ledger").string();
        ctx.workspace_db_path = (base / ("ws_" + id + ".db")).string();
        ctx.rights           = rights;
        return ctx;
    }

    fs::path ledger_of(const std::string& id) const {
        return base / "ledger" / id / "meta_ledger.jsonl";
    }
};

void two_projects_isolated(Fixture& fx) {
    ProjectRegistry reg;
    std::string err;
    check(reg.open(fx.make("alpha"), &err), "open alpha");
    check(reg.open(fx.make("beta", "root_b", "authorized"), &err), "open beta");

    std::string why;
    check(reg.record_cycle("alpha", "{\"d\":1}", &why), "alpha cycle 1");
    check(reg.record_cycle("alpha", "{\"d\":2}", &why), "alpha cycle 2");
    check(reg.record_cycle("beta", "{\"d\":3}", &why), "beta cycle 1");

    const auto* a = reg.get("alpha");
    const auto* b = reg.get("beta");
    check(a != nullptr && a->cycles_used == 2, "alpha counter is 2");
    check(b != nullptr && b->cycles_used == 1, "beta counter is 1");
    check(a != nullptr && a->meta_ledger_path == fx.ledger_of("alpha").string(),
          "alpha ledger path is project-scoped");
    check(b != nullptr && b->meta_ledger_path == fx.ledger_of("beta").string(),
          "beta ledger path is project-scoped");
    check(fx.ledger_of("alpha") != fx.ledger_of("beta"), "ledgers are distinct files");
    check(count_lines(fx.ledger_of("alpha")) == 2, "alpha ledger has 2 lines");
    check(count_lines(fx.ledger_of("beta")) == 1, "beta ledger has 1 line");
    check(read_all(fx.ledger_of("beta")).find("{\"d\":3}") != std::string::npos,
          "beta ledger holds only beta's decision");
    check(read_all(fx.ledger_of("alpha")).find("{\"d\":3}") == std::string::npos,
          "alpha ledger never sees beta's decision");

    // Workspace attachment and goal store are per-project too.
    check(a != nullptr && b != nullptr && a->workspace_db_path != b->workspace_db_path,
          "workspace attachments are distinct DBs");
    reg.get("alpha")->goals.push_back("goal-alpha");
    reg.get("beta")->goals.push_back("goal-beta");
    check(reg.get("alpha")->goals != reg.get("beta")->goals, "goal stores are distinct");
}

void close_leaves_other_intact(Fixture& fx) {
    ProjectRegistry reg;
    std::string err;
    check(reg.open(fx.make("alpha"), &err), "open alpha for close test");
    check(reg.open(fx.make("beta", "root_b"), &err), "open beta for close test");
    std::string why;
    check(reg.record_cycle("beta", "{\"keep\":true}", &why), "beta cycle before close");

    reg.close("alpha");
    check(reg.get("alpha") == nullptr, "closed project is gone");
    check(reg.get("beta") != nullptr, "sibling survives close");
    check(reg.get("beta")->cycles_used == 1, "sibling counter survives close");
    check(reg.record_cycle("beta", "{\"keep\":2}", &why), "sibling still records");
    check(count_lines(fx.ledger_of("beta")) == 2, "sibling ledger keeps growing");

    // Reopening a closed id is allowed and starts a fresh counter.
    check(reg.open(fx.make("alpha"), &err), "reopen alpha");
    check(reg.get("alpha")->cycles_used == 0, "reopened project starts at zero");
}

void duplicate_and_unknown_rights_refused(Fixture& fx) {
    ProjectRegistry reg;
    std::string err;
    check(reg.open(fx.make("dup"), &err), "first open of dup");
    check(!reg.open(fx.make("dup"), &err), "duplicate id rejected");
    check(err == "NODATA:duplicate-id", "duplicate id is typed");

    check(reg.open(fx.make("bad", "root_a", "quarantined"), &err),
          "unknown licence still opens for local operation");
    const auto* bad = reg.get("bad");
    check(bad != nullptr, "locally present project was not registered");
    check(bad != nullptr && bad->rights_class == "UnknownQuarantine",
          "unknown licence class was not recorded");
    check(bad != nullptr && bad->rights_decision == "Allow",
          "local purpose decision was not recorded");

    /* A locally-owned work is ALLOW for export and publish too: the licence
     * class is provenance, not a gate. */
    cyber::workspace::RightsBasis owned_unknown;
    owned_unknown.cls = cyber::workspace::RightsClass::UnknownQuarantine;
    owned_unknown.operator_owned = true;
    check(cyber::kg::decide_provenance_use(owned_unknown,
                                          cyber::workspace::UsePurpose::Export) ==
              cyber::workspace::RightsDecision::Allow,
          "locally-owned export was not allowed");
    check(cyber::kg::decide_provenance_use(owned_unknown,
                                          cyber::workspace::UsePurpose::Publish) ==
              cyber::workspace::RightsDecision::Allow,
          "locally-owned publish was not allowed");

    /* The one hard boundary: unknown rights and not locally owned is DENY for
     * every purpose. */
    const cyber::workspace::UsePurpose all_purposes[] = {
        cyber::workspace::UsePurpose::LocalIndex,
        cyber::workspace::UsePurpose::LocalAnalysis,
        cyber::workspace::UsePurpose::BuildAndTest,
        cyber::workspace::UsePurpose::InternalStudy,
        cyber::workspace::UsePurpose::Transfer,
        cyber::workspace::UsePurpose::Export,
        cyber::workspace::UsePurpose::Publish,
        cyber::workspace::UsePurpose::Train,
        cyber::workspace::UsePurpose::Pack};
    cyber::workspace::RightsBasis unowned_unknown;
    unowned_unknown.cls = cyber::workspace::RightsClass::UnknownQuarantine;
    for (const auto p : all_purposes) {
        check(cyber::kg::decide_provenance_use(unowned_unknown, p) ==
                  cyber::workspace::RightsDecision::Deny,
              (std::string("unknown-quarantine work was not denied for ") +
               cyber::workspace::use_purpose_name(p)).c_str());
    }

    /* Known rights that are not locally owned still follow the licence terms:
     * never an upgrade to Allow. */
    cyber::workspace::RightsBasis permissive;
    permissive.cls = cyber::workspace::RightsClass::Permissive;
    permissive.third_party_license = true;
    check(cyber::kg::decide_provenance_use(permissive,
                                          cyber::workspace::UsePurpose::Export) ==
              cyber::workspace::RightsDecision::RequireAuthorization,
          "permissive export did not require authorization");

    ProjectContext missing_root = fx.make("empty-root");
    missing_root.root.clear();
    check(!reg.open(missing_root, &err), "empty root rejected");
    check(err == "NODATA:missing-root", "empty root is typed");

    ProjectContext no_id = fx.make("");
    check(!reg.open(no_id, &err), "empty id rejected");
    check(err == "NODATA:empty-id", "empty id is typed");
}

void missing_ledger_is_provenance_not_deny(Fixture& fx) {
    ProjectRegistry reg;
    std::string err;
    ProjectContext ctx = fx.make("no-ledger");
    ctx.ledger_dir.clear();
    check(reg.open(ctx, &err), "locally-owned project opens without a ledger");
    const auto* got = reg.get("no-ledger");
    check(got != nullptr, "project without a ledger was registered");
    check(got != nullptr && got->meta_ledger_path.rfind("NODATA:", 0) == 0,
          "missing ledger is recorded as provenance NODATA");

    std::string why;
    check(reg.record_cycle("no-ledger", "{\"d\":1}", &why),
          "cycle still runs without a ledger");
    check(why == "NODATA:ledger-unavailable",
          "unavailable ledger is reported as a NODATA notice");
    check(got != nullptr && got->cycles_used == 1, "cycle was still counted");
}

void rights_policy_matrix() {
    using cyber::workspace::RightsClass;
    using cyber::workspace::RightsDecision;
    using cyber::workspace::RightsBasis;
    using cyber::workspace::UsePurpose;

    const UsePurpose purposes[] = {
        UsePurpose::LocalIndex, UsePurpose::LocalAnalysis, UsePurpose::BuildAndTest,
        UsePurpose::InternalStudy, UsePurpose::Transfer, UsePurpose::Export,
        UsePurpose::Publish, UsePurpose::Train, UsePurpose::Pack};
    const RightsClass classes[] = {RightsClass::OwnerAuthorized, RightsClass::Permissive,
                                   RightsClass::UnknownQuarantine};

    std::cout << "[MATRIX] purpose,locally_owned,rights_class,decision\n";
    for (const bool owned : {false, true}) {
        for (const UsePurpose p : purposes) {
            for (const RightsClass c : classes) {
                RightsBasis b;
                b.cls = c;
                b.operator_owned = owned;
                b.owner_authorized = (c == RightsClass::OwnerAuthorized);
                b.third_party_license = (c == RightsClass::Permissive);
                const RightsDecision d = cyber::kg::decide_provenance_use(b, p);
                check(d == RightsDecision::Allow || d == RightsDecision::RequireAuthorization ||
                          d == RightsDecision::Deny || d == RightsDecision::NoData,
                      "decision outside the enum");
                std::cout << "  " << cyber::workspace::use_purpose_name(p) << "," << owned
                          << "," << cyber::workspace::rights_class_name(c) << ","
                          << cyber::workspace::rights_decision_name(d) << "\n";
            }
        }
    }
}

void quota_and_stop(Fixture& fx) {
    ProjectRegistry reg;
    std::string err;
    ProjectContext ctx = fx.make("limited");
    ctx.quota.max_cycles = 2;
    check(reg.open(ctx, &err), "open quota-limited project");

    std::string why;
    check(reg.record_cycle("limited", "{\"n\":1}", &why), "cycle 1 within quota");
    check(reg.record_cycle("limited", "{\"n\":2}", &why), "cycle 2 within quota");
    check(!reg.record_cycle("limited", "{\"n\":3}", &why), "cycle 3 over quota refused");
    check(why == "NODATA:quota-exhausted", "quota refusal is typed");
    check(reg.get("limited")->cycles_used == 2, "counter stops at quota");
    check(count_lines(fx.ledger_of("limited")) == 2, "refused cycle is not written");

    check(reg.open(fx.make("stopped", "root_b"), &err), "open stopped project");
    reg.get("stopped")->operator_stop = true;
    check(!reg.record_cycle("stopped", "{\"n\":1}", &why), "operator stop refuses cycle");
    check(why == "NODATA:operator-stop", "stop refusal is typed");
    check(count_lines(fx.ledger_of("stopped")) == 0, "stopped project ledger stays empty");

    check(!reg.record_cycle("ghost", "{}", &why), "unknown project refused");
    check(why == "NODATA:unknown-project", "unknown project is typed");

    // The read-only preflight refuses exactly what record_cycle would.
    check(!reg.admit("limited", &why), "admit refuses an exhausted project");
    check(why == "NODATA:quota-exhausted", "admit quota refusal is typed");
    check(!reg.admit("stopped", &why), "admit refuses a stopped project");
    check(why == "NODATA:operator-stop", "admit stop refusal is typed");
    check(reg.admit("fresh", &why) == false && why == "NODATA:unknown-project",
          "admit refuses an unknown project");

    // RSS envelope: a 1 MiB bound can never fit this process, so the refusal
    // must be typed and must not consume a cycle.
    ProjectContext rss_ctx = fx.make("rss");
    rss_ctx.quota.max_rss_mib = 1;
    check(reg.open(rss_ctx, &err), "open rss-limited project");
    check(!reg.record_cycle("rss", "{\"n\":1}", &why), "rss over envelope refused");
    check(why.rfind("NODATA:rss-", 0) == 0, "rss refusal is typed");
    check(reg.get("rss")->cycles_used == 0, "rss refusal does not count a cycle");
    check(count_lines(fx.ledger_of("rss")) == 0, "rss refusal is not written");
}

void registries_never_share_state(Fixture& fx) {
    ProjectRegistry r1;
    ProjectRegistry r2;
    std::string err;
    check(r1.open(fx.make("shared"), &err), "r1 opens shared");
    check(r2.open(fx.make("shared"), &err), "r2 opens shared independently");

    std::string why;
    check(r1.record_cycle("shared", "{\"r\":1}", &why), "r1 records");
    check(r1.get("shared")->cycles_used == 1, "r1 counter increments");
    check(r2.get("shared")->cycles_used == 0, "r2 counter untouched");

    r1.close("shared");
    check(r1.get("shared") == nullptr, "r1 closed its entry");
    check(r2.get("shared") != nullptr, "r2 entry unaffected");

    r2.get("shared")->goals.push_back("only-r2");
    check(r1.get("shared") == nullptr, "no cross-registry pointer");

    // Separate registries also have separate sorted id views.
    check(r1.list().empty(), "r1 list is empty after close");
    check(r2.list() == std::vector<std::string>{"shared"}, "r2 list still has shared");
}

void list_is_sorted(Fixture& fx) {
    ProjectRegistry reg;
    std::string err;
    check(reg.open(fx.make("zeta"), &err), "open zeta");
    check(reg.open(fx.make("alpha"), &err), "open alpha");
    check(reg.open(fx.make("mu"), &err), "open mu");
    check(reg.list() == std::vector<std::string>({"alpha", "mu", "zeta"}), "list is sorted");
}

void config_parsing(Fixture& fx) {
    const fs::path cfg = fx.base / "project.toml";
    {
        std::ofstream out(cfg);
        out << "[project]\n"
            << "id = \"alpha\"\n"
            << "root = \"" << (fx.base / "root_a").string() << "\"\n"
            << "rights = \"authorized\"\n"
            << "privacy = \"private\"\n"
            << "[quota]\n"
            << "max_cycles = 7\n"
            << "max_rss_mib = 512\n"
            << "[[goals]]\n"
            << "id = \"g1\"\n"
            << "statement = \"self-host core\"\n"
            << "target_file = \"src/core/core.cpp\"\n"
            << "target_symbol = \"generate_ulid\"\n"
            << "[[goals]]\n"
            << "id = \"g2\"\n"
            << "statement = \"second goal\"\n";
    }

    ProjectContext ctx;
    ctx.id = "alpha";
    std::vector<ProjectGoal> goals;
    std::string err;
    check(load_project_config(cfg.string(), "/fallback", &ctx, &goals, &err), "config loads");
    check(ctx.root == (fx.base / "root_a").string(), "config root parsed");
    check(ctx.rights == "authorized", "config rights parsed");
    check(ctx.privacy == "private", "config privacy parsed");
    check(ctx.quota.max_cycles == 7 && ctx.quota.max_rss_mib == 512, "config quota parsed");
    check(goals.size() == 2, "two goals parsed");
    check(goals.size() == 2 && goals[0].target_symbol == "generate_ulid",
          "goal target parsed");
    check(goals.size() == 2 && goals[1].id == "g2", "second goal parsed");

    // Defaults: missing root falls back, missing rights stays default-deny.
    {
        std::ofstream out(cfg);
        out << "[project]\nprivacy = \"private\"\n";
    }
    ProjectContext defaults;
    defaults.id = "alpha";
    check(load_project_config(cfg.string(), (fx.base / "root_b").string(), &defaults, nullptr, &err),
          "config without optional keys loads");
    check(defaults.root == (fx.base / "root_b").string(), "missing root uses fallback");
    check(defaults.rights.empty(), "missing rights stays default-deny");

    // A declared id must match the registry id.
    {
        std::ofstream out(cfg);
        out << "[project]\nid = \"beta\"\n";
    }
    ProjectContext mismatched;
    mismatched.id = "alpha";
    check(!load_project_config(cfg.string(), "/fallback", &mismatched, nullptr, &err),
          "id mismatch refused");
    check(err == "NODATA:project-id-mismatch", "id mismatch is typed");

    // A missing descriptor is a typed refusal, never an empty default.
    ProjectContext missing;
    missing.id = "alpha";
    check(!load_project_config((fx.base / "absent.toml").string(), "/fallback", &missing,
                               nullptr, &err),
          "missing descriptor refused");
    check(err.rfind("NODATA:project-toml-unreadable", 0) == 0, "missing descriptor is typed");
}

void multi_root_matching(Fixture& fx) {
    const fs::path root_a  = fx.base / "root_a";
    const fs::path root_b  = fx.base / "root_b";
    const fs::path root_ab = fx.base / "root_ab";
    std::error_code ec;
    fs::create_directories(root_ab, ec);
    fs::create_directories(root_a / "nested", ec);
    fs::create_directories(root_b / "deep/inner", ec);

    const fs::path cfg = fx.base / "multi.toml";
    {
        std::ofstream out(cfg);
        out << "[project]\n"
            << "id = \"gateway\"\n"
            << "root = \"" << root_a.string() << "\"\n"
            << "roots = [\"" << root_a.string() << "\", \"" << root_b.string() << "\"]\n"
            << "rights = \"owned\"\n"
            << "privacy = \"LocalOnly\"\n";
    }
    ProjectContext ctx;
    ctx.id = "gateway";
    std::string err;
    check(load_project_config(cfg.string(), "/fallback", &ctx, nullptr, &err),
          "multi-root config loads");
    check(ctx.roots.size() == 2, "two roots parsed");
    check(ctx.root == root_a.string(), "primary root is first");
    check(project_matches(ctx, root_a.string()), "primary root matches");
    check(project_matches(ctx, root_b.string()), "alias root matches");
    check(project_matches(ctx, (root_a / "nested").string()), "nested under primary matches");
    check(project_matches(ctx, (root_b / "deep/inner").string()), "nested under alias matches");
    check(!project_matches(ctx, root_ab.string()), "shared-prefix sibling is not matched");
    check(!project_matches(ctx, (root_ab / "x").string()), "shared-prefix child is not matched");

    ProjectRegistry reg;
    ProjectContext rc = fx.make("gateway");
    rc.root            = root_a.string();
    rc.roots           = {root_a.string(), root_b.string()};
    check(reg.open(rc, &err), "registry opens multi-root project");
    const auto* got = reg.get("gateway");
    check(got != nullptr && got->roots.size() == 2, "registry kept both roots");
    check(got != nullptr && project_matches(*got, root_b.string()),
          "registry project matches alias root");

    // `roots` alone determines the primary root (first entry).
    {
        std::ofstream out(cfg);
        out << "[project]\nid = \"gateway\"\nroots = [\"" << root_b.string() << "\", \""
            << root_a.string() << "\"]\n";
    }
    ProjectContext only_roots;
    only_roots.id = "gateway";
    check(load_project_config(cfg.string(), "/fallback", &only_roots, nullptr, &err),
          "roots-only config loads");
    check(only_roots.root == root_b.string(), "roots-only primary is the first entry");
    check(only_roots.roots.size() == 2, "roots-only keeps both entries");

    // An explicit `root` that is not in `roots` is prepended as primary.
    {
        std::ofstream out(cfg);
        out << "[project]\nid = \"gateway\"\nroot = \"" << root_a.string()
            << "\"\nroots = [\"" << root_b.string() << "\"]\n";
    }
    ProjectContext prep;
    prep.id = "gateway";
    check(load_project_config(cfg.string(), "/fallback", &prep, nullptr, &err),
          "root+roots config loads");
    check(prep.roots.size() == 2 && prep.roots[0] == root_a.string() &&
              prep.roots[1] == root_b.string(),
          "declared root is prepended to roots");
}

} // namespace

int main() {
    // Each case gets a clean ledger tree so ids may be reused across cases.
    { Fixture fx; two_projects_isolated(fx); }
    { Fixture fx; close_leaves_other_intact(fx); }
    { Fixture fx; duplicate_and_unknown_rights_refused(fx); }
    { Fixture fx; missing_ledger_is_provenance_not_deny(fx); }
    rights_policy_matrix();
    { Fixture fx; quota_and_stop(fx); }
    { Fixture fx; registries_never_share_state(fx); }
    { Fixture fx; list_is_sorted(fx); }
    { Fixture fx; config_parsing(fx); }
    { Fixture fx; multi_root_matching(fx); }

    std::cout << "project_context: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
