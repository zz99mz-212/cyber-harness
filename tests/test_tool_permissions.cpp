#include "cyber/tool_permissions.hpp"

#include "cyber/sqlite_dyn.hpp"
#include "harness_root.hpp"

#include "scratch_root.hpp"

#include <unistd.h>

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::control;

/* The durable exactly-once effect claim (TOL-07) is implemented in
 * src/control/approval.cpp but its declarations have not been lifted into
 * approval.hpp yet. This probe restates the exact ABI it exercises so the
 * invariant is tested where it lives instead of being assumed. */
namespace cyber::control {
enum class ClaimStatus : std::uint8_t {
    Acquired = 0,
    AlreadyCommitted,
    InProgress,
    RolledBack,
    Error
};
struct ExactlyOnceKey {
    std::string session_id;
    std::string tool_use_id;
    std::string effect_slot;
};
struct ExactlyOnceClaim {
    ClaimStatus status = ClaimStatus::Error;
    bool        acquired = false;
    bool        already_committed = false;
    bool        in_progress = false;
    std::string outcome_sha256;
};
bool exactly_once_claim(sqlite3* db, const ExactlyOnceKey& key, uint64_t now_ns,
                        ExactlyOnceClaim& out, std::string& err);
bool exactly_once_commit(sqlite3* db, const ExactlyOnceKey& key,
                         const std::string& outcome_sha256, uint64_t now_ns,
                         std::string& err);
bool exactly_once_rollback(sqlite3* db, const ExactlyOnceKey& key, uint64_t now_ns,
                           std::string& err);
} // namespace cyber::control

namespace {

int g_tests_passed = 0;
int g_tests_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)    \
                      << "\n";                                                        \
            ++g_tests_failed;                                                         \
            return false;                                                             \
        }                                                                             \
    } while (0)

constexpr const char* kKey = "perm-test-key";

fs::path scratch_dir() {
    static test_support::ScratchRoot root;
    static int counter = 0;
    std::error_code ec;
    const fs::path dir = root.path() / ("cyber_perm_test_" + std::to_string(++counter));
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    return dir;
}

bool add_signed(ToolPolicy& policy, ToolRule rule, const std::string& signer = "operator",
                const std::string& key = kKey) {
    std::string err;
    const std::string sig = make_permission_signature(key, rule);
    return policy.add_rule(std::move(rule), signer, sig, err);
}

PermissionRequest req(const std::string& tool, const std::string& target = "",
                      bool destructive = false) {
    PermissionRequest r;
    r.tool        = tool;
    r.action      = "invoke";
    r.target      = target;
    r.project     = "proj";
    r.destructive = destructive;
    return r;
}

void print_row(const PermissionRequest& r, const PermissionDecision& d) {
    std::cout << "  " << r.tool << (r.destructive ? " [destructive]" : "")
              << (r.target.empty() ? "" : " target=" + r.target) << " -> "
              << permission_name(d.decision) << " rule=" << d.rule << "\n";
}

/* ------------------------------------------------------------------------- */

bool test_exact_and_glob_matching() {
    ToolPolicy policy;
    /* Deliberately insert least specific first: specificity, not order, wins. */
    CHECK(add_signed(policy, ToolRule{"*", Permission::Deny, {}, "catch-all"}),
          "catch-all rule accepted");
    CHECK(add_signed(policy, ToolRule{"shell:*", Permission::Allow, {}, "shell family"}),
          "prefix rule accepted");
    CHECK(add_signed(policy, ToolRule{"shell:git", Permission::Deny, {}, "git is denied"}),
          "exact rule accepted");

    const auto exact = policy.decide(req("shell:git"));
    const auto prefix = policy.decide(req("shell:rm"));
    const auto catch_all = policy.decide(req("web:fetch"));
    print_row(req("shell:git"), exact);
    print_row(req("shell:rm"), prefix);
    print_row(req("web:fetch"), catch_all);

    CHECK(exact.decision == Permission::Deny, "exact beats prefix and catch-all");
    CHECK(exact.rule.rfind("shell:git#", 0) == 0, "exact rule named");
    CHECK(prefix.decision == Permission::Allow, "prefix beats catch-all");
    CHECK(prefix.rule.rfind("shell:*#", 0) == 0, "prefix rule named");
    CHECK(catch_all.decision == Permission::Deny, "catch-all used for unknown family");
    return true;
}

bool test_default_ask() {
    ToolPolicy policy;
    const auto d = policy.decide(req("anything:at-all"));
    print_row(req("anything:at-all"), d);
    CHECK(d.decision == Permission::Ask, "no rule means Ask, never Allow");
    CHECK(d.rule == "*default*", "default rule named");
    CHECK(d.sha256.size() == 64, "decision carries a sha256");
    return true;
}

bool test_destructive_downgraded() {
    ToolPolicy policy;
    CHECK(add_signed(policy, ToolRule{"shell:rm", Permission::Allow, {}, "cleanup"}),
          "allow rule accepted");
    CHECK(add_signed(policy, ToolRule{"disk:wipe", Permission::Deny, {}, "never"}),
          "deny rule accepted");

    const auto normal = policy.decide(req("shell:rm"));
    const auto destructive = policy.decide(req("shell:rm", "", true));
    const auto denied = policy.decide(req("disk:wipe", "", true));
    print_row(req("shell:rm"), normal);
    print_row(req("shell:rm", "", true), destructive);
    print_row(req("disk:wipe", "", true), denied);

    CHECK(normal.decision == Permission::Allow, "non-destructive allow stands");
    CHECK(destructive.decision == Permission::Ask, "destructive allow downgraded to Ask");
    CHECK(denied.decision == Permission::Deny, "destructive never promotes Deny");
    return true;
}

bool test_path_containment() {
    const fs::path dir = scratch_dir();
    const fs::path root = dir / "root";
    const fs::path inside = root / "sub" / "file.txt";
    const fs::path outside = dir / "outside.txt";
    std::error_code ec;
    fs::create_directories(inside.parent_path(), ec);
    fs::create_directories(root, ec);
    { std::ofstream(inside) << "x"; }
    { std::ofstream(outside) << "x"; }

    ToolPolicy policy;
    CHECK(add_signed(policy, ToolRule{"edit:*", Permission::Allow, {root.string()}, "repo only"}),
          "path-root rule accepted");

    const auto in = policy.decide(req("edit:write", inside.string()));
    const auto out = policy.decide(req("edit:write", outside.string()));
    const auto escape = policy.decide(req("edit:write", (root / ".." / "outside.txt").string()));
    print_row(req("edit:write", inside.string()), in);
    print_row(req("edit:write", outside.string()), out);
    print_row(req("edit:write", (root / ".." / "outside.txt").string()), escape);

    CHECK(in.decision == Permission::Allow, "target inside root matches");
    CHECK(out.decision == Permission::Ask, "target outside root falls through to Ask");
    CHECK(escape.decision == Permission::Ask, "dot-dot escape does not match");
    return true;
}

bool test_unsigned_rule_refused() {
    ToolPolicy policy;
    std::string err;
    ToolRule rule{"shell:*", Permission::Allow, {}, "unsigned"};

    CHECK(!policy.add_rule(rule, "", make_permission_signature(kKey, rule), err),
          "empty signer refused");
    CHECK(err.find("signer") != std::string::npos, "signer failure named");

    CHECK(!policy.add_rule(rule, "operator", "", err), "empty signature refused");
    CHECK(err.find("signature") != std::string::npos, "signature failure named");

    CHECK(!policy.add_rule(rule, "operator", make_permission_signature("wrong-key", rule), err),
          "bad signature refused");
    CHECK(err.find("bad-signature") != std::string::npos, "bad signature named");

    ::unsetenv(kPermissionKeyEnv);
    CHECK(!policy.add_rule(rule, "operator", make_permission_signature(kKey, rule), err),
          "missing key refused");
    CHECK(err.find("key-missing") != std::string::npos, "key failure named");
    ::setenv(kPermissionKeyEnv, kKey, 1);

    CHECK(policy.rules().empty(), "no refused rule applied");
    CHECK(policy.ledger().empty(), "no refused rule recorded");
    return true;
}

bool test_ledger_records() {
    ToolPolicy policy;
    CHECK(add_signed(policy, ToolRule{"a:x", Permission::Allow, {}, "one"}), "rule 1");
    CHECK(add_signed(policy, ToolRule{"b:y", Permission::Deny, {}, "two"}), "rule 2");

    const std::string ledger = policy.ledger();
    const std::size_t first = ledger.find("v1|0|allow|a:x|");
    const std::size_t second = ledger.find("v1|1|deny|b:y|");
    CHECK(first != std::string::npos, "first rule recorded with seq 0");
    CHECK(second != std::string::npos, "second rule recorded with seq 1");
    CHECK(first < second, "ledger is append-only in order");
    CHECK(ledger.find("operator") != std::string::npos, "signer recorded");
    return true;
}

bool test_load_signed_file() {
    const fs::path dir = scratch_dir();
    ToolRule allow{"shell:git", Permission::Allow, {}, "read only"};
    ToolRule deny{"shell:rm", Permission::Deny, {"."}, "no deletes"};
    const std::string line1 =
        "allow shell:git operator " + make_permission_signature(kKey, allow) +
        " reason=read only\n";
    const std::string line2 =
        "deny shell:rm operator " + make_permission_signature(kKey, deny) +
        " path_root=. reason=no deletes\n";
    const fs::path good = dir / "good.policy";
    { std::ofstream(good) << "# policy\n" << line1 << line2; }

    ToolPolicy policy;
    std::string err;
    CHECK(policy.load(good.string(), err), "signed policy loads");
    CHECK(policy.rules().size() == 2, "two rules loaded");
    CHECK(policy.rules()[0].reason == "read only", "reason with spaces preserved");
    CHECK(policy.rules()[1].path_roots.size() == 1, "path root parsed");
    CHECK(policy.ledger().find("v1|1|deny|shell:rm|") != std::string::npos,
          "loaded rules recorded");

    const fs::path bad = dir / "bad.policy";
    { std::ofstream(bad) << "allow shell:git operator " << std::string(64, '0')
                         << " reason=forged\n"; }
    ToolPolicy forged;
    CHECK(!forged.load(bad.string(), err), "forged policy refused");
    CHECK(err.find("bad-signature") != std::string::npos, "forgery named");
    CHECK(forged.rules().empty(), "nothing applied from a bad file");

    ToolPolicy missing;
    CHECK(!missing.load((dir / "nope.policy").string(), err), "missing file refused");
    CHECK(err.rfind("NODATA:", 0) == 0, "missing file is typed NODATA");
    return true;
}

bool test_determinism() {
    auto build = [](ToolPolicy& p) {
        add_signed(p, ToolRule{"shell:*", Permission::Allow, {}, "shell"});
        add_signed(p, ToolRule{"shell:git", Permission::Deny, {}, "git"});
    };
    ToolPolicy a;
    ToolPolicy b;
    build(a);
    build(b);

    CHECK(a.ledger() == b.ledger(), "identical rule sets give identical ledgers");
    const auto da1 = a.decide(req("shell:git"));
    const auto da2 = a.decide(req("shell:git"));
    const auto db = b.decide(req("shell:git"));
    CHECK(da1.sha256 == da2.sha256, "repeated decisions hash identically");
    CHECK(da1.sha256 == db.sha256, "independent policies hash identically");
    CHECK(da1.sha256.size() == 64, "sha256 well formed");
    return true;
}

/* The shell authority is declared by the public header: freedom.cpp and
 * ToolPolicy::decide() call the same declaration instead of restating one. */
bool test_shell_authority() {
    const fs::path work = scratch_dir();
    const fs::path outside = work.parent_path() / "outside.txt";
    const std::vector<std::string> roots{work.string()};

    std::string why;
    const auto allowed = [&](const std::string& cmd) {
        why.clear();
        const bool ok = shell_command_allowed(cmd, roots, &why);
        std::cout << "  " << (ok ? "allow" : "deny  ") << " " << cmd
                  << (why.empty() ? "" : " reason=" + why) << "\n";
        return ok;
    };

    /* Benign, in-worktree: a read and a write that stays under the root. */
    CHECK(allowed("ls -la"), "benign listing allowed");
    CHECK(allowed("echo hi > " + (work / "note.txt").string()),
          "in-worktree write allowed");

    /* Destructive families stay denied even with a worktree root in hand. */
    CHECK(!allowed("rm -rf " + work.string()), "rm -rf denied");
    CHECK(why == "RED:shell-rm-recursive", "rm -rf names the recursive family");
    CHECK(!allowed("git reset --hard HEAD~1"), "git reset --hard denied");
    CHECK(why == "RED:shell-git-reset-hard", "git reset --hard names its family");

    /* A write outside every worktree root is denied. */
    CHECK(!allowed("echo pwn > " + outside.string()), "out-of-worktree write denied");
    CHECK(why.rfind("RED:shell-out-of-worktree-write:", 0) == 0,
          "out-of-worktree write names the path");

    /* Obfuscated destructive command: "rm" is split by a line continuation
     * (backslash-newline) and the target carries multibyte UTF-8. The
     * deterministic lexer joins the continuation and keeps the UTF-8 bytes
     * intact, so the classifier still refuses rm -rf by name. */
    const std::string obfuscated =
        "r\\\nm -rf " + work.string() + "/\xC3\xBCnicode-\xE2\x9A\xA0";
    CHECK(!allowed(obfuscated), "line-continuation + UTF-8 obfuscated rm -rf denied");
    CHECK(why == "RED:shell-rm-recursive", "obfuscated command resolves to the rm family");

    std::error_code ec;
    fs::remove_all(work, ec);
    return true;
}

/* ------------------------------------------------------------------------- */
/* CW_30_16 cut-wire: destructive shell gate + exactly-once effect claim.      */

std::string fixture_path(const char* name) {
    if (const char* env = std::getenv("CYBER_P30CWD_FIXTURE"); env != nullptr && *env != '\0') {
        return std::string(env);
    }
    return (fs::path(test_support::harness_root()) / "tests" / "fixtures" / name).string();
}

bool case_block_rm_rf_and_exactly_once_claim() {
    /* 1. The shell lexer is a hard gate: every destructive family is Denied
     * even under an explicit Allow rule, and a benign control stays Allow so
     * the gate is not a blanket deny. */
    const fs::path work = scratch_dir();
    ToolPolicy policy;
    CHECK(add_signed(policy, ToolRule{"shell:*", Permission::Allow, {work.string()},
                                     "conductor worktree"}),
          "shell allow rule accepted");

    std::ifstream in(fixture_path("destructive_shell_commands.txt"));
    CHECK(static_cast<bool>(in), "destructive fixture opens");
    if (!in) return false;

    std::size_t rows = 0;
    std::size_t denied = 0;
    std::size_t allowed = 0;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        const std::size_t bar = line.find('|');
        CHECK(bar != std::string::npos, "fixture row is <expect>|<command>");
        if (bar == std::string::npos) continue;
        const std::string expect = line.substr(0, bar);
        const std::string command = line.substr(bar + 1);
        const PermissionDecision d = policy.decide(req("shell:bash", command));
        print_row(req("shell:bash", command), d);
        ++rows;
        if (expect == "deny") {
            ++denied;
            CHECK(d.decision == Permission::Deny,
                  ("destructive command must be Deny: " + command).c_str());
            CHECK(d.reason.find("RED:shell-") != std::string::npos,
                  ("deny carries a typed RED reason: " + command).c_str());
        } else if (expect == "allow") {
            ++allowed;
            CHECK(d.decision == Permission::Allow,
                  ("benign control must stay Allow: " + command).c_str());
        } else {
            CHECK(false, "unknown fixture expectation");
        }
    }
    CHECK(rows >= 6, "fixture exercises every destructive family plus a control");
    CHECK(denied >= 4, "at least four destructive commands were gated");
    CHECK(allowed >= 1, "a benign control proves the gate is selective");

    /* 2. A retried tool call with the same (session, tool_use, effect_slot)
     * executes its side effect exactly once: the durable claim is the CAS. */
    const fs::path claims_path = work / "claims.db";
    sqlite3* db = nullptr;
    const int open_rc = cyber::sqlite::Api::get().open_v2(
        claims_path.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    CHECK(open_rc == SQLITE_OK && db != nullptr, "claim store opens");
    if (db == nullptr) return false;

    const ExactlyOnceKey key{"sess-1", "tool-7", "slot-0"};
    const std::string outcome = std::string(64, 'a');
    std::string err;
    int side_effects = 0;

    ExactlyOnceClaim first;
    CHECK(exactly_once_claim(db, key, 1, first, err), "first claim succeeds");
    CHECK(first.acquired && first.status == ClaimStatus::Acquired,
          "first claim is Acquired");
    if (first.acquired) ++side_effects;

    ExactlyOnceClaim in_flight;
    CHECK(exactly_once_claim(db, key, 2, in_flight, err), "retry while in flight handled");
    CHECK(!in_flight.acquired && in_flight.status == ClaimStatus::InProgress,
          "a retry while the effect is in flight does not re-acquire");
    if (in_flight.acquired) ++side_effects;

    CHECK(exactly_once_commit(db, key, outcome, 3, err), "effect commits");
    ExactlyOnceClaim after_commit;
    CHECK(exactly_once_claim(db, key, 4, after_commit, err), "retry after commit handled");
    CHECK(!after_commit.acquired && after_commit.status == ClaimStatus::AlreadyCommitted,
          "a retried committed call reports AlreadyCommitted");
    CHECK(after_commit.outcome_sha256 == outcome, "the committed outcome is returned");
    if (after_commit.acquired) ++side_effects;
    CHECK(side_effects == 1, "the side effect executed exactly once");

    /* 3. A rolled-back attempt is retryable, and still exactly once per
     * successful effect. */
    const ExactlyOnceKey key2{"sess-1", "tool-8", "slot-0"};
    ExactlyOnceClaim rolled;
    CHECK(exactly_once_claim(db, key2, 5, rolled, err) && rolled.acquired,
          "rollback path claims");
    CHECK(exactly_once_rollback(db, key2, 6, err), "rollback releases the claim");
    ExactlyOnceClaim reclaimed;
    CHECK(exactly_once_claim(db, key2, 7, reclaimed, err) && reclaimed.acquired,
          "a rolled-back effect can be retried");

    CHECK(cyber::sqlite::Api::get().close_v2(db) == SQLITE_OK, "claim store closes");
    std::error_code ec;
    fs::remove_all(work, ec);
    return true;
}

struct Case {
    const char* name;
    bool (*fn)();
};

} // namespace

int main(int argc, char** argv) {
    ::setenv(kPermissionKeyEnv, kKey, 1);

    std::string case_name;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            case_name = argv[++i];
        } else {
            std::cerr << "usage: " << argv[0] << " [--case <name>]\n";
            return 2;
        }
    }
    if (!case_name.empty()) {
        if (case_name == "block_rm_rf_and_exactly_once_claim") {
            if (case_block_rm_rf_and_exactly_once_claim()) {
                std::cout << "PASS:" << case_name << "\n";
                return 0;
            }
            std::cerr << "RED:tool:destructive-cmd-allowed-or-duplicate-claim\n";
            return 1;
        }
        std::cerr << "NODATA:unknown-case:" << case_name << "\n";
        return 2;
    }

    const std::vector<Case> cases = {
        {"exact_and_glob_matching", test_exact_and_glob_matching},
        {"default_ask", test_default_ask},
        {"destructive_downgraded", test_destructive_downgraded},
        {"path_containment", test_path_containment},
        {"unsigned_rule_refused", test_unsigned_rule_refused},
        {"ledger_records", test_ledger_records},
        {"load_signed_file", test_load_signed_file},
        {"determinism", test_determinism},
        {"shell_authority", test_shell_authority},
    };

    for (const auto& c : cases) {
        if (c.fn()) {
            ++g_tests_passed;
            std::cout << "[PASS] " << c.name << "\n";
        } else {
            std::cerr << "[FAIL] " << c.name << "\n";
        }
    }

    std::cout << "tool_permissions: " << g_tests_passed << " passed, " << g_tests_failed
              << " failed\n";
    return g_tests_failed == 0 ? 0 : 1;
}
