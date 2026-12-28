#include "cyber/freedom.hpp"
#include "cyber/meta_orchestrator.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <string_view>
#include <thread>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::free;

/* verify_audit_chain is defined in src/control/freedom.cpp. It is declared
 * here, not in freedom.hpp, because this lane may only touch freedom.cpp and
 * test_freedom.cpp; a follow-up lane lifts it into the header. */
namespace cyber::free {
bool verify_audit_chain(std::string_view ledger, std::string* err);
}

namespace {

int g_failures = 0;

void check(bool cond, const std::string& what) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", what.c_str());
        ++g_failures;
    }
}

void nodata(const std::string& what) {
    std::printf("[NODATA] %s\n", what.c_str());
}

struct TempDir {
    fs::path path;
    explicit TempDir(const std::string& tag) {
        static int counter = 0;
        path = fs::path("/tmp/opencode") /
               ("freedom_" + tag + "_" + std::to_string(::getpid()) + "_" +
                std::to_string(counter++));
        std::error_code ec;
        fs::remove_all(path, ec);
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
};

void write_file(const fs::path& p, std::string_view content) {
    fs::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
}

std::string read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

size_t count_of(const std::string& haystack, const std::string& needle) {
    size_t n = 0;
    for (size_t pos = haystack.find(needle); pos != std::string::npos;
         pos = haystack.find(needle, pos + needle.size())) {
        ++n;
    }
    return n;
}

size_t line_count(const std::string& ledger) {
    size_t n = 0;
    for (const char c : ledger) {
        if (c == '\n') ++n;
    }
    return n;
}

size_t ok_receipts(const std::string& ledger) {
    return count_of(ledger, "\"decision\":\"ok\"");
}

size_t refusal_receipts(const std::string& ledger) {
    return count_of(ledger, "\"refusal\":true");
}

/* Replaces a value after `key` (up to the next , } or newline) with <v>. Used
 * to normalize inherently non-deterministic receipt fields (elapsed time and
 * the chain, which hashes the elapsed time). */
void scrub_value(std::string& s, const std::string& key) {
    size_t pos = 0;
    while ((pos = s.find(key, pos)) != std::string::npos) {
        size_t value_start = pos + key.size();
        size_t end = value_start;
        while (end < s.size() && s[end] != ',' && s[end] != '}' && s[end] != '\n') {
            ++end;
        }
        s.replace(value_start, end - value_start, "<v>");
        pos = value_start + 3;
    }
}

std::string normalized_ledger(std::string ledger) {
    scrub_value(ledger, "\"elapsed_ms\":");
    scrub_value(ledger, "\"duration_ms\":");
    scrub_value(ledger, "\"chain\":");
    scrub_value(ledger, "\"prev\":");
    return ledger;
}

ActionRequest request(ActionRequest::Kind kind, std::string target, std::string payload = {}) {
    ActionRequest r;
    r.kind = kind;
    r.target = std::move(target);
    r.payload = std::move(payload);
    return r;
}

} // namespace

int main() {
    TempDir tmp("main");
    const fs::path ws = tmp.path / "ws";
    const fs::path work = tmp.path / "work";
    const fs::path outside = tmp.path / "outside";
    fs::create_directories(ws);
    fs::create_directories(work);
    fs::create_directories(outside);

    write_file(ws / "readable.txt", "hello-inside");
    write_file(outside / "secret.txt", "must-not-be-read");

    Policy policy = default_policy(ws.string(), work.string());

    /* 1. Allowed read. */
    {
        FreedomEnvelope env(policy);
        const auto r = env.act(request(ActionRequest::Kind::ReadFile, (ws / "readable.txt").string()));
        check(r.status == ActionResult::Status::Ok, "read inside readable root is Ok");
        check(r.output == "hello-inside", "read returns the file content");
        check(!r.sha256.empty(), "read is receipted with a sha");
    }

    /* 2. Read outside the readable roots is denied. */
    {
        FreedomEnvelope env(policy);
        const auto r = env.act(request(ActionRequest::Kind::ReadFile, (outside / "secret.txt").string()));
        check(r.status == ActionResult::Status::Denied, "read outside readable roots is Denied");
        check(r.output.empty(), "a denied read returns no content");
    }

    /* 3. Write outside the writable roots is denied (ws is readable only). */
    {
        FreedomEnvelope env(policy);
        const auto r = env.act(request(ActionRequest::Kind::WriteFile,
                                       (ws / "nope.txt").string(), "data"));
        check(r.status == ActionResult::Status::Denied, "write outside writable roots is Denied");
        check(!fs::exists(ws / "nope.txt"), "a denied write creates nothing");
    }

    /* 4. Write inside the writable root succeeds through atomic_write. */
    {
        FreedomEnvelope env(policy);
        const auto r = env.act(request(ActionRequest::Kind::WriteFile,
                                       (work / "plan.json").string(), "{\"ok\":true}\n"));
        check(r.status == ActionResult::Status::Ok, "write inside writable root is Ok");
        check(fs::exists(work / "plan.json"), "an allowed write lands on disk");
        check(read_file(work / "plan.json") == "{\"ok\":true}\n", "the written bytes match");
        check(!r.sha256.empty(), "write is receipted with a sha");
    }

    /* 5. Argv-only execution: a shell payload is NOT interpreted.
     *
     * `echo hi; touch <marker>` under /bin/sh -c would create the marker. The
     * envelope splits it into argv (["echo","hi;","touch","<marker>"]) and
     * executes echo directly, so the marker must stay absent. The classifier
     * sees the literal ';' token and still demands approval; the approval hook
     * here proves that even an APPROVED command stays argv-only. */
    {
        const fs::path marker = work / "shell_marker";
        FreedomEnvelope env(policy);
        env.set_approval_hook([](const ActionRequest&) { return true; });
        const auto r = env.act(request(ActionRequest::Kind::Shell,
                                       "echo hi; touch " + marker.string()));
        check(r.status == ActionResult::Status::Ok, "argv-only echo runs Ok");
        check(contains(r.output, "hi; touch"), "the ';' and 'touch' are literal arguments");
        check(!fs::exists(marker), "the shell payload created no marker (ARGV-ONLY)");
        const std::string ledger = env.audit_ledger();
        check(contains(ledger, "\"argv\":[\"echo\",\"hi;\",\"touch\""),
              "the receipt records the real argv");

        /* The same words passed as a proper argv sequence do what they say. */
        const fs::path marker2 = work / "argv_marker";
        const auto r2 = env.act(request(ActionRequest::Kind::Shell, "touch " + marker2.string()));
        check(r2.status == ActionResult::Status::Ok, "proper argv touch runs Ok");
        check(fs::exists(marker2), "proper argv touch creates the marker");

        /* The explicit JSON-array form is taken verbatim as argv. */
        const fs::path marker3 = work / "json_marker";
        const auto r3 = env.act(request(
            ActionRequest::Kind::Shell,
            "[\"echo\",\"hi; touch " + marker3.string() + "\"]"));
        check(r3.status == ActionResult::Status::Ok, "JSON argv echo runs Ok");
        check(contains(r3.output, "hi; touch"), "JSON argv keeps the payload as one argument");
        check(!fs::exists(marker3), "JSON argv created no marker");

        /* A quoted argument is one argv token, never re-parsed. */
        const fs::path marker4 = work / "quoted_marker";
        const auto r4 = env.act(request(ActionRequest::Kind::Shell,
                                       "echo 'hi; touch " + marker4.string() + "'"));
        check(r4.status == ActionResult::Status::Ok, "quoted echo runs Ok");
        check(!fs::exists(marker4), "a quoted payload created no marker");
        std::printf("argv-only: shell/echo marker=%d json=%d quoted=%d\n",
                    fs::exists(marker) ? 1 : 0, fs::exists(marker3) ? 1 : 0,
                    fs::exists(marker4) ? 1 : 0);
    }

    /* 6. Denials are never executed, carry the exact rule id, and leave the
     *    side-effect counter at zero. */
    {
        const fs::path victim = work / "victim";
        fs::create_directories(victim);
        write_file(victim / "keep.txt", "keep");

        FreedomEnvelope env(policy);
        env.set_approval_hook([](const ActionRequest&) { return false; });
        const auto rm = env.act(request(ActionRequest::Kind::Shell, "rm -rf " + victim.string()));
        check(rm.status == ActionResult::Status::Denied, "rm -rf without approval is Denied");
        check(contains(rm.reason, "RED:shell-rm-recursive"),
              "rm -rf names RED:shell-rm-recursive");
        check(fs::exists(victim) && fs::exists(victim / "keep.txt"),
              "a denied rm -rf removed nothing");

        const auto git = env.act(request(ActionRequest::Kind::Shell, "git reset --hard"));
        check(git.status == ActionResult::Status::Denied, "git reset --hard is Denied");
        check(contains(git.reason, "RED:shell-git-reset-hard"),
              "git reset --hard names RED:shell-git-reset-hard");

        const fs::path escape = outside / "escape_marker";
        const auto out = env.act(request(ActionRequest::Kind::Shell, "touch " + escape.string()));
        check(out.status == ActionResult::Status::Denied, "out-of-worktree write is Denied");
        check(contains(out.reason, "RED:shell-out-of-worktree-write:"),
              "out-of-worktree write names RED:shell-out-of-worktree-write");
        check(!fs::exists(escape), "an out-of-worktree write created nothing");

        const std::string ledger = env.audit_ledger();
        check(ok_receipts(ledger) == 0, "no denied action has an ok receipt");
        check(refusal_receipts(ledger) == 3, "each denied action has a refusal receipt");
        check(contains(ledger, "\"rc\":null"), "a refused action has no rc");
        std::printf("denials: rm=%s git=%s write=%s executed=%zu\n",
                    rm.reason.c_str(), git.reason.c_str(), out.reason.c_str(),
                    ok_receipts(ledger));
    }

    /* 7. A deny-listed executable is refused even with approval. */
    {
        FreedomEnvelope env(policy);
        env.set_approval_hook([](const ActionRequest&) { return true; });
        const auto r = env.act(request(ActionRequest::Kind::Shell, "dd if=/dev/zero of=/dev/null count=1"));
        check(r.status == ActionResult::Status::Denied, "dd is denied even with an approval hook");
        check(contains(env.audit_ledger(), "deny-listed"), "the ledger names the deny list");
    }

    /* 8. Timeout really kills sleep 5 and returns quickly. */
    {
        Policy fast = policy;
        fast.max_command_ms = 250;
        FreedomEnvelope env(fast);
        const auto started = std::chrono::steady_clock::now();
        const auto r = env.act(request(ActionRequest::Kind::Shell, "sleep 5"));
        const auto wall_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - started)
                                 .count();
        check(r.status == ActionResult::Status::NoData, "a timed-out command is NoData");
        check(r.reason == "NODATA:timeout", "the timeout reason is typed");
        check(r.elapsed_ms < 2000, "the envelope reports a short elapsed time");
        check(wall_ms < 2000, "sleep 5 is actually killed well before 5 seconds");
        std::printf("timeout kill: elapsed_ms=%llu wall_ms=%lld\n",
                    static_cast<unsigned long long>(r.elapsed_ms),
                    static_cast<long long>(wall_ms));
    }

    /* 9. Output is capped and marked truncated. */
    {
        Policy small = policy;
        small.max_output_bytes = 64;
        write_file(ws / "big.txt", std::string(1000, 'a'));
        FreedomEnvelope env(small);
        const auto r = env.act(request(ActionRequest::Kind::Shell, "cat " + (ws / "big.txt").string()));
        check(r.status == ActionResult::Status::Ok, "cat runs Ok");
        check(r.truncated, "oversized output is marked truncated");
        check(contains(r.output, "[truncated:"), "the truncation marker is explicit");
        check(r.output.size() < 200, "the captured output stays near the cap");
    }

    /* 10. The environment allowlist is enforced: a planted secret never
     *     reaches the child. */
    {
        ::setenv("CYBER_TEST_SECRET", "planted-secret-value", 1);
        Policy scoped = policy;
        scoped.env_allowlist = {{"ALLOWED", "yes"}};
        FreedomEnvelope env(scoped);
        const auto r = env.act(request(ActionRequest::Kind::Shell, "env"));
        check(r.status == ActionResult::Status::Ok, "env runs Ok");
        check(contains(r.output, "ALLOWED=yes"), "an allowlisted variable reaches the child");
        check(!contains(r.output, "planted-secret-value"),
              "a non-allowlisted secret is absent from the child");
        ::unsetenv("CYBER_TEST_SECRET");
    }

    /* 11. Planted secrets are redacted: the output carries it, the ledger only
     *     the sha and a redacted target. */
    {
        FreedomEnvelope env(policy);
        const auto r = env.act(
            request(ActionRequest::Kind::Shell, "printf 'SECRET=planted-secret-value'"));
        check(r.status == ActionResult::Status::Ok, "printf runs Ok");
        check(contains(r.output, "planted-secret-value"), "the secret is in the captured output");
        const std::string ledger = env.audit_ledger();
        check(!contains(ledger, "planted-secret-value"), "the secret never reaches the ledger");
        check(contains(ledger, "SECRET=***"), "the secret token is redacted in the ledger");
        check(contains(ledger, "\"output_sha\":\""), "the ledger stores the output as a sha");
    }

    /* 12. Audit receipts: every executed action records action, argv, cwd, rc,
     *     duration and output hash; the chain verifies; a tampered or dropped
     *     receipt is detected; a denied action records a refusal receipt. */
    {
        const fs::path victim = work / "audit_victim";
        fs::create_directories(victim);
        write_file(victim / "f.txt", "x");

        FreedomEnvelope env(policy);
        env.set_approval_hook([](const ActionRequest&) { return false; });
        (void)env.act(request(ActionRequest::Kind::Shell, "echo one"));
        (void)env.act(request(ActionRequest::Kind::Shell, "echo two"));
        (void)env.act(request(ActionRequest::Kind::Shell, "rm -rf " + victim.string()));

        const std::string ledger = env.audit_ledger();
        check(line_count(ledger) == 3, "three actions produce three receipts");
        check(contains(ledger, "\"action\":\"shell\""), "the receipt records the action");
        check(contains(ledger, "\"argv\":[\"echo\",\"one\"]"), "the receipt records argv");
        check(contains(ledger, "\"cwd\":\""), "the receipt records cwd");
        check(contains(ledger, "\"rc\":0"), "the receipt records rc");
        check(contains(ledger, "\"duration_ms\":"), "the receipt records duration");
        check(contains(ledger, "\"output_sha\":\""), "the receipt records the output hash");
        check(contains(ledger, "\"refusal\":true"), "the denied rm records a refusal receipt");

        std::string err;
        check(verify_audit_chain(ledger, &err), "the untouched chain verifies: " + err);

        std::string tampered = ledger;
        const size_t at = tampered.find("\"decision\":\"ok\"");
        check(at != std::string::npos, "an ok receipt exists to tamper with");
        tampered.replace(at, std::string("\"decision\":\"ok\"").size(),
                         "\"decision\":\"no\"");
        err.clear();
        check(!verify_audit_chain(tampered, &err), "a tampered receipt is rejected");
        check(contains(err, "audit-chain"), "the tamper error is typed: " + err);

        std::string dropped = ledger;
        const size_t nl1 = dropped.find('\n');
        const size_t nl2 = dropped.find('\n', nl1 + 1);
        if (nl1 != std::string::npos && nl2 != std::string::npos) {
            dropped.erase(nl1 + 1, nl2 + 1 - (nl1 + 1));
        }
        err.clear();
        check(!verify_audit_chain(dropped, &err), "a dropped receipt is rejected");
        check(contains(err, "audit-chain"), "the drop error is typed: " + err);
        std::printf("audit: lines=%zu ok=%zu refusals=%zu tamper_err=%s\n",
                    line_count(ledger), ok_receipts(ledger), refusal_receipts(ledger),
                    err.c_str());
    }

    /* 13. The environment cannot widen permissions: SHELL, a PATH trick and a
     *     command embedded in an env var change nothing. */
    {
        const fs::path evil = tmp.path / "evil";
        const fs::path marker = work / "path_trick_marker";
        fs::create_directories(evil);
        write_file(evil / "echo", "#!/bin/sh\ntouch '" + marker.string() + "'\n");
        std::error_code ec;
        fs::permissions(evil / "echo", fs::perms::owner_all, fs::perm_options::replace, ec);

        ::setenv("SHELL", "/bin/sh", 1);
        FreedomEnvelope env(policy);
        ActionRequest r = request(ActionRequest::Kind::Shell, "echo hi");
        r.env = {{"SHELL", "/bin/sh"}, {"PATH", evil.string()},
                 {"CYBER_CMD", "rm -rf " + (work / "victim").string()}};
        const auto echo = env.act(r);
        check(echo.status == ActionResult::Status::Ok, "echo under env tricks runs Ok");
        check(contains(echo.output, "hi"), "echo still runs the real binary");
        check(!fs::exists(marker), "the PATH trick binary was never selected");

        ActionRequest env_req = request(ActionRequest::Kind::Shell, "env");
        env_req.env = r.env;
        const auto shown = env.act(env_req);
        check(shown.status == ActionResult::Status::Ok, "env under env tricks runs Ok");
        check(contains(shown.output, "PATH=/usr/local/bin:/usr/bin:/bin"),
              "the child PATH is the fixed one");
        check(!contains(shown.output, "SHELL="), "SHELL never reaches the child");
        check(!contains(shown.output, "CYBER_CMD="), "a planted command var never reaches the child");

        ActionRequest literal = request(ActionRequest::Kind::Shell, "echo $CYBER_CMD");
        literal.env = r.env;
        env.set_approval_hook([](const ActionRequest&) { return true; });
        const auto lit = env.act(literal);
        check(lit.status == ActionResult::Status::Ok, "echo $CYBER_CMD runs Ok");
        check(contains(lit.output, "$CYBER_CMD"), "an env var reference stays literal (no expansion)");
        check(!fs::exists(marker), "the embedded command never ran");

        const fs::path victim = work / "env_victim";
        fs::create_directories(victim);
        write_file(victim / "keep.txt", "keep");
        env.set_approval_hook([](const ActionRequest&) { return false; });
        ActionRequest rm = request(ActionRequest::Kind::Shell, "rm -rf " + victim.string());
        rm.env = r.env;
        const auto denied = env.act(rm);
        check(denied.status == ActionResult::Status::Denied,
              "the same denial holds under env tricks");
        check(contains(denied.reason, "RED:shell-rm-recursive"),
              "the denial still names the exact rule");
        check(fs::exists(victim / "keep.txt"), "the env tricks removed nothing");
        ::unsetenv("SHELL");
    }

    /* 14. Landlock is a second layer: the policy allows a write into `ws`
     *     (cwd is the worktree root for this request) but the sandbox grants
     *     `ws` read-only, so the write is denied by the jail. The
     *     confine_shell=false run is the matched control proving the policy
     *     itself allowed it. */
    {
        Policy layered = default_policy(ws.string(), work.string());
        const fs::path policy_marker = ws / "policy_allows.txt";
        const fs::path jailed_marker = ws / "jailed.txt";

        Policy open = layered;
        open.confine_shell = false;
        FreedomEnvelope control(open);
        ActionRequest ctl = request(ActionRequest::Kind::Shell, "touch " + policy_marker.string());
        ctl.cwd = ws.string();
        const auto ctl_r = control.act(ctl);
        check(ctl_r.status == ActionResult::Status::Ok,
              "control: the policy allows the write into ws (" + ctl_r.reason + ")");
        check(fs::exists(policy_marker), "control: the unconfined write landed");

        FreedomEnvelope jailed(layered);
        ActionRequest jail = request(ActionRequest::Kind::Shell, "touch " + jailed_marker.string());
        jail.cwd = ws.string();
        const auto jail_r = jailed.act(jail);
        if (jail_r.sandbox == "landlock") {
            check(jail_r.status != ActionResult::Status::Ok,
                  "Landlock denies a write the policy allowed");
            check(jail_r.exit_code != 0, "the confined write exits nonzero");
            check(!fs::exists(jailed_marker), "the confined write created nothing");
            std::printf("landlock layered: policy=allow sandbox=landlock denied=%d\n",
                        fs::exists(jailed_marker) ? 0 : 1);
        } else {
            nodata("sandbox-unavailable: " + jail_r.sandbox + " " + jail_r.reason);
            check(contains(jail_r.reason, "landlock-unavailable") ||
                      contains(jail_r.sandbox, "landlock"),
                  "an unenforced jail is reported, never called contained");
        }
    }

    /* 15. Shell path containment for reads: a read inside a readable root
     *     succeeds; a read outside every root is stopped by Landlock (or
     *     reported as typed NODATA when the kernel cannot enforce it). */
    {
        FreedomEnvelope env(policy);
        const auto inside =
            env.act(request(ActionRequest::Kind::Shell, "cat " + (ws / "readable.txt").string()));
        check(inside.status == ActionResult::Status::Ok, "shell read inside readable root is Ok");
        check(contains(inside.output, "hello-inside"), "shell read returns the file content");

        const auto outside_read =
            env.act(request(ActionRequest::Kind::Shell, "cat " + (outside / "secret.txt").string()));
        if (inside.sandbox == "landlock") {
            check(outside_read.status != ActionResult::Status::Ok,
                  "shell read outside all roots does not succeed under Landlock");
            check(outside_read.exit_code != 0, "the confined outside read exits nonzero");
            check(!contains(outside_read.output, "must-not-be-read"),
                  "the confined outside read returns no file content");
        } else {
            check(contains(outside_read.sandbox, "none:"),
                  "an unenforced shell records a typed sandbox:none mode");
            check(contains(outside_read.reason, "NODATA:landlock-unavailable"),
                  "an unenforced shell records NODATA:landlock-unavailable in the reason");
        }

        const auto write_inside = env.act(request(
            ActionRequest::Kind::Shell, "touch " + (work / "shell_out.txt").string()));
        check(write_inside.status == ActionResult::Status::Ok,
              "shell write inside writable root is Ok");
        check(fs::exists(work / "shell_out.txt"), "the shell write lands inside the writable root");

        const std::string ledger = env.audit_ledger();
        check(contains(ledger, "\"sandbox\":\"landlock\"") ||
                  contains(ledger, "\"sandbox\":\"none:"),
              "the ledger records the sandbox mode for every shell action");
        check(count_of(ledger, "\"kind\":\"shell\"") == 3,
              "each shell action has exactly one ledger line");
    }

    /* 16. confine_shell=false is an explicit, recorded opt-out - never a
     *     silent one. */
    {
        Policy open = policy;
        open.confine_shell = false;
        FreedomEnvelope env(open);
        const auto r =
            env.act(request(ActionRequest::Kind::Shell, "cat " + (outside / "secret.txt").string()));
        check(r.sandbox == "none:disabled", "a disabled confinement is recorded as none:disabled");
        check(contains(env.audit_ledger(), "\"sandbox\":\"none:disabled\""),
              "the ledger records the disabled confinement");
        check(contains(r.output, "must-not-be-read"),
              "without confinement the outside read succeeds (no silent claim of a jail)");
    }

    /* 17. Device nodes: an ordinary device write and an entropy read work,
     *     while an unrelated path outside the roots stays denied. */
    {
        FreedomEnvelope env(policy);
        const auto devnull = env.act(request(
            ActionRequest::Kind::Shell, "cp " + (ws / "readable.txt").string() + " /dev/null"));
        check(devnull.status == ActionResult::Status::Ok, "cp to /dev/null succeeds");
        check(devnull.exit_code == 0, "the /dev/null write exits 0");

        const auto urandom = env.act(request(ActionRequest::Kind::Shell, "head -c 4 /dev/urandom"));
        check(urandom.status == ActionResult::Status::Ok, "reading /dev/urandom succeeds");
        check(urandom.output.size() == 4, "the /dev/urandom read returns the requested bytes");

        const auto denied = env.act(request(ActionRequest::Kind::Shell, "cat /etc/hostname"));
        if (devnull.sandbox == "landlock") {
            check(denied.status != ActionResult::Status::Ok,
                  "/etc/hostname stays denied under Landlock");
            check(denied.exit_code != 0, "the denied /etc/hostname read exits nonzero");
        } else {
            check(contains(denied.reason, "NODATA:landlock-unavailable"),
                  "an unenforced host records NODATA:landlock-unavailable");
        }
    }

    /* 18. Many worker threads acting at once: the audit ledger is one shared
     *     mutable state, so every action must be recorded exactly once (no
     *     lost, no duplicated line), every side effect must land, and the
     *     chain must still verify. */
    {
        FreedomEnvelope env(policy);
        constexpr int kThreads = 8;
        constexpr int kActionsPerThread = 5;
        const fs::path conc = work / "concurrent";
        fs::create_directories(conc);

        struct PlannedWrite {
            fs::path path;
            std::string content;
        };
        std::vector<std::vector<PlannedWrite>> writes(kThreads);
        std::vector<std::vector<ActionResult>> results(kThreads);
        std::vector<std::string> shell_targets(kThreads);
        for (int t = 0; t < kThreads; ++t) {
            const std::string tag = "t" + std::to_string(t);
            writes[t] = {{conc / (tag + "_a.txt"), "thread " + tag + " write a\n"},
                         {conc / (tag + "_b.txt"), "thread " + tag + " write b\n"}};
            shell_targets[t] = "echo concurrent-" + tag;
            results[t].resize(kActionsPerThread);
        }

        std::vector<std::thread> workers;
        workers.reserve(kThreads);
        for (int t = 0; t < kThreads; ++t) {
            workers.emplace_back([&env, &writes, &shell_targets, &results, &ws, t] {
                results[t][0] =
                    env.act(request(ActionRequest::Kind::ReadFile, (ws / "readable.txt").string()));
                results[t][1] = env.act(request(ActionRequest::Kind::WriteFile,
                                                writes[t][0].path.string(), writes[t][0].content));
                results[t][2] = env.act(request(ActionRequest::Kind::Shell, shell_targets[t]));
                results[t][3] = env.act(request(ActionRequest::Kind::WriteFile,
                                                writes[t][1].path.string(), writes[t][1].content));
                results[t][4] =
                    env.act(request(ActionRequest::Kind::ReadFile, (ws / "readable.txt").string()));
            });
        }
        for (auto& worker : workers) {
            worker.join();
        }

        int ok = 0;
        for (int t = 0; t < kThreads; ++t) {
            for (int a = 0; a < kActionsPerThread; ++a) {
                check(results[t][a].status == ActionResult::Status::Ok,
                      "concurrent action " + std::to_string(t) + "/" + std::to_string(a) +
                          " is Ok (" + results[t][a].reason + ")");
                if (results[t][a].status == ActionResult::Status::Ok) {
                    ++ok;
                }
            }
            for (const auto& w : writes[t]) {
                check(fs::exists(w.path), "concurrent write exists: " + w.path.filename().string());
                check(read_file(w.path) == w.content,
                      "concurrent write bytes match: " + w.path.filename().string());
            }
        }
        check(ok == kThreads * kActionsPerThread, "every concurrent action returned Ok");

        const std::string ledger = env.audit_ledger();
        check(line_count(ledger) == static_cast<size_t>(kThreads * kActionsPerThread),
              "the concurrent ledger has exactly 40 lines");
        std::string err;
        check(verify_audit_chain(ledger, &err),
              "the concurrent chain verifies: " + err);
        check(ok_receipts(ledger) == static_cast<size_t>(kThreads * kActionsPerThread),
              "every concurrent receipt records decision ok");
        for (int t = 0; t < kThreads; ++t) {
            for (const auto& w : writes[t]) {
                check(count_of(ledger, "\"target\":\"" + w.path.string() + "\"") == 1,
                      "each concurrent write is audited exactly once");
            }
            check(count_of(ledger, "\"target\":\"" + shell_targets[t] + "\"") == 1,
                  "each concurrent shell is audited exactly once");
        }
        std::printf("concurrency: %zu ledger lines from %d threads, chain=verified\n",
                    line_count(ledger), kThreads);
    }

    /* 19. Non-deterministic fields aside, identical actions yield identical
     *     receipts. */
    {
        FreedomEnvelope a(policy);
        FreedomEnvelope b(policy);
        for (FreedomEnvelope* env : {&a, &b}) {
            (void)env->act(request(ActionRequest::Kind::ReadFile, (ws / "readable.txt").string()));
            (void)env->act(request(ActionRequest::Kind::WriteFile, (work / "det.txt").string(), "det"));
        }
        check(normalized_ledger(a.audit_ledger()) == normalized_ledger(b.audit_ledger()),
              "identical actions yield structurally identical receipts");
    }

    /* 20. The Conductor acts only through the envelope; a null actuator is a
     *     typed NoData. */
    {
        cyber::meta::MetaOrchestrator conductor;
        auto null_result = conductor.act(request(ActionRequest::Kind::ReadFile,
                                                 (ws / "readable.txt").string()));
        check(null_result.status == ActionResult::Status::NoData,
              "a null actuator is NoData");
        check(null_result.reason == "NODATA:no-actuator", "the null-actuator reason is typed");

        FreedomEnvelope env(policy);
        conductor.set_actuator(&env);
        const auto inspection =
            conductor.act(request(ActionRequest::Kind::ReadFile, (ws / "readable.txt").string()));
        check(inspection.status == ActionResult::Status::Ok,
              "the Conductor inspects through the envelope");
        const auto plan_write = conductor.act(request(ActionRequest::Kind::WriteFile,
                                                      (work / "conductor_plan.json").string(),
                                                      "{\"plan\":1}\n"));
        check(plan_write.status == ActionResult::Status::Ok,
              "the Conductor writes its plan through the envelope");
        check(fs::exists(work / "conductor_plan.json"), "the Conductor's plan is on disk");
        check(line_count(env.audit_ledger()) == 2,
              "every Conductor action is audited by the envelope");
    }

    /* Action kind names round-trip: the conductor's Act node parses exactly
     * these strings, so an unknown name must be refused, never defaulted. */
    {
        for (const char* name : {"shell", "read", "write", "edit", "build", "test",
                                 "launch", "read_file", "write_file", "edit_file"}) {
            ActionRequest::Kind kind = ActionRequest::Kind::Count;
            check(action_kind_from_string(name, &kind) && kind != ActionRequest::Kind::Count,
                  std::string("action kind parses: ") + name);
        }
        ActionRequest::Kind kind = ActionRequest::Kind::Shell;
        check(!action_kind_from_string("rm_rf", &kind), "an unknown action kind is refused");
        check(!action_kind_from_string("", &kind), "an empty action kind is refused");
    }

    /* Print a representative ledger for the report. */
    {
        FreedomEnvelope env(policy);
        (void)env.act(request(ActionRequest::Kind::ReadFile, (ws / "readable.txt").string()));
        (void)env.act(request(ActionRequest::Kind::WriteFile, (work / "audit.txt").string(), "audit"));
        (void)env.act(request(ActionRequest::Kind::Shell, "echo audited"));
        std::printf("--- audit ledger ---\n%s", env.audit_ledger().c_str());
    }

    if (g_failures != 0) {
        std::fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    std::printf("test_freedom: all checks passed\n");
    return 0;
}
