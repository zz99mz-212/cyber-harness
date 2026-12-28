#include <sys/wait.h>
#include <unistd.h>

#include <fcntl.h>
#include <signal.h>

#include <sqlite3.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "cyber/bootstrap.hpp"
#include "cyber/core.hpp"
#include "cyber/dev_mode.hpp"

namespace fs = std::filesystem;
using cyber::boot::ApplyOptions;
using cyber::boot::BootstrapPlan;
using cyber::boot::BootstrapResult;
using cyber::boot::ProjectSeed;
using cyber::boot::ScaffoldFile;

namespace {

int failures = 0;

void check(bool ok, const std::string& what) {
    if (ok) {
        std::printf("ok   %s\n", what.c_str());
    } else {
        std::printf("FAIL %s\n", what.c_str());
        ++failures;
    }
}

bool starts_with(std::string_view s, std::string_view prefix) {
    return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

std::string read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void write_file(const fs::path& path, std::string_view text) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

/* Builds the hash-bound handoff a per-node drain produces: the project-wide
 * fields plus the `nodes` array. `nodes_json` may be empty for a legacy file. */
std::string nodes_handoff(const std::vector<std::string>& parked, uint64_t cycles, uint64_t sla,
                          const std::string& nodes_json) {
    std::string body =
        "{\"schema\":\"cyber.upgrade.handoff.v1\",\"parked_node_ids\":[";
    for (std::size_t i = 0; i < parked.size(); ++i) {
        if (i != 0) body += ",";
        body += "\"" + parked[i] + "\"";
    }
    body += "],\"sla_deadline_ns\":" + std::to_string(sla) +
            ",\"cycles_used\":" + std::to_string(cycles);
    if (!nodes_json.empty()) body += ",\"nodes\":" + nodes_json;
    body += "}";
    return "{\"handoff_sha256\":\"" + cyber::core::sha256_hex(body) + "\"," + body.substr(1);
}

void append_exec_log(const fs::path& path, const std::string& id) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0) return;
    const std::string line = id + "\n";
    std::size_t off = 0;
    while (off < line.size()) {
        const ssize_t n = ::write(fd, line.data() + off, line.size() - off);
        if (n <= 0) break;
        off += static_cast<std::size_t>(n);
    }
    (void)::fsync(fd);
    (void)::close(fd);
}

std::size_t count_log(const fs::path& path, const std::string& id) {
    const std::string text = read_file(path);
    std::size_t count = 0;
    std::size_t at = 0;
    const std::string needle = id + "\n";
    while ((at = text.find(needle, at)) != std::string::npos) {
        ++count;
        at += needle.size();
    }
    return count;
}

/* Fork a child that runs the resume with a crash hook, so the test injects a
 * real SIGKILL at a durable boundary rather than simulating one in-process. */
int run_resume_child(const fs::path& dir, const fs::path& log,
                     cyber::dev::ResumeCrashStage stage, std::size_t ordinal,
                     bool idempotent) {
    const pid_t pid = ::fork();
    if (pid == 0) {
        cyber::dev::set_resume_crash_hook(
            [stage, ordinal](cyber::dev::ResumeCrashStage s, std::size_t ord,
                             const std::string&) {
                if (s == stage && ord == ordinal) ::raise(SIGKILL);
            });
        cyber::boot::ResumeOptions opts;
        opts.adopt_idempotent = idempotent;
        (void)cyber::boot::resume_handoff(
            dir, {},
            [log](const std::string& id) {
                append_exec_log(log, id);
                return true;
            },
            opts);
        ::_exit(0);
    }
    int status = 0;
    (void)::waitpid(pid, &status, 0);
    return status;
}

int run(const fs::path& dir, const std::string& cmd) {
    // A parent `make test` exports MAKEFLAGS with command-line overrides
    // (e.g. BUILD_DIR); the generated project must build in its own tree.
    const std::string full =
        "cd \"" + dir.string() + "\" && env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL " + cmd;
    std::printf("$ %s\n", full.c_str());
    const int rc = std::system(full.c_str());
    if (rc == -1) return -1;
    if (WIFEXITED(rc)) return WEXITSTATUS(rc);
    return -1;
}

fs::path scratch_root() {
    const fs::path base = "/tmp/opencode";
    std::error_code ec;
    fs::create_directories(base, ec);
    fs::path candidate = base / ("boot_test_" + std::to_string(static_cast<long long>(::getpid())));
    int n = 1;
    while (fs::exists(candidate, ec)) {
        candidate = base / ("boot_test_" + std::to_string(static_cast<long long>(::getpid())) +
                           "_" + std::to_string(n));
        ++n;
    }
    fs::create_directories(candidate, ec);
    return candidate;
}

ProjectSeed demo_seed(const fs::path& root) {
    ProjectSeed seed;
    seed.name = "bootdemo";
    seed.root = root.string();
    seed.mission = "Build a tiny demo that proves the bootstrap can start from zero.";
    seed.constraints = {"no network access", "C++23 only"};
    seed.components = {"core", "math engine", "core"};
    return seed;
}

const ScaffoldFile* find_file(const BootstrapPlan& p, std::string_view rel) {
    for (const auto& f : p.files)
        if (f.rel_path == rel) return &f;
    return nullptr;
}

bool contains(std::string_view hay, std::string_view needle) {
    return hay.find(needle) != std::string_view::npos;
}

const cyber::boot::BootStageRecord* find_stage(const cyber::boot::BootSequenceResult& r,
                                               cyber::boot::BootStage stage) {
    for (const auto& rec : r.trace)
        if (rec.stage == stage) return &rec;
    return nullptr;
}

bool make_sqlite_db(const fs::path& path) {
    sqlite3* db = nullptr;
    if (sqlite3_open(path.string().c_str(), &db) != SQLITE_OK) {
        if (db != nullptr) sqlite3_close(db);
        return false;
    }
    const bool ok =
        sqlite3_exec(db, "CREATE TABLE t(x INTEGER); INSERT INTO t VALUES (1);", nullptr, nullptr,
                     nullptr) == SQLITE_OK;
    sqlite3_close(db);
    return ok;
}

cyber::boot::BootEnv configured_boot_env(const fs::path& dir) {
    std::error_code ec;
    fs::create_directories(dir, ec);
    write_file(dir / "mag.json", "{}");
    (void)make_sqlite_db(dir / "cockpit.db");

    cyber::boot::BootContext ctx;
    ctx.platform = "linux";
    ctx.hardware_rung = "avx2fma";
    ctx.mag_json = dir / "mag.json";
    ctx.cockpit_db = dir / "cockpit.db";
    ctx.ring_path = dir / "ring.shm";
    ctx.upgrade_dir = dir / "upgrade";
    ctx.rss_bytes = 100;
    ctx.emergency_ceiling_bytes = 1000;
    cyber::boot::BootEnv env;
    env.ctx = std::move(ctx);
    return env;
}

} // namespace

int main() {
    const fs::path scratch = scratch_root();
    std::printf("scratch: %s\n", scratch.string().c_str());

    /* ---- 1. plan determinism ------------------------------------------- */
    const ProjectSeed seed = demo_seed(scratch / "proj");
    std::string err;
    const BootstrapPlan p1 = cyber::boot::plan(seed, &err);
    check(err.empty(), "plan: no error");
    check(!p1.files.empty(), "plan: non-empty file list");
    check(p1.sha256.size() == 64, "plan: sha256 is 64 hex chars");
    check(p1.checks.size() >= 2, "plan: checks recorded");
    check(p1.phases.size() >= 3, "plan: phases recorded");

    const BootstrapPlan p2 = cyber::boot::plan(seed, &err);
    check(err.empty(), "plan: second call no error");
    check(p1.sha256 == p2.sha256, "plan: same seed => same sha256");
    bool same_files = p1.files.size() == p2.files.size();
    for (std::size_t i = 0; same_files && i < p1.files.size(); ++i) {
        same_files = p1.files[i].rel_path == p2.files[i].rel_path &&
                     p1.files[i].content == p2.files[i].content &&
                     p1.files[i].executable == p2.files[i].executable;
    }
    check(same_files, "plan: same seed => byte-identical files");

    ProjectSeed other = seed;
    other.mission = "A different mission.";
    const BootstrapPlan p3 = cyber::boot::plan(other, &err);
    check(p3.sha256 != p1.sha256, "plan: different mission => different sha256");

    /* ---- 2. typed NoData / invalid seeds ------------------------------- */
    ProjectSeed py = seed;
    py.language = "python";
    const BootstrapPlan no_lang = cyber::boot::plan(py, &err);
    check(no_lang.files.empty(), "plan: unsupported language emits no fake files");
    check(err == "NODATA:language-unsupported:python", "plan: NODATA:language-unsupported:python");

    ProjectSeed bad_name = seed;
    bad_name.name = "not-a-name";
    const BootstrapPlan bad = cyber::boot::plan(bad_name, &err);
    check(bad.files.empty() && err == "EINVAL:invalid-name", "plan: invalid name is EINVAL");

    ProjectSeed gui = seed;
    gui.with_gui = true;
    const BootstrapPlan gui_plan = cyber::boot::plan(gui, &err);
    check(err.empty(), "plan: with_gui does not fail");
    bool gui_nodata = false;
    for (const auto& ph : gui_plan.phases)
        if (ph == "gui:NODATA:offline-template-unavailable") gui_nodata = true;
    check(gui_nodata, "plan: with_gui records NODATA phase (no fake GUI files)");
    bool gui_files = false;
    for (const auto& f : gui_plan.files)
        if (starts_with(f.rel_path, "gui/")) gui_files = true;
    check(!gui_files, "plan: with_gui emits no fake gui/ files");

    /* ---- 3. dry run writes nothing ------------------------------------- */
    const fs::path dry_root = scratch / "dry";
    ApplyOptions dry;
    dry.root = dry_root.string();
    dry.dry_run = true;
    const BootstrapResult dry_res = cyber::boot::apply(p1, dry, &err);
    check(dry_res.ok && err.empty(), "dry run: ok");
    check(dry_res.created.size() == p1.files.size(), "dry run: reports every file as created");
    check(dry_res.skipped.empty(), "dry run: nothing skipped in an empty target");
    check(!fs::exists(dry_root), "dry run: target directory was not created");

    /* ---- 4. real apply into an empty directory -------------------------- */
    const fs::path proj = scratch / "proj";
    ApplyOptions real;
    real.root = proj.string();
    const BootstrapResult applied = cyber::boot::apply(p1, real, &err);
    check(applied.ok && err.empty(), "apply: ok into empty target");
    check(applied.created.size() == p1.files.size(), "apply: created every planned file");
    check(applied.skipped.empty(), "apply: skipped nothing in an empty target");

    bool all_present = true;
    for (const auto& f : p1.files) {
        const fs::path dst = proj / f.rel_path;
        if (!fs::is_regular_file(dst) || read_file(dst) != f.content) all_present = false;
    }
    check(all_present, "apply: every file exists with the planned content");
    check((fs::status(proj / "scripts/check.sh").permissions() & fs::perms::owner_exec) !=
              fs::perms::none,
          "apply: scripts/check.sh is executable");

    /* ---- 5. generated project builds and tests -------------------------- */
    const int make_rc = run(proj, "make");
    check(make_rc == 0, "generated project: make succeeds");
    const int test_rc = run(proj, "make test");
    check(test_rc == 0, "generated project: make test succeeds");
    const int bin_rc = run(proj, "./build/bootdemo");
    check(bin_rc == 0, "generated project: binary runs");

    /* ---- 6. contract/register content ---------------------------------- */
    const std::string agents = read_file(proj / "AGENTS.md");
    const std::string register_md = read_file(proj / "plans/PLAN-REGISTER.md");
    check(!agents.empty() && contains(agents, seed.mission), "AGENTS.md is non-empty and has the mission");
    check(!register_md.empty() && contains(register_md, seed.mission),
          "plan register is non-empty and has the mission");
    check(contains(register_md, "| 00 |"), "plan register has at least one plan");
    check(fs::is_regular_file(proj / "capabilities/manifest.json"),
          "capability manifest stub exists");
    check(contains(agents, "no network access"), "AGENTS.md carries the constraints");

    /* ---- 7. second apply refuses and changes nothing -------------------- */
    const std::string readme_before = read_file(proj / "README.md");
    const BootstrapResult again = cyber::boot::apply(p1, real, &err);
    check(!again.ok, "second apply: refused");
    check(starts_with(err, "EEXIST:target-not-empty:"), "second apply: typed EEXIST error");
    check(read_file(proj / "README.md") == readme_before, "second apply: content unchanged");
    check(!fs::exists(proj / ".bootstrap-backup"), "second apply: no backup dir created");

    /* ---- 8. force backs up and never deletes ---------------------------- */
    write_file(proj / "README.md", "user edit that must survive\n");
    ApplyOptions forced = real;
    forced.force = true;
    const BootstrapResult forced_res = cyber::boot::apply(p1, forced, &err);
    check(forced_res.ok && err.empty(), "force apply: ok");
    check(forced_res.created.empty(), "force apply: created nothing new");
    check(forced_res.skipped.size() == p1.files.size(), "force apply: every existing file reported");
    const fs::path backup = proj / ".bootstrap-backup" / "1" / "README.md";
    check(fs::is_regular_file(backup), "force apply: backup exists");
    check(read_file(backup) == "user edit that must survive\n",
          "force apply: backup holds the old bytes");
    check(read_file(proj / "README.md") == find_file(p1, "README.md")->content,
          "force apply: file replaced with the planned content");
    bool all_still_there = true;
    for (const auto& f : p1.files)
        if (!fs::exists(proj / f.rel_path)) all_still_there = false;
    check(all_still_there, "force apply: no file was deleted");

    /* ---- 9. plan validation -------------------------------------------- */
    const fs::path empty_target = scratch / "empty";
    BootstrapPlan unsafe;
    unsafe.files.push_back(ScaffoldFile{"../escape.txt", "x", false});
    const BootstrapResult unsafe_res = cyber::boot::apply(unsafe, ApplyOptions{empty_target.string(), false, false}, &err);
    check(!unsafe_res.ok && starts_with(err, "EINVAL:unsafe-path:"), "apply: refuses ../ escape");
    check(!fs::exists(empty_target), "apply: unsafe plan wrote nothing");

    BootstrapPlan empty_plan;
    const BootstrapResult empty_res = cyber::boot::apply(empty_plan, false, &err);
    check(!empty_res.ok && err == "EINVAL:plan-empty", "apply: empty plan is EINVAL:plan-empty");

    /* ---- 10. bool overload dry run (root defaults to ".") --------------- */
    const fs::path bool_dry = scratch / "bool_dry";
    fs::create_directories(bool_dry);
    const bool chdir_ok = (::chdir(bool_dry.c_str()) == 0);
    check(chdir_ok, "chdir into an empty dir for the bool overload");
    const BootstrapResult bool_res = cyber::boot::apply(p1, true, &err);
    check(bool_res.ok, "apply(bool dry_run) overload: ok");

    /* ---- 11. cold-start ordering is deterministic across 5 runs -------- */
    {
        const fs::path dir = scratch / "boot_seq";
        cyber::boot::BootEnv env = configured_boot_env(dir);
        fs::create_directories(env.ctx.upgrade_dir);
        cyber::boot::HandoffState hs;
        hs.parked_node_ids = {"n2", "n3"};
        hs.cycles_used = 7;
        hs.sla_deadline_ns = 424242;
        std::string herr;
        check(cyber::boot::write_handoff_json(env.ctx.upgrade_dir, hs, &herr),
              "boot: handoff.json written");

        const cyber::boot::BootSequenceResult first = cyber::boot::run_boot_sequence(env);
        check(first.trace.size() == static_cast<std::size_t>(cyber::boot::BootStage::Count),
              "boot: one record per stage");
        check(first.ok, "boot: sequence completes");
        const char* expected[] = {"hardware-attestation", "degradation-rung",
                                  "mag-load",             "cockpit-bridge",
                                  "spsc-ring",            "sessiondag-handoff-resume"};
        bool order_ok = first.trace.size() == 6;
        for (std::size_t i = 0; order_ok && i < 6; ++i)
            order_ok = first.trace[i].name == expected[i];
        check(order_ok, "boot: stages recorded in the fixed order");
        const auto* handoff_stage =
            find_stage(first, cyber::boot::BootStage::SessionDagHandoffResume);
        check(handoff_stage != nullptr &&
                  handoff_stage->code == "NODATA:resume-executor-not-configured",
              "boot: handoff stage is typed NODATA without an executor");

        bool identical = true;
        for (int i = 0; i < 5; ++i) {
            const cyber::boot::BootSequenceResult again = cyber::boot::run_boot_sequence(env);
            identical = identical &&
                        cyber::boot::boot_trace_text(again) ==
                            cyber::boot::boot_trace_text(first) &&
                        again.trace_sha256 == first.trace_sha256;
        }
        check(identical, "boot: 5 runs yield the identical ordered trace");
    }

    /* ---- 12. a failing stage is a typed refusal, rest explicitly skipped */
    {
        const fs::path dir = scratch / "boot_refuse";
        cyber::boot::BootEnv env = configured_boot_env(dir);
        env.overrides.resize(static_cast<std::size_t>(cyber::boot::BootStage::Count));
        env.overrides[2] = [](cyber::boot::BootStage s, const cyber::boot::BootContext&) {
            cyber::boot::BootStageRecord r;
            r.stage = s;
            r.name = cyber::boot::boot_stage_name(s);
            r.status = cyber::boot::BootStageStatus::Refused;
            r.code = "RED:mag-load-failed";
            r.detail = "injected";
            return r;
        };
        int later_calls = 0;
        env.overrides[3] = [&later_calls](cyber::boot::BootStage s,
                                         const cyber::boot::BootContext&) {
            ++later_calls;
            cyber::boot::BootStageRecord r;
            r.stage = s;
            r.name = cyber::boot::boot_stage_name(s);
            r.code = "OK";
            return r;
        };
        const cyber::boot::BootSequenceResult r = cyber::boot::run_boot_sequence(env);
        check(!r.ok, "boot refusal: sequence reports failure");
        check(r.refusal == "RED:mag-load:mag-load-failed",
              "boot refusal: typed refusal names the stage");
        bool skipped = r.trace.size() == 6;
        for (std::size_t i = 3; skipped && i < 6; ++i)
            skipped = r.trace[i].status == cyber::boot::BootStageStatus::Skipped &&
                      starts_with(r.trace[i].code, "SKIPPED:upstream-refused:mag-load");
        check(skipped, "boot refusal: later stages recorded as skipped, never silently omitted");
        check(later_calls == 0, "boot refusal: later stages are not executed");
    }

    /* ---- 13. handoff resume: exactly the parked ids, state preserved --- */
    {
        const fs::path dir = scratch / "resume";
        cyber::boot::HandoffState hs;
        hs.parked_node_ids = {"n2", "n3", "n4"};
        hs.cycles_used = 7;
        hs.sla_deadline_ns = 18446744073709551000ull; // > 2^53: proves exact u64 preservation
        std::string herr;
        check(cyber::boot::write_handoff_json(dir, hs, &herr), "resume: handoff written");
        const cyber::boot::HandoffRead hr = cyber::boot::read_handoff_json(dir);
        check(hr.ok && hr.state.parked_node_ids == hs.parked_node_ids &&
                  hr.state.cycles_used == 7 && hr.state.sla_deadline_ns == hs.sla_deadline_ns,
              "resume: handoff round-trips exactly");

        std::vector<std::string> invoked;
        const auto exec = [&invoked](const std::string& id) {
            invoked.push_back(id);
            return true;
        };
        const cyber::boot::ResumeReport rr =
            cyber::boot::resume_handoff(dir, {"n1", "n2"}, exec);
        check(rr.ok && starts_with(rr.reason, "OK:resumed"), "resume: ok");
        check(rr.per_node_reason == "NODATA:per-node-state-absent",
              "resume: legacy handoff reports per-node state absent (not a silent success)");
        check(rr.executed_node_ids == std::vector<std::string>{"n3", "n4"},
              "resume: executed exactly the parked ids");
        check(invoked == std::vector<std::string>{"n3", "n4"},
              "resume: completed node n2 was not re-executed");
        check(rr.skipped_completed == std::vector<std::string>{"n2"},
              "resume: completed parked id reported");
        check(rr.cycles_used == 7 && rr.sla_deadline_ns == hs.sla_deadline_ns,
              "resume: cycles_used and sla_deadline_ns preserved");

        const cyber::boot::ResumeReport rr2 =
            cyber::boot::resume_handoff(dir, {"n1"}, exec);
        check(rr2.already_applied && rr2.reason == "NODATA:already-resumed",
              "resume: second call is typed already-resumed");
        check(invoked.size() == 2, "resume: second call executes nothing (exactly once)");
    }

    /* ---- 14. corrupt handoff is typed NODATA, never a partial resume --- */
    {
        const fs::path corrupt = scratch / "resume_corrupt";
        fs::create_directories(corrupt);
        write_file(corrupt / "handoff.json",
                   "{\"handoff_sha256\":\"deadbeef\",\"parked_node_ids\":[\"x\"]}");
        std::vector<std::string> invoked;
        const auto exec = [&invoked](const std::string& id) {
            invoked.push_back(id);
            return true;
        };
        const cyber::boot::ResumeReport r = cyber::boot::resume_handoff(corrupt, {}, exec);
        check(!r.ok && starts_with(r.reason, "NODATA:handoff-corrupt:"),
              "resume corrupt: typed NODATA reason");
        check(invoked.empty(), "resume corrupt: nothing executed");
        check(!fs::exists(corrupt / "resume_progress.json") &&
                  !fs::exists(corrupt / "resume_receipt.json"),
              "resume corrupt: no partial state written");

        const fs::path mismatch = scratch / "resume_mismatch";
        cyber::boot::HandoffState hs;
        hs.parked_node_ids = {"m1"};
        hs.cycles_used = 7;
        std::string herr;
        check(cyber::boot::write_handoff_json(mismatch, hs, &herr),
              "resume mismatch: handoff written");
        std::string text = read_file(mismatch / "handoff.json");
        const std::size_t at = text.find("\"cycles_used\":7");
        if (at != std::string::npos) text.replace(at, std::string("\"cycles_used\":7").size(),
                                                 "\"cycles_used\":8");
        write_file(mismatch / "handoff.json", text);
        check(cyber::boot::read_handoff_json(mismatch).reason ==
                  "NODATA:handoff-corrupt:hash-mismatch",
              "resume mismatch: edited handoff refused by the hash");

        const fs::path partial = scratch / "resume_partial";
        cyber::boot::HandoffState ph;
        ph.parked_node_ids = {"p1", "p2", "p3"};
        check(cyber::boot::write_handoff_json(partial, ph, &herr),
              "resume partial: handoff written");
        std::vector<std::string> first_calls;
        const auto flaky = [&first_calls](const std::string& id) {
            first_calls.push_back(id);
            return id != "p2";
        };
        const cyber::boot::ResumeReport pr = cyber::boot::resume_handoff(partial, {}, flaky);
        check(!pr.ok && pr.reason == "RED:resume-node-failed:p2",
              "resume partial: failure is typed");
        check(first_calls == std::vector<std::string>{"p1", "p2"},
              "resume partial: stops at the failed node");
        std::vector<std::string> retry_calls;
        const auto ok_exec = [&retry_calls](const std::string& id) {
            retry_calls.push_back(id);
            return true;
        };
        const cyber::boot::ResumeReport pr2 = cyber::boot::resume_handoff(partial, {}, ok_exec);
        check(pr2.ok, "resume partial: retry completes");
        check(retry_calls == std::vector<std::string>{"p2", "p3"},
              "resume partial: retry neither loses nor duplicates p1");
    }

    /* ---- 14b. per-node handoff: exact deadlines, NODATA, exactly once -- */
    {
        const fs::path dir = scratch / "resume_nodes";
        fs::create_directories(dir);
        const uint64_t big = 18446744073709551614ull; /* > 2^53 */
        const std::string big_text = std::to_string(big);
        write_file(dir / "handoff.json",
                   nodes_handoff({"node-big", "node-none"}, 9, big,
                                 "[{\"node_id\":\"node-big\",\"project_id\":\"p1\","
                                 "\"cycles_used\":7,\"sla_deadline_ns\":" +
                                     big_text + ",\"sla_deadline_ns_text\":\"" + big_text +
                                     "\"},"
                                     "{\"node_id\":\"node-none\",\"project_id\":\"p1\","
                                     "\"cycles_used\":3,\"sla\":\"NODATA:sla-unset\"}]"));
        std::vector<std::string> invoked;
        const auto exec = [&invoked](const std::string& id) {
            invoked.push_back(id);
            return true;
        };
        const cyber::boot::ResumeReport rr = cyber::boot::resume_handoff(dir, {}, exec);
        check(rr.ok && rr.reason == "OK:resumed", "resume nodes: ok (" + rr.reason + ")");
        check(rr.per_node_reason == "OK:per-node-resumed",
              "resume nodes: per-node path reported (" + rr.per_node_reason + ")");
        check(invoked == std::vector<std::string>{"node-big", "node-none"},
              "resume nodes: both nodes adopted in handoff order");
        const fs::path receipts = dir / "resume_node_receipts.jsonl";
        check(fs::exists(receipts), "resume nodes: receipt rows written");
        const std::string rows = read_file(receipts);
        check(rows.find("\"sla_deadline_ns\":" + big_text) != std::string::npos,
              "resume nodes: the >2^53 deadline is exact in the receipt");
        check(rows.find("\"sla_deadline_ns\":\"NODATA:sla-unset\"") != std::string::npos,
              "resume nodes: the NODATA deadline stays typed");
        check(fs::exists(dir / "resume_consumed.json"),
              "resume nodes: durable consumed marker written");

        std::vector<std::string> invoked2;
        const auto exec2 = [&invoked2](const std::string& id) {
            invoked2.push_back(id);
            return true;
        };
        const cyber::boot::ResumeReport rr2 = cyber::boot::resume_handoff(dir, {}, exec2);
        check(!rr2.ok && rr2.reason == "NODATA:handoff-already-consumed",
              "resume nodes: second resume refused typed");
        check(invoked2.empty(), "resume nodes: second resume adopts nothing");
        check(read_file(receipts) == rows,
              "resume nodes: second resume leaves the receipts untouched");
    }

    /* ---- 14d. crash consistency: SIGKILL at each protocol boundary ---- */
    {
        const std::string three_nodes =
            "[{\"node_id\":\"n1\",\"project_id\":\"p\",\"cycles_used\":1,"
            "\"sla\":\"NODATA:sla-unset\"},"
            "{\"node_id\":\"n2\",\"project_id\":\"p\",\"cycles_used\":2,"
            "\"sla\":\"NODATA:sla-unset\"},"
            "{\"node_id\":\"n3\",\"project_id\":\"p\",\"cycles_used\":3,"
            "\"sla\":\"NODATA:sla-unset\"}]";
        const auto fresh = [&](const std::string& name, fs::path* dir, fs::path* log) {
            *dir = scratch / name;
            *log = scratch / (name + ".log");
            fs::create_directories(*dir);
            write_file(*dir / "handoff.json", nodes_handoff({"n1", "n2", "n3"}, 5, 7, three_nodes));
        };

        /* A: killed after adopt(n2) but before its receipt. The intent row is
         * the only evidence, so n2 is UNCERTAIN: refused unless re-adopt is
         * explicitly known to be idempotent. */
        {
            fs::path dir, log;
            fresh("crash_after_adopt", &dir, &log);
            const int status =
                run_resume_child(dir, log, cyber::dev::ResumeCrashStage::NodeAdopted, 2, false);
            check(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
                  "crash A: child was really SIGKILLed");
            check(count_log(log, "n1") == 1 && count_log(log, "n2") == 1 &&
                      count_log(log, "n3") == 0,
                  "crash A: side effects happened up to the crash");
            check(read_file(dir / "resume_node_intents.jsonl").find("\"node_id\":\"n2\"") !=
                      std::string::npos,
                  "crash A: write-ahead intent for n2 is durable");
            check(read_file(dir / "resume_progress.json").find("\"n1\"") != std::string::npos &&
                      read_file(dir / "resume_progress.json").find("\"n2\"") == std::string::npos,
                  "crash A: n2 progress was never persisted");

            std::vector<std::string> retried;
            const cyber::boot::ResumeReport rr =
                cyber::boot::resume_handoff(dir, {}, [&](const std::string& id) {
                    retried.push_back(id);
                    append_exec_log(log, id);
                    return true;
                });
            check(!rr.ok && rr.reason == "NODATA:resume-node-uncertain:n2",
                  "crash A: uncertain node is a typed refusal (" + rr.reason + ")");
            check(rr.uncertain_node_ids == std::vector<std::string>{"n2"},
                  "crash A: the uncertain node is named");
            check(retried.empty(), "crash A: uncertain node is neither skipped nor re-executed");
            check(count_log(log, "n2") == 1, "crash A: no double execution while uncertain");

            cyber::boot::ResumeOptions idem;
            idem.adopt_idempotent = true;
            std::vector<std::string> again;
            const cyber::boot::ResumeReport rr2 =
                cyber::boot::resume_handoff(dir, {}, [&](const std::string& id) {
                    again.push_back(id);
                    append_exec_log(log, id);
                    return true;
                }, idem);
            check(rr2.ok, "crash A: explicit idempotent re-adopt completes (" + rr2.reason + ")");
            check(again == std::vector<std::string>{"n2", "n3"},
                  "crash A: only the uncertain node and its successors re-run");
            check(count_log(log, "n1") == 1 && count_log(log, "n2") == 2 &&
                      count_log(log, "n3") == 1,
                  "crash A: idempotent re-adopt is the only duplicate, by choice");
            check(fs::exists(dir / "resume_consumed.json"),
                  "crash A: consumed marker written only after full reconciliation");
            const std::string progress = read_file(dir / "resume_progress.json");
            check(progress.find("\"n1\"") != std::string::npos &&
                      progress.find("\"n2\"") != std::string::npos &&
                      progress.find("\"n3\"") != std::string::npos,
                  "crash A: progress is repaired from receipts, no node lost");
        }

        /* B: killed after n2's receipt but before progress. The receipt is the
         * completion record, so n2 is DONE and must not run again. */
        {
            fs::path dir, log;
            fresh("crash_after_receipt", &dir, &log);
            const int status =
                run_resume_child(dir, log, cyber::dev::ResumeCrashStage::ReceiptPersisted, 2, false);
            check(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
                  "crash B: child was really SIGKILLed");
            check(count_log(log, "n2") == 1, "crash B: n2 ran once in the child");
            check(read_file(dir / "resume_progress.json").find("\"n2\"") == std::string::npos,
                  "crash B: n2 progress is missing, receipt is not");

            const cyber::boot::ResumeReport rr =
                cyber::boot::resume_handoff(dir, {}, [&](const std::string& id) {
                    append_exec_log(log, id);
                    return true;
                });
            check(rr.ok, "crash B: the next resume completes (" + rr.reason + ")");
            check(count_log(log, "n1") == 1 && count_log(log, "n2") == 1 &&
                      count_log(log, "n3") == 1,
                  "crash B: no node executed twice");
            const std::string progress = read_file(dir / "resume_progress.json");
            check(progress.find("\"n2\"") != std::string::npos,
                  "crash B: progress is repaired from the durable receipt");
            check(fs::exists(dir / "resume_consumed.json"),
                  "crash B: consumed marker written after repair");
        }

        /* C: killed after the last progress write but before the marker. Every
         * node is done; the next boot only reconciles the marker. */
        {
            fs::path dir, log;
            fresh("crash_after_progress", &dir, &log);
            const int status = run_resume_child(
                dir, log, cyber::dev::ResumeCrashStage::ProgressPersisted, 3, false);
            check(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
                  "crash C: child was really SIGKILLed");
            check(count_log(log, "n1") == 1 && count_log(log, "n2") == 1 &&
                      count_log(log, "n3") == 1,
                  "crash C: all three nodes ran once in the child");
            check(!fs::exists(dir / "resume_consumed.json"),
                  "crash C: the marker was not written before the crash");

            const cyber::boot::ResumeReport rr =
                cyber::boot::resume_handoff(dir, {}, [&](const std::string& id) {
                    append_exec_log(log, id);
                    return true;
                });
            check(rr.ok, "crash C: the next resume completes (" + rr.reason + ")");
            check(count_log(log, "n1") == 1 && count_log(log, "n2") == 1 &&
                      count_log(log, "n3") == 1,
                  "crash C: no node re-executed after the marker-less crash");
            check(fs::exists(dir / "resume_consumed.json"),
                  "crash C: the marker is reconciled");
        }

        /* Negative control: erase the intent row before restarting. The same
         * crash between adopt and progress now double-executes n2. */
        {
            fs::path dir, log;
            fresh("crash_no_intent", &dir, &log);
            const int status =
                run_resume_child(dir, log, cyber::dev::ResumeCrashStage::NodeAdopted, 2, false);
            check(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
                  "negative control: child was really SIGKILLed");
            fs::remove(dir / "resume_node_intents.jsonl");
            const cyber::boot::ResumeReport rr =
                cyber::boot::resume_handoff(dir, {}, [&](const std::string& id) {
                    append_exec_log(log, id);
                    return true;
                });
            check(rr.ok, "negative control: the resume completes");
            check(count_log(log, "n2") == 2,
                  "negative control: without the intent row the crash double-executes n2");
        }
    }


    /* ---- 14c. a lossy per-node entry is refused with zero adoptions ---- */
    {
        const fs::path dir = scratch / "resume_nodes_lossy";
        fs::create_directories(dir);
        const uint64_t big = 18446744073709551614ull;
        write_file(dir / "handoff.json",
                   nodes_handoff({"node-big"}, 1, big,
                                 "[{\"node_id\":\"node-big\",\"project_id\":\"p1\","
                                 "\"cycles_used\":7,\"sla_deadline_ns\":" +
                                     std::to_string(big) +
                                     ",\"sla_deadline_ns_text\":\"4294967294\"}]"));
        std::vector<std::string> invoked;
        const auto exec = [&invoked](const std::string& id) {
            invoked.push_back(id);
            return true;
        };
        const cyber::boot::ResumeReport rr = cyber::boot::resume_handoff(dir, {}, exec);
        check(!rr.ok && starts_with(rr.reason, "NODATA:handoff-node-lossy:"),
              "resume lossy: truncated deadline refused typed");
        check(invoked.empty(), "resume lossy: zero nodes adopted");
        check(!fs::exists(dir / "resume_node_receipts.jsonl") &&
                  !fs::exists(dir / "resume_consumed.json") &&
                  !fs::exists(dir / "resume_progress.json") &&
                  !fs::exists(dir / "resume_receipt.json"),
              "resume lossy: no state was mutated");
    }

    /* ---- 15. platform seam: Linux-only stage is typed NODATA ----------- */
    {
        const fs::path dir = scratch / "boot_plat";
        cyber::boot::BootEnv env = configured_boot_env(dir);
        env.ctx.platform = "macos";
        env.ctx.upgrade_dir = dir / "upgrade";
        cyber::boot::HandoffState hs;
        hs.parked_node_ids = {"m2"};
        hs.cycles_used = 3;
        hs.sla_deadline_ns = 99;
        std::string herr;
        check(cyber::boot::write_handoff_json(env.ctx.upgrade_dir, hs, &herr),
              "platform: handoff written");
        std::vector<std::string> invoked;
        env.ctx.resume_executor = [&invoked](const std::string& id) {
            invoked.push_back(id);
            return true;
        };
        const cyber::boot::BootSequenceResult r = cyber::boot::run_boot_sequence(env);
        check(r.ok, "platform: non-Linux sequence still completes");
        const auto* ring = find_stage(r, cyber::boot::BootStage::SpscRing);
        check(ring != nullptr && ring->status == cyber::boot::BootStageStatus::NoData &&
                  ring->code == "NODATA:unsupported-platform:macos",
              "platform: SPSC ring is NODATA:unsupported-platform:macos");
        bool portable_ok = true;
        for (const auto& rec : r.trace) {
            if (rec.stage == cyber::boot::BootStage::SpscRing) continue;
            portable_ok = portable_ok && rec.status == cyber::boot::BootStageStatus::Ok;
        }
        check(portable_ok, "platform: every portable stage still completes");
        check(invoked == std::vector<std::string>{"m2"},
              "platform: handoff resume still executes on a non-Linux platform");
    }

    /* ---- 16. boot canary: pass commits, fail restores LKG and returns 42 - */
    {
        const fs::path dir = scratch / "canary_ok";
        fs::create_directories(dir);
        write_file(dir / "state.json",
                   "{\"pending_canary\":true,\"candidate_sha256\":\"abc\","
                   "\"lkg_backup_dir\":\"\",\"restore_root\":\".\"}");
        int calls = 0;
        const cyber::boot::BootCanaryOutcome out =
            cyber::boot::run_boot_canary_gate(dir, [&calls] {
                ++calls;
                return true;
            });
        check(calls == 1 && out.passed && out.exit_code == 0, "canary pass: exits 0");
        check(out.pending_cleared, "canary pass: pending flag cleared");
        check(contains(read_file(dir / "state.json"), "\"pending_canary\":false"),
              "canary pass: state.json no longer pending");
        check(!out.receipt_path.empty() && fs::is_regular_file(out.receipt_path),
              "canary pass: receipt written");
        check(contains(read_file(out.receipt_path), "UPGRADE_COMMITTED"),
              "canary pass: receipt is COMMITTED");
    }
    {
        const fs::path dir = scratch / "canary_fail";
        const fs::path lkg = dir / "lkg";
        const fs::path root = dir / "root";
        fs::create_directories(lkg);
        fs::create_directories(root);
        write_file(lkg / "artifact.txt", "good bytes\n");
        write_file(root / "artifact.txt", "broken candidate\n");
        std::ostringstream state;
        state << "{\"pending_canary\":true,\"candidate_sha256\":\"cafe\""
              << ",\"lkg_backup_dir\":\"" << lkg.string() << "\""
              << ",\"restore_root\":\"" << root.string() << "\"}";
        write_file(dir / "state.json", state.str());
        const cyber::boot::BootCanaryOutcome out =
            cyber::boot::run_boot_canary_gate(dir, [] { return false; });
        check(!out.passed && out.exit_code == 42, "canary fail: exit code is 42");
        check(out.lkg_restored, "canary fail: LKG restore verified");
        check(read_file(root / "artifact.txt") == "good bytes\n",
              "canary fail: LKG restored byte-identically");
        check(out.pending_cleared, "canary fail: pending flag cleared after restore");
        check(!out.receipt_path.empty() &&
                  contains(read_file(out.receipt_path), "UPGRADE_ROLLED_BACK"),
              "canary fail: ROLLED_BACK receipt written");
    }

    std::printf("\n%s\n", failures == 0 ? "ALL BOOTSTRAP CHECKS PASSED" : "BOOTSTRAP CHECKS FAILED");
    std::printf("generated project kept at: %s\n", proj.string().c_str());
    return failures == 0 ? 0 : 1;
}
