/*
 * W2-PROJCTX / Plan 30 W10 (REQ-30-32) adapter proofs for the multi-project
 * foundation.  Characterization target: the V1 descriptor loader
 * (load_project_config / load_project_descriptor), the ProjectRegistry root
 * identity rules and the durable portfolio store in
 * src/control/project_context.cpp.
 *
 * Every failure is asserted to be TYPED ("NODATA:<reason>"), never a silently
 * defaulted project.  A symlinked root and its real path are one identity.
 * Per-project durable state is written only under that project's own tree.
 */

#include "cyber/platform.hpp"
#include "cyber/project_context.hpp"

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

namespace fs = std::filesystem;
using cyber::project::load_project_descriptor;
using cyber::project::ProjectContext;
using cyber::project::ProjectGoal;
using cyber::project::ProjectRegistry;

int g_passed = 0;
int g_failed = 0;

bool check(bool cond, const std::string& msg) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << msg << "\n";
    }
    return cond;
}

std::string read_all(const fs::path& p) {
    std::ifstream in(p);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

void write_text(const fs::path& p, const std::string& text) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream out(p);
    out << text;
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

// Every regular file under `dir`, path-sorted, with its exact bytes.
std::vector<std::pair<std::string, std::string>> scan_tree(const fs::path& dir) {
    std::vector<std::pair<std::string, std::string>> files;
    std::error_code ec;
    if (!fs::exists(dir, ec)) return files;
    for (fs::recursive_directory_iterator it(dir, fs::directory_options::skip_permission_denied,
                                             ec),
         end;
         it != end; it.increment(ec)) {
        if (ec) break;
        if (!it->is_regular_file(ec)) continue;
        files.emplace_back(it->path().string(), read_all(it->path()));
    }
    std::sort(files.begin(), files.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    return files;
}

bool tree_contains(const std::vector<std::pair<std::string, std::string>>& tree,
                   const std::string& token) {
    return std::any_of(tree.begin(), tree.end(), [&token](const auto& f) {
        return f.second.find(token) != std::string::npos;
    });
}

struct Fixture {
    fs::path base;

    Fixture() {
        static int counter = 0;
        base = fs::temp_directory_path() /
               ("cyber_w2_pcx_" + std::to_string(::getpid()) + "_" +
                std::to_string(counter++));
        std::error_code ec;
        fs::remove_all(base, ec);
        fs::create_directories(base, ec);
    }
    ~Fixture() {
        std::error_code ec;
        fs::remove_all(base, ec);
    }
    Fixture(const Fixture&) = delete;
    Fixture& operator=(const Fixture&) = delete;

    fs::path mkdir(const std::string& name) const {
        const fs::path p = base / name;
        std::error_code ec;
        fs::create_directories(p, ec);
        return p;
    }

    ProjectContext make(const std::string& id, const fs::path& root,
                        const fs::path& ledger) const {
        ProjectContext ctx;
        ctx.id                = id;
        ctx.root              = root.string();
        ctx.ledger_dir        = ledger.string();
        ctx.workspace_db_path = (base / ("ws_" + id + ".db")).string();
        ctx.rights            = "owned";
        return ctx;
    }
};

/* (a) A valid V1 descriptor loads every declared field exactly. */
void valid_descriptor_loads_exactly(Fixture& fx) {
    const fs::path root = fx.mkdir("valid_root");
    const fs::path toml = root / ".cyber" / "project.toml";
    {
        std::ostringstream t;
        t << "[project]\n"
          << "id = \"wpcx-alpha\"\n"
          << "repo_root = \"" << root.string() << "\"\n"
          << "depends_on = \"wpcx-base\"\n"
          << "rights_basis = \"operator_owned\"\n"
          << "domain_packs = [\"cpp_code\", \"rust_code\"]\n"
          << "\n[quota]\n"
          << "max_cycles = 11\n"
          << "\n[envelope]\n"
          << "ram_target_gib = 2.5\n"
          << "ram_ceiling_gib = 6.0\n"
          << "storage_ceiling_gib = 128.5\n"
          << "vram_ceiling_mib = 4096\n"
          << "quiet_hours_local = \"21:30-06:15\"\n"
          << "\n[sla]\n"
          << "enabled = true\n"
          << "duration_s = 7200\n"
          << "priority_rank = 7\n";
        write_text(toml, t.str());
    }

    ProjectContext ctx;
    ctx.id = "wpcx-alpha";
    std::vector<ProjectGoal> goals;
    std::string err;
    check(load_project_descriptor(toml.string(), &ctx, &goals, &err),
          "valid descriptor loads: " + err);
    check(ctx.id == "wpcx-alpha", "caller id preserved");
    check(ctx.root == root.string(), "repo_root stored exactly: " + ctx.root);
    check(ctx.roots == std::vector<std::string>{root.string()},
          "exactly one primary root");
    check(ctx.depends_on_id == "wpcx-base", "depends_on parsed exactly");
    check(ctx.rights_basis == "operator_owned", "rights_basis parsed exactly");
    check(ctx.domain_packs == std::vector<std::string>({"cpp_code", "rust_code"}),
          "domain_packs parsed exactly");
    check(ctx.loaded_domain_packs.empty(), "no pack was silently loaded");
    check(ctx.domain_pack_receipt ==
              "NODATA:domain-pack-not-found:cpp_code;"
              "NODATA:domain-pack-not-found:rust_code",
          "unresolvable packs are a typed receipt: " + ctx.domain_pack_receipt);
    check(ctx.quota.max_cycles == 11, "quota max_cycles parsed exactly");
    check(ctx.quota_max_cycles_declared, "declared cycle budget is recorded");
    check(ctx.envelope.present, "[envelope] presence is recorded");
    check(ctx.envelope.ram_target_gib == 2.5, "ram_target_gib exact");
    check(ctx.envelope.ram_ceiling_gib == 6.0, "ram_ceiling_gib exact");
    check(ctx.envelope.storage_ceiling_gib == 128.5, "storage_ceiling_gib exact");
    check(ctx.envelope.vram_ceiling_mib == 4096, "vram_ceiling_mib exact");
    check(ctx.envelope.quiet_hours_local == "21:30-06:15", "quiet_hours_local exact");
    check(ctx.sla_present, "[sla] presence is recorded");
    check(ctx.sla_enabled, "sla enabled parsed");
    check(ctx.sla_duration_s == 7200, "sla duration_s parsed");
    check(ctx.priority_rank == 7, "sla priority_rank parsed");

    // rights_basis spelling is normalized to the canonical token.
    {
        const fs::path alt = fx.base / "alt.toml";
        write_text(alt, "[project]\nrepo_root = \"" + root.string() +
                            "\"\nrights_basis = \"Permissive-OSS\"\n[quota]\nmax_cycles = 1\n");
        ProjectContext pctx;
        check(load_project_descriptor(alt.string(), &pctx, nullptr, &err),
              "permissive-oss basis loads: " + err);
        check(pctx.rights_basis == "PERMISSIVE_OSS",
              "rights_basis is canonicalized: " + pctx.rights_basis);
    }

    // A declared id is a constraint on the caller id, not a source for it.
    {
        const fs::path mismatch = fx.base / "id_mismatch.toml";
        write_text(mismatch, "[project]\nid = \"wpcx-beta\"\nrepo_root = \"" +
                                 root.string() + "\"\n[quota]\nmax_cycles = 1\n");
        ProjectContext mctx;
        mctx.id = "wpcx-alpha";
        check(!load_project_descriptor(mismatch.string(), &mctx, nullptr, &err),
              "declared id that disagrees with the caller is refused");
        check(err == "NODATA:project-id-mismatch", "id mismatch is typed: " + err);
    }
}

/* (b) Malformed TOML or a missing required field is a typed refusal. */
void malformed_and_missing_are_typed(Fixture& fx) {
    const fs::path root = fx.mkdir("typed_root");
    const std::string root_line = "repo_root = \"" + root.string() + "\"\n";

    // Missing root: the strict V1 path never adopts a fallback.
    {
        const fs::path toml = fx.base / "missing_root.toml";
        write_text(toml, "[project]\nid = \"x\"\n[quota]\nmax_cycles = 1\n");
        ProjectContext ctx;
        ctx.id = "x";
        std::string err;
        check(!load_project_descriptor(toml.string(), &ctx, nullptr, &err),
              "missing root refused");
        check(err == "NODATA:project-toml-missing-field:root",
              "missing root is typed: " + err);
        check(ctx.root.empty() && ctx.roots.empty(),
              "a refused load never leaves a default project root");
    }

    // Missing cycle budget: no silently unbounded run on the strict path.
    {
        const fs::path toml = fx.base / "missing_cycles.toml";
        write_text(toml, "[project]\n" + root_line);
        ProjectContext ctx;
        std::string err;
        check(!load_project_descriptor(toml.string(), &ctx, nullptr, &err),
              "missing max_cycles refused");
        check(err == "NODATA:project-toml-missing-field:max_cycles",
              "missing max_cycles is typed: " + err);
    }

    // A malformed line is refused at its line number.
    {
        const fs::path toml = fx.base / "bad_line.toml";
        write_text(toml, "[project]\n" + root_line + "this is not a pair\n");
        ProjectContext ctx;
        std::string err;
        check(!load_project_descriptor(toml.string(), &ctx, nullptr, &err),
              "malformed line refused");
        check(err == "NODATA:project-toml-bad-line:3", "bad line is typed: " + err);
    }

    // An unterminated table header is refused at its line number.
    {
        const fs::path toml = fx.base / "bad_header.toml";
        write_text(toml, "[project\n" + root_line);
        ProjectContext ctx;
        std::string err;
        check(!load_project_descriptor(toml.string(), &ctx, nullptr, &err),
              "malformed header refused");
        check(err == "NODATA:project-toml-bad-header:1", "bad header is typed: " + err);
    }

    // A malformed envelope value is refused at the exact field.
    {
        const fs::path toml = fx.base / "bad_envelope.toml";
        write_text(toml, "[project]\n" + root_line +
                             "[quota]\nmax_cycles = 1\n[envelope]\n"
                             "ram_ceiling_gib = -1.0\n");
        ProjectContext ctx;
        std::string err;
        check(!load_project_descriptor(toml.string(), &ctx, nullptr, &err),
              "negative envelope bound refused");
        check(err == "NODATA:project-toml-bad-value:ram_ceiling_gib",
              "negative envelope bound is typed: " + err);
        check(!ctx.envelope.present, "a refused envelope is never marked present");
    }

    // Invalid quiet hours are refused, never normalized.
    {
        const fs::path toml = fx.base / "bad_quiet.toml";
        write_text(toml, "[project]\n" + root_line +
                             "[quota]\nmax_cycles = 1\n[envelope]\n"
                             "quiet_hours_local = \"25:00-06:00\"\n");
        ProjectContext ctx;
        std::string err;
        check(!load_project_descriptor(toml.string(), &ctx, nullptr, &err),
              "invalid quiet hours refused");
        check(err == "NODATA:project-toml-bad-value:quiet_hours_local",
              "quiet hours refusal is typed: " + err);
        check(ctx.envelope.quiet_hours_local.empty(),
              "a refused quiet-hours value is never stored");
    }

    // Unknown envelope keys are refused (typo is not ignored).
    {
        const fs::path toml = fx.base / "unknown_key.toml";
        write_text(toml, "[project]\n" + root_line +
                             "[quota]\nmax_cycles = 1\n[envelope]\n"
                             "gpu_clock_mhz = 900\n");
        ProjectContext ctx;
        std::string err;
        check(!load_project_descriptor(toml.string(), &ctx, nullptr, &err),
              "unknown envelope key refused");
        check(err == "NODATA:project-toml-unknown-key:envelope:gpu_clock_mhz",
              "unknown key is typed: " + err);
    }

    // An unknown rights basis is refused, never treated as operator-owned.
    {
        const fs::path toml = fx.base / "bad_basis.toml";
        write_text(toml, "[project]\n" + root_line +
                             "rights_basis = \"gpl3\"\n[quota]\nmax_cycles = 1\n");
        ProjectContext ctx;
        std::string err;
        check(!load_project_descriptor(toml.string(), &ctx, nullptr, &err),
              "unknown rights basis refused");
        check(err == "NODATA:project-toml-bad-value:rights_basis:gpl3",
              "rights basis refusal is typed: " + err);
        check(ctx.rights_basis.empty(), "a refused basis is never stored");
    }

    // A malformed domain_packs value is refused.
    {
        const fs::path toml = fx.base / "bad_packs.toml";
        write_text(toml, "[project]\n" + root_line +
                             "domain_packs = \"cpp_code\"\n[quota]\nmax_cycles = 1\n");
        ProjectContext ctx;
        std::string err;
        check(!load_project_descriptor(toml.string(), &ctx, nullptr, &err),
              "non-array domain_packs refused");
        check(err == "NODATA:project-toml-bad-value:domain_packs",
              "domain_packs refusal is typed: " + err);
    }

    // root and repo_root disagreeing is a conflict, not last-writer-wins.
    {
        const fs::path toml = fx.base / "conflict.toml";
        write_text(toml, "[project]\nroot = \"" + root.string() +
                             "\"\nrepo_root = \"" + (fx.base / "other").string() +
                             "\"\n[quota]\nmax_cycles = 1\n");
        ProjectContext ctx;
        std::string err;
        check(!load_project_descriptor(toml.string(), &ctx, nullptr, &err),
              "conflicting root fields refused");
        check(err == "NODATA:project-toml-conflicting-field:repo_root",
              "root conflict is typed: " + err);
    }

    // sla enabled without a duration is refused.
    {
        const fs::path toml = fx.base / "bad_sla.toml";
        write_text(toml, "[project]\n" + root_line +
                             "[quota]\nmax_cycles = 1\n[sla]\nenabled = true\n");
        ProjectContext ctx;
        std::string err;
        check(!load_project_descriptor(toml.string(), &ctx, nullptr, &err),
              "sla without duration refused");
        check(err == "NODATA:project-toml-bad-value:sla.duration_s",
              "sla duration refusal is typed: " + err);
    }

    // A missing descriptor file is a typed refusal, never an empty project.
    {
        ProjectContext ctx;
        std::string err;
        check(!load_project_descriptor((fx.base / "absent.toml").string(), &ctx, nullptr, &err),
              "missing descriptor refused");
        check(err.rfind("NODATA:project-toml-unreadable", 0) == 0,
              "missing descriptor is typed: " + err);
    }
}

/* (c) One id is one root; a symlink and its real path are one root. */
void root_identity(Fixture& fx) {
    const fs::path root_a = fx.mkdir("id_root_a");
    const fs::path root_b = fx.mkdir("id_root_b");
    const fs::path ledger = fx.mkdir("id_ledger");
    const fs::path db     = fx.base / "identity.db";

    ProjectRegistry reg;
    std::string err;
    check(reg.attach_portfolio(db.string(), &err), "attach identity portfolio: " + err);
    check(reg.open(fx.make("wpcx-id", root_a, ledger), &err), "first open binds id: " + err);
    check(!reg.open(fx.make("wpcx-id", root_b, ledger), &err),
          "same id at another root refused in one registry");
    check(err == "NODATA:duplicate-id", "in-registry collision is typed: " + err);

    ProjectRegistry other;
    check(other.attach_portfolio(db.string(), &err), "second attach: " + err);
    check(!other.open(fx.make("wpcx-id", root_b, ledger), &err),
          "same id at another root refused across registries");
    check(err == "NODATA:portfolio-root-mismatch",
          "durable root mismatch is typed: " + err);

    // A symlinked root canonicalizes to the same identity as the real path.
    const fs::path link = fx.base / "id_root_link";
    std::error_code ec;
    fs::create_directory_symlink(root_a, link, ec);
    check(!ec, "root symlink created");
    check(fs::weakly_canonical(link, ec) == fs::weakly_canonical(root_a, ec),
          "symlink canonicalizes to the real root");

    ProjectRegistry via_link;
    check(via_link.attach_portfolio(db.string(), &err), "attach via symlink: " + err);
    check(via_link.open(fx.make("wpcx-id", link, ledger), &err),
          "symlinked root resolves to the same project: " + err);

    // A descriptor root is stored verbatim by the loader; identity is decided
    // at the registry/portfolio boundary with weakly_canonical.
    const fs::path toml = fx.base / "symlink_descriptor.toml";
    write_text(toml, "[project]\nrepo_root = \"" + link.string() +
                         "\"\n[quota]\nmax_cycles = 1\n");
    ProjectContext ctx;
    check(load_project_descriptor(toml.string(), &ctx, nullptr, &err),
          "symlinked descriptor root loads: " + err);
    check(ctx.root == link.string(), "loader stores repo_root verbatim (no canonicalization)");
    ProjectRegistry after_descriptor;
    check(after_descriptor.attach_portfolio(db.string(), &err), "attach after descriptor: " + err);
    check(after_descriptor.open(fx.make("wpcx-id", ctx.root, ledger), &err),
          "descriptor symlink root still matches the durable identity: " + err);
    ProjectRegistry fresh;
    check(fresh.attach_portfolio(db.string(), &err), "attach fresh registry: " + err);
    check(!fresh.open(fx.make("wpcx-id", root_b, ledger), &err),
          "a genuinely different root is still refused");
    check(err == "NODATA:portfolio-root-mismatch", "different root stays typed: " + err);
}

/* (d) Per-project quota/state writes land only under that project's tree. */
void isolation(Fixture& fx) {
    const fs::path root_a = fx.mkdir("iso_a");
    const fs::path root_b = fx.mkdir("iso_b");
    const std::string id_a = "wpcx-iso-alpha";
    const std::string id_b = "wpcx-iso-beta";
    const fs::path db_a     = root_a / ".cyber" / "portfolio.db";
    const fs::path db_b     = root_b / ".cyber" / "portfolio.db";
    const fs::path ledger_a = root_a / ".cyber" / "ledger";
    const fs::path ledger_b = root_b / ".cyber" / "ledger";

    // Project B is fully written and closed first, then snapshotted.
    {
        ProjectRegistry rb;
        std::string err;
        check(rb.attach_portfolio(db_b.string(), &err), "attach B portfolio: " + err);
        ProjectContext cb = fx.make(id_b, root_b, ledger_b);
        cb.quota.max_cycles = 3;
        check(rb.open(cb, &err), "open B: " + err);
        check(rb.record_cycle(id_b, R"({"op":"b1"})", &err), "B cycle: " + err);
        check(rb.set_state(id_b, "ACTIVE", &err), "B state: " + err);
        check(rb.set_sla(id_b, 4000000000000ull, 60, &err), "B SLA: " + err);
        check(rb.seal_milestone(id_b, &err), "B milestone: " + err);
        check(rb.checkpoint(&err), "B checkpoint: " + err);
    }
    const auto tree_b_before = scan_tree(root_b);

    // Project A runs entirely in its own tree.
    uint64_t deadline_a = 0;
    {
        ProjectRegistry ra;
        std::string err;
        check(ra.attach_portfolio(db_a.string(), &err), "attach A portfolio: " + err);
        ProjectContext ca = fx.make(id_a, root_a, ledger_a);
        ca.quota.max_cycles = 3;
        check(ra.open(ca, &err), "open A: " + err);
        check(ra.record_cycle(id_a, R"({"op":"a1"})", &err), "A cycle 1: " + err);
        check(ra.record_cycle(id_a, R"({"op":"a2"})", &err), "A cycle 2: " + err);
        check(ra.set_state(id_a, "QUEUED", &err), "A state: " + err);
        check(ra.set_sla(id_a, 5000000000000ull, 600, &err), "A SLA: " + err);
        check(ra.seal_milestone(id_a, &err), "A milestone: " + err);
        deadline_a = ra.get(id_a)->sla_deadline_ns;
        check(ra.checkpoint(&err), "A checkpoint: " + err);
    }

    // Nothing under B's root changed while A was writing.
    const auto tree_b_after = scan_tree(root_b);
    check(tree_b_before == tree_b_after, "A writes never touch B's tree");

    // Neither tree contains the other project's id.
    check(!tree_contains(scan_tree(root_a), id_b), "A's tree holds no B id");
    check(!tree_contains(scan_tree(root_b), id_a), "B's tree holds no A id");

    // Each root owns its own durable store and ledger.
    check(fs::exists(db_a), "A's portfolio lives under A's root");
    check(fs::exists(db_b), "B's portfolio lives under B's root");
    const fs::path ledger_file_a = ledger_a / id_a / "meta_ledger.jsonl";
    const fs::path ledger_file_b = ledger_b / id_b / "meta_ledger.jsonl";
    check(count_lines(ledger_file_a) == 2, "A ledger has exactly A's 2 cycles");
    check(count_lines(ledger_file_b) == 1, "B ledger has exactly B's 1 cycle");
    check(read_all(ledger_file_a).find(id_b) == std::string::npos, "A ledger has no B id");
    check(read_all(ledger_file_b).find(id_a) == std::string::npos, "B ledger has no A id");

    // A restart restores only A's durable counters/deadline/state.
    {
        ProjectRegistry ra2;
        std::string err;
        check(ra2.attach_portfolio(db_a.string(), &err), "reattach A: " + err);
        check(ra2.open(fx.make(id_a, root_a, ledger_a), &err), "reopen A: " + err);
        const ProjectContext* got = ra2.get(id_a);
        check(got != nullptr && got->cycles_used == 2, "A cycles restored exactly");
        check(got != nullptr && got->cycles_sealed == 1, "A sealed milestones restored");
        check(got != nullptr && got->state == "QUEUED", "A state restored exactly");
        check(got != nullptr && got->sla_deadline_ns == deadline_a,
              "A deadline survived the restart");
        check(ra2.get(id_b) == nullptr, "B never materializes in A's registry");
    }
}

/* (e) The RSS envelope consumes the cyber::platform seam and fails typed. */
void platform_seam(Fixture& fx) {
    std::uint64_t kib = 0;
    std::string reason;
    const bool measured = cyber::platform::self_status_kib("VmRSS", &kib, &reason);
    if (measured) {
        check(kib > 0, "platform seam measured a non-zero RSS");
    } else {
        check(reason.rfind("NODATA:", 0) == 0,
              "unmeasurable RSS is a typed NODATA, never a zero: " + reason);
    }

    const fs::path root   = fx.mkdir("rss_root");
    const fs::path ledger = fx.mkdir("rss_ledger");
    ProjectRegistry reg;
    std::string err;
    ProjectContext ctx = fx.make("wpcx-rss", root, ledger);
    ctx.quota.max_rss_mib = 1; // impossible for this process
    check(reg.open(ctx, &err), "open rss-limited project: " + err);
    std::string why;
    check(!reg.record_cycle("wpcx-rss", "{}", &why), "1 MiB RSS envelope refused");
    if (measured) {
        check(why == "NODATA:rss-quota-exceeded", "RSS refusal is typed: " + why);
    } else {
        check(why == "NODATA:rss-unmeasurable", "unmeasurable RSS is typed: " + why);
    }
    check(reg.get("wpcx-rss")->cycles_used == 0, "a refused RSS cycle is not counted");
}

} // namespace

int main() {
    { Fixture fx; valid_descriptor_loads_exactly(fx); }
    { Fixture fx; malformed_and_missing_are_typed(fx); }
    { Fixture fx; root_identity(fx); }
    { Fixture fx; isolation(fx); }
    { Fixture fx; platform_seam(fx); }

    std::cout << "project_context_adapter: " << g_passed << " passed, " << g_failed
              << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
