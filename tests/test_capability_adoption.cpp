#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "cyber/capability_adoption.hpp"
#include "harness_root.hpp"

namespace fs = std::filesystem;
using cyber::adopt::TransferCandidate;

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

void write_file(const fs::path& path, std::string_view text) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

bool has_id(const std::vector<TransferCandidate>& v, const std::string& id) {
    return std::any_of(v.begin(), v.end(),
                       [&id](const TransferCandidate& c) { return c.id == id; });
}

const TransferCandidate* find_id(const std::vector<TransferCandidate>& v, const std::string& id) {
    for (const TransferCandidate& c : v) {
        if (c.id == id) return &c;
    }
    return nullptr;
}

std::size_t count_columns(const std::string& line) {
    std::size_t n = 1;
    for (const char c : line) {
        if (c == '\t') ++n;
    }
    return n;
}

std::string fixture_shapes() {
    return "# Shapes fixture\n"
           "\n"
           "### T01 — Alpha Merkle provenance verify\n"
           "- **Source:** `Anvil/standards/a.md`\n"
           "- **Existing component:** `include/cyber/alpha.hpp`\n"
           "- **Falsifiable adoption test:** a planted bug must be caught\n"
           "- **Rights/provenance:** quarantine\n"
           "- **Kind:** Established. **Effort:** S.\n"
           "\n"
           "### NH-03 · Beta context epoch\n"
           "- **Source:** `packages/core/src/ctx.ts`\n"
           "- **Existing component:** `include/cyber/beta.hpp`\n"
           "- **Adoption test:** exactly one message per change\n"
           "- **Rights/effort:** MBZ ledger row. **Effort M. Kind Established.**\n"
           "\n"
           "### A11 · Gamma quantum teleport\n"
           "- **Existing component:** `include/cyber/gamma.hpp`\n"
           "- **Falsifiable test:** fidelity must be one\n"
           "- **Effort:** L\n"
           "\n"
           "### S06 · Delta merkle ledger\n"
           "- **Existing component:** `include/cyber/alpha.hpp`\n"
           "- **Falsifiable adoption test:** tamper must fail\n"
           "\n"
           "### D-04 · Epsilon Lanczos eigensolver\n"
           "- **Existing component:** `include/cyber/eps.hpp`\n"
           "- **Falsifiable metric (TARGET):** relative error at most 1e-10\n"
           "\n"
           "| T07 | Benchmark regression gate | `include/cyber/zeta.hpp` | severity bands | "
           "`HARD_FAIL` must fail the gate |\n"
           "\n"
           "| R34-01 | `Makefile` `TEST_BINS` | Merge manifests | 24 / L10 | "
           "diff of extracted lists is empty |\n"
           "\n"
           "**S21 · Tessera EHD adjoint**\n"
           "- **Existing component:** `include/cyber/alpha.hpp`\n"
           "- **Falsifiable adoption test:** dot product identity must hold\n";
}

std::string fixture_dup(const std::string& id) {
    return "### " + id +
           " · Shared merkle provenance ledger\n"
           "- **Existing component:** `include/cyber/alpha.hpp`\n"
           "- **Falsifiable adoption test:** the record must verify\n";
}

std::vector<TransferCandidate> collect_real(const fs::path& root) {
    std::vector<fs::path> docs;
    const fs::path recon = root / "plans" / "recon";
    std::error_code ec;
    for (const fs::directory_entry& e : fs::directory_iterator(recon, ec)) {
        if (e.is_regular_file(ec) && e.path().extension() == ".md") docs.push_back(e.path());
    }
    std::sort(docs.begin(), docs.end());
    std::vector<TransferCandidate> all;
    for (const fs::path& d : docs) {
        std::vector<TransferCandidate> out;
        std::string err;
        if (!cyber::adopt::parse_recon_doc(d.string(), &out, &err)) continue;
        all.insert(all.end(), out.begin(), out.end());
    }
    cyber::adopt::resolve_and_classify(root.string(), &all);
    cyber::adopt::rank_candidates(&all);
    return all;
}

} // namespace

int main() {
    const std::string root = test_support::harness_root();
    setenv("CYBER_HARNESS_ROOT", root.c_str(), 1);

    const fs::path tmp = fs::temp_directory_path() / "cyber_adopt_test";
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp, ec);

    // 1. Every documented shape parses.
    {
        const fs::path doc = tmp / "shapes.md";
        write_file(doc, fixture_shapes());
        std::vector<TransferCandidate> out;
        std::string err;
        const bool ok = cyber::adopt::parse_recon_doc(doc.string(), &out, &err);
        check(ok, "shapes fixture parses: " + err);
        check(out.size() == 8, "shapes fixture yields 8 candidates (got " +
                                   std::to_string(out.size()) + ")");
        for (const char* id : {"T01", "NH-03", "A11", "S06", "D-04", "T07", "R34-01", "S21"}) {
            check(has_id(out, id), std::string("shape captured: ") + id);
        }
        const TransferCandidate* nh = find_id(out, "NH-03");
        check(nh != nullptr && nh->effort == "M", "combined Rights/effort cell yields effort M");
        check(nh != nullptr && nh->maturity == "Established",
              "combined Rights/kind cell yields maturity Established");
        check(nh != nullptr && nh->source_repo == "opencode",
              "source repo attributed from packages/ prefix");
        const TransferCandidate* t07 = find_id(out, "T07");
        check(t07 != nullptr && !t07->acceptance_test.empty(),
              "table-row acceptance test captured");
        check(t07 != nullptr && t07->target_component.find("include/cyber/zeta.hpp") !=
                                    std::string::npos,
              "table-row target path captured");
    }

    // 2. Malformed candidate row is a typed error.
    {
        const fs::path doc = tmp / "malformed.md";
        write_file(doc, "### NH- broken heading\n\n- **Effort:** S\n");
        std::vector<TransferCandidate> out;
        std::string err;
        const bool ok = cyber::adopt::parse_recon_doc(doc.string(), &out, &err);
        check(!ok, "malformed heading is rejected");
        check(err.rfind("NODATA:malformed-candidate:", 0) == 0,
              "malformed error is typed: " + err);
        check(out.empty(), "malformed parse leaves output untouched");
    }

    // 3. Empty document is an empty result with a reason.
    {
        const fs::path doc = tmp / "empty.md";
        write_file(doc, "# Nothing here\n\nJust prose, no candidate rows.\n");
        std::vector<TransferCandidate> out;
        std::string err;
        const bool ok = cyber::adopt::parse_recon_doc(doc.string(), &out, &err);
        check(ok, "empty document parses");
        check(out.empty(), "empty document yields no candidates");
        check(err == "NODATA:no-candidates", "empty document carries a reason: " + err);
    }

    // 4. Unreadable document.
    {
        std::vector<TransferCandidate> out;
        std::string err;
        const bool ok = cyber::adopt::parse_recon_doc((tmp / "absent.md").string(), &out, &err);
        check(!ok && err.rfind("NODATA:recon-unreadable:", 0) == 0,
              "missing document is a typed error: " + err);
    }

    // 5. Dedupe across two documents by normalized mechanism.
    {
        const fs::path d1 = tmp / "R90-a.md";
        const fs::path d2 = tmp / "R91-b.md";
        write_file(d1, fixture_dup("X01"));
        write_file(d2, fixture_dup("X02"));
        std::vector<TransferCandidate> all;
        std::string err;
        std::vector<TransferCandidate> a;
        std::vector<TransferCandidate> b;
        cyber::adopt::parse_recon_doc(d1.string(), &a, &err);
        cyber::adopt::parse_recon_doc(d2.string(), &b, &err);
        all.insert(all.end(), a.begin(), a.end());
        all.insert(all.end(), b.begin(), b.end());
        cyber::adopt::rank_candidates(&all);
        check(all.size() == 1, "two docs with the same mechanism dedupe to one");
        check(!all.empty() && all[0].source_recon == "R90,R91",
              "deduped candidate records both recons: " +
                  (all.empty() ? std::string() : all[0].source_recon));
    }

    // 6. Classification: already-implemented vs missing vs typed NODATA.
    {
        const fs::path repo = tmp / "repo";
        fs::create_directories(repo / "include" / "cyber", ec);
        write_file(repo / "include" / "cyber" / "alpha.hpp",
                   "// merkle provenance verify\nstruct Alpha {};\n");
        write_file(repo / "include" / "cyber" / "gamma.hpp", "struct Gamma {};\n");

        auto make = [](const std::string& mechanism, const std::string& target,
                       const std::string& acceptance) {
            TransferCandidate c;
            c.id = "X";
            c.source_recon = "R01";
            c.source_repo = "fixture";
            c.mechanism = mechanism;
            c.target_component = target;
            c.acceptance_test = acceptance;
            return c;
        };
        std::vector<TransferCandidate> v;
        v.push_back(make("Merkle provenance verify", "include/cyber/alpha.hpp", "must verify"));
        v.push_back(make("Quantum teleport", "include/cyber/gamma.hpp", "must teleport"));
        v.push_back(make("Merkle provenance verify", "include/cyber/absent.hpp", "must verify"));
        v.push_back(make("Merkle provenance verify", "include/cyber/alpha.hpp", ""));
        cyber::adopt::resolve_and_classify(repo.string(), &v);
        check(v[0].status == "already-implemented",
              "matching mechanism words classify already-implemented: " + v[0].status);
        check(v[1].status == "missing", "unmatched mechanism classifies missing: " + v[1].status);
        check(v[2].status == "NODATA:component-unresolved",
              "absent target is component-unresolved: " + v[2].status);
        check(v[3].status == "NODATA:no-acceptance-test",
              "empty acceptance test is typed NODATA: " + v[3].status);
    }

    // 7. Ranking orders by value class, deterministically.
    {
        auto make = [](const std::string& id, const std::string& mechanism) {
            TransferCandidate c;
            c.id = id;
            c.source_recon = "R01";
            c.source_repo = "fixture";
            c.mechanism = mechanism;
            c.target_component = "include/cyber/alpha.hpp";
            c.acceptance_test = "must hold";
            c.effort = "M";
            c.status = "missing";
            return c;
        };
        std::vector<TransferCandidate> v;
        v.push_back(make("U1", "Cockpit dashboard view"));
        v.push_back(make("M1", "Storage cache compression"));
        v.push_back(make("P1", "AVX2 benchmark throughput"));
        v.push_back(make("V1", "Merkle provenance verification"));
        cyber::adopt::rank_candidates(&v);
        check(v.size() == 4 && v[0].id == "V1" && v[1].id == "P1" && v[2].id == "M1" &&
                  v[3].id == "U1",
              "ranking is verification > performance > memory > UX");

        std::vector<TransferCandidate> again;
        again.push_back(make("U1", "Cockpit dashboard view"));
        again.push_back(make("M1", "Storage cache compression"));
        again.push_back(make("P1", "AVX2 benchmark throughput"));
        again.push_back(make("V1", "Merkle provenance verification"));
        cyber::adopt::rank_candidates(&again);
        bool same = again.size() == v.size();
        for (std::size_t i = 0; same && i < v.size(); ++i) same = again[i].id == v[i].id;
        check(same, "ranking is deterministic");
    }

    // 8. TSV has the nine goals.tsv columns and real tooling.
    {
        TransferCandidate c;
        c.id = "T99";
        c.source_recon = "R99";
        c.source_repo = "fixture";
        c.mechanism = "Capability registry";
        c.target_component = "include/cyber/capability.hpp";
        c.acceptance_test = "registry must resolve";
        c.effort = "S";
        const std::string tsv = cyber::adopt::to_tsv({c}, 1);
        check(!tsv.empty() && tsv.back() == '\n', "TSV row is newline terminated");
        const std::string line = tsv.substr(0, tsv.find('\n'));
        check(count_columns(line) == 9, "TSV row has 9 goals.tsv columns");
        std::vector<std::string> cols;
        std::string cur;
        for (const char ch : line) {
            if (ch == '\t') {
                cols.push_back(cur);
                cur.clear();
            } else {
                cur.push_back(ch);
            }
        }
        cols.push_back(cur);
        check(cols.size() == 9 && cols[0] == "adopt:r99-T99", "goal id is derived and stable");
        check(cols.size() == 9 && cols[3] == "include/cyber/capability.hpp",
              "target file is the resolved component");
        check(cols.size() == 9 && cols[6].find("-fsyntax-only") != std::string::npos,
              "compile command is the standard syntax check");
        check(cols.size() == 9 && cols[7].rfind("build/test_", 0) == 0,
              "test command is a registered test binary: " +
                  (cols.size() == 9 ? cols[7] : std::string()));
        check(cols.size() == 9 && cols[8] == "NODATA:no-registered-bench",
              "bench is typed NODATA when no bench symbol is registered");
        check(cols.size() == 9 && cols[1] != "NODATA:plane-unmapped",
              "plane is mapped from the owning directory");
    }

    // 9. Real recon run: counts by status and the top 10.
    {
        const std::vector<TransferCandidate> ranked = collect_real(fs::path(root));
        check(!ranked.empty(), "real recon corpus yields ranked candidates");
        std::map<std::string, int> counts;
        for (const TransferCandidate& c : ranked) ++counts[c.status];
        std::printf("real recon: %zu ranked candidates\n", ranked.size());
        for (const auto& [status, n] : counts) {
            std::printf("  status %-28s %d\n", status.c_str(), n);
        }
        std::printf("top 10:\n");
        for (std::size_t i = 0; i < ranked.size() && i < 10; ++i) {
            const TransferCandidate& c = ranked[i];
            std::printf("  %2zu. %-6s [%-24s] %-4s %s | %s\n", i + 1, c.id.c_str(),
                        c.status.c_str(), c.source_recon.c_str(), c.effort.c_str(),
                        c.mechanism.substr(0, 80).c_str());
        }
        bool resolved = false;
        for (const TransferCandidate& c : ranked) {
            if (c.status == "already-implemented" || c.status == "partial" ||
                c.status == "missing") {
                resolved = true;
                break;
            }
        }
        check(resolved, "real run resolves at least one component");

        // Determinism over the real corpus.
        const std::vector<TransferCandidate> again = collect_real(fs::path(root));
        bool same = again.size() == ranked.size();
        for (std::size_t i = 0; same && i < ranked.size(); ++i) {
            same = again[i].id == ranked[i].id && again[i].status == ranked[i].status &&
                   again[i].source_recon == ranked[i].source_recon;
        }
        check(same, "real corpus ranking is deterministic");
        check(cyber::adopt::to_tsv(ranked, 20) == cyber::adopt::to_tsv(again, 20),
              "real corpus TSV serialization is deterministic");
    }

    // 10. Adoption gate: a persisted 64-hex receipt bound to the exact binary.
    {
        const fs::path dir = tmp / "adoption_receipts";
        fs::create_directories(dir, ec);
        const std::string binary_a(64, 'a');
        const std::string binary_b(64, 'b');

        // Missing receipt.
        {
            const auto v = cyber::adopt::check_adoption(dir.string(), "cap.alpha", binary_a);
            check(!v.accepted, "adoption without a receipt is refused");
            check(v.reason == "NODATA:receipt-missing",
                  "missing receipt is typed: " + v.reason);
        }

        // Valid receipt for the exact binary.
        {
            std::string err;
            const bool ok = cyber::adopt::persist_adoption_receipt(
                dir.string(), {"cap.alpha", binary_a, std::string(64, 'c')}, &err);
            check(ok, "a valid receipt persists: " + err);
            const auto v = cyber::adopt::check_adoption(dir.string(), "cap.alpha", binary_a);
            check(v.accepted, "a receipt for the exact binary is accepted: " + v.reason);
        }

        // Receipt bound to another binary.
        {
            const auto v = cyber::adopt::check_adoption(dir.string(), "cap.alpha", binary_b);
            check(!v.accepted, "a receipt for another binary is refused");
            check(v.reason == "RED:receipt-binary-sha-mismatch",
                  "binary mismatch is typed: " + v.reason);
        }

        // Non-hex receipt.
        {
            std::string err;
            cyber::adopt::persist_adoption_receipt(
                dir.string(), {"cap.beta", binary_a, "not-a-64-hex-receipt"}, &err);
            const auto v = cyber::adopt::check_adoption(dir.string(), "cap.beta", binary_a);
            check(!v.accepted && v.reason == "RED:receipt-not-hex",
                  "a non-hex receipt is typed: " + v.reason);
        }

        // Receipt naming a different capability: the file sits at cap.delta's
        // path but its body names cap.gamma.
        {
            std::ofstream out(dir / "cap.delta.receipt", std::ios::binary | std::ios::trunc);
            out << "capability_id=cap.gamma\n"
                << "binary_sha=" << binary_a << "\n"
                << "receipt_sha=" << std::string(64, 'd') << "\n";
            out.close();
            const auto v = cyber::adopt::check_adoption(dir.string(), "cap.delta", binary_a);
            check(!v.accepted && v.reason == "RED:receipt-capability-mismatch",
                  "capability mismatch is typed: " + v.reason);
        }

        // An unmeasured binary SHA is never a pass.
        {
            const auto v = cyber::adopt::check_adoption(dir.string(), "cap.alpha", "short");
            check(!v.accepted && v.reason == "NODATA:binary-sha-unmeasured",
                  "a short binary sha is NODATA: " + v.reason);
        }
    }

    // 11. compile_command extension behavior through public to_tsv.
    {
        const fs::path ext_root = tmp / "ext_repo";
        fs::create_directories(ext_root / "include" / "cyber", ec);
        fs::create_directories(ext_root / "src" / "control", ec);
        fs::create_directories(ext_root / "docs", ec);
        const std::vector<std::string> header_files = {
            "include/cyber/sample.hpp", "include/cyber/sample.h",
            "include/cyber/sample.hxx"};
        const std::vector<std::string> source_files = {
            "src/control/sample.cpp", "src/control/sample.cc",
            "src/control/sample.cxx"};
        const std::string other_file = "docs/sample.md";
        for (const std::string& file : header_files) {
            write_file(ext_root / file, "// header\n");
        }
        for (const std::string& file : source_files) {
            write_file(ext_root / file, "// source\n");
        }
        write_file(ext_root / other_file, "// doc\n");

        const std::string base =
            "g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off "
            "-Wall -Wextra -Werror -fPIC -Iinclude -fsyntax-only ";
        auto tsv_columns = [&](const std::string& file) {
            TransferCandidate c;
            c.id = "C01";
            c.source_recon = "R01";
            c.source_repo = "fixture";
            c.mechanism = "Compile command extension routing";
            c.target_component = file;
            c.acceptance_test = "compile command must match extension";
            c.effort = "S";
            setenv("CYBER_HARNESS_ROOT", ext_root.c_str(), 1);
            const std::string tsv = cyber::adopt::to_tsv({c}, 1);
            setenv("CYBER_HARNESS_ROOT", root.c_str(), 1);
            const std::string line = tsv.substr(0, tsv.find('\n'));
            std::vector<std::string> cols;
            std::string cur;
            for (const char ch : line) {
                if (ch == '\t') {
                    cols.push_back(cur);
                    cur.clear();
                } else {
                    cur.push_back(ch);
                }
            }
            cols.push_back(cur);
            return cols;
        };

        for (const std::string& file : header_files) {
            const std::vector<std::string> cols = tsv_columns(file);
            check(cols.size() == 9 && cols[3] == file,
                  "compile_command header resolves target: " + file);
            check(cols.size() == 9 && cols[6] == base + "-x c++-header " + file,
                  "compile_command header exact command: " + file +
                      " [" + (cols.size() == 9 ? cols[6] : std::string()) + "]");
        }
        for (const std::string& file : source_files) {
            const std::vector<std::string> cols = tsv_columns(file);
            check(cols.size() == 9 && cols[3] == file,
                  "compile_command source resolves target: " + file);
            check(cols.size() == 9 && cols[6] == base + file,
                  "compile_command source exact command: " + file +
                      " [" + (cols.size() == 9 ? cols[6] : std::string()) + "]");
        }
        {
            const std::vector<std::string> cols = tsv_columns(other_file);
            check(cols.size() == 9 && cols[3] == other_file,
                  "compile_command non-cpp resolves target: " + other_file);
            check(cols.size() == 9 && cols[6] == "NODATA:not-cpp:" + other_file,
                  "compile_command non-cpp typed NODATA fallback: " + other_file +
                      " [" + (cols.size() == 9 ? cols[6] : std::string()) + "]");
        }
    }

    fs::remove_all(tmp, ec);
    std::printf("%s (%d failure%s)\n", failures == 0 ? "PASS" : "FAIL", failures,
                failures == 1 ? "" : "s");
    return failures == 0 ? 0 : 1;
}
