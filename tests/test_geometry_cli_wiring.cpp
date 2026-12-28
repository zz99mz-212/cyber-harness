/* Standalone wiring tests for `cyber geometry ...` (Plan 47 / R58).
 *
 * Build (no build-file edits; links the shipped shared library):
 *   g++ -std=c++23 -O2 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror \
 *       -fPIC -Iinclude tests/test_geometry_cli_wiring.cpp \
 *       src/cli/frontier_surface_cmds.cpp src/cognitive/dimensionality_geometry.cpp \
 *       src/metrology/experiment_validation.cpp \
 *       -Lbuild -Wl,-rpath,"$PWD/build" -lcyber_harness \
 *       -o <scratch>/test_geometry_cli
 * (experiment_validation.cpp satisfies frontier_surface_cmds' validate symbols
 * when the shared library predates that module; a rebuilt library needs neither.)
 *
 * Exercises cmd_frontier_surface() on synthetic matrix files: summary,
 * subspace principal angles, bivector (operator + k=12 forensic lens),
 * holonomy open/closed, causal cone, DOF budget, help text, --out artifact
 * and fail-closed NODATA on missing/NaN/invalid inputs.
 */

#include "cyber/frontier_surface_cmds.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include <unistd.h>

namespace fs = std::filesystem;

namespace {

int g_checks = 0;
int g_fail = 0;

#define CHECK(cond)                                                           \
    do {                                                                      \
        ++g_checks;                                                           \
        if (!(cond)) {                                                        \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++g_fail;                                                         \
        }                                                                     \
    } while (0)

struct RunResult {
    int rc = -1;
    bool handled = false;
    std::string out;
};

RunResult run_geometry(const std::string& sub, std::vector<std::string> extra) {
    std::vector<std::string> args = {"cyber", "geometry"};
    if (!sub.empty()) args.push_back(sub);
    for (const auto& e : extra) args.push_back(e);
    std::vector<char*> argv;
    argv.reserve(args.size());
    for (auto& a : args) argv.push_back(a.data());

    std::ostringstream captured;
    std::streambuf* old = std::cout.rdbuf(captured.rdbuf());
    bool handled = false;
    const int rc = cyber::cli::cmd_frontier_surface(
        static_cast<int>(argv.size()), argv.data(), &handled);
    std::cout.rdbuf(old);

    RunResult r;
    r.rc = rc;
    r.handled = handled;
    r.out = captured.str();
    return r;
}

void write_text(const fs::path& p, const std::string& text) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out << text;
}

bool has(const std::string& s, const std::string& needle) {
    return s.find(needle) != std::string::npos;
}

bool extract_number(const std::string& json, const std::string& key, double& value) {
    const std::string needle = "\"" + key + "\":";
    const size_t pos = json.find(needle);
    if (pos == std::string::npos) return false;
    const char* start = json.c_str() + pos + needle.size();
    char* end = nullptr;
    const double v = std::strtod(start, &end);
    if (end == start || !std::isfinite(v)) return false;
    value = v;
    return true;
}

std::string matrix_text(size_t rows, size_t cols, const std::vector<double>& data) {
    std::ostringstream os;
    for (size_t r = 0; r < rows; ++r) {
        for (size_t c = 0; c < cols; ++c) {
            if (c) os << ",";
            os << data[r * cols + c];
        }
        os << "\n";
    }
    return os.str();
}

} // namespace

int main() {
    const fs::path dir = fs::temp_directory_path() /
                         ("geometry_cli_wiring_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    /* Help text states the honesty note. */
    {
        const RunResult help = run_geometry("help", {});
        CHECK(help.handled && help.rc == 0);
        CHECK(has(help.out, "not"));
        CHECK(has(help.out, "physical spacetime"));
        CHECK(has(help.out, "66"));
        const RunResult bare = run_geometry("", {});
        CHECK(bare.handled && bare.rc == 0 && has(bare.out, "cyber geometry"));
    }

    /* 1. Spectral summary on a rank-4 matrix in 8D. */
    const fs::path summary_path = dir / "summary.csv";
    {
        const size_t n = 32, d = 8;
        std::vector<double> x(n * d, 0.0);
        const double pi = 3.14159265358979323846;
        for (size_t i = 0; i < n; ++i) {
            const double t = (static_cast<double>(i) + 0.5) / static_cast<double>(n);
            for (size_t j = 0; j < 4; ++j) {
                x[i * d + j] = std::cos(2.0 * pi * static_cast<double>(j + 1) * t);
            }
        }
        write_text(summary_path, matrix_text(n, d, x));
    }
    {
        const RunResult r = run_geometry(
            "summary", {"--in", summary_path.string(), "--rows", "32", "--cols", "8",
                        "--k", "4", "--json"});
        CHECK(r.handled && r.rc == 0);
        CHECK(has(r.out, "\"ok\":true"));
        CHECK(has(r.out, "\"rank\":4"));
        double er = 0, sr = 0, pr = 0, ee = 0, res = 0;
        CHECK(extract_number(r.out, "effective_rank", er) && er > 3.5 && er <= 4.0001);
        CHECK(extract_number(r.out, "stable_rank", sr) && sr > 2.0);
        CHECK(extract_number(r.out, "participation_ratio", pr) && pr > 2.0);
        CHECK(extract_number(r.out, "explained_energy", ee) && ee > 0.999);
        CHECK(extract_number(r.out, "projection_residual", res) && res < 0.001);

        const RunResult text = run_geometry("summary", {"--in", summary_path.string()});
        CHECK(text.handled && text.rc == 0);
        CHECK(has(text.out, "effective_rank=") && has(text.out, "stable_rank=") &&
              has(text.out, "participation_ratio=") && has(text.out, "rank="));
    }

    /* 2. Subspace principal angles (horizontal and vertical layouts). */
    const fs::path subspace_h = dir / "subspace_h.txt";
    {
        const double theta = 0.4;
        const double c = std::cos(theta), s = std::sin(theta);
        /* d=4 rows, cols=2k=4: Q1 = [e0,e1], Q2 = [c e0 + s e2, e1]. */
        const std::vector<double> m = {
            1.0, 0.0, c,   0.0,
            0.0, 1.0, 0.0, 1.0,
            0.0, 0.0, s,   0.0,
            0.0, 0.0, 0.0, 0.0,
        };
        write_text(subspace_h, matrix_text(4, 4, m));
    }
    {
        const RunResult r = run_geometry(
            "subspace", {"--in", subspace_h.string(), "--rows", "4", "--cols", "4",
                         "--k", "2", "--json"});
        CHECK(r.handled && r.rc == 0);
        double ang = 0.0;
        CHECK(extract_number(r.out, "max_principal_angle", ang) &&
              std::fabs(ang - 0.4) < 1e-6);
        CHECK(has(r.out, "\"k\":2"));
        CHECK(has(r.out, "\"grassmann_distance\""));
        CHECK(has(r.out, "\"projection_residual\""));
        CHECK(has(r.out, "\"explained_energy\""));
    }
    const fs::path subspace_v = dir / "subspace_v.txt";
    {
        const double theta = 0.4;
        const double c = std::cos(theta), s = std::sin(theta);
        /* rows=2d=8, cols=k=2: Q1 stacked above Q2. */
        const std::vector<double> m = {
            1.0, 0.0,
            0.0, 1.0,
            0.0, 0.0,
            0.0, 0.0,
            c,   0.0,
            0.0, 1.0,
            s,   0.0,
            0.0, 0.0,
        };
        write_text(subspace_v, matrix_text(8, 2, m));
    }
    {
        const RunResult r = run_geometry(
            "subspace", {"--in", subspace_v.string(), "--k", "2", "--json"});
        CHECK(r.handled && r.rc == 0);
        double ang = 0.0;
        CHECK(extract_number(r.out, "max_principal_angle", ang) &&
              std::fabs(ang - 0.4) < 1e-6);
        CHECK(has(r.out, "\"layout\":\"vertical\""));
    }

    /* 3. Bivector: 12x12 operator gives C(12,2)=66 plane energies + residuals. */
    const fs::path biv12 = dir / "biv12.txt";
    {
        std::vector<double> a(12 * 12, 0.0);
        a[0 * 12 + 1] = 1.0;
        a[1 * 12 + 0] = -1.0;
        a[2 * 12 + 3] = 0.5;
        a[3 * 12 + 2] = -0.5;
        write_text(biv12, matrix_text(12, 12, a));
    }
    {
        const RunResult r = run_geometry(
            "bivector", {"--in", biv12.string(), "--rows", "12", "--cols", "12",
                         "--json"});
        CHECK(r.handled && r.rc == 0);
        double planes = 0.0, res = 0.0, ee = 0.0;
        CHECK(extract_number(r.out, "k", planes) && planes == 12.0);
        CHECK(extract_number(r.out, "planes", planes) && planes == 66.0);
        CHECK(extract_number(r.out, "projection_residual", res) && res == 0.0);
        CHECK(extract_number(r.out, "explained_energy", ee) && ee == 1.0);
        CHECK(has(r.out, "\"plane_energies\":[2.000000000"));
        CHECK(has(r.out, "\"skew_fraction\""));

        const RunResult text = run_geometry(
            "bivector", {"--in", biv12.string(), "--k", "12"});
        CHECK(text.handled && text.rc == 0);
        CHECK(has(text.out, "planes=66"));
        CHECK(has(text.out, "not physical spacetime"));
    }
    /* Forensic top-k bivector via --in X --op A. */
    const fs::path x12 = dir / "x12.txt";
    {
        const size_t n = 48, d = 12;
        std::vector<double> x(n * d, 0.0);
        const double pi = 3.14159265358979323846;
        for (size_t i = 0; i < n; ++i) {
            const double t = (static_cast<double>(i) + 0.5) / static_cast<double>(n);
            for (size_t j = 0; j < d; ++j) {
                /* deterministic full-rank data with decaying spectral energy */
                x[i * d + j] =
                    (1.0 / (static_cast<double>(j) + 1.0)) *
                    std::cos(2.0 * pi * static_cast<double>(j + 1) * t + 0.1 * j);
            }
        }
        write_text(x12, matrix_text(n, d, x));
    }
    {
        const RunResult r = run_geometry(
            "bivector", {"--in", x12.string(), "--op", biv12.string(), "--json"});
        CHECK(r.handled && r.rc == 0);
        double planes = 0.0, ee = 0.0, res = 0.0, ores = 0.0;
        CHECK(extract_number(r.out, "planes", planes) && planes == 66.0);
        CHECK(extract_number(r.out, "explained_energy", ee) && ee > 0.0 && ee <= 1.0);
        CHECK(extract_number(r.out, "projection_residual", res) && res >= 0.0);
        CHECK(extract_number(r.out, "operator_residual", ores) && ores >= 0.0);
        CHECK(has(r.out, "\"mode\":\"forensic_top_k\""));
    }

    /* 4. Holonomy: 2 layers, open rotation recovers angle, closed collapses to 0. */
    const fs::path holo_path = dir / "holonomy.txt";
    {
        const double phi = 0.5;
        const double c = std::cos(phi), s = std::sin(phi);
        /* d=4 rows, cols=L*k=2*2=4; layer0=[e0,e1], layer1=[e0,e1]*Rot(phi). */
        const std::vector<double> m = {
            1.0, 0.0, c,   -s,
            0.0, 1.0, s,    c,
            0.0, 0.0, 0.0, 0.0,
            0.0, 0.0, 0.0, 0.0,
        };
        write_text(holo_path, matrix_text(4, 4, m));
    }
    {
        const RunResult open = run_geometry(
            "holonomy", {"--in", holo_path.string(), "--k", "2", "--open", "--json"});
        CHECK(open.handled && open.rc == 0);
        double angle = -1.0;
        CHECK(extract_number(open.out, "holonomy_angle", angle) &&
              std::fabs(angle - 0.5) < 1e-6);
        CHECK(has(open.out, "\"closed_loop\":false"));
        CHECK(extract_number(open.out, "layers", angle) && angle == 2.0);

        const RunResult closed = run_geometry(
            "holonomy", {"--in", holo_path.string(), "--k", "2", "--json"});
        CHECK(closed.handled && closed.rc == 0);
        double cangle = 1.0;
        CHECK(extract_number(closed.out, "holonomy_angle", cangle) &&
              std::fabs(cangle) < 1e-6);
        CHECK(has(closed.out, "\"closed_loop\":true"));
    }

    /* 5. Causal cone. */
    const fs::path cone_path = dir / "cone.txt";
    {
        std::vector<double> adj(5 * 5, 0.0);
        adj[0 * 5 + 1] = 1.0;
        adj[1 * 5 + 2] = 1.0;
        adj[2 * 5 + 0] = 1.0;
        adj[3 * 5 + 4] = 1.0;
        write_text(cone_path, matrix_text(5, 5, adj));
    }
    {
        const RunResult r0 = run_geometry(
            "cone", {"--in", cone_path.string(), "--seed", "0", "--json"});
        CHECK(r0.handled && r0.rc == 0);
        double count = 0.0;
        CHECK(extract_number(r0.out, "reachable_count", count) && count == 3.0);
        CHECK(has(r0.out, "\"reachable\":[1.000000000,1.000000000,1.000000000,0.000000000,0.000000000]"));
        const RunResult r3 = run_geometry(
            "cone", {"--in", cone_path.string(), "--seed", "3", "--json"});
        CHECK(r3.handled && r3.rc == 0);
        CHECK(extract_number(r3.out, "reachable_count", count) && count == 2.0);
    }

    /* 6. DOF budget: --op readout and stacked --split layouts. */
    const fs::path dof_x = dir / "dof_x.txt";
    const fs::path dof_w = dir / "dof_w.txt";
    const fs::path dof_stacked = dir / "dof_stacked.txt";
    {
        const std::vector<double> x = {-1.0, -1.0, 1.0, 1.0,
                                       -1.0, 1.0,  1.0, -1.0};
        const std::vector<double> w = {1.0, 0.0};
        write_text(dof_x, matrix_text(4, 2, x));
        write_text(dof_w, matrix_text(1, 2, w));
        std::vector<double> stacked = x;
        stacked.insert(stacked.end(), w.begin(), w.end());
        write_text(dof_stacked, matrix_text(5, 2, stacked));
    }
    {
        const RunResult r = run_geometry(
            "dof", {"--in", dof_x.string(), "--op", dof_w.string(), "--json"});
        CHECK(r.handled && r.rc == 0);
        double af = 0.0, gf = 0.0;
        CHECK(extract_number(r.out, "active_dim", af) && af == 1.0);
        CHECK(extract_number(r.out, "active_fraction", af) && std::fabs(af - 0.5) < 1e-9);
        CHECK(extract_number(r.out, "gauge_fraction", gf) && std::fabs(gf - 0.5) < 1e-9);
        CHECK(extract_number(r.out, "explained_energy", af) && std::fabs(af - 0.5) < 1e-9);
        CHECK(extract_number(r.out, "projection_residual", gf) && std::fabs(gf - 0.5) < 1e-9);

        const RunResult stacked = run_geometry(
            "dof", {"--in", dof_stacked.string(), "--split", "4", "--json"});
        CHECK(stacked.handled && stacked.rc == 0);
        CHECK(extract_number(stacked.out, "active_fraction", af) &&
              std::fabs(af - 0.5) < 1e-9);
        CHECK(extract_number(stacked.out, "samples", af) && af == 4.0);
    }

    /* 7. --out writes the exact payload; text mode works too. */
    const fs::path out_path = dir / "summary_out.json";
    {
        const RunResult r = run_geometry(
            "summary", {"--in", summary_path.string(), "--k", "4", "--json",
                        "--out", out_path.string()});
        CHECK(r.handled && r.rc == 0);
        std::ifstream in(out_path, std::ios::binary);
        const std::string written{std::istreambuf_iterator<char>(in),
                                  std::istreambuf_iterator<char>()};
        CHECK(!written.empty());
        CHECK(written == r.out);
    }

    /* 8. Fail-closed typed NODATA cases. */
    {
        const RunResult missing = run_geometry(
            "summary", {"--in", (dir / "absent.txt").string(), "--json"});
        CHECK(missing.handled && missing.rc == 1);
        CHECK(has(missing.out, "\"ok\":false"));
        CHECK(has(missing.out, "NODATA:input-file-unreadable"));

        const RunResult no_in = run_geometry("summary", {"--json"});
        CHECK(no_in.handled && no_in.rc == 1);
        CHECK(has(no_in.out, "NODATA:input-path-missing"));

        const fs::path nan_path = dir / "nan.txt";
        write_text(nan_path, "1,2\nnan,4\n");
        const RunResult nan = run_geometry(
            "summary", {"--in", nan_path.string(), "--json"});
        CHECK(nan.handled && nan.rc == 1);
        CHECK(has(nan.out, "NODATA:non-finite-input"));

        const fs::path bad_path = dir / "bad.txt";
        write_text(bad_path, "1,2\n3,oops\n");
        const RunResult bad = run_geometry(
            "summary", {"--in", bad_path.string(), "--json"});
        CHECK(bad.handled && bad.rc == 1);
        CHECK(has(bad.out, "NODATA:invalid-number"));

        const RunResult mismatch = run_geometry(
            "summary", {"--in", summary_path.string(), "--rows", "99", "--json"});
        CHECK(mismatch.handled && mismatch.rc == 1);
        CHECK(has(mismatch.out, "NODATA:shape-mismatch:rows"));

        const RunResult bad_sub = run_geometry("nope", {"--json"});
        CHECK(bad_sub.handled && bad_sub.rc == 2);
        CHECK(has(bad_sub.out, "unknown subcommand"));
    }

    fs::remove_all(dir, ec);
    std::printf("%s: %d checks, %d failures\n",
                g_fail == 0 ? "PASS" : "FAIL", g_checks, g_fail);
    return g_fail == 0 ? 0 : 1;
}
