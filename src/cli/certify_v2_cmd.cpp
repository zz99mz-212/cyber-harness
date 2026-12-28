/*
 * certify_v2_cmd.cpp - `cyber certify-v2` operator surface.
 *
 * Thin argument parser over cyber::metrology::run_certify_v2: it owns no gate
 * logic and no verdict of its own. Exit 0 only when the runner certified
 * 24/24 PASS with 0 FAIL and 0 NODATA; every other outcome is exit 1.
 *
 * Dispatch hook (src/surfaces/cyber_cli.cpp, registered by the parent):
 *     if (cmd == "certify-v2") return cyber::metrology::cli_main(argc, argv);
 */

#include "cyber/certify_v2.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <string_view>
#include <system_error>

namespace fs = std::filesystem;

namespace cyber::metrology {
namespace {

void print_usage(std::FILE* out) {
    std::fputs(
        "Usage: cyber certify-v2 [--receipt <path>] [--repo <dir>] [--head-epoch <s>]\n"
        "                        [--no-fresh-head] [--json]\n"
        "\n"
        "Runs the 24 Plan 31 gates (G01-G14 `certify-v1`, G15-G24 live bars) and\n"
        "certifies only on 24/24 PASS, 0 FAIL, 0 NODATA. The JSON receipt is\n"
        "written by the L5 judge plane (producer_plane=L5_JUDGE).\n",
        out);
}

}  // namespace

int cli_main(int argc, char** argv) {
    CertifyV2Options options;
    std::string repo = ".";
    bool json = false;
    bool receipt_explicit = false;
    std::string receipt_path;

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--receipt" && i + 1 < argc) {
            receipt_path = argv[++i];
            receipt_explicit = true;
        } else if (arg == "--repo" && i + 1 < argc) {
            repo = argv[++i];
        } else if (arg == "--head-epoch" && i + 1 < argc) {
            char* end = nullptr;
            const long long value = std::strtoll(argv[++i], &end, 10);
            if (end == argv[i] || value < 0) {
                std::fprintf(stderr, "certify-v2: bad --head-epoch %s\n", argv[i]);
                return 1;
            }
            options.head_epoch_s = static_cast<std::int64_t>(value);
        } else if (arg == "--no-fresh-head") {
            options.require_fresh_head = false;
        } else if (arg == "--json") {
            json = true;
        } else if (arg == "--proposer" || arg == "--prebuilt" || arg == "--reuse-artifact" ||
                   arg == "--skip-build") {
            /* REQ-31-64: no synthetic substitution, no prebuilt artifact reuse. */
            std::fprintf(stderr,
                         "certify-v2: %s is not accepted (a real run is required)\n",
                         std::string(arg).c_str());
            return 1;
        } else if (arg == "--help" || arg == "-h") {
            print_usage(stdout);
            return 0;
        } else {
            std::fprintf(stderr, "certify-v2: unknown argument %s\n", std::string(arg).c_str());
            print_usage(stderr);
            return 1;
        }
    }

    /* Fresh-HEAD (CW_31_50): resolve HEAD unless the operator pinned it. */
    if (options.require_fresh_head && options.head_epoch_s == 0) {
        options.head_epoch_s = head_commit_epoch(repo);
    }

    if (!receipt_explicit) {
        receipt_path = (fs::path(repo) / ".cyber" / "certify-v2" / "receipt.json").string();
    }
    if (!receipt_path.empty()) {
        std::error_code ec;
        const fs::path parent = fs::path(receipt_path).parent_path();
        if (!parent.empty()) fs::create_directories(parent, ec);
        if (ec) {
            std::fprintf(stderr, "certify-v2: cannot create %s: %s\n", parent.string().c_str(),
                         ec.message().c_str());
            return 1;
        }
        options.receipt_out_path = receipt_path;
    }

    const CertifyV2Report report = run_certify_v2(options);
    std::fputs(json ? report.json.c_str() : report.text.c_str(), stdout);
    if (!options.receipt_out_path.empty()) {
        if (report.receipt_written) {
            std::fprintf(stderr, "certify-v2: receipt -> %s\n",
                         options.receipt_out_path.c_str());
        } else {
            std::fprintf(stderr, "certify-v2: NODATA:receipt-not-written %s\n",
                         options.receipt_out_path.c_str());
        }
    }
    return report.exit_code;
}

}  // namespace cyber::metrology
