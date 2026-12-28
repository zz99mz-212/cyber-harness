/*
 * plan19_workspace_bench.cpp - bounded real-fixture workspace index driver
 * for Plan 19 residual bars.  Prints production counts and the content digest
 * over an arbitrary root/limits so determinism and crash-resume can be
 * measured on a real workspace subset (not only the unit fixture).
 *
 * Build (private):
 *   g++ -std=c++23 -O2 -fno-fast-math -ffp-contract=off -Wall -Wextra -Werror \
 *       -fPIC -Iinclude scripts/verify/plan19_workspace_bench.cpp \
 *       -L/tmp/opencode/w13_plan19b/lib -lcyber_harness \
 *       -Wl,-rpath,/tmp/opencode/w13_plan19b/lib -ldl -lpthread -lssl -lcrypto \
 *       -lsqlite3 -lz3 -lz -o /tmp/opencode/w13_plan19b/plan19_workspace_bench
 */

#include "cyber/workspace_index.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "usage: plan19_workspace_bench <root> <db> [max_files] "
                     "[max_seconds] [max_bytes] [digest_file]\n";
        return 2;
    }
    const std::string root = argv[1];
    const std::string db = argv[2];
    cyber::workspace::IndexLimits limits;
    if (argc > 3 && std::string(argv[3]) != "-" && std::string(argv[3]) != "0") {
        limits.max_files = static_cast<std::size_t>(std::stoull(argv[3]));
    }
    if (argc > 4 && std::string(argv[4]) != "-" && std::string(argv[4]) != "0") {
        limits.max_seconds = std::stod(argv[4]);
    }
    if (argc > 5 && std::string(argv[5]) != "-" && std::string(argv[5]) != "0") {
        limits.max_bytes = std::stoull(argv[5]);
    }
    const std::string digest_file = argc > 6 ? argv[6] : std::string();

    ::setenv("CYBER_LSP_DISABLE", "1", 1);
    try {
        cyber::workspace::WorkspaceIndexer idx(db);
        const cyber::workspace::IndexResult r = idx.index(root, limits);
        const std::string digest = idx.digest();
        if (!digest_file.empty()) {
            std::ofstream out(digest_file, std::ios::binary | std::ios::trunc);
            out << digest << "\n";
        }
        std::cout << "BENCH root=" << root << " db=" << db
                  << " repos_seen=" << r.repos_seen
                  << " repos_indexed=" << r.repos_indexed
                  << " files_seen=" << r.files_seen
                  << " files_indexed=" << r.files_indexed
                  << " files_skipped=" << r.files_skipped
                  << " symbols=" << r.symbols
                  << " edges=" << r.edges
                  << " proposals=" << r.proposals
                  << " nodata=" << r.nodata
                  << " truncated=" << (r.truncated ? "true" : "false")
                  << " reason=" << (r.reason.empty() ? "none" : r.reason)
                  << " digest=" << digest << "\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "BENCH_ERROR " << e.what() << "\n";
        return 1;
    }
}
