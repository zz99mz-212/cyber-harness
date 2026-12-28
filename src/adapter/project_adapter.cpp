#include "cyber/project_adapter.hpp"
#include "cyber/kg.hpp"
#include "cyber/lsp_client.hpp"
#include "cyber/workspace.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <exception>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <poll.h>
#include <queue>
#include <regex>
#include <set>
#include <signal.h>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace {

/* Thread-safe global registry for C ABI language packs. */
std::mutex g_pack_mu;
std::unordered_map<std::string, CyberLanguagePackSpec> g_packs;

void copy_cstr(char* dst, size_t dst_cap, const std::string& src) noexcept {
    if (!dst || dst_cap == 0) return;
    size_t n = std::min(src.size(), dst_cap - 1);
    std::memcpy(dst, src.data(), n);
    dst[n] = '\0';
}

bool is_excluded_dir(const std::string& name) {
    static const std::unordered_set<std::string> kExcluded = {
        ".git", "build", "bin", "obj", "target", "node_modules", ".cyber",
        "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache"
    };
    return kExcluded.count(name) > 0;
}

std::string derive_project_slug(const fs::path& root) {
    std::string base = root.filename().string();
    if (base.empty() || base == "." || base == "/") {
        base = root.parent_path().filename().string();
    }
    if (base.empty()) base = "unnamed-project";
    std::string slug;
    slug.reserve(base.size());
    for (unsigned char c : base) {
        if (std::isalnum(c)) {
            slug.push_back(static_cast<char>(std::tolower(c)));
        } else if (c == '-' || c == '_' || c == ' ') {
            if (!slug.empty() && slug.back() != '-') slug.push_back('-');
        }
    }
    while (!slug.empty() && slug.back() == '-') slug.pop_back();
    return slug.empty() ? "unnamed-project" : slug;
}

std::string read_file_text(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) return {};
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

std::vector<std::string> detect_repo_languages(const fs::path& root) {
    std::set<std::string> langs;
    std::error_code ec;
    if (!fs::exists(root, ec) || !fs::is_directory(root, ec)) return {};

    for (auto it = fs::recursive_directory_iterator(root, ec);
         !ec && it != fs::recursive_directory_iterator();
         it.increment(ec)) {
        if (it->is_directory(ec)) {
            if (is_excluded_dir(it->path().filename().string())) {
                it.disable_recursion_pending();
            }
            continue;
        }
        if (!it->is_regular_file(ec)) continue;
        std::string fname = it->path().filename().string();
        std::string ext   = it->path().extension().string();

        if (fname == "CMakeLists.txt" || ext == ".cpp" || ext == ".cc" || ext == ".cxx" || ext == ".hpp") {
            langs.insert("cpp");
        } else if (fname == "Cargo.toml" || ext == ".rs") {
            langs.insert("rust");
        } else if (fname == "pyproject.toml" || fname == "setup.py" || ext == ".py") {
            langs.insert("python");
        } else if (ext == ".csproj" || ext == ".cs") {
            langs.insert("csharp");
        } else if (fname == "go.mod" || ext == ".go") {
            langs.insert("go");
        } else if (fname == "package.json" || ext == ".ts" || ext == ".tsx") {
            langs.insert("ts");
        }
    }
    return std::vector<std::string>(langs.begin(), langs.end());
}

CyberLanguagePackSpec make_default_pack(const std::string& lang_id) {
    CyberLanguagePackSpec spec{};
    copy_cstr(spec.lang_id, sizeof(spec.lang_id), lang_id);
    if (lang_id == "cpp") {
        copy_cstr(spec.ts_grammar_so, sizeof(spec.ts_grammar_so), "libtree-sitter-cpp.so");
        copy_cstr(spec.lsp_cmd, sizeof(spec.lsp_cmd), "clangd --background-index");
        copy_cstr(spec.mutator_kind, sizeof(spec.mutator_kind), "mull-ir");
        copy_cstr(spec.build_cmd, sizeof(spec.build_cmd), "cmake --build build --target {target}");
        copy_cstr(spec.test_cmd, sizeof(spec.test_cmd), "ctest --test-dir build -R {test_target}");
        spec.flags = CYBER_PACK_SUPPORTS_CFG_DFG | CYBER_PACK_SUPPORTS_LINKER_MAP | CYBER_PACK_SUPPORTS_AVX2_PARITY;
    } else if (lang_id == "c") {
        copy_cstr(spec.ts_grammar_so, sizeof(spec.ts_grammar_so), "libtree-sitter-c.so");
        copy_cstr(spec.lsp_cmd, sizeof(spec.lsp_cmd), "clangd --background-index");
        copy_cstr(spec.mutator_kind, sizeof(spec.mutator_kind), "mull-ir");
        copy_cstr(spec.build_cmd, sizeof(spec.build_cmd), "cmake --build build --target {target}");
        copy_cstr(spec.test_cmd, sizeof(spec.test_cmd), "ctest --test-dir build -R {test_target}");
        spec.flags = CYBER_PACK_SUPPORTS_CFG_DFG | CYBER_PACK_SUPPORTS_LINKER_MAP;
    } else if (lang_id == "rust") {
        copy_cstr(spec.ts_grammar_so, sizeof(spec.ts_grammar_so), "libtree-sitter-rust.so");
        copy_cstr(spec.lsp_cmd, sizeof(spec.lsp_cmd), "rust-analyzer");
        copy_cstr(spec.mutator_kind, sizeof(spec.mutator_kind), "cargo-mutants");
        copy_cstr(spec.build_cmd, sizeof(spec.build_cmd), "cargo build --bin {target}");
        copy_cstr(spec.test_cmd, sizeof(spec.test_cmd), "cargo test {test_target}");
        spec.flags = CYBER_PACK_SUPPORTS_CFG_DFG | CYBER_PACK_SUPPORTS_LINKER_MAP;
    } else if (lang_id == "python") {
        copy_cstr(spec.ts_grammar_so, sizeof(spec.ts_grammar_so), "libtree-sitter-python.so");
        copy_cstr(spec.lsp_cmd, sizeof(spec.lsp_cmd), "pyright-langserver --stdio");
        copy_cstr(spec.mutator_kind, sizeof(spec.mutator_kind), "ast-mut");
        copy_cstr(spec.build_cmd, sizeof(spec.build_cmd), "python3 -m py_compile {target}");
        copy_cstr(spec.test_cmd, sizeof(spec.test_cmd), "pytest -q -k {test_target}");
        spec.flags = CYBER_PACK_SUPPORTS_CFG_DFG;
    } else if (lang_id == "csharp") {
        copy_cstr(spec.ts_grammar_so, sizeof(spec.ts_grammar_so), "libtree-sitter-c-sharp.so");
        copy_cstr(spec.lsp_cmd, sizeof(spec.lsp_cmd), "omnisharp -lsp");
        copy_cstr(spec.mutator_kind, sizeof(spec.mutator_kind), "stryker");
        copy_cstr(spec.build_cmd, sizeof(spec.build_cmd), "dotnet build {target}");
        copy_cstr(spec.test_cmd, sizeof(spec.test_cmd), "dotnet test --filter {test_target}");
        spec.flags = CYBER_PACK_SUPPORTS_CFG_DFG | CYBER_PACK_SUPPORTS_LINKER_MAP;
    } else if (lang_id == "go") {
        copy_cstr(spec.ts_grammar_so, sizeof(spec.ts_grammar_so), "libtree-sitter-go.so");
        copy_cstr(spec.lsp_cmd, sizeof(spec.lsp_cmd), "gopls");
        copy_cstr(spec.mutator_kind, sizeof(spec.mutator_kind), "ast-mut");
        copy_cstr(spec.build_cmd, sizeof(spec.build_cmd), "go build {target}");
        copy_cstr(spec.test_cmd, sizeof(spec.test_cmd), "go test -run {test_target} ./...");
        spec.flags = CYBER_PACK_SUPPORTS_CFG_DFG | CYBER_PACK_SUPPORTS_LINKER_MAP;
    } else if (lang_id == "java") {
        copy_cstr(spec.ts_grammar_so, sizeof(spec.ts_grammar_so), "libtree-sitter-java.so");
        copy_cstr(spec.lsp_cmd, sizeof(spec.lsp_cmd), "jdtls");
        copy_cstr(spec.mutator_kind, sizeof(spec.mutator_kind), "ast-mut");
        copy_cstr(spec.build_cmd, sizeof(spec.build_cmd), "mvn -q -DskipTests compile");
        copy_cstr(spec.test_cmd, sizeof(spec.test_cmd), "mvn -q test -Dtest={test_target}");
        spec.flags = CYBER_PACK_SUPPORTS_CFG_DFG;
    } else if (lang_id == "javascript") {
        copy_cstr(spec.ts_grammar_so, sizeof(spec.ts_grammar_so), "libtree-sitter-javascript.so");
        copy_cstr(spec.lsp_cmd, sizeof(spec.lsp_cmd), "typescript-language-server --stdio");
        copy_cstr(spec.mutator_kind, sizeof(spec.mutator_kind), "stryker");
        copy_cstr(spec.build_cmd, sizeof(spec.build_cmd), "npm run build");
        copy_cstr(spec.test_cmd, sizeof(spec.test_cmd), "npm test -- {test_target}");
        spec.flags = CYBER_PACK_SUPPORTS_CFG_DFG;
    } else if (lang_id == "tsx") {
        copy_cstr(spec.ts_grammar_so, sizeof(spec.ts_grammar_so), "libtree-sitter-tsx.so");
        copy_cstr(spec.lsp_cmd, sizeof(spec.lsp_cmd), "typescript-language-server --stdio");
        copy_cstr(spec.mutator_kind, sizeof(spec.mutator_kind), "stryker");
        copy_cstr(spec.build_cmd, sizeof(spec.build_cmd), "npm run build");
        copy_cstr(spec.test_cmd, sizeof(spec.test_cmd), "npm test -- {test_target}");
        spec.flags = CYBER_PACK_SUPPORTS_CFG_DFG;
    } else {
        copy_cstr(spec.ts_grammar_so, sizeof(spec.ts_grammar_so), "libtree-sitter-typescript.so");
        copy_cstr(spec.lsp_cmd, sizeof(spec.lsp_cmd), "typescript-language-server --stdio");
        copy_cstr(spec.mutator_kind, sizeof(spec.mutator_kind), "stryker");
        copy_cstr(spec.build_cmd, sizeof(spec.build_cmd), "npm run build");
        copy_cstr(spec.test_cmd, sizeof(spec.test_cmd), "npm test -- {test_target}");
        spec.flags = CYBER_PACK_SUPPORTS_CFG_DFG;
    }
    return spec;
}

bool is_test_path(const std::string& rel_path) {
    std::string low = rel_path;
    std::transform(low.begin(), low.end(), low.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return low.find("tests/") == 0 || low.find("/tests/") != std::string::npos ||
           low.find("test/") == 0  || low.find("/test/") != std::string::npos ||
           low.find("test_") != std::string::npos || low.find("_test.") != std::string::npos;
}

bool is_tool_path(const std::string& rel_path) {
    std::string low = rel_path;
    std::transform(low.begin(), low.end(), low.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return low.find("tools/") == 0 || low.find("/tools/") != std::string::npos ||
           low.find("scripts/") == 0 || low.find("/scripts/") != std::string::npos;
}

std::string sql_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '\'') out += "''";
        else out.push_back(c);
    }
    return out;
}

} // namespace

namespace cyber::adapter {

const std::vector<FrontierBarSpec>& universal_frontier_bars() {
    static const std::vector<FrontierBarSpec> kBars = {
        {"verify.test_pass_rate",     "Correctness",          "MAX", 0.95, 1.00, 1.00, "Hermetic P5 test runner; 0 failures allowed on seal"},
        {"verify.mull_kill_rate",     "Oracle Strength",      "MAX", 0.70, 0.85, 0.92, "Diff-scoped LLVM-IR mutation"},
        {"verify.formal_audit_pass",  "Formal Faithfulness",  "MAX", 0.80, 0.95, 0.99, "Cross-family SMT + property tests"},
        {"kg.live_symbol_ratio",      "Wiring Integrity",     "MAX", 0.85, 0.98, 1.00, "Linker/LSP reachability oracle (0 newly added V5 orphans)"},
        {"kg.axiomatic_back_edges",   "Architecture Entropy", "MIN", 5.00, 0.00, 0.00, "8-layer lower-triangular matrix (V49)"},
        {"hw.harness_rss_mib",        "Memory Envelope",      "MIN", 512.0, 250.0, 128.0, "Live /proc/<pid>/status VmRSS"},
        {"hw.attained_bw_fraction",   "HPC Roofline",         "MAX", 0.45, 0.70, 0.85, "perf_event_open vs measured STREAM BW"},
        {"fortress.open_crit_high",   "Sabotage Defense",     "MIN", 0.00, 0.00, 0.00, "C++23 E0-E15 Fortress + honeypots (0 FP)"}
    };
    return kBars;
}

std::vector<CyberLanguagePackSpec> list_registered_packs() {
    std::lock_guard<std::mutex> lk(g_pack_mu);
    std::vector<CyberLanguagePackSpec> out;
    out.reserve(g_packs.size());
    for (const auto& [k, v] : g_packs) {
        out.push_back(v);
    }
    return out;
}

LivenessReport compute_liveness_detailed(const std::string& repo_root) {
    LivenessReport report;
    std::error_code ec;
    fs::path root(repo_root);
    if (!fs::exists(root, ec) || !fs::is_directory(root, ec)) {
        return report;
    }

    struct SourceFile {
        std::string rel_path;
        std::string lang_id;
        std::string content;
        bool is_test = false;
        bool is_tool = false;
    };

    std::vector<SourceFile> files;
    std::unordered_set<std::string> build_referenced_files;

    /* 1. Scan repository files & build manifests (CMakeLists.txt, Cargo.toml, pyproject.toml, compile_commands.json). */
    for (auto it = fs::recursive_directory_iterator(root, ec);
         !ec && it != fs::recursive_directory_iterator();
         it.increment(ec)) {
        if (it->is_directory(ec)) {
            if (is_excluded_dir(it->path().filename().string())) {
                it.disable_recursion_pending();
            }
            continue;
        }
        if (!it->is_regular_file(ec)) continue;
        std::string rel = fs::relative(it->path(), root, ec).generic_string();
        std::string fname = it->path().filename().string();
        std::string ext   = it->path().extension().string();

        if (fname == "CMakeLists.txt" || fname == "Cargo.toml" ||
            fname == "pyproject.toml" || fname == "compile_commands.json" ||
            ext == ".csproj" || fname == "go.mod" || fname == "package.json") {
            std::string manifest = read_file_text(it->path());
            /* Extract file references from build manifests. */
            std::regex file_ref(R"(([A-Za-z0-9_./-]+\.(?:cpp|cc|cxx|c|hpp|h|rs|py|cs|go|ts)))");
            for (std::sregex_iterator sit(manifest.begin(), manifest.end(), file_ref), send;
                 sit != send; ++sit) {
                build_referenced_files.insert((*sit)[1].str());
            }
            continue;
        }

        std::string lang;
        if (ext == ".cpp" || ext == ".cc" || ext == ".cxx" || ext == ".hpp" || ext == ".h") {
            lang = "cpp";
        } else if (ext == ".rs") {
            lang = "rust";
        } else if (ext == ".py") {
            lang = "python";
        } else if (ext == ".cs") {
            lang = "csharp";
        } else if (ext == ".go") {
            lang = "go";
        } else if (ext == ".ts" || ext == ".tsx") {
            lang = "ts";
        } else {
            continue;
        }

        SourceFile sf;
        sf.rel_path = rel;
        sf.lang_id  = lang;
        sf.content  = read_file_text(it->path());
        sf.is_test  = is_test_path(rel);
        sf.is_tool  = is_tool_path(rel);
        files.push_back(std::move(sf));
    }

    /* 2. Extract symbol definitions and entrypoint roots across languages. */
    struct SymNode {
        std::string name;
        std::string file_path;
        std::string lang_id;
        bool is_entrypoint = false;
        bool is_test = false;
        bool is_tool = false;
    };

    std::vector<SymNode> nodes;
    std::unordered_map<std::string, std::vector<size_t>> name_to_nodes;

    static const std::regex kCppFn(
        R"((?:^|\n)[ \t]*(?:(?:inline|static|constexpr|virtual|extern\s+"C"|[\w:<>]+)\s+)+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*(?:const\s*)?(?:noexcept\s*)?\{)");
    static const std::regex kRustFn(
        R"((?:^|\n)[ \t]*(pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\()");
    static const std::regex kPyDef(
        R"((?:^|\n)[ \t]*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\()");
    static const std::regex kGoFn(
        R"((?:^|\n)[ \t]*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\()");
    static const std::regex kTsFn(
        R"((?:^|\n)[ \t]*(export\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\()");
    static const std::regex kCsFn(
        R"((?:^|\n)[ \t]*(public|private|internal|protected)?\s*(?:static\s+)?[\w<>\[\]]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*\{)");

    static const std::unordered_set<std::string> kCppKeywords = {
        "if", "for", "while", "switch", "catch", "return", "sizeof", "else"
    };

    for (const auto& sf : files) {
        bool has_py_main_guard = (sf.lang_id == "python" &&
            (sf.content.find("__name__ == \"__main__\"") != std::string::npos ||
             sf.content.find("__name__ == '__main__'") != std::string::npos));
        bool in_build_graph = build_referenced_files.count(sf.rel_path) > 0;
        bool is_lib_root = (sf.rel_path.ends_with("lib.rs") || sf.rel_path.ends_with("__init__.py"));

        auto add_sym = [&](const std::string& sym_name, bool exported_or_entry) {
            if (sym_name.empty() || kCppKeywords.count(sym_name) > 0) return;
            size_t idx = nodes.size();
            SymNode n;
            n.name = sym_name;
            n.file_path = sf.rel_path;
            n.lang_id = sf.lang_id;
            n.is_test = sf.is_test;
            n.is_tool = sf.is_tool;
            n.is_entrypoint = (!sf.is_test && !sf.is_tool) &&
                              (exported_or_entry || sym_name == "main" || sym_name == "Main" ||
                               (has_py_main_guard && sym_name == "main"));
            nodes.push_back(std::move(n));
            name_to_nodes[sym_name].push_back(idx);
        };

        if (sf.lang_id == "cpp") {
            for (std::sregex_iterator it(sf.content.begin(), sf.content.end(), kCppFn), end; it != end; ++it) {
                std::string name = (*it)[1].str();
                bool entry = (name == "main") || (in_build_graph && sf.rel_path.ends_with(".hpp"));
                add_sym(name, entry);
            }
        } else if (sf.lang_id == "rust") {
            for (std::sregex_iterator it(sf.content.begin(), sf.content.end(), kRustFn), end; it != end; ++it) {
                bool is_pub = (*it)[1].matched;
                std::string name = (*it)[2].str();
                add_sym(name, name == "main" || (is_pub && is_lib_root));
            }
        } else if (sf.lang_id == "python") {
            for (std::sregex_iterator it(sf.content.begin(), sf.content.end(), kPyDef), end; it != end; ++it) {
                std::string name = (*it)[1].str();
                bool entry = (name == "main") || (is_lib_root && !name.starts_with("_"));
                add_sym(name, entry);
            }
        } else if (sf.lang_id == "go") {
            for (std::sregex_iterator it(sf.content.begin(), sf.content.end(), kGoFn), end; it != end; ++it) {
                std::string name = (*it)[1].str();
                add_sym(name, name == "main" || (!name.empty() && std::isupper(static_cast<unsigned char>(name[0]))));
            }
        } else if (sf.lang_id == "ts") {
            for (std::sregex_iterator it(sf.content.begin(), sf.content.end(), kTsFn), end; it != end; ++it) {
                bool is_exp = (*it)[1].matched;
                std::string name = (*it)[2].str();
                add_sym(name, is_exp || name == "main");
            }
        } else if (sf.lang_id == "csharp") {
            for (std::sregex_iterator it(sf.content.begin(), sf.content.end(), kCsFn), end; it != end; ++it) {
                std::string vis = (*it)[1].str();
                std::string name = (*it)[2].str();
                add_sym(name, name == "Main" || vis == "public");
            }
        }
    }

    /* 3. Build call/reference adjacency list across files and symbols. */
    std::unordered_map<std::string, std::vector<size_t>> file_to_nodes;
    for (size_t i = 0; i < nodes.size(); ++i) {
        file_to_nodes[nodes[i].file_path].push_back(i);
    }

    std::vector<std::vector<size_t>> adj(nodes.size());
    std::regex ident_re(R"(\b([A-Za-z_][A-Za-z0-9_]*)\s*\()");

    for (const auto& sf : files) {
        auto fit = file_to_nodes.find(sf.rel_path);
        if (fit == file_to_nodes.end() || fit->second.empty()) continue;

        std::unordered_set<size_t> callees;
        for (std::sregex_iterator it(sf.content.begin(), sf.content.end(), ident_re), end; it != end; ++it) {
            std::string callee_name = (*it)[1].str();
            auto nit = name_to_nodes.find(callee_name);
            if (nit != name_to_nodes.end()) {
                for (size_t target_idx : nit->second) {
                    callees.insert(target_idx);
                }
            }
        }

        for (size_t src_idx : fit->second) {
            for (size_t dst_idx : callees) {
                if (src_idx != dst_idx) {
                    adj[src_idx].push_back(dst_idx);
                }
            }
        }
    }

    /* 4. Forward BFS reachability from verified entrypoints. */
    std::vector<bool> live_reachable(nodes.size(), false);
    std::queue<size_t> q;
    for (size_t i = 0; i < nodes.size(); ++i) {
        if (nodes[i].is_entrypoint) {
            live_reachable[i] = true;
            q.push(i);
        }
    }

    while (!q.empty()) {
        size_t u = q.front();
        q.pop();
        for (size_t v : adj[u]) {
            if (!live_reachable[v] && !nodes[v].is_test && !nodes[v].is_tool) {
                live_reachable[v] = true;
                q.push(v);
            }
        }
    }

    /* 5. Classify every symbol into PRODUCT-LIVE, TEST-ONLY, TOOL-ONLY, or ORPHAN. */
    report.symbols.reserve(nodes.size());
    for (size_t i = 0; i < nodes.size(); ++i) {
        LivenessClass cls = LivenessClass::ORPHAN;
        if (nodes[i].is_test) {
            cls = LivenessClass::TEST_ONLY;
            report.test_only_count++;
        } else if (nodes[i].is_tool) {
            cls = LivenessClass::TOOL_ONLY;
            report.tool_only_count++;
        } else if (live_reachable[i]) {
            cls = LivenessClass::PRODUCT_LIVE;
            report.product_live_count++;
        } else {
            cls = LivenessClass::ORPHAN;
            report.orphan_count++;
        }
        report.symbols.push_back(SymbolLiveness{
            nodes[i].name,
            nodes[i].file_path,
            nodes[i].lang_id,
            cls
        });
    }

    return report;
}

namespace {
std::string read_file_capped(const fs::path& p, uint64_t cap);
}

InitRepoResult cyber_init_repo(const std::string& repo_root) {
    InitRepoResult res;
    std::error_code ec;
    fs::path root = fs::weakly_canonical(fs::path(repo_root), ec);
    if (ec || !fs::exists(root, ec) || !fs::is_directory(root, ec)) {
        res.error = "Repository root does not exist or is not a directory: " + repo_root;
        return res;
    }

    res.detected_languages = detect_repo_languages(root);
    for (const auto& lang : res.detected_languages) {
        auto pack = make_default_pack(lang);
        cyber_project_register_pack(&pack);
    }

    fs::path cyber_dir = root / ".cyber";
    fs::create_directories(cyber_dir, ec);
    if (ec) {
        res.error = "Failed to create .cyber directory: " + ec.message();
        return res;
    }

    std::string slug = derive_project_slug(root);
    res.project_toml_path       = (cyber_dir / "project.toml").string();
    res.frontier_bars_toml_path = (cyber_dir / "frontier_bars.toml").string();

    /* Generate .cyber/project.toml (Plan 01 §2, zero hardcoded project names). */
    {
        std::ostringstream toml;
        toml << "[project]\n"
             << "id = \"" << slug << "\"\n"
             << "root = \".\"\n"
             << "privacy_mode = \"PRIVATE_ONLY\"\n"
             << "autonomy_profile = \"R_AND_D_FRONTIER\"\n\n"
             << "[languages]\n"
             << "auto_detect = true\n"
             << "active_packs = [";
        for (size_t i = 0; i < res.detected_languages.size(); ++i) {
            if (i > 0) toml << ", ";
            toml << "\"" << res.detected_languages[i] << "\"";
        }
        toml << "]\n\n"
             << "[boundaries]\n"
             << "production_roots = \"AUTO_DISCOVER\"\n"
             << "excluded_dirs = [\".git\", \"build\", \"bin\", \"obj\", \"target\", \"node_modules\", \".cyber/quarantine\"]\n"
             << "protected_oracles = [\"tests/**\", \"goldens/**\", \"**/verify_*\", \"**/grader*\", \".cyber/oracles/**\"]\n"
             << "allow_new_files_default = false\n"
             << "enforce_zero_comments = false\n\n"
             << "[mission]\n"
             << "narrative_files = [\".cyber/mission.md\", \".cyber/engineering_standards.md\"]\n"
             << "custom_phase_dags = \".cyber/phase_dags.toml\"\n"
             << "metric_bars_file = \".cyber/frontier_bars.toml\"\n"
             << "domain_pack = \"\"\n"
             << "data_plane_mount = \"\"\n"
             << "satellite_repos = \".cyber/satellites.toml\"\n\n"
             << "[hardware_envelope]\n"
             << "ram_target_gib = 4.0\n"
             << "ram_ceiling_gib = 8.0\n"
             << "storage_ceiling_gib = 250.0\n"
             << "vram_ceiling_mib = 7680\n"
             << "quiet_hours_local = \"21:00-09:00\"\n";

        std::ofstream ofs(res.project_toml_path, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            res.error = "Failed to write " + res.project_toml_path;
            return res;
        }
        ofs << toml.str();
    }

    /* Generate .cyber/frontier_bars.toml with universal bars (Plan 01 §5.2). */
    {
        std::ostringstream bars;
        bars << "# Universal Non-Composite Frontier Bars (auto-seeded by cyber init)\n\n";
        for (const auto& b : universal_frontier_bars()) {
            bars << "[[bars]]\n"
                 << "dimension = \"" << b.dimension << "\"\n"
                 << "metric_id = \"" << b.metric_id << "\"\n"
                 << "direction = \"" << b.direction << "\"\n"
                 << "t0_floor = " << std::fixed << std::setprecision(2) << b.t0_floor << "\n"
                 << "t2_frontier = " << b.t2_frontier << "\n"
                 << "t3_stretch = " << b.t3_stretch << "\n"
                 << "producer_rule = \"" << b.producer_rule << "\"\n\n";
        }
        std::ofstream ofs(res.frontier_bars_toml_path, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            res.error = "Failed to write " + res.frontier_bars_toml_path;
            return res;
        }
        ofs << bars.str();
    }

    /* Seed the persisted mission SSOT: the universal bars (and any directives
     * already present in .cyber/mission.md) go through the MissionCompiler.
     * This is the production init path that makes the compiler non-dead. */
    {
        /* Plan 01 §2-§3: cyber init is also the production caller of universal
         * onboarding.  It detects project units, classifies rights, derives
         * the tooling that really exists on this host, seeds goals and writes
         * .cyber/onboard.toml + .cyber/onboard_goals.txt.  The grammar/AST
         * evidence is collected in the same bounded pass. */
        OnboardOptions onboard_opts;
        onboard_opts.apply = true;
        onboard_opts.kg_db_path = (cyber_dir / "kg.db").string();
        const OnboardReport onboard = onboard_project(root.string(), onboard_opts);
        res.onboard_profile_sha256 = onboard.profile_sha256;
        res.onboard_units = static_cast<uint32_t>(onboard.units.size());
        res.onboard_goal_seeds = static_cast<uint32_t>(onboard.goal_seeds.size());
        res.onboard_nodata = onboard.nodata;
        for (const auto& g : onboard.grammars) {
            if (g.grammar_loaded) ++res.grammars_loaded;
            if (g.status.rfind("NODATA:", 0) == 0) {
                res.ast_nodata.push_back(g.status + " [" + g.lang_id + "]");
            }
        }
        res.ast_files_parsed = onboard.ast_files_parsed;
        res.ast_nodes = onboard.ast_nodes;
        res.ast_symbols = onboard.ast_symbols;
        res.ast_edges = onboard.ast_edges;
        res.ast_kg_nodes = onboard.kg_nodes;
        res.ast_kg_edges = onboard.kg_edges;
        res.ast_kg_asserted_edges = onboard.kg_asserted_edges;
        if (onboard.kg_persisted) {
            res.ast_kg_db_path = onboard.kg_db_path;
            res.ast_kg_persisted_nodes = onboard.kg_persisted_nodes;
            res.ast_kg_persisted_edges = onboard.kg_persisted_edges;
            res.ast_kg_sha256 = onboard.kg_sha256;
        } else if (!onboard.kg_db_path.empty()) {
            res.ast_nodata.push_back("NODATA:kg-not-persisted [" + onboard.kg_db_path + "]");
        }
        for (const auto& e : onboard.ast_evidence) {
            if (e.parse_status.rfind("NODATA:", 0) == 0) {
                res.ast_nodata.push_back(e.parse_status + " [" + e.lang_id + "@" + e.path + "]");
            }
        }
        for (const auto& le : onboard.lsp_sessions) {
            if (le.status.rfind("NODATA:", 0) == 0) {
                res.ast_nodata.push_back(le.status + " [lsp:" + le.lang_id + "]");
            }
        }

        res.mission_db_path = (cyber_dir / "mission.db").string();
        std::string mission_text;
        std::error_code mec;
        const fs::path mission_md = cyber_dir / "mission.md";
        if (fs::exists(mission_md, mec) && !mec) {
            mission_text = read_file_capped(mission_md, 256 * 1024);
        }
        const MissionBootstrapResult boot =
            bootstrap_mission_ssot(res.mission_db_path, mission_text);
        if (!boot.ok) {
            res.error = "mission bootstrap failed: " + boot.error;
            return res;
        }
        res.bars_seeded      = boot.bars_present;
        res.clauses_compiled = static_cast<uint32_t>(boot.clause_sha256.size());
    }

    if (cyber_project_discover(root.c_str(), &res.profile) != 0) {
        res.error = "cyber_project_discover failed after init";
        return res;
    }
    res.liveness = compute_liveness_detailed(root.string());
    res.ok = true;
    return res;
}

/* ============================================================================
 * Universal project onboarding
 * ============================================================================ */

namespace {

const std::unordered_set<std::string>& onboard_ignored_dirs() {
    static const std::unordered_set<std::string> kIgnored = {
        ".git", "build", "bin", "obj", "target", "node_modules", ".cyber",
        "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache",
        "dist", ".next", ".gradle", ".idea", ".vs", ".cache", "Pods",
        "vendor", "coverage", ".tox", "cmake-build-debug", "cmake-build-release",
        ".dart_tool", ".terraform", ".serverless"
    };
    return kIgnored;
}

bool str_ends_with(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::string lower_copy(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string trim_copy(const std::string& s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b]))) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) --e;
    return s.substr(b, e - b);
}

std::string collapse_ws(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    bool in_ws = false;
    for (unsigned char c : s) {
        if (std::isspace(c)) {
            in_ws = true;
        } else {
            if (in_ws && !out.empty()) out.push_back(' ');
            out.push_back(static_cast<char>(c));
            in_ws = false;
        }
    }
    return out;
}

/* Bounded, deterministic directory walk (sorted relative paths). */
std::vector<std::string> walk_files(const fs::path& root, uint32_t max_depth, uint64_t max_entries) {
    std::vector<std::string> out;
    std::error_code ec;
    uint64_t count = 0;
    fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied, ec);
    for (; !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
        if (++count > max_entries) break;
        std::error_code sec;
        if (it->is_directory(sec)) {
            const std::string name = it->path().filename().string();
            if (static_cast<uint32_t>(it.depth()) >= max_depth ||
                onboard_ignored_dirs().count(name) > 0) {
                it.disable_recursion_pending();
            }
            continue;
        }
        if (!it->is_regular_file(sec)) continue;
        std::string rel = fs::relative(it->path(), root, sec).generic_string();
        if (!sec) out.push_back(std::move(rel));
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

bool tool_available(const std::string& name) {
    const char* env = std::getenv("PATH");
    if (!env) return false;
    const std::string path(env);
    size_t start = 0;
    while (start <= path.size()) {
        const size_t end = path.find(':', start);
        const std::string dir =
            path.substr(start, end == std::string::npos ? std::string::npos : end - start);
        if (!dir.empty() && ::access((dir + "/" + name).c_str(), X_OK) == 0) return true;
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return false;
}

std::string read_file_capped(const fs::path& p, uint64_t cap) {
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs || cap == 0) return {};
    std::string out(static_cast<size_t>(cap), '\0');
    ifs.read(out.data(), static_cast<std::streamsize>(cap));
    out.resize(static_cast<size_t>(ifs.gcount()));
    return out;
}

/* Plan 01 §10 sparse/oversize policy.  These live here because onboarding
 * applies them before reading a file, while the AST pass applies the same
 * rule to already-materialized content. */
constexpr uint64_t kAstDefaultMaxSourceBytes = 8ull << 20; /* 8 MiB source */
constexpr uint64_t kAstSparseMinBytes = 1ull << 20;

/* CYBER_AST_MAX_SOURCE_BYTES lets an operator (or a test) tighten the compiled
 * default without pretending a different host limit. */
uint64_t ast_max_source_bytes() {
    const char* env = std::getenv("CYBER_AST_MAX_SOURCE_BYTES");
    if (env && *env) {
        char* end = nullptr;
        const unsigned long long v = std::strtoull(env, &end, 10);
        if (end && *end == '\0' && v > 0) return static_cast<uint64_t>(v);
    }
    return kAstDefaultMaxSourceBytes;
}

/* A file whose allocated blocks are far below its apparent size is never
 * fully hashed or parsed.  The ratio and floor mirror
 * src/adapter/workspace_index.cpp so the whole adapter agrees (R11 §3.1). */
bool stat_is_sparse(const struct stat& st) {
    const uint64_t size  = static_cast<uint64_t>(st.st_size);
    const uint64_t alloc = static_cast<uint64_t>(st.st_blocks) * 512ull;
    return size >= kAstSparseMinBytes && alloc < size && (alloc * 8ull) < size;
}

/* One extraction shared by the public AST entry points and onboarding, so the
 * evidence and the KG mapping can never diverge.  Defined with the grammar/
 * Tree-sitter section below. */
struct AstParseOutcome {
    AstIngestEvidence ev;
    cyber::kg::ParseResult parsed;
    /* Parallel to parsed.edges: provenance the tree-sitter walk learned for
     * each edge.  Empty for the native leg (legacy unstamped edges). */
    std::vector<cyber::kg::EdgeAssertion> edge_assertions;
    bool parsed_ok = false;
};

AstParseOutcome parse_source_ast_impl(const std::string& repo,
                                      const std::string& path,
                                      const std::string& lang_id,
                                      const std::string& content);

AstKgEvidence map_parsed_to_kg(cyber::kg::HyperKG& kg,
                               const AstIngestEvidence& ev,
                               const cyber::kg::ParseResult& parsed,
                               const std::vector<cyber::kg::EdgeAssertion>& assertions);

struct ManifestKind {
    std::string language;
    std::string build_system;
};

bool manifest_kind(const std::string& fname, ManifestKind& out) {
    if (fname == "CMakeLists.txt") { out = {"cpp", "cmake"}; return true; }
    if (fname == "Makefile" || fname == "makefile" || fname == "GNUmakefile") { out = {"cpp", "make"}; return true; }
    if (fname == "compile_commands.json") { out = {"cpp", "compile_commands"}; return true; }
    if (fname == "Cargo.toml") { out = {"rust", "cargo"}; return true; }
    if (fname == "pyproject.toml") { out = {"python", "pyproject"}; return true; }
    if (fname == "setup.py") { out = {"python", "setuptools"}; return true; }
    if (fname == "package.json") { out = {"ts", "npm"}; return true; }
    if (fname == "tsconfig.json") { out = {"ts", "tsc"}; return true; }
    if (fname == "go.mod") { out = {"go", "go"}; return true; }
    if (fname == "pom.xml") { out = {"java", "maven"}; return true; }
    if (fname == "build.gradle" || fname == "build.gradle.kts") { out = {"java", "gradle"}; return true; }
    if (str_ends_with(fname, ".csproj")) { out = {"csharp", "dotnet"}; return true; }
    if (str_ends_with(fname, ".sln")) { out = {"csharp", "dotnet"}; return true; }
    return false;
}

/* A manifest counts only when it actually parses into a project shape. */
bool manifest_parses(const std::string& fname, const std::string& content) {
    const size_t npos = std::string::npos;
    if (content.empty()) return false;
    if (fname == "CMakeLists.txt") {
        return content.find("cmake_minimum_required(") != npos ||
               content.find("project(") != npos ||
               content.find("add_executable(") != npos ||
               content.find("add_library(") != npos;
    }
    if (fname == "Makefile" || fname == "makefile" || fname == "GNUmakefile") {
        static const std::regex target(R"((^|\n)[A-Za-z0-9_.$()/-]+\s*:)");
        return std::regex_search(content, target);
    }
    if (fname == "compile_commands.json") {
        const size_t i = content.find_first_not_of(" \t\r\n");
        return i != npos && content[i] == '[';
    }
    if (fname == "Cargo.toml") {
        return content.find("[package]") != npos || content.find("[workspace]") != npos;
    }
    if (fname == "pyproject.toml") {
        return content.find("[project]") != npos || content.find("[build-system]") != npos ||
               content.find("[tool.") != npos;
    }
    if (fname == "setup.py") return content.find("setup(") != npos;
    if (fname == "package.json") {
        return content.find('{') != npos && content.find("\"name\"") != npos;
    }
    if (fname == "tsconfig.json") {
        return content.find('{') != npos && content.find("compilerOptions") != npos;
    }
    if (fname == "go.mod") {
        static const std::regex module_re(R"((^|\n)\s*module\s+\S+)");
        return std::regex_search(content, module_re);
    }
    if (fname == "pom.xml") return content.find("<project") != npos;
    if (fname == "build.gradle" || fname == "build.gradle.kts") {
        return content.find("plugins") != npos || content.find("dependencies") != npos;
    }
    if (str_ends_with(fname, ".csproj")) return content.find("<Project") != npos;
    if (str_ends_with(fname, ".sln")) {
        return content.find("Microsoft Visual Studio Solution File") != npos;
    }
    return false;
}

bool under_dir(const std::string& rel, const std::string& dir) {
    if (dir.empty() || dir == ".") return true;
    return rel == dir || rel.rfind(dir + "/", 0) == 0;
}

std::string strip_dir_prefix(const std::string& rel, const std::string& dir) {
    if (dir.empty() || dir == ".") return rel;
    if (rel == dir) return {};
    if (rel.rfind(dir + "/", 0) == 0) return rel.substr(dir.size() + 1);
    return rel;
}

bool has_ext_under(const std::vector<std::string>& files, const std::string& dir,
                   const std::vector<std::string>& exts) {
    for (const auto& f : files) {
        if (!under_dir(f, dir)) continue;
        const std::string ext = fs::path(f).extension().string();
        for (const auto& e : exts) {
            if (ext == e) return true;
        }
    }
    return false;
}

bool has_path_fragment_under(const std::vector<std::string>& files, const std::string& dir,
                             const std::string& fragment) {
    for (const auto& f : files) {
        if (!under_dir(f, dir)) continue;
        if (strip_dir_prefix(f, dir).find(fragment) != std::string::npos) return true;
    }
    return false;
}

const std::string* find_manifest_text(const std::map<std::string, std::string>& texts,
                                      const std::string& fname) {
    for (const auto& kv : texts) {
        if (fs::path(kv.first).filename().string() == fname) return &kv.second;
    }
    return nullptr;
}

bool has_make_target(const std::string& text, const std::string& target) {
    if (text.empty()) return false;
    const std::regex re("(^|\\n)" + target + "\\s*:");
    return std::regex_search(text, re);
}

bool has_cmake_tests(const std::string& text) {
    return text.find("add_test(") != std::string::npos ||
           text.find("enable_testing(") != std::string::npos;
}

bool has_cmake_bench(const std::string& text) {
    static const std::regex re(R"(add_(?:executable|custom_target)\s*\(\s*(?:bench|benchmark))");
    return std::regex_search(text, re);
}

bool json_has_script(const std::string& text, const std::string& name) {
    if (text.empty()) return false;
    const std::regex re("\"" + name + "\"\\s*:");
    return std::regex_search(text, re);
}

bool any_file_contains(const fs::path& root, const std::vector<std::string>& files,
                       const std::string& dir, const std::vector<std::string>& exts,
                       const std::string& needle, size_t max_files, uint64_t cap) {
    size_t seen = 0;
    for (const auto& f : files) {
        if (!under_dir(f, dir)) continue;
        const std::string ext = fs::path(f).extension().string();
        bool match = false;
        for (const auto& e : exts) {
            if (ext == e) { match = true; break; }
        }
        if (!match) continue;
        if (++seen > max_files) return false;
        if (read_file_capped(root / f, cap).find(needle) != std::string::npos) return true;
    }
    return false;
}

std::vector<std::string> cpp_include_dirs(const std::vector<std::string>& files,
                                         const std::string& dir) {
    std::set<std::string> dirs;
    for (const auto& f : files) {
        if (!under_dir(f, dir)) continue;
        const std::string ext = fs::path(f).extension().string();
        if (ext == ".h" || ext == ".hpp" || ext == ".hh" || ext == ".hxx" || ext == ".h++") {
            const std::string rel = strip_dir_prefix(f, dir);
            const std::string parent = fs::path(rel).parent_path().generic_string();
            if (!parent.empty()) dirs.insert(parent);
        }
    }
    for (const char* cand : {"include", "src", "inc"}) {
        if (has_path_fragment_under(files, dir, std::string(cand) + "/")) dirs.insert(cand);
    }
    std::vector<std::string> out(dirs.begin(), dirs.end());
    if (out.size() > 8) out.resize(8);
    return out;
}

struct HostTools {
    bool gpp = false;
    bool gcc = false;
    bool clangpp = false;
    bool make = false;
    bool cmake = false;
    bool ctest = false;
    bool cargo = false;
    bool rustc = false;
    bool python3 = false;
    bool pytest = false;
    bool tsc = false;
    bool npm = false;
    bool dotnet = false;
    bool go = false;
    bool mvn = false;
    bool gradle = false;
};

HostTools detect_host_tools() {
    HostTools t;
    t.gpp = tool_available("g++");
    t.gcc = tool_available("gcc");
    t.clangpp = tool_available("clang++");
    t.make = tool_available("make");
    t.cmake = tool_available("cmake");
    t.ctest = tool_available("ctest");
    t.cargo = tool_available("cargo");
    t.rustc = tool_available("rustc");
    t.python3 = tool_available("python3");
    t.pytest = tool_available("pytest");
    t.tsc = tool_available("tsc");
    t.npm = tool_available("npm");
    t.dotnet = tool_available("dotnet");
    t.go = tool_available("go");
    t.mvn = tool_available("mvn");
    t.gradle = tool_available("gradle");
    return t;
}

void derive_unit_commands(DetectedUnit& u, const std::vector<std::string>& files,
                          const std::map<std::string, std::string>& texts,
                          bool all_parsed, const std::string& bad_manifest,
                          const HostTools& tools, const fs::path& root) {
    if (!all_parsed) {
        const std::string reason = "NODATA:manifest-unparsed:" + bad_manifest;
        u.compile_cmd = reason;
        u.test_cmd = reason;
        u.bench_cmd = reason;
        u.reason = reason;
        return;
    }

    const std::string& lang = u.language;
    const std::string& dir = u.path;
    const std::string* cmake = find_manifest_text(texts, "CMakeLists.txt");
    const std::string* makefile = find_manifest_text(texts, "Makefile");
    if (!makefile) makefile = find_manifest_text(texts, "makefile");
    if (!makefile) makefile = find_manifest_text(texts, "GNUmakefile");
    const std::string* cargo = find_manifest_text(texts, "Cargo.toml");
    const std::string* pyproject = find_manifest_text(texts, "pyproject.toml");
    const std::string* package_json = find_manifest_text(texts, "package.json");
    const std::string* tsconfig = find_manifest_text(texts, "tsconfig.json");
    const std::string* pom = find_manifest_text(texts, "pom.xml");

    if (lang == "cpp") {
        const bool c_only =
            !has_ext_under(files, dir, {".cpp", ".cc", ".cxx", ".c++"}) &&
            has_ext_under(files, dir, {".c"});
        std::string compiler;
        if (c_only) {
            compiler = tools.gcc ? "gcc" : (tools.clangpp ? "clang" : "");
        } else {
            compiler = tools.gpp ? "g++" : (tools.clangpp ? "clang++" : "");
        }
        if (compiler.empty()) {
            u.compile_cmd = "NODATA:no-cxx-compiler";
        } else {
            std::ostringstream c;
            c << compiler;
            if (c_only) c << " -std=c17 -O2";
            else c << " -std=c++23 -O2 -mavx2 -mfma";
            for (const auto& inc : cpp_include_dirs(files, dir)) c << " -I" << inc;
            c << " -fsyntax-only {SRC}";
            u.compile_cmd = c.str();
        }
        const bool make_test = makefile && (has_make_target(*makefile, "test") ||
                                            has_make_target(*makefile, "check"));
        const bool cmake_test = cmake && has_cmake_tests(*cmake);
        if (make_test && tools.make) {
            u.test_cmd = "make test";
        } else if (cmake_test && tools.ctest) {
            u.test_cmd = "ctest --test-dir {BIN} --output-on-failure";
        } else {
            u.test_cmd = "NODATA:no-test-binary";
        }
        const bool make_bench = makefile && has_make_target(*makefile, "bench");
        const bool cmake_bench = cmake && has_cmake_bench(*cmake);
        if (make_bench && tools.make) {
            u.bench_cmd = "make bench";
        } else if (cmake_bench && tools.cmake) {
            u.bench_cmd = "cmake --build {BIN} --target bench";
        } else {
            u.bench_cmd = "NODATA:no-bench-harness";
        }
    } else if (lang == "rust") {
        const bool has_tests = has_path_fragment_under(files, dir, "tests/") ||
                               (cargo && cargo->find("[[test]]") != std::string::npos) ||
                               any_file_contains(root, files, dir, {".rs"}, "#[test]", 32, 256 * 1024);
        const bool has_bench = has_path_fragment_under(files, dir, "benches/") ||
                               (cargo && (cargo->find("[[bench]]") != std::string::npos ||
                                          cargo->find("criterion") != std::string::npos));
        u.compile_cmd = tools.cargo ? "cargo check --quiet"
                                    : (tools.rustc ? "rustc --edition 2021 --crate-type lib {SRC}"
                                                   : "NODATA:no-rust-compiler");
        if (!has_tests) u.test_cmd = "NODATA:no-test-binary";
        else u.test_cmd = tools.cargo ? "cargo test --quiet" : "NODATA:no-cargo";
        if (!has_bench) u.bench_cmd = "NODATA:no-bench-harness";
        else u.bench_cmd = tools.cargo ? "cargo bench --quiet" : "NODATA:no-cargo";
    } else if (lang == "python") {
        const bool has_tests = has_path_fragment_under(files, dir, "tests/") ||
                               has_path_fragment_under(files, dir, "test_") ||
                               has_path_fragment_under(files, dir, "_test.py") ||
                               (pyproject && pyproject->find("pytest") != std::string::npos);
        const bool has_bench = has_path_fragment_under(files, dir, "benchmarks/") ||
                               (pyproject && pyproject->find("benchmark") != std::string::npos);
        u.compile_cmd = tools.python3 ? "python3 -m py_compile {SRC}" : "NODATA:no-python";
        if (!has_tests) u.test_cmd = "NODATA:no-test-binary";
        else if (tools.pytest) u.test_cmd = "pytest -q";
        else u.test_cmd = tools.python3 ? "python3 -m unittest discover -q" : "NODATA:no-python";
        if (!has_bench) u.bench_cmd = "NODATA:no-bench-harness";
        else u.bench_cmd = tools.pytest ? "pytest -q --benchmark-only" : "NODATA:no-bench-runner";
    } else if (lang == "ts") {
        const bool pkg_test = package_json && json_has_script(*package_json, "test");
        const bool pkg_bench = package_json && json_has_script(*package_json, "bench");
        const bool pkg_build = package_json && json_has_script(*package_json, "build");
        if (tsconfig && tools.tsc) u.compile_cmd = "tsc --noEmit -p tsconfig.json";
        else if (pkg_build && tools.npm) u.compile_cmd = "npm run build";
        else u.compile_cmd = "NODATA:no-ts-compiler";
        u.test_cmd = (pkg_test && tools.npm) ? "npm test" : "NODATA:no-test-binary";
        u.bench_cmd = (pkg_bench && tools.npm) ? "npm run bench" : "NODATA:no-bench-harness";
    } else if (lang == "csharp") {
        bool has_test = false;
        bool has_bench = false;
        for (const auto& kv : texts) {
            const std::string name = fs::path(kv.first).filename().string();
            if (str_ends_with(name, "Tests.csproj") || kv.second.find("Microsoft.NET.Test.Sdk") != std::string::npos) {
                has_test = true;
            }
            if (kv.second.find("BenchmarkDotNet") != std::string::npos) has_bench = true;
            if (str_ends_with(name, ".sln") && lower_copy(kv.second).find("test") != std::string::npos) {
                has_test = true;
            }
        }
        u.compile_cmd = tools.dotnet ? "dotnet build" : "NODATA:no-dotnet";
        u.test_cmd = (!has_test) ? "NODATA:no-test-binary"
                                 : (tools.dotnet ? "dotnet test" : "NODATA:no-dotnet");
        u.bench_cmd = (!has_bench) ? "NODATA:no-bench-harness"
                                  : (tools.dotnet ? "dotnet run -c Release --project {SRC}"
                                                  : "NODATA:no-dotnet");
    } else if (lang == "go") {
        const bool has_tests = has_path_fragment_under(files, dir, "_test.go");
        const bool has_bench =
            any_file_contains(root, files, dir, {"_test.go"}, "func Benchmark", 32, 256 * 1024);
        u.compile_cmd = tools.go ? "go build ./..." : "NODATA:no-go";
        u.test_cmd = !has_tests ? "NODATA:no-test-binary" : (tools.go ? "go test ./..." : "NODATA:no-go");
        u.bench_cmd = !has_bench ? "NODATA:no-bench-harness"
                                : (tools.go ? "go test -bench=. ./..." : "NODATA:no-go");
    } else if (lang == "java") {
        const bool has_tests = has_path_fragment_under(files, dir, "src/test/") ||
                               has_path_fragment_under(files, dir, "Test.java");
        const bool has_bench = pom && lower_copy(*pom).find("jmh") != std::string::npos;
        const bool use_gradle = fs::exists(root / dir / "gradlew");
        if (pom && tools.mvn) {
            u.compile_cmd = "mvn -q -DskipTests compile";
            u.test_cmd = has_tests ? "mvn -q test" : "NODATA:no-test-binary";
        } else if (use_gradle) {
            u.compile_cmd = "./gradlew compileJava";
            u.test_cmd = has_tests ? "./gradlew test" : "NODATA:no-test-binary";
        } else if (tools.gradle) {
            u.compile_cmd = "gradle compileJava";
            u.test_cmd = has_tests ? "gradle test" : "NODATA:no-test-binary";
        } else {
            u.compile_cmd = "NODATA:no-java-build-tool";
            u.test_cmd = "NODATA:no-test-binary";
        }
        u.bench_cmd = has_bench ? "NODATA:no-bench-runner" : "NODATA:no-bench-harness";
    } else {
        u.compile_cmd = "NODATA:no-toolchain";
        u.test_cmd = "NODATA:no-test-binary";
        u.bench_cmd = "NODATA:no-bench-harness";
    }

    u.reason = "detected " + lang + "/" + u.build_system + "; " +
               std::to_string(u.manifests.size()) + " manifest(s) parsed";
    if (u.compile_cmd.rfind("NODATA:", 0) == 0) u.reason += "; " + u.compile_cmd;
}

std::string toml_quote(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"': out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    out.push_back('"');
    return out;
}

std::string toml_array(const std::vector<std::string>& items) {
    std::string out = "[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i) out += ", ";
        out += toml_quote(items[i]);
    }
    out += "]";
    return out;
}

struct GoalAccumulator {
    std::unordered_set<std::string> seen;
    std::vector<std::string> out;
};

void extract_goals(const std::string& text, size_t max, GoalAccumulator& acc) {
    static const std::regex numbered(R"(^\s*\d+[.)]\s+)");
    static const std::regex path_re(
        R"(([A-Za-z0-9_][A-Za-z0-9_./-]*\.(?:cpp|cc|cxx|hpp|hh|h|rs|py|ts|tsx|js|cs|go|java|toml|json|ya?ml|md|sh|cmake|txt)))");
    std::istringstream iss(text);
    std::string line;
    bool in_fence = false;
    while (std::getline(iss, line)) {
        if (acc.out.size() >= max) return;
        if (line.find("```") != std::string::npos) { in_fence = !in_fence; continue; }
        if (in_fence) continue;
        std::string s = trim_copy(line);
        if (s.empty()) continue;
        bool marker = false;
        if (s[0] == '#') {
            s = trim_copy(s.substr(s.find_first_not_of('#')));
            marker = true;
        } else if (s.rfind("- ", 0) == 0 || s.rfind("* ", 0) == 0 || s.rfind("+ ", 0) == 0) {
            s = trim_copy(s.substr(2));
            marker = true;
        } else if (std::regex_search(s, numbered)) {
            s = std::regex_replace(s, numbered, "");
            marker = true;
        }
        if (!marker) continue;
        while (!s.empty() && (s.back() == ':' || s.back() == '.')) s.pop_back();
        s = collapse_ws(s);
        if (s.size() < 8 || s[0] == '|') continue;
        if (s.size() > 240) s.resize(240);
        const std::string key = lower_copy(s);
        if (!acc.seen.insert(key).second) continue;
        std::smatch m;
        std::string seed = s;
        if (std::regex_search(s, m, path_re)) seed += " :: target=" + m[1].str();
        else seed += " :: NODATA:no-target-path";
        acc.out.push_back(std::move(seed));
    }
}

} // namespace

OnboardReport onboard_project(const std::string& root_in, const OnboardOptions& opts) {
    OnboardReport report;
    std::error_code ec;
    const fs::path root = fs::weakly_canonical(fs::path(root_in), ec);
    if (ec || !fs::exists(root, ec) || !fs::is_directory(root, ec)) {
        report.nodata.push_back("NODATA:root-not-directory");
        return report;
    }
    report.root = root.string();
    report.project_id = derive_project_slug(root);

    const std::vector<std::string> files = walk_files(root, opts.max_depth, opts.max_entries);
    const HostTools tools = detect_host_tools();

    struct UnitBuild {
        DetectedUnit unit;
        std::map<std::string, std::string> texts;
        bool all_parsed = true;
        std::string bad_manifest;
    };
    std::map<std::pair<std::string, std::string>, UnitBuild> unit_map;

    for (const auto& rel : files) {
        const std::string fname = fs::path(rel).filename().string();
        ManifestKind kind;
        if (!manifest_kind(fname, kind)) continue;
        std::string dir = fs::path(rel).parent_path().generic_string();
        if (dir.empty()) dir = ".";
        const auto key = std::make_pair(dir, kind.language);
        UnitBuild& ub = unit_map[key];
        ub.unit.path = dir;
        ub.unit.language = kind.language;
        ub.unit.manifests.push_back(rel);
        const std::string text = read_file_capped(root / rel, opts.max_bytes_read);
        ub.texts[rel] = text;
        if (!manifest_parses(fname, text)) {
            ub.all_parsed = false;
            if (ub.bad_manifest.empty()) ub.bad_manifest = rel;
        }
    }

    for (auto& kv : unit_map) {
        UnitBuild& ub = kv.second;
        DetectedUnit& u = ub.unit;
        std::sort(u.manifests.begin(), u.manifests.end());
        u.manifests.erase(std::unique(u.manifests.begin(), u.manifests.end()), u.manifests.end());
        std::set<std::string> build_systems;
        for (const auto& m : u.manifests) {
            ManifestKind kind;
            if (manifest_kind(fs::path(m).filename().string(), kind)) {
                build_systems.insert(kind.build_system);
            }
        }
        u.build_system.clear();
        for (const auto& b : build_systems) {
            if (!u.build_system.empty()) u.build_system += "+";
            u.build_system += b;
        }
        derive_unit_commands(u, files, ub.texts, ub.all_parsed, ub.bad_manifest, tools, root);
        report.units.push_back(u);
    }

    /* Plan 01 §8 build-adapter matrix: every known adapter gets an evidence row
     * or an explicit typed NODATA. A row is DETECTED only when a manifest
     * actually produced a unit; an unparsed manifest is never evidence. */
    {
        auto has_adapter = [](const std::string& build_system, const std::string& adapter) {
            size_t pos = 0;
            while (pos <= build_system.size()) {
                const size_t end = build_system.find('+', pos);
                const std::string token = build_system.substr(
                    pos, end == std::string::npos ? std::string::npos : end - pos);
                if (token == adapter) return true;
                if (end == std::string::npos) break;
                pos = end + 1;
            }
            return false;
        };
        auto fill_row = [&](const std::string& adapter, const std::string& language) {
            AdapterEvidenceRow row;
            row.adapter  = adapter;
            row.language = language;
            bool any_parsed = false;
            for (const auto& u : report.units) {
                if (!has_adapter(u.build_system, adapter)) continue;
                ++row.unit_count;
                for (const auto& m : u.manifests) row.manifests.push_back(m);
                if (u.reason.rfind("NODATA:manifest-unparsed", 0) != 0) any_parsed = true;
            }
            std::sort(row.manifests.begin(), row.manifests.end());
            row.manifests.erase(std::unique(row.manifests.begin(), row.manifests.end()),
                                row.manifests.end());
            if (row.unit_count == 0)      row.status = "NODATA:no-manifest";
            else if (!any_parsed)        row.status = "NODATA:manifest-unparsed";
            else                         row.status = "DETECTED";
            report.adapter_matrix.push_back(std::move(row));
        };

        static const struct { const char* adapter; const char* language; } kMatrix[] = {
            {"cmake", "cpp"},            {"make", "cpp"},
            {"compile_commands", "cpp"}, {"cargo", "rust"},
            {"pyproject", "python"},     {"setuptools", "python"},
            {"npm", "ts"},               {"tsc", "ts"},
            {"dotnet", "csharp"},        {"maven", "java"},
            {"gradle", "java"},          {"go", "go"},
        };
        std::set<std::string> known;
        for (const auto& e : kMatrix) {
            known.insert(e.adapter);
            fill_row(e.adapter, e.language);
        }
        /* A detected build system outside the static matrix still gets an
         * honest row instead of being silently dropped. */
        std::set<std::string> extra;
        for (const auto& u : report.units) {
            size_t pos = 0;
            while (pos <= u.build_system.size()) {
                const size_t end = u.build_system.find('+', pos);
                const std::string token = u.build_system.substr(
                    pos, end == std::string::npos ? std::string::npos : end - pos);
                if (!token.empty() && known.count(token) == 0) extra.insert(token);
                if (end == std::string::npos) break;
                pos = end + 1;
            }
        }
        for (const auto& a : extra) fill_row(a, "unknown");
    }

    /* Rights are default-deny from LICENSE* only. */
    const cyber::workspace::RightsClass rights = cyber::workspace::classify_rights(root);
    report.rights = cyber::workspace::rights_class_name(rights);
    report.privacy = "LocalOnly";
    {
        const std::string project_toml = read_file_capped(root / ".cyber" / "project.toml", 256 * 1024);
        if (project_toml.find("privacy_mode = \"PUBLIC\"") != std::string::npos) report.privacy = "Public";
        else if (project_toml.find("privacy_mode = \"INTERNAL\"") != std::string::npos) report.privacy = "Internal";
    }

    /* Plan and prompt sources. */
    for (const auto& rel : files) {
        const std::string ext = fs::path(rel).extension().string();
        if (ext != ".md") continue;
        const bool under_plans = rel.rfind("plans/", 0) == 0;
        const bool under_docs = rel.rfind("docs/", 0) == 0;
        if (under_plans || under_docs || str_ends_with(rel, ".plan.md")) report.plan_files.push_back(rel);
    }
    std::sort(report.plan_files.begin(), report.plan_files.end());
    report.plan_files.erase(std::unique(report.plan_files.begin(), report.plan_files.end()),
                            report.plan_files.end());
    {
        const std::vector<std::string> cyber_files =
            walk_files(root / ".cyber", 4, opts.max_entries);
        for (const auto& rel : cyber_files) {
            const std::string full = ".cyber/" + rel;
            const std::string ext = fs::path(rel).extension().string();
            const bool prompt_dir = rel.rfind("prompts/", 0) == 0 ||
                                    rel.rfind("sessions/", 0) == 0 ||
                                    rel.rfind("commands/", 0) == 0;
            const bool root_md = ext == ".md" && rel.find('/') == std::string::npos;
            if (prompt_dir || root_md) report.prompt_sources.push_back(full);
        }
        std::sort(report.prompt_sources.begin(), report.prompt_sources.end());
        report.prompt_sources.erase(
            std::unique(report.prompt_sources.begin(), report.prompt_sources.end()),
            report.prompt_sources.end());
    }

    /* Goal seeds, deduped across plan and prompt sources. */
    {
        GoalAccumulator acc;
        uint64_t remaining = opts.max_bytes_read;
        const auto consume = [&](const std::string& rel) {
            if (remaining == 0 || acc.out.size() >= opts.max_goal_seeds) return;
            const std::string text = read_file_capped(root / rel, remaining);
            remaining -= std::min<uint64_t>(remaining, text.size());
            extract_goals(text, opts.max_goal_seeds, acc);
        };
        for (const auto& rel : report.plan_files) consume(rel);
        for (const auto& rel : report.prompt_sources) consume(rel);
        report.goal_seeds = std::move(acc.out);
    }

    /* Grammar loading & AST ingestion (Plan 01 §2.2, Plan 04 §2 Layer A).
     * Every detected language gets an availability row, and up to
     * max_ast_files source files are ingested through the
     * Tree-sitter -> native-lexer dispatch under the same byte budget as the
     * rest of onboarding.  A missing grammar is typed NODATA, never a
     * fabricated tree. */
    {
        std::set<std::string> langs;
        for (const auto& u : report.units) langs.insert(u.language);
        for (const auto& rel : files) {
            const std::string l = lang_id_for_path(rel);
            if (!l.empty()) langs.insert(l);
        }
        report.grammars =
            probe_grammars(std::vector<std::string>(langs.begin(), langs.end()));

        uint64_t remaining = opts.max_bytes_read;
        const uint64_t policy_max = opts.max_source_bytes ? opts.max_source_bytes
                                                          : ast_max_source_bytes();
        cyber::kg::HyperKG ast_kg;
        for (const auto& rel : files) {
            if (report.ast_evidence.size() >= opts.max_ast_files || remaining == 0) break;
            const std::string lang = lang_id_for_path(rel);
            if (lang.empty()) continue;
            const fs::path full = root / rel;
            struct stat st {};
            const bool have_stat = ::stat(full.c_str(), &st) == 0 && S_ISREG(st.st_mode);
            AstIngestEvidence ev;
            ev.path = rel;
            ev.lang_id = lang;
            if (have_stat) {
                ev.apparent_bytes  = static_cast<uint64_t>(st.st_size);
                ev.allocated_bytes = static_cast<uint64_t>(st.st_blocks) * 512ull;
                if (stat_is_sparse(st)) {
                    ev.sparse = true;
                    ev.engine = "none";
                    ev.grammar_status = "NODATA:sparse-full-hash";
                    ev.parse_status   = "NODATA:sparse-full-hash";
                    report.ast_evidence.push_back(std::move(ev));
                    continue;
                }
                if (ev.apparent_bytes > policy_max) {
                    ev.oversize = true;
                    ev.engine = "none";
                    ev.grammar_status = "NODATA:oversize-metadata-only";
                    ev.parse_status   = "NODATA:oversize-metadata-only";
                    report.ast_evidence.push_back(std::move(ev));
                    continue;
                }
                if (ev.apparent_bytes > remaining) {
                    ev.engine = "none";
                    ev.grammar_status = "NODATA:onboard-byte-budget";
                    ev.parse_status   = "NODATA:onboard-byte-budget";
                    report.ast_evidence.push_back(std::move(ev));
                    continue;
                }
            }
            const uint64_t file_cap = std::min<uint64_t>(remaining, policy_max);
            const std::string content = read_file_capped(full, file_cap);
            if (content.empty()) continue;
            remaining -= std::min<uint64_t>(remaining, content.size());
            AstParseOutcome po = parse_source_ast_impl(root.string(), rel, lang, content);
            ev = std::move(po.ev);
            if (ev.parse_status == "PARSED") {
                ++report.ast_files_parsed;
                report.ast_nodes += ev.node_count;
                report.ast_native_symbols += ev.native_symbols;
                report.ast_symbols += ev.symbols;
                report.ast_edges += ev.edges;
                if (opts.build_kg && po.parsed_ok) {
                    const AstKgEvidence kev = map_parsed_to_kg(ast_kg, ev, po.parsed, po.edge_assertions);
                    report.kg_nodes = static_cast<uint32_t>(ast_kg.live_node_count());
                    report.kg_edges = static_cast<uint32_t>(ast_kg.edge_count());
                    report.kg_asserted_edges += kev.asserted_edges;
                    for (const auto& nd : kev.nodata) report.ast_kg_nodata.push_back(nd);
                }
            }
            report.ast_evidence.push_back(std::move(ev));
        }

        /* Durable onboarding KG: the init path passes .cyber/kg.db.  The
         * graph is persisted only when apply is requested; a failed write is
         * a typed NODATA, never a claimed persistence. */
        if (opts.apply && opts.build_kg && !opts.kg_db_path.empty()) {
            report.kg_db_path = fs::absolute(fs::path(opts.kg_db_path)).lexically_normal().string();
            const KgPersistenceResult pr =
                persist_kg_sqlite(ast_kg, report.kg_db_path, "onboarding");
            if (pr.ok) {
                report.kg_persisted = true;
                report.kg_persisted_nodes = pr.nodes;
                report.kg_persisted_edges = pr.edges;
                report.kg_sha256 = pr.kg_sha256;
                if (pr.nodes != report.kg_nodes) report.kg_nodes = pr.nodes;
                if (pr.edges != report.kg_edges) report.kg_edges = pr.edges;
            } else {
                report.ast_kg_nodata.push_back(pr.status + " [kg-persist]");
                report.nodata.push_back(pr.status + " [kg-persist]");
            }
        } else if (!opts.kg_db_path.empty() && !opts.apply) {
            report.ast_kg_nodata.push_back("NODATA:kg-persist-requires-apply [kg-persist]");
        }

        /* Optional real LSP session probes (opt-in: spawns a server process). */
        if (opts.probe_lsp_sessions) {
            for (auto& g : report.grammars) {
                LspProbeOptions lpo;
                lpo.timeout_ms = opts.lsp_timeout_ms;
                for (const auto& ev : report.ast_evidence) {
                    if (ev.lang_id == g.lang_id && ev.parse_status == "PARSED") {
                        lpo.probe_file = ev.path;
                        break;
                    }
                }
                LspSessionEvidence le = probe_lsp_session(g.lang_id, root.string(), lpo);
                g.lsp_session_status = le.status;
                g.lsp_session_handshake = le.handshake;
                report.lsp_sessions.push_back(std::move(le));
            }
        }
    }

    /* Typed absence. */
    {
        std::set<std::string> nodata;
        if (report.units.empty()) nodata.insert("NODATA:no-project-units");
        if (report.units.empty()) nodata.insert("NODATA:no-build-adapter");
        for (const auto& u : report.units) {
            const std::string ctx = " [" + u.language + "@" + u.path + "]";
            for (const std::string* field : {&u.compile_cmd, &u.test_cmd, &u.bench_cmd}) {
                if (field->rfind("NODATA:", 0) == 0) nodata.insert(*field + ctx);
            }
            if (u.reason.rfind("NODATA:", 0) == 0) nodata.insert(u.reason + ctx);
        }
        if (report.plan_files.empty()) nodata.insert("NODATA:no-plan-files");
        if (report.prompt_sources.empty()) nodata.insert("NODATA:no-prompt-sources");
        if (report.goal_seeds.empty()) nodata.insert("NODATA:no-goal-seeds");
        for (const auto& g : report.grammars) {
            if (g.status.rfind("NODATA:", 0) == 0) nodata.insert(g.status + " [" + g.lang_id + "]");
            if (g.lsp_status.rfind("NODATA:", 0) == 0) {
                nodata.insert(g.lsp_status + " [" + g.lang_id + "]");
            }
        }
        if (report.ast_evidence.empty()) nodata.insert("NODATA:no-source-files");
        for (const auto& e : report.ast_evidence) {
            if (e.parse_status.rfind("NODATA:", 0) == 0) {
                nodata.insert(e.parse_status + " [" + e.lang_id + "@" + e.path + "]");
            }
        }
        for (const auto& le : report.lsp_sessions) {
            if (le.status.rfind("NODATA:", 0) == 0) {
                nodata.insert(le.status + " [lsp:" + le.lang_id + "]");
            }
        }
        for (const auto& nd : report.ast_kg_nodata) nodata.insert(nd);
        report.nodata.assign(nodata.begin(), nodata.end());
    }

    /* Portable, schema-versioned profile. */
    {
        std::ostringstream t;
        t << "schema_version = 1\n\n"
          << "[project]\n"
          << "id = " << toml_quote(report.project_id) << "\n"
          << "root = \".\"\n"
          << "rights = " << toml_quote(report.rights) << "\n"
          << "privacy = " << toml_quote(report.privacy) << "\n\n";
        for (const auto& u : report.units) {
            t << "[[build.unit]]\n"
              << "path = " << toml_quote(u.path) << "\n"
              << "language = " << toml_quote(u.language) << "\n"
              << "build_system = " << toml_quote(u.build_system) << "\n"
              << "manifests = " << toml_array(u.manifests) << "\n"
              << "reason = " << toml_quote(u.reason) << "\n\n";
        }
        for (const auto& u : report.units) {
            t << "[[tooling]]\n"
              << "unit = " << toml_quote(u.path) << "\n"
              << "language = " << toml_quote(u.language) << "\n"
              << "compile = " << toml_quote(u.compile_cmd) << "\n"
              << "test = " << toml_quote(u.test_cmd) << "\n"
              << "bench = " << toml_quote(u.bench_cmd) << "\n\n";
        }
        t << "[sources]\n"
          << "plan_files = " << toml_array(report.plan_files) << "\n"
          << "prompt_sources = " << toml_array(report.prompt_sources) << "\n"
          << "goal_seeds = " << toml_array(report.goal_seeds) << "\n";
        for (const auto& g : report.grammars) {
            t << "\n[[ast.grammar]]\n"
              << "language = " << toml_quote(g.lang_id) << "\n"
              << "declared = " << toml_quote(g.declared_so) << "\n"
              << "resolved = " << toml_quote(g.resolved_so) << "\n"
              << "runtime = " << toml_quote(g.runtime_so) << "\n"
              << "symbol = " << toml_quote(g.symbol) << "\n"
              << "language_version = " << g.language_version << "\n"
              << "status = " << toml_quote(g.status) << "\n"
              << "lsp_cmd = " << toml_quote(g.lsp_cmd) << "\n"
              << "lsp_status = " << toml_quote(g.lsp_status) << "\n"
              << "lsp_session = " << toml_quote(g.lsp_session_status) << "\n"
              << "lsp_session_handshake = " << (g.lsp_session_handshake ? "true" : "false") << "\n";
        }
        for (const auto& le : report.lsp_sessions) {
            t << "\n[[ast.lsp_session]]\n"
              << "language = " << toml_quote(le.lang_id) << "\n"
              << "program = " << toml_quote(le.program) << "\n"
              << "args = " << toml_quote(le.args_joined) << "\n"
              << "root_uri = " << toml_quote(le.root_uri) << "\n"
              << "status = " << toml_quote(le.status) << "\n"
              << "handshake = " << (le.handshake ? "true" : "false") << "\n"
              << "detail = " << toml_quote(le.detail) << "\n"
              << "semantic_status = " << toml_quote(le.semantic_status) << "\n"
              << "semantic_file = " << toml_quote(le.semantic_file) << "\n"
              << "document_symbols = " << le.document_symbols << "\n"
              << "definitions = " << le.definitions << "\n"
              << "hover = " << (le.hover ? "true" : "false") << "\n"
              << "hover_sha256 = " << toml_quote(le.hover_sha256) << "\n";
        }
        for (const auto& e : report.ast_evidence) {
            t << "\n[[ast.file]]\n"
              << "path = " << toml_quote(e.path) << "\n"
              << "language = " << toml_quote(e.lang_id) << "\n"
              << "engine = " << toml_quote(e.engine) << "\n"
              << "grammar = " << toml_quote(e.grammar_status) << "\n"
              << "parse = " << toml_quote(e.parse_status) << "\n"
              << "root_type = " << toml_quote(e.root_type) << "\n"
              << "dispatch_note = " << toml_quote(e.dispatch_note) << "\n"
              << "parser_source = " << toml_quote(e.parser_source) << "\n"
              << "nodes = " << e.node_count << "\n"
              << "errors = " << e.error_nodes << "\n"
              << "depth = " << e.max_depth << "\n"
              << "native_symbols = " << e.native_symbols << "\n"
              << "native_tokens = " << e.native_tokens << "\n"
              << "symbols = " << e.symbols << "\n"
              << "edges = " << e.edges << "\n"
              << "imports = " << e.imports << "\n"
              << "calls = " << e.calls << "\n"
              << "extraction_sha256 = " << toml_quote(e.extraction_sha256) << "\n"
              << "apparent_bytes = " << e.apparent_bytes << "\n"
              << "allocated_bytes = " << e.allocated_bytes << "\n"
              << "oversize = " << (e.oversize ? "true" : "false") << "\n"
              << "sparse = " << (e.sparse ? "true" : "false") << "\n"
              << "truncated = " << (e.truncated ? "true" : "false") << "\n"
              << "bytes = " << e.bytes << "\n";
        }
        report.profile_toml = t.str();
        report.profile_sha256 = cyber::core::sha256_hex(report.profile_toml);
    }

    report.ok = true;

    if (opts.apply) {
        std::error_code wec;
        const fs::path cyber = root / ".cyber";
        fs::create_directories(cyber, wec);
        if (!wec) {
            std::ofstream p(cyber / "onboard.toml", std::ios::binary | std::ios::trunc);
            if (p) p << report.profile_toml;
            std::ofstream g(cyber / "onboard_goals.txt", std::ios::binary | std::ios::trunc);
            if (g) {
                for (const auto& s : report.goal_seeds) g << s << '\n';
            }
        }
        if (!opts.mission_db_path.empty()) {
            std::string mission_text;
            for (const auto& s : report.goal_seeds) mission_text += s + "\n";
            const MissionBootstrapResult boot =
                bootstrap_mission_ssot(opts.mission_db_path, mission_text);
            if (!boot.ok) {
                report.ok = false;
                report.nodata.push_back("NODATA:mission-bootstrap:" + boot.error);
            }
        }
    }
    return report;
}

/* ============================================================================
 * Grammar loading & AST ingestion (Plan 01 §2.2, Plan 04 §2 Layer A)
 * ============================================================================ */

namespace {

/* Minimal Tree-sitter C ABI.  It is declared here on purpose: the harness
 * builds and runs without the tree-sitter headers installed because every
 * symbol is resolved at runtime through dlopen/dlsym (the same seam as
 * include/cyber/sqlite_dyn.hpp).  The struct layouts are the documented C ABI
 * of tree-sitter 0.2x. */
struct TsLanguage;
struct TsParser;
struct TsTree;
struct TsNode {
    uint32_t      context[4];
    const void*   id;
    const TsTree* tree;
};

struct TsPoint {
    uint32_t row;
    uint32_t column;
};

struct TsRange {
    TsPoint  start_point;
    TsPoint  end_point;
    uint32_t start_byte;
    uint32_t end_byte;
};

struct TsInputEdit {
    uint32_t start_byte;
    uint32_t old_end_byte;
    uint32_t new_end_byte;
    TsPoint  start_point;
    TsPoint  old_end_point;
    TsPoint  new_end_point;
};

struct TsApi {
    void* handle = nullptr;
    std::string runtime_name;
    TsParser* (*parser_new)() = nullptr;
    void (*parser_delete)(TsParser*) = nullptr;
    bool (*parser_set_language)(TsParser*, const TsLanguage*) = nullptr;
    TsTree* (*parser_parse_string)(TsParser*, const TsTree*, const char*, uint32_t) = nullptr;
    void (*tree_delete)(TsTree*) = nullptr;
    TsNode (*tree_root_node)(const TsTree*) = nullptr;
    const char* (*node_type)(TsNode) = nullptr;
    uint32_t (*node_child_count)(TsNode) = nullptr;
    TsNode (*node_child)(TsNode, uint32_t) = nullptr;
    uint32_t (*node_named_child_count)(TsNode) = nullptr;
    TsNode (*node_named_child)(TsNode, uint32_t) = nullptr;
    TsNode (*node_child_by_field_name)(TsNode, const char*, uint32_t) = nullptr;
    uint32_t (*node_start_byte)(TsNode) = nullptr;
    uint32_t (*node_end_byte)(TsNode) = nullptr;
    bool (*node_has_error)(TsNode) = nullptr;
    void (*tree_edit)(TsTree*, const TsInputEdit*) = nullptr;
    TsRange* (*tree_get_changed_ranges)(const TsTree*, const TsTree*, uint32_t*) = nullptr;
    uint32_t (*language_version)(const TsLanguage*) = nullptr;
};

/* True when the runtime exposes every accessor the extraction walk needs.
 * Parsing still works without them (the evidence keeps node counts only). */
bool ts_extraction_available(const TsApi* api) {
    return api && api->node_type && api->node_child_count && api->node_child &&
           api->node_named_child_count && api->node_named_child &&
           api->node_child_by_field_name && api->node_start_byte &&
           api->node_end_byte && api->node_has_error;
}

struct TsGrammarHandle {
    void* handle = nullptr;
    const TsLanguage* language = nullptr;
    uint32_t version = 0;
    std::string path;
};

/* Loaded once and deliberately never dlclose'd: a TSLanguage pointer must
 * outlive every parser and tree that used it.  The objects themselves are
 * owned by function-local statics (freed by the runtime at exit) so a leak
 * checker sees no unreferenced allocation - the open handles stay reachable
 * through the loader. */
TsApi* g_ts_api = nullptr;
std::unordered_map<std::string, TsGrammarHandle*> g_ts_grammars;
std::unordered_map<std::string, GrammarAvailability> g_grammar_cache;
std::mutex g_ts_mu;

std::deque<TsGrammarHandle>& grammar_store() {
    static std::deque<TsGrammarHandle> store;
    return store;
}

template <typename Fn>
bool resolve_ts_fn(void* handle, const char* name, Fn* out) {
    void* sym = ::dlsym(handle, name);
    if (!sym) return false;
    *out = reinterpret_cast<Fn>(sym);
    return true;
}

bool ts_disabled() {
    const char* v = std::getenv("CYBER_TS_DISABLE");
    return v && *v && std::string(v) != "0";
}

TsApi* load_ts_api() {
    if (g_ts_api) return g_ts_api;
    static TsApi api; /* process lifetime; freed by the runtime at exit */
    std::vector<std::string> candidates;
    const char* env = std::getenv("CYBER_TS_RUNTIME_SO");
    if (env && *env) candidates.emplace_back(env);
    /* A host can carry several runtimes: the unversioned dev symlink is the
     * newest install, while a stale libtree-sitter.so.0 from the distro may
     * only speak an older language ABI.  Try .so first; CYBER_TS_RUNTIME_SO
     * pins an exact object when the host disagrees. */
    candidates.emplace_back("libtree-sitter.so");
    candidates.emplace_back("libtree-sitter.so.0");
    for (const auto& cand : candidates) {
        void* h = ::dlopen(cand.c_str(), RTLD_NOW | RTLD_LOCAL);
        if (!h) continue;
        TsApi candidate;
        const bool ok =
            resolve_ts_fn(h, "ts_parser_new", &candidate.parser_new) &&
            resolve_ts_fn(h, "ts_parser_delete", &candidate.parser_delete) &&
            resolve_ts_fn(h, "ts_parser_set_language", &candidate.parser_set_language) &&
            resolve_ts_fn(h, "ts_parser_parse_string", &candidate.parser_parse_string) &&
            resolve_ts_fn(h, "ts_tree_delete", &candidate.tree_delete) &&
            resolve_ts_fn(h, "ts_tree_root_node", &candidate.tree_root_node) &&
            resolve_ts_fn(h, "ts_node_type", &candidate.node_type) &&
            resolve_ts_fn(h, "ts_node_child_count", &candidate.node_child_count) &&
            resolve_ts_fn(h, "ts_node_child", &candidate.node_child) &&
            resolve_ts_fn(h, "ts_node_has_error", &candidate.node_has_error);
        /* Renamed in tree-sitter 0.27: ts_language_version ->
         * ts_language_abi_version.  Optional either way: the authoritative
         * compatibility check is ts_parser_set_language. */
        if (ok && !resolve_ts_fn(h, "ts_language_abi_version", &candidate.language_version)) {
            resolve_ts_fn(h, "ts_language_version", &candidate.language_version);
        }
        /* AST extraction accessors.  Optional: a runtime that lacks them can
         * still parse and count nodes, but the extraction walk says NODATA. */
        if (ok) {
            resolve_ts_fn(h, "ts_node_named_child_count", &candidate.node_named_child_count);
            resolve_ts_fn(h, "ts_node_named_child", &candidate.node_named_child);
            resolve_ts_fn(h, "ts_node_child_by_field_name", &candidate.node_child_by_field_name);
            resolve_ts_fn(h, "ts_node_start_byte", &candidate.node_start_byte);
            resolve_ts_fn(h, "ts_node_end_byte", &candidate.node_end_byte);
            resolve_ts_fn(h, "ts_tree_edit", &candidate.tree_edit);
            resolve_ts_fn(h, "ts_tree_get_changed_ranges", &candidate.tree_get_changed_ranges);
        }
        if (!ok) {
            ::dlclose(h);
            continue;
        }
        candidate.handle = h;
        candidate.runtime_name = cand;
        api = candidate;
        g_ts_api = &api;
        return g_ts_api;
    }
    return nullptr;
}

std::vector<std::string> grammar_dirs() {
    std::vector<std::string> dirs;
    const char* env = std::getenv("CYBER_TS_GRAMMAR_DIR");
    if (env && *env) {
        const std::string s(env);
        size_t start = 0;
        while (start <= s.size()) {
            const size_t end = s.find(':', start);
            const std::string d =
                s.substr(start, end == std::string::npos ? std::string::npos : end - start);
            if (!d.empty()) dirs.push_back(d);
            if (end == std::string::npos) break;
            start = end + 1;
        }
        return dirs; /* an explicit setting is a pin, not a hint */
    }
    for (const char* d : {"/usr/local/lib", "/usr/lib/x86_64-linux-gnu", "/usr/lib64",
                          "/usr/lib"}) {
        dirs.emplace_back(d);
    }
    return dirs;
}

bool grammar_dir_pinned() {
    const char* env = std::getenv("CYBER_TS_GRAMMAR_DIR");
    return env && *env;
}

/* The Tree-sitter export name for an adapter language id.  Empty means the
 * adapter has no grammar mapping and must say so instead of guessing one. */
std::string grammar_symbol(const std::string& lang_id) {
    static const std::unordered_map<std::string, std::string> kSymbols = {
        {"cpp", "tree_sitter_cpp"},       {"c", "tree_sitter_c"},
        {"rust", "tree_sitter_rust"},     {"python", "tree_sitter_python"},
        {"csharp", "tree_sitter_c_sharp"}, {"go", "tree_sitter_go"},
        {"ts", "tree_sitter_typescript"}, {"tsx", "tree_sitter_tsx"},
        {"javascript", "tree_sitter_javascript"}, {"java", "tree_sitter_java"},
        {"ruby", "tree_sitter_ruby"},     {"php", "tree_sitter_php"},
        {"kotlin", "tree_sitter_kotlin"}, {"swift", "tree_sitter_swift"},
        {"scala", "tree_sitter_scala"},   {"lua", "tree_sitter_lua"},
        {"zig", "tree_sitter_zig"},       {"haskell", "tree_sitter_haskell"},
        {"sql", "tree_sitter_sql"},       {"xaml", "tree_sitter_xaml"},
    };
    const auto it = kSymbols.find(lang_id);
    return it == kSymbols.end() ? std::string{} : it->second;
}

bool has_pack_defaults(const std::string& lang_id) {
    static const std::unordered_set<std::string> kKnown = {
        "cpp", "c", "rust", "python", "csharp", "go", "ts", "tsx", "javascript", "java"};
    return kKnown.count(lang_id) > 0;
}

std::string first_word(const std::string& s) {
    const size_t sp = s.find_first_of(" \t");
    return s.substr(0, sp == std::string::npos ? s.size() : sp);
}

constexpr uint32_t kTsMinLanguageVersion = 13; /* tree-sitter api.h contract */
constexpr uint32_t kTsNodeCap = 200000;          /* bounded walk per file */
constexpr uint32_t kTsSymbolCap = 20000;         /* bounded extraction per file */
constexpr uint32_t kTsEdgeCap   = 50000;

std::vector<std::string> split_words(const std::string& s) {
    std::vector<std::string> out;
    std::istringstream iss(s);
    std::string w;
    while (iss >> w) out.push_back(w);
    return out;
}

/* One token-safe reason suffix: no whitespace, bounded length. */
std::string sanitize_reason(std::string s, size_t cap = 160) {
    for (char& c : s) {
        if (std::isspace(static_cast<unsigned char>(c))) c = '_';
    }
    if (s.size() > cap) s.resize(cap);
    return s;
}

uint64_t fnv1a64(std::string_view s) {
    uint64_t h = 1469598103934665603ull;
    for (unsigned char c : s) {
        h ^= c;
        h *= 1099511628211ull;
    }
    return h;
}

/* ---- Tree-sitter node access helpers ------------------------------------- */

bool ts_node_null(TsNode n) { return n.id == nullptr; }

std::string ts_type(const TsApi* api, TsNode n) {
    if (!api || !api->node_type || ts_node_null(n)) return {};
    const char* t = api->node_type(n);
    return t ? std::string(t) : std::string{};
}

std::string ts_text(const TsApi* api, TsNode n, std::string_view src, size_t cap = 4096) {
    if (!api || !api->node_start_byte || !api->node_end_byte || ts_node_null(n)) return {};
    const uint32_t b = api->node_start_byte(n);
    const uint32_t e = api->node_end_byte(n);
    if (b >= src.size() || e <= b) return {};
    const size_t len = std::min<size_t>({static_cast<size_t>(e - b), src.size() - b, cap});
    return std::string(src.substr(b, len));
}

TsNode ts_field(const TsApi* api, TsNode n, const char* name) {
    if (!api || !api->node_child_by_field_name || ts_node_null(n)) return TsNode{};
    return api->node_child_by_field_name(n, name, static_cast<uint32_t>(std::strlen(name)));
}

bool ts_is(const std::string& type, std::initializer_list<const char*> names) {
    for (const char* n : names) {
        if (type == n) return true;
    }
    return false;
}

bool ts_is_function_decl(const std::string& t) {
    return ts_is(t, {"function_definition", "function_declaration", "function_item",
                     "method_definition", "method_declaration", "constructor_declaration",
                     "destructor_declaration", "local_function_statement",
                     "generator_function_declaration", "function_statement"});
}

bool ts_is_type_decl(const std::string& t) {
    return ts_is(t, {"class_specifier", "struct_specifier", "union_specifier",
                     "enum_specifier", "class_declaration", "struct_declaration",
                     "interface_declaration", "enum_declaration", "record_declaration",
                     "class_definition", "struct_item", "enum_item", "trait_item",
                     "type_declaration", "type_spec", "object_declaration",
                     "delegate_declaration", "annotation_type_declaration",
                     "record_struct_declaration"});
}

bool ts_is_scope_decl(const std::string& t) {
    return ts_is(t, {"namespace_definition", "namespace_declaration", "mod_item",
                     "impl_item", "module", "module_declaration"});
}

bool ts_is_import_decl(const std::string& t) {
    return ts_is(t, {"preproc_include", "use_declaration", "import_statement",
                     "import_from_statement", "import_declaration", "using_directive",
                     "using_declaration", "package_clause", "extern_crate_declaration",
                     "include_expression"});
}

bool ts_is_call_expr(const std::string& t) {
    return ts_is(t, {"call_expression", "call", "function_call_expression",
                     "method_invocation", "invocation_expression", "macro_invocation",
                     "new_expression"});
}

std::string ts_type_kind(const std::string& t) {
    if (ts_is(t, {"class_specifier", "class_declaration", "class_definition"})) return "class";
    if (ts_is(t, {"struct_specifier", "struct_declaration", "struct_item",
                  "record_struct_declaration"})) return "struct";
    if (t == "union_specifier") return "union";
    if (ts_is(t, {"enum_specifier", "enum_declaration", "enum_item"})) return "enum";
    if (t == "interface_declaration") return "interface";
    if (t == "record_declaration") return "record";
    if (t == "trait_item") return "trait";
    if (t == "type_declaration") return "type";
    if (t == "object_declaration") return "object";
    if (t == "delegate_declaration") return "delegate";
    if (t == "annotation_type_declaration") return "annotation";
    return "type";
}

/* Resolve a declaration's name through declarator wrappers (C/C++ nested
 * function/pointer declarators) and name fields (most other grammars). */
std::string ts_decl_name(const TsApi* api, TsNode n, std::string_view src, int depth = 0) {
    if (!api || depth > 8 || ts_node_null(n)) return {};
    for (const char* field : {"name", "declarator"}) {
        const TsNode c = ts_field(api, n, field);
        if (ts_node_null(c)) continue;
        const std::string t = ts_type(api, c);
        const std::string text = ts_text(api, c, src, 512);
        if (ts_is(t, {"identifier", "field_identifier", "type_identifier",
                      "namespace_identifier", "property_identifier", "operator_name",
                      "destructor_name", "constant", "simple_identifier",
                      "scoped_identifier", "qualified_identifier"})) {
            return text;
        }
        const std::string sub = ts_decl_name(api, c, src, depth + 1);
        if (!sub.empty()) return sub;
    }
    const uint32_t named = api->node_named_child_count ? api->node_named_child_count(n) : 0;
    for (uint32_t i = 0; i < named && i < 8; ++i) {
        const TsNode c = api->node_named_child(n, i);
        const std::string t = ts_type(api, c);
        if (t.find("identifier") != std::string::npos) return ts_text(api, c, src, 512);
        const std::string sub = ts_decl_name(api, c, src, depth + 1);
        if (!sub.empty()) return sub;
    }
    return {};
}

/* A scope declaration (namespace/mod/impl) names its scope, not a symbol. */
std::string ts_scope_name(const TsApi* api, TsNode n, std::string_view src) {
    if (!api || ts_node_null(n)) return {};
    for (const char* field : {"name", "type"}) {
        const TsNode c = ts_field(api, n, field);
        if (!ts_node_null(c)) {
            std::string text = collapse_ws(ts_text(api, c, src, 512));
            const size_t lt = text.find('<');
            if (lt != std::string::npos) text.resize(lt);
            if (!text.empty()) return text;
        }
    }
    /* Some grammars expose the name as a bare named child. */
    const uint32_t named = api->node_named_child_count ? api->node_named_child_count(n) : 0;
    for (uint32_t i = 0; i < named && i < 6; ++i) {
        const TsNode c = api->node_named_child(n, i);
        const std::string t = ts_type(api, c);
        if (t.find("identifier") != std::string::npos) {
            std::string text = collapse_ws(ts_text(api, c, src, 512));
            const size_t lt = text.find('<');
            if (lt != std::string::npos) text.resize(lt);
            return text;
        }
    }
    return {};
}

std::string ts_last_identifier(const std::string& s) {
    size_t end = s.size();
    while (end > 0) {
        const unsigned char c = static_cast<unsigned char>(s[end - 1]);
        if (std::isalnum(c) || c == '_' || c == '$') break;
        --end;
    }
    size_t start = end;
    while (start > 0) {
        const unsigned char c = static_cast<unsigned char>(s[start - 1]);
        if (!(std::isalnum(c) || c == '_' || c == '$')) break;
        --start;
    }
    return s.substr(start, end - start);
}

std::string strip_quotes_and_brackets(std::string s) {
    s = trim_copy(s);
    if (s.size() >= 2) {
        const char f = s.front();
        const char b = s.back();
        if ((f == '"' && b == '"') || (f == '\'' && b == '\'') || (f == '`' && b == '`') ||
            (f == '<' && b == '>')) {
            s = s.substr(1, s.size() - 2);
        }
    }
    return trim_copy(s);
}

/* Import/include target: a quoted literal when the syntax has one, else the
 * text after the leading keyword. */
std::string ts_import_target(const TsApi* api, TsNode n, std::string_view src) {
    const std::string type = ts_type(api, n);
    std::string raw;
    for (const char* field : {"path", "source", "module_name", "argument", "name", "module"}) {
        const TsNode c = ts_field(api, n, field);
        if (!ts_node_null(c)) {
            raw = ts_text(api, c, src, 1024);
            break;
        }
    }
    if (raw.empty()) raw = ts_text(api, n, src, 1024);
    raw = collapse_ws(raw);

    const size_t q = raw.find_first_of("\"'`");
    if (q != std::string::npos) {
        const char quote = raw[q];
        const size_t close = raw.find(quote, q + 1);
        if (close != std::string::npos) return raw.substr(q + 1, close - q - 1);
    }
    if (type == "preproc_include") {
        std::string rest = raw;
        const size_t inc = rest.find("include");
        if (inc != std::string::npos) rest = rest.substr(inc + 7);
        return strip_quotes_and_brackets(rest);
    }
    for (const char* kw : {"package ", "using ", "import ", "use ", "from ", "extern crate "}) {
        if (raw.rfind(kw, 0) == 0) {
            raw = raw.substr(std::strlen(kw));
            break;
        }
    }
    const size_t brace = raw.find('{');
    if (brace != std::string::npos) raw.resize(brace);
    while (!raw.empty() && (raw.back() == ';' || raw.back() == ',' || raw.back() == ' ')) {
        raw.pop_back();
    }
    return raw;
}

/* Callee text of a call-like node, normalized for identity. */
std::string ts_call_target(const TsApi* api, TsNode n, std::string_view src) {
    TsNode callee = ts_field(api, n, "function");
    if (ts_node_null(callee)) callee = ts_field(api, n, "name");
    if (ts_node_null(callee)) callee = ts_field(api, n, "method");
    if (ts_node_null(callee)) callee = ts_field(api, n, "constructor");
    std::string text;
    if (!ts_node_null(callee)) {
        text = ts_text(api, callee, src, 512);
    } else if (api->node_named_child_count && api->node_named_child_count(n) > 0) {
        text = ts_text(api, api->node_named_child(n, 0), src, 512);
    }
    text = collapse_ws(text);
    /* Drop template arguments: make<T>(...) is a call to make. */
    const size_t lt = text.find('<');
    if (lt != std::string::npos && text.find('>', lt) != std::string::npos) {
        text.resize(lt);
    }
    return text;
}

/* ---- AST extraction context --------------------------------------------- */

struct TsExtractCtx {
    const TsApi* api = nullptr;
    std::string_view src;
    std::string repo;
    std::string path;
    std::string lang_id;
    std::string parser_source;
    cyber::kg::ParseResult* out = nullptr;
    std::vector<std::string> scopes;
    std::string current_fn;
    std::unordered_map<std::string, std::string> decl_by_name;
    std::unordered_set<std::string> symbol_keys;
    std::unordered_set<std::string> edge_keys;
    std::vector<cyber::kg::EdgeAssertion>* assertions = nullptr;
    std::vector<uint32_t> line_starts;
    uint32_t imports = 0;
    uint32_t calls = 0;
    bool truncated = false;
};

void ts_build_line_index(TsExtractCtx& ctx) {
    ctx.line_starts.clear();
    ctx.line_starts.push_back(0);
    for (size_t i = 0; i < ctx.src.size(); ++i) {
        if (ctx.src[i] == '\n') ctx.line_starts.push_back(static_cast<uint32_t>(i + 1));
    }
}

uint32_t ts_line_of(const TsExtractCtx& ctx, uint32_t offset) {
    const auto it = std::upper_bound(ctx.line_starts.begin(), ctx.line_starts.end(), offset);
    return static_cast<uint32_t>(std::max<ptrdiff_t>(1, it - ctx.line_starts.begin()));
}

TsPoint ts_point_at(const std::vector<uint32_t>& line_starts, uint32_t offset) {
    TsPoint p;
    if (line_starts.empty()) return p;
    const auto it = std::upper_bound(line_starts.begin(), line_starts.end(), offset);
    const size_t idx = static_cast<size_t>(std::max<ptrdiff_t>(1, it - line_starts.begin())) - 1;
    p.row = static_cast<uint32_t>(idx);
    p.column = offset >= line_starts[idx] ? offset - line_starts[idx] : 0;
    return p;
}

std::vector<uint32_t> ts_line_starts(std::string_view src) {
    std::vector<uint32_t> starts{0};
    for (size_t i = 0; i < src.size(); ++i) {
        if (src[i] == '\n') starts.push_back(static_cast<uint32_t>(i + 1));
    }
    return starts;
}

cyber::kg::AstSpan ts_span(const TsExtractCtx& ctx, TsNode n) {
    cyber::kg::AstSpan span;
    if (!ctx.api->node_start_byte || !ctx.api->node_end_byte) return span;
    span.start_byte = ctx.api->node_start_byte(n);
    span.end_byte   = ctx.api->node_end_byte(n);
    span.start_line = ts_line_of(ctx, span.start_byte);
    span.end_line   = ts_line_of(ctx, span.end_byte > span.start_byte ? span.end_byte - 1
                                                                     : span.end_byte);
    return span;
}

std::string ts_make_qname(const std::vector<std::string>& scopes, const std::string& name) {
    if (name.find("::") != std::string::npos) return name;
    if (scopes.empty()) return name;
    /* Scopes hold fully-qualified names already; the innermost one is the
     * complete prefix, so joining every entry would duplicate prefixes. */
    return scopes.back() + "::" + name;
}

void ts_push_symbol(TsExtractCtx& ctx, const std::string& kind, const std::string& name,
                    const std::string& qname, const std::string& usr_kind,
                    const cyber::kg::AstSpan& span, uint8_t mit_layer) {
    if (name.empty() || name.size() > 512) return;
    if (ctx.out->symbols.size() >= kTsSymbolCap) {
        ctx.truncated = true;
        return;
    }
    cyber::kg::ExtractedSymbol sym;
    sym.kind       = kind;
    sym.name       = name;
    sym.qname      = qname;
    sym.path       = ctx.path;
    sym.usr        = "ts:" + ctx.lang_id + ":" + usr_kind + ":" + qname;
    sym.lang       = cyber::kg::detect_language(ctx.path);
    sym.span       = span;
    sym.cid        = cyber::kg::compute_symbol_cid(ctx.repo, sym.kind, sym.qname, sym.path, sym.usr);
    sym.wl_hash    = fnv1a64(kind + "|" + qname);
    sym.token_cost = std::max<uint32_t>(4, (span.end_byte - span.start_byte) / 8);
    sym.mit_layer  = mit_layer;
    sym.extra_tag  = name;
    if (!ctx.symbol_keys.insert(sym.cid).second) return;
    ctx.out->symbols.push_back(std::move(sym));
}

void ts_push_edge(TsExtractCtx& ctx, const std::string& src_q, const std::string& dst_q,
                  cyber::kg::RelationFamily family, const std::string& relation,
                  const cyber::kg::AstSpan& span, uint32_t confidence) {
    if (src_q.empty() || dst_q.empty()) return;
    if (ctx.out->edges.size() >= kTsEdgeCap) {
        ctx.truncated = true;
        return;
    }
    const std::string key = relation + "|" + src_q + "|" + dst_q;
    if (!ctx.edge_keys.insert(key).second) return;
    cyber::kg::ExtractedEdge e;
    e.src_qname     = src_q;
    e.dst_qname     = dst_q;
    e.family        = family;
    e.relation_name = relation;
    e.span          = span;
    std::string evidence = ctx.lang_id + "|" + ctx.path + "|" + relation + "|" + src_q + "|" +
                           dst_q + "|";
    if (span.start_byte < ctx.src.size()) {
        evidence += std::string(ctx.src.substr(
            span.start_byte,
            std::min<size_t>(span.end_byte - span.start_byte, ctx.src.size() - span.start_byte)));
    }
    const std::string evidence_sha = cyber::core::sha256_hex(evidence);
    ctx.out->edges.push_back(std::move(e));
    if (ctx.assertions) {
        ctx.assertions->push_back(cyber::kg::EdgeAssertion{
            ctx.parser_source, confidence, evidence_sha, 1});
    }
}

/* First pass: every declaration qname, so forward calls resolve. */
void ts_precollect_decls(TsExtractCtx& ctx, TsNode root) {
    struct Frame {
        TsNode node;
        bool exit;
        size_t mark;
    };
    std::vector<Frame> stack;
    stack.push_back({root, false, 0});
    uint32_t visited = 0;
    while (!stack.empty()) {
        const Frame f = stack.back();
        stack.pop_back();
        if (f.exit) {
            ctx.scopes.resize(f.mark);
            continue;
        }
        if (visited >= kTsNodeCap) break;
        ++visited;
        const std::string type = ts_type(ctx.api, f.node);
        const size_t mark = ctx.scopes.size();
        if (ts_is_function_decl(type)) {
            const std::string name = ts_decl_name(ctx.api, f.node, ctx.src);
            if (!name.empty()) {
                const std::string q = ts_make_qname(ctx.scopes, name);
                const std::string last = ts_last_identifier(name);
                if (!last.empty()) ctx.decl_by_name.emplace(last, q);
            }
        } else if (ts_is_type_decl(type) || ts_is_scope_decl(type)) {
            const std::string name = ts_is_scope_decl(type)
                ? ts_scope_name(ctx.api, f.node, ctx.src)
                : ts_decl_name(ctx.api, f.node, ctx.src);
            if (!name.empty()) {
                const std::string q = ts_make_qname(ctx.scopes, name);
                const std::string last = ts_last_identifier(name);
                if (!last.empty()) ctx.decl_by_name.emplace(last, q);
                ctx.scopes.push_back(q);
            }
        }
        stack.push_back({f.node, true, mark});
        const uint32_t children = ctx.api->node_child_count
                                     ? ctx.api->node_child_count(f.node) : 0;
        for (uint32_t i = children; i-- > 0;) {
            stack.push_back({ctx.api->node_child(f.node, i), false, 0});
        }
    }
    ctx.scopes.clear();
}

struct TsWalkStats {
    uint32_t nodes = 0;
    uint32_t errors = 0;
    uint32_t max_depth = 0;
};

TsWalkStats ts_walk_extract(TsExtractCtx& ctx, TsNode root) {
    struct Frame {
        TsNode node;
        uint32_t depth;
        bool exit;
        size_t mark;
        std::string prev_fn;
    };
    std::vector<Frame> stack;
    stack.push_back({root, 0, false, 0, {}});
    TsWalkStats stats;
    while (!stack.empty()) {
        Frame f = std::move(stack.back());
        stack.pop_back();
        if (f.exit) {
            ctx.scopes.resize(f.mark);
            ctx.current_fn = std::move(f.prev_fn);
            continue;
        }
        if (stats.nodes >= kTsNodeCap) {
            ctx.truncated = true;
            break;
        }
        ++stats.nodes;
        stats.max_depth = std::max(stats.max_depth, f.depth);
        if (ctx.api->node_has_error(f.node)) ++stats.errors;

        const std::string type = ts_type(ctx.api, f.node);
        const size_t mark = ctx.scopes.size();
        std::string prev_fn = ctx.current_fn;

        if (ts_is_function_decl(type)) {
            const std::string name = ts_decl_name(ctx.api, f.node, ctx.src);
            if (!name.empty()) {
                const std::string q = ts_make_qname(ctx.scopes, name);
                ts_push_symbol(ctx, "function", name, q, "function", ts_span(ctx, f.node), 4);
                const std::string last = ts_last_identifier(name);
                if (!last.empty()) ctx.decl_by_name.emplace(last, q);
                ctx.current_fn = q;
            }
        } else if (ts_is_type_decl(type)) {
            const std::string name = ts_decl_name(ctx.api, f.node, ctx.src);
            if (!name.empty()) {
                const std::string q = ts_make_qname(ctx.scopes, name);
                ts_push_symbol(ctx, ts_type_kind(type), name, q, "type", ts_span(ctx, f.node), 3);
                const std::string last = ts_last_identifier(name);
                if (!last.empty()) ctx.decl_by_name.emplace(last, q);
                ctx.scopes.push_back(q);
            }
        } else if (ts_is_scope_decl(type)) {
            const std::string name = ts_scope_name(ctx.api, f.node, ctx.src);
            if (!name.empty()) ctx.scopes.push_back(ts_make_qname(ctx.scopes, name));
        } else if (ts_is_import_decl(type)) {
            const std::string target = ts_import_target(ctx.api, f.node, ctx.src);
            if (!target.empty()) {
                const bool include = type == "preproc_include";
                const std::string relation = include ? "includes" : "imports";
                const std::string ref_q = "import::" + target;
                const cyber::kg::AstSpan span = ts_span(ctx, f.node);
                ts_push_symbol(ctx, "import", target, ref_q, "import", span, 3);
                ts_push_edge(ctx, ctx.path, ref_q, cyber::kg::RelationFamily::Structural,
                             relation, span, 65536);
                ++ctx.imports;
            }
        } else if (ts_is_call_expr(type) && !ctx.current_fn.empty()) {
            const std::string callee = ts_call_target(ctx.api, f.node, ctx.src);
            if (!callee.empty()) {
                const std::string last = ts_last_identifier(callee);
                const cyber::kg::AstSpan span = ts_span(ctx, f.node);
                std::string dst;
                uint32_t confidence = 0x8000; /* 0.5: unresolved callee */
                const auto it = ctx.decl_by_name.find(last);
                if (it != ctx.decl_by_name.end()) {
                    dst = it->second;
                    confidence = 0xB000; /* 0.6875: name-resolved */
                } else {
                    dst = "call::" + callee;
                    ts_push_symbol(ctx, "call_target", last.empty() ? callee : last, dst,
                                   "call", span, 5);
                }
                ts_push_edge(ctx, ctx.current_fn, dst, cyber::kg::RelationFamily::Functional,
                             "calls", span, confidence);
                ++ctx.calls;
            }
        }

        stack.push_back({f.node, f.depth, true, mark, std::move(prev_fn)});
        const uint32_t children = ctx.api->node_child_count
                                     ? ctx.api->node_child_count(f.node) : 0;
        for (uint32_t i = children; i-- > 0;) {
            stack.push_back({ctx.api->node_child(f.node, i), f.depth + 1, false, 0, {}});
        }
    }
    return stats;
}

/* Counting-only walk for runtimes without the extraction accessors. */
TsWalkStats ts_walk_count(const TsApi* api, TsNode root) {
    TsWalkStats stats;
    std::vector<std::pair<TsNode, uint32_t>> stack;
    stack.emplace_back(root, 0);
    while (!stack.empty() && stats.nodes < kTsNodeCap) {
        const auto [node, depth] = stack.back();
        stack.pop_back();
        ++stats.nodes;
        stats.max_depth = std::max(stats.max_depth, depth);
        if (api->node_has_error(node)) ++stats.errors;
        const uint32_t children = api->node_child_count(node);
        for (uint32_t i = children; i-- > 0;) {
            stack.emplace_back(api->node_child(node, i), depth + 1);
        }
    }
    return stats;
}

/* Canonical digest of an extraction: sorted symbol and edge identities. */
std::string ast_extraction_sha256(const cyber::kg::ParseResult& parsed) {
    std::vector<std::string> lines;
    lines.reserve(parsed.symbols.size() + parsed.edges.size());
    for (const auto& s : parsed.symbols) {
        lines.push_back("S|" + s.kind + "|" + s.qname + "|" + s.usr);
    }
    for (const auto& e : parsed.edges) {
        lines.push_back("E|" + e.relation_name + "|" + e.src_qname + "|" + e.dst_qname);
    }
    std::sort(lines.begin(), lines.end());
    std::string blob;
    for (const auto& l : lines) {
        blob += l;
        blob.push_back('\n');
    }
    return cyber::core::sha256_hex(blob);
}

uint32_t count_relation(const cyber::kg::ParseResult& parsed, const char* relation) {
    uint32_t n = 0;
    for (const auto& e : parsed.edges) {
        if (e.relation_name == relation) ++n;
    }
    return n;
}

std::string edge_assertion_key(const std::string& src, const std::string& dst,
                               const std::string& relation) {
    return relation + "|" + src + "|" + dst;
}

} // namespace

const char* ast_engine_name(AstEngine engine) noexcept {
    switch (engine) {
        case AstEngine::TreeSitter:  return "tree-sitter";
        case AstEngine::NativeLexer: return "native-lexer";
    }
    return "unknown";
}

std::string lang_id_for_path(const std::string& path) {
    const std::string ext = fs::path(path).extension().string();
    if (ext == ".cpp" || ext == ".cc" || ext == ".cxx" || ext == ".hpp" || ext == ".hh" ||
        ext == ".hxx" || ext == ".h" || ext == ".ipp" || ext == ".tpp") {
        return "cpp";
    }
    if (ext == ".c") return "c";
    if (ext == ".rs") return "rust";
    if (ext == ".py" || ext == ".pyi") return "python";
    if (ext == ".cs") return "csharp";
    if (ext == ".go") return "go";
    if (ext == ".ts" || ext == ".mts" || ext == ".cts") return "ts";
    if (ext == ".tsx") return "tsx";
    if (ext == ".js" || ext == ".mjs" || ext == ".cjs") return "javascript";
    if (ext == ".java") return "java";
    if (ext == ".rb") return "ruby";
    if (ext == ".php") return "php";
    if (ext == ".kt" || ext == ".kts") return "kotlin";
    if (ext == ".swift") return "swift";
    if (ext == ".scala") return "scala";
    if (ext == ".lua") return "lua";
    if (ext == ".zig") return "zig";
    if (ext == ".hs") return "haskell";
    if (ext == ".sql") return "sql";
    if (ext == ".xaml") return "xaml";
    return {};
}

GrammarAvailability probe_grammar(const std::string& lang_id, const std::string& grammar_so) {
    GrammarAvailability out;
    out.lang_id = lang_id;
    if (has_pack_defaults(lang_id)) {
        const CyberLanguagePackSpec pack = make_default_pack(lang_id);
        out.declared_so = grammar_so.empty() ? std::string(pack.ts_grammar_so) : grammar_so;
        out.lsp_cmd = pack.lsp_cmd;
    } else {
        out.declared_so = grammar_so;
    }
    {
        const std::string exe = first_word(out.lsp_cmd);
        if (exe.empty()) {
            out.lsp_status = "NODATA:lsp-not-declared";
        } else if (tool_available(exe)) {
            out.lsp_status = "AVAILABLE";
        } else {
            out.lsp_status = "NODATA:lsp-not-installed:" + exe;
        }
        out.lsp_session_status = "NODATA:lsp-session-not-probed";
    }
    out.symbol = grammar_symbol(lang_id);
    if (out.symbol.empty()) {
        out.status = "NODATA:no-grammar-mapping:" + lang_id;
        return out;
    }
    if (out.declared_so.empty()) {
        out.status = "NODATA:no-declared-grammar:" + lang_id;
        return out;
    }

    std::lock_guard<std::mutex> lk(g_ts_mu);
    const std::string key =
        lang_id + "|" + out.declared_so + "|" + (ts_disabled() ? "disabled" : "enabled");
    const auto cached = g_grammar_cache.find(key);
    if (cached != g_grammar_cache.end()) return cached->second;

    if (ts_disabled()) {
        out.status = "NODATA:tree-sitter-disabled";
        g_grammar_cache.emplace(key, out);
        return out;
    }

    TsApi* api = load_ts_api();
    if (!api) {
        out.status = "NODATA:tree-sitter-runtime-absent";
        g_grammar_cache.emplace(key, out);
        return out;
    }
    out.runtime_loaded = true;
    out.runtime_so = api->runtime_name;

    const std::string grammar_key = lang_id + "|" + out.declared_so;
    TsGrammarHandle* grammar = nullptr;
    const auto found = g_ts_grammars.find(grammar_key);
    if (found != g_ts_grammars.end()) {
        grammar = found->second;
    } else {
        std::string open_path = out.declared_so;
        if (open_path.find('/') == std::string::npos) {
            std::string found;
            for (const auto& dir : grammar_dirs()) {
                const std::string cand = dir + "/" + open_path;
                if (::access(cand.c_str(), R_OK) == 0) {
                    found = cand;
                    break;
                }
            }
            if (!found.empty()) {
                open_path = found;
            } else if (grammar_dir_pinned()) {
                out.status = "NODATA:grammar-not-in-pinned-dir:" + lang_id + ":" + out.declared_so;
                g_grammar_cache.emplace(key, out);
                return out;
            }
        }
        void* h = ::dlopen(open_path.c_str(), RTLD_NOW | RTLD_LOCAL);
        if (!h) {
            out.status = "NODATA:grammar-dlopen-failed:" + lang_id + ":" + out.declared_so;
            g_grammar_cache.emplace(key, out);
            return out;
        }
        void* sym = ::dlsym(h, out.symbol.c_str());
        if (!sym) {
            ::dlclose(h);
            out.status = "NODATA:grammar-symbol-missing:" + out.symbol;
            g_grammar_cache.emplace(key, out);
            return out;
        }
        using LanguageFn = const TsLanguage* (*)();
        const auto fn = reinterpret_cast<LanguageFn>(sym);
        TsGrammarHandle& entry = grammar_store().emplace_back();
        entry.handle = h;
        entry.language = fn();
        entry.path = open_path;
        if (!entry.language) {
            ::dlclose(h);
            grammar_store().pop_back();
            out.status = "NODATA:grammar-language-null:" + lang_id;
            g_grammar_cache.emplace(key, out);
            return out;
        }
        entry.version = api->language_version ? api->language_version(entry.language) : 0;
        g_ts_grammars.emplace(grammar_key, &entry);
        grammar = &entry;
    }

    out.resolved_so = grammar->path;
    out.language_version = grammar->version;
    bool compatible = false;
    if (grammar->version == 0 || grammar->version >= kTsMinLanguageVersion) {
        TsParser* parser = api->parser_new();
        compatible = parser && api->parser_set_language(parser, grammar->language);
        if (parser) api->parser_delete(parser);
    }
    if (compatible) {
        out.grammar_loaded = true;
        out.status = "LOADED";
    } else {
        out.status = "NODATA:grammar-abi-incompatible:" + lang_id + ":" +
                     std::to_string(grammar->version);
    }
    g_grammar_cache.emplace(key, out);
    return out;
}

std::vector<GrammarAvailability> probe_grammars(const std::vector<std::string>& lang_ids) {
    std::set<std::string> unique(lang_ids.begin(), lang_ids.end());
    std::vector<GrammarAvailability> out;
    out.reserve(unique.size());
    for (const auto& lang : unique) out.push_back(probe_grammar(lang));
    return out;
}

void reset_grammar_cache() {
    std::lock_guard<std::mutex> lk(g_ts_mu);
    g_grammar_cache.clear();
}

namespace {

AstParseOutcome parse_source_ast_impl(const std::string& repo,
                                      const std::string& path,
                                      const std::string& lang_id,
                                      const std::string& content) {
    AstParseOutcome out;
    AstIngestEvidence& ev = out.ev;
    ev.path = path;
    ev.lang_id = lang_id;
    ev.bytes = content.size();

    /* Plan 01 §10 policy at the content boundary: a caller that already
     * materialized a file still gets the oversize/sparse refusal, and a real
     * on-disk file is stat'ed so a sparse file is never treated as dense. */
    struct stat st {};
    bool have_stat = false;
    if (!repo.empty() && !path.empty()) {
        const std::string full = (fs::path(repo) / path).string();
        if (::stat(full.c_str(), &st) == 0 && S_ISREG(st.st_mode)) have_stat = true;
    }
    if (have_stat) {
        ev.apparent_bytes  = static_cast<uint64_t>(st.st_size);
        ev.allocated_bytes = static_cast<uint64_t>(st.st_blocks) * 512ull;
    } else {
        ev.apparent_bytes = content.size();
    }
    const uint64_t max_source = ast_max_source_bytes();
    if (have_stat && stat_is_sparse(st)) {
        ev.sparse = true;
        ev.engine = "none";
        ev.grammar_status = "NODATA:sparse-full-hash";
        ev.parse_status   = "NODATA:sparse-full-hash";
        return out;
    }
    if (ev.apparent_bytes > max_source || content.size() > max_source) {
        ev.oversize = true;
        ev.engine = "none";
        ev.grammar_status = "NODATA:oversize-metadata-only";
        ev.parse_status   = "NODATA:oversize-metadata-only";
        return out;
    }

    /* Plan 01 §2.2: a NUL in the first 8 KiB means binary - never an AST. */
    const size_t bin_probe = std::min<size_t>(content.size(), 8192);
    if (content.substr(0, bin_probe).find('\0') != std::string::npos) {
        ev.engine = ast_engine_name(AstEngine::NativeLexer);
        ev.grammar_status = "NODATA:binary-input";
        ev.parse_status = "NODATA:binary-input";
        return out;
    }
    if (content.empty()) {
        ev.engine = ast_engine_name(AstEngine::NativeLexer);
        ev.grammar_status = "NODATA:empty-input";
        ev.parse_status = "NODATA:empty-input";
        return out;
    }

    const GrammarAvailability grammar = probe_grammar(lang_id);
    ev.grammar_status = grammar.status;

    cyber::kg::ParseResult parsed;
    parsed.repo = repo;
    parsed.path = path;
    parsed.lang = cyber::kg::detect_language(path);

    bool ts_parsed = false;
    if (grammar.grammar_loaded) {
        TsApi* api = nullptr;
        const TsLanguage* language = nullptr;
        {
            std::lock_guard<std::mutex> lk(g_ts_mu);
            api = g_ts_api;
            const auto it = g_ts_grammars.find(lang_id + "|" + grammar.declared_so);
            if (it != g_ts_grammars.end()) language = it->second->language;
        }
        if (api && language) {
            TsParser* parser = api->parser_new();
            TsTree* tree = nullptr;
            if (parser && api->parser_set_language(parser, language)) {
                tree = api->parser_parse_string(
                    parser, nullptr, content.data(),
                    static_cast<uint32_t>(std::min<size_t>(content.size(), 0xFFFFFFFFu)));
            }
            if (tree) {
                const TsNode root = api->tree_root_node(tree);
                const char* root_type = api->node_type(root);
                ev.root_type = root_type ? root_type : "";
                TsWalkStats stats;
                if (ts_extraction_available(api)) {
                    TsExtractCtx ctx;
                    ctx.api = api;
                    ctx.src = content;
                    ctx.repo = repo;
                    ctx.path = path;
                    ctx.lang_id = lang_id;
                    ctx.parser_source = "treesitter";
                    ctx.out = &parsed;
                    ctx.assertions = &out.edge_assertions;
                    ts_build_line_index(ctx);
                    ts_precollect_decls(ctx, root);
                    stats = ts_walk_extract(ctx, root);
                    ev.imports = ctx.imports;
                    ev.calls   = ctx.calls;
                    ev.truncated = ctx.truncated;
                } else {
                    stats = ts_walk_count(api, root);
                    ev.dispatch_note = "tree-sitter-extraction-api-absent";
                }
                ev.node_count  = stats.nodes;
                ev.error_nodes = stats.errors;
                ev.max_depth   = stats.max_depth;
                parsed.parser_source = "treesitter";
                parsed.token_count = stats.nodes;
                ev.engine = ast_engine_name(AstEngine::TreeSitter);
                ev.parse_status = "PARSED";
                ev.parser_source = parsed.parser_source;
                ts_parsed = true;
                api->tree_delete(tree);
            }
            if (parser) api->parser_delete(parser);
        }
        if (!ts_parsed) ev.parse_status = "NODATA:tree-sitter-parse-failed:" + lang_id;
    } else {
        ev.parse_status = grammar.status;
    }

    /* Safe fallback: the shipped zero-regex native lexer/AST always runs when
     * Tree-sitter did not produce a tree.  The grammar NODATA stays recorded;
     * the engine field says which parser actually produced the evidence. */
    if (!ts_parsed) {
        if (grammar.grammar_loaded) ev.dispatch_note = "tree-sitter-parse-failed";
        cyber::kg::AstIngestor ingestor;
        parsed = ingestor.parse_file(repo, path, content, cyber::kg::detect_language(path));
        ev.engine = ast_engine_name(AstEngine::NativeLexer);
        ev.native_symbols = static_cast<uint32_t>(parsed.symbols.size());
        ev.native_tokens = parsed.token_count;
        ev.parse_status = "PARSED";
        ev.parser_source = parsed.parser_source;
    }
    ev.symbols = static_cast<uint32_t>(parsed.symbols.size());
    ev.edges   = static_cast<uint32_t>(parsed.edges.size());
    if (ts_parsed) {
        /* tree-sitter call/import counters were collected during the walk;
         * keep them authoritative instead of recounting normalized relations. */
    } else {
        ev.imports = count_relation(parsed, "imports") + count_relation(parsed, "includes");
        ev.calls   = count_relation(parsed, "calls");
    }
    ev.extraction_sha256 = ast_extraction_sha256(parsed);
    out.parsed = std::move(parsed);
    out.parsed_ok = true;
    return out;
}

AstKgEvidence map_parsed_to_kg(cyber::kg::HyperKG& kg,
                               const AstIngestEvidence& ev,
                               const cyber::kg::ParseResult& parsed,
                               const std::vector<cyber::kg::EdgeAssertion>& assertions) {
    AstKgEvidence out;
    out.path = ev.path;
    out.lang_id = ev.lang_id;
    out.engine = ev.engine;
    out.parser_source = ev.parser_source;
    out.extraction_sha256 = ev.extraction_sha256;
    out.truncated = ev.truncated;
    if (ev.parse_status != "PARSED") {
        out.status = ev.parse_status;
        out.nodata.push_back(ev.parse_status + " [" + ev.lang_id + "@" + ev.path + "]");
        return out;
    }
    if (ast_extraction_sha256(parsed) != ev.extraction_sha256) {
        out.status = "NODATA:extraction-nondeterministic";
        out.nodata.push_back(out.status + " [" + ev.lang_id + "@" + ev.path + "]");
        return out;
    }

    out.symbols = static_cast<uint32_t>(parsed.symbols.size());
    out.edges   = static_cast<uint32_t>(parsed.edges.size());
    out.imports = count_relation(parsed, "imports") + count_relation(parsed, "includes");
    out.calls   = count_relation(parsed, "calls");

    std::unordered_map<std::string, cyber::kg::EdgeAssertion> wanted;
    const size_t paired = std::min(parsed.edges.size(), assertions.size());
    for (size_t i = 0; i < paired; ++i) {
        if (assertions[i].producer.empty()) continue;
        const auto& e = parsed.edges[i];
        wanted.emplace(edge_assertion_key(e.src_qname, e.dst_qname, e.relation_name), assertions[i]);
    }

    const size_t nodes_before = kg.total_node_count();
    const size_t edges_before = kg.edge_count();
    kg.ingest_parse_result(parsed);
    out.kg_nodes = static_cast<uint32_t>(kg.total_node_count() - nodes_before);
    out.kg_edges = static_cast<uint32_t>(kg.edge_count() - edges_before);
    if (!wanted.empty()) {
        for (size_t i = edges_before; i < kg.edge_count(); ++i) {
            const auto& ge = kg.edges()[i];
            const std::string key = edge_assertion_key(
                kg.node(ge.src).qname, kg.node(ge.dst).qname, ge.relation_name);
            const auto it = wanted.find(key);
            if (it != wanted.end() &&
                kg.stamp_edge_assertion(static_cast<uint32_t>(i), it->second)) {
                ++out.asserted_edges;
            }
        }
    }
    out.status = "MAPPED";
    if (out.truncated) out.nodata.push_back("NODATA:ast-node-cap-hit [" + ev.path + "]");
    if (out.symbols == 0) out.nodata.push_back("NODATA:no-symbols-extracted [" + ev.path + "]");
    return out;
}

} // namespace

AstIngestEvidence ingest_source_ast(const std::string& repo,
                                    const std::string& path,
                                    const std::string& lang_id,
                                    const std::string& content) {
    return parse_source_ast_impl(repo, path, lang_id, content).ev;
}

AstKgEvidence ingest_source_to_kg(cyber::kg::HyperKG& kg,
                                  const std::string& repo,
                                  const std::string& path,
                                  const std::string& lang_id,
                                  const std::string& content) {
    AstParseOutcome parsed = parse_source_ast_impl(repo, path, lang_id, content);
    if (!parsed.parsed_ok) {
        AstKgEvidence out;
        out.path = path;
        out.lang_id = lang_id;
        out.engine = parsed.ev.engine;
        out.parser_source = parsed.ev.parser_source;
        out.extraction_sha256 = parsed.ev.extraction_sha256;
        out.truncated = parsed.ev.truncated;
        out.status = parsed.ev.parse_status;
        out.nodata.push_back(parsed.ev.parse_status + " [" + lang_id + "@" + path + "]");
        return out;
    }
    return map_parsed_to_kg(kg, parsed.ev, parsed.parsed, parsed.edge_assertions);
}

KgPersistenceResult persist_kg_sqlite(const cyber::kg::HyperKG& kg,
                                      const std::string& db_path,
                                      const std::string& provenance_tag) {
    KgPersistenceResult out;
    out.db_path = db_path;
    if (db_path.empty()) {
        out.status = "NODATA:kg-db-path-empty";
        out.error = out.status;
        return out;
    }
    const uint64_t now_ns = cyber::core::now_ns();
    out.persisted_ns = now_ns;
    out.nodes = static_cast<uint32_t>(kg.live_node_count());
    out.edges = static_cast<uint32_t>(kg.edge_count());

    /* Canonical graph digest over sorted node/edge/assertion rows.  The digest
     * is recomputed from the same in-memory graph on a second import, so equal
     * graphs produce equal digests independent of file/DB order. */
    std::vector<std::string> node_lines;
    node_lines.reserve(kg.nodes().size());
    for (const auto& n : kg.nodes()) {
        std::ostringstream o;
        o << "N|" << n.cid << "|" << n.kind << "|" << n.qname << "|" << n.path << "|"
          << n.usr << "|" << static_cast<int>(n.lang) << "|" << n.span.start_byte << "|"
          << n.span.end_byte << "|" << n.span.start_line << "|" << n.span.end_line << "|"
          << n.wl_hash << "|" << n.token_cost << "|" << static_cast<int>(n.mit_layer) << "|"
          << (n.is_extern_c ? 1 : 0) << "|" << n.extra_tag << "|" << (n.tombstoned ? 1 : 0)
          << "|" << n.valid_from_ns << "|" << n.valid_to_ns;
        node_lines.push_back(o.str());
    }
    std::sort(node_lines.begin(), node_lines.end());

    const auto node_cid = [&](uint32_t id) -> std::string {
        if (id < kg.nodes().size()) return kg.node(id).cid;
        return "missing:" + std::to_string(id);
    };
    const auto node_qname = [&](uint32_t id) -> std::string {
        if (id < kg.nodes().size()) return kg.node(id).qname;
        return "missing:" + std::to_string(id);
    };

    std::vector<std::string> edge_lines;
    edge_lines.reserve(kg.edges().size());
    uint32_t asserted = 0;
    uint32_t absent = 0;
    for (size_t i = 0; i < kg.edges().size(); ++i) {
        const auto& e = kg.edges()[i];
        const bool stamped = !e.assertion.producer.empty() &&
                             e.assertion.evidence_sha256.size() == 64;
        if (stamped) ++asserted;
        else ++absent;
        std::ostringstream o;
        o << "E|" << i << "|" << node_cid(e.src) << "|" << node_cid(e.dst) << "|"
          << static_cast<int>(e.family) << "|" << e.relation_id << "|" << e.relation_name
          << "|" << std::setprecision(9) << e.weight << "|" << e.assertion.producer << "|"
          << e.assertion.confidence << "|" << e.assertion.evidence_sha256 << "|"
          << e.assertion.generation << "|" << (stamped ? "STAMPED" : "NODATA:provenance-absent");
        edge_lines.push_back(o.str());
    }
    std::sort(edge_lines.begin(), edge_lines.end());
    {
        std::ostringstream canonical;
        canonical << "cyber.onboard_kg.v1|nodes=" << kg.nodes().size()
                  << "|edges=" << kg.edges().size() << "|generation=" << kg.current_generation();
        for (const auto& line : node_lines) canonical << "|" << line;
        for (const auto& line : edge_lines) canonical << "|" << line;
        out.kg_sha256 = cyber::core::sha256_hex(canonical.str());
    }
    out.asserted_edges = asserted;
    out.provenance_absent_edges = absent;

    static const char* kDdl =
        "CREATE TABLE IF NOT EXISTS kg_onboard_nodes ("
        "cid TEXT PRIMARY KEY, node_index INTEGER NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,"
        "qname TEXT NOT NULL, path TEXT NOT NULL, usr TEXT NOT NULL, lang INTEGER NOT NULL,"
        "start_byte INTEGER NOT NULL, end_byte INTEGER NOT NULL, start_line INTEGER NOT NULL,"
        "end_line INTEGER NOT NULL, wl_hash INTEGER NOT NULL, token_cost INTEGER NOT NULL,"
        "mit_layer INTEGER NOT NULL, is_extern_c INTEGER NOT NULL, extra_tag TEXT NOT NULL,"
        "tombstoned INTEGER NOT NULL, valid_from_ns INTEGER NOT NULL, valid_to_ns INTEGER NOT NULL,"
        "producer TEXT NOT NULL, provenance_status TEXT NOT NULL);"
        "CREATE TABLE IF NOT EXISTS kg_onboard_edges ("
        "edge_index INTEGER PRIMARY KEY, src_cid TEXT NOT NULL, dst_cid TEXT NOT NULL,"
        "src_qname TEXT NOT NULL, dst_qname TEXT NOT NULL, family INTEGER NOT NULL,"
        "relation_id INTEGER NOT NULL, relation_name TEXT NOT NULL, weight REAL NOT NULL,"
        "producer TEXT NOT NULL, confidence INTEGER NOT NULL, evidence_sha256 TEXT NOT NULL,"
        "generation INTEGER NOT NULL, provenance_status TEXT NOT NULL);"
        "CREATE TABLE IF NOT EXISTS kg_onboard_meta ("
        "key TEXT PRIMARY KEY, value TEXT NOT NULL);";

    try {
        cyber::storage::AsyncWalWriter wal(db_path, true);
        auto wr = wal.run_sync([&](sqlite3* db, std::string& err) -> int {
            const auto& api = cyber::sqlite::Api::get();
            char* errmsg = nullptr;
            int rc = api.exec(db, kDdl, nullptr, nullptr, &errmsg);
            if (rc != SQLITE_OK) {
                err = errmsg ? std::string(errmsg) : std::string(api.errmsg(db));
                if (errmsg) api.free(errmsg);
                return rc;
            }
            if (errmsg) { api.free(errmsg); errmsg = nullptr; }

            const auto run_sql = [&](const char* sql) -> int {
                char* em = nullptr;
                const int r = api.exec(db, sql, nullptr, nullptr, &em);
                if (r != SQLITE_OK) {
                    err = em ? std::string(em) : std::string(api.errmsg(db));
                    if (em) api.free(em);
                    return r;
                }
                if (em) api.free(em);
                return SQLITE_OK;
            };
            auto bind_text = [&](sqlite3_stmt* st, int idx, const std::string& v) -> int {
                return api.bind_text(st, idx, v.data(), static_cast<int>(v.size()),
                                     CYBER_SQLITE_TRANSIENT);
            };
            /* AsyncWalWriter::run_sync already owns the transaction
             * (BEGIN IMMEDIATE/COMMIT/ROLLBACK around this callback).  The
             * callback must not open a nested transaction. */
            if (run_sql("DELETE FROM kg_onboard_nodes; DELETE FROM kg_onboard_edges; "
                        "DELETE FROM kg_onboard_meta;") != SQLITE_OK) {
                return SQLITE_ERROR;
            }
            sqlite3_stmt* st = nullptr;
            rc = api.prepare_v2(
                db,
                "INSERT INTO kg_onboard_nodes (cid,node_index,kind,name,qname,path,usr,lang,"
                "start_byte,end_byte,start_line,end_line,wl_hash,token_cost,mit_layer,"
                "is_extern_c,extra_tag,tombstoned,valid_from_ns,valid_to_ns,producer,"
                "provenance_status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);",
                -1, &st, nullptr);
            if (rc != SQLITE_OK) {
                err = api.errmsg(db);
                return rc;
            }
            const std::string node_prov =
                provenance_tag.empty() ? "NODATA:provenance-absent" : "STAMPED";
            for (size_t i = 0; i < kg.nodes().size(); ++i) {
                const auto& n = kg.nodes()[i];
                api.reset(st);
                api.clear_bindings(st);
                bind_text(st, 1, n.cid);
                api.bind_int(st, 2, static_cast<int>(i));
                bind_text(st, 3, n.kind);
                bind_text(st, 4, n.name);
                bind_text(st, 5, n.qname);
                bind_text(st, 6, n.path);
                bind_text(st, 7, n.usr);
                api.bind_int(st, 8, static_cast<int>(n.lang));
                api.bind_int(st, 9, static_cast<int>(n.span.start_byte));
                api.bind_int(st, 10, static_cast<int>(n.span.end_byte));
                api.bind_int(st, 11, static_cast<int>(n.span.start_line));
                api.bind_int(st, 12, static_cast<int>(n.span.end_line));
                api.bind_int64(st, 13, static_cast<int64_t>(n.wl_hash));
                api.bind_int(st, 14, static_cast<int>(n.token_cost));
                api.bind_int(st, 15, static_cast<int>(n.mit_layer));
                api.bind_int(st, 16, n.is_extern_c ? 1 : 0);
                bind_text(st, 17, n.extra_tag);
                api.bind_int(st, 18, n.tombstoned ? 1 : 0);
                api.bind_int64(st, 19, static_cast<int64_t>(n.valid_from_ns));
                api.bind_int64(st, 20, static_cast<int64_t>(n.valid_to_ns));
                bind_text(st, 21, provenance_tag);
                bind_text(st, 22, node_prov);
                const int sr = api.step(st);
                if (sr != SQLITE_DONE) {
                    err = api.errmsg(db);
                    api.finalize(st);
                        return sr == SQLITE_OK ? SQLITE_ERROR : sr;
                }
            }
            api.finalize(st);
            st = nullptr;

            rc = api.prepare_v2(
                db,
                "INSERT INTO kg_onboard_edges (edge_index,src_cid,dst_cid,src_qname,dst_qname,"
                "family,relation_id,relation_name,weight,producer,confidence,evidence_sha256,"
                "generation,provenance_status) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?);",
                -1, &st, nullptr);
            if (rc != SQLITE_OK) {
                err = api.errmsg(db);
                return rc;
            }
            for (size_t i = 0; i < kg.edges().size(); ++i) {
                const auto& e = kg.edges()[i];
                const bool stamped = !e.assertion.producer.empty() &&
                                     e.assertion.evidence_sha256.size() == 64;
                api.reset(st);
                api.clear_bindings(st);
                api.bind_int(st, 1, static_cast<int>(i));
                bind_text(st, 2, node_cid(e.src));
                bind_text(st, 3, node_cid(e.dst));
                bind_text(st, 4, node_qname(e.src));
                bind_text(st, 5, node_qname(e.dst));
                api.bind_int(st, 6, static_cast<int>(e.family));
                api.bind_int(st, 7, static_cast<int>(e.relation_id));
                bind_text(st, 8, e.relation_name);
                api.bind_double(st, 9, static_cast<double>(e.weight));
                bind_text(st, 10, e.assertion.producer);
                api.bind_int(st, 11, static_cast<int>(e.assertion.confidence));
                bind_text(st, 12, e.assertion.evidence_sha256);
                api.bind_int(st, 13, static_cast<int>(e.assertion.generation));
                bind_text(st, 14, stamped ? "STAMPED" : "NODATA:provenance-absent");
                const int sr = api.step(st);
                if (sr != SQLITE_DONE) {
                    err = api.errmsg(db);
                    api.finalize(st);
                        return sr == SQLITE_OK ? SQLITE_ERROR : sr;
                }
            }
            api.finalize(st);
            st = nullptr;

            rc = api.prepare_v2(
                db, "INSERT INTO kg_onboard_meta (key,value) VALUES (?,?);", -1,
                &st, nullptr);
            if (rc != SQLITE_OK) {
                err = api.errmsg(db);
                return rc;
            }
            const std::vector<std::pair<std::string, std::string>> meta = {
                {"schema", "cyber.kg_onboard.v1"},
                {"provenance_tag", provenance_tag},
                {"node_count", std::to_string(kg.nodes().size())},
                {"edge_count", std::to_string(kg.edges().size())},
                {"asserted_edges", std::to_string(asserted)},
                {"provenance_absent_edges", std::to_string(absent)},
                {"generation", std::to_string(kg.current_generation())},
                {"persisted_ns", std::to_string(now_ns)},
                {"kg_sha256", out.kg_sha256},
            };
            for (const auto& kv : meta) {
                api.reset(st);
                api.clear_bindings(st);
                bind_text(st, 1, kv.first);
                bind_text(st, 2, kv.second);
                const int sr = api.step(st);
                if (sr != SQLITE_DONE) {
                    err = api.errmsg(db);
                    api.finalize(st);
                        return sr == SQLITE_OK ? SQLITE_ERROR : sr;
                }
            }
            api.finalize(st);
            return SQLITE_OK;
        });
        if (!wr.ok()) {
            out.status = "NODATA:kg-persist-write-failed:" + sanitize_reason(wr.error, 120);
            out.error = wr.error;
            return out;
        }
        wal.flush();
        wal.force_checkpoint();

        /* Independent readback: the claim PERSISTED is only made after a fresh
         * read-only connection sees the rows and the digest. */
        cyber::storage::ReadOnlyConnection reader = wal.open_reader();
        int64_t n_nodes = 0, n_edges = 0;
        std::string qerr;
        if (reader.query_int64("SELECT COUNT(*) FROM kg_onboard_nodes;", n_nodes, &qerr) != SQLITE_OK ||
            reader.query_int64("SELECT COUNT(*) FROM kg_onboard_edges;", n_edges, &qerr) != SQLITE_OK) {
            out.status = "NODATA:kg-persist-readback-failed:" + sanitize_reason(qerr, 100);
            out.error = out.status;
            return out;
        }
        std::string stored_sha;
        if (reader.query_string("SELECT value FROM kg_onboard_meta WHERE key='kg_sha256';",
                                stored_sha, &qerr) != SQLITE_OK) {
            out.status = "NODATA:kg-persist-readback-failed:" + sanitize_reason(qerr, 100);
            out.error = out.status;
            return out;
        }
        if (stored_sha != out.kg_sha256 || n_nodes != static_cast<int64_t>(kg.nodes().size()) ||
            n_edges != static_cast<int64_t>(kg.edges().size())) {
            out.status = "NODATA:kg-persist-verify-mismatch";
            out.error = out.status + ":nodes=" + std::to_string(n_nodes) + ":edges=" +
                        std::to_string(n_edges);
            return out;
        }
    } catch (const std::exception& ex) {
        out.status = "NODATA:kg-persist-open-failed:" + sanitize_reason(ex.what(), 120);
        out.error = ex.what();
        return out;
    }
    out.ok = true;
    out.status = "PERSISTED";
    return out;
}

AstIncrementalEvidence reparse_source_ast(const std::string& repo,
                                          const std::string& path,
                                          const std::string& lang_id,
                                          const std::string& old_content,
                                          const std::string& new_content,
                                          uint32_t edit_start_byte,
                                          uint32_t edit_old_len,
                                          uint32_t edit_new_len) {
    AstIncrementalEvidence out;
    out.path = path;
    out.lang_id = lang_id;
    out.total_bytes = std::max(old_content.size(), new_content.size());

    if (edit_start_byte > old_content.size() ||
        edit_old_len > old_content.size() - edit_start_byte ||
        static_cast<uint64_t>(edit_start_byte) + edit_new_len > new_content.size()) {
        out.mode = "NODATA:edit-out-of-range";
        out.status = out.mode;
        return out;
    }

    const GrammarAvailability grammar = probe_grammar(lang_id);
    TsApi* api = nullptr;
    const TsLanguage* language = nullptr;
    if (grammar.grammar_loaded) {
        std::lock_guard<std::mutex> lk(g_ts_mu);
        api = g_ts_api;
        const auto it = g_ts_grammars.find(lang_id + "|" + grammar.declared_so);
        if (it != g_ts_grammars.end()) language = it->second->language;
    }

    if (api && language) {
        if (!api->tree_edit || !api->tree_get_changed_ranges) {
            out.engine = "tree-sitter";
            out.mode = "NODATA:tree-sitter-incremental-api-absent";
            out.status = out.mode;
            return out;
        }
        TsParser* parser = api->parser_new();
        TsTree* old_tree = nullptr;
        if (parser && api->parser_set_language(parser, language)) {
            old_tree = api->parser_parse_string(
                parser, nullptr, old_content.data(),
                static_cast<uint32_t>(std::min<size_t>(old_content.size(), 0xFFFFFFFFu)));
        }
        if (old_tree) {
            const TsWalkStats before = ts_walk_count(api, api->tree_root_node(old_tree));
            out.nodes_before = before.nodes;

            const std::vector<uint32_t> old_starts = ts_line_starts(old_content);
            const std::vector<uint32_t> new_starts = ts_line_starts(new_content);
            TsInputEdit edit{};
            edit.start_byte   = edit_start_byte;
            edit.old_end_byte = edit_start_byte + edit_old_len;
            edit.new_end_byte = edit_start_byte + edit_new_len;
            edit.start_point   = ts_point_at(old_starts, edit.start_byte);
            edit.old_end_point = ts_point_at(old_starts, edit.old_end_byte);
            edit.new_end_point = ts_point_at(new_starts, edit.new_end_byte);
            api->tree_edit(old_tree, &edit);

            TsTree* new_tree = api->parser_parse_string(
                parser, old_tree, new_content.data(),
                static_cast<uint32_t>(std::min<size_t>(new_content.size(), 0xFFFFFFFFu)));
            if (new_tree) {
                const TsWalkStats after = ts_walk_count(api, api->tree_root_node(new_tree));
                out.nodes_after = after.nodes;
                uint32_t range_count = 0;
                TsRange* ranges = api->tree_get_changed_ranges(old_tree, new_tree, &range_count);
                out.changed_ranges = range_count;
                if (ranges) {
                    for (uint32_t i = 0; i < range_count; ++i) {
                        if (ranges[i].end_byte > ranges[i].start_byte) {
                            out.changed_bytes += ranges[i].end_byte - ranges[i].start_byte;
                        }
                    }
                    std::free(ranges);
                }
                out.engine = "tree-sitter";
                out.mode = "incremental";
                out.incremental = true;
                out.status = "PARSED";
                api->tree_delete(new_tree);
            } else {
                out.engine = "tree-sitter";
                out.mode = "NODATA:tree-sitter-reparse-failed";
                out.status = out.mode;
            }
            api->tree_delete(old_tree);
        } else {
            out.engine = "tree-sitter";
            out.mode = "NODATA:tree-sitter-initial-parse-failed";
            out.status = out.mode;
        }
        if (parser) api->parser_delete(parser);
        return out;
    }

    /* No grammar: native AST.  A lexically inert edit (whitespace/comment
     * only) is applied by shifting the previous parse's spans in place - no
     * full re-extraction runs.  Structural edits fall back to the documented
     * full reparse with lineage carry-forward and say so. */
    cyber::kg::AstIngestor ingestor;
    const cyber::kg::SourceLanguage lang = cyber::kg::detect_language(path);
    const cyber::kg::ParseResult prev = ingestor.parse_file(repo, path, old_content, lang);
    const std::string removed = old_content.substr(edit_start_byte, edit_old_len);
    const std::string inserted = new_content.substr(edit_start_byte, edit_new_len);
    const auto lexically_inert = [&](std::string_view text) -> bool {
        const std::string ext = fs::path(path).extension().string();
        const bool hash_comment = (lang_id == "python" || lang_id == "ruby" ||
                                   ext == ".py" || ext == ".pyi" || ext == ".rb");
        const bool dash_comment = (lang_id == "sql" || lang_id == "lua" ||
                                   ext == ".sql" || ext == ".lua");
        const bool slash_comment = !hash_comment && !dash_comment;
        size_t i = 0;
        while (i < text.size()) {
            const char c = text[i];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++i;
                continue;
            }
            if (hash_comment && c == '#') {
                while (i < text.size() && text[i] != '\n') ++i;
                continue;
            }
            if (dash_comment && c == '-' && i + 1 < text.size() && text[i + 1] == '-') {
                while (i < text.size() && text[i] != '\n') ++i;
                continue;
            }
            if (slash_comment && c == '/' && i + 1 < text.size() && text[i + 1] == '/') {
                while (i < text.size() && text[i] != '\n') ++i;
                continue;
            }
            if (slash_comment && c == '/' && i + 1 < text.size() && text[i + 1] == '*') {
                const size_t close = text.find("*/", i + 2);
                if (close == std::string_view::npos) return false;
                i = close + 2;
                continue;
            }
            return false;
        }
        return true;
    };

    out.engine = "native-lexer";
    if (lexically_inert(removed) && lexically_inert(inserted)) {
        cyber::kg::ParseResult updated = prev;
        const int64_t delta = static_cast<int64_t>(edit_new_len) - static_cast<int64_t>(edit_old_len);
        const uint32_t old_end = edit_start_byte + edit_old_len;
        const auto map_start = [&](uint32_t off) -> uint32_t {
            if (edit_old_len == 0) {
                return off >= edit_start_byte
                           ? static_cast<uint32_t>(static_cast<int64_t>(off) + delta)
                           : off;
            }
            if (off < edit_start_byte) return off;
            if (off >= old_end) return static_cast<uint32_t>(static_cast<int64_t>(off) + delta);
            return edit_start_byte;
        };
        const auto map_end = [&](uint32_t off) -> uint32_t {
            if (edit_old_len == 0) {
                return off > edit_start_byte
                           ? static_cast<uint32_t>(static_cast<int64_t>(off) + delta)
                           : off;
            }
            if (off <= edit_start_byte) return off;
            if (off >= old_end) return static_cast<uint32_t>(static_cast<int64_t>(off) + delta);
            return edit_start_byte;
        };
        const auto line_at = [&](uint32_t off) -> uint32_t {
            const size_t lim = std::min<size_t>(off, new_content.size());
            uint32_t line = 1;
            for (size_t i = 0; i < lim; ++i) {
                if (new_content[i] == '\n') ++line;
            }
            return line;
        };
        const auto remap_span = [&](cyber::kg::AstSpan& sp) {
            const uint32_t ns = map_start(sp.start_byte);
            const uint32_t ne = map_end(sp.end_byte);
            sp.start_byte = ns;
            sp.end_byte = ne;
            sp.start_line = line_at(ns);
            sp.end_line = line_at(ne > ns ? ne - 1 : ne);
        };
        for (auto& sym : updated.symbols) remap_span(sym.span);
        for (auto& edge : updated.edges) remap_span(edge.span);
        for (auto& hole : updated.holes) remap_span(hole.span);
        updated.incremental = true;
        out.mode = "native-incremental";
        out.incremental = true;
        out.status = "PARSED";
        out.nodes_before = static_cast<uint32_t>(prev.symbols.size());
        out.nodes_after = static_cast<uint32_t>(updated.symbols.size());
        out.changed_bytes = static_cast<uint64_t>(edit_new_len) + edit_old_len;
        out.note = "native-incremental-lexical-noop:span-shift-no-full-reparse";
        return out;
    }

    const cyber::kg::ParseResult updated = ingestor.parse_incremental(
        repo, path, prev, new_content, edit_start_byte, edit_old_len, edit_new_len, lang);
    out.mode = "native-full-reparse";
    out.incremental = false;
    out.status = "PARSED";
    out.nodes_before = static_cast<uint32_t>(prev.symbols.size());
    out.nodes_after = static_cast<uint32_t>(updated.symbols.size());
    const uint32_t edit_end = edit_start_byte + edit_new_len;
    for (const auto& s : updated.symbols) {
        if (s.span.start_byte <= edit_end && s.span.end_byte >= edit_start_byte) {
            out.changed_bytes += s.span.end_byte - s.span.start_byte;
        }
    }
    out.note = "native-reparse-carries-lineage;not-incremental";
    return out;
}

namespace {

bool lsp_program_available(const std::string& program) {
    if (program.empty()) return false;
    if (program.find('/') != std::string::npos) return ::access(program.c_str(), X_OK) == 0;
    return tool_available(program);
}

void resolve_lsp_command(const std::string& lang_id, const LspProbeOptions& opts,
                         std::string& program, std::vector<std::string>& args) {
    program = opts.program;
    args = opts.args;
    if (!program.empty()) return;
    std::string command;
    const char* env = std::getenv("CYBER_LSP_PROBE_CMD");
    if (env && *env) {
        command = env;
    } else if (has_pack_defaults(lang_id)) {
        command = make_default_pack(lang_id).lsp_cmd;
    }
    const std::vector<std::string> words = split_words(command);
    if (!words.empty()) {
        program = words.front();
        args.assign(words.begin() + 1, words.end());
    }
}

std::string lsp_file_uri(const std::string& root, const std::string& rel_file,
                         fs::path* out_path) {
    std::error_code ec;
    const fs::path abs_root = fs::absolute(fs::path(root), ec);
    const fs::path base = ec ? fs::path(root) : abs_root.lexically_normal();
    fs::path full = fs::path(rel_file).is_absolute() ? fs::path(rel_file) : (base / rel_file);
    full = full.lexically_normal();
    if (out_path) *out_path = full;
    return "file://" + full.string();
}

LspSemanticEvidence probe_semantics_on_client(cyber::kg::LspClient& client,
                                              const std::string& lang_id,
                                              const std::string& root,
                                              const std::string& rel_file) {
    LspSemanticEvidence sem;
    sem.lang_id = lang_id;
    sem.file = rel_file;
    if (rel_file.empty()) {
        sem.status = "NODATA:lsp-semantic-file-not-set";
        return sem;
    }
    if (!client.connected()) {
        sem.status = "NODATA:lsp-not-connected";
        return sem;
    }
    fs::path full;
    sem.uri = lsp_file_uri(root, rel_file, &full);
    const std::string content = read_file_capped(full, 1u << 20);
    if (content.empty()) {
        sem.status = "NODATA:lsp-semantic-file-unreadable";
        sem.detail = sem.uri;
        return sem;
    }
    if (!client.did_open(sem.uri, lang_id, content)) {
        sem.status = "NODATA:lsp-did-open-failed:" +
                     std::string(cyber::kg::lsp_error_name(client.last_error()));
        sem.detail = sanitize_reason(client.last_error_message());
        return sem;
    }
    sem.opened = true;
    const auto symbols = client.document_symbols(sem.uri);
    if (client.last_error() != cyber::kg::LspError::None) {
        sem.status = "NODATA:lsp-document-symbol-failed:" +
                     std::string(cyber::kg::lsp_error_name(client.last_error()));
        sem.detail = sanitize_reason(client.last_error_message());
        return sem;
    }
    sem.document_symbols = static_cast<uint32_t>(symbols.size());
    if (symbols.empty()) {
        sem.status = "NODATA:lsp-document-symbol-empty";
        return sem;
    }
    const size_t limit = std::min<size_t>(symbols.size(), 8);
    for (size_t i = 0; i < limit; ++i) {
        const auto& sym = symbols[i];
        const auto defs = client.definition(sem.uri, sym.selection_start_line,
                                            sym.selection_start_character);
        if (client.last_error() != cyber::kg::LspError::None) {
            sem.status = "NODATA:lsp-definition-failed:" +
                         std::string(cyber::kg::lsp_error_name(client.last_error()));
            sem.detail = sanitize_reason(client.last_error_message());
            return sem;
        }
        sem.definitions += static_cast<uint32_t>(defs.size());
        if (!sem.hover) {
            cyber::kg::LspHover h;
            if (client.hover(sem.uri, sym.selection_start_line,
                             sym.selection_start_character, &h) &&
                !h.text.empty()) {
                sem.hover = true;
                sem.hover_sha256 = cyber::core::sha256_hex(h.text);
            } else if (client.last_error() != cyber::kg::LspError::None) {
                sem.status = "NODATA:lsp-hover-failed:" +
                             std::string(cyber::kg::lsp_error_name(client.last_error()));
                sem.detail = sanitize_reason(client.last_error_message());
                return sem;
            }
        }
        if (sem.definitions > 0 && sem.hover) break;
    }
    if (sem.definitions == 0 || !sem.hover) {
        sem.status = "NODATA:lsp-semantics-incomplete:symbols=" +
                     std::to_string(sem.document_symbols) + ":definitions=" +
                     std::to_string(sem.definitions) + ":hover=" + (sem.hover ? "1" : "0");
        return sem;
    }
    sem.status = "AVAILABLE";
    return sem;
}

} // namespace

LspSessionEvidence probe_lsp_session(const std::string& lang_id,
                                     const std::string& root,
                                     const LspProbeOptions& opts) {
    LspSessionEvidence out;
    out.lang_id = lang_id;

    std::string program;
    std::vector<std::string> args;
    resolve_lsp_command(lang_id, opts, program, args);
    out.program = program;
    for (size_t i = 0; i < args.size(); ++i) {
        if (i) out.args_joined += ' ';
        out.args_joined += args[i];
    }

    std::error_code ec;
    const fs::path abs_root = fs::absolute(fs::path(root), ec);
    out.root_uri = "file://" + (ec ? root : abs_root.lexically_normal().string());

    if (program.empty()) {
        out.status = "NODATA:lsp-not-declared";
        return out;
    }
    if (!lsp_program_available(program)) {
        out.status = "NODATA:lsp-not-installed:" + program;
        return out;
    }

    cyber::kg::LspClient client;
    client.set_timeout_ms(opts.timeout_ms);
    cyber::kg::LspSpawnPolicy policy;
    policy.block_network = opts.block_network;
    client.set_spawn_policy(policy);

    if (!client.connect_stdio(program, args)) {
        out.status = "NODATA:lsp-spawn-failed:" +
                     std::string(cyber::kg::lsp_error_name(client.last_error()));
        out.detail = sanitize_reason(client.last_error_message());
        return out;
    }
    out.pid = client.child_pid();

    std::string err;
    if (!client.initialize(out.root_uri, &err)) {
        out.status = "NODATA:lsp-handshake-failed:" +
                     sanitize_reason(err.empty() ? std::string("unknown") : err);
        out.detail = sanitize_reason(client.last_error_message());
        client.shutdown();
        return out;
    }
    out.handshake = true;
    out.status = "AVAILABLE";
    if (!opts.probe_file.empty()) {
        const LspSemanticEvidence sem =
            probe_semantics_on_client(client, lang_id, root, opts.probe_file);
        out.semantic_status = sem.status;
        out.semantic_file = sem.file;
        out.document_symbols = sem.document_symbols;
        out.definitions = sem.definitions;
        out.hover = sem.hover;
        out.hover_sha256 = sem.hover_sha256;
        if (!sem.detail.empty()) out.detail = sem.detail;
    }
    if (!client.shutdown()) {
        if (out.detail.empty()) out.detail = "shutdown-incomplete";
    }
    return out;
}

LspSemanticEvidence probe_lsp_semantics(const std::string& lang_id,
                                        const std::string& root,
                                        const std::string& rel_file,
                                        const LspProbeOptions& opts) {
    LspSemanticEvidence out;
    out.lang_id = lang_id;
    out.file = rel_file;
    std::string program;
    std::vector<std::string> args;
    resolve_lsp_command(lang_id, opts, program, args);
    out.program = program;
    if (program.empty()) {
        out.status = "NODATA:lsp-not-declared";
        return out;
    }
    if (!lsp_program_available(program)) {
        out.status = "NODATA:lsp-not-installed:" + program;
        return out;
    }
    cyber::kg::LspClient client;
    client.set_timeout_ms(opts.timeout_ms);
    cyber::kg::LspSpawnPolicy policy;
    policy.block_network = opts.block_network;
    client.set_spawn_policy(policy);
    if (!client.connect_stdio(program, args)) {
        out.status = "NODATA:lsp-spawn-failed:" +
                     std::string(cyber::kg::lsp_error_name(client.last_error()));
        out.detail = sanitize_reason(client.last_error_message());
        return out;
    }
    std::error_code ec;
    const fs::path abs_root = fs::absolute(fs::path(root), ec);
    const std::string root_uri =
        "file://" + (ec ? root : abs_root.lexically_normal().string());
    std::string err;
    if (!client.initialize(root_uri, &err)) {
        out.status = "NODATA:lsp-handshake-failed:" +
                     sanitize_reason(err.empty() ? std::string("unknown") : err);
        out.detail = sanitize_reason(client.last_error_message());
        client.shutdown();
        return out;
    }
    out.handshake = true;
    out = [&]() {
        LspSemanticEvidence sem = probe_semantics_on_client(client, lang_id, root, rel_file);
        sem.program = program;
        sem.handshake = true;
        return sem;
    }();
    client.shutdown();
    return out;
}

/* ============================================================================
 * Clang CFG + liveness analysis (Plan 04 §2 Layer B)
 * ============================================================================ */

namespace {

struct ToolCapture {
    bool started = false;
    bool timed_out = false;
    bool exited = false;
    int exit_code = -1;
    int term_sig = 0;
    std::string output;
    std::string error;
};

ToolCapture run_tool_capture(const std::string& program,
                             const std::vector<std::string>& args,
                             int timeout_ms) {
    ToolCapture cap;
    int fds[2] = {-1, -1};
#ifdef __linux__
    if (::pipe2(fds, O_CLOEXEC) != 0) {
#else
    if (::pipe(fds) != 0) {
#endif
        cap.error = strerror(errno);
        return cap;
    }
    std::vector<std::string> storage;
    storage.push_back(program);
    for (const auto& a : args) storage.push_back(a);
    std::vector<char*> argv;
    argv.reserve(storage.size() + 1);
    for (auto& a : storage) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);

    const pid_t pid = ::fork();
    if (pid < 0) {
        cap.error = strerror(errno);
        ::close(fds[0]);
        ::close(fds[1]);
        return cap;
    }
    if (pid == 0) {
        ::dup2(fds[1], STDOUT_FILENO);
        ::dup2(fds[1], STDERR_FILENO);
        ::close(fds[0]);
        if (fds[1] > STDERR_FILENO) ::close(fds[1]);
        ::execvp(program.c_str(), argv.data());
        ::_exit(127);
    }
    cap.started = true;
    ::close(fds[1]);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    char buf[8192];
    bool eof = false;
    while (!eof) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            cap.timed_out = true;
            break;
        }
        const auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        pollfd p{};
        p.fd = fds[0];
        p.events = POLLIN | POLLHUP;
        const int pr = ::poll(&p, 1, static_cast<int>(std::max<int64_t>(1, std::min<int64_t>(rem, 1000))));
        if (pr < 0) {
            if (errno == EINTR) continue;
            cap.error = strerror(errno);
            break;
        }
        if (pr == 0) continue;
        const ssize_t n = ::read(fds[0], buf, sizeof buf);
        if (n > 0) {
            if (cap.output.size() < (8u << 20)) {
                cap.output.append(buf, static_cast<size_t>(
                    std::min<ssize_t>(n, static_cast<ssize_t>((8u << 20) - cap.output.size()))));
            }
        } else if (n == 0) {
            eof = true;
        } else if (errno != EINTR && errno != EAGAIN) {
            cap.error = strerror(errno);
            break;
        }
    }
    ::close(fds[0]);
    if (cap.timed_out) ::kill(pid, SIGKILL);
    for (;;) {
        int status = 0;
        const pid_t r = ::waitpid(pid, &status, cap.timed_out ? 0 : WNOHANG);
        if (r == pid) {
            cap.exited = true;
            if (WIFEXITED(status)) cap.exit_code = WEXITSTATUS(status);
            if (WIFSIGNALED(status)) cap.term_sig = WTERMSIG(status);
            break;
        }
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            cap.timed_out = true;
            ::kill(pid, SIGKILL);
            continue;
        }
        struct timespec ts {0, 5 * 1000 * 1000};
        ::nanosleep(&ts, nullptr);
    }
    return cap;
}

std::string clang_tool_for(const std::string& lang_id, bool* configured_absent = nullptr) {
    if (configured_absent) *configured_absent = false;
    const char* env = std::getenv("CYBER_CLANG_BIN");
    if (env && *env) {
        if (::access(env, X_OK) == 0) return env;
        if (configured_absent) *configured_absent = true;
        return {};
    }
    if (lang_id == "cpp") {
        if (tool_available("clang++")) return "clang++";
        if (tool_available("clang")) return "clang";
    } else if (lang_id == "c") {
        if (tool_available("clang")) return "clang";
        if (tool_available("clang++")) return "clang++";
    }
    return {};
}

bool parse_cfg_dump(const std::string& dump, std::vector<ClangCfgFunctionEvidence>& out) {
    out.clear();
    std::istringstream iss(dump);
    std::string line;
    std::string pending_header;
    bool pending_new_function = false;
    ClangCfgFunctionEvidence* cur_fn = nullptr;
    ClangCfgBlockEvidence* cur_block = nullptr;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const std::string trimmed = trim_copy(line);
        if (trimmed.empty()) {
            cur_block = nullptr;
            continue;
        }
        const bool indented = !line.empty() && (line[0] == ' ' || line[0] == '\t');
        if (!indented) {
            if (trimmed.rfind("error:", 0) == 0 || trimmed.rfind("warning:", 0) == 0 ||
                trimmed.rfind("fatal error:", 0) == 0 ||
                trimmed.rfind("In file included", 0) == 0 ||
                trimmed.find(": error:") != std::string::npos ||
                trimmed.find(": warning:") != std::string::npos ||
                trimmed.find(": fatal error:") != std::string::npos) {
                continue;
            }
            pending_header = trimmed;
            pending_new_function = true;
            cur_block = nullptr;
            continue;
        }
        if (trimmed.rfind("[B", 0) == 0) {
            if (pending_new_function || out.empty()) {
                ClangCfgFunctionEvidence fn;
                fn.name = pending_header.empty() ? "(unnamed)" : pending_header;
                out.push_back(std::move(fn));
                cur_fn = &out.back();
                pending_new_function = false;
            }
            if (cur_fn == nullptr) continue;
            const size_t close = trimmed.find(']');
            if (close == std::string::npos) continue;
            const std::string inside = trimmed.substr(1, close - 1);
            size_t p = 0;
            while (p < inside.size() && !std::isdigit(static_cast<unsigned char>(inside[p]))) ++p;
            size_t q = p;
            while (q < inside.size() && std::isdigit(static_cast<unsigned char>(inside[q]))) ++q;
            if (q == p) continue;
            ClangCfgBlockEvidence blk;
            blk.id = static_cast<uint32_t>(std::stoul(inside.substr(p, q - p)));
            blk.entry = inside.find("ENTRY") != std::string::npos;
            blk.exit = inside.find("EXIT") != std::string::npos;
            cur_fn->blocks.push_back(std::move(blk));
            cur_block = &cur_fn->blocks.back();
            continue;
        }
        if (cur_block == nullptr) continue;
        if (trimmed.rfind("Preds (", 0) == 0 || trimmed.rfind("Succs (", 0) == 0) {
            const bool preds = trimmed.rfind("Preds (", 0) == 0;
            const size_t colon = trimmed.find(':');
            std::string list = colon == std::string::npos ? std::string() : trimmed.substr(colon + 1);
            std::istringstream ls(list);
            std::string tok;
            while (ls >> tok) {
                if (tok.size() > 1 && tok[0] == 'B') {
                    bool digits = true;
                    for (size_t k = 1; k < tok.size(); ++k) {
                        if (!std::isdigit(static_cast<unsigned char>(tok[k]))) { digits = false; break; }
                    }
                    if (digits) {
                        const uint32_t val = static_cast<uint32_t>(std::stoul(tok.substr(1)));
                        if (preds) cur_block->preds.push_back(val);
                        else cur_block->succs.push_back(val);
                    }
                }
            }
            continue;
        }
        if (cur_block->statements.size() >= 4096) continue;
        /* Numbered CFG statement: "   1: ..." (plus branch "T: if ..."). */
        size_t i = 0;
        while (i < trimmed.size() && std::isdigit(static_cast<unsigned char>(trimmed[i]))) ++i;
        if (i > 0 && i < trimmed.size() && trimmed[i] == ':') {
            std::string stmt = trim_copy(trimmed.substr(i + 1));
            if (!stmt.empty()) cur_block->statements.push_back(std::move(stmt));
        } else if (trimmed.rfind("T:", 0) == 0 || trimmed.rfind("F:", 0) == 0) {
            cur_block->statements.push_back(trimmed);
        }
    }
    for (auto& fn : out) {
        fn.statements = 0;
        fn.edges = 0;
        for (const auto& blk : fn.blocks) {
            fn.statements += static_cast<uint32_t>(blk.statements.size());
            fn.edges += static_cast<uint32_t>(blk.succs.size());
        }
    }
    return !out.empty();
}

struct LivenessDump {
    uint32_t blocks = 0;
    std::vector<std::string> live_vars;
};

LivenessDump parse_liveness_dump(const std::string& dump) {
    LivenessDump out;
    std::istringstream iss(dump);
    std::string line;
    std::set<std::string> vars;
    bool in_block = false;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const std::string trimmed = trim_copy(line);
        if (trimmed.empty()) {
            in_block = false;
            continue;
        }
        if (trimmed.rfind("[ B", 0) == 0 && trimmed.find("live variables at block exit") != std::string::npos) {
            ++out.blocks;
            in_block = true;
            continue;
        }
        if (!in_block) continue;
        if (trimmed.rfind("[", 0) == 0) continue;
        std::string name;
        for (const char c : trimmed) {
            if (std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == ':' || c == '~') {
                name.push_back(c);
            } else {
                break;
            }
        }
        if (!name.empty() && std::isalpha(static_cast<unsigned char>(name[0]))) vars.insert(name);
    }
    out.live_vars.assign(vars.begin(), vars.end());
    return out;
}

} // namespace

ClangAnalysisEvidence analyze_clang_cfg(const std::string& repo,
                                        const std::string& path,
                                        const std::string& lang_id,
                                        const std::string& content) {
    ClangAnalysisEvidence out;
    out.path = path;
    out.lang_id = lang_id;
    out.engine = "none";
    out.fallback_note =
        "treesitter-dataflow-fallback-documented: cyber::uscwm::build_cfg/compute_reaching_defs "
        "on structured Stmt input (and tree-sitter AST extraction) is available without clang; "
        "clang CFG/liveness evidence is never claimed from it";

    if (lang_id != "cpp" && lang_id != "c") {
        out.status = "NODATA:clang-cfg-unsupported-language:" + lang_id;
        return out;
    }
    bool configured_absent = false;
    const std::string tool = clang_tool_for(lang_id, &configured_absent);
    if (tool.empty()) {
        if (configured_absent) {
            const char* env = std::getenv("CYBER_CLANG_BIN");
            out.status = std::string("NODATA:clang-not-installed:") + (env ? env : "");
        } else {
            out.status = "NODATA:clang-not-installed";
        }
        return out;
    }
    out.tool = tool;

    std::string tmpl;
    {
        std::error_code ec;
        std::filesystem::path tmp_base = fs::temp_directory_path(ec);
        if (ec) tmp_base = "/tmp";
        fs::create_directories(tmp_base, ec);
        /* mkstemp requires the XXXXXX suffix at the very end; the source
         * language is passed to clang with -x below instead of an extension. */
        tmpl = (tmp_base / "cyber_clang_cfg_XXXXXX").string();
    }
    std::vector<char> tmpbuf(tmpl.begin(), tmpl.end());
    tmpbuf.push_back('\0');
    const int fd = ::mkstemp(tmpbuf.data());
    if (fd < 0) {
        out.status = std::string("NODATA:clang-tempfile-failed:") + strerror(errno);
        return out;
    }
    const std::string tmp_path(tmpbuf.data());
    size_t written = 0;
    bool write_ok = true;
    while (written < content.size()) {
        const ssize_t n = ::write(fd, content.data() + written, content.size() - written);
        if (n <= 0) {
            if (errno == EINTR) continue;
            write_ok = false;
            break;
        }
        written += static_cast<size_t>(n);
    }
    ::close(fd);
    if (!write_ok) {
        ::unlink(tmp_path.c_str());
        out.status = "NODATA:clang-tempfile-write-failed";
        return out;
    }

    std::vector<std::string> base_args = {
        "-fsyntax-only", "-x", lang_id == "c" ? "c" : "c++",
        "-Xclang", "-analyze", "-Xclang",
    };
    if (!repo.empty()) {
        base_args.push_back("-I" + repo);
        base_args.push_back("-I" + (fs::path(repo) / "include").string());
    }
    const std::string dialect = lang_id == "c" ? "-std=c11" : "-std=c++17";

    std::vector<std::string> cfg_args = base_args;
    cfg_args.push_back("-Xclang");
    cfg_args.push_back("-analyzer-checker=debug.DumpCFG");
    cfg_args.push_back(dialect);
    cfg_args.push_back(tmp_path);
    const ToolCapture cfg_cap = run_tool_capture(tool, cfg_args, 15000);

    std::vector<std::string> live_args = base_args;
    live_args.push_back("-Xclang");
    live_args.push_back("-analyzer-checker=debug.DumpLiveVars");
    live_args.push_back(dialect);
    live_args.push_back(tmp_path);
    const ToolCapture live_cap = run_tool_capture(tool, live_args, 15000);
    ::unlink(tmp_path.c_str());

    if (!cfg_cap.started || cfg_cap.timed_out || !cfg_cap.exited || cfg_cap.exit_code != 0 ||
        cfg_cap.output.empty()) {
        out.status = std::string("NODATA:clang-cfg-failed:") +
                     (cfg_cap.timed_out ? "timeout" : !cfg_cap.started ? "spawn-failed" :
                      ("exit=" + std::to_string(cfg_cap.exit_code)));
        out.detail = sanitize_reason(cfg_cap.error.empty() ? cfg_cap.output : cfg_cap.error, 200);
        return out;
    }
    auto normalize_source_path = [&](std::string s) -> std::string {
        const std::string placeholder = "<source>";
        size_t pos = 0;
        while ((pos = s.find(tmp_path, pos)) != std::string::npos) {
            s.replace(pos, tmp_path.size(), placeholder);
            pos += placeholder.size();
        }
        return s;
    };
    const std::string cfg_dump = normalize_source_path(cfg_cap.output);
    out.cfg_sha256 = cyber::core::sha256_hex(cfg_dump);
    std::vector<ClangCfgFunctionEvidence> funcs;
    if (!parse_cfg_dump(cfg_dump, funcs)) {
        out.status = "NODATA:clang-cfg-parse-failed";
        out.detail = sanitize_reason(cfg_cap.output.substr(0, 200), 200);
        return out;
    }
    out.cfg = std::move(funcs);
    out.cfg_present = true;
    out.functions = static_cast<uint32_t>(out.cfg.size());
    for (const auto& fn : out.cfg) {
        out.blocks += static_cast<uint32_t>(fn.blocks.size());
        out.edges += fn.edges;
        out.statements += fn.statements;
    }

    if (!live_cap.started || live_cap.timed_out || !live_cap.exited || live_cap.exit_code != 0 ||
        live_cap.output.empty()) {
        out.status = std::string("NODATA:clang-liveness-failed:") +
                     (live_cap.timed_out ? "timeout" : !live_cap.started ? "spawn-failed" :
                      ("exit=" + std::to_string(live_cap.exit_code)));
        out.detail = sanitize_reason(live_cap.error.empty() ? live_cap.output : live_cap.error, 200);
        return out;
    }
    const std::string live_dump = normalize_source_path(live_cap.output);
    out.liveness_sha256 = cyber::core::sha256_hex(live_dump);
    const LivenessDump live = parse_liveness_dump(live_dump);
    out.live_blocks = live.blocks;
    out.live_vars = live.live_vars;
    if (live.blocks == 0) {
        out.status = "NODATA:clang-liveness-parse-failed";
        out.detail = sanitize_reason(live_cap.output.substr(0, 200), 200);
        return out;
    }
    out.liveness_present = true;
    out.engine = "clang-cfg-liveness";
    out.status = "AVAILABLE";
    return out;
}


/* ============================================================================
 * MissionCompiler
 * ============================================================================ */
std::string MissionCompiler::normalize_text(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    bool in_ws = true;
    for (unsigned char c : raw) {
        if (std::isspace(c)) {
            if (!in_ws) {
                out.push_back(' ');
                in_ws = true;
            }
        } else {
            out.push_back(static_cast<char>(c));
            in_ws = false;
        }
    }
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

std::string MissionCompiler::serialize_bar_spec(const FrontierBarSpec& b) {
    std::ostringstream oss;
    oss << b.metric_id << "|" << b.dimension << "|" << b.direction << "|"
        << std::fixed << std::setprecision(6)
        << b.t0_floor << "|" << b.t2_frontier << "|" << b.t3_stretch << "|"
        << b.producer_rule;
    return oss.str();
}

bool MissionCompiler::seed_universal_bars(cyber::storage::AsyncWalWriter& wal, std::string* err) {
    uint64_t ts = cyber::core::now_ns();
    for (const auto& b : universal_frontier_bars()) {
        std::ostringstream sql;
        sql << "INSERT OR IGNORE INTO frontier_bars "
            << "(metric_id, dimension, direction, t0_floor, t2_frontier, t3_stretch, producer_rule, last_receipt_sha256, updated_by, updated_ns) "
            << "VALUES ('" << sql_escape(b.metric_id) << "','"
            << sql_escape(b.dimension) << "','"
            << sql_escape(b.direction) << "',"
            << std::setprecision(10) << b.t0_floor << ","
            << b.t2_frontier << ","
            << b.t3_stretch << ",'"
            << sql_escape(b.producer_rule) << "',NULL,'system_init'," << ts << ");";
        auto r = wal.exec_sync(sql.str());
        if (!r.ok()) {
            if (err) *err = r.error;
            return false;
        }
    }
    return true;
}

CompiledClauseResult MissionCompiler::compile_clause(cyber::storage::AsyncWalWriter& wal,
                                                     const std::string& source,
                                                     const std::string& text,
                                                     const std::string& title,
                                                     const std::string& target_metric,
                                                     double reward_weight,
                                                     double stop_point) {
    CompiledClauseResult out;
    std::string norm = normalize_text(text);
    if (source.empty() || norm.empty() || target_metric.empty()) {
        out.error = "source, text, and target_metric must be non-empty";
        return out;
    }

    std::string clause_sha = cyber::core::sha256_hex(source + "|" + norm);
    std::string obj_id     = "obj_" + cyber::core::sha256_hex(clause_sha + "|" + target_metric).substr(0, 16);
    uint64_t ts            = cyber::core::now_ns();

    std::ostringstream sql;
    sql << "INSERT OR IGNORE INTO mission_clauses "
        << "(clause_sha256, source, text, status, created_ns, updated_ns) VALUES ('"
        << clause_sha << "','" << sql_escape(source) << "','" << sql_escape(norm)
        << "','ACTIVE'," << ts << "," << ts << ");\n"
        << "INSERT OR REPLACE INTO objectives "
        << "(objective_id, clause_sha256, title, target_metric, reward_weight, stop_point, status, created_ns, updated_ns) VALUES ('"
        << obj_id << "','" << clause_sha << "','" << sql_escape(title) << "','"
        << sql_escape(target_metric) << "'," << std::setprecision(10) << reward_weight
        << "," << stop_point << ",'ACTIVE'," << ts << "," << ts << ");";

    auto r = wal.exec_sync(sql.str());
    if (!r.ok()) {
        out.error = r.error;
        return out;
    }

    out.ok = true;
    out.clause_sha256 = clause_sha;
    out.objective_id  = obj_id;
    return out;
}

BarMutationResult MissionCompiler::mutate_frontier_bar(cyber::storage::AsyncWalWriter& wal,
                                                       const std::string& operator_hmac_key,
                                                       const std::string& signer,
                                                       const std::string& clause_sha256,
                                                       const FrontierBarSpec& new_bar) {
    BarMutationResult res;
    if (signer != "operator" || operator_hmac_key.empty()) {
        res.error = "CUTWIRE_RED:CW_UNSIGNED_BAR_MUTATION:only_operator_signed_mutations_allowed";
        return res;
    }
    if (clause_sha256.size() != 64) {
        res.error = "Invalid clause_sha256";
        return res;
    }

    uint64_t now = cyber::core::now_ns();
    std::string prior_sha;
    {
        std::lock_guard<std::mutex> lk(mu_);
        while (!mutation_timestamps_ns_.empty() &&
               (now - mutation_timestamps_ns_.front()) > kRateWindowNs) {
            mutation_timestamps_ns_.pop_front();
        }
        if (mutation_timestamps_ns_.size() >= kMaxMutationsPerWindow) {
            res.rate_limited = true;
            res.error = "RATE_LIMITED: exceeded 16 frontier_bar mutations per 60s";
            return res;
        }
        prior_sha = last_receipt_sha256_;
    }

    /* Read existing bar spec (if any) to compute old_spec_sha256. */
    std::string old_spec_str = "NONE";
    {
        auto reader = wal.open_reader();
        std::vector<std::vector<std::string>> rows;
        std::string q = "SELECT metric_id, dimension, direction, t0_floor, t2_frontier, t3_stretch, producer_rule "
                        "FROM frontier_bars WHERE metric_id = '" + sql_escape(new_bar.metric_id) + "';";
        if (reader.query_rows(q, rows) == SQLITE_OK && !rows.empty() && rows[0].size() == 7) {
            FrontierBarSpec old_bar;
            old_bar.metric_id     = rows[0][0];
            old_bar.dimension     = rows[0][1];
            old_bar.direction     = rows[0][2];
            old_bar.t0_floor      = std::stod(rows[0][3]);
            old_bar.t2_frontier   = std::stod(rows[0][4]);
            old_bar.t3_stretch    = std::stod(rows[0][5]);
            old_bar.producer_rule = rows[0][6];
            old_spec_str = serialize_bar_spec(old_bar);
        }
    }

    std::string old_spec_sha = cyber::core::sha256_hex(old_spec_str);
    std::string new_spec_sha = cyber::core::sha256_hex(serialize_bar_spec(new_bar));

    std::ostringstream payload;
    payload << prior_sha << "|" << clause_sha256 << "|" << old_spec_sha << "|"
            << new_spec_sha << "|" << signer << "|" << now;
    std::string payload_str = payload.str();
    std::string hmac_sig    = cyber::core::hmac_sha256_hex(operator_hmac_key, payload_str);
    std::string receipt_sha = cyber::core::sha256_hex(payload_str + "|" + hmac_sig);

    /* Atomically insert MutationReceipt and upsert frontier_bars. */
    std::ostringstream sql;
    sql << "INSERT INTO mutation_receipts "
        << "(receipt_sha256, prior_sha256, clause_sha256, old_spec_sha256, new_spec_sha256, signer, hmac_sig, ts_ns) "
        << "VALUES ('" << receipt_sha << "','" << prior_sha << "','" << clause_sha256 << "','"
        << old_spec_sha << "','" << new_spec_sha << "','" << sql_escape(signer) << "','"
        << hmac_sig << "'," << now << ");\n"
        << "INSERT INTO frontier_bars "
        << "(metric_id, dimension, direction, t0_floor, t2_frontier, t3_stretch, producer_rule, last_receipt_sha256, updated_by, updated_ns) "
        << "VALUES ('" << sql_escape(new_bar.metric_id) << "','"
        << sql_escape(new_bar.dimension) << "','"
        << sql_escape(new_bar.direction) << "',"
        << std::setprecision(10) << new_bar.t0_floor << ","
        << new_bar.t2_frontier << ","
        << new_bar.t3_stretch << ",'"
        << sql_escape(new_bar.producer_rule) << "','"
        << receipt_sha << "','operator'," << now << ") "
        << "ON CONFLICT(metric_id) DO UPDATE SET "
        << "dimension=excluded.dimension, direction=excluded.direction, "
        << "t0_floor=excluded.t0_floor, t2_frontier=excluded.t2_frontier, "
        << "t3_stretch=excluded.t3_stretch, producer_rule=excluded.producer_rule, "
        << "last_receipt_sha256=excluded.last_receipt_sha256, "
        << "updated_by='operator', updated_ns=excluded.updated_ns;";

    auto wr = wal.exec_sync(sql.str());
    if (!wr.ok()) {
        res.error = wr.error;
        return res;
    }

    {
        std::lock_guard<std::mutex> lk(mu_);
        mutation_timestamps_ns_.push_back(now);
        last_receipt_sha256_ = receipt_sha;
    }

    res.ok = true;
    res.receipt = MutationReceipt{
        prior_sha,
        clause_sha256,
        old_spec_sha,
        new_spec_sha,
        signer,
        hmac_sig,
        receipt_sha,
        now
    };
    return res;
}

void MissionCompiler::reset_rate_limit() {
    std::lock_guard<std::mutex> lk(mu_);
    mutation_timestamps_ns_.clear();
}

MissionBootstrapResult bootstrap_mission_ssot(const std::string& db_path,
                                              const std::string& mission_text,
                                              size_t max_clauses) {
    MissionBootstrapResult out;
    out.db_path = db_path;
    if (db_path.empty()) {
        out.error = "NODATA:mission-db-path-empty";
        return out;
    }
    try {
        cyber::storage::AsyncWalWriter wal(db_path, true);
        MissionCompiler compiler;
        std::string err;
        if (!compiler.seed_universal_bars(wal, &err)) {
            out.error = "seed-failed:" + err;
            return out;
        }
        {
            cyber::storage::ReadOnlyConnection reader = wal.open_reader();
            int64_t persisted = 0;
            std::string qerr;
            if (reader.query_int64("SELECT COUNT(*) FROM frontier_bars", persisted, &qerr) !=
                SQLITE_OK) {
                out.error = "bar-count-failed:" + qerr;
                return out;
            }
            out.bars_present = static_cast<uint32_t>(persisted);
        }
        std::istringstream iss(mission_text);
        std::string line;
        uint64_t line_no = 0;
        while (std::getline(iss, line) && out.clause_sha256.size() < max_clauses) {
            ++line_no;
            std::string directive = trim_copy(line);
            if (directive.empty() || directive[0] == '#') continue;
            if (directive.size() > 480) directive.resize(480);
            std::string metric = "kg.live_symbol_ratio";
            for (const auto& bar : universal_frontier_bars()) {
                if (directive.find(bar.metric_id) != std::string::npos) {
                    metric = bar.metric_id;
                    break;
                }
            }
            const CompiledClauseResult clause =
                compiler.compile_clause(wal, ".cyber/mission.md", directive,
                                        "mission directive " + std::to_string(line_no),
                                        metric, 1.0, 1.0);
            if (!clause.ok) {
                out.error = "compile-failed:" + clause.error;
                return out;
            }
            out.clause_sha256.push_back(clause.clause_sha256);
        }
        wal.flush();
        out.ok = true;
    } catch (const std::exception& ex) {
        out.error = std::string("exception:") + ex.what();
    }
    return out;
}

/* ============================================================================
 * Operator profile & settings grants
 * ============================================================================ */

namespace {

bool is_hex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                         (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

bool parse_quoted_string(const std::string& v, std::string* out) {
    if (v.size() < 2 || v.front() != '"' || v.back() != '"') return false;
    std::string s;
    s.reserve(v.size() - 2);
    for (size_t i = 1; i + 1 < v.size(); ++i) {
        const char c = v[i];
        if (c == '"') return false;
        if (c == '\\') {
            if (i + 2 >= v.size()) return false;
            const char e = v[++i];
            switch (e) {
                case '\\': s.push_back('\\'); break;
                case '"':  s.push_back('"');  break;
                case 'n':  s.push_back('\n'); break;
                case 'r':  s.push_back('\r'); break;
                case 't':  s.push_back('\t'); break;
                default: return false;
            }
        } else {
            s.push_back(c);
        }
    }
    *out = std::move(s);
    return true;
}

bool parse_string_array(const std::string& v, std::vector<std::string>* out) {
    if (v.size() < 2 || v.front() != '[' || v.back() != ']') return false;
    std::vector<std::string> items;
    size_t i = 1;
    while (i + 1 < v.size()) {
        while (i + 1 < v.size() && (v[i] == ' ' || v[i] == '\t' || v[i] == ',')) ++i;
        if (i + 1 >= v.size()) break;
        if (v[i] != '"') return false;
        size_t j = i + 1;
        std::string item;
        bool closed = false;
        while (j + 1 <= v.size()) {
            const char c = v[j];
            if (c == '"') { closed = true; ++j; break; }
            if (c == '\\') {
                if (j + 1 >= v.size()) return false;
                item.push_back(v[j + 1]);
                j += 2;
            } else {
                item.push_back(c);
                ++j;
            }
        }
        if (!closed) return false;
        items.push_back(std::move(item));
        i = j;
    }
    *out = std::move(items);
    return true;
}

bool parse_u64(const std::string& v, uint64_t* out) {
    if (v.empty()) return false;
    uint64_t n = 0;
    for (const char c : v) {
        if (c < '0' || c > '9') return false;
        const uint64_t d = static_cast<uint64_t>(c - '0');
        if (n > (UINT64_MAX - d) / 10) return false;
        n = n * 10 + d;
    }
    *out = n;
    return true;
}

bool parse_bool(const std::string& v, bool* out) {
    if (v == "true") { *out = true; return true; }
    if (v == "false") { *out = false; return true; }
    return false;
}

bool known_capability(const std::string& cap) {
    static const std::set<std::string> kKnown = {
        "parse", "lsp", "mutator", "compdb", "linker-map", "rights-scan", "model-route",
    };
    if (kKnown.count(cap) > 0) return true;
    const std::string prefix = "mcp-tool:";
    return cap.rfind(prefix, 0) == 0 && cap.size() > prefix.size();
}

bool forbidden_capability(const std::string& cap) {
    return cap == "control_commands" || cap == "signed-command" ||
           cap == "approval-bypass" || cap == "egress" || cap == "hitl-bypass";
}

bool valid_learning_class(LearningClass c) {
    switch (c) {
        case LearningClass::ObserveNone:
        case LearningClass::ObserveLocal:
        case LearningClass::LearnLocal:
        case LearningClass::ShareWorkspace: return true;
    }
    return false;
}

/* Shared validator used by load and by apply.  Returns a typed reason on the
 * first violation; never partially accepts a profile. */
bool validate_profile(const LocalProfile& p, std::string* err) {
    if (p.profile_version > 1) {
        *err = "NODATA:profile-too-new:" + std::to_string(p.profile_version);
        return false;
    }
    if (!valid_learning_class(p.learning)) {
        *err = "NODATA:profile-learning-class-unknown";
        return false;
    }
    if (p.learning == LearningClass::ShareWorkspace && !p.share_workspace) {
        *err = "NODATA:profile-share-workspace-not-opted-in";
        return false;
    }
    for (const auto& g : p.grants) {
        if (g.extension_id.empty() || g.version.empty() || g.scope.empty()) {
            *err = "NODATA:profile-grant-incomplete";
            return false;
        }
        if (g.capabilities.empty()) {
            *err = "NODATA:profile-grant-no-capability:" + g.extension_id;
            return false;
        }
        if (!is_hex64(g.receipt_sha256)) {
            *err = "NODATA:profile-grant-unreceipted:" + g.extension_id;
            return false;
        }
        for (const auto& cap : g.capabilities) {
            if (forbidden_capability(cap)) {
                *err = "NODATA:setting-violates-invariant:" + cap;
                return false;
            }
            if (!known_capability(cap)) {
                *err = "NODATA:profile-grant-capability-unknown:" + cap;
                return false;
            }
        }
    }
    return true;
}

std::string settings_receipt_payload(const SettingsReceipt& r) {
    std::ostringstream o;
    o << "cyber.settings_receipt.v1|" << r.prior_sha256 << "|" << r.new_sha256 << "|"
      << r.scope << "|" << r.proposer << "|" << r.signer << "|" << r.nonce << "|"
      << r.issued_ns << "|" << r.expires_ns;
    return o.str();
}

bool write_file_0600(const std::string& path, const std::string& text, bool append,
                     std::string* err) {
    const fs::path p(path);
    std::error_code ec;
    if (!p.parent_path().empty()) fs::create_directories(p.parent_path(), ec);
    const mode_t old_mask = ::umask(0077);
    std::ofstream ofs(path, std::ios::binary | (append ? std::ios::app : std::ios::trunc));
    ::umask(old_mask);
    if (!ofs) {
        *err = "NODATA:profile-write-failed:" + path;
        return false;
    }
    ofs << text;
    ofs.close();
    if (::chmod(path.c_str(), 0600) != 0) {
        *err = "NODATA:profile-permissions-failed:" + path;
        return false;
    }
    return true;
}

} // namespace

const char* learning_class_name(LearningClass c) noexcept {
    switch (c) {
        case LearningClass::ObserveNone:    return "OBSERVE_NONE";
        case LearningClass::ObserveLocal:   return "OBSERVE_LOCAL";
        case LearningClass::LearnLocal:     return "LEARN_LOCAL";
        case LearningClass::ShareWorkspace: return "SHARE_WORKSPACE";
    }
    return "OBSERVE_NONE"; /* fail closed */
}

bool learning_class_from_name(std::string_view name, LearningClass* out) noexcept {
    if (!out) return false;
    if (name == "OBSERVE_NONE")    { *out = LearningClass::ObserveNone;    return true; }
    if (name == "OBSERVE_LOCAL")   { *out = LearningClass::ObserveLocal;   return true; }
    if (name == "LEARN_LOCAL")     { *out = LearningClass::LearnLocal;     return true; }
    if (name == "SHARE_WORKSPACE") { *out = LearningClass::ShareWorkspace; return true; }
    return false;
}

std::string serialize_local_profile(const LocalProfile& p) {
    std::ostringstream o;
    o << "profile_version = " << p.profile_version << "\n\n"
      << "[user]\n"
      << "autonomy_profile = " << toml_quote(p.autonomy_profile) << "\n"
      << "ui_theme = " << toml_quote(p.ui_theme) << "\n\n"
      << "[privacy]\n"
      << "learning = " << toml_quote(learning_class_name(p.learning)) << "\n"
      << "share_workspace = " << (p.share_workspace ? "true" : "false") << "\n\n";
    std::vector<ProfileGrant> grants = p.grants;
    std::sort(grants.begin(), grants.end(), [](const ProfileGrant& a, const ProfileGrant& b) {
        if (a.extension_id != b.extension_id) return a.extension_id < b.extension_id;
        if (a.version != b.version) return a.version < b.version;
        return a.scope < b.scope;
    });
    for (const auto& g : grants) {
        o << "[[grant]]\n"
          << "extension_id = " << toml_quote(g.extension_id) << "\n"
          << "version = " << toml_quote(g.version) << "\n"
          << "capabilities = " << toml_array(g.capabilities) << "\n"
          << "scope = " << toml_quote(g.scope) << "\n"
          << "expires_ns = " << g.expires_ns << "\n"
          << "receipt_sha256 = " << toml_quote(g.receipt_sha256) << "\n\n";
    }
    if (!p.unknown_lines.empty()) {
        o << "# preserved unknown keys (round-trip)\n";
        for (const auto& line : p.unknown_lines) o << line << "\n";
    }
    return o.str();
}

std::string local_profile_sha256(const LocalProfile& p) {
    return cyber::core::sha256_hex(serialize_local_profile(p));
}

ProfileLoadResult load_local_profile(const std::string& path) {
    ProfileLoadResult out;
    auto refuse = [&](const std::string& reason) {
        out.ok = false;
        out.error = reason;
        out.profile.learning = LearningClass::ObserveNone; /* fail closed */
        out.profile.grants.clear();
        out.profile_sha256 = local_profile_sha256(out.profile);
        return out;
    };

    std::error_code ec;
    const bool exists = fs::exists(path, ec);
    if (ec) {
        return refuse("NODATA:profile-unreadable");
    }
    if (!exists) {
        out.ok = true;
        out.present = false;
        out.profile_sha256 = local_profile_sha256(out.profile);
        return out;
    }
    out.present = true;
    struct stat st {};
    if (::stat(path.c_str(), &st) == 0 && (st.st_mode & 077) != 0) {
        return refuse("NODATA:profile-permissions-insecure");
    }
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return refuse("NODATA:profile-unreadable");

    enum class Section { Top, User, Privacy, Grant, Unknown };
    Section section = Section::Top;
    bool unknown_section = false;
    std::string line;
    int line_no = 0;
    while (std::getline(ifs, line)) {
        ++line_no;
        const std::string s = trim_copy(line);
        if (s.empty() || s[0] == '#') continue;
        if (s == "[user]")    { section = Section::User;    unknown_section = false; continue; }
        if (s == "[privacy]") { section = Section::Privacy; unknown_section = false; continue; }
        if (s == "[[grant]]") {
            out.profile.grants.push_back({});
            section = Section::Grant;
            unknown_section = false;
            continue;
        }
        if (s.front() == '[' && s.back() == ']') {
            section = Section::Unknown;
            unknown_section = true;
            out.profile.unknown_lines.push_back(s);
            continue;
        }
        const size_t eq = s.find('=');
        if (eq == std::string::npos) {
            return refuse("NODATA:profile-malformed:line-" + std::to_string(line_no));
        }
        const std::string key = trim_copy(s.substr(0, eq));
        const std::string val = trim_copy(s.substr(eq + 1));
        if (key.empty() || val.empty()) {
            return refuse("NODATA:profile-malformed:line-" + std::to_string(line_no));
        }
        if (unknown_section || section == Section::Unknown) {
            out.profile.unknown_lines.push_back(s);
            continue;
        }
        if (section == Section::Top) {
            if (key == "profile_version") {
                uint64_t v = 0;
                if (!parse_u64(val, &v)) {
                    return refuse("NODATA:profile-malformed:profile_version");
                }
                out.profile.profile_version = static_cast<uint32_t>(v);
                if (out.profile.profile_version > 1) {
                    return refuse("NODATA:profile-too-new:" + std::to_string(v));
                }
            } else {
                out.profile.unknown_lines.push_back(s);
            }
            continue;
        }
        if (section == Section::User) {
            std::string sv;
            if (key == "autonomy_profile" || key == "ui_theme") {
                if (!parse_quoted_string(val, &sv)) {
                    return refuse("NODATA:profile-malformed:" + key);
                }
                if (key == "autonomy_profile") out.profile.autonomy_profile = sv;
                else                          out.profile.ui_theme = sv;
            } else {
                out.profile.unknown_lines.push_back(s);
            }
            continue;
        }
        if (section == Section::Privacy) {
            if (key == "learning") {
                std::string sv;
                LearningClass lc = LearningClass::ObserveNone;
                if (!parse_quoted_string(val, &sv) || !learning_class_from_name(sv, &lc)) {
                    return refuse("NODATA:profile-learning-class-unknown:" + val);
                }
                out.profile.learning = lc;
            } else if (key == "share_workspace") {
                bool b = false;
                if (!parse_bool(val, &b)) {
                    return refuse("NODATA:profile-malformed:share_workspace");
                }
                out.profile.share_workspace = b;
            } else {
                out.profile.unknown_lines.push_back(s);
            }
            continue;
        }
        /* Grant section. */
        ProfileGrant& g = out.profile.grants.back();
        if (key == "extension_id") {
            if (!parse_quoted_string(val, &g.extension_id)) return refuse("NODATA:profile-malformed:extension_id");
        } else if (key == "version") {
            if (!parse_quoted_string(val, &g.version)) return refuse("NODATA:profile-malformed:version");
        } else if (key == "capabilities") {
            if (!parse_string_array(val, &g.capabilities)) return refuse("NODATA:profile-malformed:capabilities");
        } else if (key == "scope") {
            if (!parse_quoted_string(val, &g.scope)) return refuse("NODATA:profile-malformed:scope");
        } else if (key == "expires_ns") {
            if (!parse_u64(val, &g.expires_ns)) return refuse("NODATA:profile-malformed:expires_ns");
        } else if (key == "receipt_sha256") {
            if (!parse_quoted_string(val, &g.receipt_sha256)) return refuse("NODATA:profile-malformed:receipt_sha256");
        } else {
            out.profile.unknown_lines.push_back(s);
        }
    }

    std::string verr;
    if (!validate_profile(out.profile, &verr)) return refuse(verr);
    out.ok = true;
    out.profile_sha256 = local_profile_sha256(out.profile);
    return out;
}

bool profile_grant_allows(const LocalProfile& profile,
                          const std::string& extension_id,
                          const std::string& capability,
                          uint64_t now_ns) {
    if (extension_id.empty() || capability.empty()) return false;
    for (const auto& g : profile.grants) {
        if (g.extension_id != extension_id) continue;
        if (g.scope.empty()) continue;
        if (!is_hex64(g.receipt_sha256)) continue;
        if (g.expires_ns != 0 && now_ns > g.expires_ns) continue;
        for (const auto& cap : g.capabilities) {
            if (cap == capability) return true;
        }
    }
    return false; /* default deny */
}

bool profile_may_learn(const LocalProfile& profile, bool synthesize) noexcept {
    switch (profile.learning) {
        case LearningClass::ObserveNone:    return false;
        case LearningClass::ObserveLocal:   return !synthesize;
        case LearningClass::LearnLocal:     return true;
        case LearningClass::ShareWorkspace: return profile.share_workspace;
    }
    return false;
}

SettingsReceipt make_settings_receipt(const std::string& prior_sha256,
                                      const std::string& new_sha256,
                                      const std::string& scope,
                                      const std::string& proposer,
                                      const std::string& signer,
                                      const std::string& nonce,
                                      uint64_t issued_ns,
                                      uint64_t expires_ns,
                                      const std::string& hmac_key) {
    SettingsReceipt r;
    r.prior_sha256 = prior_sha256;
    r.new_sha256   = new_sha256;
    r.scope        = scope;
    r.proposer     = proposer;
    r.signer       = signer;
    r.nonce        = nonce;
    r.issued_ns    = issued_ns;
    r.expires_ns   = expires_ns;
    const std::string payload = settings_receipt_payload(r);
    r.hmac_sig      = cyber::core::hmac_sha256_hex(hmac_key, payload);
    r.receipt_sha256 = cyber::core::sha256_hex(payload + "|" + r.hmac_sig);
    return r;
}

bool verify_settings_receipt(const SettingsReceipt& r, const std::string& hmac_key) {
    if (hmac_key.empty()) return false;
    if (!is_hex64(r.prior_sha256) || !is_hex64(r.new_sha256)) return false;
    if (r.scope.empty() || r.proposer.empty() || r.signer.empty() || r.nonce.empty()) return false;
    if (r.proposer == r.signer) return false; /* proposer != approver */
    if (r.issued_ns == 0 || r.expires_ns <= r.issued_ns) return false;
    if (!is_hex64(r.hmac_sig) || !is_hex64(r.receipt_sha256)) return false;
    const std::string payload = settings_receipt_payload(r);
    if (cyber::core::hmac_sha256_hex(hmac_key, payload) != r.hmac_sig) return false;
    return cyber::core::sha256_hex(payload + "|" + r.hmac_sig) == r.receipt_sha256;
}

SettingsApplyResult apply_local_profile_change(const std::string& path,
                                               const LocalProfile& next,
                                               const std::string& proposer,
                                               const std::string& signer,
                                               const std::string& nonce,
                                               const std::string& hmac_key,
                                               uint64_t now_ns,
                                               uint64_t ttl_ns) {
    SettingsApplyResult res;
    if (path.empty()) { res.error = "NODATA:profile-path-empty"; return res; }
    if (hmac_key.empty()) { res.error = "NODATA:settings-signing-key-absent"; return res; }
    if (proposer.empty() || signer.empty() || nonce.empty()) {
        res.error = "NODATA:settings-unsigned";
        return res;
    }
    if (proposer == signer) { res.error = "NODATA:settings-proposer-is-approver"; return res; }
    if (now_ns == 0 || ttl_ns == 0) { res.error = "NODATA:settings-invalid-window"; return res; }

    std::string verr;
    if (!validate_profile(next, &verr)) { res.error = verr; return res; }

    ProfileLoadResult prior = load_local_profile(path);
    if (!prior.ok) { res.error = prior.error; return res; }
    const std::string prior_sha =
        prior.present ? prior.profile_sha256 : std::string(64, '0');
    const std::string text = serialize_local_profile(next);
    const std::string new_sha = cyber::core::sha256_hex(text);

    SettingsReceipt receipt = make_settings_receipt(
        prior_sha, new_sha, "operator-profile", proposer, signer, nonce, now_ns,
        now_ns + ttl_ns, hmac_key);
    if (!verify_settings_receipt(receipt, hmac_key)) {
        res.error = "NODATA:settings-receipt-invalid";
        return res;
    }

    std::string werr;
    const std::string tmp_path = path + ".tmp." + std::to_string(::getpid()) + "." +
                                 cyber::core::sha256_hex(nonce).substr(0, 16);
    if (!write_file_0600(tmp_path, text, false, &werr)) { res.error = werr; return res; }

    std::ostringstream json;
    json << "{\"schema\":\"cyber.settings_receipt.v1\""
         << ",\"prior_sha256\":" << toml_quote(receipt.prior_sha256)
         << ",\"new_sha256\":" << toml_quote(receipt.new_sha256)
         << ",\"scope\":" << toml_quote(receipt.scope)
         << ",\"proposer\":" << toml_quote(receipt.proposer)
         << ",\"signer\":" << toml_quote(receipt.signer)
         << ",\"nonce\":" << toml_quote(receipt.nonce)
         << ",\"issued_ns\":" << receipt.issued_ns
         << ",\"expires_ns\":" << receipt.expires_ns
         << ",\"hmac_sig\":" << toml_quote(receipt.hmac_sig)
         << ",\"receipt_sha256\":" << toml_quote(receipt.receipt_sha256) << "}\n";
    /* Receipt first: a crash can leave a receipt for a change that did not
     * land, but never a changed profile with no receipt. */
    if (!write_file_0600(path + ".receipts", json.str(), true, &werr)) {
        std::error_code cleanup;
        fs::remove(tmp_path, cleanup);
        res.error = werr;
        return res;
    }
    std::error_code rec;
    fs::rename(tmp_path, path, rec);
    if (rec) {
        std::error_code cleanup;
        fs::remove(tmp_path, cleanup);
        res.error = "NODATA:profile-rename-failed:" + rec.message();
        return res;
    }

    res.ok = true;
    res.receipt = receipt;
    res.new_profile_sha256 = new_sha;
    return res;
}


/* ============================================================================
 * Signed CBAM grants (Plan 01 §11.3, REQ-A01-12 / REQ-A01-15)
 * ========================================================================== */

namespace {

std::string cbam_grant_payload(const CbamGrant& g) {
    std::vector<std::string> caps = g.capabilities;
    std::sort(caps.begin(), caps.end());
    caps.erase(std::unique(caps.begin(), caps.end()), caps.end());
    std::ostringstream o;
    o << "cyber.cbam_grant.v1|" << g.schema_version << "|" << g.repo_uid << "|"
      << g.adapter << "|" << g.adapter_version << "|";
    for (size_t i = 0; i < caps.size(); ++i) {
        if (i) o << ",";
        o << caps[i];
    }
    o << "|" << g.scope << "|" << g.proposer << "|" << g.signer << "|"
      << g.nonce << "|" << g.issued_ns << "|" << g.expires_ns;
    return o.str();
}

bool cbam_ct_equal(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    }
    return diff == 0;
}

bool validate_cbam_shape(const CbamGrant& g, std::string* err) {
    auto fail = [&](const std::string& reason) {
        if (err) *err = reason;
        return false;
    };
    if (g.schema_version != 1) return fail("NODATA:cbam-grant-schema-unsupported");
    if (g.repo_uid.empty() || g.adapter.empty() || g.adapter_version.empty() ||
        g.capabilities.empty() || g.scope.empty() || g.proposer.empty() ||
        g.signer.empty() || g.nonce.empty()) {
        return fail("NODATA:cbam-grant-incomplete");
    }
    if (g.proposer == g.signer) return fail("NODATA:cbam-grant-proposer-is-signer");
    if (g.issued_ns == 0 || g.expires_ns <= g.issued_ns) {
        return fail("NODATA:cbam-grant-invalid-window");
    }
    for (const auto& cap : g.capabilities) {
        if (forbidden_capability(cap)) {
            return fail("NODATA:cbam-grant-forbidden-capability:" + cap);
        }
        if (!known_capability(cap)) {
            return fail("NODATA:cbam-grant-capability-unknown:" + cap);
        }
    }
    return true;
}

} // namespace

std::string serialize_cbam_grant(const CbamGrant& g) {
    std::ostringstream o;
    o << "{\"schema\":\"cyber.cbam_grant.v1\""
      << ",\"schema_version\":" << g.schema_version
      << ",\"repo_uid\":" << toml_quote(g.repo_uid)
      << ",\"adapter\":" << toml_quote(g.adapter)
      << ",\"adapter_version\":" << toml_quote(g.adapter_version)
      << ",\"capabilities\":[";
    for (size_t i = 0; i < g.capabilities.size(); ++i) {
        if (i) o << ",";
        o << toml_quote(g.capabilities[i]);
    }
    o << "],\"scope\":" << toml_quote(g.scope)
      << ",\"proposer\":" << toml_quote(g.proposer)
      << ",\"signer\":" << toml_quote(g.signer)
      << ",\"nonce\":" << toml_quote(g.nonce)
      << ",\"issued_ns\":" << g.issued_ns
      << ",\"expires_ns\":" << g.expires_ns
      << ",\"hmac_sig\":" << toml_quote(g.hmac_sig)
      << ",\"receipt_sha256\":" << toml_quote(g.receipt_sha256) << "}";
    return o.str();
}

bool sign_cbam_grant(CbamGrant& g, const std::string& hmac_key, std::string* err) {
    if (hmac_key.empty()) {
        if (err) *err = "NODATA:cbam-grant-signing-key-absent";
        return false;
    }
    if (!validate_cbam_shape(g, err)) return false;
    const std::string payload = cbam_grant_payload(g);
    g.hmac_sig = cyber::core::hmac_sha256_hex(hmac_key, payload);
    g.receipt_sha256 = cyber::core::sha256_hex(payload + "|" + g.hmac_sig);
    return true;
}

bool verify_cbam_grant(const CbamGrant& g, const std::string& hmac_key,
                       uint64_t now_ns, std::string* err) {
    if (hmac_key.empty()) {
        if (err) *err = "NODATA:cbam-grant-verify-key-absent";
        return false;
    }
    if (!validate_cbam_shape(g, err)) return false;
    if (!is_hex64(g.hmac_sig) || !is_hex64(g.receipt_sha256)) {
        if (err) *err = "NODATA:cbam-grant-unsigned";
        return false;
    }
    if (now_ns < g.issued_ns) {
        if (err) *err = "NODATA:cbam-grant-not-yet-valid";
        return false;
    }
    if (now_ns > g.expires_ns) {
        if (err) *err = "NODATA:cbam-grant-expired";
        return false;
    }
    const std::string payload = cbam_grant_payload(g);
    const std::string expect_sig = cyber::core::hmac_sha256_hex(hmac_key, payload);
    if (!cbam_ct_equal(expect_sig, g.hmac_sig)) {
        if (err) *err = "NODATA:cbam-grant-signature-mismatch";
        return false;
    }
    const std::string expect_receipt =
        cyber::core::sha256_hex(payload + "|" + g.hmac_sig);
    if (!cbam_ct_equal(expect_receipt, g.receipt_sha256)) {
        if (err) *err = "NODATA:cbam-grant-receipt-mismatch";
        return false;
    }
    return true;
}

bool cbam_grant_allows(const CbamGrant& g, const std::string& hmac_key,
                       const std::string& repo_uid, const std::string& adapter,
                       const std::string& adapter_version,
                       const std::string& capability, uint64_t now_ns,
                       std::string* err) {
    if (!verify_cbam_grant(g, hmac_key, now_ns, err)) return false;
    if (g.repo_uid != repo_uid) {
        if (err) *err = "NODATA:cbam-grant-out-of-scope:repo";
        return false;
    }
    if (g.adapter != adapter) {
        if (err) *err = "NODATA:cbam-grant-out-of-scope:adapter";
        return false;
    }
    if (g.adapter_version != adapter_version) {
        if (err) *err = "NODATA:cbam-grant-out-of-scope:adapter-version";
        return false;
    }
    if (std::find(g.capabilities.begin(), g.capabilities.end(), capability) ==
        g.capabilities.end()) {
        if (err) *err = "NODATA:cbam-grant-capability-denied:" + capability;
        return false;
    }
    return true;
}

bool CbamGrantLedger::install(const CbamGrant& grant, const std::string& hmac_key,
                              uint64_t now_ns, std::string* err) {
    if (!verify_cbam_grant(grant, hmac_key, now_ns, err)) return false;
    for (auto& e : entries_) {
        if (e.grant.receipt_sha256 == grant.receipt_sha256) {
            if (e.revoked_at_epoch != 0 && epoch_ >= e.revoked_at_epoch) {
                if (err) *err = "NODATA:cbam-grant-revoked";
                return false;
            }
            return true;
        }
    }
    entries_.push_back(Entry{grant, 0});
    return true;
}

bool CbamGrantLedger::revoke(const std::string& receipt_sha256, std::string* err) {
    for (auto& e : entries_) {
        if (e.grant.receipt_sha256 == receipt_sha256) {
            if (e.revoked_at_epoch != 0) {
                if (err) *err = "NODATA:cbam-grant-already-revoked";
                return false;
            }
            e.revoked_at_epoch = epoch_ + 1; /* effective at the next epoch */
            return true;
        }
    }
    if (err) *err = "NODATA:cbam-grant-not-found";
    return false;
}

uint64_t CbamGrantLedger::advance_epoch() noexcept {
    ++epoch_;
    /* Revoked entries stay as tombstones so replaying the exact signed receipt
     * after its revocation epoch is refused (fail-closed); active_count and
     * allows already exclude them. */
    return epoch_;
}

bool CbamGrantLedger::allows(const std::string& hmac_key, const std::string& repo_uid,
                             const std::string& adapter, const std::string& adapter_version,
                             const std::string& capability, uint64_t now_ns,
                             std::string* err) const {
    for (const auto& e : entries_) {
        if (e.revoked_at_epoch != 0 && epoch_ >= e.revoked_at_epoch) continue;
        if (cbam_grant_allows(e.grant, hmac_key, repo_uid, adapter, adapter_version,
                              capability, now_ns, nullptr)) {
            return true;
        }
    }
    if (err) *err = "NODATA:cbam-capability-denied:" + capability;
    return false;
}

size_t CbamGrantLedger::active_count() const noexcept {
    size_t n = 0;
    for (const auto& e : entries_) {
        if (e.revoked_at_epoch == 0 || epoch_ < e.revoked_at_epoch) ++n;
    }
    return n;
}

} // namespace cyber::adapter

/* ============================================================================
 * Extern "C" ABI Implementations (include/cyber/project_adapter_abi.h)
 * ============================================================================ */

extern "C" {

int32_t cyber_project_register_pack(const CyberLanguagePackSpec* pack) {
    if (!pack || pack->lang_id[0] == '\0') return -1;
    std::lock_guard<std::mutex> lk(g_pack_mu);
    g_packs[std::string(pack->lang_id)] = *pack;
    return 0;
}

int32_t cyber_project_discover(const char* repo_root, CyberProjectProfile* out_profile) {
    if (!repo_root || !out_profile) return -1;
    std::error_code ec;
    fs::path root = fs::weakly_canonical(fs::path(repo_root), ec);
    if (ec || !fs::exists(root, ec) || !fs::is_directory(root, ec)) {
        return -2;
    }

    std::memset(out_profile, 0, sizeof(CyberProjectProfile));
    out_profile->abi_version           = CYBER_ADAPTER_ABI_VERSION;
    out_profile->ram_ceiling_bytes     = 8ULL * 1024ULL * 1024ULL * 1024ULL;
    out_profile->vram_ceiling_bytes    = 7680ULL * 1024ULL * 1024ULL;
    out_profile->storage_ceiling_bytes = 250ULL * 1024ULL * 1024ULL * 1024ULL;
    out_profile->privacy_flags         = CYBER_PRIVACY_PRIVATE_ONLY;
    out_profile->quiet_start_hour      = 21;
    out_profile->quiet_end_hour        = 9;

    std::string slug = derive_project_slug(root);
    copy_cstr(out_profile->project_id, sizeof(out_profile->project_id), slug);
    copy_cstr(out_profile->repo_root, sizeof(out_profile->repo_root), root.string());

    auto langs = detect_repo_languages(root);
    out_profile->pack_count = static_cast<uint32_t>(langs.size());

    fs::path manifest_path = root / ".cyber" / "project.toml";
    std::string manifest_content = read_file_text(manifest_path);
    if (manifest_content.empty()) {
        std::ostringstream sig;
        sig << slug << "|";
        for (const auto& l : langs) sig << l << ",";
        manifest_content = sig.str();
    } else {
        /* Parse id from project.toml if present. */
        std::regex id_re(R"re(id\s*=\s*"([^"]+)")re");
        std::smatch m;
        if (std::regex_search(manifest_content, m, id_re)) {
            copy_cstr(out_profile->project_id, sizeof(out_profile->project_id), m[1].str());
        }
    }

    auto digest = cyber::core::sha256_scalar(manifest_content.data(), manifest_content.size());
    std::memcpy(out_profile->manifest_sha256, digest.data(), 32);
    return 0;
}

int32_t cyber_project_compute_liveness(const char* repo_root, uint32_t* out_live_nodes, uint32_t* out_orphans) {
    if (!repo_root || !out_live_nodes || !out_orphans) return -1;
    std::error_code ec;
    if (!fs::exists(repo_root, ec) || !fs::is_directory(repo_root, ec)) {
        return -2;
    }
    auto rep = cyber::adapter::compute_liveness_detailed(repo_root);
    *out_live_nodes = rep.product_live_count + rep.test_only_count + rep.tool_only_count;
    *out_orphans    = rep.orphan_count;
    return 0;
}

} // extern "C"
