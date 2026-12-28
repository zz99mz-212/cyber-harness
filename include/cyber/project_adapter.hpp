#pragma once

#include "cyber/core.hpp"
#include "cyber/project_adapter_abi.h"
#include "cyber/storage.hpp"

#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::kg {
class HyperKG; /* defined in cyber/kg.hpp; only a reference crosses this header */
}

namespace cyber::adapter {

enum class LivenessClass : uint8_t {
    PRODUCT_LIVE = 0,
    TEST_ONLY    = 1,
    TOOL_ONLY    = 2,
    ORPHAN       = 3
};

struct SymbolLiveness {
    std::string symbol_name;
    std::string file_path;
    std::string lang_id;
    LivenessClass liveness = LivenessClass::ORPHAN;
};

struct LivenessReport {
    std::vector<SymbolLiveness> symbols;
    uint32_t product_live_count = 0;
    uint32_t test_only_count    = 0;
    uint32_t tool_only_count    = 0;
    uint32_t orphan_count       = 0;

    uint32_t total_symbols() const noexcept {
        return product_live_count + test_only_count + tool_only_count + orphan_count;
    }

    double resolution_ratio() const noexcept {
        uint32_t tot = total_symbols();
        if (tot == 0) return 1.0;
        return static_cast<double>(product_live_count + test_only_count + tool_only_count) /
               static_cast<double>(tot);
    }
};

struct FrontierBarSpec {
    std::string metric_id;
    std::string dimension;
    std::string direction;     /* "MAX" or "MIN" */
    double t0_floor    = 0.0;
    double t2_frontier = 0.0;
    double t3_stretch  = 0.0;
    std::string producer_rule;
};

struct InitRepoResult {
    bool ok = false;
    std::string error;
    CyberProjectProfile profile{};
    std::vector<std::string> detected_languages;
    std::string project_toml_path;
    std::string frontier_bars_toml_path;
    std::string mission_db_path;      /* .cyber/mission.db seeded with the universal bars */
    uint32_t    bars_seeded  = 0;     /* rows present after seeding (idempotent) */
    uint32_t    clauses_compiled = 0;
    LivenessReport liveness;

    /* Universal onboarding is a production step of the init path (Plan 01
     * §2-§3).  These are its observed results, never a re-statement of a
     * plan: the applied profile lives in .cyber/onboard.toml. */
    std::string onboard_profile_sha256;
    uint32_t    onboard_units      = 0;
    uint32_t    onboard_goal_seeds = 0;
    std::vector<std::string> onboard_nodata;

    /* Grammar/AST ingestion evidence (Plan 01 §2.2, Plan 04 §2 Layer A). */
    uint32_t grammars_loaded  = 0;
    uint32_t ast_files_parsed = 0;
    uint32_t ast_nodes        = 0;
    uint32_t ast_symbols      = 0;
    uint32_t ast_edges        = 0;
    uint32_t ast_kg_nodes     = 0;
    uint32_t ast_kg_edges     = 0;
    uint32_t ast_kg_asserted_edges = 0;
    /* Onboarding KG persisted by the init path to .cyber/kg.db (Plan 01/04). */
    std::string ast_kg_db_path;
    uint32_t ast_kg_persisted_nodes = 0;
    uint32_t ast_kg_persisted_edges = 0;
    std::string ast_kg_sha256;
    std::vector<std::string> ast_nodata;
};

/* Default universal bars from Plan 01 §5.2 */
const std::vector<FrontierBarSpec>& universal_frontier_bars();

/* Auto-detect languages, generate .cyber/project.toml + .cyber/frontier_bars.toml, compute liveness. */
InitRepoResult cyber_init_repo(const std::string& repo_root);

/* Detailed build/linker/entrypoint liveness analysis for any repository. */
LivenessReport compute_liveness_detailed(const std::string& repo_root);

/* Query registered language packs (thread-safe). */
std::vector<CyberLanguagePackSpec> list_registered_packs();

/* ============================================================================
 * Grammar loading & AST ingestion (Plan 01 §2.2, Plan 04 §2 Layer A)
 *
 * A language pack declares a Tree-sitter grammar shared object, an LSP
 * command and a mutator.  Declaring is not having: this section resolves the
 * grammar at runtime (dlopen), verifies the language ABI, and reports a typed
 * NODATA when the runtime, the grammar or a compatible ABI is absent.
 *
 * No tree-sitter symbol is a link-time dependency: the runtime and every
 * grammar are loaded through dlopen/dlsym exactly like the shipped SQLite
 * seam.  A loaded library is kept open for the process lifetime because a
 * TSLanguage pointer must outlive every parser that used it.
 * ============================================================================ */

enum class AstEngine : uint8_t {
    TreeSitter = 0,
    NativeLexer = 1,
};

const char* ast_engine_name(AstEngine engine) noexcept;

/* One language pack's observed adapter availability.  `status` is either
 * "LOADED" or "NODATA:<reason>"; `lsp_status` is "AVAILABLE" or
 * "NODATA:<reason>".  A row never claims a capability it did not exercise. */
struct GrammarAvailability {
    std::string lang_id;
    std::string declared_so;    /* the pack's ts_grammar_so, e.g. libtree-sitter-cpp.so */
    std::string resolved_so;    /* the object actually dlopen'd, empty when absent */
    std::string runtime_so;     /* libtree-sitter object, empty when absent */
    std::string symbol;         /* tree_sitter_cpp */
    std::string lsp_cmd;
    std::string lsp_status;     /* "AVAILABLE" (installed) | "NODATA:<reason>" */
    /* A session probe is a real process handshake, not a PATH lookup.  It is
     * "NODATA:lsp-session-not-probed" until probe_lsp_session() actually ran. */
    std::string lsp_session_status;
    bool        lsp_session_handshake = false;
    bool        runtime_loaded = false;
    bool        grammar_loaded = false;
    uint32_t    language_version = 0;   /* TSLanguage ABI version, 0 when unknown */
    std::string status;         /* "LOADED" | "NODATA:<reason>" */
};

/* Probes the declared grammar (explicit path, else CYBER_TS_GRAMMAR_DIR,
 * else the loader's search path) and the tree-sitter runtime.  Never throws;
 * every absence is a typed NODATA.  Results are cached per (lang, declared)
 * until reset_grammar_cache(). */
GrammarAvailability probe_grammar(const std::string& lang_id,
                                  const std::string& grammar_so = {});
std::vector<GrammarAvailability> probe_grammars(const std::vector<std::string>& lang_ids);

/* Drops the probe cache.  Already dlopen'd libraries stay resident (their
 * TSLanguage pointers may still be referenced); the next probe re-resolves
 * headers, not the ABI. */
void reset_grammar_cache();

/* One bounded AST ingestion of one source file.  Dispatch: Tree-sitter when
 * its grammar loads and parses, otherwise the shipped zero-regex native
 * lexer/AST (cyber::kg::AstIngestor).  The fallback is recorded as such -
 * `engine` says which parser produced the evidence, and `grammar_status`
 * keeps the typed reason the Tree-sitter leg did not run. */
struct AstIngestEvidence {
    std::string path;
    std::string lang_id;
    std::string engine;         /* "tree-sitter" | "native-lexer" */
    std::string grammar_status; /* "LOADED" | "NODATA:<reason>" */
    std::string parse_status;   /* "PARSED" | "NODATA:<reason>" */
    std::string root_type;      /* Tree-sitter root node type, empty for native */
    std::string dispatch_note;  /* why the Tree-sitter leg did not produce the evidence */
    std::string parser_source;  /* provenance stamped on extracted edges */
    uint32_t    node_count = 0;
    uint32_t    error_nodes = 0;
    uint32_t    max_depth = 0;
    uint32_t    native_symbols = 0;
    uint32_t    native_tokens = 0;
    /* Symbol/edge extraction: declarations, imports and calls recovered from
     * the parsed AST.  For the native leg these mirror ParseResult; for the
     * Tree-sitter leg they are the mapped nodes (kind/qname/stable CID). */
    uint32_t    symbols = 0;
    uint32_t    edges = 0;
    uint32_t    imports = 0;
    uint32_t    calls = 0;
    /* SHA-256 over the canonical (kind|qname|usr|relation|src|dst) extraction
     * list: equal hash == equal extraction, independent of walk order. */
    std::string extraction_sha256;
    /* Hashing/cost policy evidence (Plan 01 §10): apparent vs allocated bytes
     * and whether the read was refused. */
    uint64_t    apparent_bytes = 0;
    uint64_t    allocated_bytes = 0;
    bool        oversize = false;
    bool        sparse = false;
    bool        truncated = false; /* node/symbol cap hit during the walk */
    uint64_t    bytes = 0;
};

/* One AST -> KG ingestion.  The parsed symbols/edges are mapped through the
 * same HyperKG::ingest_parse_result path the native AST uses, so a Tree-sitter
 * file and a native fallback file produce comparable KG shapes.  Edges carry
 * an EdgeAssertion with producer == parser_source, a Q16 confidence and a
 * content-addressed evidence digest. */
struct AstKgEvidence {
    std::string path;
    std::string lang_id;
    std::string engine;         /* "tree-sitter" | "native-lexer" */
    std::string parser_source;  /* edge provenance ("treesitter" | "native_recursive_descent_v2") */
    std::string status;         /* "MAPPED" | "NODATA:<reason>" */
    std::string extraction_sha256;
    uint32_t    symbols = 0;
    uint32_t    imports = 0;
    uint32_t    calls = 0;
    uint32_t    edges = 0;
    uint32_t    kg_nodes = 0;
    uint32_t    kg_edges = 0;
    uint32_t    asserted_edges = 0;
    bool        truncated = false;
    std::vector<std::string> nodata;
};

/* Maps a repository-relative path to the adapter language id ("cpp", "rust",
 * "python", "csharp", "go", "ts", "java", ...).  Empty when the path is not a
 * recognised source file. */
std::string lang_id_for_path(const std::string& path);

AstIngestEvidence ingest_source_ast(const std::string& repo,
                                    const std::string& path,
                                    const std::string& lang_id,
                                    const std::string& content);

/* Parses one source file (Tree-sitter when available, else the native AST)
 * and maps the extracted declarations, imports and call edges into `kg`.
 * Never throws; an absent grammar is a typed NODATA and the native leg runs.
 * Deterministic: the same content yields the same CIDs and edge evidence. */
AstKgEvidence ingest_source_to_kg(cyber::kg::HyperKG& kg,
                                  const std::string& repo,
                                  const std::string& path,
                                  const std::string& lang_id,
                                  const std::string& content);

/* One AST -> KG persistence result.  Nodes, edges and edge assertions are
 * written durably into SQLite (WAL) with a canonical graph digest and
 * provenance; a missing/failed DB write is a typed NODATA, never a silent
 * success.  Onboarding does not claim persistence until this returns PERSISTED. */
struct KgPersistenceResult {
    bool        ok = false;
    std::string db_path;
    std::string status;      /* "PERSISTED" | "NODATA:<reason>" */
    std::string error;
    uint32_t    nodes = 0;
    uint32_t    edges = 0;
    uint32_t    asserted_edges = 0;
    uint32_t    provenance_absent_edges = 0;
    uint64_t    persisted_ns = 0;
    std::string kg_sha256;   /* canonical nodes+edges+assertions digest */
};

KgPersistenceResult persist_kg_sqlite(const cyber::kg::HyperKG& kg,
                                      const std::string& db_path,
                                      const std::string& provenance_tag = "onboarding");

/* Incremental reparse evidence (Plan 04 §1.1 Layer A).  With a loaded grammar
 * the old tree is edited (ts_tree_edit) and reparsed against it
 * (ts_parser_parse_string with the old tree), then the changed ranges are
 * queried - a genuine incremental update, not a full reparse dressed up as
 * one.  Without a grammar the native AST does its documented full reparse
 * with lineage carry-forward and says so (`mode == "native-full-reparse"`). */
struct AstIncrementalEvidence {
    std::string path;
    std::string lang_id;
    std::string engine;      /* "tree-sitter" | "native-lexer" */
    std::string mode;        /* "incremental" | "native-full-reparse" | "NODATA:<reason>" */
    std::string status;      /* "PARSED" | "NODATA:<reason>" */
    uint32_t    nodes_before = 0;
    uint32_t    nodes_after = 0;
    uint32_t    changed_ranges = 0;
    uint64_t    changed_bytes = 0;
    uint64_t    total_bytes = 0;
    bool        incremental = false;
    std::string note;       /* bounded detail for a typed NODATA */
};

AstIncrementalEvidence reparse_source_ast(const std::string& repo,
                                          const std::string& path,
                                          const std::string& lang_id,
                                          const std::string& old_content,
                                          const std::string& new_content,
                                          uint32_t edit_start_byte,
                                          uint32_t edit_old_len,
                                          uint32_t edit_new_len);

/* ============================================================================
 * Clang CFG + liveness analysis (Plan 04 §2 Layer B)
 *
 * A real clang tooling path: the source is compiled through the host
 * `clang`/`clang++` driver and clang's own `debug.DumpCFG` checker dumps the
 * statement-level CFG while `debug.DumpLiveVars` dumps liveness (a real clang
 * CFG dataflow analysis).  The dump is parsed into the deterministic structure
 * below and content-hashed.  Nothing is fabricated: when no clang driver is
 * installed (or it fails) the result is a typed NODATA.  The tree-sitter /
 * uscwm structured-CFG fallback is documented in `fallback_note` for hosts
 * without clang and is never used to claim clang evidence.
 * ============================================================================ */
struct ClangCfgBlockEvidence {
    uint32_t id = 0;
    bool     entry = false;
    bool     exit = false;
    std::vector<uint32_t> preds;
    std::vector<uint32_t> succs;
    std::vector<std::string> statements;
};

struct ClangCfgFunctionEvidence {
    std::string name;
    std::vector<ClangCfgBlockEvidence> blocks;
    uint32_t edges = 0;
    uint32_t statements = 0;
};

struct ClangAnalysisEvidence {
    std::string path;
    std::string lang_id;
    std::string status;      /* "AVAILABLE" | "NODATA:<reason>" */
    std::string engine;      /* "clang-cfg-liveness" | "none" */
    std::string tool;        /* resolved clang binary, empty when absent */
    std::string detail;
    std::string cfg_sha256;
    std::string liveness_sha256;
    std::string fallback_note; /* documented fallback when clang is absent */
    bool     cfg_present = false;
    bool     liveness_present = false;
    uint32_t functions = 0;
    uint32_t blocks = 0;
    uint32_t edges = 0;
    uint32_t statements = 0;
    uint32_t live_blocks = 0;
    std::vector<std::string> live_vars;
    std::vector<ClangCfgFunctionEvidence> cfg;
};

/* Runs clang CFG + liveness on `content` (language id must be cpp/c).  The
 * dump is captured from a real clang child process; typed NODATA on absence or
 * failure.  Deterministic over the parsed CFG/liveness dump. */
ClangAnalysisEvidence analyze_clang_cfg(const std::string& repo,
                                        const std::string& path,
                                        const std::string& lang_id,
                                        const std::string& content);

/* ============================================================================
 * LSP session availability (Plan 01 §2.2, Plan 04 §2 Layer A)
 *
 * A language server appearing on PATH is not a session.  This probe spawns the
 * declared command (never through a shell), performs the real LSP initialize
 * handshake over the child's stdio, and reports AVAILABLE only after the
 * server answered.  Every failure is a typed NODATA.  The child is confined by
 * the LspSpawnPolicy defaults (no network).
 * ============================================================================ */
struct LspProbeOptions {
    /* Overrides the pack's lsp_cmd when non-empty (tests, operators). */
    std::string program;
    std::vector<std::string> args;
    uint32_t timeout_ms = 3000;
    bool     block_network = true;
    /* Optional source file (relative to root) opened after initialize so the
     * session exercises semantic requests beyond the handshake. */
    std::string probe_file;
};

struct LspSessionEvidence {
    std::string lang_id;
    std::string program;
    std::string args_joined;
    std::string root_uri;
    std::string status;   /* "AVAILABLE" | "NODATA:<reason>" */
    std::string detail;   /* client error text when the handshake failed */
    bool        handshake = false;
    int         pid = -1;
    /* Semantic feature evidence (documentSymbol/definition/hover), populated
     * when a probe_file was opened: "AVAILABLE" or "NODATA:<reason>". */
    std::string semantic_status = "NODATA:lsp-semantics-not-probed";
    std::string semantic_file;
    uint32_t    document_symbols = 0;
    uint32_t    definitions = 0;
    bool        hover = false;
    std::string hover_sha256;
};

struct LspSemanticEvidence {
    std::string lang_id;
    std::string program;
    std::string file;
    std::string uri;
    std::string status;   /* "AVAILABLE" | "NODATA:<reason>" */
    std::string detail;
    bool        handshake = false;
    bool        opened = false;
    uint32_t    document_symbols = 0;
    uint32_t    definitions = 0;
    bool        hover = false;
    std::string hover_sha256;
};

/* Resolves the language's declared LSP command (or the CYBER_LSP_PROBE_CMD
 * override, or opts.program) and performs one bounded initialize handshake,
 * plus documentSymbol/definition/hover when opts.probe_file is set. */
LspSessionEvidence probe_lsp_session(const std::string& lang_id,
                                     const std::string& root,
                                     const LspProbeOptions& opts = {});

/* Explicit semantic probe on one file: real initialize + didOpen +
 * documentSymbol + definition + hover.  A server that cannot answer is a
 * typed NODATA, never a pass. */
LspSemanticEvidence probe_lsp_semantics(const std::string& lang_id,
                                        const std::string& root,
                                        const std::string& rel_file,
                                        const LspProbeOptions& opts = {});

/* ============================================================================
 * Signed Mission SSOT & Universal Bar Compiler (Plan 01 §5)
 * ============================================================================ */

struct CompiledClauseResult {
    bool ok = false;
    std::string error;
    std::string clause_sha256;
    std::string objective_id;
};

struct MutationReceipt {
    std::string prior_sha256;
    std::string clause_sha256;
    std::string old_spec_sha256;
    std::string new_spec_sha256;
    std::string signer;
    std::string hmac_sig;
    std::string receipt_sha256;
    uint64_t    ts_ns = 0;
};

struct BarMutationResult {
    bool ok = false;
    bool rate_limited = false;
    std::string error;
    MutationReceipt receipt;
};

class MissionCompiler {
public:
    static constexpr size_t   kMaxMutationsPerWindow = 16;
    static constexpr uint64_t kRateWindowNs          = 60ULL * 1000ULL * 1000ULL * 1000ULL;

    MissionCompiler() = default;

    /* Seed the 8 universal bars into frontier_bars with updated_by='system_init'. */
    bool seed_universal_bars(cyber::storage::AsyncWalWriter& wal, std::string* err = nullptr);

    /* Compile a mission directive into content-addressed mission_clauses + objectives. */
    CompiledClauseResult compile_clause(cyber::storage::AsyncWalWriter& wal,
                                        const std::string& source,
                                        const std::string& text,
                                        const std::string& title,
                                        const std::string& target_metric,
                                        double reward_weight = 1.0,
                                        double stop_point = 1.0);

    /* Mutate a frontier bar with operator HMAC-SHA256 MutationReceipt (rate-limited to 16 / 60s). */
    BarMutationResult mutate_frontier_bar(cyber::storage::AsyncWalWriter& wal,
                                          const std::string& operator_hmac_key,
                                          const std::string& signer,
                                          const std::string& clause_sha256,
                                          const FrontierBarSpec& new_bar);

    /* Reset rate-limiter window (for deterministic unit testing if needed). */
    void reset_rate_limit();

private:
    static std::string normalize_text(const std::string& raw);
    static std::string serialize_bar_spec(const FrontierBarSpec& b);

    std::mutex mu_;
    std::deque<uint64_t> mutation_timestamps_ns_;
    std::string last_receipt_sha256_ = std::string(64, '0');
};

/* ============================================================================
 * Universal project onboarding (Plan 01 §2-§3)
 *
 * Point the harness at ANY directory: it detects the project units, derives
 * real tooling that exists on this host, classifies rights (default deny),
 * seeds goals from plan/prompt sources, and emits a portable, SHA-bound
 * profile.  Nothing is written into the project unless `apply` is requested.
 *
 * Command fields are templates.  `{SRC}` is a source file, `{BIN}` is a build
 * output directory.  A field that cannot be honestly derived is a typed
 * `NODATA:<reason>` string, never an invented command.
 * ============================================================================ */

struct DetectedUnit {
    std::string path;                  /* unit directory, relative to root ("." for root) */
    std::string language;              /* cpp, rust, python, ts, csharp, go, java */
    std::string build_system;          /* cmake, make, cargo, pyproject, npm, dotnet, ... */
    std::vector<std::string> manifests; /* sorted, unique, relative to root */
    std::string compile_cmd;
    std::string test_cmd;
    std::string bench_cmd;
    std::string reason;                /* detection explanation or typed NODATA reason */
};

/* One row of the Plan 01 §8 build-adapter matrix: every known adapter either
 * has evidence (a detected unit + parsed manifest) or an explicit typed
 * NODATA.  A row is never a guess: `unit_count == 0` means no manifest. */
struct AdapterEvidenceRow {
    std::string adapter;      /* cmake, make, compile_commands, cargo, pyproject, ... */
    std::string language;
    std::string status;       /* "DETECTED" | "NODATA:no-manifest" */
    uint32_t    unit_count = 0;
    std::vector<std::string> manifests;
};

struct OnboardReport {
    std::string root;
    std::string project_id;
    std::string rights;                /* OwnerAuthorized | Permissive | UnknownQuarantine */
    std::string privacy;               /* LocalOnly | Internal | Public */
    std::vector<DetectedUnit> units;
    std::vector<AdapterEvidenceRow> adapter_matrix;
    std::vector<std::string> plan_files;
    std::vector<std::string> prompt_sources;
    std::vector<std::string> goal_seeds;
    std::string profile_toml;
    std::string profile_sha256;
    std::vector<std::string> nodata;

    /* Grammar/AST ingestion evidence: one row per detected language and one
     * row per bounded source file actually ingested. */
    std::vector<GrammarAvailability> grammars;
    std::vector<AstIngestEvidence>   ast_evidence;
    std::vector<LspSessionEvidence>  lsp_sessions;
    uint32_t ast_files_parsed = 0;
    uint32_t ast_nodes        = 0;
    uint32_t ast_native_symbols = 0;
    uint32_t ast_symbols      = 0;
    uint32_t ast_edges        = 0;
    /* AST -> KG mapping exercised during this onboarding pass.  When
     * opts.kg_db_path is set (the init path sets .cyber/kg.db) the graph is
     * also persisted durably and these fields record the verified result. */
    uint32_t kg_nodes          = 0;
    uint32_t kg_edges          = 0;
    uint32_t kg_asserted_edges = 0;
    bool        kg_persisted   = false;
    std::string kg_db_path;
    uint32_t    kg_persisted_nodes = 0;
    uint32_t    kg_persisted_edges = 0;
    std::string kg_sha256;
    std::vector<std::string> ast_kg_nodata;
    bool ok = false;
};

struct OnboardOptions {
    bool     apply          = false;
    uint32_t max_depth      = 8;
    uint64_t max_entries    = 50000;
    uint64_t max_bytes_read = 8ull << 20;
    size_t   max_goal_seeds = 16;
    /* Bound on source files ingested through the grammar/native AST dispatch. */
    size_t   max_ast_files  = 64;
    /* Map the parsed files into a transient HyperKG so the AST->KG path is
     * exercised in production onboarding (counts are reported; the graph is
     * not persisted here). */
    bool     build_kg = true;
    /* Plan 01 §10: source files over this apparent size are metadata-only
     * (NODATA:oversize-metadata-only) and are never read.  Sparse files are
     * refused the same way (NODATA:sparse-full-hash).  0 selects the 8 MiB
     * default; CYBER_AST_MAX_SOURCE_BYTES overrides both. */
    uint64_t max_source_bytes = 0;
    /* Opt-in real LSP handshake per detected language.  Off by default: a
     * probe spawns a server process and is bounded by lsp_timeout_ms.  When
     * set, a parsed source file of that language is opened and the semantic
     * requests (documentSymbol/definition/hover) are exercised too. */
    bool     probe_lsp_sessions = false;
    uint32_t lsp_timeout_ms = 2000;
    /* When non-empty (and apply is true) the goal seeds are compiled into the
     * mission SSOT at this SQLite path and the universal bars are seeded. */
    std::string mission_db_path;
    /* When non-empty (and apply is true) the onboarding HyperKG is persisted
     * durably to this SQLite path (cyber init sets <root>/.cyber/kg.db). */
    std::string kg_db_path;
};

/* Detect, classify, seed goals and build the profile text.  Writes only when
 * opts.apply is true (into <root>/.cyber/onboard.toml + onboard_goals.txt). */
OnboardReport onboard_project(const std::string& root, const OnboardOptions& opts = {});

/* ============================================================================
 * Production mission bootstrap (Plan 01 §5)
 *
 * The single entry point a project-init path uses to make the MissionCompiler
 * real: seed the eight universal bars into the mission ledger, then compile at
 * most `max_clauses` directive lines from `mission_text` into content-addressed
 * mission_clauses + objectives.  A metric id named in the line selects the
 * objective metric; otherwise the wiring-integrity bar is used.  Idempotent
 * (bars use INSERT OR IGNORE, clauses are content-addressed).
 * ============================================================================ */
struct MissionBootstrapResult {
    bool ok = false;
    std::string error;
    std::string db_path;
    uint32_t bars_present = 0;
    std::vector<std::string> clause_sha256;
};

MissionBootstrapResult bootstrap_mission_ssot(const std::string& db_path,
                                              const std::string& mission_text,
                                              size_t max_clauses = 8);

/* ============================================================================
 * Operator profile & settings grants (Plan 01 §13, REQ-A01-13..17)
 *
 * The profile is user-scoped state (`~/.cyber/profile.toml`, mode 0600), never
 * writable by repository content.  Invariants outrank it: a setting can raise
 * convenience, never relax a privacy/rights/HITL/egress rule.  Reads are
 * fail-closed - an unreadable, too-new or malformed profile yields a typed
 * NODATA and no executable grant; absent grants are denied.
 * ============================================================================ */

enum class LearningClass : uint8_t {
    ObserveNone    = 0,
    ObserveLocal   = 1,  /* default: local counters, no synthesis */
    LearnLocal     = 2,  /* opt-in: mine + synthesize templates locally */
    ShareWorkspace = 3,  /* opt-in: a promoted template may cross projects */
};

const char* learning_class_name(LearningClass c) noexcept;
bool        learning_class_from_name(std::string_view name, LearningClass* out) noexcept;

struct ProfileGrant {
    std::string extension_id;
    std::string version;
    std::vector<std::string> capabilities;
    std::string scope;
    uint64_t    expires_ns = 0;      /* 0 = no expiry (still scoped + revocable) */
    std::string receipt_sha256;      /* signed grant receipt (64 hex) */
};

struct LocalProfile {
    uint32_t profile_version = 1;
    std::string autonomy_profile = "R_AND_D_FRONTIER";
    std::string ui_theme = "default";
    LearningClass learning = LearningClass::ObserveLocal;
    bool share_workspace = false;
    std::vector<ProfileGrant> grants;
    /* Unknown keys are carried through a round-trip verbatim, never dropped. */
    std::vector<std::string> unknown_lines;
};

struct ProfileLoadResult {
    bool ok = false;
    bool present = false;
    std::string error;              /* typed NODATA:<reason> on refusal */
    LocalProfile profile;
    std::string profile_sha256;
};

/* Reads and validates a profile.  Absent file = ok with defaults and no
 * grants.  Insecure permissions (anything beyond 0600), a newer schema,
 * malformed TOML, unknown learning class or an invariant-violating grant is a
 * typed refusal with a fail-closed profile (learning forced to ObserveNone). */
ProfileLoadResult load_local_profile(const std::string& path);

/* Canonical, deterministic serialization (grants sorted) and its SHA-256. */
std::string serialize_local_profile(const LocalProfile& profile);
std::string local_profile_sha256(const LocalProfile& profile);

/* Default-deny capability check: no grant, an expired grant, an empty scope or
 * a capability outside the grant is a refusal. */
bool profile_grant_allows(const LocalProfile& profile,
                          const std::string& extension_id,
                          const std::string& capability,
                          uint64_t now_ns);

/* Fail-closed learning gate.  `synthesize` is the difference between merely
 * observing counters (OBSERVE_LOCAL) and mining/synthesizing templates. */
bool profile_may_learn(const LocalProfile& profile, bool synthesize) noexcept;

/* A settings mutation is a signed HITL action: the receipt binds the prior and
 * new profile SHAs, the scope, a signer, a nonce and a validity window. */
struct SettingsReceipt {
    std::string prior_sha256;
    std::string new_sha256;
    std::string scope;
    std::string proposer;
    std::string signer;
    std::string nonce;
    uint64_t    issued_ns = 0;
    uint64_t    expires_ns = 0;
    std::string hmac_sig;
    std::string receipt_sha256;
};

SettingsReceipt make_settings_receipt(const std::string& prior_sha256,
                                      const std::string& new_sha256,
                                      const std::string& scope,
                                      const std::string& proposer,
                                      const std::string& signer,
                                      const std::string& nonce,
                                      uint64_t issued_ns,
                                      uint64_t expires_ns,
                                      const std::string& hmac_key);

bool verify_settings_receipt(const SettingsReceipt& receipt, const std::string& hmac_key);

struct SettingsApplyResult {
    bool ok = false;
    std::string error;
    SettingsReceipt receipt;
    std::string new_profile_sha256;
};

/* Validates, writes the profile atomically (0600) and appends the receipt as a
 * JSON line to `<path>.receipts` (0600).  A refusal writes nothing. */
SettingsApplyResult apply_local_profile_change(const std::string& path,
                                               const LocalProfile& next,
                                               const std::string& proposer,
                                               const std::string& signer,
                                               const std::string& nonce,
                                               const std::string& hmac_key,
                                               uint64_t now_ns,
                                               uint64_t ttl_ns);

/* ============================================================================
 * Signed CBAM grants (Plan 01 §11.3, REQ-A01-12 / REQ-A01-15)
 *
 * A CBAM grant is a signed receipt over (repo_uid, adapter, adapter_version,
 * capabilities[], scope, expiry).  The HMAC-SHA256 covers every field; the
 * receipt SHA covers the signature; absent/wrong keys, tampering, expiry,
 * scope mismatch and forbidden capabilities fail closed.  Revocation drops the
 * grant at the next epoch (leases checked before the advance still hold).
 * ============================================================================ */
struct CbamGrant {
    uint32_t    schema_version = 1;
    std::string repo_uid;
    std::string adapter;          /* e.g. packs/languages/cargo */
    std::string adapter_version;
    std::vector<std::string> capabilities; /* parse, lsp, compdb, mutator, ... */
    std::string scope;
    std::string proposer;
    std::string signer;
    std::string nonce;
    uint64_t    issued_ns = 0;
    uint64_t    expires_ns = 0;
    std::string hmac_sig;         /* 64 hex HMAC-SHA256 */
    std::string receipt_sha256;   /* 64 hex SHA-256(payload|hmac_sig) */
};

/* Canonical deterministic JSON schema (`cyber.cbam_grant.v1`). */
std::string serialize_cbam_grant(const CbamGrant& grant);
/* Signs in place after validating fields; empty key or invalid grant fails. */
bool sign_cbam_grant(CbamGrant& grant, const std::string& hmac_key,
                     std::string* err = nullptr);
/* Verifies schema, fields, HMAC, receipt SHA, window and proposer != signer. */
bool verify_cbam_grant(const CbamGrant& grant, const std::string& hmac_key,
                       uint64_t now_ns, std::string* err = nullptr);
/* Full capability decision: verify + repo/adapter/version/scope + capability. */
bool cbam_grant_allows(const CbamGrant& grant, const std::string& hmac_key,
                       const std::string& repo_uid, const std::string& adapter,
                       const std::string& adapter_version,
                       const std::string& capability, uint64_t now_ns,
                       std::string* err = nullptr);

/* Small signed-grant ledger with epoch-based revocation (CBAM-1 test seam). */
class CbamGrantLedger {
public:
    bool install(const CbamGrant& grant, const std::string& hmac_key,
                 uint64_t now_ns, std::string* err = nullptr);
    bool revoke(const std::string& receipt_sha256, std::string* err = nullptr);
    uint64_t advance_epoch() noexcept;
    uint64_t epoch() const noexcept { return epoch_; }
    bool allows(const std::string& hmac_key, const std::string& repo_uid,
                const std::string& adapter, const std::string& adapter_version,
                const std::string& capability, uint64_t now_ns,
                std::string* err = nullptr) const;
    size_t active_count() const noexcept;

private:
    struct Entry {
        CbamGrant grant;
        uint64_t  revoked_at_epoch = 0; /* 0 = not revoked */
    };
    uint64_t epoch_ = 1;
    std::vector<Entry> entries_;
};

} // namespace cyber::adapter
