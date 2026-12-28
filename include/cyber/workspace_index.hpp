#pragma once

/*
 * Plan 19 §3-§5: incremental multi-repository workspace index.
 *
 * This layer builds on the ownership registry in `cyber/workspace.hpp`
 * (`RightsClass`, `PrivacyClass`, `classify_rights`) and on the path-free
 * symbol identity of `cyber/symbol_resolver.hpp`.  It owns its own SQLite
 * ledger (separate from the hot graph) with these tables:
 *
 *   repos(repo_uid PK, root_path, rights, privacy, git_root_commit, indexed_ns,
 *         dev, ino, state)
 *   files(repo_uid, rel_path, size, mtime_ns, alloc_bytes, sha256, language,
 *         parse_state, dev, ino, PK(repo_uid, rel_path))
 *   symbols(symbol_uid PK, repo_uid, unit_id, language, usr, qname, kind, file,
 *           line, signature_sha, signature_json, signature_digest_v2,
 *           signature_version)
 *
 * Symbol identity is versioned.  `symbol_uid` v2 is
 * H(repo_uid | unit_id | language | usr | file | qname | kind) with a version
 * tag and a "sym2_" prefix: the same USR declared in two files is two rows.
 * v1 (the path-free kg::make_symbol_uid) is a semantic identity only and is
 * never the ledger key.  A ledger written by another identity version is
 * regenerated from source (index() drops the derived tables); the workspace
 * ledger is regenerable by contract, so there is no in-place migration.
 *   edges(from_uid, to_uid, relation, confidence, evidence, PK(from_uid,to_uid,relation))
 *   proposals(ref_uid, name, candidate_uids, confidence, PK(ref_uid,name,candidate_uids))
 *   nodata(scope, key, reason, PK(scope,key,reason))
 *   meta(key PK, value)
 *
 * Invariants:
 *  - A file is skipped only when (size, mtime_ns, inode) are unchanged.
 *  - Sparse and oversized non-manifest files are never fully hashed; they are
 *    metadata-only and carry an explicit NODATA parse state.
 *  - A file with no parser is `NODATA:no-parser`, never a fabricated symbol.
 *  - Name-only matches never become edges; they stay in `proposals`.
 *  - A repository is only `complete` when every file was visited inside the
 *    budget; truncation leaves it `partial` (indexed_ns stays 0).
 */

#include "cyber/workspace.hpp"
#include "cyber/semantic_edge_eval.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::workspace {

struct IndexLimits {
    /* 0 = unlimited.  The defaults index the whole operator workspace: a
     * hidden file/byte/second cap reports truncated=true for a workspace that
     * actually fits, and a per-repository file cap leaves a repository
     * partial without stopping the run.  The env knobs and --max-* flags stay
     * available for bounded runs. */
    uint64_t max_files   = 0;
    uint64_t max_bytes   = 0;
    uint64_t max_seconds = 0;
    uint32_t max_file_mib = 8;
};

struct IndexResult {
    size_t      repos_seen    = 0;
    size_t      repos_indexed = 0;
    size_t      files_seen    = 0;
    size_t      files_indexed = 0;
    size_t      files_skipped = 0;
    /* Persisted symbol rows: exactly what `workspace stats` counts, read back
     * from the ledger when the run ends.  Never emitted work. */
    size_t      symbols       = 0;
    /* Symbol rows the run emitted (inserts attempted, duplicates included).
     * `symbols <= symbols_emitted`: the difference is INSERT OR REPLACE work
     * that did not add a row. */
    size_t      symbols_emitted = 0;
    size_t      edges         = 0;
    size_t      proposals     = 0;
    size_t      nodata        = 0;
    bool        truncated     = false;
    std::string reason;
    /* Plan 19 §6.5 / REQ-A19-07: secret scan run report.  `secret_findings`
     * counts span-only findings persisted this run; `secret_scanned` counts
     * files whose content was inspected by the scanner (clean included). */
    size_t      secret_scanned = 0;
    size_t      secret_files_with_secrets = 0;
    size_t      secret_findings = 0;
};

struct SymbolCluster {
    std::string symbol_uid;
    std::string qname;
    std::string repo_uid;
    uint64_t    degree = 0;
};

struct WorkspaceStats {
    uint64_t repos          = 0;
    uint64_t repos_complete = 0;
    uint64_t repos_partial  = 0;
    uint64_t files          = 0;
    uint64_t symbols        = 0;
    uint64_t edges          = 0;
    uint64_t proposals      = 0;
    uint64_t nodata         = 0;
    uint64_t indexed_bytes  = 0;
    std::vector<std::pair<std::string, uint64_t>> languages; /* count desc, name asc */
    std::vector<SymbolCluster>                   top_clusters;
    std::vector<std::string>                     nodata_lines; /* "scope key reason" */
};

struct QueryHit {
    std::string symbol_uid;
    std::string repo_uid;
    std::string qname;
    std::string kind;
    std::string file;
    uint32_t    line = 0;
    /* Structured interface facts, when the declaration scan produced them.
     * `signature_json` is empty and `signature_version` is 0 for a symbol with
     * no structured signature (a typed absence, never a fabricated one).
     * `signature_digest` is the versioned digest over the structured form;
     * the legacy `signature_sha` column remains for compatibility. */
    std::string signature_json;
    std::string signature_digest;
    uint32_t    signature_version = 0;
};

struct IncludeRef {
    std::string repo_uid;
    std::string file;
    std::string target;
    std::string relation;
};

struct SymbolBridgeScore {
    std::string symbol_uid;
    std::string qname;
    double      ctqw_score = 0.0;
    double      lorentz_radius = 0.0;
    uint32_t    lorentz_depth = 0;
    bool        in_lorentz_knn = false;
};

/* ------------------------------------------------- Plan 19 §6.5 secrets ---
 *
 * A secret finding is stored by span + kind + SHA-256 of the matched bytes.
 * The matched value is never stored, logged, returned or serialized. */
struct SecretFinding {
    std::string repo_uid;
    std::string file;
    std::string kind;       /* api_key, aws_key, bearer_token, private_key, ... */
    uint64_t    offset = 0; /* byte offset in the scanned file */
    uint64_t    length = 0; /* byte length of the redacted span */
    uint32_t    line = 0;   /* 1-based line of span start */
    std::string value_sha256; /* SHA-256 over "secret-span-v1|<kind>|<bytes>" */
};

struct SecretScanSummary {
    bool        scanned = false; /* false => NODATA:secret-scan-not-run */
    std::string state;           /* "MEASURED:secret-scan" | "NODATA:<reason>" */
    uint64_t    findings = 0;
    uint64_t    files_with_findings = 0;
    uint64_t    files_scanned_last_run = 0;
    std::vector<std::pair<std::string, uint64_t>> by_kind; /* count desc, kind asc */
    bool        export_blocked = false;
};

/* Default-deny export gate (Plan 19 §6.5 / CW_A19_SECRET_PLAINTEXT +
 * CW_A19_RIGHTS_NODATA_EXPORT).  `allowed` is true only when the rights
 * decision is Allow, the repo was indexed completely, the scan ran for it and
 * no secret span was found. */
struct SecretExportDecision {
    bool        allowed = false;
    std::string reason; /* "allow:..." or "denied:<typed>" | "NODATA:<typed>" */
};

/* --------------------------------------------- Plan 19 §8 dispatch -------- */
struct IndexerKernelCounters {
    std::string kernel;
    uint64_t    avx2_calls = 0;
    uint64_t    scalar_calls = 0;
    uint64_t    fallback_calls = 0;
    bool        advertised_avx2 = true;
    /* "ATTESTED:avx2-only" | "NODATA:<reason>" | "FAIL:<reason>" */
    std::string state;
};

struct IndexerDispatchReceipt {
    std::string host_id;
    bool        avx2_attested = false;
    std::string selected_rung;
    std::vector<IndexerKernelCounters> kernels;
    std::string state;        /* "ATTESTED:avx2-only" | "NODATA:<reason>" | "FAIL:<reason>" */
    std::string receipt_sha256; /* deterministic 64-hex over canonical receipt */
};

/* Self-check/MCP reachability seam.  Runs the real shipped path in a temp
 * ledger (never a symbol lookup) and returns a 64-hex receipt on proof. */
struct WorkspaceProbeResult {
    bool        proved = false;
    std::string state;          /* "OK:<detail>" | "NODATA:<reason>" | "FAIL:<reason>" */
    std::string receipt_sha256; /* 64-hex when proved */
    std::string detail;
};

/* Versioned structured signature persisted per symbol.  The JSON is
 * canonical (fixed field order) so its digest is stable across processes. */
inline constexpr uint32_t kSymbolSignatureVersion = 2;

struct SymbolSignature {
    uint32_t version = kSymbolSignatureVersion;
    std::string return_type;
    std::vector<std::string> param_types;
    bool is_const = false;
    bool is_noexcept = false;
    std::string qualifiers;
    std::string contract_id;
    uint64_t abi_fingerprint = 0;
    uint64_t type_size = 0;

    std::string to_json() const;
    static bool from_json(std::string_view text, SymbolSignature& out);
    /* "sigv2:" + sha256("signature-v2|" + canonical JSON). */
    std::string digest_v2() const;
};

/* ------------------------------------------------- semantic retrieval (ANN)
 *
 * The semantic layer is a MODEL, not a measurement of meaning: no external
 * model and no network are involved.  Text is embedded by feature hashing
 * (see `semantic_embed`) and approximate nearest neighbours are served by the
 * HNSW index in `cyber/hnsw.hpp`.  Exact cosine scan is the oracle and the
 * fallback whenever the ANN index is empty.
 */
inline constexpr size_t kSemanticDim = 256;

struct SearchHit {
    std::string symbol_uid;
    std::string repo_uid;
    std::string qname;
    std::string kind;
    std::string file;
    uint32_t    line = 0;
    /* Cosine distance (1 - cos); 0 is an exact self-match. */
    float       distance = 0.0f;
    /* True when the hit came from HNSW, false from the exact scan. */
    bool        approximate = false;
};

/* MODEL: deterministic feature-hashing embedding.
 *
 * The text is lowercased and split on every non-alphanumeric byte, then each
 * token is further split on camelCase / letter-digit boundaries (so
 * `WorkspaceIndexer` contributes `workspace`, `indexer`).  Unigrams and
 * adjacent bigrams are hashed with FNV-1a into `dim` buckets with a signed
 * weight; the vector is L2-normalised.  The same text always yields the same
 * vector on the same build.  This captures lexical overlap only - it is not a
 * learned semantic model. */
std::vector<float> semantic_embed(std::string_view text, size_t dim = kSemanticDim);

class WorkspaceIndexer {
public:
    explicit WorkspaceIndexer(std::filesystem::path db_path);
    ~WorkspaceIndexer();

    WorkspaceIndexer(const WorkspaceIndexer&)            = delete;
    WorkspaceIndexer& operator=(const WorkspaceIndexer&) = delete;
    WorkspaceIndexer(WorkspaceIndexer&&) noexcept;
    WorkspaceIndexer& operator=(WorkspaceIndexer&&) noexcept;

    /* Walks `root`, discovers repositories, indexes files incrementally and
     * resolves cross-repo edges.  Safe to call repeatedly on the same DB:
     * unchanged files are skipped and a truncated run resumes where it stopped. */
    IndexResult index(const std::filesystem::path& root, const IndexLimits& limits = {});

    bool stats(WorkspaceStats& out, uint32_t cluster_limit = 10) const;

    std::vector<QueryHit> query_name(std::string_view name, size_t limit = 50) const;

    /* Reverse include/import lookup across semantic edges and indexed source files. */
    std::vector<IncludeRef> query_who_includes(std::string_view name, size_t limit = 50) const;

    /* Prefix lookup over qualified symbol names in a namespace/module. */
    std::vector<QueryHit> query_namespace(std::string_view ns, size_t limit = 50) const;

    /* Checks indexed files against disk (exists, size, mtime_ns).
     * Empty vector means all checked files match the ledger. */
    std::vector<std::string> check_staleness(size_t max_files = 500) const;

    /* Computes combined hyperbolic (Lorentz HS-DTE, M3) + Cesaro magnetic CTQW
     * (Q2) structural bridge scores over the indexed symbol graph. */
    std::vector<SymbolBridgeScore> compute_symbol_bridge_scores(std::string_view seed_name = "",
                                                                size_t max_nodes = 128) const;

    /* Builds (or rebuilds) the in-memory HNSW semantic index from every symbol
     * row currently in the DB and persists it next to the DB as
     * `<db>.semantic.hnsw` + `<db>.semantic.map`.  Deterministic for a fixed
     * insertion order (symbol_uid ascending).  Returns false when there is
     * nothing to build or the ledger cannot be read. */
    bool build_semantic_index(size_t M = 16, size_t ef_construction = 200);

    /* Approximate cosine nearest neighbours of `query` over the symbol rows.
     * Loads the persisted index on first use if `build_semantic_index` has not
     * run in this process.  Falls back to an exact scan when the ANN index is
     * empty (or absent).  `ef` is the HNSW search breadth; it is ignored by the
     * exact scan.  Hits are always re-resolved against the live `symbols` table,
     * so a tombstoned/removed symbol can never be returned. */
    std::vector<SearchHit> semantic_search(std::string_view query, size_t k,
                                           size_t ef = 64) const;

    /* Live entries in the loaded/built ANN index (0 means exact-scan mode). */
    size_t semantic_index_size() const;

    /* Deterministic content digest over the durable rows (volatile timestamps
     * and meta excluded).  Two runs over identical input produce one digest. */
    std::string digest() const;

    /* Plan 26 §6 / REQ-A26-12 semantic-baseline/export seam.  Reads the
     * persisted `edges` table in canonical (from_uid,to_uid,relation) order and
     * maps every row through `semantic_candidate_from_workspace`: includes and
     * imports stay file-scope, function relations are function-scope with
     * their honest evidence tier (EXACT + lsp/usr evidence is precise; a
     * path-only EXACT or HIGH/LOW row is never promoted to a resolved function
     * edge).  Read-only; it never mutates the ledger or its digest.  With no
     * function-level evidence the evaluated baseline is the typed
     * `NODATA:semantic-graph-empty`.  The candidate export is the canonical
     * deterministic vector from the same query. */
    std::vector<kg::SemanticCandidate> semantic_edge_candidates() const;
    kg::SemanticEdgeBaseline semantic_edge_baseline(
        const std::vector<kg::LabelledEdge>& labelled = {},
        const kg::SemanticCorpusFacts& corpus = {},
        const std::string& expected_fixture_sha256 = {}) const;

    /* Plan 19 §6.5 span-only secret findings persisted by ingestion. */
    std::vector<SecretFinding> secret_findings(size_t limit = 100000) const;
    bool secret_report(SecretScanSummary& out) const;
    /* Deterministic JSON report; contains spans/kinds/hashes, never values. */
    std::string secret_report_json() const;
    /* Default-deny export gate over rights + scan evidence. */
    SecretExportDecision decide_export(const RepoEntry& entry,
                                       UsePurpose purpose = UsePurpose::Export) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

/* Per-kernel dispatch receipt for the indexer kernels advertised as AVX2. */
IndexerDispatchReceipt indexer_dispatch_receipt();
void reset_indexer_dispatch_counters();
std::string render_indexer_dispatch_receipt(const IndexerDispatchReceipt& receipt);

/* Self-check probes used by the capability registry / MCP reachability seam.
 * Each returns a 64-hex receipt only when its real call path proved the
 * capability; otherwise a typed NODATA/FAIL state. */
WorkspaceProbeResult workspace_secret_scan_probe();
WorkspaceProbeResult workspace_dispatch_probe();
WorkspaceProbeResult workspace_self_check_probe();

/* Operator maintenance over an existing workspace ledger (`cyber workspace
 * gc|dedupe`).  Both refuse a missing/in-use database and never modify source
 * repositories.  `apply=false` is a dry-run. */
int run_workspace_gc(const std::string& db_path, bool apply, bool vacuum);
int run_workspace_dedupe(const std::string& db_path, bool apply);

} // namespace cyber::workspace
