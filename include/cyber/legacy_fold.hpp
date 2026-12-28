#pragma once

/*
 * Legacy fold - clean-room transfer of *concepts* from the operator's past
 * works into the current product stack (C++23 + C# Avalonia).
 *
 * The workspace index (Plan 19, `cyber/workspace_index.hpp`) is a read-only
 * ledger of every repository the operator owns.  `fold` reads that ledger and
 * distils it into `LegacyConcept` records: names, module words and short
 * doc/comment phrases.  It never copies a code body, and a concept whose text
 * shares a long verbatim run with a source file is rejected.
 *
 * Languages other than the target stack are kept as CONCEPTS, not ports.  A
 * Python/Rust/TypeScript idea is recorded with a `target_kind` and the evidence
 * note `re-express-in:<target>`.  The word "port" is never emitted.
 *
 * Rights: the workspace registry's purpose policy (`cyber/workspace.hpp`) is
 * consulted for `UsePurpose::Transfer`.  Local transfer of a copy already in
 * the operator's workspace is allowed (`Allow`); a repository that is not
 * present locally is `NoData` and never promoted.  When the ledger has no
 * rights column the policy is unavailable and every concept carries
 * `NODATA:rights-policy-unavailable`.
 *
 * Taxonomy (word-level keyword match; highest score wins, ties broken by the
 * order below, no match -> tooling):
 *
 *   verification  test spec oracle assert fuzz bench verify proof property
 *                 invariant receipt audit grade grader eval metric check
 *   kernel        avx avx2 avx512 simd sse neon vector vectorize kernel fma
 *                 cache pipeline thread atomic lock mmap syscall socket cpu
 *                 gpu cuda hip opencl matmul gemm tensor
 *   memory        memory alloc arena pool buffer ring slab heap page storage
 *                 wal journal sqlite kv btree lsm db database persist
 *   architecture  graph kg knowledge node edge index hnsw schema model
 *                 orchestrator scheduler agent plan architecture module
 *                 interface api protocol rpc mcp factory widget view service
 *   math          math matrix eigen fft transform geometry metric distance
 *                 cosine probability stat linear algebra numeric complex
 *                 quaternion braid tesseract topology quantum gradient descent
 *                 optimizer
 *   tooling       cli tool script build cmake make docker ci deploy config
 *                 parser lint format doc docs generator plugin extension ide
 *                 editor readme
 *
 * Relevance is a MODEL, not a measurement:
 *
 *   relevance = 0.5*min(1,(repos-1)/4)
 *             + 0.3*min(1,log1p(support)/log1p(20))
 *             + 0.2*recency
 *
 * where `repos` is distinct supporting repositories, `support` is the number
 * of supporting file/symbol observations, and `recency` is the max supporting
 * file mtime linearly normalised across the folded repositories.  It is
 * rounded to 6 decimals and always labelled MODEL.
 *
 * Determinism: repositories are visited by `repo_uid`, concepts are deduped by
 * `(concept, target_kind)` and ordered by relevance desc, concept asc,
 * target_kind asc, repo asc.  Nothing is ever written to the workspace DB.
 */

#include <cstddef>
#include <string>
#include <vector>

namespace cyber::fold {

/* Minimum shared verbatim run (characters) that disqualifies a concept. */
inline constexpr size_t kVerbatimRun = 40;

struct LegacyConcept {
    std::string              repo;            /* repo_uid - identity, not location */
    std::string              path;            /* primary relative source path */
    std::string              symbol;          /* primary symbol qname, may be empty */
    std::string              source_language; /* cpp, csharp, python, ... */
    /* `concept` is a reserved word in C++20, so the member is `concept_text`. */
    std::string              concept_text;   /* normalised lower-case phrase */
    std::string              target_kind;     /* kernel|memory|verification|architecture|math|tooling */
    double                   relevance = 0;   /* MODEL score in [0,1] */
    bool                     rights_ok = false;
    std::vector<std::string> evidence;        /* sorted, bounded provenance */
};

struct FoldOptions {
    std::string              workspace_db;
    size_t                   max_repos    = 100;
    size_t                   max_concepts = 500;
    std::vector<std::string> target_languages{"cpp23", "csharp"};
    bool                     require_rights = true;
};

/* Folds the workspace ledger into concepts.  On a fatal ledger error the
 * result is empty and `err` (when non-null) explains why.  Non-fatal typed
 * notes - `NODATA:...`, `REJECT:verbatim-run:<n>`, `rights-gate:...` and
 * `cap:...` - are appended to `err` separated by ';'. */
std::vector<LegacyConcept> fold(const FoldOptions& opts, std::string* err);

/* Longest common contiguous run between two byte strings (classic DP, O(n*m)
 * time, O(min(n,m)) memory).  Used by the clean-room guard. */
size_t longest_verbatim_run(const std::string& a, const std::string& b);

/* Bounded Markdown summary grouped by repo then target kind.  MODEL scores are
 * labelled; at most `max_lines` concept bullets are rendered. */
std::string to_markdown(const std::vector<LegacyConcept>& concepts,
                        size_t max_lines = 200);

/* Operator surface: `cyber workspace fold --db <path> [--max-repos N]
 * [--max-concepts N] [--no-rights] [--md]`.  `argv` is the full command line,
 * so argv[2] is "fold".  Exit codes: 0 on a completed fold (typed notes are
 * printed, not hidden), 2 on a usage error, 3 when the ledger itself was
 * unreadable and no concept could be produced. */
int fold_cli(int argc, char** argv);

} // namespace cyber::fold
