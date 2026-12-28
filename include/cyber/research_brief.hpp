#pragma once

/*
 * Research Brief compiler - the pre-work gate for harness operations.
 *
 * A planning gate must not plan or act until it has actually researched the
 * target.  This module gathers typed, SHA-bound evidence from the sources the
 * caller supplies and decides whether that evidence is sufficient.
 *
 * Invariants:
 *   - Deterministic: evidence is sorted by (kind, source, sha256), and the
 *     brief digest is one SHA-256 over a canonical, length-prefixed
 *     serialization.  Two runs over identical inputs are byte-identical.
 *   - Typed absence: a source that cannot be read yields a NODATA line, never
 *     an empty-but-ok result and never a fabricated evidence row.
 *   - Bounded: every evidence kind is capped by ResearchInputs.  Truncation is
 *     recorded as `truncated:<kind>:<dropped>` in ResearchBrief::missing.
 *   - No claim without a receipt: an Evidence row's sha256 is the SHA-256 of
 *     the real source line/file/text it cites (a source line, a manifest body,
 *     a ledger line, a history prompt hash, a MAG node tuple).
 *   - A brief is never "sufficient" when empty.
 *
 * Sufficiency rules (see compile_brief):
 *   sufficient       requires a definition AND at least one test AND at least
 *                    one context source (prior-failure OR plan-req OR corpus).
 *   need-more:<x>    otherwise, where x is the first missing of
 *                    definition | test | context.
 *   NODATA:target-missing
 *                    the target file does not exist.
 *   NODATA:target-empty
 *                    the target file exists but has no content (no line 1 to
 *                    anchor a definition on).
 */

#include "cyber/macro_graph.hpp"

#include <cstddef>
#include <string>
#include <vector>

namespace cyber::research {

/* One cited piece of research.  `kind` is one of:
 *   definition | caller | test | plan-req | prior-failure | history-theme |
 *   corpus | build-evidence
 * `source` is a stable locator (path:line, ledger:line, history:<sha>, ...).
 * `sha256` is the digest of the cited source text, never of a guess. */
struct Evidence {
    std::string kind;
    std::string source;
    std::string summary;
    std::string sha256;
    std::string confidence;
};

/* The compiled brief a planning gate consumes. */
struct ResearchBrief {
    std::string target_file;
    std::string target_symbol;
    std::vector<Evidence> evidence;
    /* "sufficient" | "need-more:<item>" | "NODATA:<reason>" */
    std::string sufficiency;
    /* Missing items, NODATA reasons and `truncated:<kind>:<n>` markers. */
    std::vector<std::string> missing;
    std::string brief_sha256;
};

/* All inputs are optional except the target file.  A path that is empty is
 * NODATA:not-supplied, never silently treated as an empty source. */
struct ResearchInputs {
    std::string target_file;
    std::string target_symbol;

    std::string workspace_db;          /* SQLite workspace index (Plan 19) */
    const arch::MacroArchGraph* mag = nullptr; /* plan / REQ context */
    std::string ledger_jsonl;          /* append-only pipeline decisions */
    std::string history_db;            /* agent-history store */
    std::string corpus_root;           /* research/ corpus, bounded grep */
    std::string tests_root;            /* test tree */

    std::size_t max_callers        = 8;
    std::size_t max_tests          = 8;
    std::size_t max_corpus         = 8;
    std::size_t max_history        = 8;
    std::size_t max_failures       = 8;
    std::size_t max_plan_refs      = 8;
    std::size_t max_build_evidence = 8;
    std::size_t max_file_bytes     = 2u * 1024u * 1024u;
};

/* Compiles the brief.  Always returns a brief with a digest; the sufficiency
 * verdict carries the truth about how complete the research was. */
ResearchBrief compile_brief(const ResearchInputs& in);

/* Canonical, length-prefixed serialization used for brief_sha256.  Exposed so
 * a caller can verify the digest independently. */
std::string canonical_brief(const ResearchBrief& brief);

} // namespace cyber::research
