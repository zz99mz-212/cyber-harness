#pragma once

// Corpus seeds: mine the local research corpus into typed invention seeds.
//
// This is the bridge from "the operator's past work" to the self-ideation
// engine (cyber::invent::Seed, see self_ideation.hpp). It never edits the
// corpus, never copies long file content into its output, and never asserts a
// right it did not find.
//
// Honesty rules (AGENTS.md section 2):
//   - Rights default-deny. A corpus file is rights_known only when a RIGHTS
//     sidecar governs it. Unknown material is quarantined and is never mined
//     into a seed; it is reported as NODATA:rights-unknown.
//   - Typed absence: a missing root yields an empty scan; an unreadable file is
//     skipped, never counted as zero occurrences of a mechanism.
//   - Quarantine: syntergic-theory (rated pseudoscientific by the only
//     peer-reviewed demarcation study of it), CIA records and any mechanism
//     labelled speculative/pseudoscience never become CANDIDATE-grade seeds.
//     They are emitted with a "[QUARANTINED:<maturity>]" text prefix and
//     weight 0.
//   - Deterministic: the walk is collected and sorted, hits are ranked by
//     (occurrences desc, concept, discipline), seeds are sorted by id, and two
//     runs over the same tree produce byte-identical output.
//   - Bounded: files larger than kMaxCorpusFileBytes, binaries and hidden
//     paths are skipped; max_files, max_hits and max_n cap every stage
//     (0 means unbounded, matching self_ideation's max_candidates).
//
// Rights governance (documented, conservative):
//   - A sidecar named exactly `RIGHTS.md` governs every file in its directory
//     and below.
//   - A sidecar named `RIGHTS-<TOKEN>-<X>.md` governs files in its directory
//     and below whose basename starts with `<token>-` (case-insensitive).
//   - The nearest directory with a matching sidecar wins. When several
//     sidecars match, rights_note lists all of them (sorted, comma-joined),
//     so no single track is over-claimed.
//   - No matching sidecar: rights_known=false, rights_note="NODATA:rights-unknown".
//
// Discipline classification (top-level directory -> discipline):
//   quantum, quantum-mechanics, topology-geometry->topology, plasma-physics
//   ->plasma, crystals, graph-neural-networks->gnn, deep-learning,
//   machine-learning, sumerian-math->sumerian, architecture,
//   syntergic-theory->syntergic, lattice-metamaterials->lattice. Any other
//   top-level directory keeps its own name; a file at the root is "root".
//
// Mechanism vocabulary and maturity table: see default_mechanisms() in the
// implementation. Maturity is one of textbook | research | speculative |
// pseudoscience. Unknown vocabulary terms default to "research"; any hit in
// the syntergic discipline is overridden to "pseudoscience".

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "cyber/self_ideation.hpp"

namespace cyber::corpus {

// A text file larger than this is skipped (same 2 MiB bound as ResearchInputs).
inline constexpr std::size_t kMaxCorpusFileBytes = 2u * 1024u * 1024u;
// Bytes sniffed to decide whether a file is binary (a NUL byte means binary).
inline constexpr std::size_t kBinarySniffBytes = 512;
// Shortest metadata string ever copied into the output (never file content).
inline constexpr std::size_t kMaxSnippetChars = 200;
// Ceiling on a seed's weight: min(occurrences, kMaxSeedWeight).
inline constexpr std::uint32_t kMaxSeedWeight = 5;

/* One corpus file. `path` is absolute, lexically normalised and always inside
 * the scanned root (the walk never follows symlinks). `discipline` comes from
 * the top-level directory. `title` is the file stem, not file content. */
struct CorpusFile {
    std::string path;
    std::string discipline;
    std::string title;
    std::uint64_t bytes = 0;
    bool rights_known = false;
    std::string rights_note;
};

/* One corpus file refused by the U08 airlock before its bytes reached the term
 * statistics, the FTS index or a seed. `reason` is the typed airlock code
 * ("U08:bidi", "U08:override", ...). The content is never stored verbatim: only
 * `sample_prefix_256` (at most 256 bytes of the framed, redacted block) and the
 * SHA-256 of the original bytes are retained. */
struct QuarantineRecord {
    std::string source_path;
    std::string reason;
    std::string sample_prefix_256;
    std::string sha256;
};

/* Optional outputs for a mining run. When `quarantine_out` is non-null, one
 * record is appended per quarantined file (in scan order). */
struct MiningOptions {
    std::vector<QuarantineRecord>* quarantine_out = nullptr;
};

// Bounded, sorted walk of `root`. Returns at most `max_files` files (0 =
// unbounded). A missing or non-directory root returns an empty vector.
std::vector<CorpusFile> scan_corpus(const std::string& root, std::size_t max_files);

/* One mechanism observed in the corpus, deduplicated by (concept, discipline).
 * `concept_name` carries the concept: `concept` is a C++20 keyword, so it
 * cannot be a member name. `occurrences` is the total word-boundary count
 * across all mined files; `source` is the file that contributed the most
 * (ties lexicographic). */
struct MechanismHit {
    std::string id;
    std::string discipline;
    std::string source;
    std::string concept_name;
    std::string math_core;
    std::string maturity; // textbook | research | speculative | pseudoscience
    std::uint32_t occurrences = 0;
};

// One row of the documented vocabulary table.
struct MechanismSpec {
    std::string_view concept_name;
    std::string_view math_core;
    std::string_view maturity;
};

// The documented frontier-mechanism vocabulary with its math core and
// maturity label. Sorted by concept.
const std::vector<MechanismSpec>& default_mechanisms();

// Look up a vocabulary term (case-insensitive). Unknown terms return an empty
// math core and the documented default maturity, "research".
std::string mechanism_math_core(std::string_view mechanism);
std::string mechanism_maturity(std::string_view mechanism);

// Count case-insensitive, word-boundary occurrences of each vocabulary term
// over rights-known files and dedupe by (concept, discipline). Returns at most
// `max_hits` (0 = unbounded), ranked by (occurrences desc, concept, discipline).
std::vector<MechanismHit> mine_mechanisms(const std::vector<CorpusFile>& files,
                                         const std::vector<std::string>& vocabulary,
                                         std::size_t max_hits);

// Same, with an output channel for U08 quarantine records.
std::vector<MechanismHit> mine_mechanisms(const std::vector<CorpusFile>& files,
                                         const std::vector<std::string>& vocabulary,
                                         std::size_t max_hits,
                                         const MiningOptions& options);

// Convert hits to `prompt-theme` invention seeds. weight = min(occurrences, 5);
// quarantined hits (speculative/pseudoscience) get a "[QUARANTINED:...]" text
// prefix and weight 0. Returns at most `max_n` (0 = unbounded) of the top-ranked
// hits, sorted by seed id.
std::vector<cyber::invent::Seed> to_invention_seeds(const std::vector<MechanismHit>& hits,
                                                   std::size_t max_n);

// Top-level directory -> discipline, per the table documented above.
std::string classify_discipline(std::string_view top_level_dir);

} // namespace cyber::corpus
