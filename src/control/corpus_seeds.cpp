#include "cyber/corpus_seeds.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include "cyber/core.hpp"
#include "cyber/fortress.hpp"
#include "cyber/hnsw.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/substrate12d.hpp"

namespace cyber::corpus {
namespace {

namespace fs = std::filesystem;

/* ============================================================================
 * Documented vocabulary table (see the header for the maturity semantics).
 * ========================================================================== */

struct SpecRow {
    const char* concept_name;
    const char* math_core;
    const char* maturity;
};

constexpr SpecRow kMechanisms[] = {
    {"attention", "softmax-weighted value aggregation", "textbook"},
    {"braid", "braid group generators and Yang-Baxter relations", "textbook"},
    {"chebyshev", "polynomial approximation on a spectral interval", "textbook"},
    {"crdt", "join-semilattice with a monotone merge", "textbook"},
    {"floquet", "periodic Hamiltonian, quasienergy spectrum", "research"},
    {"graph-laplacian", "spectral decomposition of L = D - A", "textbook"},
    {"homology", "chain complex, boundary operators, Betti numbers", "textbook"},
    {"hopfield", "symmetric energy function and attractor dynamics", "textbook"},
    {"kalman", "linear-Gaussian Bayesian recursion", "textbook"},
    {"lanczos", "Krylov subspace tridiagonalization", "textbook"},
    {"myers", "shortest edit script over greedy diagonals", "textbook"},
    {"persistent-homology", "filtration, barcode, bottleneck distance", "research"},
    {"renormalization", "coarse-graining flow and fixed points", "research"},
    {"sheaf", "cellular sheaf cohomology and consistency obstructions", "research"},
    {"sinkhorn", "entropic optimal transport by row/column scaling", "textbook"},
    {"sparse-distributed", "high-dimensional random superposition with binding", "research"},
    {"spec-decoding", "draft-model verification by rejection sampling", "research"},
    {"stabilizer", "Pauli group in GF(2) symplectic form", "textbook"},
    {"tensor-network", "multilinear contraction over a bond-dimension graph", "textbook"},
    {"viterbi", "dynamic programming over a trellis", "textbook"},
};

constexpr const char* kDefaultMaturity = "research";

std::string lower_copy(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (const char ch : s) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    return out;
}

std::string slug(std::string_view s, std::size_t max_len = 64) {
    std::string out;
    bool last_dash = false;
    for (const char ch : s) {
        const unsigned char uc = static_cast<unsigned char>(ch);
        if (std::isalnum(uc) != 0) {
            out.push_back(static_cast<char>(std::tolower(uc)));
            last_dash = false;
        } else if (!out.empty() && !last_dash) {
            out.push_back('-');
            last_dash = true;
        }
        if (out.size() >= max_len) break;
    }
    while (!out.empty() && out.back() == '-') out.pop_back();
    return out.empty() ? std::string("x") : out;
}

/* ---------------------------------------------------------------------------
 * Dynamic mechanism lexicon: FTS5 + HNSW + 12-D session clustering
 * ---------------------------------------------------------------------------
 *
 * The 20-row table above is an ANNOTATION baseline - a math core and a
 * maturity label for mechanisms already known - not the ceiling of what can be
 * discovered. Terms are discovered from rights-known corpus text through three
 * measured stages:
 *
 *  1. FTS5 document frequency. The corpus is indexed into an in-memory FTS5
 *     table and every candidate term is scored by an exact MATCH count, so a
 *     term's spread across documents is measured, not guessed. A libsqlite3
 *     built without FTS5 is a typed absence (NODATA:fts5-unavailable): the
 *     spread filter is then skipped rather than faked, and ranking falls back
 *     to raw occurrences.
 *  2. HNSW concept clustering. Each candidate is embedded into a 64-D signed
 *     character-trigram vector and inserted into an HnswIndex; near neighbours
 *     (cosine distance <= 0.35) collapse to the highest-ranked representative,
 *     so "sheaf" and "sheaf-cohomology" are one mechanism, not two.
 *  3. 12-D session clustering. Every term folds into the 12 mathematical axes
 *     and is packed with pack_12d; disciplines whose 5-bit axis bins are close
 *     share a session, and the bounded hit list is filled round-robin across
 *     sessions so one discipline cannot monopolise it.
 *
 * No physical dimension and no learned embedding is claimed: the 12-D index is
 * a mathematical bucket (plans/recon/DIMENSIONALITY.md) and the 64-D vector is
 * a MODEL of term shape.
 * ------------------------------------------------------------------------- */

constexpr std::size_t kEmbeddingDim = 64;
constexpr std::size_t kMaxDiscoveryCandidates = 512;
constexpr std::size_t kMinTermLength = 4;
constexpr std::size_t kMaxTermLength = 40;
constexpr float kConceptCosineDistance = 0.35f;
constexpr std::size_t kFtsByteBudget = 256u * 1024u * 1024u;
constexpr std::uint32_t kSessionL1Radius = 48;
constexpr std::size_t kHitsPerSessionBeforeDefer = 2;

std::uint32_t stable_hash(std::string_view text) {
    std::uint32_t h = 2166136261u;
    for (const char ch : text) {
        h ^= static_cast<std::uint8_t>(ch);
        h *= 16777619u;
    }
    return h;
}

bool is_term_char(char ch) {
    const unsigned char uc = static_cast<unsigned char>(ch);
    return std::isalnum(uc) != 0 || ch == '_';
}

// Alphanumeric runs plus adjacent bigrams ("tensor"+"network" ->
// "tensor-network"), the vocabulary shape of the corpus.
void collect_terms(const std::string& lower_text, std::map<std::string, std::uint32_t>* out) {
    std::vector<std::string> runs;
    std::string current;
    for (const char ch : lower_text) {
        if (is_term_char(ch)) {
            current.push_back(ch);
        } else if (!current.empty()) {
            runs.push_back(current);
            current.clear();
        }
    }
    if (!current.empty()) runs.push_back(current);

    for (std::size_t i = 0; i < runs.size(); ++i) {
        const std::string& run = runs[i];
        if (run.size() >= kMinTermLength && run.size() <= kMaxTermLength) ++(*out)[run];
        if (i + 1 < runs.size() && run.size() <= 24 && runs[i + 1].size() <= 24) {
            ++(*out)[run + "-" + runs[i + 1]];
        }
    }
}

// 64-D signed character-trigram vector, L2 normalised. Deterministic and
// dependency-free; it is a shape MODEL, not a learned representation.
std::vector<float> embed_term(const std::string& term) {
    std::vector<float> v(kEmbeddingDim, 0.0f);
    const std::string padded = "^" + term + "$";
    for (std::size_t i = 0; i + 3 <= padded.size(); ++i) {
        const std::uint32_t h = stable_hash(std::string_view(padded).substr(i, 3));
        v[h % kEmbeddingDim] += ((h >> 16) & 1u) != 0 ? 1.0f : -1.0f;
    }
    double norm = 0.0;
    for (const float x : v) norm += static_cast<double>(x) * static_cast<double>(x);
    if (norm > 0.0) {
        const float inv = static_cast<float>(1.0 / std::sqrt(norm));
        for (float& x : v) x *= inv;
    }
    return v;
}

using AxisCoords = std::array<std::uint8_t, cyber::substrate::kAxes>;

// Fold a 64-D term vector onto the 12 axes; the coordinate is a 5-bit bin of the
// accumulated magnitude (higher bits of a uint8_t are ignored by pack_12d).
AxisCoords fold_12d(const std::vector<float>& embedding) {
    std::array<float, cyber::substrate::kAxes> sums{};
    for (std::size_t i = 0; i < embedding.size(); ++i) {
        sums[i % sums.size()] += std::abs(embedding[i]);
    }
    AxisCoords coords{};
    for (std::size_t a = 0; a < sums.size(); ++a) {
        const long bin = std::lround(sums[a] * 8.0f);
        coords[a] = static_cast<std::uint8_t>(std::min<long>(31, std::max<long>(0, bin)));
    }
    return coords;
}

/* In-memory FTS5 oracle over the corpus text. Unavailable (no libsqlite3, no
 * FTS5 module) is a typed absence, never a zero document frequency. */
class FtsOracle {
public:
    FtsOracle() {
        try {
            api_ = &cyber::sqlite::Api::get();
        } catch (...) {
            api_ = nullptr;
            return;
        }
        if (api_->open_v2(":memory:", &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                          nullptr) != SQLITE_OK) {
            db_ = nullptr;
            return;
        }
        if (api_->exec(db_,
                       "CREATE VIRTUAL TABLE corpus_fts USING fts5("
                       "body, path UNINDEXED, discipline UNINDEXED);",
                       nullptr, nullptr, nullptr) != SQLITE_OK) {
            api_->close_v2(db_);
            db_ = nullptr;
        }
    }

    ~FtsOracle() {
        if (db_ != nullptr && api_ != nullptr) api_->close_v2(db_);
    }

    FtsOracle(const FtsOracle&) = delete;
    FtsOracle& operator=(const FtsOracle&) = delete;

    bool ready() const { return db_ != nullptr; }

    bool add(const std::string& body, const std::string& path, const std::string& discipline) {
        if (db_ == nullptr || api_ == nullptr) return false;
        sqlite3_stmt* stmt = nullptr;
        if (api_->prepare_v2(db_,
                             "INSERT INTO corpus_fts(body, path, discipline) VALUES(?1,?2,?3);",
                             -1, &stmt, nullptr) != SQLITE_OK) {
            return false;
        }
        api_->bind_text(stmt, 1, body.data(), static_cast<int>(body.size()),
                        CYBER_SQLITE_TRANSIENT);
        api_->bind_text(stmt, 2, path.data(), static_cast<int>(path.size()),
                        CYBER_SQLITE_TRANSIENT);
        api_->bind_text(stmt, 3, discipline.data(), static_cast<int>(discipline.size()),
                        CYBER_SQLITE_TRANSIENT);
        const bool ok = api_->step(stmt) == SQLITE_DONE;
        api_->finalize(stmt);
        return ok;
    }

    std::uint32_t document_frequency(const std::string& term) const {
        if (db_ == nullptr || api_ == nullptr) return 0;
        sqlite3_stmt* stmt = nullptr;
        if (api_->prepare_v2(db_,
                             "SELECT count(*) FROM corpus_fts WHERE corpus_fts MATCH ?1;",
                             -1, &stmt, nullptr) != SQLITE_OK) {
            return 0;
        }
        // Quote the term so '-' and other punctuation can never become FTS5
        // syntax; a quoted multi-token phrase matches adjacent tokens.
        std::string quoted = "\"";
        for (const char ch : term) {
            if (ch == '"') quoted += "\"\"";
            else quoted.push_back(ch);
        }
        quoted += "\"";
        api_->bind_text(stmt, 1, quoted.data(), static_cast<int>(quoted.size()),
                        CYBER_SQLITE_TRANSIENT);
        std::uint32_t df = 0;
        if (api_->step(stmt) == SQLITE_ROW) {
            df = static_cast<std::uint32_t>(api_->column_int(stmt, 0));
        }
        api_->finalize(stmt);
        return df;
    }

private:
    const cyber::sqlite::Api* api_ = nullptr;
    sqlite3* db_ = nullptr;
};

std::size_t find_root(std::vector<std::size_t>& parent, std::size_t node) {
    while (parent[node] != node) {
        parent[node] = parent[parent[node]];
        node = parent[node];
    }
    return node;
}

void unite(std::vector<std::size_t>& parent, std::size_t a, std::size_t b) {
    const std::size_t ra = find_root(parent, a);
    const std::size_t rb = find_root(parent, b);
    if (ra == rb) return;
    if (ra < rb) parent[rb] = ra;
    else parent[ra] = rb;
}

std::string baseline_math_core(const std::string& term) {
    for (const SpecRow& row : kMechanisms) {
        if (term == row.concept_name) return row.math_core;
    }
    return "NODATA:math-core";
}

std::string baseline_maturity(const std::string& term, const std::string& discipline) {
    if (discipline == "syntergic") return "pseudoscience";
    for (const SpecRow& row : kMechanisms) {
        if (term == row.concept_name) return row.maturity;
    }
    return kDefaultMaturity;
}

struct DiscoveredTerm {
    std::string term;
    std::uint32_t occurrences = 0;
    std::uint32_t documents = 0;
    std::string source;
    std::string discipline;
    std::vector<float> embedding;
    AxisCoords session{};
    std::size_t session_cluster = 0;
};

/* At most 256 bytes of the framed, already-redacted airlock output, cut on a
 * UTF-8 boundary.  Quarantined content is never stored verbatim. */
std::string capped_quarantine_sample(const std::string& framed, std::size_t max_bytes = 256) {
    if (framed.size() <= max_bytes) return framed;
    std::size_t n = max_bytes;
    while (n > 0 && n < framed.size() &&
           (static_cast<unsigned char>(framed[n]) & 0xC0u) == 0x80u) {
        --n;
    }
    return framed.substr(0, n);
}

/* Append one typed quarantine record when the caller asked for them.  The
 * original bytes are never copied: only the framed/redacted prefix and the
 * SHA-256 of the source content. */
void persist_quarantine(const std::string& source_path, const std::string& raw_text,
                        const cyber::fortress::AirlockVerdict& airlock,
                        const MiningOptions& options) {
    if (options.quarantine_out == nullptr) return;
    QuarantineRecord rec;
    rec.source_path = source_path;
    rec.reason = airlock.reason;
    rec.sample_prefix_256 = capped_quarantine_sample(airlock.framed_data_block);
    rec.sha256 = cyber::core::sha256_hex(raw_text);
    options.quarantine_out->push_back(std::move(rec));
}

std::vector<MechanismHit> discover_mechanisms(const std::vector<CorpusFile>& files,
                                              std::size_t max_hits,
                                              const MiningOptions& options) {
    struct TermStat {
        std::uint32_t occurrences = 0;
        std::uint32_t best_in_file = 0;
        std::string source;
        std::string discipline;
    };
    std::map<std::string, TermStat> stats;
    FtsOracle oracle;
    std::size_t indexed_bytes = 0;
    std::size_t rights_files = 0;
    std::size_t mined_files = 0;
    std::size_t indexed_files = 0;
    std::size_t quarantined_files = 0;

    for (const CorpusFile& file : files) {
        // Rights default-deny: unknown material is never mined.
        if (!file.rights_known) continue;
        ++rights_files;
        std::ifstream in(file.path, std::ios::binary);
        if (!in) continue;
        std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        if (text.empty()) continue;
        // U08 airlock: a corpus file is external workspace data.  A file that
        // carries a BiDi/zero-width hazard, a paraphrased override attempt or a
        // credential shape is quarantined before its bytes reach the term
        // statistics, the FTS index or a seed.  Ordinary technical prose keeps
        // its exact bytes, so mining is unchanged for it.  Quarantined files
        // are excluded from the document-frequency denominator below: a
        // quarantined file must never make a real term look ubiquitous.
        const cyber::fortress::AirlockVerdict airlock =
            cyber::fortress::screen_external_text(
                cyber::fortress::TrustOrigin::ExternalWorkspaceRepo, text);
        if (airlock.quarantined) {
            ++quarantined_files;
            persist_quarantine(file.path, text, airlock, options);
            continue;
        }
        ++mined_files;
        const std::string lower = lower_copy(text);
        std::map<std::string, std::uint32_t> local;
        collect_terms(lower, &local);
        for (const auto& [term, count] : local) {
            TermStat& st = stats[term];
            st.occurrences += count;
            if (count > st.best_in_file) {
                st.best_in_file = count;
                st.source = file.path;
                st.discipline = file.discipline;
            }
        }
        if (oracle.ready() && indexed_bytes + lower.size() <= kFtsByteBudget &&
            oracle.add(lower, file.path, file.discipline)) {
            indexed_bytes += lower.size();
            ++indexed_files;
        }
    }

    // The FTS5 spread filter is only sound when every mined file is in the
    // index; a partial (or absent) index would read as a fake zero frequency,
    // so it is skipped rather than trusted.
    const bool fts_complete = oracle.ready() && mined_files != 0 && indexed_files == mined_files;
    const std::size_t mineable_files =
        rights_files > quarantined_files ? rights_files - quarantined_files : 0;
    const std::uint32_t max_df = static_cast<std::uint32_t>(
        std::max<std::size_t>(2, mineable_files / 2));

    // One FTS5 query per candidate: rank the raw candidates by observed
    // occurrences first so the query count is bounded on a huge corpus. This
    // is a work bound (far above kMaxDiscoveryCandidates), not a vocabulary
    // ceiling - a term is only skipped after thousands of better-attested ones.
    constexpr std::size_t kMaxFtsQueries = 4096;
    std::vector<std::pair<std::string, const TermStat*>> by_evidence;
    by_evidence.reserve(stats.size());
    for (const auto& [term, st] : stats) by_evidence.push_back({term, &st});
    std::sort(by_evidence.begin(), by_evidence.end(),
              [](const auto& a, const auto& b) {
                  if (a.second->occurrences != b.second->occurrences) {
                      return a.second->occurrences > b.second->occurrences;
                  }
                  return a.first < b.first;
              });
    if (by_evidence.size() > kMaxFtsQueries) by_evidence.resize(kMaxFtsQueries);

    std::vector<DiscoveredTerm> terms;
    for (const auto& [term, st_ptr] : by_evidence) {
        const TermStat& st = *st_ptr;
        if (term.size() < kMinTermLength || term.size() > kMaxTermLength) continue;
        const bool all_digits = std::all_of(term.begin(), term.end(), [](char ch) {
            return std::isdigit(static_cast<unsigned char>(ch)) != 0;
        });
        if (all_digits) continue;
        std::uint32_t df = 0;
        if (fts_complete) {
            df = oracle.document_frequency(term);
            if (df == 0) continue;           // FTS5 did not see it: not a term
            if (df > max_df) continue;       // ubiquitous: not discriminative
        }
        DiscoveredTerm t;
        t.term = term;
        t.occurrences = st.occurrences;
        t.documents = df;
        t.source = st.source;
        t.discipline = st.discipline.empty() ? std::string("root") : st.discipline;
        terms.push_back(std::move(t));
    }

    std::sort(terms.begin(), terms.end(), [](const DiscoveredTerm& a, const DiscoveredTerm& b) {
        if (a.occurrences != b.occurrences) return a.occurrences > b.occurrences;
        return a.term < b.term;
    });
    if (terms.size() > kMaxDiscoveryCandidates) terms.resize(kMaxDiscoveryCandidates);

    // Stage 2: HNSW concept clustering. Near-duplicate terms collapse onto the
    // highest-ranked representative.
    std::vector<std::size_t> parent(terms.size());
    for (std::size_t i = 0; i < parent.size(); ++i) parent[i] = i;
    cyber::ann::HnswIndex index({}, cyber::ann::Metric::Cosine);
    for (std::size_t i = 0; i < terms.size(); ++i) {
        terms[i].embedding = embed_term(terms[i].term);
        index.insert(static_cast<std::uint32_t>(i), terms[i].embedding.data(), kEmbeddingDim);
    }
    for (std::size_t i = 0; i < terms.size(); ++i) {
        for (const auto& [neighbour, distance] :
             index.search(terms[i].embedding.data(), kEmbeddingDim, 6)) {
            if (neighbour != i && distance <= kConceptCosineDistance) unite(parent, i, neighbour);
        }
    }
    std::vector<DiscoveredTerm> representatives;
    std::map<std::size_t, bool> seen_cluster;
    for (std::size_t i = 0; i < terms.size(); ++i) {
        const std::size_t root = find_root(parent, i);
        if (seen_cluster[root]) continue;
        seen_cluster[root] = true;
        representatives.push_back(std::move(terms[i]));
    }

    // Stage 3: 12-D session clustering over disciplines.
    std::map<std::string, std::array<double, cyber::substrate::kAxes>> discipline_sums;
    std::map<std::string, std::size_t> discipline_count;
    for (const DiscoveredTerm& t : representatives) {
        for (std::size_t a = 0; a < t.session.size(); ++a) {
            discipline_sums[t.discipline][a] += static_cast<double>(t.session[a]);
        }
        ++discipline_count[t.discipline];
    }
    std::vector<std::string> disciplines;
    std::map<std::string, AxisCoords> discipline_coords;
    for (const auto& [name, sums] : discipline_sums) {
        AxisCoords coords{};
        const double n = static_cast<double>(std::max<std::size_t>(1, discipline_count[name]));
        for (std::size_t a = 0; a < coords.size(); ++a) {
            coords[a] = static_cast<std::uint8_t>(
                std::min<double>(31.0, std::max<double>(0.0, sums[a] / n)));
        }
        disciplines.push_back(name);
        discipline_coords[name] = coords;
    }
    std::vector<std::size_t> session_parent(disciplines.size());
    for (std::size_t i = 0; i < session_parent.size(); ++i) session_parent[i] = i;
    for (std::size_t i = 0; i < disciplines.size(); ++i) {
        for (std::size_t j = i + 1; j < disciplines.size(); ++j) {
            std::uint32_t l1 = 0;
            const AxisCoords& a = discipline_coords[disciplines[i]];
            const AxisCoords& b = discipline_coords[disciplines[j]];
            for (std::size_t axis = 0; axis < a.size(); ++axis) {
                l1 += static_cast<std::uint32_t>(
                    std::abs(static_cast<int>(a[axis]) - static_cast<int>(b[axis])));
            }
            if (l1 <= kSessionL1Radius) unite(session_parent, i, j);
        }
    }
    std::map<std::string, std::size_t> discipline_session;
    for (std::size_t i = 0; i < disciplines.size(); ++i) {
        discipline_session[disciplines[i]] = find_root(session_parent, i);
    }
    for (DiscoveredTerm& t : representatives) {
        t.session = fold_12d(t.embedding);
        t.session_cluster = discipline_session[t.discipline];
    }

    // Rank by evidence, then fill the bounded list across sessions.
    std::sort(representatives.begin(), representatives.end(),
              [](const DiscoveredTerm& a, const DiscoveredTerm& b) {
                  if (a.occurrences != b.occurrences) return a.occurrences > b.occurrences;
                  if (a.term != b.term) return a.term < b.term;
                  return a.discipline < b.discipline;
              });

    std::vector<MechanismHit> hits;
    hits.reserve(representatives.size());
    std::vector<std::size_t> sessions;
    sessions.reserve(representatives.size());
    for (const DiscoveredTerm& t : representatives) {
        MechanismHit hit;
        hit.id = "mech:" + slug(t.term) + ":" + slug(t.discipline);
        hit.discipline = t.discipline;
        hit.source = t.source;
        hit.concept_name = t.term;
        hit.math_core = baseline_math_core(t.term);
        hit.maturity = baseline_maturity(t.term, t.discipline);
        hit.occurrences = t.occurrences;
        hits.push_back(std::move(hit));
        sessions.push_back(t.session_cluster);
    }

    if (max_hits != 0 && hits.size() > max_hits) {
        std::vector<std::size_t> chosen;
        std::vector<std::size_t> deferred;
        std::map<std::size_t, std::size_t> per_session;
        for (std::size_t i = 0; i < hits.size() && chosen.size() < max_hits; ++i) {
            if (per_session[sessions[i]] >= kHitsPerSessionBeforeDefer) {
                deferred.push_back(i);
                continue;
            }
            ++per_session[sessions[i]];
            chosen.push_back(i);
        }
        for (const std::size_t i : deferred) {
            if (chosen.size() >= max_hits) break;
            chosen.push_back(i);
        }
        std::sort(chosen.begin(), chosen.end());
        std::vector<MechanismHit> bounded;
        bounded.reserve(chosen.size());
        for (const std::size_t i : chosen) bounded.push_back(std::move(hits[i]));
        hits = std::move(bounded);
    }
    return hits;
}

// Opt-in corpus root for the dynamic lexicon: when CYBER_CORPUS_ROOT names a
// readable directory, default_mechanisms() appends the discovered mechanism
// representatives to the annotation baseline. Unset (the default) keeps the
// baseline only, so a plain embedder pays nothing.
struct LexiconStorage {
    std::vector<std::string> owned;
    std::vector<MechanismSpec> specs;
};

void append_discovered_specs(std::vector<MechanismSpec>* specs) {
    const char* root = std::getenv("CYBER_CORPUS_ROOT");
    if (root == nullptr || *root == '\0') return;
    std::error_code ec;
    if (!fs::is_directory(root, ec) || ec) return;
    const std::vector<MechanismHit> hits = discover_mechanisms(scan_corpus(root, 0), 0, {});
    if (hits.empty()) return;

    LexiconStorage& storage = []() -> LexiconStorage& {
        static LexiconStorage s;
        return s;
    }();
    storage.owned.reserve(storage.owned.size() + hits.size() * 3);
    const std::size_t base = storage.owned.size();
    for (const MechanismHit& hit : hits) {
        storage.owned.push_back(hit.concept_name);
        storage.owned.push_back(hit.math_core);
        storage.owned.push_back(hit.maturity);
    }
    for (std::size_t i = 0; i < hits.size(); ++i) {
        specs->push_back(MechanismSpec{storage.owned[base + i * 3],
                                       storage.owned[base + i * 3 + 1],
                                       storage.owned[base + i * 3 + 2]});
    }
}

std::string trim(std::string_view s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b])) != 0) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1])) != 0) --e;
    return std::string(s.substr(b, e - b));
}

/* ============================================================================
 * 1. Corpus walk
 * ========================================================================== */

bool is_hidden_component(const fs::path& rel) {
    for (const fs::path& part : rel) {
        const std::string name = part.string();
        if (!name.empty() && name.front() == '.') return true;
    }
    return false;
}

bool is_binary_extension(const fs::path& path) {
    static const std::set<std::string> kBinaryExt = {
        "pdf", "png", "jpg", "jpeg", "gif", "bmp", "tif", "tiff", "webp", "ico",
        "zip", "gz",  "tgz", "bz2", "xz",  "7z",  "rar",  "so",   "o",    "a",
        "bin", "exe", "dll", "dylib", "mp4", "mp3", "wav", "ogg", "flac", "mov",
        "avi", "mkv", "sqlite", "db", "pyc", "class", "jar", "woff", "woff2", "ttf"};
    std::string ext = path.extension().string();
    if (ext.empty()) return false;
    if (ext.front() == '.') ext.erase(ext.begin());
    return kBinaryExt.count(lower_copy(ext)) != 0;
}

// Reads at most kBinarySniffBytes and reports a NUL byte as binary.
bool looks_binary(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return true;
    char buf[kBinarySniffBytes];
    in.read(buf, static_cast<std::streamsize>(sizeof(buf)));
    const std::streamsize got = in.gcount();
    for (std::streamsize i = 0; i < got; ++i) {
        if (buf[i] == '\0') return true;
    }
    return false;
}

bool is_rights_sidecar(const fs::path& path) {
    const std::string name = path.filename().string();
    return name.rfind("RIGHTS", 0) == 0;
}

// Token of a RIGHTS-<TOKEN>-<X>.md sidecar (lowercase), or empty for RIGHTS.md.
std::string rights_token(const fs::path& sidecar) {
    std::string name = sidecar.filename().string();
    if (name == "RIGHTS.md") return {};
    if (name.rfind("RIGHTS-", 0) != 0) return {};
    name.erase(0, 7);
    const std::size_t dash = name.find('-');
    if (dash != std::string::npos) name.erase(dash);
    const std::size_t dot = name.find('.');
    if (dot != std::string::npos) name.erase(dot);
    return lower_copy(name);
}

// All matching sidecars for `file`, nearest directory first; returns the
// relative note (comma-joined, sorted) or "NODATA:rights-unknown".
std::string governing_rights(const fs::path& file, const fs::path& root,
                            const std::map<fs::path, std::vector<fs::path>>& sidecars) {
    const std::string base = lower_copy(file.filename().string());
    fs::path dir = file.parent_path();
    for (;;) {
        const auto it = sidecars.find(dir);
        if (it != sidecars.end()) {
            std::vector<std::string> matches;
            for (const fs::path& side : it->second) {
                const std::string token = rights_token(side);
                const bool ok = token.empty() ||
                                base.rfind(token + "-", 0) == 0 || base == token;
                if (ok) {
                    std::error_code ec;
                    matches.push_back(fs::relative(side, root, ec).generic_string());
                }
            }
            if (!matches.empty()) {
                std::sort(matches.begin(), matches.end());
                std::string note;
                for (std::size_t i = 0; i < matches.size(); ++i) {
                    if (i != 0) note.push_back(',');
                    note += matches[i];
                }
                return note;
            }
        }
        if (dir == root || dir.empty()) break;
        const fs::path parent = dir.parent_path();
        if (parent == dir) break;
        dir = parent;
    }
    return "NODATA:rights-unknown";
}

} // namespace

std::string classify_discipline(std::string_view top_level_dir) {
    static const std::pair<const char*, const char*> kMap[] = {
        {"quantum", "quantum"},
        {"quantum-mechanics", "quantum-mechanics"},
        {"topology-geometry", "topology"},
        {"plasma-physics", "plasma"},
        {"crystals", "crystals"},
        {"graph-neural-networks", "gnn"},
        {"deep-learning", "deep-learning"},
        {"machine-learning", "machine-learning"},
        {"sumerian-math", "sumerian"},
        {"architecture", "architecture"},
        {"syntergic-theory", "syntergic"},
        {"lattice-metamaterials", "lattice"},
    };
    for (const auto& [dir, discipline] : kMap) {
        if (top_level_dir == dir) return discipline;
    }
    return std::string(top_level_dir);
}

std::vector<CorpusFile> scan_corpus(const std::string& root, std::size_t max_files) {
    std::vector<CorpusFile> out;
    std::error_code ec;
    const fs::path root_abs = fs::weakly_canonical(fs::path(root), ec);
    if (ec || root_abs.empty() || !fs::is_directory(root_abs, ec)) return out;

    std::vector<fs::path> files;
    std::map<fs::path, std::vector<fs::path>> sidecars;

    fs::recursive_directory_iterator it(
        root_abs, fs::directory_options::skip_permission_denied, ec);
    const fs::recursive_directory_iterator end;
    for (; it != end; it.increment(ec)) {
        if (ec) {
            ec.clear();
            continue;
        }
        const fs::directory_entry& entry = *it;
        std::error_code st_ec;
        const fs::file_status st = entry.symlink_status(st_ec);
        if (st_ec) continue;
        // Never follow a symlink: no reads outside the root.
        if (fs::is_symlink(st)) {
            if (fs::is_directory(st)) it.disable_recursion_pending();
            continue;
        }
        if (fs::is_directory(st)) continue;
        if (!fs::is_regular_file(st)) continue;
        std::error_code rel_ec;
        const fs::path rel = fs::relative(entry.path(), root_abs, rel_ec);
        if (rel_ec || rel.empty() || is_hidden_component(rel)) continue;
        if (is_rights_sidecar(entry.path())) {
            sidecars[entry.path().parent_path()].push_back(entry.path());
            continue;
        }
        files.push_back(entry.path());
    }

    std::sort(files.begin(), files.end());
    for (auto& entry : sidecars) {
        std::sort(entry.second.begin(), entry.second.end());
    }

    for (const fs::path& path : files) {
        if (max_files != 0 && out.size() >= max_files) break;
        if (is_binary_extension(path) || looks_binary(path)) continue;
        std::error_code sz_ec;
        const std::uintmax_t size = fs::file_size(path, sz_ec);
        if (sz_ec || size == 0 || size > kMaxCorpusFileBytes) continue;
        std::error_code rel_ec;
        const fs::path rel = fs::relative(path, root_abs, rel_ec);
        if (rel_ec || rel.empty()) continue;

        CorpusFile file;
        file.path = path.lexically_normal().generic_string();
        const auto first = rel.begin();
        if (first != rel.end() && std::next(first) != rel.end()) {
            file.discipline = classify_discipline(first->string());
        } else {
            file.discipline = "root";
        }
        file.title = trim(path.stem().string());
        if (file.title.size() > kMaxSnippetChars) file.title.resize(kMaxSnippetChars);
        file.bytes = static_cast<std::uint64_t>(size);
        file.rights_note = governing_rights(path, root_abs, sidecars);
        file.rights_known = file.rights_note != "NODATA:rights-unknown";
        out.push_back(std::move(file));
    }
    return out;
}

/* ============================================================================
 * 2. Mechanism mining
 * ========================================================================== */

const std::vector<MechanismSpec>& default_mechanisms() {
    static const std::vector<MechanismSpec> kSpecs = [] {
        std::vector<MechanismSpec> specs;
        for (const SpecRow& row : kMechanisms) {
            specs.push_back(MechanismSpec{row.concept_name, row.math_core, row.maturity});
        }
        // Open-ended when a corpus root is configured: the baseline is a floor,
        // not the vocabulary ceiling.
        append_discovered_specs(&specs);
        std::sort(specs.begin(), specs.end(), [](const MechanismSpec& a, const MechanismSpec& b) {
            return a.concept_name < b.concept_name;
        });
        return specs;
    }();
    return kSpecs;
}

std::string mechanism_math_core(std::string_view mechanism) {
    const std::string key = lower_copy(trim(mechanism));
    for (const SpecRow& row : kMechanisms) {
        if (key == row.concept_name) return row.math_core;
    }
    return {};
}

std::string mechanism_maturity(std::string_view mechanism) {
    const std::string key = lower_copy(trim(mechanism));
    for (const SpecRow& row : kMechanisms) {
        if (key == row.concept_name) return row.maturity;
    }
    return kDefaultMaturity;
}

namespace {

bool is_word_char(char ch) {
    const unsigned char uc = static_cast<unsigned char>(ch);
    return std::isalnum(uc) != 0 || ch == '_';
}

std::uint32_t count_term(const std::string& haystack_lower, const std::string& term_lower) {
    if (term_lower.empty()) return 0;
    std::uint32_t count = 0;
    std::size_t pos = 0;
    for (;;) {
        pos = haystack_lower.find(term_lower, pos);
        if (pos == std::string::npos) break;
        const bool left_ok = pos == 0 || !is_word_char(haystack_lower[pos - 1]);
        const std::size_t after = pos + term_lower.size();
        const bool right_ok = after >= haystack_lower.size() || !is_word_char(haystack_lower[after]);
        if (left_ok && right_ok) ++count;
        pos = after;
    }
    return count;
}

struct Aggregate {
    std::uint64_t total = 0;
    std::uint32_t best = 0;
    std::string source;
};

} // namespace

std::vector<MechanismHit> mine_mechanisms(const std::vector<CorpusFile>& files,
                                         const std::vector<std::string>& vocabulary,
                                         std::size_t max_hits) {
    return mine_mechanisms(files, vocabulary, max_hits, MiningOptions{});
}

std::vector<MechanismHit> mine_mechanisms(const std::vector<CorpusFile>& files,
                                         const std::vector<std::string>& vocabulary,
                                         std::size_t max_hits,
                                         const MiningOptions& options) {
    // An empty vocabulary is no longer "mine nothing": the mechanism terms are
    // discovered from the corpus itself (FTS5 + HNSW + 12-D sessions).
    if (vocabulary.empty()) return discover_mechanisms(files, max_hits, options);

    std::vector<std::string> terms;
    for (const std::string& raw : vocabulary) {
        const std::string term = lower_copy(trim(raw));
        if (term.empty()) continue;
        if (std::find(terms.begin(), terms.end(), term) == terms.end()) terms.push_back(term);
    }
    std::sort(terms.begin(), terms.end());

    std::map<std::pair<std::string, std::string>, Aggregate> agg;
    for (const CorpusFile& file : files) {
        // Rights default-deny: unknown material is never mined.
        if (!file.rights_known) continue;
        std::ifstream in(file.path, std::ios::binary);
        if (!in) continue;
        std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        if (text.empty()) continue;
        // Same U08 airlock as the discovery path: a quarantined file never
        // reaches the term counters or the FTS index, whichever way it is mined.
        const cyber::fortress::AirlockVerdict airlock =
            cyber::fortress::screen_external_text(
                cyber::fortress::TrustOrigin::ExternalWorkspaceRepo, text);
        if (airlock.quarantined) {
            persist_quarantine(file.path, text, airlock, options);
            continue;
        }
        text = lower_copy(text);
        for (const std::string& term : terms) {
            const std::uint32_t count = count_term(text, term);
            if (count == 0) continue;
            Aggregate& a = agg[{term, file.discipline}];
            a.total += count;
            if (count > a.best || (count == a.best && (a.source.empty() || file.path < a.source))) {
                a.best = count;
                a.source = file.path;
            }
        }
    }

    std::vector<MechanismHit> hits;
    hits.reserve(agg.size());
    for (const auto& [key, a] : agg) {
        const std::string& concept_name = key.first;
        const std::string& discipline = key.second;
        MechanismHit hit;
        hit.id = "mech:" + slug(concept_name) + ":" + slug(discipline);
        hit.discipline = discipline;
        hit.source = a.source;
        hit.concept_name = concept_name;
        hit.math_core = mechanism_math_core(concept_name);
        hit.maturity = mechanism_maturity(concept_name);
        // Quarantine override: syntergic-theory is rated pseudoscientific.
        if (discipline == "syntergic") hit.maturity = "pseudoscience";
        hit.occurrences = static_cast<std::uint32_t>(std::min<std::uint64_t>(
            a.total, static_cast<std::uint64_t>(0xffffffffu)));
        hits.push_back(std::move(hit));
    }

    std::sort(hits.begin(), hits.end(), [](const MechanismHit& a, const MechanismHit& b) {
        if (a.occurrences != b.occurrences) return a.occurrences > b.occurrences;
        if (a.concept_name != b.concept_name) return a.concept_name < b.concept_name;
        return a.discipline < b.discipline;
    });
    if (max_hits != 0 && hits.size() > max_hits) hits.resize(max_hits);
    return hits;
}

/* ============================================================================
 * 3. Invention seeds
 * ========================================================================== */

std::vector<cyber::invent::Seed> to_invention_seeds(const std::vector<MechanismHit>& hits,
                                                   std::size_t max_n) {
    std::vector<MechanismHit> ranked = hits;
    std::sort(ranked.begin(), ranked.end(), [](const MechanismHit& a, const MechanismHit& b) {
        if (a.occurrences != b.occurrences) return a.occurrences > b.occurrences;
        if (a.concept_name != b.concept_name) return a.concept_name < b.concept_name;
        return a.discipline < b.discipline;
    });
    if (max_n != 0 && ranked.size() > max_n) ranked.resize(max_n);

    std::vector<cyber::invent::Seed> seeds;
    seeds.reserve(ranked.size());
    for (const MechanismHit& hit : ranked) {
        const bool quarantined = hit.maturity == "pseudoscience" || hit.maturity == "speculative";
        cyber::invent::Seed seed;
        seed.id = "corpus:" + slug(hit.concept_name) + ":" + slug(hit.discipline);
        seed.kind = "prompt-theme";
        const std::string core = hit.math_core.empty() ? std::string("NODATA:math-core") : hit.math_core;
        if (quarantined) {
            seed.text = "[QUARANTINED:" + hit.maturity + "] " + hit.concept_name + " [" +
                        hit.discipline + "] - " + core;
        } else {
            seed.text = hit.concept_name + " [" + hit.discipline + "] - " + core;
        }
        seed.evidence = hit.source + ":" + std::to_string(hit.occurrences);
        seed.weight = quarantined
                          ? 0
                          : std::min<std::uint32_t>(hit.occurrences, kMaxSeedWeight);
        seeds.push_back(std::move(seed));
    }
    std::sort(seeds.begin(), seeds.end(), [](const cyber::invent::Seed& a, const cyber::invent::Seed& b) {
        return a.id < b.id;
    });
    return seeds;
}

} // namespace cyber::corpus
