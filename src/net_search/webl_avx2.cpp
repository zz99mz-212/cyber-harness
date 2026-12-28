#include "cyber/net_search.hpp"
#include "cyber/cognitive.hpp"
#include "cyber/core.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <immintrin.h>

/* Plan 30 REQ-30-29 / RT-4: per-function ISA target so this TU is baseline-safe
 * without the global -mavx2 -mfma flags. The AVX2 kernel is entered only behind
 * cognitive::avx2_attested(); intersect_sorted_scalar is the fallback. */
#if defined(__x86_64__) || defined(__i386__)
#define CYBER_WEBL_AVX2 __attribute__((target("avx2,fma")))
#else
#define CYBER_WEBL_AVX2
#endif

namespace cyber::net_search {

namespace {

constexpr uint64_t FNV64_OFFSET = 14695981039346656037ULL;
constexpr uint64_t FNV64_PRIME  = 1099511628211ULL;

std::atomic<uint64_t> g_rank_queries{0};
std::atomic<uint64_t> g_index_searches{0};
std::atomic<uint64_t> g_avx2_intersections{0};
std::atomic<uint64_t> g_scalar_intersections{0};

inline bool is_word_char(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_';
}

inline uint8_t to_lower_ascii(char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<uint8_t>(c - 'A' + 'a');
    }
    return static_cast<uint8_t>(c);
}

uint64_t fnv1a_64(const void* data, size_t len) noexcept {
    const auto* bytes = static_cast<const uint8_t*>(data);
    uint64_t h = FNV64_OFFSET;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(bytes[i]);
        h *= FNV64_PRIME;
    }
    return h;
}

uint32_t count_tokens(std::string_view text) noexcept {
    uint32_t tokens = 0;
    bool in_tok = false;
    for (char c : text) {
        if (is_word_char(c) && !in_tok) {
            ++tokens;
            in_tok = true;
        } else if (!is_word_char(c)) {
            in_tok = false;
        }
    }
    return tokens > 0 ? tokens : 1u;
}

template <typename Fn>
void for_each_token_trigram(std::string_view text, Fn&& fn) {
    size_t i = 0;
    while (i < text.size()) {
        while (i < text.size() && !is_word_char(text[i])) {
            ++i;
        }
        const size_t start = i;
        while (i < text.size() && is_word_char(text[i])) {
            ++i;
        }
        const size_t len = i - start;
        if (len >= 3) {
            for (size_t k = start; k + 2 < i; ++k) {
                const uint32_t tri =
                    (static_cast<uint32_t>(to_lower_ascii(text[k])) << 16) |
                    (static_cast<uint32_t>(to_lower_ascii(text[k + 1])) << 8) |
                    static_cast<uint32_t>(to_lower_ascii(text[k + 2]));
                fn(tri);
            }
        }
    }
}

} // namespace

const char* highest_quarantine_reason(uint32_t mask) noexcept {
    if (mask & QUARANTINE_BLOCKLIST)    return "BLOCKLIST";
    if (mask & QUARANTINE_PII)          return "PII";
    if (mask & QUARANTINE_EVAL_OVERLAP) return "EVAL_OVERLAP";
    if (mask & QUARANTINE_POISON)       return "POISON";
    if (mask & QUARANTINE_ROBOTS)       return "ROBOTS";
    return "NONE";
}

std::vector<uint32_t> extract_trigrams(std::string_view text, uint32_t max_trigrams) {
    std::vector<uint32_t> out;
    if (text.size() < 3 || max_trigrams == 0) {
        return out;
    }
    out.reserve(std::min<size_t>(text.size(), max_trigrams));

    for_each_token_trigram(text, [&](uint32_t tri) {
        /* Insertion-sorted deduplicated trigram list */
        auto it = std::lower_bound(out.begin(), out.end(), tri);
        if (it != out.end() && *it == tri) {
            return;
        }
        if (out.size() >= max_trigrams) {
            return;
        }
        out.insert(it, tri);
    });
    return out;
}

size_t intersect_sorted_scalar(const uint32_t* a, size_t na,
                               const uint32_t* b, size_t nb,
                               uint32_t* out) noexcept {
    if (!a || !b || !out || na == 0 || nb == 0) {
        return 0;
    }
    g_scalar_intersections.fetch_add(1, std::memory_order_relaxed);
    size_t ia = 0;
    size_t ib = 0;
    size_t cnt = 0;
    while (ia < na && ib < nb) {
        if (a[ia] < b[ib]) {
            ++ia;
        } else if (b[ib] < a[ia]) {
            ++ib;
        } else {
            out[cnt++] = a[ia];
            ++ia;
            ++ib;
        }
    }
    return cnt;
}

CYBER_WEBL_AVX2 size_t intersect_sorted_avx2(const uint32_t* a, size_t na,
                             const uint32_t* b, size_t nb,
                             uint32_t* out) noexcept {
    if (!a || !b || !out || na == 0 || nb == 0) {
        return 0;
    }
    if (!cyber::cognitive::avx2_attested()) {
        return intersect_sorted_scalar(a, na, b, nb, out);
    }
    g_avx2_intersections.fetch_add(1, std::memory_order_relaxed);
    if (na > nb) {
        std::swap(a, b);
        std::swap(na, nb);
    }

    size_t ia = 0;
    size_t ib = 0;
    size_t cnt = 0;

    /* 8-wide AVX2 merge-path intersection */
    while (ia < na && ib + 8 <= nb) {
        const uint32_t va = a[ia];
        const uint32_t vb_last = b[ib + 7];
        if (va > vb_last) {
            ib += 8;
            continue;
        }
        const uint32_t vb_first = b[ib];
        if (va < vb_first) {
            ++ia;
            continue;
        }
        const __m256i v_a = _mm256_set1_epi32(static_cast<int>(va));
        const __m256i v_b = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(b + ib));
        const __m256i cmp = _mm256_cmpeq_epi32(v_a, v_b);
        if (_mm256_movemask_epi8(cmp) != 0) {
            out[cnt++] = va;
        }
        ++ia;
    }

    /* Scalar tail parity */
    while (ia < na && ib < nb) {
        if (a[ia] < b[ib]) {
            ++ia;
        } else if (b[ib] < a[ia]) {
            ++ib;
        } else {
            out[cnt++] = a[ia];
            ++ia;
            ++ib;
        }
    }
    return cnt;
}

int64_t fixed_ln_q20(uint64_t x_q20) noexcept {
    if (x_q20 == 0) {
        return -(16LL << WEBL_Q20_SHIFT);
    }
    /* ln(2) in Q20 = 0.6931471805599453 * 1048576 = 726817 */
    constexpr int64_t LN2_Q20 = 726817LL;

    int k = 0;
    uint64_t m = x_q20;
    while (m >= (2ULL << WEBL_Q20_SHIFT)) {
        m >>= 1;
        ++k;
    }
    while (m < (1ULL << WEBL_Q20_SHIFT)) {
        m <<= 1;
        --k;
    }

    /* z = (m - 1) / (m + 1) in Q20; ln(m) = 2 * (z + z^3/3 + z^5/5 + z^7/7 + z^9/9) */
    const __int128 num = static_cast<__int128>(m - WEBL_Q20_ONE) << WEBL_Q20_SHIFT;
    const __int128 den = static_cast<__int128>(m + WEBL_Q20_ONE);
    const __int128 z   = num / den;
    const __int128 z2  = (z * z) >> WEBL_Q20_SHIFT;

    __int128 term = z;
    __int128 sum  = term;
    for (int d = 3; d <= 9; d += 2) {
        term = (term * z2) >> WEBL_Q20_SHIFT;
        sum += term / d;
    }
    return static_cast<int64_t>(k) * LN2_Q20 + static_cast<int64_t>(sum << 1);
}

int64_t bm25_term_score_q20(uint32_t tf, uint32_t df, uint32_t n_docs,
                            uint32_t doc_len, uint32_t avg_doc_len) noexcept {
    if (tf == 0 || df == 0 || n_docs == 0) {
        return 0;
    }
    /* k1 ~ 2.2 (2306867 in Q20), b ~ 0.3 (314573 in Q20) */
    constexpr int64_t K1_Q20 = 2306867LL;
    constexpr int64_t B_Q20  = 314573LL;

    /* IDF = ln(1 + (N - df + 0.5) / (df + 0.5)) */
    const uint64_t n_minus_df_num = (n_docs > df) ? (2ULL * (n_docs - df) + 1ULL) : 1ULL;
    const uint64_t df_den         = 2ULL * df + 1ULL;
    const uint64_t ratio_q20      = static_cast<uint64_t>(
        (static_cast<__int128>(n_minus_df_num) << WEBL_Q20_SHIFT) / df_den);
    const int64_t idf_q20 = fixed_ln_q20(static_cast<uint64_t>(WEBL_Q20_ONE) + ratio_q20);

    const uint64_t safe_avg = avg_doc_len > 0 ? avg_doc_len : 1u;
    const int64_t dl_ratio_q20 = static_cast<int64_t>(
        (static_cast<__int128>(doc_len) << WEBL_Q20_SHIFT) / safe_avg);

    /* norm = 1 - b + b * (dl / avgdl) */
    const int64_t norm_q20 = (WEBL_Q20_ONE - B_Q20) +
        static_cast<int64_t>((static_cast<__int128>(B_Q20) * dl_ratio_q20) >> WEBL_Q20_SHIFT);

    const int64_t tf_q20 = static_cast<int64_t>(tf) << WEBL_Q20_SHIFT;
    const __int128 num = static_cast<__int128>(tf_q20) * (K1_Q20 + WEBL_Q20_ONE);
    const __int128 den = static_cast<__int128>(tf_q20) +
        ((static_cast<__int128>(K1_Q20) * norm_q20) >> WEBL_Q20_SHIFT);
    if (den <= 0) {
        return 0;
    }
    const int64_t tf_part_q20 = static_cast<int64_t>(num / den);
    return static_cast<int64_t>((static_cast<__int128>(idf_q20) * tf_part_q20) >> WEBL_Q20_SHIFT);
}

std::array<uint64_t, 4> fnv1a_4way_snapshot(const void* data, size_t len) noexcept {
    std::array<uint64_t, 4> lanes = {
        FNV64_OFFSET ^ 0x01ULL,
        FNV64_OFFSET ^ 0x23ULL,
        FNV64_OFFSET ^ 0x45ULL,
        FNV64_OFFSET ^ 0x67ULL
    };
    const auto* bytes = static_cast<const uint8_t*>(data);
    for (size_t i = 0; i < len; ++i) {
        uint64_t& lane = lanes[i & 3u];
        lane ^= static_cast<uint64_t>(bytes[i]);
        lane *= FNV64_PRIME;
    }
    return lanes;
}

void WeblIndex::remove_doc_from_postings(uint32_t doc_idx) {
    if (doc_idx >= docs_.size()) {
        return;
    }
    for (uint32_t tri : docs_[doc_idx].trigrams) {
        auto it = std::lower_bound(postings_.begin(), postings_.end(), tri,
            [](const PostingList& pl, uint32_t key) { return pl.trigram < key; });
        if (it == postings_.end() || it->trigram != tri) {
            continue;
        }
        auto& vec = it->doc_indices;
        auto dit = std::lower_bound(vec.begin(), vec.end(), doc_idx);
        if (dit != vec.end() && *dit == doc_idx) {
            const size_t pos = static_cast<size_t>(dit - vec.begin());
            const size_t tail_count = vec.size() - pos - 1;
            if (tail_count > 0) {
                std::memmove(vec.data() + pos, vec.data() + pos + 1, tail_count * sizeof(uint32_t));
            }
            vec.pop_back();
        }
    }
}

void WeblIndex::insert_doc_into_postings(uint32_t doc_idx) {
    for (uint32_t tri : docs_[doc_idx].trigrams) {
        auto it = std::lower_bound(postings_.begin(), postings_.end(), tri,
            [](const PostingList& pl, uint32_t key) { return pl.trigram < key; });
        if (it == postings_.end() || it->trigram != tri) {
            PostingList pl;
            pl.trigram = tri;
            pl.doc_indices.push_back(doc_idx);
            postings_.insert(it, std::move(pl));
        } else {
            auto& vec = it->doc_indices;
            auto dit = std::lower_bound(vec.begin(), vec.end(), doc_idx);
            if (dit == vec.end() || *dit != doc_idx) {
                vec.insert(dit, doc_idx);
            }
        }
    }
}

const std::vector<uint32_t>* WeblIndex::find_postings(uint32_t trigram) const noexcept {
    auto it = std::lower_bound(postings_.begin(), postings_.end(), trigram,
        [](const PostingList& pl, uint32_t key) { return pl.trigram < key; });
    if (it != postings_.end() && it->trigram == trigram) {
        return &it->doc_indices;
    }
    return nullptr;
}

uint32_t WeblIndex::upsert(uint64_t doc_id,
                           std::string_view uri,
                           std::string_view title,
                           std::string_view text,
                           uint32_t quarantine_mask) {
    return upsert_with_provenance(doc_id, uri, title, text, SearchProvenance{}, quarantine_mask);
}

uint32_t WeblIndex::upsert_with_provenance(uint64_t doc_id,
                                           std::string_view uri,
                                           std::string_view title,
                                           std::string_view text,
                                           const SearchProvenance& provenance,
                                           uint32_t quarantine_mask) {
    ++lru_clock_;
    uint32_t slot = static_cast<uint32_t>(docs_.size());
    bool found = false;

    for (uint32_t i = 0; i < docs_.size(); ++i) {
        if (docs_[i].doc_id == doc_id) {
            slot = i;
            found = true;
            break;
        }
    }

    if (found) {
        remove_doc_from_postings(slot);
    } else if (docs_.size() >= WEBL_MAX_DOCS) {
        /* Evict LRU document slot */
        uint32_t victim = 0;
        uint64_t min_tick = docs_[0].lru_tick;
        for (uint32_t i = 1; i < docs_.size(); ++i) {
            if (docs_[i].lru_tick < min_tick) {
                min_tick = docs_[i].lru_tick;
                victim = i;
            }
        }
        remove_doc_from_postings(victim);
        slot = victim;
        ++evictions_;
    } else {
        docs_.emplace_back();
    }

    DocEntry& d = docs_[slot];
    d.doc_idx = slot;
    d.doc_id = doc_id;
    d.content_sha = fnv1a_64(text.data(), text.size());
    d.lru_tick = lru_clock_;
    d.length_tokens = count_tokens(text);
    d.quarantine_mask = quarantine_mask;
    d.uri = std::string(uri);
    d.title = std::string(title);
    d.provenance = provenance;
    d.trigrams = extract_trigrams(text, WEBL_MAX_TRIGRAMS_PER_DOC);

    /* Compute per-trigram frequency inside document for BM25 */
    d.trigram_tf.assign(d.trigrams.size(), 0u);
    if (!d.trigrams.empty()) {
        for_each_token_trigram(text, [&](uint32_t tri) {
            auto it = std::lower_bound(d.trigrams.begin(), d.trigrams.end(), tri);
            if (it != d.trigrams.end() && *it == tri) {
                ++d.trigram_tf[static_cast<size_t>(it - d.trigrams.begin())];
            }
        });
    }

    insert_doc_into_postings(slot);
    return slot;
}

bool WeblIndex::set_quarantine(uint64_t doc_id, uint32_t mask) noexcept {
    for (auto& d : docs_) {
        if (d.doc_id == doc_id) {
            d.quarantine_mask = mask;
            return true;
        }
    }
    return false;
}

uint32_t WeblIndex::get_quarantine(uint64_t doc_id) const noexcept {
    for (const auto& d : docs_) {
        if (d.doc_id == doc_id) {
            return d.quarantine_mask;
        }
    }
    return QUARANTINE_NONE;
}

SearchProvenance WeblIndex::get_provenance(uint64_t doc_id) const noexcept {
    for (const auto& d : docs_) {
        if (d.doc_id == doc_id) {
            return d.provenance;
        }
    }
    return SearchProvenance{};
}

/* ----------------------------------------------------------------------------
 * Plan 08 §1.3/§1.4: rights-first ingest gate + per-result provenance
 * -------------------------------------------------------------------------- */

std::string check_search_provenance(const SearchProvenance& p, bool /*serving*/) noexcept {
    if (p.repo_uid.empty() || p.generation.empty() || p.file.empty() ||
        p.symbol_uid.empty() || p.rights_class.empty()) {
        return "NODATA:no-provenance";
    }
    const std::string& r = p.rights_class;
    if (r == "UnknownQuarantine" || r == "quarantine" || r == "Quarantine") {
        return "RED:RIGHTS_UNKNOWN";
    }
    if (r == "NODATA:rights-unknown" || r == "rights-unknown") {
        return "NODATA:rights-unknown";
    }
    if (r == "OwnerAuthorized" || r == "Permissive" || r == "OperatorOwned" ||
        r == "owner-owned" || r == "owner_authorized" || r == "permissive" ||
        r == "local_research" || r == "operator_owned") {
        return "";
    }
    return "NODATA:rights-unknown";
}

RightsIngestGate gate_rights_for_ingest(std::string_view rights_class) {
    RightsIngestGate gate;
    if (rights_class.empty() || rights_class == "NODATA:rights-unknown" ||
        rights_class == "rights-unknown") {
        gate.indexed = false;
        gate.metadata_only = true;
        gate.code = "NODATA:rights-unknown";
        gate.detail = "rights sidecar absent or unknown; never an implicit permission";
        return gate;
    }
    if (rights_class == "UnknownQuarantine" || rights_class == "quarantine" ||
        rights_class == "Quarantine" || rights_class == "NODATA:rights-unknown") {
        gate.indexed = false;
        gate.metadata_only = true;
        gate.code = "RED:RIGHTS_UNKNOWN";
        gate.detail = "UnknownQuarantine material is metadata-only; ingest refused";
        return gate;
    }
    if (rights_class == "OwnerAuthorized" || rights_class == "Permissive" ||
        rights_class == "OperatorOwned" || rights_class == "owner-owned" ||
        rights_class == "owner_authorized" || rights_class == "permissive" ||
        rights_class == "local_research" || rights_class == "operator_owned") {
        gate.indexed = true;
        gate.code = "OK";
        gate.detail = "rights class permits local index";
        return gate;
    }
    gate.indexed = false;
    gate.metadata_only = true;
    gate.code = "NODATA:rights-unknown";
    gate.detail = "unrecognised rights class: " + std::string(rights_class);
    return gate;
}

RightsIngestGate index_document_with_rights(WeblIndex& index,
                                            uint64_t doc_id,
                                            std::string_view uri,
                                            std::string_view title,
                                            std::string_view text,
                                            const SearchProvenance& provenance,
                                            uint32_t quarantine_mask) {
    if (provenance.repo_uid.empty() || provenance.generation.empty() ||
        provenance.file.empty() || provenance.symbol_uid.empty() ||
        provenance.rights_class.empty()) {
        RightsIngestGate gate;
        gate.indexed = false;
        gate.metadata_only = false;
        gate.code = "NODATA:no-provenance";
        gate.detail = "result omitted repo_uid/generation/file/symbol_uid/rights_class";
        return gate;
    }
    RightsIngestGate gate = gate_rights_for_ingest(provenance.rights_class);
    if (!gate.indexed) return gate;
    if (quarantine_mask != QUARANTINE_NONE) {
        gate.indexed = false;
        gate.metadata_only = true;
        gate.code = "RED:RIGHTS_UNKNOWN";
        gate.detail = "quarantine flag " + std::string(highest_quarantine_reason(quarantine_mask)) +
                      " blocks ingest";
        return gate;
    }
    index.upsert_with_provenance(doc_id, uri, title, text, provenance, quarantine_mask);
    gate.indexed = true;
    gate.metadata_only = false;
    gate.code = "OK";
    gate.detail = "indexed with complete provenance";
    return gate;
}

SearchProvenance webl_document_provenance(const WeblIndex& index, uint64_t doc_id) {
    return index.get_provenance(doc_id);
}

std::vector<WeblHit> WeblIndex::search(std::string_view query,
                                       size_t top_k,
                                       bool use_avx2) const {
    g_index_searches.fetch_add(1, std::memory_order_relaxed);
    std::vector<WeblHit> hits;
    if (docs_.empty() || top_k == 0) {
        return hits;
    }

    const std::vector<uint32_t> qtris = extract_trigrams(query, WEBL_MAX_TRIGRAMS_PER_DOC);
    if (qtris.empty()) {
        return hits;
    }

    /* Gather non-empty posting lists sorted by ascending length for fast merge intersection */
    struct TermRef {
        uint32_t trigram;
        const std::vector<uint32_t>* plist;
    };
    std::vector<TermRef> refs;
    refs.reserve(qtris.size());
    for (uint32_t t : qtris) {
        const auto* pl = find_postings(t);
        if (!pl || pl->empty()) {
            return hits;
        }
        refs.push_back(TermRef{t, pl});
    }
    std::sort(refs.begin(), refs.end(), [](const TermRef& a, const TermRef& b) {
        return a.plist->size() < b.plist->size();
    });

    std::vector<uint32_t> candidates = *refs[0].plist;
    std::vector<uint32_t> next_buf;
    const bool use_avx2_path = use_avx2 && cyber::cognitive::avx2_attested();
    for (size_t i = 1; i < refs.size() && !candidates.empty(); ++i) {
        const auto& pl = *refs[i].plist;
        next_buf.resize(std::min(candidates.size(), pl.size()));
        const size_t n = use_avx2_path
            ? intersect_sorted_avx2(candidates.data(), candidates.size(), pl.data(), pl.size(), next_buf.data())
            : intersect_sorted_scalar(candidates.data(), candidates.size(), pl.data(), pl.size(), next_buf.data());
        next_buf.resize(n);
        candidates.swap(next_buf);
    }

    if (candidates.empty()) {
        return hits;
    }

    uint64_t total_len = 0;
    for (const auto& d : docs_) {
        total_len += d.length_tokens;
    }
    const uint32_t avg_len = static_cast<uint32_t>(std::max<uint64_t>(1, total_len / docs_.size()));
    const uint32_t n_docs = static_cast<uint32_t>(docs_.size());

    /* Deterministic total order: score DESC -> doc_id ASC -> content_sha ASC.
     * doc_id (not the insertion slot doc_idx) is the tie-break key so the
     * top-k ordering is invariant to the order documents were upserted. */
    const auto better = [](const WeblHit& a, const WeblHit& b) noexcept {
        if (a.score_q20 != b.score_q20) return a.score_q20 > b.score_q20;
        if (a.doc_id != b.doc_id)       return a.doc_id < b.doc_id;
        return a.content_sha < b.content_sha;
    };
    /* Bounded top-k selection: scores are produced one candidate at a time and
     * kept in a k-element heap, so the retained result buffer is O(k) and no
     * sorted vector of every scored candidate is ever materialized. */
    const size_t keep = std::min(top_k, candidates.size());
    hits.reserve(keep);
    for (uint32_t idx : candidates) {
        const DocEntry& d = docs_[idx];
        if (d.quarantine_mask != QUARANTINE_NONE) {
            continue;
        }
        int64_t total_score = 0;
        for (const auto& tr : refs) {
            uint32_t tf = 1;
            auto it = std::lower_bound(d.trigrams.begin(), d.trigrams.end(), tr.trigram);
            if (it != d.trigrams.end() && *it == tr.trigram) {
                tf = d.trigram_tf[static_cast<size_t>(it - d.trigrams.begin())];
            }
            total_score += bm25_term_score_q20(
                tf,
                static_cast<uint32_t>(tr.plist->size()),
                n_docs,
                d.length_tokens,
                avg_len);
        }
        const WeblHit h{
            d.doc_idx,
            d.doc_id,
            d.content_sha,
            total_score,
            static_cast<uint32_t>(refs.size())
        };
        if (hits.size() < keep) {
            hits.push_back(h);
            std::push_heap(hits.begin(), hits.end(), better);
        } else if (!hits.empty() && better(h, hits.front())) {
            std::pop_heap(hits.begin(), hits.end(), better);
            hits.back() = h;
            std::push_heap(hits.begin(), hits.end(), better);
        }
    }
    /* Only k elements remain; sort them into final rank order. */
    std::sort(hits.begin(), hits.end(), better);
    return hits;
}

std::vector<WebDoc> rank_documents(std::string_view query,
                                  const std::vector<WebDoc>& docs,
                                  size_t max_results,
                                  bool use_avx2) {
    g_rank_queries.fetch_add(1, std::memory_order_relaxed);
    std::vector<WebDoc> out;
    if (docs.empty() || max_results == 0) {
        return out;
    }

    WeblIndex index;
    std::vector<size_t> slot_to_doc;
    slot_to_doc.reserve(docs.size());
    for (size_t i = 0; i < docs.size(); ++i) {
        const std::string text = docs[i].title + " " + docs[i].snippet;
        const uint32_t slot = index.upsert(
            static_cast<uint64_t>(i + 1),
            docs[i].url,
            docs[i].title,
            text,
            docs[i].quarantine_mask);
        if (slot >= slot_to_doc.size()) {
            slot_to_doc.resize(static_cast<size_t>(slot) + 1, 0u);
        }
        slot_to_doc[slot] = i;
    }

    const std::vector<WeblHit> hits = index.search(query, max_results, use_avx2);
    out.reserve(hits.size());
    for (const WeblHit& h : hits) {
        if (static_cast<size_t>(h.doc_idx) >= slot_to_doc.size()) {
            continue;
        }
        WebDoc d = docs[slot_to_doc[h.doc_idx]];
        d.score_q20 = h.score_q20;
        out.push_back(std::move(d));
    }
    return out;
}

std::array<uint64_t, 4> WeblIndex::snapshot_sha() const noexcept {
    std::vector<uint64_t> digest_words;
    digest_words.reserve(docs_.size() * 3 + 1);
    digest_words.push_back(docs_.size());
    for (const auto& d : docs_) {
        digest_words.push_back(d.doc_id);
        digest_words.push_back(d.content_sha);
        digest_words.push_back(static_cast<uint64_t>(d.quarantine_mask));
    }
    return fnv1a_4way_snapshot(digest_words.data(), digest_words.size() * sizeof(uint64_t));
}

WebSearchKernelCounters web_search_kernel_counters() noexcept {
    WebSearchKernelCounters c;
    c.rank_queries = g_rank_queries.load(std::memory_order_relaxed);
    c.index_searches = g_index_searches.load(std::memory_order_relaxed);
    c.avx2_intersections = g_avx2_intersections.load(std::memory_order_relaxed);
    c.scalar_intersections = g_scalar_intersections.load(std::memory_order_relaxed);
    return c;
}

void reset_web_search_kernel_counters() noexcept {
    g_rank_queries.store(0, std::memory_order_relaxed);
    g_index_searches.store(0, std::memory_order_relaxed);
    g_avx2_intersections.store(0, std::memory_order_relaxed);
    g_scalar_intersections.store(0, std::memory_order_relaxed);
}

namespace {

void append_canonical(std::string& out, std::string_view v) {
    out += std::to_string(v.size());
    out.push_back(':');
    out.append(v);
    out.push_back(';');
}

std::string ranking_digest(const std::vector<WebDoc>& docs) {
    std::string canon;
    append_canonical(canon, "webl-production-ranking-v1");
    for (const WebDoc& d : docs) {
        append_canonical(canon, "doc");
        append_canonical(canon, d.title);
        append_canonical(canon, d.url);
        append_canonical(canon, std::to_string(d.score_q20));
        append_canonical(canon, d.provenance.repo_uid);
        append_canonical(canon, d.provenance.generation);
        append_canonical(canon, d.provenance.file);
        append_canonical(canon, d.provenance.symbol_uid);
        append_canonical(canon, d.provenance.rights_class);
        append_canonical(canon, std::to_string(d.quarantine_mask));
    }
    return cyber::core::sha256_hex(canon);
}

bool same_ranking(const std::vector<WebDoc>& a, const std::vector<WebDoc>& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (a[i].url != b[i].url || a[i].score_q20 != b[i].score_q20 ||
            a[i].quarantine_mask != b[i].quarantine_mask ||
            a[i].provenance.repo_uid != b[i].provenance.repo_uid ||
            a[i].provenance.generation != b[i].provenance.generation ||
            a[i].provenance.file != b[i].provenance.file ||
            a[i].provenance.symbol_uid != b[i].provenance.symbol_uid ||
            a[i].provenance.rights_class != b[i].provenance.rights_class) {
            return false;
        }
    }
    return true;
}

void push_unique(std::vector<std::string>& v, const std::string& s) {
    if (s.empty()) return;
    if (std::find(v.begin(), v.end(), s) == v.end()) v.push_back(s);
}

} // namespace

WebSearchRunResult run_web_search_production(std::string_view query,
                                             const std::vector<WebDoc>& candidates,
                                             size_t max_results) {
    WebSearchRunResult out;
    out.avx2_attested = cyber::cognitive::avx2_attested();
    if (candidates.empty()) {
        out.code = "NODATA:no-fixture";
        out.nodata.push_back(out.code);
        return out;
    }

    WeblIndex index;
    std::vector<WebDoc> accepted;
    accepted.reserve(candidates.size());
    uint64_t doc_id = 1;
    for (const WebDoc& d : candidates) {
        const RightsIngestGate gate = index_document_with_rights(
            index, doc_id++, d.url, d.title, d.title + " " + d.snippet,
            d.provenance, d.quarantine_mask);
        if (gate.indexed) {
            accepted.push_back(d);
        } else {
            push_unique(out.nodata, gate.code);
        }
    }
    if (accepted.empty()) {
        out.code = "NODATA:no-results";
        for (const std::string& n : out.nodata) {
            if (n.rfind("RED:", 0) == 0) {
                out.code = n;
                break;
            }
        }
        if (!out.nodata.empty() && out.code == "NODATA:no-results") {
            out.code = out.nodata.front();
        }
        if (std::find(out.nodata.begin(), out.nodata.end(), out.code) == out.nodata.end()) {
            out.nodata.push_back(out.code);
        }
        return out;
    }

    const std::vector<WebDoc> avx2 = rank_documents(query, accepted, max_results, true);
    const std::vector<WebDoc> scalar = rank_documents(query, accepted, max_results, false);
    out.avx2_scalar_parity = same_ranking(avx2, scalar);
    out.docs = avx2;
    if (out.docs.empty()) {
        out.code = "NODATA:no-results";
        push_unique(out.nodata, out.code);
        return out;
    }
    out.ok = true;
    out.code = "OK";
    out.ranking_sha256 = ranking_digest(out.docs);
    return out;
}

} // namespace cyber::net_search
