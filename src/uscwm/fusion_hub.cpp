// P7 - Fusion Hub (Plan 31 §4.3 P7, Appendix J.3, REQ-31-22).
//
// One accumulator keyed by (entity, feeder). A duplicate signal updates the
// existing record in place: the hash lookup is O(1) average and the store never
// grows on duplicates. Conflicts are first-class: every entity carrying both a
// supporting and a refuting feeder emits explicit CONTRADICT edges, so a
// conflict is preserved as an edge instead of being averaged into a neutral
// score and forgotten.
//
// The Q16 evidence sum has an AVX2 path (_mm256_madd_epi16 over sign-masked
// int16 weights) and an always-available scalar parity oracle.

#include "cyber/community_drift.hpp"

#include <algorithm>
#include <cmath>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#define CYBER_FUSION_X86 1
#if defined(__GNUC__) || defined(__clang__)
#define CYBER_FUSION_AVX2 __attribute__((target("avx2")))
#else
#define CYBER_FUSION_AVX2
#endif
#endif

namespace cyber::uscwm {
namespace {

FusionQ16 finish_q16(int32_t pos, int32_t neg) noexcept {
    FusionQ16 r{};
    r.pos_weight = pos;
    r.neg_weight = neg;
    const int64_t total = static_cast<int64_t>(pos) + static_cast<int64_t>(neg);
    r.q16_score = total > 0
                      ? static_cast<int32_t>((static_cast<int64_t>(pos) - neg) *
                                             65535 / total)
                      : 0;
    r.contradiction = pos > 0 && neg > 0;
    return r;
}

#ifdef CYBER_FUSION_X86
CYBER_FUSION_AVX2 int32_t hsum_epi32(__m256i v) noexcept {
    __m128i lo = _mm256_castsi256_si128(v);
    __m128i hi = _mm256_extracti128_si256(v, 1);
    __m128i s = _mm_add_epi32(lo, hi);
    s = _mm_hadd_epi32(s, s);
    s = _mm_hadd_epi32(s, s);
    return _mm_cvtsi128_si32(s);
}

CYBER_FUSION_AVX2 FusionQ16 accumulate_q16_avx2(const int16_t* precision_q16,
                                               const int8_t* polarity,
                                               size_t n) noexcept {
    __m256i acc_pos = _mm256_setzero_si256();
    __m256i acc_neg = _mm256_setzero_si256();
    const __m256i zero = _mm256_setzero_si256();
    const __m256i ones = _mm256_set1_epi16(1);
    size_t i = 0;
    for (; i + 16 <= n; i += 16) {
        const __m256i p =
            _mm256_loadu_si256(reinterpret_cast<const __m256i*>(precision_q16 + i));
        const __m128i pol8 =
            _mm_loadu_si128(reinterpret_cast<const __m128i*>(polarity + i));
        const __m256i pol = _mm256_cvtepi8_epi16(pol8);
        const __m256i pos_mask = _mm256_cmpgt_epi16(pol, zero);
        const __m256i neg_mask = _mm256_cmpgt_epi16(zero, pol);
        acc_pos = _mm256_add_epi32(
            acc_pos, _mm256_madd_epi16(_mm256_and_si256(p, pos_mask), ones));
        acc_neg = _mm256_add_epi32(
            acc_neg, _mm256_madd_epi16(_mm256_and_si256(p, neg_mask), ones));
    }
    int32_t pos = hsum_epi32(acc_pos);
    int32_t neg = hsum_epi32(acc_neg);
    for (; i < n; ++i) {
        if (polarity[i] > 0) pos += precision_q16[i];
        else if (polarity[i] < 0) neg += precision_q16[i];
    }
    return finish_q16(pos, neg);
}
#endif

} // namespace

FusionQ16 accumulate_evidence_q16_scalar(const int16_t* precision_q16,
                                        const int8_t* polarity,
                                        size_t n) noexcept {
    int32_t pos = 0;
    int32_t neg = 0;
    for (size_t i = 0; i < n; ++i) {
        if (polarity[i] > 0) pos += precision_q16[i];
        else if (polarity[i] < 0) neg += precision_q16[i];
    }
    return finish_q16(pos, neg);
}

FusionQ16 accumulate_evidence_q16(const int16_t* precision_q16,
                                  const int8_t* polarity, size_t n) noexcept {
    if (precision_q16 == nullptr || polarity == nullptr || n == 0) {
        return FusionQ16{};
    }
#ifdef CYBER_FUSION_X86
    if (__builtin_cpu_supports("avx2")) {
        return accumulate_q16_avx2(precision_q16, polarity, n);
    }
#endif
    return accumulate_evidence_q16_scalar(precision_q16, polarity, n);
}

FusionHub::FusionHub(size_t feeder_capacity) : feeder_capacity_(feeder_capacity) {
    records_.reserve(feeder_capacity_);
}

std::string FusionHub::make_key(const std::string& entity,
                               const std::string& feeder) {
    std::string key;
    key.reserve(entity.size() + feeder.size() + 1);
    key.append(entity);
    key.push_back('\x1f');
    key.append(feeder);
    return key;
}

void FusionHub::add_signal(const FusionSignal& signal) {
    if (signal.entity_id.empty() || signal.feeder_id.empty()) return;
    const double precision = std::min(1.0, std::max(0.0, signal.feeder_precision));
    const int8_t polarity = signal.polarity >= 0 ? int8_t{1} : int8_t{-1};
    const std::string key = make_key(signal.entity_id, signal.feeder_id);

    const auto found = key_to_record_.find(key);
    if (found != key_to_record_.end()) {
        // O(1) finding dedup: update the existing record, never append.
        Record& record = records_[found->second];
        record.precision = precision;
        record.polarity = polarity;
        ++dedup_hits_;
        return;
    }

    uint32_t slot = 0;
    const auto entity = entity_to_slot_.find(signal.entity_id);
    if (entity != entity_to_slot_.end()) {
        slot = entity->second;
    } else {
        slot = static_cast<uint32_t>(entities_.size());
        entities_.push_back(EntitySlot{signal.entity_id, {}});
        entity_to_slot_.emplace(signal.entity_id, slot);
    }
    const uint32_t record_id = static_cast<uint32_t>(records_.size());
    records_.push_back(Record{signal.entity_id, signal.feeder_id, precision,
                              polarity, slot});
    entities_[slot].record_ids.push_back(record_id);
    key_to_record_.emplace(key, record_id);
}

FusedEntityVerdict FusionHub::verdict(const std::string& entity_id) const {
    FusedEntityVerdict v{};
    const auto it = entity_to_slot_.find(entity_id);
    if (it == entity_to_slot_.end()) return v;
    double pos = 0.0;
    double neg = 0.0;
    for (uint32_t id : entities_[it->second].record_ids) {
        const Record& r = records_[id];
        if (r.polarity > 0) {
            pos += r.precision;
            ++v.supporting;
        } else if (r.polarity < 0) {
            neg += r.precision;
            ++v.refuting;
        }
    }
    const double total = pos + neg;
    v.weighted_score = total > 0.0 ? (pos - neg) / total : 0.0;
    v.has_contradiction = pos > 0.0 && neg > 0.0;
    return v;
}

std::vector<FusionEdge> FusionHub::edges() const {
    std::vector<FusionEdge> out;
    for (const EntitySlot& slot : entities_) {
        std::vector<const Record*> pos;
        std::vector<const Record*> neg;
        for (uint32_t id : slot.record_ids) {
            const Record& r = records_[id];
            if (r.polarity > 0) {
                pos.push_back(&r);
                out.push_back(FusionEdge{slot.entity_id, FusionEdgeKind::Supports,
                                         r.feeder_id, {}, r.precision});
            } else if (r.polarity < 0) {
                neg.push_back(&r);
                out.push_back(FusionEdge{slot.entity_id, FusionEdgeKind::Refutes,
                                         r.feeder_id, {}, r.precision});
            }
        }
        // Conflict-as-edge: every opposing feeder pair is preserved, never
        // silently dropped.
        for (const Record* p : pos) {
            for (const Record* q : neg) {
                out.push_back(FusionEdge{slot.entity_id,
                                         FusionEdgeKind::Contradicts,
                                         p->feeder_id, q->feeder_id,
                                         p->precision * q->precision});
            }
        }
    }
    std::sort(out.begin(), out.end(), [](const FusionEdge& a, const FusionEdge& b) {
        if (a.entity_id != b.entity_id) return a.entity_id < b.entity_id;
        if (a.kind != b.kind) return a.kind < b.kind;
        if (a.from_feeder != b.from_feeder) return a.from_feeder < b.from_feeder;
        return a.to_feeder < b.to_feeder;
    });
    return out;
}

size_t FusionHub::contradiction_count() const {
    size_t count = 0;
    for (const EntitySlot& slot : entities_) {
        bool pos = false;
        bool neg = false;
        for (uint32_t id : slot.record_ids) {
            if (records_[id].polarity > 0) pos = true;
            if (records_[id].polarity < 0) neg = true;
        }
        if (pos && neg) ++count;
    }
    return count;
}

} // namespace cyber::uscwm
