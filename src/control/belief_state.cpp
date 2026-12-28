#include "cyber/belief_state.hpp"

#include "cyber/conformal_q32.hpp"
#include "cyber/core.hpp"
#include "cyber/frontier_dm_vne.hpp"

#include <algorithm>
#include <cctype>
#include <utility>

namespace cyber::control::belief {

namespace {

constexpr const char* kEntrySchema = "cyber.belief_state.entry.v1";

std::string genesis_hash() { return std::string(64, '0'); }

bool ieq(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        const auto ca = static_cast<unsigned char>(a[i]);
        const auto cb = static_cast<unsigned char>(b[i]);
        if (std::tolower(ca) != std::tolower(cb)) return false;
    }
    return true;
}

bool id_char_ok(char c) noexcept {
    const auto u = static_cast<unsigned char>(c);
    return std::isalnum(u) != 0 || c == '-' || c == '_' || c == '.' || c == ':' || c == '/';
}

bool valid_clause_id(std::string_view id) noexcept {
    if (id.empty() || id.size() > BeliefState::kMaxClauseIdChars) return false;
    for (const char c : id) {
        if (!id_char_ok(c)) return false;
    }
    return true;
}

/* Typed evidence sufficiency per target state. This is the justification
 * half of the surprise gate: a flip is admitted only when the cited
 * evidence kind matches what the target state demands. */
bool evidence_sufficient(const BeliefProposal& p) noexcept {
    const bool has_ref = !p.evidence_ref.empty();
    switch (p.target) {
        case ClauseState::Verified:
        case ClauseState::Contradicted:
            return p.evidence_kind == EvidenceKind::VerifierReceipt && has_ref;
        case ClauseState::Open:
            return has_ref &&
                   (p.evidence_kind == EvidenceKind::ClauseIssued ||
                    p.evidence_kind == EvidenceKind::SourceObservation ||
                    p.evidence_kind == EvidenceKind::VerifierReceipt);
        case ClauseState::NoData:
            if (p.evidence_kind == EvidenceKind::VerifierReceipt) return has_ref;
            return p.evidence_kind == EvidenceKind::NoDataReason &&
                   (!p.reason.empty() || has_ref);
    }
    return false;
}

std::string short_hash(std::string_view hash) {
    return std::string(hash.substr(0, std::min<size_t>(hash.size(), 16)));
}

} // namespace

const char* clause_state_name(ClauseState state) noexcept {
    switch (state) {
        case ClauseState::Verified:     return "VERIFIED";
        case ClauseState::Open:         return "OPEN";
        case ClauseState::Contradicted: return "CONTRADICTED";
        case ClauseState::NoData:       return "NODATA";
    }
    return "NODATA";
}

std::optional<ClauseState> parse_clause_state(std::string_view name) noexcept {
    if (ieq(name, "VERIFIED")) return ClauseState::Verified;
    if (ieq(name, "OPEN")) return ClauseState::Open;
    if (ieq(name, "CONTRADICTED")) return ClauseState::Contradicted;
    if (ieq(name, "NODATA")) return ClauseState::NoData;
    return std::nullopt;
}

const char* evidence_kind_name(EvidenceKind kind) noexcept {
    switch (kind) {
        case EvidenceKind::None:              return "NONE";
        case EvidenceKind::VerifierReceipt:   return "VERIFIER_RECEIPT";
        case EvidenceKind::ClauseIssued:      return "CLAUSE_ISSUED";
        case EvidenceKind::SourceObservation: return "SOURCE_OBSERVATION";
        case EvidenceKind::NoDataReason:      return "NODATA_REASON";
    }
    return "NONE";
}

std::optional<EvidenceKind> parse_evidence_kind(std::string_view name) noexcept {
    if (ieq(name, "NONE")) return EvidenceKind::None;
    if (ieq(name, "VERIFIER_RECEIPT") || ieq(name, "receipt")) {
        return EvidenceKind::VerifierReceipt;
    }
    if (ieq(name, "CLAUSE_ISSUED")) return EvidenceKind::ClauseIssued;
    if (ieq(name, "SOURCE_OBSERVATION")) return EvidenceKind::SourceObservation;
    if (ieq(name, "NODATA_REASON")) return EvidenceKind::NoDataReason;
    return std::nullopt;
}

const char* gate_decision_name(GateDecision decision) noexcept {
    switch (decision) {
        case GateDecision::Admitted:               return "ADMITTED";
        case GateDecision::RejectedNoSurprise:     return "REJECTED_NO_SURPRISE";
        case GateDecision::RejectedUnjustifiedFlip: return "REJECTED_UNJUSTIFIED_FLIP";
        case GateDecision::RejectedInvalidProposal: return "REJECTED_INVALID_PROPOSAL";
        case GateDecision::RejectedCapacity:       return "REJECTED_CAPACITY";
    }
    return "REJECTED_INVALID_PROPOSAL";
}

BeliefState::BeliefState(size_t max_clauses) : max_clauses_(max_clauses) {}

GateResult BeliefState::apply(const BeliefProposal& proposal) {
    auto reject = [](GateDecision decision, std::string reason) {
        GateResult r;
        r.admitted = false;
        r.decision = decision;
        r.reason   = std::move(reason);
        return r;
    };

    /* 1. Structural validity. */
    if (!valid_clause_id(proposal.clause_id)) {
        return reject(GateDecision::RejectedInvalidProposal,
                      "NODATA:belief:invalid-clause-id");
    }
    if (proposal.text.empty() || proposal.text.size() > kMaxTextChars) {
        return reject(GateDecision::RejectedInvalidProposal,
                      "NODATA:belief:invalid-text:" + proposal.clause_id);
    }

    const BeliefRecord* current = nullptr;
    for (const BeliefRecord& rec : records_) {
        if (rec.clause_id == proposal.clause_id) {
            current = &rec;
            break;
        }
    }

    /* 2. Surprise: the write must flip the clause. Re-asserting the
     * current state (even with new text or a fresh receipt) changes no
     * belief and is rejected, unpersisted. */
    if (current != nullptr && current->state == proposal.target) {
        return reject(GateDecision::RejectedNoSurprise,
                      "NODATA:belief:no-surprise:" + proposal.clause_id);
    }

    /* 3. Justification: flipped states demand typed evidence; VERIFIED and
     * CONTRADICTED demand the verifier receipt itself. */
    if (!evidence_sufficient(proposal)) {
        return reject(GateDecision::RejectedUnjustifiedFlip,
                      "NODATA:belief:flip-without-evidence:" + proposal.clause_id +
                          ":target=" + clause_state_name(proposal.target));
    }

    /* Capacity: a new slot cannot exceed the bounded record set. */
    if (current == nullptr && records_.size() >= max_clauses_) {
        return reject(GateDecision::RejectedCapacity,
                      "NODATA:belief:capacity-exceeded:" + proposal.clause_id);
    }

    BeliefEntry entry;
    entry.seq          = entries_.size();
    entry.clause_id    = proposal.clause_id;
    entry.from_present = current != nullptr;
    entry.from_state   = current != nullptr ? current->state : ClauseState::NoData;
    entry.to_state     = proposal.target;
    entry.text         = proposal.text;
    entry.evidence_kind = proposal.evidence_kind;
    entry.evidence_ref = proposal.evidence_ref;
    entry.reason       = proposal.reason;
    entry.prev_hash    = entries_.empty() ? genesis_hash() : entries_.back().entry_hash;
    entry.entry_hash   = entry_hash_for(entry);

    GateResult r;
    r.admitted    = true;
    r.decision    = GateDecision::Admitted;
    r.entry_index = entries_.size();
    entries_.push_back(entry);

    BeliefRecord rec;
    rec.clause_id     = proposal.clause_id;
    rec.state         = proposal.target;
    rec.text          = proposal.text;
    rec.evidence_kind = proposal.evidence_kind;
    rec.evidence_ref  = proposal.evidence_ref;
    rec.reason        = proposal.reason;
    rec.entry_index   = entry.seq;
    if (current != nullptr) {
        /* records_ stays clause_id-sorted; replace in place. */
        for (BeliefRecord& slot : records_) {
            if (slot.clause_id == proposal.clause_id) {
                slot = rec;
                break;
            }
        }
    } else {
        const auto pos = std::lower_bound(
            records_.begin(), records_.end(), proposal.clause_id,
            [](const BeliefRecord& a, const std::string& id) { return a.clause_id < id; });
        records_.insert(pos, std::move(rec));
    }
    return r;
}

std::optional<ClauseState> BeliefState::clause_state(std::string_view clause_id) const {
    const auto rec = record(clause_id);
    return rec ? std::optional<ClauseState>(rec->state) : std::nullopt;
}

std::optional<BeliefRecord> BeliefState::record(std::string_view clause_id) const {
    for (const BeliefRecord& rec : records_) {
        if (rec.clause_id == clause_id) return rec;
    }
    return std::nullopt;
}

std::vector<BeliefRecord> BeliefState::records() const { return records_; }

std::string BeliefState::head_hash() const {
    return entries_.empty() ? genesis_hash() : entries_.back().entry_hash;
}

std::string BeliefState::entry_hash_for(const BeliefEntry& entry) {
    const std::string from = entry.from_present ? clause_state_name(entry.from_state) : "ABSENT";
    const auto digest = cyber::core::sha256_length_prefixed(
        {kEntrySchema, std::to_string(entry.seq), entry.clause_id, from,
         clause_state_name(entry.to_state), entry.text,
         evidence_kind_name(entry.evidence_kind), entry.evidence_ref, entry.reason,
         entry.prev_hash});
    return cyber::core::sha256_hex(digest);
}

ChainVerify BeliefState::verify_chain() const { return verify_entries(entries_); }

ChainVerify BeliefState::verify_entries(const std::vector<BeliefEntry>& entries) {
    ChainVerify out;
    std::string expected_prev = genesis_hash();
    for (size_t i = 0; i < entries.size(); ++i) {
        const BeliefEntry& e = entries[i];
        if (e.seq != i || e.prev_hash != expected_prev) {
            out.ok              = false;
            out.first_bad_index = i;
            out.reason          = "NODATA:belief:chain-link-broken:" + std::to_string(i);
            return out;
        }
        if (entry_hash_for(e) != e.entry_hash) {
            out.ok              = false;
            out.first_bad_index = i;
            out.reason          = "NODATA:belief:chain-hash-mismatch:" + std::to_string(i);
            return out;
        }
        expected_prev = e.entry_hash;
    }
    return out;
}

std::string BeliefState::render_prompt_section(size_t budget_chars) const {
    const std::string header = "[BELIEF-STATE prov=hash-chain head=" +
                               short_hash(head_hash()) +
                               " entries=" + std::to_string(entries_.size()) + "]\n";
    if (budget_chars == 0) return {};
    if (records_.empty()) {
        const std::string line = "NODATA:belief-state-empty\n";
        if (header.size() + line.size() <= budget_chars) return header + line;
        return header.substr(0, budget_chars);
    }

    /* Priority order: contradictions are what a later transcript loses
     * first, so they render first; NODATA slots render last. */
    static constexpr ClauseState kOrder[] = {ClauseState::Contradicted, ClauseState::Verified,
                                             ClauseState::Open, ClauseState::NoData};
    std::string out = header;
    size_t      dropped = 0;
    for (const ClauseState state : kOrder) {
        for (const BeliefRecord& rec : records_) {
            if (rec.state != state) continue;
            /* Provenance suffix: evidence citation + chain entry anchor. */
            std::string suffix = " (evidence:";
            suffix += evidence_kind_name(rec.evidence_kind);
            if (!rec.evidence_ref.empty()) {
                suffix += ":";
                suffix += rec.evidence_ref.size() == 64 ? short_hash(rec.evidence_ref)
                                                        : rec.evidence_ref;
            }
            if (!rec.reason.empty()) {
                suffix += ":";
                suffix += rec.reason;
            }
            suffix += " entry:";
            suffix += entries_.empty() ? std::string("none")
                                       : short_hash(entries_[rec.entry_index].entry_hash);
            suffix += ")\n";
            const std::string prefix = "- [" + std::string(clause_state_name(rec.state)) +
                                       " " + rec.clause_id + "] ";
            const size_t overhead = prefix.size() + suffix.size();
            /* Reserve room for a possible omitted-count footer. */
            const size_t reserve = 48;
            if (out.size() + overhead + 1 > budget_chars) {
                ++dropped;
                continue;
            }
            const size_t used_plus_overhead = out.size() + overhead;
            const size_t text_room = (budget_chars > used_plus_overhead + reserve)
                                         ? (budget_chars - used_plus_overhead - reserve)
                                         : 0;
            std::string text = rec.text;
            if (text.size() > text_room) {
                /* Truncate the claim, never the provenance markers. */
                const size_t keep = text_room >= 3 ? text_room - 3 : text_room;
                text = text.substr(0, keep) + (keep < text_room ? "..." : "");
            }
            out += prefix + text + suffix;
        }
    }
    if (dropped > 0) {
        const std::string footer =
            "[belief-state: " + std::to_string(dropped) + " record(s) omitted over budget]\n";
        if (out.size() + footer.size() <= budget_chars) {
            out += footer;
        } else {
            /* Tight budget: trim whole trailing lines until the footer fits. */
            while (out.size() + footer.size() > budget_chars) {
                const size_t nl = out.rfind('\n', out.size() - 2);
                if (nl == std::string::npos) break;
                out.resize(nl + 1);
            }
            if (out.size() + footer.size() <= budget_chars) out += footer;
        }
    }
    if (out.size() > budget_chars) out.resize(budget_chars);
    return out;
}

std::string BeliefState::condition_context(std::string_view raw_transcript,
                                           size_t budget_chars,
                                           bool use_belief_state) const {
    if (!use_belief_state || records_.empty()) {
        return std::string(raw_transcript); /* cut-wire: the old prompt, verbatim */
    }
    return render_prompt_section(budget_chars);
}

/* Wave 6 Lane 6A: audits hash-chained belief records for total-confidence
 * contradictions via ContradictionQuarantine and computes the exact low-rank
 * von Neumann entropy S(rho) = -Tr(G ln G) over the 4 canonical ClauseState
 * basis axes via DM-VNE (Q1). Classical linear algebra on CPU. */
struct BeliefContradictionAudit {
    size_t quarantined_slots = 0;
    size_t contradictions    = 0;
    double von_neumann_nats  = 0.0;
    double shannon_nats      = 0.0;
    uint32_t effective_rank  = 0;
    bool   entropy_ok        = false;
    std::string reason;
};

BeliefContradictionAudit audit_belief_contradictions(const BeliefState& state) {
    BeliefContradictionAudit out;
    cyber::metrology::ContradictionQuarantine quarantine;
    const auto recs = state.records();
    const auto& entries = state.entries();

    const auto confidence_for = [](ClauseState s) noexcept -> uint64_t {
        if (s == ClauseState::Verified || s == ClauseState::Contradicted) {
            return cyber::metrology::ContradictionQuarantine::kTotalConfidenceFloorQ32;
        }
        return cyber::metrology::ContradictionQuarantine::kOneQ32 / 2u;
    };

    for (const BeliefEntry& e : entries) {
        if (e.evidence_kind != EvidenceKind::VerifierReceipt) continue;
        cyber::metrology::AssertiveClaim claim;
        claim.subject_root   = e.clause_id;
        claim.exclusive_slot = "state";
        claim.value          = clause_state_name(e.to_state);
        claim.confidence_q32 = confidence_for(e.to_state);
        claim.source_id      = e.evidence_ref;
        (void)quarantine.ingest(claim);
    }

    size_t q_slots = 0;
    for (const auto& [subj, slot] : quarantine.canonical_slots()) {
        if (quarantine.is_quarantined(subj, slot)) ++q_slots;
    }
    out.quarantined_slots = q_slots;
    out.contradictions    = quarantine.contradictions().size();

    if (recs.empty()) {
        out.reason = "NODATA:belief-state-empty";
        return out;
    }

    const size_t rank = std::min<size_t>(recs.size(), cyber::frontier::kDmVneMaxRank);
    constexpr uint32_t kDim = 4u; /* Verified, Open, Contradicted, NoData */
    cyber::frontier::DensityBeliefState rho;
    rho.rank = static_cast<uint32_t>(rank);
    rho.dim  = kDim;
    rho.psi_re.assign(rank * kDim, 0.0);
    rho.psi_im.assign(rank * kDim, 0.0);
    rho.weights.assign(rank, 1.0 / static_cast<double>(rank));

    for (size_t i = 0; i < rank; ++i) {
        uint32_t axis = 3u;
        switch (recs[i].state) {
            case ClauseState::Verified:     axis = 0u; break;
            case ClauseState::Open:         axis = 1u; break;
            case ClauseState::Contradicted: axis = 2u; break;
            case ClauseState::NoData:       axis = 3u; break;
        }
        rho.psi_re[i * kDim + axis] = 1.0;
    }

    const auto vne = cyber::frontier::von_neumann_entropy(rho);
    out.entropy_ok       = vne.ok;
    out.von_neumann_nats = vne.entropy;
    out.shannon_nats     = vne.shannon_entropy;
    out.effective_rank   = vne.rank_effective;
    out.reason           = vne.ok ? std::string("OK") : vne.reason;
    return out;
}

} // namespace cyber::control::belief
