#include "cyber/kg.hpp"
#include "cyber/cognitive.hpp"

#include <immintrin.h>

#include <algorithm>
#include <bit>
#include <cmath>
#include <cstring>
#include <limits>
#include <sstream>
#include <unordered_set>

/* Plan 30 REQ-30-29 / RT-4: per-function ISA target. Every kernel that uses
 * AVX2/FMA intrinsics carries this attribute so the TU stays baseline-safe
 * when the global -mavx2 -mfma flags are removed. Each such kernel is entered
 * only behind cognitive::avx2_attested(); its scalar twin is the fallback. */
#if defined(__x86_64__) || defined(__i386__)
#define CYBER_KG_AVX2 __attribute__((target("avx2,fma")))
#else
#define CYBER_KG_AVX2
#endif

namespace cyber::kg {

namespace {

constexpr int32_t kOneQ16 = 65536;

// Aligned 64-bit word array for 256-bit AVX2 bitset operations
struct AlignedBitset {
    size_t                num_words = 0; // padded to multiple of 4 (256 bits)
    std::vector<uint64_t> words;

    explicit AlignedBitset(size_t num_bits) {
        size_t raw_words = (num_bits + 63u) / 64u;
        num_words = (raw_words + 3u) & ~size_t(3u);
        words.assign(num_words, 0ULL);
    }

    inline void set(uint32_t bit) noexcept {
        words[bit >> 6] |= (1ULL << (bit & 63u));
    }

    inline bool test(uint32_t bit) const noexcept {
        return (words[bit >> 6] & (1ULL << (bit & 63u))) != 0ULL;
    }

    void clear() noexcept {
        std::fill(words.begin(), words.end(), 0ULL);
    }
};

/* Canonical V49 violation set: one entry per (src, dst, src_layer, dst_layer),
 * sorted by id.  The BFS examines every out-edge of every visited node exactly
 * once, but parallel edges (e.g. a hyperedge clique plus an explicit edge) can
 * report the same axiomatic violation several times.  Deduplicating here keeps
 * the blast radius exact and its output order deterministic. */
void canonicalize_violations(std::vector<AxiomaticViolation>& v) {
    auto less = [](const AxiomaticViolation& a, const AxiomaticViolation& b) {
        if (a.src_id != b.src_id) return a.src_id < b.src_id;
        if (a.dst_id != b.dst_id) return a.dst_id < b.dst_id;
        if (a.src_layer != b.src_layer) return a.src_layer < b.src_layer;
        return a.dst_layer < b.dst_layer;
    };
    std::sort(v.begin(), v.end(), less);
    v.erase(std::unique(v.begin(), v.end(), [](const AxiomaticViolation& a, const AxiomaticViolation& b) {
                return a.src_id == b.src_id && a.dst_id == b.dst_id &&
                       a.src_layer == b.src_layer && a.dst_layer == b.dst_layer;
            }),
            v.end());
}

} // namespace

uint32_t HyperKG::add_node(const KgNode& node_in) {
    if (is_toy_fixture_name(node_in.name) || is_toy_fixture_name(node_in.qname)) {
        return std::numeric_limits<uint32_t>::max();
    }

    if (!node_in.cid.empty()) {
        auto it = cid_to_id_.find(node_in.cid);
        if (it != cid_to_id_.end()) {
            uint32_t existing_id = it->second;
            KgNode& dst = nodes_[existing_id];
            dst.kind        = node_in.kind;
            dst.name        = node_in.name;
            dst.qname       = node_in.qname;
            dst.path        = node_in.path;
            dst.usr         = node_in.usr;
            dst.lang        = node_in.lang;
            dst.span        = node_in.span;
            dst.wl_hash     = node_in.wl_hash;
            dst.token_cost  = std::max<uint32_t>(2u, node_in.token_cost);
            dst.mit_layer   = std::min<uint8_t>(7u, node_in.mit_layer);
            dst.is_extern_c = node_in.is_extern_c;
            dst.extra_tag   = node_in.extra_tag;
            dst.tombstoned  = false;
            dst.valid_to_ns = 0;
            qname_to_id_[dst.qname] = existing_id;
            csr_dirty_ = true;
            return existing_id;
        }
    }

    KgNode n = node_in;
    n.id = static_cast<uint32_t>(nodes_.size());
    if (n.cid.empty()) {
        n.cid = compute_symbol_cid("live", n.kind, n.qname, n.path, n.usr);
    }
    n.token_cost = std::max<uint32_t>(2u, n.token_cost);
    n.mit_layer  = std::min<uint8_t>(7u, n.mit_layer);
    if (n.valid_from_ns == 0) {
        n.valid_from_ns = cyber::core::now_ns();
    }
    n.tombstoned = false;

    cid_to_id_[n.cid] = n.id;
    if (!n.qname.empty()) {
        qname_to_id_[n.qname] = n.id;
    }
    nodes_.push_back(std::move(n));
    node_hyperedges_.emplace_back();
    csr_dirty_ = true;
    return static_cast<uint32_t>(nodes_.size() - 1);
}

bool HyperKG::add_edge(uint32_t src, uint32_t dst, RelationFamily family,
                       std::string_view relation_name, uint16_t relation_id, float weight,
                       EdgeAssertion assertion) {
    if (assertion.generation != 0) {
        return assert_edge(src, dst, family, relation_name, assertion, relation_id, weight).verdict !=
               AssertionVerdict::Rejected;
    }

    // Unstamped legacy path: preserve the historical append-only behaviour.
    if (src >= nodes_.size() || dst >= nodes_.size()) return false;
    if (nodes_[src].tombstoned || nodes_[dst].tombstoned) return false;
    if (static_cast<uint8_t>(family) >= static_cast<uint8_t>(RelationFamily::Count)) return false;

    const uint32_t idx = static_cast<uint32_t>(edges_.size());
    edges_.push_back(KgEdge{src, dst, family, relation_id, std::string(relation_name), weight, assertion});
    edge_assertion_history_.push_back({assertion});
    edge_key_to_index_.emplace(EdgeKey{src, dst, family, std::string(relation_name)}, idx);
    csr_dirty_ = true;
    return true;
}

AssertionOutcome HyperKG::assert_edge(uint32_t src, uint32_t dst, RelationFamily family,
                                      std::string_view relation_name,
                                      const EdgeAssertion& assertion,
                                      uint16_t relation_id, float weight) {
    AssertionOutcome out;
    if (src >= nodes_.size() || dst >= nodes_.size()) return out;
    if (nodes_[src].tombstoned || nodes_[dst].tombstoned) return out;
    if (static_cast<uint8_t>(family) >= static_cast<uint8_t>(RelationFamily::Count)) return out;

    EdgeAssertion a = assertion;
    if (a.confidence > 65536u) a.confidence = 65536u; // clamp Q16 to 1.0
    if (a.generation > current_generation_) current_generation_ = a.generation;

    EdgeKey key{src, dst, family, std::string(relation_name)};
    auto it = edge_key_to_index_.find(key);
    if (it == edge_key_to_index_.end()) {
        const uint32_t idx = static_cast<uint32_t>(edges_.size());
        edges_.push_back(KgEdge{src, dst, family, relation_id, std::string(relation_name), weight, a});
        edge_assertion_history_.push_back({a});
        edge_key_to_index_.emplace(std::move(key), idx);
        csr_dirty_ = true;
        out.verdict    = AssertionVerdict::Accepted;
        out.edge_index = idx;
        return out;
    }

    const uint32_t idx = it->second;
    EdgeAssertion& cur = edges_[idx].assertion;
    out.edge_index = idx;

    if (a.generation > cur.generation) {
        // Higher generation wins: append to history and promote.
        edge_assertion_history_[idx].push_back(a);
        cur = a;
        edges_[idx].weight = weight;
        if (relation_id != 0) edges_[idx].relation_id = relation_id;
        out.verdict = AssertionVerdict::Superseded;
    } else if (a.generation == cur.generation) {
        if (a.producer == cur.producer && a.confidence == cur.confidence &&
            a.evidence_sha256 == cur.evidence_sha256) {
            out.verdict = AssertionVerdict::Duplicate;
        } else {
            // Typed conflict: record it, keep the incumbent, never silently pick.
            assertion_conflicts_.push_back(EdgeConflict{idx, cur, a});
            edge_assertion_history_[idx].push_back(a);
            out.verdict = AssertionVerdict::ConflictEqualGeneration;
        }
    } else {
        // Lower generation: append-only history, incumbent stays.
        edge_assertion_history_[idx].push_back(a);
        out.verdict = AssertionVerdict::StaleGeneration;
    }
    return out;
}

bool HyperKG::stamp_edge_assertion(uint32_t edge_index, const EdgeAssertion& assertion) {
    if (edge_index >= edges_.size() || assertion.producer.empty()) return false;
    EdgeAssertion a = assertion;
    if (a.confidence > 65536u) a.confidence = 65536u; // clamp Q16 to 1.0
    EdgeAssertion& cur = edges_[edge_index].assertion;
    if (!cur.producer.empty() && a.generation < cur.generation) {
        edge_assertion_history_[edge_index].push_back(a);
        return false;
    }
    if (!cur.producer.empty() && a.generation == cur.generation &&
        (a.producer != cur.producer || a.confidence != cur.confidence ||
         a.evidence_sha256 != cur.evidence_sha256)) {
        assertion_conflicts_.push_back(EdgeConflict{edge_index, cur, a});
        edge_assertion_history_[edge_index].push_back(a);
        return false;
    }
    edge_assertion_history_[edge_index].push_back(a);
    cur = a;
    if (a.generation > current_generation_) current_generation_ = a.generation;
    return true;
}

std::vector<EdgeAssertion> HyperKG::assertion_history(uint32_t edge_index) const {
    if (edge_index >= edge_assertion_history_.size()) return {};
    return edge_assertion_history_[edge_index];
}

std::optional<EdgeAssertion> HyperKG::assertion_at(uint32_t edge_index, uint32_t generation) const {
    if (edge_index >= edge_assertion_history_.size()) return std::nullopt;
    std::optional<EdgeAssertion> winner;
    for (const auto& a : edge_assertion_history_[edge_index]) {
        if (a.generation > generation) continue;
        // Highest generation wins; equal generation resolves to the earliest
        // arrival (the incumbent), so a recorded conflict can never flip it.
        if (!winner.has_value() || a.generation > winner->generation) {
            winner = a;
        }
    }
    return winner;
}

EdgeSnapshot HyperKG::snapshot_at_generation(uint32_t generation) const {
    EdgeSnapshot snap;
    snap.generation = generation;

    std::vector<std::string> canonical;
    canonical.reserve(edges_.size());
    for (uint32_t i = 0; i < edges_.size(); ++i) {
        auto win = assertion_at(i, generation);
        if (!win.has_value()) continue; // edge did not exist at this generation
        KgEdge e = edges_[i];
        e.assertion = *win;
        snap.edges.push_back(e);

        std::ostringstream oss;
        oss << e.src << "|" << e.dst << "|" << static_cast<unsigned>(e.family) << "|"
            << e.relation_name << "|" << win->producer << "|" << win->confidence << "|"
            << win->evidence_sha256 << "|" << win->generation;
        canonical.push_back(oss.str());
    }
    std::sort(canonical.begin(), canonical.end());

    std::ostringstream pin;
    pin << "edge-snapshot-v1|" << generation;
    for (const auto& line : canonical) pin << "|" << line;
    snap.sha256_pin = cyber::core::sha256_hex(pin.str());
    return snap;
}

bool HyperKG::tombstone_node(uint32_t node_id) {
    if (node_id >= nodes_.size() || nodes_[node_id].tombstoned) return false;
    nodes_[node_id].tombstoned  = true;
    nodes_[node_id].valid_to_ns = cyber::core::now_ns();
    csr_dirty_ = true;
    return true;
}

size_t HyperKG::ingest_parse_result(const ParseResult& parsed) {
    size_t added = 0;

    // Ensure file node exists
    KgNode file_node;
    file_node.kind       = "file";
    file_node.name       = parsed.path;
    file_node.qname      = parsed.path;
    file_node.path       = parsed.path;
    file_node.usr        = "file:" + parsed.path;
    file_node.lang       = parsed.lang;
    file_node.cid        = compute_symbol_cid(parsed.repo, file_node.kind, file_node.qname, file_node.path, file_node.usr);
    file_node.token_cost = std::max<uint32_t>(4u, parsed.token_count / 4u);
    file_node.mit_layer  = 3;
    uint32_t file_id = add_node(file_node);

    for (const auto& s : parsed.symbols) {
        if (is_toy_fixture_name(s.name) || is_toy_fixture_name(s.qname)) continue;
        KgNode n;
        n.cid         = s.cid;
        n.kind        = s.kind;
        n.name        = s.name;
        n.qname       = s.qname;
        n.path        = s.path;
        n.usr         = s.usr;
        n.lang        = s.lang;
        n.span        = s.span;
        n.wl_hash     = s.wl_hash;
        n.token_cost  = s.token_cost;
        n.mit_layer   = s.mit_layer;
        n.is_extern_c = s.is_extern_c;
        n.extra_tag   = s.extra_tag;
        uint32_t nid = add_node(n);
        if (nid != std::numeric_limits<uint32_t>::max()) {
            ++added;
            if (file_id != std::numeric_limits<uint32_t>::max() && file_id != nid) {
                add_edge(file_id, nid, RelationFamily::Mereological, "defines");
            }
        }
    }

    for (const auto& e : parsed.edges) {
        if (is_toy_fixture_name(e.src_qname) || is_toy_fixture_name(e.dst_qname)) continue;
        auto src_it = qname_to_id_.find(e.src_qname);
        auto dst_it = qname_to_id_.find(e.dst_qname);
        if (src_it != qname_to_id_.end() && dst_it != qname_to_id_.end()) {
            add_edge(src_it->second, dst_it->second, e.family, e.relation_name, 0, e.weight);
        }
    }
    return added;
}

std::expected<uint32_t, HyperedgeRefusal> HyperKG::add_hyperedge_typed(
        HyperedgeKind kind, std::string_view contract_name,
        const std::vector<uint32_t>& participants) {
    /* Malformed hyperedges are refused before any mutation.  This is the one
     * validation path; the legacy add_hyperedge() is only a sentinel adapter
     * over it.  The distinct reasons are: invalid kind, no participants,
     * participant not in this KG, tombstoned participant, repeated
     * participant. */
    if (static_cast<uint8_t>(kind) > static_cast<uint8_t>(HyperedgeKind::BuildTargetToTestOracle)) {
        return std::unexpected(HyperedgeRefusal::InvalidKind);
    }
    if (participants.empty()) return std::unexpected(HyperedgeRefusal::NoParticipants);
    {
        std::unordered_set<uint32_t> distinct;
        distinct.reserve(participants.size());
        for (uint32_t pid : participants) {
            if (pid >= nodes_.size()) return std::unexpected(HyperedgeRefusal::UnknownParticipant);
            if (nodes_[pid].tombstoned) return std::unexpected(HyperedgeRefusal::TombstonedParticipant);
            if (!distinct.insert(pid).second) return std::unexpected(HyperedgeRefusal::RepeatedParticipant);
        }
    }

    ContractHyperedge he;
    he.id            = static_cast<uint32_t>(hyperedges_.size());
    he.kind          = kind;
    he.contract_name = std::string(contract_name);
    he.participants  = participants;

    std::string pin_input = std::to_string(static_cast<int>(kind)) + "|" + he.contract_name;
    for (uint32_t pid : participants) {
        pin_input += "|" + nodes_[pid].cid;
        node_hyperedges_[pid].push_back(he.id);
    }
    he.sha256_pin = cyber::core::sha256_hex(pin_input).substr(0, 16);
    hyperedges_.push_back(std::move(he));

    // Project hyperedge clique into CSR adjacency so blast radius propagates across language boundaries
    for (size_t i = 0; i < participants.size(); ++i) {
        for (size_t j = 0; j < participants.size(); ++j) {
            if (i != j && participants[i] < nodes_.size() && participants[j] < nodes_.size()) {
                add_edge(participants[i], participants[j], RelationFamily::Operational, "contract_binds");
            }
        }
    }
    return static_cast<uint32_t>(hyperedges_.size() - 1);
}

uint32_t HyperKG::add_hyperedge(HyperedgeKind kind, std::string_view contract_name,
                                const std::vector<uint32_t>& participants) {
    /* Legacy sentinel API: byte-for-byte the historical UINT32_MAX refusal
     * convention, now derived from the typed validation path. */
    const auto result = add_hyperedge_typed(kind, contract_name, participants);
    return result.has_value() ? *result : std::numeric_limits<uint32_t>::max();
}

size_t HyperKG::link_cross_language_contracts() {
    size_t linked = 0;

    // 1. C extern "C" ABI structs/functions <-> C# [LibraryImport] P/Invoke declarations
    std::vector<uint32_t> c_abi_nodes;
    std::vector<uint32_t> cs_pinvoke_nodes;
    // 2. SQLite DDL tables <-> SQL queries (via edges or sql_table matching)
    std::unordered_map<std::string, uint32_t> sql_tables;
    // 3. XAML {Binding} <-> C# ViewModel properties
    std::unordered_map<std::string, std::vector<uint32_t>> xaml_bindings;
    std::unordered_map<std::string, std::vector<uint32_t>> cs_properties;
    // 4. Build targets <-> Test oracles
    std::vector<uint32_t> build_targets;
    std::vector<uint32_t> test_oracles;

    for (const auto& n : nodes_) {
        if (n.tombstoned) continue;
        if (n.lang == SourceLanguage::Cpp && n.is_extern_c) {
            c_abi_nodes.push_back(n.id);
        } else if (n.lang == SourceLanguage::CSharp && n.kind == "pinvoke") {
            cs_pinvoke_nodes.push_back(n.id);
        } else if (n.kind == "sql_table") {
            sql_tables[n.name] = n.id;
        } else if (n.kind == "xaml_binding") {
            xaml_bindings[n.name].push_back(n.id);
        } else if (n.lang == SourceLanguage::CSharp && n.kind == "property") {
            cs_properties[n.name].push_back(n.id);
        } else if (n.kind == "build_target") {
            build_targets.push_back(n.id);
        } else if (n.kind == "test_oracle") {
            test_oracles.push_back(n.id);
        }
    }

    // Link C ABI <-> C# P/Invoke by matching symbol name
    for (uint32_t cid_node : c_abi_nodes) {
        for (uint32_t pid_node : cs_pinvoke_nodes) {
            if (nodes_[cid_node].name == nodes_[pid_node].name) {
                if (add_hyperedge(HyperedgeKind::CAbiToCSharpLibraryImport,
                                  "c_abi::" + nodes_[cid_node].name, {cid_node, pid_node}) !=
                    std::numeric_limits<uint32_t>::max()) {
                    ++linked;
                }
            }
        }
    }

    // Link SQL DDL <-> SQL query callers
    for (const auto& [table_name, tid] : sql_tables) {
        std::vector<uint32_t> participants = {tid};
        for (const auto& e : edges_) {
            if (e.dst == tid && (e.relation_name == "reads_table" || e.relation_name == "writes_table")) {
                participants.push_back(e.src);
            }
        }
        if (participants.size() > 1) {
            if (add_hyperedge(HyperedgeKind::SqlDdlToSqlQuery, "sql::" + table_name, participants) !=
                std::numeric_limits<uint32_t>::max()) {
                ++linked;
            }
        }
    }

    // Link XAML {Binding} <-> C# ViewModel properties
    for (const auto& [prop_name, xids] : xaml_bindings) {
        auto it = cs_properties.find(prop_name);
        if (it != cs_properties.end()) {
            std::vector<uint32_t> participants = xids;
            participants.insert(participants.end(), it->second.begin(), it->second.end());
            if (add_hyperedge(HyperedgeKind::XamlBindingToViewModel, "xaml::" + prop_name, participants) !=
                std::numeric_limits<uint32_t>::max()) {
                ++linked;
            }
        }
    }

    // Link Build Targets <-> Test Oracles
    if (!build_targets.empty() && !test_oracles.empty()) {
        std::vector<uint32_t> participants = build_targets;
        participants.insert(participants.end(), test_oracles.begin(), test_oracles.end());
        if (add_hyperedge(HyperedgeKind::BuildTargetToTestOracle, "build::test_oracle_contract",
                          participants) != std::numeric_limits<uint32_t>::max()) {
            ++linked;
        }
    }

    return linked;
}

std::string HyperKG::record_crash_antibody(std::string_view target_cid,
                                           std::string_view failure_kind,
                                           std::string_view signature_summary,
                                           std::string_view fix_constraint) {
    auto& list = antibodies_[std::string(target_cid)];
    for (auto& existing : list) {
        if (existing.failure_kind == failure_kind && existing.signature_summary == signature_summary) {
            ++existing.hit_count;
            return existing.antibody_id;
        }
    }

    CrashAntibody ab;
    ab.target_cid        = std::string(target_cid);
    ab.failure_kind      = std::string(failure_kind);
    ab.signature_summary = std::string(signature_summary);
    ab.fix_constraint    = std::string(fix_constraint);
    ab.created_ns        = cyber::core::now_ns();
    ab.hit_count         = 1;
    ab.antibody_id       = "ab_" + cyber::core::sha256_hex(ab.target_cid + "|" + ab.failure_kind + "|" + ab.signature_summary).substr(0, 12);
    std::string id = ab.antibody_id;
    list.push_back(std::move(ab));
    return id;
}

std::vector<CrashAntibody> HyperKG::get_antibodies_for_cid(std::string_view target_cid) const {
    auto it = antibodies_.find(std::string(target_cid));
    if (it == antibodies_.end()) return {};
    return it->second;
}

void HyperKG::rebuild_csr() {
    if (!csr_dirty_) return;
    const size_t n = nodes_.size();

    csr_offsets_.assign(n + 1, 0);
    rev_offsets_.assign(n + 1, 0);

    for (const auto& e : edges_) {
        if (e.src < n && e.dst < n && !nodes_[e.src].tombstoned && !nodes_[e.dst].tombstoned) {
            ++csr_offsets_[e.src + 1];
            ++rev_offsets_[e.dst + 1];
        }
    }
    for (size_t i = 0; i < n; ++i) {
        csr_offsets_[i + 1] += csr_offsets_[i];
        rev_offsets_[i + 1] += rev_offsets_[i];
    }

    csr_targets_.assign(csr_offsets_[n], 0);
    rev_targets_.assign(rev_offsets_[n], 0);
    std::vector<uint32_t> fwd_pos = csr_offsets_;
    std::vector<uint32_t> rev_pos = rev_offsets_;

    for (const auto& e : edges_) {
        if (e.src < n && e.dst < n && !nodes_[e.src].tombstoned && !nodes_[e.dst].tombstoned) {
            csr_targets_[fwd_pos[e.src]++] = e.dst;
            rev_targets_[rev_pos[e.dst]++] = e.src;
        }
    }

    /* Canonical neighbour order.  Every consumer (BFS frontier, PPR push
     * accumulation, caller/callee lists) then sees the same sequence no matter
     * how the edges were partitioned across ingestion workers or in what order
     * they arrived.  Q16 accumulation is integer and therefore exact, but a
     * sorted row makes the order-independence a structural property rather
     * than a property of the arithmetic. */
    for (size_t u = 0; u < n; ++u) {
        std::sort(csr_targets_.begin() + csr_offsets_[u], csr_targets_.begin() + csr_offsets_[u + 1]);
        std::sort(rev_targets_.begin() + rev_offsets_[u], rev_targets_.begin() + rev_offsets_[u + 1]);
    }
    csr_dirty_ = false;
}

CYBER_KG_AVX2 BlastRadiusResult HyperKG::counterfactual_blast_radius_avx2(uint32_t root_id, uint32_t max_hops) {
    if (!cyber::cognitive::avx2_attested()) {
        return counterfactual_blast_radius_scalar(root_id, max_hops);
    }
    rebuild_csr();
    uint64_t t0 = cyber::core::now_ns();

    BlastRadiusResult res;
    res.root_id  = root_id;
    res.max_hops = max_hops;
    res.hop_counts.assign(max_hops + 1, 0);
    res.v49_ok = true;

    const size_t n = nodes_.size();
    if (root_id >= n || nodes_[root_id].tombstoned) {
        res.elapsed_us = static_cast<double>(cyber::core::now_ns() - t0) / 1000.0;
        return res;
    }

    AlignedBitset visited(n);
    AlignedBitset next_bits(n);
    visited.set(root_id);

    std::vector<uint32_t> frontier;
    frontier.reserve(256);
    frontier.push_back(root_id);
    res.impacted_nodes.push_back(root_id);
    res.hop_counts[0] = 1;

    std::unordered_set<uint32_t> seen_hyperedges;

    for (uint32_t hop = 1; hop <= max_hops && !frontier.empty(); ++hop) {
        next_bits.clear();
        for (uint32_t u : frontier) {
            const uint8_t u_layer = nodes_[u].mit_layer;
            const uint32_t beg = csr_offsets_[u];
            const uint32_t end = csr_offsets_[u + 1];
            for (uint32_t e = beg; e < end; ++e) {
                uint32_t v = csr_targets_[e];
                next_bits.set(v);
                // MIT 8-layer lower-triangular axiomatic check (V49)
                if (u_layer < nodes_[v].mit_layer) {
                    res.axiomatic_violations.push_back({u, v, u_layer, nodes_[v].mit_layer});
                    res.v49_ok = false;
                }
            }
            if (u < node_hyperedges_.size()) {
                for (uint32_t hid : node_hyperedges_[u]) {
                    seen_hyperedges.insert(hid);
                }
            }
        }

        // AVX2 256-bit parallel bitset difference & union:
        //   diff = next_bits & ~visited
        //   visited |= diff
        frontier.clear();
        const size_t num_words = visited.num_words;
        for (size_t w = 0; w < num_words; w += 4) {
            __m256i v_vis  = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(&visited.words[w]));
            __m256i v_next = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(&next_bits.words[w]));
            __m256i v_diff = _mm256_andnot_si256(v_vis, v_next);
            if (!_mm256_testz_si256(v_diff, v_diff)) {
                __m256i v_new_vis = _mm256_or_si256(v_vis, v_diff);
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(&visited.words[w]), v_new_vis);

                alignas(32) uint64_t lanes[4];
                _mm256_store_si256(reinterpret_cast<__m256i*>(lanes), v_diff);
                for (size_t k = 0; k < 4; ++k) {
                    uint64_t bits = lanes[k];
                    uint32_t base_id = static_cast<uint32_t>((w + k) << 6);
                    while (bits != 0ULL) {
                        uint32_t tz = static_cast<uint32_t>(std::countr_zero(bits));
                        uint32_t nid = base_id + tz;
                        if (nid < n) {
                            frontier.push_back(nid);
                            res.impacted_nodes.push_back(nid);
                        }
                        bits &= (bits - 1ULL);
                    }
                }
            }
        }
        res.hop_counts[hop] = static_cast<uint32_t>(frontier.size());
    }

    for (uint32_t u : frontier) {
        if (u < node_hyperedges_.size()) {
            for (uint32_t hid : node_hyperedges_[u]) {
                seen_hyperedges.insert(hid);
            }
        }
    }
    res.impacted_hyperedges.assign(seen_hyperedges.begin(), seen_hyperedges.end());
    std::sort(res.impacted_hyperedges.begin(), res.impacted_hyperedges.end());

    canonicalize_violations(res.axiomatic_violations);

    res.elapsed_us = static_cast<double>(cyber::core::now_ns() - t0) / 1000.0;
    return res;
}

BlastRadiusResult HyperKG::counterfactual_blast_radius_scalar(uint32_t root_id, uint32_t max_hops) {
    rebuild_csr();
    uint64_t t0 = cyber::core::now_ns();

    BlastRadiusResult res;
    res.root_id  = root_id;
    res.max_hops = max_hops;
    res.hop_counts.assign(max_hops + 1, 0);
    res.v49_ok = true;

    const size_t n = nodes_.size();
    if (root_id >= n || nodes_[root_id].tombstoned) {
        res.elapsed_us = static_cast<double>(cyber::core::now_ns() - t0) / 1000.0;
        return res;
    }

    AlignedBitset visited(n);
    AlignedBitset next_bits(n);
    visited.set(root_id);

    std::vector<uint32_t> frontier = {root_id};
    res.impacted_nodes.push_back(root_id);
    res.hop_counts[0] = 1;
    std::unordered_set<uint32_t> seen_hyperedges;

    for (uint32_t hop = 1; hop <= max_hops && !frontier.empty(); ++hop) {
        next_bits.clear();
        for (uint32_t u : frontier) {
            const uint8_t u_layer = nodes_[u].mit_layer;
            for (uint32_t e = csr_offsets_[u]; e < csr_offsets_[u + 1]; ++e) {
                uint32_t v = csr_targets_[e];
                next_bits.set(v);
                if (u_layer < nodes_[v].mit_layer) {
                    res.axiomatic_violations.push_back({u, v, u_layer, nodes_[v].mit_layer});
                    res.v49_ok = false;
                }
            }
            if (u < node_hyperedges_.size()) {
                for (uint32_t hid : node_hyperedges_[u]) seen_hyperedges.insert(hid);
            }
        }
        frontier.clear();
        for (size_t w = 0; w < visited.num_words; ++w) {
            uint64_t diff = next_bits.words[w] & ~visited.words[w];
            if (diff != 0ULL) {
                visited.words[w] |= diff;
                uint32_t base_id = static_cast<uint32_t>(w << 6);
                while (diff != 0ULL) {
                    uint32_t tz = static_cast<uint32_t>(std::countr_zero(diff));
                    uint32_t nid = base_id + tz;
                    if (nid < n) {
                        frontier.push_back(nid);
                        res.impacted_nodes.push_back(nid);
                    }
                    diff &= (diff - 1ULL);
                }
            }
        }
        res.hop_counts[hop] = static_cast<uint32_t>(frontier.size());
    }

    for (uint32_t u : frontier) {
        if (u < node_hyperedges_.size()) {
            for (uint32_t hid : node_hyperedges_[u]) seen_hyperedges.insert(hid);
        }
    }
    res.impacted_hyperedges.assign(seen_hyperedges.begin(), seen_hyperedges.end());
    std::sort(res.impacted_hyperedges.begin(), res.impacted_hyperedges.end());

    canonicalize_violations(res.axiomatic_violations);

    res.elapsed_us = static_cast<double>(cyber::core::now_ns() - t0) / 1000.0;
    return res;
}

std::vector<int32_t> HyperKG::personalized_pagerank_q16_scalar(uint32_t seed_id, uint32_t iterations,
                                                               int32_t alpha_q16) {
    rebuild_csr();
    const size_t n = nodes_.size();
    std::vector<int32_t> rank(n, 0);
    if (seed_id >= n || nodes_[seed_id].tombstoned) return rank;

    rank[seed_id] = kOneQ16;
    const int32_t damp_q16 = kOneQ16 - alpha_q16;
    std::vector<int32_t> next(n, 0);

    for (uint32_t it = 0; it < iterations; ++it) {
        std::fill(next.begin(), next.end(), 0);
        next[seed_id] = alpha_q16;

        for (size_t u = 0; u < n; ++u) {
            int32_t r = rank[u];
            if (r == 0) continue;
            uint32_t deg = csr_offsets_[u + 1] - csr_offsets_[u];
            if (deg == 0) {
                next[seed_id] += static_cast<int32_t>((static_cast<int64_t>(r) * damp_q16) >> 16);
                continue;
            }
            int32_t share = static_cast<int32_t>((static_cast<int64_t>(r) * damp_q16) / (static_cast<int64_t>(deg) << 16));
            for (uint32_t e = csr_offsets_[u]; e < csr_offsets_[u + 1]; ++e) {
                next[csr_targets_[e]] += share;
            }
        }
        rank.swap(next);
    }
    return rank;
}

CYBER_KG_AVX2 std::vector<int32_t> HyperKG::personalized_pagerank_q16_avx2(uint32_t seed_id, uint32_t iterations,
                                                             int32_t alpha_q16) {
    if (!cyber::cognitive::avx2_attested()) {
        return personalized_pagerank_q16_scalar(seed_id, iterations, alpha_q16);
    }
    rebuild_csr();
    const size_t n = nodes_.size();
    std::vector<int32_t> rank(n, 0);
    if (seed_id >= n || nodes_[seed_id].tombstoned) return rank;

    rank[seed_id] = kOneQ16;
    const int32_t damp_q16 = kOneQ16 - alpha_q16;
    std::vector<int32_t> next(n, 0);

    for (uint32_t it = 0; it < iterations; ++it) {
        // AVX2 zero-fill
        size_t i = 0;
        __m256i vzero = _mm256_setzero_si256();
        for (; i + 8 <= n; i += 8) {
            _mm256_storeu_si256(reinterpret_cast<__m256i*>(&next[i]), vzero);
        }
        for (; i < n; ++i) next[i] = 0;

        next[seed_id] = alpha_q16;

        for (size_t u = 0; u < n; ++u) {
            int32_t r = rank[u];
            if (r == 0) continue;
            uint32_t beg = csr_offsets_[u];
            uint32_t end = csr_offsets_[u + 1];
            uint32_t deg = end - beg;
            if (deg == 0) {
                next[seed_id] += static_cast<int32_t>((static_cast<int64_t>(r) * damp_q16) >> 16);
                continue;
            }
            int32_t share = static_cast<int32_t>((static_cast<int64_t>(r) * damp_q16) / (static_cast<int64_t>(deg) << 16));
            for (uint32_t e = beg; e < end; ++e) {
                next[csr_targets_[e]] += share;
            }
        }
        rank.swap(next);
    }
    return rank;
}

CognitivePacket HyperKG::compile_cognitive_packet(std::string_view target_cid, uint32_t token_budget) {
    rebuild_csr();
    CognitivePacket pkt;
    pkt.target_cid   = std::string(target_cid);
    pkt.token_budget = token_budget;

    auto opt_id = find_by_cid(target_cid);
    if (!opt_id.has_value()) {
        pkt.sha256_pin = cyber::core::sha256_hex("empty|" + pkt.target_cid);
        return pkt;
    }
    uint32_t root_id = *opt_id;

    pkt.blast_radius = counterfactual_blast_radius_avx2(root_id, 3);
    pkt.antibodies   = get_antibodies_for_cid(target_cid);

    // 1-hop callers & callees
    for (uint32_t e = rev_offsets_[root_id]; e < rev_offsets_[root_id + 1]; ++e) {
        pkt.callers.push_back(rev_targets_[e]);
    }
    for (uint32_t e = csr_offsets_[root_id]; e < csr_offsets_[root_id + 1]; ++e) {
        pkt.callees.push_back(csr_targets_[e]);
    }

    auto ppr = personalized_pagerank_q16_avx2(root_id, 12, 9830);
    std::vector<RankedContextNode> candidates;
    candidates.reserve(nodes_.size());
    for (size_t i = 0; i < nodes_.size(); ++i) {
        if (nodes_[i].tombstoned) continue;
        if (ppr[i] <= 0 && i != root_id) continue;
        double denom = std::log(std::max<double>(2.0, static_cast<double>(nodes_[i].token_cost)));
        double score = (static_cast<double>(ppr[i]) / static_cast<double>(kOneQ16)) / denom;
        candidates.push_back(RankedContextNode{
            static_cast<uint32_t>(i),
            nodes_[i].cid,
            nodes_[i].qname,
            nodes_[i].path,
            ppr[i],
            score,
            nodes_[i].token_cost
        });
    }

    std::sort(candidates.begin(), candidates.end(), [](const RankedContextNode& a, const RankedContextNode& b) {
        if (a.score != b.score) return a.score > b.score;
        return a.cid < b.cid;
    });

    uint32_t used = 0;
    for (const auto& c : candidates) {
        if (used + c.token_cost <= token_budget || pkt.ranked_nodes.empty()) {
            pkt.ranked_nodes.push_back(c);
            used += c.token_cost;
        }
    }
    pkt.tokens_used = used;

    // Canonical SHA-256 pin
    std::ostringstream oss;
    oss << pkt.target_cid << "|" << pkt.token_budget << "|" << pkt.tokens_used << "|"
        << (pkt.blast_radius.v49_ok ? "v49_ok" : "v49_fail");
    for (const auto& rn : pkt.ranked_nodes) {
        oss << "|" << rn.cid << ":" << rn.ppr_q16;
    }
    for (const auto& ab : pkt.antibodies) {
        oss << "|ab:" << ab.antibody_id;
    }
    pkt.sha256_pin = cyber::core::sha256_hex(oss.str());
    return pkt;
}

std::optional<uint32_t> HyperKG::find_by_cid(std::string_view cid) const {
    auto it = cid_to_id_.find(std::string(cid));
    if (it == cid_to_id_.end()) return std::nullopt;
    if (nodes_[it->second].tombstoned) return std::nullopt;
    return it->second;
}

std::optional<uint32_t> HyperKG::find_by_qname(std::string_view qname) const {
    auto it = qname_to_id_.find(std::string(qname));
    if (it == qname_to_id_.end()) return std::nullopt;
    if (nodes_[it->second].tombstoned) return std::nullopt;
    return it->second;
}

size_t HyperKG::live_node_count() const noexcept {
    size_t count = 0;
    for (const auto& n : nodes_) {
        if (!n.tombstoned) ++count;
    }
    return count;
}

size_t HyperKG::count_toy_fixture_nodes() const noexcept {
    size_t count = 0;
    for (const auto& n : nodes_) {
        if (!n.tombstoned && (is_toy_fixture_name(n.name) || is_toy_fixture_name(n.qname))) {
            ++count;
        }
    }
    return count;
}

} // namespace cyber::kg
