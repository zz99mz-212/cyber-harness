#pragma once

/*
 * Bridge elicitation: surface the dormant multi-hop bridge entity BEFORE the
 * answer call, then VERIFY it against the knowledge graph before injecting it.
 *
 * Why: a model answers from the immediate basin of the prompt. A latent 2-hop
 * composition (A -> X -> B) often collapses unless X is named, and jumps when
 * X is surfaced. This module is the model-agnostic workflow around that:
 *
 *   mentions -> bridge candidates (KG paths) -> elicit X -> VERIFY X is a
 *   candidate -> compose an augmented prompt with a provenance-marked line.
 *
 * It never invents a bridge: an answer that is not a candidate is refused with
 * a typed NODATA reason, and the original prompt is returned unchanged. Every
 * absence is typed; the receipt records what was asked, answered and verified.
 *
 * The KG is reached through a tiny `BridgeKg` view so the workflow is testable
 * with a fixture and usable with the MacroArchGraph (MAG) through the adapter
 * below. It is model-agnostic: the caller injects the model callbacks.
 */

#include "cyber/core.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::arch {
class MacroArchGraph; // MAG, included only by the implementation
} // namespace cyber::arch

namespace cyber::control {

/* ============================================================================
 * 1. Entity mentions
 * ========================================================================== */

enum class EntityOrigin : uint8_t { KgNode = 0, WorkspaceSymbol = 1 };

const char* entity_origin_name(EntityOrigin origin) noexcept;
std::optional<EntityOrigin> parse_entity_origin(std::string_view name) noexcept;

/* The entity vocabulary a mention is resolved against. Both lists are plain
 * names; the extractor is case-insensitive ASCII and returns the canonical
 * spelling from this source. */
struct EntitySource {
    std::vector<std::string> kg_nodes;
    std::vector<std::string> workspace_symbols;
};

struct EntityMention {
    std::string  name;
    EntityOrigin origin = EntityOrigin::KgNode;
    std::size_t  begin  = 0; // byte offset, inclusive
    std::size_t  end    = 0; // byte offset, exclusive
};

/* Longest-match, left-to-right, non-overlapping, deterministic. A match must
 * sit on identifier boundaries, so "cat" never matches inside "concatenate".
 * Ties on length are broken by name (ascending) then origin (KG first). The
 * result is ordered by (begin, end, name). */
std::vector<EntityMention> extract_entity_mentions(std::string_view text,
                                                   const EntitySource& source);

/* ============================================================================
 * 2. Bridge candidates over a KG view
 * ========================================================================== */

struct KgNeighbor {
    std::string name;
    std::string relation; // e.g. "depends_on"; may be empty
    std::string evidence; // non-empty when the edge carries evidence
};

/* Minimal read-only KG view. Implementations own the lifetime of the data. */
class BridgeKg {
public:
    virtual ~BridgeKg() = default;

    virtual bool has_node(std::string_view name) const = 0;
    /* All incident neighbours, both directions, deterministically ordered. */
    virtual std::vector<KgNeighbor> neighbors(std::string_view name) const = 0;
    /* Number of incident edges (self-loops counted once). */
    virtual std::uint32_t degree(std::string_view name) const = 0;
    /* Every node name, for entity extraction. */
    virtual std::vector<std::string> node_names() const = 0;
};

/* Adapter over the Macro-Architecture Graph. Node names are the identity;
 * a duplicate name falls back to the node id so no node is silently merged. */
std::unique_ptr<BridgeKg> make_mag_bridge_kg(const arch::MacroArchGraph& graph);

/* One interior node of a simple path between two mentioned entities. */
struct BridgeCandidate {
    std::string              entity;
    std::size_t              hops     = 0; // path length in edges
    std::uint32_t            degree   = 0;
    std::uint32_t            evidence = 0; // path edges carrying evidence
    std::vector<std::string> path;         // A ... entity ... B
    std::vector<std::string> relations;    // one per path edge
};

struct BridgeSearch {
    std::vector<BridgeCandidate> candidates;
    /* True when the bounded path enumeration hit its cap: the candidate set is
     * then a lower bound, never a claim of completeness. */
    bool truncated = false;
    /* Empty when candidates is non-empty; otherwise a typed NODATA reason. */
    std::string nodata;

    bool ok() const noexcept { return !candidates.empty(); }
};

/* Enumerates simple paths A -> B with at most max_hops edges and ranks the
 * interior nodes by (shorter path, higher degree, more evidence, name). A
 * candidate is only ever a node that lies on such a path. Typed absences:
 *   NODATA:invalid-query            empty endpoint
 *   NODATA:same-entity:<name>       A == B
 *   NODATA:limit-zero              limit == 0
 *   NODATA:endpoint-absent:<name>   endpoint not in the KG
 *   NODATA:no-bridge-within-hops:<n>
 */
BridgeSearch find_bridge_candidates(const BridgeKg& kg, std::string_view a,
                                    std::string_view b, std::size_t max_hops = 3,
                                    std::size_t limit = 8);

/* ============================================================================
 * 3. Elicitation prompt, answer verification, composition
 * ========================================================================== */

/* Minimal one-line request: name ONLY the bridge entity. Candidates are
 * listed as a bounded, sorted set so the answer is a choice, never a free
 * invention. */
std::string build_elicitation_prompt(std::string_view question, std::string_view a,
                                     std::string_view b,
                                     const std::vector<BridgeCandidate>& candidates);

struct BridgeAnswer {
    std::string                answer;   // normalized first line
    std::optional<std::string> verified;  // the matching candidate name
    std::string                nodata;    // typed refusal when !verified

    bool ok() const noexcept { return verified.has_value(); }
};

/* Accepts exactly one candidate name (case-insensitive, surrounding quotes and
 * a trailing period stripped). Anything else is a typed refusal:
 *   NODATA:bridge-empty-answer
 *   NODATA:bridge-declined
 *   NODATA:bridge-not-in-candidates:<answer>
 */
BridgeAnswer parse_bridge_answer(std::string_view text,
                                 const std::vector<BridgeCandidate>& candidates);

/* Provenance attached to an injected bridge. All fields are optional; an
 * empty field is simply omitted from the marker line. */
struct BridgeEvidence {
    std::string path;      // "A -> X -> B"
    std::string relations; // "depends_on,evidences"
    std::string digest;    // SHA-256 of the source receipt, if any
};

inline constexpr std::string_view kBridgeMarker = "[BRIDGE:v1]";

/* Prepends one provenance-marked bridge line to the original prompt. An empty
 * verified_bridge returns the original prompt BYTE-FOR-BYTE: the function
 * never invents a bridge. Verification against the KG is the caller's job
 * (elicit_bridge does it); this function only renders a verified one. */
std::string compose_augmented_prompt(std::string_view original,
                                     std::string_view verified_bridge,
                                     const BridgeEvidence& evidence = {});

/* ============================================================================
 * 4. Receipt
 * ========================================================================== */

struct BridgeReceipt {
    std::vector<EntityMention>   mentions;
    std::vector<BridgeCandidate> candidates;
    std::string                  answer;    // raw model answer
    bool                         verified = false;
    std::string                  bridge;    // verified entity
    std::vector<std::string>     path;      // verified path
    bool                         search_truncated = false; // candidate set is a lower bound
    std::string                  nodata;    // typed absence, empty on success
    std::string                  sha256;    // digest of the canonical payload
};

/* Canonical, deterministic text. `sha256` is the digest of every field above
 * it, so two equal receipts serialize byte-identically. */
std::string serialize_bridge_receipt(const BridgeReceipt& receipt);

/* ============================================================================
 * 5. Optional pre-step for the conversation/prompt assembly path
 * ========================================================================== */

struct BridgeElicitationOptions {
    bool        enabled  = false; // opt-in: the pre-step never runs silently
    bool        cut_wire = false; // reproduces the original prompt exactly
    std::size_t max_hops = 3;
    std::size_t limit    = 8;
    /* Explicit endpoints. Empty means: take the first two distinct mentions in
     * order of appearance. */
    std::string anchor_a;
    std::string anchor_b;
};

struct BridgeElicitationResult {
    std::string      original_prompt;
    std::string      elicitation_prompt;
    std::string      elicitation_answer;
    std::string      augmented_prompt; // == original when nothing verified
    std::string      final_answer;     // set only when answer_model ran
    BridgeReceipt    receipt;
    int              model_calls = 0;  // 1 elicitation + 1 answer at most
    bool             augmented   = false;
    std::string      nodata;           // typed reason when not augmented
};

/* Runs the workflow:
 *
 *   0 calls  cut-wire / disabled / no mentions / no candidates / no model
 *   1 call   candidates exist: ask for the bridge entity
 *   2 calls  the answer verified: ask the final question on the augmented prompt
 *
 * `answer_model` may be empty; then only the elicitation call happens and the
 * caller makes the second call with `augmented_prompt`. A wrong answer is a
 * typed refusal: the original prompt is returned and no second call is made.
 */
BridgeElicitationResult elicit_bridge(
    const BridgeKg& kg, const EntitySource& source, std::string_view question,
    std::string_view original_prompt,
    const std::function<std::string(std::string_view)>& ask_model,
    const std::function<std::string(std::string_view)>& answer_model,
    const BridgeElicitationOptions& opts = {});

} // namespace cyber::control
