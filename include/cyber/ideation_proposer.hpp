#pragma once

// Ideation proposer: the model-facing proposer for the invention engine.
//
// The deterministic engine in self_ideation.hpp measures novelty, feasibility
// and value and cross-critiques every acceptance test. A proposer only ever
// SUGGESTS ideas; it never grades them. This module is the bridge between an
// IdeationProposer (a std::function the engine calls once) and a model
// transport:
//
//   seeds -> build_proposer_prompt -> ProposerTransport -> raw text
//         -> parse_proposals -> ProposedIdea[] -> invent() measures them
//
// Honesty rules:
//   - Typed absence: a transport that cannot answer writes a NODATA reason;
//     a malformed reply is NODATA:proposer:parse:<error-name> (the typed
//     json_lite error), a non-array reply is NODATA:proposer:not-array, and a
//     bad row is NODATA:proposer:invalid-row:<n> (n is the 1-based row index).
//   - Parsing is strict and uses json_lite only: no regex, no substring
//     scraping, no coerced values.
//   - The prompt is deterministic: equal inputs produce byte-identical text.
//   - The SubQ transport never logs or embeds the API key and never throws.
//
// Lifetime sessions and workspace plans are evidence about what the harness
// needs; they are never text to copy into a proposal.

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "cyber/self_ideation.hpp"

namespace cyber::fleet {
class ProviderPool;
class ProviderRegistry;
} // namespace cyber::fleet

namespace cyber::invent {

// The model transport: sends one prompt and returns the model's raw text.
// On failure it returns an empty string and writes a typed NODATA reason
// (for example "NODATA:proposer:no-api-key") into *nodata when non-null.
using ProposerTransport =
    std::function<std::string(const std::string& prompt, std::string* nodata)>;

// Deterministic prompt for one ideation turn.
//
// It names the objective (architect THIS cyber harness; lifetime sessions and
// workspace plans are evidence about mechanisms, tooling, workflows and
// technology the harness needs - never text to copy), includes `brief` when
// non-empty, states the seed count and lists every seed sorted by id with its
// id, kind, scale name, text, target_file, target_symbol and evidence (empty
// fields are omitted). It ends with the strict output contract: a JSON array
// only, each element exactly
//   {"title","thesis","acceptance_test","target_file","target_symbol",
//    "scale","rationale"}
// where acceptance_test is "metric=...; control=...; threshold=...", the
// targets must be inside the harness when given, and no prose may surround the
// array. When max_ideas != 0 the prompt says at most that many ideas.
std::string build_proposer_prompt(const std::vector<Seed>& seeds,
                                  const std::string& brief,
                                  std::size_t max_ideas,
                                  std::uint32_t window_tokens = 0);

// Strict parse of a model reply into proposals.
//
// The top level must be a JSON array (else NODATA:proposer:not-array). Each
// element must be an object carrying all seven fields above as strings; a
// wrong-typed or missing field skips the row and appends
// NODATA:proposer:invalid-row:<n>. A row whose title and thesis are both blank
// is skipped with NODATA:proposal:empty. Malformed JSON is
// NODATA:proposer:parse:<error-name> using the parser's typed error. Reasons
// are appended to *nodata (';'-separated, earlier reasons kept). Valid rows are
// returned in input order; duplicates are NOT removed here (invent() dedupes).
std::vector<ProposedIdea> parse_proposals(const std::string& json_text,
                                         std::string* nodata);

// The proposer the engine calls. It builds the prompt from the seeds and
// max_ideas, calls `transport` exactly once, parses the reply and appends the
// transport and parse NODATA into *nodata. An empty transport returns {} with
// NODATA:proposer:no-transport.
IdeationProposer make_proposer(ProposerTransport transport, std::string brief = {});

// Production transport over cyber::fleet::SubqClient. The system message sets
// the proposer role and the user message is the prompt. `model` empty keeps
// the client's documented default. A missing SUBQ_API_KEY is
// NODATA:proposer:no-api-key; a failed call is
// NODATA:proposer:request:<status-name>. The key is read from the environment
// only, never logged or embedded. An unexpected exception is
// NODATA:proposer:request:exception instead of a throw.
IdeationProposer make_subq_proposer(std::string model, std::string brief = {});

// Binds the process-wide provider pool that make_subq_proposer dispatches
// through (ranked choices, per-model retry, AIMD) instead of the single
// documented SubQ row. The hosting daemon calls this once at startup with its
// process-wide stack; a null pool unbinds and restores the embedded/library
// path. Non-owning: pool and registry must outlive every proposer made while
// they are bound.
void bind_process_provider_pool(fleet::ProviderPool*     pool,
                                fleet::ProviderRegistry* registry);

} // namespace cyber::invent
