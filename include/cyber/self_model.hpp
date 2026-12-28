#pragma once

/*
 * Self-model (cyber::self)
 * ========================
 *
 * An honest, bounded picture of the harness's own state, assembled from the
 * durable records it already owns - never from a claim:
 *   - capability registry + self-check report (what is proved right now),
 *   - workspace index (how much code it can see and how stale that view is),
 *   - goal store (what work exists and whether it is parked/retired),
 *   - control ledger (sessions, P5 verdicts, sabotage vectors, failure reasons),
 *   - the last mutation measurement,
 *   - the declared tunables (the limits it is running under).
 *
 * Every source that cannot be read becomes a typed `NODATA:<reason>` field,
 * never a zero or a guess.  `derive_gaps()` turns the typed gaps into concrete
 * next actions, so the model is actionable rather than a dashboard.
 *
 * The canonical form is deterministic: the SHA-256 is the identity of the
 * model and changes only when a fact changes (not when it is re-rendered).
 */

#include "cyber/capability.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace cyber::self {

/* What one probe returned.  A probe reports exactly one verdict:
 *   Exercised / Observed - the call path ran and its evidence was observed;
 *   NoData               - the capability could not be measured here, with a
 *                          typed reason (`NODATA:<why>`);
 *   Failed               - the probe ran and contradicted the claim.  A
 *                          failure is never folded into NoData or admissible.
 */
enum class ProbeVerdict { Exercised, Observed, NoData, Failed };

const char* probe_verdict_name(ProbeVerdict verdict) noexcept;

struct ProbeOutcome {
    std::string  capability_id;
    ProbeVerdict verdict = ProbeVerdict::NoData;
    /* Typed `NODATA:<why>` / `RED:<why>` for NoData/Failed; empty otherwise. */
    std::string  reason;
};

struct Options {
    std::string harness_root = ".";
    /* Defaults: <root>/build/cyberd_control.db, <root>/.cyber/goals.db.
     * Empty index_db is a typed NODATA (no index configured). */
    std::string control_db;
    std::string goals_db;
    std::string index_db;
    /* Optional already-computed self-check report (the CLI passes the same one
     * `cyber self-check` prints).  Null => run a self-check with `probes`. */
    const cyber::capability::SelfCheckReport* capabilities_report = nullptr;
    /* Live probe callbacks for the self-check this assembler runs when no
     * report is supplied.  Pass the SAME set the shipped `cyber self-check`
     * uses so the persisted census is the live one, never a second, weaker
     * probe set.  Null => no external probes (typed NoData, never a pass). */
    const cyber::capability::SelfCheckProbes* probes = nullptr;
    /* Already-derived per-probe outcomes, highest precedence.  When set the
     * census is computed from exactly these verdicts (the same function the
     * report path uses), so a caller that already parsed a live check cannot
     * drift from it.
     */
    const std::vector<ProbeOutcome>* probe_outcomes = nullptr;
    /* Index older than this is reported as stale. */
    uint64_t index_stale_after_s = 7ull * 24ull * 3600ull;
};

struct Gap {
    std::string id;
    std::string state;       /* typed reason */
    std::string next_action; /* concrete, from the refusal class */
};

/* The census repeats what the probes returned - it never rounds a result up. */
struct CapabilityCensus {
    std::uint64_t total = 0;
    std::uint64_t admissible = 0; /* Exercised + Observed */
    std::uint64_t nodata = 0;
    std::uint64_t failures = 0;   /* Failed: claimed but not proved */
    std::string   registry_sha;
    /* Every NoData outcome, each naming its reason (sorted by id). */
    std::vector<ProbeOutcome> nodata_entries;
    /* Every failure, kept separate from NoData and admissible (sorted by id). */
    std::vector<ProbeOutcome> failure_entries;
};

/* Tallies exactly what the probes returned: Exercised/Observed are
 * admissible, NoData stays NoData with its reason, Failed is a failure.  An
 * empty reason on a NoData/Failed outcome becomes `NODATA:reason-missing` /
 * `RED:reason-missing`, never an empty string.  Deterministic (sorted by id). */
CapabilityCensus census_from_probe_outcomes(const std::vector<ProbeOutcome>& outcomes);

/* Parses the `capabilities` array of a `cyber self-check --json` report into
 * one verdict per capability: Exercised/Observed -> admissible, NoData (and
 * any non-admissible state) -> NoData with its typed reason, Failed -> failure.
 * Strict: malformed JSON is a typed error and leaves `out` untouched.  This is
 * the one bridge from the shipped self-check to the self-model census, so the
 * two receipts cannot be produced by two different tallies. */
bool parse_self_check_outcomes(const std::string& json, std::vector<ProbeOutcome>* out,
                               std::string* err);

/* Census of an already-run self-check report, derived from its per-capability
 * outcomes.  Only when the report carries no parseable capability array (a
 * hand-built fixture) does it fall back to the report's scalar tally, and then
 * every missing entry is named as a typed absence instead of being dropped. */
CapabilityCensus census_from_self_check_report(
    const cyber::capability::SelfCheckReport& report);

/* Persist/restore the probe outcomes so a restart cannot silently promote a
 * NoData capability.  Line format: `id<TAB>verdict<TAB>reason`, sorted by id,
 * verdict one of exercised/observed/nodata/failed.  Parsing is strict: a
 * malformed line is a typed error and leaves `out` untouched.  A reloaded
 * NoData entry stays NoData - reload never upgrades it. */
std::string serialize_probe_outcomes(const std::vector<ProbeOutcome>& outcomes);
bool parse_probe_outcomes(const std::string& text, std::vector<ProbeOutcome>* out,
                          std::string* err);
bool save_probe_outcomes(const std::string& path,
                         const std::vector<ProbeOutcome>& outcomes, std::string* err);
bool load_probe_outcomes(const std::string& path, std::vector<ProbeOutcome>* out,
                         std::string* err);

/* Post-state receipt check.
 *
 * A probe is accepted only when it produced an observable state change: the
 * post-state digest differs from the pre-state digest, and the 64-hex receipt
 * is the SHA-256 of that post-state.  A probe that returns a constant without
 * touching observable state has pre == post and is rejected as
 * `RED:vacuous-probe`; a receipt that does not match the post-state is
 * `RED:receipt-mismatch`; a missing/short receipt is `NODATA:no-evidence-receipt`.
 */
struct ProbeReceiptCheck {
    bool        accepted = false;
    std::string verdict; /* "ACCEPTED" or a typed RED:/NODATA: reason */
};

ProbeReceiptCheck check_probe_receipt(const std::string& pre_state_digest,
                                     const std::string& post_state_digest,
                                     const std::string& receipt);

/* Runs `probe` between two `state_digest()` captures and checks the receipt it
 * returned.  This is the call path the tests exercise: a fake probe that does
 * not mutate state is vacuous, a real one that mutates it is accepted. */
ProbeReceiptCheck run_probe_with_receipt(const std::function<std::string()>& state_digest,
                                        const std::function<std::string()>& probe);

struct SelfModel {
    std::string schema = "cyber.self_model.v1";
    std::string harness_root;
    std::string git_rev;      /* "NODATA:<reason>" when unreadable */
    /* Generation stamp: the newest durable-input mtime in nanoseconds (0 when
     * there is no input).  It is a function of the inputs, never of the wall
     * clock, so writing the same model twice is byte-identical. */
    std::string generated_ns;

    CapabilityCensus capabilities;

    std::string   index_status = "NODATA:not-assembled";
    std::uint64_t index_files = 0;
    std::uint64_t index_symbols = 0;
    std::uint64_t index_age_s = 0;

    std::uint64_t goals_active = 0;
    std::uint64_t goals_parked = 0;
    std::uint64_t goals_retired = 0;

    std::uint64_t sessions_total = 0;
    std::uint64_t sessions_sealed = 0;
    std::uint64_t sessions_failed = 0;
    std::uint64_t sessions_executing = 0;
    std::uint64_t sessions_verifying = 0;

    std::map<std::string, std::uint64_t> p5_verdicts;
    std::map<std::string, std::uint64_t> sabotage_vectors;
    std::map<std::string, std::uint64_t> failure_reasons;

    std::string   mutation_last_verdict;
    double        mutation_last_kill_rate = -1.0; /* -1 = not recorded */
    std::uint64_t mutation_last_mutants = 0;

    std::vector<std::pair<std::string, double>> tunables;
    /* "MEASURED" when the tunables came from the TunableRegistry (and, when
     * present, .cyber/tunables.tsv applied cleanly); otherwise a typed
     * NODATA:<why>.  A partial load is never silently reported as measured. */
    std::string tunables_status = "NODATA:not-assembled";

    std::vector<Gap> gaps;
    std::string      sha256;
};

/* Deterministic JSON body including every field but `sha256`. */
std::string canonical(const SelfModel& model);
/* canonical() + the sha256 field (computed over canonical()). */
std::string to_json(const SelfModel& model);
/* Human-readable summary, one fact per line, gaps last. */
std::string render(const SelfModel& model);

/* Typed gaps -> concrete next actions. Pure; safe to call on a partial model. */
std::vector<Gap> derive_gaps(const SelfModel& model);

/* Reads the durable sources. Missing sources become typed NODATA.
 *
 * Re-entrant calls (assemble() already running on this thread - assemble()
 * runs a self-check when no report is supplied, and that self-check runs the
 * self.model probe, which assembles again) never run a nested self-check.
 * They return a placeholder whose state strings and gap are
 * `NODATA:self-model:reentrant`.  A nested call that already supplies a report
 * or outcomes cannot recurse, so it is allowed to proceed and is measured
 * honestly.  The guard is thread_local and RAII, so concurrent assembles on
 * different threads are independent and an exception cannot leave it stuck. */
SelfModel assemble(const Options& options);

} // namespace cyber::self
