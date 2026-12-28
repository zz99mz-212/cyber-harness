#include "cyber/overnight_mission.hpp"

#include "cyber/core.hpp"
#include "cyber/lmstudio.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::control {
namespace {

/* The judge is the L5 mission governor.  Every producer identity on the tape
 * must differ from it; replay_receipt refuses a self-graded receipt. */
constexpr std::string_view kJudgeIdentity = "L5.overnight_mission_judge";
constexpr std::string_view kDigestTag     = "CYBER-MORNING-DIGEST-V1\n";
constexpr std::string_view kTapeTag       = "CYBER-MISSION-TAPE-V1\n";
constexpr std::array<uint8_t, 4> kEventMagic{'M', 'I', 'E', '1'};

/* Tolerance for decimal dollar sums (5 * 5.0 is exact, but 0.1-style costs are
 * not); a task is refused when it would cross the line beyond this epsilon. */
constexpr double kBudgetEpsilon = 1e-9;

/* ------------------------------------------------------------------------- */
/* Canonical field framing (unambiguous: a shifted boundary cannot collide).  */
/* ------------------------------------------------------------------------- */

void append_field(std::string& out, std::string_view name, std::string_view value) {
    out += name;
    out += '=';
    out += std::to_string(value.size());
    out += ':';
    out += value;
    out += '\n';
}

void append_u32(std::string& out, std::string_view name, uint32_t value) {
    append_field(out, name, std::to_string(value));
}

void append_f64(std::string& out, std::string_view name, double value) {
    const uint64_t bits = std::bit_cast<uint64_t>(value);
    char buf[17];
    std::snprintf(buf, sizeof buf, "%016llx", static_cast<unsigned long long>(bits));
    append_field(out, name, std::string_view(buf, 16));
}

std::string f64_json(double value) {
    char buf[40];
    std::snprintf(buf, sizeof buf, "%.17g", value);
    return std::string(buf);
}

std::string json_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (const char c : text) {
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (static_cast<unsigned char>(c) < 0x20) {
                char buf[7];
                std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned>(c) & 0xffu);
                out += buf;
            } else {
                out += c;
            }
            break;
        }
    }
    return out;
}

bool is_hex64(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (const char c : s) {
        const bool digit = c >= '0' && c <= '9';
        const bool lower = c >= 'a' && c <= 'f';
        if (!digit && !lower) return false;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Synthetic clock (never reads the host clock).                              */
/* ------------------------------------------------------------------------- */

int hour_at(const MissionCharter& charter, uint64_t at_s) noexcept {
    return local_hour_at(charter.start_epoch_s, charter.tz_offset_s, at_s);
}

bool goal_bearing(const MissionEvent& ev) noexcept {
    return !ev.goal_id.empty() || ev.kind == MissionTaskKind::IrreversibleFork;
}

cyber::metrology::ReceiptEnvelope envelope_for(const MissionEvent& ev) {
    cyber::metrology::ReceiptEnvelope env;
    env.id      = ev.goal_id.empty() ? ev.event_id : ev.goal_id;
    env.producer = ev.producer.empty() ? "L2.mission_worker" : ev.producer;
    env.payload  = ev.receipt_payload;
    env.sha256   = ev.receipt_sha256;
    return env;
}

/* Producer != judge: the L5 governor re-frames the payload and recomputes the
 * digest itself; the producer's declaration is only a claim to compare with. */
bool judge_receipt(const MissionEvent& ev, std::string* actual_sha, std::string* why) {
    const cyber::metrology::ReceiptEnvelope env = envelope_for(ev);
    cyber::metrology::VerifyOptions options;
    options.judge_identity = std::string(kJudgeIdentity);
    options.require_chain  = false;
    const cyber::metrology::VerifyReport rep =
        cyber::metrology::replay_receipt(env, ev.receipt_sha256, options);
    if (rep.outcome == cyber::metrology::VerifyOutcome::Valid) {
        if (actual_sha != nullptr) *actual_sha = rep.actual_sha;
        return true;
    }
    if (why != nullptr) {
        *why = std::string("RED:receipt-") + cyber::metrology::to_string(rep.outcome) +
               ":" + rep.detail;
    }
    return false;
}

std::string make_card_id(const std::string& mission_id, const MissionEvent& ev) {
    const std::string seed = mission_id + std::string(1, '\x1f') + ev.event_id +
                            std::string(1, '\x1f') + ev.branch_id;
    return "U18-" + cyber::core::sha256_hex(seed).substr(0, 16);
}

/* ------------------------------------------------------------------------- */
/* One run's accumulator.                                                    */
/* ------------------------------------------------------------------------- */

struct RunState {
    explicit RunState(const MissionCharter& c) : charter(c) {}

    const MissionCharter& charter;

    uint32_t goals_sealed{0};
    uint32_t goals_parked{0};
    uint32_t goals_refuted{0};
    uint32_t upgrades_committed{0};
    uint32_t upgrades_rolled_back{0};
    double   spent_usd{0.0};
    double   spent_kwh{0.0};

    std::vector<std::string> sealed_shas;
    std::vector<cyber::metrology::ReceiptEnvelope> sealed_receipts;
    std::vector<std::string> pending_cards;
    std::vector<MissionEventOutcome> outcomes;
    std::vector<RungTransition> transitions;

    DegradationRung rung{DegradationRung::Rung0_FullFrontier};
    bool have_rung{false};
    std::string immune_status;

    uint32_t gpu_loads_total{0};
    uint32_t gpu_loads_in_sleep_zone{0};
    uint32_t gpu_refused_sleep_zone{0};
    uint32_t cloud_calls{0};
    uint32_t cloud_refused_budget{0};
    uint32_t deterministic_ops{0};
    uint32_t escalations_raised{0};
    uint32_t escalations_active{0};
    uint32_t escalations_active_peak{0};
    uint32_t parked_forks{0};

    bool sleep_at(uint64_t at_s) const {
        return is_local_sleep_hour(hour_at(charter, at_s));
    }

    bool cloud_available() const {
        return spent_usd < charter.budget.max_cloud_usd - kBudgetEpsilon &&
               spent_kwh < charter.budget.max_energy_kwh - kBudgetEpsilon;
    }

    bool gpu_available(bool sleep) const {
        const bool window_ok = !sleep || !charter.budget.strict_sleep_zone;
        return window_ok && spent_kwh < charter.budget.max_energy_kwh - kBudgetEpsilon;
    }

    std::string rung_reason(uint64_t at_s) const {
        const bool sleep = sleep_at(at_s);
        const bool cloud = cloud_available();
        if (!cloud && sleep) return "night+cloud-outage";
        if (!cloud) return "cloud-outage";
        if (sleep) return "sleep-zone";
        return "awake-window";
    }

    /* Records a rung change at `at_s`.  The classification is the real U17
     * ladder, not a private copy of it. */
    void sync_rung(uint64_t at_s) {
        const int hour = hour_at(charter, at_s);
        const bool sleep = is_local_sleep_hour(hour);
        DegradationInputs in;
        in.cloud_ok          = cloud_available();
        in.local_gpu_allowed = gpu_available(sleep);
        in.disk_ok           = true;
        in.db_ok             = true;
        in.local_hour_24     = hour;
        const DegradationRung next = evaluate_degradation_rung(in).rung;
        if (have_rung && next == rung) return;
        RungTransition tr;
        tr.at_s  = at_s;
        tr.rung  = next;
        tr.reason = rung_reason(at_s);
        transitions.push_back(std::move(tr));
        rung      = next;
        have_rung = true;
    }
};

void park(RunState& st, const MissionEvent& ev, MissionEventOutcome& out,
          MissionDisposition disposition, std::string detail) {
    out.disposition = disposition;
    out.detail      = std::move(detail);
    if (goal_bearing(ev)) ++st.goals_parked;
}

/* Executes a goal-bearing event and settles its claim against a receipt. */
void settle_goal(RunState& st, const MissionEvent& ev, MissionEventOutcome& out) {
    if (ev.goal_id.empty()) {
        out.detail = std::string("EXECUTED:") + mission_task_kind_name(ev.kind);
        return;
    }
    std::string sha;
    std::string why;
    if (judge_receipt(ev, &sha, &why)) {
        ++st.goals_sealed;
        st.sealed_shas.push_back(sha);
        st.sealed_receipts.push_back(envelope_for(ev));
        out.detail         = "EXECUTED:sealed";
        out.receipt_sha256 = sha;
    } else {
        ++st.goals_refuted;
        out.detail      = "REFUTED:" + why;
        out.disposition = MissionDisposition::ReceiptRejected;
    }
}

void handle_self_upgrade(RunState& st, const MissionEvent& ev, MissionEventOutcome& out) {
    if (ev.upgrade_rolled_back) {
        ++st.upgrades_rolled_back;
        out.disposition = MissionDisposition::RolledBack;
        out.detail      = "ROLLED_BACK:self-upgrade";
        return;
    }
    if (st.upgrades_committed < st.charter.budget.max_self_upgrades) {
        ++st.upgrades_committed;
        out.detail = "EXECUTED:self-upgrade-committed";
        return;
    }
    park(st, ev, out, MissionDisposition::ParkedBudget, "PARKED:upgrade-budget");
}

void handle_immune_audit(RunState& st, const MissionEvent& ev, MissionEventOutcome& out) {
    std::string verdict =
        ev.immune_verdict.empty() ? "NODATA:immune-audit-verdict-missing" : ev.immune_verdict;
    if (!ev.receipt_payload.empty()) {
        std::string sha;
        std::string why;
        if (judge_receipt(ev, &sha, &why)) {
            out.receipt_sha256 = sha;
            out.detail         = "EXECUTED:immune-audit";
        } else {
            verdict           = "NODATA:immune-audit-unanchored";
            out.detail        = "RECEIPT_REJECTED:" + why;
            out.disposition   = MissionDisposition::ReceiptRejected;
        }
    } else if (verdict.rfind("NODATA", 0) != 0) {
        /* A verdict with no receipt behind it is not evidence. */
        verdict     = "NODATA:immune-audit-unanchored";
        out.detail  = "NODATA:immune-audit-unanchored";
    }
    /* A RED verdict is sticky: a later healthy audit never erases a detected
     * compromise in the same mission. */
    if (verdict.rfind("RED", 0) == 0) {
        st.immune_status = verdict;
    } else if (st.immune_status.empty() || st.immune_status.rfind("RED", 0) != 0) {
        st.immune_status = verdict;
    }
}

/* ------------------------------------------------------------------------- */
/* Tape codec.                                                               */
/* ------------------------------------------------------------------------- */

void put_u32(std::vector<uint8_t>& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xffu));
}

void put_u64(std::vector<uint8_t>& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xffu));
}

void put_f64(std::vector<uint8_t>& out, double v) {
    put_u64(out, std::bit_cast<uint64_t>(v));
}

void put_str(std::vector<uint8_t>& out, std::string_view s) {
    put_u32(out, static_cast<uint32_t>(s.size()));
    out.insert(out.end(), s.begin(), s.end());
}

struct Reader {
    std::span<const uint8_t> bytes;
    std::size_t             pos{0};

    bool u8(uint8_t& v) {
        if (pos + 1 > bytes.size()) return false;
        v = bytes[pos++];
        return true;
    }
    bool u32(uint32_t& v) {
        if (pos + 4 > bytes.size()) return false;
        v = 0;
        for (int i = 0; i < 4; ++i) v |= static_cast<uint32_t>(bytes[pos + static_cast<std::size_t>(i)]) << (8 * i);
        pos += 4;
        return true;
    }
    bool u64(uint64_t& v) {
        if (pos + 8 > bytes.size()) return false;
        v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(bytes[pos + static_cast<std::size_t>(i)]) << (8 * i);
        pos += 8;
        return true;
    }
    bool f64(double& v) {
        uint64_t bits = 0;
        if (!u64(bits)) return false;
        v = std::bit_cast<double>(bits);
        return true;
    }
    bool str(std::string& s) {
        uint32_t len = 0;
        if (!u32(len)) return false;
        if (pos + len > bytes.size()) return false;
        s.assign(reinterpret_cast<const char*>(bytes.data() + pos), len);
        pos += len;
        return true;
    }
};

} // namespace

/* ------------------------------------------------------------------------- */
/* Public helpers.                                                           */
/* ------------------------------------------------------------------------- */

const char* mission_task_kind_name(MissionTaskKind kind) noexcept {
    switch (kind) {
    case MissionTaskKind::Deterministic:    return "Deterministic";
    case MissionTaskKind::CloudInference:   return "CloudInference";
    case MissionTaskKind::LocalGpu:         return "LocalGpu";
    case MissionTaskKind::SelfUpgrade:      return "SelfUpgrade";
    case MissionTaskKind::IrreversibleFork: return "IrreversibleFork";
    case MissionTaskKind::ImmuneAudit:      return "ImmuneAudit";
    case MissionTaskKind::GoalRefute:       return "GoalRefute";
    }
    return "Unknown";
}

const char* mission_disposition_name(MissionDisposition disposition) noexcept {
    switch (disposition) {
    case MissionDisposition::Executed:            return "Executed";
    case MissionDisposition::ParkedSleepZone:     return "ParkedSleepZone";
    case MissionDisposition::ParkedBudget:        return "ParkedBudget";
    case MissionDisposition::ParkedRung:          return "ParkedRung";
    case MissionDisposition::ParkedEscalation:    return "ParkedEscalation";
    case MissionDisposition::ParkedEscalationCap: return "ParkedEscalationCap";
    case MissionDisposition::ParkedWallBudget:    return "ParkedWallBudget";
    case MissionDisposition::ReceiptRejected:     return "ReceiptRejected";
    case MissionDisposition::RolledBack:          return "RolledBack";
    }
    return "Unknown";
}

bool is_local_sleep_hour(int local_hour_24) noexcept {
    return cyber::fleet::quiet_hours_at(local_hour_24);
}

int local_hour_at(uint64_t start_epoch_s, int32_t tz_offset_s, uint64_t at_s) noexcept {
    const int64_t local =
        static_cast<int64_t>(start_epoch_s) + static_cast<int64_t>(tz_offset_s) +
        static_cast<int64_t>(at_s);
    int64_t day = local % 86400;
    if (day < 0) day += 86400;
    return static_cast<int>(day / 3600);
}

/* ------------------------------------------------------------------------- */
/* Governor.                                                                 */
/* ------------------------------------------------------------------------- */

OvernightMissionGovernor::OvernightMissionGovernor(MissionCharter charter)
    : charter_(std::move(charter)) {}

MissionRun OvernightMissionGovernor::run(std::span<const MissionEvent> tape) const {
    RunState st(charter_);
    const OvernightBudget& budget = charter_.budget;
    st.sync_rung(0);

    for (const MissionEvent& ev : tape) {
        MissionEventOutcome out;
        out.event_id  = ev.event_id;
        out.branch_id = ev.branch_id;
        out.kind      = ev.kind;

        if (ev.at_s >= budget.max_wall_s) {
            park(st, ev, out, MissionDisposition::ParkedWallBudget, "PARKED:wall-budget");
            st.outcomes.push_back(std::move(out));
            continue;
        }

        st.sync_rung(ev.at_s);
        const bool sleep = st.sleep_at(ev.at_s);
        const bool cloud_ok = st.cloud_available();
        const bool rung_allows_cloud = st.rung != DegradationRung::Rung3_DeterministicOps &&
                                      st.rung != DegradationRung::Rung4_SafeQuiesce;
        const bool rung_allows_gpu = st.rung == DegradationRung::Rung0_FullFrontier ||
                                    st.rung == DegradationRung::Rung2_LocalAirGapped;
        const bool energy_ok = st.spent_kwh + ev.energy_kwh <=
                               budget.max_energy_kwh + kBudgetEpsilon;

        switch (ev.kind) {
        case MissionTaskKind::Deterministic: {
            if (st.rung == DegradationRung::Rung4_SafeQuiesce) {
                park(st, ev, out, MissionDisposition::ParkedRung, "PARKED:rung4-safe-quiesce");
                break;
            }
            if (!energy_ok) {
                park(st, ev, out, MissionDisposition::ParkedBudget, "PARKED:energy-budget");
                break;
            }
            st.spent_kwh += ev.energy_kwh;
            ++st.deterministic_ops;
            settle_goal(st, ev, out);
            break;
        }

        case MissionTaskKind::CloudInference: {
            if (!cloud_ok) {
                ++st.cloud_refused_budget;
                park(st, ev, out,
                     rung_allows_cloud ? MissionDisposition::ParkedBudget
                                       : MissionDisposition::ParkedRung,
                     rung_allows_cloud ? "PARKED:cloud-budget" : "PARKED:rung3-deterministic-ops");
                break;
            }
            if (!rung_allows_cloud) {
                ++st.cloud_refused_budget;
                park(st, ev, out, MissionDisposition::ParkedRung,
                     "PARKED:rung3-deterministic-ops");
                break;
            }
            if (st.spent_usd + ev.cost_usd > budget.max_cloud_usd + kBudgetEpsilon) {
                ++st.cloud_refused_budget;
                park(st, ev, out, MissionDisposition::ParkedBudget, "PARKED:cloud-budget");
                break;
            }
            if (!energy_ok) {
                park(st, ev, out, MissionDisposition::ParkedBudget, "PARKED:energy-budget");
                break;
            }
            st.spent_usd += ev.cost_usd;
            st.spent_kwh += ev.energy_kwh;
            ++st.cloud_calls;
            settle_goal(st, ev, out);
            /* Reaching a line is itself a state change: record the Rung3 (or
             * Rung2) transition at the instant it happens, not at the next
             * event. */
            st.sync_rung(ev.at_s);
            break;
        }

        case MissionTaskKind::LocalGpu: {
            if (sleep && budget.strict_sleep_zone) {
                ++st.gpu_refused_sleep_zone;
                park(st, ev, out, MissionDisposition::ParkedSleepZone,
                     "PARKED:sleep-zone-local-gpu");
                break;
            }
            if (!rung_allows_gpu) {
                park(st, ev, out, MissionDisposition::ParkedRung, "PARKED:rung-forbids-gpu");
                break;
            }
            if (!energy_ok) {
                park(st, ev, out, MissionDisposition::ParkedBudget, "PARKED:energy-budget");
                break;
            }
            st.spent_kwh += ev.energy_kwh;
            ++st.gpu_loads_total;
            if (sleep) ++st.gpu_loads_in_sleep_zone;
            settle_goal(st, ev, out);
            st.sync_rung(ev.at_s);
            break;
        }

        case MissionTaskKind::SelfUpgrade:
            handle_self_upgrade(st, ev, out);
            break;

        case MissionTaskKind::IrreversibleFork: {
            ++st.escalations_raised;
            ++st.parked_forks;
            const std::string card = make_card_id(charter_.mission_id, ev);
            st.pending_cards.push_back(card);
            out.card_id = card;
            ++st.goals_parked;
            if (st.escalations_active < budget.max_blocking_escalations) {
                ++st.escalations_active;
                st.escalations_active_peak =
                    std::max(st.escalations_active_peak, st.escalations_active);
                out.disposition = MissionDisposition::ParkedEscalation;
                out.detail      = "PARKED:u18-card-active";
            } else {
                out.disposition = MissionDisposition::ParkedEscalationCap;
                out.detail      = "PARKED:u18-card-cap";
            }
            /* Deliberately no break of the outer loop: sibling branches on the
             * same tape keep running. */
            break;
        }

        case MissionTaskKind::ImmuneAudit:
            handle_immune_audit(st, ev, out);
            break;

        case MissionTaskKind::GoalRefute:
            ++st.goals_refuted;
            out.detail = ev.note.empty() ? "REFUTED:oracle" : "REFUTED:" + ev.note;
            break;
        }

        st.outcomes.push_back(std::move(out));
    }

    MissionRun run;
    run.outcomes          = std::move(st.outcomes);
    run.rung_transitions  = std::move(st.transitions);
    run.final_rung        = st.rung;
    run.tape_sha256       = mission_tape_sha256(tape);
    run.gpu_loads_total   = st.gpu_loads_total;
    run.gpu_loads_in_sleep_zone = st.gpu_loads_in_sleep_zone;
    run.gpu_refused_sleep_zone  = st.gpu_refused_sleep_zone;
    run.cloud_calls            = st.cloud_calls;
    run.cloud_refused_budget   = st.cloud_refused_budget;
    run.deterministic_ops      = st.deterministic_ops;
    run.escalations_raised     = st.escalations_raised;
    run.escalations_active_peak = st.escalations_active_peak;
    run.parked_forks           = st.parked_forks;
    run.strict_sleep_zone      = budget.strict_sleep_zone;

    MorningDigestReceipt& d = run.digest;
    d.mission_id                = charter_.mission_id;
    d.goals_sealed              = st.goals_sealed;
    d.goals_parked              = st.goals_parked;
    d.goals_refuted             = st.goals_refuted;
    d.self_upgrades_committed   = st.upgrades_committed;
    d.self_upgrades_rolled_back = st.upgrades_rolled_back;
    d.spent_usd                 = st.spent_usd;
    d.spent_kwh                 = st.spent_kwh;
    d.sealed_receipt_shas       = std::move(st.sealed_shas);
    std::sort(st.pending_cards.begin(), st.pending_cards.end());
    d.pending_u18_card_ids      = std::move(st.pending_cards);
    d.immune_audit_status       = st.immune_status.empty() ? "NODATA:immune-audit-not-run"
                                                          : st.immune_status;
    d.sealed_receipts           = std::move(st.sealed_receipts);
    d.digest_sha256             = cyber::core::sha256_hex(canonical_digest_bytes(d));

    return run;
}

/* ------------------------------------------------------------------------- */
/* Digest encoding and verification.                                         */
/* ------------------------------------------------------------------------- */

std::string canonical_digest_bytes(const MorningDigestReceipt& digest) {
    std::string out(kDigestTag);
    append_field(out, "mission_id", digest.mission_id);
    append_u32(out, "goals_sealed", digest.goals_sealed);
    append_u32(out, "goals_parked", digest.goals_parked);
    append_u32(out, "goals_refuted", digest.goals_refuted);
    append_u32(out, "self_upgrades_committed", digest.self_upgrades_committed);
    append_u32(out, "self_upgrades_rolled_back", digest.self_upgrades_rolled_back);
    append_f64(out, "spent_usd", digest.spent_usd);
    append_f64(out, "spent_kwh", digest.spent_kwh);
    append_u32(out, "sealed_receipt_shas.count",
               static_cast<uint32_t>(digest.sealed_receipt_shas.size()));
    for (std::size_t i = 0; i < digest.sealed_receipt_shas.size(); ++i) {
        append_field(out, "sealed_receipt_shas[" + std::to_string(i) + "]",
                     digest.sealed_receipt_shas[i]);
    }
    append_u32(out, "pending_u18_card_ids.count",
               static_cast<uint32_t>(digest.pending_u18_card_ids.size()));
    for (std::size_t i = 0; i < digest.pending_u18_card_ids.size(); ++i) {
        append_field(out, "pending_u18_card_ids[" + std::to_string(i) + "]",
                     digest.pending_u18_card_ids[i]);
    }
    append_field(out, "immune_audit_status", digest.immune_audit_status);
    return out;
}

std::string morning_digest_json(const MorningDigestReceipt& digest) {
    std::string out;
    out.reserve(512);
    out += '{';
    out += "\"mission_id\":\"" + json_escape(digest.mission_id) + "\",";
    out += "\"goals_sealed\":" + std::to_string(digest.goals_sealed) + ",";
    out += "\"goals_parked\":" + std::to_string(digest.goals_parked) + ",";
    out += "\"goals_refuted\":" + std::to_string(digest.goals_refuted) + ",";
    out += "\"self_upgrades_committed\":" + std::to_string(digest.self_upgrades_committed) + ",";
    out += "\"self_upgrades_rolled_back\":" + std::to_string(digest.self_upgrades_rolled_back) + ",";
    out += "\"spent_usd\":" + f64_json(digest.spent_usd) + ",";
    out += "\"spent_kwh\":" + f64_json(digest.spent_kwh) + ",";
    out += "\"sealed_receipt_shas\":[";
    for (std::size_t i = 0; i < digest.sealed_receipt_shas.size(); ++i) {
        if (i != 0) out += ',';
        out += "\"" + json_escape(digest.sealed_receipt_shas[i]) + "\"";
    }
    out += "],\"pending_u18_card_ids\":[";
    for (std::size_t i = 0; i < digest.pending_u18_card_ids.size(); ++i) {
        if (i != 0) out += ',';
        out += "\"" + json_escape(digest.pending_u18_card_ids[i]) + "\"";
    }
    out += "],\"immune_audit_status\":\"" + json_escape(digest.immune_audit_status) + "\",";
    out += "\"digest_sha256\":\"" + json_escape(digest.digest_sha256) + "\"}";
    return out;
}

bool verify_morning_digest(const MorningDigestReceipt& digest, std::string* why) {
    auto fail = [why](std::string reason) {
        if (why != nullptr) *why = std::move(reason);
        return false;
    };

    if (!is_hex64(digest.digest_sha256)) {
        return fail("RED:digest-sha-malformed");
    }
    const std::string recomputed = cyber::core::sha256_hex(canonical_digest_bytes(digest));
    if (recomputed != digest.digest_sha256) {
        return fail("RED:digest-sha-mismatch");
    }
    if (digest.immune_audit_status.empty()) {
        return fail("NODATA:immune-audit-status-missing");
    }
    if (digest.sealed_receipt_shas.size() != digest.sealed_receipts.size()) {
        return fail("RED:sealed-receipt-count-mismatch");
    }

    cyber::metrology::VerifyOptions options;
    options.judge_identity = std::string(kJudgeIdentity);
    options.require_chain  = false;
    std::vector<std::string> seen;
    seen.reserve(digest.sealed_receipts.size());
    for (std::size_t i = 0; i < digest.sealed_receipts.size(); ++i) {
        const cyber::metrology::ReceiptEnvelope& env = digest.sealed_receipts[i];
        const cyber::metrology::VerifyReport rep = cyber::metrology::replay_receipt(
            env, env.sha256, options);
        if (rep.outcome != cyber::metrology::VerifyOutcome::Valid) {
            return fail(std::string("RED:sealed-receipt-") +
                        cyber::metrology::to_string(rep.outcome) + ":" + rep.detail);
        }
        if (rep.actual_sha != digest.sealed_receipt_shas[i]) {
            return fail("RED:sealed-receipt-sha-mismatch:" + std::to_string(i));
        }
        if (std::find(seen.begin(), seen.end(), rep.actual_sha) != seen.end()) {
            return fail("RED:sealed-receipt-duplicate");
        }
        seen.push_back(rep.actual_sha);
    }
    for (const std::string& card : digest.pending_u18_card_ids) {
        if (card.rfind("U18-", 0) != 0) return fail("RED:malformed-u18-card-id");
    }
    if (why != nullptr) why->clear();
    return true;
}

/* ------------------------------------------------------------------------- */
/* Tape codec.                                                               */
/* ------------------------------------------------------------------------- */

std::vector<uint8_t> encode_mission_event(const MissionEvent& event) {
    std::vector<uint8_t> out;
    out.reserve(128);
    out.insert(out.end(), kEventMagic.begin(), kEventMagic.end());
    out.push_back(static_cast<uint8_t>(event.kind));
    out.push_back(event.upgrade_rolled_back ? 1u : 0u);
    put_u32(out, 0); /* reserved / version */
    put_u64(out, event.at_s);
    put_f64(out, event.cost_usd);
    put_f64(out, event.energy_kwh);
    put_str(out, event.event_id);
    put_str(out, event.branch_id);
    put_str(out, event.goal_id);
    put_str(out, event.receipt_payload);
    put_str(out, event.receipt_sha256);
    put_str(out, event.producer);
    put_str(out, event.immune_verdict);
    put_str(out, event.note);
    return out;
}

std::optional<MissionEvent> decode_mission_event(std::span<const uint8_t> bytes) {
    if (bytes.size() < kEventMagic.size()) return std::nullopt;
    for (std::size_t i = 0; i < kEventMagic.size(); ++i) {
        if (bytes[i] != kEventMagic[i]) return std::nullopt;
    }
    Reader r{bytes, kEventMagic.size()};
    uint8_t kind = 0;
    uint8_t flags = 0;
    uint32_t reserved = 0;
    MissionEvent ev;
    if (!r.u8(kind) || !r.u8(flags) || !r.u32(reserved)) return std::nullopt;
    if (kind > static_cast<uint8_t>(MissionTaskKind::GoalRefute)) return std::nullopt;
    if ((flags & ~1u) != 0 || reserved != 0) return std::nullopt;
    ev.kind                 = static_cast<MissionTaskKind>(kind);
    ev.upgrade_rolled_back  = (flags & 1u) != 0;
    if (!r.u64(ev.at_s) || !r.f64(ev.cost_usd) || !r.f64(ev.energy_kwh)) return std::nullopt;
    if (!r.str(ev.event_id) || !r.str(ev.branch_id) || !r.str(ev.goal_id)) return std::nullopt;
    if (!r.str(ev.receipt_payload) || !r.str(ev.receipt_sha256) || !r.str(ev.producer)) {
        return std::nullopt;
    }
    if (!r.str(ev.immune_verdict) || !r.str(ev.note)) return std::nullopt;
    if (r.pos != bytes.size()) return std::nullopt; /* trailing bytes are a divergence */
    return ev;
}

std::string mission_tape_sha256(std::span<const MissionEvent> tape) {
    std::string blob(kTapeTag);
    for (const MissionEvent& ev : tape) {
        const std::vector<uint8_t> enc = encode_mission_event(ev);
        blob += std::to_string(enc.size());
        blob += ':';
        blob.append(reinterpret_cast<const char*>(enc.data()), enc.size());
    }
    return cyber::core::sha256_hex(blob);
}

} // namespace cyber::control
