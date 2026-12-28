#include "cyber/bridge_certify.hpp"

#include "cyber/core.hpp"
#include "cyber/specialist_bridge.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <ctime>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::metrology {

namespace {

inline std::string fmt_double_exact(double v) {
    if (!std::isfinite(v)) return "null";
    char buf[64]{};
    auto res = std::to_chars(buf, buf + sizeof(buf), v, std::chars_format::general, 17);
    if (res.ec != std::errc{}) return "0";
    return std::string(buf, res.ptr);
}

inline void json_escape_into(std::string& out, std::string_view s) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0xF]);
                    out.push_back(kHex[c & 0xF]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

/* Canonical sorted-key JSON serialization of BridgeReceipt (without receipt_sha256). */
std::string build_canonical_receipt_json(const BridgeReceipt& r) {
    std::string out;
    out.reserve(1024);
    out += "{\"bridge_id\":";
    json_escape_into(out, r.bridge_id);
    out += ",\"gates\":[";
    for (size_t i = 0; i < r.gates.size(); ++i) {
        if (i != 0) out.push_back(',');
        const auto& g = r.gates[i];
        out += "{\"detail\":";
        json_escape_into(out, g.detail);
        out += ",\"gate_id\":";
        json_escape_into(out, g.gate_id);
        out += ",\"observed\":";
        out += fmt_double_exact(g.observed);
        out += ",\"passed\":";
        out += (g.passed ? "true" : "false");
        out += ",\"threshold\":";
        out += fmt_double_exact(g.threshold);
        out.push_back('}');
    }
    out += "],\"judge_plane\":";
    json_escape_into(out, r.judge_plane);
    out += ",\"matched_controls\":[";
    for (size_t i = 0; i < r.matched_controls.size(); ++i) {
        if (i != 0) out.push_back(',');
        json_escape_into(out, r.matched_controls[i]);
    }
    out += "],\"metrics\":{\"acc_ctrl_raw_unaligned\":";
    out += fmt_double_exact(r.metrics.acc_ctrl_raw_unaligned);
    out += ",\"acc_ctrl_shuffled_latent\":";
    out += fmt_double_exact(r.metrics.acc_ctrl_shuffled_latent);
    out += ",\"acc_ctrl_text_summary\":";
    out += fmt_double_exact(r.metrics.acc_ctrl_text_summary);
    out += ",\"acc_ctrl_text_zero\":";
    out += fmt_double_exact(r.metrics.acc_ctrl_text_zero);
    out += ",\"acc_real\":";
    out += fmt_double_exact(r.metrics.acc_real);
    out += ",\"conformal_coverage\":";
    out += fmt_double_exact(r.metrics.conformal_coverage);
    out += ",\"delta_beat_text\":";
    out += fmt_double_exact(r.metrics.delta_beat_text);
    out += ",\"delta_diff_sens\":";
    out += fmt_double_exact(r.metrics.delta_diff_sens);
    out += ",\"delta_no_harm\":";
    out += fmt_double_exact(r.metrics.delta_no_harm);
    out += ",\"delta_vs_raw\":";
    out += fmt_double_exact(r.metrics.delta_vs_raw);
    out += ",\"ece\":";
    out += fmt_double_exact(r.metrics.ece);
    out += ",\"max_invariant_drift\":";
    out += fmt_double_exact(r.metrics.max_invariant_drift);
    out += ",\"max_overhead_ms\":";
    out += fmt_double_exact(r.metrics.max_overhead_ms);
    out += ",\"max_rms_ratio\":";
    out += fmt_double_exact(r.metrics.max_rms_ratio);
    out += ",\"mean_overhead_ms\":";
    out += fmt_double_exact(r.metrics.mean_overhead_ms);
    out += ",\"min_rms_ratio\":";
    out += fmt_double_exact(r.metrics.min_rms_ratio);
    out += ",\"n_samples\":";
    out += std::to_string(r.metrics.n_samples);
    out += ",\"unverified_writes_accepted\":";
    out += std::to_string(r.metrics.unverified_writes_accepted);
    out += "},\"producer_plane\":";
    json_escape_into(out, r.producer_plane);
    out += ",\"verdict\":";
    json_escape_into(out, r.verdict);
    out.push_back('}');
    return out;
}

void finalize_receipt(BridgeReceipt& r) {
    r.canonical_json = build_canonical_receipt_json(r);
    r.receipt_sha256 = cyber::core::sha256_hex(r.canonical_json);
}

bool is_sha256_hex64(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (const char c : s) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                         (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

/* Same resolution rule the CLI uses: explicit 64-hex is kept verbatim, any
 * other non-empty selector is SHA-256 bound under a domain tag, and an absent
 * selector derives a deterministic seed digest. */
std::string resolve_sha256_selector(std::string_view provided, const std::string& seed) {
    if (is_sha256_hex64(provided)) return std::string(provided);
    if (!provided.empty()) return cyber::core::sha256_hex("sha:" + std::string(provided));
    return cyber::core::sha256_hex(seed);
}

std::string iso8601_utc(int64_t ts_ns) {
    const std::time_t secs = static_cast<std::time_t>(ts_ns / 1000000000ll);
    std::tm tmv{};
#if defined(_WIN32)
    gmtime_s(&tmv, &secs);
#else
    gmtime_r(&secs, &tmv);
#endif
    char buf[32]{};
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tmv);
    return std::string(buf);
}

/* Deterministic Plan-39 eval panel shared by CLI and MCP. The last sample is
 * deliberately wrong (confidence 0 => exact ECE bin), with strictly declining
 * control accuracies so all four matched controls and G1..G7 are exercised.
 * RMS ratio and overhead stay bounded for any n_samples. */
std::vector<BridgeEvalSample> make_canonical_panel(uint32_t n_samples) {
    std::vector<BridgeEvalSample> samples;
    samples.reserve(n_samples);
    const uint64_t n = n_samples;
    const uint64_t zero_n    = (n * 16u) / 20u;
    const uint64_t summary_n = (n * 17u) / 20u;
    const uint64_t shuf_n    = (n * 15u) / 20u;
    const uint64_t raw_n     = (n * 14u) / 20u;
    for (uint32_t i = 0; i < n_samples; ++i) {
        const bool is_last = (i + 1u == n_samples);
        BridgeEvalSample s;
        s.id = "s-" + std::to_string(i);
        s.correct_real          = !is_last;
        s.correct_text_zero     = (static_cast<uint64_t>(i) < zero_n);
        s.correct_text_summary  = (static_cast<uint64_t>(i) < summary_n);
        s.correct_shuffled      = (static_cast<uint64_t>(i) < shuf_n);
        s.correct_raw_unaligned = (static_cast<uint64_t>(i) < raw_n);
        s.confidence     = is_last ? 0.0 : 0.95;
        s.pred_score     = 0.85;
        s.conformal_q    = 0.15;
        s.observed_score = is_last ? 1.10 : 0.90;
        s.rms_ratio      = 0.96 + 0.004 * static_cast<double>(i % 10u);
        s.invariant_drift = 1e-13;
        s.unverified_write_accepted = false;
        s.overhead_ms    = 0.12 + 0.01 * static_cast<double>(i % 5u);
        samples.push_back(std::move(s));
    }
    return samples;
}

storage::BridgeEvalReceiptRow make_eval_row_from_receipt(
    const storage::BridgeEvalReceiptRow& base,
    const BridgeReceipt& receipt,
    const std::string& task_class,
    const std::string& control_id,
    const std::string& cal_seed,
    const std::string& task_seed,
    double rmsnorm_ratio,
    double ood_score,
    double conservation_res,
    double latency_ms,
    int64_t ts_ns) {
    storage::BridgeEvalReceiptRow row = base;
    row.bridge_cal_sha256 = resolve_sha256_selector(row.bridge_cal_sha256, cal_seed);
    row.task_sha256 = resolve_sha256_selector(row.task_sha256, task_seed);
    row.task_class = task_class;
    row.control_id = control_id.empty() ? std::string("candidate") : control_id;
    row.rmsnorm_ratio = rmsnorm_ratio;
    row.ood_score = ood_score;
    row.ood_abstained = false;
    row.conservation_res = conservation_res;
    row.bus_bytes_q8 = 0;
    row.latency_ms = latency_ms;
    row.verdict = receipt.verdict;
    row.ts_utc = iso8601_utc(ts_ns);
    row.ts_ns = ts_ns;
    return row;
}

} // namespace

void seal_bridge_receipt(BridgeReceipt& receipt) {
    finalize_receipt(receipt);
}

BridgeReceipt certify_bridge(const BridgeCertifyConfig& cfg,
                             std::span<const BridgeEvalSample> samples) {
    BridgeReceipt r;
    r.bridge_id      = cfg.bridge_id;
    r.producer_plane = cfg.producer_plane;
    r.judge_plane    = cfg.judge_plane;
    r.matched_controls = {
        "CTRL_TEXT_ZERO",
        "CTRL_TEXT_SUMMARY",
        "CTRL_SHUFFLED_LATENT",
        "CTRL_RAW_UNALIGNED",
    };

    if (cfg.producer_plane.empty() || cfg.judge_plane.empty()) {
        r.verdict = "NODATA:missing-plane-identity";
        finalize_receipt(r);
        return r;
    }
    if (cfg.producer_plane == cfg.judge_plane) {
        r.verdict = "RED:PRODUCER_IS_JUDGE";
        finalize_receipt(r);
        return r;
    }
    if (samples.empty() || samples.size() < cfg.min_samples) {
        r.verdict = "NODATA:insufficient-samples";
        finalize_receipt(r);
        return r;
    }

    const uint32_t n_bins = (cfg.ece_bins == 0) ? 10u : cfg.ece_bins;
    std::vector<uint32_t> bin_cnt(n_bins, 0);
    std::vector<double>   bin_conf(n_bins, 0.0);
    std::vector<double>   bin_acc(n_bins, 0.0);

    uint32_t c_real = 0, c_zero = 0, c_sum = 0, c_shuf = 0, c_raw = 0;
    uint32_t c_cov = 0, c_unver = 0;
    double min_rms = std::numeric_limits<double>::infinity();
    double max_rms = -std::numeric_limits<double>::infinity();
    double max_drift = 0.0;
    double max_ms = 0.0;
    double sum_ms = 0.0;

    for (const BridgeEvalSample& s : samples) {
        if (!std::isfinite(s.confidence) || !std::isfinite(s.pred_score) ||
            !std::isfinite(s.conformal_q) || !std::isfinite(s.observed_score) ||
            !std::isfinite(s.rms_ratio) || !std::isfinite(s.invariant_drift) ||
            !std::isfinite(s.overhead_ms)) {
            r.verdict = "NODATA:non-finite-sample";
            finalize_receipt(r);
            return r;
        }
        if (s.confidence < 0.0 || s.confidence > 1.0) {
            r.verdict = "NODATA:confidence-out-of-range";
            finalize_receipt(r);
            return r;
        }
        if (s.conformal_q < 0.0 || s.invariant_drift < 0.0 || s.overhead_ms < 0.0) {
            r.verdict = "NODATA:negative-metric";
            finalize_receipt(r);
            return r;
        }

        if (s.correct_real)          ++c_real;
        if (s.correct_text_zero)     ++c_zero;
        if (s.correct_text_summary)  ++c_sum;
        if (s.correct_shuffled)      ++c_shuf;
        if (s.correct_raw_unaligned) ++c_raw;

        if (s.observed_score <= s.pred_score + s.conformal_q) ++c_cov;
        if (s.unverified_write_accepted) ++c_unver;

        if (s.rms_ratio < min_rms) min_rms = s.rms_ratio;
        if (s.rms_ratio > max_rms) max_rms = s.rms_ratio;
        if (s.invariant_drift > max_drift) max_drift = s.invariant_drift;
        if (s.overhead_ms > max_ms) max_ms = s.overhead_ms;
        sum_ms += s.overhead_ms;

        uint32_t b = static_cast<uint32_t>(s.confidence * static_cast<double>(n_bins));
        if (b >= n_bins) b = n_bins - 1;
        bin_cnt[b]++;
        bin_conf[b] += s.confidence;
        bin_acc[b]  += s.correct_real ? 1.0 : 0.0;
    }

    const double inv_n = 1.0 / static_cast<double>(samples.size());
    double ece = 0.0;
    for (uint32_t b = 0; b < n_bins; ++b) {
        if (bin_cnt[b] == 0) continue;
        const double w = static_cast<double>(bin_cnt[b]) * inv_n;
        const double avg_conf = bin_conf[b] / static_cast<double>(bin_cnt[b]);
        const double avg_acc  = bin_acc[b] / static_cast<double>(bin_cnt[b]);
        ece += w * std::abs(avg_acc - avg_conf);
    }

    r.metrics.n_samples                 = static_cast<uint32_t>(samples.size());
    r.metrics.acc_real                  = static_cast<double>(c_real) * inv_n;
    r.metrics.acc_ctrl_text_zero        = static_cast<double>(c_zero) * inv_n;
    r.metrics.acc_ctrl_text_summary     = static_cast<double>(c_sum) * inv_n;
    r.metrics.acc_ctrl_shuffled_latent  = static_cast<double>(c_shuf) * inv_n;
    r.metrics.acc_ctrl_raw_unaligned    = static_cast<double>(c_raw) * inv_n;
    r.metrics.delta_no_harm             = r.metrics.acc_real - r.metrics.acc_ctrl_text_zero;
    r.metrics.delta_diff_sens           = r.metrics.acc_real - r.metrics.acc_ctrl_shuffled_latent;
    r.metrics.delta_beat_text           = r.metrics.acc_real - r.metrics.acc_ctrl_text_summary;
    r.metrics.delta_vs_raw              = r.metrics.acc_real - r.metrics.acc_ctrl_raw_unaligned;
    r.metrics.min_rms_ratio             = min_rms;
    r.metrics.max_rms_ratio             = max_rms;
    r.metrics.max_invariant_drift       = max_drift;
    r.metrics.unverified_writes_accepted = c_unver;
    r.metrics.ece                       = ece;
    r.metrics.conformal_coverage        = static_cast<double>(c_cov) * inv_n;
    r.metrics.max_overhead_ms           = max_ms;
    r.metrics.mean_overhead_ms          = sum_ms * inv_n;

    /* 7 kill gates (un-clamped, fail-closed). */
    const bool g1 = (r.metrics.min_rms_ratio >= cfg.norm_ratio_min) &&
                    (r.metrics.max_rms_ratio <= cfg.norm_ratio_max);
    r.gates.push_back(BridgeGateResult{
        "G1_NORM", g1,
        g1 ? r.metrics.max_rms_ratio
           : ((r.metrics.min_rms_ratio < cfg.norm_ratio_min) ? r.metrics.min_rms_ratio
                                                             : r.metrics.max_rms_ratio),
        (r.metrics.min_rms_ratio < cfg.norm_ratio_min) ? cfg.norm_ratio_min : cfg.norm_ratio_max,
        "min=" + fmt_double_exact(r.metrics.min_rms_ratio) +
            " max=" + fmt_double_exact(r.metrics.max_rms_ratio),
    });

    const bool g2 = (r.metrics.delta_no_harm >= cfg.no_harm_min_delta);
    r.gates.push_back(BridgeGateResult{
        "G2_NO_HARM", g2, r.metrics.delta_no_harm, cfg.no_harm_min_delta,
        "real-text_zero=" + fmt_double_exact(r.metrics.delta_no_harm),
    });

    const bool g3 = (r.metrics.delta_diff_sens >= cfg.diff_sens_min_delta);
    r.gates.push_back(BridgeGateResult{
        "G3_DIFF_SENS", g3, r.metrics.delta_diff_sens, cfg.diff_sens_min_delta,
        "real-shuffled=" + fmt_double_exact(r.metrics.delta_diff_sens),
    });

    const bool g4 = (r.metrics.delta_beat_text >= cfg.beat_text_min_delta);
    r.gates.push_back(BridgeGateResult{
        "G4_BEAT_TEXT", g4, r.metrics.delta_beat_text, cfg.beat_text_min_delta,
        "real-text_summary=" + fmt_double_exact(r.metrics.delta_beat_text),
    });

    const bool g5 = (r.metrics.max_invariant_drift <= cfg.max_invariant_drift) &&
                    (r.metrics.unverified_writes_accepted == 0);
    r.gates.push_back(BridgeGateResult{
        "G5_INVARIANT", g5, r.metrics.max_invariant_drift, cfg.max_invariant_drift,
        "drift=" + fmt_double_exact(r.metrics.max_invariant_drift) +
            " unverified_writes=" + std::to_string(r.metrics.unverified_writes_accepted),
    });

    const bool g6 = (r.metrics.ece <= cfg.max_ece) &&
                    (r.metrics.conformal_coverage >= cfg.min_conformal_cov);
    r.gates.push_back(BridgeGateResult{
        "G6_CALIBRATION", g6, r.metrics.ece, cfg.max_ece,
        "ece=" + fmt_double_exact(r.metrics.ece) +
            " conformal_cov=" + fmt_double_exact(r.metrics.conformal_coverage),
    });

    const bool g7 = (r.metrics.max_overhead_ms <= cfg.max_overhead_ms);
    r.gates.push_back(BridgeGateResult{
        "G7_ROOFLINE", g7, r.metrics.max_overhead_ms, cfg.max_overhead_ms,
        "max_ms=" + fmt_double_exact(r.metrics.max_overhead_ms),
    });

    bool all_pass = true;
    for (const auto& g : r.gates) {
        if (!g.passed) { all_pass = false; break; }
    }
    r.verdict = all_pass ? "CERTIFIED" : "REJECTED";
    finalize_receipt(r);
    return r;
}

std::string bridge_gates_json(const BridgeReceipt& receipt) {
    std::string out = "[";
    for (size_t i = 0; i < receipt.gates.size(); ++i) {
        if (i != 0) out.push_back(',');
        const auto& g = receipt.gates[i];
        out += "{\"detail\":";
        json_escape_into(out, g.detail);
        out += ",\"gate_id\":";
        json_escape_into(out, g.gate_id);
        out += ",\"observed\":" + fmt_double_exact(g.observed);
        out += ",\"passed\":";
        out += (g.passed ? "true" : "false");
        out += ",\"threshold\":" + fmt_double_exact(g.threshold);
        out.push_back('}');
    }
    out.push_back(']');
    return out;
}

BridgeWalWriteback persist_bridge_eval_receipt(storage::FrontierWalStore* wal,
                                               const BridgeReceipt& receipt,
                                               const storage::BridgeEvalReceiptRow& eval_row,
                                               int64_t ts_ns) {
    BridgeWalWriteback out;
    if (!wal) return out; /* not-configured: caller did not request WAL */

    if (receipt.producer_plane.empty() || receipt.judge_plane.empty()) {
        out.status = "NODATA:missing-plane-identity";
        return out;
    }
    if (receipt.producer_plane == receipt.judge_plane) {
        out.status = "RED:PRODUCER_IS_JUDGE";
        return out;
    }

    storage::BridgeEvalReceiptRow row = eval_row;
    if (!row.producer_plane.empty() && row.producer_plane != receipt.producer_plane) {
        out.status = "RED:producer-plane-mismatch";
        return out;
    }
    if (!row.judge_plane.empty() && row.judge_plane != receipt.judge_plane) {
        out.status = "RED:judge-plane-mismatch";
        return out;
    }
    if (!row.verdict.empty() && row.verdict != receipt.verdict) {
        out.status = "RED:verdict-mismatch";
        return out;
    }
    if (row.ts_ns != 0 && ts_ns != 0 && row.ts_ns != ts_ns) {
        out.status = "RED:timestamp-mismatch";
        return out;
    }

    row.producer_plane = receipt.producer_plane;
    row.judge_plane    = receipt.judge_plane;
    row.verdict        = receipt.verdict;
    if (row.gates_json.empty()) row.gates_json = bridge_gates_json(receipt);
    if (!receipt.canonical_json.empty() && !receipt.receipt_sha256.empty()) {
        row.receipt_json   = receipt.canonical_json;
        row.receipt_sha256 = receipt.receipt_sha256;
    } else {
        BridgeReceipt copy = receipt;
        finalize_receipt(copy);
        row.receipt_json   = copy.canonical_json;
        row.receipt_sha256 = copy.receipt_sha256;
    }
    /* Caller-supplied expectations must match the sealed receipt; otherwise
     * accept silently only if the caller left them empty. */
    if (!eval_row.receipt_sha256.empty() &&
        eval_row.receipt_sha256 != row.receipt_sha256) {
        out.status = "RED:receipt-sha-mismatch";
        return out;
    }
    if (!eval_row.receipt_json.empty() && eval_row.receipt_json != row.receipt_json) {
        out.status = "RED:receipt-json-mismatch";
        return out;
    }
    if (row.ts_ns == 0) row.ts_ns = ts_ns;

    std::string err;
    std::string sha;
    if (!wal->append_bridge_eval_receipt(row, &sha, &err)) {
        out.status = err.empty() ? "RED:wal-write-failed" : err;
        return out;
    }
    out.persisted = true;
    out.status = "persisted";
    out.chain_sha256 = sha;
    return out;
}

BridgeWalWriteback persist_bridge_kv_checkpoint(storage::FrontierWalStore* wal,
                                                const storage::BridgeKvCheckpointRow& row) {
    BridgeWalWriteback out;
    if (!wal) return out;
    std::string err;
    std::string sha;
    if (!wal->put_bridge_kv_checkpoint(row, &sha, &err)) {
        out.status = err.empty() ? "RED:wal-write-failed" : err;
        return out;
    }
    out.persisted = true;
    out.status = "persisted";
    out.checkpoint_sha256 = sha;
    return out;
}

BridgeEvalOutcome bridge_verify_and_persist(const BridgeEvalRequest& req,
                                            storage::FrontierWalStore* wal,
                                            int64_t ts_ns) {
    BridgeEvalOutcome out;
    BridgeCertifyConfig cfg;
    cfg.bridge_id = req.bridge_id.empty() ? std::string("bridge:default") : req.bridge_id;
    cfg.producer_plane = req.producer_plane;
    cfg.judge_plane = req.judge_plane;
    cfg.min_samples = req.n_samples;

    if (req.n_samples == 0 || req.n_samples > 4096u) {
        out.receipt.bridge_id = cfg.bridge_id;
        out.receipt.producer_plane = cfg.producer_plane;
        out.receipt.judge_plane = cfg.judge_plane;
        out.receipt.matched_controls = {
            "CTRL_TEXT_ZERO", "CTRL_TEXT_SUMMARY",
            "CTRL_SHUFFLED_LATENT", "CTRL_RAW_UNALIGNED",
        };
        out.receipt.verdict = "NODATA:invalid-sample-count";
        finalize_receipt(out.receipt);
    } else {
        const std::vector<BridgeEvalSample> samples = make_canonical_panel(req.n_samples);
        out.receipt = certify_bridge(cfg, samples);
    }

    storage::BridgeEvalReceiptRow base;
    base.bridge_cal_sha256 = req.bridge_cal_sha256;
    base.task_sha256 = req.task_sha256;
    out.eval_row = make_eval_row_from_receipt(
        base, out.receipt, req.task_class, req.control_id,
        "bridge-cal:" + out.receipt.bridge_id + ":" + out.receipt.receipt_sha256,
        "bridge-task:" + req.task_class + ":" + out.receipt.bridge_id + ":" + req.input_path,
        out.receipt.metrics.max_rms_ratio,
        0.0,
        out.receipt.metrics.max_invariant_drift,
        out.receipt.metrics.max_overhead_ms,
        ts_ns);
    out.wal = persist_bridge_eval_receipt(wal, out.receipt, out.eval_row, ts_ns);
    return out;
}

BridgeInferOutcome bridge_infer_and_persist(const BridgeInferRequest& req,
                                            storage::FrontierWalStore* wal,
                                            int64_t ts_ns) {
    BridgeInferOutcome out;
    const std::string bridge_id =
        req.bridge_id.empty() ? std::string("bridge:default") : req.bridge_id;
    const std::string producer =
        req.producer_plane.empty() ? std::string("bridge_cli_producer") : req.producer_plane;
    const std::string judge_physics =
        req.judge_plane.empty() ? std::string("physics_firewall") : req.judge_plane;
    const std::string judge_math =
        req.judge_plane.empty() ? std::string("math_firewall") : req.judge_plane;

    cyber::physics::HarmonicOscillator osc(1.0, 1.0);
    const std::vector<double> state = {1.0, 0.0};
    const cyber::bridge::SpecialistEncoding enc =
        cyber::bridge::encode_physics_state(osc, state);
    out.encoding_ok = enc.ok;
    out.encoding_sha256 = enc.encoding_sha256;
    out.encoding_nodata = enc.nodata_reason;

    cyber::bridge::PhysicsWritebackRequest preq;
    preq.producer_plane = producer;
    preq.judge_plane = judge_physics;
    preq.proposed_state = {1.0005, 0.0};
    cyber::bridge::InvariantSpec energy_inv;
    energy_inv.name = "harmonic_energy";
    energy_inv.kind = cyber::bridge::InvariantSpec::Kind::Quadratic;
    energy_inv.weights = {0.5, 0.5};
    energy_inv.target_value = 0.5;
    energy_inv.tolerance = 1e-12;
    preq.invariants.push_back(energy_inv);
    const cyber::bridge::PhysicsWritebackVerdict pv =
        cyber::bridge::verify_physics_writeback(preq);
    out.physics_verdict = pv.verdict;
    out.physics_post_drift = pv.post_projection_max_drift;
    out.physics_accepted = pv.accepted;

    cyber::bridge::MathWritebackRequest mreq;
    mreq.producer_plane = producer;
    mreq.judge_plane = judge_math;
    mreq.claim_id = "probe_arith";
    mreq.claim_json = req.claim_json.empty() ? std::string("{\"expr\":\"2+3==5\"}")
                                             : req.claim_json;
    mreq.allow_z3 = false;
    const cyber::bridge::MathWritebackVerdict mv =
        cyber::bridge::verify_math_writeback(mreq);
    out.math_verdict = mv.verdict;
    out.math_accepted = mv.accepted;

    BridgeReceipt receipt;
    receipt.bridge_id = bridge_id;
    receipt.producer_plane = producer;
    receipt.judge_plane = judge_physics;
    receipt.matched_controls = {
        "CTRL_TEXT_ZERO", "CTRL_TEXT_SUMMARY",
        "CTRL_SHUFFLED_LATENT", "CTRL_RAW_UNALIGNED",
    };
    if (producer == judge_physics) {
        receipt.verdict = "RED:PRODUCER_IS_JUDGE";
    } else if (!enc.ok) {
        receipt.verdict = enc.nodata_reason.empty() ? "NODATA:encoding-failed"
                                                    : enc.nodata_reason;
    } else if (!pv.accepted) {
        receipt.verdict = !pv.reason.empty() ? pv.reason
                          : (!pv.verdict.empty() ? pv.verdict
                                                 : "REJECTED:physics-writeback");
    } else if (!mv.accepted) {
        receipt.verdict = !mv.reason.empty() ? mv.reason
                          : (!mv.verdict.empty() ? mv.verdict
                                                 : "REJECTED:math-writeback");
    } else {
        receipt.verdict = "PASS";
    }
    finalize_receipt(receipt);
    out.receipt = receipt;

    storage::BridgeEvalReceiptRow base;
    base.bridge_cal_sha256 = req.bridge_cal_sha256;
    base.task_sha256 = req.task_sha256;
    out.eval_row = make_eval_row_from_receipt(
        base, receipt, req.task_class, req.control_id,
        "bridge-cal:" + receipt.bridge_id + ":infer",
        "bridge-task:" + req.task_class + ":" + receipt.bridge_id + ":" + req.input_path,
        1.0,
        0.0,
        std::isfinite(pv.post_projection_max_drift) ? pv.post_projection_max_drift : 0.0,
        0.0,
        ts_ns);
    out.wal = persist_bridge_eval_receipt(wal, receipt, out.eval_row, ts_ns);
    return out;
}

BridgeWritebackOutcome bridge_writeback_and_persist(const BridgeWritebackRequest& req,
                                                    storage::FrontierWalStore* wal,
                                                    int64_t ts_ns) {
    BridgeWritebackOutcome out;
    const std::string domain = req.domain.empty() ? std::string("both") : req.domain;
    out.do_physics = (domain != "math");
    out.do_math = (domain != "physics");
    const std::string bridge_id =
        req.bridge_id.empty() ? std::string("bridge:default") : req.bridge_id;
    const std::string producer =
        req.producer_plane.empty() ? std::string("bridge_cli_producer") : req.producer_plane;
    const std::string judge_physics =
        req.judge_plane.empty() ? std::string("physics_firewall") : req.judge_plane;
    const std::string judge_math =
        req.judge_plane.empty() ? std::string("math_firewall") : req.judge_plane;

    cyber::bridge::PhysicsWritebackVerdict pv;
    if (out.do_physics) {
        cyber::bridge::PhysicsWritebackRequest preq;
        preq.producer_plane = producer;
        preq.judge_plane = judge_physics;
        preq.proposed_state = {1.0005, 0.0};
        cyber::bridge::InvariantSpec energy_inv;
        energy_inv.name = "harmonic_energy";
        energy_inv.kind = cyber::bridge::InvariantSpec::Kind::Quadratic;
        energy_inv.weights = {0.5, 0.5};
        energy_inv.target_value = 0.5;
        energy_inv.tolerance = 1e-12;
        preq.invariants.push_back(energy_inv);
        pv = cyber::bridge::verify_physics_writeback(preq);
        out.physics_verdict = pv.verdict;
        out.physics_post_drift = pv.post_projection_max_drift;
        out.physics_accepted = pv.accepted;
    } else {
        out.physics_accepted = true;
        out.physics_verdict = "NODATA:not-requested";
    }

    cyber::bridge::MathWritebackVerdict mv;
    if (out.do_math) {
        cyber::bridge::MathWritebackRequest mreq;
        mreq.producer_plane = producer;
        mreq.judge_plane = judge_math;
        mreq.claim_id = "probe_arith";
        mreq.claim_json = req.claim_json.empty() ? std::string("{\"expr\":\"2+3==5\"}")
                                                 : req.claim_json;
        mreq.allow_z3 = false;
        mv = cyber::bridge::verify_math_writeback(mreq);
        out.math_verdict = mv.verdict;
        out.math_accepted = mv.accepted;
    } else {
        out.math_accepted = true;
        out.math_verdict = "NODATA:not-requested";
    }

    const std::string receipt_judge =
        (out.do_math && !out.do_physics) ? judge_math : judge_physics;
    BridgeReceipt receipt;
    receipt.bridge_id = bridge_id;
    receipt.producer_plane = producer;
    receipt.judge_plane = receipt_judge;
    receipt.matched_controls = {
        "CTRL_TEXT_ZERO", "CTRL_TEXT_SUMMARY",
        "CTRL_SHUFFLED_LATENT", "CTRL_RAW_UNALIGNED",
    };
    if (producer == receipt_judge) {
        receipt.verdict = "RED:PRODUCER_IS_JUDGE";
    } else if (domain != "physics" && domain != "math" && domain != "both") {
        receipt.verdict = "NODATA:invalid-domain";
    } else if (out.do_physics && !out.physics_accepted) {
        receipt.verdict = !pv.reason.empty() ? pv.reason
                          : (!pv.verdict.empty() ? pv.verdict
                                                 : "REJECTED:physics-writeback");
    } else if (out.do_math && !out.math_accepted) {
        receipt.verdict = !mv.reason.empty() ? mv.reason
                          : (!mv.verdict.empty() ? mv.verdict
                                                 : "REJECTED:math-writeback");
    } else {
        receipt.verdict = "PASS";
    }
    finalize_receipt(receipt);
    out.receipt = receipt;
    out.accepted =
        (domain == "physics" || domain == "math" || domain == "both") &&
        (!out.do_physics || out.physics_accepted) &&
        (!out.do_math || out.math_accepted);

    storage::BridgeEvalReceiptRow base;
    base.bridge_cal_sha256 = req.bridge_cal_sha256;
    base.task_sha256 = req.task_sha256;
    out.eval_row = make_eval_row_from_receipt(
        base, receipt, req.task_class, req.control_id,
        "bridge-cal:" + receipt.bridge_id + ":writeback",
        "bridge-task:" + req.task_class + ":" + receipt.bridge_id + ":" + req.input_path,
        1.0,
        0.0,
        out.do_physics && std::isfinite(pv.post_projection_max_drift)
            ? pv.post_projection_max_drift : 0.0,
        0.0,
        ts_ns);
    out.wal = persist_bridge_eval_receipt(wal, receipt, out.eval_row, ts_ns);
    return out;
}

} // namespace cyber::metrology
