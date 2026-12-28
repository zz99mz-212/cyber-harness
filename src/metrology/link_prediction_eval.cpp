#include "cyber/link_prediction_eval.hpp"

#include "cyber/core.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::linkpred {

namespace {

/* ------------------------------------------------------------------ */
/* Canonical JSON                                                      */
/* ------------------------------------------------------------------ */

std::string json_escape(std::string_view in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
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
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string q(std::string_view s) { return "\"" + json_escape(s) + "\""; }

std::string num(double v) {
    if (!std::isfinite(v)) return "null";
    if (v == 0.0) v = 0.0; /* normalise -0.0 */
    char buf[64];
    const auto res = std::to_chars(buf, buf + sizeof(buf), v);
    if (res.ec != std::errc{}) return "null";
    return std::string(buf, res.ptr);
}

std::string u64(std::uint64_t v) { return std::to_string(v); }
std::string u32(std::uint32_t v) { return std::to_string(v); }
std::string boolean(bool v) { return v ? "true" : "false"; }

std::string provenance_json(const Provenance& p) {
    return "{\"source_repo\":" + q(p.source_repo) +
           ",\"source_commit\":" + q(p.source_commit) +
           ",\"epoch_id\":" + q(p.epoch_id) +
           ",\"evidence_sha256\":" + q(p.evidence_sha256) + "}";
}

std::string string_array(const std::vector<std::string>& values) {
    std::string out = "[";
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i != 0) out += ",";
        out += q(values[i]);
    }
    out += "]";
    return out;
}

std::vector<std::string> sorted_copy(std::vector<std::string> values) {
    std::sort(values.begin(), values.end());
    return values;
}

bool has_duplicate(const std::vector<std::string>& values) {
    std::vector<std::string> v = sorted_copy(values);
    return std::adjacent_find(v.begin(), v.end()) != v.end();
}

bool has_empty(const std::vector<std::string>& values) {
    return std::any_of(values.begin(), values.end(),
                       [](const std::string& s) { return s.empty(); });
}

bool starts_with(std::string_view s, std::string_view prefix) {
    return s.size() >= prefix.size() && s.substr(0, prefix.size()) == prefix;
}

/* ------------------------------------------------------------------ */
/* Validation helpers                                                  */
/* ------------------------------------------------------------------ */

std::string prereg_shape_reason(const Prereg& p) {
    if (p.schema != kPreregSchema) return "RED:prereg-invalid:schema";
    if (p.experiment_id.empty()) return "NODATA:prereg-incomplete:experiment_id";
    if (p.split_id.empty()) return "NODATA:prereg-incomplete:split_id";
    if (p.dataset_sha256.empty()) return "NODATA:prereg-incomplete:dataset_sha256";
    if (!is_sha256_hex(p.dataset_sha256)) return "RED:prereg-invalid:dataset_sha256";
    if (p.control_id.empty()) return "NODATA:prereg-incomplete:control_id";
    if (p.metric == Metric::HitsAtK && p.hits_k == 0) return "RED:prereg-invalid:hits_k";
    if (!std::isfinite(p.equivalence_lower) || !std::isfinite(p.equivalence_upper) ||
        !(p.equivalence_lower < p.equivalence_upper)) {
        return "RED:prereg-invalid:equivalence_bounds";
    }
    if (!(p.alpha > 0.0 && p.alpha < 0.5)) return "RED:prereg-invalid:alpha";
    return {};
}

std::string provenance_reason(const Provenance& p, std::string_view who) {
    if (!provenance_identity_complete(p) || p.evidence_sha256.empty()) {
        return "NODATA:provenance-absent";
    }
    if (!is_sha256_hex(p.evidence_sha256)) {
        return "RED:provenance-invalid:" + std::string(who) + "-evidence-sha256";
    }
    return {};
}

std::string corpus_shape_reason(const Corpus& c) {
    if (c.schema != kCorpusSchema) return "RED:corpus-invalid:schema";
    if (c.dataset_id.empty()) return "RED:corpus-invalid:dataset_id";
    if (c.split_id.empty()) return "RED:corpus-invalid:split_id";
    if (c.label != kMeasuredLabel && c.label != kSyntheticLabel) {
        return "RED:corpus-invalid:label";
    }
    if (has_empty(c.train_edge_ids) || has_empty(c.test_edge_ids)) {
        return "RED:corpus-invalid:edge-id";
    }
    if (has_duplicate(c.train_edge_ids)) return "RED:corpus-invalid:duplicate-train-edge";
    if (has_duplicate(c.test_edge_ids)) return "RED:corpus-invalid:duplicate-test-edge";
    return {};
}

std::string predictions_shape_reason(const Predictions& p) {
    if (p.schema != kPredictionsSchema) return "RED:corpus-invalid:predictions-schema";
    std::set<std::string> seen;
    for (const auto& query : p.queries) {
        if (query.query_id.empty()) return "RED:corpus-invalid:query-id";
        if (!seen.insert(query.query_id).second) {
            return "RED:corpus-invalid:duplicate-query-id";
        }
    }
    return {};
}

} // namespace

/* ------------------------------------------------------------------ */
/* Identity / provenance                                               */
/* ------------------------------------------------------------------ */

bool is_sha256_hex(std::string_view hex) noexcept {
    if (hex.size() != 64) return false;
    for (char c : hex) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}

bool provenance_identity_complete(const Provenance& p) noexcept {
    return !p.source_repo.empty() && !p.source_commit.empty() && !p.epoch_id.empty();
}

bool provenance_complete(const Provenance& p) noexcept {
    return provenance_identity_complete(p) && is_sha256_hex(p.evidence_sha256);
}

const char* metric_name(Metric metric) noexcept {
    return metric == Metric::Mrr ? "mrr" : "hits_at_k";
}

std::optional<Metric> parse_metric(std::string_view text) noexcept {
    if (text == "mrr") return Metric::Mrr;
    if (text == "hits_at_k" || text == "hits@k") return Metric::HitsAtK;
    return std::nullopt;
}

/* ------------------------------------------------------------------ */
/* Pre-registration                                                    */
/* ------------------------------------------------------------------ */

std::string prereg_canonical_json(const Prereg& p) {
    std::string out = "{";
    out += "\"schema\":" + q(p.schema);
    out += ",\"experiment_id\":" + q(p.experiment_id);
    out += ",\"hypothesis\":" + q(p.hypothesis);
    out += ",\"dataset_sha256\":" + q(p.dataset_sha256);
    out += ",\"split_id\":" + q(p.split_id);
    out += ",\"seed\":" + u64(p.seed);
    out += ",\"metric\":" + q(metric_name(p.metric));
    out += ",\"hits_k\":" + u32(p.hits_k);
    out += ",\"equivalence_lower\":" + num(p.equivalence_lower);
    out += ",\"equivalence_upper\":" + num(p.equivalence_upper);
    out += ",\"alpha\":" + num(p.alpha);
    out += ",\"control_id\":" + q(p.control_id);
    out += ",\"provenance\":" + provenance_json(p.provenance);
    out += "}";
    return out;
}

std::string prereg_sha256(const Prereg& p) {
    return cyber::core::sha256_hex(prereg_canonical_json(p));
}

void seal_prereg(Prereg& p) { p.prereg_sha256 = prereg_sha256(p); }

/* ------------------------------------------------------------------ */
/* Corpus / predictions                                                */
/* ------------------------------------------------------------------ */

bool corpus_is_synthetic(const Corpus& corpus) noexcept {
    return corpus.label == kSyntheticLabel;
}

std::string corpus_canonical_json(const Corpus& c) {
    std::string out = "{";
    out += "\"schema\":" + q(c.schema);
    out += ",\"dataset_id\":" + q(c.dataset_id);
    out += ",\"split_id\":" + q(c.split_id);
    out += ",\"label\":" + q(c.label);
    out += ",\"train_edge_ids\":" + string_array(sorted_copy(c.train_edge_ids));
    out += ",\"test_edge_ids\":" + string_array(sorted_copy(c.test_edge_ids));
    out += "}";
    return out;
}

std::string corpus_content_sha256(const Corpus& c) {
    return cyber::core::sha256_hex(corpus_canonical_json(c));
}

std::string predictions_canonical_json(const Predictions& p) {
    std::vector<RankedQuery> queries = p.queries;
    std::sort(queries.begin(), queries.end(),
              [](const RankedQuery& a, const RankedQuery& b) {
                  return a.query_id < b.query_id;
              });
    std::string out = "{\"schema\":" + q(p.schema) + ",\"queries\":[";
    for (std::size_t i = 0; i < queries.size(); ++i) {
        if (i != 0) out += ",";
        out += "{\"query_id\":" + q(queries[i].query_id) +
               ",\"rank\":" + u32(queries[i].rank) +
               ",\"control_rank\":" + u32(queries[i].control_rank) + "}";
    }
    out += "]}";
    return out;
}

std::string predictions_sha256(const Predictions& p) {
    return cyber::core::sha256_hex(predictions_canonical_json(p));
}

/* ------------------------------------------------------------------ */
/* Metrics                                                             */
/* ------------------------------------------------------------------ */

RankMetrics rank_metrics(const std::vector<RankedQuery>& queries,
                         std::uint32_t k, bool control) noexcept {
    RankMetrics m;
    m.n = queries.size();
    if (m.n == 0) return m;
    double rr_sum = 0.0;
    std::uint64_t hits = 0;
    for (const auto& query : queries) {
        const std::uint32_t rank = control ? query.control_rank : query.rank;
        if (rank == 0) continue;
        rr_sum += 1.0 / static_cast<double>(rank);
        if (k != 0 && rank <= k) ++hits;
    }
    m.mrr = rr_sum / static_cast<double>(m.n);
    m.hits = hits;
    m.hits_at_k = static_cast<double>(hits) / static_cast<double>(m.n);
    return m;
}

std::vector<double> per_query_scores(const std::vector<RankedQuery>& queries,
                                     Metric metric, std::uint32_t k,
                                     bool control) {
    std::vector<double> out;
    out.reserve(queries.size());
    for (const auto& query : queries) {
        const std::uint32_t rank = control ? query.control_rank : query.rank;
        if (metric == Metric::Mrr) {
            out.push_back(rank == 0 ? 0.0 : 1.0 / static_cast<double>(rank));
        } else {
            out.push_back((rank != 0 && rank <= k) ? 1.0 : 0.0);
        }
    }
    return out;
}

TostOutcome paired_equivalence_tost(const std::vector<double>& candidate,
                                    const std::vector<double>& control,
                                    double lower, double upper,
                                    double alpha) noexcept {
    TostOutcome out;
    if (candidate.size() != control.size() || candidate.size() < 2) return out;
    if (!std::isfinite(lower) || !std::isfinite(upper) || !(lower < upper) ||
        !(alpha > 0.0 && alpha < 0.5)) {
        return out;
    }
    const double center = 0.5 * (lower + upper);
    const double margin = 0.5 * (upper - lower);
    const std::size_t n = candidate.size();
    std::vector<double> shifted(n);
    std::vector<double> zeros(n, 0.0);
    for (std::size_t i = 0; i < n; ++i) {
        const double d = candidate[i] - control[i] - center;
        if (!std::isfinite(d)) return out;
        shifted[i] = d;
    }
    const cyber::stats::TostResult r =
        cyber::stats::tost_paired(shifted.data(), zeros.data(), n, margin, alpha);
    if (!r.valid) return out;
    out.valid = true;
    out.equivalent = r.non_inferior;
    out.diff = r.diff + center;
    out.ci_lo = r.ci_lo + center;
    out.ci_hi = r.ci_hi + center;
    out.p_lower = r.p_lower;
    out.p_upper = r.p_upper;
    return out;
}

std::string classify_link_verdict(const TostOutcome& tost, bool heldout,
                                  bool synthetic) noexcept {
    if (!heldout) return "NODATA:no-heldout-corpus";
    if (!tost.valid) return "NODATA:tost-invalid";
    if (synthetic) return "MODEL:synthetic-corpus";
    if (!tost.equivalent) return "INCONCLUSIVE:not-equivalent";
    if (tost.diff > 0.0) return "PASS:equivalent-positive";
    return "FAIL:equivalent-non-positive";
}

/* ------------------------------------------------------------------ */
/* Receipt                                                             */
/* ------------------------------------------------------------------ */

std::string Evaluation::payload_json() const {
    std::string out = "{";
    out += "\"schema\":" + q(schema);
    out += ",\"verdict\":" + q(verdict);
    out += ",\"label\":" + q(label);
    out += ",\"measured\":" + boolean(measured);
    out += ",\"prereg_sha256\":" + q(prereg_sha256);
    out += ",\"dataset_sha256\":" + q(dataset_sha256);
    out += ",\"predictions_sha256\":" + q(predictions_sha256);
    out += ",\"provenance\":" + provenance_json(provenance);
    out += ",\"candidate\":{\"mrr\":" + num(candidate.mrr) +
           ",\"hits_at_k\":" + num(candidate.hits_at_k) +
           ",\"hits\":" + u64(candidate.hits) +
           ",\"n\":" + u64(candidate.n) + "}";
    out += ",\"control\":{\"mrr\":" + num(control.mrr) +
           ",\"hits_at_k\":" + num(control.hits_at_k) +
           ",\"hits\":" + u64(control.hits) +
           ",\"n\":" + u64(control.n) + "}";
    out += ",\"tost\":{\"valid\":" + boolean(tost.valid) +
           ",\"equivalent\":" + boolean(tost.equivalent) +
           ",\"diff\":" + num(tost.diff) +
           ",\"ci_lo\":" + num(tost.ci_lo) +
           ",\"ci_hi\":" + num(tost.ci_hi) +
           ",\"p_lower\":" + num(tost.p_lower) +
           ",\"p_upper\":" + num(tost.p_upper) + "}";
    out += ",\"hits_ci\":{\"lo\":" + num(hits_ci.lo) +
           ",\"hi\":" + num(hits_ci.hi) +
           ",\"valid\":" + boolean(hits_ci.valid) + "}";
    out += ",\"leaked_edges\":" + u64(leaked_edges);
    out += "}";
    return out;
}

std::string Evaluation::to_json() const {
    std::string out = payload_json();
    out.pop_back(); /* '}' */
    out += ",\"receipt_sha256\":" + q(receipt_sha256) + "}";
    return out;
}

/* ------------------------------------------------------------------ */
/* Evaluation                                                          */
/* ------------------------------------------------------------------ */

Evaluation evaluate_link_prediction(const Prereg& prereg, const Corpus& corpus,
                                    const Predictions& predictions) {
    Evaluation ev;
    ev.prereg_sha256 = prereg.prereg_sha256;
    ev.dataset_sha256 = corpus_content_sha256(corpus);
    ev.predictions_sha256 = predictions_sha256(predictions);
    ev.provenance = prereg.provenance;

    auto finish = [&ev](std::string verdict) -> Evaluation {
        ev.verdict = std::move(verdict);
        if (starts_with(ev.verdict, "RED:")) {
            ev.label = "RED";
        } else if (starts_with(ev.verdict, "NODATA:")) {
            ev.label = "NODATA";
        } else if (starts_with(ev.verdict, "MODEL:")) {
            ev.label = "MODEL";
        } else {
            ev.label = "MEASURED";
        }
        ev.measured = ev.label == "MEASURED";
        ev.receipt_sha256 = cyber::core::sha256_hex(ev.payload_json());
        return ev;
    };

    /* 1. Pre-registration shape. */
    if (const std::string r = prereg_shape_reason(prereg); !r.empty()) return finish(r);

    /* 2. Pre-registration provenance (Plan 04 §7.2). */
    if (const std::string r = provenance_reason(prereg.provenance, "prereg"); !r.empty()) {
        return finish(r);
    }

    /* 3. Seal: an unsealed pre-registration is NODATA, a tampered one is RED. */
    if (prereg.prereg_sha256.empty()) return finish("NODATA:prereg-unsealed");
    if (!is_sha256_hex(prereg.prereg_sha256)) {
        return finish("RED:prereg-invalid:prereg_sha256");
    }
    if (prereg.prereg_sha256 != prereg_sha256(prereg)) {
        return finish("RED:prereg-digest-mismatch");
    }

    /* 4. Corpus shape and provenance. */
    if (const std::string r = corpus_shape_reason(corpus); !r.empty()) return finish(r);
    if (const std::string r = provenance_reason(corpus.provenance, "corpus"); !r.empty()) {
        return finish(r);
    }

    /* 5. Dataset digest: the pre-registered dataset must be the one evaluated. */
    if (prereg.dataset_sha256 != ev.dataset_sha256) {
        return finish("RED:dataset-sha-mismatch");
    }

    /* 6. Evidence digest and epoch identity. */
    if (prereg.provenance.evidence_sha256 != ev.dataset_sha256) {
        return finish("RED:provenance-evidence-mismatch");
    }
    if (corpus.provenance.evidence_sha256 != ev.dataset_sha256) {
        return finish("RED:provenance-evidence-mismatch");
    }
    if (prereg.provenance.source_repo != corpus.provenance.source_repo ||
        prereg.provenance.source_commit != corpus.provenance.source_commit ||
        prereg.provenance.epoch_id != corpus.provenance.epoch_id) {
        return finish("RED:provenance-epoch-mismatch");
    }

    /* 7. Held-out data is required for any measured verdict. */
    if (corpus.test_edge_ids.empty()) return finish("NODATA:no-heldout-corpus");

    /* 8. Predictions shape. */
    if (const std::string r = predictions_shape_reason(predictions); !r.empty()) {
        return finish(r);
    }

    /* 9. Train/test leak (edges or predicted query ids drawn from train). */
    {
        const std::set<std::string> train(corpus.train_edge_ids.begin(),
                                         corpus.train_edge_ids.end());
        std::uint64_t leaked = 0;
        for (const auto& edge : corpus.test_edge_ids) {
            if (train.count(edge) != 0) ++leaked;
        }
        for (const auto& query : predictions.queries) {
            if (train.count(query.query_id) != 0) ++leaked;
        }
        ev.leaked_edges = leaked;
        if (leaked != 0) return finish("RED:train-test-leak");
    }

    /* 10. Predictions are required and must target held-out edges. */
    if (predictions.queries.empty()) return finish("NODATA:no-predictions");
    {
        const std::set<std::string> heldout(corpus.test_edge_ids.begin(),
                                           corpus.test_edge_ids.end());
        for (const auto& query : predictions.queries) {
            if (heldout.count(query.query_id) == 0) {
                return finish("RED:corpus-invalid:query-not-heldout");
            }
        }
    }

    /* 11. Metrics, exact interval and paired TOST. */
    ev.candidate = rank_metrics(predictions.queries, prereg.hits_k, false);
    ev.control = rank_metrics(predictions.queries, prereg.hits_k, true);
    ev.hits_ci = cyber::stats::clopper_pearson(ev.candidate.hits, ev.candidate.n,
                                              1.0 - prereg.alpha);
    const std::vector<double> cand_scores =
        per_query_scores(predictions.queries, prereg.metric, prereg.hits_k, false);
    const std::vector<double> ctrl_scores =
        per_query_scores(predictions.queries, prereg.metric, prereg.hits_k, true);
    ev.tost = paired_equivalence_tost(cand_scores, ctrl_scores,
                                     prereg.equivalence_lower,
                                     prereg.equivalence_upper, prereg.alpha);

    const bool heldout = !corpus.test_edge_ids.empty();
    const bool synthetic = corpus_is_synthetic(corpus);
    if (!ev.tost.valid && predictions.queries.size() < 2) {
        return finish("NODATA:insufficient-pairs");
    }
    return finish(classify_link_verdict(ev.tost, heldout, synthetic));
}

/* ------------------------------------------------------------------ */
/* Synthetic fixture                                                   */
/* ------------------------------------------------------------------ */

SyntheticFixture make_synthetic_fixture(std::uint64_t seed, SyntheticMode mode,
                                        std::size_t n_queries) {
    if (n_queries < 4) n_queries = 4;

    SyntheticFixture f;
    f.corpus.dataset_id = "synthetic-link-prediction";
    f.corpus.label = kSyntheticLabel;
    f.corpus.split_id = "train:" + std::to_string(n_queries * 2) +
                        "/test:" + std::to_string(n_queries);
    for (std::size_t i = 0; i < n_queries * 2; ++i) {
        f.corpus.train_edge_ids.push_back("train:e:" + std::to_string(i));
    }
    for (std::size_t i = 0; i < n_queries; ++i) {
        f.corpus.test_edge_ids.push_back("test:e:" + std::to_string(i));
    }
    f.corpus.provenance.source_repo = "cyber-harness/test-fixture";
    f.corpus.provenance.source_commit = "synthetic-fixture";
    f.corpus.provenance.epoch_id = "epoch-synthetic-" + std::to_string(seed);
    f.corpus.provenance.evidence_sha256 = corpus_content_sha256(f.corpus);

    std::uint64_t state = seed ^ 0x9e3779b97f4a7c15ULL;
    auto next = [&state]() {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        return static_cast<std::uint32_t>(state >> 33);
    };

    f.predictions.queries.reserve(n_queries);
    for (std::size_t i = 0; i < n_queries; ++i) {
        RankedQuery query;
        query.query_id = f.corpus.test_edge_ids[i];
        if (mode == SyntheticMode::Tied) {
            const std::uint32_t rank = 1 + next() % 6;
            query.rank = rank;
            query.control_rank = rank;
        } else if (mode == SyntheticMode::ModelBetter) {
            query.rank = 1 + next() % 3;
            query.control_rank = 4 + next() % 8;
        } else {
            query.rank = 4 + next() % 8;
            query.control_rank = 1 + next() % 3;
        }
        f.predictions.queries.push_back(std::move(query));
    }

    f.prereg.experiment_id = "LP-SYNTHETIC-" + std::to_string(seed);
    f.prereg.hypothesis =
        "synthetic fixture: model ranking vs degree baseline (MODEL only)";
    f.prereg.dataset_sha256 = f.corpus.provenance.evidence_sha256;
    f.prereg.split_id = f.corpus.split_id;
    f.prereg.seed = seed;
    f.prereg.metric = Metric::Mrr;
    f.prereg.hits_k = 10;
    /* Deliberately wide SESOI: the fixture exists to exercise the receipt
     * path, not to claim an effect size. */
    f.prereg.equivalence_lower = -0.9;
    f.prereg.equivalence_upper = 0.9;
    f.prereg.alpha = 0.05;
    f.prereg.control_id = "degree-baseline";
    f.prereg.provenance = f.corpus.provenance;
    seal_prereg(f.prereg);
    return f;
}

} // namespace cyber::linkpred
