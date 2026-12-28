#include "cyber/experiment_receipt.hpp"

#include "cyber/json_lite.hpp"

#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <sstream>
#include <string>
#include <string_view>

namespace cyber::experiment {

namespace {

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
                    std::snprintf(buf, sizeof(buf), "\\u%04x",
                                  static_cast<unsigned>(c));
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

std::string double_text(double value) {
    if (std::isnan(value)) return "null";
    if (std::isinf(value)) return "null";
    char buf[64];
    const auto res = std::to_chars(buf, buf + sizeof buf, value);
    if (res.ec != std::errc{}) return "null";
    return std::string(buf, res.ptr);
}

std::string opt_bool_json(const std::optional<bool>& value,
                          std::string_view missing_token) {
    if (!value.has_value()) return q(missing_token);
    return *value ? "true" : "false";
}

bool read_opt_bool_json(const cyber::json::Value& root, std::string_view key,
                        std::optional<bool>* out, std::string* err) {
    const cyber::json::Value* v = root.find(key);
    if (!v) {
        *out = std::nullopt;
        return true;
    }
    if (v->kind == cyber::json::Value::Kind::Null) {
        *out = std::nullopt;
        return true;
    }
    if (v->kind == cyber::json::Value::Kind::Bool) {
        *out = v->boolean;
        return true;
    }
    if (v->kind == cyber::json::Value::Kind::String &&
        v->text.rfind("NODATA:", 0) == 0) {
        *out = std::nullopt;
        return true;
    }
    *err = "RED:receipt-field-type:" + std::string(key);
    return false;
}

std::string payload_json_without_hashes(const ExperimentReceipt& r) {
    std::ostringstream oss;
    oss << "{\"schema\":" << q(r.schema)
        << ",\"experiment_id\":" << q(r.experiment_id)
        << ",\"hypothesis\":" << q(r.hypothesis)
        << ",\"metric\":" << q(r.metric)
        << ",\"direction\":" << q(r.direction)
        << ",\"decision_rule\":" << q(r.decision_rule)
        << ",\"baseline_id\":" << q(r.baseline_id)
        << ",\"ablations\":[";
    for (std::size_t i = 0; i < r.ablations.size(); ++i) {
        if (i) oss << ',';
        const ExperimentAblation& a = r.ablations[i];
        oss << "{\"id\":" << q(a.id)
            << ",\"effect\":" << double_text(a.effect)
            << ",\"verdict\":" << q(a.verdict)
            << ",\"retired\":" << (a.retired ? "true" : "false")
            << ",\"retire_reason\":" << q(a.retire_reason) << "}";
    }
    oss << "]"
        << ",\"ablations_nodata\":" << q(r.ablations_nodata)
        << ",\"seeds\":[";
    for (std::size_t i = 0; i < r.seeds.size(); ++i) {
        if (i) oss << ',';
        oss << r.seeds[i];
    }
    oss << "]"
        << ",\"seeds_nodata\":" << q(r.seeds_nodata)
        << ",\"kill_line\":" << q(r.kill_line)
        << ",\"retire_condition\":" << q(r.retire_condition)
        << ",\"preregistration_sha256\":" << q(r.preregistration_sha256)
        << ",\"verdict\":" << q(experiment_verdict_name(r.verdict))
        << ",\"verdict_reason\":" << q(r.verdict_reason)
        << ",\"retired\":" << (r.retired ? "true" : "false")
        << ",\"retire_reason\":" << q(r.retire_reason)
        << ",\"evidence_refs\":[";
    for (std::size_t i = 0; i < r.evidence_refs.size(); ++i) {
        if (i) oss << ',';
        oss << q(r.evidence_refs[i]);
    }
    oss << "]"
        << ",\"producer_plane\":" << q(r.producer_plane)
        << ",\"judge_plane\":" << q(r.judge_plane)
        << ",\"code_sha256\":" << q(r.code_sha256)
        << ",\"config_sha256\":" << q(r.config_sha256)
        << ",\"model_sha256\":" << q(r.model_sha256)
        << ",\"harness_sha256\":" << q(r.harness_sha256)
        << ",\"training_cutoff\":" << q(r.training_cutoff)
        << ",\"contamination_probe\":" << q(r.contamination_probe)
        << ",\"proof_level\":" << q(r.proof_level)
        << ",\"surface_a_accepted\":"
        << opt_bool_json(r.surface_a_accepted, "NODATA:missing-surface-a-accepted")
        << ",\"surface_b_bound\":"
        << opt_bool_json(r.surface_b_bound, "NODATA:missing-surface-b-bound")
        << ",\"surface_c_hidden_tests_passed\":"
        << opt_bool_json(r.surface_c_hidden_tests_passed,
                         "NODATA:missing-surface-c-hidden-tests-passed")
        << ",\"correction_tag\":" << q(r.correction_tag)
        << ",\"artifact_path\":" << q(r.artifact_path)
        << ",\"fresh_process_verified\":"
        << (r.fresh_process_verified ? "true" : "false")
        << "}";
    return oss.str();
}

bool read_string_or(const cyber::json::Value& root, std::string_view key,
                    std::string* out, std::string* err) {
    if (!cyber::json::read_string(root, key, out)) {
        // Absent optional field: keep default typed missing token.
        if (root.find(key) == nullptr) return true;
        *err = "RED:receipt-field-type:" + std::string(key);
        return false;
    }
    return true;
}

bool read_u64_array(const cyber::json::Value& root, std::string_view key,
                    std::vector<uint64_t>* out, std::string* err) {
    const cyber::json::Value* v = root.find(key);
    if (!v) return true;
    if (v->kind != cyber::json::Value::Kind::Array) {
        *err = "RED:receipt-field-type:" + std::string(key);
        return false;
    }
    out->clear();
    for (const auto& item : v->items) {
        if (item.kind != cyber::json::Value::Kind::Number) {
            *err = "RED:receipt-field-type:" + std::string(key);
            return false;
        }
        uint64_t val = 0;
        const char* first = item.literal.data();
        const char* last = first + item.literal.size();
        const auto r = std::from_chars(first, last, val);
        if (r.ec != std::errc{} || r.ptr != last) {
            *err = "RED:receipt-seed-invalid:" + std::string(key);
            return false;
        }
        out->push_back(val);
    }
    return true;
}

ExperimentReceipt make_canary_receipt() {
    ExperimentReceipt r;
    r.experiment_id = "canary:exp-001";
    r.hypothesis = "candidate outperforms matched control by >= 0.05";
    r.metric = "paired_delta";
    r.direction = "maximize";
    r.decision_rule = "accept iff paired_delta >= 0.05 and ci_lo > 0";
    r.baseline_id = "matched-control-v1";
    r.seeds = {101ULL, 202ULL};
    r.kill_line = "effect < 0.05";
    r.retire_condition = RetireCondition::defaults().describe();
    r.verdict = ExperimentVerdict::Held;
    r.verdict_reason = "canary-pass";
    r.evidence_refs = {"artifact_sha256:canary"};
    r.producer_plane = "L5_validation_probe";
    r.judge_plane = "L5_validation_verifier";
    r.code_sha256 = cyber::core::sha256_hex("canary-code");
    r.config_sha256 = cyber::core::sha256_hex("canary-config");
    r.model_sha256 = cyber::core::sha256_hex("canary-model");
    r.harness_sha256 = cyber::core::sha256_hex("canary-harness");
    r.training_cutoff = "2026-01-01";
    r.contamination_probe = "13gram-audit:PASS";
    r.proof_level = "N0_SCHEMA_ONLY";
    r.surface_a_accepted = true;
    r.surface_b_bound = true;
    r.surface_c_hidden_tests_passed = false;
    r.correction_tag = "MODEL";
    r.artifact_path = "file://canary/exp-001.json";
    r.fresh_process_verified = true;
    ExperimentAblation a;
    a.id = "no-channel-a";
    a.effect = -0.10;
    a.verdict = "KEPT";
    r.ablations.push_back(a);
    return r;
}

} // namespace

std::string serialize_experiment_receipt_json(const ExperimentReceipt& receipt) {
    std::string payload = payload_json_without_hashes(receipt);
    if (payload.empty() || payload.back() != '}') return payload;
    std::string out = payload.substr(0, payload.size() - 1);
    out += ",\"payload_sha256\":";
    out += q(receipt.payload_sha256);
    out += "}";
    return out;
}

ExperimentValidation parse_experiment_receipt_json(std::string_view json,
                                                   ExperimentReceipt* parsed) {
    auto fail = [](std::string reason) {
        return ExperimentValidation{false, std::move(reason), false, {}};
    };
    const auto pr = cyber::json::parse(json, 32);
    if (!pr.ok) {
        return fail(std::string("RED:receipt-json-parse-error:") +
                    cyber::json::parse_error_name(pr.error));
    }
    const auto& root = pr.value;
    if (root.kind != cyber::json::Value::Kind::Object) {
        return fail("RED:receipt-json-not-object");
    }
    ExperimentReceipt r;
    std::string err;
    if (!read_string_or(root, "schema", &r.schema, &err)) return fail(err);
    if (r.schema.empty()) return fail("NODATA:missing-schema");
    if (r.schema != kExperimentReceiptSchema &&
        r.schema != kExperimentReceiptLegacySchema) {
        return fail("RED:schema-unknown:" + r.schema);
    }
    if (!read_string_or(root, "experiment_id", &r.experiment_id, &err)) return fail(err);
    if (!read_string_or(root, "hypothesis", &r.hypothesis, &err)) return fail(err);
    if (!read_string_or(root, "metric", &r.metric, &err)) return fail(err);
    if (!read_string_or(root, "direction", &r.direction, &err)) return fail(err);
    if (!read_string_or(root, "decision_rule", &r.decision_rule, &err)) return fail(err);
    if (!read_string_or(root, "baseline_id", &r.baseline_id, &err)) return fail(err);
    if (!read_string_or(root, "ablations_nodata", &r.ablations_nodata, &err)) return fail(err);
    if (!read_string_or(root, "seeds_nodata", &r.seeds_nodata, &err)) return fail(err);
    if (!read_string_or(root, "kill_line", &r.kill_line, &err)) return fail(err);
    if (!read_string_or(root, "retire_condition", &r.retire_condition, &err)) return fail(err);
    if (!read_string_or(root, "preregistration_sha256", &r.preregistration_sha256, &err))
        return fail(err);
    if (!read_string_or(root, "verdict_reason", &r.verdict_reason, &err)) return fail(err);
    if (!read_string_or(root, "retire_reason", &r.retire_reason, &err)) return fail(err);

    std::string verdict_s = "NODATA";
    if (!read_string_or(root, "verdict", &verdict_s, &err)) return fail(err);
    const auto verdict = parse_experiment_verdict(verdict_s);
    if (!verdict) return fail("RED:receipt-verdict-unknown:" + verdict_s);
    r.verdict = *verdict;
    if (!cyber::json::read_bool(root, "retired", &r.retired)) {
        if (root.find("retired") != nullptr) return fail("RED:receipt-field-type:retired");
    }
    if (!read_u64_array(root, "seeds", &r.seeds, &err)) return fail(err);

    const auto* ablations = root.find("ablations");
    if (ablations) {
        if (ablations->kind != cyber::json::Value::Kind::Array) {
            return fail("RED:receipt-field-type:ablations");
        }
        for (const auto& av : ablations->items) {
            if (av.kind != cyber::json::Value::Kind::Object) {
                return fail("RED:receipt-field-type:ablations");
            }
            ExperimentAblation a;
            if (!read_string_or(av, "id", &a.id, &err)) return fail(err);
            if (!read_string_or(av, "verdict", &a.verdict, &err)) return fail(err);
            if (!read_string_or(av, "retire_reason", &a.retire_reason, &err)) return fail(err);
            if (!cyber::json::read_bool(av, "retired", &a.retired)) {
                if (av.find("retired") != nullptr) return fail("RED:receipt-field-type:ablation.retired");
            }
            const auto* effect = av.find("effect");
            if (effect && effect->kind == cyber::json::Value::Kind::Number) {
                a.effect = effect->number;
            } else if (effect && effect->kind != cyber::json::Value::Kind::Null) {
                return fail("RED:receipt-field-type:ablation.effect");
            }
            r.ablations.push_back(std::move(a));
        }
    }
    const auto* refs = root.find("evidence_refs");
    if (refs) {
        if (refs->kind != cyber::json::Value::Kind::Array) {
            return fail("RED:receipt-field-type:evidence_refs");
        }
        for (const auto& rv : refs->items) {
            if (rv.kind != cyber::json::Value::Kind::String) {
                return fail("RED:receipt-field-type:evidence_refs");
            }
            r.evidence_refs.push_back(rv.text);
        }
    }

    if (!read_string_or(root, "producer_plane", &r.producer_plane, &err)) return fail(err);
    if (!read_string_or(root, "judge_plane", &r.judge_plane, &err)) return fail(err);
    if (!read_string_or(root, "code_sha256", &r.code_sha256, &err)) return fail(err);
    if (!read_string_or(root, "config_sha256", &r.config_sha256, &err)) return fail(err);
    if (!read_string_or(root, "model_sha256", &r.model_sha256, &err)) return fail(err);
    if (!read_string_or(root, "harness_sha256", &r.harness_sha256, &err)) return fail(err);
    if (!read_string_or(root, "training_cutoff", &r.training_cutoff, &err)) return fail(err);
    if (!read_string_or(root, "contamination_probe", &r.contamination_probe, &err))
        return fail(err);
    if (!read_string_or(root, "proof_level", &r.proof_level, &err)) return fail(err);
    if (!read_opt_bool_json(root, "surface_a_accepted", &r.surface_a_accepted, &err))
        return fail(err);
    if (!read_opt_bool_json(root, "surface_b_bound", &r.surface_b_bound, &err))
        return fail(err);
    if (!read_opt_bool_json(root, "surface_c_hidden_tests_passed",
                            &r.surface_c_hidden_tests_passed, &err))
        return fail(err);
    if (!read_string_or(root, "correction_tag", &r.correction_tag, &err)) return fail(err);
    if (!read_string_or(root, "artifact_path", &r.artifact_path, &err)) return fail(err);
    if (!cyber::json::read_bool(root, "fresh_process_verified", &r.fresh_process_verified)) {
        if (root.find("fresh_process_verified") != nullptr) {
            return fail("RED:receipt-field-type:fresh_process_verified");
        }
    }
    if (root.find("payload_sha256") != nullptr) {
        if (!read_string_or(root, "payload_sha256", &r.payload_sha256, &err))
            return fail(err);
    }
    if (parsed) *parsed = r;
    return ExperimentValidation{true, {}, false, {}};
}

ExperimentValidation verify_experiment_receipt_json(std::string_view json,
                                                    ExperimentReceipt* parsed) {
    ExperimentReceipt r;
    ExperimentValidation parse_chk = parse_experiment_receipt_json(json, &r);
    if (!parse_chk.ok) return parse_chk;
    ExperimentValidation v = validate_experiment_receipt_strict(r);
    if (!v.ok) return v;
    v.fresh_process_verified = true;
    v.artifact_sha256 = cyber::core::sha256_hex(json);
    if (parsed) *parsed = std::move(r);
    return v;
}

ExperimentValidation verify_experiment_receipt_file(const std::string& path,
                                                    ExperimentReceipt* parsed) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return ExperimentValidation{false, "NODATA:artifact-unreadable:" + path, false, {}};
    }
    const std::string bytes((std::istreambuf_iterator<char>(in)),
                            std::istreambuf_iterator<char>());
    return verify_experiment_receipt_json(bytes, parsed);
}

ExperimentValidation migrate_legacy_experiment_receipt_json(
    std::string_view legacy_json, std::string* migrated_json) {
    ExperimentReceipt r;
    ExperimentValidation parse_chk = parse_experiment_receipt_json(legacy_json, &r);
    if (!parse_chk.ok) return parse_chk;
    /* Fill absent legacy blocks with typed NODATA:missing-* tokens.  Never
     * fabricate a producer/judge, hash, surface result, or fresh-process bit. */
    r.schema = kExperimentReceiptSchema;
    auto fill_missing = [](std::string& s, std::string_view token) {
        if (detail::is_missing_value(s)) s = std::string(token);
    };
    fill_missing(r.producer_plane, "NODATA:missing-producer-plane");
    fill_missing(r.judge_plane, "NODATA:missing-judge-plane");
    fill_missing(r.code_sha256, "NODATA:missing-code-sha256");
    fill_missing(r.config_sha256, "NODATA:missing-config-sha256");
    fill_missing(r.model_sha256, "NODATA:missing-model-sha256");
    fill_missing(r.harness_sha256, "NODATA:missing-harness-sha256");
    fill_missing(r.training_cutoff, "NODATA:missing-training-cutoff");
    fill_missing(r.contamination_probe, "NODATA:missing-contamination-probe");
    fill_missing(r.proof_level, "NODATA:missing-proof-level");
    fill_missing(r.correction_tag, "NODATA:missing-correction-tag");
    fill_missing(r.artifact_path, "NODATA:missing-artifact-path");
    /* Re-seal the migrated document so persisted hashes self-verify; the
     * typed absences still make validate_experiment_receipt() refuse it. */
    seal_experiment_receipt(r);
    const std::string out = serialize_experiment_receipt_json(r);
    if (migrated_json) *migrated_json = out;
    return ExperimentValidation{true, {}, false, {}};
}

bool experiment_receipt_self_test_canaries() {
    /* 1. Valid sealed receipt passes. */
    ExperimentReceipt good = make_canary_receipt();
    seal_experiment_receipt(good);
    if (!validate_experiment_receipt(good).ok) return false;

    /* 2. Tampered payload SHA fails closed. */
    ExperimentReceipt tampered_sha = good;
    tampered_sha.payload_sha256[0] = (tampered_sha.payload_sha256[0] == '0') ? '1' : '0';
    const auto sha_res = validate_experiment_receipt(tampered_sha);
    if (sha_res.ok || sha_res.reason != "RED:payload-sha-mismatch") return false;

    /* 3. Post-hoc decision-rule drift (CW_35_06 / CW_38_04) fails closed. */
    ExperimentReceipt drifted = good;
    drifted.decision_rule = "accept iff paired_delta >= 0.0";
    const auto drift_res = validate_experiment_receipt(drifted);
    if (drift_res.ok || drift_res.reason != "RED:preregistration-digest-mismatch") return false;

    /* 4. Missing matched control fails closed. */
    ExperimentReceipt no_ctrl = good;
    no_ctrl.baseline_id.clear();
    const auto ctrl_res = validate_experiment_receipt(no_ctrl);
    if (ctrl_res.ok || ctrl_res.reason != "NODATA:matched-control-absent") return false;

    /* 5. Single-seed rejection (CW_38_05) fails closed even when sealed. */
    ExperimentReceipt single_seed = make_canary_receipt();
    single_seed.seeds = {101ULL};
    seal_experiment_receipt(single_seed);
    const auto seed_res = validate_experiment_receipt(single_seed);
    if (seed_res.ok || seed_res.reason != "RED:single-seed-insufficient") return false;

    /* 5b. Plan 38 eight-property enforcement. */
    ExperimentReceipt missing_producer = good;
    missing_producer.producer_plane = "NODATA:missing-producer-plane";
    if (validate_experiment_receipt(missing_producer).reason !=
        "NODATA:missing-producer-plane") return false;
    ExperimentReceipt self_judge = good;
    self_judge.judge_plane = self_judge.producer_plane;
    if (validate_experiment_receipt(self_judge).reason != "RED:producer-is-judge") return false;
    ExperimentReceipt missing_surface = good;
    missing_surface.surface_a_accepted = std::nullopt;
    if (validate_experiment_receipt(missing_surface).reason !=
        "NODATA:missing-surface-a-accepted") return false;
    ExperimentReceipt model_promoted = make_canary_receipt();
    model_promoted.proof_level = "RERUN_SAME_BINARY";
    seal_experiment_receipt(model_promoted);
    if (validate_experiment_receipt(model_promoted).reason !=
        "NODATA:model-self-review-not-proof") return false;
    ExperimentReceipt legacy = make_canary_receipt();
    legacy.producer_plane.clear();
    legacy.judge_plane.clear();
    legacy.code_sha256.clear();
    legacy.surface_a_accepted = std::nullopt;
    legacy.correction_tag.clear();
    legacy.artifact_path.clear();
    legacy.fresh_process_verified = false;
    seal_experiment_receipt(legacy);
    if (validate_experiment_receipt(legacy).reason.rfind("NODATA:missing-", 0) != 0)
        return false;
    const std::string legacy_json = serialize_experiment_receipt_json(legacy);
    if (legacy_json.find("NODATA:missing-") == std::string::npos) return false;
    if (verify_experiment_receipt_json(legacy_json).ok) return false;

    /* 5c. Fresh-process persistence verifies persisted bytes only. */
    const std::string good_json = serialize_experiment_receipt_json(good);
    ExperimentReceipt parsed;
    const auto fresh = verify_experiment_receipt_json(good_json, &parsed);
    if (!fresh.ok || !fresh.fresh_process_verified) return false;
    if (parsed.payload_sha256 != good.payload_sha256) return false;
    if (validate_experiment_receipt(good).fresh_process_verified) return false;

    /* 6. observe_retire_round turnover & disabled cut-wire. */
    const RetireCondition pol = RetireCondition::defaults();
    RetireState st;
    auto u1 = observe_retire_round(st, pol, 0.50);
    if (!u1.improved || u1.state.retired) return false;
    st = u1.state;
    for (std::size_t i = 0; i < pol.max_rounds_without_improvement; ++i) {
        st = observe_retire_round(st, pol, 0.50).state;
    }
    if (!st.retired || st.retire_reason.rfind("RETIRED:", 0) != 0) return false;

    RetireState disabled_st;
    const RetireCondition off = RetireCondition::disabled();
    for (std::size_t i = 0; i < 16; ++i) {
        disabled_st = observe_retire_round(disabled_st, off, 0.50).state;
    }
    if (disabled_st.retired) return false;

    return true;
}

} // namespace cyber::experiment
