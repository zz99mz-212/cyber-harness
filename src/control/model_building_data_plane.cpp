/*
 * Plan 26 §4.1-§4.4 model-building data plane.
 *
 * See the header for the rights matrix, the provenance contract and the
 * determinism rules. This translation unit is pure: no filesystem, no
 * network, no clock, no ledger, no trainer. Two calls over identical inputs
 * return byte-identical manifests.
 */

#include "cyber/model_building_data_plane.hpp"

#include "cyber/agent_history.hpp"
#include "cyber/core.hpp"
#include "cyber/tokenizer.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cyber::build {
namespace {

/* ------------------------------------------------------------ primitives -- */

std::string u64(uint64_t v) { return std::to_string(v); }

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (const char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x",
                                  static_cast<unsigned>(static_cast<unsigned char>(c)));
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

std::string json_str(std::string_view s) { return "\"" + json_escape(s) + "\""; }

std::string join(const std::vector<std::string>& parts, std::string_view sep) {
    std::string out;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i) out += sep;
        out += parts[i];
    }
    return out;
}

/* Length-prefixed field encoding: order-independent and delimiter-free. */
std::string encode_field(std::string_view s) {
    return std::to_string(s.size()) + ":" + std::string(s);
}

std::string lower_hex(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

bool all_hex(std::string_view s) noexcept {
    if (s.empty()) return false;
    for (const char c : s) {
        const bool digit = c >= '0' && c <= '9';
        const bool lower = c >= 'a' && c <= 'f';
        const bool upper = c >= 'A' && c <= 'F';
        if (!digit && !lower && !upper) return false;
    }
    return true;
}

uint8_t hex_value(char c) noexcept {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
    return static_cast<uint8_t>(c - 'A' + 10);
}

bool has_secret(std::string_view text) {
    return cyber::history::redact_secrets(text) != text;
}

bool starts_with(std::string_view s, std::string_view prefix) noexcept {
    return s.substr(0, prefix.size()) == prefix;
}

/* Token windows for the leakage audit. Uses the owned fallback tokenizer; the
 * count is a MODEL estimate, never a billing receipt. */
std::vector<std::string> audit_tokens(std::string_view text) {
    cyber::control::Tokenizer tokenizer;
    return tokenizer.split(text);
}

std::set<std::string> ngram_set(const std::vector<std::string>& tokens, uint32_t n) {
    std::set<std::string> out;
    if (n == 0 || tokens.size() < n) return out;
    std::string window;
    for (size_t i = 0; i + n <= tokens.size(); ++i) {
        window.clear();
        for (uint32_t j = 0; j < n; ++j) {
            window += tokens[i + j];
            window.push_back('\x1f');
        }
        out.insert(window);
    }
    return out;
}

bool contains_any(const std::set<std::string>& haystack,
                  const std::set<std::string>& needles) {
    for (const auto& needle : needles) {
        if (haystack.count(needle) != 0) return true;
    }
    return false;
}

/* --------------------------------------------------------- counts JSON -- */

std::string counts_json(const DatasetCounts& c) {
    std::vector<std::string> f;
    f.push_back("\"input_items\":" + u64(c.input_items));
    f.push_back("\"admitted_train\":" + u64(c.admitted_train));
    f.push_back("\"admitted_holdout\":" + u64(c.admitted_holdout));
    f.push_back("\"duplicates\":" + u64(c.duplicates));
    f.push_back("\"tombstones\":" + u64(c.tombstones));
    f.push_back("\"rejected_rights\":" + u64(c.rejected_rights));
    f.push_back("\"rejected_provenance\":" + u64(c.rejected_provenance));
    f.push_back("\"rejected_secret\":" + u64(c.rejected_secret));
    f.push_back("\"rejected_contamination\":" + u64(c.rejected_contamination));
    f.push_back("\"rejected_bounds\":" + u64(c.rejected_bounds));
    f.push_back("\"rejected_too_large\":" + u64(c.rejected_too_large));
    f.push_back("\"rejected_expired\":" + u64(c.rejected_expired));
    f.push_back("\"red_unearned_rights\":" + u64(c.red_unearned_rights));
    f.push_back("\"red_sha_mismatch\":" + u64(c.red_sha_mismatch));
    return "{" + join(f, ",") + "}";
}

std::string entry_json(const DatasetEntry& e) {
    std::vector<std::string> f;
    f.push_back("\"item_id\":" + json_str(e.item_id));
    f.push_back("\"split\":" + json_str(e.split));
    f.push_back("\"source_repo_uid\":" + json_str(e.source_repo_uid));
    f.push_back("\"source_commit\":" + json_str(e.source_commit));
    f.push_back("\"source_path\":" + json_str(e.source_path));
    f.push_back("\"source_sha256\":" + json_str(e.source_sha256));
    f.push_back("\"rights_class\":" + json_str(e.rights_class));
    f.push_back("\"licence\":" + json_str(e.licence));
    f.push_back("\"contamination_tag\":" + json_str(e.contamination_tag));
    f.push_back("\"tokens\":" + u64(e.tokens));
    return "{" + join(f, ",") + "}";
}

std::string entry_sort_key(const DatasetEntry& e) {
    /* Plain field order, not length-prefixed: "holdout" sorts before "train"
     * and the documented (split, item_id) order is the literal one. */
    return e.split + "\x1f" + e.item_id + "\x1f" + e.source_sha256;
}

std::string build_manifest_body(const DatasetManifest& m) {
    std::vector<std::string> entries;
    entries.reserve(m.entries.size());
    for (const auto& e : m.entries) entries.push_back(entry_json(e));
    std::vector<std::string> f;
    f.push_back("\"schema\":" + json_str("model-building-dataset/v1"));
    f.push_back("\"state\":" + json_str(m.state));
    f.push_back("\"dataset_id\":" + json_str(m.dataset_id));
    f.push_back("\"tokenizer\":{\"id\":" + json_str(m.tokenizer_id) +
                ",\"sha256\":" + json_str(m.tokenizer_sha256) + "}");
    f.push_back("\"split\":{\"modulus\":" + u64(m.holdout_modulus) +
                ",\"residue\":" + u64(m.holdout_residue) +
                ",\"method\":" + json_str("source-commit-hex-mod") + "}");
    f.push_back("\"counts\":" + counts_json(m.counts));
    f.push_back("\"entries\":[" + join(entries, ",") + "]");
    return "{" + join(f, ",") + "}";
}

void seal_manifest(DatasetManifest* m) {
    std::sort(m->entries.begin(), m->entries.end(),
              [](const DatasetEntry& a, const DatasetEntry& b) {
                  return entry_sort_key(a) < entry_sort_key(b);
              });
    const std::string body = build_manifest_body(*m);
    m->manifest_sha256 = cyber::core::sha256_hex(body);
    m->manifest_json =
        body.substr(0, body.size() - 1) + ",\"manifest_sha256\":" +
        json_str(m->manifest_sha256) + "}";
}

void refuse(DatasetManifest* m, std::string state) {
    m->state = std::move(state);
    m->entries.clear();
    seal_manifest(m);
}

/* ---------------------------------------------------- training findings -- */

std::string config_canonical(const TrainingConfig& c) {
    std::vector<std::string> f;
    f.push_back(encode_field(c.run_id));
    f.push_back(encode_field(c.base_model_sha256));
    f.push_back(encode_field(c.tokenizer_id));
    f.push_back(encode_field(c.tokenizer_sha256));
    f.push_back(encode_field(u64(c.max_seq_len)));
    f.push_back(encode_field(u64(c.batch_size)));
    f.push_back(encode_field(u64(c.epochs)));
    f.push_back(encode_field(u64(c.lora_rank)));
    char lr[64];
    std::snprintf(lr, sizeof lr, "%.17g", c.learning_rate);
    f.push_back(encode_field(lr));
    f.push_back(encode_field(u64(c.seed)));
    f.push_back(encode_field(c.matched_control));
    f.push_back(encode_field(c.prereg_sha256));
    char sesoi[64];
    char mde[64];
    char power[64];
    std::snprintf(sesoi, sizeof sesoi, "%.17g", c.sesoi);
    std::snprintf(mde, sizeof mde, "%.17g", c.mde);
    std::snprintf(power, sizeof power, "%.17g", c.power);
    f.push_back(encode_field(sesoi));
    f.push_back(encode_field(mde));
    f.push_back(encode_field(power));
    f.push_back(encode_field(u64(c.eval_n)));
    return join(f, "|");
}

const char* first_with_prefix(const std::vector<std::string>& findings,
                              std::string_view prefix) {
    for (const auto& f : findings) {
        if (starts_with(f, prefix)) return f.c_str();
    }
    return nullptr;
}

} // namespace

/* ------------------------------------------------------------- names ----- */

bool is_sha256_hex(std::string_view hex) noexcept {
    if (hex.size() != 64) return false;
    for (const char c : hex) {
        const bool digit = c >= '0' && c <= '9';
        const bool lower = c >= 'a' && c <= 'f';
        const bool upper = c >= 'A' && c <= 'F';
        if (!digit && !lower && !upper) return false;
    }
    return true;
}

const char* source_rights_name(SourceRights rights) noexcept {
    switch (rights) {
        case SourceRights::OperatorOwned:     return "OperatorOwned";
        case SourceRights::OwnerAuthorized:   return "OwnerAuthorized";
        case SourceRights::Permissive:        return "Permissive";
        case SourceRights::PublicDomain:      return "PublicDomain";
        case SourceRights::CopyleftGpl:       return "CopyleftGpl";
        case SourceRights::Proprietary:       return "Proprietary";
        case SourceRights::NoLicense:         return "NoLicense";
        case SourceRights::UnknownQuarantine: return "UnknownQuarantine";
    }
    return "UnknownQuarantine";
}

bool parse_source_rights(std::string_view name, SourceRights& out) noexcept {
    if (name == "OperatorOwned") { out = SourceRights::OperatorOwned; return true; }
    if (name == "OwnerAuthorized") { out = SourceRights::OwnerAuthorized; return true; }
    if (name == "Permissive") { out = SourceRights::Permissive; return true; }
    if (name == "PublicDomain") { out = SourceRights::PublicDomain; return true; }
    if (name == "CopyleftGpl") { out = SourceRights::CopyleftGpl; return true; }
    if (name == "Proprietary") { out = SourceRights::Proprietary; return true; }
    if (name == "NoLicense") { out = SourceRights::NoLicense; return true; }
    if (name == "UnknownQuarantine") { out = SourceRights::UnknownQuarantine; return true; }
    return false;
}

bool rights_trainable(SourceRights rights) noexcept {
    switch (rights) {
        case SourceRights::OperatorOwned:
        case SourceRights::OwnerAuthorized:
        case SourceRights::Permissive:
        case SourceRights::PublicDomain:
            return true;
        case SourceRights::CopyleftGpl:
        case SourceRights::Proprietary:
        case SourceRights::NoLicense:
        case SourceRights::UnknownQuarantine:
            return false;
    }
    return false;
}

const char* rights_purpose_name(RightsPurpose purpose) noexcept {
    return purpose == RightsPurpose::Export ? "export" : "train";
}

const char* rights_attribution(SourceRights rights) noexcept {
    switch (rights) {
        case SourceRights::OperatorOwned:     return "RIGHTS:operator-owned";
        case SourceRights::OwnerAuthorized:   return "RIGHTS:owner-authorized";
        case SourceRights::Permissive:        return "RIGHTS:permissive";
        case SourceRights::PublicDomain:      return "RIGHTS:public-domain";
        case SourceRights::CopyleftGpl:       return "RIGHTS:copyleft";
        case SourceRights::Proprietary:       return "RIGHTS:proprietary";
        case SourceRights::NoLicense:         return "RIGHTS:no-license";
        case SourceRights::UnknownQuarantine: return "RIGHTS:unknown-quarantine";
    }
    return "RIGHTS:unknown-quarantine";
}

RightsAdmission admit_rights(const RightsEvidence& e, RightsPurpose purpose) {
    RightsAdmission a;
    switch (e.rights) {
        case SourceRights::OperatorOwned:
            a.admitted = true;
            a.exportable = true;
            a.state = "ADMIT:operator-owned";
            return a;
        case SourceRights::OwnerAuthorized:
            if (purpose == RightsPurpose::Export && e.grant_id.empty()) {
                a.state = "NODATA:grant-missing";
                return a;
            }
            a.admitted = true;
            a.exportable = !e.grant_id.empty();
            a.state = e.grant_id.empty()
                          ? "ADMIT:owner-authorized:grant-nodata"
                          : "ADMIT:owner-authorized";
            return a;
        case SourceRights::Permissive:
            if (e.licence.empty()) {
                a.state = "NODATA:license-attribution-missing";
                return a;
            }
            a.admitted = true;
            a.exportable = true;
            a.state = "ADMIT:permissive";
            return a;
        case SourceRights::PublicDomain:
            a.admitted = true;
            a.exportable = true;
            a.state = "ADMIT:public-domain";
            return a;
        case SourceRights::CopyleftGpl:
            a.state = e.export_eligible_claim ? "RED:rights-copyleft-claimed"
                                              : "NODATA:rights-copyleft";
            return a;
        case SourceRights::Proprietary:
            a.state = e.export_eligible_claim ? "RED:rights-proprietary-claimed"
                                              : "NODATA:rights-proprietary";
            return a;
        case SourceRights::NoLicense:
            a.state = e.export_eligible_claim ? "RED:rights-unearned"
                                              : "NODATA:no-rights-basis";
            return a;
        case SourceRights::UnknownQuarantine:
            a.state = e.export_eligible_claim ? "RED:rights-unearned"
                                              : "NODATA:rights-unknown-quarantine";
            return a;
    }
    a.state = "NODATA:no-rights-basis";
    return a;
}

bool rights_admits_distillation(std::string_view rights_class) noexcept {
    SourceRights rights = SourceRights::UnknownQuarantine;
    if (!parse_source_rights(rights_class, rights)) return false;
    return rights == SourceRights::OwnerAuthorized || rights == SourceRights::Permissive;
}

/* ------------------------------------------------------------- dataset --- */

std::string dataset_split_for_commit(std::string_view commit, uint32_t modulus,
                                     uint32_t residue) {
    if (modulus < 2) modulus = 2;
    if (commit.empty()) return "train";
    uint32_t m = 0;
    if (all_hex(commit)) {
        for (const char c : commit) m = (m * 16u + hex_value(c)) % modulus;
    } else {
        const std::string digest = cyber::core::sha256_hex(commit);
        for (const char c : digest) m = (m * 16u + hex_value(c)) % modulus;
    }
    return m == (residue % modulus) ? "holdout" : "train";
}

std::string holdout_canary(std::string_view dataset_id, std::string_view item_id) {
    const std::string digest = cyber::core::sha256_hex(
        "canary|" + std::string(dataset_id) + "|" + std::string(item_id));
    return "CANARY-" + digest.substr(0, 16);
}

uint64_t count_item_tokens(std::string_view text) {
    cyber::control::Tokenizer tokenizer;
    return tokenizer.count(text).tokens;
}

DatasetManifest assemble_dataset(std::span<const DataItem> items,
                                 const DatasetConfig& config) {
    DatasetManifest m;
    m.dataset_id = config.dataset_id;
    m.tokenizer_id = config.tokenizer_id;
    m.tokenizer_sha256 = config.tokenizer_sha256;
    m.holdout_modulus = config.holdout_modulus;
    m.holdout_residue = config.holdout_residue;
    m.counts.input_items = items.size();

    /* Config gate: the tokenizer is owned and versioned, never borrowed. */
    if (config.dataset_id.empty()) return (refuse(&m, "NODATA:dataset-id-missing"), m);
    if (config.tokenizer_id.empty()) return (refuse(&m, "NODATA:no-tokenizer"), m);
    if (!is_sha256_hex(config.tokenizer_sha256))
        return (refuse(&m, "RED:tokenizer-sha-invalid"), m);
    if (config.holdout_modulus < 2)
        return (refuse(&m, "NODATA:split-modulus-invalid"), m);
    if (config.holdout_residue >= config.holdout_modulus)
        return (refuse(&m, "RED:split-residue-out-of-range"), m);
    if (config.leakage_ngram < kMinLeakageNgram ||
        config.leakage_ngram > kMaxLeakageNgram) {
        return (refuse(&m, "RED:leakage-ngram-out-of-range"), m);
    }

    /* Deterministic processing order: input order never changes the result. */
    std::vector<size_t> order(items.size());
    for (size_t i = 0; i < order.size(); ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
        const DataItem& x = items[a];
        const DataItem& y = items[b];
        if (x.item_id != y.item_id) return x.item_id < y.item_id;
        return x.source.source_sha256 < y.source.source_sha256;
    });

    std::vector<DatasetEntry> entries;
    std::vector<std::string> train_texts;
    std::vector<std::string> holdout_texts;
    std::vector<std::string> holdout_canaries;
    std::set<std::string> seen_content;
    std::string first_red;
    uint64_t admitted = 0;
    uint64_t admitted_bytes = 0;

    auto note_red = [&](const std::string& state) {
        if (starts_with(state, "RED:") && first_red.empty()) first_red = state;
    };

    for (const size_t idx : order) {
        const DataItem& item = items[idx];
        const DataSource& src = item.source;

        if (src.deleted) {
            ++m.counts.tombstones;
            continue;
        }
        if (src.valid_to_ns != 0 && src.valid_from_ns > src.valid_to_ns) {
            ++m.counts.rejected_provenance;
            continue;
        }
        if (config.now_ns != 0 && src.valid_to_ns != 0 &&
            config.now_ns > src.valid_to_ns) {
            ++m.counts.rejected_expired;
            continue;
        }
        if (item.item_id.empty() || src.source_repo_uid.empty() ||
            src.source_commit.empty()) {
            ++m.counts.rejected_provenance;
            continue;
        }
        if (item.text.empty()) {
            ++m.counts.rejected_provenance;
            continue;
        }
        if (item.text.size() > kMaxDataItemBytes) {
            ++m.counts.rejected_too_large;
            note_red("RED:item-too-large");
            continue;
        }
        if (src.source_sha256.empty()) {
            ++m.counts.rejected_provenance;
            continue;
        }
        if (!is_sha256_hex(src.source_sha256)) {
            ++m.counts.rejected_provenance;
            note_red("RED:source-sha-invalid");
            continue;
        }
        const std::string text_sha = cyber::core::sha256_hex(item.text);
        if (lower_hex(src.source_sha256) != text_sha) {
            ++m.counts.rejected_provenance;
            ++m.counts.red_sha_mismatch;
            note_red("RED:source-sha-mismatch");
            continue;
        }

        const RightsAdmission rights = admit_rights(src.rights, RightsPurpose::Train);
        if (!rights.admitted) {
            ++m.counts.rejected_rights;
            if (starts_with(rights.state, "RED:rights-unearned")) {
                ++m.counts.red_unearned_rights;
            }
            note_red(rights.state);
            continue;
        }
        if (has_secret(item.text)) {
            ++m.counts.rejected_secret;
            note_red("RED:secret-material");
            continue;
        }

        const std::string tag = src.contamination_tag.empty() ? "none"
                                                              : src.contamination_tag;
        const std::string split = dataset_split_for_commit(
            src.source_commit, config.holdout_modulus, config.holdout_residue);
        if (tag != "none" && split == "train") {
            ++m.counts.rejected_contamination;
            note_red("RED:contamination-tag-in-train");
            continue;
        }
        if (!seen_content.insert(text_sha).second) {
            ++m.counts.duplicates;
            continue;
        }
        if (config.max_items != 0 && admitted >= config.max_items) {
            ++m.counts.rejected_bounds;
            continue;
        }
        if (config.max_bytes != 0 && admitted_bytes + item.text.size() > config.max_bytes) {
            ++m.counts.rejected_bounds;
            continue;
        }

        std::string audit_text = item.text;
        if (split == "holdout") {
            const std::string canary = holdout_canary(config.dataset_id, item.item_id);
            holdout_canaries.push_back(canary);
            if (config.insert_canary) audit_text = canary + "\n" + audit_text;
            holdout_texts.push_back(std::move(audit_text));
            ++m.counts.admitted_holdout;
        } else {
            train_texts.push_back(std::move(audit_text));
            ++m.counts.admitted_train;
        }
        ++admitted;
        admitted_bytes += item.text.size();

        DatasetEntry e;
        e.item_id = item.item_id;
        e.split = split;
        e.source_repo_uid = src.source_repo_uid;
        e.source_commit = src.source_commit;
        e.source_path = src.source_path;
        e.source_sha256 = text_sha;
        e.rights_class = source_rights_name(src.rights.rights);
        e.licence = src.rights.licence;
        e.contamination_tag = tag;
        e.tokens = count_item_tokens(item.text);
        entries.push_back(std::move(e));
    }

    m.entries = std::move(entries);

    /* Leakage audit: a canary that already appears in train, or any shared
     * leakage_ngram token window, refuses the whole dataset. */
    std::string leak_state;
    for (const auto& canary : holdout_canaries) {
        for (const auto& text : train_texts) {
            if (text.find(canary) != std::string::npos) {
                leak_state = "RED:holdout-canary-leak";
                break;
            }
        }
        if (!leak_state.empty()) break;
    }
    if (leak_state.empty() && !holdout_texts.empty() && !train_texts.empty()) {
        std::set<std::string> train_ngrams;
        for (const auto& text : train_texts) {
            const auto grams = ngram_set(audit_tokens(text), config.leakage_ngram);
            train_ngrams.insert(grams.begin(), grams.end());
        }
        for (const auto& text : holdout_texts) {
            const auto grams = ngram_set(audit_tokens(text), config.leakage_ngram);
            if (contains_any(train_ngrams, grams)) {
                leak_state = "RED:holdout-ngram-overlap";
                break;
            }
        }
    }
    if (!leak_state.empty()) {
        m.counts.rejected_contamination += m.counts.admitted_holdout;
        return (refuse(&m, leak_state), m);
    }

    if (!first_red.empty()) return (refuse(&m, first_red), m);
    if (m.entries.empty()) return (refuse(&m, "NODATA:no-admissible-items"), m);

    m.state = "PASS:dataset-assembled";
    seal_manifest(&m);
    return m;
}

bool verify_dataset_manifest(std::string_view manifest_json) {
    const std::string marker = ",\"manifest_sha256\":\"";
    const size_t pos = manifest_json.rfind(marker);
    if (pos == std::string_view::npos) return false;
    const size_t sha_begin = pos + marker.size();
    if (manifest_json.size() < sha_begin + 64 + 2) return false;
    const std::string_view sha = manifest_json.substr(sha_begin, 64);
    if (!is_sha256_hex(sha)) return false;
    if (manifest_json[sha_begin + 64] != '"' ||
        manifest_json[sha_begin + 65] != '}') {
        return false;
    }
    const std::string body = std::string(manifest_json.substr(0, pos)) + "}";
    return cyber::core::sha256_hex(body) == lower_hex(sha);
}

/* ----------------------------------------------------- training config -- */

TrainingConfigVerdict validate_training_config(const TrainingConfig& config,
                                               const DatasetManifest& dataset) {
    TrainingConfigVerdict v;
    std::vector<std::string>& f = v.findings;

    if (!dataset.ok()) f.push_back(dataset.state);
    if (config.run_id.empty()) f.push_back("NODATA:run-id-missing");
    if (config.base_model_sha256.empty()) {
        f.push_back("NODATA:no-base-model");
    } else if (!is_sha256_hex(config.base_model_sha256)) {
        f.push_back("RED:base-model-sha-invalid");
    }
    if (config.tokenizer_id.empty()) {
        f.push_back("NODATA:no-tokenizer");
    } else if (!is_sha256_hex(config.tokenizer_sha256)) {
        f.push_back("RED:tokenizer-sha-invalid");
    } else if (dataset.ok() && (config.tokenizer_id != dataset.tokenizer_id ||
                                lower_hex(config.tokenizer_sha256) !=
                                    lower_hex(dataset.tokenizer_sha256))) {
        f.push_back("RED:tokenizer-manifest-mismatch");
    }
    if (config.max_seq_len == 0 || config.max_seq_len > (1u << 20)) {
        f.push_back("RED:max-seq-len-out-of-range");
    }
    if (config.batch_size == 0 || config.batch_size > 4096) {
        f.push_back("RED:batch-size-out-of-range");
    }
    if (config.epochs == 0 || config.epochs > 10000) {
        f.push_back("RED:epochs-out-of-range");
    }
    if (config.lora_rank > 256) f.push_back("RED:lora-rank-out-of-range");
    if (!std::isfinite(config.learning_rate) || config.learning_rate <= 0.0 ||
        config.learning_rate > 1.0) {
        f.push_back("RED:learning-rate-out-of-range");
    }
    if (config.matched_control.empty()) f.push_back("NODATA:no-matched-control");
    if (config.prereg_sha256.empty()) {
        f.push_back("NODATA:no-prereg");
    } else if (!is_sha256_hex(config.prereg_sha256)) {
        f.push_back("RED:prereg-sha-invalid");
    }
    if (!std::isfinite(config.sesoi) || config.sesoi <= 0.0) {
        f.push_back("NODATA:no-sesoi");
    }
    if (!std::isfinite(config.mde) || config.mde <= 0.0) {
        f.push_back("NODATA:no-mde");
    } else if (std::isfinite(config.sesoi) && config.sesoi > 0.0 &&
               config.mde > config.sesoi) {
        f.push_back("RED:mde-exceeds-sesoi");
    }
    if (!std::isfinite(config.power) || config.power < 0.80) {
        f.push_back("RED:underpowered");
    }
    if (config.eval_n == 0) f.push_back("NODATA:no-eval-n");

    std::sort(f.begin(), f.end());
    f.erase(std::unique(f.begin(), f.end()), f.end());
    v.config_sha256 = cyber::core::sha256_hex(config_canonical(config));

    if (const char* red = first_with_prefix(f, "RED:")) {
        v.state = red;
    } else if (const char* nodata = first_with_prefix(f, "NODATA:")) {
        v.state = nodata;
    } else {
        v.ok = true;
        v.state = "PASS:training-config-valid";
    }
    return v;
}

/* ------------------------------------------------------- workspace flow -- */

DistillFlow plan_distillation_data_flow(std::span<const WorkspaceProject> projects) {
    DistillFlow flow;
    for (const auto& p : projects) {
        DistillFlowRow row;
        row.repo_uid = p.repo_uid;
        switch (p.rights) {
            case SourceRights::Proprietary:
                row.disposition = "deny-proprietary";
                row.reason = "NODATA:proprietary-excluded";
                break;
            case SourceRights::CopyleftGpl:
                row.disposition = "deny-copyleft";
                row.reason = "NODATA:copyleft-excluded";
                break;
            case SourceRights::UnknownQuarantine:
            case SourceRights::NoLicense:
                if (p.transfer_ledger_entry && is_sha256_hex(p.clean_room_ir_sha256)) {
                    row.disposition = "admit-clean-room";
                    row.reason = "OK:clean-room-ir-only";
                    row.clean_room_only = true;
                } else if (p.transfer_ledger_entry) {
                    row.disposition = "nodata-clean-room-ir-missing";
                    row.reason = "NODATA:clean-room-ir-missing";
                } else {
                    row.disposition = "deny-quarantine";
                    row.reason = p.rights == SourceRights::UnknownQuarantine
                                     ? "NODATA:owner-authorization-required"
                                     : "NODATA:no-rights-basis";
                }
                break;
            case SourceRights::OwnerAuthorized:
                if (p.transfer_ledger_entry) {
                    row.disposition = "admit-owner-authorized";
                    row.reason = "OK:owner-authorized";
                    row.content_may_be_copied = true;
                } else {
                    row.disposition = "nodata-no-ledger";
                    row.reason = "NODATA:owner-authorization-required";
                }
                break;
            case SourceRights::Permissive:
                if (p.licence.empty()) {
                    row.disposition = "nodata-no-license";
                    row.reason = "NODATA:license-attribution-missing";
                } else {
                    row.disposition = "admit-permissive";
                    row.reason = "OK:permissive-attribution";
                    row.content_may_be_copied = true;
                }
                break;
            case SourceRights::PublicDomain:
                row.disposition = "admit-public-domain";
                row.reason = "OK:public-domain";
                row.content_may_be_copied = true;
                break;
            case SourceRights::OperatorOwned:
                row.disposition = "admit-operator-owned";
                row.reason = "OK:operator-owned";
                row.content_may_be_copied = true;
                break;
        }
        flow.rows.push_back(std::move(row));
    }
    std::sort(flow.rows.begin(), flow.rows.end(),
              [](const DistillFlowRow& a, const DistillFlowRow& b) {
                  return a.repo_uid < b.repo_uid;
              });
    flow.state = "PASS:flow-planned";
    return flow;
}

std::string DistillFlow::to_json() const {
    std::vector<std::string> rows;
    rows.reserve(this->rows.size());
    for (const auto& r : this->rows) {
        std::vector<std::string> f;
        f.push_back("\"repo_uid\":" + json_str(r.repo_uid));
        f.push_back("\"disposition\":" + json_str(r.disposition));
        f.push_back("\"reason\":" + json_str(r.reason));
        f.push_back("\"content_may_be_copied\":" +
                    std::string(r.content_may_be_copied ? "true" : "false"));
        f.push_back("\"clean_room_only\":" +
                    std::string(r.clean_room_only ? "true" : "false"));
        rows.push_back("{" + join(f, ",") + "}");
    }
    std::vector<std::string> f;
    f.push_back("\"schema\":" + json_str("model-building-distill-flow/v1"));
    f.push_back("\"state\":" + json_str(state));
    f.push_back("\"rows\":[" + join(rows, ",") + "]");
    return "{" + join(f, ",") + "}";
}

/* ---------------------------------------------- active-curation seam ----- */

namespace {

std::string curation_double(double v) {
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.17g", v);
    return buf;
}

std::string curation_body(const CurationCatalog& c) {
    std::vector<std::string> rows;
    rows.reserve(c.rows.size());
    for (const auto& r : c.rows) {
        std::vector<std::string> f;
        f.push_back("\"item_id\":" + json_str(r.item_id));
        f.push_back("\"source_sha256\":" + json_str(r.source_sha256));
        f.push_back("\"round\":" + std::to_string(r.round));
        f.push_back("\"reason\":" + json_str(r.reason));
        f.push_back("\"token_cost\":" + curation_double(r.token_cost));
        rows.push_back("{" + join(f, ",") + "}");
    }
    std::vector<std::string> f;
    f.push_back("\"schema\":" + json_str("model-building-curation-catalog/v1"));
    f.push_back("\"state\":" + json_str(c.state));
    f.push_back("\"applied\":" + std::string(c.applied ? "true" : "false"));
    f.push_back("\"identity\":" + std::string(c.identity ? "true" : "false"));
    f.push_back("\"policy\":" + json_str(c.policy));
    f.push_back("\"plan_sha256\":" + json_str(c.plan_sha256));
    f.push_back("\"max_queries\":" + std::to_string(c.max_queries));
    f.push_back("\"max_tokens\":" + curation_double(c.max_tokens));
    f.push_back("\"label_queries\":" + std::to_string(c.label_queries));
    f.push_back("\"total_tokens\":" + curation_double(c.total_tokens));
    f.push_back("\"rows\":[" + join(rows, ",") + "]");
    return "{" + join(f, ",") + "}";
}

void seal_curation_catalog(CurationCatalog& c) {
    const std::string body = curation_body(c);
    c.catalog_sha256 = cyber::core::sha256_hex(body);
    /* body is the open brace + fields; append digest as last field. */
    /* Rebuilt in to_json() the same way. */
}

} // namespace

std::string CurationCatalog::to_json() const {
    /* Recompute over the fields without catalog_sha256; if the struct was
     * mutated after sealing the emitted digest will not verify. */
    CurationCatalog copy = *this;
    const std::string body = curation_body(copy);
    return body.substr(0, body.size() - 1) + ",\"catalog_sha256\":" +
           json_str(catalog_sha256) + "}";
}

bool verify_curation_catalog(std::string_view catalog_json) {
    const std::string marker = ",\"catalog_sha256\":\"";
    const std::size_t pos = catalog_json.rfind(marker);
    if (pos == std::string_view::npos) return false;
    if (catalog_json.size() < pos + marker.size() + 65) return false;
    if (catalog_json.back() != '}') return false;
    const std::string_view sha =
        catalog_json.substr(pos + marker.size(), 64);
    if (!is_sha256_hex(sha)) return false;
    if (catalog_json[pos + marker.size() + 64] != '"') return false;
    if (pos + marker.size() + 66 != catalog_json.size()) return false;
    const std::string body(std::string(catalog_json.substr(0, pos)) + "}");
    return cyber::core::sha256_hex(body) == lower_hex(sha);
}

CurationCatalog apply_curation_seam(const CurationSeamConfig& config,
                                    std::span<const CurationCatalogRow> rows) {
    CurationCatalog c;
    if (!config.enabled) {
        /* Default OFF: fixed identity receipt, independent of config/rows. */
        c.state = "NODATA:curation-seam-disabled";
        c.applied = false;
        c.identity = true;
        c.policy = "identity";
        seal_curation_catalog(c);
        return c;
    }
    c.applied = false;
    c.identity = false;
    c.policy = config.policy;
    c.plan_sha256 = lower_hex(config.plan_sha256);
    c.max_queries = config.max_queries;
    c.max_tokens = config.max_tokens;
    bool bad_row = false;
    bool bad_sha = false;
    bool dup = false;
    double tokens = 0.0;
    std::set<std::string> seen;
    for (const auto& r : rows) {
        if (r.item_id.empty() || r.reason.empty() || !std::isfinite(r.token_cost) ||
            r.token_cost < 0.0) {
            bad_row = true;
            continue;
        }
        if (!is_sha256_hex(r.source_sha256)) bad_sha = true;
        if (!seen.insert(r.item_id).second) dup = true;
        tokens += r.token_cost;
    }
    if (config.policy.empty()) {
        c.state = "RED:missing-policy";
    } else if (!is_sha256_hex(config.plan_sha256)) {
        c.state = "RED:invalid-plan-sha256";
    } else if (bad_row) {
        c.state = "RED:invalid-row";
    } else if (bad_sha) {
        c.state = "RED:invalid-sha256";
    } else if (dup) {
        c.state = "RED:duplicate-item";
    } else if (rows.empty()) {
        c.state = "NODATA:empty-selection";
    } else if (static_cast<int>(rows.size()) > config.max_queries ||
               tokens > config.max_tokens + 1e-9) {
        c.state = "RED:budget-exceeded";
    } else {
        c.state = "PASS:curation-catalog";
        c.applied = true;
        c.label_queries = static_cast<int>(rows.size());
        c.total_tokens = tokens;
        c.rows.assign(rows.begin(), rows.end());
        for (auto& r : c.rows) r.source_sha256 = lower_hex(r.source_sha256);
    }
    seal_curation_catalog(c);
    return c;
}

CurationSelection select_curation_items(std::span<const DataItem> items,
                                        const CurationCatalog& catalog) {
    CurationSelection out;
    out.catalog_sha256 = catalog.catalog_sha256;
    if (catalog.identity && catalog.state == "NODATA:curation-seam-disabled" &&
        !catalog.applied) {
        out.state = "NODATA:curation-disabled-identity";
        out.indices.reserve(items.size());
        for (std::size_t i = 0; i < items.size(); ++i) out.indices.push_back(i);
        return out;
    }
    if (!catalog.ok()) {
        out.state = catalog.state;
        return out;
    }
    out.indices.reserve(catalog.rows.size());
    for (const auto& row : catalog.rows) {
        std::size_t match = items.size();
        std::size_t matches = 0;
        for (std::size_t i = 0; i < items.size(); ++i) {
            if (items[i].item_id != row.item_id) continue;
            if (cyber::core::sha256_hex(items[i].text) != lower_hex(row.source_sha256)) {
                continue;
            }
            match = i;
            ++matches;
        }
        if (matches == 0) {
            out.indices.clear();
            out.state = "RED:curation-row-unmatched";
            return out;
        }
        if (matches > 1) {
            out.indices.clear();
            out.state = "RED:curation-row-ambiguous";
            return out;
        }
        out.indices.push_back(match);
    }
    out.state = "PASS:curation-selection";
    return out;
}

std::string render_model_building_receipt(const DatasetManifest& dataset,
                                          const TrainingConfigVerdict& config) {
    return "model_building;dataset=" + dataset.state + ";manifest=" +
           dataset.manifest_sha256 + ";config=" + config.state + ";config_sha=" +
           config.config_sha256;
}

} // namespace cyber::build
