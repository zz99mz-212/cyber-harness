#include "cyber/trajectory_distill.hpp"

#include "cyber/agent_history.hpp"
#include "cyber/core.hpp"
#include "cyber/hnsw.hpp"
#include "cyber/model_building_data_plane.hpp"
#include "cyber/universal_memory.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <fstream>
#include <map>
#include <set>
#include <system_error>
#include <utility>

namespace cyber::distill {

namespace {

bool is_hex_digit(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

uint8_t hex_value(char c) noexcept {
    if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
    return static_cast<uint8_t>(c - 'A' + 10);
}

bool is_sha256_hex(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (const char c : s) {
        if (!is_hex_digit(c)) return false;
    }
    return true;
}

/* Exact residue of a hex string read as an integer: 16 == 1 (mod 5), so the
 * residue is the running digit sum.  No truncation, no big integer. */
uint32_t hex_mod5(std::string_view hex) noexcept {
    uint32_t m = 0;
    for (const char c : hex) m = (m * 16u + hex_value(c)) % 5u;
    return m;
}

bool all_hex(std::string_view s) noexcept {
    if (s.empty()) return false;
    for (const char c : s) {
        if (!is_hex_digit(c)) return false;
    }
    return true;
}

std::string json_escape(std::string_view s) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(s.size() + 4);
    for (const char c : s) {
        const unsigned char u = static_cast<unsigned char>(c);
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (u < 0x20) {
                    out += "\\u00";
                    out.push_back(kHex[(u >> 4) & 0xF]);
                    out.push_back(kHex[u & 0xF]);
                } else {
                    out.push_back(c);
                }
        }
    }
    return out;
}

struct ShardInfo {
    std::string path; /* relative to the distill root, '/'-separated */
    uint64_t    bytes   = 0;
    uint64_t    records = 0;
    std::string sha256;
};

struct Accepted {
    const DistillTuple* tuple = nullptr;
    Split               split = Split::Train;
};

} // namespace

const char* split_name(Split split) noexcept {
    return split == Split::Holdout ? "holdout" : "train";
}

Split split_for_commit(std::string_view commit_hash) {
    uint32_t residue = 0;
    if (all_hex(commit_hash)) {
        residue = hex_mod5(commit_hash);
    } else if (commit_hash.empty()) {
        residue = 0; /* not exportable; never reaches a shard */
    } else {
        const std::string digest = cyber::core::sha256_hex(commit_hash);
        residue                  = hex_mod5(digest);
    }
    return residue == 0 ? Split::Holdout : Split::Train;
}

bool is_exportable_rights(std::string_view rights_class) noexcept {
    /* Single rights authority (Plan 26 §4.1): the model-building data plane.
     * Its strict distillation gate admits exactly OwnerAuthorized and
     * Permissive; everything else - unknown, copyleft, proprietary, absent -
     * is denied by default. */
    return cyber::build::rights_admits_distillation(rights_class);
}

std::string redact_export_text(std::string_view text) {
    return cyber::history::redact_secrets(text);
}

bool has_secret(std::string_view text) { return redact_export_text(text) != text; }

std::array<float, kRecipeDim> recipe_embedding(std::string_view text) noexcept {
    std::array<float, kRecipeDim> v{};
    uint64_t h = 1469598103934665603ULL;
    size_t token_start = std::string::npos;
    auto flush = [&](size_t end) {
        if (token_start == std::string::npos) return;
        const uint64_t t = h ^ (static_cast<uint64_t>(end - token_start) << 32);
        const size_t axis = static_cast<size_t>(t % kRecipeDim);
        const float sign  = ((t >> 8) & 1u) != 0 ? 1.0f : -1.0f;
        const float mag   = 1.0f + static_cast<float>((t >> 16) % 7u);
        v[axis] += sign * mag;
        token_start = std::string::npos;
    };
    for (size_t i = 0; i < text.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (std::isalnum(c) != 0 || c == '_') {
            if (token_start == std::string::npos) token_start = i;
            h ^= c;
            h *= 1099511628211ULL;
        } else {
            flush(i);
        }
    }
    flush(text.size());

    double norm = 0.0;
    for (const float x : v) norm += static_cast<double>(x) * static_cast<double>(x);
    if (norm <= 0.0) {
        v[0] = 1.0f;
        return v;
    }
    const float inv = static_cast<float>(1.0 / std::sqrt(norm));
    for (float& x : v) x *= inv;
    return v;
}

uint32_t recipe_hnsw_id(std::string_view umem_id) noexcept {
    uint32_t v = 0;
    size_t n   = 0;
    for (const char c : umem_id) {
        if (!is_hex_digit(c) || n == 8) break;
        v = (v << 4) | hex_value(c);
        ++n;
    }
    if (n == 0) {
        /* Not a hex id: fall back to a stable FNV-1a fold. */
        for (const char c : umem_id) {
            v ^= static_cast<uint8_t>(c);
            v *= 16777619u;
        }
    }
    return v;
}

DistillManifest export_and_index(const std::filesystem::path& distill_dir,
                                 std::span<const DistillTuple> tuples,
                                 umem::UniversalMemory& umem,
                                 ann::HnswIndex& recipe_hnsw) {
    DistillManifest m;

    /* ---- 1. Admit or reject each tuple. ---------------------------------- */
    std::vector<Accepted> accepted;
    accepted.reserve(tuples.size());
    for (const DistillTuple& t : tuples) {
        if (!is_exportable_rights(t.rights_class)) {
            ++m.rejected_quarantine; /* default-deny, UnknownQuarantine included */
            continue;
        }
        if (!is_sha256_hex(t.receipt_sha256) || t.commit_hash.empty()) {
            ++m.rejected_unsealed;
            continue;
        }
        if (!t.producer_plane.empty() && !t.judge_plane.empty() &&
            t.producer_plane == t.judge_plane) {
            ++m.rejected_unsealed; /* producer must not judge itself */
            continue;
        }
        bool secret = false;
        for (const std::string* field :
             {&t.prompt_context, &t.mag_focus, &t.verified_diff, &t.refused_diff,
              &t.oracle_diag, &t.commit_hash}) {
            if (!field->empty() && has_secret(*field)) {
                secret = true;
                break;
            }
        }
        if (secret) {
            ++m.rejected_secret;
            continue;
        }
        accepted.push_back(Accepted{&t, split_for_commit(t.commit_hash)});
    }

    /* Deterministic order independent of the caller's tuple order. */
    std::sort(accepted.begin(), accepted.end(), [](const Accepted& a, const Accepted& b) {
        if (a.tuple->commit_hash != b.tuple->commit_hash) {
            return a.tuple->commit_hash < b.tuple->commit_hash;
        }
        if (a.tuple->receipt_sha256 != b.tuple->receipt_sha256) {
            return a.tuple->receipt_sha256 < b.tuple->receipt_sha256;
        }
        return a.tuple->prompt_context < b.tuple->prompt_context;
    });

    /* ---- 2. Build shard lines (nothing is written for rejected tuples). -- */
    std::map<std::string, std::vector<std::string>> shards;
    std::map<std::string, std::set<std::string>> seen;

    auto emit = [&](const char* kind, Split split, const std::string& line) {
        const std::string path =
            std::string(kind) + "/" + split_name(split) + ".jsonl";
        if (!seen[path].insert(line).second) return; /* exact duplicate */
        shards[path].push_back(line);
    };

    for (const Accepted& a : accepted) {
        const DistillTuple& t = *a.tuple;
        const char* split     = split_name(a.split);

        std::string common = ",\"split\":\"";
        common += split;
        common += "\",\"receipt_sha256\":\"" + json_escape(t.receipt_sha256) +
                  "\",\"commit_hash\":\"" + json_escape(t.commit_hash) +
                  "\",\"rights\":\"" + json_escape(t.rights_class) +
                  "\",\"prompt_context\":\"" + json_escape(t.prompt_context) +
                  "\",\"mag_focus\":\"" + json_escape(t.mag_focus) + "\"";

        if (!t.verified_diff.empty()) {
            emit("sft", a.split,
                 "{\"record\":\"sft\",\"schema\":\"cyber.distill.v1\"" + common +
                     ",\"response\":\"" + json_escape(t.verified_diff) +
                     "\",\"oracle_diag\":\"" + json_escape(t.oracle_diag) + "\"}");
        }
        if (!t.verified_diff.empty() && !t.refused_diff.empty()) {
            emit("dpo", a.split,
                 "{\"record\":\"dpo\",\"schema\":\"cyber.distill.v1\"" + common +
                     ",\"chosen\":\"" + json_escape(t.verified_diff) +
                     "\",\"rejected\":\"" + json_escape(t.refused_diff) + "\"}");
        }
        if (!t.verified_diff.empty() && !t.oracle_diag.empty()) {
            emit("rlvr", a.split,
                 "{\"record\":\"rlvr\",\"schema\":\"cyber.distill.v1\"" + common +
                     ",\"response\":\"" + json_escape(t.verified_diff) +
                     "\",\"verifier\":\"" + json_escape(t.oracle_diag) +
                     "\",\"reward\":1}");
        }
    }

    /* ---- 3. Write shards atomically; keep a digest of each. -------------- */
    std::vector<ShardInfo> written;
    std::error_code ec;
    for (const auto& [rel, lines] : shards) {
        const std::filesystem::path path = distill_dir / rel;
        std::filesystem::create_directories(path.parent_path(), ec);
        if (ec) {
            if (m.nodata.empty()) m.nodata = "NODATA:distill-mkdir:" + rel;
            continue;
        }
        std::string blob;
        for (const std::string& line : lines) {
            blob += line;
            blob.push_back('\n');
        }
        const std::filesystem::path tmp = path.string() + ".tmp";
        {
            std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
            if (!out) {
                if (m.nodata.empty()) m.nodata = "NODATA:distill-open:" + rel;
                continue;
            }
            out.write(blob.data(), static_cast<std::streamsize>(blob.size()));
            if (!out) {
                if (m.nodata.empty()) m.nodata = "NODATA:distill-write:" + rel;
                continue;
            }
        }
        std::filesystem::rename(tmp, path, ec);
        if (ec) {
            std::filesystem::remove(tmp, ec);
            if (m.nodata.empty()) m.nodata = "NODATA:distill-rename:" + rel;
            continue;
        }
        written.push_back(ShardInfo{rel, static_cast<uint64_t>(blob.size()),
                                    static_cast<uint64_t>(lines.size()),
                                    cyber::core::sha256_hex(blob)});
        m.shard_bytes += static_cast<uint64_t>(blob.size());
    }
    /* Counts describe bytes that actually landed, never intent. */
    for (const ShardInfo& w : written) {
        const bool holdout = w.path.find("holdout") != std::string::npos;
        if (w.path.rfind("sft/", 0) == 0) {
            (holdout ? m.holdout_sft : m.train_sft) += w.records;
        } else if (w.path.rfind("dpo/", 0) == 0) {
            (holdout ? m.holdout_dpo : m.train_dpo) += w.records;
        } else if (w.path.rfind("rlvr/", 0) == 0) {
            (holdout ? m.holdout_rlvr : m.train_rlvr) += w.records;
        }
    }
    /* A managed shard with no records this run must not survive from an older
     * export: the root is a function of the tuples passed now. */
    std::set<std::string> written_paths;
    for (const ShardInfo& w : written) written_paths.insert(w.path);
    for (const char* kind : {"sft", "dpo", "rlvr"}) {
        for (const char* split : {"train", "holdout"}) {
            const std::string rel = std::string(kind) + "/" + split + ".jsonl";
            if (written_paths.count(rel) != 0) continue;
            std::error_code rm_ec;
            std::filesystem::remove(distill_dir / rel, rm_ec);
        }
    }
    m.shard_files = written.size();

    /* ---- 4. Index train-only L0 recipes (holdout never leaks into L0). --- */
    const bool umem_open = umem.is_open();
    for (const Accepted& a : accepted) {
        if (a.split != Split::Train) continue;
        const DistillTuple& t = *a.tuple;
        std::string recipe = t.prompt_context;
        recipe += "\n" + t.mag_focus;
        recipe += "\n" + (t.verified_diff.empty() ? t.oracle_diag : t.verified_diff);

        umem::SolvedUnit unit;
        unit.project  = "distill";
        unit.problem  = t.prompt_context;
        unit.approach = "few-shot recipe: " + t.mag_focus;
        if (!t.oracle_diag.empty()) unit.approach += " | " + t.oracle_diag;
        unit.evidence = t.receipt_sha256;
        unit.result   = "train";
        unit.tags     = {"distill", "l0", "split:train"};
        if (!t.mag_focus.empty()) unit.tags.push_back("mag:" + t.mag_focus);
        unit.state = umem::UnitState::Verified;

        if (!umem_open) continue; /* typed absence: nothing indexed */
        std::string err;
        const std::string id = umem.remember(unit, err);
        if (id.empty()) continue;

        const uint32_t hnsw_id = recipe_hnsw_id(id);
        if (recipe_hnsw.contains(hnsw_id)) {
            ++m.recipe_id_collisions; /* never overwrite an existing recipe */
            continue;
        }
        const std::array<float, kRecipeDim> vec = recipe_embedding(recipe);
        recipe_hnsw.insert(hnsw_id, vec.data(), vec.size());
        ++m.recipes_indexed;
    }

    /* ---- 5. Manifest: canonical payload, then its own sha. --------------- */
    std::string payload = "{\"schema\":\"cyber.distill.manifest.v1\"";
    payload += ",\"split_rule\":\"holdout iff commit_hash % 5 == 0\"";
    payload += ",\"train_sft\":" + std::to_string(m.train_sft);
    payload += ",\"holdout_sft\":" + std::to_string(m.holdout_sft);
    payload += ",\"train_dpo\":" + std::to_string(m.train_dpo);
    payload += ",\"holdout_dpo\":" + std::to_string(m.holdout_dpo);
    payload += ",\"train_rlvr\":" + std::to_string(m.train_rlvr);
    payload += ",\"holdout_rlvr\":" + std::to_string(m.holdout_rlvr);
    payload += ",\"rejected_quarantine\":" + std::to_string(m.rejected_quarantine);
    payload += ",\"rejected_secret\":" + std::to_string(m.rejected_secret);
    payload += ",\"rejected_unsealed\":" + std::to_string(m.rejected_unsealed);
    payload += ",\"recipes_indexed\":" + std::to_string(m.recipes_indexed);
    payload += ",\"recipe_id_collisions\":" + std::to_string(m.recipe_id_collisions);
    payload += ",\"shards\":[";
    for (size_t i = 0; i < written.size(); ++i) {
        if (i != 0) payload.push_back(',');
        payload += "{\"path\":\"" + json_escape(written[i].path) + "\",\"bytes\":" +
                   std::to_string(written[i].bytes) + ",\"sha256\":\"" +
                   written[i].sha256 + "\"}";
    }
    payload += "]}";

    m.manifest_sha256 = cyber::core::sha256_hex(payload);
    const std::string manifest_json =
        "{\"manifest_sha256\":\"" + m.manifest_sha256 + "\"," + payload.substr(1) + "\n";

    std::filesystem::create_directories(distill_dir, ec);
    if (ec) {
        if (m.nodata.empty()) m.nodata = "NODATA:distill-mkdir:root";
        return m;
    }
    const std::filesystem::path manifest_path = distill_dir / "manifest.json";
    std::ofstream out(manifest_path, std::ios::binary | std::ios::trunc);
    if (!out) {
        if (m.nodata.empty()) m.nodata = "NODATA:distill-open:manifest.json";
        return m;
    }
    out.write(manifest_json.data(), static_cast<std::streamsize>(manifest_json.size()));
    if (!out) {
        if (m.nodata.empty()) m.nodata = "NODATA:distill-write:manifest.json";
    }
    return m;
}

} // namespace cyber::distill
