#include "cyber/harness_abi.h"
#include "cyber/rd_bridge_abi.h"
#include "cyber/auth_sign.hpp"
#include "cyber/cognitive.hpp"
#include "cyber/core.hpp"
#include "cyber/fortress.hpp"
#include "cyber/frontier_wal.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/live_kg.hpp"
#include "cyber/platform.hpp"
#include "cyber/receipt_v3.hpp"

#include <algorithm>
#include <atomic>
#include <charconv>
#include <climits>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <optional>
#include <string_view>
#include <fcntl.h>
#include <immintrin.h>
#include <mutex>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
/* Per-function ISA annotation: the translation unit's baseline is scalar, so
 * every AVX2/FMA intrinsic lives behind this attribute and a runtime
 * avx2_attested() gate (never the global -mavx2 flag). */
#define CYBER_ABI_AVX2 __attribute__((target("avx2,fma")))
#else
#define CYBER_ABI_AVX2
#endif

namespace {

struct RdEventRecord {
    uint64_t    lamport_seq = 0;
    std::string json;
};

std::mutex                 g_abi_mu;
cyber::core::LamportClock  g_abi_clock{0};
std::vector<RdEventRecord> g_rd_events;
std::vector<std::string>   g_rd_objectives;
CyberRdScheduleWindow      g_rd_window{};

/* Capability-airlock state for the control ABI. The key is operator-supplied
 * (CYBER_AIRLOCK_KEY, never in the repo); the epoch is process-local so a
 * revocation is not forgotten between submits. Guarded by g_airlock_mu. */
std::mutex                                 g_airlock_mu;
std::optional<cyber::fortress::CapabilityAirlock> g_airlock;
std::string                                g_airlock_key;

constexpr size_t kFrameCrcPayloadLen = offsetof(CyberTelemetryFrame, crc32c);

uint32_t compute_frame_crc(const CyberTelemetryFrame& f) noexcept {
    return cyber::core::crc32c_hw(&f, kFrameCrcPayloadLen, 0u);
}

struct NodeCoord3D {
    float x, y, z;
    uint32_t cid;
};

const std::vector<NodeCoord3D>& fallback_dyson_coords(uint32_t count) {
    static std::mutex mu;
    static std::vector<NodeCoord3D> coords;
    std::lock_guard<std::mutex> lk(mu);
    if (coords.size() < count) {
        coords.resize(count);
        for (uint32_t i = 0; i < count; ++i) {
            float layer = static_cast<float>((i % 8u) + 1u) * 12.0f;
            float phi   = static_cast<float>(i) * 2.3999632f;
            float znorm = 1.0f - 2.0f * (static_cast<float>(i) + 0.5f) / static_cast<float>(std::max(1u, count));
            float r     = std::sqrt(std::max(0.0f, 1.0f - znorm * znorm)) * layer;
            coords[i]   = {r * std::cos(phi), r * std::sin(phi), znorm * layer, i + 1u};
        }
    }
    return coords;
}

} // namespace

#if defined(__x86_64__)
namespace abi_detail {

/* 8-wide perspective projection, compiled for AVX2+FMA only on this function.
 * The caller checks avx2_attested() and keeps the scalar tail/fallback. */
CYBER_ABI_AVX2 uint32_t project_lod_blocks_avx2(const float* cam_mat16, const NodeCoord3D* coords,
                                uint32_t count, CyberScreenVertex* verts) noexcept {
    const __m256 m00 = _mm256_set1_ps(cam_mat16[0]);
    const __m256 m01 = _mm256_set1_ps(cam_mat16[1]);
    const __m256 m02 = _mm256_set1_ps(cam_mat16[2]);
    const __m256 m03 = _mm256_set1_ps(cam_mat16[3]);

    const __m256 m10 = _mm256_set1_ps(cam_mat16[4]);
    const __m256 m11 = _mm256_set1_ps(cam_mat16[5]);
    const __m256 m12 = _mm256_set1_ps(cam_mat16[6]);
    const __m256 m13 = _mm256_set1_ps(cam_mat16[7]);

    const __m256 m20 = _mm256_set1_ps(cam_mat16[8]);
    const __m256 m21 = _mm256_set1_ps(cam_mat16[9]);
    const __m256 m22 = _mm256_set1_ps(cam_mat16[10]);
    const __m256 m23 = _mm256_set1_ps(cam_mat16[11]);

    const __m256 m30 = _mm256_set1_ps(cam_mat16[12]);
    const __m256 m31 = _mm256_set1_ps(cam_mat16[13]);
    const __m256 m32 = _mm256_set1_ps(cam_mat16[14]);
    const __m256 m33 = _mm256_set1_ps(cam_mat16[15]);
    const __m256 eps = _mm256_set1_ps(1e-4f);

    uint32_t i = 0;
    alignas(32) float xs[8], ys[8], zs[8];
    alignas(32) float ox[8], oy[8], oz[8];

    for (; i + 8u <= count; i += 8u) {
        for (uint32_t k = 0; k < 8u; ++k) {
            xs[k] = coords[i + k].x;
            ys[k] = coords[i + k].y;
            zs[k] = coords[i + k].z;
        }
        __m256 vx = _mm256_load_ps(xs);
        __m256 vy = _mm256_load_ps(ys);
        __m256 vz = _mm256_load_ps(zs);

        __m256 cx = _mm256_add_ps(_mm256_add_ps(_mm256_mul_ps(m00, vx), _mm256_mul_ps(m01, vy)),
                                  _mm256_add_ps(_mm256_mul_ps(m02, vz), m03));
        __m256 cy = _mm256_add_ps(_mm256_add_ps(_mm256_mul_ps(m10, vx), _mm256_mul_ps(m11, vy)),
                                  _mm256_add_ps(_mm256_mul_ps(m12, vz), m13));
        __m256 cz = _mm256_add_ps(_mm256_add_ps(_mm256_mul_ps(m20, vx), _mm256_mul_ps(m21, vy)),
                                  _mm256_add_ps(_mm256_mul_ps(m22, vz), m23));
        __m256 cw = _mm256_add_ps(_mm256_add_ps(_mm256_mul_ps(m30, vx), _mm256_mul_ps(m31, vy)),
                                  _mm256_add_ps(_mm256_mul_ps(m32, vz), m33));
        cw = _mm256_max_ps(cw, eps);

        _mm256_store_ps(ox, _mm256_div_ps(cx, cw));
        _mm256_store_ps(oy, _mm256_div_ps(cy, cw));
        _mm256_store_ps(oz, _mm256_div_ps(cz, cw));

        for (uint32_t k = 0; k < 8u; ++k) {
            verts[i + k].x     = ox[k];
            verts[i + k].y     = oy[k];
            verts[i + k].depth = oz[k];
            verts[i + k].cid   = coords[i + k].cid;
        }
    }
    return i;
}

} // namespace abi_detail
#endif

namespace {

/* ---------------------------------------------------------------------------
 * Minimal JSON object scanner for the control ABI.
 * It validates the complete payload, collects top-level string fields and
 * deliberately ignores non-string values. No external dependency is used.
 * ------------------------------------------------------------------------- */
struct JsonStringField {
    std::string key;
    std::string value;
};

class JsonObjectScanner {
public:
    explicit JsonObjectScanner(std::string_view input) : s_(input) {}

    bool parse(std::vector<JsonStringField>& fields) {
        skip_ws();
        if (!consume('{')) return false;
        skip_ws();
        if (peek('}')) {
            ++pos_;
            skip_ws();
            return pos_ == s_.size();
        }
        while (true) {
            skip_ws();
            std::string key;
            if (!parse_string(key)) return false;
            skip_ws();
            if (!consume(':')) return false;
            skip_ws();
            if (peek('"')) {
                std::string value;
                if (!parse_string(value)) return false;
                fields.push_back({std::move(key), std::move(value)});
            } else {
                if (!skip_value()) return false;
            }
            skip_ws();
            if (peek(',')) {
                ++pos_;
                continue;
            }
            if (peek('}')) {
                ++pos_;
                break;
            }
            return false;
        }
        skip_ws();
        return pos_ == s_.size();
    }

private:
    std::string_view s_;
    size_t           pos_ = 0;

    void skip_ws() {
        while (pos_ < s_.size()) {
            const char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool peek(char c) const { return pos_ < s_.size() && s_[pos_] == c; }

    bool consume(char c) {
        if (!peek(c)) return false;
        ++pos_;
        return true;
    }

    bool parse_string(std::string& out) {
        if (!consume('"')) return false;
        out.clear();
        while (pos_ < s_.size()) {
            const char c = s_[pos_++];
            if (c == '"') return true;
            if (static_cast<unsigned char>(c) < 0x20u) return false;
            if (c != '\\') {
                out.push_back(c);
                continue;
            }
            if (pos_ >= s_.size()) return false;
            const char esc = s_[pos_++];
            switch (esc) {
                case '"':  out.push_back('"');  break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/');  break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                case 'u': {
                    if (pos_ + 4 > s_.size()) return false;
                    for (int i = 0; i < 4; ++i) {
                        if (!std::isxdigit(static_cast<unsigned char>(s_[pos_ + static_cast<size_t>(i)]))) {
                            return false;
                        }
                    }
                    pos_ += 4;
                    out.push_back('?'); /* non-ASCII field values are not used by the ABI */
                    break;
                }
                default: return false;
            }
        }
        return false;
    }

    static bool is_number(std::string_view t) {
        size_t i = 0;
        if (i < t.size() && t[i] == '-') ++i;
        if (i >= t.size()) return false;
        if (t[i] == '0') {
            ++i;
        } else if (std::isdigit(static_cast<unsigned char>(t[i]))) {
            while (i < t.size() && std::isdigit(static_cast<unsigned char>(t[i]))) ++i;
        } else {
            return false;
        }
        if (i < t.size() && t[i] == '.') {
            ++i;
            if (i >= t.size() || !std::isdigit(static_cast<unsigned char>(t[i]))) return false;
            while (i < t.size() && std::isdigit(static_cast<unsigned char>(t[i]))) ++i;
        }
        if (i < t.size() && (t[i] == 'e' || t[i] == 'E')) {
            ++i;
            if (i < t.size() && (t[i] == '+' || t[i] == '-')) ++i;
            if (i >= t.size() || !std::isdigit(static_cast<unsigned char>(t[i]))) return false;
            while (i < t.size() && std::isdigit(static_cast<unsigned char>(t[i]))) ++i;
        }
        return i == t.size();
    }

    bool skip_value() {
        skip_ws();
        if (pos_ >= s_.size()) return false;
        const char c = s_[pos_];
        if (c == '"') {
            std::string ignored;
            return parse_string(ignored);
        }
        if (c == '{') {
            ++pos_;
            skip_ws();
            if (peek('}')) { ++pos_; return true; }
            while (true) {
                skip_ws();
                std::string key;
                if (!parse_string(key)) return false;
                skip_ws();
                if (!consume(':')) return false;
                if (!skip_value()) return false;
                skip_ws();
                if (peek(',')) { ++pos_; continue; }
                if (peek('}')) { ++pos_; return true; }
                return false;
            }
        }
        if (c == '[') {
            ++pos_;
            skip_ws();
            if (peek(']')) { ++pos_; return true; }
            while (true) {
                if (!skip_value()) return false;
                skip_ws();
                if (peek(',')) { ++pos_; continue; }
                if (peek(']')) { ++pos_; return true; }
                return false;
            }
        }
        const size_t start = pos_;
        while (pos_ < s_.size()) {
            const char d = s_[pos_];
            if (d == ',' || d == '}' || d == ']' || d == ' ' || d == '\t' ||
                d == '\n' || d == '\r') {
                break;
            }
            ++pos_;
        }
        const std::string_view token = s_.substr(start, pos_ - start);
        return token == "true" || token == "false" || token == "null" || is_number(token);
    }
};

const std::string* find_string_field(const std::vector<JsonStringField>& fields,
                                     std::initializer_list<std::string_view> keys) {
    for (const auto& f : fields) {
        for (const auto k : keys) {
            if (f.key == k) return &f.value;
        }
    }
    return nullptr;
}

bool is_hex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (const char c : s) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    }
    return true;
}

bool is_recognized_command(std::string_view value) {
    static constexpr std::string_view kCommands[] = {
        "PAUSE", "RESUME", "STOP", "HALT", "KILL", "ABORT", "SEAL", "QUENCH",
        "CONTROL", "STATUS", "SET_OBJECTIVE", "SET_NARRATIVE", "UPDATE_REWARD",
        "ENQUEUE_TASK", "DISPATCH", "EVOLVE", "PHASE_DAG_SET", "SYNC_NARRATIVES",
    };
    std::string upper;
    upper.reserve(value.size());
    for (const char c : value) {
        upper.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    }
    for (const auto cmd : kCommands) {
        if (upper == cmd) return true;
    }
    return false;
}

std::string json_escape(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (const char c : in) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20u) {
                    out += "?";
                } else {
                    out.push_back(c);
                }
        }
    }
    return out;
}

/* ---------------------------------------------------------- receipt.v3 -- */
/* Plan 11 §2 is the single receipt schema. The control ABI emits
 * `cyber.receipt.v3` on both the NODATA and ACCEPTED paths; blocks that do not
 * apply to a control command are typed `NODATA:<reason>` instead of being
 * omitted or zero-filled. The producer is this surface and the judge is the
 * operator plane, so a receipt is never self-graded. */

constexpr std::string_view kReceiptProjectId = "cyber-harness";
constexpr std::string_view kReceiptProducerPlane = "cyber.surfaces.harness_abi";
constexpr std::string_view kReceiptJudgePlane = "cyber.control.operator";
/* Additive producer/judge collision guard for emitted control receipts: a
 * receipt can never be self-graded. The typed refusal is
 * RED:judge-producer-collision (also enforced by build_receipt_v3). */
static_assert(kReceiptProducerPlane != kReceiptJudgePlane,
              "RED:judge-producer-collision: control receipt producer == judge");
static_assert(!kReceiptProducerPlane.empty() && !kReceiptJudgePlane.empty(),
              "RED:judge-producer-collision: control receipt plane missing");

/* The ABI keeps no receipt ledger, so there is no previous receipt to chain
 * to. The field is a required 64-hex digest (the schema has no NODATA form for
 * it), so use a named genesis parent rather than a zero that could be mistaken
 * for a real hash. */
const std::string& receipt_genesis_parent() {
    static const std::string genesis =
        cyber::core::sha256_hex("cyber.receipt.v3:genesis:no-previous-receipt");
    return genesis;
}

/* Deterministic hns_<26 Crockford> session id derived from a digest. */
std::string receipt_hns_id(std::string_view seed) {
    static constexpr std::string_view kCrockford =
        "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    const std::string digest = cyber::core::sha256_hex(seed);
    const auto nibble = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<unsigned>(c - 'A' + 10);
        return 0u;
    };
    std::string out = "hns_";
    out.reserve(30);
    for (std::size_t i = 0; i < 26; ++i) {
        const unsigned byte = (nibble(digest[2 * i]) << 4) | nibble(digest[2 * i + 1]);
        out.push_back(kCrockford[byte % kCrockford.size()]);
    }
    return out;
}

/* Canonical v3 receipt for one control-ABI decision. `signature_json` and
 * `cutwire_json` are complete JSON values (object/array); every other block is
 * rendered here. Returns false only on an internal schema violation. */
bool build_control_receipt(uint64_t seq, std::string_view verdict,
                           std::string_view signature_json,
                           std::string_view cutwire_json, std::string_view seed,
                           std::string* sealed_out) {
    if (sealed_out == nullptr) return false;
    if (kReceiptProducerPlane.empty() || kReceiptJudgePlane.empty() ||
        kReceiptProducerPlane == kReceiptJudgePlane) {
        /* Fail closed; the typed token is RED:judge-producer-collision. */
        return false;
    }
    const std::string digest =
        cyber::core::sha256_hex(std::string(seed) + "|" + std::to_string(seq));
    std::string body;
    body.reserve(1024);
    body += "{\"schema\":\"cyber.receipt.v3\"";
    body += ",\"receipt_id\":\"RCP-";
    body += digest.substr(0, 16);
    body += "\"";
    body += ",\"lamport_seq\":";
    body += std::to_string(seq);
    body += ",\"project_id\":\"";
    body.append(kReceiptProjectId);
    body += "\"";
    body += ",\"git_rev\":\"NODATA:git-rev-unavailable\"";
    body += ",\"hns_id\":\"";
    body += receipt_hns_id(digest);
    body += "\"";
    body += ",\"phase\":\"P2\"";
    body += ",\"producer_plane\":\"";
    body.append(kReceiptProducerPlane);
    body += "\"";
    body += ",\"judge_plane\":\"";
    body.append(kReceiptJudgePlane);
    body += "\"";
    body += ",\"producer_sha256\":\"NODATA:none\"";
    body += ",\"analysis_script_digest\":\"NODATA:none\"";
    body += ",\"verdict\":\"";
    body += json_escape(verdict);
    body += "\"";
    body += ",\"metrics\":[]";
    body += ",\"control\":\"NODATA:no-sample\"";
    body += ",\"energy\":\"NODATA:not-measured\"";
    body += ",\"rights\":\"NODATA:n/a\"";
    body += ",\"statistics\":\"NODATA:n/a\"";
    body += ",\"transfer\":\"NODATA:n/a\"";
    body += ",\"signature\":";
    body += signature_json;
    body += ",\"cutwire_proofs\":";
    body += cutwire_json;
    body += ",\"prev_receipt_sha256\":\"";
    body += receipt_genesis_parent();
    body += "\"}";
    std::string err;
    return cyber::metrology::build_receipt_v3(body, sealed_out, &err);
}

bool persist_control_receipt_v3_if_configured(const std::string& sealed,
                                              std::string* err_out);

void write_nodata_receipt(char* out, uint32_t cap, const char* reason, uint64_t seq,
                          const char* verification =
                              "NODATA:signature-verification-unavailable") {
    if (!out || cap == 0) return;
    out[0] = '\0';
    const std::string reason_text =
        (reason != nullptr && *reason != '\0') ? reason : "unspecified";
    std::string verification_text =
        (verification != nullptr && *verification != '\0')
            ? verification
            : "NODATA:signature-verification-unavailable";
    if (verification_text.rfind("NODATA:", 0) != 0) {
        verification_text = "NODATA:" + verification_text;
    }
    const std::string verdict = "NODATA:" + reason_text;
    const std::string signature = "\"" + json_escape(verification_text) + "\"";
    const std::string seed =
        "control-nodata|" + reason_text + "|" + verification_text;
    std::string sealed;
    if (!build_control_receipt(seq, verdict, signature,
                              "[\"NODATA:no-cutwire-proof\"]", seed, &sealed)) {
        return;
    }
    /* Fail closed on a small buffer: a truncated receipt is invalid JSON and
     * must never be handed to a caller as if it were a receipt. */
    if (sealed.size() + 1 > cap) return;
    (void)persist_control_receipt_v3_if_configured(sealed, nullptr);
    std::memcpy(out, sealed.c_str(), sealed.size() + 1);
}

/* Optional Plan 11 §2 receipt.v3 WAL persistence hook. When
 * CYBER_RECEIPT_V3_WAL names a frontier database, each control-ABI receipt is
 * appended to the canonical `receipts_v3` Lamport ledger. Unset => no-op, so
 * the existing control ABI behaviour is unchanged. */
std::string abi_receipt_string_field(const cyber::json::Value& obj, std::string_view key) {
    const cyber::json::Value* v = obj.find(key);
    if (v == nullptr || v->kind != cyber::json::Value::Kind::String) return {};
    return v->text;
}

std::string abi_control_verdict_enum(const std::string& verdict) {
    if (verdict == "SEALED" || verdict == "FAILED" || verdict == "NODATA" ||
        verdict == "WAIVED" || verdict == "REJECTED") {
        return verdict;
    }
    if (verdict == "ACCEPTED") return "SEALED";
    if (verdict.rfind("NODATA", 0) == 0) return "NODATA";
    if (verdict.rfind("RED", 0) == 0) return "REJECTED";
    return "FAILED";
}

bool persist_control_receipt_v3_if_configured(const std::string& sealed,
                                              std::string* err_out) {
    const char* env_path = std::getenv("CYBER_RECEIPT_V3_WAL");
    if (env_path == nullptr || *env_path == '\0') return true;

    const cyber::json::ParseResult parsed = cyber::json::parse(sealed, 128);
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) {
        if (err_out != nullptr) *err_out = "RED:receipt-v3-artifact-malformed";
        return false;
    }
    const cyber::json::Value& doc = parsed.value;
    const std::string verdict_raw = abi_receipt_string_field(doc, "verdict");
    std::string hmac = "NODATA:signature-unavailable";
    if (const cyber::json::Value* sig = doc.find("signature")) {
        if (sig->kind == cyber::json::Value::Kind::String && !sig->text.empty()) {
            hmac = sig->text;
        } else if (sig->kind == cyber::json::Value::Kind::Object) {
            const std::string inner = abi_receipt_string_field(*sig, "sig_hmac");
            if (!inner.empty()) hmac = inner;
        }
    }
    std::string git_rev = abi_receipt_string_field(doc, "git_rev");
    if (git_rev.empty()) git_rev = "NODATA:git-rev-unavailable";

    cyber::storage::ReceiptV3Row row;
    row.receipt_id = abi_receipt_string_field(doc, "receipt_id");
    row.lamport_seq = 0; /* store assigns the next chain sequence */
    row.hmac_sha256_hex = hmac;
    row.task_id = "control-submit";
    row.workflow_id = "cyber.surfaces.harness_abi";
    row.producer_plane = abi_receipt_string_field(doc, "producer_plane");
    row.judge_plane = abi_receipt_string_field(doc, "judge_plane");
    row.verdict = abi_control_verdict_enum(verdict_raw);
    row.reason_code = verdict_raw.empty() ? "NODATA:verdict-missing" : verdict_raw;
    row.wall_ms = 0;
    row.head_git_sha = git_rev;
    row.artifact_json = sealed;
    row.created_at_ns = static_cast<int64_t>(cyber::platform::wall_ns());

    cyber::storage::FrontierWalStore store;
    std::string err;
    static std::mutex persist_mu;
    std::lock_guard<std::mutex> lock(persist_mu);
    if (!store.open(env_path, /*read_only=*/false, &err)) {
        if (err_out != nullptr) {
            *err_out = err.empty() ? "NODATA:receipt-v3-wal-open-failed" : err;
        }
        return false;
    }
    std::string chain_sha;
    if (!store.append_receipt_v3(row, &chain_sha, &err)) {
        if (err_out != nullptr) {
            *err_out = err.empty() ? "RED:receipt-v3-persist-failed" : err;
        }
        return false;
    }
    return true;
}

/* Operator airlock key, empty when the airlock is not configured. It is read
 * from the environment so it never enters the repository or a receipt. */
std::string airlock_key_from_env() {
    const char* key = std::getenv("CYBER_AIRLOCK_KEY");
    return (key != nullptr && *key != '\0') ? std::string(key) : std::string();
}

/* Verifies a capability token against the process-local airlock. The token's
 * instants are wall-clock (a control command crosses process boundaries), so
 * the verifier uses platform::wall_ns() in the same domain. */
cyber::fortress::AirlockDecision verify_capability(
    const std::string& key, const cyber::fortress::CapabilityToken& token,
    std::string_view verb, uint64_t now_ns) {
    std::lock_guard<std::mutex> lk(g_airlock_mu);
    if (!g_airlock.has_value() || g_airlock_key != key) {
        g_airlock.emplace(key);
        g_airlock_key = key;
    }
    return g_airlock->verify(token, verb, now_ns,
                             cyber::fortress::AirlockClock::Wall);
}

} // namespace

extern "C" {

uint32_t cyber_abi_version(void) {
    return CYBER_HARNESS_ABI_VERSION;
}

int32_t cyber_negotiate_abi(int32_t client_major, int32_t client_minor,
                            CyberAbiNegotiation* out_negotiation) {
    if (out_negotiation != nullptr) {
        out_negotiation->server_major = CYBER_HARNESS_ABI_MAJOR;
        out_negotiation->server_minor = CYBER_HARNESS_ABI_MINOR;
        out_negotiation->min_supported_minor = CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR;
        out_negotiation->max_supported_minor = CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR;
    }
    /* Negative versions are not "old", they are invalid: fail closed. */
    if (client_major < 0 || client_minor < 0) {
        return CYBER_ABI_EINVAL;
    }
    if (static_cast<uint32_t>(client_major) != CYBER_HARNESS_ABI_MAJOR) {
        return CYBER_ABI_EMAJOR;
    }
    const uint32_t minor = static_cast<uint32_t>(client_minor);
    /* Unsigned span check: a minor below MIN wraps and fails the same test,
     * without a comparison against the always-non-negative MIN constant. */
    if (minor - CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR >
        CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR -
            CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR) {
        return CYBER_ABI_EMINOR;
    }
    return CYBER_ABI_OK;
}

const char* cyber_abi_status_token(int32_t status) {
    switch (status) {
        case CYBER_ABI_OK:        return "OK";
        case CYBER_ABI_EINVAL:    return "RED:abi-version-invalid";
        case CYBER_ABI_EBUFFER:   return "RED:abi-buffer-too-small";
        case CYBER_ABI_EREJECT:   return "RED:abi-rejected";
        case CYBER_ABI_EMALFORMED:return "NODATA:abi-version-malformed";
        case CYBER_ABI_EMAJOR:    return "NODATA:abi-major-mismatch";
        case CYBER_ABI_EMINOR:    return "NODATA:abi-minor-unsupported";
        default:                  return "RED:abi-status-unknown";
    }
}

namespace {

void write_abi_status(char* out, uint32_t cap, const char* token) {
    if (out == nullptr || cap == 0) return;
    if (token == nullptr) token = "";
    const size_t n = std::min<size_t>(std::strlen(token), static_cast<size_t>(cap) - 1u);
    std::memcpy(out, token, n);
    out[n] = '\0';
}

bool parse_json_u32_number(const cyber::json::Value& v, uint32_t* out) {
    if (v.kind == cyber::json::Value::Kind::Number) {
        int64_t parsed = 0;
        const char* first = v.literal.data();
        const char* last = first + v.literal.size();
        const auto [ptr, ec] = std::from_chars(first, last, parsed);
        if (ec != std::errc{} || ptr != last) return false;
        if (parsed < 0 || parsed > INT32_MAX) return false;
        *out = static_cast<uint32_t>(parsed);
        return true;
    }
    if (v.kind == cyber::json::Value::Kind::String) {
        uint32_t parsed = 0;
        const char* first = v.text.data();
        const char* last = first + v.text.size();
        const auto [ptr, ec] = std::from_chars(first, last, parsed);
        if (ec != std::errc{} || ptr != last) return false;
        if (parsed > static_cast<uint32_t>(INT32_MAX)) return false;
        *out = parsed;
        return true;
    }
    return false;
}

bool parse_version_text(const std::string& text, uint32_t* major, uint32_t* minor) {
    /* Packed hex form: 0x00020000 -> major 2, minor 0. */
    if (text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        uint32_t packed = 0;
        const char* first = text.data() + 2;
        const char* last = text.data() + text.size();
        const auto [ptr, ec] = std::from_chars(first, last, packed, 16);
        if (ec != std::errc{} || ptr != last) return false;
        if ((packed >> 16) > static_cast<uint32_t>(INT32_MAX)) return false;
        *major = packed >> 16;
        *minor = packed & 0xFFFFu;
        return true;
    }
    const std::size_t dot = text.find('.');
    if (dot == std::string::npos || dot == 0 || dot + 1 >= text.size()) return false;
    if (text.find('.', dot + 1) != std::string::npos) return false;
    uint32_t maj = 0, min = 0;
    const char* mfirst = text.data();
    const char* mlast = mfirst + dot;
    const char* nfirst = text.data() + dot + 1;
    const char* nlast = text.data() + text.size();
    const auto [mptr, mec] = std::from_chars(mfirst, mlast, maj);
    if (mec != std::errc{} || mptr != mlast) return false;
    const auto [nptr, nec] = std::from_chars(nfirst, nlast, min);
    if (nec != std::errc{} || nptr != nlast) return false;
    if (maj > static_cast<uint32_t>(INT32_MAX) || min > static_cast<uint32_t>(INT32_MAX)) {
        return false;
    }
    *major = maj;
    *minor = min;
    return true;
}

} // namespace

int32_t cyber_negotiate_abi_json(const char* client_descriptor_json, uint32_t len,
                                 CyberAbiNegotiation* out_negotiation,
                                 char* out_status, uint32_t status_cap) {
    if (out_negotiation != nullptr) {
        out_negotiation->server_major = CYBER_HARNESS_ABI_MAJOR;
        out_negotiation->server_minor = CYBER_HARNESS_ABI_MINOR;
        out_negotiation->min_supported_minor = CYBER_HARNESS_ABI_MIN_SUPPORTED_MINOR;
        out_negotiation->max_supported_minor = CYBER_HARNESS_ABI_MAX_SUPPORTED_MINOR;
    }
    if (client_descriptor_json == nullptr || len == 0) {
        write_abi_status(out_status, status_cap, "RED:abi-version-invalid-args");
        return CYBER_ABI_EINVAL;
    }
    const cyber::json::ParseResult parsed =
        cyber::json::parse(std::string_view(client_descriptor_json, len), 16);
    if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) {
        write_abi_status(out_status, status_cap, "NODATA:abi-version-malformed");
        return CYBER_ABI_EMALFORMED;
    }
    const cyber::json::Value& obj = parsed.value;
    uint32_t client_major = 0;
    uint32_t client_minor = 0;
    bool have_major = false;
    bool have_minor = false;
    if (const cyber::json::Value* version = obj.find("version")) {
        if (version->kind != cyber::json::Value::Kind::String) {
            write_abi_status(out_status, status_cap, "NODATA:abi-version-malformed");
            return CYBER_ABI_EMALFORMED;
        }
        if (!parse_version_text(version->text, &client_major, &client_minor)) {
            write_abi_status(out_status, status_cap, "NODATA:abi-version-malformed");
            return CYBER_ABI_EMALFORMED;
        }
        have_major = true;
        have_minor = true;
    } else {
        const cyber::json::Value* major_val = obj.find("abi_major");
        if (major_val == nullptr) major_val = obj.find("major");
        const cyber::json::Value* minor_val = obj.find("abi_minor");
        if (minor_val == nullptr) minor_val = obj.find("minor");
        if (major_val == nullptr || minor_val == nullptr) {
            write_abi_status(out_status, status_cap,
                             "NODATA:abi-version-field-missing");
            return CYBER_ABI_EINVAL;
        }
        if (!parse_json_u32_number(*major_val, &client_major) ||
            !parse_json_u32_number(*minor_val, &client_minor)) {
            write_abi_status(out_status, status_cap, "NODATA:abi-version-malformed");
            return CYBER_ABI_EMALFORMED;
        }
        have_major = true;
        have_minor = true;
    }
    if (!have_major || !have_minor ||
        client_major > static_cast<uint32_t>(INT32_MAX) ||
        client_minor > static_cast<uint32_t>(INT32_MAX)) {
        write_abi_status(out_status, status_cap, "NODATA:abi-version-malformed");
        return CYBER_ABI_EMALFORMED;
    }
    const int32_t rc = cyber_negotiate_abi(static_cast<int32_t>(client_major),
                                           static_cast<int32_t>(client_minor),
                                           out_negotiation);
    const char* token = cyber_abi_status_token(rc);
    if (rc == CYBER_ABI_EINVAL) token = "NODATA:abi-version-malformed";
    write_abi_status(out_status, status_cap, token);
    return rc;
}

int32_t cyber_shm_attach(const char* shm_name, void** out_ring_ptr, uint64_t* out_bytes) {
    if (!shm_name || !out_ring_ptr || !out_bytes || shm_name[0] == '\0') {
        return -1;
    }
    const size_t total_bytes = sizeof(CyberSpscRing);

    int fd = -1;
    bool is_file_path = (shm_name[0] == '/' && std::strchr(shm_name + 1, '/') != nullptr);
    if (is_file_path) {
        fd = ::open(shm_name, O_RDWR | O_CREAT, 0600);
    } else {
        std::string name;
        if (shm_name[0] != '/') name.push_back('/');
        name.append(shm_name);
        fd = ::shm_open(name.c_str(), O_RDWR | O_CREAT, 0600);
        if (fd < 0) {
            fd = ::open(shm_name, O_RDWR | O_CREAT, 0600);
        }
    }
    if (fd < 0) {
        return -2;
    }

    struct stat st{};
    bool needs_init = false;
    if (::fstat(fd, &st) == 0 && static_cast<size_t>(st.st_size) < total_bytes) {
        if (::ftruncate(fd, static_cast<off_t>(total_bytes)) != 0) {
            ::close(fd);
            return -3;
        }
        needs_init = true;
    }

    void* ptr = ::mmap(nullptr, total_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    ::close(fd);
    if (ptr == MAP_FAILED) {
        return -4;
    }

    if (needs_init) {
        auto* ring = static_cast<CyberSpscRing*>(ptr);
        ring->head.store(0, std::memory_order_release);
        ring->tail.store(0, std::memory_order_release);
    }

    *out_ring_ptr = ptr;
    *out_bytes = static_cast<uint64_t>(total_bytes);
    return 0;
}

int32_t cyber_shm_detach(void* ring_ptr, uint64_t bytes) {
    if (!ring_ptr || bytes == 0) {
        return -1;
    }
    return ::munmap(ring_ptr, static_cast<size_t>(bytes)) == 0 ? 0 : -2;
}

int32_t cyber_ring_push(CyberSpscRing* ring, const CyberTelemetryFrame* frame) {
    if (!ring || !frame) {
        return -1;
    }
    const uint64_t head = ring->head.load(std::memory_order_relaxed);
    const uint64_t tail = ring->tail.load(std::memory_order_acquire);
    if (head - tail >= CYBER_SPSC_RING_SLOTS) {
        return -2;
    }
    CyberTelemetryFrame copy = *frame;
    /* A tagged v2 slot aliases heap_alloc_count over the v1 crc32c bytes; never
     * overwrite it with a v1 CRC. v2 frames are pushed via cyber_ring_push_v2. */
    if (copy.crc32c == 0 && (copy.event_kind & CYBER_EVT_LAYOUT_V2) == 0) {
        copy.crc32c = compute_frame_crc(copy);
    }
    ring->slots[head & (CYBER_SPSC_RING_SLOTS - 1u)] = copy;
    ring->head.store(head + 1u, std::memory_order_release);
    return 0;
}

int32_t cyber_ring_pop_batch(CyberSpscRing* ring, CyberTelemetryFrame* out_buf, uint32_t max_frames) {
    if (!ring || !out_buf || max_frames == 0) {
        return 0;
    }
    const uint64_t tail = ring->tail.load(std::memory_order_relaxed);
    const uint64_t head = ring->head.load(std::memory_order_acquire);
    const uint64_t avail = (head >= tail) ? (head - tail) : 0u;
    const uint32_t count = static_cast<uint32_t>(std::min<uint64_t>(avail, max_frames));
    for (uint32_t i = 0; i < count; ++i) {
        out_buf[i] = ring->slots[(tail + i) & (CYBER_SPSC_RING_SLOTS - 1u)];
    }
    if (count > 0) {
        ring->tail.store(tail + count, std::memory_order_release);
    }
    return static_cast<int32_t>(count);
}

int cyber_frame_is_v2(const CyberTelemetryFrame* frame) {
    return frame != nullptr && (frame->event_kind & CYBER_EVT_LAYOUT_V2) != 0 ? 1 : 0;
}

int32_t cyber_ring_push_v2(CyberSpscRing* ring, const cyber_telemetry_frame_v2_t* frame) {
    if (!ring || !frame) {
        return -1;
    }
    const uint64_t head = ring->head.load(std::memory_order_relaxed);
    const uint64_t tail = ring->tail.load(std::memory_order_acquire);
    if (head - tail >= CYBER_SPSC_RING_SLOTS) {
        return -2;
    }
    cyber_telemetry_frame_v2_t copy = *frame;
    copy.event_kind |= CYBER_EVT_LAYOUT_V2; /* self-describing slot */
    std::memcpy(&ring->slots[head & (CYBER_SPSC_RING_SLOTS - 1u)], &copy, sizeof copy);
    ring->head.store(head + 1u, std::memory_order_release);
    return 0;
}

int32_t cyber_ring_pop_batch_v2(CyberSpscRing* ring, cyber_telemetry_frame_v2_t* out_buf,
                                uint32_t max_frames) {
    if (!ring || !out_buf || max_frames == 0) {
        return 0;
    }
    const uint64_t tail = ring->tail.load(std::memory_order_relaxed);
    const uint64_t head = ring->head.load(std::memory_order_acquire);
    const uint64_t avail = (head >= tail) ? (head - tail) : 0u;
    uint32_t written = 0;
    uint64_t consumed = 0;
    /* Advance the tail only over slots actually examined. Advancing by `avail`
     * while writing at most max_frames would silently discard frames. */
    while (consumed < avail && written < max_frames) {
        const CyberTelemetryFrame& slot =
            ring->slots[(tail + consumed) & (CYBER_SPSC_RING_SLOTS - 1u)];
        ++consumed;
        if ((slot.event_kind & CYBER_EVT_LAYOUT_V2) == 0) continue; /* v1: skipped */
        std::memcpy(&out_buf[written], &slot, sizeof out_buf[written]);
        ++written;
    }
    if (consumed > 0) {
        ring->tail.store(tail + consumed, std::memory_order_release);
    }
    return static_cast<int32_t>(written);
}

int cyber_telemetry_u32_measured(uint32_t value) {
    return value != CYBER_TELEMETRY_U32_NODATA ? 1 : 0;
}

int cyber_telemetry_u64_measured(uint64_t value) {
    return value != CYBER_TELEMETRY_U64_NODATA ? 1 : 0;
}

int32_t cyber_kg_blast_radius_avx2(uint32_t root_cid, uint32_t max_hops, uint32_t* out_cids, uint32_t cap) {
    if (!out_cids || cap == 0) {
        return 0;
    }
    /* Query live SemanticLatticeDaemon in LiveKgRegistry first (zero stale/synthetic data) */
    if (auto* live = cyber::kg::LiveKgRegistry::global().default_daemon()) {
        auto br = live->blast_radius_avx2(root_cid, max_hops);
        uint32_t n = static_cast<uint32_t>(std::min<size_t>(br.impacted_nodes.size(), cap));
        for (uint32_t i = 0; i < n; ++i) {
            out_cids[i] = br.impacted_nodes[i];
        }
        return static_cast<int32_t>(n);
    }

    /* Deterministic bounded fallback when no live SemanticLatticeDaemon is attached */
    uint32_t written = 0;
    uint32_t frontier = root_cid;
    const uint32_t hops = std::min<uint32_t>(max_hops, 8u);
    for (uint32_t h = 0; h < hops && written < cap; ++h) {
        for (uint32_t b = 1; b <= 3 && written < cap; ++b) {
            uint32_t next_cid = (frontier * 31u + b + h * 7u) & 0xFFFFFu;
            if (next_cid == root_cid) next_cid += 1u;
            out_cids[written++] = next_cid;
        }
        frontier = out_cids[written - 1];
    }
    return static_cast<int32_t>(written);
}

int32_t cyber_kg_project_lod_avx2(const float* cam_mat16, uint32_t max_nodes, void* out_screen_verts) {
    if (!cam_mat16 || !out_screen_verts || max_nodes == 0) {
        return 0;
    }
    auto* verts = static_cast<CyberScreenVertex*>(out_screen_verts);

    /* Prefer live SemanticLatticeDaemon coordinates when registered */
    std::vector<NodeCoord3D> live_coords;
    const std::vector<NodeCoord3D>* src_ptr = nullptr;
    uint32_t count = max_nodes;

    if (auto* live = cyber::kg::LiveKgRegistry::global().default_daemon()) {
        auto pts = live->project_lod_avx2();
        if (!pts.empty()) {
            count = static_cast<uint32_t>(std::min<size_t>(pts.size(), max_nodes));
            live_coords.resize(count);
            for (uint32_t i = 0; i < count; ++i) {
                live_coords[i] = {pts[i].x, pts[i].y, pts[i].z, pts[i].node_id};
            }
            src_ptr = &live_coords;
        }
    }
    if (!src_ptr) {
        src_ptr = &fallback_dyson_coords(count);
    }
    const auto& coords = *src_ptr;

    uint32_t i = 0;
#if defined(__x86_64__)
    /* The vector kernel only runs when the host truly supports AVX2 (CPUID +
     * OS XSAVE state); otherwise the scalar loop below handles every node. */
    if (count >= 8u && cyber::cognitive::avx2_attested()) {
        i = abi_detail::project_lod_blocks_avx2(cam_mat16, coords.data(), count, verts);
    }
#endif

    for (; i < count; ++i) {
        const float x = coords[i].x, y = coords[i].y, z = coords[i].z;
        const float cx = cam_mat16[0] * x + cam_mat16[1] * y + cam_mat16[2] * z + cam_mat16[3];
        const float cy = cam_mat16[4] * x + cam_mat16[5] * y + cam_mat16[6] * z + cam_mat16[7];
        const float cz = cam_mat16[8] * x + cam_mat16[9] * y + cam_mat16[10] * z + cam_mat16[11];
        const float cw = std::max(1e-4f, cam_mat16[12] * x + cam_mat16[13] * y + cam_mat16[14] * z + cam_mat16[15]);
        verts[i].x     = cx / cw;
        verts[i].y     = cy / cw;
        verts[i].depth = cz / cw;
        verts[i].cid   = coords[i].cid;
    }

    return static_cast<int32_t>(count);
}

int32_t cyber_control_submit(const char* signed_cmd_json, uint32_t len, char* out_receipt, uint32_t cap) {
    if (!signed_cmd_json || len == 0 || !out_receipt || cap < 32) {
        return CYBER_ABI_EINVAL;
    }
    const std::string_view payload(signed_cmd_json, len);
    const uint64_t seq = g_abi_clock.tick();

    std::vector<JsonStringField> fields;
    JsonObjectScanner scanner(payload);
    if (!scanner.parse(fields)) {
        write_nodata_receipt(out_receipt, cap, "malformed-json-object", seq);
        return CYBER_ABI_EMALFORMED;
    }

    const std::string* command = find_string_field(fields, {"command", "verb", "op", "action"});
    const std::string* signature = find_string_field(fields, {"signature"});
    const std::string* signer = find_string_field(fields, {"signer", "operator"});

    if (command == nullptr || !is_recognized_command(*command)) {
        write_nodata_receipt(out_receipt, cap, "unrecognized-command", seq);
        return CYBER_ABI_EREJECT;
    }
    if (signature == nullptr || !is_hex64(*signature)) {
        write_nodata_receipt(out_receipt, cap, "missing-or-invalid-signature", seq);
        return CYBER_ABI_EREJECT;
    }
    if (signer == nullptr || signer->empty()) {
        write_nodata_receipt(out_receipt, cap, "missing-signer", seq);
        return CYBER_ABI_EREJECT;
    }

    /* U22: the signature is a real HMAC-SHA256 envelope, not a shape check.
     * The operator key lives outside the repo; when it is absent the command
     * is refused (EREJECT:key-unavailable), never ACCEPTED. */
    const std::string* key_id_field =
        find_string_field(fields, {"key_id", "signing_key_id"});
    const std::string* hw_field =
        find_string_field(fields, {"hw_fingerprint", "hardware_fingerprint"});
    const std::string* lamport_field = find_string_field(fields, {"lamport_seq", "signing_lamport_seq"});
    uint64_t command_lamport = 0;
    if (lamport_field != nullptr) {
        const char* first = lamport_field->data();
        const char* last = first + lamport_field->size();
        auto [ptr, ec] = std::from_chars(first, last, command_lamport);
        if (ec != std::errc{} || ptr != last) {
            write_nodata_receipt(out_receipt, cap, "malformed-lamport-seq", seq,
                                 "EREJECT:malformed-envelope");
            return CYBER_ABI_EREJECT;
        }
    }

    cyber::auth::SignedEnvelope envelope;
    envelope.key_id = key_id_field != nullptr ? *key_id_field
                                              : std::string(cyber::auth::kDefaultKeyId);
    envelope.hw_fingerprint =
        hw_field != nullptr ? *hw_field : cyber::auth::hardware_fingerprint();
    envelope.lamport_seq = command_lamport;
    envelope.canonical_payload = cyber::auth::canonical_control_payload(*command, *signer);
    envelope.hmac_sha256_hex = *signature;

    std::string auth_detail;
    const cyber::auth::VerifyOutcome auth_outcome =
        cyber::auth::verify_envelope(envelope, &auth_detail);
    if (auth_outcome == cyber::auth::VerifyOutcome::KeyUnavailable) {
        write_nodata_receipt(out_receipt, cap, "key-unavailable", seq,
                             "EREJECT:key-unavailable");
        return CYBER_ABI_EREJECT;
    }
    if (auth_outcome == cyber::auth::VerifyOutcome::MalformedEnvelope) {
        write_nodata_receipt(out_receipt, cap, "malformed-signature-envelope", seq,
                             "EREJECT:malformed-envelope");
        return CYBER_ABI_EREJECT;
    }
    if (auth_outcome != cyber::auth::VerifyOutcome::Verified) {
        write_nodata_receipt(out_receipt, cap, "signature-tampered", seq,
                             "RED:hmac-mismatch-tampered");
        return CYBER_ABI_EREJECT;
    }

    /* Plan 06 §2/§5 (T7, CW_CONTROL_ABI_SIGNATURE): a verified control command
     * must also carry a valid, unexpired, unrevoked capability token when the
     * airlock is configured. A token that cannot be verified is refused -
     * never ACCEPTED. When no airlock key is configured the legacy HMAC-only
     * path stays intact; a token presented without a key is still refused
     * (there is nothing to verify it against). */
    const std::string* capability_field =
        find_string_field(fields, {"capability_token", "cap_token"});
    const std::string airlock_key = airlock_key_from_env();
    bool capability_verified = false;
    if (capability_field != nullptr) {
        if (airlock_key.empty()) {
            write_nodata_receipt(out_receipt, cap, "capability-key-unavailable", seq,
                                 "NODATA:CAPABILITY_KEY_UNAVAILABLE");
            return CYBER_ABI_EREJECT;
        }
        const auto token = cyber::fortress::decode_capability_token(*capability_field);
        if (!token.has_value()) {
            write_nodata_receipt(out_receipt, cap, "capability-token-malformed", seq,
                                 "RED:CAPABILITY_MALFORMED");
            return CYBER_ABI_EREJECT;
        }
        const auto decision = verify_capability(airlock_key, *token, *command,
                                                cyber::platform::wall_ns());
        if (!decision.allowed) {
            const std::string verification = "RED:" + decision.code;
            write_nodata_receipt(out_receipt, cap, "capability-refused", seq,
                                 verification.c_str());
            return CYBER_ABI_EREJECT;
        }
        capability_verified = true;
    } else if (!airlock_key.empty()) {
        write_nodata_receipt(out_receipt, cap, "capability-missing", seq,
                             "RED:CAPABILITY_MISSING");
        return CYBER_ABI_EREJECT;
    }

    /* Verified: emit the ACCEPTED receipt naming the key, hardware binding and
     * the Lamport sequence the command was signed at. */
    const std::string signature_json =
        "{\"alg\":\"HMAC-SHA256\",\"key_id\":\"" + json_escape(envelope.key_id) +
        "\",\"sig_hmac\":\"" + json_escape(*signature) +
        "\",\"signed_fields\":[\"command\",\"signer\"]}";
    const std::string cutwire_json =
        capability_verified
            ? "[\"VERIFIED:hmac-sha256\",\"VERIFIED:airlock\"]"
            : "[\"VERIFIED:hmac-sha256\",\"NODATA:airlock-unconfigured\"]";
    const std::string seed = std::to_string(seq) + "|" + std::string(payload);
    std::string receipt;
    if (!build_control_receipt(seq, "ACCEPTED", signature_json, cutwire_json, seed,
                               &receipt)) {
        return CYBER_ABI_EINVAL;
    }
    if (receipt.size() + 1 > cap) {
        return CYBER_ABI_EBUFFER;
    }
    if (!persist_control_receipt_v3_if_configured(receipt, nullptr)) {
        write_nodata_receipt(out_receipt, cap, "receipt-v3-persist-failed", seq,
                             "RED:receipt-v3-persist-failed");
        return CYBER_ABI_EREJECT;
    }
    std::memcpy(out_receipt, receipt.c_str(), receipt.size() + 1);
    return static_cast<int32_t>(receipt.size());
}

int32_t rd_submit_objective(const CyberRdObjective* obj, char* out_receipt, uint32_t cap) {
    if (!obj || !out_receipt || cap < 32 || obj->objective_id[0] == '\0') {
        return -1;
    }
    std::lock_guard<std::mutex> lk(g_abi_mu);
    const uint64_t seq = g_abi_clock.tick();
    std::string id(obj->objective_id);
    g_rd_objectives.push_back(id);
    std::string ev = "{\"event\":\"RD_OBJECTIVE_SUBMITTED\",\"objective_id\":\"" + id +
                     "\",\"metric_id\":\"" + std::string(obj->metric_id) +
                     "\",\"lamport_seq\":" + std::to_string(seq) + "}";
    g_rd_events.push_back({seq, ev});

    std::string sha = cyber::core::sha256_hex(ev);
    std::string receipt = "{\"receipt_id\":\"RCP-" + sha.substr(0, 16) +
                          "\",\"lamport_seq\":" + std::to_string(seq) +
                          ",\"receipt_sha256\":\"" + sha + "\"}";
    if (receipt.size() + 1 > cap) {
        return -2;
    }
    std::memcpy(out_receipt, receipt.data(), receipt.size() + 1);
    return 0;
}

int32_t rd_schedule_window(const CyberRdScheduleWindow* win) {
    if (!win || win->end_ns <= win->start_ns || win->max_wip == 0 || win->max_wip > 16) {
        return -1;
    }
    std::lock_guard<std::mutex> lk(g_abi_mu);
    g_rd_window = *win;
    const uint64_t seq = g_abi_clock.tick();
    g_rd_events.push_back({seq, "{\"event\":\"RD_WINDOW_SCHEDULED\",\"max_wip\":" +
                                std::to_string(win->max_wip) + ",\"lamport_seq\":" +
                                std::to_string(seq) + "}"});
    return 0;
}

int32_t rd_stream_events(uint64_t from_lamport_seq, CyberRdEventCallback cb, void* user_ctx) {
    if (!cb) {
        return -1;
    }
    std::vector<RdEventRecord> snap;
    {
        std::lock_guard<std::mutex> lk(g_abi_mu);
        for (const auto& r : g_rd_events) {
            if (r.lamport_seq >= from_lamport_seq) {
                snap.push_back(r);
            }
        }
    }
    for (const auto& r : snap) {
        cb(r.json.data(), static_cast<uint32_t>(r.json.size()), user_ctx);
    }
    return static_cast<int32_t>(snap.size());
}

int32_t rd_approve_or_redirect(const char* objective_id, int32_t approve, const char* redirect_json) {
    if (!objective_id || objective_id[0] == '\0') {
        return -1;
    }
    std::lock_guard<std::mutex> lk(g_abi_mu);
    const uint64_t seq = g_abi_clock.tick();
    std::string ev = std::string("{\"event\":\"") + (approve ? "RD_APPROVED" : "RD_REDIRECTED") +
                     "\",\"objective_id\":\"" + std::string(objective_id) + "\"";
    if (!approve && redirect_json && redirect_json[0] != '\0') {
        ev += ",\"redirect\":" + std::string(redirect_json);
    }
    ev += ",\"lamport_seq\":" + std::to_string(seq) + "}";
    g_rd_events.push_back({seq, ev});
    return 0;
}

int32_t cyber_tesseract_project_summary(uint32_t target_dim, char* out_json, uint32_t cap) {
    if (!out_json || cap < 32) {
        return -1;
    }
    std::string json;
    if (auto* live = cyber::kg::LiveKgRegistry::global().default_daemon()) {
        auto view = live->project_live_view(target_dim, 64u);
        const auto& r = view.loss_receipt;
        json = "{\"schema\":\"cyber.tesseract.projection.v1\",\"status\":\"OK\",\"generation_id\":" +
               std::to_string(r.source_generation_id) +
               ",\"sha256\":\"" + r.source_sha256 + "\"" +
               ",\"source_dim\":" + std::to_string(static_cast<uint32_t>(r.source_dim)) +
               ",\"target_dim\":" + std::to_string(static_cast<uint32_t>(r.target_dim)) +
               ",\"total_entities\":" + std::to_string(r.total_entities) +
               ",\"emitted_entities\":" + std::to_string(r.emitted_entities) +
               ",\"dropped_entities\":" + std::to_string(r.dropped_entities) +
               ",\"lossless\":" + (r.lossless ? "true" : "false") +
               ",\"receipt_sha256\":\"" + r.receipt_sha256 + "\"}";
    } else {
        json = "{\"schema\":\"cyber.tesseract.projection.v1\",\"status\":\"NODATA:no-live-daemon\","
               "\"generation_id\":0,\"sha256\":\"\",\"total_entities\":0,"
               "\"emitted_entities\":0,\"dropped_entities\":0,\"lossless\":true,\"receipt_sha256\":\"\"}";
    }
    if (json.size() + 1 > cap) {
        return -2;
    }
    std::memcpy(out_json, json.data(), json.size() + 1);
    return static_cast<int32_t>(json.size());
}

} // extern "C"
