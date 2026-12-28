#include "cyber/cleanroom_transfer.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <stdexcept>
#include <utility>

namespace cyber::transfer {
namespace {

const char* const kForbiddenSpecKeys[] = {
    "source_code", "code", "body", "implementation",
    "snippet",     "verbatim", "patch", "diff", "raw_code",
};

bool is_forbidden_spec_key(std::string_view key) {
    std::string lower;
    lower.reserve(key.size());
    for (char c : key) {
        lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    for (const char* bad : kForbiddenSpecKeys) {
        if (lower == bad) return true;
    }
    return false;
}

std::expected<void, std::string> lint_spec_value(const json::Value& value, std::size_t depth) {
    if (depth > 64) return std::unexpected(std::string("RED:spec-too-deep"));
    switch (value.kind) {
        case json::Value::Kind::Object:
            for (const auto& [key, child] : value.fields) {
                if (is_forbidden_spec_key(key)) {
                    return std::unexpected(std::string("RED:spec-contains-raw-code:") + key);
                }
                if (auto ok = lint_spec_value(child, depth + 1); !ok) return ok;
            }
            return {};
        case json::Value::Kind::Array:
            for (const auto& child : value.items) {
                if (auto ok = lint_spec_value(child, depth + 1); !ok) return ok;
            }
            return {};
        case json::Value::Kind::String:
            if (value.text.find("```") != std::string::npos) {
                return std::unexpected(std::string("RED:spec-contains-raw-code:fenced-block"));
            }
            return {};
        default:
            return {};
    }
}

void append_field(std::string& out, std::string_view name, std::string_view value) {
    out.append(name);
    out.push_back('=');
    out.append(std::to_string(value.size()));
    out.push_back(':');
    out.append(value);
    out.push_back(';');
}

constexpr std::uint64_t kRollBase = 0x100000001b3ULL; // odd => invertible mod 2^64

std::uint64_t window_hash(std::string_view s, std::size_t pos) noexcept {
    std::uint64_t h = 0;
    for (std::size_t i = 0; i < kCleanRoomWindow; ++i) {
        h = h * kRollBase + static_cast<unsigned char>(s[pos + i]);
    }
    return h;
}

std::uint64_t mix64(std::uint64_t x) noexcept {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    return x;
}

/* Flat open-addressing index: hash -> chain of source positions. One slot per
 * distinct hash with duplicates chained through `next_`, so a source made of a
 * repeated window (e.g. 1 MiB of one byte) cannot degenerate into a giant probe
 * cluster. Load factor stays <= 1/2. Expected O(N + M), no per-window node. */
class WindowIndex {
public:
    explicit WindowIndex(std::size_t windows)
        : next_(windows, kNil) {
        std::size_t capacity = 16;
        while (capacity < windows * 2) capacity <<= 1;
        keys_.assign(capacity, 0);
        head_.assign(capacity, kNil);
        occupied_.assign(capacity, 0);
        mask_ = capacity - 1;
    }

    void insert(std::uint64_t key, std::size_t position) {
        std::size_t slot = mix64(key) & mask_;
        while (occupied_[slot] != 0 && keys_[slot] != key) slot = (slot + 1) & mask_;
        if (occupied_[slot] == 0) {
            occupied_[slot] = 1;
            keys_[slot] = key;
            head_[slot] = kNil;
        }
        next_[position] = head_[slot];
        head_[slot] = position;
    }

    /* Visits the chain for `key` until `fn` returns true. Returns whether it
     * stopped early, so a caller can confirm a match without walking a long
     * duplicate chain. */
    template <typename Fn>
    bool for_each(std::uint64_t key, Fn&& fn) const {
        std::size_t slot = mix64(key) & mask_;
        while (occupied_[slot] != 0) {
            if (keys_[slot] == key) {
                for (std::size_t position = head_[slot]; position != kNil;
                     position = next_[position]) {
                    if (fn(position)) return true;
                }
                return false;
            }
            slot = (slot + 1) & mask_;
        }
        return false;
    }

private:
    static constexpr std::size_t kNil = static_cast<std::size_t>(-1);

    std::vector<std::uint64_t> keys_;
    std::vector<std::size_t> head_;
    std::vector<std::size_t> next_;
    std::vector<std::uint8_t> occupied_;
    std::uint64_t mask_{0};
};

} // namespace

/* ------------------------------------------------------------------------- */

const char* rights_class_label(workspace::RightsClass cls) noexcept {
    switch (cls) {
        case workspace::RightsClass::OwnerAuthorized:   return "OwnerAuthorized";
        case workspace::RightsClass::Permissive:        return "Permissive";
        case workspace::RightsClass::UnknownQuarantine: return "UnknownQuarantine";
    }
    return "UnknownQuarantine";
}

std::optional<workspace::RightsClass> parse_rights_class(std::string_view name) noexcept {
    if (name == "OwnerAuthorized" || name == "owner-authorized" || name == "owner_authorized") {
        return workspace::RightsClass::OwnerAuthorized;
    }
    if (name == "Permissive" || name == "permissive") {
        return workspace::RightsClass::Permissive;
    }
    if (name == "UnknownQuarantine" || name == "unknown-quarantine" ||
        name == "unknown_quarantine" || name == "unknown") {
        return workspace::RightsClass::UnknownQuarantine;
    }
    return std::nullopt;
}

std::expected<void, std::string> rights_gate(const workspace::RightsBasis& basis) {
    switch (basis.cls) {
        case workspace::RightsClass::OwnerAuthorized:
        case workspace::RightsClass::Permissive:
            return {};
        case workspace::RightsClass::UnknownQuarantine:
            break;
    }
    return std::unexpected(std::string("NODATA:rights-denied"));
}

namespace {

/* The four-class vocabulary of CyberPackRightsPolicyV2 plus the workspace
 * attribution names. Anything unrecognized is Quarantine, never a grant. */
enum class TransferRightsClass : std::uint8_t {
    OperatorOwned = 0,
    PermissiveOss,
    CopyleftGpl,
    Quarantine,
};

TransferRightsClass parse_transfer_rights(std::string_view name) noexcept {
    if (name == "OperatorOwned" || name == "operator-owned" || name == "operator_owned" ||
        name == "OwnerAuthorized" || name == "owner-authorized" || name == "owner_authorized") {
        return TransferRightsClass::OperatorOwned;
    }
    if (name == "PermissiveOss" || name == "permissive-oss" || name == "permissive_oss" ||
        name == "Permissive" || name == "permissive") {
        return TransferRightsClass::PermissiveOss;
    }
    if (name == "CopyleftGpl" || name == "copyleft-gpl" || name == "copyleft_gpl" ||
        name == "Copyleft" || name == "copyleft") {
        return TransferRightsClass::CopyleftGpl;
    }
    return TransferRightsClass::Quarantine;
}

} // namespace

std::expected<void, std::string> rights_gate_for_transfer(std::string_view source_rights_class,
                                                          TargetRights target) {
    switch (parse_transfer_rights(source_rights_class)) {
        case TransferRightsClass::OperatorOwned:
        case TransferRightsClass::PermissiveOss:
            return {};
        case TransferRightsClass::CopyleftGpl:
            /* A copyleft obligation survives a rename: it may only flow into a
             * destination that is itself copyleft. */
            if (target == TargetRights::CopyleftGpl) return {};
            return std::unexpected(std::string("NODATA:rights-denied"));
        case TransferRightsClass::Quarantine:
            break;
    }
    return std::unexpected(std::string("NODATA:rights-denied"));
}

std::expected<void, std::string> rights_gate_for_class(std::string_view rights_class) {
    return rights_gate_for_transfer(rights_class, TargetRights::Closed);
}

void CleanRoomCatalog::add_source(CleanRoomSource source) {
    if (source.repo_uid.empty()) {
        throw std::invalid_argument("CleanRoomCatalog: repo_uid is required");
    }
    std::string key = source.repo_uid;
    const auto inserted = sources_.emplace(std::move(key), std::move(source)).second;
    if (!inserted) {
        throw std::invalid_argument("CleanRoomCatalog: duplicate repo_uid");
    }
}

const CleanRoomSource* CleanRoomCatalog::find(std::string_view repo_uid) const {
    auto it = sources_.find(std::string(repo_uid));
    if (it == sources_.end()) return nullptr;
    return &it->second;
}

std::expected<void, std::string> validate_behavioral_spec(std::string_view spec_json) {
    const auto parsed = json::parse(spec_json);
    if (!parsed.ok) {
        return std::unexpected(std::string("NODATA:spec-unparsable-json:") +
                               json::parse_error_name(parsed.error));
    }
    if (parsed.value.kind != json::Value::Kind::Object) {
        return std::unexpected(std::string("RED:spec-not-an-object"));
    }
    return lint_spec_value(parsed.value, 0);
}

std::string compute_ir_sha256(const CleanRoomSpecIr& ir) {
    std::string canonical = "cleanroom-ir-v1;";
    append_field(canonical, "ir_id", ir.ir_id);
    append_field(canonical, "repo", ir.source_repo_uid);
    append_field(canonical, "commit", ir.source_commit);
    append_field(canonical, "rights", ir.source_rights_class);
    append_field(canonical, "spec", ir.behavioral_spec_json);
    for (const auto& invariant : ir.property_invariants) {
        append_field(canonical, "invariant", invariant);
    }
    return core::sha256_hex(canonical);
}

std::expected<CleanRoomSpecIr, std::string> extract_cleanroom_ir(
    const CleanRoomCatalog& catalog,
    std::string_view source_repo_uid,
    std::string_view symbol_uid) {
    const CleanRoomSource* source = catalog.find(source_repo_uid);
    if (source == nullptr) {
        return std::unexpected(std::string("NODATA:source-not-found"));
    }

    // RightsAndLicenseGate first: nothing is read out of a quarantined source.
    if (auto gate = rights_gate(source->rights); !gate) {
        return std::unexpected(gate.error());
    }
    if (source->commit.empty()) {
        return std::unexpected(std::string("NODATA:source-commit-missing"));
    }

    const CleanRoomSymbol* symbol = nullptr;
    for (const auto& candidate : source->symbols) {
        if (candidate.symbol_uid == symbol_uid) {
            symbol = &candidate;
            break;
        }
    }
    if (symbol == nullptr) {
        return std::unexpected(std::string("NODATA:symbol-not-found"));
    }

    if (auto ok = validate_behavioral_spec(symbol->behavioral_spec_json); !ok) {
        return std::unexpected(ok.error());
    }

    CleanRoomSpecIr ir;
    ir.ir_id = "cleanroom-ir:" + source->repo_uid + ":" + symbol->symbol_uid + ":" + source->commit;
    ir.source_repo_uid = source->repo_uid;
    ir.source_commit = source->commit;
    ir.source_rights_class = rights_class_label(source->rights.cls);
    ir.behavioral_spec_json = symbol->behavioral_spec_json;
    ir.property_invariants = symbol->property_invariants;
    ir.ir_sha256 = compute_ir_sha256(ir);
    return ir;
}

bool passes_40char_cleanroom_firewall(std::string_view source_code,
                                     std::string_view generated_code,
                                     std::string* offending_run) {
    constexpr std::size_t kWin = kCleanRoomWindow;
    if (source_code.size() < kWin || generated_code.size() < kWin) return true;

    // base^(kWin-1) mod 2^64
    std::uint64_t leading_pow = 1;
    for (std::size_t i = 0; i + 1 < kWin; ++i) leading_pow *= kRollBase;

    WindowIndex source_windows(source_code.size() - kWin + 1);
    std::uint64_t h = window_hash(source_code, 0);
    source_windows.insert(h, 0);
    for (std::size_t i = 1; i + kWin <= source_code.size(); ++i) {
        h = (h - static_cast<unsigned char>(source_code[i - 1]) * leading_pow) * kRollBase +
            static_cast<unsigned char>(source_code[i + kWin - 1]);
        source_windows.insert(h, i);
    }

    h = window_hash(generated_code, 0);
    for (std::size_t j = 0;; ++j) {
        const bool matched = source_windows.for_each(h, [&](std::size_t pos) {
            return std::memcmp(source_code.data() + pos, generated_code.data() + j, kWin) == 0;
        });
        if (matched) {
            if (offending_run != nullptr) {
                *offending_run = std::string(generated_code.substr(j, kWin));
            }
            return false;
        }
        if (j + kWin >= generated_code.size()) break;
        h = (h - static_cast<unsigned char>(generated_code[j]) * leading_pow) * kRollBase +
            static_cast<unsigned char>(generated_code[j + kWin]);
    }
    return true;
}

} // namespace cyber::transfer
