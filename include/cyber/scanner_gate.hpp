#pragma once

// O(1) bitmask KG write-contract & closure gate.
// Header-only C++23 port of
//   opencode-New-Horizons/crates/nh-scanner-gate/src/lib.rs
// into namespace cyber::kg (zero external dependencies).
//
// Two gates before a scanner finding reaches the knowledge graph:
//   1. Contract gate: O(1) shared-locked lookup + two bitmask checks
//      (entity_mask & ~allowed, rel_mask & ~allowed) + may_create flag.
//   2. Closure gate: static (rule_id -> admit | advisory | block) table.

#include <array>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace cyber::kg {

inline constexpr std::array<std::string_view, 16> kScannerEntityKinds = {
    "function",
    "method",
    "class",
    "interface",
    "enum",
    "type_alias",
    "module",
    "variable",
    "file",
    "todo",
    "task",
    "concept",
    "search-query",
    "search-result",
    "web-page",
    "extracted-block",
};

inline constexpr std::array<std::string_view, 12> kScannerRelKinds = {
    "calls",
    "imports",
    "extends",
    "implements",
    "defines",
    "references",
    "search-result",
    "fetched-from",
    "extracted",
    "similar-page",
    "cites",
    "semantic-link",
};

[[nodiscard]] constexpr std::optional<uint8_t> entity_bit(std::string_view kind) noexcept {
    for (size_t i = 0; i < kScannerEntityKinds.size(); ++i) {
        if (kScannerEntityKinds[i] == kind) return static_cast<uint8_t>(i);
    }
    return std::nullopt;
}

[[nodiscard]] constexpr std::optional<uint8_t> rel_bit(std::string_view kind) noexcept {
    for (size_t i = 0; i < kScannerRelKinds.size(); ++i) {
        if (kScannerRelKinds[i] == kind) return static_cast<uint8_t>(i);
    }
    return std::nullopt;
}

[[nodiscard]] inline uint64_t to_entity_mask(std::span<const std::string_view> kinds) noexcept {
    uint64_t mask = 0u;
    for (const std::string_view k : kinds) {
        if (const auto b = entity_bit(k)) mask |= (1ULL << *b);
    }
    return mask;
}

[[nodiscard]] inline uint64_t to_rel_mask(std::span<const std::string_view> kinds) noexcept {
    uint64_t mask = 0u;
    for (const std::string_view k : kinds) {
        if (const auto b = rel_bit(k)) mask |= (1ULL << *b);
    }
    return mask;
}

struct CompiledContract {
    uint64_t write_entity_mask = 0u;
    uint64_t write_rel_mask = 0u;
    uint8_t may_create = 0u;

    constexpr CompiledContract() noexcept = default;
    constexpr CompiledContract(uint64_t entity_mask, uint64_t rel_mask, bool allow_create) noexcept
        : write_entity_mask(entity_mask),
          write_rel_mask(rel_mask),
          may_create(allow_create ? uint8_t{1} : uint8_t{0}) {}
};

// reason codes: 0=ok, 1=unregistered, 2=kind-not-permitted, 3=creates-denied.
struct ContractCheck {
    bool ok = false;
    uint32_t reason = 1u;
    bool operator==(const ContractCheck&) const noexcept = default;
};

enum class ContractReason : uint32_t {
    Ok = 0u,
    Unregistered = 1u,
    KindNotPermitted = 2u,
    CreatesDenied = 3u,
};

// Single shared_lock read + two bitmask ANDs, zero allocation on hot admit path.
class ScannerGateKernel {
public:
    ScannerGateKernel() = default;

    [[nodiscard]] ContractCheck validate_contract(std::string_view engine_id,
                                                  uint64_t entity_mask,
                                                  uint64_t relationship_mask,
                                                  uint8_t creates_entities) const {
        std::shared_lock<std::shared_mutex> lock(mu_);
        const auto it = contracts_.find(engine_id);
        if (it == contracts_.end()) {
            return ContractCheck{false, static_cast<uint32_t>(ContractReason::Unregistered)};
        }
        const CompiledContract& c = it->second;
        if ((entity_mask & ~c.write_entity_mask) != 0u) {
            return ContractCheck{false, static_cast<uint32_t>(ContractReason::KindNotPermitted)};
        }
        if ((relationship_mask & ~c.write_rel_mask) != 0u) {
            return ContractCheck{false, static_cast<uint32_t>(ContractReason::KindNotPermitted)};
        }
        if (creates_entities == 1u && c.may_create == 0u) {
            return ContractCheck{false, static_cast<uint32_t>(ContractReason::CreatesDenied)};
        }
        return ContractCheck{true, static_cast<uint32_t>(ContractReason::Ok)};
    }

    void upsert_contract(std::string_view engine_id, CompiledContract c) {
        std::unique_lock<std::shared_mutex> lock(mu_);
        contracts_.insert_or_assign(std::string(engine_id), c);
    }

private:
    struct TransparentHash {
        using is_transparent = void;
        size_t operator()(std::string_view sv) const noexcept {
            return std::hash<std::string_view>{}(sv);
        }
        size_t operator()(const std::string& s) const noexcept {
            return std::hash<std::string_view>{}(s);
        }
    };
    struct TransparentEq {
        using is_transparent = void;
        bool operator()(std::string_view a, std::string_view b) const noexcept {
            return a == b;
        }
    };

    mutable std::shared_mutex mu_;
    std::unordered_map<std::string, CompiledContract, TransparentHash, TransparentEq> contracts_;
};

// gate_policy: 0=admit, 1=advisory, 2=block.
enum class ScannerGatePolicy : uint8_t {
    Admit = 0u,
    Advisory = 1u,
    Block = 2u,
};

struct ClosureRow {
    std::string rule_id;
    uint8_t failure_class = 0u;
    uint8_t execution_mode = 0u;
    uint8_t gate_policy = 0u;
    uint8_t auto_remediable = 0u;
};

// Static read-only-after-boot rule -> gate policy table with O(1) lookup.
class ScannerClosureTable {
public:
    void add_row(ClosureRow row) {
        const size_t idx = rows_.size();
        const std::string key = row.rule_id;
        rows_.push_back(std::move(row));
        index_.insert_or_assign(key, idx);
    }

    // O(1) lookup by rule id. Unknown rule id defaults to admit (0).
    [[nodiscard]] uint8_t policy_for(std::string_view rule_id) const noexcept {
        const auto it = index_.find(rule_id);
        if (it == index_.end()) return static_cast<uint8_t>(ScannerGatePolicy::Admit);
        return rows_[it->second].gate_policy;
    }

    [[nodiscard]] ScannerGatePolicy policy_enum(std::string_view rule_id) const noexcept {
        return static_cast<ScannerGatePolicy>(policy_for(rule_id));
    }

    [[nodiscard]] size_t size() const noexcept { return rows_.size(); }

private:
    struct TransparentHash {
        using is_transparent = void;
        size_t operator()(std::string_view sv) const noexcept {
            return std::hash<std::string_view>{}(sv);
        }
        size_t operator()(const std::string& s) const noexcept {
            return std::hash<std::string_view>{}(s);
        }
    };
    struct TransparentEq {
        using is_transparent = void;
        bool operator()(std::string_view a, std::string_view b) const noexcept {
            return a == b;
        }
    };

    std::vector<ClosureRow> rows_;
    std::unordered_map<std::string, size_t, TransparentHash, TransparentEq> index_;
};

struct FlatScannerOutput {
    uint64_t id_lo = 0u;
    uint64_t id_hi = 0u;
    uint32_t engine_id_len = 0u;
    const uint8_t* engine_id = nullptr;
    uint32_t rule_id_len = 0u;
    const uint8_t* rule_id = nullptr;
    uint8_t family = 0u;
    uint8_t status = 0u;
    uint8_t severity = 0u;
    uint8_t failure_class = 0u;
    uint8_t creates_entities = 0u;
    uint64_t entity_mask = 0u;
    uint64_t relationship_mask = 0u;
    uint32_t line = 0u;
    uint32_t column = 0u;
};

// Deterministic FNV-1a double-hash matching nh-scanner-gate's deterministic_id.
[[nodiscard]] inline std::pair<uint64_t, uint64_t>
scanner_deterministic_id(std::span<const std::string_view> parts) noexcept {
    uint32_t h1 = 0x811c9dc5u;
    uint32_t h2 = 0x01000193u;
    const auto mix = [&h1, &h2](uint32_t c) noexcept {
        h1 ^= c;
        h1 *= 0x01000193u;
        h2 ^= ((c << 3) | (c >> 5));
        h2 *= 0x01000193u;
    };
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i != 0) mix(static_cast<uint32_t>('|'));
        for (unsigned char ch : parts[i]) {
            mix(static_cast<uint32_t>(ch));
        }
    }
    return {static_cast<uint64_t>(h1), static_cast<uint64_t>(h2)};
}

} // namespace cyber::kg
