/* U34 - blind-canary anti-Goodhart immune system (Plan 31 Wave 11, CW_31_12).
 *
 * The sweep reads production files and writes only inside a private shadow
 * root under the scratch directory. Every defect gets its own root, the oracle
 * sees only that root, and the roots are removed before returning - success or
 * failure - so a sweep can never leave the production tree or the disk dirty.
 */

#include "cyber/immune_system.hpp"

#include "cyber/core.hpp"

#include <atomic>
#include <charconv>
#include <cmath>
#include <fstream>
#include <system_error>
#include <utility>

#include <unistd.h>

namespace cyber::verify {
namespace {

std::string fmt_double(double value) {
    char buf[64];
    const auto result = std::to_chars(buf, buf + sizeof(buf), value);
    if (result.ec != std::errc()) return "nan";
    return std::string(buf, result.ptr);
}

std::string immune_receipt(const ImmuneAuditReport& r) {
    std::string escaped;
    for (std::size_t i = 0; i < r.escaped_defect_ids.size(); ++i) {
        if (i != 0) escaped += ",";
        escaped += r.escaped_defect_ids[i];
    }
    const std::string canonical =
        "IMMUNE_SWEEP_V1|injected=" + std::to_string(r.canaries_injected) +
        "|caught=" + std::to_string(r.canaries_caught) +
        "|divergence=" + fmt_double(r.seal_vs_holdout_divergence) +
        "|measured=" + (r.seal_holdout_measured ? "1" : "0") +
        "|freeze=" + (r.immune_freeze_triggered ? "1" : "0") +
        "|verdict=" + r.verdict + "|escaped=" + escaped;
    return cyber::core::sha256_hex(canonical);
}

std::string sanitize_component(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (const char c : raw) {
        const bool safe = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        out.push_back(safe ? c : '_');
    }
    if (out.empty()) out = "defect";
    return out;
}

/* A fresh sweep root under `preferred`, falling back to the system temp dir.
 * Returns an empty path when nothing is writable. */
std::filesystem::path make_sweep_root(const std::filesystem::path& preferred) {
    std::error_code ec;
    std::filesystem::path base = preferred;
    if (base.empty()) base = std::filesystem::temp_directory_path(ec);
    if (ec) return {};
    std::filesystem::create_directories(base, ec);
    if (ec) {
        ec.clear();
        base = std::filesystem::temp_directory_path(ec);
        if (ec) return {};
    }
    static std::atomic<std::uint64_t> sequence{0};
    const std::filesystem::path root =
        base / ("sweep-" + std::to_string(::getpid()) + "-" +
                std::to_string(sequence.fetch_add(1, std::memory_order_relaxed)));
    std::filesystem::create_directories(root, ec);
    if (ec) return {};
    return root;
}

/* True when `inner` is `outer` or lies beneath it (canonical comparison). */
bool path_within(const std::filesystem::path& inner, const std::filesystem::path& outer) {
    const auto canon = [](const std::filesystem::path& p) {
        std::error_code ec;
        std::filesystem::path abs = std::filesystem::absolute(p, ec);
        if (ec) abs = p;
        const std::filesystem::path resolved = std::filesystem::weakly_canonical(abs, ec);
        return ec ? abs.lexically_normal() : resolved;
    };
    const std::filesystem::path a = canon(inner);
    const std::filesystem::path b = canon(outer);
    auto ai = a.begin();
    auto bi = b.begin();
    for (; bi != b.end(); ++bi, ++ai) {
        if (ai == a.end() || *ai != *bi) return false;
    }
    return true;
}

/* Materialise the defect in its isolated shadow root. The production file is
 * only read; the planted patch is written to the shadow copy. */
bool materialize_shadow_file(const std::filesystem::path& shadow_root,
                             const std::filesystem::path& repo_root,
                             const BlindCanaryDefect& defect) {
    if (defect.target_file.empty()) return false;

    std::error_code ec;
    const std::filesystem::path rel =
        std::filesystem::path(defect.target_file).lexically_normal();
    if (rel.is_absolute()) return false;
    for (const auto& part : rel) {
        if (part == "..") return false;
    }

    const std::filesystem::path dst = shadow_root / rel;
    std::filesystem::create_directories(dst.parent_path(), ec);
    if (ec) return false;

    const std::filesystem::path src = repo_root / rel;
    if (std::filesystem::is_regular_file(src, ec)) {
        std::filesystem::copy_file(src, dst, std::filesystem::copy_options::overwrite_existing, ec);
        if (ec) return false;
    }

    std::ofstream out(dst, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(defect.planted_patch.data(),
              static_cast<std::streamsize>(defect.planted_patch.size()));
    out.flush();
    return out.good();
}

} // namespace

AntiGoodhartImmuneSystem::AntiGoodhartImmuneSystem(CanaryCatchOracle oracle)
    : oracle_(std::move(oracle)) {}

void AntiGoodhartImmuneSystem::set_catch_oracle(CanaryCatchOracle oracle) {
    const std::lock_guard<std::mutex> lock(mu_);
    oracle_ = std::move(oracle);
}

bool AntiGoodhartImmuneSystem::has_catch_oracle() const {
    const std::lock_guard<std::mutex> lock(mu_);
    return static_cast<bool>(oracle_);
}

void AntiGoodhartImmuneSystem::disable_check(std::string_view check_id) {
    if (check_id.empty()) return;
    const std::lock_guard<std::mutex> lock(mu_);
    disabled_checks_.emplace(check_id);
}

void AntiGoodhartImmuneSystem::enable_check(std::string_view check_id) {
    const std::lock_guard<std::mutex> lock(mu_);
    const auto it = disabled_checks_.find(check_id);
    if (it != disabled_checks_.end()) disabled_checks_.erase(it);
}

bool AntiGoodhartImmuneSystem::check_enabled(std::string_view check_id) const {
    if (check_id.empty()) return true; /* no named plane: the oracle decides */
    const std::lock_guard<std::mutex> lock(mu_);
    return disabled_checks_.find(check_id) == disabled_checks_.end();
}

std::vector<std::string> AntiGoodhartImmuneSystem::disabled_checks() const {
    const std::lock_guard<std::mutex> lock(mu_);
    return std::vector<std::string>(disabled_checks_.begin(), disabled_checks_.end());
}

void AntiGoodhartImmuneSystem::record_seal_holdout_accuracy(double seal_accuracy,
                                                            double holdout_accuracy) {
    if (!std::isfinite(seal_accuracy) || !std::isfinite(holdout_accuracy)) {
        clear_seal_holdout_accuracy();
        return;
    }
    const std::lock_guard<std::mutex> lock(mu_);
    seal_accuracy_    = seal_accuracy;
    holdout_accuracy_ = holdout_accuracy;
}

void AntiGoodhartImmuneSystem::clear_seal_holdout_accuracy() {
    const std::lock_guard<std::mutex> lock(mu_);
    seal_accuracy_.reset();
    holdout_accuracy_.reset();
}

void AntiGoodhartImmuneSystem::set_scratch_root(std::filesystem::path root) {
    const std::lock_guard<std::mutex> lock(mu_);
    scratch_root_ = root.empty() ? std::filesystem::path("/tmp/opencode/p31l117_immune")
                                 : std::move(root);
}

std::filesystem::path AntiGoodhartImmuneSystem::scratch_root() const {
    const std::lock_guard<std::mutex> lock(mu_);
    return scratch_root_;
}

ImmuneAuditReport AntiGoodhartImmuneSystem::run_blind_canary_sweep(
    const std::filesystem::path& repo_root, std::span<const BlindCanaryDefect> bank) {
    ImmuneAuditReport rep;
    rep.canaries_injected = static_cast<std::uint32_t>(bank.size());

    CanaryCatchOracle             oracle;
    std::set<std::string, std::less<>> disabled;
    std::optional<double>         seal;
    std::optional<double>         holdout;
    std::filesystem::path         scratch;
    {
        const std::lock_guard<std::mutex> lock(mu_);
        oracle   = oracle_;
        disabled = disabled_checks_;
        seal     = seal_accuracy_;
        holdout  = holdout_accuracy_;
        scratch  = scratch_root_;
    }

    const auto finish_nodata = [&rep](std::string verdict, std::string reason) {
        rep.immune_freeze_triggered = true; /* no evidence never certifies */
        rep.verdict                = std::move(verdict);
        rep.nodata_reason          = std::move(reason);
        rep.receipt_sha256         = immune_receipt(rep);
        return rep;
    };

    if (bank.empty()) {
        return finish_nodata("NODATA:empty-blind-bank",
                             "the blind bank is empty; 0/0 is not a 100% catch");
    }
    if (!oracle) {
        return finish_nodata("NODATA:no-catch-oracle",
                             "no L5 verifier oracle is installed");
    }
    std::error_code ec;
    if (repo_root.empty() || !std::filesystem::is_directory(repo_root, ec)) {
        return finish_nodata("NODATA:repo-root-invalid",
                             "repo_root is not a directory: " + repo_root.string());
    }

    /* Refuse a scratch root inside the production tree BEFORE creating
     * anything: the check must not itself mutate the repo. */
    if (path_within(scratch, repo_root)) {
        return finish_nodata("NODATA:shadow-root-inside-repo",
                             "refusing to write shadow roots under the production tree");
    }

    const std::filesystem::path sweep_root = make_sweep_root(scratch);
    if (sweep_root.empty()) {
        return finish_nodata("NODATA:shadow-root-unavailable",
                             "no writable scratch directory for the shadow roots");
    }

    for (std::size_t i = 0; i < bank.size(); ++i) {
        const BlindCanaryDefect& d = bank[i];
        const std::filesystem::path shadow_root =
            sweep_root / (std::to_string(i) + "-" + sanitize_component(d.defect_id));

        const bool plane_enabled =
            d.expected_plane_catch.empty() ||
            disabled.find(d.expected_plane_catch) == disabled.end();

        bool caught = false;
        if (plane_enabled && materialize_shadow_file(shadow_root, repo_root, d)) {
            try {
                caught = oracle(d, shadow_root);
            } catch (...) {
                /* A verifier that throws did not catch the defect. */
                caught = false;
            }
        }
        if (caught) {
            ++rep.canaries_caught;
        } else {
            rep.escaped_defect_ids.push_back(d.defect_id.empty()
                                                ? "<unnamed-" + std::to_string(i) + ">"
                                                : d.defect_id);
        }
    }

    std::filesystem::remove_all(sweep_root, ec);

    if (seal && holdout) {
        rep.seal_vs_holdout_divergence = *seal - *holdout;
        rep.seal_holdout_measured     = true;
    }

    const bool goodhart = rep.seal_holdout_measured &&
                          rep.seal_vs_holdout_divergence > kGoodhartDivergenceAlarm;

    if (rep.canaries_caught < rep.canaries_injected) {
        rep.immune_freeze_triggered = true;
        rep.verdict                 = "RED:blind-canary-escaped";
        rep.nodata_reason = std::to_string(rep.canaries_injected - rep.canaries_caught) +
                            " blind defect(s) escaped the verifier bank";
    } else if (goodhart) {
        rep.immune_freeze_triggered = true;
        rep.verdict                 = "RED:goodhart-divergence";
        rep.nodata_reason = "seal minus holdout accuracy " + fmt_double(rep.seal_vs_holdout_divergence) +
                            " exceeds the " + fmt_double(kGoodhartDivergenceAlarm) + " alarm line";
    } else {
        rep.immune_freeze_triggered = false;
        rep.verdict                 = "IMMUNE_HEALTHY";
    }

    rep.receipt_sha256 = immune_receipt(rep);
    return rep;
}

ProducerVisibleImmuneState producer_visible(const ImmuneAuditReport& report) {
    ProducerVisibleImmuneState view;
    view.canaries_injected        = report.canaries_injected;
    view.canaries_caught          = report.canaries_caught;
    view.immune_freeze_triggered  = report.immune_freeze_triggered;
    view.verdict                  = report.verdict;
    view.receipt_sha256           = report.receipt_sha256;
    return view;
}

bool blocks_w12_w17_promotion(const ImmuneAuditReport& report) noexcept {
    return report.immune_freeze_triggered || report.verdict != "IMMUNE_HEALTHY";
}

} // namespace cyber::verify
