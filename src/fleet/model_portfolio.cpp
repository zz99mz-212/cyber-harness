#include "cyber/model_portfolio.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <string>
#include <utility>

namespace cyber::fleet {
namespace {

std::string lower_copy(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (const char c : in) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

bool starts_with(std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.compare(0, prefix.size(), prefix) == 0;
}

std::string fmt2(double v) {
    if (!std::isfinite(v)) v = 0.0;
    char buf[48];
    std::snprintf(buf, sizeof(buf), "%.2f", v);
    return std::string(buf);
}

std::string fmt_signed(double v) {
    if (!std::isfinite(v)) v = 0.0;
    char buf[48];
    std::snprintf(buf, sizeof(buf), "%+.2f", v);
    return std::string(buf);
}

struct RoleScore {
    double      score = 0.0;
    std::string label;
    bool        slow  = false;
    bool        small = false;
};

RoleScore score_roles(const std::vector<std::string>& raw_roles,
                      const std::string& task_role,
                      uint64_t context_tokens) {
    RoleScore out;
    if (raw_roles.empty()) {
        out.label = "untagged(+0.00)";
        return out;
    }
    bool has_direct = false;
    bool has_alias  = false;
    bool has_general = false;
    bool has_fast = false;
    bool has_draft = false;
    bool has_deep = false;
    bool has_arch = false;
    bool has_long_context = false;
    for (const std::string& raw : raw_roles) {
        const std::string tok = lower_copy(raw);
        if (tok.empty()) continue;
        if (tok == task_role) has_direct = true;
        if (tok == "general") has_general = true;
        if (tok == "fast") has_fast = true;
        if (tok == "draft") has_draft = true;
        if (tok == "deep") has_deep = true;
        if (tok == "architecture") has_arch = true;
        if (tok == "long-context") has_long_context = true;
        if (tok == "slow") out.slow = true;
        if (tok == "small") out.small = true;
        if (task_role == "code" && tok == "repair") has_alias = true;
        if (task_role == "reason" && tok == "deep") has_alias = true;
        if (task_role == "research" && tok == "architecture") has_alias = true;
    }

    double      score = 0.0;
    std::string label;
    if (task_role == "general") {
        if (has_general) {
            score = 8.0;
            label = "general(+8.00)";
        } else {
            label = "general-neutral(+0.00)";
        }
    } else if (has_direct) {
        score = 30.0;
        label = "match:" + task_role + "(+30.00)";
    } else if (task_role == "classify" && (has_fast || has_draft)) {
        score = 10.0;
        label = "match:fast-draft(+10.00)";
    } else if (has_alias) {
        score = 18.0;
        label = "match:alias(+18.00)";
    } else if (has_general) {
        score = 8.0;
        label = "general(+8.00)";
    } else {
        score = -10.0;
        label = "mismatch(-10.00)";
    }

    if (task_role == "classify" && (has_fast || has_draft)) {
        score += 10.0;
        label += "+fast-draft(+10.00)";
    }
    if (task_role == "reason" && has_deep) {
        score += 8.0;
        label += "+deep(+8.00)";
    }
    if (task_role == "research" && has_arch) {
        score += 8.0;
        label += "+architecture(+8.00)";
    }
    if (context_tokens > 32'768 && has_long_context) {
        score += 6.0;
        label += "+long-context(+6.00)";
    }
    if (out.small) {
        score += 8.0;
        label += "+small(+8.00)";
    }
    out.score = score;
    out.label = label;
    return out;
}

} // namespace

bool ModelPortfolio::load(const std::string& catalog_path, std::string* err) {
    if (err != nullptr) err->clear();
    catalog_path_ = catalog_path;
    std::vector<cyber::meta::CatalogModel> loaded;
    std::string catalog_err;
    if (!cyber::meta::load_model_catalog(catalog_path, &loaded, &catalog_err)) {
        catalog_.clear();
        loaded_ = false;
        nodata_ = catalog_err.empty()
                      ? "NODATA:model-catalog-unavailable:" + catalog_path
                      : catalog_err;
        if (err != nullptr) *err = nodata_;
        return false;
    }
    catalog_ = std::move(loaded);
    loaded_ = true;
    nodata_.clear();
    return true;
}

const cyber::meta::CatalogModel* ModelPortfolio::find(std::string_view provider,
                                                      std::string_view model) const noexcept {
    for (const cyber::meta::CatalogModel& entry : catalog_) {
        if (entry.provider == provider && entry.name == model) return &entry;
    }
    return nullptr;
}

std::string ModelPortfolio::task_role(std::string_view task_class) {
    const std::string task = lower_copy(task_class);
    if (starts_with(task, "pipeline.synthesis") ||
        starts_with(task, "pipeline.repair") || starts_with(task, "codegen") ||
        starts_with(task, "edit")) {
        return "code";
    }
    if (starts_with(task, "conductor.deliberate") || starts_with(task, "deliberate") ||
        starts_with(task, "reason")) {
        return "reason";
    }
    if (starts_with(task, "ideation") || starts_with(task, "research") ||
        starts_with(task, "plan") || starts_with(task, "architect")) {
        return "research";
    }
    if (starts_with(task, "classify") || starts_with(task, "summar") ||
        starts_with(task, "extract")) {
        return "classify";
    }
    return "general";
}

std::vector<ModelRank> ModelPortfolio::rank(
    std::string_view task_class,
    uint64_t context_tokens,
    std::string_view provider,
    const std::vector<std::string>& candidates,
    const std::vector<ModelObservation>& observations,
    double exploration) const {
    std::vector<ModelRank> out;
    if (!loaded_) return out;

    const std::string role = task_role(task_class);
    double total_pulls = 0.0;
    for (const ModelObservation& obs : observations) {
        const uint64_t n =
            obs.pulls > 0 ? static_cast<uint64_t>(obs.pulls)
                          : static_cast<uint64_t>(obs.observations);
        total_pulls += static_cast<double>(n);
    }
    const double explore =
        (std::isfinite(exploration) && exploration > 0.0) ? exploration : 0.0;

    for (const std::string& model : candidates) {
        const cyber::meta::CatalogModel* entry = find(provider, model);
        ModelRank r;
        r.provider = std::string(provider);
        r.model    = model;
        r.role     = role;
        if (entry == nullptr) {
            r.cataloged    = false;
            r.catalog_rank = 0;
            r.score        = 0.0;
            r.reason       = "NODATA:model-not-in-catalog:" + model + " score=0.00";
            out.push_back(std::move(r));
            continue;
        }
        r.cataloged    = true;
        r.catalog_rank = entry->rank;
        /* Catalog context window excludes models that cannot hold the request. */
        if (context_tokens > entry->context_tokens) continue;

        const double rank_part =
            std::clamp(0.08 * static_cast<double>(entry->rank), 0.0, 8.0);
        const RoleScore role_part = score_roles(entry->roles, role, context_tokens);
        const double slow_penalty =
            role_part.slow
                ? std::min(40.0, 0.005 * static_cast<double>(context_tokens))
                : 0.0;

        double headroom = 0.0;
        if (entry->context_tokens > 0 && context_tokens < entry->context_tokens) {
            headroom = 3.0 * static_cast<double>(entry->context_tokens - context_tokens) /
                       static_cast<double>(entry->context_tokens);
            headroom = std::clamp(headroom, 0.0, 3.0);
        }

        const ModelObservation* obs = nullptr;
        for (const ModelObservation& candidate_obs : observations) {
            if (candidate_obs.provider == provider && candidate_obs.model == model) {
                obs = &candidate_obs;
                break;
            }
        }

        double      obs_part = 0.0;
        double      latency_part = 0.0;
        std::string obs_label;
        if (obs != nullptr && obs->observations > 0) {
            const double sr =
                std::isfinite(obs->success_rate)
                    ? std::clamp(obs->success_rate, 0.0, 1.0)
                    : 0.0;
            const double success_bonus = 18.0 * sr;
            obs_part += success_bonus;
            obs_label = "observed=n=" + std::to_string(obs->observations) +
                        ":success=" + fmt2(sr) + "(" + fmt_signed(success_bonus) + ")";
            if (std::isfinite(obs->latency_ms) && obs->latency_ms > 0.0) {
                latency_part = std::min(6.0, obs->latency_ms / 1000.0);
                obs_part -= latency_part;
            }
        } else {
            obs_part += 5.0;
            obs_label = "observed=none(+5.00 prior)";
        }

        double eff_pulls = 0.0;
        if (obs != nullptr) {
            eff_pulls = obs->pulls > 0 ? static_cast<double>(obs->pulls)
                                       : static_cast<double>(obs->observations);
        }
        const double explore_part =
            explore * std::sqrt(std::log(total_pulls + 2.0) / (eff_pulls + 1.0));

        r.score = rank_part + role_part.score + headroom + obs_part + explore_part -
                  slow_penalty;
        r.reason = "catalog_rank=" + std::to_string(entry->rank) + "(" +
                   fmt_signed(rank_part) + ") roles=" + role_part.label +
                   " ctx_headroom=" + fmt_signed(headroom) + " " + obs_label +
                   " latency=" + fmt2(latency_part) + "ms(" +
                   fmt_signed(-latency_part) + ") explore=" +
                   fmt_signed(explore_part) +
                   (role_part.slow ? " slow=" + fmt_signed(-slow_penalty) : "");
        out.push_back(std::move(r));
    }

    std::sort(out.begin(), out.end(), [](const ModelRank& a, const ModelRank& b) {
        if (a.cataloged != b.cataloged) return a.cataloged;
        if (std::fabs(a.score - b.score) > 1e-12) return a.score > b.score;
        if (a.model != b.model) return a.model < b.model;
        return a.provider < b.provider;
    });
    return out;
}

} // namespace cyber::fleet
