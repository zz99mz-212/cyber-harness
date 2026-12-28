#pragma once

/*
 * secret_families.hpp - one provider-prefix truth for every secret scanner.
 *
 * Two independent scanners recognise provider-prefixed credentials:
 *
 *   - SUP-09 export pre-flight:  src/license/license_spinout.cpp
 *     (scan_line_for_secrets, a refusal gate over an exported source tree)
 *   - V58 agent-config auditor:  src/fortress/fortress_engines.cpp
 *     (provider_prefixed_secret, over agent config and code snippets)
 *
 * They used to carry separate prefix tables, so a provider added to one was
 * silently missed by the other (GitLab `glpat-` and Google `AIza` were absent
 * from the export table).  Both now iterate kPrefixRules below; adding a
 * provider here is the only change needed to teach both scanners about it.
 *
 * The body-length floor is per consumer on purpose, and each column is never
 * weaker than the table it replaced:
 *
 *   min_body_export - the export scanner sees arbitrary source files and its
 *     hit is a hard refusal, so it keeps the longer floor (a word-like tail
 *     after a prefix is not a credential).  It additionally requires a body
 *     entropy >= 3.5 with at least one digit and one letter.
 *   min_body_audit  - V58 only inspects config/code handed to the fortress,
 *     requires an identifier boundary before the prefix, and requires a body
 *     entropy >= 2.8 with at least one digit and one letter.
 *
 * Entropy, boundary and context policy stay in each scanner; only the family
 * identity, prefix and minimum body length are shared.
 */

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace cyber::secret_families {

enum class Family : std::uint8_t {
    OpenAi,
    Anthropic,
    Stripe,
    Aws,
    Github,
    Slack,
    Gitlab,
    Google,
    Subq,
};

struct PrefixRule {
    Family           family;
    std::string_view prefix;
    std::size_t      min_body_export;
    std::size_t      min_body_audit;
};

/* Overlapping prefixes are deliberate: `sk-` is the generic OpenAI/Stripe
 * shape while `sk-proj-`, `sk-ant-`, `sk_live_` and `sk_test_` are the more
 * specific forms.  A specific rule never suppresses the generic one. */
inline constexpr std::array<PrefixRule, 17> kPrefixRules{{
    {Family::OpenAi,      "sk-proj-",     40, 12},
    {Family::OpenAi,      "sk-",          40, 12},
    {Family::Anthropic,   "sk-ant-",      40, 12},
    {Family::Stripe,      "sk_live_",     24, 16},
    {Family::Stripe,      "sk_test_",     24, 16},
    {Family::Aws,         "AKIA",         16, 12},
    {Family::Github,      "ghp_",         30, 16},
    {Family::Github,      "gho_",         30, 16},
    {Family::Github,      "github_pat_",  30, 16},
    {Family::Slack,       "xoxb-",        20, 10},
    {Family::Slack,       "xoxp-",        20, 10},
    {Family::Slack,       "xoxa-",        20, 10},
    {Family::Slack,       "xoxr-",        20, 10},
    {Family::Slack,       "xoxs-",        20, 10},
    {Family::Gitlab,      "glpat-",       20, 16},
    {Family::Google,      "AIza",         20, 12},
    {Family::Subq,        "subq_",        20, 12},
}};

} // namespace cyber::secret_families
