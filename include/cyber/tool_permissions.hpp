#pragma once

/*
 * Wave 8 (PH6) tool permissions.
 *
 * Every tool call gets an explicit permission decision. A policy is an ordered
 * set of rules; the most specific matching rule wins (exact tool > prefix glob
 * > "*"), and ties keep insertion order. With no matching rule the decision is
 * Ask - never Allow. A destructive request can never be Allow from a rule
 * alone: it is downgraded to Ask at most. When a rule lists path_roots the
 * request target must lie within one of them (cyber::safefs::path_within).
 *
 * Rules are authority changes, so they are signed. The envelope reuses the
 * workflow-steering shape: HMAC-SHA256 over a length-prefixed canonical
 * message with the operator key from the environment. An empty signer, an
 * empty signature or a missing key is refused. Accepted rules are recorded in
 * an append-only ledger.
 *
 * Policy file grammar (load): one signed rule per line, blank lines and lines
 * starting with '#' ignored.
 *
 *   <decision> <tool> <signer> <signature> [path_root=<path>]... [reason=<text>]
 *
 * <decision> is allow|ask|deny. `reason=` consumes the rest of the line.
 */

#include <cstdint>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace cyber::control {

enum class Permission : uint8_t {
    Allow = 0,
    Ask,
    Deny,
    Count,
};

const char* permission_name(Permission p) noexcept;
bool        parse_permission(std::string_view name, Permission* out) noexcept;

struct ToolRule {
    std::string              tool; /* glob, e.g. "shell:*" */
    Permission               decision = Permission::Ask;
    std::vector<std::string> path_roots;
    std::string              reason;
};

struct PermissionRequest {
    std::string tool;
    std::string action;
    std::string target;
    std::string project;
    bool        destructive = false;
};

struct PermissionDecision {
    Permission  decision = Permission::Ask;
    std::string rule;
    std::string reason;
    std::string sha256;
};

/* Operator key used for rule signatures. Never logged. */
inline constexpr const char* kPermissionKeyEnv = "CYBER_PERMISSION_KEY";

/* Canonical message bound by a rule signature, and the HMAC envelope over it. */
std::string permission_rule_signing_message(const ToolRule& rule);
std::string make_permission_signature(std::string_view key, const ToolRule& rule);
std::string permission_key_from_env();

/* The deterministic shell lexer/classifier. Returns false - and sets *reason to
 * a typed RED:shell-* rule id - for an irreversible command shape (recursive
 * delete, find -delete, truncate -s 0, git reset --hard, a write outside every
 * worktree root, ...). True means no such shape was found; it is not an
 * approval. `worktree_roots` bounds writes and deletes; relative paths are
 * resolved against the first root. This is the one authority freedom.cpp and
 * ToolPolicy::decide() both call - never restate its signature elsewhere. */
bool shell_command_allowed(std::string_view command,
                           const std::vector<std::string>& worktree_roots,
                           std::string* reason);

class ToolPolicy {
public:
    ToolPolicy() = default;

    /* Loads signed rules from `path`. All-or-nothing: on any parse or
     * signature failure nothing is applied and `err` names the line. */
    bool load(const std::string& path, std::string& err);

    /* Resolves one tool call. Always returns a decision. */
    PermissionDecision decide(const PermissionRequest& req) const;

    /* Verifies and appends one signed rule. Refused changes are not recorded. */
    bool add_rule(ToolRule rule, const std::string& signer,
                  const std::string& signature, std::string& err);

    /* Append-only ledger of accepted rules, one line each. */
    std::string ledger() const;

    /* Snapshot of the active rules, in insertion order. */
    std::vector<ToolRule> rules() const;

private:
    bool verify_rule(const ToolRule& rule, const std::string& signer,
                     const std::string& signature, std::string& err) const;
    void append_rule(ToolRule rule, const std::string& signer);

    mutable std::mutex   mu_;
    std::vector<ToolRule> rules_;
    std::vector<std::string> ledger_;
};

} // namespace cyber::control
