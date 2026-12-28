#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

/* Governed actuator envelope.
 *
 * The Conductor may THINK freely, but every real-world side effect (shell,
 * file read/write/edit, build, test, launch) goes through one FreedomEnvelope.
 * The envelope owns the policy, classifies each request, executes it under a
 * hard time/output cap, and appends exactly one audit line per action.
 *
 * Nothing here bypasses the policy: a request the policy refuses never reaches
 * fork()/open()/write(). A destructive command is refused unless the injected
 * approval hook explicitly returns true, and even then it is recorded. */
namespace cyber::free {

struct Policy {
    /* Path containment. An empty root list means "nothing allowed" (deny by
     * default), never "no restriction". */
    std::vector<std::string> readable_roots;
    std::vector<std::string> writable_roots;
    /* When executable_allow is non-empty, the command's executable must be in
     * it. executable_deny always wins, for every token in the command. */
    std::vector<std::string> executable_allow;
    std::vector<std::string> executable_deny;
    bool     allow_shell = true;
    /* Confine the shell child with the Landlock sandbox: read on readable_roots
     * (plus the minimum needed to exec), read+write on writable_roots. When the
     * kernel cannot enforce it the action records NODATA:landlock-unavailable
     * instead of silently claiming containment. */
    bool     confine_shell = true;
    /* When true a destructive command may run only if the approval hook
     * returns true. When false the destructive command is refused outright -
     * there is no path that runs it without approval. */
    bool     require_approval_for_destructive = true;
    uint64_t max_command_ms = 60000;
    uint64_t max_output_bytes = 1u << 20;
    /* name -> default value. Only these names (plus a minimal PATH) reach the
     * child; a request may override a value but never add a name. */
    std::map<std::string, std::string> env_allowlist;
};

/* Reads the operator's workspace root(s), writes only under `work_root`. */
Policy default_policy(const std::string& workspace_root, const std::string& work_root);

struct ActionRequest {
    enum class Kind { Shell, ReadFile, WriteFile, EditFile, Build, Test, Launch, Count };
    Kind        kind = Kind::Shell;
    std::string target;  /* command string, or path for file kinds */
    std::string payload; /* file content, or a unified diff for EditFile */
    std::string cwd;
    std::map<std::string, std::string> env;
};

struct ActionResult {
    enum class Status { Ok, Denied, ApprovalRequired, Failed, NoData, Count };
    Status      status = Status::NoData;
    int         exit_code = 0;
    std::string output;
    uint64_t    elapsed_ms = 0;
    std::string sha256;
    std::string reason;
    /* Shell actions only: "landlock" when the child was confined, otherwise
     * "none:<reason>" (e.g. "none:landlock-unavailable"). Empty for file kinds. */
    std::string sandbox;
    bool        truncated = false;
};

const char* action_kind_name(ActionRequest::Kind kind) noexcept;
bool action_kind_from_string(std::string_view name, ActionRequest::Kind* out) noexcept;
const char* action_status_name(ActionResult::Status status) noexcept;

/* Replaces the value of any secret-looking NAME=value token with "***". */
std::string redact_secrets(std::string_view text);

class FreedomEnvelope {
public:
    explicit FreedomEnvelope(Policy policy);

    /* Consulted only for a destructive command. Returning true approves that
     * one request; it never approves a deny-listed executable. */
    void set_approval_hook(std::function<bool(const ActionRequest&)> hook);

    ActionResult act(const ActionRequest& request);

    /* Append-only JSONL, one line per act(). The output itself is never
     * stored - only its sha - and reasons are redacted. */
    std::string audit_ledger() const;

private:
    ActionResult act_impl(const ActionRequest& request);
    ActionResult read_file(const ActionRequest& request);
    ActionResult write_file(const ActionRequest& request);
    ActionResult edit_file(const ActionRequest& request);
    ActionResult run_command(const ActionRequest& request);

    Policy policy_;
    std::function<bool(const ActionRequest&)> approval_hook_;
    std::vector<std::string> ledger_;
    /* Conductor DAG worker threads may act concurrently; the policy, the
     * approval hook and the audit ledger are one shared mutable state. */
    mutable std::mutex mutex_;
};

} // namespace cyber::free
