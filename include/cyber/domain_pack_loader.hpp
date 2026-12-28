#pragma once

#include "cyber/sandbox.hpp"

#include <string>
#include <vector>

namespace cyber::domain {

/*
 * Plan 08 Domain-Pack sandbox composition (single authority).
 *
 * The native domain-pack loader must never compose its own Landlock/seccomp
 * policy: this helper is the loader's only policy entry point and delegates
 * directly to cyber::sandbox::domain_pack_sandbox_preset().  That preset is
 * fail-closed (no degraded mode, no read-only chmod fallback), requires
 * Landlock ABI 6 scope + network denial, a seccomp allowlist with no network
 * families, and conservative rlimits.
 *
 * read_only_paths: core tree / pack directory / declared pack tables.
 * write_only_paths: declared output drop directories (if any).
 * scratch_path: private writable scratch directory for the pack run.
 */
cyber::sandbox::SandboxPolicy domain_pack_loader_sandbox_policy(
    const std::vector<std::string>& read_only_paths,
    const std::vector<std::string>& write_only_paths,
    const std::string&              scratch_path);

} // namespace cyber::domain
