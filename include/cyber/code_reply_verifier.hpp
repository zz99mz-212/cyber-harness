#pragma once

/* ============================================================================
 * Bounded deterministic verifier for C++ code replies (LANE-VERIFY).
 *
 * Generated assistant replies often contain Markdown fenced code blocks that
 * are labelled HYPOTHESIS until a harness-owned compiler check observes them.
 * This helper extracts fenced C++ blocks from a reply, writes each block to a
 * fresh temporary directory, and runs a bounded, shell-free syntax-only
 * compile:
 *
 *     <compiler> -std=c++23 -fsyntax-only -x c++ <block_N.cpp>
 *
 * It NEVER links, runs or executes the generated code, and it NEVER passes any
 * reply/temp-path bytes through a shell: the child is launched with
 * posix_spawnp and an explicit argv vector, so shell metacharacters in the
 * reply, scratch root, block file name or compiler argument are inert.
 *
 * Fence rules (Markdown, deterministic line scanner):
 *   - An opening fence is 3+ backticks or 3+ tildes after up to 3 leading
 *     spaces, or immediately after a conversation render-class label
 *     (FACT:/INFERENCE:/HYPOTHESIS:/NODATA:) on the same line.  The info string is trimmed; its first whitespace-delimited
 *     token is compared ASCII-case-insensitively against exactly:
 *         cpp, c++, cxx, cc
 *     Empty info strings and all other languages (sh, python, json, ...) are
 *     ignored.  For backtick fences an info string containing a backtick is
 *     not treated as an opener (CommonMark rule).
 *   - The block closes on a line containing at least as many of the same fence
 *     character and only optional whitespace after it.  An unclosed fence at
 *     end of reply is discarded, never compiled.
 *   - Extracted block bodies are the lines between the fences joined with
 *     '\n' (a single trailing '\r' per line is stripped); the body is not
 *     trimmed or rewritten.
 *
 * Result contract (typed absence, no claim without a receipt):
 *   - No C++ fenced block:
 *       ran=false, passed=false, blocks_total=0, status="NODATA:no-cpp-code-block"
 *   - All C++ blocks compile (exit 0, no timeout):
 *       ran=true, passed=true, status="VERIFY:cpp-syntax-ok:<passed>/<total>"
 *   - Any C++ block fails to compile or times out:
 *       ran=true, passed=false,
 *       status="NODATA:cpp-compile-failed:<failed>/<total>"
 *     (counts are failed/total; compiler_output carries bounded diagnostics)
 *   - Compiler cannot be spawned (e.g. ENOENT):
 *       ran=false, passed=false, status="NODATA:compiler-unavailable"
 *   - Other spawn/exec failure:
 *       ran=false, passed=false, status="NODATA:compile-exec-failed"
 *   - Scratch directory could not be created:
 *       ran=false, passed=false, status="NODATA:scratch-unwritable"
 *   - Scratch file write failed:
 *       status="NODATA:scratch-write-failed"
 *   - Unexpected internal exception caught at the boundary:
 *       status="NODATA:internal-error"
 *
 * `compiler_output` is bounded to 16384 bytes across all blocks.  Diagnostics
 * are path-normalised (the per-call temporary directory is replaced with
 * "block_<i>.cpp") before storage and receipting, so repeated identical input
 * yields the same bytes and receipt regardless of the random temp directory
 * name or PID.
 *
 * `receipt_sha256` is the lowercase hex SHA-256 of the length-prefixed fields
 * (cyber::core::sha256_length_prefixed):
 *     ["code-reply-verifier-v1",
 *      reply_bytes,
 *      status,
 *      "<blocks_total>,<blocks_passed>,<blocks_failed>",
 *      "<i>:<PASS|FAIL|TIMEOUT|EXECFAIL|NOTRUN>,...",
 *      compiler_output]
 * It binds the raw reply bytes, per-block outcome, counts, status and bounded
 * diagnostics.  It is computed deterministically even for NODATA results.
 *
 * Timeout: each compiler invocation is bounded by `timeout_ms` (values <= 0
 * clamp to 1 ms).  The child runs in its own process group; on expiry the
 * group is SIGKILLed, the pipe is closed and the child is reaped.  The
 * temporary directory and all block files are removed on every exit path.
 * ========================================================================== */

#include <cstddef>
#include <string>
#include <string_view>

namespace cyber::control {

struct CodeReplyVerification {
    bool        ran = false;
    bool        passed = false;
    std::size_t blocks_total = 0;
    std::size_t blocks_passed = 0;
    std::size_t blocks_failed = 0;
    std::string status;
    std::string compiler_output;
    std::string receipt_sha256;
};

/* Verify all C++ fenced code blocks in `reply`.
 *   scratch_root : parent directory for the per-call temp directory; empty
 *                  means "/tmp/opencode".  Created recursively if missing.
 *   compiler     : executable name or path passed directly to posix_spawnp
 *                  (no shell parsing/interpolation).
 *   timeout_ms   : per-block compile timeout in milliseconds (default 15000).
 * Never throws; failures are reported as typed NODATA statuses above. */
CodeReplyVerification verify_fenced_cpp_reply(
    std::string_view reply,
    const std::string& scratch_root = "",
    const std::string& compiler = "g++",
    int timeout_ms = 15000);

} // namespace cyber::control
