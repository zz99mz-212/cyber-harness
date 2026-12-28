// tests/test_spec_proof_tla.cpp - Plan 31 Wave 9, W14 + Appendix F.1 (CW_31_47).
//
// Cases (each has a negative control, so a pass cannot be vacuous):
//   induction_proves            valid sum induction -> PROVED_RESTRICTED and
//                               rechecked_independently with 64-hex digests;
//                               a claim that fails at n = 51 -> REFUTED:51,
//                               and one that fails at n = 50 -> REFUTED:50
//                               (the witness tracks the bound).
//   false_induction_refuted_51  the exact n = 51 refutation and a proof-free
//                               control (no certificate is issued).
//   unbounded_premise_refused   empty premises on an unbounded claim ->
//                               NODATA:unbounded-premise, while a bounded
//                               claim with empty premises is still discharged.
//   equational_egraph           (x + y) = (y + x) proved by the e-graph hook;
//                               (x + y) = (y + x + 1) refuted by z3 first.
//   bounded_model_check         finite domain refuted exactly at the bound,
//                               and the true variant proved.
//   z3_unavailable_cutwire      the compile-time NODATA:z3-unavailable branch
//                               is reachable through the documented cut-wire.
//   extract_from_header         the @proof-obligation annotation grammar.
//   run_tlc_3specs              the 3 TLA+ files and their checked-in .cfg
//                               files exist with explicit CONSTANTS and the
//                               invariants; TLC runs the real .cfg only when
//                               java and tla2tools are present (else
//                               NODATA:tlc-unavailable naming the missing
//                               dependency), and a deliberately broken
//                               invariant must be caught (non-vacuity).
//                               nonvacuity=REFUTED means exactly "TLC DID
//                               refute the deliberately false probe", i.e.
//                               the spec is non-vacuous - it is the GOOD
//                               value certify-v2 requires, not a failure.
//   receipt_seal_and_head       the sealed G21 receipt is accepted by the real
//                               certify-v2 checker; an edited TLC-output digest
//                               is refused as integrity tampering; a well-sealed
//                               receipt naming another HEAD is refused; a typed
//                               NODATA receipt stays NODATA.
//
// This TU compiles src/cognitive/spec_proof.cpp directly (the module is not yet
// registered in LIB_SRCS), so the case is self-contained:
//   g++ -std=c++23 -O2 -mavx2 -mfma -Iinclude tests/test_spec_proof_tla.cpp
//       -Lbuild -Wl,-rpath,$PWD/build -lcyber_harness -lz3
//       -o build/pB208/test_spec_proof_tla
//
// Usage: ./test_spec_proof_tla [--case <name>]

#include "cyber/certify_v2.hpp"
#include "cyber/core.hpp"
#include "cyber/egraph.hpp"
#include "cyber/spec_proof.hpp"

#include "../src/cognitive/spec_proof.cpp"

#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

#include "scratch_root.hpp"

namespace {

namespace fs = std::filesystem;

/* One per-process scratch root: concurrent instances of this binary never
 * share a TLC work dir or a receipt fixture dir. */
const test_support::ScratchRoot& scratch_root() {
    static const test_support::ScratchRoot root;
    return root;
}

using cyber::cognitive::EGraphArena;
using cyber::formal::FormalObligation;
using cyber::formal::ProofCertificate;
using cyber::formal::ProofKind;
using cyber::formal::SpecToProofEngine;
using cyber::formal::SpecToProofOptions;

int g_passed = 0;
int g_failed = 0;
// Set when TLC cannot run on this host: NODATA is reported instead of a pass.
std::string g_tla_nodata;

void check(bool condition, const std::string& what) {
    if (condition) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << what << "\n";
    }
}

bool is_hex64(const std::string& text) {
    if (text.size() != 64) return false;
    for (const char c : text) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!hex) return false;
    }
    return true;
}

std::string read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

bool looks_like_harness_root(const fs::path& dir) {
    std::error_code ec;
    return fs::is_regular_file(dir / "verification" / "tla" / "CyberdWalAndRing.tla", ec);
}

// Walks from `dir` towards the filesystem root looking for the harness root.
fs::path walk_up_to_root(fs::path dir) {
    std::error_code ec;
    for (;;) {
        if (looks_like_harness_root(dir)) return dir;
        const fs::path parent = dir.parent_path();
        if (parent.empty() || parent == dir) return {};
        dir = parent;
    }
}

// Resolves the harness root independently of the caller's cwd:
//   1. CYBER_HARNESS_ROOT, when the gate pins it explicitly;
//   2. the directory tree of /proc/self/exe (the test binary lives in build/,
//      which is inside the harness), so `cd /tmp && test` still finds the specs;
//   3. only as a last resort, walking up from the cwd.
fs::path locate_repo_root() {
    std::error_code ec;
    if (const char* env = std::getenv("CYBER_HARNESS_ROOT"); env != nullptr && *env != '\0') {
        const fs::path pinned = walk_up_to_root(fs::absolute(env, ec));
        if (!pinned.empty()) return pinned;
    }
    const fs::path exe = fs::read_symlink("/proc/self/exe", ec);
    if (!ec && !exe.empty()) {
        const fs::path from_exe = walk_up_to_root(exe.parent_path());
        if (!from_exe.empty()) return from_exe;
    }
    return walk_up_to_root(fs::current_path(ec));
}

FormalObligation induction_obligation() {
    FormalObligation obl;
    obl.obligation_id = "obl-sum";
    obl.req_id = "REQ-31-43";
    obl.target_symbol_uid = "fn:sumto";
    obl.kind = ProofKind::StructuralInduction;
    obl.smt2_premises =
        "(define-fun-rec sumto ((m Int)) Int (ite (<= m 0) 0 (+ m (sumto (- m 1)))))";
    obl.smt2_conjecture = "(= (* 2 (sumto n)) (* n (+ n 1)))";
    obl.z3_timeout_ms = 5000;
    return obl;
}

FormalObligation bounded_predicate(int64_t bound) {
    FormalObligation obl;
    obl.obligation_id = "obl-holds-to-" + std::to_string(bound);
    obl.req_id = "REQ-31-43";
    obl.target_symbol_uid = "fn:bounded";
    obl.kind = ProofKind::StructuralInduction;
    obl.smt2_premises = "(declare-const n Int)\n(assert (>= n 0))";
    obl.smt2_conjecture =
        "(or (= n 0) (<= n " + std::to_string(bound) + "))";
    return obl;
}

// -------------------------------------------------------------- engine cases --

void induction_proves() {
    EGraphArena arena;
    SpecToProofEngine engine;
    const ProofCertificate cert = engine.discharge(induction_obligation(), arena);
    check(cert.verdict == "PROVED_RESTRICTED",
          "valid induction discharges PROVED_RESTRICTED (got " + cert.verdict + ")");
    check(cert.rechecked_independently,
          "positive verdict was rechecked with a distinct solver seed");
    check(cert.witness_model.empty(), "a proof carries no witness");
    check(is_hex64(cert.premise_digest_sha256), "premise digest is a 64-hex SHA-256");
    check(is_hex64(cert.solver_trace_sha256), "solver trace digest is a 64-hex SHA-256");
    check(is_hex64(cert.receipt_sha256), "receipt is a 64-hex SHA-256");
    check(cert.obligation_id == "obl-sum", "the certificate carries the obligation id");

    // Non-vacuity: the witness tracks the bound, it is not a constant.
    EGraphArena arena50;
    const ProofCertificate at50 = engine.discharge(bounded_predicate(49), arena50);
    check(at50.verdict == "REFUTED:witness=50",
          "a claim failing at n = 50 reports witness 50 (got " + at50.verdict + ")");
}

void false_induction_refuted_51() {
    EGraphArena arena;
    SpecToProofEngine engine;
    const ProofCertificate cert = engine.discharge(bounded_predicate(50), arena);
    check(cert.verdict == "REFUTED:witness=51",
          "a claim holding below 51 is refuted at 51 (got " + cert.verdict + ")");
    check(cert.rechecked_independently,
          "the refutation reproduces under a distinct solver seed");
    check(!cert.witness_model.empty(), "a refutation records the witness model");
    check(is_hex64(cert.receipt_sha256), "a refutation still carries a receipt SHA-256");
    check(cert.verdict.find("PROVED") == std::string::npos,
          "a counterexample is never upgraded to a proof");
}

void unbounded_premise_refused() {
    FormalObligation obl;
    obl.obligation_id = "obl-unbounded";
    obl.kind = ProofKind::StructuralInduction;
    obl.smt2_premises = "";
    obl.smt2_conjecture = "(>= (* n n) 0)";
    EGraphArena arena;
    SpecToProofEngine engine;
    const ProofCertificate cert = engine.discharge(obl, arena);
    check(cert.verdict == "NODATA:unbounded-premise",
          "empty premises on an unbounded claim fail closed (got " + cert.verdict + ")");
    check(!cert.rechecked_independently, "a NODATA verdict is never marked rechecked");
    check(is_hex64(cert.receipt_sha256), "a NODATA verdict still carries a receipt");

    // Control: a bounded claim needs no premises and is still discharged.
    FormalObligation bounded;
    bounded.obligation_id = "obl-abi";
    bounded.kind = ProofKind::AbiLayout;
    bounded.smt2_conjecture = "(= 8 8)";
    EGraphArena abi_arena;
    const ProofCertificate abi = engine.discharge(bounded, abi_arena);
    check(abi.verdict == "PROVED_RESTRICTED",
          "a bounded claim with empty premises is discharged (got " + abi.verdict + ")");
}

void equational_egraph() {
    FormalObligation obl;
    obl.obligation_id = "obl-add-comm";
    obl.kind = ProofKind::EquationalEGraph;
    obl.smt2_premises = "(declare-const x Int)\n(declare-const y Int)";
    obl.smt2_conjecture = "(= (+ x y) (+ y x))";
    EGraphArena arena;
    SpecToProofEngine engine;
    const ProofCertificate cert = engine.discharge(obl, arena);
    check(cert.verdict == "PROVED_RESTRICTED",
          "e-graph saturation proves addition commutativity (got " + cert.verdict + ")");
    check(cert.rechecked_independently, "the e-graph proof is rechecked");

    // Negative control: z3 refutes a false variant before any proof attempt.
    FormalObligation bad = obl;
    bad.obligation_id = "obl-add-off-by-one";
    bad.smt2_conjecture = "(= (+ x y) (+ y (+ x 1)))";
    EGraphArena bad_arena;
    const ProofCertificate refuted = engine.discharge(bad, bad_arena);
    check(refuted.verdict.rfind("REFUTED:witness=", 0) == 0,
          "a false equational claim is refuted (got " + refuted.verdict + ")");
}

void bounded_model_check() {
    FormalObligation obl;
    obl.obligation_id = "obl-bmc";
    obl.kind = ProofKind::BoundedModelCheck;
    obl.bmc_bound = 10;
    obl.smt2_premises = "(declare-const n Int)\n(assert (and (>= n 0) (<= n 10)))";
    obl.smt2_conjecture = "(<= n 9)";
    EGraphArena arena;
    SpecToProofEngine engine;
    const ProofCertificate refuted = engine.discharge(obl, arena);
    check(refuted.verdict == "REFUTED:witness=10",
          "BMC finds the counterexample exactly at the bound (got " + refuted.verdict + ")");

    FormalObligation true_variant = obl;
    true_variant.obligation_id = "obl-bmc-true";
    true_variant.smt2_conjecture = "(<= n 10)";
    EGraphArena true_arena;
    const ProofCertificate proved = engine.discharge(true_variant, true_arena);
    check(proved.verdict == "PROVED_RESTRICTED",
          "BMC proves a claim valid over the whole bound (got " + proved.verdict + ")");
    check(proved.rechecked_independently, "the BMC proof is rechecked");
}

void z3_unavailable_cutwire() {
    SpecToProofOptions options;
    options.force_solver_unavailable = true;
    EGraphArena arena;
    SpecToProofEngine engine;
    const ProofCertificate cert = engine.discharge(induction_obligation(), arena, options);
    check(cert.verdict == "NODATA:z3-unavailable",
          "the z3-unavailable cut-wire yields a typed NODATA (got " + cert.verdict + ")");
    check(!cert.rechecked_independently, "an unavailable solver is never marked rechecked");
    check(is_hex64(cert.receipt_sha256), "the refusal still carries a receipt");
    // The cut-wire names a real compile-time branch, not a fake verdict.
    check(SpecToProofEngine::z3_compiled_in(),
          "this host really compiled z3 in (so the cut-wire exercises the refusal)");
}

void extract_from_header() {
    const fs::path header =
        fs::temp_directory_path() / ("spec_proof_hdr_" + std::to_string(::getpid()) + ".hpp");
    {
        std::ofstream out(header, std::ios::binary | std::ios::trunc);
        out << "#pragma once\n"
               "// @proof-obligation id=obl-a req=REQ-X uid=fn:foo kind=induction timeout=250\n"
               "// premise: (declare-const n Int)\n"
               "// premise: (assert (>= n 0))\n"
               "// conjecture: (>= n 0)\n"
               "int foo();\n"
               "// @proof-obligation id=obl-b uid=struct:Bar kind=abi-layout bmc=8\n"
               "// conjecture: (= 8 8)\n"
               "struct Bar {};\n";
    }
    SpecToProofEngine engine;
    const std::vector<FormalObligation> obligations =
        engine.extract_from_header(header, "REQ-ARG");
    check(obligations.size() == 2, "two annotated obligations are extracted");
    if (obligations.size() == 2) {
        const FormalObligation& a = obligations[0];
        check(a.obligation_id == "obl-a", "obligation id is parsed");
        check(a.req_id == "REQ-ARG", "the caller request id wins over the annotation");
        check(a.target_symbol_uid == "fn:foo", "target symbol uid is parsed");
        check(a.kind == ProofKind::StructuralInduction, "kind is parsed");
        check(a.z3_timeout_ms == 250, "timeout is parsed");
        check(a.smt2_premises == "(declare-const n Int)\n(assert (>= n 0))",
              "consecutive premise lines are joined");
        check(a.smt2_conjecture == "(>= n 0)", "conjecture is parsed");
        const FormalObligation& b = obligations[1];
        check(b.obligation_id == "obl-b", "second obligation id is parsed");
        check(b.kind == ProofKind::AbiLayout, "second kind is parsed");
        check(b.bmc_bound == 8, "bmc bound is parsed");
    }
    std::error_code ec;
    fs::remove(header, ec);
}

// ---------------------------------------------------------------- TLA+ case --

std::string which(const char* program) {
    const std::string command = std::string("command -v ") + program + " 2>/dev/null";
    FILE* pipe = ::popen(command.c_str(), "r");
    if (pipe == nullptr) return {};
    std::string out;
    char buffer[512];
    while (std::fgets(buffer, sizeof buffer, pipe) != nullptr) out += buffer;
    ::pclose(pipe);
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r' || out.back() == ' ')) {
        out.pop_back();
    }
    return out;
}

std::string shell_quote(const std::string& text) {
    std::string out = "'";
    for (const char c : text) {
        if (c == '\'') {
            out += "'\\''";
        } else {
            out += c;
        }
    }
    out += "'";
    return out;
}

// Run a shell command and return its trimmed stdout ("" on failure).
std::string capture_trimmed(const std::string& command) {
    FILE* pipe = ::popen(command.c_str(), "r");
    if (pipe == nullptr) return {};
    std::string out;
    char buffer[1024];
    while (std::fgets(buffer, sizeof buffer, pipe) != nullptr) out += buffer;
    ::pclose(pipe);
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r' || out.back() == ' ')) {
        out.pop_back();
    }
    return out;
}

std::string git_head_sha(const fs::path& root) {
    return capture_trimmed("git -C " + shell_quote(root.string()) +
                           " rev-parse HEAD 2>/dev/null");
}

long git_head_epoch(const fs::path& root) {
    const std::string text = capture_trimmed(
        "git -C " + shell_quote(root.string()) + " log -1 --format=%ct HEAD 2>/dev/null");
    if (text.empty()) return 0;
    for (const char c : text) {
        if (c < '0' || c > '9') return 0;
    }
    return std::stol(text);
}

// TLC names itself on its first line: "TLC2 Version <date> (rev: <sha>)".
std::string tlc_version_of(const std::string& output) {
    const std::size_t pos = output.find("TLC2 Version");
    if (pos == std::string::npos) return {};
    std::size_t end = output.find('\n', pos);
    if (end == std::string::npos) end = output.size();
    return output.substr(pos, end - pos);
}

// TLC prints "<Invariant> is violated" once per violated invariant.
long count_violations(const std::string& output) {
    long count = 0;
    for (std::size_t pos = output.find(" is violated"); pos != std::string::npos;
         pos = output.find(" is violated", pos + 1)) {
        ++count;
    }
    return count;
}

// Same discovery order as scripts/verify/run_tla_tlc.sh: env override, the
// pinned in-repo vendor copy, a user cache, then the system java locations.
fs::path find_tla2tools(const fs::path& root) {
    if (const char* env = std::getenv("TLA2TOOLS_JAR"); env != nullptr && fs::is_regular_file(env)) {
        return env;
    }
    std::vector<fs::path> candidates = {root / "verification" / "tla" / "vendor" / "tla2tools.jar"};
    if (const char* home = std::getenv("HOME"); home != nullptr && *home != '\0') {
        candidates.push_back(fs::path(home) / ".cache" / "tla2tools" / "tla2tools.jar");
    }
    for (const char* candidate : {
             "/usr/share/java/tla2tools.jar",
             "/usr/local/share/java/tla2tools.jar",
             "/opt/tla2tools.jar",
             "/home/linuxbrew/.linuxbrew/share/java/tla2tools.jar",
         }) {
        candidates.emplace_back(candidate);
    }
    for (const fs::path& candidate : candidates) {
        if (fs::is_regular_file(candidate)) return candidate;
    }
    return {};
}

// True iff the .cfg contains a non-comment line starting with `keyword`.
bool has_cfg_directive(const std::string& cfg, const std::string& keyword) {
    std::size_t pos = 0;
    while (pos <= cfg.size()) {
        std::size_t end = cfg.find('\n', pos);
        if (end == std::string::npos) end = cfg.size();
        const std::string line = cfg.substr(pos, end - pos);
        const std::size_t begin = line.find_first_not_of(" \t\r");
        if (begin != std::string::npos && line[begin] != '\\' &&
            line.compare(begin, keyword.size(), keyword) == 0) {
            return true;
        }
        pos = end + 1;
    }
    return false;
}

struct TlaSpec {
    const char*              file;
    const char*              module;
    const char*              config;     // the checked-in .cfg next to the .tla
    const char*              probe;      // invariant false in a reachable state
    std::vector<const char*> constants;  // "Name =" must appear in the .cfg
    std::vector<const char*> invariants; // must appear in the .tla AND the .cfg
};

struct TlcRun {
    int         rc = -1;
    std::string output;
};

// std::system returns a wait(2) status; normalize it to an exit code so
// "rc == 0" really means success and a TLC invariant violation (12) is legible.
int normalize_wait_status(int status) {
    if (status == -1) return -1;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return status;
}

TlcRun run_tlc(const std::string& java, const fs::path& jar, const fs::path& dir,
               const fs::path& config, const fs::path& spec, const std::string& label) {
    const fs::path log = dir / (label + ".log");
    const char* timeout_env = std::getenv("TLC_TIMEOUT");
    const std::string timeout_s = (timeout_env != nullptr && *timeout_env != '\0')
                                      ? timeout_env
                                      : "180";
    const char* mem_env = std::getenv("TLC_MEM_MB");
    const std::string mem_mb = (mem_env != nullptr && *mem_env != '\0') ? mem_env : "1024";
    const char* workers_env = std::getenv("TLC_WORKERS");
    const std::string workers =
        (workers_env != nullptr && *workers_env != '\0') ? workers_env : "1";

    // TLC is a Java process: bound it with a JVM heap cap and a wall-clock
    // timeout instead of a virtual-memory ulimit (the JVM reserves address
    // space far beyond its heap).
    std::string command = "cd " + shell_quote(dir.string()) + " && ";
    const std::string timeout_bin = which("timeout");
    if (!timeout_bin.empty()) {
        command += shell_quote(timeout_bin) + " -k 5 " + shell_quote(timeout_s) + " ";
    }
    command += shell_quote(java) + " -Xmx" + mem_mb + "m -XX:+UseParallelGC -cp " +
               shell_quote(jar.string()) + " tlc2.TLC -workers " + workers +
               " -config " + shell_quote(config.string()) + " " +
               shell_quote(spec.string()) + " > " + shell_quote(log.string()) + " 2>&1";
    TlcRun run;
    run.rc = normalize_wait_status(std::system(command.c_str()));
    run.output = read_file(log);
    return run;
}

// Inserts the deliberately broken invariant before the module's closing ====
// line. The closing delimiter is a whole line of '=', so searching for the last
// "====" lands *inside* that line - after the parser's end-of-module marker -
// and the probe silently never becomes part of the module. Insert at the start
// of the last all-'=' line instead.
std::string with_non_vacuity_probe(std::string text, const char* probe_expr) {
    const std::string probe =
        "\\* Injected by tests/test_spec_proof_tla.cpp: deliberately broken invariant.\n"
        "NonVacuityProbe == " + std::string(probe_expr) + "\n\n";
    std::size_t line_start = 0;
    std::size_t insert_at = std::string::npos;
    while (line_start <= text.size()) {
        std::size_t line_end = text.find('\n', line_start);
        if (line_end == std::string::npos) line_end = text.size();
        const std::string line = text.substr(line_start, line_end - line_start);
        const std::size_t first = line.find_first_not_of(" \t\r");
        if (first != std::string::npos && line[first] == '=' &&
            line.find_first_not_of("= \t\r", first) == std::string::npos) {
            insert_at = line_start;
        }
        if (line_end == text.size()) break;
        line_start = line_end + 1;
    }
    if (insert_at == std::string::npos) return text + "\n" + probe;
    return text.substr(0, insert_at) + probe + text.substr(insert_at);
}

// ------------------------------------------------- TLC output / receipt --

struct TlcCounts {
    long states_generated = -1;
    long states_distinct = -1;
    long depth = -1;
};

// The number that precedes `key` on the same line ("255 states generated").
long number_before(const std::string& text, const std::string& key) {
    const std::size_t at = text.find(key);
    if (at == std::string::npos) return -1;
    std::size_t end = at;
    while (end > 0 && text[end - 1] == ' ') --end;
    std::size_t begin = end;
    while (begin > 0 && text[begin - 1] >= '0' && text[begin - 1] <= '9') --begin;
    if (begin == end) return -1;
    return std::stol(text.substr(begin, end - begin));
}

// The number that follows `key` ("... search is 13").
long number_after(const std::string& text, const std::string& key) {
    const std::size_t at = text.find(key);
    if (at == std::string::npos) return -1;
    std::size_t pos = at + key.size();
    while (pos < text.size() && (text[pos] == ' ' || text[pos] == ':')) ++pos;
    std::size_t begin = pos;
    while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') ++pos;
    if (begin == pos) return -1;
    return std::stol(text.substr(begin, pos - begin));
}

TlcCounts parse_tlc_counts(const std::string& output) {
    TlcCounts counts;
    counts.states_generated = number_before(output, "states generated");
    counts.states_distinct = number_before(output, "distinct states found");
    counts.depth = number_after(output, "The depth of the complete state graph search is");
    return counts;
}

std::string json_quote(const std::string& value) {
    std::string out = "\"";
    for (const char c : value) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    out += "\"";
    return out;
}

std::string utc_now_iso8601() {
    const std::time_t now = std::time(nullptr);
    std::tm tm {};
    gmtime_r(&now, &tm);
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
    return buf;
}

// Atomic artifact write: temp file in the same directory, then rename.
bool write_file_atomic(const fs::path& path, const std::string& content) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    const fs::path tmp = path.string() + ".tmp." + std::to_string(::getpid());
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out << content;
        if (!out) return false;
    }
    fs::rename(tmp, path, ec);
    if (ec) {
        fs::remove(tmp, ec);
        return false;
    }
    return true;
}

struct TlaSpecResult {
    std::string spec;
    std::string module;
    std::string verdict;      // PASS | FAIL:tla-invariant-violated
    long        states_generated = -1;
    long        states_distinct = -1;
    long        depth = -1;
    long        violations = 0;
    std::string spec_sha256;
    // REFUTED = the deliberately false probe WAS caught, so the checker really
    // checks invariants and the spec is non-vacuous. This is the GOOD value
    // (certify-v2 requires it); FAIL means the probe was not caught and the
    // clean run proves nothing. Never read REFUTED as "the spec was refuted".
    std::string nonvacuity;
    std::string probe;
    std::string log_sha256;
};

fs::path tla_receipt_path(const fs::path& root) {
    if (const char* env = std::getenv("TLA_RECEIPT_PATH"); env != nullptr && *env != '\0') {
        return fs::absolute(env);
    }
    return root / ".cyber" / "certify-v2" / "G21.json";
}

// Sealed receipt: the digest covers every field before it, so a reader can
// recompute sha256(body-without-digest) and detect a truncated/edited artifact.
// head_sha binds the receipt to a commit (certify_v2's fresh-HEAD guard reads
// it); spec_sha256 and tlc_log_sha256 bind each panel to the exact spec text
// and raw TLC output it summarizes.
bool write_tla_receipt(const fs::path& path, const std::string& verdict,
                       const std::string& reason, const std::string& java,
                       const fs::path& jar, const std::string& jar_sha256,
                       const std::string& head_sha, long head_epoch_s,
                       const std::string& tlc_version,
                       const std::vector<TlaSpecResult>& specs) {
    std::string body = "{\n";
    body += "  \"schema\": \"cyber.tla_tlc_receipt.v1\",\n";
    body += "  \"verdict\": " + json_quote(verdict) + ",\n";
    if (!reason.empty()) body += "  \"reason\": " + json_quote(reason) + ",\n";
    body += "  \"generated_at\": " + json_quote(utc_now_iso8601()) + ",\n";
    body += "  \"head_sha\": " + json_quote(head_sha) + ",\n";
    body += "  \"head_epoch_s\": " + std::to_string(head_epoch_s) + ",\n";
    body += "  \"java\": " + json_quote(java) + ",\n";
    body += "  \"tla2tools_jar\": " + json_quote(jar.string()) + ",\n";
    body += "  \"tla2tools_sha256\": " + json_quote(jar_sha256) + ",\n";
    body += "  \"tlc_version\": " + json_quote(tlc_version) + ",\n";
    body += "  \"jvm_heap_mb\": 1024,\n";
    body += "  \"specs\": [";
    for (std::size_t i = 0; i < specs.size(); ++i) {
        const TlaSpecResult& s = specs[i];
        body += i == 0 ? "\n" : ",\n";
        body += "    {\n";
        body += "      \"spec\": " + json_quote(s.spec) + ",\n";
        body += "      \"module\": " + json_quote(s.module) + ",\n";
        body += "      \"spec_sha256\": " + json_quote(s.spec_sha256) + ",\n";
        body += "      \"verdict\": " + json_quote(s.verdict) + ",\n";
        body += "      \"states_generated\": " + std::to_string(s.states_generated) + ",\n";
        body += "      \"states_distinct\": " + std::to_string(s.states_distinct) + ",\n";
        body += "      \"depth\": " + std::to_string(s.depth) + ",\n";
        body += "      \"violations\": " + std::to_string(s.violations) + ",\n";
        body += "      \"nonvacuity\": " + json_quote(s.nonvacuity) + ",\n";
        body += "      \"nonvacuity_probe\": " + json_quote(s.probe) + ",\n";
        body += "      \"tlc_log_sha256\": " + json_quote(s.log_sha256) + "\n";
        body += "    }";
    }
    if (!specs.empty()) body += "\n  ";
    body += "],\n";
    body += "  \"digest_scope\": \"cyber.tla_tlc_receipt.v1:specs(state counts, "
            "nonvacuity, spec_sha256, tlc_log_sha256),tla2tools_sha256,head_sha,verdict\"";
    const std::string digest = cyber::core::sha256_hex(body);
    const std::string receipt = body + ",\n  \"digest\": " + json_quote(digest) + "\n}\n";
    return write_file_atomic(path, receipt);
}

void tla_files_and_tlc() {
    const fs::path root = locate_repo_root();
    check(!root.empty(), "the harness root with verification/tla is locatable");
    if (root.empty()) return;

    const std::vector<TlaSpec> specs = {
        {"CyberdWalAndRing.tla", "MODULE CyberdWalAndRing", "CyberdWalAndRing.cfg",
         "walSeq = 0",
         {"Consumers", "Capacity", "MaxSeq"},
         {"TypeOK", "Law7SingleWalAuthority", "MonotonicConsumers", "NoProducerStall"}},
        {"ShadowCanaryHandoff.tla", "MODULE ShadowCanaryHandoff", "ShadowCanaryHandoff.cfg",
         "shadowState = \"IDLE\"",
         {"MinMirroredTicks"},
         {"NeverSwapWithDivergence", "NeverSwapWhenFrozen", "ShadowNeverMutatesProd"}},
        {"WorktreeAstCrdt.tla", "MODULE WorktreeAstCrdt", "WorktreeAstCrdt.cfg",
         "appliedA = <<>>",
         {},
         {"TypeOK", "PairwiseCommuteA", "PairwiseCommuteB", "NoSigWriteReadA",
          "RenameExclusiveA", "CanonicalA", "CanonicalB", "ContentIsFoldA",
          "ContentIsFoldB", "ContentDeterministic"}},
    };

    const fs::path tla_dir = root / "verification" / "tla";
    for (const TlaSpec& spec : specs) {
        const fs::path tla_path = tla_dir / spec.file;
        const fs::path cfg_path = tla_dir / spec.config;
        check(fs::is_regular_file(tla_path), std::string(spec.file) + " exists on disk");
        check(fs::is_regular_file(cfg_path), std::string(spec.config) + " exists on disk");
        const std::string tla_text = read_file(tla_path);
        const std::string cfg_text = read_file(cfg_path);
        check(tla_text.find(spec.module) != std::string::npos,
              std::string(spec.file) + " contains " + spec.module);
        for (const char* invariant : spec.invariants) {
            check(tla_text.find(invariant) != std::string::npos,
                  std::string(spec.file) + " contains " + invariant);
            check(cfg_text.find(invariant) != std::string::npos,
                  std::string(spec.config) + " lists " + invariant);
        }
        if (spec.constants.empty()) {
            check(!has_cfg_directive(cfg_text, "CONSTANT"),
                  std::string(spec.config) +
                      " has no CONSTANTS section (the module declares none)");
        } else {
            check(has_cfg_directive(cfg_text, "CONSTANTS"),
                  std::string(spec.config) + " has an explicit CONSTANTS section");
            for (const char* constant : spec.constants) {
                check(cfg_text.find(std::string(constant) + " =") != std::string::npos,
                      std::string(spec.config) + " assigns " + constant);
            }
        }
    }

    const fs::path receipt_path = tla_receipt_path(root);
    const std::string head_sha = git_head_sha(root);
    const long head_epoch_s = git_head_epoch(root);
    const std::string java = which("java");
    const fs::path jar = find_tla2tools(root);
    if (java.empty() || jar.empty()) {
        const std::string java_state = java.empty() ? "absent" : "present";
        const std::string jar_state = jar.empty() ? "absent" : "present";
        g_tla_nodata =
            "tlc-unavailable (java=" + java_state + ", tla2tools=" + jar_state + ")";
        std::cout << "NODATA:" << g_tla_nodata << "\n";
        std::cout << "searched for tla2tools.jar: $TLA2TOOLS_JAR, "
                  << (root / "verification" / "tla" / "vendor" / "tla2tools.jar").string()
                  << ", $HOME/.cache/tla2tools/tla2tools.jar, /usr/share/java, "
                     "/usr/local/share/java, /opt, /home/linuxbrew/.linuxbrew/share/java\n";
        std::cout << "install (pinned, MIT): curl -fL -o "
                  << (root / "verification" / "tla" / "vendor" / "tla2tools.jar").string()
                  << " https://github.com/tlaplus/tlaplus/releases/download/v1.8.0/tla2tools.jar\n";
        // No stale PASS seal may survive a run that could not check anything.
        std::error_code ec;
        fs::remove(receipt_path, ec);
        write_tla_receipt(receipt_path, "NODATA:tlc-unavailable", g_tla_nodata, java, jar, "",
                          head_sha, head_epoch_s, "", {});
        return;
    }

    const std::string jar_sha256 = cyber::core::sha256_hex(read_file(jar));
    const fs::path scratch = scratch_root() / "tlc";
    std::error_code ec;
    fs::create_directories(scratch, ec);

    std::vector<TlaSpecResult> results;
    std::string tlc_version;
    bool all_clean = true;
    bool all_caught = true;
    for (const TlaSpec& spec : specs) {
        const fs::path source = tla_dir / spec.file;
        const fs::path config = tla_dir / spec.config;

        // Clean run: the checked-in .cfg, unchanged.
        const fs::path clean_dir = scratch / (std::string(spec.file) + "-clean");
        fs::create_directories(clean_dir, ec);
        fs::copy_file(source, clean_dir / spec.file, fs::copy_options::overwrite_existing, ec);
        fs::copy_file(config, clean_dir / spec.config, fs::copy_options::overwrite_existing, ec);
        const TlcRun clean =
            run_tlc(java, jar, clean_dir, clean_dir / spec.config, clean_dir / spec.file, "clean");
        const bool clean_ok =
            clean.rc == 0 && clean.output.find("No error has been found") != std::string::npos;
        const TlcCounts counts = parse_tlc_counts(clean.output);
        check(clean_ok, std::string("TLC checks ") + spec.file + " with 0 invariant violations");
        check(counts.states_generated > 0 && counts.states_distinct > 0 && counts.depth >= 0,
              std::string("TLC reports model-check counts for ") + spec.file);
        if (!clean_ok) {
            all_clean = false;
            std::cerr << "RED:tla-invariant-violated: " << spec.file << " (rc=" << clean.rc
                      << ")\n";
            std::cerr << clean.output.substr(0, 4000) << "\n";
        }

        // Non-vacuity: a deliberately broken invariant MUST be caught, else a
        // green TLC run would prove nothing about the invariants above. The
        // probe is false in a reachable state (not the literal FALSE, which
        // TLC rejects as a config error instead of checking it).
        const fs::path probe_dir = scratch / (std::string(spec.file) + "-probe");
        fs::create_directories(probe_dir, ec);
        {
            std::ofstream out(probe_dir / spec.file, std::ios::binary | std::ios::trunc);
            out << with_non_vacuity_probe(read_file(source), spec.probe);
        }
        {
            std::ofstream out(probe_dir / spec.config, std::ios::binary | std::ios::trunc);
            out << read_file(config) << "\nINVARIANT NonVacuityProbe\n";
        }
        const TlcRun probe =
            run_tlc(java, jar, probe_dir, probe_dir / spec.config, probe_dir / spec.file, "probe");
        const bool caught =
            probe.rc != 0 &&
            probe.output.find("Invariant NonVacuityProbe is violated") != std::string::npos;
        check(caught, std::string("TLC catches a deliberately broken invariant in ") +
                          spec.file + " (probe: " + spec.probe + ")");
        if (!caught) {
            all_caught = false;
            std::cerr << "RED:tla-non-vacuity: " << spec.file << " (rc=" << probe.rc << ")\n";
            std::cerr << probe.output.substr(0, 4000) << "\n";
        }

        TlaSpecResult result;
        result.spec = spec.file;
        result.module = spec.module;
        result.verdict = clean_ok ? "PASS" : "FAIL:tla-invariant-violated";
        result.states_generated = counts.states_generated;
        result.states_distinct = counts.states_distinct;
        result.depth = counts.depth;
        result.violations = count_violations(clean.output);
        result.spec_sha256 = cyber::core::sha256_hex(read_file(source));
        result.nonvacuity = caught ? "REFUTED" : "FAIL";
        result.probe = spec.probe;
        result.log_sha256 = cyber::core::sha256_hex(clean.output);
        if (tlc_version.empty()) tlc_version = tlc_version_of(clean.output);
        results.push_back(std::move(result));
    }
    fs::remove_all(scratch, ec);

    const bool overall = all_clean && all_caught;
    const bool receipt_ok =
        write_tla_receipt(receipt_path, overall ? "PASS" : "FAIL",
                          overall ? "" : "tlc-or-nonvacuity-failed", java, jar, jar_sha256,
                          head_sha, head_epoch_s, tlc_version, results);
    check(receipt_ok, "the sealed TLC receipt is written to " + receipt_path.string());
    if (overall) {
        std::cout << "PASS:tla-tlc (3 specs, non-vacuity refuted) receipt="
                  << receipt_path.string() << "\n";
    }
}

// The receipt is the only evidence G21 may pass on, so its seal and HEAD
// binding are regression-tested against the real certify-v2 checker
// (run_certify_v2), not a re-implementation of it:
//   - a valid sealed receipt is accepted;
//   - a receipt whose recorded TLC output digest no longer matches the raw
//     output (edited without resealing) is refused as integrity tampering;
//   - a well-sealed receipt that names a different HEAD is refused as stale.
void receipt_seal_and_head() {
    const fs::path root = locate_repo_root();
    check(!root.empty(), "the harness root is locatable for the receipt check");
    if (root.empty()) return;
    const std::string head_sha = git_head_sha(root);
    const long head_epoch_s = git_head_epoch(root);
    check(head_sha.size() == 40, "git resolves a 40-hex HEAD (" + head_sha + ")");
    check(head_epoch_s > 0, "git resolves the HEAD commit time");
    if (head_sha.size() != 40 || head_epoch_s <= 0) return;

    const fs::path scratch = scratch_root() / "receipt";
    std::error_code ec;
    fs::create_directories(scratch, ec);

    const std::string raw_output =
        "TLC2 Version 2026.12.16.022133 (rev: 7c00e6c)\n"
        "Model checking completed. No error has been found.\n"
        "255 states generated, 150 distinct states found, 0 states left on queue.\n"
        "The depth of the complete state graph search is 13.\n";
    const std::string raw_digest = cyber::core::sha256_hex(raw_output);
    std::vector<TlaSpecResult> rows;
    for (const char* spec : {"CyberdWalAndRing.tla", "ShadowCanaryHandoff.tla",
                             "WorktreeAstCrdt.tla"}) {
        TlaSpecResult row;
        row.spec = spec;
        row.module = spec;
        row.verdict = "PASS";
        row.states_generated = 255;
        row.states_distinct = 150;
        row.depth = 13;
        row.violations = 0;
        row.spec_sha256 = cyber::core::sha256_hex(std::string(spec));
        row.nonvacuity = "REFUTED";
        row.probe = "FALSE";
        row.log_sha256 = raw_digest;
        rows.push_back(std::move(row));
    }

    const fs::path jar = find_tla2tools(root);
    const fs::path good = scratch / "G21-good.json";
    check(write_tla_receipt(good, "PASS", "", "java", jar, std::string(64, 'a'), head_sha,
                           head_epoch_s, "TLC2 Version test", rows),
          "a sealed G21 receipt is written");

    // certify-v2 resolves HEAD from its cwd; run inside the harness root.
    const fs::path saved_cwd = fs::current_path(ec);
    fs::current_path(root, ec);
    auto gate_status = [&](const fs::path& receipt) {
        cyber::metrology::GateSpecV2 only;
        only.id = "G21";
        only.title = "G21 receipt regression";
        only.argv = {"/bin/true"};
        only.artifact_path = receipt.string();
        cyber::metrology::CertifyV2Options options;
        options.gates = {only};
        options.require_fresh_head = true;
        options.head_epoch_s = head_epoch_s;
        const cyber::metrology::CertifyV2Report report =
            cyber::metrology::run_certify_v2(options);
        return report.results.empty() ? std::string("NO-RESULT")
                                      : report.results.front().status;
    };

    const std::string accepted = gate_status(good);
    check(accepted == "PASS", "a valid sealed receipt is accepted (got " + accepted + ")");

    // Semantics lock: nonvacuity=REFUTED is the GOOD value ("the false probe
    // was refuted"), so a receipt that says FAIL must be refused. This is the
    // negative control for the field's meaning, not a threshold tweak: if
    // REFUTED ever came to mean "the spec was refuted", this test would fail.
    std::vector<TlaSpecResult> not_refuted = rows;
    not_refuted.front().nonvacuity = "FAIL";
    const fs::path vacuous = scratch / "G21-not-refuted.json";
    check(write_tla_receipt(vacuous, "PASS", "", "java", jar, std::string(64, 'a'), head_sha,
                           head_epoch_s, "TLC2 Version test", not_refuted),
          "a sealed receipt with nonvacuity=FAIL is written");
    const std::string refused_vacuous = gate_status(vacuous);
    check(refused_vacuous == "FAIL:tlc-nonvacuity-not-refuted",
          "nonvacuity=FAIL is refused (REFUTED is required), got " + refused_vacuous);

    // A typed NODATA receipt (TLC unavailable) is consumed as NODATA, never
    // promoted to a pass by the gate's exit code.
    const fs::path nodata = scratch / "G21-nodata.json";
    check(write_tla_receipt(nodata, "NODATA:tlc-unavailable",
                           "tlc-unavailable (java=present, tla2tools=absent)", "java", {}, "",
                           head_sha, head_epoch_s, "", {}),
          "a typed NODATA receipt is written");
    const std::string consumed_nodata = gate_status(nodata);
    check(consumed_nodata == "NODATA:tlc-unavailable",
          "a typed NODATA receipt is consumed as NODATA (got " + consumed_nodata + ")");

    // The recorded TLC output digest no longer matches the raw output: it is
    // edited without resealing, so the seal must name it as tampering.
    const fs::path tampered = scratch / "G21-tampered-log.json";
    {
        std::string text = read_file(good);
        const std::size_t at = text.find(raw_digest);
        check(at != std::string::npos, "the raw TLC output digest is recorded");
        if (at != std::string::npos) text[at] = text[at] == '0' ? '1' : '0';
        std::ofstream out(tampered, std::ios::binary | std::ios::trunc);
        out << text;
    }
    const std::string refused_log = gate_status(tampered);
    check(refused_log == "NODATA:tlc-receipt-integrity",
          "a receipt whose TLC output digest does not match is refused (got " +
              refused_log + ")");

    // A correctly sealed receipt that names another HEAD is refused as stale.
    const fs::path wrong_head = scratch / "G21-wrong-head.json";
    check(write_tla_receipt(wrong_head, "PASS", "", "java", jar, std::string(64, 'a'),
                           std::string(40, '0'), head_epoch_s, "TLC2 Version test", rows),
          "a sealed receipt with a different head_sha is written");
    const std::string refused_head = gate_status(wrong_head);
    check(refused_head == "NODATA:head-mismatch",
          "a receipt whose head_sha != HEAD is refused (got " + refused_head + ")");

    fs::current_path(saved_cwd, ec);
    fs::remove_all(scratch, ec);
}

} // namespace

int main(int argc, char** argv) {
    std::string case_name;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--case" && i + 1 < argc) {
            case_name = argv[++i];
        } else {
            std::cerr << "usage: " << argv[0] << " [--case <name>]\n";
            return 2;
        }
    }

    const std::vector<std::string> known = {
        "induction_proves",  "false_induction_refuted_51", "unbounded_premise_refused",
        "equational_egraph", "bounded_model_check",        "z3_unavailable_cutwire",
        "extract_from_header", "run_tlc_3specs",            "receipt_seal_and_head",
    };
    if (!case_name.empty()) {
        bool found = false;
        for (const std::string& name : known) found = found || name == case_name;
        if (!found) {
            std::cerr << "[FAIL] unknown --case " << case_name << "\n";
            return 2;
        }
    }

    const bool all = case_name.empty();
    if (all || case_name == "induction_proves") induction_proves();
    if (all || case_name == "false_induction_refuted_51") false_induction_refuted_51();
    if (all || case_name == "unbounded_premise_refused") unbounded_premise_refused();
    if (all || case_name == "equational_egraph") equational_egraph();
    if (all || case_name == "bounded_model_check") bounded_model_check();
    if (all || case_name == "z3_unavailable_cutwire") z3_unavailable_cutwire();
    if (all || case_name == "extract_from_header") extract_from_header();
    if (all || case_name == "run_tlc_3specs") tla_files_and_tlc();
    if (all || case_name == "receipt_seal_and_head") receipt_seal_and_head();

    std::cout << "spec_proof_tla: " << g_passed << " passed, " << g_failed << " failed\n";
    if (!g_tla_nodata.empty()) std::cout << "NODATA:" << g_tla_nodata << "\n";
    if (!case_name.empty()) {
        if (g_failed != 0) {
            if (case_name == "run_tlc_3specs") {
                std::cerr << "RED:tla-invariant-violated\n";
            } else {
                std::cerr << "RED:proof-or-receipt-invalid\n";
            }
            return 1;
        }
        // NODATA is neither a pass nor a failure: never print PASS for it, and
        // never exit 0 as if the absent checker had approved the specs.
        if (!g_tla_nodata.empty()) return 2;
        std::cout << "PASS:" << case_name << "\n";
        return 0;
    }
    if (g_failed != 0) return 1;
    if (!g_tla_nodata.empty()) return 2;
    return 0;
}
