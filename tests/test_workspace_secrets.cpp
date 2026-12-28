/*
 * Plan 19 §6.5 / §8 / REQ-A19-07 / REQ-A19-14 acceptance:
 *
 *   1. 50 seeded synthesized secrets (API key, AWS-like key, Bearer token,
 *      PEM private-key header) are detected 100% as span-only findings.
 *   2. Zero plaintext secret bytes appear in the ledger DB, its WAL/SHM, the
 *      report JSON, or an attached payload store.  The parser receives
 *      redacted text; the secret value never reaches symbols/signatures.
 *   3. A clean corpus reports a measured false-positive rate (10k clean texts
 *      scanned directly + an indexed clean fixture).
 *   4. Export is default-deny: rights-clear clean repo without secrets may
 *      export; a repo with findings, an unscanned ledger, or a scan disabled
 *      at index time is refused with a typed reason (fail-closed).
 *   5. Per-kernel dispatch counters for both advertised indexer AVX2 kernels
 *      are reported with a deterministic receipt SHA; a fresh scalar-rung
 *      child process yields the typed NODATA fallback.
 */

#include "cyber/workspace_index.hpp"
#include "cyber/core.hpp"
#include "cyber/secret_scan.hpp"
#include "cyber/sqlite_dyn.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using cyber::workspace::IndexLimits;
using cyber::workspace::IndexResult;
using cyber::workspace::RepoEntry;
using cyber::workspace::SecretExportDecision;
using cyber::workspace::SecretFinding;
using cyber::workspace::SecretScanSummary;
using cyber::workspace::WorkspaceIndexer;

namespace {

int g_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)    \
                      << "\n";                                                        \
            ++g_failed;                                                               \
            return false;                                                             \
        }                                                                             \
    } while (0)

void write_text(const fs::path& p, const std::string& content) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
}

std::string read_all(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return {};
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

bool any_file_contains(const fs::path& dir, const std::string& needle) {
    std::error_code ec;
    if (!fs::exists(dir, ec)) return false;
    for (fs::recursive_directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;
        const std::string content = read_all(it->path());
        if (content.find(needle) != std::string::npos) return true;
    }
    return false;
}

bool family_contains(const fs::path& db, const std::string& needle) {
    for (const char* suffix : {"", "-wal", "-shm"}) {
        const fs::path p = db.string() + suffix;
        std::error_code ec;
        if (!fs::exists(p, ec)) continue;
        if (read_all(p).find(needle) != std::string::npos) return true;
    }
    return false;
}

struct ScopedEnv {
    std::string name;
    bool        had = false;
    std::string old;
    explicit ScopedEnv(const char* n) : name(n) {
        const char* v = std::getenv(n);
        had = v != nullptr;
        old = had ? v : "";
    }
    void set(const std::string& value) const { ::setenv(name.c_str(), value.c_str(), 1); }
    void clear() const { ::unsetenv(name.c_str()); }
    ~ScopedEnv() {
        if (had) ::setenv(name.c_str(), old.c_str(), 1);
        else ::unsetenv(name.c_str());
    }
};

fs::path make_root(const std::string& tag) {
    static test_support::ScratchRoot root;
    static int counter = 0;
    std::error_code ec;
    const fs::path p = root.path() / (tag + "_" + std::to_string(counter++));
    fs::remove_all(p, ec);
    fs::create_directories(p, ec);
    return p;
}

std::string synth_tail(int i, size_t n) {
    static const char kAlnum[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    std::string out;
    out.reserve(n);
    for (size_t k = 0; k < n; ++k) {
        out.push_back(kAlnum[(static_cast<size_t>(i) * 7 + k * 13 + 11) % (sizeof(kAlnum) - 1)]);
    }
    return out;
}

std::string synth_upper_tail(int i, size_t n) {
    static const char kAlnum[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    std::string out;
    out.reserve(n);
    for (size_t k = 0; k < n; ++k) {
        out.push_back(kAlnum[(static_cast<size_t>(i) * 5 + k * 11 + 3) % (sizeof(kAlnum) - 1)]);
    }
    return out;
}

struct Seeded {
    fs::path    rel;
    std::string planted; /* exact matched bytes expected at [offset, offset+length) */
    std::string kind;
    std::string content;
};

/* 50 synthesized, non-real fixtures across the four required families. */
std::vector<Seeded> build_seeded_fixtures(int& api_n, int& aws_n, int& bearer_n, int& pem_n) {
    static const char* kExts[] = {".cpp", ".json", ".env", ".yaml", ".txt", ".py", ".md"};
    std::vector<Seeded> out;
    api_n = aws_n = bearer_n = pem_n = 0;
    for (int i = 0; i < 50; ++i) {
        Seeded s;
        const std::string fname = "s" + std::to_string(i) +
                                  (i < 37 ? kExts[i % 7] : ".pem");
        s.rel = fs::path("fixtures") / fname;
        const std::string ext = s.rel.extension().string();
        if (i < 13) {
            ++api_n;
            const std::string token = "sk-synthetic-" + synth_tail(i, 20);
            s.planted = token;
            s.kind = "api_key";
            if (ext == ".cpp") s.content = "const char* key_" + std::to_string(i) +
                                            "() { return \"" + token + "\"; }\n";
            else if (ext == ".py") s.content = "KEY_" + std::to_string(i) + " = \"" + token + "\"\n";
            else if (ext == ".json") s.content = "{\"key_" + std::to_string(i) + "\":\"" + token + "\"}\n";
            else if (ext == ".env") s.content = "KEY_" + std::to_string(i) + "=" + token + "\n";
            else if (ext == ".yaml") s.content = "key_" + std::to_string(i) + ": " + token + "\n";
            else if (ext == ".txt") s.content = "fixture " + std::to_string(i) + " " + token + "\n";
            else s.content = "fixture `" + token + "`\n";
        } else if (i < 25) {
            ++aws_n;
            const std::string token = "AKIA" + synth_upper_tail(i, 20);
            s.planted = token;
            s.kind = "aws_key";
            if (ext == ".cpp") s.content = "const char* aws_" + std::to_string(i) +
                                            "() { return \"" + token + "\"; }\n";
            else if (ext == ".py") s.content = "AWS_" + std::to_string(i) + " = \"" + token + "\"\n";
            else if (ext == ".json") s.content = "{\"aws_" + std::to_string(i) + "\":\"" + token + "\"}\n";
            else if (ext == ".env") s.content = "AWS_" + std::to_string(i) + "=" + token + "\n";
            else if (ext == ".yaml") s.content = "aws_" + std::to_string(i) + ": " + token + "\n";
            else if (ext == ".txt") s.content = "fixture " + std::to_string(i) + " " + token + "\n";
            else s.content = "fixture `" + token + "`\n";
        } else if (i < 37) {
            ++bearer_n;
            const std::string token = "syntheticbearer" + synth_tail(i, 20);
            s.planted = token;
            s.kind = "bearer_token";
            const std::string line = "Authorization: Bearer " + token + "\n";
            if (ext == ".cpp") s.content = "// " + line;
            else if (ext == ".py") s.content = "# " + line;
            else if (ext == ".json") s.content = "{\"header\":\"" + line.substr(0, line.size() - 1) + "\"}\n";
            else if (ext == ".env") s.content = "HTTP_HEADER=" + line;
            else s.content = line;
        } else {
            ++pem_n;
            const std::string block = "-----BEGIN RSA PRIVATE KEY-----\n" +
                                      synth_tail(i, 48) + "\n" + synth_tail(i + 7, 48) +
                                      "\n-----END RSA PRIVATE KEY-----\n";
            s.planted = block;
            s.kind = "private_key";
            s.content = "note before key\n" + block + "note after key\n";
        }
        out.push_back(std::move(s));
    }
    return out;
}

bool test_seeded_secrets_span_only() {
    const fs::path root = make_root("ws_secret_seeded");
    const fs::path repo = root / "repo";
    const fs::path db = root / "secrets.sqlite";
    write_text(repo / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.25)\nproject(secret_fixture)\n");
    write_text(repo / "LICENSE", "owner-authorized: local operator workspace fixture\n");
    write_text(repo / "src" / "clean.cpp",
               "int clean_helper(int x) { return x + 1; }\n");

    int api_n = 0, aws_n = 0, bearer_n = 0, pem_n = 0;
    const std::vector<Seeded> fixtures =
        build_seeded_fixtures(api_n, aws_n, bearer_n, pem_n);
    for (const Seeded& s : fixtures) write_text(repo / s.rel, s.content);

    ScopedEnv lsp("CYBER_LSP_DISABLE");
    lsp.set("1");
    IndexResult res;
    SecretScanSummary summary;
    std::vector<SecretFinding> findings;
    std::string report_json;
    SecretExportDecision denied;
    {
        WorkspaceIndexer idx(db);
        res = idx.index(root, IndexLimits{});
        CHECK(!res.truncated, "index truncated: " + res.reason);
        // idx.secret_report is const; fetch inside scope
        CHECK(idx.secret_report(summary), "secret_report failed");
        findings = idx.secret_findings(1000);
        report_json = idx.secret_report_json();

        RepoEntry entry;
        entry.root_path = repo.string();
        entry.rights = cyber::workspace::classify_rights(repo);
        entry.privacy = cyber::workspace::PrivacyClass::LocalOnly;
        entry.present = true;
        /* Find the repo_uid from the first finding (the ledger owns minting). */
        CHECK(!findings.empty(), "no secret findings persisted");
        entry.repo_uid = findings.front().repo_uid;
        denied = idx.decide_export(entry);
    }

    CHECK(api_n == 13 && aws_n == 12 && bearer_n == 12 && pem_n == 13,
          "fixture mix drifted");
    CHECK(summary.scanned, "secret report did not record a completed scan");
    CHECK(summary.state == "MEASURED:secret-scan", "unexpected report state: " + summary.state);
    CHECK(summary.findings == 50,
          "expected 50 seeded secret findings, got " + std::to_string(summary.findings));
    CHECK(summary.files_with_findings == 50,
          "expected 50 files with findings, got " +
              std::to_string(summary.files_with_findings));
    CHECK(res.secret_findings == 50,
          "IndexResult.secret_findings=" + std::to_string(res.secret_findings));
    CHECK(res.secret_files_with_secrets == 50,
          "IndexResult.secret_files_with_secrets=" +
              std::to_string(res.secret_files_with_secrets));
    CHECK(res.secret_scanned >= 51,
          "IndexResult.secret_scanned too small: " + std::to_string(res.secret_scanned));
    CHECK(summary.export_blocked, "report did not mark export blocked");

    std::map<std::string, uint64_t> kind_counts;
    for (const auto& [k, c] : summary.by_kind) kind_counts[k] = c;
    CHECK(kind_counts["api_key"] == 13, "api_key count mismatch");
    CHECK(kind_counts["aws_key"] == 12, "aws_key count mismatch");
    CHECK(kind_counts["bearer_token"] == 12, "bearer_token count mismatch");
    CHECK(kind_counts["private_key"] == 13, "private_key count mismatch");

    CHECK(!denied.allowed, "export allowed for a repo with 50 secrets");
    CHECK(denied.reason.rfind("denied:secrets-present:50", 0) == 0,
          "unexpected export denial reason: " + denied.reason);

    /* Every seeded secret is covered by exactly one persisted span whose
     * offset/length points at the exact planted bytes and whose hash is the
     * span-v1 digest over the kind and bytes (never the bytes themselves). */
    std::map<std::string, const Seeded*> expected_by_file;
    for (const Seeded& s : fixtures) expected_by_file[s.rel.generic_string()] = &s;
    std::map<std::string, int> seen_per_file;
    for (const SecretFinding& f : findings) {
        const auto it = expected_by_file.find(f.file);
        CHECK(it != expected_by_file.end(), "unexpected finding file: " + f.file);
        const Seeded& exp = *it->second;
        CHECK(f.kind == exp.kind,
              "kind mismatch for " + f.file + ": " + f.kind + " vs " + exp.kind);
        const std::string content = read_all(repo / exp.rel);
        CHECK(f.offset + f.length <= content.size(), "span out of range for " + f.file);
        CHECK(content.substr(static_cast<size_t>(f.offset),
                             static_cast<size_t>(f.length)) == exp.planted,
              "persisted span does not cover the planted secret in " + f.file);
        CHECK(f.line >= 1, "missing line number for " + f.file);
        std::string material = "secret-span-v1|";
        material += f.kind;
        material.push_back('|');
        material += exp.planted;
        CHECK(f.value_sha256 == cyber::core::sha256_hex(std::string_view(material)),
              "value hash is not sha256(secret-span-v1|kind|bits) for " + f.file);
        CHECK(f.value_sha256.size() == 64, "value hash is not 64 hex");
        ++seen_per_file[f.file];
    }
    CHECK(seen_per_file.size() == 50, "not every seeded file produced a finding");
    for (const auto& [file, n] : seen_per_file) {
        CHECK(n == 1, "expected one finding for " + file + ", got " + std::to_string(n));
    }

    /* Report JSON contains span metadata and never any plaintext value. */
    CHECK(report_json.find("\"findings\":50") != std::string::npos,
          "report JSON missing findings count");
    CHECK(report_json.find("\"value_sha256\"") != std::string::npos,
          "report JSON missing span hashes");
    for (const Seeded& s : fixtures) {
        CHECK(report_json.find(s.planted) == std::string::npos,
              "plaintext secret leaked into report JSON: " + s.rel.generic_string());
        CHECK(!family_contains(db, s.planted),
              "plaintext secret leaked into DB family: " + s.rel.generic_string());
        if (!s.planted.empty()) {
            const std::string first_line = s.planted.substr(0, s.planted.find('\n'));
            CHECK(!family_contains(db, first_line),
                  "secret header leaked into DB family: " + s.rel.generic_string());
        }
    }

    /* Removing a secret must drop its old span rows. */
    write_text(repo / fixtures.front().rel, "int now_clean() { return 0; }\n");
    {
        WorkspaceIndexer idx(db);
        const IndexResult r2 = idx.index(root, IndexLimits{});
        CHECK(!r2.truncated, "re-index truncated: " + r2.reason);
        SecretScanSummary s2;
        CHECK(idx.secret_report(s2), "report after edit failed");
        CHECK(s2.findings == 49,
              "stale finding survived file edit: " + std::to_string(s2.findings));
        CHECK(idx.digest().size() == 64, "digest is not sha256");
    }
    return true;
}

bool test_payload_store_no_plaintext() {
    const fs::path root = make_root("ws_secret_payload");
    const fs::path repo = root / "repo";
    const fs::path db = root / "payload.sqlite";
    write_text(repo / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.25)\nproject(payload_fixture)\n");
    write_text(repo / "LICENSE", "owner-authorized: local operator workspace fixture\n");
    const std::string secret = "sk-synthetic-payload0000000000000000000000";
    write_text(repo / "src" / "leak.cpp",
               "const char* leak() { return \"" + secret + "\"; }\n");
    write_text(repo / "src" / "clean.cpp", "int clean_payload() { return 3; }\n");

    ScopedEnv lsp("CYBER_LSP_DISABLE");
    lsp.set("1");
    ScopedEnv store("CYBER_WS_PAYLOAD_STORE");
    store.set("1");
    {
        WorkspaceIndexer idx(db);
        const IndexResult r = idx.index(root, IndexLimits{});
        CHECK(!r.truncated, "payload fixture index truncated: " + r.reason);
        SecretScanSummary s;
        CHECK(idx.secret_report(s), "payload fixture report failed");
        CHECK(s.findings == 1, "leak file not detected: " + std::to_string(s.findings));
    }
    CHECK(!any_file_contains(fs::path(db.string() + ".chunks"), secret),
          "secret plaintext leaked into the payload chunk store");
    CHECK(!family_contains(db, secret), "secret plaintext leaked into the ledger family");
    /* The clean file's payload should still be stored: wiping the whole store
     * would be a silent loss of the clean-file path. */
    const std::string clean_payload = "int clean_payload() { return 3; }\n";
    CHECK(any_file_contains(fs::path(db.string() + ".chunks"), clean_payload),
          "clean file payload was not stored in the chunk store");
    return true;
}

bool test_fail_closed_gates() {
    const fs::path root = make_root("ws_secret_failclosed");
    const fs::path repo = root / "repo";
    const fs::path db = root / "off.sqlite";
    write_text(repo / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.25)\nproject(off_fixture)\n");
    write_text(repo / "LICENSE", "owner-authorized: local operator workspace fixture\n");
    write_text(repo / "src" / "main.cpp",
               "int off_probe_fn() { return 0; }\n"
               "const char* off_key() { return \"sk-synthetic-off0000000000000000000000\"; }\n");

    ScopedEnv lsp("CYBER_LSP_DISABLE");
    lsp.set("1");

    /* A ledger that never indexed the repo fails closed before any claim. */
    {
        WorkspaceIndexer idx(db);
        RepoEntry entry;
        entry.repo_uid = "repo_not_indexed";
        entry.root_path = repo.string();
        entry.rights = cyber::workspace::classify_rights(repo);
        entry.present = true;
        const SecretExportDecision d = idx.decide_export(entry);
        CHECK(!d.allowed, "export allowed on an unindexed ledger");
        CHECK(d.reason.rfind("denied:NODATA:", 0) == 0,
              "unindexed export refusal is not typed NODATA: " + d.reason);
    }

    /* Scan disabled at index time is a matched control: no finding is
     * claimed and export is refused with NODATA:secret-scan-not-run. */
    ScopedEnv scan("CYBER_WS_SECRET_SCAN");
    scan.set("0");
    SecretScanSummary summary;
    {
        WorkspaceIndexer idx(db);
        const IndexResult r = idx.index(root, IndexLimits{});
        CHECK(!r.truncated, "disabled-scan index truncated: " + r.reason);
        CHECK(idx.secret_report(summary), "disabled-scan report failed");
        CHECK(!summary.scanned, "scan marked complete while disabled");
        CHECK(summary.findings == 0, "disabled scan claimed findings");
        const auto hits = idx.query_name("off_probe_fn");
        CHECK(!hits.empty(), "disabled-scan fixture symbol missing");
        RepoEntry entry;
        entry.repo_uid = hits.front().repo_uid;
        entry.root_path = repo.string();
        entry.rights = cyber::workspace::classify_rights(repo);
        entry.privacy = cyber::workspace::PrivacyClass::LocalOnly;
        entry.present = true;
        const SecretExportDecision d = idx.decide_export(entry);
        CHECK(!d.allowed, "export allowed while secret scan was disabled");
        CHECK(d.reason.find("secret-scan-not-run") != std::string::npos,
              "disabled-scan refusal reason is not NODATA:secret-scan-not-run: " + d.reason);
    }
    return true;
}

bool test_clean_fp_rate_and_export() {
    /* Direct scanner FP measurement over 10,000 synthesized clean texts. */
    uint64_t hits = 0;
    constexpr int kClean = 10000;
    for (int i = 0; i < kClean; ++i) {
        const std::string text =
            "// file_" + std::to_string(i) +
            " handles token rotation, secret storage and password prompts safely\n"
            "const char* prompt_password_" + std::to_string(i) + " = \"not-a-secret\";\n"
            "// risk-based task-sk-rotation pseudo code is prose, not a key\n"
            "name_" + std::to_string(i) + "=value_" + std::to_string(i) + "; enabled=true;\n"
            "const int key_" + std::to_string(i) + " = " + std::to_string(i) + ";\n";
        if (cyber::fortress::scan_secrets(text).hits != 0) ++hits;
    }
    std::cout << "[MEASURED] secret_scan_clean_files=" << kClean
              << " false_positives=" << hits << " fp_rate="
              << (static_cast<double>(hits) / static_cast<double>(kClean)) << "\n";
    CHECK(hits == 0, "false positives on clean texts: " + std::to_string(hits));

    /* Indexed clean fixture: zero findings and rights-clear export allowed. */
    const fs::path root = make_root("ws_secret_clean");
    const fs::path repo = root / "repo";
    const fs::path db = root / "clean.sqlite";
    write_text(repo / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.25)\nproject(clean_fixture)\n");
    write_text(repo / "LICENSE", "owner-authorized: local operator workspace fixture\n");
    for (int i = 0; i < 20; ++i) {
        write_text(repo / "src" / ("clean_" + std::to_string(i) + ".cpp"),
                   "int helper_" + std::to_string(i) + "() { return " + std::to_string(i) +
                       "; }\n");
    }
    write_text(repo / ".env.example", "PROBE_MODE=local\n");
    ScopedEnv lsp("CYBER_LSP_DISABLE");
    lsp.set("1");
    SecretScanSummary summary;
    SecretExportDecision decision;
    {
        WorkspaceIndexer idx(db);
        const IndexResult r = idx.index(root, IndexLimits{});
        CHECK(!r.truncated, "clean fixture truncated: " + r.reason);
        CHECK(r.secret_findings == 0,
              "clean fixture false positives: " + std::to_string(r.secret_findings));
        CHECK(idx.secret_report(summary), "clean secret_report failed");
        CHECK(summary.findings == 0, "clean fixture produced findings");
        CHECK(summary.files_scanned_last_run >= 21,
              "clean fixture scanned count too low: " +
                  std::to_string(summary.files_scanned_last_run));
        const auto hits_list = idx.query_name("helper_0");
        CHECK(!hits_list.empty(), "clean fixture symbols missing");
        RepoEntry entry;
        entry.root_path = repo.string();
        entry.rights = cyber::workspace::classify_rights(repo);
        entry.privacy = cyber::workspace::PrivacyClass::LocalOnly;
        entry.present = true;
        /* The module symbol file name gives the repo_uid through query hit. */
        entry.repo_uid = hits_list.front().repo_uid;
        decision = idx.decide_export(entry);
        CHECK(decision.allowed, "clean rights-clear export was refused: " + decision.reason);
    }
    return true;
}

bool test_dispatch_attestation() {
    const fs::path root = make_root("ws_dispatch");
    const fs::path repo = root / "repo";
    const fs::path db = root / "dispatch.sqlite";
    write_text(repo / "CMakeLists.txt",
               "cmake_minimum_required(VERSION 3.25)\nproject(dispatch_fixture)\n");
    write_text(repo / "src" / "a.cpp",
               "int dispatch_probe_fn() { return 1; }\n"
               "int dispatch_probe_fn2(int x) { return x + 1; }\n");
    write_text(repo / "src" / "b.cpp",
               "int dispatch_probe_fn3() { return 2; }\n");

    ScopedEnv lsp("CYBER_LSP_DISABLE");
    lsp.set("1");
    cyber::workspace::reset_indexer_dispatch_counters();
    {
        WorkspaceIndexer idx(db);
        const IndexResult r = idx.index(root, IndexLimits{});
        CHECK(!r.truncated, "dispatch fixture truncated: " + r.reason);
    }
    const cyber::workspace::IndexerDispatchReceipt receipt =
        cyber::workspace::indexer_dispatch_receipt();
    const std::string rendered = cyber::workspace::render_indexer_dispatch_receipt(receipt);
    std::cout << "[MEASURED] dispatch state=" << receipt.state
              << " rung=" << receipt.selected_rung << "\n";
    for (const auto& k : receipt.kernels) {
        std::cout << "[MEASURED] kernel=" << k.kernel << " avx2_calls=" << k.avx2_calls
                  << " scalar_calls=" << k.scalar_calls
                  << " fallback_calls=" << k.fallback_calls << " state=" << k.state << "\n";
    }
    CHECK(receipt.receipt_sha256.size() == 64, "dispatch receipt sha is not 64 hex");
    CHECK(receipt.receipt_sha256 ==
              cyber::core::sha256_hex(std::string_view(rendered)),
          "dispatch receipt SHA does not bind the canonical report");
    CHECK(receipt.kernels.size() == 2, "expected two advertised indexer kernels");

    const bool avx2_host = receipt.avx2_attested;
    if (avx2_host) {
        CHECK(receipt.state == "ATTESTED:avx2-only",
              "AVX2 host did not attest every indexer kernel: " + receipt.state + "\n" +
                  rendered);
        for (const auto& k : receipt.kernels) {
            CHECK(k.avx2_calls > 0, k.kernel + " avx2_calls was 0");
            CHECK(k.scalar_calls == 0,
                  k.kernel + " scalar_calls was " + std::to_string(k.scalar_calls));
            CHECK(k.fallback_calls == 0, k.kernel + " fallback_calls was non-zero");
            CHECK(k.state == "ATTESTED:avx2-only",
                  k.kernel + " state was " + k.state);
        }
    } else {
        CHECK(receipt.state == "NODATA:avx2-unsupported",
              "non-AVX2 host state was " + receipt.state);
        for (const auto& k : receipt.kernels) {
            CHECK(k.state == "NODATA:avx2-unsupported",
                  k.kernel + " state was " + k.state);
        }
    }

    /* Calling the report twice with no work in between is byte-identical
     * (deterministic receipt SHA). */
    const auto receipt2 = cyber::workspace::indexer_dispatch_receipt();
    CHECK(receipt2.receipt_sha256 == receipt.receipt_sha256,
          "dispatch receipt is not deterministic");
    CHECK(cyber::workspace::render_indexer_dispatch_receipt(receipt2) == rendered,
          "dispatch receipt render is not deterministic");

    /* Forced scalar rung in a fresh child process must be typed NODATA. */
    pid_t pid = ::fork();
    CHECK(pid >= 0, "fork failed");
    if (pid == 0) {
        ::execl("/proc/self/exe", "test_workspace_secrets", "scalar-rung",
                static_cast<char*>(nullptr));
        ::_exit(127);
    }
    int status = 0;
    CHECK(::waitpid(pid, &status, 0) == pid, "waitpid failed");
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "scalar-rung child did not pass");

    /* Combined reachability probe must return a real receipt on an AVX2 host. */
    const auto probe = cyber::workspace::workspace_self_check_probe();
    std::cout << "[MEASURED] workspace_self_check_probe state=" << probe.state
              << " receipt=" << probe.receipt_sha256 << "\n";
    if (avx2_host) {
        CHECK(probe.proved, "workspace self-check probe failed: " + probe.state +
                                " " + probe.detail);
        CHECK(probe.receipt_sha256.size() == 64, "probe receipt is not 64 hex");
    } else {
        CHECK(probe.state.rfind("NODATA:", 0) == 0,
              "non-AVX2 probe must be typed NODATA: " + probe.state);
    }
    return true;
}

int run_scalar_rung_child() {
    ::setenv("CYBER_ISA_RUNG", "scalar", 1);
    const auto probe = cyber::workspace::workspace_dispatch_probe();
    const auto receipt = cyber::workspace::indexer_dispatch_receipt();
    std::cout << "[MEASURED] scalar-rung probe state=" << probe.state
              << " receipt_state=" << receipt.state << "\n";
    if (probe.proved) return 1;
    if (receipt.state != "NODATA:scalar-fallback-exercised") return 2;
    for (const auto& k : receipt.kernels) {
        std::cout << "[MEASURED] scalar-rung kernel=" << k.kernel
                  << " avx2_calls=" << k.avx2_calls << " scalar_calls=" << k.scalar_calls
                  << " fallback_calls=" << k.fallback_calls << " state=" << k.state << "\n";
        if (k.avx2_calls != 0) return 3;
        if (k.scalar_calls == 0) return 4;
        if (k.state != "NODATA:scalar-fallback-exercised") return 5;
    }
    return 0;
}

bool run(bool ok) {
    if (!ok) {
        std::cerr << "[RESULT] FAILED\n";
        return false;
    }
    return true;
}

} // namespace

int main(int argc, char** argv) {
    if (argc > 1 && std::string(argv[1]) == "scalar-rung") {
        return run_scalar_rung_child();
    }
    const bool all = run(test_seeded_secrets_span_only()) &
                     run(test_payload_store_no_plaintext()) &
                     run(test_fail_closed_gates()) &
                     run(test_clean_fp_rate_and_export()) &
                     run(test_dispatch_attestation());
    if (!all || g_failed != 0) {
        std::cerr << "[FAIL] failed checks=" << g_failed << "\n";
        return 1;
    }
    std::cout << "[PASS] test_workspace_secrets\n";
    return 0;
}
