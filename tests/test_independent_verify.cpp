/* Independent receipt verifier tests (Wave 6, producer != judge).
 *
 * - a self-consistent receipt verifies against its declared or external sha
 * - a mutated payload is TAMPERED with expected and actual sha both shown
 * - a receipt with no digest is MISSING, not a pass
 * - a chain break is CHAIN_BROKEN naming the 0-based index and stops the walk
 * - producer == judge is refused with RED:PRODUCER_IS_JUDGE
 * - an empty judge identity is refused as NODATA:judge-identity-missing,
 *   never skipped and never a pass (receipt, chain and ledger paths)
 * - malformed / oversized JSONL lines are typed NODATA, never a crash
 * - replay is deterministic and canonical framing is unambiguous
 * - a signed 3-line ledger verifies; a corrupted MAC makes its line TAMPERED
 *   and invalidates the rest of the chain
 * - a replayed or reordered Lamport sequence is refused with both sequences,
 *   and the guard-off negative control accepts it (proving the guard is real)
 * - a broken prev link is RED:replay-prev-sha-mismatch naming both hashes
 * - a truncated line is typed NODATA and does not poison the following line
 */

#include "cyber/auth_sign.hpp"
#include "cyber/core.hpp"
#include "cyber/independent_verify.hpp"

#include "scratch_root.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <optional>
#include <string>
#include <sys/stat.h>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using cyber::metrology::ReceiptEnvelope;
using cyber::metrology::VerifyOptions;
using cyber::metrology::VerifyOutcome;
using cyber::metrology::VerifyReport;

namespace {

test_support::ScratchRoot g_scratch;

int g_failed = 0;

std::vector<std::pair<std::string, VerifyReport>> g_rows;

#define CHECK(cond, msg)                                                                \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)      \
                      << "\n";                                                          \
            ++g_failed;                                                                 \
            return false;                                                               \
        }                                                                               \
    } while (0)

void record(const std::string& label, const VerifyReport& rep) {
    g_rows.emplace_back(label, rep);
}

void record_all(const std::string& label, const std::vector<VerifyReport>& reps) {
    for (std::size_t i = 0; i < reps.size(); ++i) {
        record(label + "#" + std::to_string(i), reps[i]);
    }
}

std::string short_sha(const std::string& sha) {
    return sha.size() <= 12 ? sha : sha.substr(0, 12);
}

fs::path scratch_dir() {
    return g_scratch.path();
}

ReceiptEnvelope make_receipt(const std::string& id,
                             const std::string& producer,
                             const std::string& payload,
                             const std::string& chain_parent = {}) {
    ReceiptEnvelope r;
    r.id = id;
    r.producer = producer;
    r.payload = payload;
    r.chain_parent = chain_parent;
    r.sha256 = cyber::metrology::receipt_sha256(r);
    return r;
}

std::vector<ReceiptEnvelope> make_chain(std::size_t n) {
    std::vector<ReceiptEnvelope> chain;
    chain.reserve(n);
    std::string parent;
    for (std::size_t i = 0; i < n; ++i) {
        ReceiptEnvelope r = make_receipt("r" + std::to_string(i),
                                         "producer-" + std::to_string(i),
                                         "payload-" + std::to_string(i), parent);
        parent = r.sha256;
        chain.push_back(std::move(r));
    }
    return chain;
}

VerifyOptions judge_opts(const std::string& identity) {
    VerifyOptions o;
    o.judge_identity = identity;
    return o;
}

/* A report is GREEN only when it is an actual pass.  Every refusal must be
 * non-GREEN by construction, so the predicate is shared by the negative tests. */
bool is_green(const VerifyReport& rep) {
    return rep.outcome == VerifyOutcome::Valid || rep.detail == "VALID" ||
           rep.detail.find("GREEN") != std::string::npos;
}

std::string jstr(const std::string& s) {
    std::string out = "\"";
    for (const char c : s) {
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n";  break;
        case '\r': out += "\\r";  break;
        case '\t': out += "\\t";  break;
        default:
            if (static_cast<unsigned char>(c) < 0x20u) {
                char buf[8];
                std::snprintf(buf, sizeof buf, "\\u%04x",
                              static_cast<unsigned>(static_cast<unsigned char>(c)));
                out += buf;
            } else {
                out.push_back(c);
            }
        }
    }
    out += '"';
    return out;
}

std::string to_line(const ReceiptEnvelope& r) {
    return "{\"id\":" + jstr(r.id) + ",\"producer\":" + jstr(r.producer) +
           ",\"payload\":" + jstr(r.payload) + ",\"sha256\":" + jstr(r.sha256) +
           ",\"chain_parent\":" + jstr(r.chain_parent) + "}";
}

bool same_report(const VerifyReport& a, const VerifyReport& b) {
    return a.outcome == b.outcome && a.detail == b.detail &&
           a.expected_sha == b.expected_sha && a.actual_sha == b.actual_sha &&
           a.sha256 == b.sha256;
}

bool same_reports(const std::vector<VerifyReport>& a,
                  const std::vector<VerifyReport>& b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (!same_report(a[i], b[i])) return false;
    }
    return true;
}

/* ------------------------------------------------------------------------- */

bool test_valid_receipt() {
    const ReceiptEnvelope r = make_receipt(
        "r-valid", "producer-a", "{\"answer\":42,\"unit\":\"ms\"}");
    VerifyOptions opts;
    opts.judge_identity = "judge-z";

    const VerifyReport declared = cyber::metrology::replay_receipt(r, r.sha256, opts);
    record("valid receipt (declared sha)", declared);
    CHECK(declared.outcome == VerifyOutcome::Valid, "expected Valid");
    CHECK(declared.expected_sha == r.sha256, "expected sha is the declared sha");
    CHECK(declared.actual_sha == r.sha256, "recomputed sha equals declared sha");
    CHECK(declared.detail == "VALID", "detail is VALID");

    const std::string external = cyber::metrology::receipt_sha256(r);
    const VerifyReport by_external = cyber::metrology::replay_receipt(r, external, opts);
    record("valid receipt (external sha)", by_external);
    CHECK(by_external.outcome == VerifyOutcome::Valid, "external expectation Valid");

    /* Empty expected_sha falls back to the receipt's own declaration. */
    const VerifyReport fallback = cyber::metrology::replay_receipt(r, "", opts);
    CHECK(fallback.outcome == VerifyOutcome::Valid, "empty expectation falls back");
    return true;
}

bool test_tampered_payload() {
    ReceiptEnvelope r = make_receipt("r-tamper", "producer-a", "amount=100");
    const std::string original_sha = r.sha256;

    r.payload = "amount=900";
    const VerifyReport rep =
        cyber::metrology::replay_receipt(r, original_sha, judge_opts("judge-z"));
    record("tampered payload", rep);

    CHECK(rep.outcome == VerifyOutcome::Tampered, "expected Tampered");
    CHECK(rep.expected_sha == original_sha, "expected sha is the pre-mutation sha");
    CHECK(rep.actual_sha == cyber::metrology::receipt_sha256(r),
          "actual sha is recomputed from the mutated payload");
    CHECK(rep.actual_sha != rep.expected_sha, "expected != actual");
    CHECK(rep.detail == "RED:PAYLOAD_MUTATED", "typed RED:PAYLOAD_MUTATED");

    /* The payload matches an external expectation but the declaration lies. */
    ReceiptEnvelope d = make_receipt("r-declared", "producer-a", "x");
    d.sha256 = "0000000000000000000000000000000000000000000000000000000000000000";
    const VerifyReport mismatch = cyber::metrology::replay_receipt(
        d, cyber::metrology::receipt_sha256(d), judge_opts("judge-z"));
    record("tampered declaration", mismatch);
    CHECK(mismatch.outcome == VerifyOutcome::Tampered, "declared mismatch is Tampered");
    CHECK(mismatch.detail == "RED:DECLARED_SHA_MISMATCH", "typed RED:DECLARED_SHA_MISMATCH");
    return true;
}

bool test_missing_receipt() {
    ReceiptEnvelope r;
    r.id = "r-missing";
    r.producer = "producer-a";
    r.payload = "no digest was ever minted";

    const VerifyReport rep =
        cyber::metrology::replay_receipt(r, "", judge_opts("judge-z"));
    record("missing receipt", rep);

    CHECK(rep.outcome == VerifyOutcome::Missing, "expected Missing");
    CHECK(rep.expected_sha.empty(), "no expected sha");
    CHECK(rep.detail == "MISSING:no-sha256", "typed MISSING:no-sha256");
    return true;
}

bool test_broken_chain() {
    std::vector<ReceiptEnvelope> chain = make_chain(4);

    const std::vector<VerifyReport> good =
        cyber::metrology::replay_chain(chain, judge_opts("judge-z"));
    record_all("valid chain", good);
    CHECK(good.size() == chain.size(), "every receipt verified");
    for (const VerifyReport& rep : good) {
        CHECK(rep.outcome == VerifyOutcome::Valid, "valid chain item is Valid");
    }

    /* Self-consistent receipt whose parent points somewhere else: the receipt
     * itself verifies, but the link does not. */
    chain[2].chain_parent = cyber::core::sha256_hex("not-the-prior-receipt");
    chain[2].sha256 = cyber::metrology::receipt_sha256(chain[2]);

    const std::vector<VerifyReport> broken =
        cyber::metrology::replay_chain(chain, judge_opts("judge-z"));
    record_all("broken chain", broken);
    CHECK(broken.size() == 3, "walk stops at the break");
    CHECK(broken[0].outcome == VerifyOutcome::Valid, "index 0 Valid");
    CHECK(broken[1].outcome == VerifyOutcome::Valid, "index 1 Valid");
    CHECK(broken[2].outcome == VerifyOutcome::ChainBroken, "index 2 ChainBroken");
    CHECK(broken[2].detail.find("index=2") != std::string::npos, "names index 2");
    CHECK(broken[2].expected_sha == chain[1].sha256, "expected parent is prior sha");
    CHECK(broken[2].actual_sha == chain[2].chain_parent, "actual parent is receipt's");

    VerifyOptions relaxed = judge_opts("judge-z");
    relaxed.require_chain = false;
    const std::vector<VerifyReport> no_chain =
        cyber::metrology::replay_chain(chain, relaxed);
    record_all("chain unchecked", no_chain);
    CHECK(no_chain.size() == chain.size(), "require_chain=false walks the whole chain");
    for (const VerifyReport& rep : no_chain) {
        CHECK(rep.outcome == VerifyOutcome::Valid, "unchecked chain item is Valid");
    }

    /* A mutated payload inside a chain stops the walk as Tampered. */
    std::vector<ReceiptEnvelope> tampered = make_chain(3);
    tampered[1].payload += "-mutated";
    const std::vector<VerifyReport> tampered_reports =
        cyber::metrology::replay_chain(tampered, judge_opts("judge-z"));
    record_all("tampered chain", tampered_reports);
    CHECK(tampered_reports.size() == 2, "tampered chain stops at index 1");
    CHECK(tampered_reports[0].outcome == VerifyOutcome::Valid, "index 0 Valid");
    CHECK(tampered_reports[1].outcome == VerifyOutcome::Tampered, "index 1 Tampered");

    const std::vector<VerifyReport> empty = cyber::metrology::replay_chain({}, {});
    record("empty chain", empty.front());
    CHECK(empty.size() == 1, "empty chain yields one report");
    CHECK(empty[0].outcome == VerifyOutcome::NoData, "empty chain is NoData");
    CHECK(empty[0].detail == "NODATA:empty-chain", "typed NODATA:empty-chain");
    return true;
}

bool test_producer_is_judge() {
    const ReceiptEnvelope r = make_receipt("r-self", "judge-a", "graded my own work");
    VerifyOptions opts;
    opts.judge_identity = "judge-a";

    const VerifyReport rep = cyber::metrology::replay_receipt(r, r.sha256, opts);
    record("producer == judge", rep);
    CHECK(rep.outcome == VerifyOutcome::Tampered, "self-grading is refused");
    CHECK(rep.detail.find("RED:PRODUCER_IS_JUDGE") != std::string::npos,
          "typed RED:PRODUCER_IS_JUDGE");
    CHECK(!is_green(rep), "self-grading can never be GREEN");

    /* Same receipt from a different producer is fine. */
    VerifyOptions other;
    other.judge_identity = "judge-b";
    const VerifyReport ok = cyber::metrology::replay_receipt(r, r.sha256, other);
    CHECK(ok.outcome == VerifyOutcome::Valid, "different judge accepts");
    return true;
}

/* Mandatory judge identity: an empty identity is a typed refusal, never a
 * silent skip and never a pass.  Non-vacuous: removing the guard makes the
 * otherwise valid receipt report Valid and the CHECK fails. */
bool test_judge_identity_required() {
    const ReceiptEnvelope r = make_receipt("r-id", "producer-a", "valid payload");

    const VerifyReport empty_identity = cyber::metrology::replay_receipt(r, r.sha256, {});
    record("empty judge identity", empty_identity);
    CHECK(empty_identity.outcome == VerifyOutcome::NoData, "empty identity is NoData");
    CHECK(empty_identity.detail == "NODATA:judge-identity-missing",
          "typed NODATA:judge-identity-missing");
    CHECK(!is_green(empty_identity), "empty identity can never be GREEN");
    return true;
}

/* The ledger and chain paths must carry the same mandatory identity: the
 * default refuses every well-formed line, a supplied judge verifies it.  Not
 * threading the options makes the judge case NoData and fails the CHECK. */
bool test_judge_identity_required_ledger() {
    const ReceiptEnvelope good =
        make_receipt("r-ledger", "producer-a", "ledger payload");
    const fs::path ledger = scratch_dir() /
        ("iverify_judge_" + std::to_string(cyber::core::now_ns()) + ".jsonl");
    {
        std::ofstream f(ledger, std::ios::binary | std::ios::trunc);
        CHECK(static_cast<bool>(f), "open judge scratch ledger");
        f << to_line(good) << "\n";
    }
    std::vector<VerifyReport> refused;
    std::string refused_err;
    CHECK(cyber::metrology::verify_ledger_file(ledger.string(), &refused, &refused_err),
          "ledger is readable");
    CHECK(refused.size() == 1, "one report for one line");
    record("ledger without judge", refused[0]);
    CHECK(refused[0].outcome == VerifyOutcome::NoData, "ledger line is NoData");
    CHECK(refused[0].detail.find("NODATA:judge-identity-missing") != std::string::npos,
          "ledger line names the missing identity");
    CHECK(!is_green(refused[0]), "ledger refusal can never be GREEN");

    std::vector<VerifyReport> verified;
    std::string verified_err;
    CHECK(cyber::metrology::verify_ledger_file(ledger.string(), &verified, &verified_err,
                                               judge_opts("judge-z")),
          "ledger is readable with a judge");
    CHECK(verified.size() == 1, "one report for one line with a judge");
    CHECK(verified[0].outcome == VerifyOutcome::Valid,
          "ledger line verifies with a judge");

    std::error_code ec;
    fs::remove(ledger, ec);

    /* The chain path refuses at index 0 instead of walking Valid items. */
    const std::vector<ReceiptEnvelope> chain = make_chain(3);
    const std::vector<VerifyReport> chain_reports =
        cyber::metrology::replay_chain(chain, {});
    record_all("chain without judge", chain_reports);
    CHECK(chain_reports.size() == 1, "chain stops at the first refusal");
    CHECK(chain_reports[0].outcome == VerifyOutcome::NoData, "chain item is NoData");
    CHECK(chain_reports[0].detail.find("judge-identity-missing") != std::string::npos,
          "chain item names the missing identity");
    CHECK(!is_green(chain_reports[0]), "chain refusal can never be GREEN");
    return true;
}

bool test_malformed_jsonl() {
    const ReceiptEnvelope good1 = make_receipt(
        "r1", "producer-a", "line one\n{\"nested\":\"quote \\\" and tab\\t\"}");
    const ReceiptEnvelope good2 = make_receipt("r2", "producer-b", "second", good1.sha256);

    const fs::path ledger = scratch_dir() /
        ("iverify_" + std::to_string(cyber::core::now_ns()) + ".jsonl");
    {
        std::ofstream f(ledger, std::ios::binary | std::ios::trunc);
        CHECK(static_cast<bool>(f), "open scratch ledger");
        f << to_line(good1) << "\n";
        f << "{\"id\":\"bad\",\"producer\":\"p\",\"payload\":\n";        /* truncated */
        f << "{\"id\":\"r\",\"producer\":\"p\",\"payload\":\"x\",\"sha256\":123}\n";
        f << "{\"producer\":\"p\",\"payload\":\"x\",\"sha256\":\"abc\"}\n";
        f << std::string(cyber::metrology::kMaxLedgerLineBytes + 8, 'a') << "\n";
        f << to_line(good2) << "\n";
    }

    std::vector<VerifyReport> reports;
    std::string err;
    CHECK(cyber::metrology::verify_ledger_file(ledger.string(), &reports, &err,
                                               judge_opts("judge-z")),
          "ledger is readable");
    CHECK(err.empty(), "no error on a readable ledger");
    record_all("jsonl", reports);
    CHECK(reports.size() == 6, "one report per non-empty line");
    CHECK(reports[0].outcome == VerifyOutcome::Valid, "line 1 is a valid receipt");
    CHECK(reports[1].outcome == VerifyOutcome::NoData, "line 2 malformed is NoData");
    CHECK(reports[1].detail.find("malformed-jsonl:line=2") != std::string::npos,
          "line 2 is named");
    CHECK(reports[2].outcome == VerifyOutcome::NoData, "line 3 non-string is NoData");
    CHECK(reports[2].detail.find("non-string-value:sha256") != std::string::npos,
          "line 3 names the offending field");
    CHECK(reports[3].outcome == VerifyOutcome::NoData, "line 4 missing id is NoData");
    CHECK(reports[3].detail.find("missing-field:id:line=4") != std::string::npos,
          "line 4 is named");
    CHECK(reports[4].outcome == VerifyOutcome::NoData, "line 5 oversized is NoData");
    CHECK(reports[4].detail.find("line-too-long:line=5") != std::string::npos,
          "line 5 is named as too long");
    CHECK(reports[5].outcome == VerifyOutcome::Valid, "line 6 is a valid receipt");

    /* A missing file is a typed false, never an exception. */
    std::vector<VerifyReport> absent;
    std::string absent_err;
    const fs::path nowhere = scratch_dir() / "iverify_does_not_exist.jsonl";
    CHECK(!cyber::metrology::verify_ledger_file(nowhere.string(), &absent, &absent_err,
                                                judge_opts("judge-z")),
          "missing file returns false");
    CHECK(absent.empty(), "missing file clears the output");
    CHECK(absent_err.find("NODATA:open-failed") != std::string::npos,
          "typed NODATA:open-failed");

    /* File replay is deterministic. */
    std::vector<VerifyReport> again;
    std::string err2;
    CHECK(cyber::metrology::verify_ledger_file(ledger.string(), &again, &err2,
                                               judge_opts("judge-z")),
          "ledger reread");
    CHECK(same_reports(reports, again), "file replay is deterministic");

    std::error_code ec;
    fs::remove(ledger, ec);
    return true;
}

bool test_determinism() {
    const std::vector<ReceiptEnvelope> chain = make_chain(5);
    const std::vector<VerifyReport> first =
        cyber::metrology::replay_chain(chain, judge_opts("judge-z"));
    const std::vector<VerifyReport> second =
        cyber::metrology::replay_chain(chain, judge_opts("judge-z"));
    CHECK(same_reports(first, second), "replay_chain is deterministic");

    const ReceiptEnvelope r = make_receipt("r-det", "producer-a", "stable payload");
    CHECK(cyber::metrology::receipt_sha256(r) == cyber::metrology::receipt_sha256(r),
          "receipt_sha256 is deterministic");
    CHECK(cyber::metrology::canonical_receipt_bytes(r) ==
              cyber::metrology::canonical_receipt_bytes(r),
          "canonical bytes are deterministic");

    /* Length framing: a shifted field boundary cannot collide. */
    ReceiptEnvelope a;
    a.id = "ab";
    a.producer = "c";
    ReceiptEnvelope b;
    b.id = "a";
    b.producer = "bc";
    CHECK(cyber::metrology::canonical_receipt_bytes(a) !=
              cyber::metrology::canonical_receipt_bytes(b),
          "shifted field boundaries hash differently");
    CHECK(cyber::metrology::receipt_sha256(a) != cyber::metrology::receipt_sha256(b),
          "shifted field boundaries have distinct shas");

    record("determinism", first.front());
    return true;
}

/* ------------------------------------------------------------------------- */
/* Signed JSONL ledger: HMAC + cross-line Lamport / prev-receipt guards       */
/* ------------------------------------------------------------------------- */

using ScratchRoot = test_support::ScratchRoot;

/* Operator key custody for the ledger tests: a 0600 file outside the tree,
 * selected through the same environment variable the signer reads. */
struct KeyEnv {
    std::string old;
    bool had = false;
    explicit KeyEnv(const fs::path& p) {
        if (const char* prior = std::getenv("CYBER_OPERATOR_KEY_FILE")) {
            old = prior;
            had = true;
        }
        ::setenv("CYBER_OPERATOR_KEY_FILE", p.c_str(), 1);
    }
    ~KeyEnv() {
        if (had) {
            ::setenv("CYBER_OPERATOR_KEY_FILE", old.c_str(), 1);
        } else {
            ::unsetenv("CYBER_OPERATOR_KEY_FILE");
        }
    }
    KeyEnv(const KeyEnv&) = delete;
    KeyEnv& operator=(const KeyEnv&) = delete;
};

bool write_key(const fs::path& path, char material) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f << std::string(32, material);
    f.close();
    return ::chmod(path.c_str(), 0600) == 0;
}

struct SignedReceipt {
    ReceiptEnvelope receipt;
    cyber::auth::SignedEnvelope sig;
};

std::optional<SignedReceipt> make_signed(const std::string& id,
                                        const std::string& producer,
                                        const std::string& payload,
                                        uint64_t seq,
                                        const std::string& parent) {
    SignedReceipt out;
    out.receipt.id = id;
    out.receipt.producer = producer;
    out.receipt.payload = payload;
    out.receipt.chain_parent = parent;
    out.receipt.sha256 = cyber::metrology::receipt_sha256(out.receipt);
    const auto sig = cyber::auth::sign_envelope(
        cyber::metrology::canonical_receipt_bytes(out.receipt), seq);
    if (!sig) return std::nullopt;
    out.sig = *sig;
    return out;
}

std::string signed_line(const ReceiptEnvelope& r, const cyber::auth::SignedEnvelope& sig) {
    return "{\"id\":" + jstr(r.id) + ",\"producer\":" + jstr(r.producer) +
           ",\"payload\":" + jstr(r.payload) + ",\"sha256\":" + jstr(r.sha256) +
           ",\"chain_parent\":" + jstr(r.chain_parent) +
           ",\"key_id\":" + jstr(sig.key_id) +
           ",\"hw_fingerprint\":" + jstr(sig.hw_fingerprint) +
           ",\"hmac_sha256_hex\":" + jstr(sig.hmac_sha256_hex) +
           ",\"lamport_seq\":\"" + std::to_string(sig.lamport_seq) + "\"}";
}

bool write_ledger(const fs::path& path, const std::vector<std::string>& lines) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    for (const std::string& line : lines) f << line << "\n";
    return static_cast<bool>(f);
}

std::vector<VerifyReport> read_ledger(const fs::path& path, const VerifyOptions& opts) {
    std::vector<VerifyReport> reports;
    std::string err;
    cyber::metrology::verify_ledger_file(path.string(), &reports, &err, opts);
    return reports;
}

std::string flip_hex(const std::string& hex, std::size_t index) {
    std::string out = hex;
    if (index < out.size()) out[index] = (out[index] == '0') ? '1' : '0';
    return out;
}

bool contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

bool test_signed_ledger_valid() {
    ScratchRoot root;
    const fs::path key = root.path() / "operator.key";
    CHECK(write_key(key, 'K'), "write operator key");
    const KeyEnv env(key);

    const auto r1 = make_signed("r1", "producer-a", "one", 1, "");
    CHECK(r1.has_value(), "sign r1");
    if (!r1) return false;
    const auto r2 = make_signed("r2", "producer-b", "two", 2, r1->receipt.sha256);
    CHECK(r2.has_value(), "sign r2");
    if (!r2) return false;
    const auto r3 = make_signed("r3", "producer-c", "three", 3, r2->receipt.sha256);
    CHECK(r3.has_value(), "sign r3");
    if (!r3) return false;

    const fs::path ledger = root.path() / "chain.jsonl";
    CHECK(write_ledger(ledger, {signed_line(r1->receipt, r1->sig),
                                signed_line(r2->receipt, r2->sig),
                                signed_line(r3->receipt, r3->sig)}),
          "write the 3-line signed ledger");
    const std::vector<VerifyReport> reports = read_ledger(ledger, judge_opts("judge-z"));
    record_all("signed ledger", reports);
    CHECK(reports.size() == 3, "three lines yield three reports");
    for (const VerifyReport& rep : reports) {
        CHECK(rep.outcome == VerifyOutcome::Valid, "every signed chain line is Valid");
        CHECK(contains(rep.detail, "HMAC_VERIFIED"), "every line is HMAC-verified");
    }
    return true;
}

bool test_mac_tamper_invalidates_chain() {
    ScratchRoot root;
    const fs::path key = root.path() / "operator.key";
    CHECK(write_key(key, 'M'), "write operator key");
    const KeyEnv env(key);

    const auto r1 = make_signed("r1", "producer-a", "one", 1, "");
    const auto r2 = make_signed("r2", "producer-b", "two", 2,
                               r1 ? r1->receipt.sha256 : "");
    const auto r3 = make_signed("r3", "producer-c", "three", 3,
                               r2 ? r2->receipt.sha256 : "");
    CHECK(r1 && r2 && r3, "sign three receipts");
    if (!r1 || !r2 || !r3) return false;

    SignedReceipt corrupted = *r2;
    corrupted.sig.hmac_sha256_hex = flip_hex(corrupted.sig.hmac_sha256_hex, 3);
    CHECK(corrupted.sig.hmac_sha256_hex != r2->sig.hmac_sha256_hex, "MAC digit changed");

    const fs::path ledger = root.path() / "tampered.jsonl";
    CHECK(write_ledger(ledger, {signed_line(r1->receipt, r1->sig),
                                signed_line(corrupted.receipt, corrupted.sig),
                                signed_line(r3->receipt, r3->sig)}),
          "write the ledger with one corrupted MAC");
    const std::vector<VerifyReport> reports = read_ledger(ledger, judge_opts("judge-z"));
    record_all("mac tampered ledger", reports);
    CHECK(reports.size() == 3, "one report per line");
    CHECK(reports[0].outcome == VerifyOutcome::Valid, "line 1 is untouched");
    CHECK(reports[1].outcome == VerifyOutcome::Tampered, "line 2 MAC corruption is TAMPERED");
    CHECK(contains(reports[1].detail, "RED:HMAC_TAMPERED"), "line 2 names the MAC tamper");
    CHECK(reports[2].outcome == VerifyOutcome::ChainBroken,
          "line 3 is ChainBroken: the MAC is part of the accepted chain identity");
    CHECK(contains(reports[2].detail, "RED:replay-prior-line-invalid:line=2"),
          "line 3 names the invalidated line");
    return true;
}

bool test_prev_link_mismatch() {
    ScratchRoot root;
    const fs::path key = root.path() / "operator.key";
    CHECK(write_key(key, 'P'), "write operator key");
    const KeyEnv env(key);

    const auto r1 = make_signed("r1", "producer-a", "one", 10, "");
    CHECK(r1.has_value(), "sign r1");
    if (!r1) return false;
    const std::string bogus = cyber::core::sha256_hex("not-the-prior-receipt");
    const auto r2 = make_signed("r2", "producer-b", "two", 11, bogus);
    CHECK(r2.has_value(), "sign r2 against a foreign parent");
    if (!r2) return false;

    const fs::path ledger = root.path() / "prev.jsonl";
    CHECK(write_ledger(ledger, {signed_line(r1->receipt, r1->sig),
                                signed_line(r2->receipt, r2->sig)}),
          "write the ledger with a broken prev link");
    const std::vector<VerifyReport> reports = read_ledger(ledger, judge_opts("judge-z"));
    record_all("prev link mismatch", reports);
    CHECK(reports.size() == 2, "two reports");
    CHECK(reports[0].outcome == VerifyOutcome::Valid, "line 1 is Valid");
    CHECK(reports[1].outcome == VerifyOutcome::ChainBroken, "line 2 is ChainBroken");
    CHECK(contains(reports[1].detail, "RED:replay-prev-sha-mismatch"),
          "line 2 names the prev mismatch");
    CHECK(contains(reports[1].detail, r1->receipt.sha256), "detail names the expected hash");
    CHECK(contains(reports[1].detail, bogus), "detail names the actual hash");
    CHECK(reports[1].expected_sha == r1->receipt.sha256, "expected_sha is the prior hash");
    CHECK(reports[1].actual_sha == bogus, "actual_sha is the declared parent");
    return true;
}

bool test_lamport_replay_guard() {
    ScratchRoot root;
    const fs::path key = root.path() / "operator.key";
    CHECK(write_key(key, 'L'), "write operator key");
    const KeyEnv env(key);

    /* Written in the order high, higher, lower: the parent links are honest
     * for that order, so only the Lamport guard can refuse line 3. */
    const auto r1 = make_signed("r1", "producer-a", "one", 10, "");
    CHECK(r1.has_value(), "sign r1");
    if (!r1) return false;
    const auto r3 = make_signed("r3", "producer-c", "three", 30, r1->receipt.sha256);
    CHECK(r3.has_value(), "sign r3");
    if (!r3) return false;
    const auto r2 = make_signed("r2", "producer-b", "two", 20, r3->receipt.sha256);
    CHECK(r2.has_value(), "sign r2");
    if (!r2) return false;

    const fs::path ledger = root.path() / "reordered.jsonl";
    CHECK(write_ledger(ledger, {signed_line(r1->receipt, r1->sig),
                                signed_line(r3->receipt, r3->sig),
                                signed_line(r2->receipt, r2->sig)}),
          "write the reordered ledger");

    const std::vector<VerifyReport> guarded = read_ledger(ledger, judge_opts("judge-z"));
    record_all("reordered ledger (guard on)", guarded);
    CHECK(guarded.size() == 3, "three reports");
    CHECK(guarded[0].outcome == VerifyOutcome::Valid, "line 1 is Valid");
    CHECK(guarded[1].outcome == VerifyOutcome::Valid, "line 2 is Valid");
    CHECK(guarded[2].outcome == VerifyOutcome::Tampered, "line 3 replay is refused");
    CHECK(contains(guarded[2].detail, "RED:replay-non-monotonic-lamport:prev=30:current=20"),
          "line 3 names both Lamport sequences");

    /* Negative control: with the guard disabled the same ledger wrongly
     * verifies, which proves the guard (not something else) is load-bearing. */
    VerifyOptions unguarded = judge_opts("judge-z");
    unguarded.require_lamport_monotonic = false;
    const std::vector<VerifyReport> relaxed = read_ledger(ledger, unguarded);
    record_all("reordered ledger (guard off)", relaxed);
    CHECK(relaxed.size() == 3, "three reports without the guard");
    for (const VerifyReport& rep : relaxed) {
        CHECK(rep.outcome == VerifyOutcome::Valid,
              "without the Lamport guard the reordered ledger wrongly verifies");
    }

    /* An exact duplicate is replay, not idempotence. */
    const fs::path duplicate = root.path() / "duplicate.jsonl";
    CHECK(write_ledger(duplicate, {signed_line(r1->receipt, r1->sig),
                                    signed_line(r1->receipt, r1->sig)}),
          "write a duplicated line");
    const std::vector<VerifyReport> dup = read_ledger(duplicate, judge_opts("judge-z"));
    record_all("duplicate ledger", dup);
    CHECK(dup.size() == 2, "two reports");
    CHECK(dup[0].outcome == VerifyOutcome::Valid, "first copy is Valid");
    CHECK(dup[1].outcome == VerifyOutcome::Tampered, "second copy is refused");
    CHECK(contains(dup[1].detail, "RED:replay-duplicate-lamport:seq=10"),
          "second copy is named as a duplicate");
    return true;
}

bool test_truncated_line_nodata() {
    ScratchRoot root;
    const fs::path key = root.path() / "operator.key";
    CHECK(write_key(key, 'T'), "write operator key");
    const KeyEnv env(key);

    const auto r1 = make_signed("r1", "producer-a", "one", 5, "");
    const auto r2 = make_signed("r2", "producer-b", "two", 6, "");
    CHECK(r1 && r2, "sign two receipts");
    if (!r1 || !r2) return false;

    const std::string full = signed_line(r1->receipt, r1->sig);
    const std::string truncated = full.substr(0, full.size() / 2);
    const fs::path ledger = root.path() / "truncated.jsonl";
    CHECK(write_ledger(ledger, {truncated, signed_line(r2->receipt, r2->sig)}),
          "write a truncated line followed by a good one");
    const std::vector<VerifyReport> reports = read_ledger(ledger, judge_opts("judge-z"));
    record_all("truncated ledger", reports);
    CHECK(reports.size() == 2, "two reports");
    CHECK(reports[0].outcome == VerifyOutcome::NoData, "truncated line is typed NODATA");
    CHECK(contains(reports[0].detail, "NODATA:malformed-jsonl:line=1"),
          "truncated line is named");
    CHECK(reports[1].outcome == VerifyOutcome::Valid,
          "a typed NODATA line does not poison the next line");
    return true;
}

/* ------------------------------------------------------------------------- */
/* 20-receipt Lamport-chained ledger: identical replay, exact-index tamper    */
/* rejection, non-monotonic refusal and visible gaps.                         */
/* ------------------------------------------------------------------------- */

constexpr std::size_t kLedgerDepth = 20;

bool make_signed_chain(std::size_t n, std::vector<SignedReceipt>& out) {
    out.clear();
    out.reserve(n);
    std::string parent;
    for (std::size_t i = 0; i < n; ++i) {
        auto r = make_signed("r" + std::to_string(i), "producer-" + std::to_string(i),
                             "payload-" + std::to_string(i), i + 1, parent);
        if (!r) return false;
        parent = r->receipt.sha256;
        out.push_back(std::move(*r));
    }
    return true;
}

std::vector<std::string> lines_of(const std::vector<SignedReceipt>& chain) {
    std::vector<std::string> lines;
    lines.reserve(chain.size());
    for (const auto& item : chain) lines.push_back(signed_line(item.receipt, item.sig));
    return lines;
}

/* Re-seal a receipt after a structural edit so only the intended guard (the
 * parent link or the Lamport order) can refuse it. */
bool resign(SignedReceipt& item, uint64_t seq) {
    item.receipt.sha256 = cyber::metrology::receipt_sha256(item.receipt);
    const auto sig =
        cyber::auth::sign_envelope(cyber::metrology::canonical_receipt_bytes(item.receipt), seq);
    if (!sig) return false;
    item.sig = *sig;
    return true;
}

bool test_lamport_chain_replay_20() {
    ScratchRoot root;
    const fs::path key = root.path() / "operator.key";
    CHECK(write_key(key, 'C'), "write operator key");
    const KeyEnv env(key);

    std::vector<SignedReceipt> chain;
    CHECK(make_signed_chain(kLedgerDepth, chain), "build 20 signed receipts");
    const fs::path ledger = root.path() / "chain20.jsonl";
    CHECK(write_ledger(ledger, lines_of(chain)), "write the 20-line ledger");

    const std::vector<VerifyReport> first = read_ledger(ledger, judge_opts("judge-z"));
    record_all("chain20 replay", first);
    CHECK(first.size() == kLedgerDepth, "20 lines yield 20 verdicts");
    for (const VerifyReport& rep : first) {
        CHECK(rep.outcome == VerifyOutcome::Valid, "every line is Valid");
        CHECK(contains(rep.detail, "HMAC_VERIFIED"), "every line is HMAC-verified");
    }
    const std::string head = chain.back().receipt.sha256;
    CHECK(first.back().sha256 == head, "head SHA is the last receipt's SHA");

    /* Replay reproduces the identical verdict chain and the identical head. */
    const std::vector<VerifyReport> second = read_ledger(ledger, judge_opts("judge-z"));
    CHECK(same_reports(first, second), "ledger replay is byte-identical");
    CHECK(second.back().sha256 == head, "replayed head SHA is identical");

    /* The same chain through replay_chain() agrees on every verdict and head. */
    std::vector<ReceiptEnvelope> envelopes;
    for (const auto& item : chain) envelopes.push_back(item.receipt);
    const std::vector<VerifyReport> chain_first =
        cyber::metrology::replay_chain(envelopes, judge_opts("judge-z"));
    const std::vector<VerifyReport> chain_second =
        cyber::metrology::replay_chain(envelopes, judge_opts("judge-z"));
    CHECK(chain_first.size() == kLedgerDepth, "replay_chain walks all 20");
    for (const VerifyReport& rep : chain_first) {
        CHECK(rep.outcome == VerifyOutcome::Valid, "replay_chain item is Valid");
    }
    CHECK(chain_first.back().sha256 == head, "replay_chain head matches the ledger head");
    CHECK(same_reports(chain_first, chain_second), "replay_chain is deterministic");
    return true;
}

bool test_chain_payload_bitflip_exact_index() {
    ScratchRoot root;
    const fs::path key = root.path() / "operator.key";
    CHECK(write_key(key, 'B'), "write operator key");
    const KeyEnv env(key);

    std::vector<SignedReceipt> chain;
    CHECK(make_signed_chain(kLedgerDepth, chain), "build 20 signed receipts");
    const std::size_t target = 7;
    chain[target].receipt.payload[0] =
        static_cast<char>(chain[target].receipt.payload[0] ^ 0x01);
    const fs::path ledger = root.path() / "payload_flip.jsonl";
    CHECK(write_ledger(ledger, lines_of(chain)), "write the tampered ledger");

    const std::vector<VerifyReport> reports = read_ledger(ledger, judge_opts("judge-z"));
    record_all("payload bitflip", reports);
    CHECK(reports.size() == kLedgerDepth, "every line is reported");
    CHECK(reports[target].outcome == VerifyOutcome::Tampered, "flipped receipt is TAMPERED");
    CHECK(reports[target + 1].outcome == VerifyOutcome::ChainBroken,
          "the line after the flip is CHAIN_BROKEN");
    CHECK(contains(reports[target].detail, "line=" + std::to_string(target + 1)),
          "the refusal names the exact line");
    CHECK(!is_green(reports[target]), "a 1-bit payload flip can never be GREEN");

    /* Envelope path: the same flip is Tampered at the same 0-based index. */
    std::vector<ReceiptEnvelope> envelopes;
    for (const auto& item : chain) envelopes.push_back(item.receipt);
    const std::vector<VerifyReport> chain_reports =
        cyber::metrology::replay_chain(envelopes, judge_opts("judge-z"));
    CHECK(chain_reports.size() == target + 1, "replay_chain stops at the same index");
    CHECK(chain_reports[target].outcome == VerifyOutcome::Tampered,
          "replay_chain names the same tamper");
    return true;
}

bool test_chain_prev_sha_bitflip_exact_index() {
    ScratchRoot root;
    const fs::path key = root.path() / "operator.key";
    CHECK(write_key(key, 'D'), "write operator key");
    const KeyEnv env(key);

    std::vector<SignedReceipt> chain;
    CHECK(make_signed_chain(kLedgerDepth, chain), "build 20 signed receipts");
    const std::size_t target = 11;
    /* Flip one hex digit of prev_receipt_sha and re-seal: the receipt is now
     * self-consistent, so only the parent link can refuse it. */
    chain[target].receipt.chain_parent = flip_hex(chain[target].receipt.chain_parent, 5);
    CHECK(resign(chain[target], target + 1), "re-sign the resealed receipt");
    const fs::path ledger = root.path() / "parent_flip.jsonl";
    CHECK(write_ledger(ledger, lines_of(chain)), "write the resealed ledger");

    const std::vector<VerifyReport> reports = read_ledger(ledger, judge_opts("judge-z"));
    record_all("prev sha bitflip", reports);
    CHECK(reports.size() == kLedgerDepth, "every line is reported");
    CHECK(reports[target].outcome == VerifyOutcome::ChainBroken, "link is CHAIN_BROKEN");
    CHECK(contains(reports[target].detail, "RED:chain-broken:" + std::to_string(target)),
          "detail names RED:chain-broken:<idx>");
    CHECK(contains(reports[target].detail, "RED:replay-prev-sha-mismatch"),
          "detail keeps the prev-sha token");

    /* Envelope path: same exact index and marker. */
    std::vector<ReceiptEnvelope> envelopes;
    for (const auto& item : chain) envelopes.push_back(item.receipt);
    const std::vector<VerifyReport> chain_reports =
        cyber::metrology::replay_chain(envelopes, judge_opts("judge-z"));
    CHECK(chain_reports.size() == target + 1, "replay_chain stops at the broken link");
    CHECK(chain_reports[target].outcome == VerifyOutcome::ChainBroken,
          "replay_chain link is CHAIN_BROKEN");
    CHECK(contains(chain_reports[target].detail, "RED:chain-broken:" + std::to_string(target)),
          "replay_chain detail names RED:chain-broken:<idx>");
    return true;
}

bool test_chain_reordered_lamport_refused() {
    ScratchRoot root;
    const fs::path key = root.path() / "operator.key";
    CHECK(write_key(key, 'E'), "write operator key");
    const KeyEnv env(key);

    std::vector<SignedReceipt> chain;
    CHECK(make_signed_chain(kLedgerDepth, chain), "build 20 signed receipts");
    /* File order and parent links stay honest; only the Lamport sequence is
     * swapped, so only the replay guard can refuse line 7. */
    CHECK(resign(chain[5], 7), "resign index 5 as seq 7");
    CHECK(resign(chain[6], 6), "resign index 6 as seq 6");
    const fs::path ledger = root.path() / "reordered.jsonl";
    CHECK(write_ledger(ledger, lines_of(chain)), "write the reordered ledger");

    const std::vector<VerifyReport> reports = read_ledger(ledger, judge_opts("judge-z"));
    record_all("reordered lamport", reports);
    CHECK(reports.size() == kLedgerDepth, "every line is reported");
    CHECK(reports[5].outcome == VerifyOutcome::Valid, "seq 7 after seq 5 is accepted");
    CHECK(reports[6].outcome == VerifyOutcome::Tampered, "seq 6 after seq 7 is refused");
    CHECK(contains(reports[6].detail, "RED:replay-non-monotonic-lamport:prev=7:current=6"),
          "both sequences are named");
    CHECK(!is_green(reports[6]), "a reordered Lamport sequence can never be GREEN");

    /* Negative control: with the guard off the same ledger wrongly verifies. */
    VerifyOptions unguarded = judge_opts("judge-z");
    unguarded.require_lamport_monotonic = false;
    const std::vector<VerifyReport> relaxed = read_ledger(ledger, unguarded);
    CHECK(relaxed.size() == kLedgerDepth, "guard-off walks every line");
    for (const VerifyReport& rep : relaxed) {
        CHECK(rep.outcome == VerifyOutcome::Valid, "without the guard the replay verifies");
    }
    return true;
}

/* replay_chain() itself must enforce the Lamport replay guard, not only the
 * JSONL ledger walk: a signed/re-hashed envelope chain with a repeated or
 * regressing sequence is refused, and an exact duplicate line is a replay. */
bool test_replay_chain_lamport_guard() {
    std::vector<ReceiptEnvelope> chain = make_chain(4);
    for (std::size_t i = 0; i < chain.size(); ++i) {
        chain[i].has_lamport_seq = true;
        chain[i].lamport_seq     = 10 + i;
    }
    const std::vector<VerifyReport> good =
        cyber::metrology::replay_chain(chain, judge_opts("judge-z"));
    record_all("replay_chain lamport monotonic", good);
    CHECK(good.size() == chain.size(), "monotonic chain walks every receipt");
    for (const VerifyReport& rep : good) {
        CHECK(rep.outcome == VerifyOutcome::Valid, "monotonic item is Valid");
    }

    /* Equal sequence, honest parent links: only the Lamport guard can refuse. */
    std::vector<ReceiptEnvelope> reordered = chain;
    reordered[2].lamport_seq = reordered[1].lamport_seq;
    const std::vector<VerifyReport> guarded =
        cyber::metrology::replay_chain(reordered, judge_opts("judge-z"));
    record_all("replay_chain lamport reordered", guarded);
    CHECK(guarded.size() == 3, "the reordered chain stops at index 2");
    CHECK(guarded[2].outcome == VerifyOutcome::Tampered, "a repeated sequence is refused");
    CHECK(contains(guarded[2].detail, "RED:replay-non-monotonic-lamport:prev=11:current=11"),
          "the refusal names both sequences");
    CHECK(!is_green(guarded[2]), "a replay can never be GREEN");

    /* Negative control: with the guard off the same chain verifies, proving
     * the Lamport check (not the parent link) is load-bearing. */
    VerifyOptions unguarded = judge_opts("judge-z");
    unguarded.require_lamport_monotonic = false;
    const std::vector<VerifyReport> relaxed =
        cyber::metrology::replay_chain(reordered, unguarded);
    record_all("replay_chain lamport guard off", relaxed);
    CHECK(relaxed.size() == reordered.size(), "guard-off walks the whole chain");
    for (const VerifyReport& rep : relaxed) {
        CHECK(rep.outcome == VerifyOutcome::Valid, "without the guard the replay verifies");
    }

    /* An exact duplicate (same sha, same parent, same seq) is replay, not
     * idempotence, even though its parent link is "honest" for its own line. */
    std::vector<ReceiptEnvelope> duplicate = chain;
    duplicate.insert(duplicate.begin() + 2, chain[1]);
    const std::vector<VerifyReport> dup =
        cyber::metrology::replay_chain(duplicate, judge_opts("judge-z"));
    record_all("replay_chain duplicate", dup);
    CHECK(dup.size() == 3, "the duplicate stops the walk at index 2");
    CHECK(dup[2].outcome == VerifyOutcome::Tampered, "the duplicate copy is refused");
    CHECK(contains(dup[2].detail, "RED:replay-duplicate-lamport:seq=11"),
          "the duplicate is named with its sequence");
    return true;
}

/* Absent Lamport metadata is typed absence, never sequence 0. */
bool test_lamport_absence_typed() {
    /* A chain that never carries a sequence keeps its prior behaviour. */
    const std::vector<ReceiptEnvelope> chain = make_chain(3);
    const std::vector<VerifyReport> none =
        cyber::metrology::replay_chain(chain, judge_opts("judge-z"));
    record_all("lamport all absent", none);
    CHECK(none.size() == 3, "an all-absent chain still walks every receipt");
    for (const VerifyReport& rep : none) {
        CHECK(rep.outcome == VerifyOutcome::Valid, "an all-absent chain stays Valid");
    }

    /* present, absent, present: the gap is typed NODATA, not a monotonicity
     * failure and not a silent pass. */
    std::vector<ReceiptEnvelope> gap = chain;
    gap[0].has_lamport_seq = true;
    gap[0].lamport_seq     = 1;
    gap[1].has_lamport_seq = false;
    gap[1].lamport_seq     = 0; /* the raw default must never be read as seq 0 */
    gap[2].has_lamport_seq = true;
    gap[2].lamport_seq     = 3;
    const std::vector<VerifyReport> mixed =
        cyber::metrology::replay_chain(gap, judge_opts("judge-z"));
    record_all("lamport gap typed absent", mixed);
    CHECK(mixed.size() == 2, "the gap stops the Lamport walk at index 1");
    CHECK(mixed[1].outcome == VerifyOutcome::NoData, "absent Lamport is typed NODATA");
    CHECK(contains(mixed[1].detail, "NODATA:lamport-absent"),
          "the absence is named, not reported as sequence 0");
    CHECK(!contains(mixed[1].detail, "non-monotonic"),
          "absence is never a monotonicity failure");

    /* Absent before any sequence: nothing to order against, still Valid. */
    std::vector<ReceiptEnvelope> leading = make_chain(2);
    leading[0].has_lamport_seq = false;
    leading[1].has_lamport_seq = true;
    leading[1].lamport_seq     = 5;
    const std::vector<VerifyReport> lead =
        cyber::metrology::replay_chain(leading, judge_opts("judge-z"));
    record_all("lamport absent then present", lead);
    CHECK(lead.size() == 2, "a leading absence does not stop the chain");
    for (const VerifyReport& rep : lead) {
        CHECK(rep.outcome == VerifyOutcome::Valid, "leading absence is not a failure");
    }

    /* Negative control: a real 0 followed by 1 is monotonic. */
    std::vector<ReceiptEnvelope> zero = make_chain(2);
    zero[0].has_lamport_seq = true;
    zero[0].lamport_seq     = 0;
    zero[1].has_lamport_seq = true;
    zero[1].lamport_seq     = 1;
    const std::vector<VerifyReport> zero_reports =
        cyber::metrology::replay_chain(zero, judge_opts("judge-z"));
    record_all("lamport real zero then one", zero_reports);
    CHECK(zero_reports.size() == 2, "a real 0 is a sequence like any other");
    for (const VerifyReport& rep : zero_reports) {
        CHECK(rep.outcome == VerifyOutcome::Valid, "0 then 1 is monotonic");
    }

    /* 5 followed by 3 is a regression and is refused. */
    std::vector<ReceiptEnvelope> regress = make_chain(2);
    regress[0].has_lamport_seq = true;
    regress[0].lamport_seq     = 5;
    regress[1].has_lamport_seq = true;
    regress[1].lamport_seq     = 3;
    const std::vector<VerifyReport> rejected =
        cyber::metrology::replay_chain(regress, judge_opts("judge-z"));
    record_all("lamport regression", rejected);
    CHECK(rejected.size() == 2, "the regression stops at index 1");
    CHECK(rejected[1].outcome == VerifyOutcome::Tampered, "5 then 3 is Tampered");
    CHECK(contains(rejected[1].detail, "RED:replay-non-monotonic-lamport:prev=5:current=3"),
          "both real sequences are named");
    return true;
}

bool test_chain_missing_receipt_is_gap() {
    std::vector<ReceiptEnvelope> full = make_chain(kLedgerDepth);
    const std::size_t gap = 9;
    std::vector<ReceiptEnvelope> with_gap = full;
    with_gap.erase(with_gap.begin() + static_cast<std::ptrdiff_t>(gap));

    const std::vector<VerifyReport> reports =
        cyber::metrology::replay_chain(with_gap, judge_opts("judge-z"));
    record_all("missing receipt", reports);
    CHECK(reports.size() == gap + 1, "the walk stops at the gap");
    CHECK(reports.back().outcome == VerifyOutcome::ChainBroken,
          "a removed receipt is a chain break, not a skip");
    CHECK(contains(reports.back().detail, "RED:chain-broken:" + std::to_string(gap)),
          "the gap is named at its exact index");

    /* An envelope with no digest is MISSING at its index and stops the walk. */
    std::vector<ReceiptEnvelope> hole = full;
    hole[gap] = ReceiptEnvelope{};
    hole[gap].id = "r-hole";
    hole[gap].producer = "producer-hole";
    const std::vector<VerifyReport> hole_reports =
        cyber::metrology::replay_chain(hole, judge_opts("judge-z"));
    CHECK(hole_reports.size() == gap + 1, "the walk stops at the digest-less receipt");
    CHECK(hole_reports.back().outcome == VerifyOutcome::Missing,
          "a digest-less receipt is MISSING");
    CHECK(contains(hole_reports.back().detail, "index=" + std::to_string(gap)),
          "MISSING names its index");
    return true;
}

/* ------------------------------------------------------------------------- */
/* P0..P5 fixture ledger with the ONE chain semantics.                       */
/*                                                                           */
/* Models the corrected emitter output the audit asked for:                    */
/*   - project_id is the id from .cyber/project.toml ("cyber-harness"), not ".";*/
/*   - pre-P6 lines are labelled STAGE_OK, never GREEN (a phase < P6 line is   */
/*     not a seal and must not look like one);                                 */
/*   - the payload's embedded prev is the same value as chain_parent, so the   */
/*     record carries exactly one chain, not two;                              */
/*   - the stored sha256 is receipt_sha256(envelope) - the documented binding. */
/* The verifier must accept this chain and reject a 1-bit tamper.             */
/* ------------------------------------------------------------------------- */

std::string v2_payload(const std::string& id, uint64_t seq, const std::string& project_id,
                       const std::string& phase, const std::string& verdict,
                       const std::string& prev) {
    return "cyber.receipt.v2|" + id + "|" + std::to_string(seq) + "|" + project_id +
           "|2e4099dda3b679377a9c52cd56884a44a5d504dc|hns_fixture|" + phase +
           "|engine_fixture|fixture_verifier|" + std::string(64, 'a') + "|" + verdict +
           "|M[fixture.metric,count,1,1,null,null,0,MEASURED]|CW[CW_FIXTURE]|" + prev;
}

std::vector<ReceiptEnvelope> make_p6_fixture_ledger(const std::string& project_id) {
    std::vector<ReceiptEnvelope> ledger;
    std::string parent;
    for (int i = 0; i <= 5; ++i) {
        ReceiptEnvelope r;
        r.id = "RCP-fixture" + std::to_string(i);
        r.producer = "engine_fixture";
        r.payload = v2_payload(r.id, static_cast<uint64_t>(2 * i + 1), project_id,
                               "P" + std::to_string(i), "STAGE_OK", parent);
        r.chain_parent = parent;
        r.sha256 = cyber::metrology::receipt_sha256(r);
        parent = r.sha256;
        ledger.push_back(std::move(r));
    }
    return ledger;
}

bool write_ledger_lines(const fs::path& path, const std::vector<ReceiptEnvelope>& ledger) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    for (const auto& r : ledger) f << to_line(r) << "\n";
    return static_cast<bool>(f);
}

bool test_p6_ledger_fixture_single_semantics() {
    const std::string project_id = "cyber-harness"; /* .cyber/project.toml [project].id */
    const std::vector<ReceiptEnvelope> ledger = make_p6_fixture_ledger(project_id);
    CHECK(ledger.size() == 6, "fixture ledger has 6 lines (P0..P5)");
    for (std::size_t i = 0; i < ledger.size(); ++i) {
        const std::string prior = i == 0 ? std::string() : ledger[i - 1].sha256;
        const std::string embedded =
            ledger[i].payload.substr(ledger[i].payload.rfind('|') + 1);
        CHECK(ledger[i].sha256 == cyber::metrology::receipt_sha256(ledger[i]),
              "stored digest equals receipt_sha256(envelope)");
        CHECK(ledger[i].chain_parent == prior,
              "chain_parent is the previous line's stored sha256");
        CHECK(embedded == ledger[i].chain_parent,
              "payload prev is the same chain value, not a second semantics");
        CHECK(ledger[i].payload.find("|" + project_id + "|") != std::string::npos,
              "project id comes from project.toml, never '.'");
        CHECK(ledger[i].payload.find("|STAGE_OK|") != std::string::npos,
              "a phase < P6 line is labelled STAGE_OK (non-seal)");
        CHECK(ledger[i].payload.find("|GREEN|") == std::string::npos,
              "no pre-P6 line carries a GREEN seal verdict");
    }

    const fs::path path = scratch_dir() /
        ("p6_fixture_" + std::to_string(cyber::core::now_ns()) + ".jsonl");
    CHECK(write_ledger_lines(path, ledger), "write the fixture ledger");

    const std::vector<VerifyReport> clean = read_ledger(path, judge_opts("judge-z"));
    record_all("p6 fixture ledger", clean);
    CHECK(clean.size() == 6, "every fixture line is reported");
    for (const VerifyReport& rep : clean) {
        CHECK(rep.outcome == VerifyOutcome::Valid, "every fixture line is Valid");
    }
    CHECK(clean.back().sha256 == ledger.back().sha256, "head is the last stored sha256");

    /* 1-bit payload tamper at P3: that line is TAMPERED and the rest of the
     * chain is CHAIN_BROKEN - the walk never reports a later line GREEN. */
    {
        std::vector<ReceiptEnvelope> tampered = ledger;
        tampered[3].payload[0] = static_cast<char>(tampered[3].payload[0] ^ 0x01);
        CHECK(write_ledger_lines(path, tampered), "write the payload-tampered ledger");
        const std::vector<VerifyReport> reports = read_ledger(path, judge_opts("judge-z"));
        record_all("p6 fixture payload bitflip", reports);
        CHECK(reports.size() == 6, "every line is still reported");
        CHECK(reports[3].outcome == VerifyOutcome::Tampered, "P3 flip is TAMPERED");
        CHECK(!is_green(reports[3]), "a 1-bit payload flip can never be GREEN");
        CHECK(reports[4].outcome == VerifyOutcome::ChainBroken, "P4 after the flip is CHAIN_BROKEN");
        CHECK(reports[5].outcome == VerifyOutcome::ChainBroken, "P5 after the flip is CHAIN_BROKEN");
    }

    /* 1-bit parent tamper at P2, re-sealed so the receipt itself is
     * self-consistent: only the single chain semantics can refuse it. */
    {
        std::vector<ReceiptEnvelope> tampered = ledger;
        tampered[2].chain_parent = flip_hex(tampered[2].chain_parent, 5);
        tampered[2].sha256 = cyber::metrology::receipt_sha256(tampered[2]);
        CHECK(write_ledger_lines(path, tampered), "write the parent-tampered ledger");
        const std::vector<VerifyReport> reports = read_ledger(path, judge_opts("judge-z"));
        record_all("p6 fixture parent bitflip", reports);
        CHECK(reports.size() == 6, "every line is reported");
        CHECK(reports[0].outcome == VerifyOutcome::Valid && reports[1].outcome == VerifyOutcome::Valid,
              "P0/P1 are untouched");
        CHECK(reports[2].outcome == VerifyOutcome::ChainBroken, "P2 link is CHAIN_BROKEN");
        CHECK(contains(reports[2].detail, "RED:chain-broken:2"),
              "the break is named at accepted index 2");
        CHECK(reports[2].expected_sha == ledger[1].sha256,
              "expected parent is the previous stored sha256");
        CHECK(reports[2].actual_sha == tampered[2].chain_parent,
              "actual parent is the tampered value");
        CHECK(reports[3].outcome == VerifyOutcome::ChainBroken,
              "P3 after the break is CHAIN_BROKEN (prior line invalid)");

        /* Negative control: with the chain guard off the same ledger walks
         * clean, which proves the guard (not something else) is load-bearing. */
        VerifyOptions unguarded = judge_opts("judge-z");
        unguarded.require_chain = false;
        const std::vector<VerifyReport> relaxed = read_ledger(path, unguarded);
        CHECK(relaxed.size() == 6, "guard-off walks every line");
        for (const VerifyReport& rep : relaxed) {
            CHECK(rep.outcome == VerifyOutcome::Valid, "without the guard the chain verifies");
        }
    }

    /* A malformed (non-64-hex) parent is typed NoData, never a fake mismatch. */
    {
        std::vector<ReceiptEnvelope> malformed = ledger;
        malformed[2].chain_parent = "not-a-digest";
        malformed[2].sha256 = cyber::metrology::receipt_sha256(malformed[2]);
        CHECK(write_ledger_lines(path, malformed), "write the malformed-parent ledger");
        const std::vector<VerifyReport> reports = read_ledger(path, judge_opts("judge-z"));
        record_all("p6 fixture malformed parent", reports);
        CHECK(reports.size() == 6, "every line is reported");
        CHECK(reports[2].outcome == VerifyOutcome::NoData, "malformed parent is typed NODATA");
        CHECK(contains(reports[2].detail, "NODATA:malformed-digest:chain_parent"),
              "the malformed field is named");
        CHECK(reports[3].outcome == VerifyOutcome::ChainBroken,
              "the following line is CHAIN_BROKEN, not GREEN");
    }

    std::error_code ec;
    fs::remove(path, ec);
    return true;
}

} // namespace

int main() {
    std::cout << "independent verifier tests\n";
    bool ok = true;
    ok = test_valid_receipt() && ok;
    ok = test_tampered_payload() && ok;
    ok = test_missing_receipt() && ok;
    ok = test_broken_chain() && ok;
    ok = test_producer_is_judge() && ok;
    ok = test_judge_identity_required() && ok;
    ok = test_judge_identity_required_ledger() && ok;
    ok = test_malformed_jsonl() && ok;
    ok = test_determinism() && ok;
    ok = test_signed_ledger_valid() && ok;
    ok = test_mac_tamper_invalidates_chain() && ok;
    ok = test_prev_link_mismatch() && ok;
    ok = test_lamport_replay_guard() && ok;
    ok = test_truncated_line_nodata() && ok;
    ok = test_lamport_chain_replay_20() && ok;
    ok = test_chain_payload_bitflip_exact_index() && ok;
    ok = test_chain_prev_sha_bitflip_exact_index() && ok;
    ok = test_chain_reordered_lamport_refused() && ok;
    ok = test_replay_chain_lamport_guard() && ok;
    ok = test_lamport_absence_typed() && ok;
    ok = test_chain_missing_receipt_is_gap() && ok;
    ok = test_p6_ledger_fixture_single_semantics() && ok;

    std::cout << "\n" << std::left << std::setw(34) << "case" << " "
              << std::setw(13) << "outcome" << " " << "detail"
              << " (expected -> actual)\n";
    for (const auto& [label, rep] : g_rows) {
        std::cout << std::left << std::setw(34) << label << " "
                  << std::setw(13) << cyber::metrology::to_string(rep.outcome) << " "
                  << rep.detail;
        if (!rep.expected_sha.empty() || !rep.actual_sha.empty()) {
            std::cout << " (" << short_sha(rep.expected_sha) << " -> "
                      << short_sha(rep.actual_sha) << ")";
        }
        std::cout << "\n";
    }

    if (!ok || g_failed != 0) {
        std::cerr << "\n" << g_failed << " check(s) failed\n";
        return 1;
    }
    std::cout << "\nall independent verifier checks passed\n";
    return 0;
}
