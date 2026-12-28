/*
 * test_leases_commit.cpp - LeaseCommitLog: exclusive leases, serialized
 * one-shot commits, typed refusals, 4-tuple receipt tamper detection and
 * durability across reopen.
 *
 * Plan 30 Law 7 / F05 (engine split). Scratch space: /tmp/opencode.
 */
#include "cyber/leases_commit.hpp"

#include "cyber/core.hpp"
#include "scratch_root.hpp"

#include <atomic>
#include <cstdio>
#include <filesystem>
#include <iostream>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::runtime;

namespace {

int g_checks = 0;
int g_fail   = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        ++g_checks;                                                          \
        if (!(cond)) {                                                       \
            std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n";         \
            ++g_fail;                                                        \
        }                                                                    \
    } while (0)

struct TempDb {
    test_support::ScratchRoot root;
    fs::path db;

    TempDb() : db(root.path() / "leases.db") {}
    TempDb(const TempDb&)            = delete;
    TempDb& operator=(const TempDb&) = delete;

    std::string path() const { return db.string(); }
};

LeaseCommitRequest make_request(const std::string& lease_id, const std::string& holder,
                                uint64_t now_ns) {
    LeaseCommitRequest req;
    req.lease_id    = lease_id;
    req.holder_id   = holder;
    req.before_sha  = cyber::core::sha256_hex("before|" + lease_id);
    req.after_sha   = cyber::core::sha256_hex("after|" + lease_id);
    req.gate_sha    = cyber::core::sha256_hex("gate|" + lease_id);
    req.control_sha = cyber::core::sha256_hex("control|" + lease_id);
    req.now_ns      = now_ns;
    return req;
}

IssuerApproval approval(const std::string& issuer_id, const std::string& key = {}) {
    IssuerApproval a;
    a.issuer_id           = issuer_id;
    a.issuer_key_sha256   = key.empty() ? cyber::core::sha256_hex("key|" + issuer_id) : key;
    a.approval_sha256     = cyber::core::sha256_hex("approve|" + issuer_id);
    a.approved            = true;
    return a;
}

LeaseCommitRequest make_dual_request(const std::string& lease_id, const std::string& holder,
                                     uint64_t epoch, uint64_t now_ns) {
    LeaseCommitRequest req = make_request(lease_id, holder, now_ns);
    req.dual_control       = true;
    req.epoch              = epoch;
    req.approvals          = {approval("issuer-a"), approval("issuer-b")};
    return req;
}

std::string flip_one_bit(std::string s) {
    if (!s.empty()) {
        s[0] = static_cast<char>(s[0] ^ 0x01);
    }
    return s;
}

void case_exclusive_and_serialized() {
    TempDb tmp;
    LeaseCommitLog log(tmp.path());

    const auto g1 = log.acquire("lease-A", "holder-1", 60'000'000'000ULL, 1000);
    CHECK(g1.granted);
    CHECK(g1.reason == "GRANTED");

    /* Exclusive until release/expiry: another holder is refused. */
    const auto g2 = log.acquire("lease-A", "holder-2", 60'000'000'000ULL, 2000);
    CHECK(!g2.granted);
    CHECK(g2.reason == "LEASE_HELD");

    /* The same holder may renew. */
    const auto g3 = log.acquire("lease-A", "holder-1", 60'000'000'000ULL, 1500);
    CHECK(g3.granted);

    /* Eight concurrent commit attempts on the same lease: exactly one wins,
     * the losers get a typed refusal (never a silent success). */
    constexpr int kAttempts = 8;
    std::vector<LeaseCommitOutcome> outcomes(kAttempts);
    std::vector<std::thread>       threads;
    threads.reserve(kAttempts);
    for (int i = 0; i < kAttempts; ++i) {
        threads.emplace_back([&log, &outcomes, i] {
            outcomes[static_cast<size_t>(i)] =
                log.commit(make_request("lease-A", "holder-1", 5000));
        });
    }
    for (auto& t : threads) {
        t.join();
    }

    int committed = 0;
    int refused   = 0;
    for (const auto& o : outcomes) {
        if (o.status == LeaseCommitStatus::Committed) {
            ++committed;
            CHECK(o.receipt.seq == 1);
        } else if (o.status == LeaseCommitStatus::RefusedLeaseAlreadyCommitted) {
            ++refused;
            CHECK(o.reason == "REFUSED:lease-already-committed");
        }
    }
    CHECK(committed == 1);
    CHECK(refused == kAttempts - 1);
    CHECK(log.committed_count() == 1);
    CHECK(log.refused_count() == static_cast<uint64_t>(kAttempts - 1));
}

void case_expired_and_gate() {
    TempDb tmp;
    LeaseCommitLog log(tmp.path());

    /* ttl 100 at now 1000 => expires at 1100; a commit at expiry is refused. */
    CHECK(log.acquire("lease-B", "holder-1", 100, 1000).granted);
    const auto expired = log.commit(make_request("lease-B", "holder-1", 1100));
    CHECK(expired.status == LeaseCommitStatus::RefusedLeaseExpired);
    CHECK(expired.reason == "REFUSED:lease-expired");
    CHECK(!expired.committed());

    /* One nanosecond earlier the same lease commits. */
    CHECK(log.acquire("lease-C", "holder-1", 100, 1000).granted);
    const auto live = log.commit(make_request("lease-C", "holder-1", 1099));
    CHECK(live.status == LeaseCommitStatus::Committed);

    /* A wrong holder is refused even inside the window. */
    CHECK(log.acquire("lease-D", "holder-1", 1000, 1000).granted);
    const auto thief = log.commit(make_request("lease-D", "holder-2", 1001));
    CHECK(thief.status == LeaseCommitStatus::RefusedLeaseNotHeld);

    /* Gate / control are separate typed authorities. */
    auto gate_req         = make_request("lease-D", "holder-1", 1002);
    gate_req.gate_passed  = false;
    CHECK(log.commit(gate_req).status == LeaseCommitStatus::RefusedGate);

    auto control_req         = make_request("lease-D", "holder-1", 1003);
    control_req.control_passed = false;
    CHECK(log.commit(control_req).status == LeaseCommitStatus::RefusedControl);

    /* Nothing above recorded a receipt. */
    CHECK(!log.receipt_for("lease-B").has_value());
    CHECK(!log.receipt_for("lease-D").has_value());

    /* Explicit release makes the lease available again. */
    CHECK(log.release("lease-D", "holder-1"));
    CHECK(log.acquire("lease-D", "holder-2", 1000, 1004).granted);
}

void case_receipt_tamper() {
    TempDb tmp;
    LeaseCommitLog log(tmp.path());

    CHECK(log.acquire("lease-R", "holder-1", 60'000'000'000ULL, 1000).granted);
    const auto req = make_request("lease-R", "holder-1", 2000);
    const auto out = log.commit(req);
    CHECK(out.status == LeaseCommitStatus::Committed);
    if (out.status != LeaseCommitStatus::Committed) {
        return;
    }
    const LeaseCommitReceipt& r = out.receipt;

    /* The 4-tuple is emitted verbatim and sealed. */
    CHECK(r.before_sha == req.before_sha);
    CHECK(r.after_sha == req.after_sha);
    CHECK(r.gate_sha == req.gate_sha);
    CHECK(r.control_sha == req.control_sha);
    CHECK(r.digest_hex.size() == 64);
    CHECK(LeaseCommitLog::verify(r));

    /* A 1-bit tamper of any field is detected. */
    LeaseCommitReceipt t = r;
    t.before_sha = flip_one_bit(t.before_sha);
    CHECK(!LeaseCommitLog::verify(t));

    t = r;
    t.after_sha = flip_one_bit(t.after_sha);
    CHECK(!LeaseCommitLog::verify(t));

    t = r;
    t.gate_sha = flip_one_bit(t.gate_sha);
    CHECK(!LeaseCommitLog::verify(t));

    t = r;
    t.control_sha = flip_one_bit(t.control_sha);
    CHECK(!LeaseCommitLog::verify(t));

    t = r;
    t.lease_id = flip_one_bit(t.lease_id);
    CHECK(!LeaseCommitLog::verify(t));

    t = r;
    t.seq ^= 1;
    CHECK(!LeaseCommitLog::verify(t));

    t = r;
    t.committed_ns ^= 1;
    CHECK(!LeaseCommitLog::verify(t));

    t = r;
    t.digest_hex = flip_one_bit(t.digest_hex);
    CHECK(!LeaseCommitLog::verify(t));

    /* The pristine receipt still verifies. */
    CHECK(LeaseCommitLog::verify(r));
}

void case_durable_across_reopen() {
    TempDb tmp;
    std::string saved_digest;
    const auto  before = cyber::core::now_ns();

    {
        LeaseCommitLog log(tmp.path());
        CHECK(log.acquire("lease-D", "holder-1", 60'000'000'000ULL, before).granted);
        const auto out = log.commit(make_request("lease-D", "holder-1", before + 1));
        CHECK(out.status == LeaseCommitStatus::Committed);
        saved_digest = out.receipt.digest_hex;
    }

    {
        LeaseCommitLog log(tmp.path());
        const auto r = log.receipt_for("lease-D");
        CHECK(r.has_value());
        if (r) {
            CHECK(r->digest_hex == saved_digest);
            CHECK(LeaseCommitLog::verify(*r));
        }
        CHECK(log.committed_count() == 1);

        /* The lease itself is durable and still exclusive. */
        const auto other = log.acquire("lease-D", "holder-2", 1000, before + 2);
        CHECK(!other.granted);

        /* A repeated commit after reopen is a typed refusal. */
        const auto again = log.commit(make_request("lease-D", "holder-1", before + 3));
        CHECK(again.status == LeaseCommitStatus::RefusedLeaseAlreadyCommitted);
    }
}

void case_dual_same_issuer_refused_and_distinct_accepted() {
    TempDb tmp;
    LeaseCommitLog log(tmp.path());

    const auto g = log.acquire("lease-DUAL-1", "holder-1", 60'000'000'000ULL, 1000);
    CHECK(g.granted);
    CHECK(g.epoch == 1);
    CHECK(log.current_epoch("lease-DUAL-1") == std::optional<uint64_t>(1));
    CHECK(!log.current_epoch("no-such-lease").has_value());

    /* Same issuer id twice is refused, even with different key fingerprints. */
    {
        auto req = make_dual_request("lease-DUAL-1", "holder-1", g.epoch, 2000);
        req.approvals = {approval("issuer-a", "key-1"), approval("issuer-a", "key-2")};
        const auto out = log.commit(req);
        CHECK(out.status == LeaseCommitStatus::RefusedSameIssuer);
        CHECK(out.reason == "REFUSED:same-issuer");
        CHECK(!out.committed());
        CHECK(!log.receipt_for("lease-DUAL-1").has_value());
    }
    /* Same underlying key under two different ids is also the same issuer. */
    {
        auto req = make_dual_request("lease-DUAL-1", "holder-1", g.epoch, 2001);
        const std::string shared_key = cyber::core::sha256_hex("shared-key");
        req.approvals = {approval("issuer-a", shared_key), approval("issuer-b", shared_key)};
        const auto out = log.commit(req);
        CHECK(out.status == LeaseCommitStatus::RefusedSameIssuer);
        CHECK(out.reason == "REFUSED:same-issuer");
        CHECK(!log.receipt_for("lease-DUAL-1").has_value());
    }
    /* No approvals is a typed refusal, never a legacy fallback. */
    {
        auto req = make_dual_request("lease-DUAL-1", "holder-1", g.epoch, 2002);
        req.approvals.clear();
        const auto out = log.commit(req);
        CHECK(out.status == LeaseCommitStatus::RefusedMissingIssuer);
        CHECK(out.reason == "REFUSED:missing-issuer");
    }
    /* Two distinct approved issuers at the current epoch commit exactly once. */
    const auto req = make_dual_request("lease-DUAL-1", "holder-1", g.epoch, 2003);
    const auto out = log.commit(req);
    CHECK(out.status == LeaseCommitStatus::Committed);
    CHECK(out.committed());
    CHECK(out.receipt.dual_control);
    CHECK(out.receipt.epoch == g.epoch);
    CHECK(out.receipt.issuer_a == "issuer-a");
    CHECK(out.receipt.issuer_b == "issuer-b");
    CHECK(out.receipt.digest_hex.size() == 64);
    CHECK(LeaseCommitLog::verify(out.receipt));

    /* Tampering the epoch / issuer fields breaks the sealed digest. */
    {
        LeaseCommitReceipt t = out.receipt;
        t.epoch ^= 1;
        CHECK(!LeaseCommitLog::verify(t));
        t = out.receipt;
        t.issuer_a = flip_one_bit(t.issuer_a);
        CHECK(!LeaseCommitLog::verify(t));
        t = out.receipt;
        t.dual_control = false;
        CHECK(!LeaseCommitLog::verify(t));
    }

    /* Replay of the exact same dual commit is refused. */
    const auto replay = log.commit(req);
    CHECK(replay.status == LeaseCommitStatus::RefusedReplay);
    CHECK(replay.reason == "REFUSED:replay");
    CHECK(log.committed_count() == 1);
}

void case_dual_stale_epoch_refused() {
    TempDb tmp;
    LeaseCommitLog log(tmp.path());

    /* New lease is epoch 1; renewing the same holder advances to epoch 2. */
    const auto g1 = log.acquire("lease-DUAL-2", "holder-1", 60'000'000'000ULL, 1000);
    CHECK(g1.granted && g1.epoch == 1);
    const auto g2 = log.acquire("lease-DUAL-2", "holder-1", 60'000'000'000ULL, 1500);
    CHECK(g2.granted && g2.epoch == 2);
    CHECK(log.current_epoch("lease-DUAL-2") == std::optional<uint64_t>(2));

    /* A copy presented at the old epoch is stale and writes nothing. */
    const auto stale = log.commit(make_dual_request("lease-DUAL-2", "holder-1", g1.epoch, 2000));
    CHECK(stale.status == LeaseCommitStatus::RefusedStaleEpoch);
    CHECK(stale.reason == "REFUSED:stale-epoch");
    CHECK(!log.receipt_for("lease-DUAL-2").has_value());

    /* Missing epoch is refused (fail closed in dual-control mode). */
    const auto missing_epoch = log.commit(make_dual_request("lease-DUAL-2", "holder-1", 0, 2001));
    CHECK(missing_epoch.status == LeaseCommitStatus::RefusedStaleEpoch);
    CHECK(!log.receipt_for("lease-DUAL-2").has_value());

    /* The current epoch commits; receipt carries the epoch. */
    const auto live = log.commit(make_dual_request("lease-DUAL-2", "holder-1", g2.epoch, 2002));
    CHECK(live.status == LeaseCommitStatus::Committed);
    CHECK(live.receipt.epoch == 2);
    CHECK(LeaseCommitLog::verify(live.receipt));

    /* Single-holder legacy path stays unfenced at epoch 0, but an explicit
     * epoch on the request is fenced too. */
    const auto l1 = log.acquire("lease-DUAL-3", "holder-1", 60'000'000'000ULL, 1000);
    CHECK(l1.granted && l1.epoch == 1);
    const auto l2 = log.acquire("lease-DUAL-3", "holder-1", 60'000'000'000ULL, 1500);
    CHECK(l2.granted && l2.epoch == 2);
    auto stale_single = make_request("lease-DUAL-3", "holder-1", 2000);
    stale_single.epoch = l1.epoch;
    const auto stale_out = log.commit(stale_single);
    CHECK(stale_out.status == LeaseCommitStatus::RefusedStaleEpoch);
    CHECK(!log.receipt_for("lease-DUAL-3").has_value());
    auto current_single = make_request("lease-DUAL-3", "holder-1", 2001);
    current_single.epoch = l2.epoch;
    const auto single_out = log.commit(current_single);
    CHECK(single_out.status == LeaseCommitStatus::Committed);
    CHECK(single_out.receipt.epoch == 2);
    CHECK(!single_out.receipt.dual_control);
    CHECK(LeaseCommitLog::verify(single_out.receipt));
}

void case_dual_half_redeem_atomic() {
    TempDb tmp;
    LeaseCommitLog log(tmp.path());

    const auto g = log.acquire("lease-DUAL-4", "holder-1", 60'000'000'000ULL, 1000);
    CHECK(g.granted && g.epoch == 1);

    /* One approved, one unapproved: half-redeem refused; first book is not
     * left redeemed and no receipt is written. */
    {
        auto req = make_dual_request("lease-DUAL-4", "holder-1", g.epoch, 2000);
        req.approvals[1].approved = false;
        const auto out = log.commit(req);
        CHECK(out.status == LeaseCommitStatus::RefusedHalfRedeem);
        CHECK(out.reason == "REFUSED:half-redeem");
        CHECK(!log.receipt_for("lease-DUAL-4").has_value());
        CHECK(log.committed_count() == 0);
    }
    /* Only one approval entry (even if approved) is also half-redeem. */
    {
        auto req = make_dual_request("lease-DUAL-4", "holder-1", g.epoch, 2001);
        req.approvals.resize(1);
        const auto out = log.commit(req);
        CHECK(out.status == LeaseCommitStatus::RefusedHalfRedeem);
        CHECK(!log.receipt_for("lease-DUAL-4").has_value());
    }
    /* Using the two distinct issuer ids from scratch, the lease still commits
     * once (neither prior refusal leaked a partial redemption). */
    const auto ok = log.commit(make_dual_request("lease-DUAL-4", "holder-1", g.epoch, 2002));
    CHECK(ok.status == LeaseCommitStatus::Committed);
    CHECK(log.committed_count() == 1);
}

void case_dual_durable_across_reopen() {
    TempDb tmp;
    LeaseCommitReceipt saved;
    {
        LeaseCommitLog log(tmp.path());
        const auto g = log.acquire("lease-DUAL-5", "holder-1", 60'000'000'000ULL, 1000);
        CHECK(g.granted && g.epoch == 1);
        const auto out = log.commit(make_dual_request("lease-DUAL-5", "holder-1", g.epoch, 2000));
        CHECK(out.status == LeaseCommitStatus::Committed);
        saved = out.receipt;
    }
    {
        LeaseCommitLog log(tmp.path());
        const auto r = log.receipt_for("lease-DUAL-5");
        CHECK(r.has_value());
        if (r) {
            CHECK(r->dual_control);
            CHECK(r->epoch == saved.epoch);
            CHECK(r->issuer_a == saved.issuer_a);
            CHECK(r->issuer_b == saved.issuer_b);
            CHECK(r->digest_hex == saved.digest_hex);
            CHECK(LeaseCommitLog::verify(*r));
        }
        CHECK(log.current_epoch("lease-DUAL-5") == std::optional<uint64_t>(1));
        const auto replay =
            log.commit(make_dual_request("lease-DUAL-5", "holder-1", 1, 2001));
        CHECK(replay.status == LeaseCommitStatus::RefusedReplay);
        CHECK(log.committed_count() == 1);
    }
}

void case_dual_missing_signature_refused() {
    TempDb tmp;
    LeaseCommitLog log(tmp.path());
    const auto g = log.acquire("lease-DUAL-SIG", "holder-1", 60'000'000'000ULL, 1000);
    CHECK(g.granted);

    /* Two distinct issuers, but the second carries no signature hash: an
     * approval boolean without a signature is a half redemption, not a pass. */
    auto req = make_dual_request("lease-DUAL-SIG", "holder-1", g.epoch, 2000);
    req.approvals[1].approval_sha256.clear();
    const auto out = log.commit(req);
    CHECK(out.status == LeaseCommitStatus::RefusedHalfRedeem);
    CHECK(out.reason == "REFUSED:half-redeem");
    CHECK(log.committed_count() == 0);
    CHECK(log.refused_count() >= 1);

    /* An approved entry with no issuer identity is a typed missing issuer. */
    auto no_id = make_dual_request("lease-DUAL-SIG", "holder-1", g.epoch, 2001);
    no_id.approvals[0].issuer_id.clear();
    no_id.approvals[0].issuer_key_sha256.clear();
    const auto missing = log.commit(no_id);
    CHECK(missing.status == LeaseCommitStatus::RefusedMissingIssuer);
    CHECK(missing.reason == "REFUSED:missing-issuer");
    CHECK(log.committed_count() == 0);

    /* Both signatures present still commits exactly once at this epoch. */
    const auto ok = log.commit(make_dual_request("lease-DUAL-SIG", "holder-1", g.epoch, 2002));
    CHECK(ok.status == LeaseCommitStatus::Committed);
    CHECK(ok.receipt.dual_control && ok.receipt.epoch == g.epoch);
}

} // namespace

int main() {
    case_exclusive_and_serialized();
    case_expired_and_gate();
    case_receipt_tamper();
    case_durable_across_reopen();
    case_dual_same_issuer_refused_and_distinct_accepted();
    case_dual_stale_epoch_refused();
    case_dual_half_redeem_atomic();
    case_dual_missing_signature_refused();
    case_dual_durable_across_reopen();

    if (g_fail == 0) {
        std::printf("test_leases_commit: PASS (%d assertions)\n", g_checks);
        return 0;
    }
    std::printf("test_leases_commit: %d FAILURE(S) in %d assertions\n", g_fail, g_checks);
    return 1;
}
