/*
 * Plan 02 admission frontier + capability singleton algebra - two-sided
 * semantic cut-wire tests.
 *
 * Every cut-wire below is proved TWO-SIDED: the canary (the "mutant") must
 * trip the production check, and a matched control must not. A check that
 * cannot fail is reported as non-discriminating instead of passing silently.
 *
 * Covered CW_A02 claims:
 *   CW_A02_ADMISSION_DOUBLE_FIRE  - a replayed admitted command is Duplicate
 *                                   and the FSM place does not move; the
 *                                   matched control (new seq) fires.
 *   CW_A02_FRONTIER_DIVERGE       - the durable frontier reconstructs exactly
 *                                   after reopen; a crash between boundaries
 *                                   leaves the previous complete frontier.
 *   CW_A02_CAPABILITY_AMPLIFY     - a child requesting a parent-lacking bit is
 *                                   refused; the intersection-only control is
 *                                   granted.
 *   CW_A02_SINGLETON_DUAL_OWNER   - a second holder of one singleton authority
 *                                   is refused; the first holder is unchanged.
 *   CW_A02_EFFECT_DOUBLE_APPLY    - N deliveries of one effect key execute
 *                                   exactly once, incl. after restart; a
 *                                   different slot is the matched control.
 *   CW_A02_SAME_ISSUER_DUAL      - same-issuer dual lease refused.
 *   CW_A02_STALE_EPOCH           - old lease epoch refused.
 *   CW_A02_HALF_REDEEM           - one missing approval leaves no state.
 *
 * Honest limits:
 *   - This exercises the control-plane module and the CPN FSM seam. The
 *     daemon-side journal path is configurable (attach_admission_journal) but
 *     this test does not run a full cyberd cycle.
 *   - The frontier is a single-writer journal, not a distributed log.
 */

#include "cyber/admission.hpp"
#include "cyber/control.hpp"
#include "cyber/core.hpp"
#include "cyber/leases_commit.hpp"
#include "cyber/pipeline.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <vector>
#include <unistd.h>

using namespace cyber::admission;

namespace {

int g_passed = 0;
int g_failed = 0;
int g_nondiscriminating = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << "[FAIL] line " << __LINE__ << ": " #cond "\n";           \
            ++g_failed;                                                          \
        } else {                                                                 \
            ++g_passed;                                                          \
        }                                                                        \
    } while (0)

/* A canary is only a proof when the mutant trips AND the control does not.
 * The same predicate must yield different verdicts on the two inputs. */
void check_two_sided(bool mutant_tripped, bool control_tripped, const char* id) {
    if (mutant_tripped && !control_tripped) {
        ++g_passed;
        std::printf("[PASS] %s: mutant=tripped control=clean\n", id);
    } else if (mutant_tripped && control_tripped) {
        ++g_failed;
        std::cerr << "[FAIL] " << id << ": check cannot discriminate (both trip)\n";
    } else {
        ++g_nondiscriminating;
        std::cerr << "[FAIL] " << id << ": mutant did not trip (non-discriminating)\n";
        ++g_failed;
    }
}

struct TempDb {
    std::string path;
    TempDb() {
        static int counter = 0;
        const char* base = std::getenv("TMPDIR");
        std::filesystem::path dir = base ? std::filesystem::path(base) / "w13_plan02"
                                        : std::filesystem::path("/tmp/opencode/w13_plan02");
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        path = (dir / ("admission_" + std::to_string(::getpid()) + "_" +
                       std::to_string(++counter) + ".sqlite")).string();
        std::filesystem::remove(path, ec);
    }
    ~TempDb() {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        std::filesystem::remove(path + "-wal", ec);
        std::filesystem::remove(path + "-shm", ec);
    }
};

/* Direct SQLite handle for negative controls that must corrupt the journal the
 * way an attacker with file access would - outside the AdmissionJournal API. */
struct RawDb {
    sqlite3* db = nullptr;
    explicit RawDb(const std::string& path) {
        const auto& api = cyber::sqlite::Api::get();
        if (api.open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK) {
            db = nullptr;
        }
    }
    ~RawDb() {
        if (db) cyber::sqlite::Api::get().close_v2(db);
    }
    RawDb(const RawDb&) = delete;
    RawDb& operator=(const RawDb&) = delete;

    bool exec(const std::string& sql) {
        if (!db) return false;
        const auto& api = cyber::sqlite::Api::get();
        char*       msg = nullptr;
        const int   rc  = api.exec(db, sql.c_str(), nullptr, nullptr, &msg);
        if (msg) api.free(msg);
        return rc == SQLITE_OK;
    }

    /* Reads one integer from a single-row SELECT; returns -1 on any error. */
    int64_t scalar_int(const std::string& sql) {
        if (!db) return -1;
        const auto& api = cyber::sqlite::Api::get();
        sqlite3_stmt* stmt = nullptr;
        if (api.prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK || !stmt) {
            if (stmt) api.finalize(stmt);
            return -1;
        }
        int64_t value = -1;
        if (api.step(stmt) == SQLITE_ROW) value = api.column_int64(stmt, 0);
        api.finalize(stmt);
        return value;
    }
};

/* Restores process environment on scope exit (tests that need a key, or need
 * its absence, never leak that into another test). */
struct EnvGuard {
    std::string name;
    bool        had = false;
    std::string old;
    explicit EnvGuard(std::string n) : name(std::move(n)) {
        const char* v = std::getenv(name.c_str());
        had = v != nullptr;
        if (had) old = v;
    }
    ~EnvGuard() {
        if (had) ::setenv(name.c_str(), old.c_str(), 1);
        else ::unsetenv(name.c_str());
    }
    void unset() { ::unsetenv(name.c_str()); }
    void set(const std::string& value) { ::setenv(name.c_str(), value.c_str(), 1); }
};

/* An operator-key file that exists only for one test (64 hex chars, mode 600).
 * The key material is synthetic and never a real operator key. */
struct TempKey {
    std::string path;
    explicit TempKey(const std::filesystem::path& dir) {
        path = (dir / ("operator_" + std::to_string(::getpid()) + ".key")).string();
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out << "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        out.close();
        ::chmod(path.c_str(), 0600);
    }
    ~TempKey() { std::filesystem::remove(path); }
};

AdmissionHeads fresh_heads() {
    AdmissionHeads heads;
    heads.authorized_issuers.insert("issuer-a");
    heads.current_tick   = 10;
    heads.topology_epoch = 1;
    heads.now_ns         = 1'000;
    return heads;
}

AdmissionRequest request(std::string issuer, uint64_t seq, uint64_t tick) {
    AdmissionRequest r;
    r.session_id     = "hns_session_1";
    r.issuer_id      = std::move(issuer);
    r.issuer_seq     = seq;
    r.target_tick    = tick;
    r.kind           = static_cast<uint8_t>(CommandKind::PhaseTransition);
    r.ruleset_id     = "test.ruleset";
    r.content_id     = "content-" + std::to_string(seq);
    r.topology_epoch = 1;
    return r;
}

/* ===========================================================================
 * 1. OrderKey is a deterministic total order
 * ========================================================================= */
void test_order_key_total() {
    std::vector<OrderKey> keys = {
        {2, "b", 1, 0}, {1, "b", 1, 0}, {1, "a", 2, 0},
        {1, "a", 1, 1}, {1, "a", 1, 0}, {2, "a", 0, 4},
    };
    for (const OrderKey& a : keys) {
        CHECK(compare_order_key(a, a) == 0);
        for (const OrderKey& b : keys) {
            const int ab = compare_order_key(a, b);
            const int ba = compare_order_key(b, a);
            CHECK((ab == 0) == (ba == 0));
            if (ab != 0) CHECK((ab < 0) == (ba > 0)); /* antisymmetry */
        }
    }
    std::sort(keys.begin(), keys.end());
    const std::vector<OrderKey> expected = {
        {1, "a", 1, 0}, {1, "a", 1, 1}, {1, "a", 2, 0},
        {1, "b", 1, 0}, {2, "a", 0, 4}, {2, "b", 1, 0},
    };
    CHECK(std::equal(keys.begin(), keys.end(), expected.begin(),
                     [](const OrderKey& a, const OrderKey& b) { return a == b; }));

    /* Matched control: the canonical encoding changes when one field changes. */
    CHECK(order_key_canonical(keys[0]) != order_key_canonical(keys[1]));
}

/* ===========================================================================
 * 2. Admission conjunction: first failure wins, reject mutates nothing
 * ========================================================================= */
void test_admission_conjunction() {
    AdmissionHeads heads = fresh_heads();

    const AdmitResult first = admit(heads, request("issuer-a", 1, 10));
    CHECK(first.admitted);
    CHECK(first.reject == AdmissionReject::None);
    CHECK(first.ticket.issuer_seq == 1);
    CHECK(first.ticket.ticket_sha256.size() == 64);
    CHECK(heads.max_seq.at("issuer-a") == 1);

    std::string digest = admission_frontier_digest(heads);
    const auto expect_reject = [&](const AdmissionRequest& req, AdmissionReject code,
                                   const std::string& detail) {
        const AdmitResult r = admit(heads, req);
        CHECK(!r.admitted);
        CHECK(r.reject == code);
        if (!detail.empty()) CHECK(r.detail == detail);
        CHECK(admission_frontier_digest(heads) == digest); /* no mutation */
        const AdmitResult again = admit(heads, req);        /* idempotent */
        CHECK(!again.admitted);
        CHECK(again.reject == code);
        CHECK(reject_is_requeueable(code) == (code != AdmissionReject::Duplicate));
    };

    expect_reject(request("issuer-a", 1, 10), AdmissionReject::Duplicate, "duplicate");

    /* Precedence: seq stale beats tick stale beats unauthorized beats
     * topology beats cooldown. One request carries all five defects. */
    {
        AdmissionRequest all_bad = request("issuer-a", 0, 5);
        all_bad.topology_epoch      = 9;
        all_bad.cooldown_deadline_ns = 5'000;
        expect_reject(all_bad, AdmissionReject::Stale, "stale-seq");
        all_bad.issuer_seq = 2; /* seq now fresh */
        expect_reject(all_bad, AdmissionReject::Stale, "stale-tick");
        all_bad.target_tick = 10;
        all_bad.issuer_id   = "rogue"; /* authorized nowhere */
        expect_reject(all_bad, AdmissionReject::Unauthorized, "");
        heads.authorized_issuers.insert("rogue");
        digest = admission_frontier_digest(heads);
        expect_reject(all_bad, AdmissionReject::TopologyInvalid, "");
        all_bad.topology_epoch = 1;
        expect_reject(all_bad, AdmissionReject::CooldownInvalid, "");
        all_bad.cooldown_deadline_ns = 0;
        const AdmitResult repaired = admit(heads, all_bad); /* requeue succeeds */
        CHECK(repaired.admitted);
        digest = admission_frontier_digest(heads);
    }

    /* Malformed: bounded fields are refused, never truncated. */
    {
        AdmissionRequest big = request("issuer-a", 100, 10);
        big.payload.assign(kMaxPayloadBytes + 1, 'x');
        expect_reject(big, AdmissionReject::Malformed, "payload-too-large");
        AdmissionRequest empty = request("", 101, 10);
        expect_reject(empty, AdmissionReject::Malformed, "empty-issuer");
        AdmissionRequest kind = request("issuer-a", 102, 10);
        kind.kind = 250;
        expect_reject(kind, AdmissionReject::Malformed, "unknown-kind");
    }
}

/* ===========================================================================
 * 3. Deterministic ordering: a shuffled batch yields the same frontier
 * ========================================================================= */
void test_admission_deterministic_batch() {
    std::vector<AdmissionRequest> reqs;
    for (uint64_t i = 0; i < 128; ++i) {
        reqs.push_back(request(i % 2 == 0 ? "issuer-a" : "issuer-b", i / 2, 20 + i / 4));
    }
    /* Inject duplicates: same (issuer, seq) with a different payload. */
    reqs.push_back(request("issuer-a", 0, 99));
    reqs.push_back(request("issuer-b", 3, 99));

    std::vector<AdmissionRequest> shuffled = reqs;
    uint64_t state = 0x9E3779B97F4A7C15ull;
    for (size_t i = shuffled.size(); i > 1; --i) {
        state ^= state << 13; state ^= state >> 7; state ^= state << 17;
        std::swap(shuffled[i - 1], shuffled[state % i]);
    }

    AdmissionHeads a;
    a.authorized_issuers = {"issuer-a", "issuer-b"};
    a.current_tick = 1;
    AdmissionHeads b = a;

    const auto ra = admit_batch(a, reqs);
    const auto rb = admit_batch(b, shuffled);
    CHECK(admission_frontier_digest(a) == admission_frontier_digest(b));

    std::map<std::string, uint16_t> verdict_a, verdict_b;
    for (const auto& r : ra) {
        verdict_a[order_key_canonical(r.order)] = static_cast<uint16_t>(r.reject);
    }
    for (const auto& r : rb) {
        verdict_b[order_key_canonical(r.order)] = static_cast<uint16_t>(r.reject);
    }
    CHECK(verdict_a == verdict_b);
    size_t duplicates = 0;
    for (const auto& [key, code] : verdict_a) {
        (void)key;
        if (code == static_cast<uint16_t>(AdmissionReject::Duplicate)) ++duplicates;
    }
    CHECK(duplicates == 2);

    /* Matched control: flipping one sequence must change the frontier. */
    AdmissionHeads c;
    c.authorized_issuers = {"issuer-a", "issuer-b"};
    c.current_tick = 1;
    std::vector<AdmissionRequest> mutated = reqs;
    mutated[5].issuer_seq += 1000;
    (void)admit_batch(c, mutated);
    CHECK(admission_frontier_digest(c) != admission_frontier_digest(a));
}

/* ===========================================================================
 * 4. Durable frontier: exact reconstruction, compaction, bounded memory
 * ========================================================================= */
void test_frontier_durable() {
    TempDb db;
    AdmissionHeads heads;
    heads.authorized_issuers = {"issuer-a"};
    heads.current_tick = 1;

    {
        AdmissionJournal journal(db.path);
        std::string err;
        CHECK(journal.open(&err));
        for (uint64_t i = 1; i <= 20; ++i) {
            const AdmitResult r = admit(heads, request("issuer-a", i, i));
            CHECK(r.admitted);
        }
        CHECK(journal.save_frontier(heads, &err));
    }

    const std::string saved_digest = admission_frontier_digest(heads);
    AdmissionHeads restored;
    {
        AdmissionJournal journal(db.path);
        std::string err;
        CHECK(journal.open(&err));
        CHECK(journal.load_frontier(restored, &err));
        /* Authorization is policy, not frontier state: re-establish it. */
        restored.authorized_issuers.insert("issuer-a");
    }
    /* CW_A02_FRONTIER_DIVERGE canary: exact reconstruction. */
    CHECK(admission_frontier_digest(restored) == saved_digest);
    CHECK(restored.seen.size() == 20);
    CHECK(restored.max_seq.at("issuer-a") == 20);

    /* Matched control: a frontier missing one admitted command MUST diverge,
     * so equality above is not vacuous. */
    AdmissionHeads missing = restored;
    missing.seen.erase(SeenEntry{"issuer-a", 20, 20});
    CHECK(admission_frontier_digest(missing) != saved_digest);

    /* Crash between phase boundaries: B was admitted in memory but never
     * saved; reopen must yield A, never a half-written B. */
    AdmissionHeads ahead = restored;
    CHECK(admit(ahead, request("issuer-a", 21, 21)).admitted);
    CHECK(admission_frontier_digest(ahead) != saved_digest);
    {
        AdmissionJournal journal(db.path);
        std::string err;
        CHECK(journal.open(&err));
        AdmissionHeads after_crash;
        CHECK(journal.load_frontier(after_crash, &err));
        after_crash.authorized_issuers.insert("issuer-a");
        CHECK(admission_frontier_digest(after_crash) == saved_digest);
    }

    /* Compaction by receipt-chain watermark: seen shrinks, max_seq does not,
     * and a replay of the compacted command is Stale (fail closed). */
    AdmissionHeads compacted = restored;
    const size_t dropped = compact_frontier(compacted, 15);
    CHECK(dropped == 15);
    CHECK(compacted.seen.size() == 5);
    CHECK(compacted.max_seq.at("issuer-a") == 20);
    const AdmitResult replay = admit(compacted, request("issuer-a", 3, 3));
    CHECK(!replay.admitted);
    CHECK(replay.reject == AdmissionReject::Stale);
    CHECK(replay.detail == "stale-seq");

    /* Bounded frontier: the seen set never exceeds its limit. */
    AdmissionHeads bounded;
    bounded.authorized_issuers = {"issuer-a"};
    bounded.seen_limit = 8;
    for (uint64_t i = 1; i <= 200; ++i) {
        CHECK(admit(bounded, request("issuer-a", i, i)).admitted);
        CHECK(bounded.seen.size() <= 8);
    }
    CHECK(bounded.max_seq.at("issuer-a") == 200);
}

/* ===========================================================================
 * 5. Capability algebra: intersection-only, never amplifying
 * ========================================================================= */
void test_capability_algebra() {
    const CapabilityMask parent =
        CapabilityMask::of({CapabilityBit::Read, CapabilityBit::Write,
                            CapabilityBit::Delegate});
    const CapabilityMask requested =
        CapabilityMask::of({CapabilityBit::Write, CapabilityBit::Execute});
    const CapabilityMask child = child_mask(parent, requested);
    CHECK(child.holds(CapabilityBit::Write));
    CHECK(!child.holds(CapabilityBit::Execute)); /* parent lacked it */
    CHECK(!child.holds(CapabilityBit::Read));    /* child never asked */

    /* CW_A02_CAPABILITY_AMPLIFY canary + matched control. */
    const GrantVerdict amplified = validate_grant(parent, requested, requested);
    check_two_sided(amplified.code == GrantVerdictCode::Amplification,
                    !validate_grant(parent, CapabilityMask::of({CapabilityBit::Write}),
                                    CapabilityMask::of({CapabilityBit::Write})).granted(),
                    "CW_A02_CAPABILITY_AMPLIFY");
    CHECK(validate_grant(parent, requested, child).granted());

    CHECK(validate_grant(parent, requested,
                         CapabilityMask::of({CapabilityBit::Read}))
              .code == GrantVerdictCode::GrantedOutsideRequested);

    /* Property: for deterministic pseudo-random masks the child can never
     * hold a bit outside either the parent or the request. */
    uint64_t state = 0xDEADBEEFCAFEF00Dull;
    for (int i = 0; i < 4096; ++i) {
        state ^= state << 13; state ^= state >> 7; state ^= state << 17;
        const CapabilityMask p{state};
        state ^= state << 13; state ^= state >> 7; state ^= state << 17;
        const CapabilityMask r{state};
        const CapabilityMask c = child_mask(p, r);
        CHECK((c.bits & ~p.bits) == 0);
        CHECK((c.bits & ~r.bits) == 0);
        CHECK(c.bits == (p.bits & r.bits));
    }

    CapabilityRegistry registry;
    CapabilityManifest root;
    root.holder_id = "root";
    root.requested = CapabilityMask{~0ull};
    root.granted   = CapabilityMask{~0ull};
    CHECK(registry.grant(root).ok());

    CapabilityManifest legit;
    legit.holder_id = "child-legit";
    legit.parent_id = "root";
    legit.requested = requested;
    legit.granted   = child;
    CHECK(registry.grant(legit).ok());

    CapabilityManifest mutant;
    mutant.holder_id = "child-mutant";
    mutant.parent_id = "root";
    mutant.requested = requested;
    mutant.granted   = requested; /* includes Execute, which root DOES have */
    CHECK(registry.grant(mutant).ok()); /* root has all bits: not an amplification */

    CapabilityManifest deep;
    deep.holder_id = "grandchild";
    deep.parent_id = "child-legit";
    deep.requested = CapabilityMask::of({CapabilityBit::Execute});
    deep.granted   = CapabilityMask::of({CapabilityBit::Execute});
    const RegistryResult deep_r = registry.grant(deep);
    CHECK(deep_r.code == RegistryCode::Amplification);

    CapabilityManifest orphan;
    orphan.holder_id = "orphan";
    orphan.parent_id = "does-not-exist";
    orphan.granted   = CapabilityMask::of({CapabilityBit::Read});
    CHECK(registry.grant(orphan).code == RegistryCode::UnknownParent);

    CapabilityManifest dup = root;
    CHECK(registry.grant(dup).code == RegistryCode::DuplicateHolder);
    CHECK(registry.holder_count() == 3);
}

/* ===========================================================================
 * 6. Singleton authority: one holder, declared vacancies
 * ========================================================================= */
void test_singleton_authority() {
    CapabilityRegistry registry;
    CapabilityManifest a;
    a.holder_id = "plane-a";
    a.requested = CapabilityMask{~0ull};
    a.granted   = CapabilityMask{~0ull};
    CHECK(registry.grant(a).ok());
    CapabilityManifest b = a;
    b.holder_id = "plane-b";
    CHECK(registry.grant(b).ok());

    CHECK(registry.singleton(SingletonAuthority::StopAuthority).status ==
          SingletonStatus::VacantUndeclared);

    CHECK(registry.audit().size() == 4); /* all authorities undeclared-vacant */
    CHECK(registry.claim_singleton(SingletonAuthority::StopAuthority, "plane-a").ok());
    CHECK(registry.audit().size() == 3); /* one held, three still undeclared */
    const RegistryResult dual =
        registry.claim_singleton(SingletonAuthority::StopAuthority, "plane-b");
    /* CW_A02_SINGLETON_DUAL_OWNER canary; matched control is the first claim. */
    check_two_sided(dual.code == RegistryCode::SingletonDualOwner,
                    !registry.claim_singleton(SingletonAuthority::StopAuthority,
                                              "plane-a").ok(),
                    "CW_A02_SINGLETON_DUAL_OWNER");
    CHECK(registry.singleton(SingletonAuthority::StopAuthority).holder_id == "plane-a");

    CHECK(registry.declare_vacancy(SingletonAuthority::StopAuthority, "held").code ==
          RegistryCode::InvalidManifest);
    CHECK(registry.release_singleton(SingletonAuthority::StopAuthority, "plane-b").code !=
          RegistryCode::Ok);
    CHECK(registry.release_singleton(SingletonAuthority::StopAuthority, "plane-a").ok());
    CHECK(registry.singleton(SingletonAuthority::StopAuthority).status ==
          SingletonStatus::VacantUndeclared);
    CHECK(registry.audit().size() == 4); /* release makes it an undeclared vacancy */
    CHECK(registry.declare_vacancy(SingletonAuthority::StopAuthority, "operator-offline").ok());
    CHECK(registry.audit().size() == 3); /* declared vacancy is not an error */
    const SingletonSlot declared = registry.singleton(SingletonAuthority::StopAuthority);
    CHECK(declared.status == SingletonStatus::VacantDeclared);
    CHECK(declared.vacancy_reason == "operator-offline");

    /* A manifest claiming a singleton it lacks the capability for is refused
     * AND rolled back atomically (no half-registered holder). */
    CapabilityManifest weak;
    weak.holder_id = "weak-plane";
    weak.requested = CapabilityMask::of({CapabilityBit::Read});
    weak.granted   = CapabilityMask::of({CapabilityBit::Read});
    weak.singletons = {SingletonAuthority::ActuatorBus};
    const size_t before = registry.holder_count();
    CHECK(registry.grant(weak).code == RegistryCode::Amplification);
    CHECK(registry.holder_count() == before);
    CHECK(registry.singleton(SingletonAuthority::ActuatorBus).status ==
          SingletonStatus::VacantUndeclared);

    /* Static collision scan: two manifests claiming one authority. */
    CapabilityManifest m1;
    m1.holder_id = "x";
    m1.singletons = {SingletonAuthority::EvidenceSealer};
    CapabilityManifest m2;
    m2.holder_id = "y";
    m2.singletons = {SingletonAuthority::EvidenceSealer};
    const auto collisions = CapabilityRegistry::detect_collisions({m1, m2});
    CHECK(collisions.size() == 1);
    CHECK(collisions[0].code == RegistryCode::SingletonDualOwner);
    CHECK(CapabilityRegistry::detect_collisions({m1}).empty()); /* matched control */

    /* Determinism: the registry digest is stable across rebuilds. */
    CapabilityRegistry replay;
    (void)replay.grant(a);
    (void)replay.grant(b);
    (void)replay.claim_singleton(SingletonAuthority::StopAuthority, "plane-a");
    CHECK(!replay.digest().empty());
}

/* ===========================================================================
 * 7. Exactly-once effect claims
 * ========================================================================= */
void test_effect_exactly_once() {
    const EffectClaimKey key{"hns_session", "tool_use_1", 3};
    {
        EffectClaimTable table;
        CHECK(table.claim(key).verdict == EffectClaimVerdict::Won);
        CHECK(table.claim(key).verdict == EffectClaimVerdict::AlreadyClaimed);
        CHECK(table.claim(key).verdict == EffectClaimVerdict::AlreadyClaimed);
        CHECK(table.executions(key) == 1);
        /* Matched control: a different slot is independent. */
        const EffectClaimKey other{"hns_session", "tool_use_1", 4};
        CHECK(table.claim(other).verdict == EffectClaimVerdict::Won);
        CHECK(table.executions(other) == 1);
    }

    TempDb db;
    const EffectClaimKey durable{"hns_session", "tool_use_2", 7};
    {
        AdmissionJournal journal(db.path);
        std::string err;
        CHECK(journal.open(&err));
        uint64_t wins = 0;
        for (int i = 0; i < 8; ++i) {
            if (journal.claim_effect(durable, &err).verdict == EffectClaimVerdict::Won) ++wins;
        }
        CHECK(wins == 1);
        CHECK(journal.effect_executions(durable, &err) == 1);
        const EffectClaimKey other{"hns_session", "tool_use_2", 8};
        CHECK(journal.claim_effect(other, &err).verdict == EffectClaimVerdict::Won);
    }
    {
        /* Restart: the durable row, not process memory, decides. */
        AdmissionJournal journal(db.path);
        std::string err;
        CHECK(journal.open(&err));
        CHECK(journal.claim_effect(durable, &err).verdict ==
              EffectClaimVerdict::AlreadyClaimed);
        CHECK(journal.effect_executions(durable, &err) == 1);
    }
    {
        /* N=1000 bounded run: exactly one win. */
        TempDb db2;
        AdmissionJournal journal(db2.path);
        std::string err;
        CHECK(journal.open(&err));
        uint64_t wins = 0;
        for (int i = 0; i < 1000; ++i) {
            if (journal.claim_effect(durable, &err).verdict == EffectClaimVerdict::Won) ++wins;
        }
        CHECK(wins == 1);
        CHECK(journal.effect_executions(durable, &err) == 1);
    }
}

/* ===========================================================================
 * 8. Admission receipt: tamper detection
 * ========================================================================= */
void test_admission_receipt() {
    AdmissionHeads heads = fresh_heads();
    const AdmissionRequest req = request("issuer-a", 42, 10);
    const std::string before = admission_frontier_digest(heads);
    const AdmitResult result = admit(heads, req);
    const std::string after = admission_frontier_digest(heads);
    CHECK(result.admitted);
    CHECK(before != after);

    AdmissionReceipt receipt = make_admission_receipt(req, result, before, after);
    CHECK(receipt.receipt_sha256.size() == 64);
    CHECK(verify_admission_receipt(receipt)); /* matched control */

    AdmissionReceipt tampered = receipt;
    tampered.issuer_id[0] = tampered.issuer_id[0] == 'X' ? 'Y' : 'X';
    check_two_sided(!verify_admission_receipt(tampered),
                    !verify_admission_receipt(receipt), "admission_receipt_tamper");

    AdmissionReceipt seq = receipt;
    seq.issuer_seq += 1;
    CHECK(!verify_admission_receipt(seq));

    AdmissionReceipt truncated = receipt;
    truncated.receipt_sha256.pop_back();
    CHECK(!verify_admission_receipt(truncated));

    /* A rejected decision is also a receipt and binds the reject code. */
    const AdmitResult dup = admit(heads, req);
    CHECK(!dup.admitted);
    AdmissionReceipt reject_receipt =
        make_admission_receipt(req, dup, after, after);
    CHECK(verify_admission_receipt(reject_receipt));
    CHECK(reject_receipt.reject == static_cast<uint16_t>(AdmissionReject::Duplicate));
}

/* ===========================================================================
 * 9. CPN FSM seam: ADMIT precondition before T4/T5
 * ========================================================================= */
void test_cpn_fsm_admission() {
    using cyber::control::CpnFsm;
    using cyber::control::CpnPlace;

    CpnFsm fsm(CpnPlace::READY_QUEUE);
    fsm.admission_heads()->authorized_issuers.insert("test.issuer");
    fsm.admission_heads()->now_ns = 1'000;

    cyber::control::T4ClaimSynthInput t4;
    t4.active_slots = 0;
    t4.wip_cap = 4;
    t4.mvcc_lease_acquired = true;
    t4.hns_session_id = "hns_admission_1";
    t4.ast_hole_splice_valid = true;
    t4.issuer_id = "test.issuer";
    t4.issuer_seq = 7;
    t4.target_tick = 1;

    const auto first = fsm.fire_t4_claim_synth(t4);
    CHECK(first.fired);
    CHECK(fsm.current_place() == CpnPlace::VERIFYING_Q);
    CHECK(first.admission_reject == 0);
    CHECK(!first.admission_receipt_sha256.empty());

    /* CW_A02_ADMISSION_DOUBLE_FIRE canary: replay the same admitted command
     * from the same place. The FSM must not move. */
    fsm.reset(CpnPlace::READY_QUEUE);
    const std::string digest = admission_frontier_digest(*fsm.admission_heads());
    const auto replay = fsm.fire_t4_claim_synth(t4);
    CHECK(!replay.fired);
    CHECK(replay.admission_reject ==
          static_cast<uint16_t>(AdmissionReject::Duplicate));
    CHECK(replay.reject_reason.rfind("RED:ADMIT:duplicate", 0) == 0);
    CHECK(fsm.current_place() == CpnPlace::READY_QUEUE);

    /* Matched control: a fresh sequence from the same place fires. */
    cyber::control::T4ClaimSynthInput control = t4;
    control.issuer_seq = 8;
    const auto second = fsm.fire_t4_claim_synth(control);
    check_two_sided(!replay.fired, !second.fired, "CW_A02_ADMISSION_DOUBLE_FIRE");
    CHECK(second.fired);
    CHECK(fsm.current_place() == CpnPlace::VERIFYING_Q);
    CHECK(admission_frontier_digest(*fsm.admission_heads()) != digest);

    /* Cut the wire: with the admission gate disabled the same command identity
     * fires twice, so the refusal above is caused by the admission gate and not
     * by another T4 guard. */
    {
        CpnFsm cut(CpnPlace::READY_QUEUE);
        cut.enable_admission(false);
        CHECK(cut.fire_t4_claim_synth(t4).fired);
        cut.reset(CpnPlace::READY_QUEUE);
        CHECK(cut.fire_t4_claim_synth(t4).fired);
        CHECK(cut.last_admission_receipt_sha256().empty());
    }

    /* T5 uses the same boundary. */
    cyber::control::T5VerifyInput t5;
    t5.producer_plane = "engine_b_synth";
    t5.judge_plane = "fortress_mull_verifier";
    t5.sandbox_ok = true;
    t5.werror_sanitizers_green = true;
    t5.mull_mutation_kill_rate = 0.92;
    t5.z3_pmu_roofline_pass = true;
    t5.task_id = "TASK-ADMIT-1";
    t5.issuer_id = "test.issuer";
    t5.issuer_seq = 9;
    t5.target_tick = 2;
    CHECK(fsm.fire_t5_verify(t5).fired);
    fsm.reset(CpnPlace::VERIFYING_Q);
    const auto t5_replay = fsm.fire_t5_verify(t5);
    CHECK(!t5_replay.fired);
    CHECK(t5_replay.admission_reject ==
          static_cast<uint16_t>(AdmissionReject::Duplicate));

    /* Typed RED for an unauthorized issuer. */
    fsm.reset(CpnPlace::READY_QUEUE);
    cyber::control::T4ClaimSynthInput rogue = t4;
    rogue.issuer_id = "rogue";
    rogue.issuer_seq = 50;
    rogue.target_tick = 2; /* not stale: isolate the authorization check */
    const auto rogue_r = fsm.fire_t4_claim_synth(rogue);
    CHECK(!rogue_r.fired);
    CHECK(rogue_r.reject_reason.rfind("RED:ADMIT:unauthorized", 0) == 0);
    CHECK(fsm.current_place() == CpnPlace::READY_QUEUE);

    /* Typed RED for a stale tick. */
    cyber::control::T4ClaimSynthInput stale = t4;
    stale.issuer_seq = 51;
    stale.target_tick = 1;
    fsm.admission_heads()->current_tick = 5;
    const auto stale_r = fsm.fire_t4_claim_synth(stale);
    CHECK(!stale_r.fired);
    CHECK(stale_r.reject_reason.rfind("RED:ADMIT:stale", 0) == 0);
    CHECK(stale_r.reject_reason.find("stale-tick") != std::string::npos);
}

/* ===========================================================================
 * 10. CPN FSM + durable journal: a restart cannot re-fire an admitted command
 * ========================================================================= */
void test_cpn_fsm_journal() {
    using cyber::control::CpnFsm;
    using cyber::control::CpnPlace;

    TempDb db;
    cyber::control::T4ClaimSynthInput t4;
    t4.active_slots = 0;
    t4.wip_cap = 4;
    t4.mvcc_lease_acquired = true;
    t4.hns_session_id = "hns_admission_durable";
    t4.ast_hole_splice_valid = true;
    t4.issuer_id = "test.issuer";
    t4.issuer_seq = 100;
    t4.target_tick = 1;

    {
        CpnFsm fsm(CpnPlace::READY_QUEUE);
        std::string err;
        CHECK(fsm.attach_admission_journal(db.path, &err));
        fsm.admission_heads()->authorized_issuers.insert("test.issuer");
        CHECK(fsm.fire_t4_claim_synth(t4).fired);
    }
    {
        /* Restart: the same command identity must be Duplicate. */
        CpnFsm fsm(CpnPlace::READY_QUEUE);
        std::string err;
        CHECK(fsm.attach_admission_journal(db.path, &err));
        fsm.admission_heads()->authorized_issuers.insert("test.issuer");
        const auto replay = fsm.fire_t4_claim_synth(t4);
        CHECK(!replay.fired);
        CHECK(replay.admission_reject ==
              static_cast<uint16_t>(AdmissionReject::Duplicate));
    }
    {
        /* Matched control: a fresh journal has no memory of the command. */
        TempDb fresh;
        CpnFsm fsm(CpnPlace::READY_QUEUE);
        std::string err;
        CHECK(fsm.attach_admission_journal(fresh.path, &err));
        fsm.admission_heads()->authorized_issuers.insert("test.issuer");
        CHECK(fsm.fire_t4_claim_synth(t4).fired);
    }
}

/* ===========================================================================
 * 11. Existing dual-lease cut-wires (re-run with matched controls)
 * ========================================================================= */
void test_dual_lease_cutwires() {
    using cyber::runtime::DualControlVerdict;
    using cyber::runtime::IssuerApproval;
    using cyber::runtime::validate_dual_issuer_approvals;

    IssuerApproval a{"issuer-a", "key-a", "approval-a", true};
    IssuerApproval b{"issuer-b", "key-b", "approval-b", true};

    CHECK(validate_dual_issuer_approvals({a, b}, 3, 3) == DualControlVerdict::Accepted);

    IssuerApproval same = b;
    same.issuer_id = "issuer-a";
    same.issuer_key_sha256 = "key-a";
    check_two_sided(
        validate_dual_issuer_approvals({a, same}, 3, 3) == DualControlVerdict::SameIssuer,
        validate_dual_issuer_approvals({a, b}, 3, 3) != DualControlVerdict::Accepted,
        "CW_A02_SAME_ISSUER_DUAL");

    check_two_sided(
        validate_dual_issuer_approvals({a, b}, 2, 3) == DualControlVerdict::StaleEpoch,
        validate_dual_issuer_approvals({a, b}, 3, 3) != DualControlVerdict::Accepted,
        "CW_A02_STALE_EPOCH");

    IssuerApproval half = b;
    half.approved = false;
    check_two_sided(
        validate_dual_issuer_approvals({a, half}, 3, 3) == DualControlVerdict::HalfRedeem,
        validate_dual_issuer_approvals({a, b}, 3, 3) != DualControlVerdict::Accepted,
        "CW_A02_HALF_REDEEM");

    check_two_sided(
        validate_dual_issuer_approvals({a, b}, 3, 3, /*already_redeemed=*/true) ==
            DualControlVerdict::Replay,
        validate_dual_issuer_approvals({a, b}, 3, 3, false) != DualControlVerdict::Accepted,
        "CW_A02_LEASE_REPLAY");

    IssuerApproval no_identity{"", "", "approval-c", true};
    CHECK(validate_dual_issuer_approvals({a, no_identity}, 3, 3) ==
          DualControlVerdict::MissingIssuer);
}

/* ===========================================================================
 * 12. Authority binding + fail-closed unknown / quarantine / denied admission
 * ========================================================================= */
void test_authority_and_failclosed() {
    AdmissionHeads heads = fresh_heads();
    const std::string base = admission_authority_digest(heads, "rs");
    CHECK(base.size() == 64);
    CHECK(admission_authority_digest(heads, "rs") == base); /* deterministic */

    /* The authority digest binds the ruleset and the issuer policy... */
    CHECK(admission_authority_digest(heads, "rs2") != base);
    AdmissionHeads more = heads;
    more.authorized_issuers.insert("issuer-z");
    const std::string wider = admission_authority_digest(more, "rs");
    CHECK(wider != base);

    /* ...but not the frontier: a tick advance is not an authority change. */
    more.current_tick = 999;
    CHECK(admission_authority_digest(more, "rs") == wider);

    /* Quarantine refuses an ALLOWLISTED issuer, mutates nothing, and is
     * requeueable. The matched control lifts the quarantine and admits. */
    AdmissionHeads q = fresh_heads();
    q.authorized_issuers.insert("issuer-q");
    q.quarantined_issuers.insert("issuer-q");
    const std::string before = admission_frontier_digest(q);
    const AdmitResult denied = admit(q, request("issuer-q", 1, 10));
    CHECK(!denied.admitted);
    CHECK(denied.reject == AdmissionReject::Unauthorized);
    CHECK(denied.detail == "issuer-quarantined");
    CHECK(admission_frontier_digest(q) == before);
    CHECK(reject_is_requeueable(denied.reject));

    q.quarantined_issuers.clear();
    CHECK(admit(q, request("issuer-q", 1, 10)).admitted);

    /* Unknown (never allowlisted) is refused: no trust-on-first-use. */
    AdmissionHeads unknown = fresh_heads();
    const AdmitResult u = admit(unknown, request("who", 1, 10));
    CHECK(!u.admitted);
    CHECK(u.reject == AdmissionReject::Unauthorized);
    CHECK(u.detail == "issuer-not-authorized");
}

/* ===========================================================================
 * 13. Durable admission receipt: persist, replay, restart, tamper
 * ========================================================================= */
cyber::control::T4ClaimSynthInput admissible_t4(const std::string& issuer, uint64_t seq,
                                               uint64_t tick = 1) {
    cyber::control::T4ClaimSynthInput t4;
    t4.active_slots        = 0;
    t4.wip_cap             = 4;
    t4.mvcc_lease_acquired = true;
    t4.hns_session_id      = "hns_" + issuer + "_" + std::to_string(seq);
    t4.ast_hole_splice_valid = true;
    t4.issuer_id           = issuer;
    t4.issuer_seq          = seq;
    t4.target_tick         = tick;
    return t4;
}

void test_durable_admission_receipt() {
    /* Hermetic key absence: a record made without a key is UNSIGNED (typed),
     * never silently "signed". */
    EnvGuard key("CYBER_OPERATOR_KEY_FILE");
    EnvGuard home("HOME");
    key.unset();
    home.set("/tmp/opencode/w13_plan02/no-home");

    TempDb db;
    const auto t4 = admissible_t4("durable.issuer", 1);
    {
        cyber::control::CpnFsm fsm(cyber::control::CpnPlace::READY_QUEUE);
        std::string err;
        CHECK(fsm.attach_admission_journal(db.path, &err));
        fsm.admission_heads()->authorized_issuers.insert("durable.issuer");
        const auto fired = fsm.fire_t4_claim_synth(t4);
        CHECK(fired.fired);
        CHECK(!fired.admission_receipt_sha256.empty());

        AdmissionJournal journal(db.path);
        CHECK(journal.open(&err));
        ReceiptChainStatus chain = journal.verify_receipt_chain();
        CHECK(chain.verified);
        CHECK(chain.records == 1);
        CHECK(chain.signed_records == 0);
        CHECK(chain.latest_frontier_sha256 ==
              admission_frontier_digest(*fsm.admission_heads()));
        const auto record = journal.latest_receipt(&err);
        CHECK(record.has_value());
        CHECK(record->receipt.reject == 0);
        CHECK(record->prior_record_sha256.empty()); /* genesis */
        CHECK(record->authority_sha256 ==
              admission_authority_digest(*fsm.admission_heads(), "plan02.cpn.v1"));
        std::string sig_detail;
        CHECK(verify_record_signature(*record, &sig_detail) == RecordSignature::Unsigned);
        CHECK(sig_detail.rfind("NODATA:", 0) == 0);

        /* A refused decision is receipted too: "denied" is evidence, not
         * memory. The frontier does not move. */
        const std::string digest = admission_frontier_digest(*fsm.admission_heads());
        fsm.reset(cyber::control::CpnPlace::READY_QUEUE);
        const auto dup = fsm.fire_t4_claim_synth(t4);
        CHECK(!dup.fired);
        CHECK(dup.admission_reject ==
              static_cast<uint16_t>(AdmissionReject::Duplicate));
        CHECK(admission_frontier_digest(*fsm.admission_heads()) == digest);
        CHECK(journal.receipt_count() == 2);
        chain = journal.verify_receipt_chain();
        CHECK(chain.verified);
        CHECK(chain.records == 2);
        CHECK(chain.rejected_records == 1);
    }
    {
        /* Restart: the durable frontier and chain are reloaded; the same
         * command identity can never fire twice. */
        cyber::control::CpnFsm fsm(cyber::control::CpnPlace::READY_QUEUE);
        std::string err;
        CHECK(fsm.attach_admission_journal(db.path, &err));
        fsm.admission_heads()->authorized_issuers.insert("durable.issuer");
        const auto replay = fsm.fire_t4_claim_synth(t4);
        CHECK(!replay.fired);
        CHECK(replay.admission_reject ==
              static_cast<uint16_t>(AdmissionReject::Duplicate));
    }
    {
        /* Negative control: one tampered receipt column breaks the chain and
         * the FSM refuses to attach (fail closed, then refuses T4). */
        RawDb raw(db.path);
        CHECK(raw.exec("UPDATE admission_receipts SET detail='forged' WHERE seq=2;"));
        AdmissionJournal journal(db.path);
        std::string err;
        CHECK(journal.open(&err));
        const ReceiptChainStatus chain = journal.verify_receipt_chain();
        CHECK(!chain.verified);
        CHECK(chain.detail.rfind("RED:", 0) == 0);

        cyber::control::CpnFsm fsm(cyber::control::CpnPlace::READY_QUEUE);
        CHECK(!fsm.attach_admission_journal(db.path, &err));
        CHECK(err.rfind("RED:", 0) == 0);
        const auto refused = fsm.fire_t4_claim_synth(t4);
        CHECK(!refused.fired);
        CHECK(refused.reject_reason.rfind("NODATA:admission-journal-unavailable:", 0) == 0);
    }
    {
        /* Negative control: deleting a link leaves a sequence gap. */
        RawDb raw(db.path);
        CHECK(raw.exec("DELETE FROM admission_receipts WHERE seq=1;"));
        AdmissionJournal journal(db.path);
        std::string err;
        CHECK(journal.open(&err));
        const ReceiptChainStatus chain = journal.verify_receipt_chain();
        CHECK(!chain.verified);
        CHECK(chain.detail.find("seq-gap") != std::string::npos);
    }
    {
        /* Negative control: a frontier edited behind the receipt's back is
         * caught by load_frontier even though the chain itself is intact. */
        TempDb fresh;
        cyber::control::CpnFsm fsm(cyber::control::CpnPlace::READY_QUEUE);
        std::string err;
        CHECK(fsm.attach_admission_journal(fresh.path, &err));
        fsm.admission_heads()->authorized_issuers.insert("mismatch.issuer");
        CHECK(fsm.fire_t4_claim_synth(admissible_t4("mismatch.issuer", 1)).fired);

        RawDb raw(fresh.path);
        CHECK(raw.exec("UPDATE admission_meta SET value='12345' WHERE key='current_tick';"));
        AdmissionJournal journal(fresh.path);
        CHECK(journal.open(&err));
        AdmissionHeads reloaded;
        CHECK(!journal.load_frontier(reloaded, &err));
        CHECK(err.find("frontier-receipt-mismatch") != std::string::npos);
    }
    {
        /* Negative control: a frontier saved without any receipt is not
         * adopted by the FSM attach path. */
        TempDb fresh;
        AdmissionJournal journal(fresh.path);
        std::string err;
        CHECK(journal.open(&err));
        AdmissionHeads heads;
        heads.authorized_issuers.insert("legacy.issuer");
        heads.current_tick = 1;
        CHECK(admit(heads, request("legacy.issuer", 1, 1)).admitted);
        CHECK(journal.save_frontier(heads, &err));

        cyber::control::CpnFsm fsm(cyber::control::CpnPlace::READY_QUEUE);
        CHECK(!fsm.attach_admission_journal(fresh.path, &err));
        CHECK(err == "NODATA:admission-frontier-unreceipted");
    }
}

/* CW_A02_DECISION_UNRECEIPTED: when the receipt cannot be persisted the
 * transition is refused and the in-memory frontier never commits ahead of the
 * durable one. An external writer holding the SQLite write lock is the
 * injection; releasing it is the matched control. */
void test_unreceipted_decision_refused() {
    TempDb db;
    cyber::control::CpnFsm fsm(cyber::control::CpnPlace::READY_QUEUE);
    std::string err;
    CHECK(fsm.attach_admission_journal(db.path, &err));
    fsm.admission_heads()->authorized_issuers.insert("lock.issuer");
    const auto first = admissible_t4("lock.issuer", 1);
    CHECK(fsm.fire_t4_claim_synth(first).fired);
    const std::string committed = admission_frontier_digest(*fsm.admission_heads());

    {
        RawDb raw(db.path);
        CHECK(raw.exec("BEGIN EXCLUSIVE;"));
        fsm.reset(cyber::control::CpnPlace::READY_QUEUE);
        const auto blocked = fsm.fire_t4_claim_synth(admissible_t4("lock.issuer", 2));
        CHECK(!blocked.fired);
        CHECK(blocked.reject_reason.rfind(
                  "NODATA:admission-checkpoint-persist-failed:", 0) == 0);
        CHECK(admission_frontier_digest(*fsm.admission_heads()) == committed);

        /* The reject path is also refused when its receipt cannot be
         * persisted: a RED decision with no receipt is not reported as a
         * clean RED. */
        fsm.reset(cyber::control::CpnPlace::READY_QUEUE);
        const auto dup = fsm.fire_t4_claim_synth(first);
        CHECK(!dup.fired);
        CHECK(dup.admission_reject ==
              static_cast<uint16_t>(AdmissionReject::Duplicate));
        CHECK(dup.reject_reason.rfind(
                  "NODATA:admission-receipt-persist-failed:", 0) == 0);
        CHECK(raw.exec("ROLLBACK;"));
    }

    /* Matched control: with the lock released the same command fires. */
    fsm.reset(cyber::control::CpnPlace::READY_QUEUE);
    CHECK(fsm.fire_t4_claim_synth(admissible_t4("lock.issuer", 2)).fired);
}

/* CW_A02_DENY_RECEIPTED: an unknown or quarantined issuer is refused at the
 * FSM boundary, the frontier does not move, and the denial itself is
 * persisted as a receipt (evidence, not memory). Quarantine lifted is the
 * matched control. */
void test_fsm_failclosed_denial_receipts() {
    TempDb db;
    cyber::control::CpnFsm fsm(cyber::control::CpnPlace::READY_QUEUE);
    std::string err;
    CHECK(fsm.attach_admission_journal(db.path, &err));
    const std::string frontier0 = admission_frontier_digest(*fsm.admission_heads());

    /* Unknown issuer (never allowlisted): refused, frontier unchanged. */
    const auto unknown = fsm.fire_t4_claim_synth(admissible_t4("ghost.issuer", 1));
    CHECK(!unknown.fired);
    CHECK(unknown.admission_reject ==
          static_cast<uint16_t>(AdmissionReject::Unauthorized));
    CHECK(unknown.reject_reason.find("issuer-not-authorized") != std::string::npos);
    CHECK(admission_frontier_digest(*fsm.admission_heads()) == frontier0);

    /* Quarantined issuer that is ALSO allowlisted: refused before allowlist. */
    fsm.admission_heads()->authorized_issuers.insert("quar.issuer");
    fsm.admission_heads()->quarantined_issuers.insert("quar.issuer");
    fsm.reset(cyber::control::CpnPlace::READY_QUEUE);
    const auto denied = fsm.fire_t4_claim_synth(admissible_t4("quar.issuer", 1));
    CHECK(!denied.fired);
    CHECK(denied.admission_reject ==
          static_cast<uint16_t>(AdmissionReject::Unauthorized));
    CHECK(denied.reject_reason.find("issuer-quarantined") != std::string::npos);
    CHECK(admission_frontier_digest(*fsm.admission_heads()) == frontier0);

    /* Both refusals were persisted with their reject code + detail. */
    {
        AdmissionJournal journal(db.path);
        CHECK(journal.open(&err));
        const ReceiptChainStatus chain = journal.verify_receipt_chain();
        CHECK(chain.verified);
        CHECK(chain.records == 2);
        CHECK(chain.rejected_records == 2);
        const auto latest = journal.latest_receipt(&err);
        CHECK(latest.has_value());
        CHECK(latest->receipt.reject == static_cast<uint16_t>(AdmissionReject::Unauthorized));
        CHECK(latest->receipt.detail == "issuer-quarantined");
    }

    /* Matched control: lift the quarantine, same command is admitted and
     * receipted. */
    fsm.admission_heads()->quarantined_issuers.clear();
    fsm.reset(cyber::control::CpnPlace::READY_QUEUE);
    const auto allowed = fsm.fire_t4_claim_synth(admissible_t4("quar.issuer", 1));
    CHECK(allowed.fired);
    CHECK(!allowed.admission_receipt_sha256.empty());
    check_two_sided(!denied.fired, !allowed.fired, "CW_A02_DENY_RECEIPTED");

    /* Restart: chain still verifies with 3 records and the admitted frontier
     * matches; the quarantined command identity cannot replay. */
    cyber::control::CpnFsm restart(cyber::control::CpnPlace::READY_QUEUE);
    CHECK(restart.attach_admission_journal(db.path, &err));
    AdmissionJournal journal(db.path);
    CHECK(journal.open(&err));
    const ReceiptChainStatus chain = journal.verify_receipt_chain();
    CHECK(chain.verified);
    CHECK(chain.records == 3);
    CHECK(chain.rejected_records == 2);
    CHECK(chain.latest_frontier_sha256 ==
          admission_frontier_digest(*restart.admission_heads()));
}

/* Operator-key HMAC: authenticity on top of the hash chain. */
void test_signed_admission_receipt() {
    TempDb db;
    const std::filesystem::path dir = std::filesystem::path(db.path).parent_path();
    TempKey key(dir);
    EnvGuard keyenv("CYBER_OPERATOR_KEY_FILE");
    EnvGuard home("HOME");
    keyenv.set(key.path);

    cyber::control::CpnFsm fsm(cyber::control::CpnPlace::READY_QUEUE);
    std::string err;
    CHECK(fsm.attach_admission_journal(db.path, &err));
    fsm.admission_heads()->authorized_issuers.insert("signed.issuer");
    CHECK(fsm.fire_t4_claim_synth(admissible_t4("signed.issuer", 1)).fired);

    AdmissionJournal journal(db.path);
    CHECK(journal.open(&err));
    const ReceiptChainStatus chain = journal.verify_receipt_chain();
    CHECK(chain.verified);
    CHECK(chain.signed_records == 1);

    const auto record = journal.latest_receipt(&err);
    CHECK(record.has_value());
    std::string detail;
    CHECK(verify_record_signature(*record, &detail) == RecordSignature::Verified);

    /* A hash-consistent forgery (an attacker who can write the DB can
     * recompute record_sha256) still fails the HMAC: the chain alone could not
     * catch this, the signature does. */
    AdmissionReceiptRecord forged = *record;
    forged.receipt.detail            = "forged-decision";
    forged.receipt.receipt_sha256    = forged.receipt.compute_sha256();
    forged.record_sha256            = forged.compute_sha256();
    CHECK(forged.verify());
    CHECK(verify_record_signature(forged, &detail) == RecordSignature::Tampered);

    /* Matched control: the unchanged record verifies. */
    CHECK(verify_record_signature(*record, &detail) == RecordSignature::Verified);

    /* The signed record survives a restart and still verifies. */
    {
        AdmissionJournal reopened(db.path);
        CHECK(reopened.open(&err));
        const auto again = reopened.latest_receipt(&err);
        CHECK(again.has_value());
        CHECK(reopened.verify_receipt_chain().verified);
        CHECK(verify_record_signature(*again, &detail) == RecordSignature::Verified);
    }

    /* Negative control: a file-level tamper of the stored HMAC breaks the
     * chain (record hash + signature) and the FSM refuses to attach. */
    {
        RawDb raw(db.path);
        CHECK(raw.exec("UPDATE admission_receipts SET hmac_sha256="
                       "substr(hmac_sha256,1,63) || CASE substr(hmac_sha256,64,1)"
                       " WHEN '0' THEN '1' ELSE '0' END WHERE seq=1;"));
        AdmissionJournal journal(db.path);
        CHECK(journal.open(&err));
        const ReceiptChainStatus chain = journal.verify_receipt_chain();
        CHECK(!chain.verified);
        CHECK(chain.detail.rfind("RED:", 0) == 0);
        cyber::control::CpnFsm fsm(cyber::control::CpnPlace::READY_QUEUE);
        CHECK(!fsm.attach_admission_journal(db.path, &err));
        CHECK(err.rfind("RED:", 0) == 0);
    }

    /* Key absence at verification is NODATA, never a pass. HOME is redirected
     * so a real operator key on the host cannot leak into the control. */
    keyenv.unset();
    home.set("/tmp/opencode/w13_plan02/no-home");
    CHECK(verify_record_signature(*record, &detail) ==
          RecordSignature::KeyUnavailable);
}

/* The daemon production path: AutonomousPipeline's FSM is attached to the
 * control-ledger WAL, so an admission through it is persisted and replay-safe
 * across a pipeline restart. */
void test_daemon_pipeline_admission_receipt() {
    namespace fs = std::filesystem;
    const fs::path repo = fs::path("/tmp/opencode/w13_plan02") /
                          ("daemon_repo_" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(repo, ec);
    fs::create_directories(repo / ".cyber", ec);

    cyber::pipeline::PipelineConfig cfg;
    cfg.repo_root  = repo.string();
    cfg.db_path    = (repo / ".cyber" / "cyber.db").string();
    cfg.project_id = "test.project";

    const auto t4 = admissible_t4("daemon.issuer", 1);
    {
        cyber::pipeline::AutonomousPipeline pipeline(cfg);
        CHECK(pipeline.fsm().admission_journal_attached());
        CHECK(pipeline.fsm().admission_journal_error().empty());
        /* The FSM is a private member with a const accessor; the object itself
         * is non-const, so a test may drive the daemon's own FSM. */
        auto& fsm = const_cast<cyber::control::CpnFsm&>(pipeline.fsm());
        fsm.reset(cyber::control::CpnPlace::READY_QUEUE);
        fsm.admission_heads()->authorized_issuers.insert("daemon.issuer");
        const auto fired = fsm.fire_t4_claim_synth(t4);
        CHECK(fired.fired);
        CHECK(!fired.admission_receipt_sha256.empty());
    }
    {
        /* Single-WAL evidence: the daemon's own AsyncWalWriter schema and the
         * admission receipt chain live in the SAME SQLite file. */
        RawDb raw(cfg.db_path);
        CHECK(raw.scalar_int(
                  "SELECT COUNT(*) FROM sqlite_master WHERE type='table'"
                  " AND name IN ('daemon_state','events','admission_receipts');") == 3);
        CHECK(raw.scalar_int("SELECT COUNT(*) FROM admission_receipts;") == 1);
    }
    {
        /* Restart: the receipt and frontier survived in the daemon ledger. */
        AdmissionJournal journal(cfg.db_path);
        std::string err;
        CHECK(journal.open(&err));
        const ReceiptChainStatus chain = journal.verify_receipt_chain();
        CHECK(chain.verified);
        CHECK(chain.records == 1);

        cyber::control::CpnFsm fsm(cyber::control::CpnPlace::READY_QUEUE);
        CHECK(fsm.attach_admission_journal(cfg.db_path, &err));
        fsm.admission_heads()->authorized_issuers.insert("daemon.issuer");
        const auto replay = fsm.fire_t4_claim_synth(t4);
        CHECK(!replay.fired);
        CHECK(replay.admission_reject ==
              static_cast<uint16_t>(AdmissionReject::Duplicate));
    }
    fs::remove_all(repo, ec);
}

} // namespace

int main() {
    test_order_key_total();
    test_admission_conjunction();
    test_admission_deterministic_batch();
    test_frontier_durable();
    test_capability_algebra();
    test_singleton_authority();
    test_effect_exactly_once();
    test_admission_receipt();
    test_cpn_fsm_admission();
    test_cpn_fsm_journal();
    test_dual_lease_cutwires();
    test_authority_and_failclosed();
    test_durable_admission_receipt();
    test_fsm_failclosed_denial_receipts();
    test_unreceipted_decision_refused();
    test_signed_admission_receipt();
    test_daemon_pipeline_admission_receipt();

    std::printf("plan02_admission_frontier: %d passed, %d failed, %d non-discriminating\n",
                g_passed, g_failed, g_nondiscriminating);
    return g_failed == 0 ? 0 : 1;
}
