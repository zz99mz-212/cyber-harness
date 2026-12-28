/*
 * Coverage accounting fixture test.
 *
 * The fixture project is written under a per-process scratch root (see
 * tests/scratch_root.hpp) and exercises every classification the engine must
 * get right:
 *   (a) a fully wired symbol   (declared in a header, defined in a source,
 *                              called from production and from a test)
 *   (b) an orphan declaration  (no definition, no reference)
 *   (c) a defined-but-never-referenced function
 *   (d) a header declaration with a missing definition
 *   (e) an unparsable file      (unbalanced braces -> NoData, never dropped)
 * plus determinism of the ledger digest and max_files truncation reporting.
 */

#include "cyber/accounting.hpp"

#include "scratch_root.hpp"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace cyber::acct;

namespace {

test_support::ScratchRoot g_scratch;

int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << "CHECK failed: " #cond " (line " << __LINE__ << ")\n";   \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

void write_file(const fs::path& p, const std::string& content) {
    fs::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out << content;
}

const Entity* find_entity(const AccountingReport& r, const std::string& name) {
    for (const auto& e : r.entities)
        if (e.name == name) return &e;
    return nullptr;
}

bool nodata_starts_with(const AccountingReport& r, const std::string& prefix) {
    for (const auto& s : r.nodata)
        if (s.rfind(prefix, 0) == 0) return true;
    return false;
}

std::string read_all(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

const std::string kReceipt = std::string(64, 'a');          /* valid SHA-256 shape */
const std::string kShortReceipt = std::string(63, 'a');     /* 63 hex -> refused */
const std::string kNonHexReceipt = std::string(63, 'a') + "z"; /* non-hex -> refused */

Entity make_symbol(EntityKind kind, const std::string& scope, const std::string& name) {
    Entity e;
    e.kind = kind;
    e.scope = scope;
    e.name = name;
    e.file = "fixture.cpp";
    e.line = 1;
    e.flags = 1u << static_cast<unsigned>(Disposition::Defined);
    return e;
}

SymbolDispositionRecord make_record(const Entity& e, SymbolDisposition disposition,
                                    const std::string& target = {},
                                    const std::string& receipt = {}) {
    SymbolDispositionRecord r;
    r.symbol = symbol_key(e);
    r.disposition = disposition;
    r.target = target;
    r.receipt = receipt;
    return r;
}

/* (a)(c)(d): recording is validated, idempotent and conflict-typed. */
void test_disposition_recording() {
    DispositionLedger ledger;
    const Entity foo = make_symbol(EntityKind::Function, "demo", "foo");
    const SymbolDispositionRecord migrated = make_record(foo, SymbolDisposition::Migrated,
                                                         "demo::foo2");

    RecordResult r = record_disposition(ledger, migrated);
    CHECK(r.outcome == RecordOutcome::Recorded);
    CHECK(ledger.records.size() == 1);
    const std::string digest_one = ledger_digest(ledger);

    /* Same record twice: one row, same digest. */
    r = record_disposition(ledger, migrated);
    CHECK(r.outcome == RecordOutcome::Duplicate);
    CHECK(ledger.records.size() == 1);
    CHECK(ledger_digest(ledger) == digest_one);

    /* Conflicting target: keeps the first, changes nothing. */
    r = record_disposition(ledger, make_record(foo, SymbolDisposition::Migrated, "demo::foo3"));
    CHECK(r.outcome == RecordOutcome::Conflict);
    CHECK(r.detail.find("kept-first") != std::string::npos);
    CHECK(ledger.records.size() == 1);
    CHECK(ledger.records[0].target == "demo::foo2");
    CHECK(ledger_digest(ledger) == digest_one);

    /* A retired symbol is only disposed with a full 64-hex receipt. */
    const Entity bar = make_symbol(EntityKind::Function, "demo", "bar");
    r = record_disposition(ledger, make_record(bar, SymbolDisposition::RetiredWithReceipt));
    CHECK(r.outcome == RecordOutcome::Invalid);
    CHECK(r.detail.find("missing-receipt") != std::string::npos);
    r = record_disposition(ledger,
                           make_record(bar, SymbolDisposition::RetiredWithReceipt, {}, kShortReceipt));
    CHECK(r.outcome == RecordOutcome::Invalid);
    CHECK(r.detail.find("invalid-receipt-sha") != std::string::npos);
    r = record_disposition(ledger, make_record(bar, SymbolDisposition::RetiredWithReceipt, {},
                                               kNonHexReceipt));
    CHECK(r.outcome == RecordOutcome::Invalid);
    CHECK(ledger.records.size() == 1); /* refused rows are never stored */
    r = record_disposition(ledger,
                           make_record(bar, SymbolDisposition::RetiredWithReceipt, {}, kReceipt));
    CHECK(r.outcome == RecordOutcome::Recorded);
    CHECK(ledger.records.size() == 2);

    CHECK(is_valid_receipt_sha(kReceipt));
    CHECK(!is_valid_receipt_sha(kShortReceipt));
    CHECK(!is_valid_receipt_sha(kNonHexReceipt));
    CHECK(!is_valid_receipt_sha(""));
}

/* The ledger JSON round-trips through the strict reader without losing a row. */
void test_ledger_roundtrip() {
    DispositionLedger ledger;
    record_disposition(ledger, make_record(make_symbol(EntityKind::Function, "demo", "foo"),
                                           SymbolDisposition::Migrated, "demo::foo2"));
    record_disposition(ledger, make_record(make_symbol(EntityKind::Class, "demo", "A"),
                                           SymbolDisposition::Unified, "demo::B"));
    record_disposition(ledger, make_record(make_symbol(EntityKind::Method, "demo::B", "run"),
                                           SymbolDisposition::RetiredWithReceipt, {}, kReceipt));

    const fs::path path = g_scratch / "accounting_dispositions.json";
    write_file(path, ledger_to_json(ledger));
    std::string err;
    const std::optional<DispositionLedger> loaded = load_disposition_ledger(path.string(), &err);
    CHECK(err.empty());
    CHECK(loaded.has_value());
    if (loaded) {
        CHECK(loaded->records.size() == ledger.records.size());
        CHECK(ledger_digest(*loaded) == ledger_digest(ledger));
        for (size_t i = 0; i < ledger.records.size() && i < loaded->records.size(); ++i) {
            CHECK(ledger.records[i].symbol == loaded->records[i].symbol);
            CHECK(ledger.records[i].disposition == loaded->records[i].disposition);
            CHECK(ledger.records[i].target == loaded->records[i].target);
            CHECK(ledger.records[i].receipt == loaded->records[i].receipt);
        }
    }
}

/* (b)(c): an unaccounted drop is refused by exact symbol, never accepted. */
void test_audit_refusals() {
    AccountingReport base;
    const Entity foo = make_symbol(EntityKind::Function, "demo", "foo");
    const Entity bar = make_symbol(EntityKind::Function, "demo", "bar");
    const Entity baz = make_symbol(EntityKind::Function, "demo", "baz");
    const Entity qux = make_symbol(EntityKind::Function, "demo", "qux");
    base.entities = {foo, bar, baz, qux};

    DispositionLedger ledger;
    record_disposition(ledger, make_record(foo, SymbolDisposition::Migrated, "demo::foo2"));
    record_disposition(ledger, make_record(bar, SymbolDisposition::Unified, "demo::merged"));
    record_disposition(ledger, make_record(baz, SymbolDisposition::RetiredWithReceipt, {}, kReceipt));

    const DispositionAudit audit = audit_removed_symbols(base, AccountingReport{}, ledger);
    CHECK(audit.removed.size() == 4);
    CHECK(audit.accounted == 3);
    CHECK(audit.undisposed.size() == 1);
    CHECK(audit.invalid.empty());
    CHECK(!audit.ok());
    const std::string qux_key = symbol_key(qux);
    CHECK(audit.undisposed.size() == 1 && audit.undisposed[0] == qux_key);
    CHECK(audit.refusals.size() == 1);
    CHECK(audit.refusals.size() == 1 && audit.refusals[0] == "RED:unaccounted-drop:" + qux_key);

    /* A retired record with a 63-hex receipt is invalid, not accounted. */
    DispositionLedger short_ledger;
    record_disposition(short_ledger, make_record(foo, SymbolDisposition::Migrated, "demo::foo2"));
    record_disposition(short_ledger, make_record(bar, SymbolDisposition::Unified, "demo::merged"));
    SymbolDispositionRecord bad = make_record(baz, SymbolDisposition::RetiredWithReceipt, {},
                                              kShortReceipt);
    short_ledger.records.push_back(bad); /* as if loaded from an older ledger */
    const DispositionAudit short_audit =
        audit_removed_symbols(base, AccountingReport{}, short_ledger);
    CHECK(short_audit.accounted == 2);
    CHECK(short_audit.invalid.size() == 1);
    CHECK(short_audit.undisposed.size() == 2);
    CHECK(!short_audit.ok());
    bool baz_refused = false;
    for (const auto& r : short_audit.refusals)
        if (r == "RED:unaccounted-drop:" + symbol_key(baz)) baz_refused = true;
    CHECK(baz_refused);
}

/* (e): 100 before / 90 after, 10 dropped -> 9 accounted, 1 unaccounted, fail. */
void test_reconciliation_100_90() {
    AccountingReport base;
    for (int i = 0; i < 100; ++i) {
        char name[16];
        std::snprintf(name, sizeof name, "s%03d", i);
        base.entities.push_back(make_symbol(EntityKind::Function, "recon", name));
    }
    /* A duplicate occurrence of a kept symbol must not inflate the removed set. */
    base.entities.push_back(make_symbol(EntityKind::Function, "recon", "s000"));

    AccountingReport changed;
    for (int i = 0; i < 90; ++i) {
        char name[16];
        std::snprintf(name, sizeof name, "s%03d", i);
        changed.entities.push_back(make_symbol(EntityKind::Function, "recon", name));
    }

    DispositionLedger ledger;
    for (int i = 90; i < 96; ++i) { /* 6 migrated */
        char name[16];
        std::snprintf(name, sizeof name, "s%03d", i);
        record_disposition(ledger,
                           make_record(make_symbol(EntityKind::Function, "recon", name),
                                       SymbolDisposition::Migrated, "recon::moved" + std::to_string(i)));
    }
    for (int i = 96; i < 98; ++i) { /* 2 unified into one */
        char name[16];
        std::snprintf(name, sizeof name, "s%03d", i);
        record_disposition(ledger,
                           make_record(make_symbol(EntityKind::Function, "recon", name),
                                       SymbolDisposition::Unified, "recon::merged"));
    }
    record_disposition(ledger, make_record(make_symbol(EntityKind::Function, "recon", "s098"),
                                           SymbolDisposition::RetiredWithReceipt, {}, kReceipt));
    /* s099 is deliberately unaccounted. */

    const DispositionAudit audit = audit_removed_symbols(base, changed, ledger);
    CHECK(audit.removed.size() == 10);
    CHECK(audit.accounted == 9);
    CHECK(audit.undisposed.size() == 1);
    CHECK(audit.invalid.empty());
    CHECK(!audit.ok());
    CHECK(audit.refusals.size() == 1);
    CHECK(audit.refusals.size() == 1 &&
          audit.refusals[0] == "RED:unaccounted-drop:Function|recon|s099");

    /* Disposing the last drop reconciles to zero. */
    record_disposition(ledger, make_record(make_symbol(EntityKind::Function, "recon", "s099"),
                                           SymbolDisposition::RetiredWithReceipt, {}, kReceipt));
    const DispositionAudit clean = audit_removed_symbols(base, changed, ledger);
    CHECK(clean.accounted == 10);
    CHECK(clean.undisposed.empty());
    CHECK(clean.ok());
    CHECK(clean.refusals.empty());
}

fs::path build_fixture() {
    fs::path root = g_scratch / "accounting_fixture";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    write_file(root / "include/wired.hpp",
               "#pragma once\n"
               "namespace demo {\n"
               "int wired_fn(int x);\n"
               "}\n");

    write_file(root / "include/orphan.hpp",
               "#pragma once\n"
               "namespace demo {\n"
               "int orphan_fn();\n"
               "}\n");

    write_file(root / "include/missing.hpp",
               "#pragma once\n"
               "namespace demo {\n"
               "int missing_def();\n"
               "}\n");

    write_file(root / "src/wired.cpp",
               "#include \"wired.hpp\"\n"
               "namespace demo {\n"
               "int wired_fn(int x) { return x + 1; }\n"
               "int caller() { return wired_fn(2); }\n"
               "}\n");

    write_file(root / "src/main.cpp",
               "#include \"wired.hpp\"\n"
               "int main() { return demo::wired_fn(1); }\n");

    write_file(root / "src/unused.cpp",
               "int unused_defined() { return 0; }\n");

    write_file(root / "src/broken.cpp",
               "int broken() {\n"
               "    return 0;\n");

    write_file(root / "tests/test_wired.cpp",
               "#include \"wired.hpp\"\n"
               "int test_entry() { return demo::wired_fn(3); }\n");

    return root;
}

} // namespace

int main() {
    const fs::path root = build_fixture();

    AccountingConfig cfg;
    cfg.roots = {root.string()};
    cfg.max_files = 1000;

    std::string err;
    AccountingReport rep = account(cfg, &err);
    CHECK(err.empty());

    /* (a) fully wired symbol */
    const Entity* wired = find_entity(rep, "wired_fn");
    CHECK(wired != nullptr);
    if (wired) {
        CHECK(has_disposition(*wired, Disposition::Declared));
        CHECK(has_disposition(*wired, Disposition::Defined));
        CHECK(has_disposition(*wired, Disposition::Wired));
        CHECK(has_disposition(*wired, Disposition::Tested));
    }

    /* (b) orphan declaration */
    const Entity* orphan = find_entity(rep, "orphan_fn");
    CHECK(orphan != nullptr);
    if (orphan) {
        CHECK(has_disposition(*orphan, Disposition::Orphaned));
        CHECK(!has_disposition(*orphan, Disposition::Defined));
        CHECK(!has_disposition(*orphan, Disposition::Wired));
    }

    /* (d) header declaration with a missing definition */
    const Entity* missing = find_entity(rep, "missing_def");
    CHECK(missing != nullptr);
    if (missing) CHECK(has_disposition(*missing, Disposition::Orphaned));

    /* (c) defined but never referenced: accounted by Defined, not Wired */
    const Entity* unused = find_entity(rep, "unused_defined");
    CHECK(unused != nullptr);
    if (unused) {
        CHECK(has_disposition(*unused, Disposition::Defined));
        CHECK(!has_disposition(*unused, Disposition::Wired));
        CHECK(!has_disposition(*unused, Disposition::Referenced));
    }

    /* (e) unparsable file is NoData, counted, never dropped */
    const Entity* broken = find_entity(rep, "src/broken.cpp");
    CHECK(broken != nullptr);
    if (broken) {
        CHECK(has_disposition(*broken, Disposition::NoData));
        CHECK(broken->nodata.find("unbalanced-delimiters") != std::string::npos);
    }
    CHECK(nodata_starts_with(rep, "NoData:src/broken.cpp:"));

    /* unaccounted list is exact: only the orphan declarations */
    std::vector<std::string> unaccounted;
    for (const auto& e : rep.unaccounted) unaccounted.push_back(e.name);
    std::sort(unaccounted.begin(), unaccounted.end());
    const std::vector<std::string> expected = {"missing_def", "orphan_fn"};
    CHECK(unaccounted == expected);

    std::string why;
    CHECK(!verify_zero_unaccounted(rep, &why));
    CHECK(why.find("orphan_fn") != std::string::npos ||
          why.find("missing_def") != std::string::npos);

    /* determinism: same input -> same digest and byte-identical ledger */
    std::string err2;
    AccountingReport rep2 = account(cfg, &err2);
    CHECK(err2.empty());
    CHECK(rep.sha256 == rep2.sha256);
    CHECK(!rep.sha256.empty());

    const fs::path ledger_a = g_scratch / "accounting_a.json";
    const fs::path ledger_b = g_scratch / "accounting_b.json";
    std::string werr;
    CHECK(write_ledger(rep, ledger_a.string(), &werr));
    CHECK(werr.empty());
    CHECK(write_ledger(rep2, ledger_b.string(), &werr));
    CHECK(read_all(ledger_a) == read_all(ledger_b));

    /* max_files truncation is reported, not silent */
    AccountingConfig truncated = cfg;
    truncated.max_files = 2;
    std::string err3;
    AccountingReport rep3 = account(truncated, &err3);
    CHECK(err3.empty());
    CHECK(nodata_starts_with(rep3, "TRUNCATED:max_files=2:"));

    /* excludes are explicit and listed in the report */
    AccountingConfig excluded = cfg;
    excluded.excludes = {"tests"};
    std::string err4;
    AccountingReport rep4 = account(excluded, &err4);
    CHECK(err4.empty());
    CHECK(nodata_starts_with(rep4, "EXCLUDED:tests/test_wired.cpp"));
    const Entity* excluded_file = find_entity(rep4, "tests/test_wired.cpp");
    CHECK(excluded_file != nullptr);
    if (excluded_file) CHECK(has_disposition(*excluded_file, Disposition::NoData));

    /* Disposition ledger: validation, idempotence, refusal and reconciliation. */
    test_disposition_recording();
    test_ledger_roundtrip();
    test_audit_refusals();
    test_reconciliation_100_90();

    if (failures != 0) {
        std::cerr << failures << " check(s) failed\n";
        return 1;
    }
    std::cout << "accounting fixture: ok (" << rep.entities.size() << " entities, sha "
              << rep.sha256.substr(0, 16) << "...)\n";
    return 0;
}
