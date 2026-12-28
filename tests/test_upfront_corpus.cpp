/*
 * Tests for cyber::upfront - the "train the harness upfront?" experiment.
 *
 * Build (no build-file edits; compile the new TUs into the test binary):
 *   g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off \
 *       -Wall -Wextra -Werror -fPIC -Iinclude tests/test_upfront_corpus.cpp \
 *       src/control/upfront_corpus.cpp -Lbuild -lcyber_harness -ldl -lpthread \
 *       -Wl,-rpath,$PWD/build -o /tmp/opencode/upfront_test && /tmp/opencode/upfront_test
 */

#include "cyber/upfront_corpus.hpp"

#include "cyber/agent_history.hpp"
#include "cyber/core.hpp"
#include "cyber/model_lab.hpp"
#include "cyber/workspace_index.hpp"

#include "scratch_root.hpp"

#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using cyber::upfront::CorpusManifest;
using cyber::upfront::CorpusOptions;
using cyber::upfront::CorpusSource;
using cyber::upfront::UpfrontTraining;

namespace {

int g_failed = 0;

#define CHECK(cond, msg)                                                              \
    do {                                                                              \
        if (!(cond)) {                                                                \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - " << (msg)    \
                      << "\n";                                                        \
            ++g_failed;                                                               \
        }                                                                             \
    } while (0)

std::vector<fs::path> g_scratch;

const fs::path& scratch_base() {
    static const test_support::ScratchRoot root;
    return root.path();
}

fs::path scratch(const std::string& name) {
    std::error_code ec;
    fs::path dir = scratch_base() / ("upfront_test_" + name);
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    g_scratch.push_back(dir);
    return dir;
}

void write_text(const fs::path& path, const std::string& content) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out << content;
}

cyber::history::InteractionRecord record(const std::string& session, int64_t seq,
                                         const std::string& text) {
    cyber::history::InteractionRecord r;
    r.user_id           = "u1";
    r.project_id        = "proj";
    r.project_path      = "/tmp/proj";
    r.session_id        = session;
    r.seq               = seq;
    r.kind              = "user_prompt";
    r.text              = text;
    r.text_sha256       = cyber::core::sha256_hex(text);
    r.chars             = text.size();
    r.has_text          = !text.empty();
    return r;
}

/* Create a harness history ledger.  With store_text=false the ledger keeps
 * hashes only, exactly like a default ingest. */
void make_history_db(const fs::path& db, bool store_text,
                     const std::vector<cyber::history::InteractionRecord>& records) {
    cyber::history::HistoryStore store(db);
    cyber::history::IngestOptions options;
    options.store_text = store_text;
    store.ingest(cyber::history::StoreKind::Opencode, records, {}, options);
}

void make_workspace_db(const fs::path& root, const fs::path& db) {
    write_text(root / "alpha" / "Cargo.toml", "[package]\nname=\"alpha\"\n");
    write_text(root / "alpha" / "src" / "lib.cpp",
               "int alpha_fn() { return 1; }\nint shared_fn() { return 2; }\n");
    write_text(root / "beta" / "package.json", "{\"name\":\"beta\"}\n");
    write_text(root / "beta" / "src" / "x.ts", "export function beta_fn() { return 3; }\n");
    cyber::workspace::WorkspaceIndexer indexer(db);
    indexer.index(root, cyber::workspace::IndexLimits{});
}

cyber::modellab::ModelSpec byte_spec(uint64_t seed = 0x51ULL) {
    cyber::modellab::ModelSpec spec;
    spec.family  = cyber::modellab::ModelFamily::TransformerDecoder;
    spec.layers  = 1;
    spec.width   = 8;
    spec.heads   = 2;
    spec.vocab   = 256; /* byte corpus */
    spec.context = 8;
    spec.seed    = seed;
    spec.variant = "upfront-test";
    return spec;
}

/* A corpus big enough to train on, deterministic, from the history source. */
CorpusManifest training_manifest(const fs::path& dir) {
    std::vector<cyber::history::InteractionRecord> records;
    for (int i = 0; i < 8; ++i) {
        records.push_back(record("s", i,
                                 "document " + std::to_string(i) +
                                     ": the harness measures bits per byte before it claims "
                                     "anything at all about learning.\n"));
    }
    const fs::path db = dir / "history.db";
    make_history_db(db, true, records);

    CorpusOptions options;
    options.history_db           = db;
    options.heldout_fraction     = 0.25;
    options.max_tokens_per_document = 512;
    options.max_total_tokens     = 1u << 20;
    return cyber::upfront::build_corpus(options);
}

/* ------------------------------------------------------------------ */

void test_dedupe_and_provenance() {
    const fs::path dir = scratch("dedupe");
    const std::string body = "the same document text appears twice in the ledger\n";
    std::vector<cyber::history::InteractionRecord> records;
    records.push_back(record("s1", 1, body));
    records.push_back(record("s1", 2, body)); /* same text, different seq */
    records.push_back(record("s1", 3, "a second, distinct document\n"));
    const fs::path db = dir / "history.db";
    make_history_db(db, true, records);

    CorpusOptions options;
    options.history_db = db;
    const CorpusManifest manifest = cyber::upfront::build_corpus(options);

    CHECK(manifest.documents.size() == 2, "duplicate text was not deduplicated");
    CHECK(manifest.sources[0].duplicates == 1, "duplicate was not counted");
    uint64_t history_docs = 0;
    for (const auto& doc : manifest.documents) {
        if (doc.source != CorpusSource::AgentHistory) continue;
        ++history_docs;
        CHECK(doc.id.rfind("history:", 0) == 0, "history provenance id missing");
        CHECK(doc.sha256 == cyber::core::sha256_hex(doc.text),
              "provenance sha does not match the document text");
        CHECK(doc.tokens.size() == doc.text.size(), "byte tokenizer did not preserve length");
    }
    CHECK(history_docs == 2, "history documents missing");
}

void test_heldout_disjoint() {
    const fs::path dir = scratch("heldout");
    const CorpusManifest manifest = training_manifest(dir);

    CHECK(manifest.documents.size() >= 2, "too few documents");
    CHECK(manifest.heldout_documents >= 1, "no held-out document");
    CHECK(manifest.train_documents >= 1, "no train document");
    CHECK(manifest.train_documents + manifest.heldout_documents == manifest.documents.size(),
          "split does not partition the documents");
    CHECK(manifest.train_tokens + manifest.heldout_tokens == manifest.total_tokens,
          "token counts do not partition");

    const auto train = cyber::upfront::train_sequences(manifest);
    const auto held  = cyber::upfront::heldout_sequences(manifest);
    CHECK(!train.empty() && !held.empty(), "empty split");
    /* No held-out document's content may appear in the train split. */
    for (const auto& h : held) {
        for (const auto& t : train) {
            CHECK(h != t, "held-out sequence leaked into train");
        }
    }
}

void test_hashes_only_is_nodata() {
    const fs::path dir = scratch("hashes");
    std::vector<cyber::history::InteractionRecord> records;
    records.push_back(record("s1", 1, "secret prompt text\n"));
    records.push_back(record("s1", 2, "another prompt\n"));
    const fs::path db = dir / "history.db";
    make_history_db(db, /*store_text=*/false, records);

    CorpusOptions options;
    options.history_db = db;
    const CorpusManifest manifest = cyber::upfront::build_corpus(options);

    CHECK(manifest.sources[0].found, "history store was not found");
    CHECK(manifest.sources[0].nodata_records >= 2, "hashes-only records were not counted");
    CHECK(manifest.sources[0].documents == 0, "hashes-only records produced documents");
    bool typed = false;
    for (const auto& line : manifest.nodata_lines) {
        if (line.find("NODATA:hashes-only") != std::string::npos) typed = true;
    }
    CHECK(typed, "hashes-only absence was not typed");
}

void test_no_text_available() {
    CorpusOptions options; /* every source path empty */
    const CorpusManifest manifest = cyber::upfront::build_corpus(options);
    CHECK(manifest.documents.empty(), "empty sources produced documents");
    bool typed = false;
    for (const auto& line : manifest.nodata_lines) {
        if (line == "NODATA:no-text-available") typed = true;
    }
    CHECK(typed, "empty corpus was not typed NODATA:no-text-available");

    const UpfrontTraining training =
        cyber::upfront::train_upfront(manifest, byte_spec(), 1, 512.0);
    CHECK(training.verdict == cyber::modellab::TrainingReport::Verdict::NoData,
          "training on an empty corpus did not return NoData");
}

void test_manifest_roundtrip() {
    const fs::path dir = scratch("roundtrip");
    const CorpusManifest manifest = training_manifest(dir);
    const std::string serialized = cyber::upfront::serialize_manifest(manifest);
    const auto parsed = cyber::upfront::parse_manifest(serialized);

    CHECK(parsed.has_value(), "manifest did not parse");
    if (!parsed) return;
    CHECK(parsed->documents.size() == manifest.documents.size(), "document count changed");
    CHECK(parsed->digest == manifest.digest, "digest changed");
    CHECK(parsed->total_tokens == manifest.total_tokens, "token count changed");
    CHECK(parsed->heldout_documents == manifest.heldout_documents, "split changed");
    for (size_t i = 0; i < manifest.documents.size() && i < parsed->documents.size(); ++i) {
        CHECK(parsed->documents[i].id == manifest.documents[i].id, "id changed");
        CHECK(parsed->documents[i].sha256 == manifest.documents[i].sha256, "sha changed");
        CHECK(parsed->documents[i].text == manifest.documents[i].text, "text changed");
        CHECK(parsed->documents[i].heldout == manifest.documents[i].heldout, "split flag changed");
    }
    CHECK(cyber::upfront::serialize_manifest(*parsed) == serialized,
          "manifest did not round-trip byte-for-byte");
}

void test_control_never_in_sample() {
    const fs::path dir = scratch("control");
    const CorpusManifest manifest = training_manifest(dir);

    std::vector<uint32_t> train_flat;
    std::vector<uint32_t> held_flat;
    for (const auto& seq : cyber::upfront::train_sequences(manifest)) {
        train_flat.insert(train_flat.end(), seq.begin(), seq.end());
    }
    for (const auto& seq : cyber::upfront::heldout_sequences(manifest)) {
        held_flat.insert(held_flat.end(), seq.begin(), seq.end());
    }
    CHECK(!train_flat.empty() && !held_flat.empty(), "empty split");

    const double fair = cyber::modellab::ngram_bpb_from(train_flat, held_flat, 2);
    const UpfrontTraining training =
        cyber::upfront::train_upfront(manifest, byte_spec(), 1, 512.0);
    CHECK(std::isfinite(fair), "fair n-gram control is not finite");
    CHECK(training.model.ngram_control == fair,
          "reported n-gram control is not the train-only control");

    /* A cheating control that sees the eval stream must not be worse. */
    const double cheating = cyber::modellab::ngram_bpb_from(held_flat, held_flat, 2);
    CHECK(cheating <= fair + 1e-12, "in-sample control was not better than the fair control");
}

void test_training_determinism() {
    const fs::path dir = scratch("determinism");
    const CorpusManifest manifest = training_manifest(dir);
    const UpfrontTraining a = cyber::upfront::train_upfront(manifest, byte_spec(7), 2, 512.0);
    const UpfrontTraining b = cyber::upfront::train_upfront(manifest, byte_spec(7), 2, 512.0);

    CHECK(std::isfinite(a.model.heldout_bpb), "first run produced no held-out bpb");
    CHECK(std::memcmp(&a.model.heldout_bpb, &b.model.heldout_bpb, sizeof(double)) == 0,
          "same seed produced different held-out bpb");
    CHECK(std::memcmp(&a.model.train_bpb, &b.model.train_bpb, sizeof(double)) == 0,
          "same seed produced different train bpb");
    CHECK(a.model.uniform_control == b.model.uniform_control, "uniform control changed");
    CHECK(a.model.ngram_control == b.model.ngram_control, "ngram control changed");
}

void test_distill_export_excludes_heldout() {
    const fs::path dir = scratch("distill");
    const CorpusManifest manifest = training_manifest(dir);
    const std::string jsonl = cyber::upfront::export_upfront_distill_manifest(manifest, 1);

    CHECK(jsonl.rfind("{\"record\":\"manifest\",\"schema\":\"cyber.distill.v1\"", 0) == 0,
          "distill manifest header missing");
    for (const auto& doc : manifest.documents) {
        const bool present = jsonl.find(doc.sha256) != std::string::npos;
        CHECK(doc.heldout ? !present : present,
              doc.heldout ? "held-out document was exported" : "train document was not exported");
    }
}

void test_workspace_and_plans_sources() {
    const fs::path dir = scratch("sources");
    const fs::path ws_root = dir / "repos";
    const fs::path ws_db = dir / "ws.db";
    make_workspace_db(ws_root, ws_db);

    const fs::path plans = dir / "plans";
    write_text(plans / "a.md", "# Plan A\nsome plan text about the harness\n");
    write_text(plans / "nested" / "b.md", "# Plan B\nanother plan\n");
    write_text(plans / "nested" / "a_copy.md", "# Plan A\nsome plan text about the harness\n");

    CorpusOptions options;
    options.workspace_db = ws_db;
    options.plans_root   = plans;
    const CorpusManifest manifest = cyber::upfront::build_corpus(options);

    CHECK(manifest.sources[1].found, "workspace index was not found");
    CHECK(manifest.sources[1].documents >= 2, "workspace repos produced no documents");
    CHECK(manifest.sources[2].found, "plan corpus was not found");
    CHECK(manifest.sources[2].documents == 2, "plan duplicate was not deduplicated");
    CHECK(manifest.sources[2].duplicates == 1, "plan duplicate was not counted");
    for (const auto& doc : manifest.documents) {
        if (doc.source != CorpusSource::WorkspaceIndex) continue;
        CHECK(doc.id.rfind("workspace:", 0) == 0, "workspace provenance id missing");
        CHECK(doc.text.find("alpha_fn") != std::string::npos ||
                  doc.text.find("beta_fn") != std::string::npos,
              "workspace document carries no symbol text");
    }
}

/* parse_manifest reads an untrusted text file: a source outside the enum must
 * be rejected, not cast into CorpusSource and later used to index sources[]. */
void test_manifest_rejects_invalid_source() {
    const std::string text = "abc";
    const std::string sha  = cyber::core::sha256_hex(text);
    std::string manifest =
        "corpus-manifest v1\nvocab 256\ntokenizer byte\nheldout_fraction 0\ndigest x\n";
    manifest += "doc 7 0 3 " + sha + " bad-source\n";
    manifest += "text 616263\nend\n";
    const auto parsed = cyber::upfront::parse_manifest(manifest);
    CHECK(!parsed.has_value(), "out-of-range corpus source was accepted");
}

/* The header promises a NODATA line when nothing is accepted, never an
 * empty-but-valid manifest that reads as a successful export of zero items. */
void test_distill_export_typed_absence() {
    const CorpusManifest empty;
    const std::string out = cyber::upfront::export_upfront_distill_manifest(empty, 1);
    CHECK(out.rfind("NODATA:", 0) == 0, "empty corpus export was not typed NODATA");
}

/* Identical inputs => byte-identical manifests and digest. */
void test_corpus_determinism() {
    const fs::path dir = scratch("corpus_determinism");
    const CorpusManifest a = training_manifest(dir);
    const CorpusManifest b = training_manifest(dir);
    CHECK(!a.documents.empty(), "no documents to compare");
    CHECK(a.digest.size() == 64, "digest is not a sha256 hex");
    CHECK(a.digest == b.digest, "identical inputs produced different digests");
    CHECK(cyber::upfront::serialize_manifest(a) == cyber::upfront::serialize_manifest(b),
          "identical inputs produced different manifests");
}

/* The held-out fraction is a real knob, not a constant: 0, 1/4 and 1/2 of an
 * 8-document corpus hold out 0, 2 and 4 documents, and the split partitions. */
void test_heldout_fraction_is_dynamic() {
    const fs::path dir = scratch("heldout_fraction");
    std::vector<cyber::history::InteractionRecord> records;
    for (int i = 0; i < 8; ++i) {
        records.push_back(record("s", i, "document " + std::to_string(i) +
                                              " text for the split\n"));
    }
    const fs::path db = dir / "history.db";
    make_history_db(db, true, records);

    const auto build = [&](double fraction) {
        CorpusOptions options;
        options.history_db             = db;
        options.heldout_fraction       = fraction;
        options.max_tokens_per_document = 512;
        options.max_total_tokens       = 1u << 20;
        return cyber::upfront::build_corpus(options);
    };
    const CorpusManifest none    = build(0.0);
    const CorpusManifest quarter = build(0.25);
    const CorpusManifest half    = build(0.5);
    CHECK(none.documents.size() == 8, "corpus size changed with the split");
    CHECK(none.heldout_documents == 0, "fraction 0 held out documents");
    CHECK(quarter.heldout_documents == 2, "fraction 1/4 did not hold out 2 of 8");
    CHECK(half.heldout_documents == 4, "fraction 1/2 did not hold out 4 of 8");
    CHECK(quarter.train_documents + quarter.heldout_documents == quarter.documents.size(),
          "split does not partition the documents");
    CHECK(quarter.train_tokens > 0 && quarter.heldout_tokens > 0,
          "one split has no tokens");
}

/* Every bound is dynamic and every drop is reported, never silent. */
void test_budgets_are_dynamic() {
    const fs::path dir = scratch("budgets");
    std::vector<cyber::history::InteractionRecord> records;
    for (int i = 0; i < 4; ++i) {
        records.push_back(record(
            "s", i,
            "document " + std::to_string(i) +
                ": the harness measures bits per byte before it claims anything.\n"));
    }
    const fs::path db = dir / "history.db";
    make_history_db(db, true, records);

    const auto build = [&](uint64_t max_documents, uint64_t max_tokens_per_document,
                           uint64_t max_total_tokens) {
        CorpusOptions options;
        options.history_db              = db;
        options.heldout_fraction        = 0.0;
        options.max_documents_per_source = max_documents;
        options.max_tokens_per_document = max_tokens_per_document;
        options.max_total_tokens        = max_total_tokens;
        return cyber::upfront::build_corpus(options);
    };
    const auto has_line = [](const CorpusManifest& m, const std::string& needle) {
        for (const std::string& line : m.nodata_lines) {
            if (line.find(needle) != std::string::npos) return true;
        }
        return false;
    };

    const CorpusManifest all = build(100, 4096, 1u << 20);
    CHECK(all.documents.size() == 4, "unbounded corpus is not 4 documents");

    const CorpusManifest two = build(2, 4096, 1u << 20);
    CHECK(two.documents.size() == 2, "document cap was not applied");
    CHECK(has_line(two, "BOUND:document-cap"), "document cap was not reported");

    const CorpusManifest tiny = build(100, 16, 1u << 20);
    CHECK(!tiny.documents.empty(), "per-document cap dropped everything");
    for (const auto& doc : tiny.documents) {
        CHECK(doc.tokens.size() <= 16, "per-document token cap was not applied");
    }

    const CorpusManifest budget = build(100, 4096, 32);
    CHECK(budget.documents.size() < all.documents.size(), "total token budget was not applied");
    CHECK(has_line(budget, "BOUND:token-budget"), "token budget was not reported");
}

/* Missing stores are typed per source, never a silent zero. */
void test_missing_sources_are_typed() {
    CorpusOptions options;
    options.history_db =
        (scratch_base() / ("definitely_missing_history_" + std::to_string(::getpid()) + ".db"))
            .string();
    options.plans_root =
        (scratch_base() / ("definitely_missing_plans_" + std::to_string(::getpid()))).string();
    const CorpusManifest manifest = cyber::upfront::build_corpus(options);

    CHECK(!manifest.sources[0].found, "missing history store reported as found");
    CHECK(manifest.sources[0].status == "NODATA:history-store-missing",
          "missing history store reason wrong");
    CHECK(!manifest.sources[1].found, "unconfigured workspace store reported as found");
    CHECK(manifest.sources[1].status == "NODATA:workspace-store-not-configured",
          "unconfigured workspace reason wrong");
    CHECK(!manifest.sources[2].found, "missing plan corpus reported as found");
    CHECK(manifest.sources[2].status == "NODATA:plan-corpus-missing",
          "missing plan corpus reason wrong");
    CHECK(manifest.documents.empty(), "missing sources produced documents");

    bool no_text = false;
    for (const std::string& line : manifest.nodata_lines) {
        if (line == "NODATA:no-text-available") no_text = true;
    }
    CHECK(no_text, "empty corpus was not typed NODATA:no-text-available");
}

} // namespace

int main() {
    test_dedupe_and_provenance();
    test_heldout_disjoint();
    test_hashes_only_is_nodata();
    test_no_text_available();
    test_manifest_roundtrip();
    test_control_never_in_sample();
    test_training_determinism();
    test_distill_export_excludes_heldout();
    test_workspace_and_plans_sources();
    test_manifest_rejects_invalid_source();
    test_distill_export_typed_absence();
    test_corpus_determinism();
    test_heldout_fraction_is_dynamic();
    test_budgets_are_dynamic();
    test_missing_sources_are_typed();

    for (const auto& dir : g_scratch) {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
    if (g_failed != 0) {
        std::cerr << g_failed << " check(s) failed\n";
        return 1;
    }
    std::cout << "all upfront corpus checks passed\n";
    return 0;
}
