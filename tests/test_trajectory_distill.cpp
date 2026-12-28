// tests/test_trajectory_distill.cpp - Plan 30 (CW_30_26), U06 distillation.
//
// Three groups over a real on-disk export:
//   1. rights default-deny: an UnknownQuarantine tuple is rejected and an
//      OwnerAuthorized tuple with the same shape is exported (positive
//      control); the manifest counts the rejection.
//   2. secret screen: a tuple carrying an sk- key is rejected whole, and a
//      byte scan of the whole export tree finds 0 leaked bytes (secret,
//      quarantine text and rejected receipts are all absent).
//   3. disjoint split: every commit hash appears on exactly one side, the
//      train and holdout commit sets are 100% disjoint, and each shard's split
//      agrees with split_for_commit.  A shuffled input produces byte-identical
//      shards and the same manifest sha (determinism control).
//
// Build: make BUILD_DIR=build/ctc build/ctc/test_trajectory_distill

#include "cyber/context_manager.hpp"
#include "cyber/contracts.hpp"
#include "cyber/core.hpp"
#include "cyber/hnsw.hpp"
#include "cyber/json_lite.hpp"
#include "cyber/trajectory_distill.hpp"
#include "cyber/universal_memory.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include <unistd.h>

namespace {

namespace fs = std::filesystem;

using cyber::ann::HnswIndex;
using cyber::ann::Metric;
using cyber::distill::DistillManifest;
using cyber::distill::DistillTuple;
using cyber::distill::Split;
using cyber::umem::UniversalMemory;

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const std::string& what) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << what << "\n";
    }
}

const fs::path& scratch_root() {
    static const fs::path root = [] {
        std::error_code ec;
        const fs::path approved = "/tmp/opencode/dfe";
        if (fs::is_directory(approved, ec) || fs::create_directories(approved, ec)) {
            return approved / ("test_trajectory_distill_" + std::to_string(::getpid()));
        }
        return fs::temp_directory_path() /
               ("test_trajectory_distill_" + std::to_string(::getpid()));
    }();
    return root;
}

std::string read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

// A tuple that would be exported if (and only if) its rights/secret screen
// passes.  receipt_sha256 is a real 64-hex digest of the label.
DistillTuple make_tuple(const std::string& label, const std::string& commit,
                        const std::string& rights) {
    DistillTuple t;
    t.receipt_sha256 = cyber::core::sha256_hex("receipt:" + label);
    t.commit_hash = commit;
    t.rights_class = rights;
    t.prompt_context = "context for " + label;
    t.mag_focus = "focus_" + label;
    t.verified_diff = "verified diff " + label;
    t.oracle_diag = "oracle ok " + label;
    t.producer_plane = "P5";
    t.judge_plane = "P6";
    return t;
}

// (path relative to root, content) for every shard, in path order.
std::vector<std::pair<std::string, std::string>> jsonl_files(const fs::path& root) {
    std::vector<std::pair<std::string, std::string>> out;
    std::error_code ec;
    for (fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied,
                                            ec),
         end;
         it != end; it.increment(ec)) {
        if (ec) break;
        if (it->is_regular_file(ec) && it->path().extension() == ".jsonl") {
            out.emplace_back(it->path().lexically_relative(root).generic_string(),
                             read_file(it->path()));
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::set<std::string> commits_in(const std::string& blob, const std::string& split) {
    std::set<std::string> out;
    const std::string split_needle = "\"split\":\"" + split + "\"";
    const std::string commit_needle = "\"commit_hash\":\"";
    std::size_t pos = 0;
    while ((pos = blob.find(split_needle, pos)) != std::string::npos) {
        const std::size_t at = blob.find(commit_needle, pos);
        if (at == std::string::npos) break;
        const std::size_t begin = at + commit_needle.size();
        const std::size_t end = blob.find('"', begin);
        if (end == std::string::npos) break;
        out.insert(blob.substr(begin, end - begin));
        pos = end;
    }
    return out;
}

uint64_t count_occurrences(const std::string& hay, const std::string& needle) {
    uint64_t n = 0;
    for (std::size_t at = hay.find(needle); at != std::string::npos;
         at = hay.find(needle, at + needle.size())) {
        ++n;
    }
    return n;
}

DistillManifest export_into(const fs::path& root, const std::vector<DistillTuple>& tuples) {
    std::error_code ec;
    fs::create_directories(root, ec);
    UniversalMemory umem;
    std::string err;
    const bool opened = umem.open((root / "umem.db").string(), err);
    check(opened, "UniversalMemory opens for recipe indexing: " + err);
    HnswIndex hnsw({}, Metric::Cosine);
    return cyber::distill::export_and_index(root, tuples, umem, hnsw);
}

// ---------------------------------------------------------------------------
// CW_30_26 fixture: tests/fixtures/distill_quarantine_and_secret.jsonl
// One UnknownQuarantine tuple and one sk- secret tuple are rejected whole
// (0 bytes of either on disk), and the remaining tuples split by
// commit_hash % 5 into 100% disjoint train/holdout commit sets.
// ---------------------------------------------------------------------------

fs::path distill_fixture_path() {
    if (const char* env = std::getenv("CYBER_DISTILL_FIXTURE"); env != nullptr && *env != '\0') {
        return env;
    }
    const std::vector<fs::path> candidates = {
        "tests/fixtures/distill_quarantine_and_secret.jsonl",
        "../tests/fixtures/distill_quarantine_and_secret.jsonl",
        "../../tests/fixtures/distill_quarantine_and_secret.jsonl"};
    for (const auto& candidate : candidates) {
        if (fs::exists(candidate)) return candidate;
    }
    return candidates.front();
}

bool load_distill_fixture(const fs::path& path, std::vector<DistillTuple>* out) {
    std::ifstream in(path);
    if (!in) return false;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        const auto parsed = cyber::json::parse(line);
        if (!parsed.ok || parsed.value.kind != cyber::json::Value::Kind::Object) return false;
        const auto& obj = parsed.value;
        auto field = [&](const char* key) {
            std::string value;
            cyber::json::read_string(obj, key, &value);
            return value;
        };
        DistillTuple t;
        t.receipt_sha256 = field("receipt_sha256");
        t.commit_hash    = field("commit_hash");
        t.rights_class   = field("rights_class");
        t.prompt_context = field("prompt_context");
        t.mag_focus      = field("mag_focus");
        t.verified_diff  = field("verified_diff");
        t.refused_diff   = field("refused_diff");
        t.oracle_diag    = field("oracle_diag");
        t.producer_plane = field("producer_plane");
        t.judge_plane    = field("judge_plane");
        if (t.receipt_sha256.empty() || t.commit_hash.empty() || t.rights_class.empty()) {
            return false;
        }
        out->push_back(std::move(t));
    }
    return !out->empty();
}

// The sk- token the fixture plants, extracted from the text so the test and
// the fixture cannot drift apart.
std::string sk_token_in(const std::string& text) {
    const std::size_t at = text.find("sk-");
    if (at == std::string::npos) return {};
    std::size_t end = at + 3;
    while (end < text.size() &&
           (std::isalnum(static_cast<unsigned char>(text[end])) || text[end] == '_' ||
            text[end] == '-')) {
        ++end;
    }
    return text.substr(at, end - at);
}

bool tuple_has_secret(const DistillTuple& t) {
    for (const std::string* field :
         {&t.prompt_context, &t.mag_focus, &t.verified_diff, &t.refused_diff, &t.oracle_diag,
          &t.commit_hash}) {
        if (!field->empty() && cyber::distill::has_secret(*field)) return true;
    }
    return false;
}

void run_fixture_checks() {
    const fs::path fixture = distill_fixture_path();
    std::vector<DistillTuple> tuples;
    const bool loaded = load_distill_fixture(fixture, &tuples);
    check(loaded, "distill fixture loads and parses: " + fixture.string());
    if (!loaded) return;

    std::string quarantine_text;
    std::string secret_token;
    std::set<std::string> expected_commits;
    std::set<std::string> rejected_commits;
    std::set<std::string> rejected_receipts;
    std::size_t expected_quarantine = 0;
    std::size_t expected_secret     = 0;
    for (const DistillTuple& t : tuples) {
        if (!cyber::distill::is_exportable_rights(t.rights_class)) {
            ++expected_quarantine;
            quarantine_text = t.prompt_context;
            rejected_commits.insert(t.commit_hash);
            rejected_receipts.insert(t.receipt_sha256);
            continue;
        }
        if (tuple_has_secret(t)) {
            ++expected_secret;
            secret_token = sk_token_in(t.prompt_context);
            rejected_commits.insert(t.commit_hash);
            rejected_receipts.insert(t.receipt_sha256);
            continue;
        }
        expected_commits.insert(t.commit_hash);
    }
    check(tuples.size() == 8, "fixture carries 8 tuples (got " + std::to_string(tuples.size()) + ")");
    check(expected_quarantine == 1 && expected_secret == 1,
          "fixture carries exactly 1 quarantine and 1 secret tuple");
    check(!quarantine_text.empty(), "fixture quarantine tuple has text to scan for");
    check(!secret_token.empty(), "fixture secret tuple carries a real sk- token");
    check(expected_commits.size() == tuples.size() - 2,
          "every remaining fixture tuple has a unique commit");

    const fs::path root = scratch_root() / "fixture_export";
    std::error_code ec;
    fs::remove_all(root, ec);
    const DistillManifest m = export_into(root, tuples);

    check(m.nodata.empty(), "fixture export completed without NODATA: " + m.nodata);
    check(m.rejected_quarantine == 1,
          "fixture: exactly one quarantined tuple rejected (got " +
              std::to_string(m.rejected_quarantine) + ")");
    check(m.rejected_secret == 1,
          "fixture: exactly one secret-bearing tuple rejected (got " +
              std::to_string(m.rejected_secret) + ")");

    uint64_t quarantine_bytes      = 0;
    uint64_t secret_bytes          = 0;
    uint64_t rejected_receipt_bytes = 0;
    std::error_code scan_ec;
    for (fs::recursive_directory_iterator it(
             root, fs::directory_options::skip_permission_denied, scan_ec),
         end;
         it != end; it.increment(scan_ec)) {
        if (scan_ec) break;
        if (!it->is_regular_file(scan_ec)) continue;
        const std::string blob = read_file(it->path());
        quarantine_bytes += count_occurrences(blob, quarantine_text);
        secret_bytes += count_occurrences(blob, secret_token);
        for (const std::string& receipt : rejected_receipts) {
            rejected_receipt_bytes += count_occurrences(blob, receipt);
        }
    }
    check(quarantine_bytes == 0, "fixture: 0 quarantine bytes written to the shard dir");
    check(secret_bytes == 0, "fixture: 0 secret bytes written to the shard dir");
    check(rejected_receipt_bytes == 0, "fixture: rejected tuples left no receipt bytes behind");

    std::set<std::string> train_commits;
    std::set<std::string> holdout_commits;
    for (const auto& [path, blob] : jsonl_files(root)) {
        (void)path;
        const auto tr = commits_in(blob, "train");
        const auto ho = commits_in(blob, "holdout");
        train_commits.insert(tr.begin(), tr.end());
        holdout_commits.insert(ho.begin(), ho.end());
        for (const std::string& c : tr) {
            check(cyber::distill::split_for_commit(c) == Split::Train,
                  "fixture: train shard commit " + c + " really splits to train");
        }
        for (const std::string& c : ho) {
            check(cyber::distill::split_for_commit(c) == Split::Holdout,
                  "fixture: holdout shard commit " + c + " really splits to holdout");
        }
    }
    check(!train_commits.empty(), "fixture: train side is non-empty");
    check(!holdout_commits.empty(), "fixture: holdout side is non-empty");
    std::vector<std::string> overlap;
    std::set_intersection(train_commits.begin(), train_commits.end(),
                          holdout_commits.begin(), holdout_commits.end(),
                          std::back_inserter(overlap));
    check(overlap.empty(), "fixture: train/holdout commit sets are 100% disjoint");

    std::set<std::string> exported = train_commits;
    exported.insert(holdout_commits.begin(), holdout_commits.end());
    check(exported == expected_commits,
          "fixture: exported commits are exactly the non-rejected tuples");
    for (const std::string& c : rejected_commits) {
        check(exported.count(c) == 0, "fixture: rejected commit " + c + " never reaches a shard");
    }
    for (const std::string& c : expected_commits) {
        const bool holdout_side = holdout_commits.count(c) != 0;
        check(holdout_side == (cyber::distill::split_for_commit(c) == Split::Holdout),
              "fixture: commit " + c + " lands on the side its % 5 residue selects");
    }
}

// ---------------------------------------------------------------------------
// Plan 30 §5.8 / §9.3.6: L0 retrieval vs L2 learning, and AntiGoodhart.
// ---------------------------------------------------------------------------

std::string lowercase(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// One exported fixture shared by the L0, L2 and AntiGoodhart groups.
struct DistillFixture {
    std::vector<DistillTuple> tuples;
    std::vector<std::string>  verified_contexts; // train recipe prompts
    std::string              holdout_task;      // lexically disjoint holdout
    std::string              quarantine_text;
    std::string              secret_text;
    DistillManifest          manifest;
};

DistillFixture make_fixture() {
    DistillFixture f;
    f.quarantine_text = "quarantined widget material that must never be indexed";
    f.secret_text     = "sk-abcdefgh12345678";

    // Four verified train recipes: commits 1..4 are Train (hex residue 1..4).
    for (int i = 0; i < 4; ++i) {
        DistillTuple t = ::make_tuple("l0v" + std::to_string(i), std::to_string(1 + i),
                                    "OwnerAuthorized");
        t.prompt_context = "widget pipeline recipe " + std::to_string(i);
        t.mag_focus      = "focus_" + std::to_string(i);
        t.verified_diff  = "widget pipeline solution " + std::to_string(i);
        t.oracle_diag    = "oracle ok " + std::to_string(i);
        f.verified_contexts.push_back(t.prompt_context);
        f.tuples.push_back(t);
    }
    // Holdout: hex commit 5 -> Holdout (0x5 % 5 == 0), lexically disjoint from train.
    DistillTuple hold = ::make_tuple("l0h", "5", "OwnerAuthorized");
    hold.prompt_context = "zephyr quartz nimbus vortex juniper cobalt";
    hold.mag_focus      = "zephyr quartz nimbus vortex juniper cobalt";
    hold.verified_diff  = "zephyr quartz nimbus vortex juniper cobalt";
    hold.oracle_diag    = "zephyr quartz nimbus vortex juniper cobalt";
    f.holdout_task      = hold.prompt_context;
    f.tuples.push_back(hold);
    // Rejected material: quarantine rights and a secret-bearing tuple.
    DistillTuple q = ::make_tuple("l0q", "16", "UnknownQuarantine");
    q.prompt_context = f.quarantine_text;
    f.tuples.push_back(q);
    DistillTuple s = ::make_tuple("l0s", "17", "OwnerAuthorized");
    s.prompt_context = "token " + f.secret_text + " widget pipeline";
    f.tuples.push_back(s);
    return f;
}

// Instrumented L0 retriever: every consult is counted, so "L2 never consults
// L0" is an observed fact and not only a naming convention.
struct InstrumentedL0 {
    UniversalMemory*       umem = nullptr;
    mutable std::size_t    lookups = 0;
    std::vector<cyber::umem::SolvedUnit> retrieve(const std::string& q, std::size_t k) const {
        ++lookups;
        if (umem == nullptr) return {};
        return umem->recall(q, k);
    }
};

// A bare unigram model: a real (if tiny) model over bytes, with no retrieval.
struct UnigramModel {
    std::unordered_map<unsigned char, double> prob;
    double bpb(std::string_view text) const {
        if (text.empty()) return 0.0;
        double bits = 0.0;
        for (const unsigned char c : text) {
            const auto it = prob.find(c);
            bits += -std::log2(it == prob.end() ? 1.0 / 257.0 : it->second);
        }
        return bits / static_cast<double>(text.size());
    }
};

UnigramModel train_unigram(std::string_view train) {
    std::unordered_map<unsigned char, std::size_t> counts;
    for (const unsigned char c : train) ++counts[c];
    const double total = static_cast<double>(train.size()) + 256.0; // add-one
    UnigramModel m;
    for (int c = 0; c < 256; ++c) {
        const auto it = counts.find(static_cast<unsigned char>(c));
        const double n  = it == counts.end() ? 0.0 : static_cast<double>(it->second);
        m.prob[static_cast<unsigned char>(c)] = (n + 1.0) / total;
    }
    return m;
}

// The L2 measurement path: bare model over holdout bytes.  It takes no L0
// index, so retrieval cannot enter it by construction.
double l2_bare_model_holdout_bpb(const UnigramModel& model, std::string_view holdout) {
    return model.bpb(holdout);
}

// Call-ordered scorer for the real AntiGoodhartSentinel: calls 0/1 are the
// main/rotated scores, calls 2..101 are the power probes.  `kills` probes
// return distinct values, so the measured power is exactly kills / 100.
std::function<double(std::string_view)> ordered_scorer(double main_score, double rotated_score,
                                                       std::size_t kills) {
    auto state = std::make_shared<std::size_t>(0);
    return [state, main_score, rotated_score, kills](std::string_view) -> double {
        const std::size_t call = (*state)++;
        if (call == 0) return main_score;
        if (call == 1) return rotated_score;
        const std::size_t probe = call - 2;
        return probe < kills ? 0.001 * static_cast<double>(probe + 1) : 0.0;
    };
}

// L0 retrieval, L2 honesty and AntiGoodhart over one real on-disk export.
void run_ladder_checks() {
    namespace ctxm = cyber::ctxm;
    namespace verify = cyber::verify;

    const fs::path root = scratch_root() / "ladder";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    DistillFixture f = make_fixture();

    UniversalMemory umem;
    std::string err;
    const bool opened = umem.open((root / "umem.db").string(), err);
    check(opened, "ladder fixture UniversalMemory opens: " + err);
    HnswIndex hnsw({}, Metric::Cosine);
    f.manifest = cyber::distill::export_and_index(root, f.tuples, umem, hnsw);

    /* ---- 1. L0 retrieval: ON vs OFF ------------------------------------ */
    check(f.manifest.nodata.empty(), "ladder export has no NODATA: " + f.manifest.nodata);
    check(f.manifest.rejected_quarantine == 1, "ladder rejects the quarantined tuple");
    check(f.manifest.rejected_secret == 1, "ladder rejects the secret-bearing tuple");
    check(f.manifest.recipes_indexed == 4, "exactly the 4 verified train recipes are indexed");
    check(hnsw.size() == 4, "HNSW holds exactly the 4 verified recipes");

    const std::string query   = "widget pipeline";
    const auto        recalled = umem.recall(query, 4);
    check(recalled.size() == 4, "top-k recall returns the 4 verified recipes (got " +
                                    std::to_string(recalled.size()) + ", store=" +
                                    std::to_string(umem.count(cyber::umem::UnitState::Count)) + ")");
    bool all_verified = true;
    bool all_train    = true;
    bool none_leaked  = true;
    for (const auto& u : recalled) {
        all_verified = all_verified && u.state == cyber::umem::UnitState::Verified;
        bool train_tag = false;
        for (const auto& tag : u.tags) {
            train_tag   = train_tag || tag == "split:train";
            none_leaked = none_leaked && tag != "split:holdout";
        }
        all_train   = all_train && train_tag;
        none_leaked = none_leaked && u.problem.find(f.quarantine_text) == std::string::npos &&
                      u.problem.find(f.secret_text) == std::string::npos;
    }
    check(all_verified, "every recalled recipe is a Verified unit");
    check(all_train, "every recalled recipe is tagged split:train");
    check(none_leaked, "no recalled recipe is holdout, quarantined or secret");

    const auto        emb   = cyber::distill::recipe_embedding(query);
    const auto        hits  = hnsw.search(emb.data(), emb.size(), 4);
    std::set<uint32_t> expected;
    for (const auto& u : recalled) expected.insert(cyber::distill::recipe_hnsw_id(u.id));
    bool hnsw_exact = hits.size() == 4;
    for (const auto& [id, dist] : hits) {
        (void)dist;
        hnsw_exact = hnsw_exact && expected.count(id) != 0;
    }
    check(hnsw_exact, "HNSW top-k is exactly the verified recipe id set");

    const std::string task = "apply the widget pipeline";
    auto compile = [&](const std::vector<cyber::umem::SolvedUnit>& recipes) {
        auto registry = std::make_shared<ctxm::LimitRegistry>();
        ctxm::ContextManager cm("test", "l0", registry);
        cm.set_limit("test", "l0", 1'000'000, 8'192);
        ctxm::Segment sys;
        sys.kind = ctxm::SegmentKind::System;
        sys.id   = "sys";
        sys.text = "you are a local model";
        cm.add(sys);
        ctxm::Segment t;
        t.kind = ctxm::SegmentKind::Task;
        t.id   = "task";
        t.text = task;
        cm.add(t);
        for (std::size_t i = 0; i < recipes.size(); ++i) {
            ctxm::Segment s;
            s.kind     = ctxm::SegmentKind::Evidence;
            s.id       = "recipe-" + std::to_string(i);
            s.text     = recipes[i].problem + "\n" + recipes[i].approach;
            s.priority = static_cast<int>(i);
            cm.add(s);
        }
        std::string assemble_err;
        return cm.assemble({}, &assemble_err);
    };
    const std::string on  = compile(recalled);
    const std::string off = compile({});
    check(cyber::core::sha256_hex(on) != cyber::core::sha256_hex(off),
          "L0 ON changes the compiled context SHA");
    uint64_t on_hits = 0;
    for (const auto& c : f.verified_contexts) on_hits += count_occurrences(on, c);
    check(on_hits == f.verified_contexts.size(), "ON injects each verified recipe exactly once");
    uint64_t off_hits = 0;
    for (const auto& c : f.verified_contexts) off_hits += count_occurrences(off, c);
    check(off_hits == 0, "OFF injects no recipe");
    check(on.find(f.secret_text) == std::string::npos &&
              on.find(f.quarantine_text) == std::string::npos,
          "ON never injects a secret or quarantined recipe");

    const auto no_match = umem.recall("zzzznomatchqqq", 4);
    check(no_match.empty(), "a non-matching query recalls nothing");
    check(cyber::core::sha256_hex(compile(no_match)) == cyber::core::sha256_hex(off),
          "a no-match query compiles to the OFF context");

    /* ---- 2. L2 honesty: retrieval OFF, disjoint holdout, separate labels - */
    std::string train_text;
    std::string holdout_text;
    std::set<std::string> train_commits;
    std::set<std::string> holdout_commits;
    for (const auto& [path, blob] : jsonl_files(root)) {
        const bool is_holdout = path.find("holdout") != std::string::npos;
        const auto commits    = commits_in(blob, is_holdout ? "holdout" : "train");
        (is_holdout ? holdout_commits : train_commits).insert(commits.begin(), commits.end());
        (is_holdout ? holdout_text : train_text) += blob;
    }
    check(!holdout_commits.empty(), "L2 holdout shard carries commits");
    bool holdout_all_holdout = true;
    for (const auto& c : holdout_commits) {
        holdout_all_holdout = holdout_all_holdout &&
                              cyber::distill::split_for_commit(c) == Split::Holdout;
    }
    check(holdout_all_holdout, "every L2 holdout commit splits to holdout");
    std::vector<std::string> commit_overlap;
    std::set_intersection(train_commits.begin(), train_commits.end(),
                          holdout_commits.begin(), holdout_commits.end(),
                          std::back_inserter(commit_overlap));
    check(commit_overlap.empty(), "L2 holdout is commit-disjoint from L2 train");

    InstrumentedL0 l0;
    l0.umem = &umem;
    l0.lookups = 0;
    const auto probe = l0.retrieve(query, 4);
    check(l0.lookups == 1 && !probe.empty(), "the L0 instrument counts a real lookup");

    l0.lookups = 0;
    const UnigramModel bare = train_unigram(train_text);
    const double       bpb  = l2_bare_model_holdout_bpb(bare, holdout_text);
    check(std::isfinite(bpb) && bpb > 0.0, "bare-model holdout bpb is a measured number");
    check(l0.lookups == 0, "L2 bare-model holdout never consults the L0 index (retrieval OFF)");

    const std::string l0_label =
        "L0:verified-few-shot-retrieval (recipes=" +
        std::to_string(f.manifest.recipes_indexed) + ")";
    const std::string l2_label =
        "L2:bare-model-learning (train=" +
        std::to_string(f.manifest.train_sft + f.manifest.train_dpo + f.manifest.train_rlvr) +
        " holdout=" +
        std::to_string(f.manifest.holdout_sft + f.manifest.holdout_dpo + f.manifest.holdout_rlvr) +
        ")";
    check(l0_label != l2_label, "the report labels L0 and L2 separately");
    check(lowercase(l0_label).find("retrieval") != std::string::npos, "L0 is labelled retrieval");
    check(lowercase(l0_label).find("learning") == std::string::npos,
          "L0 is never labelled learning");
    check(lowercase(l2_label).find("learning") != std::string::npos, "L2 is labelled learning");

    /* ---- 3. AntiGoodhartSentinel (real src/metrology/verifier.cpp) ------ */
    {
        const auto train_grams = verify::ngram_shingles(train_text);
        const std::set<std::string> train_set(train_grams.begin(), train_grams.end());
        std::string first_shared;
        for (const auto& g : verify::ngram_shingles(f.holdout_task)) {
            if (train_set.count(g) != 0) {
                first_shared = g;
                break;
            }
        }
        check(verify::count_shared_ngrams(train_text, f.holdout_task) == 0,
              "0 shared 13-grams between train shards and holdout tasks (first=\"" +
                  first_shared + "\", train_len=" + std::to_string(train_text.size()) +
                  ", holdout_len=" + std::to_string(f.holdout_task.size()) + ")");
    }
    check(verify::decontaminate_13gram(train_text, f.holdout_task),
          "decontaminate_13gram accepts the clean pair");

    const std::string marker = "ANTIGOODHART_CONTROL_MARKER_0123456789";
    check(verify::count_shared_ngrams(train_text + marker, f.holdout_task + marker) > 0,
          "the 13-gram detector is not vacuous (planted marker is found)");
    const auto contaminated =
        verify::evaluate_anti_goodhart(train_text + marker, f.holdout_task + marker,
                                       ordered_scorer(0.0, 0.0, 68));
    check(contaminated.verdict == "RED:13GRAM_CONTAMINATION",
          "a planted shared 13-gram is RED:13GRAM_CONTAMINATION");

    const auto held = verify::evaluate_anti_goodhart(train_text, f.holdout_task,
                                                     ordered_scorer(0.0, 1.0, 68));
    check(held.shared_ngrams == 0, "the rotation case is still 13-gram clean");
    check(held.delta > verify::kAntiGoodhartRotationTolerance,
          "rotation delta exceeds the 0.015 tolerance");
    check(held.verdict == "HELD:GOODHART_OVERFIT", "a >0.015 rotation is HELD:GOODHART_OVERFIT");

    const auto pass = verify::evaluate_anti_goodhart(train_text, f.holdout_task,
                                                     ordered_scorer(0.0, 0.0, 68));
    check(pass.verdict == "PASS", "an equally powerful scorer with 0 delta PASSES");

    const auto boundary = verify::evaluate_anti_goodhart(
        train_text, f.holdout_task, ordered_scorer(0.0, verify::kAntiGoodhartRotationTolerance, 68));
    check(boundary.verdict == "PASS", "exactly 0.015 is not flagged (strict >)");

    const auto just_over = verify::evaluate_anti_goodhart(
        train_text, f.holdout_task, ordered_scorer(0.0, 0.016, 68));
    check(just_over.verdict == "HELD:GOODHART_OVERFIT", "0.016 is flagged");

    const std::string rotated = verify::counterfactual_rotate(f.holdout_task);
    check(rotated != f.holdout_task, "counterfactual rotation actually changes the text");
    check(rotated.find("[negated]") == std::string::npos,
          "counterfactual rotation never appends a literal [negated]");
}

// ---------------------------------------------------------------------------
// L2 shard export: per-split/per-kind row counts equal the manifest, the
// commit residue is exactly the split authority, and a repeated export over
// the same inputs is idempotent (byte-identical shards, no duplicate rows).
// ---------------------------------------------------------------------------

uint32_t hex_residue_mod5(std::string_view hex) {
    uint32_t m = 0;
    for (const char c : hex) {
        uint32_t d = 0;
        if (c >= '0' && c <= '9') d = static_cast<uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') d = static_cast<uint32_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = static_cast<uint32_t>(c - 'A' + 10);
        m = (m * 16u + d) % 5u;
    }
    return m;
}

uint64_t line_count(const std::string& blob) {
    uint64_t n = 0;
    for (const char c : blob) n += c == '\n' ? 1u : 0u;
    return n;
}

std::vector<std::string> lines_of(const std::string& blob) {
    std::vector<std::string> out;
    std::size_t begin = 0;
    while (begin < blob.size()) {
        const std::size_t end = blob.find('\n', begin);
        if (end == std::string::npos) break;
        out.push_back(blob.substr(begin, end - begin));
        begin = end + 1;
    }
    return out;
}

void run_export_idempotency_checks() {
    DistillTuple t1 = make_tuple("idem1", "1", "OwnerAuthorized");
    t1.refused_diff = "refused idem1"; // enables the DPO pair
    DistillTuple t2 = make_tuple("idem2", "2", "Permissive");
    DistillTuple h1 = make_tuple("idemh1", "5", "OwnerAuthorized");
    h1.refused_diff = "refused idemh1";
    DistillTuple h2 = make_tuple("idemh2", "a", "OwnerAuthorized"); // 0xa % 5 == 0
    const std::vector<DistillTuple> tuples = {t1, t2, h1, h2};

    const fs::path root = scratch_root() / "idem";
    std::error_code ec;
    fs::remove_all(root, ec);
    const DistillManifest first = export_into(root, tuples);
    check(first.nodata.empty(), "idempotency export has no NODATA: " + first.nodata);

    auto manifest_rows = [&first](const std::string& path) -> uint64_t {
        const bool holdout = path.find("holdout") != std::string::npos;
        if (path.rfind("sft/", 0) == 0) return holdout ? first.holdout_sft : first.train_sft;
        if (path.rfind("dpo/", 0) == 0) return holdout ? first.holdout_dpo : first.train_dpo;
        if (path.rfind("rlvr/", 0) == 0) return holdout ? first.holdout_rlvr : first.train_rlvr;
        return UINT64_MAX;
    };
    const auto shards_first = jsonl_files(root);
    check(shards_first.size() == first.shard_files,
          "manifest shard_files matches the files on disk");
    check(shards_first.size() == 6, "both splits export sft, dpo and rlvr shards (got " +
                                       std::to_string(shards_first.size()) + ")");

    std::set<std::string> train_commits;
    std::set<std::string> holdout_commits;
    for (const auto& [path, blob] : shards_first) {
        check(line_count(blob) == manifest_rows(path),
              "shard " + path + " rows match the manifest");
        const bool holdout = path.find("holdout") != std::string::npos;
        const std::string split_needle =
            holdout ? "\"split\":\"holdout\"" : "\"split\":\"train\"";
        const std::string kind = path.substr(0, path.find('/'));
        std::set<std::string> unique;
        for (const std::string& line : lines_of(blob)) {
            unique.insert(line);
            check(line.find(split_needle) != std::string::npos,
                  "shard " + path + " row carries its path split");
            check(line.find("\"record\":\"" + kind + "\"") != std::string::npos,
                  "shard " + path + " row carries its path record kind");
            const auto commits = commits_in(line, holdout ? "holdout" : "train");
            (holdout ? holdout_commits : train_commits).insert(commits.begin(), commits.end());
        }
        check(unique.size() == line_count(blob), "shard " + path + " has no duplicate rows");
    }
    check(!train_commits.empty() && !holdout_commits.empty(), "both split sides are populated");
    for (const std::string& c : train_commits) {
        check(hex_residue_mod5(c) != 0, "train commit " + c + " has hash % 5 != 0");
    }
    for (const std::string& c : holdout_commits) {
        check(hex_residue_mod5(c) == 0, "holdout commit " + c + " has hash % 5 == 0");
    }
    std::vector<std::string> overlap;
    std::set_intersection(train_commits.begin(), train_commits.end(),
                          holdout_commits.begin(), holdout_commits.end(),
                          std::back_inserter(overlap));
    check(overlap.empty(), "idempotency fixture: train/holdout sets are disjoint");

    // Re-run on the same inputs and the same root: the manifest sha and every
    // shard byte must be unchanged - nothing is appended twice.
    const DistillManifest second = export_into(root, tuples);
    check(second.nodata.empty(), "second export has no NODATA: " + second.nodata);
    check(second.manifest_sha256 == first.manifest_sha256,
          "re-export yields the same manifest sha");
    check(jsonl_files(root) == shards_first, "re-export yields byte-identical shards");
}

} // namespace

int main(int argc, char** argv) {
    std::string case_name;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--case") case_name = argv[i + 1];
    }
    const std::vector<std::string> known = {"rights_default_deny", "secret_screen_zero_leak",
                                           "disjoint_commit_split",
                                           "distill_fixture_quarantine_and_secret"};
    if (!case_name.empty()) {
        bool found = false;
        for (const auto& k : known) found = found || k == case_name;
        if (!found) {
            std::cerr << "[FAIL] unknown --case " << case_name << "\n";
            return 2;
        }
        std::cout << "case " << case_name << " (full suite runs as a superset)\n";
    }

    const fs::path root = scratch_root() / "export";
    std::error_code ec;
    fs::remove_all(root, ec);

    const std::string secret = "sk-abcdefgh12345678";
    const std::string quarantine_text = "quarantined material must never leave";

    // Commits are hex: 1,2 -> train; 5 -> holdout (5 % 5 == 0).
    DistillTuple train1 = make_tuple("train1", "1", "OwnerAuthorized");
    train1.refused_diff = "refused diff train1";  // enables the DPO pair
    DistillTuple train2 = make_tuple("train2", "2", "Permissive");
    DistillTuple holdout = make_tuple("holdout", "5", "OwnerAuthorized");
    DistillTuple quarantined = make_tuple("quarantine", "3", "UnknownQuarantine");
    quarantined.prompt_context = quarantine_text;
    DistillTuple leaky = make_tuple("leaky", "4", "OwnerAuthorized");
    leaky.prompt_context = "token " + secret + " must not reach disk";

    const std::vector<DistillTuple> tuples = {train1, train2, holdout, quarantined, leaky};
    const DistillManifest m = export_into(root, tuples);

    check(m.nodata.empty(), "export completed without NODATA: " + m.nodata);

    // 1. Rights default-deny.
    check(m.rejected_quarantine == 1, "exactly one quarantined tuple was rejected");
    check(cyber::distill::is_exportable_rights("OwnerAuthorized"), "OwnerAuthorized exports");
    check(cyber::distill::is_exportable_rights("Permissive"), "Permissive exports");
    check(!cyber::distill::is_exportable_rights("UnknownQuarantine"),
          "UnknownQuarantine is denied");
    check(!cyber::distill::is_exportable_rights(""), "empty rights is denied");

    // 2. Secret screen + zero leaked bytes.
    check(m.rejected_secret == 1, "exactly one secret-bearing tuple was rejected");
    check(cyber::distill::has_secret("token " + secret), "the screen flags the sk- key");
    check(!cyber::distill::has_secret("a clean sentence about tokens"),
          "the screen leaves clean prose alone");

    uint64_t secret_bytes = 0;
    uint64_t quarantine_bytes = 0;
    uint64_t rejected_receipt_bytes = 0;
    std::error_code scan_ec;
    for (fs::recursive_directory_iterator it(root, fs::directory_options::skip_permission_denied,
                                            scan_ec),
         end;
         it != end; it.increment(scan_ec)) {
        if (scan_ec) break;
        if (!it->is_regular_file(scan_ec)) continue;
        const std::string blob = read_file(it->path());
        secret_bytes += count_occurrences(blob, secret);
        quarantine_bytes += count_occurrences(blob, quarantine_text);
        rejected_receipt_bytes += count_occurrences(blob, quarantined.receipt_sha256);
        rejected_receipt_bytes += count_occurrences(blob, leaky.receipt_sha256);
    }
    check(secret_bytes == 0, "0 leaked secret bytes on disk");
    check(quarantine_bytes == 0, "0 leaked quarantine bytes on disk");
    check(rejected_receipt_bytes == 0, "rejected tuples left no receipt bytes behind");

    // 3. Disjoint split.
    const auto shards = jsonl_files(root);
    check(!shards.empty(), "at least one JSONL shard was written");
    std::set<std::string> train_commits;
    std::set<std::string> holdout_commits;
    for (const auto& [path, blob] : shards) {
        (void)path;
        const auto tr = commits_in(blob, "train");
        const auto ho = commits_in(blob, "holdout");
        train_commits.insert(tr.begin(), tr.end());
        holdout_commits.insert(ho.begin(), ho.end());
        for (const std::string& c : tr) {
            check(cyber::distill::split_for_commit(c) == Split::Train,
                  "train shard commit really splits to train");
        }
        for (const std::string& c : ho) {
            check(cyber::distill::split_for_commit(c) == Split::Holdout,
                  "holdout shard commit really splits to holdout");
        }
    }
    check(!train_commits.empty(), "train side is non-empty");
    check(!holdout_commits.empty(), "holdout side is non-empty");
    std::vector<std::string> overlap;
    std::set_intersection(train_commits.begin(), train_commits.end(),
                          holdout_commits.begin(), holdout_commits.end(),
                          std::back_inserter(overlap));
    check(overlap.empty(), "train/holdout commit sets are 100% disjoint");
    check(cyber::distill::split_for_commit("5") == Split::Holdout,
          "the split authority places commit 5 in holdout");
    check(cyber::distill::split_for_commit("1") == Split::Train,
          "the split authority places commit 1 in train");

    // Holdout recipes never reach L0 retrieval.
    UniversalMemory umem;
    std::string err;
    if (umem.open((root / "umem.db").string(), err)) {
        const auto recalled = umem.recall(holdout.prompt_context, 8);
        bool holdout_seen = false;
        for (const auto& unit : recalled) {
            for (const auto& tag : unit.tags) holdout_seen = holdout_seen || tag == "split:holdout";
        }
        check(!holdout_seen, "holdout recipe is not indexed into L0");
    } else {
        check(false, "reopen UniversalMemory: " + err);
    }
    check(m.recipes_indexed == 2, "both train tuples were indexed, no holdout");

    // Determinism control: shuffled input -> identical shards and manifest.
    const fs::path root2 = scratch_root() / "export_shuffled";
    fs::remove_all(root2, ec);
    std::vector<DistillTuple> shuffled = tuples;
    std::reverse(shuffled.begin(), shuffled.end());
    const DistillManifest m2 = export_into(root2, shuffled);
    check(m2.manifest_sha256 == m.manifest_sha256,
          "shuffled input yields the same manifest sha");
    check(jsonl_files(root2) == shards, "shuffled input yields byte-identical shards");

    // Plan 30 §5.8 / §9.3.6: L0 retrieval vs L2 learning, and AntiGoodhart.
    run_ladder_checks();

    // CW_30_26 fixture: quarantine/secret rejection and disjoint split.
    run_fixture_checks();

    // L2 shards: manifest counts, split residue and idempotent re-export.
    run_export_idempotency_checks();

    std::cout << "manifest=" << m.manifest_sha256.substr(0, 12)
              << " shards=" << m.shard_files << " bytes=" << m.shard_bytes
              << " train=" << (m.train_sft + m.train_dpo + m.train_rlvr)
              << " holdout=" << (m.holdout_sft + m.holdout_dpo + m.holdout_rlvr) << "\n";

    fs::remove_all(scratch_root(), ec);
    std::cout << "trajectory_distill: " << g_passed << " passed, " << g_failed
              << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
