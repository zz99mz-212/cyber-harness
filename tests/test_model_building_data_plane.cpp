// Plan 26 §4 / REQ-A26-07, REQ-A26-08, REQ-A26-10: model-building data plane.
//
// Canary/cut-wire suite for the rights-gated data plane:
//   - rights default-deny: UnknownQuarantine, AGPL/GPL, proprietary and
//     no-licence material is refused with a typed NODATA; a source that
//     *claims* export eligibility is RED:rights-unearned, never admitted;
//   - provenance is mandatory: a missing commit/digest is NODATA, a digest
//     that does not match the bytes is RED, a tombstone is honoured;
//   - splits are deterministic and disjoint by source commit; identical
//     input sets in any order produce byte-identical manifests;
//   - the tokenizer is owned and versioned (no silent default);
//   - holdout canaries and n-gram overlap refuse the dataset;
//   - a training config without a matched control / prereg / SESOI / MDE /
//     power / n is never promoted;
//   - the workspace distillation flow copies no unauthorized content: a
//     proprietary or copyleft project never becomes a source, and an
//     unknown-rights project flows only as a clean-room IR with a ledger row;
//   - the production caller path (cyber::distill::export_and_index) refuses
//     quarantined material and writes zero bytes of it.
//
// Standalone main; links libcyber_harness.so.

#include "cyber/model_building_data_plane.hpp"

#include "cyber/core.hpp"
#include "cyber/hnsw.hpp"
#include "cyber/trajectory_distill.hpp"
#include "cyber/universal_memory.hpp"

#include "scratch_root.hpp"

#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#include <vector>

namespace fs = std::filesystem;

using cyber::build::DataItem;
using cyber::build::DatasetConfig;
using cyber::build::DatasetManifest;
using cyber::build::DistillFlow;
using cyber::build::RightsEvidence;
using cyber::build::RightsPurpose;
using cyber::build::SourceRights;
using cyber::build::TrainingConfig;
using cyber::build::TrainingConfigVerdict;
using cyber::build::WorkspaceProject;
using cyber::distill::DistillTuple;
using cyber::umem::UniversalMemory;
using cyber::ann::HnswIndex;
using cyber::ann::Metric;

namespace {

int g_failed = 0;

#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - "        \
                      << (msg) << "\n";                                          \
            ++g_failed;                                                           \
        }                                                                         \
    } while (0)

const std::string kShaA(64, 'a');
const std::string kShaB(64, 'b');

std::string sha(const std::string& text) { return cyber::core::sha256_hex(text); }

RightsEvidence rights(SourceRights cls, std::string licence = {},
                      std::string grant = {}, bool claim = false) {
    RightsEvidence e;
    e.rights = cls;
    e.licence = std::move(licence);
    e.grant_id = std::move(grant);
    e.export_eligible_claim = claim;
    return e;
}

DataItem item(const std::string& id, const std::string& commit,
              SourceRights cls, const std::string& text,
              std::string licence = "owner", std::string grant = "grant-1",
              const std::string& contamination = {}) {
    DataItem d;
    d.item_id = id;
    d.text = text;
    d.source.source_repo_uid = "repo_test";
    d.source.source_commit = commit;
    d.source.source_path = "src/" + id + ".cpp";
    d.source.source_sha256 = sha(text);
    d.source.rights = rights(cls, std::move(licence), std::move(grant));
    d.source.contamination_tag = contamination;
    return d;
}

DatasetConfig config() {
    DatasetConfig c;
    c.dataset_id = "ds-plan26";
    c.tokenizer_id = "owned-bpe-v1";
    c.tokenizer_sha256 = kShaA;
    c.holdout_modulus = 5;
    c.holdout_residue = 0;
    c.leakage_ngram = 8;
    return c;
}

std::vector<DataItem> clean_items() {
    return {
        item("alpha", "1", SourceRights::OwnerAuthorized, "int alpha() { return 1; }"),
        item("beta", "2", SourceRights::OwnerAuthorized, "int beta() { return 2; }"),
        item("gamma", "5", SourceRights::OwnerAuthorized, "struct gamma { int g; };"),
    };
}

DatasetManifest assemble(std::vector<DataItem> items, const DatasetConfig& c = config()) {
    return cyber::build::assemble_dataset(items, c);
}

/* ------------------------------------------------------------ rights ---- */

void test_rights_matrix() {
    using cyber::build::admit_rights;

    const auto train_owner = admit_rights(rights(SourceRights::OwnerAuthorized,
                                                "owner", "grant-1"),
                                          RightsPurpose::Train);
    CHECK(train_owner.admitted && train_owner.exportable, "owner-authorized train+export");
    CHECK(train_owner.state == "ADMIT:owner-authorized", "typed admit state");

    const auto export_no_grant = admit_rights(
        rights(SourceRights::OwnerAuthorized, "owner"), RightsPurpose::Export);
    CHECK(!export_no_grant.admitted, "export needs a grant");
    CHECK(export_no_grant.state == "NODATA:grant-missing", "typed grant NODATA");

    const auto train_no_grant = admit_rights(
        rights(SourceRights::OwnerAuthorized, "owner"), RightsPurpose::Train);
    CHECK(train_no_grant.admitted, "local training admitted without a grant id");
    CHECK(!train_no_grant.exportable, "but not exportable");
    CHECK(train_no_grant.state == "ADMIT:owner-authorized:grant-nodata", "grant NODATA noted");

    const auto permissive = admit_rights(
        rights(SourceRights::Permissive, "MIT"), RightsPurpose::Train);
    CHECK(permissive.admitted, "permissive admitted with attribution");
    CHECK(permissive.state == "ADMIT:permissive", "typed permissive admit");

    const auto no_attribution = admit_rights(
        rights(SourceRights::Permissive), RightsPurpose::Train);
    CHECK(!no_attribution.admitted, "permissive without attribution refused");
    CHECK(no_attribution.state == "NODATA:license-attribution-missing",
          "typed attribution NODATA");

    CHECK(admit_rights(rights(SourceRights::OperatorOwned), RightsPurpose::Train).admitted,
          "operator-owned admitted");
    CHECK(admit_rights(rights(SourceRights::PublicDomain), RightsPurpose::Train).admitted,
          "public domain admitted");

    const auto agpl = admit_rights(rights(SourceRights::CopyleftGpl, "AGPL-3.0-only"),
                                   RightsPurpose::Train);
    CHECK(!agpl.admitted, "AGPL refused");
    CHECK(agpl.state == "NODATA:rights-copyleft", "typed copyleft NODATA");

    const auto proprietary = admit_rights(
        rights(SourceRights::Proprietary, "proprietary"), RightsPurpose::Train);
    CHECK(!proprietary.admitted, "proprietary refused");
    CHECK(proprietary.state == "NODATA:rights-proprietary", "typed proprietary NODATA");

    const auto no_license = admit_rights(rights(SourceRights::NoLicense),
                                         RightsPurpose::Train);
    CHECK(!no_license.admitted, "no licence refused");
    CHECK(no_license.state == "NODATA:no-rights-basis", "typed no-basis NODATA");

    const auto quarantine = admit_rights(rights(SourceRights::UnknownQuarantine),
                                         RightsPurpose::Train);
    CHECK(!quarantine.admitted, "quarantine refused");
    CHECK(quarantine.state == "NODATA:rights-unknown-quarantine", "typed quarantine NODATA");
}

void test_rights_claim_unearned() {
    using cyber::build::admit_rights;

    // Cut-wire: a source that claims export eligibility without rights is RED.
    const auto quarantine_claim = admit_rights(
        rights(SourceRights::UnknownQuarantine, "", "", true), RightsPurpose::Export);
    CHECK(!quarantine_claim.admitted, "claimed quarantine never admitted");
    CHECK(quarantine_claim.state == "RED:rights-unearned", "CW: rights unearned");

    const auto agpl_claim = admit_rights(
        rights(SourceRights::CopyleftGpl, "AGPL-3.0-only", "", true),
        RightsPurpose::Export);
    CHECK(!agpl_claim.admitted, "claimed AGPL never admitted");
    CHECK(agpl_claim.state == "RED:rights-copyleft-claimed", "AGPL claim is RED");

    const auto proprietary_claim = admit_rights(
        rights(SourceRights::Proprietary, "proprietary", "", true),
        RightsPurpose::Export);
    CHECK(!proprietary_claim.admitted, "claimed proprietary never admitted");
    CHECK(proprietary_claim.state == "RED:rights-proprietary-claimed",
          "proprietary claim is RED");

    // Removing the claim on the same tree is the GREEN side of the cut-wire.
    const auto quarantine_plain = admit_rights(
        rights(SourceRights::UnknownQuarantine), RightsPurpose::Export);
    CHECK(quarantine_plain.state == "NODATA:rights-unknown-quarantine",
          "without the claim the refusal is typed NODATA");
}

void test_distillation_gate_strict() {
    CHECK(cyber::build::rights_admits_distillation("OwnerAuthorized"), "owner exports");
    CHECK(cyber::build::rights_admits_distillation("Permissive"), "permissive exports");
    for (const char* denied : {"UnknownQuarantine", "CopyleftGpl", "Proprietary",
                               "NoLicense", "OperatorOwned", "PublicDomain", ""}) {
        CHECK(!cyber::build::rights_admits_distillation(denied),
              std::string("strictly denied: ") + denied);
    }
    // The same answer through the public trajectory-distillation boundary.
    CHECK(cyber::distill::is_exportable_rights("OwnerAuthorized"),
          "caller path accepts owner-authorized");
    CHECK(!cyber::distill::is_exportable_rights("UnknownQuarantine"),
          "caller path refuses quarantine");
    CHECK(!cyber::distill::is_exportable_rights(""),
          "caller path refuses empty rights");
}

/* ------------------------------------------------------------ dataset --- */

void test_dataset_pass_deterministic() {
    const auto manifest = assemble(clean_items());
    CHECK(manifest.ok(), "clean dataset assembles: " + manifest.state);
    CHECK(manifest.counts.admitted_train == 2, "two train items");
    CHECK(manifest.counts.admitted_holdout == 1, "one holdout item");
    CHECK(manifest.entries.size() == 3, "three entries");
    CHECK(manifest.manifest_sha256.size() == 64, "manifest digest");
    CHECK(cyber::build::verify_dataset_manifest(manifest.manifest_json),
          "manifest verifies");

    // Entries are sorted by (split, item_id) and carry no training text.
    bool sorted = true;
    for (size_t i = 1; i < manifest.entries.size(); ++i) {
        const auto& a = manifest.entries[i - 1];
        const auto& b = manifest.entries[i];
        sorted = sorted && (a.split < b.split || (a.split == b.split && a.item_id <= b.item_id));
    }
    CHECK(sorted, "entries sorted by (split, item_id)");

    // Input order never changes the result.
    auto shuffled = clean_items();
    std::swap(shuffled[0], shuffled[2]);
    const auto again = assemble(shuffled);
    CHECK(again.manifest_sha256 == manifest.manifest_sha256,
          "shuffled input yields the same manifest");
    CHECK(again.manifest_json == manifest.manifest_json, "byte-identical manifest");

    // A different rights class changes the manifest digest, not just the bytes.
    auto changed = clean_items();
    changed[0].source.rights.rights = SourceRights::Permissive;
    changed[0].source.rights.licence = "MIT";
    CHECK(assemble(changed).manifest_sha256 != manifest.manifest_sha256,
          "rights change is bound into the digest");
}

void test_dataset_split_disjoint() {
    std::vector<DataItem> items;
    for (int i = 0; i < 40; ++i) {
        items.push_back(item("i" + std::to_string(i), std::to_string(i),
                             SourceRights::OwnerAuthorized, "body " + std::to_string(i)));
    }
    const auto manifest = assemble(items);
    CHECK(manifest.ok(), "40 items assemble");
    // Split is a pure function of commit: the same commit is always on one side.
    CHECK(cyber::build::dataset_split_for_commit("0") == "holdout", "0 is holdout");
    CHECK(cyber::build::dataset_split_for_commit("5") == "holdout", "5 is holdout");
    CHECK(cyber::build::dataset_split_for_commit("1") == "train", "1 is train");
    CHECK(cyber::build::dataset_split_for_commit("a") == "holdout", "10 is holdout");
    CHECK(cyber::build::dataset_split_for_commit("not-hex") ==
              cyber::build::dataset_split_for_commit("not-hex"),
          "non-hex commit is deterministic");
}

void test_provenance_refusals() {
    // Missing commit -> NODATA:no-admissible-items when it is the only item.
    auto no_commit = item("x", "1", SourceRights::OwnerAuthorized, "int x;");
    no_commit.source.source_commit.clear();
    auto m = assemble({no_commit});
    CHECK(m.state == "NODATA:no-admissible-items", "missing commit is typed absence: " + m.state);
    CHECK(m.counts.rejected_provenance == 1, "counted provenance rejection");

    auto no_sha = item("x", "1", SourceRights::OwnerAuthorized, "int x;");
    no_sha.source.source_sha256.clear();
    CHECK(assemble({no_sha}).counts.rejected_provenance == 1, "missing digest refused");

    auto bad_sha = item("x", "1", SourceRights::OwnerAuthorized, "int x;");
    bad_sha.source.source_sha256 = std::string(64, 'z');
    auto bad = assemble({bad_sha});
    CHECK(bad.state == "RED:source-sha-invalid", "malformed digest is RED: " + bad.state);

    auto mismatch = item("x", "1", SourceRights::OwnerAuthorized, "int x;");
    mismatch.text = "int y;";
    auto mm = assemble({mismatch});
    CHECK(mm.state == "RED:source-sha-mismatch", "digest mismatch is RED: " + mm.state);
    CHECK(mm.counts.red_sha_mismatch == 1, "mismatch counted");

    auto no_id = item("", "1", SourceRights::OwnerAuthorized, "int x;");
    CHECK(assemble({no_id}).counts.rejected_provenance == 1, "empty item id refused");

    auto no_repo = item("x", "1", SourceRights::OwnerAuthorized, "int x;");
    no_repo.source.source_repo_uid.clear();
    CHECK(assemble({no_repo}).counts.rejected_provenance == 1, "missing repo refused");
}

void test_rights_refusals_in_dataset() {
    auto m = assemble({item("q", "1", SourceRights::UnknownQuarantine, "quarantined body")});
    CHECK(m.state == "NODATA:no-admissible-items", "quarantine leaves no dataset: " + m.state);
    CHECK(m.counts.rejected_rights == 1, "rights rejection counted");
    CHECK(m.entries.empty(), "no entries");

    auto agpl = assemble({item("a", "1", SourceRights::CopyleftGpl, "copyleft body")});
    CHECK(agpl.state == "NODATA:no-admissible-items", "AGPL leaves no dataset");
    CHECK(agpl.counts.rejected_rights == 1, "AGPL counted");

    auto prop = assemble({item("p", "1", SourceRights::Proprietary, "proprietary body")});
    CHECK(prop.counts.rejected_rights == 1, "proprietary counted");

    // A claimed-but-unearned rights row is RED, and RED refuses the dataset even
    // when another item is admissible.
    auto claimed = item("c", "1", SourceRights::UnknownQuarantine, "claimed body");
    claimed.source.rights.export_eligible_claim = true;
    auto mixed = assemble({claimed,
                           item("ok", "2", SourceRights::OwnerAuthorized, "clean body")});
    CHECK(mixed.state == "RED:rights-unearned", "unearned claim is RED: " + mixed.state);
    CHECK(mixed.counts.red_unearned_rights == 1, "unearned counted");
    CHECK(mixed.entries.empty(), "RED dataset is never handed on");
}

void test_tombstone_and_validity() {
    auto dead = item("dead", "1", SourceRights::OwnerAuthorized, "deleted body");
    dead.source.deleted = true;
    auto m = assemble({dead, item("live", "2", SourceRights::OwnerAuthorized, "live body")});
    CHECK(m.ok(), "tombstone does not fail the dataset");
    CHECK(m.counts.tombstones == 1, "tombstone counted");
    bool dead_present = false;
    for (const auto& e : m.entries) dead_present = dead_present || e.item_id == "dead";
    CHECK(!dead_present, "tombstone never re-admitted");

    auto window = item("w", "1", SourceRights::OwnerAuthorized, "window body");
    window.source.valid_from_ns = 20;
    window.source.valid_to_ns = 10;
    CHECK(assemble({window}).counts.rejected_provenance == 1, "inverted window refused");

    auto expired = item("e", "1", SourceRights::OwnerAuthorized, "expired body");
    expired.source.valid_from_ns = 1;
    expired.source.valid_to_ns = 2;
    auto cfg = config();
    cfg.now_ns = 3;
    CHECK(assemble({expired}, cfg).counts.rejected_expired == 1, "expired rights refused");
}

void test_secret_rejected() {
    const std::string secret = "sk-abcdef0123456789abcdef0123456789";
    auto m = assemble({item("s", "1", SourceRights::OwnerAuthorized,
                            "key = " + secret)});
    CHECK(m.counts.rejected_secret == 1, "secret-bearing item rejected");
    CHECK(m.entries.empty(), "secret never enters a manifest");
}

void test_tokenizer_and_config_gate() {
    auto items = clean_items();

    auto no_tok = config();
    no_tok.tokenizer_id.clear();
    CHECK(assemble(items, no_tok).state == "NODATA:no-tokenizer", "missing tokenizer NODATA");

    auto bad_tok = config();
    bad_tok.tokenizer_sha256 = "not-a-digest";
    CHECK(assemble(items, bad_tok).state == "RED:tokenizer-sha-invalid",
          "malformed tokenizer digest is RED");

    auto bad_mod = config();
    bad_mod.holdout_modulus = 1;
    CHECK(assemble(items, bad_mod).state == "NODATA:split-modulus-invalid",
          "modulus < 2 refused");

    auto bad_res = config();
    bad_res.holdout_residue = 9;
    CHECK(assemble(items, bad_res).state == "RED:split-residue-out-of-range",
          "residue outside modulus is RED");

    auto bad_ngram = config();
    bad_ngram.leakage_ngram = 1;
    CHECK(assemble(items, bad_ngram).state == "RED:leakage-ngram-out-of-range",
          "leakage window out of range is RED");
}

void test_leakage_canary() {
    auto cfg = config();
    cfg.dataset_id = "ds-leak";
    const std::string canary = cyber::build::holdout_canary("ds-leak", "hold");
    auto train = item("train", "1", SourceRights::OwnerAuthorized,
                      canary + " this text already contains the holdout canary");
    auto hold = item("hold", "5", SourceRights::OwnerAuthorized,
                     "clean holdout text");
    const auto m = assemble({train, hold}, cfg);
    CHECK(m.state == "RED:holdout-canary-leak", "canary leak is RED: " + m.state);
    CHECK(m.entries.empty(), "leaked dataset is refused");
}

void test_leakage_ngram() {
    auto cfg = config();
    cfg.leakage_ngram = 8;
    const std::string shared =
        "the quick brown fox jumps over the lazy dog";
    auto train = item("train", "1", SourceRights::OwnerAuthorized, shared + " indeed");
    auto hold = item("hold", "5", SourceRights::OwnerAuthorized, shared);
    const auto m = assemble({train, hold}, cfg);
    CHECK(m.state == "RED:holdout-ngram-overlap", "shared 8-gram is RED: " + m.state);

    // Removing the overlap on the same tree is the GREEN side.
    auto hold_clean = item("hold", "5", SourceRights::OwnerAuthorized,
                           "a completely different holdout sentence about sheaves");
    const auto green = assemble({train, hold_clean}, cfg);
    CHECK(green.ok(), "disjoint texts assemble: " + green.state);
}

void test_contamination_tag() {
    auto m = assemble({item("c", "1", SourceRights::OwnerAuthorized, "contaminated body",
                            "owner", "grant-1", "canary")});
    CHECK(m.state == "RED:contamination-tag-in-train", "contaminated train item is RED");
    CHECK(m.counts.rejected_contamination == 1, "contamination counted");

    // The same tagged item in the holdout is allowed (holdout is where
    // contaminated material belongs) and stays tagged.
    auto hold = assemble({item("c", "5", SourceRights::OwnerAuthorized,
                               "contaminated body", "owner", "grant-1", "canary")});
    CHECK(hold.ok(), "tagged holdout assembles: " + hold.state);
    CHECK(!hold.entries.empty() && hold.entries.front().contamination_tag == "canary",
          "tag is carried, never washed");
}

void test_manifest_tamper() {
    const auto manifest = assemble(clean_items());
    CHECK(cyber::build::verify_dataset_manifest(manifest.manifest_json), "verifies");

    std::string tampered = manifest.manifest_json;
    const auto pos = tampered.find("\"state\":\"");
    CHECK(pos != std::string::npos, "state field present");
    if (pos != std::string::npos) tampered.replace(pos + 9, 5, "XXXXX");
    CHECK(!cyber::build::verify_dataset_manifest(tampered), "edited manifest detected");

    std::string truncated = manifest.manifest_json.substr(0, manifest.manifest_json.size() - 10);
    CHECK(!cyber::build::verify_dataset_manifest(truncated), "truncated manifest detected");

    std::string reordered = manifest.manifest_json;
    const auto at = reordered.find("\"entries\":[");
    CHECK(at != std::string::npos, "entries field present");
    if (at != std::string::npos) reordered.replace(at, 10, "\"entries\":[ ");
    CHECK(!cyber::build::verify_dataset_manifest(reordered), "reordered manifest detected");
}

/* ------------------------------------------------------- training config */

TrainingConfig good_config(const DatasetManifest& dataset) {
    TrainingConfig c;
    c.run_id = "run-1";
    c.base_model_sha256 = kShaB;
    c.tokenizer_id = dataset.tokenizer_id;
    c.tokenizer_sha256 = dataset.tokenizer_sha256;
    c.max_seq_len = 128;
    c.batch_size = 4;
    c.epochs = 2;
    c.lora_rank = 8;
    c.learning_rate = 0.001;
    c.seed = 7;
    c.matched_control = "uniform-control";
    c.prereg_sha256 = kShaB;
    c.sesoi = 0.01;
    c.mde = 0.005;
    c.power = 0.9;
    c.eval_n = 300;
    return c;
}

void test_training_config() {
    const auto dataset = assemble(clean_items());
    CHECK(dataset.ok(), "dataset for config validation");

    const auto good = cyber::build::validate_training_config(good_config(dataset), dataset);
    CHECK(good.ok, "complete preregistered config is valid: " + good.state);
    CHECK(good.state == "PASS:training-config-valid", "typed PASS");
    CHECK(good.config_sha256.size() == 64, "config digest");
    const auto again = cyber::build::validate_training_config(good_config(dataset), dataset);
    CHECK(again.config_sha256 == good.config_sha256, "config digest deterministic");

    auto no_control = good_config(dataset);
    no_control.matched_control.clear();
    CHECK(cyber::build::validate_training_config(no_control, dataset).state ==
              "NODATA:no-matched-control",
          "no matched control is NODATA");

    auto no_prereg = good_config(dataset);
    no_prereg.prereg_sha256.clear();
    CHECK(cyber::build::validate_training_config(no_prereg, dataset).state ==
              "NODATA:no-prereg",
          "no preregistration is NODATA");

    auto underpowered = good_config(dataset);
    underpowered.power = 0.5;
    CHECK(cyber::build::validate_training_config(underpowered, dataset).state ==
              "RED:underpowered",
          "power below 0.80 is RED");

    auto weak_mde = good_config(dataset);
    weak_mde.mde = 0.02;
    CHECK(cyber::build::validate_training_config(weak_mde, dataset).state ==
              "RED:mde-exceeds-sesoi",
          "MDE above SESOI cannot detect the target effect");

    auto bad_tok = good_config(dataset);
    bad_tok.tokenizer_sha256 = kShaA == dataset.tokenizer_sha256 ? kShaB : kShaA;
    CHECK(cyber::build::validate_training_config(bad_tok, dataset).state ==
              "RED:tokenizer-manifest-mismatch",
          "tokenizer must match the dataset");

    auto no_model = good_config(dataset);
    no_model.base_model_sha256.clear();
    CHECK(cyber::build::validate_training_config(no_model, dataset).state ==
              "NODATA:no-base-model",
          "no base model is NODATA");

    auto bad_lr = good_config(dataset);
    bad_lr.learning_rate = 0.0;
    CHECK(cyber::build::validate_training_config(bad_lr, dataset).state ==
              "RED:learning-rate-out-of-range",
          "zero learning rate is RED");

    auto no_n = good_config(dataset);
    no_n.eval_n = 0;
    CHECK(cyber::build::validate_training_config(no_n, dataset).state ==
              "NODATA:no-eval-n",
          "no evaluation n is NODATA");

    // A dataset that never assembled cannot validate a config.
    const auto empty = assemble({item("q", "1", SourceRights::UnknownQuarantine, "q")});
    CHECK(!empty.ok(), "quarantine dataset is not assembled");
    const auto on_empty = cyber::build::validate_training_config(
        good_config(empty), empty);
    CHECK(!on_empty.ok, "config against refused dataset is not valid");
    CHECK(on_empty.state == "NODATA:no-admissible-items", "dataset refusal propagates");
}

/* ------------------------------------------------------- workspace flow -- */

void test_distill_flow() {
    std::vector<WorkspaceProject> projects;
    auto add = [&](std::string uid, SourceRights rights_cls, std::string licence,
                   bool ledger, std::string ir) {
        WorkspaceProject p;
        p.repo_uid = std::move(uid);
        p.rights = rights_cls;
        p.licence = std::move(licence);
        p.transfer_ledger_entry = ledger;
        p.clean_room_ir_sha256 = std::move(ir);
        projects.push_back(std::move(p));
    };
    add("Quasar-V5", SourceRights::Proprietary, "proprietary EULA", true, kShaA);
    add("small_language", SourceRights::OwnerAuthorized, "private all rights reserved",
        false, "");
    add("small_language_ledgered", SourceRights::OwnerAuthorized, "private", true, "");
    add("quarantined_clean_room", SourceRights::UnknownQuarantine, "no root licence",
        true, kShaA);
    add("quarantined_no_ir", SourceRights::UnknownQuarantine, "no root licence", true, "");
    add("mit_project", SourceRights::Permissive, "MIT", false, "");
    add("cyber-harness", SourceRights::OperatorOwned, "owner-operated", false, "");
    add("agpl_project", SourceRights::CopyleftGpl, "AGPL-3.0-only", true, kShaA);

    const DistillFlow flow = cyber::build::plan_distillation_data_flow(projects);
    CHECK(flow.state == "PASS:flow-planned", "flow is planned");
    CHECK(flow.rows.size() == projects.size(), "one row per project");

    auto row = [&](const std::string& uid) {
        for (const auto& r : flow.rows) {
            if (r.repo_uid == uid) return r;
        }
        return cyber::build::DistillFlowRow{};
    };

    CHECK(row("Quasar-V5").disposition == "deny-proprietary",
          "proprietary denied even with a ledger");
    CHECK(!row("Quasar-V5").content_may_be_copied, "proprietary content never copied");
    CHECK(row("agpl_project").disposition == "deny-copyleft",
          "AGPL denied even with a ledger");
    CHECK(!row("agpl_project").content_may_be_copied, "AGPL content never copied");
    CHECK(row("small_language").disposition == "nodata-no-ledger",
          "owner grant without a ledger is metadata only");
    CHECK(!row("small_language").content_may_be_copied,
          "no ledger means no raw content");
    CHECK(row("small_language_ledgered").disposition == "admit-owner-authorized",
          "ledgered owner grant admits");
    CHECK(row("small_language_ledgered").content_may_be_copied,
          "owner-authorized copy is allowed");
    CHECK(row("quarantined_clean_room").disposition == "admit-clean-room",
          "quarantine + ledger + IR admits a clean-room IR");
    CHECK(row("quarantined_clean_room").clean_room_only, "clean-room only");
    CHECK(!row("quarantined_clean_room").content_may_be_copied,
          "clean-room never copies content");
    CHECK(row("quarantined_no_ir").disposition == "nodata-clean-room-ir-missing",
          "ledger without an IR is NODATA");
    CHECK(row("mit_project").disposition == "admit-permissive", "permissive admits");
    CHECK(row("cyber-harness").disposition == "admit-operator-owned",
          "operator-owned admits");

    const std::string json = flow.to_json();
    CHECK(json.find("\"deny-proprietary\"") != std::string::npos, "JSON carries the denial");
    CHECK(json.find("\"clean_room_only\":true") != std::string::npos,
          "JSON marks clean-room-only rows");
    CHECK(json.find("proprietary EULA") == std::string::npos,
          "flow JSON copies no project content");
    CHECK(flow.to_json() == json, "flow JSON deterministic");
}

/* --------------------------------------------------------- caller path -- */

uint64_t count_occurrences(const std::string& hay, const std::string& needle) {
    uint64_t n = 0;
    for (std::size_t at = hay.find(needle); at != std::string::npos;
         at = hay.find(needle, at + needle.size())) {
        ++n;
    }
    return n;
}

std::string read_all(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in),
                       std::istreambuf_iterator<char>());
}

DistillTuple tuple(std::string receipt, std::string commit, std::string rights_class,
                   std::string context) {
    DistillTuple t;
    t.receipt_sha256 = std::move(receipt);
    t.commit_hash = std::move(commit);
    t.rights_class = std::move(rights_class);
    t.prompt_context = std::move(context);
    t.mag_focus = "plan26";
    t.verified_diff = "diff --git a/x b/x\n+int x;\n";
    t.oracle_diag = "build-ok";
    t.producer_plane = "L3";
    t.judge_plane = "L5";
    return t;
}

void test_caller_path_trajectory_distill() {
    test_support::ScratchRoot scratch;
    const fs::path root = scratch / "plan26_model_build";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    UniversalMemory umem;
    std::string err;
    CHECK(umem.open((root / "umem.db").string(), err), "umem opens: " + err);
    HnswIndex hnsw({}, Metric::Cosine);

    const std::string quarantine_text =
        "quarantined workspace material that must never leave";
    std::vector<DistillTuple> tuples;
    tuples.push_back(tuple(std::string(64, '1'), "1", "OwnerAuthorized",
                           "authorized workspace prompt"));
    tuples.push_back(tuple(std::string(64, '2'), "2", "UnknownQuarantine",
                           quarantine_text));
    tuples.push_back(tuple(std::string(64, '3'), "3", "CopyleftGpl",
                           "copyleft material that must never leave"));

    const auto manifest = cyber::distill::export_and_index(root, tuples, umem, hnsw);
    CHECK(manifest.rejected_quarantine == 2, "quarantine + copyleft rejected by the caller");
    CHECK(manifest.train_sft + manifest.holdout_sft == 1, "only the authorized tuple exported");
    CHECK(manifest.nodata.empty(), "export has no NODATA: " + manifest.nodata);

    std::string blob;
    for (const auto& entry : fs::recursive_directory_iterator(root)) {
        if (entry.is_regular_file()) blob += read_all(entry.path());
    }
    CHECK(count_occurrences(blob, quarantine_text) == 0,
          "zero quarantined bytes on disk");
    CHECK(count_occurrences(blob, "copyleft material that must never leave") == 0,
          "zero copyleft bytes on disk");
}

/* Real workspace projects as the rights record describes them (Plan 26 §4.1,
 * R12/R14/R15 and the cyber-llama workspace-distillation receipt). Asserted
 * here so the recorded dispositions are test-checked, never hand-waved. */
void test_distill_flow_workspace_projects() {
    std::vector<WorkspaceProject> projects;
    auto add = [&](std::string uid, SourceRights rights_cls, std::string licence,
                   bool ledger, std::string ir) {
        WorkspaceProject p;
        p.repo_uid = std::move(uid);
        p.rights = rights_cls;
        p.licence = std::move(licence);
        p.transfer_ledger_entry = ledger;
        p.clean_room_ir_sha256 = std::move(ir);
        projects.push_back(std::move(p));
    };
    add("cyber-harness", SourceRights::OperatorOwned, "owner-operated", false, "");
    add("cyber-llama", SourceRights::Permissive, "MIT (upstream) + owner-authored", false, "");
    add("small_language", SourceRights::OwnerAuthorized, "private; all rights reserved",
        false, "");
    add("Quasar-V5", SourceRights::Proprietary, "proprietary EULA (Verso Intelligence)",
        false, "");
    add("opencode-plugins", SourceRights::UnknownQuarantine, "no root licence; private",
        false, "");

    const DistillFlow flow = cyber::build::plan_distillation_data_flow(projects);
    auto row = [&](const std::string& uid) {
        for (const auto& r : flow.rows) {
            if (r.repo_uid == uid) return r;
        }
        return cyber::build::DistillFlowRow{};
    };
    CHECK(row("cyber-harness").disposition == "admit-operator-owned",
          "harness is operator-owned");
    CHECK(row("cyber-llama").disposition == "admit-permissive", "cyber-llama is permissive");
    CHECK(row("small_language").disposition == "nodata-no-ledger",
          "small_language owner grant needs a signed ledger row");
    CHECK(!row("small_language").content_may_be_copied,
          "small_language content is not copied without the ledger");
    CHECK(row("Quasar-V5").disposition == "deny-proprietary",
          "Quasar-V5 is denied");
    CHECK(row("opencode-plugins").disposition == "deny-quarantine",
          "opencode-plugins is quarantined");
}


/* P2-AL2 active-curation seam: default-off identity, enabled fail-closed
 * validation/budget/dedup/sha checks, SHA-bound catalog receipt, item adapter. */
void test_curation_seam() {
    using cyber::build::CurationCatalogRow;
    using cyber::build::CurationSeamConfig;
    const std::string plan_sha(64, 'c');
    auto make_row = [&](std::string id, std::string sha_hex, int round,
                        std::string reason, double cost) {
        CurationCatalogRow r;
        r.item_id = std::move(id);
        r.source_sha256 = std::move(sha_hex);
        r.round = round;
        r.reason = std::move(reason);
        r.token_cost = cost;
        return r;
    };
    std::vector<DataItem> items = clean_items();
    std::vector<CurationCatalogRow> good_rows = {
        make_row("alpha", sha(items[0].text), 0, "initial_random", 5.0),
        make_row("gamma", sha(items[2].text), 1, "diversity_coreset", 7.0),
    };

    /* Default OFF: identity catalog independent of rows/config, never applies. */
    CurationSeamConfig off;
    auto id1 = cyber::build::apply_curation_seam(off, good_rows);
    CHECK(id1.state == "NODATA:curation-seam-disabled", "seam off typed state");
    CHECK(!id1.applied && id1.identity, "seam off is identity and not applied");
    CHECK(id1.rows.empty() && id1.label_queries == 0, "seam off retains no rows");
    CHECK(!id1.ok(), "identity catalog is not an active curation");
    const std::string id_json = id1.to_json();
    CHECK(cyber::build::verify_curation_catalog(id_json), "identity catalog verifies");
    CurationSeamConfig off2;
    off2.policy = "something";
    off2.max_tokens = 999.0;
    std::vector<CurationCatalogRow> bad_rows = {
        make_row("x", "not-a-sha", 0, "", -1.0)};
    auto id2 = cyber::build::apply_curation_seam(off2, bad_rows);
    CHECK(id2.state == id1.state && id2.catalog_sha256 == id1.catalog_sha256,
          "identity catalog digest ignores config/rows");
    std::string tamper_json = id_json;
    const std::size_t sha_pos = tamper_json.find("\"catalog_sha256\":\"");
    tamper_json[sha_pos + 18] = (tamper_json[sha_pos + 18] == 'a') ? 'b' : 'a';
    CHECK(!cyber::build::verify_curation_catalog(tamper_json),
          "tampered catalog json rejected");

    auto identity_sel = cyber::build::select_curation_items(items, id1);
    CHECK(identity_sel.state == "NODATA:curation-disabled-identity",
          "identity selection typed state");
    CHECK(identity_sel.indices.size() == items.size(), "identity keeps all items");
    CHECK(identity_sel.indices[0] == 0 && identity_sel.indices[2] == 2,
          "identity preserves order");

    /* Enabled valid catalog: PASS, bound plan sha, rows and digest. */
    CurationSeamConfig on;
    on.enabled = true;
    on.policy = "hybrid_coreset_entropy";
    on.plan_sha256 = plan_sha;
    on.max_queries = 2;
    on.max_tokens = 12.0;
    auto cat = cyber::build::apply_curation_seam(on, good_rows);
    CHECK(cat.state == "PASS:curation-catalog" && cat.ok(), "valid catalog passes");
    CHECK(cat.applied && !cat.identity, "valid catalog is applied, not identity");
    CHECK(cat.rows.size() == 2 && cat.label_queries == 2, "valid catalog rows kept");
    CHECK(std::abs(cat.total_tokens - 12.0) < 1e-12, "valid catalog token total");
    const std::string cat_json = cat.to_json();
    CHECK(cyber::build::verify_curation_catalog(cat_json), "catalog receipt verifies");
    auto sel = cyber::build::select_curation_items(items, cat);
    CHECK(sel.state == "PASS:curation-selection", "selection pass state");
    CHECK(sel.indices.size() == 2 && sel.indices[0] == 0 && sel.indices[1] == 2,
          "selection maps catalog rows to item indices");
    CHECK(sel.catalog_sha256 == cat.catalog_sha256, "selection binds catalog digest");

    /* Enabled refusals are fail-closed with empty rows and empty selection. */
    auto refused = [&](const CurationSeamConfig& cfg,
                       const std::vector<CurationCatalogRow>& rows,
                       const std::string& want_state) {
        auto c = cyber::build::apply_curation_seam(cfg, rows);
        CHECK(c.state == want_state, "expected " + want_state + " got " + c.state);
        CHECK(!c.applied && !c.identity && !c.ok(), "refusal not applied: " + want_state);
        CHECK(c.rows.empty() && c.label_queries == 0 && c.total_tokens == 0.0,
              "refusal rows empty: " + want_state);
        CHECK(cyber::build::verify_curation_catalog(c.to_json()),
              "refusal receipt verifies: " + want_state);
        auto s = cyber::build::select_curation_items(items, c);
        CHECK(s.indices.empty(), "refusal selection empty: " + want_state);
        CHECK(s.state == c.state, "refusal selection state mirrors catalog");
    };
    CurationSeamConfig cfg = on;
    cfg.policy.clear();
    refused(cfg, good_rows, "RED:missing-policy");
    cfg = on;
    cfg.plan_sha256 = "xyz";
    refused(cfg, good_rows, "RED:invalid-plan-sha256");
    cfg = on;
    refused(cfg, {}, "NODATA:empty-selection");
    cfg = on;
    refused(cfg, {make_row("", sha(items[0].text), 0, "r", 1.0)}, "RED:invalid-row");
    refused(cfg, {make_row("a", sha(items[0].text), 0, "", 1.0)}, "RED:invalid-row");
    refused(cfg, {make_row("a", sha(items[0].text), 0, "r", -1.0)}, "RED:invalid-row");
    refused(cfg, {make_row("a", sha(items[0].text), 0, "r", NAN)}, "RED:invalid-row");
    refused(cfg, {make_row("a", "deadbeef", 0, "r", 1.0)}, "RED:invalid-sha256");
    refused(cfg, {make_row("a", sha(items[0].text), 0, "r", 1.0),
                  make_row("a", sha(items[1].text), 1, "r", 1.0)},
            "RED:duplicate-item");
    cfg = on;
    cfg.max_queries = 1;
    refused(cfg, good_rows, "RED:budget-exceeded");
    cfg = on;
    cfg.max_tokens = 11.5;
    refused(cfg, good_rows, "RED:budget-exceeded");

    /* Item adapter fail-closed on missing item or sha mismatch. */
    const std::vector<CurationCatalogRow> missing_rows = {
        make_row("missing", plan_sha, 0, "r", 1.0)};
    auto cat_missing = cyber::build::apply_curation_seam(on, missing_rows);
    CHECK(cat_missing.ok(), "catalog with unknown item still passes catalog gate");
    auto sel_missing = cyber::build::select_curation_items(items, cat_missing);
    CHECK(sel_missing.state == "RED:curation-row-unmatched" &&
          sel_missing.indices.empty(), "missing item rejected");
    const std::vector<CurationCatalogRow> badsha_rows = {
        make_row("alpha", plan_sha, 0, "r", 1.0)};
    auto cat_badsha = cyber::build::apply_curation_seam(on, badsha_rows);
    CHECK(cat_badsha.ok(), "catalog with wrong item sha passes catalog gate");
    auto sel_badsha = cyber::build::select_curation_items(items, cat_badsha);
    CHECK(sel_badsha.state == "RED:curation-row-unmatched" &&
          sel_badsha.indices.empty(), "sha mismatch rejected");

    /* Tampered applied catalog is not applied/ok and selects nothing. */
    auto tampered = cat;
    tampered.state = "NODATA:curation-seam-disabled";
    tampered.rows.clear();
    CHECK(!tampered.ok(), "mutated applied catalog not ok");
    auto sel_tampered = cyber::build::select_curation_items(items, tampered);
    CHECK(sel_tampered.indices.empty(), "mutated catalog selects nothing");

    /* Default-off seam does not alter data-plane admission. */
    DatasetConfig dc = config();
    auto manifest_with = cyber::build::assemble_dataset(items, dc);
    CHECK(manifest_with.ok() && manifest_with.counts.admitted_train == 2,
          "data plane admission unchanged with seam default off");
}

} // namespace

int main() {
    test_rights_matrix();
    test_rights_claim_unearned();
    test_distillation_gate_strict();
    test_dataset_pass_deterministic();
    test_dataset_split_disjoint();
    test_provenance_refusals();
    test_rights_refusals_in_dataset();
    test_tombstone_and_validity();
    test_secret_rejected();
    test_tokenizer_and_config_gate();
    test_leakage_canary();
    test_leakage_ngram();
    test_contamination_tag();
    test_manifest_tamper();
    test_training_config();
    test_distill_flow();
    test_distill_flow_workspace_projects();
    test_caller_path_trajectory_distill();
    test_curation_seam();

    if (g_failed != 0) {
        std::cerr << g_failed << " check(s) failed\n";
        return 1;
    }
    std::cout << "model_building_data_plane: all checks passed\n";
    return 0;
}
