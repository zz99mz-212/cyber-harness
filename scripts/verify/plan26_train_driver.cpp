// Plan 26 training-run bridge (W13 plan26b).
//
// Real, bounded, deterministic CPU training through the production data plane
// and the production cyber-llama trainers:
//
//   cyber::build::assemble_dataset / validate_training_config
//        -> sealed rights-gated dataset manifest (train = operator-owned
//           cyber-harness snippets, holdout = permissive MIT cyber-llama snippets)
//        -> cyber_llama::loop_distill::featurize_text (256-dim hashed features)
//        -> cyber_llama::distill_train::train (linear + low-rank adapter + AdamW)
//        -> canonical SHA-bound checkpoints + matched controls
//        -> cyber_llama::loop_distill::train (looped core + fixed-point residual)
//
// No frontier/1.2B model is trained or claimed; see the closure receipt for the
// exact scope and scale gap. No GPU, no network, no shared build directory.
//
// Usage:
//   plan26_train_driver --harness-root DIR --llama-root DIR
//       --commit-harness HEX --commit-llama HEX --out-dir DIR

#include "cyber/model_building_data_plane.hpp"
#include "cyber/agent_history.hpp"
#include "cyber/core.hpp"
#include "cyber/tokenizer.hpp"

#include "cyber_llama/distill_trainer.hpp"
#include "cyber_llama/loop_aware_distill.hpp"
#include "cyber_llama/workspace_distill.hpp"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
using cyber::build::DataItem;
using cyber::build::DataSource;
using cyber::build::DatasetConfig;
using cyber::build::DatasetManifest;
using cyber::build::RightsEvidence;
using cyber::build::RightsPurpose;
using cyber::build::SourceRights;
using cyber::build::TrainingConfig;
using cyber::build::WorkspaceProject;

namespace {

const char* kClassNames[4] = {"cpp", "hpp", "sh", "md"};
constexpr uint32_t kFeatureDim = 256;
constexpr uint32_t kNumClasses = 4;
constexpr uint32_t kMainRank = 32;
constexpr uint32_t kMainEpochs = 60;
constexpr uint32_t kMainBatch = 32;
constexpr uint64_t kMainSeed = 42;
constexpr double kMainLr = 0.03;
constexpr size_t kPerClassItemCap = 140;
constexpr uint32_t kLeakageNgram = 64;
constexpr double kSesoi = 0.12;
constexpr double kPower = 0.80;

struct Args {
    std::string harness_root;
    std::string llama_root;
    std::string commit_harness;
    std::string commit_llama;
    std::string out_dir;
};

std::string read_file(const fs::path& path, size_t max_bytes = 4u << 20) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return {};
    std::string out;
    out.resize(max_bytes);
    in.read(out.data(), static_cast<std::streamsize>(max_bytes));
    out.resize(static_cast<size_t>(in.gcount()));
    return out;
}

bool write_file(const fs::path& path, const std::string& bytes) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    return static_cast<bool>(out);
}

std::string sha256_hex(const std::string& text) {
    return cyber::core::sha256_hex(std::string_view(text));
}

std::string hex_mod(std::string_view commit, uint32_t mod) {
    uint32_t value = 0;
    for (const char c : commit) {
        if (c < '0' || c > 'f') continue;
        uint32_t nibble = 0;
        if (c >= '0' && c <= '9') nibble = static_cast<uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') nibble = static_cast<uint32_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') nibble = static_cast<uint32_t>(c - 'A' + 10);
        else continue;
        value = (value * 16u + nibble) % mod;
    }
    return std::to_string(value);
}

std::string json_escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (const char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x",
                                  static_cast<unsigned>(static_cast<unsigned char>(c)));
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

std::string jstr(std::string_view s) { return "\"" + json_escape(s) + "\""; }

std::string jnum(double v) {
    if (!std::isfinite(v)) return "null";
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.17g", v);
    return std::string(buf);
}

std::string jint(uint64_t v) { return std::to_string(v); }

std::string jbool(bool v) { return v ? "true" : "false"; }

std::string jarr(const std::vector<std::string>& parts) {
    std::string out = "[";
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i) out += ",";
        out += parts[i];
    }
    out += "]";
    return out;
}

using Fields = std::vector<std::pair<std::string, std::string>>;
std::string jobj(const Fields& fields) {
    std::string out = "{";
    for (size_t i = 0; i < fields.size(); ++i) {
        if (i) out += ",";
        out += jstr(fields[i].first) + ":" + fields[i].second;
    }
    out += "}";
    return out;
}

int class_from_path(const std::string& path) {
    const fs::path p(path);
    const std::string ext = p.extension().string();
    if (ext == ".cpp") return 0;
    if (ext == ".hpp") return 1;
    if (ext == ".sh") return 2;
    if (ext == ".md") return 3;
    return -1;
}

std::vector<std::string> collect_rel_paths(const fs::path& root) {
    std::vector<std::string> out;
    const char* dirs[] = {"src", "include", "scripts", "docs"};
    const std::set<std::string> excluded = {"vendor", "build", ".git", "__pycache__",
                                            "node_modules", "ggml-vulkan"};
    for (const char* dir : dirs) {
        const fs::path base = root / dir;
        std::error_code ec;
        if (!fs::exists(base, ec)) continue;
        for (auto it = fs::recursive_directory_iterator(
                 base, fs::directory_options::skip_permission_denied, ec);
             it != fs::recursive_directory_iterator(); it.increment(ec)) {
            if (ec) break;
            if (it->is_directory(ec)) {
                if (excluded.count(it->path().filename().string()) != 0) {
                    it.disable_recursion_pending();
                }
                continue;
            }
            if (!it->is_regular_file(ec)) continue;
            if (class_from_path(it->path().string()) < 0) continue;
            std::error_code rec;
            const fs::path rel = fs::relative(it->path(), root, rec);
            if (rec) continue;
            out.push_back(rel.generic_string());
        }
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

std::vector<std::pair<int, std::string>> make_snippets(const std::string& s) {
    const size_t n = s.size();
    if (n < 900) return {};
    const size_t W = 1200;
    std::vector<size_t> offs;
    if (n < 3000) {
        const size_t center = n / 2;
        offs.push_back(center > W / 2 ? center - W / 2 : 0);
    } else {
        offs.push_back(static_cast<size_t>(n * 0.20));
        offs.push_back(static_cast<size_t>(n * 0.70));
    }
    std::vector<std::pair<int, std::string>> out;
    int index = 0;
    for (size_t off : offs) {
        if (off >= n) continue;
        const size_t nl = s.find('\n', off);
        if (nl != std::string::npos && nl < std::min(n, off + 200)) off = nl + 1;
        size_t end = std::min(n, off + W);
        if (end <= off) continue;
        if (end - off > 500) {
            const size_t last = s.rfind('\n', end);
            if (last != std::string::npos && last > off + 400) end = last;
        }
        if (end <= off || end - off < 500) { ++index; continue; }
        out.emplace_back(index, s.substr(off, end - off));
        ++index;
    }
    return out;
}

struct Meta {
    std::string text;
    uint32_t label = 0;
    std::string class_name;
    std::string repo_uid;
};

struct SnippetBuild {
    std::vector<DataItem> items;
    std::map<std::string, Meta> meta;
    std::map<std::string, uint64_t> skipped;
    std::vector<std::string> secret_excluded_paths;
};

SnippetBuild build_snippets(const fs::path& root, const std::string& repo_uid,
                            const std::string& prefix, const std::string& commit,
                            const std::string& licence, SourceRights rights,
                            const std::string& rights_sha256) {
    SnippetBuild build;
    cyber::control::Tokenizer fallback;
    const std::vector<std::string> rels = collect_rel_paths(root);
    std::map<int, size_t> per_class;
    for (const std::string& rel : rels) {
        const int cls = class_from_path(rel);
        if (cls < 0) continue;
        if (per_class[cls] >= kPerClassItemCap) { ++build.skipped["class-cap"]; continue; }
        std::error_code ec;
        const auto size = fs::file_size(root / rel, ec);
        if (ec || size == 0 || size > (2u << 20)) {
            ++build.skipped["size"]; continue;
        }
        const std::string text = read_file(root / rel, 2u << 20);
        if (text.size() != size || text.find('\0') != std::string::npos) {
            ++build.skipped["binary"]; continue;
        }
        const auto snippets = make_snippets(text);
        if (snippets.empty()) { ++build.skipped["short"]; continue; }
        bool used = false;
        for (const auto& [k, seg] : snippets) {
            if (per_class[cls] >= kPerClassItemCap) { ++build.skipped["class-cap"]; break; }
            if (seg.size() < 500) { ++build.skipped["short-window"]; continue; }
            if (fallback.split(seg).size() < 80) { ++build.skipped["few-tokens"]; continue; }
            if (cyber::history::redact_secrets(seg) != seg) {
                ++build.skipped["secret-screen"];
                build.secret_excluded_paths.push_back(rel);
                continue;
            }
            const std::string item_id = prefix + "|" + rel + "|w" + std::to_string(k);
            DataItem item;
            item.item_id = item_id;
            item.text = seg;
            item.source.source_repo_uid = repo_uid;
            item.source.source_commit = commit;
            item.source.source_path = rel;
            item.source.source_sha256 = sha256_hex(seg);
            item.source.rights.rights = rights;
            item.source.rights.licence = licence;
            item.source.rights.grant_id = "";
            item.source.rights.rights_sha256 = rights_sha256;
            item.source.rights.export_eligible_claim = false;
            item.source.contamination_tag = "";
            item.source.valid_from_ns = 0;
            item.source.valid_to_ns = 0;
            item.source.deleted = false;
            Meta meta;
            meta.text = seg;
            meta.label = static_cast<uint32_t>(cls);
            meta.class_name = kClassNames[cls];
            meta.repo_uid = repo_uid;
            build.meta[item_id] = meta;
            build.items.push_back(std::move(item));
            ++per_class[cls];
            used = true;
        }
        if (!used) ++build.skipped["no-window"];
    }
    return build;
}

RightsEvidence make_rights(SourceRights cls, std::string licence, std::string grant,
                           bool claim, std::string rights_sha = {}) {
    RightsEvidence e;
    e.rights = cls;
    e.licence = std::move(licence);
    e.grant_id = std::move(grant);
    e.rights_sha256 = std::move(rights_sha);
    e.export_eligible_claim = claim;
    return e;
}

DataItem probe_item(const std::string& id, const std::string& commit,
                    const std::string& text, SourceRights cls,
                    const std::string& licence, const std::string& grant,
                    bool claim = false, const std::string& contamination = "",
                    const std::string& sha_override = "") {
    DataItem d;
    d.item_id = id;
    d.text = text;
    d.source.source_repo_uid = "probe";
    d.source.source_commit = commit;
    d.source.source_path = "probe/" + id + ".txt";
    d.source.source_sha256 = sha_override.empty() ? sha256_hex(text) : sha_override;
    d.source.rights = make_rights(cls, licence, grant, claim);
    d.source.contamination_tag = contamination;
    return d;
}

std::string distill_metrics_json(const cyber_llama::distill_train::Metrics& m) {
    using S = cyber_llama::distill_train::Status;
    if (m.status != S::Ok) {
        return jobj({{"status", jstr("NODATA:" + m.reason)}});
    }
    return jobj({
        {"status", jstr("OBSERVED")},
        {"count", jint(m.count)},
        {"loss", jnum(m.loss)},
        {"nll", jnum(m.nll)},
        {"dpo_loss", jnum(m.dpo_loss)},
        {"accuracy", jnum(m.accuracy)},
        {"preference_accuracy", jnum(m.preference_accuracy)},
        {"mean_margin", jnum(m.mean_margin)},
        {"brier", jnum(m.brier)},
        {"ece", jnum(m.ece)},
    });
}

std::string loop_metrics_json(const cyber_llama::loop_distill::Metrics& m) {
    using S = cyber_llama::loop_distill::Status;
    if (m.status != S::Ok) {
        return jobj({{"status", jstr("NODATA:" + m.reason)}});
    }
    return jobj({
        {"status", jstr("OBSERVED")},
        {"count", jint(m.count)},
        {"loss", jnum(m.loss)},
        {"accuracy", jnum(m.accuracy)},
        {"consistency_loss", jnum(m.consistency_loss)},
        {"final_residual", jnum(m.final_residual)},
        {"mean_residual", jnum(m.mean_residual)},
    });
}

std::string tamper_checkpoint_distill(const std::string& serialized) {
    std::string tampered = serialized;
    const std::string marker = "weights_sha256=";
    const size_t pos = tampered.find(marker);
    if (pos != std::string::npos) {
        const size_t at = pos + marker.size();
        if (at < tampered.size() && tampered[at] != '\n') {
            tampered[at] = tampered[at] == '0' ? '1' : '0';
        }
    }
    const auto report = cyber_llama::distill_train::deserialize_checkpoint(tampered);
    return report.token;
}

std::string tamper_checkpoint_loop(const std::string& serialized) {
    std::string tampered = serialized;
    const std::string marker = "weights_sha256=";
    const size_t pos = tampered.find(marker);
    if (pos != std::string::npos) {
        const size_t at = pos + marker.size();
        if (at < tampered.size() && tampered[at] != '\n') {
            tampered[at] = tampered[at] == '0' ? '1' : '0';
        }
    }
    const auto report = cyber_llama::loop_distill::deserialize_checkpoint(tampered);
    return report.token;
}

cyber_llama::distill_train::TrainConfig make_distill_config() {
    using namespace cyber_llama::distill_train;
    TrainConfig c;
    c.seed = static_cast<uint32_t>(kMainSeed);
    c.epochs = kMainEpochs;
    c.schedule_epochs = kMainEpochs;
    c.stop_after_epoch = 0;
    c.batch_size = kMainBatch;
    c.rank = kMainRank;
    c.use_adapter = true;
    c.train_base = true;
    c.optimizer = OptimizerKind::AdamW;
    c.schedule = ScheduleKind::WarmupCosine;
    c.learning_rate = kMainLr;
    c.final_lr_ratio = 0.1;
    c.warmup_steps = 20;
    c.weight_decay = 0.01;
    c.beta1 = 0.9;
    c.beta2 = 0.999;
    c.epsilon = 1.0e-8;
    c.grad_clip_norm = 1.0;
    c.ce_weight = 1.0;
    c.dpo_weight = 0.0;
    c.dpo_beta = 0.5;
    c.early_stop_patience = kMainEpochs + 5;
    c.early_stop_min_delta = 0.0;
    c.calibration_bins = 10;
    return c;
}

std::vector<cyber_llama::distill_train::Example> shuffled_examples(
        const cyber_llama::distill_train::Dataset& source, uint64_t seed) {
    auto examples = source.examples;
    std::vector<size_t> train_idx;
    for (size_t i = 0; i < examples.size(); ++i) {
        if (examples[i].split == "train") train_idx.push_back(i);
    }
    uint64_t state = seed ? seed : 1;
    auto next = [&state]() {
        state += 0x9e3779b97f4a7c15ULL;
        uint64_t z = state;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    };
    std::vector<uint32_t> labels;
    for (size_t i : train_idx) labels.push_back(examples[i].label);
    for (size_t i = train_idx.size(); i > 1; --i) {
        const size_t j = static_cast<size_t>(next() % i);
        std::swap(labels[i - 1], labels[j]);
    }
    for (size_t k = 0; k < train_idx.size(); ++k) {
        auto& ex = examples[train_idx[k]];
        ex.label = labels[k];
        ex.chosen_label = labels[k];
        ex.rejected_label = (labels[k] + 1u) % kNumClasses;
    }
    return examples;
}

std::vector<cyber_llama::loop_distill::Example> shuffled_loop_examples(
        const cyber_llama::loop_distill::Dataset& source, uint64_t seed) {
    auto examples = source.examples;
    std::vector<size_t> train_idx;
    for (size_t i = 0; i < examples.size(); ++i) {
        if (examples[i].split == "train") train_idx.push_back(i);
    }
    uint64_t state = seed ? seed : 1;
    auto next = [&state]() {
        state += 0x9e3779b97f4a7c15ULL;
        uint64_t z = state;
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    };
    std::vector<uint32_t> labels;
    for (size_t i : train_idx) labels.push_back(examples[i].label);
    for (size_t i = train_idx.size(); i > 1; --i) {
        const size_t j = static_cast<size_t>(next() % i);
        std::swap(labels[i - 1], labels[j]);
    }
    for (size_t k = 0; k < train_idx.size(); ++k) {
        examples[train_idx[k]].label = labels[k];
    }
    return examples;
}

} // namespace

int main(int argc, char** argv) {
    Args args;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto need = [&](const char* name) -> std::string {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "missing value for %s\n", name);
                std::exit(2);
            }
            return argv[++i];
        };
        if (a == "--harness-root") args.harness_root = need("--harness-root");
        else if (a == "--llama-root") args.llama_root = need("--llama-root");
        else if (a == "--commit-harness") args.commit_harness = need("--commit-harness");
        else if (a == "--commit-llama") args.commit_llama = need("--commit-llama");
        else if (a == "--out-dir") args.out_dir = need("--out-dir");
        else {
            std::fprintf(stderr, "unknown argument: %s\n", a.c_str());
            return 2;
        }
    }
    if (args.harness_root.empty() || args.llama_root.empty() ||
        args.commit_harness.empty() || args.commit_llama.empty() ||
        args.out_dir.empty()) {
        std::fprintf(stderr, "missing required argument\n");
        return 2;
    }
    const fs::path hroot(args.harness_root);
    const fs::path lroot(args.llama_root);
    const fs::path out(args.out_dir);
    std::error_code ec;
    fs::create_directories(out / "checkpoints", ec);

    const std::string h_license = read_file(hroot / "LICENSE");
    const std::string l_license = read_file(lroot / "LICENSE");
    const std::string h_license_sha = sha256_hex(h_license);
    const std::string l_license_sha = sha256_hex(l_license);

    // ------------------------------------------------------------ tokenizer
    const fs::path tokenizer_path = hroot / "scripts/verify/plan26_tokenizer_v1.txt";
    const std::string tokenizer_bytes = read_file(tokenizer_path);
    if (tokenizer_bytes.empty()) {
        std::fprintf(stderr, "missing tokenizer artifact: %s\n",
                     tokenizer_path.string().c_str());
        return 3;
    }
    const std::string tokenizer_sha = sha256_hex(tokenizer_bytes);
    cyber::control::Tokenizer owned_tokenizer;
    std::string tok_err;
    const bool tokenizer_loads = owned_tokenizer.load_vocab(tokenizer_path.string(), tok_err);

    // ------------------------------------------------------------- snippets
    const SnippetBuild hbuild = build_snippets(
        hroot, "cyber-harness", "H", args.commit_harness, "owner-internal",
        SourceRights::OperatorOwned, h_license_sha);
    const SnippetBuild lbuild = build_snippets(
        lroot, "cyber-llama", "L", args.commit_llama, "MIT",
        SourceRights::Permissive, l_license_sha);

    std::vector<DataItem> all_items = hbuild.items;
    all_items.insert(all_items.end(), lbuild.items.begin(), lbuild.items.end());
    std::map<std::string, Meta> meta = hbuild.meta;
    meta.insert(lbuild.meta.begin(), lbuild.meta.end());

    // Split modulus: choose the smallest m where the two repo commits differ.
    uint32_t modulus = 0;
    uint32_t residue = 0;
    for (uint32_t m = 2; m <= 64; ++m) {
        const uint32_t hm = static_cast<uint32_t>(std::stoul(hex_mod(args.commit_harness, m)));
        const uint32_t lm = static_cast<uint32_t>(std::stoul(hex_mod(args.commit_llama, m)));
        if (hm != lm) { modulus = m; residue = lm; break; }
    }
    if (modulus == 0) {
        std::fprintf(stderr, "cannot find a split modulus\n");
        return 3;
    }

    DatasetConfig dcfg;
    dcfg.dataset_id = "plan26-workspace-rnd-v1";
    dcfg.tokenizer_id = "plan26-owned-tokenizer-v1";
    dcfg.tokenizer_sha256 = tokenizer_sha;
    dcfg.holdout_modulus = modulus;
    dcfg.holdout_residue = residue;
    dcfg.max_items = 0;
    dcfg.max_bytes = 0;
    dcfg.leakage_ngram = kLeakageNgram;
    dcfg.insert_canary = true;
    dcfg.now_ns = 0;

    const DatasetManifest manifest = cyber::build::assemble_dataset(all_items, dcfg);
    if (!write_file(out / "dataset_manifest.json", manifest.manifest_json)) {
        std::fprintf(stderr, "cannot write manifest\n");
        return 3;
    }
    if (!manifest.ok()) {
        std::fprintf(stderr, "dataset assembly refused: %s train=%llu holdout=%llu "
                             "rejected_rights=%llu contamination=%llu\n",
                     manifest.state.c_str(),
                     static_cast<unsigned long long>(manifest.counts.admitted_train),
                     static_cast<unsigned long long>(manifest.counts.admitted_holdout),
                     static_cast<unsigned long long>(manifest.counts.rejected_rights),
                     static_cast<unsigned long long>(manifest.counts.rejected_contamination));
        return 4;
    }
    const bool manifest_verifies = cyber::build::verify_dataset_manifest(manifest.manifest_json);
    std::string tampered_state = manifest.manifest_json;
    const size_t state_pos = tampered_state.find("\"state\":\"");
    if (state_pos != std::string::npos) tampered_state[state_pos + 9] = 'X';
    const bool manifest_tamper_detected =
        !cyber::build::verify_dataset_manifest(tampered_state);
    const bool manifest_truncate_detected =
        !cyber::build::verify_dataset_manifest(
            manifest.manifest_json.substr(0, manifest.manifest_json.size() - 10));

    // --------------------------------------------------- rights/leak canaries
    std::vector<std::string> rights_matrix_rows;
    const struct {
        SourceRights cls;
        const char* name;
        const char* licence;
        const char* grant;
    } rights_cases[] = {
        {SourceRights::OperatorOwned, "OperatorOwned", "owner-internal", ""},
        {SourceRights::OwnerAuthorized, "OwnerAuthorized", "owner-grant", "grant-1"},
        {SourceRights::Permissive, "Permissive", "MIT", ""},
        {SourceRights::PublicDomain, "PublicDomain", "CC0", ""},
        {SourceRights::CopyleftGpl, "CopyleftGpl", "AGPL-3.0-only", ""},
        {SourceRights::Proprietary, "Proprietary", "proprietary", ""},
        {SourceRights::NoLicense, "NoLicense", "none", ""},
        {SourceRights::UnknownQuarantine, "UnknownQuarantine", "", ""},
    };
    for (const auto& rc : rights_cases) {
        const auto train = cyber::build::admit_rights(
            make_rights(rc.cls, rc.licence, rc.grant, false), RightsPurpose::Train);
        const auto exp = cyber::build::admit_rights(
            make_rights(rc.cls, rc.licence, rc.grant, false), RightsPurpose::Export);
        const auto claim = cyber::build::admit_rights(
            make_rights(rc.cls, rc.licence, rc.grant, true), RightsPurpose::Train);
        rights_matrix_rows.push_back(jobj({
            {"rights_class", jstr(rc.name)},
            {"train_admitted", jbool(train.admitted)},
            {"train_state", jstr(train.state)},
            {"export_admitted", jbool(exp.admitted)},
            {"export_state", jstr(exp.state)},
            {"claimed_export_state", jstr(claim.state)},
        }));
    }

    const std::string h_commit = args.commit_harness;
    const std::string l_commit = args.commit_llama;
    std::vector<std::string> canary_rows;
    auto assemble_probe = [](std::vector<DataItem> items, const DatasetConfig& cfg) {
        return cyber::build::assemble_dataset(
            std::span<const DataItem>(items), cfg);
    };
    auto add_canary = [&](const std::string& name, const DatasetManifest& m,
                          bool red_expected, const std::string& note) {
        const bool has_red = m.state.rfind("RED:", 0) == 0;
        const bool has_nodata = m.state.rfind("NODATA:", 0) == 0;
        canary_rows.push_back(jobj({
            {"id", jstr(name)},
            {"state", jstr(m.state)},
            {"ok_state", jbool(m.ok())},
            {"red_expected", jbool(red_expected)},
            {"red_observed", jbool(has_red)},
            {"nodata_observed", jbool(has_nodata)},
            {"entries", jint(m.entries.size())},
            {"rejected_rights", jint(m.counts.rejected_rights)},
            {"rejected_provenance", jint(m.counts.rejected_provenance)},
            {"rejected_secret", jint(m.counts.rejected_secret)},
            {"note", jstr(note)},
        }));
    };
    {
        DatasetConfig probe_cfg = dcfg;
        probe_cfg.leakage_ngram = 8;
        // denied rights stand-alone rows (NODATA)
        for (const auto& rc : rights_cases) {
            if (cyber::build::rights_trainable(rc.cls)) continue;
            const auto m = assemble_probe(
                {probe_item("denied", h_commit, "int denied() { return 0; }",
                            rc.cls, rc.licence, rc.grant)},
                probe_cfg);
            add_canary(std::string("rights_deny_") + rc.name, m, false,
                       "default-deny refusal typed NODATA; zero admitted entries");
        }
        // unearned export claim on quarantine -> RED
        {
            const auto m = assemble_probe(
                {probe_item("unearned", h_commit, "int unearned() { return 0; }",
                            SourceRights::UnknownQuarantine, "", "", true)},
                probe_cfg);
            add_canary("rights_unearned_claim", m, true,
                       "quarantined row claiming export eligibility is RED");
        }
        // provenance digest mismatch -> RED
        {
            const auto m = assemble_probe(
                {probe_item("badsha", h_commit, "int badsha() { return 0; }",
                            SourceRights::OperatorOwned, "owner-internal", "",
                            false, "", std::string(64, '0'))},
                probe_cfg);
            add_canary("provenance_sha_mismatch", m, true,
                       "mismatched source_sha256 is RED:source-sha-mismatch");
        }
        // secret material -> RED (bytes never echoed)
        {
            const auto m = assemble_probe(
                {probe_item("secret", h_commit,
                            "const char* k = \"sk-abcdefghijklmnopqrstuvwx\";",
                            SourceRights::OperatorOwned, "owner-internal", "")},
                probe_cfg);
            add_canary("secret_screen", m, true,
                       "secret-shaped literal refused before manifest");
        }
        // contamination tag in train -> RED
        {
            const auto m = assemble_probe(
                {probe_item("contam", h_commit, "int contam() { return 0; }",
                            SourceRights::OperatorOwned, "owner-internal", "",
                            false, "canary")},
                probe_cfg);
            add_canary("contamination_tag_in_train", m, true,
                       "tagged row forced into train is RED");
        }
        // holdout canary leak -> RED
        {
            const std::string canary = cyber::build::holdout_canary(
                probe_cfg.dataset_id, "hold_item");
            const auto m = assemble_probe(
                {probe_item("train_leak", h_commit,
                            "int leak() { return 0; } " + canary,
                            SourceRights::OperatorOwned, "owner-internal", ""),
                 probe_item("hold_item", l_commit, "int hold() { return 1; }",
                            SourceRights::Permissive, "MIT", "")},
                probe_cfg);
            add_canary("holdout_canary_leak", m, true,
                       "train row containing holdout canary is RED");
        }
        // n-gram overlap -> RED (leakage_ngram=8)
        {
            const std::string shared = "alpha beta gamma delta epsilon zeta eta theta iota kappa";
            const auto m = assemble_probe(
                {probe_item("train_overlap", h_commit, shared + " lambda",
                            SourceRights::OperatorOwned, "owner-internal", ""),
                 probe_item("hold_overlap", l_commit, shared + " mu",
                            SourceRights::Permissive, "MIT", "")},
                probe_cfg);
            add_canary("holdout_ngram_overlap", m, true,
                       "train/holdout 8-token overlap is RED");
        }
    }

    // workspace distillation flow (real project rights facts)
    std::vector<WorkspaceProject> projects;
    {
        WorkspaceProject p;
        p.repo_uid = "cyber-harness";
        p.rights = SourceRights::OperatorOwned;
        p.licence = "owner-internal";
        projects.push_back(p);
        p = WorkspaceProject{};
        p.repo_uid = "cyber-llama";
        p.rights = SourceRights::Permissive;
        p.licence = "MIT";
        projects.push_back(p);
        p = WorkspaceProject{};
        p.repo_uid = "Quasar-V5";
        p.rights = SourceRights::Proprietary;
        p.licence = "proprietary";
        projects.push_back(p);
        p = WorkspaceProject{};
        p.repo_uid = "opencode-plugins";
        p.rights = SourceRights::UnknownQuarantine;
        projects.push_back(p);
    }
    const auto flow = cyber::build::plan_distillation_data_flow(projects);

    // -------------------------------------------------------- build datasets
    using namespace cyber_llama::distill_train;
    Dataset train_ds;
    train_ds.dataset_id = dcfg.dataset_id;
    train_ds.feature_dim = kFeatureDim;
    train_ds.num_classes = kNumClasses;

    cyber_llama::loop_distill::Dataset loop_ds;
    loop_ds.dataset_id = dcfg.dataset_id;
    loop_ds.feature_dim = kFeatureDim;
    loop_ds.num_classes = kNumClasses;

    cyber_llama::loop_distill::FeaturizerConfig fcfg;
    fcfg.feature_dim = kFeatureDim;
    fcfg.salt = "plan26-workspace-v1";

    std::map<std::string, uint32_t> train_label_counts;
    std::map<std::string, uint32_t> eval_label_counts;
    uint64_t items_train = 0, items_holdout = 0;
    std::string missing_meta;

    std::ofstream feat_out(out / "features_eval.json", std::ios::binary | std::ios::trunc);
    if (!feat_out) {
        std::fprintf(stderr, "cannot open features_eval.json\n");
        return 3;
    }

    for (const auto& entry : manifest.entries) {
        const auto it = meta.find(entry.item_id);
        if (it == meta.end()) { missing_meta = entry.item_id; break; }
        const Meta& mm = it->second;
        if (entry.source_sha256 != sha256_hex(mm.text)) {
            missing_meta = entry.item_id + ":sha";
            break;
        }
        const bool expect_train = entry.source_repo_uid == "cyber-harness";
        if ((entry.split == "train") != expect_train) {
            missing_meta = entry.item_id + ":split";
            break;
        }
        const auto feats = cyber_llama::loop_distill::featurize_text(
            mm.text, "", fcfg);
        if (feats.size() != kFeatureDim) {
            missing_meta = entry.item_id + ":features";
            break;
        }
        const std::string split = entry.split == "train" ? "train" : "eval";
        if (split == "train") { ++items_train; ++train_label_counts[mm.class_name]; }
        else { ++items_holdout; ++eval_label_counts[mm.class_name]; }

        Example ex;
        ex.example_id = entry.item_id;
        ex.split = split;
        ex.features = feats;
        ex.label = mm.label;
        ex.chosen_label = mm.label;
        ex.rejected_label = (mm.label + 1u) % kNumClasses;
        ex.rights = entry.rights_class == "OperatorOwned"
                        ? RightsBasis::OperatorOwned
                        : RightsBasis::Permissive;
        train_ds.examples.push_back(ex);

        cyber_llama::loop_distill::Example lex;
        lex.example_id = entry.item_id;
        lex.split = split;
        lex.group = entry.source_repo_uid;
        lex.features = feats;
        lex.label = mm.label;
        lex.rights = entry.rights_class == "OperatorOwned"
                         ? cyber_llama::distill::RightsBasis::OperatorOwned
                         : cyber_llama::distill::RightsBasis::Permissive;
        lex.provenance_sha256 = entry.source_sha256;
        loop_ds.examples.push_back(lex);
    }
    if (!missing_meta.empty()) {
        std::fprintf(stderr, "manifest/meta mismatch: %s\n", missing_meta.c_str());
        return 5;
    }

    // Update the eval-feature export header and examples (already open).
    {
        feat_out << "{\"schema\":\"plan26.feature-export.v1\",\"feature_dim\":"
                 << kFeatureDim << ",\"num_classes\":" << kNumClasses
                 << ",\"classes\":[\"cpp\",\"hpp\",\"sh\",\"md\"]"
                 << ",\"train_label_counts\":{";
        bool first = true;
        for (const char* c : kClassNames) {
            if (!first) feat_out << ",";
            first = false;
            feat_out << jstr(c) << ":" << train_label_counts[c];
        }
        feat_out << "},\"examples\":[";
        bool first_ex = true;
        for (const auto& ex : train_ds.examples) {
            if (ex.split != "eval") continue;
            const auto it = meta.find(ex.example_id);
            const std::string cname = it != meta.end() ? it->second.class_name : "?";
            if (!first_ex) feat_out << ",";
            first_ex = false;
            feat_out << "{\"example_id\":" << jstr(ex.example_id)
                     << ",\"split\":\"eval\",\"label\":" << ex.label
                     << ",\"label_name\":" << jstr(cname)
                     << ",\"features\":[";
            for (size_t i = 0; i < ex.features.size(); ++i) {
                if (i) feat_out << ",";
                char buf[64];
                std::snprintf(buf, sizeof buf, "%.17g", ex.features[i]);
                feat_out << buf;
            }
            feat_out << "]}";
        }
        feat_out << "]}";
        feat_out.close();
    }

    const auto train_validation = validate_dataset(train_ds);
    const auto loop_validation = cyber_llama::loop_distill::validate_dataset(loop_ds);
    if (!train_validation.ok() || !loop_validation.ok()) {
        std::fprintf(stderr, "dataset validation failed: distill=%s loop=%s\n",
                     train_validation.token.c_str(), loop_validation.token.c_str());
        return 5;
    }

    // --------------------------------------------------------- prereg + config
    const uint64_t eval_n = items_holdout;
    const double z_alpha = 1.959963984540054;
    const double z_power = 0.8416212335729143;
    const double mde = (z_alpha + z_power) * std::sqrt(0.5 / static_cast<double>(eval_n));

    const std::string matched_control =
        "untrained_initial+shuffled_labels+majority_class+no_adapter+adapter_only";
    const std::string prereg_json = jobj({
        {"schema", jstr("cyber.plan26.training-prereg.v1")},
        {"run_id", jstr("plan26-workspace-rnd-distill-v1")},
        {"frozen_before_training", jbool(true)},
        {"task", jstr("classify a rights-cleared source snippet into one of four file kinds "
                      "(cpp, hpp, sh, md)")},
        {"primary_metric", jstr("held-out accuracy")},
        {"secondary_metrics", jarr({jstr("held-out cross-entropy"), jstr("Brier"),
                                    jstr("ECE"), jstr("macro-F1"),
                                    jstr("loop-aware fixed-point final residual")})},
        {"dataset_id", jstr(dcfg.dataset_id)},
        {"dataset_manifest_sha256", jstr(manifest.manifest_sha256)},
        {"split_method", jstr("source-commit hex mod 8; train=cyber-harness commit, "
                              "holdout=cyber-llama commit (repo-level split)")},
        {"train_items", jint(items_train)},
        {"eval_n", jint(eval_n)},
        {"sesoi", jnum(kSesoi)},
        {"mde", jnum(mde)},
        {"mde_formula", jstr("two-proportion worst-case (p=0.5) normal approximation, "
                             "alpha=0.05 two-sided, power=0.80")},
        {"power", jnum(kPower)},
        {"alpha", jnum(0.05)},
        {"decision_rule",
         jstr("WIN iff independent-judge paired accuracy delta vs untrained_initial and "
              "vs shuffled_labels is >= SESOI with Holm-adjusted exact McNemar p<0.05 and "
              "95% paired CI lower bound > 0; secondary controls reported. Negative result "
              "is reported as NO_ADVANTAGE.")},
        {"stopping_rule", jstr("fixed 60 epochs; early_stop_patience=65>epochs so the "
                               "held-out split is never used for early stopping or "
                               "parameter selection")},
        {"multiplicity_correction", jstr("Holm over 2 primary controls")},
        {"matched_controls", jstr(matched_control)},
        {"tokenizer_id", jstr(dcfg.tokenizer_id)},
        {"tokenizer_sha256", jstr(tokenizer_sha)},
        {"seed", jint(kMainSeed)},
        {"model", jstr("hash bag-of-tokens linear logits + low-rank adapter rank 32, "
                       "feature_dim 256, 4 classes; AdamW warmup-cosine")},
    });
    const std::string prereg_sha = sha256_hex(prereg_json);
    write_file(out / "prereg.json", prereg_json);

    const Parameters initial = initial_parameters(kFeatureDim, kNumClasses, kMainRank,
                                                  static_cast<uint32_t>(kMainSeed));
    const std::string base_model_sha = parameters_sha256(initial);
    TrainingConfig tcfgb;
    tcfgb.run_id = "plan26-workspace-rnd-distill-v1";
    tcfgb.base_model_sha256 = base_model_sha;
    tcfgb.tokenizer_id = dcfg.tokenizer_id;
    tcfgb.tokenizer_sha256 = dcfg.tokenizer_sha256;
    tcfgb.max_seq_len = 512;
    tcfgb.batch_size = kMainBatch;
    tcfgb.epochs = kMainEpochs;
    tcfgb.lora_rank = kMainRank;
    tcfgb.learning_rate = kMainLr;
    tcfgb.seed = kMainSeed;
    tcfgb.matched_control = matched_control;
    tcfgb.prereg_sha256 = prereg_sha;
    tcfgb.sesoi = kSesoi;
    tcfgb.mde = mde;
    tcfgb.power = kPower;
    tcfgb.eval_n = eval_n;
    const auto verdict = cyber::build::validate_training_config(tcfgb, manifest);
    if (!verdict.ok) {
        std::fprintf(stderr, "validate_training_config refused: %s findings=%zu\n",
                     verdict.state.c_str(), verdict.findings.size());
        write_file(out / "config_verdict.json", jobj({
            {"state", jstr(verdict.state)},
            {"findings", jarr([&] {
                 std::vector<std::string> v;
                 for (const auto& f : verdict.findings) v.push_back(jstr(f));
                 return v;
             }())},
        }));
        return 6;
    }

    // --------------------------------------------------- distill_train runs
    std::map<std::string, std::string> distill_arms;
    const TrainConfig main_tcfg = make_distill_config();

    auto run_distill_arm = [&](const std::string& name, const Dataset& ds,
                               const TrainConfig& tcfg) -> bool {
        const auto v = validate_dataset(ds);
        if (!v.ok()) {
            std::fprintf(stderr, "arm %s invalid: %s\n", name.c_str(), v.token.c_str());
            return false;
        }
        const TrainResult result = train(ds, tcfg);
        if (!result.ok()) {
            std::fprintf(stderr, "arm %s train failed: %s\n", name.c_str(),
                         result.token.c_str());
            return false;
        }
        const std::string serialized = serialize_checkpoint(result.checkpoint);
        const fs::path ckpt_path = out / "checkpoints" / ("distill_" + name + ".txt");
        write_file(ckpt_path, serialized);
        const auto parsed = deserialize_checkpoint(serialized);
        const std::string tamper_token = tamper_checkpoint_distill(serialized);
        const bool tamper_red = tamper_token.rfind("RED:", 0) == 0;

        std::vector<std::string> hist;
        if (!result.history.empty()) {
            const auto& first = result.history.front();
            const auto& last = result.history.back();
            std::string best_eval = "null";
            uint32_t best_epoch = 0;
            for (const auto& h : result.history) {
                if (!std::isfinite(h.eval_loss)) continue;
                if (best_eval == "null" || h.eval_loss < std::stod(best_eval)) {
                    best_eval = jnum(h.eval_loss);
                    best_epoch = h.epoch;
                }
            }
            hist.push_back(jobj({
                {"first_epoch", jint(first.epoch)},
                {"first_train_loss", jnum(first.train_loss)},
                {"first_eval_loss", jnum(first.eval_loss)},
                {"first_eval_accuracy", jnum(first.eval_accuracy)},
                {"last_epoch", jint(last.epoch)},
                {"last_train_loss", jnum(last.train_loss)},
                {"last_eval_loss", jnum(last.eval_loss)},
                {"last_eval_accuracy", jnum(last.eval_accuracy)},
                {"best_epoch_by_eval_loss_logged_only", jint(best_epoch)},
                {"best_eval_loss_logged_only", best_eval},
            }));
        }
        distill_arms[name] = jobj({
            {"name", jstr(name)},
            {"dataset_sha256", jstr(v.dataset_sha256)},
            {"config_sha256", jstr(config_sha256(tcfg))},
            {"status", jstr(result.token)},
            {"epochs_completed", jint(result.epochs_completed)},
            {"early_stopped", jbool(result.early_stopped)},
            {"stop_reason", jstr(result.stop_reason)},
            {"parameters_sha256", jstr(result.parameters_sha256)},
            {"parameter_count", jint(parameter_count(result.parameters))},
            {"final_eval", distill_metrics_json(result.final_eval)},
            {"checkpoint_path", jstr(ckpt_path.string())},
            {"checkpoint_sha256", jstr(sha256_hex(serialized))},
            {"checkpoint_sha256_field", jstr(result.checkpoint.checkpoint_sha256)},
            {"checkpoint_bytes", jint(serialized.size())},
            {"checkpoint_verify_token", jstr(parsed.token)},
            {"checkpoint_verify_ok", jbool(parsed.ok())},
            {"checkpoint_tamper_token", jstr(tamper_token)},
            {"checkpoint_tamper_detected", jbool(tamper_red)},
            {"history_summary", jarr(hist)},
        });
        return parsed.ok() && tamper_red;
    };

    // Base checkpoint (untrained initial parameters) for the independent judge.
    std::string base_checkpoint_sha;
    {
        Checkpoint cp;
        cp.epoch = 1;
        cp.step = 0;
        cp.config = main_tcfg;
        cp.dataset_sha256 = train_validation.dataset_sha256;
        cp.parameters = initial;
        cp.reference = initial;
        cp.adam_m.assign(parameter_count(initial), 0.0);
        cp.adam_v.assign(parameter_count(initial), 0.0);
        const auto eval0 = evaluate(initial, initial, train_ds, "eval",
                                    main_tcfg.calibration_bins, main_tcfg.dpo_beta);
        cp.best_eval_loss = eval0.loss;
        cp.best_epoch = 1;
        cp.stale_epochs = 0;
        cp.weights_sha256 = parameters_sha256(initial);
        cp.checkpoint_sha256 = checkpoint_sha256(cp);
        const std::string base_ser = serialize_checkpoint(cp);
        write_file(out / "checkpoints/distill_base.txt", base_ser);
        base_checkpoint_sha = sha256_hex(base_ser);
        const auto base_parsed = deserialize_checkpoint(base_ser);
        if (!base_parsed.ok()) {
            std::fprintf(stderr, "base checkpoint verify failed: %s\n",
                         base_parsed.token.c_str());
            return 7;
        }
    }

    const bool ok_main = run_distill_arm("main", train_ds, main_tcfg);
    const bool ok_no_adapter = [&] {
        TrainConfig c = main_tcfg;
        c.use_adapter = false;
        return run_distill_arm("no_adapter", train_ds, c);
    }();
    const bool ok_adapter_only = [&] {
        TrainConfig c = main_tcfg;
        c.train_base = false;
        return run_distill_arm("adapter_only", train_ds, c);
    }();
    Dataset shuffled_ds = train_ds;
    shuffled_ds.examples = shuffled_examples(train_ds, 0x5eed5eedULL);
    const bool ok_shuffled = run_distill_arm("shuffled_labels", shuffled_ds, main_tcfg);
    if (!(ok_main && ok_no_adapter && ok_adapter_only && ok_shuffled)) {
        std::fprintf(stderr, "one or more distill_train arms failed\n");
        return 8;
    }

    // Untrained + majority baselines.
    const auto untrained_eval = evaluate(initial, initial, train_ds, "eval",
                                         main_tcfg.calibration_bins, main_tcfg.dpo_beta);
    uint32_t majority_label = 0;
    uint32_t majority_count = 0;
    for (uint32_t ci = 0; ci < kNumClasses; ++ci) {
        const uint32_t count = train_label_counts[kClassNames[ci]];
        if (count > majority_count) {
            majority_count = count;
            majority_label = ci;
        }
    }
    uint64_t majority_correct = 0;
    for (const auto& ex : train_ds.examples) {
        if (ex.split == "eval" && ex.label == majority_label) ++majority_correct;
    }
    const double majority_accuracy =
        eval_n ? static_cast<double>(majority_correct) / static_cast<double>(eval_n) : 0.0;

    // ---------------------------------------------------------- loop trainer
    std::map<std::string, std::string> loop_arms;
    cyber_llama::loop_distill::ModelConfig lmodel;
    lmodel.feature_dim = kFeatureDim;
    lmodel.hidden_dim = 128;
    lmodel.num_classes = kNumClasses;
    lmodel.n_loops = 4;
    lmodel.alpha = 0.7;
    lmodel.adapter_rank = 16;
    lmodel.seed = 0x10C0FFEEu;

    cyber_llama::loop_distill::TrainConfig ltcfg;
    ltcfg.seed = static_cast<uint32_t>(kMainSeed);
    ltcfg.epochs = 20;
    ltcfg.batch_size = kMainBatch;
    ltcfg.optimizer = cyber_llama::loop_distill::OptimizerKind::AdamW;
    ltcfg.learning_rate = 0.02;
    ltcfg.weight_decay = 0.0;
    ltcfg.beta1 = 0.9;
    ltcfg.beta2 = 0.999;
    ltcfg.epsilon = 1.0e-8;
    ltcfg.grad_clip_norm = 1.0;
    ltcfg.ce_weight = 1.0;
    ltcfg.consistency_weight = 0.5;
    ltcfg.pass_ce_weight = 0.0;
    ltcfg.eval_every = 1000; // > epochs: only the final epoch is evaluated, no selection
    ltcfg.shuffle = true;
    ltcfg.train_core = true;
    ltcfg.train_adapter = true;

    auto run_loop_arm = [&](const std::string& name,
                            const cyber_llama::loop_distill::Dataset& ds,
                            const cyber_llama::loop_distill::ModelConfig& model,
                            const cyber_llama::loop_distill::TrainConfig& tcfg) -> bool {
        const auto v = cyber_llama::loop_distill::validate_dataset(ds);
        const auto cv = cyber_llama::loop_distill::validate_train_config(model, tcfg);
        if (!v.ok() || !cv.ok()) {
            std::fprintf(stderr, "loop arm %s invalid: %s %s\n", name.c_str(),
                         v.token.c_str(), cv.token.c_str());
            return false;
        }
        const auto result = cyber_llama::loop_distill::train(ds, model, tcfg);
        if (!result.ok()) {
            std::fprintf(stderr, "loop arm %s train failed: %s\n", name.c_str(),
                         result.token.c_str());
            return false;
        }
        cyber_llama::loop_distill::Checkpoint cp;
        cp.epoch = result.best_epoch;
        cp.step = tcfg.epochs *
                  static_cast<uint32_t>((items_train + tcfg.batch_size - 1) / tcfg.batch_size);
        cp.model = model;
        cp.train = tcfg;
        cp.dataset_sha256 = v.dataset_sha256;
        cp.parameters = result.parameters;
        cp.best_eval_loss = result.best_eval_loss;
        cp.best_epoch = result.best_epoch;
        cp.weights_sha256 = result.parameters_sha256;
        cp.config_sha256 = cyber_llama::loop_distill::config_sha256(model, tcfg);
        cp.checkpoint_sha256 = cyber_llama::loop_distill::checkpoint_sha256(cp);
        const std::string serialized = cyber_llama::loop_distill::serialize_checkpoint(cp);
        const fs::path ckpt_path = out / "checkpoints" / ("loop_" + name + ".txt");
        write_file(ckpt_path, serialized);
        const auto parsed = cyber_llama::loop_distill::deserialize_checkpoint(serialized);
        const std::string tamper_token = tamper_checkpoint_loop(serialized);
        const bool tamper_red = tamper_token.rfind("RED:", 0) == 0;
        loop_arms[name] = jobj({
            {"name", jstr(name)},
            {"dataset_sha256", jstr(v.dataset_sha256)},
            {"config_sha256", jstr(cyber_llama::loop_distill::config_sha256(model, tcfg))},
            {"status", jstr(result.token)},
            {"epochs_completed", jint(result.history.size())},
            {"parameter_count", jint(cyber_llama::loop_distill::parameter_count(result.parameters))},
            {"parameters_sha256", jstr(result.parameters_sha256)},
            {"eval_before", loop_metrics_json(result.eval_before)},
            {"eval_after", loop_metrics_json(result.eval_after)},
            {"train_after", loop_metrics_json(result.train_after)},
            {"checkpoint_path", jstr(ckpt_path.string())},
            {"checkpoint_sha256", jstr(sha256_hex(serialized))},
            {"checkpoint_sha256_field", jstr(cp.checkpoint_sha256)},
            {"trainer_checkpoint_sha256", jstr(result.checkpoint_sha256)},
            {"checkpoint_sha_matches_trainer", jbool(cp.checkpoint_sha256 == result.checkpoint_sha256)},
            {"checkpoint_bytes", jint(serialized.size())},
            {"checkpoint_verify_token", jstr(parsed.token)},
            {"checkpoint_verify_ok", jbool(parsed.ok())},
            {"checkpoint_tamper_token", jstr(tamper_token)},
            {"checkpoint_tamper_detected", jbool(tamper_red)},
        });
        return parsed.ok() && tamper_red;
    };

    const bool ok_loop = run_loop_arm("loop_aware", loop_ds, lmodel, ltcfg);
    const bool ok_loop_nc = [&] {
        auto c = ltcfg;
        c.consistency_weight = 0.0;
        return run_loop_arm("no_consistency", loop_ds, lmodel, c);
    }();
    const bool ok_loop_nl = [&] {
        auto m = lmodel;
        m.n_loops = 1;
        auto c = ltcfg;
        c.consistency_weight = 0.0;
        return run_loop_arm("no_loop", loop_ds, m, c);
    }();
    cyber_llama::loop_distill::Dataset shuffled_loop = loop_ds;
    shuffled_loop.examples = shuffled_loop_examples(loop_ds, 0x5eed5eedULL);
    const bool ok_loop_shuf = run_loop_arm("shuffled_labels", shuffled_loop, lmodel, ltcfg);
    if (!(ok_loop && ok_loop_nc && ok_loop_nl && ok_loop_shuf)) {
        std::fprintf(stderr, "one or more loop arms failed\n");
        return 9;
    }

    // ------------------------------------------------------------- raw output
    std::vector<std::string> flow_rows;
    for (const auto& row : flow.rows) {
        flow_rows.push_back(jobj({
            {"repo_uid", jstr(row.repo_uid)},
            {"disposition", jstr(row.disposition)},
            {"reason", jstr(row.reason)},
            {"content_may_be_copied", jbool(row.content_may_be_copied)},
            {"clean_room_only", jbool(row.clean_room_only)},
        }));
    }

    std::vector<std::string> skipped_h, skipped_l;
    for (const auto& [k, v] : hbuild.skipped) {
        skipped_h.push_back(jobj({{"reason", jstr(k)}, {"count", jint(v)}}));
    }
    for (const auto& [k, v] : lbuild.skipped) {
        skipped_l.push_back(jobj({{"reason", jstr(k)}, {"count", jint(v)}}));
    }
    std::vector<std::string> secret_paths_h, secret_paths_l;
    for (const auto& p : hbuild.secret_excluded_paths) secret_paths_h.push_back(jstr(p));
    for (const auto& p : lbuild.secret_excluded_paths) secret_paths_l.push_back(jstr(p));

    auto class_counts_obj = [](const std::map<std::string, uint32_t>& counts) {
        return jobj({
            {"cpp", jint(counts.count("cpp") ? counts.at("cpp") : 0)},
            {"hpp", jint(counts.count("hpp") ? counts.at("hpp") : 0)},
            {"sh", jint(counts.count("sh") ? counts.at("sh") : 0)},
            {"md", jint(counts.count("md") ? counts.at("md") : 0)},
        });
    };

    auto map_obj = [](const std::map<std::string, std::string>& values) {
        std::string out = "{";
        bool first = true;
        for (const auto& [k, v] : values) {
            if (!first) out += ",";
            first = false;
            out += jstr(k) + ":" + v;
        }
        out += "}";
        return out;
    };

    const auto& c = manifest.counts;
    const std::string counts_json = jobj({
        {"input_items", jint(c.input_items)},
        {"admitted_train", jint(c.admitted_train)},
        {"admitted_holdout", jint(c.admitted_holdout)},
        {"duplicates", jint(c.duplicates)},
        {"tombstones", jint(c.tombstones)},
        {"rejected_rights", jint(c.rejected_rights)},
        {"rejected_provenance", jint(c.rejected_provenance)},
        {"rejected_secret", jint(c.rejected_secret)},
        {"rejected_contamination", jint(c.rejected_contamination)},
        {"rejected_bounds", jint(c.rejected_bounds)},
        {"rejected_too_large", jint(c.rejected_too_large)},
        {"rejected_expired", jint(c.rejected_expired)},
        {"red_unearned_rights", jint(c.red_unearned_rights)},
        {"red_sha_mismatch", jint(c.red_sha_mismatch)},
    });

    const std::string arm_json = jobj({
        {"name", jstr("main")},
        {"model", jstr("hash-token linear + low-rank adapter (rank 32)")},
        {"feature_dim", jint(kFeatureDim)},
        {"num_classes", jint(kNumClasses)},
        {"epochs", jint(kMainEpochs)},
        {"batch_size", jint(kMainBatch)},
        {"learning_rate", jnum(kMainLr)},
        {"seed", jint(kMainSeed)},
        {"uses_holdout_for_selection", jbool(false)},
    });
    (void)arm_json;

    std::vector<std::string> features_files;
    std::vector<std::string> files_written = {
        "dataset_manifest.json", "prereg.json", "features_eval.json",
    };

    const std::string raw = jobj({
        {"schema", jstr("cyber.plan26.training-run-raw.v1")},
        {"status", jstr("OBSERVED:raw-run")},
        {"execution_class", jstr("classical-cpu-deterministic")},
        {"datasets", jobj({
            {"manifest_path", jstr((out / "dataset_manifest.json").string())},
            {"manifest_sha256", jstr(manifest.manifest_sha256)},
            {"manifest_json_bytes", jint(manifest.manifest_json.size())},
            {"state", jstr(manifest.state)},
            {"verifies", jbool(manifest_verifies)},
            {"tamper_state_detected", jbool(manifest_tamper_detected)},
            {"truncate_detected", jbool(manifest_truncate_detected)},
            {"counts", counts_json},
            {"dataset_id", jstr(manifest.dataset_id)},
            {"tokenizer_id", jstr(manifest.tokenizer_id)},
            {"tokenizer_sha256", jstr(manifest.tokenizer_sha256)},
            {"tokenizer_loads", jbool(tokenizer_loads)},
            {"tokenizer_vocab_size", jint(owned_tokenizer.vocab_size())},
            {"tokenizer_error", jstr(tok_err)},
            {"split", jobj({
                {"modulus", jint(modulus)},
                {"residue", jint(residue)},
                {"harness_commit", jstr(args.commit_harness)},
                {"harness_commit_mod", jint(std::stoul(hex_mod(args.commit_harness, modulus)))},
                {"llama_commit", jstr(args.commit_llama)},
                {"llama_commit_mod", jint(std::stoul(hex_mod(args.commit_llama, modulus)))},
                {"leakage_ngram", jint(kLeakageNgram)},
            })},
            {"provenance", jobj({
                {"cyber-harness", jobj({
                    {"repo_uid", jstr("cyber-harness")},
                    {"source_commit", jstr(args.commit_harness)},
                    {"rights_class", jstr("OperatorOwned")},
                    {"licence", jstr("owner-internal")},
                    {"licence_sha256", jstr(h_license_sha)},
                    {"items", jint(hbuild.items.size())},
                    {"admitted_train", jint(c.admitted_train)},
                    {"class_counts", class_counts_obj(train_label_counts)},
                    {"skipped", jarr(skipped_h)},
                    {"secret_excluded_paths", jarr(secret_paths_h)},
                    {"scope", jstr("curated 500-1200 byte source/script/doc snippet per "
                                   "window from src/include/scripts/docs; text retained in "
                                   "memory only, manifest carries digests/paths only")},
                })},
                {"cyber-llama", jobj({
                    {"repo_uid", jstr("cyber-llama")},
                    {"source_commit", jstr(args.commit_llama)},
                    {"rights_class", jstr("Permissive")},
                    {"licence", jstr("MIT")},
                    {"licence_sha256", jstr(l_license_sha)},
                    {"attribution", jstr("MIT License, Copyright (c) 2023-2026 The ggml authors")},
                    {"items", jint(lbuild.items.size())},
                    {"admitted_holdout", jint(c.admitted_holdout)},
                    {"class_counts", class_counts_obj(eval_label_counts)},
                    {"skipped", jarr(skipped_l)},
                    {"secret_excluded_paths", jarr(secret_paths_l)},
                    {"scope", jstr("curated 500-1200 byte source/script/doc snippet per "
                                   "window from src/include/scripts/docs; held-out split")},
                })},
            })},
        })},
        {"rights_matrix", jarr(rights_matrix_rows)},
        {"canaries", jarr(canary_rows)},
        {"workspace_distillation_flow", jobj({
            {"state", jstr(flow.state)},
            {"rows", jarr(flow_rows)},
        })},
        {"prereg", jobj({
            {"path", jstr((out / "prereg.json").string())},
            {"sha256", jstr(prereg_sha)},
            {"sesoi", jnum(kSesoi)},
            {"mde", jnum(mde)},
            {"power", jnum(kPower)},
            {"eval_n", jint(eval_n)},
            {"decision_rule",
             jstr("WIN iff independent-judge paired accuracy delta vs untrained_initial "
                  "and vs shuffled_labels >= SESOI with Holm-adjusted exact McNemar "
                  "p<0.05 and 95% paired CI lower > 0; secondary controls reported")},
        })},
        {"config_validation", jobj({
            {"state", jstr(verdict.state)},
            {"ok", jbool(verdict.ok)},
            {"config_sha256", jstr(verdict.config_sha256)},
            {"findings", jarr([&] {
                 std::vector<std::string> v;
                 for (const auto& f : verdict.findings) v.push_back(jstr(f));
                 return v;
             }())},
            {"run_id", jstr(tcfgb.run_id)},
            {"base_model_sha256", jstr(tcfgb.base_model_sha256)},
            {"tokenizer_id", jstr(tcfgb.tokenizer_id)},
            {"tokenizer_sha256", jstr(tcfgb.tokenizer_sha256)},
            {"max_seq_len", jint(tcfgb.max_seq_len)},
            {"batch_size", jint(tcfgb.batch_size)},
            {"epochs", jint(tcfgb.epochs)},
            {"lora_rank", jint(tcfgb.lora_rank)},
            {"learning_rate", jnum(tcfgb.learning_rate)},
            {"seed", jint(tcfgb.seed)},
            {"matched_control", jstr(tcfgb.matched_control)},
            {"prereg_sha256", jstr(tcfgb.prereg_sha256)},
            {"sesoi", jnum(tcfgb.sesoi)},
            {"mde", jnum(tcfgb.mde)},
            {"power", jnum(tcfgb.power)},
            {"eval_n", jint(tcfgb.eval_n)},
        })},
        {"feature_extraction", jobj({
            {"featurizer", jstr("cyber_llama::loop_distill::featurize_text")},
            {"feature_dim", jint(kFeatureDim)},
            {"salt", jstr(fcfg.salt)},
            {"dataset_sha256", jstr(train_validation.dataset_sha256)},
            {"train_examples", jint(items_train)},
            {"eval_examples", jint(items_holdout)},
            {"train_label_counts", class_counts_obj(train_label_counts)},
            {"eval_label_counts", class_counts_obj(eval_label_counts)},
            {"loop_dataset_sha256", jstr(loop_validation.dataset_sha256)},
        })},
        {"baselines", jobj({
            {"untrained_initial", distill_metrics_json(untrained_eval)},
            {"majority_class", jobj({
                {"majority_label", jint(majority_label)},
                {"majority_label_name", jstr(kClassNames[majority_label])},
                {"majority_train_count", jint(majority_count)},
                {"majority_eval_accuracy", jnum(majority_accuracy)},
                {"uniform_prior_ce", jnum(std::log(static_cast<double>(kNumClasses)))},
            })},
            {"pretrained_llm",
             jobj({{"status", jstr("NODATA:no-pretrained-weights-in-tree")},
                   {"note", jstr("models/ contains tokenizer vocabs/templates only; no "
                                 "pretrained transformer weights are present and none were "
                                 "downloaded (no network)")}})},
        })},
        {"distill_train", jobj({
            {"api", jstr("cyber_llama::distill_train")},
            {"model", jstr("logits = x.base + (x.A).B; CE (dpo_weight=0); AdamW warmup-cosine")},
            {"feature_dim", jint(kFeatureDim)},
            {"num_classes", jint(kNumClasses)},
            {"rank", jint(kMainRank)},
            {"parameter_count_main", jint(parameter_count(initial))},
            {"base_checkpoint_path", jstr((out / "checkpoints/distill_base.txt").string())},
            {"base_checkpoint_sha256", jstr(base_checkpoint_sha)},
            {"uses_holdout_for_selection", jbool(false)},
            {"arms", map_obj(distill_arms)},
        })},
        {"loop_distill", jobj({
            {"api", jstr("cyber_llama::loop_distill")},
            {"model", jstr("q_k=W h_k+U x+b+B_k(A_k h_k); f_k=tanh(q_k); "
                           "h_{k+1}=(1-alpha)h_k+alpha f_k; logits=V f_{K-1}+c")},
            {"objective", jstr("CE(commit)+0.5*mean_k||f_k-h_k||^2")},
            {"hidden_dim", jint(lmodel.hidden_dim)},
            {"n_loops", jint(lmodel.n_loops)},
            {"alpha", jnum(lmodel.alpha)},
            {"adapter_rank", jint(lmodel.adapter_rank)},
            {"epochs", jint(ltcfg.epochs)},
            {"eval_every", jint(ltcfg.eval_every)},
            {"uses_holdout_for_selection", jbool(false)},
            {"note", jstr("eval_every>epochs forces final-epoch evaluation only; no "
                          "epoch selection by held-out loss; fixed-point residual is a "
                          "model iterate metric, not REQ-A26-09 numeric-kernel integrity")},
            {"arms", map_obj(loop_arms)},
        })},
        {"artifacts_written", jarr([&] {
             std::vector<std::string> v;
             for (const auto& f : files_written) {
                 v.push_back(jobj({
                     {"path", jstr((out / f).string())},
                     {"sha256", jstr(sha256_hex(read_file(out / f)))},
                     {"bytes", jint(read_file(out / f).size())},
                 }));
             }
             return v;
         }())},
    });

    if (!write_file(out / "run_raw.json", raw)) {
        std::fprintf(stderr, "cannot write run_raw.json\n");
        return 10;
    }
    std::printf("status=OBSERVED dataset=%s manifest_sha256=%s\n",
                manifest.state.c_str(), manifest.manifest_sha256.c_str());
    std::printf("train_items=%llu holdout_items=%llu mde=%.6f sesoi=%.2f\n",
                static_cast<unsigned long long>(items_train),
                static_cast<unsigned long long>(items_holdout), mde, kSesoi);
    std::printf("config=%s config_sha256=%s\n", verdict.state.c_str(),
                verdict.config_sha256.c_str());
    const auto main_after = [&] {
        const auto& ex = train_ds.examples;
        (void)ex;
        return std::string();
    }();
    (void)main_after;
    std::printf("raw=%s\n", (out / "run_raw.json").string().c_str());
    return 0;
}
