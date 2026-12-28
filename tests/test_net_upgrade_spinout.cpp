#include "cyber/auth_sign.hpp"
#include "cyber/conversation.hpp"
#include "cyber/core.hpp"
#include "cyber/domain_pack_abi.hpp"
#include "cyber/domain_pack_abi_v2.hpp"
#include "cyber/dr_drill.hpp"
#include "cyber/foundry.hpp"
#include "cyber/harness_abi.h"
#include "cyber/hpc_kg.hpp"
#include "cyber/license.hpp"
#include "cyber/net_search.hpp"
#include "cyber/sandbox.hpp"
#include "cyber/side_chat.hpp"
#include "cyber/sqlite_dyn.hpp"
#include "cyber/substrate12d.hpp"
#include "cyber/transfer_ledger.hpp"
#include "cyber/upgrade.hpp"
#include "cyber/web_research.hpp"

#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cassert>
#include <cerrno>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <random>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "harness_root.hpp"

namespace fs = std::filesystem;

/* The ledger-aware transfer hook lives in src/net_search/foundry_satellite.cpp;
 * it is not part of the public net_search.hpp surface yet. */
namespace cyber::net_search {
SatelliteTransferVerdict check_satellite_transfer_with_ledger(
    const SatelliteTransferRequest& req,
    const cyber::kg::TransferLedger& ledger,
    std::string_view transfer_id,
    std::string_view source_license);
}

namespace {

int g_passed = 0;
int g_failed = 0;

#define CHECK(cond, msg)                                                      \
    do {                                                                      \
        if (cond) {                                                           \
            ++g_passed;                                                       \
        } else {                                                              \
            ++g_failed;                                                       \
            std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << " ("     \
                      << (msg) << ")\n";                                      \
        }                                                                     \
    } while (0)

std::vector<std::string> load_spinout_tokens_from_manifest(const std::string& toml_path) {
    std::vector<std::string> tokens;
    std::ifstream ifs(toml_path);
    std::string line;
    while (std::getline(ifs, line)) {
        if (line.find("spinout_strip_tokens") != std::string::npos) {
            size_t pos = line.find('[');
            while (pos != std::string::npos) {
                size_t q1 = line.find('"', pos);
                if (q1 == std::string::npos) break;
                size_t q2 = line.find('"', q1 + 1);
                if (q2 == std::string::npos) break;
                tokens.push_back(line.substr(q1 + 1, q2 - q1 - 1));
                pos = q2 + 1;
            }
        }
    }
    return tokens;
}

/* Run the real spinout gate over a one-file synthetic tree so the secret-scan
 * classification can be tested without exporting the whole repository. The
 * scratch tree is unique per process: parallel lanes cannot race on it. */
cyber::license::SpinoutReport scan_synthetic_file(const std::string& tag,
                                                 const std::string& rel,
                                                 const std::string& content) {
    using namespace cyber::license;
    std::error_code ec;
    fs::path base = fs::temp_directory_path(ec);
    if (ec || base.empty()) base = "/tmp";
    const fs::path root = base / ("cyber_spinout_scan_" + tag + "_" +
                                  std::to_string(static_cast<long long>(::getpid())));
    fs::remove_all(root, ec);
    ec.clear();
    const fs::path file = root / fs::path(rel);
    fs::create_directories(file.parent_path(), ec);
    {
        std::ofstream ofs(file, std::ios::binary);
        ofs << content;
    }
    SpinoutConfig cfg;
    cfg.enforce_private_only = true;
    const fs::path out = root.string() + "_out";
    const SpinoutReport rep = export_private_product(root.string(), out.string(), cfg);
    fs::remove_all(root, ec);
    fs::remove_all(out, ec);
    return rep;
}

/* Restores an environment variable when it goes out of scope, so a test key
 * can never leak into a later test in the same process. */
class ScopedEnv {
public:
    ScopedEnv(const char* name, const std::string& value) : name_(name) {
        const char* old = std::getenv(name);
        had_old_ = old != nullptr;
        if (old != nullptr) old_ = old;
        ::setenv(name, value.c_str(), 1);
    }
    ~ScopedEnv() {
        if (had_old_) ::setenv(name_.c_str(), old_.c_str(), 1);
        else ::unsetenv(name_.c_str());
    }
    ScopedEnv(const ScopedEnv&) = delete;
    ScopedEnv& operator=(const ScopedEnv&) = delete;

private:
    std::string name_;
    std::string old_;
    bool        had_old_ = false;
};

/* Throwaway key outside the repository, mode 0600. */
void write_private_key(const std::string& path, const std::string& bytes) {
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    }
    std::error_code ec;
    fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write,
                    fs::perm_options::replace, ec);
}

std::string read_text(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
}

/* Exactly one bit of a hex nibble flipped (value xor 1). */
std::string flip_one_hex_bit(std::string hex, size_t index) {
    static constexpr char kHex[] = "0123456789abcdef";
    if (index >= hex.size()) return hex;
    const char lower = static_cast<char>(std::tolower(static_cast<unsigned char>(hex[index])));
    const char* found = std::strchr(kHex, lower);
    if (found == nullptr) return hex;
    const size_t value = static_cast<size_t>(found - kHex) ^ 1u;
    hex[index] = kHex[value];
    return hex;
}

std::string json_string_field(const std::string& text, std::string_view field) {
    const std::string needle = "\"" + std::string(field) + "\":\"";
    const size_t pos = text.find(needle);
    if (pos == std::string::npos) return {};
    const size_t begin = pos + needle.size();
    const size_t end = text.find('"', begin);
    if (end == std::string::npos) return {};
    return text.substr(begin, end - begin);
}

void test_webl_avx2_and_bm25() {
    using namespace cyber::net_search;

    /* 1. AVX2 vs scalar sorted intersection parity across edge & randomized sizes */
    std::mt19937 rng(0xC0FFEE42u);
    const size_t sizes[] = {0, 1, 7, 8, 9, 15, 16, 17, 63, 64, 257};
    size_t diffs = 0;
    for (size_t na : sizes) {
        for (size_t nb : sizes) {
            std::vector<uint32_t> a, b;
            uint32_t cur = 0;
            for (size_t i = 0; i < na; ++i) {
                cur += 1u + (rng() % 5u);
                a.push_back(cur);
            }
            cur = 0;
            for (size_t i = 0; i < nb; ++i) {
                cur += 1u + (rng() % 5u);
                b.push_back(cur);
            }
            std::vector<uint32_t> out_s(std::min(na, nb) + 1, 0u);
            std::vector<uint32_t> out_v(std::min(na, nb) + 1, 0u);
            const size_t ns = intersect_sorted_scalar(a.data(), na, b.data(), nb, out_s.data());
            const size_t nv = intersect_sorted_avx2(a.data(), na, b.data(), nb, out_v.data());
            if (ns != nv || std::memcmp(out_s.data(), out_v.data(), ns * sizeof(uint32_t)) != 0) {
                ++diffs;
            }
        }
    }
    CHECK(diffs == 0, "webl AVX2 vs scalar intersection parity (0 diffs)");

    /* 2. Quarantine precedence: BLOCKLIST > PII > EVAL_OVERLAP > POISON > ROBOTS */
    CHECK(std::string(highest_quarantine_reason(
              QUARANTINE_ROBOTS | QUARANTINE_POISON | QUARANTINE_EVAL_OVERLAP |
              QUARANTINE_PII | QUARANTINE_BLOCKLIST)) == "BLOCKLIST",
          "quarantine precedence BLOCKLIST highest");
    CHECK(std::string(highest_quarantine_reason(QUARANTINE_ROBOTS | QUARANTINE_PII)) == "PII",
          "quarantine precedence PII > ROBOTS");
    CHECK(std::string(highest_quarantine_reason(QUARANTINE_ROBOTS | QUARANTINE_EVAL_OVERLAP)) == "EVAL_OVERLAP",
          "quarantine precedence EVAL_OVERLAP > ROBOTS");
    CHECK(std::string(highest_quarantine_reason(QUARANTINE_ROBOTS | QUARANTINE_POISON)) == "POISON",
          "quarantine precedence POISON > ROBOTS");
    CHECK(std::string(highest_quarantine_reason(QUARANTINE_ROBOTS)) == "ROBOTS",
          "quarantine precedence ROBOTS");

    /* 3. CW_SEARCH_NO_PROVENANCE / CW_RIGHTS_INDEX_INGEST / CW_FOUNDRY_UNREGISTERED
     *    (Plan 08 §1.4, §2, §5) */
    {
        SearchProvenance missing;
        CHECK(check_search_provenance(missing) == "NODATA:no-provenance",
              "CW_SEARCH_NO_PROVENANCE rejects an empty provenance tuple");
        SearchProvenance prov;
        prov.repo_uid = "repo:test";
        prov.generation = "gen:1";
        prov.file = "src/example.cpp";
        prov.symbol_uid = "sym:1";
        prov.rights_class = "Permissive";
        CHECK(check_search_provenance(prov).empty(),
              "complete provenance tuple is accepted");
        SearchProvenance missing_symbol = prov;
        missing_symbol.symbol_uid.clear();
        CHECK(check_search_provenance(missing_symbol) == "NODATA:no-provenance",
              "CW_SEARCH_NO_PROVENANCE rejects a result without symbol_uid");

        WeblIndex rights_idx;
        const RightsIngestGate unknown_gate = gate_rights_for_ingest("UnknownQuarantine");
        CHECK(!unknown_gate.indexed && unknown_gate.metadata_only &&
                  unknown_gate.code == "RED:RIGHTS_UNKNOWN",
              "CW_RIGHTS_INDEX_INGEST: UnknownQuarantine is metadata-only and refused");
        const RightsIngestGate absent_gate = gate_rights_for_ingest("");
        CHECK(!absent_gate.indexed && absent_gate.code == "NODATA:rights-unknown",
              "CW_RIGHTS_INDEX_INGEST: absent rights sidecar is NODATA:rights-unknown");

        WebDoc local_doc;
        local_doc.title = "Rights aware search";
        local_doc.url = "file:///corpus/example.md";
        local_doc.snippet = "alpha memory safety provenance and rights class";
        local_doc.provenance = prov;
        const RightsIngestGate ok_gate = index_document_with_rights(
            rights_idx, 7, local_doc.url, local_doc.title, local_doc.snippet,
            local_doc.provenance, local_doc.quarantine_mask);
        CHECK(ok_gate.indexed && rights_idx.doc_count() == 1,
              "permissive document with complete provenance is indexed");
        const SearchProvenance stored = webl_document_provenance(rights_idx, 7);
        CHECK(stored.repo_uid == prov.repo_uid && stored.generation == prov.generation &&
                  stored.file == prov.file && stored.symbol_uid == prov.symbol_uid &&
                  stored.rights_class == prov.rights_class,
              "indexed document retains all five provenance fields");

        SearchProvenance bad_prov = prov;
        bad_prov.rights_class = "UnknownQuarantine";
        const RightsIngestGate bad_gate = index_document_with_rights(
            rights_idx, 8, "file:///corpus/secret.md", "Secret", "alpha memory safety",
            bad_prov, QUARANTINE_NONE);
        CHECK(!bad_gate.indexed && bad_gate.code == "RED:RIGHTS_UNKNOWN" &&
                  rights_idx.doc_count() == 1,
              "CW_RIGHTS_INDEX_INGEST: UnknownQuarantine document is not indexed");

        SearchProvenance no_prov = prov;
        no_prov.symbol_uid.clear();
        const RightsIngestGate no_prov_gate = index_document_with_rights(
            rights_idx, 9, "file:///corpus/noprov.md", "NoProv", "alpha memory safety",
            no_prov, QUARANTINE_NONE);
        CHECK(!no_prov_gate.indexed && no_prov_gate.code == "NODATA:no-provenance" &&
                  rights_idx.doc_count() == 1,
              "CW_SEARCH_NO_PROVENANCE: incomplete provenance is not indexed");

        const auto ranked_local = rank_documents("alpha memory safety", {local_doc}, 5, true);
        CHECK(ranked_local.size() == 1 && ranked_local[0].provenance.repo_uid == prov.repo_uid &&
                  ranked_local[0].provenance.file == prov.file,
              "webl_avx2 ranking preserves the five-field provenance tuple");

        /* CW_FOUNDRY_UNREGISTERED: production Lattice manifest + seal gate. */
        auto& lattice = production_foundry_lattice();
        CHECK(lattice.active_count() >= 3 &&
                  lattice.has_active_instrument("foundry.registry") &&
                  lattice.has_active_instrument("search.webl.bm25") &&
                  lattice.has_active_instrument("search.web_research"),
              "production foundry manifest registers shipped instruments in CapabilityLattice");

        FoundrySealRequest unregistered;
        unregistered.plugin_id = "evil.unregistered.script";
        const FoundrySealReceipt refused = seal_foundry_instrument(lattice, unregistered);
        CHECK(!refused.sealed && refused.code == "RED:UNREGISTERED_TOOL" &&
                  refused.detail.find("unregistered-tool") != std::string::npos,
              "CW_FOUNDRY_UNREGISTERED: unregistered tool seal is refused");

        FoundrySealRequest registered;
        registered.plugin_id = "search.webl.bm25";
        registered.requested_mask = 0x7u;
        registered.granted_mask = 0x3u;
        registered.license = "operator-owned";
        const FoundrySealReceipt sealed = seal_foundry_instrument(lattice, registered);
        CHECK(sealed.sealed && sealed.code == "OK" && sealed.manifest_sha256.size() == 64,
              "registered foundry instrument seals with a manifest SHA");

        FoundrySealRequest amplify = registered;
        amplify.requested_mask = 0x1u;
        amplify.granted_mask = 0x2u;
        const FoundrySealReceipt amplified = seal_foundry_instrument(lattice, amplify);
        CHECK(!amplified.sealed && amplified.code == "RED:CAPABILITY_AMPLIFY",
              "granted mask not a subset of requested is refused (intersection-only)");

        /* Web research production path yields typed NODATA:no-network when the
         * fetcher has no transport (never a fabricated result). */
        cyber::web::WebQuery wq;
        wq.question = "alpha memory safety";
        const cyber::web::WebOptions wopt;
        const cyber::web::Fetcher offline = [](const std::string& url,
                                               const std::string&) {
            cyber::web::FetchResult r;
            r.status = 0;
            r.final_url = url;
            return r;
        };
        const cyber::web::WebResearchReport brief = cyber::web::research_ex(wq, offline, wopt);
        bool saw_no_network = false;
        for (const std::string& n : brief.brief.nodata) {
            if (n.rfind("NODATA:no-network:", 0) == 0) saw_no_network = true;
        }
        CHECK(saw_no_network && brief.brief.passages.empty(),
              "web_research offline fetcher returns typed NODATA:no-network");
    }

    /* 3b. WeblIndex search parity, deterministic BM25 ranking & quarantine exclusion */
    WeblIndex idx;
    idx.upsert(101, "https://docs.example/a", "AVX2 Kernel", "avx2 merge path trigram search engine deterministic bm25");
    idx.upsert(102, "https://docs.example/b", "AVX2 Kernel High TF",
               "avx2 avx2 avx2 merge path trigram trigram search engine deterministic bm25");
    idx.upsert(103, "https://docs.example/c", "Quarantined Doc",
               "avx2 avx2 avx2 avx2 merge path trigram search", QUARANTINE_POISON);

    const auto hits_avx2   = idx.search("avx2 trigram", 10, true);
    const auto hits_scalar = idx.search("avx2 trigram", 10, false);
    CHECK(hits_avx2.size() == 2, "quarantined doc excluded from search");
    CHECK(hits_avx2.size() == hits_scalar.size(), "search AVX2 vs scalar hit count parity");
    CHECK(hits_avx2[0].doc_id == 102 && hits_avx2[1].doc_id == 101,
          "higher TF doc ranks first in Q20 BM25");
    CHECK(hits_avx2[0].score_q20 == hits_scalar[0].score_q20 &&
          hits_avx2[1].score_q20 == hits_scalar[1].score_q20,
          "search AVX2 vs scalar bit-identical BM25 scores");

    /* Deterministic tie-break: identical content -> same score & sha -> doc_idx ASC */
    WeblIndex tie_idx;
    tie_idx.upsert(201, "u1", "t1", "identical deterministic tiebreak payload");
    tie_idx.upsert(202, "u2", "t2", "identical deterministic tiebreak payload");
    const auto tie_hits = tie_idx.search("deterministic tiebreak", 5, true);
    CHECK(tie_hits.size() == 2 && tie_hits[0].doc_idx < tie_hits[1].doc_idx,
          "deterministic tie-break score -> sha -> index");

    /* 4-way FNV-1a snapshot SHA determinism */
    const auto sha1 = idx.snapshot_sha();
    const auto sha2 = idx.snapshot_sha();
    CHECK(sha1 == sha2 && (sha1[0] != 0 || sha1[1] != 0), "4-way FNV-1a snapshot deterministic");

    /* LRU eviction past 4096 hot docs */
    WeblIndex lru_idx;
    for (uint64_t i = 1; i <= WEBL_MAX_DOCS + 5; ++i) {
        lru_idx.upsert(i, "u", "t", "hotdoc_" + std::to_string(i));
    }
    CHECK(lru_idx.doc_count() == WEBL_MAX_DOCS && lru_idx.evictions() == 5,
          "webl enforces 4096 hot doc cap with LRU eviction");
}

void test_five_point_net_rails() {
    using namespace cyber::net_search;

    NetTurnBudget budget;
    budget.max_requests = 2;
    budget.max_bytes    = 4096;
    budget.max_wall_ms  = 1000;

    NetRails rails("test-rail-key", budget);
    rails.allow_host("arxiv.org");
    rails.add_eval_corpus(
        "The quick brown fox jumps over the lazy dog in a deterministic held out benchmark evaluation set");

    /* Gate 1: HTTPS + host allowlist */
    auto r_http = rails.audited_fetch("http://arxiv.org/abs/1", "93.184.216.34", "avx2", "clean text");
    CHECK(r_http.error_code == NetRailError::ETLS && rails.verify_receipt(r_http),
          "Gate 1 blocks plaintext HTTP with ETLS + signed receipt");

    auto r_host = rails.audited_fetch("https://evil.invalid/x", "93.184.216.34", "avx2", "clean text");
    CHECK(r_host.error_code == NetRailError::EDENY && r_host.gate_stage == "deny-before-resolve",
          "Gate 1 blocks non-allowlisted host");

    /* Gate 2: SSRF blocklist */
    const char* ssrf_ips[] = {"127.0.0.1", "169.254.169.254", "10.0.0.1", "172.16.0.5", "192.168.1.10", "::1"};
    for (const char* ip : ssrf_ips) {
        auto r = rails.audited_fetch("https://arxiv.org/abs/2", ip, "avx2", "clean text");
        CHECK(r.error_code == NetRailError::EDENY && r.gate_stage == "deny-before-connect",
              std::string("Gate 2 SSRF blocks ") + ip);
    }

    /* Gate 3: Term classifier */
    auto r_term = rails.audited_fetch("https://arxiv.org/abs/3", "93.184.216.34", "term/offensive-cyber", "clean");
    CHECK(r_term.error_code == NetRailError::EDENY && r_term.gate_stage == "deny-before-request",
          "Gate 3 blocks offensive-cyber query");

    /* Gate 4: 13-gram decontamination (decontam13) */
    auto r_contam = rails.audited_fetch(
        "https://arxiv.org/abs/4",
        "93.184.216.34",
        "benchmark",
        "Prefix text: The quick brown fox jumps over the lazy dog in a deterministic held out benchmark evaluation set.");
    CHECK(r_contam.error_code == NetRailError::EDENY &&
          r_contam.gate_stage == "deny-before-ingest" &&
          r_contam.reason == "quarantine:EVAL_OVERLAP" &&
          rails.verify_receipt(r_contam),
          "Gate 4 decontam13 blocks 13-gram eval overlap");

    /* Gate 5: Allowed fetch succeeds, then 3rd request hits EBUDGET */
    auto r_ok = rails.audited_fetch("https://arxiv.org/abs/5", "93.184.216.34", "simd", "clean scientific abstract", 25);
    CHECK(r_ok.error_code == NetRailError::OK && rails.verify_receipt(r_ok),
          "Clean audited fetch passes all 5 gates with valid signed receipt");

    auto r_bud = rails.audited_fetch("https://arxiv.org/abs/6", "93.184.216.34", "simd", "clean abstract 2", 25);
    CHECK(r_bud.error_code == NetRailError::EBUDGET && r_bud.gate_stage == "turn-budget" && rails.verify_receipt(r_bud),
          "Gate 5 enforces turn-budget cap with EBUDGET signed receipt");
}

void test_foundry_and_satellite_cutwires() {
    using namespace cyber::net_search;

    /* 9 canonical Capability Lattice suites */
    CapabilityLattice lattice;
    std::string reason;
    for (uint32_t s = 0; s < LATTICE_SUITE_COUNT; ++s) {
        CapabilityInstrument inst;
        inst.id = "inst_" + std::to_string(s);
        inst.suite = static_cast<LatticeSuite>(s);
        inst.capability_key = std::string("cap_") + lattice_suite_name(inst.suite);
        inst.v5_wired = true;
        inst.two_sided_fixture_pass = true;
        CHECK(lattice.register_instrument(inst, reason),
              std::string("Register Capability Lattice suite ") + lattice_suite_name(inst.suite));
    }
    CHECK(lattice.active_count() == 9, "All 9 Capability Lattice suites active");

    /* ROI gate blocks duplicate capability */
    CapabilityInstrument dup;
    dup.id = "inst_dup";
    dup.suite = LatticeSuite::METROLOGY;
    dup.capability_key = "cap_metrology";
    dup.v5_wired = true;
    dup.two_sided_fixture_pass = true;
    CHECK(!lattice.register_instrument(dup, reason), "Foundry ROI gate blocks duplicate capability");

    /* Retirement requires git lineage SHA */
    CHECK(!lattice.retire_instrument("inst_0", RetirementDisposition::RETAIN_HISTORICAL, "", reason),
          "No silent deletion without git lineage SHA");
    CHECK(lattice.retire_instrument("inst_0", RetirementDisposition::RETAIN_HISTORICAL, "abcdef1234", reason) &&
          lattice.active_count() == 8,
          "5-disposition retirement with git lineage succeeds");

    const std::string sha64(64, 'a');

    /* CW_CLEANROOM_COPY_40CHAR: 45-char copied snippet must BLOCK */
    SatelliteTransferRequest bad_copy;
    bad_copy.satellite_name = "ref-math-repo";
    bad_copy.reference_source = "    const uint64_t magic_accumulator_value = (x * 0x9E3779B97F4A7C15ULL) ^ y;\n";
    bad_copy.clean_room_target = "    const uint64_t magic_accumulator_value = (x * 0x9E3779B97F4A7C15ULL) ^ y;\n";
    bad_copy.clearance_sha64 = sha64;
    bad_copy.cpb_treatment = 1.4;
    bad_copy.cpb_control = 1.0;
    const auto v_bad = check_satellite_transfer(bad_copy);
    CHECK(!v_bad.approved && v_bad.code == "CW_CLEANROOM_COPY_40CHAR" && v_bad.longest_copied_line >= 45,
          "CW_CLEANROOM_COPY_40CHAR blocks 45+ char copied snippet");

    /* Clean-room fresh rewrite passes */
    SatelliteTransferRequest good_copy = bad_copy;
    good_copy.clean_room_target = "uint64_t mix(uint64_t a, uint64_t b) {\n    return (a ^ b) + 1;\n}\n";
    const auto v_good = check_satellite_transfer(good_copy);
    CHECK(v_good.approved && v_good.code == "OK", "Clean-room transfer passes");

    /* CW_UNATTRIBUTED_TRAIN_CLAIM: missing corpus_sha -> NODATA:unattributed-claim */
    TrainingMetricClaim unattr;
    unattr.metric_name = "tok_per_sec";
    unattr.metric_value = 145.2;
    unattr.corpus_sha = "";
    unattr.tokenizer_sha = sha64;
    unattr.step_count = 1000;
    unattr.wall_time_s = 120.0;
    const auto pv_bad = validate_training_claim(unattr);
    CHECK(!pv_bad.accepted && pv_bad.code == "NODATA:unattributed-claim",
          "CW_UNATTRIBUTED_TRAIN_CLAIM rejects missing corpus_sha as NODATA:unattributed-claim");

    TrainingMetricClaim attr = unattr;
    attr.corpus_sha = sha64;
    const auto pv_ok = validate_training_claim(attr);
    CHECK(pv_ok.accepted && pv_ok.code == "OK", "Attributed training claim accepted");
}

void test_substrate_plane_parity() {
    using cyber::hpc::Bivector66;
    using cyber::hpc::State12D;
    using cyber::hpc::kBivectorPlanes;
    using cyber::hpc::kStateDim;

    /* The production 66-plane table must be keyed exactly like the substrate. */
    bool all_match = true;
    for (uint32_t i = 0; i < kStateDim; ++i) {
        for (uint32_t j = i + 1; j < kStateDim; ++j) {
            if (Bivector66::plane_index(i, j) != cyber::substrate::plane_index(i, j)) {
                all_match = false;
            }
        }
    }
    CHECK(all_match, "production bivector plane index agrees with substrate::plane_index on all 66 planes");

    /* e_i ^ e_j must land, as the only nonzero lane, on substrate::plane_index. */
    bool basis_ok = true;
    for (uint32_t i = 0; i < kStateDim; ++i) {
        for (uint32_t j = i + 1; j < kStateDim; ++j) {
            State12D u{};
            State12D v{};
            u[i] = 1.0f;
            v[j] = 1.0f;
            const Bivector66 bv = cyber::hpc::wedge_scalar(u, v);
            const uint32_t p = cyber::substrate::plane_index(i, j);
            if (bv.b[p] != 1.0f) basis_ok = false;
            for (uint32_t q = 0; q < kBivectorPlanes; ++q) {
                if (q != p && bv.b[q] != 0.0f) basis_ok = false;
            }
        }
    }
    CHECK(basis_ok, "production plane table is keyed by substrate::plane_index (basis wedge)");

    /* Random parity: the production AVX2/scalar twins equal a substrate-indexed
     * oracle that shares no plane table with the implementation. */
    std::mt19937 rng(0x5AB57A7Eu);
    std::uniform_int_distribution<int32_t> dist(-1000000, 1000000);
    bool oracle_ok = true;
    bool twin_ok = true;
    for (int trial = 0; trial < 200; ++trial) {
        State12D u{};
        State12D v{};
        for (uint32_t a = 0; a < kStateDim; ++a) {
            u[a] = static_cast<float>(dist(rng));
            v[a] = static_cast<float>(dist(rng));
        }
        const Bivector66 sc = cyber::hpc::wedge_scalar(u, v);
        const Bivector66 av = cyber::hpc::wedge_avx2(u, v);
        for (uint32_t i = 0; i < kStateDim; ++i) {
            for (uint32_t j = i + 1; j < kStateDim; ++j) {
                const uint32_t p = cyber::substrate::plane_index(i, j);
                const float expected = u[i] * v[j] - u[j] * v[i];
                if (sc.b[p] != expected) oracle_ok = false;
                if (av.b[p] != sc.b[p]) twin_ok = false;
            }
        }
    }
    CHECK(oracle_ok, "production wedge matches substrate-indexed antisymmetric oracle");
    CHECK(twin_ok, "production AVX2 wedge is bit-identical to scalar");
}

void test_transfer_ledger_gate() {
    using namespace cyber::net_search;
    using cyber::kg::TransferLedger;
    using cyber::kg::TransferRow;

    const std::string sha64(64, 'a');
    SatelliteTransferRequest req;
    req.satellite_name = "ref-math-repo";
    req.reference_source =
        "    const uint64_t magic_accumulator_value = (x * 0x9E3779B97F4A7C15ULL) ^ y;\n";
    req.clean_room_target = req.reference_source;
    req.clearance_sha64 = sha64;
    req.cpb_treatment = 1.4;
    req.cpb_control = 1.0;

    TransferLedger ledger;

    /* A >=40-byte verbatim run with no ledger row is blocked as typed NODATA. */
    /* CW_TRANSFER_NO_ROW: a >=40-byte run with no ledger row is blocked. */
    const auto no_row =
        check_satellite_transfer_with_ledger(req, ledger, "TXN-B18-1", "owner-authorized");
    CHECK(!no_row.approved && no_row.code == "NODATA:transfer-ledger-row-required" &&
          no_row.longest_copied_line >= cyber::kg::kMaxUnlicensedCopiedRun,
          "CW_TRANSFER_NO_ROW: transfer ledger blocks >=40 run without an authorized row");

    /* No transfer id at all is the same typed NODATA, never a silent allow. */
    const auto no_id =
        check_satellite_transfer_with_ledger(req, ledger, "", "owner-authorized");
    CHECK(!no_id.approved && no_id.code == "NODATA:transfer-ledger-row-required",
          "transfer ledger blocks >=40 run when no transfer id is configured");

    /* A 39-char run stays below the bar and is allowed without a row. */
    const std::string run39(39, 'x');
    SatelliteTransferRequest req39;
    req39.satellite_name = "ref-math-repo";
    req39.reference_source = "P" + run39 + "Q";
    req39.clean_room_target = "R" + run39 + "S";
    req39.clearance_sha64 = sha64;
    req39.cpb_treatment = 1.4;
    req39.cpb_control = 1.0;
    const auto below_bar =
        check_satellite_transfer_with_ledger(req39, ledger, "TXN-39", "owner-authorized");
    CHECK(below_bar.approved && below_bar.code == "OK" &&
          below_bar.longest_copied_line == 39,
          "transfer ledger allows a 39-char copied run without a row");

    /* A covering authorized row permits the promotion and yields a receipt. */
    TransferRow row;
    row.transfer_id            = "TXN-B18-1";
    row.source_repo            = "ref-math-repo";
    row.source_path            = "src/math.c";
    row.source_commit          = "0123456789abcdef0123456789abcdef01234567";
    row.source_license         = "owner-authorized";
    row.source_sha256          = cyber::core::sha256_hex(req.reference_source);
    row.concept_summary        = "magic accumulator mix";
    row.target_plan            = "plan:24";
    row.target_path            = "src/net_search/foundry_satellite.cpp";
    row.operator_authorization = "owner-authorization:evidence/rights/owner.json#B18";
    row.reviewer_plane         = "fortress_mull_verifier";
    row.verdict                = "authorized-copy";
    row.copied_lines           = 1;
    row.longest_copied_run     = static_cast<uint32_t>(no_row.longest_copied_line);
    row.timestamp              = 1765000000;
    row.clearance_sha256       = cyber::kg::compute_clearance_sha256(row);
    ledger.add(row);

    const auto allowed =
        check_satellite_transfer_with_ledger(req, ledger, row.transfer_id, "owner-authorized");
    CHECK(allowed.approved && allowed.code == "OK",
          "transfer ledger allows >=40 run with a covering authorized row");
    CHECK(allowed.detail.find("receipt=") != std::string::npos &&
          allowed.detail.find(row.transfer_id) != std::string::npos,
          "transfer ledger records a receipt naming the authorized row");

    /* Determinism: the same inputs give the same verdict, run and receipt. */
    const auto allowed_again =
        check_satellite_transfer_with_ledger(req, ledger, row.transfer_id, "owner-authorized");
    CHECK(allowed_again.code == allowed.code &&
          allowed_again.detail == allowed.detail &&
          allowed_again.longest_copied_line == allowed.longest_copied_line,
          "transfer ledger verdict and receipt are deterministic");

    /* Unknown licence blocks even when the row authorizes the run. */
    const auto unknown =
        check_satellite_transfer_with_ledger(req, ledger, row.transfer_id, "NODATA:no-license");
    CHECK(!unknown.approved && unknown.code == "NODATA:unknown-license",
          "transfer ledger blocks promotion on unknown licence");

    /* A row without a source commit is a typed block (imported rows bypass add()). */
    TransferRow no_commit = row;
    no_commit.transfer_id = "TXN-NODATA-COMMIT";
    no_commit.source_commit = "NODATA:no-git";
    no_commit.clearance_sha256 = cyber::kg::compute_clearance_sha256(no_commit);
    ledger.import_row(no_commit);
    const auto missing_commit = check_satellite_transfer_with_ledger(
        req, ledger, no_commit.transfer_id, "owner-authorized");
    CHECK(!missing_commit.approved && missing_commit.code == "NODATA:missing-source-commit",
          "transfer ledger blocks a row without source commit provenance");

    /* A row without operator authorization is a typed block. */
    TransferRow no_auth = row;
    no_auth.transfer_id = "TXN-NODATA-AUTH";
    no_auth.operator_authorization = "NODATA:unauthorized";
    no_auth.clearance_sha256 = cyber::kg::compute_clearance_sha256(no_auth);
    ledger.import_row(no_auth);
    const auto missing_auth = check_satellite_transfer_with_ledger(
        req, ledger, no_auth.transfer_id, "owner-authorized");
    CHECK(!missing_auth.approved &&
          missing_auth.code == "NODATA:missing-operator-authorization",
          "transfer ledger blocks a row without operator authorization");

    /* A non-authorized row (quarantine) cannot authorize a verbatim run. */
    TransferRow quarantined = row;
    quarantined.transfer_id = "TXN-QUARANTINE";
    quarantined.verdict = "quarantine";
    quarantined.clearance_sha256 = cyber::kg::compute_clearance_sha256(quarantined);
    ledger.import_row(quarantined);
    const auto not_authorized = check_satellite_transfer_with_ledger(
        req, ledger, quarantined.transfer_id, "owner-authorized");
    CHECK(!not_authorized.approved &&
          not_authorized.code == "NODATA:transfer-row-not-authorized",
          "transfer ledger refuses a non-authorized row");

    /* The legacy entry point remains strict: no ledger context, no promotion.
     * This is the documented cut-wire, not a silent allow. */
    const auto legacy = check_satellite_transfer(req);
    CHECK(!legacy.approved && legacy.code == "CW_CLEANROOM_COPY_40CHAR",
          "legacy transfer entry point still blocks >=40 run without a ledger");
}

/* ---------------------------------------------------------------------------
 * Plan 08 §4 / REQ-08.2-07: Domain-pack sandbox + receipt + CW_PACK_ESCAPE /
 * CW_PACK_NO_RECEIPT.  The fixture pack attempts an AF_INET socket inside its
 * verify_fn: unjailed it would succeed and return 0, under the Landlock +
 * seccomp jail it receives EPERM and the loader maps it to RED:PACK_ESCAPE.
 * ------------------------------------------------------------------------- */

bool g_e08_fake_verify_called = false;
int32_t e08_fake_verify(const char*, const char*, CyberOracleVerdictV1*) {
    g_e08_fake_verify_called = true;
    return 0;
}

fs::path e08_test_scratch(const std::string& tag) {
    static int seq = 0;
    std::error_code ec;
    const char* tmpdir = std::getenv("TMPDIR");
    const fs::path base = (tmpdir != nullptr && tmpdir[0] != '\0')
                              ? fs::path(tmpdir)
                              : fs::path("/tmp/opencode");
    fs::create_directories(base, ec);
    const fs::path path = base / ("e08_" + tag + "_" +
                                  std::to_string(static_cast<long long>(::getpid())) + "_" +
                                  std::to_string(++seq));
    fs::remove_all(path, ec);
    fs::create_directories(path, ec);
    return path;
}

std::string e08_pack_source(uint32_t requested_flags) {
    return std::string(R"SRC(#include "cyber/domain_pack_abi.hpp"
#include <cerrno>
#include <sys/socket.h>
#include <unistd.h>
extern "C" {
static const CyberPackManifestV1 kManifest = {
    CYBER_DOMAIN_PACK_ABI_V1,
    static_cast<uint32_t>(sizeof(CyberPackManifestV1)),
    "e08.socket.probe", "cpp", "g++ -c probe.cpp", "ctest --output-on-failure",
    nullptr, "OPERATOR_OWNED", 0, 1, )SRC") +
           std::to_string(requested_flags) + R"SRC(
};
const CyberPackManifestV1* cyber_domain_pack_manifest_v1(void) { return &kManifest; }
int32_t cyber_domain_pack_verify_v1(const char*, const char*, CyberOracleVerdictV1* out) {
    if (out != nullptr) {
        out->exit_code = 0;
        out->metric_value = 0.0;
        out->metric_name = "socket_probe";
        out->reason_code = "probe";
    }
    errno = 0;
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0) { ::close(fd); return 0; }
    return -errno;
}
}
)SRC";
}

void e08_write_text(const fs::path& path, const std::string& text) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(text.data(), static_cast<std::streamsize>(text.size()));
}

bool e08_build_pack(const fs::path& dir, const std::string& name, uint32_t requested_flags,
                    fs::path* so_out, std::string* sha_out) {
    const std::string root = test_support::harness_root();
    const fs::path src = dir / (name + ".cpp");
    const fs::path so = dir / (name + ".so");
    e08_write_text(src, e08_pack_source(requested_flags));
    const std::string cmd = "g++ -std=c++23 -shared -fPIC -O1 -I'" +
                            (fs::path(root) / "include").string() + "' -o '" + so.string() +
                            "' '" + src.string() + "' 2>/dev/null";
    if (std::system(cmd.c_str()) != 0) return false;
    if (!fs::exists(so)) return false;
    *so_out = so;
    *sha_out = cyber::core::sha256_hex(read_text(so.string()));
    return true;
}

void test_domain_pack_sandbox_and_receipt() {
    using namespace cyber::domain;

    const fs::path scratch = e08_test_scratch("pack_sandbox");
    const fs::path wt = scratch / "wt";
    fs::create_directories(wt);

    fs::path so;
    std::string sha;
    const bool built = e08_build_pack(scratch, "socket_probe", 0u, &so, &sha);
    CHECK(built, "fixture domain pack with socket verify_fn builds");
    if (!built) {
        std::error_code ec;
        fs::remove_all(scratch, ec);
        return;
    }

    /* Positive load: dlopen/manifest happen inside Landlock+seccomp no-net. */
    {
        const LoadedDomainPack pack = load_native_domain_pack(so, sha, {}, wt);
        CHECK(pack.load_error.empty(),
              "sandboxed loader accepts a pinned operator-owned pack: " + pack.load_error);
        CHECK(pack.receipt.verdict == "OK",
              "load emits a pack-run receipt verdict OK: " + pack.receipt.verdict);
        CHECK(pack.receipt.pack_id == "e08.socket.probe",
              "receipt records pack_id");
        CHECK(pack.receipt.manifest_sha256.size() == 64,
              "receipt records a 64-hex manifest_sha256");
        const uint32_t expect_mask =
            CYBER_PACK_CAP_FS_READ | CYBER_PACK_CAP_FS_WRITE_SCRATCH;
        CHECK(pack.receipt.requested_mask == expect_mask &&
                  pack.receipt.granted_mask == expect_mask,
              "receipt records requested/granted capability masks (no network bit)");
        CHECK((pack.receipt.granted_mask & CYBER_PACK_CAP_NETWORK) == 0,
              "network capability is never granted by default");
        CHECK(pack.receipt.sandbox_enforced && pack.receipt.landlock_enforced &&
                  pack.receipt.seccomp_enforced,
              "receipt records Landlock + seccomp enforcement");
        CHECK(pack.receipt.observed_syscalls == "NODATA:no-syscall-tracer",
              "receipt reports syscall observation as typed NODATA, never a fake zero");
        const std::string receipt_json = pack.receipt.to_json();
        CHECK(receipt_json.find("\"pack_id\":\"e08.socket.probe\"") != std::string::npos &&
                  receipt_json.find("\"granted_mask\":") != std::string::npos &&
                  receipt_json.find("\"manifest_sha256\":\"") != std::string::npos &&
                  receipt_json.find("\"verdict\":\"OK\"") != std::string::npos,
              "receipt JSON carries pack_id, manifest_sha256, granted_mask, verdict");

        /* CW_PACK_ESCAPE: the pack attempts socket(AF_INET) inside verify_fn. */
        const DomainPackVerifyResult blocked =
            run_native_domain_pack_verify(pack, wt, "[]");
        CHECK(!blocked.ok && blocked.error == "RED:PACK_ESCAPE",
              "CW_PACK_ESCAPE: socket attempt inside verify_fn returns RED:PACK_ESCAPE: " +
                  blocked.error);
        CHECK(blocked.receipt.verdict == "RED:PACK_ESCAPE",
              "verify receipt verdict is RED:PACK_ESCAPE");
        CHECK(blocked.return_code == -EPERM || blocked.return_code == -EACCES,
              "sandbox denied socket(AF_INET) with EPERM/EACCES");
        CHECK(blocked.receipt.sandbox_enforced && blocked.receipt.seccomp_enforced,
              "verify run was actually jailed");

        /* Negative control: the same fixture verify_fn called unjailed opens
         * an AF_INET socket and returns 0.  This proves the RED verdict came
         * from the jail, not from a broken fixture. */
        CyberOracleVerdictV1 direct_verdict{};
        CHECK(pack.verify_fn != nullptr, "fixture resolves verify_fn");
        const int32_t direct =
            pack.verify_fn != nullptr
                ? pack.verify_fn(wt.string().c_str(), "[]", &direct_verdict)
                : -1;
        CHECK(direct == 0,
              "negative control: unjailed verify_fn succeeds on AF_INET socket");
    }

    /* CW_PACK_NO_RECEIPT: a pack object with no load receipt cannot run. */
    {
        g_e08_fake_verify_called = false;
        LoadedDomainPack no_receipt;
        no_receipt.verify_fn = &e08_fake_verify;
        const DomainPackVerifyResult r = run_native_domain_pack_verify(no_receipt, wt, "[]");
        CHECK(!r.ok && r.error == "RED:PACK_NO_RECEIPT" &&
                  r.receipt.verdict == "RED:PACK_NO_RECEIPT",
              "CW_PACK_NO_RECEIPT: pack without a receipt is refused");
        CHECK(!g_e08_fake_verify_called,
              "CW_PACK_NO_RECEIPT: verify_fn is never called without a receipt");
    }

    /* A pack that requests the network capability bit is refused before dlopen
     * (undeclared capability is denied, never granted). */
    {
        fs::path net_so;
        std::string net_sha;
        const bool net_built =
            e08_build_pack(scratch, "net_probe", CYBER_PACK_CAP_NETWORK, &net_so, &net_sha);
        CHECK(net_built, "network-requesting fixture pack builds");
        if (net_built) {
            const LoadedDomainPack refused =
                load_native_domain_pack(net_so, net_sha, {}, wt);
            CHECK(!refused.load_error.empty() &&
                      refused.load_error.rfind("RED:PACK_CAPABILITY_DENIED:", 0) == 0,
                  "network capability request is refused: " + refused.load_error);
            CHECK(refused.dl_handle == nullptr &&
                      refused.receipt.verdict.rfind("RED:PACK_CAPABILITY_DENIED:", 0) == 0,
                  "refused pack is not mapped and receipt records the refusal");
        }
    }

    /* Fail-closed: when Landlock is unavailable the loader must not dlopen
     * unjailed. */
    {
        cyber::sandbox::set_landlock_abi_probe_override_for_test(-ENOSYS);
        const LoadedDomainPack no_jail = load_native_domain_pack(so, sha, {}, wt);
        cyber::sandbox::set_landlock_abi_probe_override_for_test(0);
        CHECK(no_jail.load_error.rfind("NODATA:pack-sandbox-unavailable", 0) == 0,
              "sandbox-unavailable refuses load fail-closed: " + no_jail.load_error);
        CHECK(no_jail.dl_handle == nullptr && no_jail.verify_fn == nullptr,
              "no unjailed dlopen occurs when the sandbox is unavailable");
        CHECK(no_jail.receipt.verdict.rfind("NODATA:pack-sandbox-unavailable", 0) == 0,
              "sandbox-unavailable failure is recorded in the receipt");
    }

    /* V2 stage execution runs inside the same jail and emits a receipt. */
    {
        cyber::domain::v2::DomainPackV2 v2pack;
        v2pack.pack_id = "e08.v2.socket.probe";
        v2pack.language_set = "cpp";
        v2pack.stages_json = "[]";
        v2pack.rights_policy = CYBER_RIGHTS_OPERATOR_OWNED;
        v2pack.isolation_flags = CYBER_ISO_DENY_LIVE_NET_ACTUATION;
        v2pack.max_rss_bytes = 64ull << 20;
        v2pack.max_worktrees = 1;
        cyber::domain::v2::PackStageV2 stage;
        stage.name = "socket_stage";
        stage.argv = {"socket-probe"};
        v2pack.stages.push_back(stage);

        struct V2Ctx {
            int calls = 0;
        } ctx;
        auto transport = [](void* raw, const cyber::domain::v2::PackStageV2&) -> int {
            ++static_cast<V2Ctx*>(raw)->calls;
            errno = 0;
            const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
            if (fd >= 0) {
                ::close(fd);
                return 0;
            }
            return -errno;
        };
        const auto run = cyber::domain::v2::run_stages(v2pack, wt, transport, &ctx);
        CHECK(!run.ok && run.error == "RED:PACK_ESCAPE" &&
                  run.receipt.verdict == "RED:PACK_ESCAPE",
              "CW_PACK_ESCAPE: V2 stage socket attempt returns RED:PACK_ESCAPE: " + run.error);
        CHECK(run.receipt.pack_id == "e08.v2.socket.probe" &&
                  run.receipt.manifest_sha256.size() == 64 &&
                  run.receipt.sandbox_enforced && run.receipt.seccomp_enforced,
              "V2 stage run emits a sandboxed pack-run receipt");
        CHECK(ctx.calls == 1 && run.transport_calls == 1,
              "V2 transport was invoked exactly once inside the jail");
    }

    std::error_code ec;
    fs::remove_all(scratch, ec);
}

void test_self_upgrade_and_side_chat() {
    using namespace cyber::upgrade;

    LkgSnapshot lkg{"build/cyberd", "lkg_sha_0001", 100};
    SelfUpgradeController ctrl(lkg, 30000);
    for (uint64_t i = 1; i <= 100; ++i) {
        ctrl.record_lamport_cycle(LamportCycleRecord{i, "CHECKPOINT_SEAL", i * 31u});
    }

    /* CW_SELF_UPGRADE_NO_REPLAY: panic on cycle #42 refuses swap and keeps LKG */
    StagedCandidate bad_cand;
    bad_cand.patch_sha = "staged_sha_bad42";
    bad_cand.build_werror_ok = true;
    bad_cand.abi_exports_match = true;
    bad_cand.honeypots_passed = 60;
    bad_cand.honeypot_fp = 0;
    bad_cand.mutation_kill_rate = 0.90;
    bad_cand.replay_fn = [](const std::vector<LamportCycleRecord>& cycles) -> ReplayResult {
        for (const auto& c : cycles) {
            if (c.cycle_id == 42) {
                return ReplayResult{false, 42, "simulated panic on cycle #42"};
            }
        }
        return ReplayResult{true, 0, ""};
    };

    const auto rep_bad = ctrl.evaluate_and_stage(bad_cand);
    CHECK(!rep_bad.swap_approved && rep_bad.refusal_code == "replay_measured-failed" &&
          ctrl.active_sha256() == "lkg_sha_0001",
          "replay panic refuses swap on cycle #42 panic");

    /* Valid 4-leg candidate returns HARNESS_RESTART_RC (42). Every leg must be
     * measured: the gate no longer accepts defaulted zero deltas. */
    StagedCandidate good_cand = bad_cand;
    good_cand.patch_sha = "staged_sha_good";
    good_cand.replay_fn = [](const std::vector<LamportCycleRecord>& cycles) -> ReplayResult {
        return ReplayResult{cycles.size() == 100, 0, ""};
    };
    good_cand.tost_measured                = true;
    good_cand.rss_delta_measured           = true;
    good_cand.latency_delta_measured       = true;
    good_cand.seal_overhead_delta_measured = true;
    good_cand.canary_binary                = "/bin/true";
    const auto rep_ok = ctrl.evaluate_and_stage(good_cand);
    CHECK(rep_ok.swap_approved && rep_ok.exit_code == HARNESS_RESTART_RC && ctrl.pending_restart(),
          "4-leg GREEN approves swap with HARNESS_RESTART_RC (42)");

    /* CW_BOOT_CANARY_TIMEOUT: hung boot auto-rolls back to LKG */
    const auto canary_timeout = ctrl.monitor_boot_canary([]() { return false; }, 35000, 0);
    CHECK(!canary_timeout.healthy && canary_timeout.rolled_back &&
          canary_timeout.reason == "CW_BOOT_CANARY_TIMEOUT" &&
          canary_timeout.active_sha256 == "lkg_sha_0001" &&
          !canary_timeout.ncr_id.empty(),
          "CW_BOOT_CANARY_TIMEOUT auto-rolls back hung boot to LKG with P0 NCR");

    /* Grounded Side-Chat: all 12 intents < 5 ms + CW_SIDECHAT_UNGROUNDED_CLAIM */
    ChatEventProjector chat;
    chat.ingest_event(ChatEventRecord{1, "CHECKPOINT_SEAL", "T-1", "sha_seal_1", "src/core.cpp:12", "sealed"});
    chat.ingest_event(ChatEventRecord{2, "HNS_SEALED", "T-1", "sha_hns_2", "src/core.cpp:20", "hns ok"});
    chat.ingest_event(ChatEventRecord{3, "SABOTAGE_BLOCK", "T-2", "sha_sab_3", "src/fortress.cpp:8", "blocked"});
    chat.register_task("T-1", "SEALED", "sha_seal_1");
    chat.set_frontier_bar("avx2_parity", 1.0, 1.0);

    const ChatIntent all_12[] = {
        ChatIntent::STATUS_OVERVIEW,
        ChatIntent::SEALED_SUMMARY,
        ChatIntent::FAILURE_DIAGNOSTICS,
        ChatIntent::SABOTAGE_BLOCKS,
        ChatIntent::PHASE_DAG_SUMMARY,
        ChatIntent::FRONTIER_BARS,
        ChatIntent::FLIGHT_RECORDER_TAIL,
        ChatIntent::CONTROL_PAUSE,
        ChatIntent::CONTROL_RESUME,
        ChatIntent::SYNC_MISSION,
        ChatIntent::NATIVE_SESSION_AUDIT,
        ChatIntent::AXIOMATIC_SUMMARY
    };
    for (ChatIntent intent : all_12) {
        const auto r = chat.query_intent(intent, "clause_sha_999");
        CHECK(r.grounded && r.status_code == "OK" && r.latency_ms < 5.0,
              std::string("Side-chat intent < 5ms: ") + chat_intent_name(intent));
    }

    const auto missing = chat.query_task("TASK-DOES-NOT-EXIST-999");
    CHECK(missing.grounded && missing.status_code == "NODATA:task-absent",
          "CW_SIDECHAT_UNGROUNDED_CLAIM returns NODATA:task-absent");
}

/* ---- Plan 09 §2b: DR drill + reversible migration ----------------------- */

void test_dr_drill_and_migration() {
    using namespace cyber::upgrade;
    const auto& api = cyber::sqlite::Api::get();
    std::error_code ec;
    const fs::path root = fs::temp_directory_path(ec) /
                          ("cyber_dr_drill_" + std::to_string(::getpid()));
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);
    const fs::path db = root / "control.db";

    sqlite3* raw = nullptr;
    CHECK(api.open_v2(db.c_str(), &raw,
                      SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) == SQLITE_OK &&
              raw != nullptr,
          "DR drill DB opens");
    if (raw == nullptr) {
        fs::remove_all(root, ec);
        return;
    }
    char* seed_err = nullptr;
    const char* seed =
        "CREATE TABLE tasks(task_id TEXT PRIMARY KEY, state TEXT);"
        "CREATE TABLE events(lamport_seq INTEGER PRIMARY KEY, ts_ns INTEGER, kind TEXT);"
        "CREATE TABLE cvr_state ("
        "cvr_id TEXT PRIMARY KEY,"
        "task_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,"
        "cycle_index INTEGER NOT NULL DEFAULT 0,"
        "state TEXT NOT NULL CHECK (state IN ('INIT','CONVERGING','CONVERGED','DIVERGED','ABORTED')),"
        "residual_f64 REAL NOT NULL DEFAULT 0.0,"
        "updated_ns INTEGER NOT NULL);"
        "INSERT INTO tasks VALUES('T-1','SEALED');"
        "INSERT INTO tasks VALUES('T-2','FAILED');"
        "INSERT INTO events VALUES(1,100,'CHECKPOINT_SEAL');"
        "INSERT INTO events VALUES(2,200,'HNS_SEALED');"
        "INSERT INTO cvr_state VALUES('wip_cap','T-1',2,'CONVERGING',1.5,42);";
    CHECK(api.exec(raw, seed, nullptr, nullptr, &seed_err) == SQLITE_OK, "DR drill DB seeded");
    if (seed_err != nullptr) api.free(seed_err);
    api.close_v2(raw);

    DrDrillOptions opts;
    opts.db_path     = db.string();
    opts.backup_dir  = (root / "backup").string();
    opts.restore_dir = (root / "restore").string();
    const DrDrillReceipt receipt = run_dr_drill(opts);
    CHECK(receipt.ok && receipt.code == "OK", "DR backup/restore drill OK");
    CHECK(receipt.restore_result.state_hash_match, "DR restored replay hash matches pre-backup");
    CHECK(receipt.rpo.verdict == "MEETS" && receipt.rto.verdict == "MEETS",
          "DR RPO/RTO bars MEET their targets");

    /* CW_DR_RESTORE_FAIL: corrupt one byte inside a backed-up page. */
    {
        std::fstream io(fs::path(opts.backup_dir) / "files" / "control.db",
                        std::ios::binary | std::ios::in | std::ios::out);
        char byte = 0;
        io.seekg(4096 + 32);
        io.read(&byte, 1);
        byte = static_cast<char>(byte ^ 0x33);
        io.seekp(4096 + 32);
        io.write(&byte, 1);
        io.flush();
    }
    DrRestoreOptions ropts;
    ropts.backup_dir  = opts.backup_dir;
    ropts.restore_dir = (root / "restore_corrupt").string();
    const DrRestoreResult rr = restore_dr_backup(ropts);
    CHECK(!rr.ok && rr.code.rfind("RED:CORRUPT_LEDGER", 0) == 0,
          "corrupted backup is refused as RED:CORRUPT_LEDGER");

    /* Reversible migration round-trip on the same ledger. */
    const int latest = cyber::storage::latest_schema_version();
    CHECK(latest >= 3, "canonical registry carries cvr_state and receipts_v3 migrations");
    MigrationDrillOptions mopts;
    mopts.db_path     = db.string();
    mopts.scratch_dir = (root / "mig").string();
    const MigrationDrillResult mr = run_migration_drill(mopts);
    CHECK(mr.ok && mr.replay_hash_identical && mr.rows_after_down == mr.rows_before,
          "migration up/down preserves replay hash with 0 rows lost");
    CHECK(mr.version_before == 0 && mr.version_after_up == latest &&
              mr.version_after_down == 0,
          "migration drill drives user_version 0 -> latest -> 0");

    /* CW_SCHEMA_IRREVERSIBLE: a declared-reversible migration that drops data. */
    const int probe_version = latest + 1;
    std::vector<cyber::storage::SchemaMigration> reg =
        cyber::storage::canonical_schema_migrations();
    reg.push_back({probe_version, "drop_state", "ALTER TABLE tasks DROP COLUMN state;",
                   "ALTER TABLE tasks ADD COLUMN state TEXT;"});
    MigrationDrillOptions iopts;
    iopts.db_path     = db.string();
    iopts.scratch_dir = (root / "mig_irreversible").string();
    iopts.up_target   = probe_version;
    const MigrationDrillResult irr = run_migration_drill(iopts, reg);
    CHECK(!irr.ok && irr.code == "RED:SCHEMA_IRREVERSIBLE",
          "lossy migration is refused as RED:SCHEMA_IRREVERSIBLE");

    fs::remove_all(root, ec);
}

/* ---- Plan 09 grounded side-chat CLI wiring test ------------------------ */

struct SideChatCliRun {
    bool        ran = false;
    int         exit_code = -1;
    std::string output;
};

std::string find_cyber_cli_for_sidechat() {
    if (const char* env = std::getenv("CYBER_CLI_BIN");
        env != nullptr && env[0] != '\0' && ::access(env, X_OK) == 0) {
        return env;
    }
    char buf[4096];
    const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) {
        buf[n] = '\0';
        const fs::path sibling = fs::path(buf).parent_path() / "cyber";
        if (::access(sibling.c_str(), X_OK) == 0) return sibling.string();
    }
    if (::access("build/cyber", X_OK) == 0) return "build/cyber";
    return {};
}

SideChatCliRun run_sidechat_cli(const std::string& bin,
                               const std::vector<std::string>& args,
                               const fs::path& cwd) {
    SideChatCliRun out;
    int pipefd[2] = {-1, -1};
    if (::pipe(pipefd) != 0) return out;
    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(pipefd[0]);
        ::close(pipefd[1]);
        return out;
    }
    if (pid == 0) {
        if (::chdir(cwd.c_str()) != 0) ::_exit(126);
        ::dup2(pipefd[1], STDOUT_FILENO);
        ::dup2(pipefd[1], STDERR_FILENO);
        ::close(pipefd[0]);
        ::close(pipefd[1]);
        std::vector<std::string> store;
        store.push_back(bin);
        for (const std::string& a : args) store.push_back(a);
        std::vector<char*> argv;
        for (std::string& s : store) argv.push_back(s.data());
        argv.push_back(nullptr);
        ::execv(bin.c_str(), argv.data());
        ::_exit(127);
    }
    ::close(pipefd[1]);
    char buf[4096];
    for (;;) {
        const ssize_t n = ::read(pipefd[0], buf, sizeof(buf));
        if (n > 0) out.output.append(buf, static_cast<std::size_t>(n));
        else if (n == 0) break;
        else if (errno != EINTR) break;
    }
    ::close(pipefd[0]);
    int status = 0;
    if (::waitpid(pid, &status, 0) >= 0) {
        out.ran       = true;
        out.exit_code = WIFEXITED(status) ? WEXITSTATUS(status)
                                          : 128 + WTERMSIG(status);
    }
    return out;
}

bool seed_sidechat_control_db(const fs::path& path, const std::string& receipt,
                              const std::string& event_receipt) {
    const fs::path parent = path.parent_path();
    if (!parent.empty()) {
        std::error_code ec;
        fs::create_directories(parent, ec);
    }
    const std::string sql =
        "CREATE TABLE tasks(task_id TEXT PRIMARY KEY, status TEXT,"
        " target_path TEXT, result_sha256 TEXT, updated_ns INTEGER);"
        "CREATE TABLE events(event_id TEXT PRIMARY KEY, lamport_seq INTEGER,"
        " event_kind TEXT, payload_json TEXT, event_sha256 TEXT, ts_ns INTEGER);"
        "INSERT INTO tasks VALUES('TASK-9','FAILED','src/core.cpp','" + receipt + "',2);"
        "INSERT INTO tasks VALUES('TASK-EMPTY','FAILED','src/empty.cpp','',1);"
        "INSERT INTO events VALUES('e1',7,'FAILURE','parser overflow','" +
        event_receipt + "',100);";
    const cyber::sqlite::Api& api = cyber::sqlite::Api::get();
    sqlite3* db = nullptr;
    if (api.open_v2(path.c_str(), &db,
                    SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
                    nullptr) != SQLITE_OK || db == nullptr) {
        if (db != nullptr) api.close_v2(db);
        return false;
    }
    char* err = nullptr;
    const bool ok = api.exec(db, sql.c_str(), nullptr, nullptr, &err) == SQLITE_OK;
    if (err != nullptr) api.free(err);
    api.close_v2(db);
    return ok;
}

void test_side_chat_cli_grounding() {
    const std::string cli = find_cyber_cli_for_sidechat();
    CHECK(!cli.empty(), "sibling cyber CLI binary is available for side-chat test");

    const std::string root = "/tmp/opencode/sub_r10_sidechat_cli";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    const std::string receipt(64, 'a');
    const std::string event_receipt(64, 'b');
    const fs::path control = fs::path(root) / "control.db";
    CHECK(seed_sidechat_control_db(control, receipt, event_receipt),
          "seeded control ledger for side-chat grounding");

    const fs::path unanchored_control = fs::path(root) / "control_unanchored.db";
    CHECK(seed_sidechat_control_db(unanchored_control, "", ""),
          "seeded control ledger with unanchored event for negative control");

    if (!cli.empty()) {
        const fs::path side_db = fs::path(root) / "side_chat.db";

        /* Anchored task lookup: a FACT plus the real receipt citation. */
        const SideChatCliRun anchored = run_sidechat_cli(
            cli,
            {"chat", "--side-chat", "--side-chat-db", side_db.string(),
             "--db", control.string(), "task TASK-9"},
            root);
        CHECK(anchored.ran && anchored.exit_code == 0,
              "cyber chat --side-chat exits 0, got rc=" +
                  std::to_string(anchored.exit_code) + " out=" + anchored.output);
        CHECK(anchored.output.find("FACT: task TASK-9 state FAILED") != std::string::npos,
              "side-chat anchored task renders as FACT");
        CHECK(anchored.output.find("citations=receipt:" + receipt) != std::string::npos,
              "side-chat FACT carries the real receipt citation");
        CHECK(anchored.output.find("NODATA:") == std::string::npos,
              "anchored side-chat answer contains no NODATA fallback");

        /* Absent task is typed absence, never a fabricated status. */
        const SideChatCliRun absent = run_sidechat_cli(
            cli,
            {"chat", "--side-chat", "--side-chat-db", side_db.string(),
             "--db", control.string(), "task TASK-NOPE"},
            root);
        CHECK(absent.ran && absent.exit_code == 0 && absent.output.find("NODATA:task-absent") !=
                  std::string::npos,
              "side-chat absent task renders NODATA:task-absent");
        CHECK(absent.output.find("FACT:") == std::string::npos,
              "side-chat absent task never renders a FACT");

        /* Unanchored event: NODATA, never accepted as FACT. */
        const SideChatCliRun unanchored = run_sidechat_cli(
            cli,
            {"chat", "--side-chat", "--side-chat-db",
             (fs::path(root) / "side_chat_unanchored.db").string(),
             "--db", unanchored_control.string(), "why did it fail?"},
            root);
        CHECK(unanchored.ran && unanchored.exit_code == 0 &&
                  unanchored.output.find("NODATA:failure-event-unanchored") !=
                      std::string::npos,
              "unanchored side-chat event renders NODATA:failure-event-unanchored");
        CHECK(unanchored.output.find("FACT: failure") == std::string::npos,
              "unanchored side-chat event is never accepted as FACT");

        /* No control ledger: typed absence, never zero-as-health. */
        const SideChatCliRun nodata = run_sidechat_cli(
            cli,
            {"chat", "--side-chat", "--side-chat-db",
             (fs::path(root) / "side_chat_nodata.db").string(),
             "--db", (fs::path(root) / "missing_control.db").string(), "status"},
            root);
        CHECK(nodata.ran && nodata.exit_code == 0 &&
                  nodata.output.find("sources=NODATA:control-db-absent") !=
                      std::string::npos &&
                  nodata.output.find("NODATA:no-projections") != std::string::npos,
              "absent control ledger yields typed NODATA, never FACT");

        /* Existing default `cyber chat` path is preserved when --side-chat
         * is not supplied (still writes the conversation ledger). */
        const fs::path plain_cwd = fs::path(root) / "plain_chat";
        fs::create_directories(plain_cwd, ec);
        const SideChatCliRun plain = run_sidechat_cli(
            cli, {"chat", "--new", "--no-stream", "status"}, plain_cwd);
        CHECK(plain.ran && plain.exit_code == 0 &&
                  plain.output.find("intent=status") != std::string::npos &&
                  plain.output.find("side_chat conversation=") == std::string::npos,
              "default cyber chat behavior is unchanged without --side-chat");
        CHECK(fs::exists(plain_cwd / ".cyber" / "conversation.db"),
              "default cyber chat still uses the conversation ledger");

        /* API-level grounding audit: every emitted sentence is NODATA when
         * no source resolves, and the CLI's anchored answer has zero
         * citation violations. */
        using namespace cyber::upgrade;
        SideChatSession session((fs::path(root) / "api_side_chat.db").string());
        session.ingest_event(ChatEventRecord{1, "FAILURE", "T-1", "", "", "ghost"});
        const ChatResponse r = session.query_intent(ChatIntent::FAILURE_DIAGNOSTICS);
        CHECK(r.status_code == "NODATA:failure-event-unanchored" &&
                  r.citations.empty(),
              "API-level unanchored failure claim is typed NODATA");
    }

    fs::remove_all(root, ec);
}

void test_side_chat_memory_grounding_handoff() {
    using namespace cyber::upgrade;

    const std::string root = "/tmp/opencode/sub_sc2_sidechat";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    const std::string receipt(64, 'a');
    const std::string db      = root + "/chat.db";
    const std::string queue   = root + "/conductor.jsonl";

    /* --- 1. unanchored claim is typed NODATA, never a zero ---------------- */
    {
        SideChatSession s(root + "/empty.db");
        const auto r = s.query_intent(ChatIntent::FAILURE_DIAGNOSTICS);
        CHECK(r.status_code == "NODATA:no-failures" && r.citations.empty() &&
                  r.body.find("NODATA:") != std::string::npos,
              "unanchored failure claim becomes NODATA:no-failures");
    }

    /* An event with no receipt and no file ref cannot be cited. */
    {
        SideChatSession s(root + "/unanchored.db");
        s.ingest_event(ChatEventRecord{9, "FAILURE", "T-9", "", "", "boom"});
        const auto r = s.query_intent(ChatIntent::FAILURE_DIAGNOSTICS);
        CHECK(r.status_code == "NODATA:failure-event-unanchored" && r.citations.empty(),
              "event without a real source grounds to NODATA:failure-event-unanchored");
    }

    /* --- 2. anchored claim cites the real source -------------------------- */
    std::string conv_id;
    {
        SideChatSession s(db, queue);
        s.ingest_event(ChatEventRecord{7, "FAILURE", "T-1", receipt,
                                       "src/core.cpp:42", "parser overflow"});
        s.register_task("T-1", "FAILED", receipt);

        const auto r = s.query_intent(ChatIntent::FAILURE_DIAGNOSTICS);
        CHECK(r.status_code == "OK" &&
                  r.body.find("FACT: failure #7 task T-1 parser overflow") != std::string::npos,
              "anchored failure claim is emitted as FACT");
        CHECK(std::find(r.citations.begin(), r.citations.end(), "receipt:" + receipt) !=
                  r.citations.end(),
              "anchored claim cites the real receipt sha");
        CHECK(std::find(r.citations.begin(), r.citations.end(), "file:src/core.cpp:42") !=
                  r.citations.end(),
              "anchored claim cites the real file:line");

        /* --- 3. multi-turn memory + persistence ---------------------------- */
        const auto t1 = s.ask("task T-1 status");
        CHECK(t1.status_code == "OK" &&
                  t1.body.find("FACT: task T-1 state FAILED") != std::string::npos,
              "task lookup is grounded on the registered receipt");

        const auto t2 = s.ask("why did it fail?");
        CHECK(t2.status_code == "OK" &&
                  t2.body.find("FACT: failure #7 task T-1") != std::string::npos,
              "pronoun 'it' resolves to T-1 across turns");

        for (int i = 0; i < 5; ++i) s.ask("status");
        conv_id = s.conversation_id();
        CHECK(s.turn_count() >= 14, "turns accumulate in durable memory");
        CHECK(s.conductor_intent_count() == 0, "no proposal was executed by read turns");
    }

    {
        SideChatSession s(db, queue);
        CHECK(s.conversation_id() == conv_id, "conversation id survives reopen");
        CHECK(s.turn_count() >= 14, "turn history survives reopen");

        const ChatContext ctx = s.context_for("why did T-1 fail parser overflow");
        CHECK(!ctx.recent.empty() && ctx.recent.size() <= 8,
              "recent context window is bounded to 8 turns");
        bool found = false;
        for (const auto& v : ctx.relevant) {
            if (v.text.find("T-1") != std::string::npos) found = true;
        }
        CHECK(found, "anchor-overlap retrieval surfaces the older T-1 turn");
        CHECK(ctx.scoring.find("anchor_overlap") != std::string::npos,
              "retrieval scoring rule is documented");

        /* --- 4. ambiguity path --------------------------------------------- */
        s.ask("compare T-1 and T-2");
        const ChatResolution ambiguous = s.resolve("why did it fail?");
        CHECK(ambiguous.ambiguous && ambiguous.candidates.size() == 2 &&
                  ambiguous.question.find("which referent") != std::string::npos,
              "two referents in the last operator turn produce a typed ambiguity question");

        const auto a = s.ask("why did it fail?");
        CHECK(a.status_code == "AMBIGUOUS:referent" &&
                  a.body.find("candidates=[T-1, T-2]") != std::string::npos,
              "ambiguous pronoun yields AMBIGUOUS:referent with candidates");
    }

    /* --- 5. proposal-only Conductor handoff -------------------------------- */
    {
        SideChatSession s(root + "/propose.db", queue);
        s.ingest_event(ChatEventRecord{7, "FAILURE", "T-1", receipt,
                                       "src/core.cpp:42", "parser overflow"});
        s.register_task("T-1", "FAILED", receipt);

        const auto p = s.propose_work("fix the parser overflow");
        CHECK(p.status_code == "PROPOSED" &&
                  p.body.find("PROPOSAL (requires operator signature)") != std::string::npos &&
                  p.body.find("status      PROPOSED") != std::string::npos,
              "propose_work renders a proposal card, never an execution");
        CHECK(s.conductor_intent_count() >= 1, "proposal is persisted as a ConductorIntent");

        const auto queued = cyber::control::read_intent_queue(queue);
        CHECK(!queued.empty() && queued.back().requires_signed_approval,
              "mutating proposal lands in the JSONL queue requiring a signature");

        std::ifstream qf(queue);
        const std::string qline((std::istreambuf_iterator<char>(qf)),
                                std::istreambuf_iterator<char>());
        CHECK(qline.find("\"requires_signed_approval\":true") != std::string::npos,
              "queue line records requires_signed_approval=true");

        const auto ctrl = s.ask("pause");
        CHECK(ctrl.status_code == "PROPOSED" &&
                  ctrl.body.find("daemon_state.control") != std::string::npos,
              "control intent is a proposal over the signed-command path");
    }

    /* --- 6. determinism --------------------------------------------------- */
    {
        auto run = [&](const std::string& dir) {
            SideChatSession s(dir + "/d.db");
            s.ingest_event(ChatEventRecord{7, "FAILURE", "T-1", receipt,
                                           "src/core.cpp:42", "parser overflow"});
            s.register_task("T-1", "FAILED", receipt);
            std::vector<std::string> out;
            out.push_back(s.ask("task T-1 status").body);
            out.push_back(s.ask("why did it fail?").body);
            out.push_back(s.propose_work("fix the parser overflow").body);
            return out;
        };
        const auto a = run(root + "/det_a");
        const auto b = run(root + "/det_b");
        CHECK(a == b, "identical inputs produce identical grounded answers and cards");
    }

    fs::remove_all(root, ec);
}

/* R35 T2 / U22 / F07: a side-chat action is a signed PROPOSAL, never an
 * execution, and the HMAC verifier really uses the operator key - a bare hash
 * of the message is refused. The operator-approval envelope is exercised
 * through the shipped auth_sign API and the control ABI. */
void test_sidechat_signed_proposal_and_hmac() {
    using namespace cyber::upgrade;
    using cyber::auth::SignedEnvelope;
    using cyber::auth::VerifyOutcome;

    std::error_code ec;
    const std::string root = "/tmp/opencode/sub_sc2_sidechat_signed";
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    const std::string op_key_path = root + "/operator.key";
    const std::string op_key(32, 'K');
    write_private_key(op_key_path, op_key);
    const std::string conductor_key(32, 'N');

    ScopedEnv operator_env("CYBER_OPERATOR_KEY_FILE", op_key_path);
    ScopedEnv conductor_env("CYBER_CONDUCTOR_INTENT_KEY", conductor_key);

    /* Every user-visible string, scanned for key material at the end. */
    std::vector<std::string> emitted;

    /* --- (a) side chat emits a signed PROPOSAL, never an execution ------- */
    const std::string db    = root + "/chat.db";
    const std::string queue = root + "/conductor.jsonl";
    size_t expected_intents = 0;
    {
        SideChatSession s(db, queue);
        const ChatResponse r = s.ask("pause");
        emitted.push_back(r.body);
        CHECK(r.status_code == "PROPOSED", "side-chat control turn is a PROPOSED card");
        CHECK(r.body.find("PROPOSAL (requires operator signature)") != std::string::npos,
              "proposal card names the operator signature requirement");
        CHECK(r.body.find("status      PROPOSED") != std::string::npos,
              "proposal card status is PROPOSED");
        CHECK(s.conductor_intent_count() == 1,
              "the proposal is persisted once and nothing executes it");

        const ChatResponse work = s.propose_work("fix the parser overflow");
        emitted.push_back(work.body);
        CHECK(work.status_code == "PROPOSED", "propose_work is a PROPOSED card");
        CHECK(work.body.find("PROPOSAL (requires operator signature)") != std::string::npos,
              "work proposal card names the operator signature requirement");
        CHECK(work.body.find("none executed") != std::string::npos,
              "work proposal reports that nothing executed");
        expected_intents = s.conductor_intent_count();
        CHECK(expected_intents >= 2, "control and work proposals are both persisted");
    }

    std::vector<std::string> queue_lines;
    {
        std::ifstream in(queue);
        std::string l;
        while (std::getline(in, l)) {
            if (!l.empty()) queue_lines.push_back(l);
        }
    }
    CHECK(queue_lines.size() == expected_intents,
          "every persisted proposal has exactly one signed queue line");

    size_t valid_lines = 0;
    bool   any_requires_signature = false;
    for (const std::string& l : queue_lines) {
        cyber::control::ConductorIntent parsed;
        std::string why;
        if (std::string(cyber::control::intent_line_status_name(
                cyber::control::verify_conductor_intent_line(l, &parsed, &why))) == "VALID") {
            ++valid_lines;
            any_requires_signature = any_requires_signature || parsed.requires_signed_approval;
        }
        emitted.push_back(l);
    }
    CHECK(valid_lines == queue_lines.size(),
          "every side-chat proposal line verifies under the configured HMAC key");
    CHECK(any_requires_signature, "at least one verified proposal requires operator signature");

    const std::string signed_line = queue_lines.empty() ? std::string() : queue_lines.front();
    CHECK(!signed_line.empty(), "side chat wrote a signed proposal line");

    cyber::control::ConductorIntent proposal;
    std::string detail;
    const char* line_status = cyber::control::intent_line_status_name(
        cyber::control::verify_conductor_intent_line(signed_line, &proposal, &detail));
    CHECK(std::string(line_status) == "VALID",
          "the first proposal line verifies under the configured HMAC key");

    size_t rejected = 0;
    const std::vector<cyber::control::ConductorIntent> consumed =
        cyber::control::read_conductor_intent_queue(queue, &rejected);
    CHECK(consumed.size() == expected_intents && rejected == 0,
          "the strict control consumer accepts exactly the signed proposals");

    /* An unsigned line is refused, never laundered into a proposal. */
    const std::string bare = cyber::control::serialize_conductor_intent(proposal);
    CHECK(std::string(intent_line_status_name(
              cyber::control::verify_conductor_intent_line(bare, nullptr, nullptr))) ==
              "UNSIGNED",
          "an unsigned proposal is refused as UNSIGNED");

    /* One-bit MAC flip -> TAMPERED. */
    std::string bad_mac = signed_line;
    const std::string line_key_id = json_string_field(bad_mac, "key_id");
    const std::string line_hmac   = json_string_field(bad_mac, "hmac");
    const size_t hmac_pos = bad_mac.find("\"hmac\":\"");
    CHECK(hmac_pos != std::string::npos && line_hmac.size() == 64,
          "the proposal line carries a 64-hex HMAC field");
    bad_mac.replace(hmac_pos + 8, line_hmac.size(), flip_one_hex_bit(line_hmac, 0));
    emitted.push_back(bad_mac);
    CHECK(std::string(intent_line_status_name(
              cyber::control::verify_conductor_intent_line(bad_mac, nullptr, &detail))) ==
              "TAMPERED",
          "a one-bit MAC flip is TAMPERED");

    /* Plain SHA-256 of the payload (GetHashCode-style, no key) -> TAMPERED. */
    const std::string payload = cyber::control::serialize_conductor_intent(proposal);
    const std::string forged_hash_line =
        "{\"schema\":\"cyber.conductor_intent.v1\",\"key_id\":\"" + line_key_id +
        "\",\"payload\":" + payload + ",\"hmac\":\"" +
        cyber::core::sha256_hex(payload) + "\"}";
    emitted.push_back(forged_hash_line);
    CHECK(std::string(intent_line_status_name(
              cyber::control::verify_conductor_intent_line(forged_hash_line, nullptr,
                                                          &detail))) == "TAMPERED",
          "a MAC replaced by SHA-256(payload) is TAMPERED: the check uses the key");

    /* One-bit payload flip -> TAMPERED. */
    std::string bad_payload = signed_line;
    const size_t payload_at = bad_payload.find("\"payload\":");
    CHECK(payload_at != std::string::npos, "the proposal line carries a payload");
    const size_t mutate_at =
        bad_payload.find_first_of("0123456789abcdef",
                                  payload_at + std::string("\"payload\":").size());
    CHECK(mutate_at != std::string::npos, "the payload has a mutable hex byte");
    bad_payload[mutate_at] = bad_payload[mutate_at] == '0' ? '1' : '0';
    CHECK(std::string(intent_line_status_name(
              cyber::control::verify_conductor_intent_line(bad_payload, nullptr, nullptr))) ==
              "TAMPERED",
          "a one-bit payload flip is TAMPERED");

    /* --- (b) auth_sign: real keyed HMAC, four single-field tamper cases -- */
    const std::string control_payload =
        cyber::auth::canonical_control_payload("PAUSE", "operator");
    const auto base = cyber::auth::sign_envelope(control_payload, 7);
    CHECK(base.has_value(),
          "the shipped auth_sign signer produces an envelope under a temp operator key");
    if (base.has_value()) {
        CHECK(cyber::auth::verify_envelope(*base) == VerifyOutcome::Verified,
              "negative control: the untouched envelope is VERIFIED");

        int tamper_cases    = 0;
        int tamper_rejected = 0;
        auto expect_tampered = [&](const SignedEnvelope& env, const char* field) {
            ++tamper_cases;
            std::string why;
            const VerifyOutcome outcome = cyber::auth::verify_envelope(env, &why);
            CHECK(outcome == VerifyOutcome::Tampered,
                  std::string("one-bit tamper of ") + field + " is TAMPERED");
            CHECK(outcome != VerifyOutcome::Verified,
                  std::string("one-bit tamper of ") + field + " is never VERIFIED");
            if (outcome == VerifyOutcome::Tampered) ++tamper_rejected;
        };

        SignedEnvelope t_payload = *base;
        t_payload.canonical_payload[0] =
            static_cast<char>(t_payload.canonical_payload[0] ^ 0x01);
        expect_tampered(t_payload, "payload");

        SignedEnvelope t_seq = *base;
        t_seq.lamport_seq ^= 1u;
        expect_tampered(t_seq, "lamport_seq");

        SignedEnvelope t_hw = *base;
        t_hw.hw_fingerprint = flip_one_hex_bit(t_hw.hw_fingerprint, 0);
        expect_tampered(t_hw, "hw_fingerprint");

        SignedEnvelope t_mac = *base;
        t_mac.hmac_sha256_hex = flip_one_hex_bit(t_mac.hmac_sha256_hex, 0);
        expect_tampered(t_mac, "mac");

        CHECK(tamper_cases == 4 && tamper_rejected == 4,
              "4/4 single-field tamper cases were rejected as TAMPERED");

        SignedEnvelope hash_of_input = *base;
        hash_of_input.hmac_sha256_hex =
            cyber::core::sha256_hex(cyber::auth::signing_input(hash_of_input));
        CHECK(cyber::auth::verify_envelope(hash_of_input) == VerifyOutcome::Tampered,
              "MAC replaced by SHA-256(signing input) is TAMPERED");

        SignedEnvelope hash_of_payload = *base;
        hash_of_payload.hmac_sha256_hex =
            cyber::core::sha256_hex(hash_of_payload.canonical_payload);
        CHECK(cyber::auth::verify_envelope(hash_of_payload) == VerifyOutcome::Tampered,
              "MAC replaced by SHA-256(payload) is TAMPERED");

        /* The shipped control ABI runs the same verifier. */
        auto submit = [](const SignedEnvelope& env, const std::string& mac,
                         std::string& receipt) {
            const std::string json =
                "{\"command\":\"PAUSE\",\"signer\":\"operator\",\"key_id\":\"" +
                env.key_id + "\",\"hw_fingerprint\":\"" + env.hw_fingerprint +
                "\",\"lamport_seq\":\"" + std::to_string(env.lamport_seq) +
                "\",\"signature\":\"" + mac + "\"}";
            char buf[1024]{};
            const int32_t rc = cyber_control_submit(
                json.data(), static_cast<uint32_t>(json.size()), buf,
                static_cast<uint32_t>(sizeof buf));
            receipt.assign(buf);
            return rc;
        };

        std::string receipt;
        const int32_t accepted = submit(*base, base->hmac_sha256_hex, receipt);
        emitted.push_back(receipt);
        CHECK(accepted > 0 &&
                  receipt.find("\"verdict\":\"ACCEPTED\"") != std::string::npos &&
                  receipt.find("VERIFIED:hmac-sha256") != std::string::npos,
              "the control ABI accepts a verified envelope and returns a receipt");

        const int32_t tampered_rc = submit(*base, t_mac.hmac_sha256_hex, receipt);
        emitted.push_back(receipt);
        CHECK(tampered_rc == CYBER_ABI_EREJECT &&
                  receipt.find("ACCEPTED") == std::string::npos &&
                  receipt.find("RED:hmac-mismatch-tampered") != std::string::npos,
              "the control ABI refuses a tampered MAC");

        const int32_t hash_rc = submit(*base, hash_of_payload.hmac_sha256_hex, receipt);
        emitted.push_back(receipt);
        CHECK(hash_rc == CYBER_ABI_EREJECT &&
                  receipt.find("ACCEPTED") == std::string::npos,
              "the control ABI refuses a bare hash in place of the HMAC");

        /* Absent key: fail closed on sign, verify and the ABI. */
        const std::string absent_key = root + "/absent.key";
        ScopedEnv no_key("CYBER_OPERATOR_KEY_FILE", absent_key);
        const auto refused = cyber::auth::sign_envelope(control_payload, 8);
        CHECK(!refused.has_value(), "an absent key never fabricates a signature");
        if (!refused) {
            CHECK(refused.error().rfind("EREJECT:key-unavailable", 0) == 0,
                  "absent key is EREJECT:key-unavailable");
            CHECK(refused.error().find(absent_key) == std::string::npos,
                  "the key path is never leaked in an error");
        }
        std::string why;
        CHECK(cyber::auth::verify_envelope(*base, &why) == VerifyOutcome::KeyUnavailable,
              "verification without the key is KEY_UNAVAILABLE, never VERIFIED");
        CHECK(why == "NODATA:operator-key-absent", "key absence is a typed NODATA");

        const int32_t no_key_rc = submit(*base, base->hmac_sha256_hex, receipt);
        emitted.push_back(receipt);
        CHECK(no_key_rc == CYBER_ABI_EREJECT &&
                  receipt.find("ACCEPTED") == std::string::npos &&
                  receipt.find("EREJECT:key-unavailable") != std::string::npos,
              "the control ABI refuses with EREJECT:key-unavailable when the key is absent");
    }

    /* The control ABI receipt never executed or duplicated the proposal. */
    {
        SideChatSession reopened(db, queue);
        CHECK(reopened.conductor_intent_count() == expected_intents,
              "control-command verification did not execute or duplicate the proposals");
    }

    /* --- (c) no provider / no data: typed NODATA, never a zero or a pass - */
    {
        SideChatSession s(root + "/nodata.db");
        const ChatResponse overview = s.query_intent(ChatIntent::STATUS_OVERVIEW);
        emitted.push_back(overview.body);
        CHECK(overview.status_code == "NODATA:no-projections",
              "an empty projection answers NODATA:no-projections");
        const ChatResponse failures = s.query_intent(ChatIntent::FAILURE_DIAGNOSTICS);
        emitted.push_back(failures.body);
        CHECK(failures.status_code == "NODATA:no-failures",
              "an absent failure source answers NODATA:no-failures");
        const ChatResponse empty = s.propose_work("");
        emitted.push_back(empty.body);
        CHECK(empty.status_code == "NODATA:narrative-absent",
              "an empty proposal narrative answers NODATA:narrative-absent");
        /* Side chat is deterministic: it has no provider call path at all, so
         * there is no unreachable-provider branch that could fake a pass. */
    }

    /* --- (d) no key material on any emitted surface ---------------------- */
    for (const std::string& text : emitted) {
        CHECK(text.find(op_key) == std::string::npos,
              "the raw operator key never appears in a response, queue line or receipt");
        CHECK(text.find(conductor_key) == std::string::npos,
              "the conductor key never appears in a response, queue line or receipt");
    }

    fs::remove_all(root, ec);
}

void test_license_spinout_and_gui_cutwires() {
    using namespace cyber::license;

    /* Offline hardware-bound license verification */
    const std::string fp = compute_hardware_fingerprint("machine-id-xyz", "AMD Ryzen 9");
    LicensePayload lic;
    lic.license_id = "LIC-2026-001";
    lic.customer = "Acme Robotics";
    lic.hardware_fingerprint_sha256 = fp;
    lic.tier = "ENTERPRISE";
    lic.expires_epoch_sec = 2000000000ULL;
    lic.signature_hex = sign_license_payload(lic, "offline-master-key");

    std::string reason;
    CHECK(verify_offline_license(lic, fp, 1800000000ULL, "offline-master-key", reason),
          "Valid offline hardware-bound license verifies");
    CHECK(!verify_offline_license(lic, "wrong-hw-fp", 1800000000ULL, "offline-master-key", reason),
          "Hardware fingerprint mismatch rejected");
    CHECK(!verify_offline_license(lic, fp, 2100000000ULL, "offline-master-key", reason),
          "Expired license rejected");

    const std::string repo_root = test_support::harness_root();
    const std::string manifest = repo_root + "/packs/domains/syntergiclm/domain.toml";
    const auto forbidden_tokens = load_spinout_tokens_from_manifest(manifest);
    CHECK(forbidden_tokens.size() == 3, "Loaded 3 spinout strip tokens from isolated domain manifest");

    /* CW_SPINOUT_LEAK (clean export must pass with 0 hits) */
    const std::string out_clean = repo_root + "/build/spinout_clean_test";
    SpinoutConfig cfg;
    cfg.strip_rel_paths = {"packs/domains/syntergiclm"};
    cfg.forbidden_tokens = forbidden_tokens;
    cfg.enforce_private_only = true;

    const auto rep_clean = export_private_product(repo_root, out_clean, cfg);
    /* A RED clean export must name the offending file:line=token, not just fail. */
    std::string clean_msg = "CW_SPINOUT_LEAK clean commercial export has 0 leaked domain tokens";
    if (!rep_clean.success || !rep_clean.leaked_hits.empty()) {
        clean_msg += " [" + rep_clean.error_code + ":";
        for (std::size_t i = 0; i < rep_clean.leaked_hits.size() && i < 3; ++i) {
            clean_msg += (i == 0 ? " " : ", ") + rep_clean.leaked_hits[i].rel_path + ":" +
                         std::to_string(rep_clean.leaked_hits[i].line_number) + "=" +
                         rep_clean.leaked_hits[i].matched_token;
        }
        clean_msg += "]";
    }
    CHECK(rep_clean.success && rep_clean.error_code == "OK" &&
          rep_clean.leaked_hits.empty() && rep_clean.files_copied > 0,
          clean_msg);

    /* --- SUP-09 gate 3: secret-scan classification ------------------------- */
    {
        auto clean = [](const cyber::license::SpinoutReport& r) {
            return r.success && r.error_code == "OK" && r.leaked_hits.empty();
        };
        auto trips = [](const cyber::license::SpinoutReport& r) {
            return !r.success && r.error_code == "SUP09_SECRET_SCAN_HIT" && !r.leaked_hits.empty();
        };

        /* 1. The real contract registry is part of the clean export and its
         *    RED: cut-wire labels are diagnostics, not credentials. */
        const fs::path reg_path = fs::path(out_clean) / "src/metrology/contract_registry.cpp";
        CHECK(fs::exists(reg_path), "contract registry is part of the clean commercial export");
        std::vector<std::string> registry_red_lines;
        {
            std::ifstream reg(reg_path);
            std::string line;
            while (std::getline(reg, line)) {
                if (line.find("red_token = \"RED:") != std::string::npos) {
                    registry_red_lines.push_back(line);
                }
            }
        }
        CHECK(!registry_red_lines.empty(), "contract registry carries RED: red_token lines");

        /* 2. The real registry RED: lines are clean. */
        CHECK(clean(scan_synthetic_file("registry_red", "src/probe.cpp",
                                        registry_red_lines.front() + "\n")),
              "the real registry RED: line is not classified as a secret");

        /* Negative control (non-vacuity): the label exclusion is the only
         * reason a RED: diagnostic is clean.  A high-entropy credential value
         * is clean while it carries the RED: prefix and trips as soon as the
         * prefix is removed, with the same secret-named field.  (The registry
         * field itself is `red_token`, which the whole-identifier rule no
         * longer treats as a secret name, so it cannot serve as the control.) */
        const std::string credential_value = "Ab3xK9mQ2pL7vN4rT8wY1zC6";
        CHECK(clean(scan_synthetic_file(
                  "label_red", "src/probe.cpp",
                  "const char* api_key = \"RED:" + credential_value + "\";\n")),
              "a RED: labelled credential value is a diagnostic, not a secret");
        CHECK(trips(scan_synthetic_file(
                  "label_bare", "src/probe.cpp",
                  "const char* api_key = \"" + credential_value + "\";\n")),
              "negative control: the same value without RED: still trips the secret scan");

        /* 3. Typed siblings of the RED convention are labels too. */
        CHECK(clean(scan_synthetic_file(
                  "nodata", "src/probe.cpp",
                  "std::string token = \"NODATA:probe-flag-not-implemented:v2\";\n")),
              "NODATA: typed absence is not classified as a secret");
        CHECK(clean(scan_synthetic_file(
                  "ereject", "src/probe.cpp",
                  "std::string token = \"EREJECT:payload-exceeds-budget-4096\";\n")),
              "EREJECT: typed rejection is not classified as a secret");
        CHECK(clean(scan_synthetic_file(
                  "edeny", "src/probe.cpp",
                  "std::string token = \"EDENY_NON_LOOPBACK_10_0_0_7\";\n")),
              "EDENY_ typed denial is not classified as a secret");

        /* 4. Edge cases: the convention is uppercase and anchored at 0. */
        CHECK(clean(scan_synthetic_file("red_bare", "src/probe.cpp",
                                        "{.red_token = \"RED:\"},\n")),
              "a bare RED: label is not a secret");
        CHECK(trips(scan_synthetic_file(
                  "red_lower", "src/probe.cpp",
                  "const char* api_key = \"red:lmstudio:sleep-zone-21-09-or-thermal-76c-breach\";\n")),
              "lowercase red: is not the harness convention and is still scanned");
        CHECK(trips(scan_synthetic_file(
                  "red_mid", "src/probe.cpp",
                  "const char* api_key = \"x9RED:Q7mK2pL8vN4rT6wY0zB3cF5hJ1dS\";\n")),
              "a secret that merely contains RED mid-value is still detected");

        /* 5. Real secrets are still detected (no coverage reduction). */
        const auto sk = scan_synthetic_file(
            "sk", "src/probe.cpp",
            "const char* api_key = \"sk-proj-Ab3xK9mQ2pL7vN4rT8wY1zC6bF0hJ5dS2gE9uK3nR7t\";\n");
        CHECK(trips(sk) && sk.leaked_hits.front().matched_token.find("provider-token:sk-") !=
                              std::string::npos,
              "a fake sk- provider key still trips the secret scan");
        CHECK(trips(scan_synthetic_file(
                  "ghp", "src/probe.cpp",
                  "const char* token = \"ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\";\n")),
              "a fake ghp_ token still trips the secret scan");
        CHECK(trips(scan_synthetic_file(
                  "akia", "src/probe.cpp",
                  "const char* access_key = \"AKIAIOSFODNN7EXAMPLE\";\n")),
              "a fake AKIA access key still trips the secret scan");
        CHECK(trips(scan_synthetic_file(
                  "subq", "src/probe.cpp",
                  "const char* api_key = \"subq_9f3aC7e1B5d2F8h4J6k0L9m3N7p1Q5r8S2t6\";\n")),
              "a fake subq_ key still trips the secret scan");
        CHECK(trips(scan_synthetic_file(
                  "bearer", "src/probe.cpp",
                  "std::string token = \"Bearer 8f3a9c2e7b1d4f6a0e5c8b2d9a7f3e1c6b4d8a0f\";\n")),
              "a fake Bearer token still trips the secret scan");
        CHECK(trips(scan_synthetic_file(
                  "jwt", "src/probe.cpp",
                  "headers[\"Authorization\"] = \"Bearer "
                  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
                  "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\";\n")),
              "a Bearer JWT still trips the secret scan");
        CHECK(trips(scan_synthetic_file(
                  "pem", "src/probe.cpp",
                  "-----BEGIN RSA PRIVATE KEY-----\n"
                  "MIIEowIBAAKCAQEA7bq9Xk2mP4vN8rT1wY5zA3cF6hJ0dS9gE2uK7nR4tL8pQ1xB5vC\n"
                  "-----END RSA PRIVATE KEY-----\n")),
              "a PEM private-key block still trips the secret scan");
    }

    /* CW_SPINOUT_LEAK (export WITHOUT stripping domain pack must catch leak) */
    const std::string out_leaky = repo_root + "/build/spinout_leaky_test";
    SpinoutConfig bad_cfg = cfg;
    bad_cfg.strip_rel_paths.clear();
    const auto rep_leaky = export_private_product(repo_root, out_leaky, bad_cfg);
    CHECK(!rep_leaky.success && rep_leaky.error_code == "CW_SPINOUT_LEAK" && !rep_leaky.leaked_hits.empty(),
          "CW_SPINOUT_LEAK catches unstripped domain pack tokens");

    /* CW_GUI_PYTHON_BRIDGE: 0 Process.Start("python3" in gui/avalonia/ */
    const std::string gui_dir = repo_root + "/gui/avalonia";
    const auto py_hits = scan_tree_for_tokens(gui_dir, {"Process.Start(\"python3\"", "python3"});
    CHECK(py_hits.empty(), "CW_GUI_PYTHON_BRIDGE: 0 python3 bridge calls in gui/avalonia/");

    /* CW_GUI_EGRESS_TOKEN: 0 System.Net.Http / HttpClient in gui/avalonia/ */
    const auto egress_hits = scan_tree_for_tokens(gui_dir, {"System.Net.Http", "HttpClient"});
    CHECK(egress_hits.empty(), "CW_GUI_EGRESS_TOKEN: 0 HttpClient / System.Net.Http tokens in gui/avalonia/");

    /* Clean up temporary spinout test dirs */
    std::error_code ec;
    fs::remove_all(out_clean, ec);
    fs::remove_all(out_leaky, ec);
}

/* ===========================================================================
 * SUP-09 release / spinout rights manifest gate
 * (Plan 30 SUP-09, REQ-30-51, CW_30_11)
 * ========================================================================= */

void sup09_write(const fs::path& p, std::string_view text) {
    std::error_code ec;
    fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary);
    ofs << text;
}

std::string sup09_read(const fs::path& p) {
    return read_text(p.string());
}

/* Every regular file in a bundle, keyed by relative path (deterministic). */
std::map<std::string, std::string> sup09_snapshot(const fs::path& root) {
    std::map<std::string, std::string> snap;
    std::error_code ec;
    for (auto it = fs::recursive_directory_iterator(root, ec);
         it != fs::recursive_directory_iterator(); it.increment(ec)) {
        if (ec || !it->is_regular_file()) continue;
        const std::string rel = fs::relative(it->path(), root, ec).generic_string();
        snap[rel] = read_text(it->path().string());
    }
    return snap;
}

/* Independent recomputation of SpinoutReport::bundle_sha256 from the bundle. */
std::string sup09_bundle_digest(const fs::path& root, const std::string& exclude_rel) {
    std::string payload;
    for (const auto& [rel, bytes] : sup09_snapshot(root)) {
        if (rel == exclude_rel) continue;
        payload += rel;
        payload.push_back('\0');
        payload += cyber::core::sha256_hex(bytes);
        payload.push_back('\n');
    }
    return cyber::core::sha256_hex(payload);
}

struct Sup09Bundle {
    fs::path                        src;
    fs::path                        out;
    cyber::license::SpinoutReport   report;
};

Sup09Bundle sup09_export(const fs::path& work, const std::string& name,
                         const std::string& manifest_json,
                         const std::vector<std::pair<std::string, std::string>>& files) {
    Sup09Bundle b;
    b.src = work / name / "src";
    b.out = work / name / "out";
    std::error_code ec;
    fs::remove_all(work / name, ec);
    for (const auto& [rel, content] : files) sup09_write(b.src / rel, content);
    if (!manifest_json.empty()) {
        sup09_write(b.src / ".cyber" / "rights_manifest.json", manifest_json);
    }
    cyber::license::SpinoutConfig cfg;
    cfg.enforce_private_only = true;
    b.report = cyber::license::export_private_product(b.src.string(), b.out.string(), cfg);
    return b;
}

/* A refusal must leave neither a bundle nor a staging tree behind. */
bool sup09_no_bundle(const Sup09Bundle& b) {
    std::error_code ec;
    return !fs::exists(b.out, ec) && !fs::exists(b.out.string() + ".staging", ec);
}

void test_sup09_release_rights_gate() {
    const fs::path work = fs::path("/tmp/opencode") /
                          ("cyber_sup09_w2_" + std::to_string(static_cast<long long>(::getpid())));

    /* (a) Quarantine deny: one UnknownQuarantine file refuses the bundle and
     * writes zero bytes, with a typed reason. */
    {
        const auto b = sup09_export(
            work, "quarantine",
            R"({"schema":"sup09-rights-manifest.v1","default_rights":"OwnerAuthorized",
 "entries":[{"path":"include/bad.cpp","rights":"UnknownQuarantine"}]})",
            {{"include/clean.cpp", "int clean(){return 1;}\n"},
             {"include/bad.cpp", "int bad(){return 2;}\n"}});
        CHECK(!b.report.success && b.report.error_code == "SUP09_QUARANTINE_DENY",
              "SUP-09 quarantine-deny refuses UnknownQuarantine: " + b.report.error_code);
        CHECK(b.report.detail.rfind("NODATA:rights-quarantined:", 0) == 0,
              "SUP-09 quarantine-deny carries a typed reason: " + b.report.detail);
        CHECK(sup09_no_bundle(b), "SUP-09 quarantine-deny writes zero exported bytes");
        CHECK(b.report.files_copied == 0 && b.report.manifest_sha256.empty(),
              "SUP-09 quarantine-deny reports no copied files and no manifest");
    }

    /* (a2) A QUARANTINE marker poisons the directory it covers, even when the
     * rights manifest says nothing about the file. */
    {
        const auto b = sup09_export(
            work, "quarantine_marker", "",
            {{"include/clean.cpp", "int clean(){return 1;}\n"},
             {"include/QUARANTINE", "quarantined by operator\n"}});
        CHECK(!b.report.success && b.report.error_code == "SUP09_QUARANTINE_DENY",
              "SUP-09 QUARANTINE marker refuses the covered directory: " +
                  b.report.error_code);
        CHECK(b.report.detail.rfind("NODATA:rights-quarantined:", 0) == 0,
              "SUP-09 marker refusal is typed NODATA: " + b.report.detail);
        CHECK(sup09_no_bundle(b), "SUP-09 marker refusal writes zero exported bytes");
    }

    /* (a3) An unrecognised rights string is quarantine, never permission. */
    {
        const auto b = sup09_export(
            work, "quarantine_unknown",
            R"({"schema":"sup09-rights-manifest.v1","default_rights":"OwnerAuthorized",
 "entries":[{"path":"include/odd.cpp","rights":"ProprietaryWeird"}]})",
            {{"include/odd.cpp", "int odd(){return 2;}\n"}});
        CHECK(!b.report.success && b.report.error_code == "SUP09_QUARANTINE_DENY",
              "SUP-09 treats an unrecognised rights string as UnknownQuarantine");
    }

    /* (a4) An explicit UnknownQuarantine default refuses every file. */
    {
        const auto b = sup09_export(
            work, "quarantine_default",
            R"({"schema":"sup09-rights-manifest.v1","default_rights":"UnknownQuarantine"})",
            {{"include/x.cpp", "int x(){return 3;}\n"}});
        CHECK(!b.report.success && b.report.error_code == "SUP09_QUARANTINE_DENY",
              "SUP-09 UnknownQuarantine default refuses the bundle");
    }

    /* (a5) A manifest path that escapes the tree is a configuration error. */
    {
        const auto b = sup09_export(
            work, "manifest_escape",
            R"({"schema":"sup09-rights-manifest.v1","default_rights":"OwnerAuthorized",
 "entries":[{"path":"../escape","rights":"OwnerAuthorized"}]})",
            {{"include/x.cpp", "int x(){return 4;}\n"}});
        CHECK(!b.report.success && b.report.error_code == "SUP09_RIGHTS_MANIFEST_ERROR",
              "SUP-09 rejects a path-traversing rights entry: " + b.report.error_code);
        CHECK(b.report.detail.rfind("NODATA:rights-manifest-path-invalid:", 0) == 0,
              "SUP-09 path-traversal refusal is typed NODATA");
        CHECK(sup09_no_bundle(b), "SUP-09 manifest-error refusal writes zero exported bytes");
    }

    /* (a6) A symlink is an unmeasured edge out of the tree: refuse it. */
    {
        Sup09Bundle b;
        b.src = work / "symlink" / "src";
        b.out = work / "symlink" / "out";
        sup09_write(b.src / "include" / "a.cpp", "int a(){return 5;}\n");
        sup09_write(work / "symlink" / "outside.txt", "outside the product tree\n");
        std::error_code sec;
        fs::create_symlink(work / "symlink" / "outside.txt",
                           b.src / "include" / "link.cpp", sec);
        CHECK(!sec, "symlink fixture created");
        cyber::license::SpinoutConfig cfg;
        cfg.enforce_private_only = true;
        b.report = cyber::license::export_private_product(
            b.src.string(), b.out.string(), cfg);
        CHECK(!b.report.success && b.report.error_code == "SUP09_SYMLINK_DENY",
              "SUP-09 refuses a symlink in the export tree: " + b.report.error_code);
        CHECK(b.report.detail.rfind("NODATA:symlink-in-export-tree:", 0) == 0,
              "SUP-09 symlink refusal is typed NODATA");
        CHECK(sup09_no_bundle(b), "SUP-09 symlink refusal writes zero exported bytes");
    }

    /* (b) Secret pre-flight: sk-, subq_ and PEM headers are refused and the
     * refusal never echoes the secret. */
    {
        const std::string sk_secret =
            "sk-Ab3xK9mQ2pL7vN4rT8wY1zC6bF0hJ5dS2gE9uK3nR7t";
        const auto sk = sup09_export(work, "secret_sk", "",
            {{"include/leak.cpp", "const char* api_key = \"" + sk_secret + "\";\n"}});
        CHECK(!sk.report.success && sk.report.error_code == "SUP09_SECRET_SCAN_HIT",
              "SUP-09 secret pre-flight refuses a synthetic sk- token");
        CHECK(sk.report.detail.find(sk_secret) == std::string::npos,
              "SUP-09 refusal never echoes the sk- secret");
        CHECK(!sk.report.leaked_hits.empty() &&
                  sk.report.leaked_hits.front().matched_token.rfind("SECRET:", 0) == 0,
              "SUP-09 secret hit is a kind label, not the value");
        CHECK(sup09_no_bundle(sk), "SUP-09 secret refusal writes zero exported bytes");

        const std::string subq_secret =
            "subq_9f3aC7e1B5d2F8h4J6k0L9m3N7p1Q5r8S2t6";
        const auto subq = sup09_export(work, "secret_subq", "",
            {{"include/leak.cpp", "const char* api_key = \"" + subq_secret + "\";\n"}});
        CHECK(!subq.report.success && subq.report.error_code == "SUP09_SECRET_SCAN_HIT",
              "SUP-09 secret pre-flight refuses a synthetic subq_ token");
        CHECK(subq.report.detail.find(subq_secret) == std::string::npos,
              "SUP-09 refusal never echoes the subq_ secret");

        const auto pem = sup09_export(work, "secret_pem", "",
            {{"include/leak.cpp", "-----BEGIN RSA PRIVATE KEY-----\n"}});
        CHECK(!pem.report.success && pem.report.error_code == "SUP09_SECRET_SCAN_HIT",
              "SUP-09 secret pre-flight refuses a PEM private-key header");
        CHECK(pem.report.detail.find("PRIVATE KEY-----") == std::string::npos,
              "SUP-09 PEM refusal does not echo key material");
    }

    /* (c) Attribution: a PermissiveOss component without attribution is
     * refused; with attribution it is accepted and recorded. */
    {
        const auto denied = sup09_export(
            work, "attrib_missing",
            R"({"schema":"sup09-rights-manifest.v1","default_rights":"OwnerAuthorized",
 "entries":[{"path":"include/vendor","rights":"PermissiveOss","license":"MIT"}]})",
            {{"include/vendor/lib.cpp", "int vendor(){return 3;}\n"}});
        CHECK(!denied.report.success && denied.report.error_code == "SUP09_ATTRIBUTION_MISSING",
              "SUP-09 refuses a PermissiveOss bundle without attribution: " +
                  denied.report.error_code);
        CHECK(denied.report.detail.rfind("NODATA:third-party-attribution-missing:", 0) == 0,
              "SUP-09 attribution refusal is typed NODATA");
        CHECK(sup09_no_bundle(denied), "SUP-09 attribution refusal writes zero exported bytes");

        const auto allowed = sup09_export(
            work, "attrib_present",
            R"({"schema":"sup09-rights-manifest.v1","default_rights":"OwnerAuthorized",
 "entries":[{"path":"include/vendor","rights":"PermissiveOss","license":"MIT",
             "component":"vendor-x","attribution":"Vendor X, MIT, Copyright 2026"}]})",
            {{"include/vendor/lib.cpp", "int vendor(){return 3;}\n"}});
        CHECK(allowed.report.success && allowed.report.error_code == "OK",
              "SUP-09 accepts a PermissiveOss bundle with attribution: " +
                  allowed.report.error_code + ":" + allowed.report.detail);
        CHECK(sup09_read(allowed.out / ".cyber" / "THIRD_PARTY_ATTRIBUTION.json")
                      .find("Vendor X") != std::string::npos,
              "SUP-09 records the attribution text in the bundle");
    }

    /* (c2) Attribution supplied by a separate `attributions` record is
     * resolved into the emitted bundle metadata - never an empty prefix. */
    {
        const auto rec = sup09_export(
            work, "attrib_record",
            R"({"schema":"sup09-rights-manifest.v1","default_rights":"OwnerAuthorized",
 "entries":[{"path":"include/vendor","rights":"PermissiveOss","license":"MIT","component":"vendor-x"}],
 "attributions":[{"path":"include/vendor","component":"vendor-x","license":"MIT","attribution":"Vendor X, MIT, Copyright 2026"}]})",
            {{"include/vendor/lib.cpp", "int vendor(){return 3;}\n"}});
        CHECK(rec.report.success && rec.report.error_code == "OK",
              "SUP-09 accepts attribution supplied by a record: " + rec.report.detail);
        const std::string attrib =
            sup09_read(rec.out / ".cyber" / "THIRD_PARTY_ATTRIBUTION.json");
        CHECK(attrib.find("Vendor X") != std::string::npos &&
                  attrib.find("\"attribution\":\"\"") == std::string::npos,
              "SUP-09 emits the resolved attribution text, not an empty prefix");
        CHECK(attrib.find("\"license\":\"MIT\"") != std::string::npos,
              "SUP-09 emits the resolved licence");
        CHECK(sup09_read(rec.out / ".cyber" / "NOTICE").find("Vendor X") != std::string::npos,
              "SUP-09 NOTICE carries the human-readable attribution");
    }

    /* (c3) Third-party material without a licence is not fully attributed. */
    {
        const auto b = sup09_export(
            work, "attrib_nolicense",
            R"({"schema":"sup09-rights-manifest.v1","default_rights":"OwnerAuthorized",
 "entries":[{"path":"include/vendor","rights":"PermissiveOss","attribution":"Vendor Y, MIT"}]})",
            {{"include/vendor/lib.cpp", "int vendor(){return 4;}\n"}});
        CHECK(!b.report.success && b.report.error_code == "SUP09_LICENSE_MISSING",
              "SUP-09 refuses third-party material without a licence: " +
                  b.report.error_code);
        CHECK(b.report.detail.rfind("NODATA:third-party-license-missing:", 0) == 0,
              "SUP-09 missing-licence refusal is typed NODATA");
        CHECK(sup09_no_bundle(b), "SUP-09 missing-licence refusal writes zero exported bytes");
    }

    /* (d) A clean operator-owned bundle exports, records per-file SHA-256 +
     * rights class, and a re-export is byte-identical (same manifest SHA). */
    {
        const std::string a  = "int a(){return 1;}\n";
        const std::string bb = "int b(){return 2;}\n";
        const auto first = sup09_export(work, "clean_owner", "",
            {{"include/a.cpp", a}, {"src/b.cpp", bb}});
        CHECK(first.report.success && first.report.error_code == "OK" &&
                  first.report.files_copied == 2,
              "SUP-09 clean operator-owned bundle exports: " + first.report.error_code +
                  ":" + first.report.detail);

        const std::string manifest = sup09_read(first.out / ".cyber" / "RIGHTS_MANIFEST.json");
        CHECK(manifest.find("\"include/a.cpp\"") != std::string::npos &&
                  manifest.find(cyber::core::sha256_hex(a)) != std::string::npos,
              "SUP-09 manifest records include/a.cpp SHA-256");
        CHECK(manifest.find("\"src/b.cpp\"") != std::string::npos &&
                  manifest.find(cyber::core::sha256_hex(bb)) != std::string::npos,
              "SUP-09 manifest records src/b.cpp SHA-256");
        CHECK(manifest.find("\"rights\":\"OwnerAuthorized\"") != std::string::npos,
              "SUP-09 manifest records each file's rights class");
        CHECK(first.report.manifest_sha256 == cyber::core::sha256_hex(manifest),
              "SUP-09 reported manifest SHA equals the emitted manifest bytes");

        /* The exported bytes really hash to the values recorded in the manifest. */
        CHECK(manifest.find(cyber::core::sha256_hex(sup09_read(first.out / "include" / "a.cpp"))) !=
                  std::string::npos,
              "SUP-09 exported include/a.cpp hashes to its recorded value");

        const auto snap_first = sup09_snapshot(first.out);
        const std::string receipt =
            sup09_read(first.out / ".cyber" / "SPINOUT_RECEIPT.json");
        CHECK(receipt.find("\"schema\":\"sup09-spinout-receipt.v1\"") != std::string::npos &&
                  receipt.find("\"verdict\":\"OK\"") != std::string::npos,
              "SUP-09 emits a receipt for an accepted bundle");
        CHECK(receipt.find("\"rights_manifest_sha256\":\"" +
                           first.report.manifest_sha256 + "\"") != std::string::npos,
              "SUP-09 receipt binds the emitted rights-manifest SHA");
        CHECK(!first.report.bundle_sha256.empty() &&
                  receipt.find("\"bundle_sha256\":\"" + first.report.bundle_sha256 + "\"") !=
                      std::string::npos,
              "SUP-09 receipt binds the bundle SHA");
        CHECK(first.report.bundle_sha256 ==
                  sup09_bundle_digest(first.out, ".cyber/SPINOUT_RECEIPT.json"),
              "SUP-09 reported bundle SHA recomputes from the exported bytes");

        /* Negative control: the binding is not vacuous - one changed byte
         * breaks it. The original bytes are restored before the re-export. */
        {
            const fs::path victim = first.out / "include" / "a.cpp";
            const std::string original = sup09_read(victim);
            sup09_write(victim, original + " ");
            CHECK(sup09_bundle_digest(first.out, ".cyber/SPINOUT_RECEIPT.json") !=
                      first.report.bundle_sha256,
                  "SUP-09 bundle SHA detects a one-byte bundle change");
            sup09_write(victim, original);
        }

        cyber::license::SpinoutConfig cfg;
        cfg.enforce_private_only = true;
        const auto again = cyber::license::export_private_product(
            first.src.string(), first.out.string(), cfg);
        CHECK(again.success && again.manifest_sha256 == first.report.manifest_sha256,
              "SUP-09 re-export is idempotent (identical manifest SHA)");
        CHECK(again.bundle_sha256 == first.report.bundle_sha256,
              "SUP-09 re-export is idempotent (identical bundle SHA)");
        CHECK(sup09_read(first.out / ".cyber" / "RIGHTS_MANIFEST.json") == manifest,
              "SUP-09 re-export emits identical manifest bytes");
        CHECK(sup09_snapshot(first.out) == snap_first,
              "SUP-09 re-export is byte-identical across the whole bundle");
    }

    /* (e) Copyleft boundary: GPL mixed into a closed bundle is refused; a
     * GPL-only bundle is a lawful GPL distribution and is allowed. */
    {
        const auto mixed = sup09_export(
            work, "copyleft_mixed",
            R"({"schema":"sup09-rights-manifest.v1","default_rights":"OwnerAuthorized",
 "entries":[{"path":"include/gpl/thing.cpp","rights":"CopyleftGpl","license":"GPL-3.0"}]})",
            {{"include/closed.cpp", "int closed(){return 4;}\n"},
             {"include/gpl/thing.cpp", "int gpl(){return 5;}\n"}});
        CHECK(!mixed.report.success && mixed.report.error_code == "SUP09_COPYLEFT_BOUNDARY",
              "SUP-09 refuses GPL mixed into a closed bundle: " + mixed.report.error_code);
        CHECK(mixed.report.detail.rfind("NODATA:copyleft-boundary:", 0) == 0,
              "SUP-09 copyleft refusal is typed NODATA");
        CHECK(sup09_no_bundle(mixed), "SUP-09 copyleft refusal writes zero exported bytes");

        const auto gpl_only = sup09_export(
            work, "copyleft_only",
            R"({"schema":"sup09-rights-manifest.v1","default_rights":"CopyleftGpl","entries":[]})",
            {{"include/gpl/a.cpp", "int g1(){return 6;}\n"},
             {"include/gpl/b.cpp", "int g2(){return 7;}\n"}});
        CHECK(gpl_only.report.success && gpl_only.report.error_code == "OK",
              "SUP-09 allows a GPL-only bundle: " + gpl_only.report.error_code + ":" +
                  gpl_only.report.detail);
        CHECK(sup09_read(gpl_only.out / ".cyber" / "RIGHTS_MANIFEST.json")
                      .find("CopyleftGpl") != std::string::npos,
              "SUP-09 GPL-only manifest records CopyleftGpl");
    }

    std::error_code ec;
    fs::remove_all(work, ec);
}

} // namespace

int main() {
    test_webl_avx2_and_bm25();
    test_five_point_net_rails();
    test_foundry_and_satellite_cutwires();
    test_substrate_plane_parity();
    test_transfer_ledger_gate();
    test_domain_pack_sandbox_and_receipt();
    test_self_upgrade_and_side_chat();
    test_dr_drill_and_migration();
    test_side_chat_memory_grounding_handoff();
    test_side_chat_cli_grounding();
    test_sidechat_signed_proposal_and_hmac();
    test_license_spinout_and_gui_cutwires();
    test_sup09_release_rights_gate();

    std::cout << "Phase 1E Unit Tests: " << g_passed << " passed, " << g_failed << " failed.\n";
    return g_failed == 0 ? 0 : 1;
}
