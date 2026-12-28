/*
 * cyber::upfront - corpus builder, bounded training run and distillation
 * export for the "train the harness upfront?" experiment.
 *
 * Every read of a local source is READ-ONLY.  Every absence is typed.
 */

#include "cyber/upfront_corpus.hpp"

#include "cyber/core.hpp"
#include "cyber/model_learning.hpp"
#include "cyber/sqlite_dyn.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <numeric>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace cyber::upfront {

namespace fs = std::filesystem;

/* ============================================================================
 * Source names
 * ========================================================================== */

const char* corpus_source_name(CorpusSource source) noexcept {
    switch (source) {
        case CorpusSource::AgentHistory: return "agent-history";
        case CorpusSource::WorkspaceIndex: return "workspace-index";
        case CorpusSource::PlanCorpus: return "plan-corpus";
    }
    return "unknown";
}

/* ============================================================================
 * Byte tokenizer
 * ========================================================================== */

namespace {

std::vector<uint32_t> tokenize_bytes(std::string_view text) {
    std::vector<uint32_t> tokens;
    tokens.reserve(text.size());
    for (char c : text) tokens.push_back(static_cast<uint32_t>(static_cast<uint8_t>(c)));
    return tokens;
}

std::string hex_encode(std::string_view data) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (char c : data) {
        const uint8_t b = static_cast<uint8_t>(c);
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool hex_decode(std::string_view hex, std::string& out) {
    if (hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        const int hi = hex_nibble(hex[i]);
        const int lo = hex_nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<char>((hi << 4) | lo));
    }
    return true;
}

/* ============================================================================
 * Read-only SQLite
 * ========================================================================== */

struct SqliteDb {
    sqlite3* handle = nullptr;
    SqliteDb() = default;
    ~SqliteDb() {
        if (handle != nullptr) cyber::sqlite::Api::get().close_v2(handle);
    }
    SqliteDb(const SqliteDb&)            = delete;
    SqliteDb& operator=(const SqliteDb&) = delete;
    sqlite3* get() const noexcept { return handle; }
};

struct SqliteStmt {
    sqlite3_stmt* stmt = nullptr;
    SqliteStmt() = default;
    ~SqliteStmt() {
        if (stmt != nullptr) cyber::sqlite::Api::get().finalize(stmt);
    }
    SqliteStmt(const SqliteStmt&)            = delete;
    SqliteStmt& operator=(const SqliteStmt&) = delete;
    sqlite3_stmt* get() const noexcept { return stmt; }
};

bool open_readonly(const fs::path& path, SqliteDb& db) {
    if (path.empty() || !fs::exists(path)) return false;
    sqlite3* handle = nullptr;
    const int rc = cyber::sqlite::Api::get().open_v2(path.string().c_str(), &handle,
                                                   ::SQLITE_OPEN_READONLY, nullptr);
    if (rc != ::SQLITE_OK) {
        if (handle != nullptr) cyber::sqlite::Api::get().close_v2(handle);
        return false;
    }
    cyber::sqlite::Api::get().busy_timeout(handle, 2000);
    db.handle = handle;
    return true;
}

/* Prepare a statement; false when the SQL (e.g. a missing table) is invalid. */
bool prepare(sqlite3* db, const char* sql, SqliteStmt& out) {
    sqlite3_stmt* stmt = nullptr;
    if (cyber::sqlite::Api::get().prepare_v2(db, sql, -1, &stmt, nullptr) != ::SQLITE_OK) {
        return false;
    }
    out.stmt = stmt;
    return true;
}

std::string column_text(sqlite3_stmt* stmt, int col) {
    const unsigned char* text = cyber::sqlite::Api::get().column_text(stmt, col);
    const int bytes = cyber::sqlite::Api::get().column_bytes(stmt, col);
    if (text == nullptr || bytes <= 0) return std::string();
    return std::string(reinterpret_cast<const char*>(text), static_cast<size_t>(bytes));
}

bool table_exists(sqlite3* db, const char* table) {
    SqliteStmt stmt;
    if (!prepare(db, "SELECT name FROM sqlite_master WHERE type='table' AND name=?1", stmt)) {
        return false;
    }
    cyber::sqlite::Api::get().bind_text(stmt.get(), 1, table, -1, CYBER_SQLITE_TRANSIENT);
    return cyber::sqlite::Api::get().step(stmt.get()) == ::SQLITE_ROW;
}

/* ============================================================================
 * Document assembly
 * ========================================================================== */

CorpusDocument make_document(CorpusSource source, std::string id, std::string text,
                             uint64_t max_tokens) {
    if (text.size() > max_tokens) text.resize(static_cast<size_t>(max_tokens));
    CorpusDocument doc;
    doc.source = source;
    doc.id     = std::move(id);
    doc.text   = std::move(text);
    doc.sha256 = core::sha256_hex(doc.text);
    doc.tokens = tokenize_bytes(doc.text);
    return doc;
}

void note_nodata(SourceCensus& census, const std::string& line, uint64_t count) {
    constexpr size_t kMaxLines = 8;
    if (census.nodata_lines.size() < kMaxLines) {
        census.nodata_lines.push_back(line);
    } else if (census.nodata_lines.size() == kMaxLines) {
        census.nodata_lines.push_back("NODATA:more-reasons-suppressed");
    }
    census.nodata_records += count;
}

/* ============================================================================
 * 1. Agent-history ledger (read-only)
 * ========================================================================== */

void read_history(const CorpusOptions& options, SourceCensus& census,
                  std::vector<CorpusDocument>& out) {
    census.source = CorpusSource::AgentHistory;
    SqliteDb db;
    if (!open_readonly(options.history_db, db)) {
        census.found  = false;
        census.status = options.history_db.empty() ? "NODATA:history-store-not-configured"
                                                  : "NODATA:history-store-missing";
        return;
    }
    census.found = true;
    if (!table_exists(db.get(), "interactions")) {
        census.status = "NODATA:no-interactions-table";
        return;
    }
    census.status = "FOUND";

    /* records_seen and the hashes-only count come from SQL, so the census is
     * exact even when only a bounded prefix is materialised. */
    {
        SqliteStmt stmt;
        if (prepare(db.get(),
                    "SELECT count(*), coalesce(sum(CASE WHEN has_text!=0 AND length(text)>0 "
                    "THEN 1 ELSE 0 END),0) FROM interactions",
                    stmt)) {
            if (cyber::sqlite::Api::get().step(stmt.get()) == ::SQLITE_ROW) {
                census.records_seen = static_cast<uint64_t>(
                    cyber::sqlite::Api::get().column_int64(stmt.get(), 0));
                const uint64_t with_text = static_cast<uint64_t>(
                    cyber::sqlite::Api::get().column_int64(stmt.get(), 1));
                if (census.records_seen > with_text) {
                    note_nodata(census, "NODATA:hashes-only", census.records_seen - with_text);
                }
            }
        }
    }

    SqliteStmt stmt;
    if (!prepare(db.get(),
                 "SELECT user_id, session_id, seq, text_sha256, text FROM interactions "
                 "WHERE has_text!=0 AND length(text)>0 "
                 "ORDER BY ts_ns, user_id, session_id, seq",
                 stmt)) {
        census.status = "NODATA:unsupported-store-schema";
        return;
    }
    uint64_t made = 0;
    while (cyber::sqlite::Api::get().step(stmt.get()) == ::SQLITE_ROW) {
        if (made >= options.max_documents_per_source) {
            note_nodata(census, "BOUND:document-cap", 1);
            break;
        }
        const std::string user    = column_text(stmt.get(), 0);
        const std::string session = column_text(stmt.get(), 1);
        const int64_t seq         = cyber::sqlite::Api::get().column_int64(stmt.get(), 2);
        const std::string sha     = column_text(stmt.get(), 3);
        const std::string text    = column_text(stmt.get(), 4);
        if (text.empty()) {
            note_nodata(census, "NODATA:hashes-only", 1);
            continue;
        }
        std::string id = "history:" + user + "/" + session + "/" + std::to_string(seq);
        if (!sha.empty()) id += "/" + sha.substr(0, 12);
        out.push_back(make_document(CorpusSource::AgentHistory, std::move(id), text,
                                    options.max_tokens_per_document));
        ++made;
    }
}

/* ============================================================================
 * 2. Workspace index (read-only): names, qnames, languages
 * ========================================================================== */

void read_workspace(const CorpusOptions& options, SourceCensus& census,
                    std::vector<CorpusDocument>& out) {
    census.source = CorpusSource::WorkspaceIndex;
    SqliteDb db;
    if (!open_readonly(options.workspace_db, db)) {
        census.found  = false;
        census.status = options.workspace_db.empty() ? "NODATA:workspace-store-not-configured"
                                                    : "NODATA:workspace-store-missing";
        return;
    }
    census.found = true;
    if (!table_exists(db.get(), "files") || !table_exists(db.get(), "symbols")) {
        census.status = "NODATA:no-files-or-symbols-table";
        return;
    }
    census.status = "FOUND";

    std::map<std::string, std::string> per_repo;

    {
        SqliteStmt stmt;
        if (prepare(db.get(),
                    "SELECT repo_uid, rel_path, language FROM files "
                    "ORDER BY repo_uid, rel_path",
                    stmt)) {
            while (cyber::sqlite::Api::get().step(stmt.get()) == ::SQLITE_ROW) {
                ++census.records_seen;
                const std::string repo = column_text(stmt.get(), 0);
                const std::string path = column_text(stmt.get(), 1);
                const std::string lang = column_text(stmt.get(), 2);
                std::string& text = per_repo[repo];
                if (text.size() < options.max_tokens_per_document) {
                    text += path;
                    text += '\t';
                    text += lang;
                    text += '\n';
                }
            }
        } else {
            census.status = "NODATA:no-files-table";
            return;
        }
    }
    {
        SqliteStmt stmt;
        if (prepare(db.get(),
                    "SELECT repo_uid, qname, kind FROM symbols ORDER BY repo_uid, qname",
                    stmt)) {
            while (cyber::sqlite::Api::get().step(stmt.get()) == ::SQLITE_ROW) {
                ++census.records_seen;
                const std::string repo = column_text(stmt.get(), 0);
                const std::string qname = column_text(stmt.get(), 1);
                const std::string kind  = column_text(stmt.get(), 2);
                std::string& text = per_repo[repo];
                if (text.size() < options.max_tokens_per_document) {
                    text += qname;
                    text += '\t';
                    text += kind;
                    text += '\n';
                }
            }
        }
    }

    uint64_t made = 0;
    for (auto& [repo, text] : per_repo) {
        if (text.empty()) continue;
        if (made >= options.max_documents_per_source) {
            note_nodata(census, "BOUND:document-cap", 1);
            break;
        }
        out.push_back(make_document(CorpusSource::WorkspaceIndex, "workspace:" + repo,
                                    std::move(text), options.max_tokens_per_document));
        ++made;
    }
}

/* ============================================================================
 * 3. Plan corpus (read-only): every .md under plans/, recursively
 * ========================================================================== */

void read_plans(const CorpusOptions& options, SourceCensus& census,
                std::vector<CorpusDocument>& out) {
    census.source = CorpusSource::PlanCorpus;
    if (options.plans_root.empty()) {
        census.status = "NODATA:plan-corpus-not-configured";
        return;
    }
    std::error_code ec;
    if (!fs::is_directory(options.plans_root, ec)) {
        census.status = "NODATA:plan-corpus-missing";
        return;
    }
    census.found  = true;
    census.status = "FOUND";

    std::vector<fs::path> files;
    for (fs::recursive_directory_iterator it(options.plans_root, ec), end; !ec && it != end;
         it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;
        if (it->path().extension() != ".md") continue;
        files.push_back(it->path());
    }
    std::sort(files.begin(), files.end());

    uint64_t made = 0;
    for (const fs::path& path : files) {
        if (made >= options.max_documents_per_source) {
            note_nodata(census, "BOUND:document-cap", 1);
            break;
        }
        std::ifstream in(path, std::ios::binary);
        if (!in) {
            note_nodata(census, "NODATA:unreadable-plan", 1);
            continue;
        }
        std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        if (text.empty()) {
            note_nodata(census, "NODATA:empty-plan", 1);
            continue;
        }
        std::string id = "plan:" + fs::relative(path, options.plans_root, ec).generic_string();
        out.push_back(make_document(CorpusSource::PlanCorpus, std::move(id), std::move(text),
                                    options.max_tokens_per_document));
        ++made;
    }
}

/* ============================================================================
 * Held-out split (by document)
 * ========================================================================== */

void assign_heldout(CorpusManifest& manifest, double fraction, uint64_t seed) {
    const size_t n = manifest.documents.size();
    if (n < 2 || !(fraction > 0.0)) return;
    size_t hold = static_cast<size_t>(std::llround(fraction * static_cast<double>(n)));
    if (hold < 1) hold = 1;
    if (hold > n - 1) hold = n - 1;

    std::vector<size_t> order(n);
    std::iota(order.begin(), order.end(), size_t{0});
    const std::string prefix = std::to_string(seed) + ":";
    const std::vector<std::string> keys = [&] {
        std::vector<std::string> k(n);
        for (size_t i = 0; i < n; ++i) k[i] = core::sha256_hex(prefix + manifest.documents[i].sha256);
        return k;
    }();
    std::sort(order.begin(), order.end(),
              [&](size_t a, size_t b) { return keys[a] < keys[b]; });
    for (size_t i = 0; i < hold; ++i) manifest.documents[order[i]].heldout = true;
}

void recompute_counts(CorpusManifest& manifest) {
    manifest.total_tokens    = 0;
    manifest.train_tokens    = 0;
    manifest.heldout_tokens  = 0;
    manifest.train_documents = 0;
    manifest.heldout_documents = 0;
    for (const CorpusDocument& doc : manifest.documents) {
        const uint64_t tokens = doc.tokens.size();
        manifest.total_tokens += tokens;
        if (doc.heldout) {
            manifest.heldout_tokens += tokens;
            ++manifest.heldout_documents;
        } else {
            manifest.train_tokens += tokens;
            ++manifest.train_documents;
        }
    }
}

} // namespace

/* ============================================================================
 * build_corpus
 * ========================================================================== */

CorpusManifest build_corpus(const CorpusOptions& options) {
    CorpusManifest manifest;
    manifest.heldout_fraction = options.heldout_fraction;
    manifest.sources.resize(kCorpusSourceCount);
    for (uint32_t i = 0; i < kCorpusSourceCount; ++i) {
        manifest.sources[i].source = static_cast<CorpusSource>(i);
        manifest.sources[i].status = "NODATA:not-probed";
    }

    std::vector<CorpusDocument> raw;
    read_history(options, manifest.sources[0], raw);
    read_workspace(options, manifest.sources[1], raw);
    read_plans(options, manifest.sources[2], raw);

    /* Dedupe by content sha256, first provenance wins (deterministic order). */
    std::map<std::string, size_t> seen;
    for (CorpusDocument& doc : raw) {
        if (doc.tokens.empty()) continue;
        if (seen.find(doc.sha256) != seen.end()) {
            ++manifest.sources[static_cast<size_t>(doc.source)].duplicates;
            continue;
        }
        seen.emplace(doc.sha256, manifest.documents.size());
        manifest.documents.push_back(std::move(doc));
    }

    /* Global token budget (a bound, counted, never silent). */
    if (options.max_total_tokens > 0) {
        std::vector<CorpusDocument> kept;
        uint64_t used = 0;
        uint64_t dropped = 0;
        for (CorpusDocument& doc : manifest.documents) {
            if (used + doc.tokens.size() > options.max_total_tokens) {
                ++dropped;
                continue;
            }
            used += doc.tokens.size();
            kept.push_back(std::move(doc));
        }
        if (dropped > 0) {
            manifest.nodata_lines.push_back("BOUND:token-budget-dropped-documents:" +
                                            std::to_string(dropped));
        }
        manifest.documents = std::move(kept);
    }

    assign_heldout(manifest, options.heldout_fraction, options.heldout_seed);
    recompute_counts(manifest);

    /* Per-source census reflects what actually entered the corpus. */
    for (SourceCensus& census : manifest.sources) {
        census.documents  = 0;
        census.tokens     = 0;
        census.text_bytes = 0;
    }
    for (const CorpusDocument& doc : manifest.documents) {
        SourceCensus& census = manifest.sources[static_cast<size_t>(doc.source)];
        ++census.documents;
        census.tokens += doc.tokens.size();
        census.text_bytes += doc.text.size();
    }
    for (const SourceCensus& census : manifest.sources) {
        for (const std::string& line : census.nodata_lines) {
            manifest.nodata_lines.push_back(std::string(corpus_source_name(census.source)) + " " +
                                            line);
        }
        if (!census.found) manifest.nodata_lines.push_back(
            std::string(corpus_source_name(census.source)) + " " + census.status);
    }

    std::string canonical;
    for (const CorpusDocument& doc : manifest.documents) {
        canonical += corpus_source_name(doc.source);
        canonical += ':';
        canonical += doc.id;
        canonical += ':';
        canonical += doc.sha256;
        canonical += ':';
        canonical += std::to_string(doc.tokens.size());
        canonical += doc.heldout ? ":heldout\n" : ":train\n";
    }
    manifest.digest = core::sha256_hex(canonical);

    if (manifest.documents.empty()) {
        manifest.nodata_lines.push_back("NODATA:no-text-available");
    }
    return manifest;
}

/* ============================================================================
 * Splits
 * ========================================================================== */

std::vector<std::vector<uint32_t>> train_sequences(const CorpusManifest& manifest) {
    std::vector<std::vector<uint32_t>> out;
    for (const CorpusDocument& doc : manifest.documents) {
        if (doc.heldout) continue;
        if (doc.tokens.size() < 2) continue;
        out.push_back(doc.tokens);
    }
    return out;
}

std::vector<std::vector<uint32_t>> heldout_sequences(const CorpusManifest& manifest) {
    std::vector<std::vector<uint32_t>> out;
    for (const CorpusDocument& doc : manifest.documents) {
        if (!doc.heldout) continue;
        if (doc.tokens.size() < 2) continue;
        out.push_back(doc.tokens);
    }
    return out;
}

/* ============================================================================
 * Manifest serialization
 * ========================================================================== */

std::string serialize_manifest(const CorpusManifest& manifest) {
    std::string out;
    out += "corpus-manifest v1\n";
    out += "vocab " + std::to_string(manifest.vocab) + "\n";
    out += "tokenizer " + manifest.tokenizer + "\n";
    char fraction[64];
    std::snprintf(fraction, sizeof(fraction), "%.17g", manifest.heldout_fraction);
    out += "heldout_fraction " + std::string(fraction) + "\n";
    out += "digest " + manifest.digest + "\n";
    for (const CorpusDocument& doc : manifest.documents) {
        out += "doc " + std::to_string(static_cast<uint32_t>(doc.source)) + " " +
               (doc.heldout ? "1" : "0") + " " + std::to_string(doc.tokens.size()) + " " +
               doc.sha256 + " " + doc.id + "\n";
        out += "text " + hex_encode(doc.text) + "\n";
    }
    out += "end\n";
    return out;
}

std::optional<CorpusManifest> parse_manifest(std::string_view text) {
    CorpusManifest manifest;
    std::istringstream in{std::string(text)};
    std::string line;
    if (!std::getline(in, line) || line != "corpus-manifest v1") return std::nullopt;
    bool have_end = false;
    while (std::getline(in, line)) {
        if (line == "end") {
            have_end = true;
            break;
        }
        std::istringstream fields(line);
        std::string key;
        fields >> key;
        if (key == "vocab") {
            fields >> manifest.vocab;
        } else if (key == "tokenizer") {
            fields >> manifest.tokenizer;
        } else if (key == "heldout_fraction") {
            fields >> manifest.heldout_fraction;
        } else if (key == "digest") {
            fields >> manifest.digest;
        } else if (key == "doc") {
            uint32_t source = 0;
            int heldout = 0;
            uint64_t tokens = 0;
            std::string sha;
            fields >> source >> heldout >> tokens >> sha;
            /* The text is untrusted: never cast an arbitrary integer into the
             * CorpusSource enum. Consumers index sources[] by doc.source. */
            if (source >= kCorpusSourceCount) return std::nullopt;
            std::string id;
            std::getline(fields, id);
            if (!id.empty() && id.front() == ' ') id.erase(id.begin());
            std::string text_line;
            if (!std::getline(in, text_line)) return std::nullopt;
            if (text_line.rfind("text ", 0) != 0) return std::nullopt;
            std::string decoded;
            if (!hex_decode(std::string_view(text_line).substr(5), decoded)) return std::nullopt;
            CorpusDocument doc;
            doc.source  = static_cast<CorpusSource>(source);
            doc.id      = std::move(id);
            doc.sha256  = std::move(sha);
            doc.text    = std::move(decoded);
            doc.tokens  = tokenize_bytes(doc.text);
            doc.heldout = heldout != 0;
            if (doc.tokens.size() != tokens) return std::nullopt;
            manifest.documents.push_back(std::move(doc));
        }
    }
    if (!have_end) return std::nullopt;
    manifest.sources.resize(kCorpusSourceCount);
    for (uint32_t i = 0; i < kCorpusSourceCount; ++i) {
        manifest.sources[i].source = static_cast<CorpusSource>(i);
    }
    recompute_counts(manifest);
    return manifest;
}

/* ============================================================================
 * Bounded training run
 * ========================================================================== */

UpfrontTraining train_upfront(const CorpusManifest& manifest, const modellab::ModelSpec& spec,
                              std::size_t steps, double lr) {
    UpfrontTraining result;
    result.vocab = spec.vocab;

    const std::vector<std::vector<uint32_t>> train = train_sequences(manifest);
    const std::vector<std::vector<uint32_t>> held  = heldout_sequences(manifest);
    for (const auto& seq : train) result.train_tokens += seq.size();
    for (const auto& seq : held) result.heldout_tokens += seq.size();

    if (train.empty() || held.empty()) {
        result.model.verdict = "NODATA:insufficient-sequences";
        result.verdict_text  = result.model.verdict;
        return result;
    }

    std::vector<std::vector<uint32_t>> sequences;
    sequences.reserve(train.size() + held.size());
    sequences.insert(sequences.end(), train.begin(), train.end());
    sequences.insert(sequences.end(), held.begin(), held.end());

    const auto start = std::chrono::steady_clock::now();
    result.model = modellab::train_generative(spec, sequences, steps, lr, held.size());
    const auto stop = std::chrono::steady_clock::now();
    result.seconds =
        std::chrono::duration<double>(stop - start).count();
    result.parameters  = result.model.parameters;
    result.verdict     = result.model.verdict_kind;
    result.verdict_text = result.model.verdict;
    return result;
}

/* ============================================================================
 * Distillation export
 * ========================================================================== */

std::string export_upfront_distill_manifest(const CorpusManifest& manifest,
                                            uint64_t min_tokens) {
    std::vector<learn::DistillExample> examples;
    for (const CorpusDocument& doc : manifest.documents) {
        if (doc.heldout) continue; /* the measurement split is never exported */
        if (doc.tokens.size() < min_tokens) continue;
        if (!learn::is_sha256_hex(doc.sha256)) continue;
        learn::DistillExample example;
        example.task_class      = corpus_source_name(doc.source);
        example.prompt_sha256   = doc.sha256;
        example.response_sha256 = core::sha256_hex(std::string("upfront-corpus:") + doc.sha256);
        /* Value proxy: longer accepted documents carry more structure. */
        example.reward = std::min(1.0, static_cast<double>(doc.tokens.size()) / 1000.0);
        examples.push_back(std::move(example));
    }
    /* Typed absence: an empty export is NODATA, not a valid manifest that
     * reads as a successful export of zero documents. */
    if (examples.empty()) return "NODATA:no-accepted-documents\n";
    return learn::export_distill_manifest(examples);
}

/* ============================================================================
 * Operator answer
 * ========================================================================== */

namespace {

const char* verdict_name(modellab::TrainingReport::Verdict verdict) {
    switch (verdict) {
        case modellab::TrainingReport::Verdict::BeatsNgram: return "BeatsNgram";
        case modellab::TrainingReport::Verdict::BeatsUniform: return "BeatsUniform";
        case modellab::TrainingReport::Verdict::NoData: return "NoData";
    }
    return "NoData";
}

std::string fixed(double value, int precision = 4) {
    if (!std::isfinite(value)) return "NODATA";
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%.*f", precision, value);
    return std::string(buffer);
}

} // namespace

std::string answer_upfront_question(const CorpusManifest& manifest,
                                    const UpfrontTraining& training, double retrieval_bpb) {
    std::string out;
    out += "Q: Can all local databases, sessions and workspace indexes train the harness upfront?\n";
    out += "A: measured on " + std::to_string(manifest.documents.size()) + " documents / " +
           std::to_string(manifest.total_tokens) + " byte tokens (train " +
           std::to_string(manifest.train_tokens) + ", held-out " +
           std::to_string(manifest.heldout_tokens) + ").\n";

    out += "Sources:";
    for (const SourceCensus& census : manifest.sources) {
        out += std::string(" ") + corpus_source_name(census.source) + "=" + census.status +
               "(docs=" + std::to_string(census.documents) +
               ",tokens=" + std::to_string(census.tokens) +
               ",dedup=" + std::to_string(census.duplicates) +
               ",nodata=" + std::to_string(census.nodata_records) + ")";
    }
    out += "\n";

    const modellab::TrainingReport& report = training.model;
    out += "Model: " + std::string(modellab::family_name(report.family)) + ", " +
           std::to_string(training.parameters) + " parameters, " +
           std::to_string(report.steps) + " steps in " + fixed(training.seconds, 3) + " s.\n";
    out += "bpb: train=" + fixed(report.train_bpb) + " held-out=" + fixed(report.heldout_bpb) +
           " [95% CI " + fixed(report.heldout_ci.lo) + ", " + fixed(report.heldout_ci.hi) + "]" +
           " uniform=" + fixed(report.uniform_control) +
           " ngram=" + fixed(report.ngram_control) + " (k=" +
           fixed(report.ngram_smoothing, 3) + ")\n";
    out += "Verdict: " + std::string(verdict_name(training.verdict)) + " (" +
           training.verdict_text + ")\n";

    if (std::isfinite(retrieval_bpb)) {
        out += "Retrieval baseline: bpb=" + fixed(retrieval_bpb) + " (measured).\n";
    } else {
        out += "Retrieval baseline: NODATA:no-retrieval-bpb-measured - retrieval needs no "
               "training time, but its quality on this corpus is unmeasured.\n";
    }

    if (training.verdict == modellab::TrainingReport::Verdict::BeatsNgram) {
        out += "Conclusion: upfront training on this corpus beats both the uniform and the fair "
               "n-gram control (the CI upper bound is below the n-gram bpb). The one-off cost is " +
               fixed(training.seconds, 3) + " s for " + std::to_string(training.parameters) +
               " parameters; retrieval stays complementary.\n";
    } else if (training.verdict == modellab::TrainingReport::Verdict::BeatsUniform) {
        out += "Conclusion: upfront training beats uniform only; the n-gram control is at least "
               "as good, so a learned benefit beyond a cheap n-gram is NOT established. The "
               "one-off cost is " + fixed(training.seconds, 3) + " s; prefer the n-gram/retrieval "
               "until a larger run beats it.\n";
    } else {
        out += "Conclusion: upfront training does NOT beat the matched controls on this corpus "
               "(" + training.verdict_text + "). It is not justified by this measurement; prefer "
               "retrieval or the n-gram control.\n";
    }
    return out;
}

} // namespace cyber::upfront
