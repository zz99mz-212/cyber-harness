#include "cyber/native_gaps.hpp"

#include "cyber/core.hpp"

#include <sqlite3.h>
#include <sys/stat.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>

namespace cyber::gaps {
namespace {

namespace fs = std::filesystem;

/* ------------------------------------------------------------------ bounds */

constexpr std::size_t kMaxTranscriptLines = 4000;
constexpr std::size_t kMaxLineBytes = 512;
constexpr std::size_t kMaxManifestLines = 512;
constexpr std::size_t kMaxCapabilityBytes = 256;
constexpr std::size_t kMaxHeadersPerRoot = 512;
constexpr std::size_t kMaxWorkspaceRows = 50000;
constexpr std::size_t kMaxBusRows = 20000;
constexpr std::size_t kMaxCapabilities = 4096;
constexpr std::size_t kMaxSignalsPerGap = 32;
constexpr std::size_t kMaxEvidenceBytes = 200;
constexpr std::uintmax_t kMaxStampBytes = 64ull * 1024ull * 1024ull;

/* ----------------------------------------------------------------- helpers */

void set_err(std::string* err, std::string message) {
    if (err != nullptr) *err = std::move(message);
}

std::string trim(std::string s) {
    const std::size_t first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const std::size_t last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}

std::vector<std::string> lower_tokens(std::string_view text) {
    std::vector<std::string> out;
    std::string cur;
    for (const char ch : text) {
        const unsigned char u = static_cast<unsigned char>(ch);
        if (std::isalnum(u) != 0) {
            cur.push_back(static_cast<char>(std::tolower(u)));
        } else if (!cur.empty()) {
            out.push_back(cur);
            cur.clear();
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

std::string normalized_text(std::string_view text) {
    const std::vector<std::string> tokens = lower_tokens(text);
    std::string out;
    for (const auto& t : tokens) {
        if (!out.empty()) out.push_back(' ');
        out += t;
    }
    return out;
}

const std::set<std::string>& theme_stopwords() {
    static const std::set<std::string> kWords = {
        "a",       "an",      "the",     "is",      "are",      "was",     "were",
        "be",      "been",    "being",   "to",      "of",       "in",      "on",
        "for",     "and",     "or",      "it",      "this",     "that",    "with",
        "as",      "at",      "by",      "from",    "i",        "we",      "you",
        "my",      "our",     "your",    "do",      "does",     "did",     "not",
        "but",     "so",      "if",      "then",    "than",     "there",   "here",
        "they",    "them",    "he",      "she",     "his",      "her",     "its",
        "me",      "us",      "can",     "t",       "no",       "wrong",   "instead",
        "must",    "again",   "cannot",  "could",   "unsupported", "missing",
        "failed",  "manually", "myself", "had",     "wrote",    "built",   "hand",
        "tool",    "supported", "should", "would",  "just",     "really",  "only",
        "also",    "get",     "got",     "have",    "has",      "still"};
    return kWords;
}

std::vector<std::string> significant_tokens(std::string_view text) {
    std::set<std::string> uniq;
    for (const auto& token : lower_tokens(text)) {
        if (theme_stopwords().count(token) != 0) continue;
        uniq.insert(token);
    }
    return {uniq.begin(), uniq.end()};
}

std::string join_tokens(const std::vector<std::string>& tokens, char sep) {
    std::string out;
    for (const auto& t : tokens) {
        if (!out.empty()) out.push_back(sep);
        out += t;
    }
    return out;
}

std::string norm_capability(std::string_view text) {
    const std::vector<std::string> tokens = significant_tokens(text);
    if (tokens.empty()) return {};
    return join_tokens(tokens, '-');
}

std::vector<std::string> split_dash(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    for (const char c : s) {
        if (c == '-') {
            if (!cur.empty()) {
                out.push_back(cur);
                cur.clear();
            }
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

bool has_word(const std::string& normalized, const std::string& word) {
    const std::string padded = " " + normalized + " ";
    return padded.find(" " + word + " ") != std::string::npos;
}

bool has_phrase(const std::string& normalized, const std::string& phrase) {
    return normalized.find(phrase) != std::string::npos;
}

std::string cap_text(const std::string& text, std::size_t max_bytes) {
    if (text.size() <= max_bytes) return text;
    return text.substr(0, max_bytes) + "...";
}

double round6(double v) { return std::round(v * 1e6) / 1e6; }

std::string fixed6(double v) {
    std::ostringstream os;
    os << std::fixed << std::setprecision(6) << v;
    return os.str();
}

std::string json_escape(std::string_view s) {
    std::string out;
    for (const char ch : s) {
        const unsigned char c = static_cast<unsigned char>(ch);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(ch);
                }
        }
    }
    return out;
}

std::string md_cell(const std::string& s) {
    std::string out;
    for (const char c : s) {
        if (c == '|' || c == '\n' || c == '\r' || c == '\t') {
            out.push_back(' ');
        } else {
            out.push_back(c);
        }
    }
    return out;
}

int source_rank(GapSource source) {
    switch (source) {
        case GapSource::HarnessCode: return 5;
        case GapSource::WorkspaceRepo: return 4;
        case GapSource::AgentDatabase: return 3;
        case GapSource::ProjectSession: return 2;
        case GapSource::OperatorPrompt: return 1;
        case GapSource::Count: break;
    }
    return 0;
}

bool mentions_harness(const std::string& text) {
    const std::string norm = normalized_text(text);
    static const std::array<const char*, 6> kWords = {"cyber", "harness", "opencode",
                                                     "cyberd", "self", "build"};
    for (const char* word : kWords) {
        if (has_word(norm, word)) return true;
    }
    return has_phrase(norm, "self check");
}

/* --------------------------------------------------------------- file stamps */

struct FileStamp {
    bool valid = false;
    long long mtime_ns = 0;
    unsigned long long size = 0;
    std::string sha;

    std::string text() const {
        return std::to_string(mtime_ns) + ":" + std::to_string(size) + ":" + sha;
    }
};

FileStamp stamp_file(const std::string& path) {
    FileStamp stamp;
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return stamp;
    std::ifstream in(path, std::ios::binary);
    if (!in) return stamp;
    stamp.valid = true;
    stamp.mtime_ns = static_cast<long long>(st.st_mtim.tv_sec) * 1000000000LL +
                    static_cast<long long>(st.st_mtim.tv_nsec);
    stamp.size = static_cast<unsigned long long>(st.st_size);
    if (stamp.size <= kMaxStampBytes) {
        const std::string content((std::istreambuf_iterator<char>(in)),
                                  std::istreambuf_iterator<char>());
        stamp.sha = core::sha256_hex(content);
    } else {
        std::string head(static_cast<std::size_t>(kMaxStampBytes), '\0');
        in.read(head.data(), static_cast<std::streamsize>(kMaxStampBytes));
        head.resize(static_cast<std::size_t>(in.gcount()));
        stamp.sha = core::sha256_hex(head) + ":truncated:" + std::to_string(stamp.size);
    }
    return stamp;
}

std::string file_stamp_text(const std::string& path) {
    const FileStamp stamp = stamp_file(path);
    return stamp.valid ? stamp.text() : std::string();
}

/* The content identity of a stamp: everything after the leading mtime field.
 * "<mtime_ns>:<size>:<sha256>" -> "<size>:<sha256>", "text:<sha256>" ->
 * "<sha256>".  Two stamps with equal identity describe the same bytes even if
 * the mtime changed, which is what makes the scan cursor content-addressed. */
std::string content_identity(const std::string& stamp) {
    const auto colon = stamp.find(':');
    return colon == std::string::npos ? stamp : stamp.substr(colon + 1);
}

std::string harness_stamp(const std::string& root) {
    std::ostringstream os;
    const FileStamp manifest = stamp_file((fs::path(root) / "capabilities.manifest").string());
    os << "manifest="
       << (manifest.valid ? std::to_string(manifest.size) + ":" + manifest.sha
                          : std::string("NODATA"))
       << '\n';
    const fs::path inc = fs::path(root) / "include" / "cyber";
    std::error_code ec;
    if (fs::is_directory(inc, ec)) {
        std::vector<std::string> entries;
        fs::directory_iterator it(inc, ec);
        if (!ec) {
            for (; it != fs::directory_iterator(); it.increment(ec)) {
                if (ec) break;
                std::error_code entry_ec;
                if (!it->is_regular_file(entry_ec) || entry_ec) continue;
                const FileStamp s = stamp_file(it->path().string());
                if (s.valid) {
                    entries.push_back(it->path().filename().string() + ":" +
                                      std::to_string(s.size) + ":" + s.sha);
                }
            }
        }
        std::sort(entries.begin(), entries.end());
        for (const auto& e : entries) os << "header=" << e << '\n';
    }
    return "harness:" + core::sha256_hex(os.str());
}

/* -------------------------------------------------------------------- sqlite */

struct DbHandle {
    sqlite3* db = nullptr;
    DbHandle() = default;
    ~DbHandle() {
        if (db != nullptr) sqlite3_close(db);
    }
    DbHandle(const DbHandle&) = delete;
    DbHandle& operator=(const DbHandle&) = delete;
    sqlite3* get() const { return db; }
};

bool open_readonly(const std::string& path, DbHandle& out) {
    return sqlite3_open_v2(path.c_str(), &out.db, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK;
}

bool table_exists(sqlite3* db, const std::string& table) {
    sqlite3_stmt* raw = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1 LIMIT 1",
                          -1, &raw, nullptr) != SQLITE_OK) {
        return false;
    }
    sqlite3_bind_text(raw, 1, table.c_str(), -1, SQLITE_TRANSIENT);
    const bool found = sqlite3_step(raw) == SQLITE_ROW;
    sqlite3_finalize(raw);
    return found;
}

std::string column_text(sqlite3_stmt* st, int index) {
    const unsigned char* text = sqlite3_column_text(st, index);
    return text != nullptr ? std::string(reinterpret_cast<const char*>(text)) : std::string();
}

/* ---------------------------------------------------------------- accumulator */

struct Observation {
    std::string capability;
    std::string project;
    GapSource source = GapSource::OperatorPrompt;
    std::string source_path;
    bool blocker = false;
    std::string signal;
    std::string evidence;
    std::string target_module;
    std::size_t count = 1;
    std::vector<std::string> tokens; /* transcript clustering only */
};

struct Accum {
    std::string capability;
    std::size_t count = 0;
    std::set<std::string> projects;
    bool blocker = false;
    GapSource source = GapSource::OperatorPrompt;
    bool source_set = false;
    std::string source_path;
    std::string target_module;
    std::string evidence;
    std::vector<std::string> signals;
};

struct Accumulator {
    std::map<std::string, Accum> items;
    std::vector<std::string>& nodata;

    explicit Accumulator(std::vector<std::string>& nd) : nodata(nd) {}

    void add(const Observation& o) {
        if (o.capability.empty()) return;
        auto it = items.find(o.capability);
        if (it == items.end()) {
            if (items.size() >= kMaxCapabilities) {
                nodata.push_back("NODATA:gaps:capability-cap:" + std::to_string(kMaxCapabilities));
                return;
            }
            Accum fresh;
            fresh.capability = o.capability;
            it = items.emplace(o.capability, std::move(fresh)).first;
        }
        Accum& a = it->second;
        a.count += o.count;
        a.projects.insert(o.project.empty() ? "UNSCOPED" : o.project);
        a.blocker = a.blocker || o.blocker;
        if (!a.source_set || source_rank(o.source) > source_rank(a.source) ||
            (source_rank(o.source) == source_rank(a.source) && a.source_path.empty())) {
            a.source = o.source;
            a.source_set = true;
            a.source_path = o.source_path;
        }
        if (a.target_module.empty()) a.target_module = o.target_module;
        if (a.evidence.empty()) a.evidence = o.evidence;
        a.signals.push_back(o.signal);
    }
};

double severity_for(std::size_t recurrence, std::size_t projects, bool blocker) {
    const double r = std::min(1.0, static_cast<double>(recurrence) / 5.0);
    const double p = std::min(1.0, static_cast<double>(projects) / 3.0);
    const double a = blocker ? 1.0 : 0.0;
    return round6(0.45 * r + 0.35 * p + 0.20 * a);
}

GapDisposition classify_gap(const NativeGap& gap) {
    if (gap.source_path.empty() || gap.target_module.empty()) return GapDisposition::Deferred;
    if (gap.source == GapSource::HarnessCode || gap.source == GapSource::WorkspaceRepo) {
        return GapDisposition::UpgradeSelf;
    }
    std::string text = gap.capability + " " + gap.evidence;
    for (const auto& s : gap.signals) text += " " + s;
    return mentions_harness(text) ? GapDisposition::UpgradeSelf : GapDisposition::ProjectOnly;
}

std::string gap_id(const std::string& capability, GapSource source, const std::string& target,
                   const std::vector<std::string>& signals) {
    std::ostringstream os;
    os << "gap-v1\ncapability=" << capability << "\nsource=" << to_string(source)
       << "\ntarget=" << target;
    for (const auto& s : signals) os << "\nsignal=" << s;
    return core::sha256_hex(os.str());
}

std::string report_sha(const GapReport& report) {
    std::ostringstream os;
    os << "gap-report-v1\n";
    for (const auto& g : report.gaps) {
        os << g.id << '|' << fixed6(g.severity) << '|' << g.capability << '|'
           << to_string(g.source) << '|' << to_string(g.disposition) << '|' << g.source_path
           << '|' << g.project << '\n';
    }
    for (const auto& n : report.nodata) os << "nodata=" << n << '\n';
    os << "dropped=" << report.dropped << '\n';
    return core::sha256_hex(os.str());
}

GapReport finalize_report(Accumulator& acc, std::size_t max_gaps,
                          std::vector<std::string> nodata) {
    GapReport report;
    for (auto& [capability, a] : acc.items) {
        NativeGap g;
        g.capability = capability;
        g.source = a.source;
        g.source_path = a.source_path;
        g.target_module = a.target_module;
        g.project = a.projects.empty() ? "UNSCOPED" : *a.projects.begin();
        g.severity = severity_for(a.count, a.projects.size(), a.blocker);

        std::vector<std::string> signals = a.signals;
        std::sort(signals.begin(), signals.end());
        signals.erase(std::unique(signals.begin(), signals.end()), signals.end());
        if (signals.size() > kMaxSignalsPerGap) signals.resize(kMaxSignalsPerGap);
        g.signals = signals;

        const std::string evidence = a.evidence.empty() ? std::string("observed") : a.evidence;
        g.evidence = evidence + " (x" + std::to_string(a.count) + " across " +
                     std::to_string(a.projects.size()) + " project(s))";
        g.disposition = classify_gap(g);
        g.id = gap_id(g.capability, g.source, g.target_module, g.signals);

        report.by_capability[capability] = a.count;
        report.gaps.push_back(std::move(g));
    }

    std::sort(report.gaps.begin(), report.gaps.end(),
              [](const NativeGap& a, const NativeGap& b) {
                  if (a.severity != b.severity) return a.severity > b.severity;
                  return a.id < b.id;
              });

    if (max_gaps > 0 && report.gaps.size() > max_gaps) {
        report.dropped = report.gaps.size() - max_gaps;
        report.gaps.resize(max_gaps);
    }

    std::sort(nodata.begin(), nodata.end());
    nodata.erase(std::unique(nodata.begin(), nodata.end()), nodata.end());
    report.nodata = std::move(nodata);
    report.sha256 = report_sha(report);
    return report;
}

/* -------------------------------------------------------------- transcripts */

std::string project_of_transcript(const std::string& text) {
    std::istringstream in(text);
    std::string line;
    int seen = 0;
    while (std::getline(in, line) && seen < 20) {
        ++seen;
        const std::string t = trim(line);
        if (t.rfind("# Project:", 0) == 0) return trim(t.substr(10));
        if (t.rfind("# ", 0) == 0) return trim(t.substr(2));
    }
    return "UNSCOPED";
}

bool has_correction_marker(const std::string& norm) {
    static const std::array<const char*, 5> kMarkers = {"no", "wrong", "instead", "must",
                                                        "again"};
    for (const char* marker : kMarkers) {
        if (has_word(norm, marker)) return true;
    }
    return false;
}

bool has_blocker_marker(const std::string& norm) {
    static const std::array<const char*, 13> kPhrases = {
        "cannot",   "could not", "can t",    "unsupported", "not supported",
        "no tool",  "missing",   "failed",   "manually",    "hand built",
        "by hand",  "myself",    "had to"};
    for (const char* phrase : kPhrases) {
        if (has_phrase(norm, phrase)) return true;
    }
    if (has_phrase(norm, "i wrote") || has_phrase(norm, "i built")) return true;
    return false;
}

double jaccard(const std::vector<std::string>& a, const std::vector<std::string>& b) {
    if (a.empty() && b.empty()) return 0.0;
    std::size_t inter = 0;
    std::size_t uni = 0;
    std::size_t i = 0;
    std::size_t j = 0;
    while (i < a.size() || j < b.size()) {
        if (i < a.size() && j < b.size() && a[i] == b[j]) {
            ++inter;
            ++uni;
            ++i;
            ++j;
        } else if (j >= b.size() || (i < a.size() && a[i] < b[j])) {
            ++uni;
            ++i;
        } else {
            ++uni;
            ++j;
        }
    }
    return uni == 0 ? 0.0 : static_cast<double>(inter) / static_cast<double>(uni);
}

void scan_transcript(const std::string& text, std::vector<Observation>& observations,
                     std::vector<std::string>& nodata) {
    const std::string project = project_of_transcript(text);
    const std::string source_path = "project-memory:" + project;
    if (trim(text).empty()) {
        nodata.push_back("NODATA:transcripts:" + project + ":empty");
        return;
    }

    std::istringstream in(text);
    std::string line;
    std::size_t line_no = 0;
    bool in_fence = false;
    bool saw_header = false;
    bool operator_turn = false;
    bool theme_nodata = false;

    while (std::getline(in, line) && line_no < kMaxTranscriptLines) {
        ++line_no;
        if (line.size() > kMaxLineBytes) line.resize(kMaxLineBytes);
        const std::string t = trim(line);
        if (t.rfind("```", 0) == 0) {
            in_fence = !in_fence;
            continue;
        }
        if (in_fence) continue;
        if (t.rfind("## ", 0) == 0) {
            const auto open = t.find('[');
            const auto close = t.find(']', open == std::string::npos ? 0 : open);
            if (open != std::string::npos && close != std::string::npos && close > open) {
                saw_header = true;
                std::string role = t.substr(open + 1, close - open - 1);
                std::transform(role.begin(), role.end(), role.begin(),
                               [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                operator_turn = role == "user" || role == "operator" || role == "human" ||
                                role == "prompt";
                continue;
            }
        }
        if (t.empty() || t[0] == '#') continue;
        if (saw_header && !operator_turn) continue;

        const std::string norm = normalized_text(t);
        const bool correction = has_correction_marker(norm);
        const bool blocker = has_blocker_marker(norm);
        if (!correction && !blocker) continue;

        Observation o;
        o.tokens = significant_tokens(t);
        if (o.tokens.empty()) {
            if (!theme_nodata) {
                nodata.push_back("NODATA:transcripts:" + project +
                                 ":correction-without-theme");
                theme_nodata = true;
            }
            continue;
        }
        o.project = project;
        o.source_path = source_path;
        o.source = blocker ? GapSource::ProjectSession : GapSource::OperatorPrompt;
        o.blocker = blocker;
        o.target_module = "src/control";
        o.evidence = cap_text(t, kMaxEvidenceBytes);
        o.signal = "transcript:" + project + ":line:" + std::to_string(line_no) +
                   (blocker ? ":blocked" : ":correction");
        observations.push_back(std::move(o));
    }
    if (line_no >= kMaxTranscriptLines) {
        nodata.push_back("NODATA:transcripts:" + project + ":line-cap:" +
                         std::to_string(kMaxTranscriptLines));
    }
}

void cluster_transcript_observations(std::vector<Observation>& observations) {
    std::sort(observations.begin(), observations.end(),
              [](const Observation& a, const Observation& b) {
                  return std::tie(a.project, a.source_path, a.signal, a.evidence) <
                         std::tie(b.project, b.source_path, b.signal, b.evidence);
              });
    std::vector<std::vector<std::string>> representatives;
    for (auto& o : observations) {
        bool placed = false;
        for (const auto& rep : representatives) {
            if (jaccard(o.tokens, rep) >= 0.5) {
                o.capability = join_tokens(rep, '-');
                placed = true;
                break;
            }
        }
        if (!placed) {
            representatives.push_back(o.tokens);
            o.capability = join_tokens(o.tokens, '-');
        }
    }
}

void scan_transcripts(const std::vector<std::string>& transcripts, Accumulator& acc,
                      std::vector<std::string>& nodata) {
    if (transcripts.empty()) {
        nodata.push_back("NODATA:transcripts:no-project-memory");
        return;
    }
    std::vector<Observation> observations;
    for (const auto& text : transcripts) scan_transcript(text, observations, nodata);
    cluster_transcript_observations(observations);
    for (const auto& o : observations) acc.add(o);
}

/* ------------------------------------------------------------------- harness */

struct CapabilitySet {
    std::set<std::string> names;
    std::vector<std::string> evidence; /* paths actually read */
    bool looked = false;
};

CapabilitySet scan_harness_root(const std::string& root, std::vector<std::string>& nodata) {
    CapabilitySet set;
    std::error_code ec;

    const fs::path manifest = fs::path(root) / "capabilities.manifest";
    if (fs::is_regular_file(manifest, ec)) {
        std::ifstream in(manifest);
        if (in) {
            set.looked = true;
            set.evidence.push_back(manifest.string());
            std::string line;
            std::size_t lines = 0;
            while (std::getline(in, line) && lines < kMaxManifestLines) {
                ++lines;
                std::string t = trim(line);
                if (t.empty() || t[0] == '#') continue;
                if (t.size() > kMaxCapabilityBytes) t.resize(kMaxCapabilityBytes);
                const std::string cap = norm_capability(t);
                if (!cap.empty()) set.names.insert(cap);
            }
            if (lines >= kMaxManifestLines) {
                nodata.push_back("NODATA:harness:" + root + ":manifest-line-cap");
            }
        } else {
            nodata.push_back("NODATA:harness:" + root + ":manifest-unreadable");
        }
    }

    const fs::path inc = fs::path(root) / "include" / "cyber";
    if (fs::is_directory(inc, ec)) {
        std::vector<std::string> stems;
        fs::directory_iterator it(inc, ec);
        if (!ec) {
            for (; it != fs::directory_iterator(); it.increment(ec)) {
                if (ec) break;
                std::error_code entry_ec;
                if (!it->is_regular_file(entry_ec) || entry_ec) continue;
                const std::string name = it->path().filename().string();
                if (name.size() > 4 && name.compare(name.size() - 4, 4, ".hpp") == 0) {
                    stems.push_back(name.substr(0, name.size() - 4));
                }
            }
            std::sort(stems.begin(), stems.end());
            set.looked = true;
            set.evidence.push_back(inc.string());
            for (const auto& stem : stems) {
                if (set.names.size() >= kMaxHeadersPerRoot) {
                    nodata.push_back("NODATA:harness:" + root + ":header-cap:" +
                                     std::to_string(kMaxHeadersPerRoot));
                    break;
                }
                const std::string cap = norm_capability(stem);
                if (!cap.empty()) set.names.insert(cap);
            }
        } else {
            nodata.push_back("NODATA:harness:" + root + ":include-unreadable");
        }
    }

    if (!set.looked) {
        nodata.push_back("NODATA:harness:" + root + ":no-capability-manifest");
    }
    return set;
}

void compare_harness_roots(const std::vector<std::string>& roots,
                           const std::vector<CapabilitySet>& sets, Accumulator& acc,
                           std::vector<std::string>& nodata) {
    if (!sets.front().looked) return; /* NODATA already recorded */
    if (roots.size() == 1) {
        nodata.push_back("NODATA:harness:no-foreign-root");
        return;
    }
    for (std::size_t i = 1; i < sets.size(); ++i) {
        if (!sets[i].looked) continue;
        const std::string project = fs::path(roots[i]).filename().string();
        const std::string evidence_root =
            sets[i].evidence.empty() ? roots[i] : sets[i].evidence.front();
        for (const auto& cap : sets[i].names) {
            if (sets.front().names.count(cap) != 0) continue;
            Observation o;
            o.capability = cap;
            o.project = project.empty() ? "UNSCOPED" : project;
            o.source = GapSource::HarnessCode;
            o.source_path = evidence_root;
            o.blocker = true;
            o.signal = "harness:" + roots[i] + ":" + cap;
            o.evidence = "capability '" + cap + "' present in " + roots[i] + " but absent from " +
                         roots.front();
            o.target_module = "include/cyber";
            acc.add(o);
        }
    }
}

/* ----------------------------------------------------------------- workspace */

std::string module_of(const std::string& qname) {
    const auto pos = qname.find("::");
    if (pos == std::string::npos || pos == 0) return {};
    return norm_capability(qname.substr(0, pos));
}

bool has_local_counterpart(const std::string& capability, const CapabilitySet& local) {
    const std::vector<std::string> want = split_dash(capability);
    for (const auto& name : local.names) {
        const std::vector<std::string> have = split_dash(name);
        if (std::includes(have.begin(), have.end(), want.begin(), want.end())) return true;
    }
    return false;
}

void scan_workspace_db(const std::string& path, const CapabilitySet* local, Accumulator& acc,
                       std::vector<std::string>& nodata) {
    if (path.empty()) {
        nodata.push_back("NODATA:workspace:no-db-path");
        return;
    }
    std::error_code ec;
    if (!fs::is_regular_file(path, ec)) {
        nodata.push_back("NODATA:workspace:unreadable:" + path);
        return;
    }
    if (local == nullptr || !local->looked) {
        nodata.push_back("NODATA:workspace:no-local-capability-manifest");
        return;
    }
    DbHandle db;
    if (!open_readonly(path, db)) {
        nodata.push_back("NODATA:workspace:unreadable:" + path);
        return;
    }
    if (!table_exists(db.get(), "symbols")) {
        nodata.push_back("NODATA:workspace:table-missing:symbols");
        return;
    }

    std::map<std::string, std::string> repo_project;
    bool repos_readable = false;
    if (table_exists(db.get(), "repos")) {
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db.get(), "SELECT repo_uid, root_path FROM repos", -1, &st,
                              nullptr) == SQLITE_OK) {
            repos_readable = true;
            while (sqlite3_step(st) == SQLITE_ROW) {
                const std::string uid = column_text(st, 0);
                const std::string root = column_text(st, 1);
                std::string base = fs::path(root).filename().string();
                if (base.empty()) base = "repo:" + uid;
                repo_project[uid] = base;
            }
            sqlite3_finalize(st);
        }
    }
    if (!repos_readable) nodata.push_back("NODATA:workspace:table-missing:repos");

    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db.get(), "SELECT repo_uid, qname FROM symbols", -1, &st, nullptr) !=
        SQLITE_OK) {
        nodata.push_back("NODATA:workspace:column-missing:repo_uid-qname");
        return;
    }

    struct ModuleAgg {
        std::size_t count = 0;
        std::map<std::string, std::size_t> per_repo;
    };
    std::map<std::string, ModuleAgg> modules;
    std::size_t rows = 0;
    std::size_t unqualified = 0;
    while (sqlite3_step(st) == SQLITE_ROW && rows < kMaxWorkspaceRows) {
        ++rows;
        const std::string uid = column_text(st, 0);
        const std::string qname = column_text(st, 1);
        const std::string module = module_of(qname);
        if (module.empty()) {
            ++unqualified;
            continue;
        }
        ModuleAgg& m = modules[module];
        ++m.count;
        ++m.per_repo[uid];
    }
    sqlite3_finalize(st);
    if (rows >= kMaxWorkspaceRows) {
        nodata.push_back("NODATA:workspace:row-cap:" + std::to_string(kMaxWorkspaceRows));
    }
    if (unqualified > 0) {
        nodata.push_back("NODATA:workspace:unqualified-symbols:" + std::to_string(unqualified));
    }
    if (modules.empty()) {
        nodata.push_back("NODATA:workspace:no-symbols");
        return;
    }

    for (const auto& [module, agg] : modules) {
        if (has_local_counterpart(module, *local)) continue;
        for (const auto& [uid, n] : agg.per_repo) {
            const auto it = repo_project.find(uid);
            const std::string project = it != repo_project.end() ? it->second : "repo:" + uid;
            Observation o;
            o.capability = module;
            o.project = project;
            o.source = GapSource::WorkspaceRepo;
            o.source_path = path + "#symbols";
            o.signal = "workspace:" + module + ":" + project + ":" + std::to_string(n) +
                       "-symbols";
            o.evidence = std::to_string(n) + " symbol(s) in module '" + module +
                         "' have no counterpart in the local harness";
            o.target_module = "src/control";
            o.count = n;
            acc.add(o);
        }
    }
}

/* --------------------------------------------------------------- session bus */

void scan_session_bus(const std::string& path, Accumulator& acc,
                      std::vector<std::string>& nodata) {
    if (path.empty()) {
        nodata.push_back("NODATA:session-bus:no-db-path");
        return;
    }
    std::error_code ec;
    if (!fs::is_regular_file(path, ec)) {
        nodata.push_back("NODATA:session-bus:unreadable:" + path);
        return;
    }
    DbHandle db;
    if (!open_readonly(path, db)) {
        nodata.push_back("NODATA:session-bus:unreadable:" + path);
        return;
    }
    if (!table_exists(db.get(), "bus_findings")) {
        nodata.push_back("NODATA:session-bus:table-missing:bus_findings");
        return;
    }
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db.get(),
                          "SELECT id, project, topic, text, kind FROM bus_findings "
                          "ORDER BY created_ns DESC, id ASC",
                          -1, &st, nullptr) != SQLITE_OK) {
        nodata.push_back("NODATA:session-bus:column-missing:id-project-topic-text-kind");
        return;
    }

    std::size_t rows = 0;
    std::size_t relevant = 0;
    while (sqlite3_step(st) == SQLITE_ROW && rows < kMaxBusRows) {
        ++rows;
        const int kind = sqlite3_column_int(st, 4);
        if (kind != 2 && kind != 3) continue; /* Failure, Correction */
        ++relevant;
        const std::string id = column_text(st, 0);
        const std::string project = column_text(st, 1);
        const std::string topic = column_text(st, 2);
        const std::string text = column_text(st, 3);
        std::string capability = norm_capability(topic);
        if (capability.empty()) capability = norm_capability(text);
        if (capability.empty()) {
            nodata.push_back("NODATA:session-bus:empty-theme:" + id);
            continue;
        }
        Observation o;
        o.capability = capability;
        o.project = project.empty() ? "UNSCOPED" : project;
        o.source = GapSource::AgentDatabase;
        o.source_path = path + "#bus_findings";
        o.blocker = has_blocker_marker(normalized_text(text));
        o.signal = "bus:" + id + ":" + (kind == 2 ? "failure" : "correction");
        o.evidence = cap_text(std::string(kind == 2 ? "Failure" : "Correction") + " finding " + id +
                                  ": " + text,
                              kMaxEvidenceBytes);
        o.target_module = "src/control";
        acc.add(o);
    }
    sqlite3_finalize(st);
    if (rows >= kMaxBusRows) {
        nodata.push_back("NODATA:session-bus:row-cap:" + std::to_string(kMaxBusRows));
    }
    if (relevant == 0) {
        nodata.push_back("NODATA:session-bus:no-failure-or-correction-findings");
    }
}

/* --------------------------------------------------------------- JSON (mini) */

struct Json {
    enum class Type { Null, Bool, Number, String, Array, Object } type = Type::Null;
    bool boolean = false;
    double number = 0;
    std::string string;
    std::vector<Json> array;
    std::map<std::string, Json> object;

    const Json* get(const std::string& key) const {
        const auto it = object.find(key);
        return it == object.end() ? nullptr : &it->second;
    }
};

class JsonReader {
public:
    explicit JsonReader(std::string_view text) : text_(text) {}

    bool parse(Json* out) {
        skip();
        if (!value(out)) return false;
        skip();
        return pos_ == text_.size();
    }

private:
    std::string_view text_;
    std::size_t pos_ = 0;

    void skip() {
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool consume(char c) {
        if (pos_ < text_.size() && text_[pos_] == c) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool value(Json* out) {
        skip();
        if (pos_ >= text_.size()) return false;
        const char c = text_[pos_];
        if (c == '{') return object(out);
        if (c == '[') return array(out);
        if (c == '"') {
            out->type = Json::Type::String;
            return string(&out->string);
        }
        if (c == 't') {
            if (text_.substr(pos_, 4) != "true") return false;
            pos_ += 4;
            out->type = Json::Type::Bool;
            out->boolean = true;
            return true;
        }
        if (c == 'f') {
            if (text_.substr(pos_, 5) != "false") return false;
            pos_ += 5;
            out->type = Json::Type::Bool;
            out->boolean = false;
            return true;
        }
        if (c == 'n') {
            if (text_.substr(pos_, 4) != "null") return false;
            pos_ += 4;
            out->type = Json::Type::Null;
            return true;
        }
        return number(out);
    }

    bool object(Json* out) {
        if (!consume('{')) return false;
        out->type = Json::Type::Object;
        skip();
        if (consume('}')) return true;
        for (;;) {
            skip();
            std::string key;
            if (!string(&key)) return false;
            skip();
            if (!consume(':')) return false;
            Json v;
            if (!value(&v)) return false;
            out->object.emplace(std::move(key), std::move(v));
            skip();
            if (consume('}')) return true;
            if (!consume(',')) return false;
        }
    }

    bool array(Json* out) {
        if (!consume('[')) return false;
        out->type = Json::Type::Array;
        skip();
        if (consume(']')) return true;
        for (;;) {
            Json v;
            if (!value(&v)) return false;
            out->array.push_back(std::move(v));
            skip();
            if (consume(']')) return true;
            if (!consume(',')) return false;
        }
    }

    bool string(std::string* out) {
        if (!consume('"')) return false;
        out->clear();
        while (pos_ < text_.size()) {
            const char c = text_[pos_++];
            if (c == '"') return true;
            if (c != '\\') {
                out->push_back(c);
                continue;
            }
            if (pos_ >= text_.size()) return false;
            const char e = text_[pos_++];
            switch (e) {
                case '"': out->push_back('"'); break;
                case '\\': out->push_back('\\'); break;
                case '/': out->push_back('/'); break;
                case 'b': out->push_back('\b'); break;
                case 'f': out->push_back('\f'); break;
                case 'n': out->push_back('\n'); break;
                case 'r': out->push_back('\r'); break;
                case 't': out->push_back('\t'); break;
                case 'u': {
                    if (pos_ + 4 > text_.size()) return false;
                    unsigned cp = 0;
                    for (int i = 0; i < 4; ++i) {
                        const char h = text_[pos_++];
                        cp <<= 4;
                        if (h >= '0' && h <= '9') {
                            cp |= static_cast<unsigned>(h - '0');
                        } else if (h >= 'a' && h <= 'f') {
                            cp |= static_cast<unsigned>(h - 'a' + 10);
                        } else if (h >= 'A' && h <= 'F') {
                            cp |= static_cast<unsigned>(h - 'A' + 10);
                        } else {
                            return false;
                        }
                    }
                    if (cp < 0x80) {
                        out->push_back(static_cast<char>(cp));
                    } else if (cp < 0x800) {
                        out->push_back(static_cast<char>(0xC0 | (cp >> 6)));
                        out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    } else {
                        out->push_back(static_cast<char>(0xE0 | (cp >> 12)));
                        out->push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                        out->push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                    }
                    break;
                }
                default: return false;
            }
        }
        return false;
    }

    bool number(Json* out) {
        const std::size_t start = pos_;
        if (pos_ < text_.size() && (text_[pos_] == '-' || text_[pos_] == '+')) ++pos_;
        bool digits = false;
        while (pos_ < text_.size() &&
               std::isdigit(static_cast<unsigned char>(text_[pos_])) != 0) {
            ++pos_;
            digits = true;
        }
        if (pos_ < text_.size() && text_[pos_] == '.') {
            ++pos_;
            while (pos_ < text_.size() &&
                   std::isdigit(static_cast<unsigned char>(text_[pos_])) != 0) {
                ++pos_;
                digits = true;
            }
        }
        if (pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < text_.size() && (text_[pos_] == '-' || text_[pos_] == '+')) ++pos_;
            while (pos_ < text_.size() &&
                   std::isdigit(static_cast<unsigned char>(text_[pos_])) != 0) {
                ++pos_;
            }
        }
        if (!digits) return false;
        const std::string token(text_.substr(start, pos_ - start));
        out->type = Json::Type::Number;
        out->number = std::strtod(token.c_str(), nullptr);
        return true;
    }
};

/* ------------------------------------------------------------- gap JSON form */

std::string gap_json_impl(const NativeGap& g, std::size_t occurrence, bool promoted) {
    std::ostringstream os;
    os << "{\"op\":\"gap\",\"id\":\"" << json_escape(g.id) << "\",\"capability\":\""
       << json_escape(g.capability) << "\",\"evidence\":\"" << json_escape(g.evidence)
       << "\",\"project\":\"" << json_escape(g.project) << "\",\"source_path\":\""
       << json_escape(g.source_path) << "\",\"source\":\"" << to_string(g.source)
       << "\",\"severity\":" << fixed6(g.severity) << ",\"signals\":[";
    for (std::size_t i = 0; i < g.signals.size(); ++i) {
        if (i != 0) os << ',';
        os << '"' << json_escape(g.signals[i]) << '"';
    }
    os << "],\"target_module\":\"" << json_escape(g.target_module) << "\",\"disposition\":\""
       << to_string(g.disposition) << '"';
    if (occurrence > 0) {
        os << ",\"occurrence\":" << occurrence << ",\"promoted\":" << (promoted ? "true" : "false");
    }
    os << '}';
    return os.str();
}

std::string gap_json(const NativeGap& g) { return gap_json_impl(g, 0, false); }

std::string gap_markdown(const GapReport& report) {
    std::ostringstream os;
    os << "# Native gap ledger\n\n";
    os << "- report sha256: `" << report.sha256 << "`\n";
    os << "- gaps: " << report.gaps.size();
    if (report.dropped > 0) os << " (truncated: " << report.dropped << " dropped)";
    os << "\n- capabilities: " << report.by_capability.size() << "\n\n";

    os << "## Ranked gaps\n\n";
    os << "| rank | severity | capability | source | project | recurrence | target module |\n";
    os << "|---:|---:|---|---|---|---:|---|\n";
    std::size_t rank = 0;
    for (const auto& g : report.gaps) {
        ++rank;
        const auto it = report.by_capability.find(g.capability);
        const std::size_t recurrence = it == report.by_capability.end() ? 0 : it->second;
        os << "| " << rank << " | " << fixed6(g.severity) << " | " << md_cell(g.capability)
           << " | " << to_string(g.source) << " | " << md_cell(g.project) << " | " << recurrence
           << " | " << md_cell(g.target_module) << " |\n";
    }

    os << "\n## Evidence\n\n";
    for (const auto& g : report.gaps) {
        os << "### " << g.capability << "\n\n";
        os << "- id: `" << g.id << "`\n";
        os << "- source: " << to_string(g.source) << " (" << g.source_path << ")\n";
        os << "- disposition: " << to_string(g.disposition) << "\n";
        os << "- evidence: " << g.evidence << "\n";
        for (const auto& s : g.signals) os << "- signal: `" << s << "`\n";
        os << '\n';
    }

    os << "## NODATA\n\n";
    if (report.nodata.empty()) {
        os << "- none\n";
    } else {
        for (const auto& n : report.nodata) os << "- " << n << "\n";
    }
    return os.str();
}

/* Shared analyze body.  `local_vocab` supplies the local harness capability
 * set when the caller already has it (incremental runs where the harness root
 * did not change); `compare_roots` controls whether cross-root harness gaps are
 * emitted (an incremental slice that only re-reads a database must not mint
 * them again). */
GapReport analyze_core(const GapInputs& inputs, const CapabilitySet* local_vocab,
                       bool compare_roots, std::string* err) {
    std::vector<std::string> nodata;
    Accumulator acc(nodata);

    const CapabilitySet* local = local_vocab;
    std::vector<CapabilitySet> sets;
    if (!inputs.harness_roots.empty()) {
        sets.reserve(inputs.harness_roots.size());
        for (const auto& root : inputs.harness_roots) {
            sets.push_back(scan_harness_root(root, nodata));
        }
        if (compare_roots) compare_harness_roots(inputs.harness_roots, sets, acc, nodata);
        local = &sets.front();
    } else if (compare_roots) {
        nodata.push_back("NODATA:harness:no-roots");
    }

    scan_workspace_db(inputs.workspace_db, local, acc, nodata);
    scan_session_bus(inputs.session_bus_db, acc, nodata);
    scan_transcripts(inputs.project_memory_md, acc, nodata);

    GapReport report = finalize_report(acc, inputs.max_gaps, std::move(nodata));
    if (err != nullptr) *err = report.gaps.empty() ? "NODATA:no-gaps" : std::string();
    return report;
}

} // namespace

/* ============================================================================
 * Public enum names
 * ========================================================================== */

const char* to_string(GapSource source) noexcept {
    switch (source) {
        case GapSource::ProjectSession: return "project-session";
        case GapSource::AgentDatabase: return "agent-database";
        case GapSource::WorkspaceRepo: return "workspace-repo";
        case GapSource::HarnessCode: return "harness-code";
        case GapSource::OperatorPrompt: return "operator-prompt";
        case GapSource::Count: return "count";
    }
    return "unknown";
}

const char* to_string(GapDisposition disposition) noexcept {
    switch (disposition) {
        case GapDisposition::UpgradeSelf: return "upgrade-self";
        case GapDisposition::ProjectOnly: return "project-only";
        case GapDisposition::Deferred: return "deferred";
        case GapDisposition::Count: return "count";
    }
    return "unknown";
}

namespace {

GapDisposition parse_disposition(const std::string& s) {
    if (s == "upgrade-self") return GapDisposition::UpgradeSelf;
    if (s == "project-only") return GapDisposition::ProjectOnly;
    return GapDisposition::Deferred;
}

} // namespace

GapDisposition classify(const NativeGap& gap) { return classify_gap(gap); }

/* ============================================================================
 * analyze
 * ========================================================================== */

GapReport analyze(const GapInputs& inputs, std::string* err) {
    return analyze_core(inputs, nullptr, true, err);
}

/* ============================================================================
 * Export
 * ========================================================================== */

bool write_gap_ledger(const GapReport& report, const std::string& jsonl_path,
                      const std::string& md_path, std::string* err) {
    {
        std::ofstream out(jsonl_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            set_err(err, "NODATA:ledger-unwritable:" + jsonl_path);
            return false;
        }
        for (const auto& g : report.gaps) out << gap_json(g) << '\n';
        out.flush();
        if (!out) {
            set_err(err, "NODATA:ledger-write-failed:" + jsonl_path);
            return false;
        }
    }
    {
        std::ofstream out(md_path, std::ios::binary | std::ios::trunc);
        if (!out) {
            set_err(err, "NODATA:ledger-unwritable:" + md_path);
            return false;
        }
        out << gap_markdown(report);
        out.flush();
        if (!out) {
            set_err(err, "NODATA:ledger-write-failed:" + md_path);
            return false;
        }
    }
    set_err(err, "");
    return true;
}

/* ============================================================================
 * GapLedger
 * ========================================================================== */

unsigned long long upgrade_backoff_ms(std::size_t attempt) noexcept {
    if (attempt == 0 || attempt > kMaxUpgradeAttempts) return 0;
    return kUpgradeBackoffBaseMs << (attempt - 1);
}

struct GapLedger::Impl {
    struct Row {
        NativeGap gap;
        std::size_t occurrence = 1;
        bool promoted = false;
        std::size_t attempts = 0;
        unsigned long long last_backoff_ms = 0;
    };

    std::string path;
    bool open = false;
    std::map<std::string, Row> rows;
    std::ofstream out;

    bool load(std::string& err) {
        std::ifstream in(path);
        if (!in) return true; /* new ledger */
        std::string line;
        std::size_t line_no = 0;
        while (std::getline(in, line)) {
            ++line_no;
            if (trim(line).empty()) continue;
            Json root;
            JsonReader reader(line);
            if (!reader.parse(&root) || root.type != Json::Type::Object) {
                err = "NODATA:ledger-malformed:" + std::to_string(line_no);
                return false;
            }
            const Json* op = root.get("op");
            const Json* id = root.get("id");
            if (op == nullptr || op->type != Json::Type::String || id == nullptr ||
                id->type != Json::Type::String) {
                err = "NODATA:ledger-malformed:" + std::to_string(line_no);
                return false;
            }
            if (op->string == "gap") {
                const Json* capability = root.get("capability");
                const Json* severity = root.get("severity");
                if (capability == nullptr || capability->type != Json::Type::String ||
                    severity == nullptr || severity->type != Json::Type::Number) {
                    err = "NODATA:ledger-malformed:" + std::to_string(line_no);
                    return false;
                }
                NativeGap g;
                g.id = id->string;
                g.capability = capability->string;
                if (const Json* v = root.get("evidence");
                    v != nullptr && v->type == Json::Type::String) {
                    g.evidence = v->string;
                }
                if (const Json* v = root.get("project");
                    v != nullptr && v->type == Json::Type::String) {
                    g.project = v->string;
                }
                if (const Json* v = root.get("source_path");
                    v != nullptr && v->type == Json::Type::String) {
                    g.source_path = v->string;
                }
                if (const Json* v = root.get("source");
                    v != nullptr && v->type == Json::Type::String) {
                    for (int s = 0; s < static_cast<int>(GapSource::Count); ++s) {
                        const auto candidate = static_cast<GapSource>(s);
                        if (v->string == to_string(candidate)) g.source = candidate;
                    }
                }
                g.severity = severity->number;
                if (const Json* v = root.get("signals");
                    v != nullptr && v->type == Json::Type::Array) {
                    for (const auto& item : v->array) {
                        if (item.type == Json::Type::String) g.signals.push_back(item.string);
                    }
                }
                if (const Json* v = root.get("target_module");
                    v != nullptr && v->type == Json::Type::String) {
                    g.target_module = v->string;
                }
                if (const Json* v = root.get("disposition");
                    v != nullptr && v->type == Json::Type::String) {
                    g.disposition = parse_disposition(v->string);
                }
                const auto it = rows.find(g.id);
                if (it != rows.end()) {
                    ++it->second.occurrence;
                    /* A later duplicate row may carry the promotion flag. */
                    if (const Json* v = root.get("promoted");
                        v != nullptr && v->type == Json::Type::Bool && v->boolean) {
                        it->second.promoted = true;
                    }
                } else {
                    Row row;
                    row.gap = std::move(g);
                    if (const Json* v = root.get("occurrence");
                        v != nullptr && v->type == Json::Type::Number) {
                        row.occurrence = static_cast<std::size_t>(v->number);
                    }
                    if (const Json* v = root.get("promoted");
                        v != nullptr && v->type == Json::Type::Bool) {
                        row.promoted = v->boolean;
                    }
                    rows.emplace(row.gap.id, std::move(row));
                }
            } else if (op->string == "occurrence" || op->string == "promote" ||
                       op->string == "baseline") {
                const auto it = rows.find(id->string);
                if (it == rows.end()) {
                    err = "NODATA:ledger-malformed:" + std::to_string(line_no);
                    return false;
                }
                if (op->string == "occurrence") {
                    ++it->second.occurrence;
                } else if (op->string == "promote") {
                    it->second.promoted = true;
                } else {
                    ++it->second.attempts;
                    if (const Json* v = root.get("backoff_ms");
                        v != nullptr && v->type == Json::Type::Number) {
                        it->second.last_backoff_ms =
                            static_cast<unsigned long long>(v->number);
                    }
                }
            } else {
                err = "NODATA:ledger-malformed:" + std::to_string(line_no);
                return false;
            }
        }
        return true;
    }
};

GapLedger::GapLedger() : impl_(std::make_unique<Impl>()) {}
GapLedger::~GapLedger() = default;
GapLedger::GapLedger(GapLedger&&) noexcept = default;
GapLedger& GapLedger::operator=(GapLedger&&) noexcept = default;

bool GapLedger::open(const std::string& path, std::string& err) {
    close();
    impl_->path = path;
    impl_->rows.clear();
    if (!impl_->load(err)) return false;
    impl_->out.open(path, std::ios::app | std::ios::binary);
    if (!impl_->out) {
        err = "NODATA:ledger-unwritable:" + path;
        return false;
    }
    impl_->open = true;
    err.clear();
    return true;
}

void GapLedger::close() {
    if (impl_ == nullptr) return;
    if (impl_->out.is_open()) impl_->out.close();
    impl_->open = false;
}

bool GapLedger::is_open() const { return impl_ != nullptr && impl_->open; }

bool GapLedger::append(const GapReport& report, std::string& err) {
    if (!is_open()) {
        err = "NODATA:ledger-not-open";
        return false;
    }
    for (const auto& g : report.gaps) {
        const auto it = impl_->rows.find(g.id);
        if (it == impl_->rows.end()) {
            Impl::Row row;
            row.gap = g;
            row.occurrence = 1;
            impl_->rows.emplace(g.id, std::move(row));
            impl_->out << gap_json_impl(g, 1, false) << '\n';
        } else {
            ++it->second.occurrence;
            impl_->out << "{\"op\":\"occurrence\",\"id\":\"" << json_escape(g.id) << "\"}\n";
        }
    }
    impl_->out.flush();
    if (!impl_->out) {
        err = "NODATA:ledger-write-failed:" + impl_->path;
        return false;
    }
    err.clear();
    return true;
}

std::vector<NativeGap> GapLedger::pending(std::size_t limit) const {
    std::vector<NativeGap> out;
    if (impl_ == nullptr) return out;
    for (const auto& [id, row] : impl_->rows) {
        (void)id;
        if (!row.promoted) out.push_back(row.gap);
    }
    std::sort(out.begin(), out.end(), [](const NativeGap& a, const NativeGap& b) {
        if (a.severity != b.severity) return a.severity > b.severity;
        return a.id < b.id;
    });
    if (limit > 0 && out.size() > limit) out.resize(limit);
    return out;
}

bool GapLedger::promote(const std::string& id, std::string& err) {
    if (!is_open()) {
        err = "NODATA:ledger-not-open";
        return false;
    }
    const auto it = impl_->rows.find(id);
    if (it == impl_->rows.end()) {
        err = "NODATA:ledger-unknown-id:" + id;
        return false;
    }
    if (it->second.promoted) {
        err.clear();
        return true;
    }
    it->second.promoted = true;
    impl_->out << "{\"op\":\"promote\",\"id\":\"" << json_escape(id) << "\"}\n";
    impl_->out.flush();
    if (!impl_->out) {
        err = "NODATA:ledger-write-failed:" + impl_->path;
        return false;
    }
    err.clear();
    return true;
}

bool GapLedger::record_upgrade_failure(const std::string& id, const std::string& reason,
                                       std::string& err) {
    if (!is_open()) {
        err = "NODATA:ledger-not-open";
        return false;
    }
    const auto it = impl_->rows.find(id);
    if (it == impl_->rows.end()) {
        err = "NODATA:ledger-unknown-id:" + id;
        return false;
    }
    if (it->second.attempts >= kMaxUpgradeAttempts) {
        err = "NODATA:ledger-parked:" + id;
        return false;
    }
    const std::size_t attempt = it->second.attempts + 1;
    const unsigned long long backoff = upgrade_backoff_ms(attempt);
    impl_->out << "{\"op\":\"baseline\",\"id\":\"" << json_escape(id) << "\",\"attempt\":"
               << attempt << ",\"backoff_ms\":" << backoff << ",\"reason\":\""
               << json_escape(reason) << "\"}\n";
    impl_->out.flush();
    if (!impl_->out) {
        err = "NODATA:ledger-write-failed:" + impl_->path;
        return false;
    }
    it->second.attempts = attempt;
    it->second.last_backoff_ms = backoff;
    err.clear();
    return true;
}

std::size_t GapLedger::attempts(const std::string& id) const {
    if (impl_ == nullptr) return 0;
    const auto it = impl_->rows.find(id);
    return it == impl_->rows.end() ? 0 : it->second.attempts;
}

bool GapLedger::parked(const std::string& id) const { return attempts(id) >= kMaxUpgradeAttempts; }

std::string GapLedger::content_sha() const {
    std::ostringstream os;
    os << "gap-ledger-v1\n";
    if (impl_ != nullptr) {
        for (const auto& [id, row] : impl_->rows) {
            (void)id;
            os << row.gap.id << '|' << row.gap.capability << '|' << fixed6(row.gap.severity)
               << '|' << to_string(row.gap.source) << '|' << to_string(row.gap.disposition)
               << '|' << row.gap.target_module << '|' << (row.promoted ? 1 : 0) << '\n';
        }
    }
    return core::sha256_hex(os.str());
}

size_t GapLedger::count() const { return impl_ == nullptr ? 0 : impl_->rows.size(); }

size_t GapLedger::occurrences(const std::string& id) const {
    if (impl_ == nullptr) return 0;
    const auto it = impl_->rows.find(id);
    return it == impl_->rows.end() ? 0 : it->second.occurrence;
}

GapDisposition GapLedger::disposition(const std::string& id) const {
    if (impl_ == nullptr) return GapDisposition::Deferred;
    const auto it = impl_->rows.find(id);
    return it == impl_->rows.end() ? GapDisposition::Deferred : it->second.gap.disposition;
}

/* ============================================================================
 * GapCursor
 * ========================================================================== */

bool GapCursor::unchanged(const std::string& key, const std::string& stamp) const {
    const auto it = entries.find(key);
    if (it == entries.end()) return false;
    /* Content-addressed: the mtime prefix is stored but never decides.  The
     * same bytes with a touched mtime are unchanged. */
    return content_identity(it->second) == content_identity(stamp);
}

void GapCursor::set(const std::string& key, std::string stamp) {
    entries[key] = std::move(stamp);
}

bool GapCursor::save(const std::string& path, std::string* err) const {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) {
        set_err(err, "NODATA:cursor-unwritable:" + path);
        return false;
    }
    for (const auto& [key, stamp] : entries) {
        std::string k = key;
        std::string v = stamp;
        for (char& c : k) {
            if (c == '\t' || c == '\n' || c == '\r') c = ' ';
        }
        for (char& c : v) {
            if (c == '\t' || c == '\n' || c == '\r') c = ' ';
        }
        out << k << '\t' << v << '\n';
    }
    out.flush();
    if (!out) {
        set_err(err, "NODATA:cursor-write-failed:" + path);
        return false;
    }
    set_err(err, "");
    return true;
}

GapCursor GapCursor::load(const std::string& path, std::string* err) {
    GapCursor cursor;
    std::error_code ec;
    if (!fs::exists(path, ec)) {
        /* First run: a missing cursor is an empty cursor, never an error. */
        set_err(err, "");
        return cursor;
    }
    if (!fs::is_regular_file(path, ec)) {
        set_err(err, "NODATA:cursor-unreadable:" + path);
        return cursor;
    }
    std::ifstream in(path);
    if (!in) {
        set_err(err, "NODATA:cursor-unreadable:" + path);
        return cursor;
    }
    std::string line;
    while (std::getline(in, line)) {
        const auto tab = line.find('\t');
        if (tab == std::string::npos) continue;
        cursor.entries[line.substr(0, tab)] = line.substr(tab + 1);
    }
    set_err(err, "");
    return cursor;
}

/* ============================================================================
 * run_incremental
 * ========================================================================== */

GapReport run_incremental(const GapInputs& inputs, GapLedger& ledger, GapCursor* cursor,
                          std::string* err, GapScanStats* stats) {
    if (stats != nullptr) *stats = GapScanStats{};
    GapCursor local;
    GapCursor& current = cursor != nullptr ? *cursor : local;
    /* Rebuilt from scratch: entries for inputs no longer supplied are pruned
     * instead of accumulating forever. */
    GapCursor next;

    GapInputs fresh;
    fresh.max_gaps = inputs.max_gaps;
    bool changed = false;
    bool harness_changed = false;
    bool workspace_changed = false;
    bool session_changed = false;
    bool transcript_changed = false;
    std::vector<std::string> unreadable;

    for (const auto& text : inputs.project_memory_md) {
        const std::string project = project_of_transcript(text);
        const std::string digest = core::sha256_hex(text);
        /* Content-addressed: two transcripts of one project never share a
         * cursor key, and a reordered input list does not invalidate cursors. */
        const std::string key = "transcript:" + project + ":" + digest;
        const std::string stamp = "text:" + digest;
        next.set(key, stamp);
        if (stats != nullptr) ++stats->inputs;
        if (current.unchanged(key, stamp)) {
            if (stats != nullptr) ++stats->unchanged;
            continue;
        }
        if (stats != nullptr) ++stats->scanned;
        fresh.project_memory_md.push_back(text);
        transcript_changed = true;
        changed = true;
    }

    const auto take_file = [&current, &next, &unreadable, stats](const std::string& kind,
                                                                const std::string& path) -> bool {
        if (stats != nullptr) ++stats->inputs;
        const std::string stamp = file_stamp_text(path);
        if (stamp.empty()) {
            /* Unreadable: retried every run and surfaced as NODATA, never
             * silently treated as unchanged. */
            unreadable.push_back(kind + ":" + path);
            if (stats != nullptr) ++stats->scanned;
            return true;
        }
        const std::string key = kind + ":" + path;
        next.set(key, stamp);
        if (current.unchanged(key, stamp)) {
            if (stats != nullptr) ++stats->unchanged;
            return false;
        }
        if (stats != nullptr) ++stats->scanned;
        return true;
    };

    if (!inputs.workspace_db.empty() && take_file("workspace", inputs.workspace_db)) {
        fresh.workspace_db = inputs.workspace_db;
        workspace_changed = true;
        changed = true;
    }
    if (!inputs.session_bus_db.empty() && take_file("session-bus", inputs.session_bus_db)) {
        fresh.session_bus_db = inputs.session_bus_db;
        session_changed = true;
        changed = true;
    }
    if (!inputs.harness_roots.empty()) {
        for (const auto& root : inputs.harness_roots) {
            const std::string stamp = harness_stamp(root);
            const std::string key = "harness:" + root;
            next.set(key, stamp);
            if (current.unchanged(key, stamp)) continue;
            harness_changed = true;
        }
        if (stats != nullptr) {
            stats->inputs += inputs.harness_roots.size();
            if (harness_changed) {
                stats->scanned += inputs.harness_roots.size();
            } else {
                stats->unchanged += inputs.harness_roots.size();
            }
        }
        if (harness_changed) {
            /* The local root is the comparison reference: re-read every root. */
            fresh.harness_roots = inputs.harness_roots;
            changed = true;
        }
    }

    /* A workspace rescan still needs the local harness vocabulary to decide
     * whether a module has a counterpart.  When only the database changed the
     * vocabulary is read as a reference, and cross-root gaps are NOT re-minted
     * (compare_roots == false). */
    CapabilitySet reference;
    bool have_reference = false;
    if (workspace_changed && !harness_changed && !inputs.harness_roots.empty()) {
        std::vector<std::string> reference_nodata;
        reference = scan_harness_root(inputs.harness_roots.front(), reference_nodata);
        have_reference = true;
        if (stats != nullptr) ++stats->scanned;
    }

    const auto finish = [&unreadable, &inputs, workspace_changed, session_changed,
                         transcript_changed](GapReport report) {
        for (const auto& u : unreadable) report.nodata.push_back("NODATA:" + u + ":unreadable");
        /* An input that is merely unchanged is not "missing": drop the
         * no-source line analyze() emits for an empty field. */
        std::vector<std::string> suppressed;
        if (!inputs.workspace_db.empty() && !workspace_changed) {
            suppressed.push_back("NODATA:workspace:no-db-path");
        }
        if (!inputs.session_bus_db.empty() && !session_changed) {
            suppressed.push_back("NODATA:session-bus:no-db-path");
        }
        if (!inputs.project_memory_md.empty() && !transcript_changed) {
            suppressed.push_back("NODATA:transcripts:no-project-memory");
        }
        std::sort(report.nodata.begin(), report.nodata.end());
        report.nodata.erase(std::unique(report.nodata.begin(), report.nodata.end()),
                            report.nodata.end());
        report.nodata.erase(
            std::remove_if(report.nodata.begin(), report.nodata.end(),
                           [&suppressed](const std::string& line) {
                               return std::find(suppressed.begin(), suppressed.end(), line) !=
                                      suppressed.end();
                           }),
            report.nodata.end());
        report.sha256 = report_sha(report);
        return report;
    };

    if (!changed) {
        current = next;
        GapReport empty;
        empty.nodata.push_back("NODATA:incremental:no-changes");
        set_err(err, "");
        return finish(std::move(empty));
    }

    GapReport report = analyze_core(fresh, have_reference ? &reference : nullptr,
                                    harness_changed, err);
    std::string append_err;
    if (!ledger.append(report, append_err)) {
        set_err(err, append_err);
        return finish(std::move(report));
    }
    current = next;
    set_err(err, "");
    return finish(std::move(report));
}

/* ============================================================================
 * to_invention_seeds
 * ========================================================================== */

namespace {

invent::CampaignKind campaign_kind_for(const NativeGap& gap) {
    const std::string text = normalized_text(gap.capability + " " + gap.target_module + " " +
                                             gap.evidence);
    struct Rule {
        invent::CampaignKind kind;
        std::vector<const char*> words;
    };
    static const std::vector<Rule> kRules = {
        {invent::CampaignKind::Kernel,
         {"kernel", "scheduler", "lease", "wal", "fsm", "supervisor", "daemon", "dispatch"}},
        {invent::CampaignKind::Memory,
         {"memory", "umem", "recall", "cache", "ring", "store", "context", "session"}},
        {invent::CampaignKind::Verification,
         {"test", "verify", "proof", "oracle", "metrology", "receipt", "check", "canary"}},
        {invent::CampaignKind::Discovery,
         {"discovery", "search", "ideation", "invent", "corpus", "graph", "index"}},
        {invent::CampaignKind::Simulation,
         {"simulation", "model", "gan", "minimax", "tuning", "learning", "physics", "quantum"}},
        {invent::CampaignKind::Architecture,
         {"architecture", "plan", "module", "adapter", "surface", "wiring", "control", "mcp"}},
        {invent::CampaignKind::Audit,
         {"audit", "rights", "fortress", "privacy", "security", "quarantine", "license",
          "redact"}},
        {invent::CampaignKind::Frontier,
         {"frontier", "tesseract", "braid", "substrate", "12d", "hpc"}},
    };
    for (const auto& rule : kRules) {
        for (const char* word : rule.words) {
            if (has_word(text, word)) return rule.kind;
        }
    }
    return invent::CampaignKind::Architecture;
}

} // namespace

std::vector<invent::InventionSeed> to_invention_seeds(const GapLedger& ledger, size_t max) {
    std::vector<invent::InventionSeed> seeds;
    for (const auto& gap : ledger.pending(0)) {
        if (gap.disposition != GapDisposition::UpgradeSelf) continue;
        /* A parked gap exhausted its upgrade attempts: escalating to the
         * operator is the only next step, never another immediate seed. */
        if (ledger.parked(gap.id)) continue;
        invent::InventionSeed seed;
        seed.id = gap.id;
        seed.title = "Close native gap: " + gap.capability;
        seed.mechanism = "Implement '" + gap.capability + "' in " + gap.target_module +
                         " (evidence " + gap.source_path + ")";
        seed.why_now = "native gap from " + std::string(to_string(gap.source)) + "; severity " +
                       fixed6(gap.severity) + "; occurrences " +
                       std::to_string(ledger.occurrences(gap.id));
        seed.source = "native-gap:" + std::string(to_string(gap.source));
        seed.kind = campaign_kind_for(gap);
        seed.evidence = gap.signals;
        if (!gap.evidence.empty()) seed.evidence.push_back(gap.evidence);
        seed.canary = "absent-capability canary: a test exercising '" + gap.capability +
                      "' must fail before the change and pass after";
        seed.retire = "retire when the capability is exercised and observed in a shipped "
                      "binary receipt";
        seeds.push_back(std::move(seed));
    }
    if (max > 0 && seeds.size() > max) seeds.resize(max);
    return seeds;
}

} // namespace cyber::gaps
