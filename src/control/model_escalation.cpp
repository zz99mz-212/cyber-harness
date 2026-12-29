#include "cyber/model_escalation.hpp"

#include "cyber/platform.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace cyber::meta {
namespace {

std::string trim(std::string s) {
    std::size_t b = 0;
    std::size_t e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' ||
                     s[e - 1] == '\n')) {
        --e;
    }
    return s.substr(b, e - b);
}

std::vector<std::string> split_tabs(const std::string& line) {
    std::vector<std::string> out;
    std::size_t start = 0;
    for (;;) {
        const std::size_t pos = line.find('\t', start);
        if (pos == std::string::npos) {
            out.push_back(line.substr(start));
            break;
        }
        out.push_back(line.substr(start, pos - start));
        start = pos + 1;
    }
    return out;
}

std::string escape_field(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (char c : in) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '\t': out += "\\t"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

std::string unescape_field(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (std::size_t i = 0; i < in.size(); ++i) {
        if (in[i] != '\\' || i + 1 >= in.size()) {
            out.push_back(in[i]);
            continue;
        }
        const char n = in[++i];
        if (n == 't') out.push_back('\t');
        else if (n == 'n') out.push_back('\n');
        else if (n == 'r') out.push_back('\r');
        else out.push_back(n);
    }
    return out;
}

uint64_t parse_u64(const std::string& text, bool* ok = nullptr) {
    if (text.empty()) {
        if (ok) *ok = false;
        return 0;
    }
    char* end = nullptr;
    errno = 0;
    const unsigned long long v = std::strtoull(text.c_str(), &end, 10);
    const bool good = errno == 0 && end != text.c_str() && *end == '\0';
    if (ok) *ok = good;
    return good ? static_cast<uint64_t>(v) : 0;
}

int parse_int(const std::string& text, bool* ok = nullptr) {
    if (text.empty()) {
        if (ok) *ok = false;
        return 0;
    }
    char* end = nullptr;
    errno = 0;
    const long v = std::strtol(text.c_str(), &end, 10);
    const bool good = errno == 0 && end != text.c_str() && *end == '\0';
    if (ok) *ok = good;
    return good ? static_cast<int>(v) : 0;
}

constexpr const char* kQueueHeader = "# cyber.escalation.v1";
/* Escape-aware field count for the v1 record layout. */
constexpr std::size_t kQueueColumns = 19;

std::string entry_id_for(const EscalationEntry& e) {
    if (!e.id.empty()) return e.id;
    if (!e.goal_id.empty() && !e.work_id.empty()) return e.goal_id + "|" + e.work_id;
    if (!e.work_id.empty()) return e.work_id;
    if (!e.goal_id.empty()) return e.goal_id;
    return e.target_file + "|" + e.target_symbol;
}

} // namespace

bool load_model_catalog(const std::string& path, std::vector<CatalogModel>* out,
                        std::string* err) {
    if (err) err->clear();
    if (out == nullptr) {
        if (err) *err = "NODATA:model-catalog-output-null";
        return false;
    }
    out->clear();
    std::ifstream in(path);
    if (!in.is_open()) {
        if (err) *err = "NODATA:model-catalog-unavailable:" + path;
        return false;
    }
    std::string line;
    std::size_t line_no = 0;
    while (std::getline(in, line)) {
        ++line_no;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const std::string trimmed = trim(line);
        if (trimmed.empty() || trimmed[0] == '#') continue;
        const std::vector<std::string> cols = split_tabs(line);
        if (cols.size() < 4) {
            if (err) {
                *err = "NODATA:model-catalog-malformed:line=" + std::to_string(line_no);
            }
            out->clear();
            return false;
        }
        bool rank_ok = false, ctx_ok = false;
        CatalogModel m;
        m.name = trim(cols[0]);
        m.provider = trim(cols[1]);
        m.rank = parse_int(trim(cols[2]), &rank_ok);
        m.context_tokens = parse_u64(trim(cols[3]), &ctx_ok);
        if (cols.size() >= 5) m.notes = trim(cols[4]);
        if (cols.size() >= 6) {
            const std::string& raw_roles = cols[5];
            std::size_t start = 0;
            for (;;) {
                const std::size_t comma = raw_roles.find(',', start);
                const std::string token =
                    trim(comma == std::string::npos
                             ? raw_roles.substr(start)
                             : raw_roles.substr(start, comma - start));
                if (!token.empty()) m.roles.push_back(token);
                if (comma == std::string::npos) break;
                start = comma + 1;
            }
        }
        if (m.name.empty() || !rank_ok || !ctx_ok) {
            if (err) {
                *err = "NODATA:model-catalog-malformed:line=" + std::to_string(line_no);
            }
            out->clear();
            return false;
        }
        if (m.provider.empty()) m.provider = "cyber_llama";
        out->push_back(std::move(m));
    }
    if (out->empty()) {
        if (err) *err = "NODATA:model-catalog-empty:" + path;
        return false;
    }
    return true;
}

std::string select_next_catalog_model(const std::vector<CatalogModel>& catalog,
                                      const std::string& current_model,
                                      uint64_t min_context_tokens,
                                      std::string* nodata) {
    if (nodata) nodata->clear();
    if (current_model.empty()) {
        if (nodata) *nodata = "NODATA:current-model-unset";
        return {};
    }
    int current_rank = 0;
    bool found_current = false;
    for (const CatalogModel& m : catalog) {
        if (m.name == current_model) {
            current_rank = m.rank;
            found_current = true;
            break;
        }
    }
    if (!found_current) {
        if (nodata) *nodata = "NODATA:model-not-in-catalog:" + current_model;
        return {};
    }
    const CatalogModel* best = nullptr;
    for (const CatalogModel& m : catalog) {
        if (m.rank <= current_rank) continue;
        if (m.context_tokens < min_context_tokens) continue;
        if (m.provider != "cyber_llama") continue;
        /* Slow partial-offload/looped models are for short prompts; escalating
         * long-context work onto one turns a repair attempt into a timeout. */
        if (min_context_tokens > 32'768) {
            const bool slow = std::find(m.roles.begin(), m.roles.end(), "slow") !=
                              m.roles.end();
            if (slow) continue;
        }
        /* Next strictly-better rung: lowest rank above current, tie by name. */
        if (best == nullptr || m.rank < best->rank ||
            (m.rank == best->rank && m.name < best->name)) {
            best = &m;
        }
    }
    if (best == nullptr) {
        if (nodata) *nodata = "NODATA:no-better-catalog-model:" + current_model;
        return {};
    }
    return best->name;
}

bool load_escalation_queue(const std::string& path, std::vector<EscalationEntry>* out,
                           std::string* err) {
    if (err) err->clear();
    if (out == nullptr) {
        if (err) *err = "NODATA:escalation-output-null";
        return false;
    }
    out->clear();
    std::ifstream in(path);
    if (!in.is_open()) return true; /* missing queue = empty */
    std::string line;
    std::size_t line_no = 0;
    while (std::getline(in, line)) {
        ++line_no;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (trim(line).empty() || trim(line)[0] == '#') continue;
        const std::vector<std::string> cols = split_tabs(line);
        if (cols.size() != kQueueColumns) {
            if (err) {
                *err = "NODATA:escalation-queue-malformed:line=" + std::to_string(line_no);
            }
            out->clear();
            return false;
        }
        EscalationEntry e;
        std::size_t c = 0;
        e.id = unescape_field(cols[c++]);
        e.goal_id = unescape_field(cols[c++]);
        e.work_id = unescape_field(cols[c++]);
        e.target_file = unescape_field(cols[c++]);
        e.target_symbol = unescape_field(cols[c++]);
        e.statement = unescape_field(cols[c++]);
        e.owning_plan = unescape_field(cols[c++]);
        e.master_plane = unescape_field(cols[c++]);
        e.compile_cmd = unescape_field(cols[c++]);
        e.test_cmd = unescape_field(cols[c++]);
        e.bench_cmd = unescape_field(cols[c++]);
        e.status = unescape_field(cols[c++]);
        e.current_model = unescape_field(cols[c++]);
        e.requested_model = unescape_field(cols[c++]);
        e.reason = unescape_field(cols[c++]);
        e.receipt_sha = unescape_field(cols[c++]);
        bool a_ok = false, cr_ok = false, up_ok = false;
        e.attempts = static_cast<uint32_t>(parse_u64(cols[c++], &a_ok));
        e.created_ns = parse_u64(cols[c++], &cr_ok);
        e.updated_ns = parse_u64(cols[c++], &up_ok);
        if (!a_ok || !cr_ok || !up_ok) {
            if (err) {
                *err = "NODATA:escalation-queue-malformed:line=" + std::to_string(line_no);
            }
            out->clear();
            return false;
        }
        if (e.id.empty()) e.id = entry_id_for(e);
        out->push_back(std::move(e));
    }
    return true;
}

bool save_escalation_queue(const std::string& path,
                           const std::vector<EscalationEntry>& entries,
                           std::string* err) {
    if (err) err->clear();
    if (path.empty()) {
        if (err) *err = "NODATA:escalation-queue-path-empty";
        return false;
    }
    std::error_code ec;
    const std::filesystem::path file(path);
    if (file.has_parent_path()) {
        std::filesystem::create_directories(file.parent_path(), ec);
        if (ec) {
            if (err) *err = "NODATA:escalation-queue-mkdir:" + ec.message();
            return false;
        }
    }
    std::ostringstream out;
    out << kQueueHeader << "\n";
    for (const EscalationEntry& e : entries) {
        std::vector<std::string> cols = {
            escape_field(entry_id_for(e)),
            escape_field(e.goal_id),
            escape_field(e.work_id),
            escape_field(e.target_file),
            escape_field(e.target_symbol),
            escape_field(e.statement),
            escape_field(e.owning_plan),
            escape_field(e.master_plane),
            escape_field(e.compile_cmd),
            escape_field(e.test_cmd),
            escape_field(e.bench_cmd),
            escape_field(e.status),
            escape_field(e.current_model),
            escape_field(e.requested_model),
            escape_field(e.reason),
            escape_field(e.receipt_sha),
            std::to_string(e.attempts),
            std::to_string(e.created_ns),
            std::to_string(e.updated_ns),
        };
        for (std::size_t i = 0; i < cols.size(); ++i) {
            if (i != 0) out << '\t';
            out << cols[i];
        }
        out << "\n";
    }
    std::string werr;
    if (!cyber::platform::atomic_write_file(path, out.str(), &werr)) {
        if (err) *err = "NODATA:escalation-queue-write-failed:" + werr;
        return false;
    }
    return true;
}

EscalationEntry* find_escalation_for_work(std::vector<EscalationEntry>& entries,
                                          const std::string& work_id,
                                          const std::string& goal_id) {
    for (EscalationEntry& e : entries) {
        if (!work_id.empty() && e.work_id == work_id) return &e;
    }
    for (EscalationEntry& e : entries) {
        if (!goal_id.empty() && e.goal_id == goal_id &&
            (e.status == "pending" || e.status == "claimed")) {
            return &e;
        }
    }
    return nullptr;
}

} // namespace cyber::meta
