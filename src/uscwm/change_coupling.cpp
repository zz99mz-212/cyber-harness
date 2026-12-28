// USCWM P3: evolutionary git change-coupling, binomial significance,
// directory aggregation and churn x complexity hotspots.
// See include/cyber/clone_engine.hpp for the contract.

#include "cyber/clone_engine.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstddef>
#include <limits>
#include <map>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace cyber::uscwm {
namespace {

std::string_view trim(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\r')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\r')) s.remove_suffix(1);
    return s;
}

/* Git prints renames as `old => new` or `dir/{old => new}/file`. The coupling
 * graph is keyed by the post-rename path so identity survives the rename. */
std::string normalize_numstat_path(std::string_view raw) {
    const std::string_view path = trim(raw);
    const size_t arrow = path.find(" => ");
    if (arrow == std::string_view::npos) return std::string(path);

    const size_t open  = path.rfind('{', arrow);
    const size_t close = path.find('}', arrow);
    if (open != std::string_view::npos && close != std::string_view::npos && open < arrow &&
        close > arrow) {
        std::string out;
        out.append(path.substr(0, open));
        out.append(trim(path.substr(arrow + 4, close - (arrow + 4))));
        out.append(path.substr(close + 1));
        return out;
    }
    return std::string(trim(path.substr(arrow + 4)));
}

bool parse_u64(std::string_view text, uint64_t& out) noexcept {
    const char* first = text.data();
    const char* last  = text.data() + text.size();
    const auto  res   = std::from_chars(first, last, out);
    return res.ec == std::errc{} && res.ptr == last;
}

std::string directory_of(const std::string& path) {
    const size_t slash = path.find_last_of('/');
    if (slash == std::string::npos) return ".";
    if (slash == 0) return "/";
    return path.substr(0, slash);
}

double safe_coupling(uint32_t co, uint32_t changes_a, uint32_t changes_b) noexcept {
    const uint32_t denom = std::max(changes_a, changes_b);
    if (denom == 0) return 0.0;
    return static_cast<double>(co) / static_cast<double>(denom);
}

double coupling_p_value(uint32_t co, uint32_t changes_a, uint32_t changes_b,
                        uint32_t commits) noexcept {
    if (commits == 0) return 1.0;
    const uint32_t n = std::max(changes_a, changes_b);
    const uint32_t m = std::min(changes_a, changes_b);
    if (n == 0 || co == 0) return 1.0;
    return binomial_upper_tail_p(co, n, static_cast<double>(m) / static_cast<double>(commits));
}

} // namespace

/* ============================ binomial tail ============================ */

double binomial_upper_tail_p(uint32_t k, uint32_t n, double p) noexcept {
    if (k == 0) return 1.0;
    if (k > n) return 0.0;
    if (!(p > 0.0)) return 0.0; // also catches NaN
    if (p >= 1.0) return 1.0;

    if (n <= 100u) {
        const double log_p = std::log(p);
        const double log_q = std::log1p(-p);
        const double log_n = std::lgamma(static_cast<double>(n) + 1.0);
        double       sum   = 0.0;
        for (uint32_t i = k; i <= n; ++i) {
            const double log_comb = log_n - std::lgamma(static_cast<double>(i) + 1.0) -
                                    std::lgamma(static_cast<double>(n - i) + 1.0);
            sum += std::exp(log_comb + static_cast<double>(i) * log_p +
                            static_cast<double>(n - i) * log_q);
        }
        return std::clamp(sum, 0.0, 1.0);
    }

    const double mean = static_cast<double>(n) * p;
    const double sd   = std::sqrt(mean * (1.0 - p));
    if (sd < 1e-12) return k <= mean ? 1.0 : 0.0;
    const double z = (static_cast<double>(k) - 0.5 - mean) / sd;
    return std::clamp(0.5 * std::erfc(z / std::sqrt(2.0)), 0.0, 1.0);
}

/* =============================== parser =============================== */

GitLogParser::GitLogParser(uint32_t merge_cap) noexcept : merge_cap_(merge_cap) {}

void GitLogParser::feed(std::string_view chunk) {
    partial_.append(chunk);
    size_t start = 0;
    for (;;) {
        const size_t nl = partial_.find('\n', start);
        if (nl == std::string::npos) break;
        consume_line(std::string_view(partial_).substr(start, nl - start));
        start = nl + 1;
    }
    if (start > 0) partial_.erase(0, start);
}

void GitLogParser::finish() {
    if (!partial_.empty()) {
        consume_line(std::string_view(partial_));
        partial_.clear();
    }
    flush_commit();
}

std::vector<GitCommit> GitLogParser::take_commits() {
    std::vector<GitCommit> out;
    out.swap(ready_);
    return out;
}

void GitLogParser::consume_line(std::string_view line) {
    if (line.empty()) return;

    if (line.starts_with("commit ")) {
        flush_commit();
        in_commit_  = true;
        in_message_ = false;
        const std::string_view rest = trim(line.substr(7));
        const size_t           sp   = rest.find_first_of(" \t");
        pending_.commit = std::string(rest.substr(0, sp));
        return;
    }
    if (!in_commit_) return;

    if (line.starts_with("Merge:")) {
        pending_.merge = true;
        return;
    }
    if (line.starts_with("Author:") || line.starts_with("Date:") ||
        line.starts_with("Parent:") || line.starts_with("Commit:") ||
        line.starts_with("Committer:") || line.starts_with("tree ") ||
        line.starts_with("author ") || line.starts_with("committer ")) {
        return;
    }
    /* Commit message bodies are indented by four spaces (or a tab). */
    if (line.front() == ' ' || line.front() == '\t') {
        in_message_ = true;
        return;
    }
    (void)in_message_;

    const size_t t1 = line.find('\t');
    if (t1 != std::string_view::npos) {
        const size_t t2 = line.find('\t', t1 + 1);
        if (t2 != std::string_view::npos) {
            NumstatFile file;
            const std::string_view add_s = line.substr(0, t1);
            const std::string_view del_s = line.substr(t1 + 1, t2 - t1 - 1);
            file.path                    = normalize_numstat_path(line.substr(t2 + 1));
            const bool add_ok            = parse_u64(add_s, file.added);
            const bool del_ok            = parse_u64(del_s, file.deleted);
            file.binary                  = !add_ok || !del_ok;
            if (!add_ok) file.added = 0;
            if (!del_ok) file.deleted = 0;
            pending_.files.push_back(std::move(file));
            return;
        }
    }
    /* `--name-only` line: a path with no numstat columns. */
    pending_.files.push_back(NumstatFile{.path = std::string(trim(line))});
}

void GitLogParser::flush_commit() {
    if (!in_commit_) return;
    if (pending_.merge && pending_.files.size() > merge_cap_) {
        std::sort(pending_.files.begin(), pending_.files.end(),
                  [](const NumstatFile& a, const NumstatFile& b) { return a.path < b.path; });
        pending_.files.resize(merge_cap_);
        ++merge_capped_;
    }
    ready_.push_back(std::move(pending_));
    pending_    = GitCommit{};
    in_commit_  = false;
    in_message_ = false;
}

/* ========================= coupling graph ============================= */

CouplingGraph build_change_coupling(const std::vector<GitCommit>& commits, uint32_t merge_cap) {
    CouplingGraph graph;
    graph.commits = static_cast<uint32_t>(commits.size());

    std::unordered_map<std::string, uint32_t> intern;
    auto intern_path = [&](const std::string& path) -> uint32_t {
        const auto it = intern.find(path);
        if (it != intern.end()) return it->second;
        const uint32_t id = static_cast<uint32_t>(graph.paths.size());
        graph.paths.push_back(path);
        intern.emplace(path, id);
        return id;
    };

    std::unordered_map<uint64_t, uint32_t> pair_co;
    std::vector<uint32_t>                 touched;

    for (const GitCommit& commit : commits) {
        touched.clear();
        for (const NumstatFile& file : commit.files) {
            touched.push_back(intern_path(file.path));
        }
        std::sort(touched.begin(), touched.end());
        touched.erase(std::unique(touched.begin(), touched.end()), touched.end());
        if (graph.change_count.size() < graph.paths.size()) {
            graph.change_count.resize(graph.paths.size(), 0);
        }

        if (commit.merge && touched.size() > merge_cap) {
            std::sort(touched.begin(), touched.end(), [&](uint32_t a, uint32_t b) {
                return graph.paths[a] < graph.paths[b];
            });
            touched.resize(merge_cap);
            std::sort(touched.begin(), touched.end());
            ++graph.merge_capped;
        }
        for (const uint32_t id : touched) ++graph.change_count[id];
        for (size_t i = 0; i < touched.size(); ++i) {
            for (size_t j = i + 1; j < touched.size(); ++j) {
                const uint64_t key =
                    (static_cast<uint64_t>(touched[i]) << 32) | touched[j];
                ++pair_co[key];
            }
        }
    }
    graph.change_count.resize(graph.paths.size(), 0);

    const uint32_t n = static_cast<uint32_t>(graph.paths.size());
    std::vector<std::vector<std::pair<uint32_t, uint32_t>>> rows(n); // (col, co)
    for (const auto& [key, co] : pair_co) {
        const uint32_t a = static_cast<uint32_t>(key >> 32);
        const uint32_t b = static_cast<uint32_t>(key & 0xFFFFFFFFu);
        rows[a].emplace_back(b, co);
        rows[b].emplace_back(a, co);
    }

    graph.coupling.row_ptr.assign(n + 1, 0);
    for (uint32_t i = 0; i < n; ++i) {
        std::sort(rows[i].begin(), rows[i].end());
        graph.coupling.row_ptr[i + 1] = graph.coupling.row_ptr[i] +
                                       static_cast<uint32_t>(rows[i].size());
    }
    graph.coupling.col_idx.reserve(graph.coupling.row_ptr[n]);
    graph.coupling.values.reserve(graph.coupling.row_ptr[n]);
    graph.co_changes.reserve(graph.coupling.row_ptr[n]);
    graph.p_value.reserve(graph.coupling.row_ptr[n]);

    for (uint32_t i = 0; i < n; ++i) {
        for (const auto& [j, co] : rows[i]) {
            graph.coupling.col_idx.push_back(j);
            graph.coupling.values.push_back(
                safe_coupling(co, graph.change_count[i], graph.change_count[j]));
            graph.co_changes.push_back(co);
            graph.p_value.push_back(coupling_p_value(
                co, graph.change_count[i], graph.change_count[j], graph.commits));
        }
    }
    return graph;
}

std::vector<CouplingEdge> CouplingGraph::edges() const {
    std::vector<CouplingEdge> out;
    for (uint32_t i = 0; i < coupling.rows(); ++i) {
        for (uint32_t e = coupling.row_ptr[i]; e < coupling.row_ptr[i + 1]; ++e) {
            const uint32_t j = coupling.col_idx[e];
            if (j <= i) continue;
            CouplingEdge edge;
            edge.file_a     = i;
            edge.file_b     = j;
            edge.co_changes = co_changes[e];
            edge.changes_a  = change_count[i];
            edge.changes_b  = change_count[j];
            edge.coupling   = coupling.values[e];
            edge.p_value    = p_value[e];
            out.push_back(edge);
        }
    }
    std::sort(out.begin(), out.end(), [](const CouplingEdge& a, const CouplingEdge& b) {
        if (a.file_a != b.file_a) return a.file_a < b.file_a;
        return a.file_b < b.file_b;
    });
    return out;
}

std::vector<DirectoryCoupling> aggregate_directory_coupling(const CouplingGraph& graph,
                                                            bool include_same_directory) {
    std::vector<DirectoryCoupling> out;
    if (graph.paths.empty()) return out;

    std::map<std::string, uint32_t> dir_id;
    std::vector<std::string>       dir_names;
    std::vector<uint32_t>          dir_changes;
    std::vector<uint32_t>          file_dir(graph.paths.size(), 0);

    auto intern_dir = [&](const std::string& dir) -> uint32_t {
        const auto it = dir_id.find(dir);
        if (it != dir_id.end()) return it->second;
        const uint32_t id = static_cast<uint32_t>(dir_names.size());
        dir_id.emplace(dir, id);
        dir_names.push_back(dir);
        dir_changes.push_back(0);
        return id;
    };

    for (uint32_t f = 0; f < graph.paths.size(); ++f) {
        const uint32_t d = intern_dir(directory_of(graph.paths[f]));
        file_dir[f]      = d;
        dir_changes[d] += graph.change_count[f];
    }

    struct Agg {
        uint32_t co{0};
        uint32_t a{0};
        uint32_t b{0};
    };
    std::map<std::pair<uint32_t, uint32_t>, Agg> agg;
    for (uint32_t i = 0; i < graph.coupling.rows(); ++i) {
        for (uint32_t e = graph.coupling.row_ptr[i]; e < graph.coupling.row_ptr[i + 1]; ++e) {
            const uint32_t j = graph.coupling.col_idx[e];
            if (j <= i) continue;
            uint32_t da = file_dir[i];
            uint32_t db = file_dir[j];
            if (da == db && !include_same_directory) continue;
            if (dir_names[da] > dir_names[db]) std::swap(da, db);
            Agg& slot = agg[{da, db}];
            slot.a    = da;
            slot.b    = db;
            slot.co += graph.co_changes[e];
        }
    }

    for (const auto& [key, slot] : agg) {
        (void)key;
        DirectoryCoupling dc;
        dc.dir_a      = dir_names[slot.a];
        dc.dir_b      = dir_names[slot.b];
        dc.co_changes = slot.co;
        dc.changes_a  = dir_changes[slot.a];
        dc.changes_b  = dir_changes[slot.b];
        dc.coupling   = safe_coupling(dc.co_changes, dc.changes_a, dc.changes_b);
        dc.p_value    = coupling_p_value(dc.co_changes, dc.changes_a, dc.changes_b,
                                         graph.commits);
        out.push_back(std::move(dc));
    }
    std::sort(out.begin(), out.end(), [](const DirectoryCoupling& a, const DirectoryCoupling& b) {
        if (a.coupling != b.coupling) return a.coupling > b.coupling;
        if (a.co_changes != b.co_changes) return a.co_changes > b.co_changes;
        if (a.dir_a != b.dir_a) return a.dir_a < b.dir_a;
        return a.dir_b < b.dir_b;
    });
    return out;
}

std::vector<HotspotScore> rank_hotspots(std::span<const HotspotMetric> metrics) {
    std::vector<HotspotScore> out;
    out.reserve(metrics.size());
    if (metrics.empty()) return out;

    double churn_min = metrics.front().churn, churn_max = metrics.front().churn;
    double cc_min = metrics.front().cognitive_cc, cc_max = metrics.front().cognitive_cc;
    for (const HotspotMetric& m : metrics) {
        churn_min = std::min(churn_min, m.churn);
        churn_max = std::max(churn_max, m.churn);
        cc_min    = std::min(cc_min, m.cognitive_cc);
        cc_max    = std::max(cc_max, m.cognitive_cc);
    }
    const double churn_span = churn_max - churn_min;
    const double cc_span    = cc_max - cc_min;

    for (const HotspotMetric& m : metrics) {
        HotspotScore s;
        s.path       = m.path;
        s.churn_norm = churn_span > 0.0 ? (m.churn - churn_min) / churn_span : 0.0;
        s.cc_norm    = cc_span > 0.0 ? (m.cognitive_cc - cc_min) / cc_span : 0.0;
        s.score      = s.churn_norm * s.cc_norm;
        out.push_back(std::move(s));
    }
    std::sort(out.begin(), out.end(), [](const HotspotScore& a, const HotspotScore& b) {
        if (a.score != b.score) return a.score > b.score;
        return a.path < b.path;
    });
    return out;
}

} // namespace cyber::uscwm
