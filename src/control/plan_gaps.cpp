#include "cyber/plan_gaps.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <limits>
#include <set>
#include <sstream>
#include <string_view>
#include <system_error>
#include <utility>

namespace cyber::gaps {
namespace {

namespace fs = std::filesystem;

constexpr std::string_view kRegisterPrefix = "### Plan ";
constexpr char kFieldSep = '\x1f';

void set_err(std::string* err, std::string message) {
    if (err != nullptr) *err = std::move(message);
}

std::string trim(std::string s) {
    const std::size_t first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const std::size_t last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}

std::vector<std::string> split_cells(const std::string& line) {
    std::vector<std::string> cells;
    std::string cur;
    for (const char c : line) {
        if (c == '|') {
            cells.push_back(trim(cur));
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    cells.push_back(trim(cur));
    if (!cells.empty() && cells.front().empty()) cells.erase(cells.begin());
    if (!cells.empty() && cells.back().empty()) cells.pop_back();
    return cells;
}

bool is_separator_row(const std::vector<std::string>& cells) {
    if (cells.empty()) return false;
    for (const std::string& cell : cells) {
        if (cell.empty()) return false;
        for (const char c : cell) {
            if (c != '-' && c != ':' && c != ' ') return false;
        }
    }
    return true;
}

bool parse_plan_header(const std::string& line, std::string* plan) {
    if (line.rfind(kRegisterPrefix, 0) != 0) return false;
    std::size_t i = kRegisterPrefix.size();
    std::string digits;
    while (i < line.size() && std::isdigit(static_cast<unsigned char>(line[i]))) {
        digits.push_back(line[i]);
        ++i;
    }
    if (digits.empty()) return false;
    if (digits.size() < 2) digits.insert(digits.begin(), '0');
    *plan = digits;
    return true;
}

bool map_status(const std::string& cls, std::string* status) {
    if (cls == "IMPL") {
        *status = "IMPLEMENTED";
    } else if (cls == "PART") {
        *status = "PARTIAL";
    } else if (cls == "TGT") {
        *status = "TARGET";
    } else if (cls == "ND") {
        *status = "NODATA";
    } else {
        return false;
    }
    return true;
}

std::string severity_for(const std::string& status) {
    if (status == "TARGET") return "high";
    if (status == "NODATA") return "medium";
    if (status == "PARTIAL") return "low";
    return "none";
}

// Evidence is `file:line`, `file`, `-`, or a prose fragment. Only a clean path
// token is accepted; anything with spaces, punctuation or markup is rejected
// instead of being guessed into a filename.
std::string target_file_from_evidence(const std::string& evidence) {
    std::string s = trim(evidence);
    while (!s.empty() && (s.front() == '`' || s.front() == ' ')) s.erase(s.begin());
    while (!s.empty() && (s.back() == '`' || s.back() == ' ')) s.pop_back();
    if (s.empty() || s == "-") return {};
    const std::size_t colon = s.find(':');
    if (colon != std::string::npos) s = s.substr(0, colon);
    s = trim(s);
    if (s.empty()) return {};
    for (const char c : s) {
        if (c == ' ' || c == '\t' || c == '<' || c == '>' || c == '(' || c == ')' ||
            c == '`' || c == ',' || c == ';') {
            return {};
        }
    }
    if (s.find('/') == std::string::npos && s.find('.') == std::string::npos) return {};
    return s;
}

int status_rank(const std::string& status) {
    if (status == "TARGET") return 0;
    if (status == "NODATA") return 1;
    if (status == "PARTIAL") return 2;
    if (status == "IMPLEMENTED") return 3;
    return 4;
}

uint32_t plan_number(const std::string& plan) {
    uint64_t value = 0;
    bool any = false;
    for (const char c : plan) {
        if (c >= '0' && c <= '9') {
            any = true;
            value = value * 10 + static_cast<uint64_t>(c - '0');
            if (value > std::numeric_limits<uint32_t>::max()) {
                return std::numeric_limits<uint32_t>::max();
            }
        } else if (any) {
            break;
        }
    }
    return any ? static_cast<uint32_t>(value) : std::numeric_limits<uint32_t>::max();
}

uint32_t touch_count(const PlanGap& gap, const std::map<std::string, uint32_t>& counts) {
    std::vector<std::string> keys;
    if (!gap.target_file.empty()) keys.push_back(gap.target_file);
    if (!gap.plan.empty()) {
        keys.push_back("plan:" + gap.plan);
        keys.push_back(gap.plan);
    }
    if (!gap.req_id.empty()) keys.push_back(gap.req_id);
    if (!gap.id.empty()) keys.push_back(gap.id);
    for (const std::string& key : keys) {
        const auto it = counts.find(key);
        if (it != counts.end()) return it->second;
    }
    return 0;
}

fs::path repo_root() {
    if (const char* env = std::getenv("CYBER_HARNESS_ROOT"); env != nullptr && env[0] != '\0') {
        return fs::path(env);
    }
    std::error_code ec;
    fs::path dir = fs::current_path(ec);
    if (!ec) {
        for (;;) {
            if (fs::exists(dir / "CMakeLists.txt", ec) &&
                fs::is_directory(dir / "include" / "cyber", ec)) {
                return dir;
            }
            const fs::path parent = dir.parent_path();
            if (parent.empty() || parent == dir) break;
            dir = parent;
        }
    }
    return fs::path(".");
}

std::vector<std::string> read_makefile_list(const fs::path& root, const std::string& var) {
    std::ifstream in(root / "Makefile");
    if (!in) return {};
    std::vector<std::string> out;
    std::string line;
    bool active = false;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!active) {
            const std::string t = trim(line);
            const std::string assign_eq = var + " :=";
            const std::string assign_plain = var + "=";
            std::size_t eq = std::string::npos;
            if (t.rfind(assign_eq, 0) == 0) {
                eq = t.find('=');
            } else if (t.rfind(assign_plain, 0) == 0) {
                eq = t.find('=');
            }
            if (eq == std::string::npos) continue;
            active = true;
            line = t.substr(eq + 1);
        }
        bool continued = !line.empty() && line.back() == '\\';
        std::string body = line;
        if (continued) body.pop_back();
        std::istringstream iss(body);
        std::string token;
        while (iss >> token) {
            const std::size_t slash = token.find_last_of('/');
            if (slash != std::string::npos) token = token.substr(slash + 1);
            if (!token.empty()) out.push_back(token);
        }
        if (!continued) break;
    }
    return out;
}

std::vector<std::string> tokens_of(const std::string& text) {
    std::vector<std::string> out;
    std::string cur;
    for (const char c : text) {
        if (std::isalnum(static_cast<unsigned char>(c))) {
            cur.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        } else if (!cur.empty()) {
            out.push_back(cur);
            cur.clear();
        }
    }
    if (!cur.empty()) out.push_back(cur);
    return out;
}

std::size_t common_prefix(const std::string& a, const std::string& b) {
    std::size_t n = 0;
    while (n < a.size() && n < b.size() && a[n] == b[n]) ++n;
    return n;
}

std::string nearest_test(const std::string& target, const std::vector<std::string>& tests) {
    if (tests.empty()) return {};
    const std::string stem = fs::path(target).stem().string();
    std::vector<std::string> target_tokens = tokens_of(stem);
    for (const auto& part : fs::path(target).parent_path()) {
        for (const std::string& token : tokens_of(part.string())) target_tokens.push_back(token);
    }
    std::string best;
    long best_score = -1;
    std::size_t best_prefix = 0;
    std::size_t best_len = std::numeric_limits<std::size_t>::max();
    for (const std::string& test : tests) {
        std::string test_stem = test;
        if (test_stem.rfind("test_", 0) == 0) test_stem = test_stem.substr(5);
        const std::vector<std::string> test_tokens = tokens_of(test_stem);
        long score = 0;
        for (const std::string& a : target_tokens) {
            for (const std::string& b : test_tokens) {
                if (a == b) score += (a.size() >= 4 ? 2 : 1);
            }
        }
        const std::size_t prefix = common_prefix(stem, test_stem);
        const bool better = score > best_score ||
                            (score == best_score && prefix > best_prefix) ||
                            (score == best_score && prefix == best_prefix && test.size() < best_len) ||
                            (score == best_score && prefix == best_prefix && test.size() == best_len &&
                             test < best);
        if (better) {
            best = test;
            best_score = score;
            best_prefix = prefix;
            best_len = test.size();
        }
    }
    return best.empty() ? std::string{} : "build/" + best;
}

std::string compile_command(const std::string& file) {
    const std::string ext = fs::path(file).extension().string();
    const std::string base =
        "g++ -std=c++23 -O3 -mavx2 -mfma -fno-fast-math -ffp-contract=off "
        "-Wall -Wextra -Werror -fPIC -Iinclude -fsyntax-only ";
    if (ext == ".hpp" || ext == ".h" || ext == ".hxx") return base + "-x c++-header " + file;
    if (ext == ".cpp" || ext == ".cc" || ext == ".cxx") return base + file;
    return "NODATA:not-cpp:" + file;
}

std::string sanitize_id(std::string s) {
    for (char& c : s) {
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_' || c == '.')) {
            c = '-';
        }
    }
    return s;
}

std::string make_goal_id(const PlanGap& gap) {
    const std::string base = gap.req_id.empty() ? gap.id : gap.req_id;
    return "goal:r38-" + gap.plan + "-" + sanitize_id(base);
}

std::string make_statement(const PlanGap& gap) {
    std::string out = "Close " + gap.req_id + " in plan " + gap.plan;
    if (!gap.title.empty()) out += ": " + gap.title;
    return out;
}

std::string sanitize_tsv(std::string s) {
    for (char& c : s) {
        if (c == '\t' || c == '\n' || c == '\r') c = ' ';
    }
    return s;
}

std::string target_signature(const std::string& file, const std::string& symbol) {
    if (file.empty()) return {};
    const bool nodata_symbol = symbol.rfind("NODATA", 0) == 0;
    return file + kFieldSep + (nodata_symbol ? std::string{} : symbol);
}

std::vector<std::string> split_tabs(const std::string& line) {
    std::vector<std::string> out;
    std::string cur;
    for (const char c : line) {
        if (c == '\t') {
            out.push_back(cur);
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    out.push_back(cur);
    return out;
}

} // namespace

bool is_transient_scratch_path(const std::string& path) {
    if (path.empty()) return false;
    const fs::path normalized = fs::path(path).lexically_normal();
    for (const fs::path& part : normalized) {
        const std::string s = part.string();
        if (s == ".cyber" || s == ".git") return true;
        if (s == "mut_work" || s == "mutation_work" || s == "p4_scratch" ||
            s == "decomp_scratch" || s == "rollback") {
            return true;
        }
    }
    return false;
}

bool parse_completion_register(const std::string& path, std::vector<PlanGap>* out,
                               std::string* err) {
    if (out == nullptr) {
        set_err(err, "NODATA:null-output");
        return false;
    }
    std::ifstream in(path);
    if (!in) {
        set_err(err, "NODATA:register-unreadable:" + path);
        return false;
    }
    std::vector<PlanGap> parsed;
    bool in_register = false;
    std::string plan;
    std::string line;
    std::size_t lineno = 0;
    while (std::getline(in, line)) {
        ++lineno;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::string header_plan;
        if (parse_plan_header(line, &header_plan)) {
            in_register = true;
            plan = header_plan;
            continue;
        }
        if (line.rfind("## ", 0) == 0) {
            in_register = false;
            continue;
        }
        if (!in_register) continue;
        if (line.empty() || line.front() != '|') continue;
        const std::vector<std::string> cells = split_cells(line);
        if (cells.empty()) continue;
        if (cells[0] == "ID" && cells.size() >= 2 && cells[1] == "Class") continue;
        if (is_separator_row(cells)) continue;
        const std::string malformed =
            "NODATA:malformed-row:" + std::to_string(lineno) + ":" + trim(line);
        if (cells.size() != 4) {
            set_err(err, malformed);
            return false;
        }
        std::string status;
        if (!map_status(cells[1], &status)) {
            set_err(err, malformed);
            return false;
        }
        if (cells[0].empty()) {
            set_err(err, malformed);
            return false;
        }
        PlanGap gap;
        gap.plan = plan;
        gap.req_id = cells[0];
        gap.id = "R38:" + plan + ":" + cells[0];
        gap.title = cells[3];
        gap.status = status;
        gap.evidence = cells[2];
        gap.target_file = target_file_from_evidence(cells[2]);
        gap.target_symbol.clear();
        gap.severity = severity_for(status);
        parsed.push_back(std::move(gap));
    }
    *out = std::move(parsed);
    if (err != nullptr) err->clear();
    return true;
}

std::vector<PlanGap> rank_gaps(const std::vector<PlanGap>& gaps,
                              const std::map<std::string, uint32_t>& touch_counts) {
    std::vector<PlanGap> ranked = gaps;
    std::sort(ranked.begin(), ranked.end(), [&touch_counts](const PlanGap& a, const PlanGap& b) {
        const int ra = status_rank(a.status);
        const int rb = status_rank(b.status);
        if (ra != rb) return ra < rb;
        const uint32_t pa = plan_number(a.plan);
        const uint32_t pb = plan_number(b.plan);
        if (pa != pb) return pa < pb;
        const uint32_t ta = touch_count(a, touch_counts);
        const uint32_t tb = touch_count(b, touch_counts);
        if (ta != tb) return ta > tb;
        if (a.id != b.id) return a.id < b.id;
        return a.req_id < b.req_id;
    });
    return ranked;
}

std::vector<GoalCandidate> to_goal_candidates(const std::vector<PlanGap>& gaps,
                                              std::size_t max_n) {
    const fs::path root = repo_root();
    const std::vector<std::string> tests = read_makefile_list(root, "TEST_BINS");
    const std::vector<std::string> bench_syms = read_makefile_list(root, "BENCH_SYMS");
    std::vector<GoalCandidate> out;
    for (const PlanGap& gap : gaps) {
        if (out.size() >= max_n) break;
        /* Transient scratch is never a goal: `.cyber` state and mutation work
         * dirs are rewritten by the harness while it runs. */
        if (is_transient_scratch_path(gap.target_file)) continue;
        GoalCandidate candidate;
        candidate.goal_id = make_goal_id(gap);
        candidate.statement = make_statement(gap);
        candidate.master_plane = "NODATA:plane-unmapped";
        candidate.owning_plan = gap.plan;
        candidate.target_file = gap.target_file;
        candidate.target_symbol =
            gap.target_symbol.empty() ? "NODATA:no-symbol" : gap.target_symbol;
        candidate.source_gap = gap.id;

        std::string reason;
        if (gap.target_file.empty()) {
            reason = "NODATA:no-target";
        } else {
            const fs::path rel(gap.target_file);
            const fs::path normalized = rel.lexically_normal();
            std::error_code ec;
            if (rel.is_absolute()) {
                reason = "NODATA:target-outside-root";
            } else if (!normalized.empty() && *normalized.begin() == "..") {
                reason = "NODATA:target-outside-root";
            } else if (!fs::is_regular_file(root / rel, ec)) {
                if (fs::exists(root / rel, ec)) {
                    reason = "NODATA:target-not-file";
                } else {
                    reason = "NODATA:target-missing:" + gap.target_file;
                    /* A missing target is creatable: the pipeline seeds a
                     * scaffold instead of refusing an empty file. */
                    candidate.create_target = true;
                }
            }
        }
        if (!reason.empty()) {
            candidate.compile_cmd = reason;
            candidate.test_cmd = reason;
            candidate.bench_cmd = reason;
            out.push_back(std::move(candidate));
            continue;
        }

        candidate.compile_cmd = compile_command(gap.target_file);
        candidate.test_cmd = nearest_test(gap.target_file, tests);
        if (candidate.test_cmd.empty()) candidate.test_cmd = "NODATA:no-registered-test";
        const bool bench_registered =
            !gap.target_symbol.empty() &&
            std::find(bench_syms.begin(), bench_syms.end(), gap.target_symbol) != bench_syms.end();
        candidate.bench_cmd = bench_registered
                                  ? "build/bench_roofline --bench " + gap.target_symbol
                                  : "NODATA:no-registered-bench";
        out.push_back(std::move(candidate));
    }
    return out;
}

std::string to_tsv(const std::vector<GoalCandidate>& candidates) {
    std::string out;
    for (const GoalCandidate& c : candidates) {
        const std::string fields[9] = {c.goal_id,   c.master_plane, c.owning_plan,
                                      c.target_file, c.target_symbol, c.statement,
                                      c.compile_cmd, c.test_cmd,     c.bench_cmd};
        for (int i = 0; i < 9; ++i) {
            if (i != 0) out.push_back('\t');
            out += sanitize_tsv(fields[i]);
        }
        out.push_back('\n');
    }
    return out;
}

bool dedupe_goal_candidates(const std::vector<GoalCandidate>& in,
                            const std::string& existing_tsv_path,
                            std::vector<GoalCandidate>* out, std::string* err) {
    if (out == nullptr) {
        set_err(err, "NODATA:null-output");
        return false;
    }
    std::vector<std::string> seen_ids;
    std::vector<std::string> seen_signatures;
    auto seen = [](const std::vector<std::string>& v, const std::string& key) {
        return std::find(v.begin(), v.end(), key) != v.end();
    };

    std::error_code ec;
    if (!existing_tsv_path.empty() && fs::exists(existing_tsv_path, ec)) {
        std::ifstream in(existing_tsv_path);
        if (!in) {
            set_err(err, "NODATA:goals-tsv-unreadable:" + existing_tsv_path);
            return false;
        }
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty() || line.front() == '#') continue;
            const std::vector<std::string> cols = split_tabs(line);
            if (cols.empty() || cols[0].empty()) continue;
            seen_ids.push_back(cols[0]);
            if (cols.size() > 3 && !cols[3].empty()) {
                const std::string symbol = cols.size() > 4 ? cols[4] : std::string{};
                const std::string sig = target_signature(cols[3], symbol);
                if (!sig.empty()) seen_signatures.push_back(sig);
            }
        }
    }

    std::vector<GoalCandidate> kept;
    for (const GoalCandidate& candidate : in) {
        const std::string sig = target_signature(candidate.target_file, candidate.target_symbol);
        if (seen(seen_ids, candidate.goal_id) || (!sig.empty() && seen(seen_signatures, sig))) {
            continue;
        }
        seen_ids.push_back(candidate.goal_id);
        if (!sig.empty()) seen_signatures.push_back(sig);
        kept.push_back(candidate);
    }
    *out = std::move(kept);
    if (err != nullptr) err->clear();
    return true;
}

PlanGaps extract_gaps(const std::vector<ExtractedGap>& input,
                      const std::vector<std::string>& known_kinds) {
    std::set<std::string> known(known_kinds.begin(), known_kinds.end());

    PlanGaps report;
    report.gaps.reserve(input.size());
    for (const ExtractedGap& gap : input) {
        ExtractedGap normalized = gap;
        if (!known.contains(normalized.kind)) {
            normalized.kind = "NODATA:unknown-gap-kind:" + normalized.kind;
            ++report.nodata;
        }
        report.gaps.push_back(std::move(normalized));
    }

    // Total order: plan number, then raw plan id, then gap id, then kind. No
    // element is ever discarded, so equal input always yields this same
    // ordered vector.
    std::sort(report.gaps.begin(), report.gaps.end(),
              [](const ExtractedGap& a, const ExtractedGap& b) {
                  const uint32_t pa = plan_number(a.plan);
                  const uint32_t pb = plan_number(b.plan);
                  if (pa != pb) return pa < pb;
                  if (a.plan != b.plan) return a.plan < b.plan;
                  if (a.id != b.id) return a.id < b.id;
                  return a.kind < b.kind;
              });

    for (const ExtractedGap& gap : report.gaps) ++report.by_kind[gap.kind];
    report.total = report.gaps.size();
    return report;
}

} // namespace cyber::gaps
