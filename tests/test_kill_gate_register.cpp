#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include <unistd.h>

#include <cyber/core.hpp>

namespace fs = std::filesystem;

namespace {

int g_failed = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            std::cerr << "[FAIL] " << __func__ << ":" << __LINE__ << " - "     \
                      << (msg) << "\n";                                        \
            ++g_failed;                                                        \
            return false;                                                      \
        }                                                                      \
    } while (0)

fs::path find_root() {
    std::error_code ec;
    fs::path p = fs::current_path(ec);
    if (ec) return {};
    for (int i = 0; i < 6 && !p.empty(); ++i) {
        if (fs::exists(p / "verification" / "KILL-GATES.tsv", ec) &&
            fs::is_directory(p / "plans" / "plans", ec)) {
            return p;
        }
        fs::path parent = p.parent_path();
        if (parent == p) break;
        p = parent;
    }
    return {};
}

std::string read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return {};
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

std::vector<std::string> split_tabs(const std::string& line) {
    std::vector<std::string> out;
    std::size_t start = 0;
    while (true) {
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

bool starts_with(const std::string& s, const std::string& pre) {
    return s.size() >= pre.size() && s.compare(0, pre.size(), pre) == 0;
}

bool ends_with(const std::string& s, const std::string& suf) {
    return s.size() >= suf.size() &&
           s.compare(s.size() - suf.size(), suf.size(), suf) == 0;
}

int to_int(const std::string& s) {
    int v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return -1;
        v = v * 10 + (c - '0');
    }
    return v;
}

std::string pad2(int v) {
    std::string s = std::to_string(v);
    return s.size() == 1 ? "0" + s : s;
}

bool allowed_suffix_prefix(const std::string& id) {
    if (!starts_with(id, "KG-")) return false;
    const std::size_t p = id.find('-', 3);
    if (p == std::string::npos) return false;
    const std::string prefix = id.substr(0, p);
    if (prefix == "KG-03" || prefix == "KG-06" || prefix == "KG-07" ||
        prefix == "KG-09" || prefix == "KG-47") {
        return true;
    }
    const int n = to_int(prefix.substr(3));
    return n >= 31 && n <= 44;
}

void collect_matches(const std::string& text, const std::string& pattern,
                     std::vector<std::string>& out) {
    const std::regex re(pattern);
    for (std::sregex_iterator it(text.begin(), text.end(), re), end; it != end; ++it) {
        out.push_back(it->str());
    }
}

std::set<std::string> extract_plan_ids(const fs::path& root) {
    std::string corpus;
    std::vector<fs::path> docs;
    std::error_code ec;
    const fs::path plans = root / "plans";
    for (const auto& entry : fs::directory_iterator(plans, ec)) {
        if (!entry.is_regular_file()) continue;
        const std::string name = entry.path().filename().string();
        if (starts_with(name, "MASTER-") && ends_with(name, ".md")) {
            docs.push_back(entry.path());
        }
    }
    const fs::path numbered = plans / "plans";
    for (const auto& entry : fs::directory_iterator(numbered, ec)) {
        if (!entry.is_regular_file()) continue;
        if (ends_with(entry.path().filename().string(), ".md")) {
            docs.push_back(entry.path());
        }
    }
    std::sort(docs.begin(), docs.end());
    for (const auto& doc : docs) {
        std::string text = read_file(doc);
        std::string canon;
        canon.reserve(text.size());
        const std::string alias = "A17-KG-";
        for (std::size_t i = 0; i < text.size();) {
            if (text.compare(i, alias.size(), alias) == 0) {
                canon += "KG-A17-";
                i += alias.size();
            } else {
                canon.push_back(text[i++]);
            }
        }
        corpus += canon;
        corpus.push_back('\n');
    }

    std::set<std::string> ids;
    std::vector<std::string> matches;

    // KG-[0-9]{2}(-[A-Za-z0-9]+)* (suffix gates)
    collect_matches(corpus, "KG-[0-9]{2}(-[A-Za-z0-9]+)*", matches);
    for (const auto& id : matches) {
        if (id == "KG-03-R2") continue;
        if (std::count(id.begin(), id.end(), '-') < 2) continue;
        if (!allowed_suffix_prefix(id)) continue;
        ids.insert(id);
    }
    matches.clear();

    // Bare globals KG-01..26.
    collect_matches(corpus, "KG-[0-9]{2}", matches);
    for (const auto& id : matches) {
        const int n = to_int(id.substr(3));
        if (n >= 1 && n <= 26) ids.insert(id);
    }
    matches.clear();

    // Explicit suffix forms.
    collect_matches(corpus, "KG-[0-9]{2}-(R2-[0-9]+|[0-9]+|[A-Z][A-Za-z0-9]*)", matches);
    for (const auto& id : matches) {
        if (id == "KG-03-R2") continue;
        ids.insert(id);
    }
    matches.clear();

    // Plan-local KG-A* gates.
    collect_matches(corpus, "KG-A[0-9]{2}-[A-Za-z0-9]+", matches);
    for (const auto& id : matches) {
        if (id == "KG-A17-nn") continue;
        ids.insert(id);
    }
    matches.clear();

    // Plan 46 KG_CC_* gates and Plan 08 named KG_* gates.
    collect_matches(corpus, "KG_CC_[0-9]+", matches);
    for (const auto& id : matches) ids.insert(id);
    matches.clear();
    collect_matches(corpus, "KG_(PROVENANCE_TAMPER|CAPABILITY_AMPLIFY|RIGHTS_RANK_LEAK)", matches);
    for (const auto& id : matches) ids.insert(id);
    matches.clear();

    // EXP-xx, EXP-25-xx, EXP-44-A..H.
    collect_matches(corpus, "EXP-[0-9]{2}(-[0-9]{2}|-[A-H])?", matches);
    for (const auto& id : matches) {
        if (std::count(id.begin(), id.end(), '-') == 1) {
            const int n = to_int(id.substr(4));
            if (n < 1 || n > 39) continue;
        }
        ids.insert(id);
    }
    matches.clear();
    collect_matches(corpus, "EXP-25-[0-9]{2}", matches);
    for (const auto& id : matches) ids.insert(id);
    matches.clear();
    collect_matches(corpus, "EXP-44-[A-H]", matches);
    for (const auto& id : matches) ids.insert(id);
    matches.clear();

    // KG-01..29 ranges.
    for (const std::string pat : {"KG-0[1-9]\\.\\.(KG-)?([0-9]{1,2})",
                                  "KG-1[0-9]\\.\\.(KG-)?([0-9]{1,2})",
                                  "KG-2[0-6]\\.\\.(KG-)?([0-9]{1,2})"}) {
        collect_matches(corpus, pat, matches);
        for (const auto& r : matches) {
            const auto pos = r.find("..");
            if (pos == std::string::npos) continue;
            const int a = to_int(r.substr(3, pos - 3));
            std::string rhs = r.substr(pos + 2);
            if (starts_with(rhs, "KG-")) rhs = rhs.substr(3);
            const int b = to_int(rhs);
            if (a < 0 || b < a) continue;
            for (int i = a; i <= b; ++i) ids.insert("KG-" + pad2(i));
        }
        matches.clear();
    }

    // KG-<plan>-<n>..<m> / KG-<plan>-<n>..KG-<plan>-<m>.
    collect_matches(corpus, "KG-[0-9]{2}-[0-9]+\\.\\.(KG-[0-9]{2}-)?[0-9]+(-[0-9]+)?", matches);
    for (const auto& r : matches) {
        const auto pos = r.find("..");
        if (pos == std::string::npos) continue;
        const std::string left = r.substr(0, pos);
        const std::string right = r.substr(pos + 2);
        const auto lp = left.find_last_of('-');
        if (lp == std::string::npos) continue;
        const std::string prefix = left.substr(0, lp);
        const int a = to_int(left.substr(lp + 1));
        int b = -1;
        if (starts_with(right, "KG-")) {
            const auto rp = right.find_last_of('-');
            if (rp == std::string::npos) continue;
            if (right.substr(0, rp) != prefix) continue;
            b = to_int(right.substr(rp + 1));
        } else if (right.find('-') != std::string::npos) {
            continue;
        } else {
            b = to_int(right);
        }
        if (a < 0 || b < a) continue;
        for (int i = a; i <= b; ++i) {
            ids.insert(prefix + "-" + std::to_string(i));
        }
    }
    matches.clear();

    // KG-A<plan>-<n>..<m>.
    collect_matches(corpus, "KG-A[0-9]{2}-[0-9]+\\.\\.(KG-A[0-9]{2}-)?[0-9]+", matches);
    for (const auto& r : matches) {
        const auto pos = r.find("..");
        if (pos == std::string::npos) continue;
        const std::string left = r.substr(0, pos);
        const std::string right = r.substr(pos + 2);
        const auto lp = left.find_last_of('-');
        if (lp == std::string::npos) continue;
        const std::string prefix = left.substr(0, lp);
        const std::string as = left.substr(lp + 1);
        const int a = to_int(as);
        int b = -1;
        if (starts_with(right, "KG-")) {
            const auto rp = right.find_last_of('-');
            if (rp == std::string::npos) continue;
            if (right.substr(0, rp) != prefix) continue;
            b = to_int(right.substr(rp + 1));
        } else {
            b = to_int(right);
        }
        if (a < 0 || b < a) continue;
        const bool pad = as.size() == 2 && as[0] == '0';
        for (int i = a; i <= b; ++i) {
            ids.insert(prefix + "-" + (pad ? pad2(i) : std::to_string(i)));
        }
    }
    matches.clear();

    // Letter ranges KG-A15-A..H and KG-06-A..F.
    for (const auto& spec : {std::pair<std::string, std::string>{"KG-A15-", "KG-A15-[A-H]\\.\\.[A-H]"},
                             std::pair<std::string, std::string>{"KG-06-", "KG-06-[A-F]\\.\\.[A-F]"}}) {
        collect_matches(corpus, spec.second, matches);
        for (const auto& r : matches) {
            const auto pos = r.find("..");
            if (pos == std::string::npos) continue;
            const std::string left = r.substr(0, pos);
            const char a = left.back();
            const char b = r.back();
            if (a < 'A' || a > 'Z' || b < a || b > 'Z') continue;
            for (char c = a; c <= b; ++c) {
                ids.insert(spec.first + std::string(1, c));
            }
        }
        matches.clear();
    }

    // EXP-xx..yy ranges.
    collect_matches(corpus, "EXP-[0-9]{2}\\.\\.(EXP-)?[0-9]{2}", matches);
    for (const auto& r : matches) {
        const auto pos = r.find("..");
        if (pos == std::string::npos) continue;
        const int a = to_int(r.substr(4, pos - 4));
        std::string rhs = r.substr(pos + 2);
        if (starts_with(rhs, "EXP-")) rhs = rhs.substr(4);
        const int b = to_int(rhs);
        if (a < 0 || b < a) continue;
        for (int i = a; i <= b; ++i) ids.insert("EXP-" + pad2(i));
    }
    return ids;
}

struct Row {
    std::string id;
    std::string source;
    std::string owner;
    std::string probe;
    std::string receipt;
    std::string status;
    int line = 0;
};

bool source_plan_exists(const fs::path& root, const std::string& source) {
    std::error_code ec;
    const fs::path dir = root / "plans" / (source == "MASTER" ? "" : "plans");
    if (!fs::is_directory(dir, ec)) return false;
    for (const auto& entry : fs::directory_iterator(dir, ec)) {
        if (!entry.is_regular_file()) continue;
        const std::string name = entry.path().filename().string();
        if (source == "MASTER") {
            if (starts_with(name, "MASTER-") && ends_with(name, ".md")) return true;
        } else if (starts_with(name, source + "-") && ends_with(name, ".md")) {
            return true;
        }
    }
    return false;
}

bool real_probe_path(const fs::path& root, const std::string& probe) {
    if (probe.empty() || probe == "-") return false;
    std::error_code ec;
    const fs::path p = root / probe;
    if (!fs::is_regular_file(p, ec)) return false;
    static const std::regex cpp_re("^tests/[A-Za-z0-9_.+-]+\\.(cpp|c)$");
    static const std::regex sh_re("^scripts/verify/[A-Za-z0-9_.+-]+\\.sh$");
    static const std::regex bin_re("^build/test_[A-Za-z0-9_.+-]+$");
    if (std::regex_match(probe, cpp_re) || std::regex_match(probe, sh_re)) return true;
    if (std::regex_match(probe, bin_re)) return ::access(p.c_str(), X_OK) == 0;
    return false;
}

// A RUNNABLE row is only honest when its receipt is sealed and binds the
// probe by path and SHA-256; the register checks below mirror
// scripts/verify/kill_gate_check.sh so the C++ census cannot be weaker.
bool receipt_sealed(const std::string& receipt_text) {
    static const std::regex sealed_re(
        "\"payload_sha256\"[ \t]*:[ \t]*\"[0-9a-f]{64}\"");
    return std::regex_search(receipt_text, sealed_re);
}

bool receipt_binds_probe(const std::string& receipt_text,
                         const std::string& probe,
                         const std::string& probe_sha) {
    if (probe.empty() || probe == "-" || probe_sha.size() != 64) return false;
    return receipt_text.find(probe) != std::string::npos &&
           receipt_text.find(probe_sha) != std::string::npos;
}

bool test_register_parse_and_status(std::map<std::string, Row>& rows,
                                    std::set<std::string>& seen, const fs::path& root) {
    std::ifstream in(root / "verification" / "KILL-GATES.tsv");
    CHECK(in.is_open(), "verification/KILL-GATES.tsv opens");
    std::string line;
    int lineno = 0;
    bool header = false;
    std::string prev_id;
    while (std::getline(in, line)) {
        ++lineno;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        if (!header) {
            CHECK(line == "id\tsource_plan\towner\tprobe_binary_or_script\treceipt_path\tstatus",
                  "TSV header matches canonical 6-column schema");
            header = true;
            continue;
        }
        const auto cols = split_tabs(line);
        CHECK(cols.size() == 6, "every row has exactly 6 tab-separated columns");
        Row r{cols[0], cols[1], cols[2], cols[3], cols[4], cols[5], lineno};
        CHECK(!r.id.empty(), "id non-empty");
        CHECK(r.id.rfind("KG-", 0) == 0 || r.id.rfind("KG_", 0) == 0 ||
                  r.id.rfind("EXP-", 0) == 0,
              "id has KG/EXP prefix");
        CHECK(!rows.count(r.id), "no duplicate id");
        CHECK(prev_id.empty() || prev_id < r.id, "rows sorted strictly by id");
        prev_id = r.id;
        CHECK(source_plan_exists(root, r.source), "source_plan resolves to a plan file");
        static const std::regex owner_re("^P[0-9]{2}(, P[0-9]{2})*$");
        CHECK(std::regex_match(r.owner, owner_re), "owner is Pnn list");
        CHECK(!r.probe.empty() && !r.receipt.empty(), "probe/receipt fields present");

        std::error_code ec;
        if (r.probe != "-") {
            CHECK(fs::exists(root / r.probe, ec), "non-dash probe path exists");
        }
        if (r.receipt != "-") {
            CHECK(fs::is_regular_file(root / r.receipt, ec), "non-dash receipt path exists");
        }
        if (r.status == "RUNNABLE") {
            CHECK(real_probe_path(root, r.probe),
                  "RUNNABLE row names an existing tests/scripts/build probe");
            CHECK(r.receipt != "-" && fs::is_regular_file(root / r.receipt, ec),
                  "RUNNABLE row names an existing SHA-bound receipt");
        } else if (r.status == "DECLARED") {
            // Declared-only rows are allowed to carry no probe/receipt.
        } else if (starts_with(r.status, "NODATA:")) {
            CHECK(r.status.size() > 7, "NODATA status carries a non-empty reason");
        } else {
            CHECK(false, "status is RUNNABLE, DECLARED, or NODATA:<reason>");
        }
        rows[r.id] = r;
        seen.insert(r.id);
    }
    CHECK(header, "header present");
    CHECK(!rows.empty(), "register has at least one row");
    return true;
}

bool test_plan_coverage(const fs::path& root, const std::map<std::string, Row>& rows,
                        const std::set<std::string>& seen) {
    const std::set<std::string> expected = extract_plan_ids(root);
    CHECK(!expected.empty(), "plan extraction found KG/EXP ids");
    std::vector<std::string> missing;
    for (const auto& id : expected) {
        if (!seen.count(id)) missing.push_back(id);
    }
    for (const auto& id : missing) {
        std::cerr << "  missing from register: " << id << "\n";
    }
    CHECK(missing.empty(), "every KG/EXP id extracted from plans is in the TSV");
    std::vector<std::string> extra;
    for (const auto& id : seen) {
        if (!expected.count(id)) extra.push_back(id);
    }
    for (const auto& id : extra) {
        std::cerr << "  stale in register: " << id << "\n";
    }
    CHECK(extra.empty(), "every TSV id is present in the extracted plan corpus");
    (void)rows;
    return true;
}

bool test_determinism_and_no_fabricated_runnable(
    const fs::path& root, const std::map<std::string, Row>& rows) {
    std::map<std::string, Row> rows2;
    std::set<std::string> seen2;
    std::ifstream in(root / "verification" / "KILL-GATES.tsv");
    CHECK(in.is_open(), "re-open TSV for determinism check");
    std::string line;
    bool header = false;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        if (!header) { header = true; continue; }
        const auto cols = split_tabs(line);
        CHECK(cols.size() == 6, "second parse has 6 columns");
        rows2[cols[0]] = Row{cols[0], cols[1], cols[2], cols[3], cols[4], cols[5], 0};
        seen2.insert(cols[0]);
    }
    CHECK(rows2.size() == rows.size(), "re-parse row count matches");
    for (const auto& kv : rows) {
        const auto it = rows2.find(kv.first);
        CHECK(it != rows2.end(), "re-parse contains every id");
        CHECK(it->second.status == kv.second.status &&
                  it->second.probe == kv.second.probe &&
                  it->second.receipt == kv.second.receipt,
              "re-parse is byte-stable per row");
        if (it->second.status == "RUNNABLE") {
            CHECK(real_probe_path(root, it->second.probe),
                  "no fabricated RUNNABLE row lacks a real probe");
        }
    }
    return true;
}

bool test_runnable_receipts_sealed_and_bound(
    const fs::path& root, const std::map<std::string, Row>& rows) {
    int runnable = 0;
    std::string first_receipt;
    std::string first_probe;
    std::string first_sha;
    for (const auto& kv : rows) {
        const Row& r = kv.second;
        if (r.status != "RUNNABLE") continue;
        ++runnable;
        const std::string receipt = read_file(root / r.receipt);
        CHECK(!receipt.empty(), "RUNNABLE receipt is readable");
        CHECK(receipt_sealed(receipt),
              "RUNNABLE receipt carries a 64-hex payload_sha256 seal");
        const std::string probe_text = read_file(root / r.probe);
        CHECK(!probe_text.empty(), "RUNNABLE probe source is readable");
        const std::string sha = cyber::core::sha256_hex(probe_text);
        CHECK(receipt_binds_probe(receipt, r.probe, sha),
              "RUNNABLE receipt names the probe path and its SHA-256");
        if (first_receipt.empty()) {
            first_receipt = receipt;
            first_probe = r.probe;
            first_sha = sha;
        }
    }
    CHECK(runnable > 0, "register has at least one RUNNABLE row to bind");

    // Two-sided: the predicates must accept the real receipt and reject
    // tampered ones, otherwise a fabricated binding would pass silently.
    CHECK(receipt_sealed(first_receipt), "positive control: real receipt sealed");
    CHECK(receipt_binds_probe(first_receipt, first_probe, first_sha),
          "positive control: real receipt binds its probe");
    std::string bad_sha = first_sha;
    bad_sha[0] = bad_sha[0] == '0' ? '1' : '0';
    CHECK(!receipt_binds_probe(first_receipt, first_probe, bad_sha),
          "tampered probe SHA-256 is rejected");
    CHECK(!receipt_binds_probe(first_receipt, first_probe + ".missing", first_sha),
          "tampered probe path is rejected");
    std::string unsealed = first_receipt;
    const std::string key = "payload_sha256";
    std::size_t pos = unsealed.find(key);
    CHECK(pos != std::string::npos, "positive control: seal key present");
    while (pos != std::string::npos) {
        unsealed.replace(pos, key.size(), "payload_sha256_x");
        pos = unsealed.find(key, pos + key.size() + 2);
    }
    CHECK(!receipt_sealed(unsealed), "tampered seal key is rejected");
    return true;
}

}  // namespace

int main() {
    const fs::path root = find_root();
    if (root.empty()) {
        std::cerr << "[FAIL] repository root not found (need verification/KILL-GATES.tsv "
                     "and plans/plans)\n";
        return 1;
    }
    std::cout << "root=" << root.string() << "\n";

    std::map<std::string, Row> rows;
    std::set<std::string> seen;
    if (!test_register_parse_and_status(rows, seen, root)) return 1;
    std::cout << "[PASS] tsv_parse rows=" << rows.size() << "\n";

    if (!test_plan_coverage(root, rows, seen)) return 1;
    std::cout << "[PASS] plan_coverage\n";

    if (!test_determinism_and_no_fabricated_runnable(root, rows)) return 1;
    std::cout << "[PASS] determinism_and_no_fabricated_runnable\n";

    if (!test_runnable_receipts_sealed_and_bound(root, rows)) return 1;
    std::cout << "[PASS] runnable_receipts_sealed_and_bound\n";

    std::size_t runnable = 0, declared = 0, nodata = 0;
    for (const auto& kv : rows) {
        if (kv.second.status == "RUNNABLE") ++runnable;
        else if (kv.second.status == "DECLARED") ++declared;
        else if (starts_with(kv.second.status, "NODATA:")) ++nodata;
    }
    std::cout << "[PASS] kill_gate_register rows=" << rows.size()
              << " runnable=" << runnable << " declared=" << declared
              << " nodata=" << nodata << "\n";
    return g_failed == 0 ? 0 : 1;
}
