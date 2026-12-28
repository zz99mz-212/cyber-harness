/*
 * U32 · Formal Contract-to-CutWire Auto-Synthesizer (Plan 31 Wave 8, L5).
 *
 * audit_req_to_cutwire_coverage() is the merge gate: every `REQ-*` declared in
 * `plans/` or `include/cyber/contracts.hpp` must be registered in the compiled
 * cut-wire authority, otherwise it is reported as `RED:uncovered-req:<id>`.
 *
 * Coverage authority: `include/cyber/contracts.hpp` is the single registration
 * file (VER-09), so a requirement is covered when its exact id appears in that
 * header or in any field of a registered `CutwireContract`.  The audit never
 * promotes a requirement just because a plan text mentions a `CW_*` id: the
 * registry is the authority, not prose.
 *
 * Absence is typed (Law 3): a missing `plans/` directory, an unreadable header
 * or an oversized file lands in `CoverageAudit::nodata`; it is never treated as
 * "nothing declared" and never as a pass.
 */

#include "cyber/cutwire_synth.hpp"

#include "cyber/contracts.hpp"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <iterator>
#include <set>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace cyber::metrology {

namespace {

namespace fs = std::filesystem;

constexpr uintmax_t kMaxScannedFileBytes = 8ull * 1024ull * 1024ull; // 8 MiB

bool is_id_char(char ch) {
    const unsigned char u = static_cast<unsigned char>(ch);
    return std::isalnum(u) != 0 || ch == '_' || ch == '-';
}

bool has_alnum(std::string_view text) {
    for (const char ch : text) {
        if (std::isalnum(static_cast<unsigned char>(ch)) != 0) return true;
    }
    return false;
}

bool starts_with(std::string_view text, std::string_view prefix) {
    return text.size() >= prefix.size() && text.compare(0, prefix.size(), prefix) == 0;
}

std::string_view trim(std::string_view text) {
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.front())) != 0) {
        text.remove_prefix(1);
    }
    while (!text.empty() && std::isspace(static_cast<unsigned char>(text.back())) != 0) {
        text.remove_suffix(1);
    }
    return text;
}

/* Token-boundary scan for a `PREFIX`-introduced id.  The previous character
 * must not be an id character so `MY_REQ-31-01` never yields `REQ-31-01`. */
std::set<std::string> extract_ids(std::string_view text, std::string_view prefix) {
    std::set<std::string> ids;
    size_t pos = 0;
    while ((pos = text.find(prefix, pos)) != std::string_view::npos) {
        if (pos > 0 && is_id_char(text[pos - 1])) {
            pos += prefix.size();
            continue;
        }
        size_t end = pos + prefix.size();
        while (end < text.size() && is_id_char(text[end])) ++end;
        size_t trimmed_end = end;
        while (trimmed_end > pos + prefix.size() && text[trimmed_end - 1] == '-') --trimmed_end;
        const std::string_view candidate = text.substr(pos, trimmed_end - pos);
        if (candidate.size() > prefix.size() &&
            has_alnum(candidate.substr(prefix.size()))) {
            ids.emplace(candidate);
        }
        pos = end > pos ? end : pos + prefix.size();
    }
    return ids;
}

bool read_text_file(const fs::path& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return true;
}

bool is_scannable_plan_file(const fs::path& path) {
    const std::string ext = path.extension().string();
    return ext == ".md" || ext == ".txt" || ext == ".tla" || ext == ".json" ||
           ext == ".yaml" || ext == ".yml" || ext == ".hpp" || ext == ".h" ||
           ext == ".cpp";
}

/* Concatenates every scannable plan document in a deterministic path order.
 * Typed absences are appended to `nodata`, never silently dropped. */
void collect_plan_text(const fs::path& plans_dir, std::string& out,
                       std::vector<std::string>& nodata) {
    std::error_code ec;
    if (!fs::is_directory(plans_dir, ec) || ec) {
        nodata.push_back("NODATA:plans-dir-missing:" + plans_dir.string());
        return;
    }

    std::vector<fs::path> files;
    fs::recursive_directory_iterator it(plans_dir, fs::directory_options::skip_permission_denied,
                                       ec);
    const fs::recursive_directory_iterator end;
    for (; !ec && it != end; it.increment(ec)) {
        const fs::path path = it->path();
        std::error_code entry_ec;
        if (it->is_directory(entry_ec)) {
            if (path.filename() == ".git" || path.filename() == "build") {
                it.disable_recursion_pending();
            }
            continue;
        }
        if (!it->is_regular_file(entry_ec) || entry_ec) continue;
        if (!is_scannable_plan_file(path)) continue;
        files.push_back(path);
    }
    if (ec) nodata.push_back("NODATA:plans-scan-error:" + ec.message());

    std::sort(files.begin(), files.end());
    for (const fs::path& path : files) {
        std::error_code size_ec;
        const uintmax_t size = fs::file_size(path, size_ec);
        if (!size_ec && size > kMaxScannedFileBytes) {
            nodata.push_back("NODATA:plan-file-too-large:" + path.string());
            continue;
        }
        std::string body;
        if (!read_text_file(path, body)) {
            nodata.push_back("NODATA:plan-file-unreadable:" + path.string());
            continue;
        }
        out += body;
        out += '\n';
    }
}

std::string sanitize_id_component(std::string_view text) {
    std::string out;
    out.reserve(text.size());
    for (const char ch : text) {
        const unsigned char u = static_cast<unsigned char>(ch);
        if (std::isalnum(u) != 0 || ch == '_') {
            out.push_back(ch);
        } else if (ch == '-') {
            out.push_back('_');
        }
    }
    return out;
}

/* Escapes a value for a C++ string literal in the generated draft. */
std::string cpp_string_escape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (const char ch : text) {
        switch (ch) {
            case '\\': out += "\\\\"; break;
            case '"': out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default: out.push_back(ch); break;
        }
    }
    return out;
}

} // namespace

std::vector<std::string> extract_req_ids(std::string_view text) {
    const std::set<std::string> ids = extract_ids(text, "REQ-");
    return {ids.begin(), ids.end()};
}

std::vector<std::string> extract_cutwire_ids(std::string_view text) {
    const std::set<std::string> ids = extract_ids(text, "CW_");
    return {ids.begin(), ids.end()};
}

std::vector<std::string> CoverageAudit::red_tokens() const {
    std::vector<std::string> tokens;
    tokens.reserve(uncovered_reqs.size());
    for (const std::string& id : uncovered_reqs) {
        tokens.push_back("RED:uncovered-req:" + id);
    }
    return tokens;
}

CoverageAudit audit_req_to_cutwire_coverage(const std::filesystem::path& repo_root) {
    CoverageAudit audit;

    std::string plan_text;
    collect_plan_text(repo_root / "plans", plan_text, audit.nodata);

    std::string contracts_text;
    const fs::path contracts_header = repo_root / "include" / "cyber" / "contracts.hpp";
    if (!read_text_file(contracts_header, contracts_text)) {
        audit.nodata.push_back("NODATA:contracts-header-unreadable:" + contracts_header.string());
    }

    std::set<std::string> declared;
    for (const std::string& id : extract_req_ids(plan_text)) declared.insert(id);
    for (const std::string& id : extract_req_ids(contracts_text)) declared.insert(id);

    /* Registration authority: the contracts header itself plus every field of
     * the compiled CutwireContract registry. */
    std::set<std::string> covered;
    for (const std::string& id : extract_req_ids(contracts_text)) covered.insert(id);
    for (const CutwireContract& contract : kPlan30Cutwires) {
        const std::string_view fields[] = {
            contract.id,           contract.owner_plane,    contract.owner_file,
            contract.red_token,    contract.fixture_path,   contract.canonical_probe,
            contract.owner_status, contract.probe_status,   contract.fixture_status,
        };
        for (const std::string_view field : fields) {
            for (const std::string& id : extract_req_ids(field)) covered.insert(id);
        }
    }

    audit.declared_reqs = static_cast<uint32_t>(declared.size());
    for (const std::string& id : declared) {
        if (covered.count(id) != 0) {
            ++audit.covered_by_cutwire;
        } else {
            audit.uncovered_reqs.push_back(id);
        }
    }
    return audit;
}

CutwireSpecDraft synthesize_cutwire_skeleton(std::string_view req_id,
                                            std::string_view contract_header) {
    CutwireSpecDraft draft;
    const std::string_view trimmed_req = trim(req_id);
    const std::string_view trimmed_header = trim(contract_header);
    const std::string header = trimmed_header.empty()
                                   ? std::string("include/cyber/contracts.hpp")
                                   : std::string(trimmed_header);

    const bool valid = starts_with(trimmed_req, "REQ-") && trimmed_req.size() > 4 &&
                       has_alnum(trimmed_req.substr(4));
    if (!valid) {
        draft.owner_plane = "NODATA:unparseable-req-id";
        draft.owner_file = header;
        draft.red_token = "NODATA:req-id-unparseable:" +
                          (trimmed_req.empty() ? std::string("<empty>") : std::string(trimmed_req));
        draft.canonical_probe = "NODATA:no-canonical-probe-without-a-req-id";
        draft.injection_hook = "NODATA:no-negative-control-without-a-req-id";
        draft.generated_test_cpp =
            "// NODATA: cannot synthesize a cut-wire for an unparseable req id.\n";
        return draft;
    }

    const std::string req(trimmed_req);
    std::string suffix = sanitize_id_component(trimmed_req.substr(4));
    if (suffix.empty()) suffix = "UNNAMED";

    draft.id = "CW_" + suffix;
    draft.owner_plane = "L5";
    draft.owner_file = "src/metrology/cutwire_synth.cpp";
    draft.red_token = "RED:uncovered-req:" + req;
    draft.canonical_probe =
        "grep -q '" + req + "' " + header + " && ./build/cyber contracts verify";
    draft.injection_hook = "remove the CutwireContract for " + req + " from " + header +
                           " and rerun audit_req_to_cutwire_coverage() -> expect " +
                           draft.red_token;

    const std::string escaped_req = cpp_string_escape(req);
    const std::string escaped_header = cpp_string_escape(header);
    draft.generated_test_cpp =
        "// Generated by cyber::metrology::synthesize_cutwire_skeleton (deterministic).\n"
        "// req: " + req + "  registration: " + header + "\n"
        "// Negative control: unregister the contract and this test must print the red token.\n"
        "#include \"cyber/cutwire_synth.hpp\"\n"
        "\n"
        "#include <cstdio>\n"
        "#include <string>\n"
        "\n"
        "int main() {\n"
        "    const std::string req = \"" + escaped_req + "\";\n"
        "    const std::string header = \"" + escaped_header + "\";\n"
        "    const auto audit = cyber::metrology::audit_req_to_cutwire_coverage(\".\");\n"
        "    for (const std::string& id : audit.uncovered_reqs) {\n"
        "        if (id == req) {\n"
        "            std::printf(\"RED:uncovered-req:%s (not registered in %s)\\n\", id.c_str(),\n"
        "                        header.c_str());\n"
        "            return 1;\n"
        "        }\n"
        "    }\n"
        "    std::printf(\"PASS:%s-covered\\n\", req.c_str());\n"
        "    return 0;\n"
        "}\n";
    return draft;
}

} // namespace cyber::metrology
