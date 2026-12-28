// tests/test_doc_synthesis.cpp - Plan 30 (CW_30_36), W11 doc_synthesis pack.
//
// Three groups over a real on-disk SQLite primary vault:
//   1. Primary vault: SHA-256 locus index, exact verbatim lookup, ingest after
//      lock refused (NODATA:vault-locked), FTS5 search or typed NODATA.
//   2. Verbatim judge: the clean graph passes; an altered verse word, an
//      invented statute anchor and a bare reference-number list each go RED;
//      calibrate_judge catches 3/3 planted defects (U02 verifier power).
//   3. DOC4: a 3-section manifest synthesizes a .docx through the full
//      DOC0->DOC1->DOC3->DOC4 path; the ZIP has a PK\x03\x04 local header and
//      an intact central directory, every part inflates with a matching CRC,
//      [Content_Types].xml and word/document.xml are well-formed XML, the
//      receipt binds the .docx SHA-256 to every cited source SHA-256, and two
//      runs over identical input are byte-identical.
//
// Build: make BUILD_DIR=build/dw11 build/dw11/test_doc_synthesis

#include "cyber/core.hpp"
#include "cyber/doc_synthesis.hpp"

#include "harness_bin.hpp"

#include "scratch_root.hpp"

#include <zlib.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

namespace {

namespace fs = std::filesystem;

using cyber::doc::Citation;
using cyber::doc::ClaimGraph;
using cyber::doc::ClaimNode;
using cyber::doc::DocManifest;
using cyber::doc::DocSynthesisPack;
using cyber::doc::DocxReceipt;
using cyber::doc::JudgeReport;
using cyber::doc::JudgeStatus;
using cyber::doc::PrimaryVault;
using cyber::doc::SynthesisResult;
using cyber::doc::VaultRow;

int g_passed = 0;
int g_failed = 0;

void check(bool cond, const std::string& what) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << what << "\n";
    }
}

const fs::path& scratch_root() {
    static const test_support::ScratchRoot root;
    return root.path();
}

std::string read_file(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

bool write_file(const fs::path& path, const std::string& data) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
    return static_cast<bool>(out);
}

std::string trim_copy(std::string s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && std::isspace(static_cast<unsigned char>(s[b])) != 0) ++b;
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1])) != 0) --e;
    return s.substr(b, e - b);
}

bool has_finding(const JudgeReport& report, const std::string& code) {
    for (const auto& finding : report.findings) {
        if (finding.code == code) return true;
    }
    return false;
}

std::string finding_detail(const JudgeReport& report, const std::string& code) {
    for (const auto& finding : report.findings) {
        if (finding.code == code) return finding.detail;
    }
    return std::string();
}

// Quoted spans, in document order (simple split: text between balanced '"').
std::vector<std::string> quoted_spans(const std::string& text) {
    std::vector<std::string> out;
    size_t open = std::string::npos;
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] != '"') continue;
        if (open == std::string::npos) {
            open = i;
        } else {
            out.push_back(text.substr(open + 1, i - open - 1));
            open = std::string::npos;
        }
    }
    return out;
}

// Runs a shell command, captures stdout+stderr, returns the exit code.
int run_capture(const std::string& command, std::string* output) {
    output->clear();
    FILE* pipe = popen((command + " 2>&1").c_str(), "r");
    if (pipe == nullptr) return -1;
    char buf[4096];
    while (std::fgets(buf, sizeof(buf), pipe) != nullptr) *output += buf;
    const int status = pclose(pipe);
    if (status == -1) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

std::string shell_quote(const std::string& in) {
    std::string out = "'";
    for (const char c : in) {
        if (c == '\'') out += "'\\''";
        else out.push_back(c);
    }
    out += "'";
    return out;
}

// ---------------------------------------------------------------- fixture --

const char* kJohn316 =
    "For God so loved the world, that he gave his only begotten Son, that whosoever believeth "
    "in him should not perish, but have everlasting life.";
const char* kGen11 = "In the beginning God created the heaven and the earth.";
const char* kPs231 = "The LORD is my shepherd; I shall not want.";
const char* kAmend1 =
    "Congress shall make no law respecting an establishment of religion, or prohibiting the free "
    "exercise thereof; or abridging the freedom of speech, or of the press; or the right of the "
    "people peaceably to assemble, and to petition the Government for a redress of grievances.";
const char* kArt18 =
    "The Congress shall have Power To lay and collect Taxes, Duties, Imposts and Excises, to pay "
    "the Debts and provide for the common Defence and general Welfare of the United States; but "
    "all Duties, Imposts and Excises shall be uniform throughout the United States;";

std::vector<VaultRow> make_fixture() {
    return {
        {"kjv", "John 3:16", kJohn316, ""},
        {"kjv", "Genesis 1:1", kGen11, ""},
        {"kjv", "Psalm 23:1", kPs231, ""},
        {"statute", "US Const. amend. I", kAmend1, ""},
        {"statute", "US Const. Art. I Sec. 8", kArt18, ""},
        /* Deliberately carries every XML metacharacter the emitter must
         * escape: <, >, &, ', and (via the quotation) ". */
        {"math", "Rule 1", "A < B & C > D it's", ""},
    };
}

std::string expected_sha(const std::vector<VaultRow>& rows, const std::string& corpus_locus) {
    for (const VaultRow& row : rows) {
        if (row.corpus_id + ":" + row.locus_key == corpus_locus) {
            return cyber::core::sha256_hex(row.verbatim_text);
        }
    }
    return std::string();
}

// -------------------------------------------------------------- zip reader --

uint16_t rd16(const std::string& bytes, size_t at) {
    return static_cast<uint16_t>(static_cast<uint8_t>(bytes[at]) |
                                 (static_cast<uint16_t>(static_cast<uint8_t>(bytes[at + 1])) << 8));
}

uint32_t rd32(const std::string& bytes, size_t at) {
    return static_cast<uint32_t>(static_cast<uint8_t>(bytes[at])) |
           (static_cast<uint32_t>(static_cast<uint8_t>(bytes[at + 1])) << 8) |
           (static_cast<uint32_t>(static_cast<uint8_t>(bytes[at + 2])) << 16) |
           (static_cast<uint32_t>(static_cast<uint8_t>(bytes[at + 3])) << 24);
}

bool raw_inflate(const std::string& in, uint32_t expected, std::string* out) {
    if (expected == 0) return in.empty();
    z_stream strm{};
    if (inflateInit2(&strm, -MAX_WBITS) != Z_OK) return false;
    out->assign(expected, '\0');
    strm.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(in.data()));
    strm.avail_in = static_cast<uInt>(in.size());
    strm.next_out = reinterpret_cast<Bytef*>(out->data());
    strm.avail_out = static_cast<uInt>(expected);
    const int rc = inflate(&strm, Z_FINISH);
    const uLong produced = strm.total_out;
    inflateEnd(&strm);
    if (rc != Z_STREAM_END) return false;
    out->resize(produced);
    return true;
}

struct ZipEntry {
    std::string name;
    uint16_t    method = 0;
    uint32_t    crc = 0;
    uint32_t    compressed = 0;
    uint32_t    uncompressed = 0;
    uint32_t    local_offset = 0;
    std::string data; /* inflated payload */
};

// Parses the ZIP container from the EOCD backwards: central directory intact
// (offset + size ends exactly at the EOCD), every central entry resolves to a
// PK\x03\x04 local header with the same name, and every payload inflates to its
// declared size with a matching CRC-32.
bool read_zip(const std::string& blob, std::vector<ZipEntry>* out, std::string* why) {
    auto bad = [why](const std::string& reason) {
        *why = reason;
        return false;
    };
    if (blob.size() < 26) return bad("archive too short");
    if (blob.compare(0, 4, "PK\x03\x04") != 0) {
        return bad("no PK\\x03\\x04 local header at offset 0");
    }
    size_t eocd = std::string::npos;
    for (size_t i = blob.size() - 22 + 1; i-- > 0;) {
        if (rd32(blob, i) == 0x06054b50u) {
            eocd = i;
            break;
        }
    }
    if (eocd == std::string::npos) return bad("no end-of-central-directory record");
    const uint16_t entries = rd16(blob, eocd + 10);
    const uint32_t cd_size = rd32(blob, eocd + 12);
    const uint32_t cd_offset = rd32(blob, eocd + 16);
    const uint16_t comment_len = rd16(blob, eocd + 20);
    if (eocd + 22 + comment_len != blob.size()) return bad("EOCD is not at the end");
    if (static_cast<size_t>(cd_offset) + cd_size != eocd) {
        return bad("central directory does not end at the EOCD");
    }
    size_t at = cd_offset;
    for (uint16_t n = 0; n < entries; ++n) {
        if (at + 46 > blob.size()) return bad("central directory truncated");
        if (rd32(blob, at) != 0x02014b50u) return bad("bad central directory signature");
        ZipEntry entry;
        entry.method = rd16(blob, at + 10);
        entry.crc = rd32(blob, at + 16);
        entry.compressed = rd32(blob, at + 20);
        entry.uncompressed = rd32(blob, at + 24);
        const uint16_t name_len = rd16(blob, at + 28);
        const uint16_t extra_len = rd16(blob, at + 30);
        const uint16_t entry_comment = rd16(blob, at + 32);
        entry.local_offset = rd32(blob, at + 42);
        if (at + 46 + name_len + extra_len + entry_comment > blob.size()) {
            return bad("central entry overruns the archive");
        }
        entry.name = blob.substr(at + 46, name_len);
        at += 46 + name_len + extra_len + entry_comment;

        if (entry.local_offset + 30 > blob.size()) return bad("local header overruns");
        if (rd32(blob, entry.local_offset) != 0x04034b50u) {
            return bad("no local header for " + entry.name);
        }
        const uint16_t local_name = rd16(blob, entry.local_offset + 26);
        const uint16_t local_extra = rd16(blob, entry.local_offset + 28);
        if (blob.substr(entry.local_offset + 30, local_name) != entry.name) {
            return bad("local/central name mismatch for " + entry.name);
        }
        const size_t data_at = entry.local_offset + 30 + local_name + local_extra;
        if (data_at + entry.compressed > blob.size()) {
            return bad("payload overruns for " + entry.name);
        }
        const std::string raw = blob.substr(data_at, entry.compressed);
        if (entry.method == 0) {
            entry.data = raw;
        } else if (entry.method == 8) {
            if (!raw_inflate(raw, entry.uncompressed, &entry.data)) {
                return bad("inflate failed for " + entry.name);
            }
        } else {
            return bad("unsupported compression method for " + entry.name);
        }
        if (entry.data.size() != entry.uncompressed) {
            return bad("uncompressed size mismatch for " + entry.name);
        }
        const uint32_t crc =
            static_cast<uint32_t>(crc32(0L, reinterpret_cast<const Bytef*>(entry.data.data()),
                                       static_cast<uInt>(entry.data.size())));
        if (crc != entry.crc) return bad("CRC-32 mismatch for " + entry.name);
        out->push_back(std::move(entry));
    }
    if (at != eocd) return bad("central directory size does not match the EOCD");
    return true;
}

// ------------------------------------------------- minimal XML well-formed --
// Not a schema validator: balanced elements, one root, quoted and unique
// attributes, no raw '<' inside values, and only known/numeric entity refs.

bool is_name_char(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_' || c == ':' ||
           c == '-' || c == '.';
}

bool entities_ok(std::string_view text) {
    for (size_t i = text.find('&'); i != std::string_view::npos; i = text.find('&', i + 1)) {
        const size_t semi = text.find(';', i + 1);
        if (semi == std::string_view::npos) return false;
        const std::string_view ref = text.substr(i + 1, semi - i - 1);
        if (ref == "amp" || ref == "lt" || ref == "gt" || ref == "quot" || ref == "apos") {
            continue;
        }
        if (ref.empty() || ref.front() != '#') return false;
        const bool hex = ref.size() > 1 && (ref[1] == 'x' || ref[1] == 'X');
        const size_t digits_at = hex ? 2 : 1;
        if (digits_at >= ref.size()) return false;
        for (size_t k = digits_at; k < ref.size(); ++k) {
            const char c = ref[k];
            if (hex ? std::isxdigit(static_cast<unsigned char>(c)) == 0
                    : std::isdigit(static_cast<unsigned char>(c)) == 0) {
                return false;
            }
        }
    }
    return true;
}

bool xml_well_formed(const std::string& xml, std::string* why) {
    std::vector<std::string> stack;
    bool root_seen = false;
    size_t i = 0;
    while (i < xml.size()) {
        if (xml.compare(i, 4, "<!--") == 0) {
            const size_t close = xml.find("-->", i + 4);
            if (close == std::string::npos) {
                *why = "unterminated comment";
                return false;
            }
            i = close + 3;
            continue;
        }
        if (xml.compare(i, 2, "<?") == 0) {
            const size_t close = xml.find("?>", i + 2);
            if (close == std::string::npos) {
                *why = "unterminated processing instruction";
                return false;
            }
            i = close + 2;
            continue;
        }
        if (xml[i] != '<') {
            const size_t lt = xml.find('<', i);
            const std::string text = xml.substr(i, lt == std::string::npos ? std::string::npos
                                                                         : lt - i);
            if (!entities_ok(text)) {
                *why = "bad entity reference in text";
                return false;
            }
            i = lt == std::string::npos ? xml.size() : lt;
            continue;
        }
        const size_t close = xml.find('>', i + 1);
        if (close == std::string::npos) {
            *why = "unterminated tag";
            return false;
        }
        std::string tag = xml.substr(i + 1, close - i - 1);
        if (!tag.empty() && tag[0] == '/') {
            const std::string name = trim_copy(tag.substr(1));
            if (stack.empty() || stack.back() != name) {
                *why = "unbalanced </" + name + ">";
                return false;
            }
            stack.pop_back();
            i = close + 1;
            continue;
        }
        const bool self_closing = !tag.empty() && tag.back() == '/';
        if (self_closing) tag.pop_back();
        size_t k = 0;
        while (k < tag.size() && is_name_char(tag[k])) ++k;
        if (k == 0) {
            *why = "empty element name";
            return false;
        }
        const std::string name = tag.substr(0, k);
        std::set<std::string> attributes;
        while (k < tag.size()) {
            while (k < tag.size() && std::isspace(static_cast<unsigned char>(tag[k])) != 0) ++k;
            if (k >= tag.size()) break;
            const size_t name_at = k;
            while (k < tag.size() && is_name_char(tag[k])) ++k;
            if (name_at == k) {
                *why = "bad attribute name in <" + name + ">";
                return false;
            }
            const std::string attribute = tag.substr(name_at, k - name_at);
            if (!attributes.insert(attribute).second) {
                *why = "duplicate attribute " + attribute;
                return false;
            }
            while (k < tag.size() && std::isspace(static_cast<unsigned char>(tag[k])) != 0) ++k;
            if (k >= tag.size() || tag[k] != '=') {
                *why = "attribute " + attribute + " has no '='";
                return false;
            }
            ++k;
            while (k < tag.size() && std::isspace(static_cast<unsigned char>(tag[k])) != 0) ++k;
            if (k >= tag.size() || tag[k] != '"') {
                *why = "attribute " + attribute + " value is not quoted";
                return false;
            }
            const size_t quote = tag.find('"', k + 1);
            if (quote == std::string::npos) {
                *why = "unterminated attribute value";
                return false;
            }
            const std::string value = tag.substr(k + 1, quote - k - 1);
            if (value.find('<') != std::string::npos) {
                *why = "raw '<' in attribute value";
                return false;
            }
            if (!entities_ok(value)) {
                *why = "bad entity reference in attribute value";
                return false;
            }
            k = quote + 1;
        }
        if (stack.empty()) {
            if (root_seen) {
                *why = "multiple root elements";
                return false;
            }
            root_seen = true;
        }
        if (!self_closing) stack.push_back(name);
        i = close + 1;
    }
    if (!stack.empty()) {
        *why = "unclosed <" + stack.back() + ">";
        return false;
    }
    if (!root_seen) {
        *why = "no root element";
        return false;
    }
    return true;
}

// ---------------------------------------------------------------- manifest --

std::string toml_escape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (const char c : in) {
        if (c == '\\' || c == '"') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

std::string manifest_toml(const fs::path& output, const fs::path& vault_path) {
    std::string t = "[document]\n";
    t += "title = \"Grounded Witness: Three Sections\"\n";
    t += "output = \"" + toml_escape(output.string()) + "\"\n";
    t += "vault = \"" + toml_escape(vault_path.string()) + "\"\n\n";
    for (const VaultRow& row : make_fixture()) {
        t += "[[sources]]\n";
        t += "corpus_id = \"" + toml_escape(row.corpus_id) + "\"\n";
        t += "locus_key = \"" + toml_escape(row.locus_key) + "\"\n";
        t += "text = \"" + toml_escape(row.verbatim_text) + "\"\n\n";
    }
    t += "[[claims]]\nid = \"c1\"\nsection = \"The Gift\"\n";
    t += "text = \"" +
         toml_escape("The evangelist writes \"For God so loved the world\" (John 3:16).") + "\"\n";
    t += "anchors = [\"kjv:John 3:16\"]\n\n";
    t += "[[claims]]\nid = \"c2\"\nsection = \"The Law\"\n";
    t += "text = \"" +
         toml_escape("The First Amendment provides \"Congress shall make no law respecting an "
                     "establishment of religion\" (US Const. amend. I).") +
         "\"\n";
    t += "anchors = [\"statute:US Const. amend. I\"]\n\n";
    t += "[[claims]]\nid = \"c3\"\nsection = \"The Promise\"\n";
    t += "text = \"" + toml_escape("The psalmist confesses \"The LORD is my shepherd; I shall not "
                                  "want.\"") +
         "\"\n";
    t += "anchors = [\"kjv:Psalm 23:1\"]\n";
    return t;
}

} // namespace

int main(int argc, char** argv) {
    std::string case_name;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--case") case_name = argv[i + 1];
    }
    if (!case_name.empty()) {
        const std::vector<std::string> known = {"primary_vault", "verbatim_judge", "docx_emitter"};
        bool found = false;
        for (const auto& k : known) found = found || k == case_name;
        if (!found) {
            std::cerr << "[FAIL] unknown --case " << case_name << "\n";
            return 2;
        }
        std::cout << "case " << case_name << " (full suite runs as a superset)\n";
    }

    const fs::path root = scratch_root();
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    const std::vector<VaultRow> fixture = make_fixture();
    std::string err;

    // 1. Primary vault: SHA-256 locus index and the read-only lock.
    {
        const fs::path vault_path = root / "primary_vault.db";
        PrimaryVault vault;
        check(vault.open(vault_path.string(), &err), "vault opens: " + err);
        check(vault.is_open(), "vault reports open");
        for (const VaultRow& row : fixture) {
            check(vault.ingest(row.corpus_id, row.locus_key, row.verbatim_text, &err),
                  "ingest " + row.corpus_id + ":" + row.locus_key + ": " + err);
        }
        check(vault.lock(&err), "vault locks read-only: " + err);
        check(vault.is_locked(), "vault reports locked");
        check(!vault.ingest("kjv", "John 3:16", "rewritten", &err),
              "ingest after lock is refused");
        check(err == "NODATA:vault-locked",
              "ingest after lock is typed NODATA:vault-locked, got: " + err);

        const std::string header = read_file(vault_path).substr(0, 16);
        check(header == std::string("SQLite format 3\0", 16),
              "the vault is a real on-disk SQLite database");

        uint64_t count = 0;
        check(vault.row_count(&count, &err) && count == fixture.size(),
              "locked snapshot holds exactly " + std::to_string(fixture.size()) + " rows");

        for (const VaultRow& row : fixture) {
            VaultRow got;
            const Citation citation{row.corpus_id, row.locus_key};
            check(vault.lookup(citation, &got, &err),
                  "lookup " + row.corpus_id + ":" + row.locus_key);
            check(got.verbatim_text == row.verbatim_text,
                  "vault returns the exact verbatim text for " + row.locus_key);
            check(got.sha256 == cyber::core::sha256_hex(row.verbatim_text),
                  "locus SHA-256 is the digest of the exact text for " + row.locus_key);
        }

        VaultRow missing;
        check(!vault.lookup(Citation{"kjv", "Nonexistent 99:99"}, &missing, &err),
              "an unresolvable locus is refused");
        check(err.rfind("NODATA:vault-miss:", 0) == 0,
              "a vault miss is typed NODATA:vault-miss, got: " + err);

        std::vector<VaultRow> hits;
        if (vault.search("shepherd", &hits, &err)) {
            check(hits.size() == 1 && hits.front().locus_key == "Psalm 23:1",
                  "FTS5 search finds the psalm by its verbatim words");
        } else {
            check(err == "NODATA:fts-unavailable",
                  "an absent FTS5 module is typed NODATA, never a silent pass: " + err);
        }
    }

    // 2. Verbatim citation judge + U02 calibration.
    PrimaryVault vault;
    const fs::path judge_vault_path = root / "judge_vault.db";
    check(vault.open(judge_vault_path.string(), &err), "judge vault opens: " + err);
    for (const VaultRow& row : fixture) {
        check(vault.ingest(row.corpus_id, row.locus_key, row.verbatim_text, &err),
              "judge vault ingest " + row.locus_key + ": " + err);
    }
    check(vault.lock(&err), "judge vault locks: " + err);

    ClaimGraph outline;
    outline.title = "Grounded Witness";
    outline.claims = {
        ClaimNode{"c1", "The Gift",
                  "The evangelist writes \"For God so loved the world\" (John 3:16).",
                  {Citation{"kjv", "John 3:16"}}},
        ClaimNode{"c2", "The Law",
                  "The First Amendment provides \"Congress shall make no law respecting an "
                  "establishment of religion\" (US Const. amend. I).",
                  {Citation{"statute", "US Const. amend. I"}}},
        ClaimNode{"c3", "The Promise",
                  "The psalmist confesses \"The LORD is my shepherd; I shall not want.\"",
                  {Citation{"kjv", "Psalm 23:1"}}},
    };

    ClaimGraph graph;
    check(cyber::doc::build_claim_graph(outline, vault, &graph, &err),
          "claim graph builds over the locked vault: " + err);
    check(graph.sections().size() == 3, "the graph carries three sections");

    ClaimGraph rejected;
    ClaimGraph unanchored = outline;
    unanchored.claims.push_back(ClaimNode{"c4", "Body", "No anchor here.", {}});
    check(!cyber::doc::build_claim_graph(unanchored, vault, &rejected, &err),
          "an anchorless claim is refused");
    check(err.rfind(cyber::doc::kUnanchoredClaim, 0) == 0,
          "the refusal is CW_DOC_UNANCHORED_CLAIM, got: " + err);
    ClaimGraph unresolvable = outline;
    unresolvable.claims.push_back(ClaimNode{
        "c5", "Body", "\"The LORD is my shepherd\"", {Citation{"statute", "Nonexistent 99:99"}}});
    check(!cyber::doc::build_claim_graph(unresolvable, vault, &rejected, &err),
          "a claim anchored to a locus absent from the vault is refused");
    check(err.rfind(cyber::doc::kUnanchoredClaim, 0) == 0,
          "an unresolvable anchor is CW_DOC_UNANCHORED_CLAIM, got: " + err);

    const JudgeReport clean = cyber::doc::judge_document(graph, vault);
    check(clean.status == JudgeStatus::Pass, "the clean graph passes the judge: " + clean.code);
    check(clean.code == cyber::doc::kPass, "the pass code is ENFORCED:doc-synthesis");
    check(clean.claims_checked == 3 && clean.quotes_checked == 3 && clean.anchors_checked == 3,
          "the judge checked 3 claims, 3 quotes and 3 anchors");
    check(clean.sha256.size() == 64, "the judge report carries a 64-hex canonical digest");

    ClaimGraph altered = graph;
    altered.claims[0].text = "The evangelist writes \"For God so loved the wurld\" (John 3:16).";
    const JudgeReport r_altered = cyber::doc::judge_document(altered, vault);
    check(r_altered.status == JudgeStatus::Fail, "an altered verse word is RED");
    check(r_altered.code == cyber::doc::kCitationMismatch,
          "an altered verse word is RED:citation-mismatch, got: " + r_altered.code);
    check(finding_detail(r_altered, cyber::doc::kCitationMismatch).rfind(
              "quote-not-verbatim:", 0) == 0,
          "the altered word is reported as a non-verbatim quote");

    ClaimGraph invented = graph;
    invented.claims[1].anchors.push_back(Citation{"statute", "Nonexistent Statute 99:99"});
    const JudgeReport r_invented = cyber::doc::judge_document(invented, vault);
    check(r_invented.status == JudgeStatus::Fail, "an invented statute anchor is RED");
    check(r_invented.code == cyber::doc::kCitationMismatch,
          "an invented statute is RED:citation-mismatch, got: " + r_invented.code);
    check(finding_detail(r_invented, cyber::doc::kCitationMismatch).rfind(
              "anchor-not-in-vault:", 0) == 0,
          "the invented statute is reported as an anchor not in the vault");

    ClaimGraph bare = graph;
    bare.claims.push_back(ClaimNode{"c4", "The Promise",
                                    "\"The LORD is my shepherd\" 1:1; 2:3; 4:5; 8:13",
                                    {Citation{"kjv", "Psalm 23:1"}}});
    const JudgeReport r_bare = cyber::doc::judge_document(bare, vault);
    check(r_bare.status == JudgeStatus::Fail, "a bare reference-number list is RED");
    check(r_bare.code == cyber::doc::kBareReferenceDump,
          "a bare reference dump is RED:bare-reference-dump, got: " + r_bare.code);
    check(has_finding(r_bare, cyber::doc::kBareReferenceDump),
          "the bare-list finding is recorded");

    // Placeholders are rejected with their own typed reason, not as a misquote.
    for (const char* stub : {"TODO", "TBD"}) {
        ClaimGraph placeholder = graph;
        placeholder.claims.push_back(
            ClaimNode{"c-stub", "Body",
                      "\"The LORD is my shepherd; I shall not want.\" " + std::string(stub),
                      {Citation{"kjv", "Psalm 23:1"}}});
        const JudgeReport r_placeholder = cyber::doc::judge_document(placeholder, vault);
        check(r_placeholder.status == JudgeStatus::Fail,
              std::string(stub) + " placeholder text is RED");
        check(r_placeholder.code == cyber::doc::kPlaceholderStub,
              std::string(stub) + " is RED:placeholder-stub, got: " + r_placeholder.code);
        check(has_finding(r_placeholder, cyber::doc::kPlaceholderStub),
              std::string(stub) + " records the placeholder finding");
    }

    // A claim citing a row that was never locked into the vault is refused.
    ClaimGraph unlocked = graph;
    unlocked.claims.push_back(ClaimNode{"c5", "Body", "\"The LORD is my shepherd\"",
                                        {Citation{"kjv", "Not Locked 1:1"}}});
    const JudgeReport r_unlocked = cyber::doc::judge_document(unlocked, vault);
    check(r_unlocked.status == JudgeStatus::Fail, "a citation to an unlocked row is refused");
    check(r_unlocked.code == cyber::doc::kCitationMismatch,
          "an unlocked row is RED:citation-mismatch, got: " + r_unlocked.code);
    check(finding_detail(r_unlocked, cyber::doc::kCitationMismatch)
                  .rfind("anchor-not-in-vault:", 0) == 0,
          "the unlocked row is reported as an anchor not in the vault");

    const int planted_caught = static_cast<int>(r_altered.code == cyber::doc::kCitationMismatch) +
                               static_cast<int>(r_invented.code == cyber::doc::kCitationMismatch) +
                               static_cast<int>(r_bare.code == cyber::doc::kBareReferenceDump);
    check(planted_caught == 3, "3/3 independently planted defects were caught, got " +
                                   std::to_string(planted_caught));

    const JudgeReport calibration = cyber::doc::calibrate_judge(graph, vault);
    check(calibration.status == JudgeStatus::Pass,
          "U02 calibration passes: " + calibration.code);
    check(calibration.code == "ENFORCED:verifier-power",
          "the calibration code is ENFORCED:verifier-power, got: " + calibration.code);
    check(calibration.verifier_power == 1.0, "U02 verifier power is 3/3 = 1.0");
    int caught = 0;
    for (const auto& finding : calibration.findings) {
        if (finding.code == "CAUGHT") ++caught;
    }
    check(caught == 3, "calibrate_judge reports 3 caught perturbations, got " +
                           std::to_string(caught));

    const DocSynthesisPack pack;
    check(pack.pack_id() == "doc_synthesis", "the pack id is doc_synthesis");
    check(pack.verify(graph, vault).sha256 == clean.sha256,
          "the pack verify is the same judge");
    check(pack.calibrate(graph, vault).verifier_power == 1.0,
          "the pack calibrate carries the U02 score");

    // A failing judge must never emit a document.
    {
        DocxReceipt refused;
        const fs::path refused_path = root / "refused.docx";
        check(!cyber::doc::emit_docx(graph, vault, r_altered, refused_path.string(), &refused,
                                     &err),
              "emit_docx refuses a judge that did not pass");
        check(err.rfind("NODATA:judge-not-passed:", 0) == 0,
              "the refusal is typed NODATA:judge-not-passed, got: " + err);
        check(!fs::exists(refused_path), "the refused emission wrote no .docx");
    }

    // 3. Manifest -> DOC0 -> DOC1 -> DOC3 -> DOC4, ZIP/XML validity, receipt,
    //    determinism.
    const fs::path manifest_path = root / "witness.toml";
    const fs::path doc_a = root / "witness_a.docx";
    const fs::path doc_b = root / "witness_b.docx";
    const fs::path manifest_vault = root / "manifest_vault.db";
    check(write_file(manifest_path, manifest_toml(doc_a, manifest_vault)),
          "the test manifest is written");

    DocManifest manifest;
    check(cyber::doc::load_doc_manifest(manifest_path.string(), &manifest, &err),
          "the manifest parses: " + err);
    check(manifest.title == "Grounded Witness: Three Sections", "the manifest title parses");
    check(manifest.sources.size() == fixture.size(), "every source parses");
    check(manifest.outline.claims.size() == 3, "every claim parses");
    check(manifest.outline.claims.front().anchors.size() == 1 &&
              manifest.outline.claims.front().anchors.front().corpus_id == "kjv",
          "the kjv:John 3:16 anchor parses");

    SynthesisResult result;
    check(cyber::doc::synthesize_document(manifest, &result, &err),
          "the manifest synthesizes a document: " + err);
    check(result.judge.status == JudgeStatus::Pass, "the synthesized document passed the judge");
    check(fs::exists(doc_a), "the .docx is on disk");
    check(fs::exists(result.receipt.receipt_path),
          "the companion receipt is on disk: " + result.receipt.receipt_path);

    DocManifest manifest2 = manifest;
    manifest2.output_path = doc_b.string();
    SynthesisResult result2;
    check(cyber::doc::synthesize_document(manifest2, &result2, &err),
          "a second identical run synthesizes: " + err);

    const std::string bytes_a = read_file(doc_a);
    const std::string bytes_b = read_file(doc_b);
    check(!bytes_a.empty(), "the emitted .docx is non-empty");
    check(bytes_a == bytes_b, "two runs over identical input are byte-identical");
    check(result.receipt.docx_sha256 == result2.receipt.docx_sha256,
          "both runs report the same .docx SHA-256");
    check(result.receipt.docx_sha256 == cyber::core::sha256_hex(bytes_a),
          "the receipt .docx SHA-256 is the digest of the emitted bytes");

    std::vector<ZipEntry> entries;
    std::string why;
    check(read_zip(bytes_a, &entries, &why), "the .docx is a valid ZIP: " + why);
    check(bytes_a.compare(0, 4, "PK\x03\x04") == 0,
          "the archive starts with the PK\\x03\\x04 local header signature");
    {
        // Cut-wire: the reader must actually reject corruption, not always pass.
        std::string corrupted = bytes_a;
        corrupted[corrupted.size() / 2] ^= 0xFF;
        std::vector<ZipEntry> junk;
        std::string junk_why;
        check(!read_zip(corrupted, &junk, &junk_why),
              "a corrupted archive is rejected (cut-wire)");
    }
    std::map<std::string, std::string> parts;
    for (const ZipEntry& entry : entries) parts.emplace(entry.name, entry.data);
    for (const char* required : {"[Content_Types].xml", "_rels/.rels", "word/document.xml",
                                 "docProps/core.xml", "docProps/app.xml"}) {
        check(parts.count(required) == 1, std::string("the archive contains ") + required);
    }

    check(xml_well_formed(parts["[Content_Types].xml"], &why),
          "[Content_Types].xml is well-formed XML: " + why);
    check(xml_well_formed(parts["word/document.xml"], &why),
          "word/document.xml is well-formed XML: " + why);
    {
        // Cut-wire: an extra closing tag must be rejected, not silently accepted.
        std::string malformed = parts["word/document.xml"];
        malformed += "</w:body>";
        std::string xml_why;
        check(!xml_well_formed(malformed, &xml_why),
              "an unbalanced XML fragment is rejected (cut-wire)");
    }
    check(xml_well_formed(parts["_rels/.rels"], &why), "_rels/.rels is well-formed XML: " + why);
    check(parts["[Content_Types].xml"].find("wordprocessingml.document.main+xml") !=
              std::string::npos,
          "[Content_Types].xml declares the WordprocessingML main part");

    const std::string& document_xml = parts["word/document.xml"];
    check(document_xml.find("<w:document") != std::string::npos &&
              document_xml.find("xmlns:w=\"http://schemas.openxmlformats.org/"
                                "wordprocessingml/2006/main\"") != std::string::npos &&
              document_xml.find("<w:body>") != std::string::npos,
          "word/document.xml is a namespaced w:document with a w:body");
    for (const char* section : {"The Gift", "The Law", "The Promise"}) {
        check(document_xml.find(section) != std::string::npos,
              std::string("section ") + section + " appears in the document");
    }
    check(document_xml.find("For God so loved the world") != std::string::npos,
          "the verbatim verse text appears in the document body");

    // XML escaping: a vault row full of metacharacters must round-trip through
    // the OOXML writer as escaped text, never as raw markup.
    {
        ClaimGraph escape_outline;
        escape_outline.title = "Escaping & Receipts";
        escape_outline.claims = {
            ClaimNode{"e1", "Body",
                      "The rule reads \"A < B & C > D\" - it's exact (math:Rule 1).",
                      {Citation{"math", "Rule 1"}}}};
        ClaimGraph escape_graph;
        check(cyber::doc::build_claim_graph(escape_outline, vault, &escape_graph, &err),
              "the escaping graph builds over the locked vault: " + err);
        const JudgeReport escape_report = cyber::doc::judge_document(escape_graph, vault);
        check(escape_report.status == JudgeStatus::Pass,
              "the escaping graph passes the judge: " + escape_report.code);

        const fs::path escape_path = root / "escape.docx";
        DocxReceipt escape_receipt;
        check(cyber::doc::emit_docx(escape_graph, vault, escape_report, escape_path.string(),
                                   &escape_receipt, &err),
              "the escaping .docx is emitted: " + err);
        const std::string escape_bytes = read_file(escape_path);
        std::vector<ZipEntry> escape_entries;
        std::string escape_why;
        check(read_zip(escape_bytes, &escape_entries, &escape_why),
              "the escaping .docx is a valid ZIP: " + escape_why);
        std::map<std::string, std::string> escape_parts;
        for (const ZipEntry& entry : escape_entries) escape_parts.emplace(entry.name, entry.data);
        const std::string& escaped_doc = escape_parts["word/document.xml"];
        check(xml_well_formed(escaped_doc, &escape_why),
              "the escaping word/document.xml is well-formed XML: " + escape_why);
        check(escaped_doc.find("A &lt; B &amp; C &gt; D") != std::string::npos,
              "the <, > and & characters are XML-escaped in the document");
        check(escaped_doc.find("A < B & C > D") == std::string::npos,
              "no raw metacharacter run leaks into the document text");
        check(escaped_doc.find("&apos;") != std::string::npos,
              "the apostrophe is XML-escaped");
        check(escaped_doc.find("&quot;") != std::string::npos,
              "the quotation marks are XML-escaped");

        // Receipt verification, and its cut-wire: one flipped byte is RED.
        check(cyber::doc::verify_docx_receipt(escape_receipt, vault, &err),
              "the receipt verifies the emitted .docx: " + err);
        std::string tampered = escape_bytes;
        tampered[tampered.size() / 2] ^= 0xFF;
        check(write_file(escape_path, tampered), "the tampered copy is written");
        check(!cyber::doc::verify_docx_receipt(escape_receipt, vault, &err),
              "a one-byte-flipped .docx fails receipt verification");
        check(err == "RED:docx-receipt-mismatch",
              "the tamper is typed RED:docx-receipt-mismatch, got: " + err);
        check(write_file(escape_path, escape_bytes), "the original .docx is restored");
        check(cyber::doc::verify_docx_receipt(escape_receipt, vault, &err),
              "the restored .docx verifies again: " + err);
    }

    const std::string receipt_json = read_file(result.receipt.receipt_path);
    check(receipt_json.find(result.receipt.docx_sha256) != std::string::npos,
          "the receipt JSON carries the .docx SHA-256");
    check(result.receipt.cited_sources.size() == 3,
          "the receipt cites every distinct primary source");
    for (const auto& [locus, sha] : result.receipt.cited_sources) {
        check(sha == expected_sha(fixture, locus),
              "the cited source digest binds the vault row " + locus);
        check(receipt_json.find(locus) != std::string::npos,
              "the receipt JSON names " + locus);
        check(receipt_json.find(sha) != std::string::npos,
              "the receipt JSON carries the primary-source SHA-256 for " + locus);
    }
    check(result.receipt.receipt_sha256 == cyber::core::sha256_hex(receipt_json),
          "the receipt SHA-256 is the digest of the receipt JSON");
    check(cyber::doc::verify_docx_receipt(result.receipt, vault, &err),
          "the manifest receipt re-verifies its .docx and every cited source: " + err);

    // 4. Manifest validation + a RED judge reached through the manifest path,
    //    and every quote present byte-for-byte in the locked vault.
    {
        check(cyber::doc::validate_doc_manifest(manifest, &err),
              "the good manifest validates: " + err);

        {
            // The same verbatim quote attributed to disjoint sources in two
            // chapters is a cross-chapter inconsistency, not a silent pass.
            ClaimGraph cross = graph;
            cross.claims.push_back(ClaimNode{
                "cx", "The Gift", "Again: \"The LORD is my shepherd; I shall not want.\"",
                {Citation{"kjv", "John 3:16"}}});
            const JudgeReport r_cross = cyber::doc::judge_document(cross, vault);
            check(has_finding(r_cross, cyber::doc::kCrossChapterInconsistent),
                  "a quote re-attributed to disjoint sources across chapters is "
                  "RED:cross-chapter-inconsistent");
        }

        DocManifest no_sources = manifest;
        no_sources.sources.clear();
        check(!cyber::doc::validate_doc_manifest(no_sources, &err) &&
                  err == "NODATA:manifest-no-sources",
              "a manifest without primary sources is typed NODATA, got: " + err);

        DocManifest duplicate = manifest;
        duplicate.sources.push_back(duplicate.sources.front());
        check(!cyber::doc::validate_doc_manifest(duplicate, &err) &&
                  err.rfind(cyber::doc::kDuplicateLocus, 0) == 0,
              "a duplicate (corpus_id, locus_key) is CW_DOC_DUPLICATE_LOCUS, got: " + err);

        DocManifest prose = manifest;
        prose.outline.claims.front().prose_requested = true;
        check(!cyber::doc::validate_doc_manifest(prose, &err) &&
                  err.rfind(cyber::doc::kProseProviderUnavailable, 0) == 0,
              "a prose-synthesis request is typed NODATA when no provider is wired, got: " + err);

        DocManifest reordered = manifest;
        reordered.outline.claims[2].section = "The Gift";
        check(!cyber::doc::validate_doc_manifest(reordered, &err) &&
                  err.rfind("RED:section-order-inconsistent:", 0) == 0,
              "a non-contiguous section order is refused, got: " + err);

        // Every quoted span is found byte-for-byte in the vault row it anchors.
        for (const ClaimNode& claim : manifest.outline.claims) {
            for (const std::string& quote : quoted_spans(claim.text)) {
                bool found = false;
                for (const Citation& anchor : claim.anchors) {
                    VaultRow row;
                    if (!vault.lookup(anchor, &row, &err)) continue;
                    if (row.verbatim_text.find(quote) != std::string::npos) found = true;
                }
                check(found, "quote matches the vault byte-for-byte: " + quote);
            }
        }

        // One altered word inside a quote must reach RED through the manifest.
        const fs::path altered_docx = root / "witness_altered.docx";
        const fs::path altered_vault = root / "altered_vault.db";
        std::string altered_toml = manifest_toml(altered_docx, altered_vault);
        const std::string good_quote =
            "The evangelist writes \\\"For God so loved the world\\\"";
        const std::string bad_quote =
            "The evangelist writes \\\"For God so loved the wurld\\\"";
        const size_t at = altered_toml.find(good_quote);
        check(at != std::string::npos, "the fixture carries the quote to corrupt");
        if (at != std::string::npos) altered_toml.replace(at, good_quote.size(), bad_quote);
        const fs::path altered_manifest_path = root / "witness_altered.toml";
        check(write_file(altered_manifest_path, altered_toml), "the altered manifest is written");

        DocManifest altered_manifest;
        check(cyber::doc::load_doc_manifest(altered_manifest_path.string(), &altered_manifest,
                                            &err),
              "the altered manifest parses: " + err);
        check(cyber::doc::validate_doc_manifest(altered_manifest, &err),
              "the altered manifest is structurally valid: " + err);
        SynthesisResult altered_result;
        check(!cyber::doc::synthesize_document(altered_manifest, &altered_result, &err),
              "an altered word inside a quote is refused");
        check(altered_result.judge.status == JudgeStatus::Fail,
              "the manifest-level judge is RED");
        check(altered_result.judge.code == cyber::doc::kCitationMismatch,
              "the manifest-level refusal is RED:citation-mismatch, got: " +
                  altered_result.judge.code);
        check(!fs::exists(altered_docx), "the RED judge emitted no .docx");
    }

    // 5. CLI-level: the real `cyber` binary drives the same path.
    {
        const test_support::HarnessBin cli_bin =
            test_support::find_harness_bin("cyber", "CYBER_CLI");
        const std::string cli_path = cli_bin.path;
        if (cli_path.empty()) {
            std::cout << "  [NODATA] " << cli_bin.nodata
                      << " - CLI-level test did not run\n";
        } else {
            const fs::path cli_dir = root / "cli_out";
            const fs::path cli_manifest = root / "cli.toml";
            const fs::path cli_vault = root / "cli_vault.db";
            const fs::path manifest_vault = root / "cli_manifest_vault.db";
            fs::create_directories(cli_dir, ec);
            check(write_file(cli_manifest, manifest_toml(cli_dir / "cli.docx", manifest_vault)),
                  "the CLI manifest is written");

            const std::string base = shell_quote(cli_path) + " synth-doc --manifest " +
                                     shell_quote(cli_manifest.string()) + " --out " +
                                     shell_quote(cli_dir.string()) + " --vault " +
                                     shell_quote(cli_vault.string()) + " --json";
            std::string cli_out;
            int rc = run_capture(base, &cli_out);
            check(rc == 0, "cyber synth-doc exits 0 on a clean manifest, got rc=" +
                               std::to_string(rc) + ": " + cli_out);
            check(cli_out.find("\"ok\":true") != std::string::npos,
                  "the CLI JSON reports ok:true: " + cli_out);
            check(fs::exists(cli_dir / "cli.docx"),
                  "the CLI wrote the .docx into the --out directory");
            check(fs::exists(cli_vault), "--vault is the primary vault the CLI opened");
            check(!fs::exists(manifest_vault),
                  "--vault overrides the vault path named in the manifest");
            {
                std::string docx = read_file(cli_dir / "cli.docx");
                check(docx.compare(0, 4, "PK\x03\x04") == 0,
                      "the CLI-emitted .docx starts with the ZIP local header");
            }

            std::string bad_toml = manifest_toml(cli_dir / "cli.docx", manifest_vault);
            const std::string good_quote =
                "The evangelist writes \\\"For God so loved the world\\\"";
            const std::string bad_quote =
                "The evangelist writes \\\"For God so loved the wurld\\\"";
            const size_t at = bad_toml.find(good_quote);
            if (at != std::string::npos) bad_toml.replace(at, good_quote.size(), bad_quote);
            check(write_file(cli_manifest, bad_toml), "the altered CLI manifest is written");

            rc = run_capture(base, &cli_out);
            check(rc == 1, "cyber synth-doc exits 1 on a RED judge, got rc=" +
                               std::to_string(rc));
            check(cli_out.find("RED:citation-mismatch") != std::string::npos,
                  "the CLI prints the typed RED reason: " + cli_out);
            check(cli_out.find("\"ok\":false") != std::string::npos,
                  "the CLI JSON reports ok:false");
        }
    }

    fs::remove_all(root, ec);
    std::cout << "docx=" << result.receipt.docx_sha256
              << " parts=" << entries.size() << " power=" << calibration.verifier_power << "\n";
    std::cout << "doc_synthesis: " << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
