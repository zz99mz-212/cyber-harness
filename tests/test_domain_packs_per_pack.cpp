/*
 * Per-pack domain manifests (Plan 31 Lane P31-L14.2).
 *
 * config/domain_packs/P01.json .. P12.json are standalone derivatives of the
 * canonical catalog (config/domain_packs/catalog.v2.json).  This harness
 * proves, for every pack:
 *
 *   1. structure  - schema_version, every required field, known rights policy
 *                   and isolation bits, non-empty stages, resource bounds;
 *   2. digest     - the embedded sha256 equals sha256(canonical content minus
 *                   the sha256 field), so a one-byte edit is detected;
 *   3. agreement  - the file's fields are byte-for-byte the catalog entry's
 *                   (arrays in order, stages deep-equal) and its exclusion
 *                   globs are the catalog defaults;
 *   4. loader     - the file content is fed through the real V2 loader
 *                   (parse_catalog_json) and the resulting DomainPackV2
 *                   equals the catalog-loaded pack, and its C manifest
 *                   passes validate_manifest_v2.
 *
 * Non-vacuity is asserted at the end: a corrupted isolation_flags list and a
 * one-byte edit are each rejected by the same predicates that accept the
 * pristine files, and the pristine file is a positive control.
 *
 * Scratch is memory-only; no files are written.  Run from the repo root or set
 * CYBER_HARNESS_ROOT.
 */

#include "cyber/core.hpp"
#include "cyber/domain_pack_abi_v2.hpp"
#include "cyber/json_lite.hpp"

#include "harness_root.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace fs = std::filesystem;
namespace json = cyber::json;

using cyber::domain::v2::CatalogV2;
using cyber::domain::v2::DomainPackV2;
using cyber::domain::v2::LoadCatalogResult;
using cyber::domain::v2::PackStageV2;

namespace {

int g_passed = 0;
int g_failed = 0;

void check(bool condition, const std::string& name, const std::string& detail = {}) {
    if (condition) {
        ++g_passed;
        std::cout << "[PASS] " << name << "\n";
    } else {
        ++g_failed;
        std::cerr << "[FAIL] " << name;
        if (!detail.empty()) std::cerr << " (" << detail << ")";
        std::cerr << "\n";
    }
}

bool fail(std::string* err, const std::string& reason) {
    if (err != nullptr) *err = reason;
    return false;
}

bool read_text(const fs::path& path, std::string* out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    *out = std::string((std::istreambuf_iterator<char>(in)),
                       std::istreambuf_iterator<char>());
    return !in.bad();
}

/* ------------------------------------------------------------------ */
/* Deep JSON equality: kind, value, array order, object field order.   */
/* ------------------------------------------------------------------ */
bool json_equal(const json::Value& a, const json::Value& b) {
    if (a.kind != b.kind) return false;
    switch (a.kind) {
        case json::Value::Kind::Null: return true;
        case json::Value::Kind::Bool: return a.boolean == b.boolean;
        case json::Value::Kind::Number: return a.number == b.number;
        case json::Value::Kind::String: return a.text == b.text;
        case json::Value::Kind::Array:
            if (a.items.size() != b.items.size()) return false;
            for (std::size_t i = 0; i < a.items.size(); ++i) {
                if (!json_equal(a.items[i], b.items[i])) return false;
            }
            return true;
        case json::Value::Kind::Object:
            if (a.fields.size() != b.fields.size()) return false;
            for (std::size_t i = 0; i < a.fields.size(); ++i) {
                if (a.fields[i].first != b.fields[i].first) return false;
                if (!json_equal(a.fields[i].second, b.fields[i].second)) return false;
            }
            return true;
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* Canonical JSON: sorted object keys, compact separators, no spaces.  */
/* Matches `json.dumps(obj, sort_keys=True, separators=(",", ":"))`.    */
/* ------------------------------------------------------------------ */
void canonical(const json::Value& value, std::string& out) {
    switch (value.kind) {
        case json::Value::Kind::Null: out += "null"; break;
        case json::Value::Kind::Bool: out += value.boolean ? "true" : "false"; break;
        case json::Value::Kind::Number: {
            char buffer[64];
            if (value.number == std::floor(value.number) &&
                std::fabs(value.number) < 9.0e15) {
                std::snprintf(buffer, sizeof(buffer), "%.0f", value.number);
            } else {
                std::snprintf(buffer, sizeof(buffer), "%.17g", value.number);
            }
            out += buffer;
            break;
        }
        case json::Value::Kind::String: {
            out += '"';
            for (const unsigned char c : value.text) {
                switch (c) {
                    case '"': out += "\\\""; break;
                    case '\\': out += "\\\\"; break;
                    case '\b': out += "\\b"; break;
                    case '\f': out += "\\f"; break;
                    case '\n': out += "\\n"; break;
                    case '\r': out += "\\r"; break;
                    case '\t': out += "\\t"; break;
                    default:
                        if (c < 0x20) {
                            char buffer[8];
                            std::snprintf(buffer, sizeof(buffer), "\\u%04x",
                                          static_cast<unsigned>(c));
                            out += buffer;
                        } else {
                            out += static_cast<char>(c);
                        }
                }
            }
            out += '"';
            break;
        }
        case json::Value::Kind::Array:
            out += '[';
            for (std::size_t i = 0; i < value.items.size(); ++i) {
                if (i != 0) out += ',';
                canonical(value.items[i], out);
            }
            out += ']';
            break;
        case json::Value::Kind::Object: {
            std::vector<const std::pair<std::string, json::Value>*> sorted;
            sorted.reserve(value.fields.size());
            for (const auto& field : value.fields) sorted.push_back(&field);
            std::stable_sort(sorted.begin(), sorted.end(),
                             [](const auto* a, const auto* b) { return a->first < b->first; });
            out += '{';
            for (std::size_t i = 0; i < sorted.size(); ++i) {
                if (i != 0) out += ',';
                json::Value key;
                key.kind = json::Value::Kind::String;
                key.text = sorted[i]->first;
                canonical(key, out);
                out += ':';
                canonical(sorted[i]->second, out);
            }
            out += '}';
            break;
        }
    }
}

std::string canonical_content_without_digest(const json::Value& pack) {
    json::Value copy = pack;
    copy.fields.erase(std::remove_if(copy.fields.begin(), copy.fields.end(),
                                    [](const auto& field) { return field.first == "sha256"; }),
                      copy.fields.end());
    std::string text;
    canonical(copy, text);
    return text;
}

/* ------------------------------------------------------------------ */
/* (1) Structure: schema_version and every required field.            */
/* ------------------------------------------------------------------ */
bool fields_valid(const json::Value& pack, std::string* err) {
    using cyber::domain::v2::parse_isolation_flags;
    using cyber::domain::v2::parse_rights_policy;

    if (pack.kind != json::Value::Kind::Object) return fail(err, "FIELDS:not-object");

    std::string schema;
    if (!json::read_string(pack, "schema_version", &schema)) {
        return fail(err, "FIELDS:schema_version");
    }
    if (schema != "2.0") return fail(err, "FIELDS:schema_version-value:" + schema);

    std::string pack_id;
    if (!json::read_string(pack, "pack_id", &pack_id) || pack_id.empty()) {
        return fail(err, "FIELDS:pack_id");
    }

    std::string rights_name;
    CyberPackRightsPolicyV2 rights = CYBER_RIGHTS_QUARANTINE;
    if (!json::read_string(pack, "rights_policy", &rights_name) ||
        !parse_rights_policy(rights_name, &rights)) {
        return fail(err, "FIELDS:rights_policy:" + rights_name);
    }

    std::vector<std::string> flags;
    std::uint32_t bits = 0;
    if (!json::read_strings(pack, "isolation_flags", &flags)) {
        return fail(err, "FIELDS:isolation_flags");
    }
    std::string flag_err;
    if (!parse_isolation_flags(flags, &bits, &flag_err)) {
        return fail(err, "FIELDS:isolation_flags:" + flag_err);
    }

    std::vector<std::string> languages;
    if (!json::read_strings(pack, "languages", &languages) || languages.empty()) {
        return fail(err, "FIELDS:languages");
    }

    const json::Value* stages = pack.find("stages");
    if (stages == nullptr || stages->kind != json::Value::Kind::Array ||
        stages->items.empty()) {
        return fail(err, "FIELDS:stages");
    }
    for (const json::Value& stage : stages->items) {
        if (stage.kind != json::Value::Kind::Object) return fail(err, "FIELDS:stages[]");
        std::string name;
        std::vector<std::string> argv;
        if (!json::read_string(stage, "name", &name) || name.empty()) {
            return fail(err, "FIELDS:stages[].name");
        }
        if (!json::read_strings(stage, "argv", &argv) || argv.empty()) {
            return fail(err, "FIELDS:stages[].argv");
        }
    }

    std::vector<std::string> globs;
    if (!json::read_strings(pack, "excluded_globs", &globs) || globs.empty()) {
        return fail(err, "FIELDS:excluded_globs");
    }
    if (pack.find("allowed_toolchain_roots") != nullptr) {
        std::vector<std::string> roots;
        if (!json::read_strings(pack, "allowed_toolchain_roots", &roots)) {
            return fail(err, "FIELDS:allowed_toolchain_roots");
        }
    }

    std::size_t rss = 0;
    std::size_t worktrees = 0;
    if (!json::read_size(pack, "max_rss_bytes", &rss) || rss == 0) {
        return fail(err, "FIELDS:max_rss_bytes");
    }
    if (!json::read_size(pack, "max_worktrees", &worktrees) || worktrees == 0) {
        return fail(err, "FIELDS:max_worktrees");
    }

    std::string digest;
    if (!json::read_string(pack, "sha256", &digest) || digest.size() != 64) {
        return fail(err, "FIELDS:sha256");
    }
    for (const char c : digest) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return fail(err, "FIELDS:sha256-hex");
        }
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* (2) Digest: sha256 over canonical content minus the sha256 field.   */
/* ------------------------------------------------------------------ */
bool digest_matches(const json::Value& pack, std::string* err) {
    std::string embedded;
    if (!json::read_string(pack, "sha256", &embedded)) {
        return fail(err, "DIGEST:missing");
    }
    const std::string computed = cyber::core::sha256_hex(canonical_content_without_digest(pack));
    if (computed != embedded) {
        return fail(err, "DIGEST_MISMATCH:embedded=" + embedded + ":computed=" + computed);
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* (3) Agreement with the canonical catalog entry, field by field.    */
/* ------------------------------------------------------------------ */
bool catalog_matches(const json::Value& pack, const json::Value& catalog_root,
                     std::string* err) {
    const json::Value* packs = catalog_root.find("packs");
    if (packs == nullptr || packs->kind != json::Value::Kind::Array) {
        return fail(err, "CATALOG:packs");
    }
    const json::Value* mine = pack.find("pack_id");
    if (mine == nullptr) return fail(err, "CATALOG:pack_id");
    const json::Value* entry = nullptr;
    for (const json::Value& item : packs->items) {
        const json::Value* id = item.find("pack_id");
        if (id != nullptr && id->kind == json::Value::Kind::String && id->text == mine->text) {
            entry = &item;
            break;
        }
    }
    if (entry == nullptr) return fail(err, "CATALOG_PACK_ID_NOT_FOUND:" + mine->text);

    static constexpr const char* kSharedFields[] = {
        "pack_id", "rights_policy", "isolation_flags", "languages", "stages",
        "max_rss_bytes", "max_worktrees", "allowed_toolchain_roots",
    };
    for (const char* key : kSharedFields) {
        const json::Value* a = pack.find(key);
        const json::Value* b = entry->find(key);
        if (a == nullptr || b == nullptr) {
            if (a == nullptr && b == nullptr) continue;
            return fail(err, std::string("CATALOG_FIELD_PRESENCE:") + key);
        }
        if (!json_equal(*a, *b)) {
            return fail(err, std::string("CATALOG_FIELD_MISMATCH:") + key);
        }
    }

    const json::Value* defaults = catalog_root.find("default_excluded_globs");
    const json::Value* globs = pack.find("excluded_globs");
    if (defaults == nullptr || globs == nullptr || !json_equal(*globs, *defaults)) {
        return fail(err, "CATALOG_EXCLUDED_GLOBS_MISMATCH");
    }
    return true;
}

/* ------------------------------------------------------------------ */
/* (4) The real V2 loader accepts the file content and agrees.         */
/* ------------------------------------------------------------------ */
bool stage_equal(const PackStageV2& a, const PackStageV2& b) {
    return a.name == b.name && a.argv == b.argv && a.on_ext == b.on_ext &&
           a.when_present == b.when_present && a.optional_nodata == b.optional_nodata;
}

bool loader_matches(const std::string& manifest_text, const DomainPackV2& expected,
                    std::string* err) {
    const std::string wrapper =
        "{\"schema_version\":\"2.0\",\"abi_version\":2,\"default_excluded_globs\":[],"
        "\"packs\":[" + manifest_text + "]}";
    CatalogV2 parsed;
    std::string load_err;
    if (!cyber::domain::v2::parse_catalog_json(wrapper, &parsed, &load_err)) {
        return fail(err, "LOADER_REJECTED:" + load_err);
    }
    if (parsed.packs.size() != 1) return fail(err, "LOADER_PACK_COUNT");
    const DomainPackV2& got = parsed.packs[0];

    if (got.pack_id != expected.pack_id) return fail(err, "LOADER_PACK_ID");
    if (got.language_set != expected.language_set) return fail(err, "LOADER_LANGUAGES");
    if (got.stages_json != expected.stages_json) return fail(err, "LOADER_STAGES_JSON");
    if (got.excluded_globs_csv != expected.excluded_globs_csv) {
        return fail(err, "LOADER_EXCLUDED_GLOBS");
    }
    if (got.allowed_toolchain_roots_csv != expected.allowed_toolchain_roots_csv) {
        return fail(err, "LOADER_TOOLCHAIN_ROOTS");
    }
    if (got.rights_policy != expected.rights_policy) return fail(err, "LOADER_RIGHTS");
    if (got.isolation_flags != expected.isolation_flags) return fail(err, "LOADER_ISOLATION");
    if (got.max_rss_bytes != expected.max_rss_bytes) return fail(err, "LOADER_MAX_RSS");
    if (got.max_worktrees != expected.max_worktrees) return fail(err, "LOADER_MAX_WORKTREES");
    if (got.stages.size() != expected.stages.size()) return fail(err, "LOADER_STAGE_COUNT");
    for (std::size_t i = 0; i < got.stages.size(); ++i) {
        if (!stage_equal(got.stages[i], expected.stages[i])) {
            return fail(err, "LOADER_STAGE:" + std::to_string(i));
        }
    }

    std::string manifest_err;
    if (!cyber::domain::v2::validate_manifest_v2(got.manifest(), &manifest_err)) {
        return fail(err, "LOADER_MANIFEST:" + manifest_err);
    }
    return true;
}

const DomainPackV2* find_pack(const CatalogV2& catalog, const std::string& pack_id) {
    for (const DomainPackV2& pack : catalog.packs) {
        if (pack.pack_id == pack_id) return &pack;
    }
    return nullptr;
}

json::Value make_string(std::string text) {
    json::Value value;
    value.kind = json::Value::Kind::String;
    value.text = std::move(text);
    return value;
}

/* Pack ids are P01..P12; build the label as a string so no fixed-size
   buffer can truncate it for an out-of-range index. */
std::string pack_label(int number) {
    std::string digits = std::to_string(number);
    if (number >= 0 && number < 10) digits.insert(digits.begin(), '0');
    return "P" + digits;
}

/* ------------------------------------------------------------------ */
/* One pack: read, parse, then all four predicates.                    */
/* ------------------------------------------------------------------ */
bool load_pack_file(const fs::path& dir, int number, json::Value* out,
                    std::string* text, std::string* err) {
    const fs::path path = dir / (pack_label(number) + ".json");
    if (!read_text(path, text)) return fail(err, std::string("READ_FAILED:") + path.string());
    const json::ParseResult parsed = json::parse(*text);
    if (!parsed.ok) {
        return fail(err, std::string("PARSE_FAILED:") + json::parse_error_name(parsed.error) +
                             "@" + std::to_string(parsed.offset));
    }
    *out = parsed.value;
    return true;
}

void run_pack(const fs::path& dir, int number, const json::Value& catalog_root,
              const CatalogV2& catalog) {
    const std::string label = pack_label(number);

    json::Value pack;
    std::string text;
    std::string err;
    if (!load_pack_file(dir, number, &pack, &text, &err)) {
        check(false, label + " reads and parses", err);
        return;
    }
    check(true, label + " reads and parses");

    check(fields_valid(pack, &err), label + " required fields valid", err);
    check(digest_matches(pack, &err), label + " embedded sha256 recomputes", err);
    check(catalog_matches(pack, catalog_root, &err), label + " matches catalog entry", err);

    std::string pack_id;
    json::read_string(pack, "pack_id", &pack_id);
    const DomainPackV2* expected = find_pack(catalog, pack_id);
    check(expected != nullptr, label + " present in loaded catalog", pack_id);
    if (expected != nullptr) {
        check(loader_matches(text, *expected, &err), label + " accepted by V2 loader", err);
    }
}

/* ------------------------------------------------------------------ */
/* Non-vacuity: the predicates reject corruption they accept clean.   */
/* ------------------------------------------------------------------ */
void run_non_vacuity(const fs::path& dir, const json::Value& catalog_root) {
    json::Value pack;
    std::string text;
    std::string err;
    if (!load_pack_file(dir, 1, &pack, &text, &err)) {
        check(false, "non-vacuity: P01 reads", err);
        return;
    }

    /* Positive control: the pristine P01 passes all three content predicates. */
    check(fields_valid(pack, &err) && digest_matches(pack, &err) &&
              catalog_matches(pack, catalog_root, &err),
          "non-vacuity: pristine P01 accepted", err);

    /* Corrupt isolation_flags with a *valid* flag: structure still parses, but
     * the digest and the catalog agreement must both reject it. */
    json::Value corrupted = pack;
    for (auto& field : corrupted.fields) {
        if (field.first == "isolation_flags" && field.second.kind == json::Value::Kind::Array) {
            field.second.items.push_back(make_string("NO_HOST_INSMOD"));
        }
    }
    check(!json_equal(corrupted, pack), "non-vacuity: isolation_flags actually changed");
    check(fields_valid(corrupted, &err), "non-vacuity: corrupted isolation_flags still parses", err);
    check(!digest_matches(corrupted, &err), "non-vacuity: corrupted isolation_flags breaks digest",
          err);
    check(!catalog_matches(corrupted, catalog_root, &err),
          "non-vacuity: corrupted isolation_flags disagrees with catalog", err);

    /* A one-byte edit in the raw file (max_worktrees 8 -> 9) is detected. */
    const std::string needle = "\"max_worktrees\": 8";
    std::string edited = text;
    const std::size_t pos = edited.find(needle);
    check(pos != std::string::npos, "non-vacuity: P01 max_worktrees field located");
    if (pos != std::string::npos) {
        edited[pos + needle.size() - 1] = '9';
        std::size_t differing = 0;
        for (std::size_t i = 0; i < edited.size() && i < text.size(); ++i) {
            if (edited[i] != text[i]) ++differing;
        }
        check(edited.size() == text.size() && differing == 1,
              "non-vacuity: exactly one byte changed", std::to_string(differing));
        const json::ParseResult reparsed = json::parse(edited);
        check(reparsed.ok, "non-vacuity: one-byte edit stays valid JSON");
        if (reparsed.ok) {
            check(!digest_matches(reparsed.value, &err),
                  "non-vacuity: one-byte edit breaks digest", err);
            check(!catalog_matches(reparsed.value, catalog_root, &err),
                  "non-vacuity: one-byte edit disagrees with catalog", err);
        }
    }

    /* A typo'd isolation flag is rejected by field validation itself. */
    std::string typo = text;
    const std::string flag = "\"DENY_HOST_BLOCKDEV_WRITE\"";
    const std::size_t flag_pos = typo.find(flag);
    check(flag_pos != std::string::npos, "non-vacuity: P01 isolation flag located");
    if (flag_pos != std::string::npos) {
        typo[flag_pos + flag.size() - 2] = 'f'; /* WRITE -> WRITf */
        const json::ParseResult reparsed = json::parse(typo);
        check(reparsed.ok, "non-vacuity: typo edit stays valid JSON");
        if (reparsed.ok) {
            check(!fields_valid(reparsed.value, &err),
                  "non-vacuity: unknown isolation flag rejected", err);
        }
    }
}

struct Case {
    const char* name;
    void (*run)();
};

fs::path g_dir;
json::Value g_catalog_root;
CatalogV2 g_catalog;

void case_manifests() {
    for (int i = 1; i <= 12; ++i) run_pack(g_dir, i, g_catalog_root, g_catalog);
}

void case_non_vacuity() { run_non_vacuity(g_dir, g_catalog_root); }

const Case kCases[] = {
    {"manifests", &case_manifests},
    {"non_vacuity", &case_non_vacuity},
};

} // namespace

int main(int argc, char** argv) {
    std::string only;
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--case" && i + 1 < argc) only = argv[++i];
    }

    const fs::path root = test_support::harness_root();
    g_dir = root / "config" / "domain_packs";
    const fs::path catalog_path = g_dir / "catalog.v2.json";

    std::string err;
    std::string catalog_text;
    check(read_text(catalog_path, &catalog_text), "catalog.v2.json readable",
          catalog_path.string());
    const json::ParseResult catalog_json = json::parse(catalog_text);
    check(catalog_json.ok, "catalog.v2.json parses", json::parse_error_name(catalog_json.error));
    if (catalog_json.ok) g_catalog_root = catalog_json.value;

    const LoadCatalogResult loaded = cyber::domain::v2::load_catalog_v2(catalog_path);
    check(loaded.ok, "catalog loads through V2 loader", loaded.error);
    if (loaded.ok) {
        g_catalog = loaded.catalog;
        check(g_catalog.packs.size() == 12, "catalog holds 12 packs",
              std::to_string(g_catalog.packs.size()));

        /* The catalog and the 12 files must agree on ids and rights. */
        for (int i = 1; i <= 12; ++i) {
            const std::string name = pack_label(i) + ".json";
            json::Value pack;
            std::string text;
            std::string read_err;
            if (!load_pack_file(g_dir, i, &pack, &text, &read_err)) {
                check(false, name + " id/rights readable", read_err);
                continue;
            }
            std::string pack_id;
            std::string rights;
            json::read_string(pack, "pack_id", &pack_id);
            json::read_string(pack, "rights_policy", &rights);
            const DomainPackV2* entry = find_pack(g_catalog, pack_id);
            check(entry != nullptr, name + " pack id exists in catalog", pack_id);
            if (entry != nullptr) {
                check(cyber::domain::v2::rights_policy_name(entry->rights_policy) == rights,
                      name + " rights policy agrees with catalog",
                      std::string(cyber::domain::v2::rights_policy_name(entry->rights_policy)) +
                          " vs " + rights);
            }
        }
    }

    if (!catalog_json.ok || !loaded.ok) {
        std::cerr << "catalog unusable; cannot run per-pack checks\n";
        return 1;
    }

    bool matched = false;
    for (const Case& c : kCases) {
        if (!only.empty() && only != c.name) continue;
        matched = true;
        std::cout << "== case " << c.name << " ==\n";
        c.run();
    }
    if (!only.empty() && !matched) {
        std::cerr << "unknown case: " << only << "\n";
        return 2;
    }

    std::cout << g_passed << " passed, " << g_failed << " failed\n";
    return g_failed == 0 ? 0 : 1;
}
