#include "cyber/kg.hpp"
#include "cyber/shell_spawn.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <unordered_set>
#include <utility>
#include <vector>

namespace cyber::kg {

std::string_view refactor_op_kind_name(RefactorOpKind kind) noexcept {
    switch (kind) {
        case RefactorOpKind::RenameSymbol:    return "rename_symbol";
        case RefactorOpKind::ExtractFunction: return "extract_function";
        case RefactorOpKind::ChangeSignature: return "change_signature";
        case RefactorOpKind::MoveMember:      return "move_member";
    }
    return "unknown";
}

std::string_view refactor_refusal_name(RefactorRefusal r) noexcept {
    switch (r) {
        case RefactorRefusal::None:             return "none";
        case RefactorRefusal::EmptyWorkspace:   return "empty_workspace";
        case RefactorRefusal::WorkspaceMissing: return "workspace_missing";
        case RefactorRefusal::NothingToDo:      return "nothing_to_do";
        case RefactorRefusal::InvalidIdentifier:return "invalid_identifier";
        case RefactorRefusal::UnknownSymbol:    return "unknown_symbol";
        case RefactorRefusal::AmbiguousSymbol:  return "ambiguous_symbol";
        case RefactorRefusal::NameCollision:    return "name_collision";
        case RefactorRefusal::ReferenceNotFound:return "reference_not_found";
        case RefactorRefusal::TargetNotFound:   return "target_not_found";
        case RefactorRefusal::CapturesLocal:    return "captures_local";
        case RefactorRefusal::EditOverlap:      return "edit_overlap";
        case RefactorRefusal::EditOutOfRange:   return "edit_out_of_range";
        case RefactorRefusal::ScratchFailed:    return "scratch_failed";
        case RefactorRefusal::CompileFailed:    return "compile_failed";
        case RefactorRefusal::AtomicWriteFailed:return "atomic_write_failed";
        case RefactorRefusal::VerificationFailed:return "verification_failed";
        case RefactorRefusal::StaleAnchor:      return "stale_anchor";
        case RefactorRefusal::AlreadyApplied:    return "already_applied";
    }
    return "unknown";
}

namespace {

namespace fs = std::filesystem;

/* ------------------------------------------------------------------------- */
/* Small primitives                                                          */
/* ------------------------------------------------------------------------- */

bool is_ident_start(char c) noexcept {
    const unsigned char u = static_cast<unsigned char>(c);
    return std::isalpha(u) != 0 || c == '_';
}

bool is_ident_char(char c) noexcept {
    const unsigned char u = static_cast<unsigned char>(c);
    return std::isalnum(u) != 0 || c == '_';
}

bool is_identifier(std::string_view s) noexcept {
    if (s.empty() || !is_ident_start(s.front())) return false;
    for (char c : s) {
        if (!is_ident_char(c)) return false;
    }
    return true;
}

bool is_reserved_word(std::string_view s) {
    static const std::unordered_set<std::string_view> kKeywords = {
        "alignas", "alignof", "and", "and_eq", "asm", "auto", "bitand", "bitor",
        "bool", "break", "case", "catch", "char", "char8_t", "char16_t", "char32_t",
        "class", "compl", "concept", "const", "consteval", "constexpr", "constinit",
        "const_cast", "continue", "co_await", "co_return", "co_yield", "decltype",
        "default", "delete", "do", "double", "dynamic_cast", "else", "enum",
        "explicit", "export", "extern", "false", "float", "for", "friend", "goto",
        "if", "inline", "int", "long", "mutable", "namespace", "new", "noexcept",
        "not", "not_eq", "nullptr", "operator", "or", "or_eq", "private",
        "protected", "public", "register", "reinterpret_cast", "requires",
        "return", "short", "signed", "sizeof", "static", "static_assert",
        "static_cast", "struct", "switch", "template", "this", "thread_local",
        "throw", "true", "try", "typedef", "typeid", "typename", "union",
        "unsigned", "using", "virtual", "void", "volatile", "wchar_t", "while",
        "xor", "xor_eq"
    };
    return kKeywords.count(s) != 0;
}

std::string sha256_of(std::string_view s) {
    return cyber::core::sha256_hex(s);
}

bool read_file(const fs::path& p, std::string& out) {
    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) return false;
    std::ostringstream oss;
    oss << ifs.rdbuf();
    out = oss.str();
    return true;
}

bool write_file_direct(const fs::path& p, std::string_view content) {
    std::error_code ec;
    if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    return ofs.good();
}

/* Write via a sibling temp file + rename, so readers see either the old or the
 * new bytes, never a torn file. */
bool atomic_write(const fs::path& p, std::string_view content, std::string& err) {
    std::error_code ec;
    if (p.has_parent_path()) fs::create_directories(p.parent_path(), ec);
    fs::path tmp = p;
    tmp += ".cyber_tmp";
    if (!write_file_direct(tmp, content)) {
        err = "failed to write scratch file " + tmp.string();
        return false;
    }
    fs::rename(tmp, p, ec);
    if (ec) {
        std::error_code rec;
        fs::remove(tmp, rec);
        err = "rename failed for " + p.string() + ": " + ec.message();
        return false;
    }
    return true;
}

std::string_view token_text(std::string_view src, const Token& t) noexcept {
    if (t.offset > src.size() || t.length > src.size() - t.offset) return {};
    return src.substr(t.offset, t.length);
}

std::string shell_quote(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('\'');
    for (char c : s) {
        if (c == '\'') out += "'\\''";
        else out.push_back(c);
    }
    out.push_back('\'');
    return out;
}

void replace_all(std::string& s, std::string_view from, std::string_view to) {
    if (from.empty()) return;
    std::string out;
    out.reserve(s.size());
    size_t pos = 0;
    while (true) {
        const size_t hit = s.find(from, pos);
        if (hit == std::string::npos) {
            out.append(s, pos, std::string::npos);
            break;
        }
        out.append(s, pos, hit - pos);
        out.append(to);
        pos = hit + from.size();
    }
    s = std::move(out);
}

uint32_t line_start_of(std::string_view s, uint32_t pos) noexcept {
    if (pos > s.size()) pos = static_cast<uint32_t>(s.size());
    while (pos > 0 && s[pos - 1] != '\n') --pos;
    return pos;
}

/* ------------------------------------------------------------------------- */
/* Workspace model                                                           */
/* ------------------------------------------------------------------------- */

struct SourceFile {
    std::string    rel;
    fs::path       abs;
    std::string    content;
    SourceLanguage lang = SourceLanguage::Unknown;
};

struct SymbolInfo {
    std::string name;
    std::string qname;
    std::string path;
    std::string kind;
    AstSpan     span{};
};

struct ParsedWorkspace {
    std::vector<SourceFile>     files;
    std::vector<SymbolInfo>     symbols;
    std::vector<ExtractedEdge>  edges;
};

bool load_workspace(const fs::path& root, ParsedWorkspace& ws,
                    RefactorRefusal& refusal, std::string& detail) {
    std::error_code ec;
    if (!fs::exists(root, ec) || !fs::is_directory(root, ec)) {
        refusal = RefactorRefusal::WorkspaceMissing;
        detail  = "workspace_root does not exist or is not a directory: " + root.string();
        return false;
    }

    auto it = fs::recursive_directory_iterator(root, fs::directory_options::skip_permission_denied, ec);
    const auto end = fs::recursive_directory_iterator();
    while (it != end) {
        if (ec) {
            ec.clear();
            it.increment(ec);
            continue;
        }
        const fs::directory_entry& entry = *it;
        std::error_code e2;
        if (entry.is_directory(e2)) {
            const std::string name = entry.path().filename().string();
            if (name == ".git" || name == "build" || name == ".cyber" || name == "node_modules") {
                it.disable_recursion_pending();
            }
            it.increment(ec);
            continue;
        }
        if (!entry.is_regular_file(e2)) {
            it.increment(ec);
            continue;
        }
        const std::string rel = fs::relative(entry.path(), root, e2).generic_string();
        const SourceLanguage lang = detect_language(entry.path().string());
        if (!rel.empty() && lang != SourceLanguage::Unknown) {
            SourceFile sf;
            sf.rel  = rel;
            sf.abs  = entry.path();
            sf.lang = lang;
            if (read_file(entry.path(), sf.content)) ws.files.push_back(std::move(sf));
        }
        it.increment(ec);
    }

    std::sort(ws.files.begin(), ws.files.end(),
              [](const SourceFile& a, const SourceFile& b) { return a.rel < b.rel; });

    AstIngestor ingestor;
    for (const SourceFile& f : ws.files) {
        const ParseResult pr = ingestor.parse_file("workspace", f.rel, f.content, f.lang);
        for (const ExtractedSymbol& s : pr.symbols) {
            ws.symbols.push_back({s.name, s.qname, s.path, s.kind, s.span});
        }
        for (const ExtractedEdge& e : pr.edges) ws.edges.push_back(e);
    }
    return true;
}

const SourceFile* find_file(const ParsedWorkspace& ws, std::string_view rel) {
    for (const SourceFile& f : ws.files) {
        if (f.rel == rel) return &f;
    }
    return nullptr;
}

std::set<std::string> qnames_for(const ParsedWorkspace& ws, std::string_view name) {
    std::set<std::string> out;
    for (const SymbolInfo& s : ws.symbols) {
        if (s.name == name) out.insert(s.qname);
    }
    return out;
}

/* ------------------------------------------------------------------------- */
/* Word + comment scanning (no regex)                                         */
/* ------------------------------------------------------------------------- */

void collect_word_edits(std::string_view text, uint32_t base, std::string_view word,
                        std::string_view replacement, const std::string& file,
                        const std::string& rationale, std::vector<RefactorEdit>& out) {
    if (word.empty()) return;
    size_t pos = 0;
    while (pos + word.size() <= text.size()) {
        const size_t hit = text.find(word, pos);
        if (hit == std::string_view::npos) break;
        const bool left_ok  = hit == 0 || !is_ident_char(text[hit - 1]);
        const bool right_ok = hit + word.size() == text.size() ||
                              !is_ident_char(text[hit + word.size()]);
        if (left_ok && right_ok) {
            out.push_back({file, base + static_cast<uint32_t>(hit),
                           static_cast<uint32_t>(word.size()), std::string(replacement), rationale});
        }
        pos = hit + word.size();
    }
}

uint32_t count_word(std::string_view text, std::string_view word) {
    uint32_t n = 0;
    size_t pos = 0;
    while (pos + word.size() <= text.size()) {
        const size_t hit = text.find(word, pos);
        if (hit == std::string_view::npos) break;
        const bool left_ok  = hit == 0 || !is_ident_char(text[hit - 1]);
        const bool right_ok = hit + word.size() == text.size() ||
                              !is_ident_char(text[hit + word.size()]);
        if (left_ok && right_ok) ++n;
        pos = hit + word.size();
    }
    return n;
}

struct ByteSpan {
    uint32_t start = 0;
    uint32_t end   = 0;
};

/* Best-effort comment spans for the language families the lexer supports.
 * String/char literals are skipped so a comment marker inside a string is not
 * mistaken for a comment. */
std::vector<ByteSpan> comment_spans(std::string_view src, SourceLanguage lang) {
    std::vector<ByteSpan> out;
    const bool c_like = (lang == SourceLanguage::Cpp || lang == SourceLanguage::CSharp ||
                         lang == SourceLanguage::Java || lang == SourceLanguage::Go ||
                         lang == SourceLanguage::Rust || lang == SourceLanguage::TypeScript ||
                         lang == SourceLanguage::JavaScript || lang == SourceLanguage::Kotlin ||
                         lang == SourceLanguage::Swift || lang == SourceLanguage::Scala ||
                         lang == SourceLanguage::Zig || lang == SourceLanguage::Php);
    const bool hash_like = (lang == SourceLanguage::Python || lang == SourceLanguage::Ruby ||
                            lang == SourceLanguage::Php);
    const bool dash_like = (lang == SourceLanguage::Sql || lang == SourceLanguage::Lua ||
                            lang == SourceLanguage::Haskell);

    const size_t n = src.size();
    size_t i = 0;
    while (i < n) {
        const char c = src[i];
        if (c == '"' || c == '\'') {
            const char quote = c;
            ++i;
            while (i < n) {
                if (src[i] == '\\' && i + 1 < n) { i += 2; continue; }
                if (src[i] == quote) { ++i; break; }
                ++i;
            }
            continue;
        }
        if (c_like && c == '/' && i + 1 < n && src[i + 1] == '/') {
            const uint32_t start = static_cast<uint32_t>(i);
            while (i < n && src[i] != '\n') ++i;
            out.push_back({start, static_cast<uint32_t>(i)});
            continue;
        }
        if (c_like && c == '/' && i + 1 < n && src[i + 1] == '*') {
            const uint32_t start = static_cast<uint32_t>(i);
            i += 2;
            while (i + 1 < n && !(src[i] == '*' && src[i + 1] == '/')) ++i;
            i = (i + 1 < n) ? i + 2 : n;
            out.push_back({start, static_cast<uint32_t>(i)});
            continue;
        }
        if (hash_like && c == '#') {
            const uint32_t start = static_cast<uint32_t>(i);
            while (i < n && src[i] != '\n') ++i;
            out.push_back({start, static_cast<uint32_t>(i)});
            continue;
        }
        if (dash_like && c == '-' && i + 1 < n && src[i + 1] == '-') {
            const uint32_t start = static_cast<uint32_t>(i);
            while (i < n && src[i] != '\n') ++i;
            out.push_back({start, static_cast<uint32_t>(i)});
            continue;
        }
        ++i;
    }
    return out;
}

/* ------------------------------------------------------------------------- */
/* Planning                                                                  */
/* ------------------------------------------------------------------------- */

struct PlanFragment {
    RefactorRefusal          refusal = RefactorRefusal::None;
    std::string              detail;
    std::vector<RefactorEdit> edits;
    std::vector<std::string> op_descriptions;
    /* The op's post-state already holds: re-applying must be a typed no-op,
     * never a second edit at shifted offsets. */
    bool                     already_applied = false;
};

bool fail(PlanFragment& f, RefactorRefusal r, std::string d) {
    f.refusal = r;
    f.detail  = std::move(d);
    return false;
}

bool plan_rename(const RefactorOp& op, const ParsedWorkspace& ws, PlanFragment& frag) {
    if (!is_identifier(op.old_symbol) || !is_identifier(op.new_symbol)) {
        return fail(frag, RefactorRefusal::InvalidIdentifier,
                    "rename requires identifier old/new symbols");
    }
    if (is_reserved_word(op.new_symbol)) {
        return fail(frag, RefactorRefusal::InvalidIdentifier,
                    "new symbol is a reserved word: " + op.new_symbol);
    }
    if (op.old_symbol == op.new_symbol) {
        return fail(frag, RefactorRefusal::NothingToDo, "old and new symbol are identical");
    }

    const std::set<std::string> qnames = qnames_for(ws, op.old_symbol);
    if (qnames.empty()) {
        // Idempotence: the old symbol is gone and the new one is already in the
        // AST, so the rename has been applied. Report a typed no-op instead of
        // a second edit (or a misleading "unknown symbol").
        if (!qnames_for(ws, op.new_symbol).empty()) {
            frag.already_applied = true;
            frag.op_descriptions.push_back("rename_symbol already applied " + op.old_symbol +
                                           " -> " + op.new_symbol);
            return true;
        }
        return fail(frag, RefactorRefusal::UnknownSymbol,
                    "no AST/KG symbol named " + op.old_symbol);
    }
    if (qnames.size() > 1) {
        return fail(frag, RefactorRefusal::AmbiguousSymbol,
                    "symbol " + op.old_symbol + " resolves to " +
                    std::to_string(qnames.size()) + " distinct qnames");
    }
    for (const SymbolInfo& s : ws.symbols) {
        if (s.name == op.new_symbol) {
            return fail(frag, RefactorRefusal::NameCollision,
                        "AST symbol already named " + op.new_symbol + " at " + s.path);
        }
    }

    uint64_t refs = 0;
    uint64_t string_hits = 0;
    uint64_t comment_hits = 0;
    for (const SourceFile& f : ws.files) {
        const std::vector<Token> toks = tokenize_source(f.content, f.lang);
        for (const Token& t : toks) {
            const std::string_view sv = token_text(f.content, t);
            if (t.kind == TokenKind::Identifier) {
                if (sv == op.new_symbol) {
                    return fail(frag, RefactorRefusal::NameCollision,
                                "identifier already named " + op.new_symbol + " in " + f.rel);
                }
                if (sv == op.old_symbol) {
                    frag.edits.push_back({f.rel, t.offset, t.length, op.new_symbol,
                                          "rename_symbol identifier in " + f.rel});
                    ++refs;
                }
            } else if (t.kind == TokenKind::StringLiteral && sv.size() >= 2) {
                const char q = sv.front();
                if ((q == '"' || q == '\'') && sv.back() == q) {
                    const std::string_view inner = sv.substr(1, sv.size() - 2);
                    const uint32_t hits = count_word(inner, op.old_symbol);
                    string_hits += hits;
                    if (hits != 0 && op.rename_in_strings_and_comments) {
                        collect_word_edits(inner, t.offset + 1, op.old_symbol, op.new_symbol,
                                           f.rel, "rename_symbol string literal (requested)",
                                           frag.edits);
                    }
                }
            }
        }
        for (const ByteSpan& span : comment_spans(f.content, f.lang)) {
            const std::string_view text = std::string_view(f.content).substr(
                span.start, static_cast<size_t>(span.end - span.start));
            comment_hits += count_word(text, op.old_symbol);
            if (op.rename_in_strings_and_comments) {
                collect_word_edits(text, span.start, op.old_symbol, op.new_symbol, f.rel,
                                   "rename_symbol comment (requested)", frag.edits);
            }
        }
    }

    if (refs == 0) {
        return fail(frag, RefactorRefusal::ReferenceNotFound,
                    "no identifier reference to " + op.old_symbol + " found");
    }

    std::ostringstream desc;
    desc << "rename_symbol " << op.old_symbol << " -> " << op.new_symbol
         << " refs=" << refs;
    if (!op.rename_in_strings_and_comments) {
        desc << " skipped_strings=" << string_hits << " skipped_comments=" << comment_hits;
    } else {
        desc << " string_hits=" << string_hits << " comment_hits=" << comment_hits;
    }
    frag.op_descriptions.push_back(desc.str());
    return true;
}

bool plan_change_signature(const RefactorOp& op, const ParsedWorkspace& ws,
                           PlanFragment& frag) {
    if (!is_identifier(op.old_symbol) || op.old_signature.empty()) {
        return fail(frag, RefactorRefusal::InvalidIdentifier,
                    "change_signature requires old_symbol and old_signature");
    }
    const std::set<std::string> qnames = qnames_for(ws, op.old_symbol);
    if (qnames.empty()) {
        return fail(frag, RefactorRefusal::UnknownSymbol,
                    "no AST/KG symbol named " + op.old_symbol);
    }

    uint32_t applied = 0;
    for (const SymbolInfo& s : ws.symbols) {
        if (s.name != op.old_symbol) continue;
        const SourceFile* f = find_file(ws, s.path);
        if (f == nullptr) continue;
        if (s.span.start_byte > s.span.end_byte || s.span.end_byte > f->content.size()) continue;
        const std::string_view body(f->content.data() + s.span.start_byte,
                                    s.span.end_byte - s.span.start_byte);
        const size_t pos = body.find(op.old_signature);
        if (pos == std::string_view::npos) continue;
        if (body.find(op.old_signature, pos + 1) != std::string_view::npos) {
            return fail(frag, RefactorRefusal::AmbiguousSymbol,
                        "old_signature occurs more than once in " + s.qname);
        }
        frag.edits.push_back({f->rel, s.span.start_byte + static_cast<uint32_t>(pos),
                              static_cast<uint32_t>(op.old_signature.size()), op.new_signature,
                              "change_signature " + s.qname});
        ++applied;
    }
    if (applied == 0) {
        // Idempotence: the new signature already sits in the AST span.
        if (!op.new_signature.empty()) {
            for (const SymbolInfo& s : ws.symbols) {
                if (s.name != op.old_symbol) continue;
                const SourceFile* f = find_file(ws, s.path);
                if (f == nullptr || s.span.end_byte > f->content.size()) continue;
                const std::string_view body(f->content.data() + s.span.start_byte,
                                            s.span.end_byte - s.span.start_byte);
                if (body.find(op.new_signature) != std::string_view::npos) {
                    frag.already_applied = true;
                    frag.op_descriptions.push_back(
                        "change_signature already applied " + op.old_symbol + " " +
                        op.new_signature);
                    return true;
                }
            }
        }
        return fail(frag, RefactorRefusal::TargetNotFound,
                    "old_signature not found in any AST span of " + op.old_symbol);
    }
    frag.op_descriptions.push_back("change_signature " + op.old_symbol + " " +
                                   op.old_signature + " -> " + op.new_signature);
    return true;
}

bool plan_move_member(const RefactorOp& op, const ParsedWorkspace& ws, PlanFragment& frag) {
    if (!is_identifier(op.old_symbol)) {
        return fail(frag, RefactorRefusal::InvalidIdentifier,
                    "move_member requires old_symbol");
    }
    std::vector<const SymbolInfo*> matches;
    for (const SymbolInfo& s : ws.symbols) {
        if (s.name == op.old_symbol) matches.push_back(&s);
    }
    if (matches.empty()) {
        return fail(frag, RefactorRefusal::UnknownSymbol,
                    "no AST/KG symbol named " + op.old_symbol);
    }
    if (matches.size() > 1) {
        return fail(frag, RefactorRefusal::AmbiguousSymbol,
                    "move_member requires a single definition of " + op.old_symbol);
    }
    const SymbolInfo& sym = *matches.front();
    const SourceFile* src = find_file(ws, sym.path);
    if (src == nullptr) {
        return fail(frag, RefactorRefusal::TargetNotFound, "source file missing: " + sym.path);
    }
    if (sym.span.start_byte >= sym.span.end_byte || sym.span.end_byte > src->content.size()) {
        return fail(frag, RefactorRefusal::EditOutOfRange, "invalid symbol span");
    }
    const std::string target_rel = op.target_file.empty() ? src->rel : op.target_file;
    const SourceFile* dst = find_file(ws, target_rel);
    if (dst == nullptr) {
        return fail(frag, RefactorRefusal::TargetNotFound,
                    "target file not found: " + target_rel);
    }
    if (!op.target_file.empty() && target_rel == sym.path) {
        // Idempotence: the member already lives in the destination file.
        frag.already_applied = true;
        frag.op_descriptions.push_back("move_member already applied " + sym.qname + " -> " +
                                       target_rel);
        return true;
    }
    if (dst != src) {
        for (const Token& t : tokenize_source(dst->content, dst->lang)) {
            if (t.kind == TokenKind::Identifier && token_text(dst->content, t) == op.old_symbol) {
                return fail(frag, RefactorRefusal::NameCollision,
                            "target file already references " + op.old_symbol);
            }
        }
    }

    uint32_t remove_end = sym.span.end_byte;
    if (remove_end < src->content.size() && src->content[remove_end] == '\n') ++remove_end;
    const std::string moved = src->content.substr(sym.span.start_byte,
                                                  sym.span.end_byte - sym.span.start_byte);
    frag.edits.push_back({src->rel, sym.span.start_byte, remove_end - sym.span.start_byte, "",
                          "move_member remove " + sym.qname});
    frag.edits.push_back({dst->rel, static_cast<uint32_t>(dst->content.size()), 0,
                          "\n" + moved + "\n", "move_member insert " + sym.qname});
    frag.op_descriptions.push_back("move_member " + sym.qname + " -> " + target_rel);
    return true;
}

bool plan_extract_function(const RefactorOp& op, const ParsedWorkspace& ws,
                           PlanFragment& frag) {
    if (!is_identifier(op.new_symbol)) {
        return fail(frag, RefactorRefusal::InvalidIdentifier,
                    "extract_function requires a valid new_symbol");
    }
    const SourceFile* f = find_file(ws, op.file);
    if (f == nullptr) {
        return fail(frag, RefactorRefusal::TargetNotFound, "file not found: " + op.file);
    }
    if (op.selection_start >= op.selection_end || op.selection_end > f->content.size()) {
        return fail(frag, RefactorRefusal::EditOutOfRange, "invalid extraction selection");
    }
    {
        // Idempotence: the wrapper exists and the selection is already its call.
        const std::string_view selected_now =
            std::string_view(f->content).substr(op.selection_start,
                                                op.selection_end - op.selection_start);
        const std::string call = op.new_symbol + "();";
        bool wrapper_exists = false;
        for (const SymbolInfo& s : ws.symbols) {
            if (s.name == op.new_symbol) { wrapper_exists = true; break; }
        }
        std::string_view trimmed = selected_now;
        while (!trimmed.empty() &&
               std::isspace(static_cast<unsigned char>(trimmed.front())) != 0) {
            trimmed.remove_prefix(1);
        }
        while (!trimmed.empty() &&
               std::isspace(static_cast<unsigned char>(trimmed.back())) != 0) {
            trimmed.remove_suffix(1);
        }
        // After the first apply the selection offsets are shifted by the
        // inserted wrapper, so also accept the call existing anywhere.
        if (wrapper_exists && (trimmed == call || f->content.find(call) != std::string::npos)) {
            frag.already_applied = true;
            frag.op_descriptions.push_back("extract_function already applied " + op.new_symbol);
            return true;
        }
    }
    for (const SymbolInfo& s : ws.symbols) {
        if (s.name == op.new_symbol) {
            return fail(frag, RefactorRefusal::NameCollision,
                        "symbol already named " + op.new_symbol);
        }
    }

    const SymbolInfo* enclosing = nullptr;
    for (const SymbolInfo& s : ws.symbols) {
        if (s.kind != "function" || s.path != f->rel) continue;
        if (s.span.start_byte <= op.selection_start && s.span.end_byte >= op.selection_end) {
            if (enclosing == nullptr || s.span.end_byte - s.span.start_byte <
                                        enclosing->span.end_byte - enclosing->span.start_byte) {
                enclosing = &s;
            }
        }
    }
    if (enclosing == nullptr) {
        return fail(frag, RefactorRefusal::TargetNotFound,
                    "selection is not inside an AST function span");
    }

    const std::string_view selected =
        std::string_view(f->content).substr(op.selection_start,
                                            op.selection_end - op.selection_start);

    /* Capture analysis: an identifier used by the selection that was declared
     * as a local in the enclosing prefix cannot be extracted without params. */
    const std::string_view prefix =
        std::string_view(f->content).substr(enclosing->span.start_byte,
                                            op.selection_start - enclosing->span.start_byte);
    const std::vector<Token> prefix_toks = tokenize_source(prefix, f->lang);
    std::unordered_set<std::string> locals;
    for (size_t i = 0; i + 1 < prefix_toks.size(); ++i) {
        if (prefix_toks[i].kind != TokenKind::Identifier) continue;
        const std::string_view name = token_text(prefix, prefix_toks[i]);
        const std::string_view next = token_text(prefix, prefix_toks[i + 1]);
        if (next == "=" || next == ";" || next == "," || next == ")" || next == "{" ||
            next == "[" || next == ":") {
            if (i > 0) {
                const TokenKind prev = prefix_toks[i - 1].kind;
                if (prev == TokenKind::Identifier || prev == TokenKind::RAngle ||
                    prev == TokenKind::Operator) {
                    locals.insert(std::string(name));
                }
            }
        }
    }
    for (const Token& t : tokenize_source(selected, f->lang)) {
        if (t.kind != TokenKind::Identifier) continue;
        const std::string name(token_text(selected, t));
        if (is_reserved_word(name)) continue;
        if (locals.count(name) != 0) {
            return fail(frag, RefactorRefusal::CapturesLocal,
                        "extraction would capture local '" + name + "'");
        }
    }

    const uint32_t insert_at = line_start_of(f->content, enclosing->span.start_byte);
    std::string wrapper = "static auto ";
    wrapper += op.new_symbol;
    wrapper += "() {\n";
    wrapper.append(selected);
    wrapper += "\n}\n\n";
    frag.edits.push_back({f->rel, insert_at, 0, wrapper,
                          "extract_function define " + op.new_symbol});
    frag.edits.push_back({f->rel, op.selection_start,
                          op.selection_end - op.selection_start,
                          op.new_symbol + "();", "extract_function call " + op.new_symbol});
    frag.op_descriptions.push_back("extract_function " + op.new_symbol + " from " +
                                   enclosing->qname);
    return true;
}

std::vector<RefactorOp> normalize_ops(const RefactorPlan& plan, RefactorRefusal& refusal,
                                      std::string& detail) {
    if (!plan.ops.empty()) return plan.ops;
    if (!plan.old_symbol.empty() || !plan.new_symbol.empty()) {
        RefactorOp op;
        op.kind       = RefactorOpKind::RenameSymbol;
        op.old_symbol = plan.old_symbol;
        op.new_symbol = plan.new_symbol;
        return {op};
    }
    refusal = RefactorRefusal::NothingToDo;
    detail  = "no typed ops (legacy file move is not a typed op; use MoveMember)";
    return {};
}

std::vector<RefactorEdit> normalize_edits(std::vector<RefactorEdit> edits,
                                         RefactorRefusal& refusal, std::string& detail) {
    std::sort(edits.begin(), edits.end(), [](const RefactorEdit& a, const RefactorEdit& b) {
        if (a.file != b.file) return a.file < b.file;
        if (a.start != b.start) return a.start < b.start;
        if (a.length != b.length) return a.length < b.length;
        return a.replacement < b.replacement;
    });
    std::vector<RefactorEdit> out;
    out.reserve(edits.size());
    for (RefactorEdit& e : edits) {
        if (!out.empty() && out.back().file == e.file && out.back().start == e.start &&
            out.back().length == e.length) {
            if (out.back().replacement != e.replacement) {
                refusal = RefactorRefusal::EditOverlap;
                detail  = "conflicting replacements at " + e.file + ":" +
                          std::to_string(e.start);
                return {};
            }
            continue; // exact duplicate
        }
        if (!out.empty() && out.back().file == e.file &&
            static_cast<size_t>(e.start) <
                static_cast<size_t>(out.back().start) + out.back().length) {
            refusal = RefactorRefusal::EditOverlap;
            detail  = "overlapping edits at " + e.file + ":" + std::to_string(e.start);
            return {};
        }
        out.push_back(std::move(e));
    }
    return out;
}

struct FilePlan {
    std::string rel;
    std::string before;
    std::string after;
    std::vector<RefactorEdit> edits;
};

bool apply_edits_to_text(std::string_view src, const std::vector<RefactorEdit>& edits,
                        std::string& out, RefactorRefusal& refusal, std::string& detail) {
    out.clear();
    out.reserve(src.size() + 256);
    size_t cursor = 0;
    for (const RefactorEdit& e : edits) {
        if (e.start < cursor) {
            refusal = RefactorRefusal::EditOverlap;
            detail  = "edit starts before the previous edit ended at " + e.file;
            return false;
        }
        if (e.start > src.size() || static_cast<size_t>(e.start) + e.length > src.size()) {
            refusal = RefactorRefusal::EditOutOfRange;
            detail  = "edit out of range at " + e.file + ":" + std::to_string(e.start);
            return false;
        }
        out.append(src.substr(cursor, e.start - cursor));
        out.append(e.replacement);
        cursor = static_cast<size_t>(e.start) + e.length;
    }
    out.append(src.substr(cursor));
    return true;
}

bool materialize(const ParsedWorkspace& ws, const std::vector<RefactorEdit>& edits,
                 std::map<std::string, FilePlan>& out, RefactorRefusal& refusal,
                 std::string& detail) {
    std::map<std::string, std::vector<RefactorEdit>> grouped;
    for (const RefactorEdit& e : edits) grouped[e.file].push_back(e);
    for (auto& [rel, group] : grouped) {
        const SourceFile* f = find_file(ws, rel);
        if (f == nullptr) {
            refusal = RefactorRefusal::EditOutOfRange;
            detail  = "edit targets unknown file: " + rel;
            return false;
        }
        FilePlan fp;
        fp.rel    = rel;
        fp.before = f->content;
        fp.edits  = group;
        if (!apply_edits_to_text(fp.before, group, fp.after, refusal, detail)) return false;
        out.emplace(rel, std::move(fp));
    }
    return true;
}

std::string canonical_plan(const std::vector<std::string>& ops,
                           const std::vector<RefactorEdit>& edits) {
    std::ostringstream oss;
    for (const std::string& d : ops) oss << "op|" << d << '\n';
    for (const RefactorEdit& e : edits) {
        oss << "edit|" << e.file << '|' << e.start << '|' << e.length << '|'
            << e.replacement << '|' << e.rationale << '\n';
    }
    return sha256_of(oss.str());
}

struct Planned {
    bool ok = false;
    RefactorReport report;
    fs::path root;
    ParsedWorkspace ws;
    std::map<std::string, FilePlan> files;
};

Planned make_plan(const RefactorPlan& plan) {
    Planned p;
    RefactorReport& report = p.report;
    report.llm_calls_made = 0;
    RefactorReceipt& rc = report.receipt;
    rc.compile_requested = !plan.compile_command.empty();

    if (plan.workspace_root.empty()) {
        report.refusal = RefactorRefusal::EmptyWorkspace;
        report.error_message = "workspace_root is empty";
        rc.refusal = report.refusal;
        rc.refusal_detail = report.error_message;
        return p;
    }
    p.root = fs::path(plan.workspace_root);
    std::string detail;
    if (!load_workspace(p.root, p.ws, report.refusal, detail)) {
        report.error_message = detail;
        rc.refusal = report.refusal;
        rc.refusal_detail = detail;
        return p;
    }

    const std::vector<RefactorOp> ops = normalize_ops(plan, report.refusal, detail);
    if (ops.empty()) {
        report.error_message = detail;
        rc.refusal = report.refusal;
        rc.refusal_detail = detail;
        return p;
    }

    PlanFragment total;
    for (const RefactorOp& op : ops) {
        PlanFragment f;
        bool ok = false;
        switch (op.kind) {
            case RefactorOpKind::RenameSymbol:    ok = plan_rename(op, p.ws, f); break;
            case RefactorOpKind::ExtractFunction: ok = plan_extract_function(op, p.ws, f); break;
            case RefactorOpKind::ChangeSignature: ok = plan_change_signature(op, p.ws, f); break;
            case RefactorOpKind::MoveMember:      ok = plan_move_member(op, p.ws, f); break;
        }
        if (!ok) {
            report.refusal = f.refusal;
            report.error_message = f.detail;
            rc.refusal = f.refusal;
            rc.refusal_detail = f.detail;
            return p;
        }
        total.edits.insert(total.edits.end(), f.edits.begin(), f.edits.end());
        for (const std::string& d : f.op_descriptions) total.op_descriptions.push_back(d);
        if (f.already_applied) total.already_applied = true;
    }

    // Every op is already in its post-state: a typed no-op, never a second edit.
    if (total.edits.empty() && total.already_applied) {
        report.refusal = RefactorRefusal::AlreadyApplied;
        report.error_message = total.op_descriptions.empty()
                                   ? std::string("refactor already applied")
                                   : total.op_descriptions.front();
        rc.refusal = report.refusal;
        rc.refusal_detail = report.error_message;
        rc.idempotent_noop = true;
        rc.ops = total.op_descriptions;
        return p;
    }

    RefactorRefusal nref = RefactorRefusal::None;
    std::string ndetail;
    std::vector<RefactorEdit> edits = normalize_edits(std::move(total.edits), nref, ndetail);
    if (nref != RefactorRefusal::None) {
        report.refusal = nref;
        report.error_message = ndetail;
        rc.refusal = nref;
        rc.refusal_detail = ndetail;
        return p;
    }
    if (!materialize(p.ws, edits, p.files, nref, ndetail)) {
        report.refusal = nref;
        report.error_message = ndetail;
        rc.refusal = nref;
        rc.refusal_detail = ndetail;
        return p;
    }

    report.edits = edits;
    rc.ops       = total.op_descriptions;
    rc.plan_sha256 = canonical_plan(rc.ops, edits);
    for (const auto& [rel, fp] : p.files) {
        RefactorFileReceipt fr;
        fr.path          = rel;
        fr.before_sha256 = sha256_of(fp.before);
        fr.after_sha256  = sha256_of(fp.after);
        fr.edits_applied = static_cast<uint32_t>(fp.edits.size());
        rc.files.push_back(std::move(fr));
    }
    p.ok = true;
    report.success = true; // plan validity; execute clears it until the write lands
    return p;
}

/* ------------------------------------------------------------------------- */
/* Post-state AST verification                                               */
/* ------------------------------------------------------------------------- */

/* Canonical structural lines of one file: symbol identity and edge relations,
 * with spans and hashes removed so a pure shift is not a "change". */
std::vector<std::string> ast_signature(const SourceFile& f) {
    AstIngestor ingestor;
    const ParseResult pr = ingestor.parse_file("refactor", f.rel, f.content, f.lang);
    std::vector<std::string> out;
    out.reserve(pr.symbols.size() + pr.edges.size());
    for (const ExtractedSymbol& s : pr.symbols) {
        out.push_back("sym|" + s.kind + "|" + s.qname + "|" + s.path);
    }
    for (const ExtractedEdge& e : pr.edges) {
        out.push_back("edge|" + e.relation_name + "|" + e.src_qname + "|" + e.dst_qname);
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::string digest_lines(const std::vector<std::string>& lines) {
    std::string joined;
    for (const std::string& l : lines) {
        joined += l;
        joined.push_back('\n');
    }
    return sha256_of(joined);
}

/* Whole-word rename used to predict the AST delta of a rename op. */
std::string rename_word(std::string_view line, std::string_view from, std::string_view to) {
    if (from.empty()) return std::string(line);
    std::string out;
    out.reserve(line.size());
    std::size_t pos = 0;
    while (pos < line.size()) {
        const std::size_t hit = line.find(from, pos);
        if (hit == std::string_view::npos) {
            out.append(line.substr(pos));
            break;
        }
        out.append(line.substr(pos, hit - pos));
        const bool left_ok  = hit == 0 || !is_ident_char(line[hit - 1]);
        const bool right_ok = hit + from.size() == line.size() ||
                              !is_ident_char(line[hit + from.size()]);
        if (left_ok && right_ok) out.append(to);
        else out.append(line.substr(hit, from.size()));
        pos = hit + from.size();
    }
    return out;
}

/* The AST delta must be exactly the intended one: every lost line is explained
 * by a rename, a move or nothing, and every gained line is either the
 * counterpart of a lost line or the extraction's new symbol. */
bool explain_ast_diff(const std::vector<std::string>& before,
                      const std::vector<std::string>& after,
                      const RefactorPlan& plan,
                      const std::map<std::string, FilePlan>& files,
                      std::string& why) {
    std::multiset<std::string> added(after.begin(), after.end());
    std::vector<std::pair<std::string, std::string>> renames;
    std::set<std::string> introduced;
    for (const RefactorOp& op : plan.ops) {
        switch (op.kind) {
            case RefactorOpKind::RenameSymbol:
                if (!op.old_symbol.empty() && !op.new_symbol.empty()) {
                    renames.emplace_back(op.old_symbol, op.new_symbol);
                }
                break;
            case RefactorOpKind::ExtractFunction:
                if (!op.new_symbol.empty()) introduced.insert(op.new_symbol);
                break;
            default:
                break;
        }
    }
    std::vector<std::pair<std::string, std::string>> moves;
    {
        std::string move_src;
        for (const auto& [rel, fp] : files) {
            for (const RefactorEdit& e : fp.edits) {
                if (e.rationale.rfind("move_member remove ", 0) == 0) move_src = rel;
                if (e.rationale.rfind("move_member insert ", 0) == 0 && !move_src.empty()) {
                    moves.emplace_back(move_src, rel);
                }
            }
        }
    }

    for (const std::string& r : before) {
        auto exact = added.find(r);
        if (exact != added.end()) {
            added.erase(exact);
            continue;
        }
        bool ok = false;
        for (const auto& [from, to] : renames) {
            const std::string cand = rename_word(r, from, to);
            if (cand == r) continue;
            auto it = added.find(cand);
            if (it != added.end()) {
                added.erase(it);
                ok = true;
                break;
            }
        }
        if (!ok) {
            for (const auto& [src, dst] : moves) {
                std::string cand = r;
                replace_all(cand, src, dst);
                if (cand == r) continue;
                auto it = added.find(cand);
                if (it != added.end()) {
                    added.erase(it);
                    ok = true;
                    break;
                }
            }
        }
        if (!ok) {
            why = "unexplained AST loss: " + r;
            return false;
        }
    }
    for (const std::string& a : added) {
        bool ok = false;
        for (const std::string& name : introduced) {
            if (a.find(name) != std::string::npos) ok = true;
        }
        if (!ok) {
            why = "unexplained AST gain: " + a;
            return false;
        }
    }
    return true;
}

bool verify_post_state(const Planned& p, const RefactorPlan& plan, RefactorReceipt& rc,
                       std::string& why) {
    std::vector<std::string> before_lines;
    std::vector<std::string> after_lines;
    for (const auto& [rel, fp] : p.files) {
        SourceFile bf;
        bf.rel = rel;
        bf.abs = p.root / rel;
        bf.lang = detect_language(rel);
        bf.content = fp.before;
        SourceFile af = bf;
        if (!read_file(p.root / rel, af.content)) {
            why = "cannot read back " + rel;
            return false;
        }
        if (sha256_of(af.content) != sha256_of(fp.after)) {
            why = "written bytes differ from the plan for " + rel;
            return false;
        }
        // Edits are applied in pristine coordinates; earlier replacements of a
        // different length shift every later site in the written file.
        std::int64_t delta = 0;
        for (const RefactorEdit& e : fp.edits) {
            const std::int64_t at = static_cast<std::int64_t>(e.start) + delta;
            if (at < 0 || static_cast<std::uint64_t>(at) > af.content.size() ||
                e.replacement.size() > af.content.size() - static_cast<std::size_t>(at) ||
                af.content.compare(static_cast<std::size_t>(at), e.replacement.size(),
                                   e.replacement) != 0) {
                why = "intended edit not present at " + rel + ":" + std::to_string(at);
                return false;
            }
            delta += static_cast<std::int64_t>(e.replacement.size()) -
                     static_cast<std::int64_t>(e.length);
        }
        const std::vector<std::string> bl = ast_signature(bf);
        const std::vector<std::string> al = ast_signature(af);
        before_lines.insert(before_lines.end(), bl.begin(), bl.end());
        after_lines.insert(after_lines.end(), al.begin(), al.end());
    }
    std::sort(before_lines.begin(), before_lines.end());
    std::sort(after_lines.begin(), after_lines.end());
    rc.ast_digest_before = digest_lines(before_lines);
    rc.ast_digest_after  = digest_lines(after_lines);
    if (!explain_ast_diff(before_lines, after_lines, plan, p.files, why)) return false;
    rc.post_state_verified = true;
    return true;
}

/* Restore exact pre-apply bytes and prove each restore by SHA-256. */
bool restore_files(const std::map<std::string, std::string>& backups) {
    bool ok = true;
    for (const auto& [path, bytes] : backups) {
        std::string err;
        if (!atomic_write(fs::path(path), bytes, err)) {
            ok = false;
            continue;
        }
        std::string now;
        if (!read_file(fs::path(path), now) || sha256_of(now) != sha256_of(bytes)) ok = false;
    }
    return ok;
}

/* ------------------------------------------------------------------------- */
/* Scratch copy + compile gate                                               */
/* ------------------------------------------------------------------------- */

fs::path make_scratch_dir() {
    static std::atomic<uint64_t> counter{0};
    const auto stamp = static_cast<uint64_t>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    std::error_code ec;
    fs::path base = fs::temp_directory_path(ec);
    if (fs::exists("/tmp/opencode", ec) && fs::is_directory("/tmp/opencode", ec)) {
        base = "/tmp/opencode";
    }
    const fs::path dir = base / ("cyber_refactor_" + std::to_string(stamp) + "_" +
                                std::to_string(counter.fetch_add(1)));
    fs::create_directories(dir, ec);
    return dir;
}

bool copy_workspace(const fs::path& src, const fs::path& dst) {
    std::error_code ec;
    auto it = fs::recursive_directory_iterator(src, fs::directory_options::skip_permission_denied, ec);
    const auto end = fs::recursive_directory_iterator();
    while (it != end) {
        if (ec) { ec.clear(); it.increment(ec); continue; }
        const fs::directory_entry& entry = *it;
        std::error_code e2;
        const fs::path rel = fs::relative(entry.path(), src, e2);
        if (rel.empty()) { it.increment(ec); continue; }
        const std::string first = rel.begin()->string();
        if (first == ".git" || first == "build" || first == ".cyber" || first == "node_modules") {
            if (entry.is_directory(e2)) it.disable_recursion_pending();
            it.increment(ec);
            continue;
        }
        const fs::path target = dst / rel;
        if (entry.is_directory(e2)) {
            fs::create_directories(target, e2);
        } else if (entry.is_regular_file(e2)) {
            fs::create_directories(target.parent_path(), e2);
            fs::copy_file(entry.path(), target, fs::copy_options::overwrite_existing, e2);
        }
        it.increment(ec);
    }
    return true;
}

std::string expand_compile(const std::string& tmpl, const fs::path& root,
                           const std::vector<std::string>& files) {
    std::string cmd = tmpl;
    replace_all(cmd, "{root}", shell_quote(root.string()));
    std::string joined;
    for (const std::string& f : files) {
        if (!joined.empty()) joined.push_back(' ');
        joined += shell_quote(f);
    }
    replace_all(cmd, "{files}", joined);
    replace_all(cmd, "{file}", files.empty() ? std::string() : shell_quote(files.front()));
    return cmd;
}

int run_command(const std::string& cmd, std::string& output) {
    const std::string full = cmd + " 2>&1";
    /* posix_spawn with ChildEnv instead of a shell popen, per REQ-31-13. */
    const cyber::childenv::ShellOutcome run =
        cyber::childenv::run_shell(full, /*capture_stdout=*/true);
    output += run.output;
    if (run.status == -1) return -1;
    if (WIFEXITED(run.status)) return WEXITSTATUS(run.status);
    return -1;
}

struct RollbackState {
    std::map<std::string, std::string> backups; // absolute path -> exact bytes
};

} // namespace

/* ------------------------------------------------------------------------- */
/* Public entry points                                                       */
/* ------------------------------------------------------------------------- */

RefactorReport RefactorActuator::build_plan(const RefactorPlan& plan) const {
    return make_plan(plan).report;
}

RefactorReport RefactorActuator::execute(const RefactorPlan& plan) const {
    Planned p = make_plan(plan);
    RefactorReport& report = p.report;
    if (!p.ok) return report;
    report.success = false; // only a completed atomic write is success

    RefactorReceipt& rc = report.receipt;
    const bool compile_requested = !plan.compile_command.empty();
    rc.compile_requested = compile_requested;

    /* 1. Scratch apply + compile gate.  Nothing under workspace_root is
     *    touched until the scratch copy compiles. */
    if (compile_requested) {
        const fs::path scratch = make_scratch_dir();
        std::error_code ec;
        if (scratch.empty() || !fs::exists(scratch, ec)) {
            report.refusal = RefactorRefusal::ScratchFailed;
            report.error_message = "failed to create scratch directory";
            rc.refusal = report.refusal;
            rc.refusal_detail = report.error_message;
            for (RefactorFileReceipt& fr : rc.files) fr.after_sha256 = fr.before_sha256;
            return report;
        }
        copy_workspace(p.root, scratch);
        std::vector<std::string> changed;
        for (const auto& [rel, fp] : p.files) {
            const fs::path target = scratch / rel;
            std::string err;
            if (!atomic_write(target, fp.after, err)) {
                fs::remove_all(scratch, ec);
                report.refusal = RefactorRefusal::ScratchFailed;
                report.error_message = err;
                rc.refusal = report.refusal;
                rc.refusal_detail = err;
                for (RefactorFileReceipt& fr : rc.files) fr.after_sha256 = fr.before_sha256;
                return report;
            }
            changed.push_back(target.string());
        }
        const std::string cmd = expand_compile(plan.compile_command, scratch, changed);
        std::string output;
        const int rc_code = run_command(cmd, output);
        fs::remove_all(scratch, ec);
        rc.compile_ok        = (rc_code == 0);
        rc.compile_exit_code = rc_code;
        rc.compile_output    = output;
        if (rc_code != 0) {
            report.refusal = RefactorRefusal::CompileFailed;
            report.error_message = "scratch compile failed (exit " + std::to_string(rc_code) +
                                   "); nothing written";
            rc.refusal = report.refusal;
            rc.refusal_detail = report.error_message;
            for (RefactorFileReceipt& fr : rc.files) fr.after_sha256 = fr.before_sha256;
            return report;
        }
    }

    /* 2. Anchor check + atomic write, one file at a time.  Every edit site's
     *    pre-image must still be the planned bytes: a workspace changed after
     *    planning makes the byte offsets stale.  On the first stale site every
     *    file already written is restored byte-for-byte (SHA-verified) and the
     *    refusal names the site. */
    auto state = std::make_shared<RollbackState>();
    for (const auto& [rel, fp] : p.files) {
        const fs::path abs = p.root / rel;
        state->backups[abs.string()] = fp.before;
    }
    report.rollback = [state]() { return restore_files(state->backups); };

    std::map<std::string, std::string> written; // absolute path -> pre-apply bytes
    for (const auto& [rel, fp] : p.files) {
        const fs::path abs = p.root / rel;
        std::string current;
        if (!read_file(abs, current)) {
            report.refusal = RefactorRefusal::AtomicWriteFailed;
            report.error_message = "cannot read workspace file: " + rel;
            rc.refusal = report.refusal;
            rc.refusal_detail = report.error_message;
            const bool restored = restore_files(written);
            report.rolled_back = restored && !written.empty();
            rc.rolled_back = report.rolled_back;
            report.rollback = {};
            for (RefactorFileReceipt& fr : rc.files) fr.after_sha256 = fr.before_sha256;
            return report;
        }
        // The stale site is the first edit whose pre-image no longer matches.
        std::string stale;
        for (const RefactorEdit& e : fp.edits) {
            if (e.start > current.size() || e.length > current.size() - e.start ||
                current.compare(e.start, e.length, fp.before, e.start, e.length) != 0) {
                stale = rel + ":" + std::to_string(e.start);
                break;
            }
        }
        if (stale.empty() && current != fp.before) {
            // Drift outside the edit spans shifts offsets just as badly.
            stale = rel + ":" + std::to_string(fp.edits.empty() ? 0 : fp.edits.front().start);
        }
        if (!stale.empty()) {
            const bool restored = restore_files(written);
            report.refusal = RefactorRefusal::StaleAnchor;
            report.error_message =
                "stale anchor at " + stale + " (workspace changed after planning); " +
                (restored ? "rolled back " + std::to_string(written.size()) + " file(s)"
                          : std::string("ROLLBACK FAILED"));
            report.rolled_back = restored && !written.empty();
            rc.refusal = report.refusal;
            rc.refusal_detail = report.error_message;
            rc.rolled_back = report.rolled_back;
            report.rollback = {};
            for (RefactorFileReceipt& fr : rc.files) fr.after_sha256 = fr.before_sha256;
            return report;
        }
        std::string err;
        if (!atomic_write(abs, fp.after, err)) {
            const bool restored = restore_files(written);
            report.refusal = RefactorRefusal::AtomicWriteFailed;
            report.error_message =
                err + (restored ? "; rolled back atomically" : "; ROLLBACK FAILED");
            report.rolled_back = restored && !written.empty();
            rc.refusal = report.refusal;
            rc.refusal_detail = report.error_message;
            rc.rolled_back = report.rolled_back;
            report.rollback = {};
            for (RefactorFileReceipt& fr : rc.files) fr.after_sha256 = fr.before_sha256;
            return report;
        }
        written[abs.string()] = fp.before;
    }

    /* 3. Post-state verification: read back from disk, re-parse with the AST
     *    ingestor, and require the intended structural change and nothing
     *    else.  A mismatch is rolled back; success is never asserted blind. */
    {
        std::string why;
        if (!verify_post_state(p, plan, rc, why)) {
            const bool restored = restore_files(written);
            report.refusal = RefactorRefusal::VerificationFailed;
            report.error_message =
                "post-state verification failed: " + why +
                (restored ? "; rolled back atomically" : "; ROLLBACK FAILED");
            rc.refusal = report.refusal;
            rc.refusal_detail = report.error_message;
            report.rolled_back = restored && !written.empty();
            rc.rolled_back = report.rolled_back;
            report.rollback = {};
            for (RefactorFileReceipt& fr : rc.files) fr.after_sha256 = fr.before_sha256;
            return report;
        }
    }

    /* 4. Optional verification hook (legacy): rollback on false. */
    if (plan.verify_hook && !plan.verify_hook()) {
        report.refusal = RefactorRefusal::VerificationFailed;
        report.error_message = "verification hook failed; rolled back atomically";
        rc.refusal = report.refusal;
        rc.refusal_detail = report.error_message;
        report.rolled_back = restore_files(written);
        rc.rolled_back = report.rolled_back;
        report.rollback = {};
        for (RefactorFileReceipt& fr : rc.files) fr.after_sha256 = fr.before_sha256;
        return report;
    }

    /* 5. Receipt. */
    report.success     = true;
    rc.applied         = true;
    report.files_modified = static_cast<uint32_t>(p.files.size());
    for (const auto& [rel, fp] : p.files) {
        report.touched_files.push_back(rel);
        for (const RefactorEdit& e : fp.edits) {
            if (e.rationale.rfind("rename_symbol", 0) == 0) ++report.symbols_updated;
        }
    }
    for (RefactorFileReceipt& fr : rc.files) {
        const auto it = p.files.find(fr.path);
        if (it != p.files.end()) fr.after_sha256 = sha256_of(it->second.after);
    }
    return report;
}

} // namespace cyber::kg
