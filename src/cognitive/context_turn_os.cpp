#include "cyber/context_turn_os.hpp"

#include "cyber/core.hpp"
#include "cyber/json_lite.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace cyber::ctx_os {

namespace {

constexpr uint64_t kSchemaVersion = 1;

void set_error(std::string* err, std::string msg) {
    if (err != nullptr) {
        *err = std::move(msg);
    }
}

bool is_ascii_alpha(unsigned char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool is_ascii_digit(unsigned char c) noexcept {
    return c >= '0' && c <= '9';
}

bool is_ascii_alnum(unsigned char c) noexcept {
    return is_ascii_alpha(c) || is_ascii_digit(c);
}

bool is_ident_char(unsigned char c) noexcept {
    return is_ascii_alnum(c) || c == '_';
}

bool is_compound_sep(unsigned char c) noexcept {
    return c == '/' || c == '.' || c == ':' || c == '-';
}

bool is_compound_char(unsigned char c) noexcept {
    return is_ident_char(c) || is_compound_sep(c);
}

char to_ascii_lower(unsigned char c) noexcept {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return static_cast<char>(c);
}

bool is_all_digits(std::string_view s) noexcept {
    if (s.empty()) return false;
    for (const char ch : s) {
        if (!is_ascii_digit(static_cast<unsigned char>(ch))) return false;
    }
    return true;
}

bool has_structural_marker(std::string_view s) noexcept {
    for (const char ch : s) {
        const auto c = static_cast<unsigned char>(ch);
        if (c == '_' || is_compound_sep(c) || is_ascii_digit(c)) return true;
    }
    return false;
}

void push_term_if_useful(std::vector<std::string>& out, std::string_view term) {
    if (term.size() >= 2 || is_all_digits(term)) {
        out.emplace_back(term);
    }
}

std::size_t turn_footprint(const ArchivedTurn& turn) noexcept {
    return turn.role.size() + turn.content.size();
}

void append_u64_be(std::string& out, uint64_t v) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<char>((v >> shift) & 0xFFu));
    }
}

void append_lp_field(std::string& out, std::string_view field) {
    append_u64_be(out, static_cast<uint64_t>(field.size()));
    out.append(field.data(), field.size());
}

void append_lp_u64(std::string& out, uint64_t v) {
    append_u64_be(out, 8u);
    append_u64_be(out, v);
}

void append_lp_bool(std::string& out, bool b) {
    append_u64_be(out, 1u);
    out.push_back(b ? '\x01' : '\x00');
}

std::string compute_state_sha256(const ContextConfig&              config,
                                 bool                              zone_a_sealed,
                                 std::string_view                  zone_a,
                                 std::string_view                  zone_a_sha256,
                                 uint64_t                          next_entry_id,
                                 uint64_t                          next_turn_id,
                                 uint64_t                          total_turn_count,
                                 const std::vector<LedgerEntry>&   zone_b,
                                 const std::vector<ArchivedTurn>&  zone_c_vec,
                                 const std::vector<ArchivedTurn>&  zone_d_vec) {
    std::string buf;
    buf.reserve(512 + zone_a.size());
    append_lp_field(buf, "cyber.ctx_os.state.v1");
    append_lp_u64(buf, kSchemaVersion);
    append_lp_u64(buf, static_cast<uint64_t>(config.zone_c_char_budget));
    append_lp_u64(buf, static_cast<uint64_t>(config.default_page_in_top_k));
    append_lp_bool(buf, zone_a_sealed);
    append_lp_field(buf, zone_a);
    append_lp_field(buf, zone_a_sha256);
    append_lp_u64(buf, next_entry_id);
    append_lp_u64(buf, next_turn_id);
    append_lp_u64(buf, total_turn_count);

    append_lp_u64(buf, static_cast<uint64_t>(zone_b.size()));
    for (const auto& entry : zone_b) {
        append_lp_u64(buf, entry.entry_id);
        append_lp_bool(buf, entry.is_dead_end);
        append_lp_field(buf, entry.text);
        append_lp_field(buf, entry.content_sha256);
    }

    auto append_turns = [&](std::string_view tag, const std::vector<ArchivedTurn>& turns) {
        append_lp_field(buf, tag);
        append_lp_u64(buf, static_cast<uint64_t>(turns.size()));
        for (const auto& t : turns) {
            append_lp_u64(buf, t.turn_id);
            append_lp_field(buf, t.role);
            append_lp_field(buf, t.content);
            append_lp_u64(buf, static_cast<uint64_t>(t.char_count));
            append_lp_u64(buf, static_cast<uint64_t>(t.token_estimate));
            append_lp_field(buf, t.content_sha256);
            append_lp_u64(buf, static_cast<uint64_t>(t.index_terms.size()));
            for (const auto& term : t.index_terms) {
                append_lp_field(buf, term);
            }
        }
    };
    append_turns("zone_c", zone_c_vec);
    append_turns("zone_d", zone_d_vec);

    return cyber::core::sha256_hex(buf);
}

cyber::json::Value make_str(std::string s) {
    cyber::json::Value v;
    v.kind = cyber::json::Value::Kind::String;
    v.text = std::move(s);
    return v;
}

cyber::json::Value make_bool(bool b) {
    cyber::json::Value v;
    v.kind    = cyber::json::Value::Kind::Bool;
    v.boolean = b;
    return v;
}

cyber::json::Value make_u64(uint64_t u) {
    cyber::json::Value v;
    v.kind    = cyber::json::Value::Kind::Number;
    v.number  = static_cast<double>(u);
    v.literal = std::to_string(u);
    return v;
}

cyber::json::Value make_turn_json(const ArchivedTurn& t) {
    cyber::json::Value obj;
    obj.kind = cyber::json::Value::Kind::Object;
    obj.fields.emplace_back("turn_id", make_u64(t.turn_id));
    obj.fields.emplace_back("role", make_str(t.role));
    obj.fields.emplace_back("content", make_str(t.content));
    obj.fields.emplace_back("char_count", make_u64(static_cast<uint64_t>(t.char_count)));
    obj.fields.emplace_back("token_estimate", make_u64(static_cast<uint64_t>(t.token_estimate)));
    obj.fields.emplace_back("content_sha256", make_str(t.content_sha256));

    cyber::json::Value terms;
    terms.kind = cyber::json::Value::Kind::Array;
    terms.items.reserve(t.index_terms.size());
    for (const auto& term : t.index_terms) {
        terms.items.push_back(make_str(term));
    }
    obj.fields.emplace_back("index_terms", std::move(terms));
    return obj;
}

bool has_only_allowed_keys(const cyber::json::Value&               obj,
                           const std::unordered_set<std::string>&  allowed,
                           std::string*                            err,
                           std::string_view                        context) {
    for (const auto& [k, _] : obj.fields) {
        if (!allowed.contains(k)) {
            set_error(err, std::string(context) + "_unknown_field:" + k);
            return false;
        }
    }
    return true;
}

bool parse_turn_json(const cyber::json::Value& obj,
                     ArchivedTurn*             out,
                     std::string_view          zone_tag,
                     std::string*              err) {
    if (obj.kind != cyber::json::Value::Kind::Object) {
        set_error(err, std::string(zone_tag) + "_turn_not_object");
        return false;
    }
    static const std::unordered_set<std::string> kAllowed = {
        "turn_id", "role", "content", "char_count",
        "token_estimate", "content_sha256", "index_terms"
    };
    if (!has_only_allowed_keys(obj, kAllowed, err, zone_tag)) return false;

    uint64_t u_char_count = 0;
    uint64_t u_tok_est    = 0;
    if (!cyber::json::read_uint64(obj, "turn_id", &out->turn_id) ||
        !cyber::json::read_string(obj, "role", &out->role) ||
        !cyber::json::read_string(obj, "content", &out->content) ||
        !cyber::json::read_uint64(obj, "char_count", &u_char_count) ||
        !cyber::json::read_uint64(obj, "token_estimate", &u_tok_est) ||
        !cyber::json::read_string(obj, "content_sha256", &out->content_sha256) ||
        !cyber::json::read_strings(obj, "index_terms", &out->index_terms)) {
        set_error(err, std::string(zone_tag) + "_turn_missing_or_invalid_field");
        return false;
    }

    out->char_count     = static_cast<std::size_t>(u_char_count);
    out->token_estimate = static_cast<std::size_t>(u_tok_est);

    if (out->char_count != out->content.size()) {
        set_error(err, std::string(zone_tag) + "_char_count_mismatch");
        return false;
    }
    if (out->token_estimate != estimate_tokens(out->content.size())) {
        set_error(err, std::string(zone_tag) + "_token_estimate_mismatch");
        return false;
    }
    const std::string actual_sha = cyber::core::sha256_hex(out->content);
    if (actual_sha != out->content_sha256) {
        set_error(err, std::string(zone_tag) + "_content_sha256_mismatch");
        return false;
    }
    const std::vector<std::string> expected_terms = extract_index_terms(out->content);
    if (out->index_terms != expected_terms) {
        set_error(err, std::string(zone_tag) + "_index_terms_mismatch");
        return false;
    }
    return true;
}

std::string format_zone_b_line(const LedgerEntry& entry) {
    std::string line;
    line.append(entry.is_dead_end ? "[DEAD_END #" : "[INVARIANT #");
    line.append(std::to_string(entry.entry_id));
    line.append("] ");
    line.append(entry.text);
    line.push_back('\n');
    return line;
}

std::string format_turn_line(std::string_view tag, const ArchivedTurn& turn) {
    std::string line;
    line.push_back('[');
    line.append(tag);
    line.append(" #");
    line.append(std::to_string(turn.turn_id));
    line.push_back(' ');
    line.append(turn.role);
    line.append("] ");
    line.append(turn.content);
    line.push_back('\n');
    return line;
}

bool verify_turn_record(const ArchivedTurn& record,
                        std::string_view    zone_tag,
                        std::string*        err) {
    if (record.char_count != record.content.size()) {
        set_error(err, std::string(zone_tag) + "_char_count_mismatch");
        return false;
    }
    if (record.token_estimate != estimate_tokens(record.content.size())) {
        set_error(err, std::string(zone_tag) + "_token_estimate_mismatch");
        return false;
    }
    if (cyber::core::sha256_hex(record.content) != record.content_sha256) {
        set_error(err, std::string(zone_tag) + "_content_sha256_mismatch");
        return false;
    }
    return true;
}

} // namespace

std::size_t estimate_tokens(std::size_t char_count) noexcept {
    if (char_count == 0) return 0;
    return (char_count + 3u) / 4u;
}

std::vector<std::string> extract_index_terms(std::string_view text) {
    std::vector<std::string> terms;
    const std::size_t        n = text.size();
    std::size_t              i = 0;

    while (i < n) {
        while (i < n && !is_compound_char(static_cast<unsigned char>(text[i]))) {
            ++i;
        }
        if (i >= n) break;

        std::size_t j = i;
        while (j < n && is_compound_char(static_cast<unsigned char>(text[j]))) {
            ++j;
        }

        /* Trim leading and trailing compound separators. */
        std::size_t start = i;
        std::size_t end   = j;
        while (start < end && is_compound_sep(static_cast<unsigned char>(text[start]))) {
            ++start;
        }
        while (end > start && is_compound_sep(static_cast<unsigned char>(text[end - 1]))) {
            --end;
        }
        i = j;
        if (start >= end) continue;

        std::string compound;
        compound.reserve(end - start);
        for (std::size_t k = start; k < end; ++k) {
            compound.push_back(to_ascii_lower(static_cast<unsigned char>(text[k])));
        }
        push_term_if_useful(terms, compound);

        /* Split compound token on path/symbol separators (/, ., :, -). */
        std::size_t cs = 0;
        while (cs < compound.size()) {
            while (cs < compound.size() &&
                   is_compound_sep(static_cast<unsigned char>(compound[cs]))) {
                ++cs;
            }
            if (cs >= compound.size()) break;
            std::size_t ce = cs;
            while (ce < compound.size() &&
                   !is_compound_sep(static_cast<unsigned char>(compound[ce]))) {
                ++ce;
            }
            const std::string_view part(compound.data() + cs, ce - cs);
            if (part.size() < compound.size()) {
                push_term_if_useful(terms, part);
            }

            /* Also split snake_case identifiers into sub-tokens while keeping
             * the full identifier above. */
            if (part.find('_') != std::string_view::npos) {
                std::size_t us = 0;
                while (us < part.size()) {
                    while (us < part.size() && part[us] == '_') {
                        ++us;
                    }
                    if (us >= part.size()) break;
                    std::size_t ue = us;
                    while (ue < part.size() && part[ue] != '_') {
                        ++ue;
                    }
                    push_term_if_useful(terms, part.substr(us, ue - us));
                    us = ue;
                }
            }
            cs = ce;
        }
    }

    std::sort(terms.begin(), terms.end());
    terms.erase(std::unique(terms.begin(), terms.end()), terms.end());
    return terms;
}

ContextTurnOS::ContextTurnOS(ContextConfig config)
    : config_(config),
      zone_a_sha256_(cyber::core::sha256_hex("")) {}

bool ContextTurnOS::set_zone_a_prefix(std::string prefix, std::string* err) {
    if (zone_a_sealed_) {
        const bool same = (prefix == zone_a_);
        set_error(err, same ? "zone_a_already_sealed: identical_bytes"
                            : "zone_a_already_sealed: content_differs");
        return false;
    }
    if (total_turn_count_ > 0) {
        set_error(err, "zone_a_locked_after_turns: seal Zone A before appending turns");
        return false;
    }
    zone_a_        = std::move(prefix);
    zone_a_sha256_ = cyber::core::sha256_hex(zone_a_);
    zone_a_sealed_ = true;
    return true;
}

bool ContextTurnOS::add_zone_b_invariant(std::string  text,
                                         bool         is_dead_end,
                                         std::string* err) {
    if (text.empty()) {
        set_error(err, "zone_b_empty_text");
        return false;
    }
    LedgerEntry entry;
    entry.entry_id       = next_entry_id_++;
    entry.is_dead_end    = is_dead_end;
    entry.content_sha256 = cyber::core::sha256_hex(text);
    entry.text           = std::move(text);
    zone_b_.push_back(std::move(entry));
    return true;
}

uint64_t ContextTurnOS::append_turn(std::string role, std::string content) {
    ArchivedTurn turn;
    turn.turn_id        = next_turn_id_++;
    turn.role           = std::move(role);
    turn.char_count     = content.size();
    turn.token_estimate = estimate_tokens(turn.char_count);
    turn.content_sha256 = cyber::core::sha256_hex(content);
    turn.index_terms    = extract_index_terms(content);
    turn.content        = std::move(content);

    const uint64_t assigned_id = turn.turn_id;
    zone_c_chars_ += turn_footprint(turn);
    zone_c_.push_back(std::move(turn));
    ++total_turn_count_;

    while (!zone_c_.empty() &&
           zone_c_chars_ > config_.zone_c_char_budget &&
           (config_.zone_c_char_budget == 0 || zone_c_.size() > 1)) {
        spill_oldest_zone_c_turn();
    }
    return assigned_id;
}

void ContextTurnOS::spill_oldest_zone_c_turn() {
    ArchivedTurn evicted = std::move(zone_c_.front());
    zone_c_.pop_front();
    const std::size_t fp = turn_footprint(evicted);
    zone_c_chars_        = (zone_c_chars_ >= fp) ? (zone_c_chars_ - fp) : 0;

    const std::size_t idx = zone_d_.size();
    zone_d_.push_back(std::move(evicted));
    index_zone_d_record(idx);
}

void ContextTurnOS::index_zone_d_record(std::size_t zone_d_idx) {
    const ArchivedTurn& rec            = zone_d_[zone_d_idx];
    turn_id_to_zone_d_idx_[rec.turn_id] = zone_d_idx;
    for (const auto& term : rec.index_terms) {
        term_to_zone_d_indices_[term].push_back(zone_d_idx);
    }
}

void ContextTurnOS::rebuild_zone_d_index() {
    turn_id_to_zone_d_idx_.clear();
    term_to_zone_d_indices_.clear();
    for (std::size_t i = 0; i < zone_d_.size(); ++i) {
        index_zone_d_record(i);
    }
}

bool ContextTurnOS::page_in_turn(uint64_t      turn_id,
                                 ArchivedTurn* out,
                                 std::string*  err) const {
    const auto it = turn_id_to_zone_d_idx_.find(turn_id);
    if (it == turn_id_to_zone_d_idx_.end()) {
        for (const auto& active : zone_c_) {
            if (active.turn_id == turn_id) {
                set_error(err, "turn_is_active_in_zone_c");
                return false;
            }
        }
        set_error(err, "turn_not_found");
        return false;
    }

    const std::size_t idx = it->second;
    if (idx >= zone_d_.size() || zone_d_[idx].turn_id != turn_id) {
        set_error(err, "zone_d_index_corrupt");
        return false;
    }

    const ArchivedTurn& rec = zone_d_[idx];
    if (!verify_turn_record(rec, "zone_d", err)) {
        return false;
    }

    if (out != nullptr) {
        *out = rec;
    }
    return true;
}

std::vector<uint64_t> ContextTurnOS::retrieve_spilled_turns(
    const std::string& query,
    std::size_t        top_k) const {
    if (query.empty() || top_k == 0 || zone_d_.empty()) {
        return {};
    }

    const std::vector<std::string> qterms = extract_index_terms(query);
    if (qterms.empty()) {
        return {};
    }

    const double total_docs = static_cast<double>(zone_d_.size());
    std::unordered_map<std::size_t, double> scores;

    for (const auto& term : qterms) {
        const auto it = term_to_zone_d_indices_.find(term);
        if (it == term_to_zone_d_indices_.end() || it->second.empty()) {
            continue;
        }
        const double df  = static_cast<double>(it->second.size());
        const double idf = std::log2(1.0 + total_docs / (1.0 + df));
        double       w   = 1.0;
        if (has_structural_marker(term)) {
            w += 0.5;
        }
        const std::size_t capped_len = std::min<std::size_t>(term.size(), 20u);
        w += 0.1 * static_cast<double>(capped_len);

        const double contrib = idf * w;
        for (const std::size_t doc_idx : it->second) {
            if (doc_idx < zone_d_.size()) {
                scores[doc_idx] += contrib;
            }
        }
    }

    if (scores.empty()) {
        return {};
    }

    struct ScoredCandidate {
        double   score   = 0.0;
        uint64_t turn_id = 0;
    };
    std::vector<ScoredCandidate> ranked;
    ranked.reserve(scores.size());
    for (const auto& [doc_idx, score] : scores) {
        ranked.push_back(ScoredCandidate{score, zone_d_[doc_idx].turn_id});
    }

    std::sort(ranked.begin(), ranked.end(),
              [](const ScoredCandidate& a, const ScoredCandidate& b) {
                  if (a.score != b.score) return a.score > b.score;
                  return a.turn_id < b.turn_id;
              });

    const std::size_t count = std::min(top_k, ranked.size());
    std::vector<uint64_t> out;
    out.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        out.push_back(ranked[i].turn_id);
    }
    return out;
}

bool ContextTurnOS::verify_archive_integrity(std::string* err) const {
    if (cyber::core::sha256_hex(zone_a_) != zone_a_sha256_) {
        set_error(err, "zone_a_sha256_mismatch");
        return false;
    }

    for (std::size_t i = 0; i < zone_b_.size(); ++i) {
        const LedgerEntry& entry = zone_b_[i];
        if (entry.text.empty()) {
            set_error(err, "zone_b_empty_text");
            return false;
        }
        if (entry.entry_id != static_cast<uint64_t>(i)) {
            set_error(err, "zone_b_entry_id_discontinuity");
            return false;
        }
        if (cyber::core::sha256_hex(entry.text) != entry.content_sha256) {
            set_error(err, "zone_b_content_sha256_mismatch");
            return false;
        }
    }
    if (next_entry_id_ != static_cast<uint64_t>(zone_b_.size())) {
        set_error(err, "zone_b_next_entry_id_mismatch");
        return false;
    }

    if (zone_c_.size() + zone_d_.size() != total_turn_count_) {
        set_error(err, "turn_count_mismatch");
        return false;
    }
    if (next_turn_id_ != static_cast<uint64_t>(total_turn_count_)) {
        set_error(err, "next_turn_id_mismatch");
        return false;
    }
    if (turn_id_to_zone_d_idx_.size() != zone_d_.size()) {
        set_error(err, "zone_d_index_size_mismatch");
        return false;
    }

    uint64_t expected_id = 0;
    for (std::size_t i = 0; i < zone_d_.size(); ++i) {
        const ArchivedTurn& rec = zone_d_[i];
        if (rec.turn_id != expected_id) {
            set_error(err, "zone_d_turn_id_discontinuity");
            return false;
        }
        if (!verify_turn_record(rec, "zone_d", err)) {
            return false;
        }
        if (rec.index_terms != extract_index_terms(rec.content)) {
            set_error(err, "zone_d_index_terms_mismatch");
            return false;
        }
        const auto it = turn_id_to_zone_d_idx_.find(rec.turn_id);
        if (it == turn_id_to_zone_d_idx_.end() || it->second != i) {
            set_error(err, "zone_d_index_corrupt");
            return false;
        }
        ++expected_id;
    }

    std::size_t computed_zone_c_chars = 0;
    for (const auto& rec : zone_c_) {
        if (rec.turn_id != expected_id) {
            set_error(err, "zone_c_turn_id_discontinuity");
            return false;
        }
        if (!verify_turn_record(rec, "zone_c", err)) {
            return false;
        }
        if (rec.index_terms != extract_index_terms(rec.content)) {
            set_error(err, "zone_c_index_terms_mismatch");
            return false;
        }
        computed_zone_c_chars += turn_footprint(rec);
        ++expected_id;
    }
    if (computed_zone_c_chars != zone_c_chars_) {
        set_error(err, "zone_c_chars_mismatch");
        return false;
    }
    if (expected_id != static_cast<uint64_t>(total_turn_count_)) {
        set_error(err, "turn_id_range_mismatch");
        return false;
    }
    return true;
}

CompiledContextWindow ContextTurnOS::compile_window(
    std::size_t        max_chars,
    const std::string& active_query) const {
    CompiledContextWindow win;
    win.active_turn_count  = zone_c_.size();
    win.spilled_turn_count = zone_d_.size();
    win.total_turn_count   = total_turn_count_;

    std::string integrity_err;
    win.integrity_ok = verify_archive_integrity(&integrity_err);
    if (!win.integrity_ok) {
        win.error = std::move(integrity_err);
    }

    /* Zone A: always verbatim at offset 0 so KV prefix cache never drifts. */
    win.zone_a        = zone_a_;
    win.zone_a_sha256 = cyber::core::sha256_hex(win.zone_a);

    /* Zone B: always verbatim, never silently evicted. */
    if (!zone_b_.empty()) {
        win.zone_b.append("\n\n[ZONE_B_PINNED_LEDGER]\n");
        for (const auto& entry : zone_b_) {
            win.zone_b.append(format_zone_b_line(entry));
        }
    }

    std::size_t used = win.zone_a.size() + win.zone_b.size();
    if (used > max_chars) {
        win.budget_exceeded      = true;
        win.zone_c_omitted_count = zone_c_.size();
        if (win.error.empty()) {
            win.error = "budget_exceeded: immutable Zone A + Zone B exceed max_chars; no content truncated";
        }
    } else {
        /* Zone C: fit as many most-recent verbatim turns as fit whole. */
        if (!zone_c_.empty()) {
            std::size_t remaining = max_chars - used;
            const std::string base_header = "\n\n[ZONE_C_ACTIVE_WINDOW]\n";
            if (remaining >= base_header.size()) {
                std::size_t header_room = remaining - base_header.size();
                std::vector<std::string> selected_lines;
                selected_lines.reserve(zone_c_.size());

                std::size_t consumed = 0;
                for (std::size_t i = zone_c_.size(); i > 0; --i) {
                    std::string line = format_turn_line("TURN", zone_c_[i - 1]);
                    if (consumed + line.size() <= header_room) {
                        consumed += line.size();
                        selected_lines.push_back(std::move(line));
                    } else {
                        break;
                    }
                }

                const std::size_t omitted = zone_c_.size() - selected_lines.size();
                if (!selected_lines.empty()) {
                    win.zone_c.append(base_header);
                    if (omitted > 0) {
                        std::string note = "[DEFERRED_ACTIVE_TURNS=" +
                                           std::to_string(omitted) + "]\n";
                        /* Drop oldest selected turn only if needed to fit the
                         * explicit deferral notice verbatim. */
                        while (consumed + note.size() > header_room &&
                               !selected_lines.empty()) {
                            consumed -= selected_lines.back().size();
                            selected_lines.pop_back();
                            note = "[DEFERRED_ACTIVE_TURNS=" +
                                   std::to_string(zone_c_.size() - selected_lines.size()) +
                                   "]\n";
                        }
                        if (consumed + note.size() <= header_room) {
                            win.zone_c.append(note);
                        }
                    }
                    for (std::size_t i = selected_lines.size(); i > 0; --i) {
                        win.zone_c.append(selected_lines[i - 1]);
                    }
                    used += win.zone_c.size();
                }

                win.zone_c_omitted_count = zone_c_.size() - selected_lines.size();
                if (win.zone_c_omitted_count > 0) {
                    win.budget_exceeded = true;
                }
            } else {
                win.zone_c_omitted_count = zone_c_.size();
                win.budget_exceeded      = true;
            }
        }

        /* Zone D page-in: recall verified relevant spilled turns at the tail
         * so Zone A/B/C prefix reuse stays maximized. */
        if (win.integrity_ok && !active_query.empty() && !zone_d_.empty() &&
            used < max_chars) {
            const std::size_t remaining = max_chars - used;
            const std::string header    = "\n\n[ZONE_D_PAGED_IN]\n";
            if (remaining > header.size()) {
                const std::vector<uint64_t> candidates =
                    retrieve_spilled_turns(active_query, config_.default_page_in_top_k);
                std::size_t budget_left = remaining - header.size();
                std::string body;

                for (const uint64_t tid : candidates) {
                    ArchivedTurn rec;
                    std::string  page_err;
                    if (!page_in_turn(tid, &rec, &page_err)) {
                        win.integrity_ok = false;
                        win.error        = std::move(page_err);
                        break;
                    }
                    std::string line = format_turn_line("SPILLED_TURN", rec);
                    if (line.size() <= budget_left) {
                        budget_left -= line.size();
                        body.append(line);
                        win.paged_in_turn_ids.push_back(tid);
                    }
                }

                if (!body.empty()) {
                    win.paged_in_zone_d.append(header);
                    win.paged_in_zone_d.append(body);
                    used += win.paged_in_zone_d.size();
                }
            }
        }
    }

    win.combined_prompt.reserve(win.zone_a.size() + win.zone_b.size() +
                                win.zone_c.size() + win.paged_in_zone_d.size());
    win.combined_prompt.append(win.zone_a);
    win.combined_prompt.append(win.zone_b);
    win.combined_prompt.append(win.zone_c);
    win.combined_prompt.append(win.paged_in_zone_d);

    win.kv_prefix_preserved =
        (win.zone_a_sha256 == zone_a_sha256_) &&
        (win.combined_prompt.size() >= win.zone_a.size()) &&
        (win.combined_prompt.compare(0, win.zone_a.size(), win.zone_a) == 0);

    win.zero_silent_drops =
        win.integrity_ok &&
        (win.active_turn_count + win.spilled_turn_count == win.total_turn_count);

    return win;
}

std::string ContextTurnOS::export_state_json() const {
    std::vector<ArchivedTurn> zone_c_vec(zone_c_.begin(), zone_c_.end());

    const std::string state_sha = compute_state_sha256(
        config_, zone_a_sealed_, zone_a_, zone_a_sha256_,
        next_entry_id_, next_turn_id_, static_cast<uint64_t>(total_turn_count_),
        zone_b_, zone_c_vec, zone_d_);

    cyber::json::Value root;
    root.kind = cyber::json::Value::Kind::Object;
    root.fields.emplace_back("schema_version", make_u64(kSchemaVersion));
    root.fields.emplace_back("zone_c_char_budget",
                             make_u64(static_cast<uint64_t>(config_.zone_c_char_budget)));
    root.fields.emplace_back("default_page_in_top_k",
                             make_u64(static_cast<uint64_t>(config_.default_page_in_top_k)));
    root.fields.emplace_back("zone_a_sealed", make_bool(zone_a_sealed_));
    root.fields.emplace_back("zone_a", make_str(zone_a_));
    root.fields.emplace_back("zone_a_sha256", make_str(zone_a_sha256_));
    root.fields.emplace_back("next_entry_id", make_u64(next_entry_id_));
    root.fields.emplace_back("next_turn_id", make_u64(next_turn_id_));
    root.fields.emplace_back("total_turn_count",
                             make_u64(static_cast<uint64_t>(total_turn_count_)));

    cyber::json::Value zb;
    zb.kind = cyber::json::Value::Kind::Array;
    zb.items.reserve(zone_b_.size());
    for (const auto& entry : zone_b_) {
        cyber::json::Value eobj;
        eobj.kind = cyber::json::Value::Kind::Object;
        eobj.fields.emplace_back("entry_id", make_u64(entry.entry_id));
        eobj.fields.emplace_back("is_dead_end", make_bool(entry.is_dead_end));
        eobj.fields.emplace_back("text", make_str(entry.text));
        eobj.fields.emplace_back("content_sha256", make_str(entry.content_sha256));
        zb.items.push_back(std::move(eobj));
    }
    root.fields.emplace_back("zone_b", std::move(zb));

    cyber::json::Value zc;
    zc.kind = cyber::json::Value::Kind::Array;
    zc.items.reserve(zone_c_vec.size());
    for (const auto& t : zone_c_vec) {
        zc.items.push_back(make_turn_json(t));
    }
    root.fields.emplace_back("zone_c", std::move(zc));

    cyber::json::Value zd;
    zd.kind = cyber::json::Value::Kind::Array;
    zd.items.reserve(zone_d_.size());
    for (const auto& t : zone_d_) {
        zd.items.push_back(make_turn_json(t));
    }
    root.fields.emplace_back("zone_d", std::move(zd));

    root.fields.emplace_back("state_sha256", make_str(state_sha));

    std::string out;
    cyber::json::serialize(root, &out);
    return out;
}

bool ContextTurnOS::import_state_json(std::string_view json_text, std::string* err) {
    const cyber::json::ParseResult parsed = cyber::json::parse(json_text, 64);
    if (!parsed.ok) {
        set_error(err, std::string("json_parse_error:") +
                           cyber::json::parse_error_name(parsed.error));
        return false;
    }
    const cyber::json::Value& root = parsed.value;
    if (root.kind != cyber::json::Value::Kind::Object) {
        set_error(err, "json_root_not_object");
        return false;
    }

    static const std::unordered_set<std::string> kRootAllowed = {
        "schema_version", "zone_c_char_budget", "default_page_in_top_k",
        "zone_a_sealed", "zone_a", "zone_a_sha256",
        "next_entry_id", "next_turn_id", "total_turn_count",
        "zone_b", "zone_c", "zone_d", "state_sha256"
    };
    if (!has_only_allowed_keys(root, kRootAllowed, err, "root")) return false;

    uint64_t    schema_ver       = 0;
    uint64_t    u_budget         = 0;
    uint64_t    u_top_k          = 0;
    bool        zone_a_sealed    = false;
    std::string zone_a;
    std::string zone_a_sha256;
    uint64_t    next_entry_id    = 0;
    uint64_t    next_turn_id     = 0;
    uint64_t    total_turn_count = 0;
    std::string state_sha256;

    if (!cyber::json::read_uint64(root, "schema_version", &schema_ver) ||
        !cyber::json::read_uint64(root, "zone_c_char_budget", &u_budget) ||
        !cyber::json::read_uint64(root, "default_page_in_top_k", &u_top_k) ||
        !cyber::json::read_bool(root, "zone_a_sealed", &zone_a_sealed) ||
        !cyber::json::read_string(root, "zone_a", &zone_a) ||
        !cyber::json::read_string(root, "zone_a_sha256", &zone_a_sha256) ||
        !cyber::json::read_uint64(root, "next_entry_id", &next_entry_id) ||
        !cyber::json::read_uint64(root, "next_turn_id", &next_turn_id) ||
        !cyber::json::read_uint64(root, "total_turn_count", &total_turn_count) ||
        !cyber::json::read_string(root, "state_sha256", &state_sha256)) {
        set_error(err, "root_missing_or_invalid_field");
        return false;
    }

    if (schema_ver != kSchemaVersion) {
        set_error(err, "unsupported_schema_version");
        return false;
    }
    if (cyber::core::sha256_hex(zone_a) != zone_a_sha256) {
        set_error(err, "zone_a_sha256_mismatch");
        return false;
    }

    const cyber::json::Value* zb_val = root.find("zone_b");
    const cyber::json::Value* zc_val = root.find("zone_c");
    const cyber::json::Value* zd_val = root.find("zone_d");
    if (zb_val == nullptr || zb_val->kind != cyber::json::Value::Kind::Array ||
        zc_val == nullptr || zc_val->kind != cyber::json::Value::Kind::Array ||
        zd_val == nullptr || zd_val->kind != cyber::json::Value::Kind::Array) {
        set_error(err, "zone_array_missing_or_invalid");
        return false;
    }

    static const std::unordered_set<std::string> kZoneBAllowed = {
        "entry_id", "is_dead_end", "text", "content_sha256"
    };
    std::vector<LedgerEntry> new_zone_b;
    new_zone_b.reserve(zb_val->items.size());
    for (std::size_t i = 0; i < zb_val->items.size(); ++i) {
        const auto& item = zb_val->items[i];
        if (item.kind != cyber::json::Value::Kind::Object) {
            set_error(err, "zone_b_entry_not_object");
            return false;
        }
        if (!has_only_allowed_keys(item, kZoneBAllowed, err, "zone_b")) return false;
        LedgerEntry e;
        if (!cyber::json::read_uint64(item, "entry_id", &e.entry_id) ||
            !cyber::json::read_bool(item, "is_dead_end", &e.is_dead_end) ||
            !cyber::json::read_string(item, "text", &e.text) ||
            !cyber::json::read_string(item, "content_sha256", &e.content_sha256)) {
            set_error(err, "zone_b_entry_missing_or_invalid_field");
            return false;
        }
        if (e.text.empty()) {
            set_error(err, "zone_b_empty_text");
            return false;
        }
        if (e.entry_id != static_cast<uint64_t>(i)) {
            set_error(err, "zone_b_entry_id_discontinuity");
            return false;
        }
        if (cyber::core::sha256_hex(e.text) != e.content_sha256) {
            set_error(err, "zone_b_content_sha256_mismatch");
            return false;
        }
        new_zone_b.push_back(std::move(e));
    }
    if (next_entry_id != static_cast<uint64_t>(new_zone_b.size())) {
        set_error(err, "zone_b_next_entry_id_mismatch");
        return false;
    }

    std::vector<ArchivedTurn> new_zone_d;
    new_zone_d.reserve(zd_val->items.size());
    for (const auto& item : zd_val->items) {
        ArchivedTurn t;
        if (!parse_turn_json(item, &t, "zone_d", err)) return false;
        new_zone_d.push_back(std::move(t));
    }

    std::vector<ArchivedTurn> new_zone_c;
    new_zone_c.reserve(zc_val->items.size());
    for (const auto& item : zc_val->items) {
        ArchivedTurn t;
        if (!parse_turn_json(item, &t, "zone_c", err)) return false;
        new_zone_c.push_back(std::move(t));
    }

    if (static_cast<uint64_t>(new_zone_c.size() + new_zone_d.size()) != total_turn_count) {
        set_error(err, "turn_count_mismatch");
        return false;
    }
    if (next_turn_id != total_turn_count) {
        set_error(err, "next_turn_id_mismatch");
        return false;
    }

    uint64_t expected_id = 0;
    for (const auto& t : new_zone_d) {
        if (t.turn_id != expected_id) {
            set_error(err, "zone_d_turn_id_discontinuity");
            return false;
        }
        ++expected_id;
    }
    std::size_t new_zone_c_chars = 0;
    for (const auto& t : new_zone_c) {
        if (t.turn_id != expected_id) {
            set_error(err, "zone_c_turn_id_discontinuity");
            return false;
        }
        new_zone_c_chars += turn_footprint(t);
        ++expected_id;
    }

    ContextConfig new_config{
        static_cast<std::size_t>(u_budget),
        static_cast<std::size_t>(u_top_k)
    };

    const std::string expected_state_sha = compute_state_sha256(
        new_config, zone_a_sealed, zone_a, zone_a_sha256,
        next_entry_id, next_turn_id, total_turn_count,
        new_zone_b, new_zone_c, new_zone_d);
    if (expected_state_sha != state_sha256) {
        set_error(err, "state_sha256_mismatch");
        return false;
    }

    /* Commit atomically only after full validation passes. */
    config_           = new_config;
    zone_a_sealed_    = zone_a_sealed;
    zone_a_           = std::move(zone_a);
    zone_a_sha256_    = std::move(zone_a_sha256);
    next_entry_id_    = next_entry_id;
    zone_b_           = std::move(new_zone_b);
    next_turn_id_     = next_turn_id;
    total_turn_count_ = static_cast<std::size_t>(total_turn_count);
    zone_c_chars_     = new_zone_c_chars;
    zone_c_.clear();
    for (auto& t : new_zone_c) {
        zone_c_.push_back(std::move(t));
    }
    zone_d_ = std::move(new_zone_d);
    rebuild_zone_d_index();
    return true;
}

} // namespace cyber::ctx_os
