/*
 * cyber::cognitive::EGraphArena - U03 (Plan 30 §6.3).
 *
 * Fixed-arena equality-saturation e-graph + Z3-backed equivalence and
 * structural-induction engine. See include/cyber/egraph.hpp for the contract.
 */

#include "cyber/egraph.hpp"

#include "cyber/core.hpp"

#include <z3++.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <limits>
#include <map>
#include <new>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace cyber::cognitive {

namespace {

constexpr std::uint32_t kInfCost = std::numeric_limits<std::uint32_t>::max();

const char* const kOpNames[] = {"Add",      "Mul",       "Fma",       "BitXor",   "Popcnt",
                               "Diff",     "Int",       "Commutator", "Sym",      "Const"};

std::size_t next_pow2(std::size_t v) noexcept {
    std::size_t p = 1;
    while (p < v) p <<= 1;
    return p;
}

std::uint64_t hash_node(const ENode& n) noexcept {
    std::uint64_t h = 1469598103934665603ULL;
    auto mix = [&h](std::uint64_t v) {
        h ^= v;
        h *= 1099511628211ULL;
    };
    mix(n.op_tag);
    mix(n.arity);
    for (std::uint16_t i = 0; i < n.arity && i < 4; ++i) mix(n.child[i]);
    mix(static_cast<std::uint64_t>(n.imm_num));
    mix(static_cast<std::uint64_t>(n.imm_den));
    return h;
}

std::int64_t gcd_i64(std::int64_t a, std::int64_t b) noexcept {
    if (a < 0) a = -a;
    if (b < 0) b = -b;
    while (b != 0) {
        const std::int64_t t = a % b;
        a = b;
        b = t;
    }
    return a == 0 ? 1 : a;
}

std::string rational_text(std::int64_t num, std::int64_t den) {
    if (den == 1) return std::to_string(num);
    return std::to_string(num) + "/" + std::to_string(den);
}

/* SMT-LIB Real rendering of a Const: exact rational, never a rounded double. */
std::string rational_smt(std::int64_t num, std::int64_t den) {
    if (den == 1) return "(to_real " + std::to_string(num) + ")";
    return "(/ " + std::to_string(num) + " " + std::to_string(den) + ")";
}

} // namespace

/* ==================================================================== */
/* Operator vocabulary                                                  */
/* ==================================================================== */

const char* to_string(EOp op) noexcept {
    const auto i = static_cast<std::size_t>(op);
    return i < std::size(kOpNames) ? kOpNames[i] : "Unknown";
}

EOp op_from_string(std::string_view name) noexcept {
    for (std::size_t i = 0; i < std::size(kOpNames); ++i) {
        if (name == kOpNames[i]) return static_cast<EOp>(i);
    }
    return static_cast<EOp>(0xFFFFu);
}

std::uint16_t op_arity(EOp op) noexcept {
    switch (op) {
        case EOp::Add: return 2;
        case EOp::Mul: return 2;
        case EOp::Fma: return 3;
        case EOp::BitXor: return 2;
        case EOp::Popcnt: return 1;
        case EOp::Diff: return 2;
        case EOp::Int: return 1;
        case EOp::Commutator: return 2;
        case EOp::Sym: return 1;
        case EOp::Const: return 0;
    }
    return 0;
}

bool operator==(const ENode& a, const ENode& b) noexcept {
    if (a.op_tag != b.op_tag || a.arity != b.arity || a.imm_num != b.imm_num ||
        a.imm_den != b.imm_den) {
        return false;
    }
    for (std::uint16_t i = 0; i < a.arity && i < 4; ++i) {
        if (a.child[i] != b.child[i]) return false;
    }
    return true;
}

bool operator!=(const ENode& a, const ENode& b) noexcept { return !(a == b); }

/* ==================================================================== */
/* Fixed arena                                                          */
/* ==================================================================== */

struct EGraphArena::Impl {
    std::unique_ptr<std::byte[]> storage;
    ENode* nodes = nullptr;
    std::uint32_t* parent = nullptr;
    std::uint32_t* class_size = nullptr;
    std::uint32_t* class_head = nullptr;
    std::uint32_t* class_tail = nullptr;
    std::uint32_t* node_next = nullptr;
    std::uint32_t* work = nullptr;
    std::uint32_t* cost = nullptr;
    std::uint32_t* best = nullptr;
    std::uint32_t* scratch = nullptr;
    std::uint32_t* table = nullptr;
    std::size_t table_cap = 0;
    std::size_t work_top = 0;
    std::size_t max_nodes = 0;
    /* Set when `add` refuses a genuinely new node because the fixed arena is
     * full. Saturation then reports NODATA:egraph-budget instead of dressing a
     * budget-truncated fixpoint up as a refutation. */
    bool budget_hit = false;

    /* ---- hash-cons table (open addressing, linear probing) ---- */
    void table_clear() noexcept {
        std::memset(table, 0, table_cap * sizeof(std::uint32_t));
    }

    /* Slots hold node_index + 1; 0 is empty. */
    std::uint32_t table_lookup(const ENode& n) const noexcept {
        const std::size_t mask = table_cap - 1;
        std::size_t slot = static_cast<std::size_t>(hash_node(n)) & mask;
        for (std::size_t probe = 0; probe < table_cap; ++probe) {
            const std::uint32_t entry = table[slot];
            if (entry == 0) return kInvalidEClass;
            if (nodes[entry - 1] == n) return entry - 1;
            slot = (slot + 1) & mask;
        }
        return kInvalidEClass;
    }

    void table_insert(const ENode& n, std::uint32_t node_index) noexcept {
        const std::size_t mask = table_cap - 1;
        std::size_t slot = static_cast<std::size_t>(hash_node(n)) & mask;
        while (table[slot] != 0) slot = (slot + 1) & mask;
        table[slot] = node_index + 1;
    }

    /* ---- union-find ---- */
    std::uint32_t find(std::uint32_t id) const noexcept {
        while (parent[id] != id) {
            parent[id] = parent[parent[id]]; /* path halving */
            id = parent[id];
        }
        return id;
    }

    void push_work(std::uint32_t id) noexcept {
        if (work_top < max_nodes) work[work_top++] = id;
    }
};

namespace {

std::size_t layout_bytes(std::size_t max_nodes, std::size_t table_cap) noexcept {
    /* 9 uint32 arrays of max_nodes plus the hash table. */
    return max_nodes * sizeof(ENode) + 9u * max_nodes * sizeof(std::uint32_t) +
           table_cap * sizeof(std::uint32_t);
}

} // namespace

EGraphArena::EGraphArena(std::size_t max_nodes, std::size_t max_bytes) {
    if (max_nodes == 0) throw std::invalid_argument("EGraphArena: max_nodes must be > 0");
    if (max_nodes > kInvalidEClass) {
        throw std::invalid_argument("EGraphArena: max_nodes exceeds the EClassId range");
    }
    const std::size_t table_cap = next_pow2(max_nodes * 2);
    const std::size_t required = layout_bytes(max_nodes, table_cap);
    if (required > max_bytes) {
        throw std::invalid_argument("EGraphArena: fixed arena layout exceeds max_bytes");
    }

    impl_ = std::make_unique<Impl>();
    capacity_bytes_ = required;
    max_nodes_ = max_nodes;
    impl_->max_nodes = max_nodes;
    impl_->table_cap = table_cap;
    impl_->storage = std::make_unique<std::byte[]>(required);

    std::byte* cursor = impl_->storage.get();
    impl_->nodes = reinterpret_cast<ENode*>(cursor);
    cursor += max_nodes * sizeof(ENode);
    auto take = [&cursor](std::size_t count) {
        std::uint32_t* p = reinterpret_cast<std::uint32_t*>(cursor);
        cursor += count * sizeof(std::uint32_t);
        return p;
    };
    impl_->parent = take(max_nodes);
    impl_->class_size = take(max_nodes);
    impl_->class_head = take(max_nodes);
    impl_->class_tail = take(max_nodes);
    impl_->node_next = take(max_nodes);
    impl_->work = take(max_nodes);
    impl_->cost = take(max_nodes);
    impl_->best = take(max_nodes);
    impl_->scratch = take(max_nodes);
    impl_->table = take(table_cap);
    impl_->table_clear();
}

EGraphArena::~EGraphArena() = default;

std::size_t EGraphArena::arena_used_bytes() const noexcept {
    if (!impl_) return 0;
    const std::size_t node_bytes = static_cast<std::size_t>(node_count_) * sizeof(ENode);
    const std::size_t uf_bytes = static_cast<std::size_t>(node_count_) * 4u * sizeof(std::uint32_t);
    const std::size_t table_bytes = impl_->table_cap * sizeof(std::uint32_t);
    return node_bytes + uf_bytes + table_bytes;
}

EClassId EGraphArena::find(EClassId id) const noexcept {
    if (id >= node_count_) return kInvalidEClass;
    return impl_->find(id);
}

EClassId EGraphArena::add(const ENode& raw) {
    if (raw.arity > 4) return kInvalidEClass;
    ENode n = raw;
    for (std::uint16_t i = 0; i < n.arity; ++i) {
        if (n.child[i] >= node_count_) return kInvalidEClass;
        n.child[i] = impl_->find(n.child[i]);
    }
    if (const std::uint32_t hit = impl_->table_lookup(n); hit != kInvalidEClass) {
        return impl_->find(hit);
    }
    if (node_count_ >= max_nodes_) {
        impl_->budget_hit = true; /* typed budget refusal */
        return kInvalidEClass;
    }

    const std::uint32_t id = node_count_++;
    ++class_count_;
    impl_->nodes[id] = n;
    impl_->parent[id] = id;
    impl_->class_size[id] = 1;
    impl_->class_head[id] = id;
    impl_->class_tail[id] = id;
    impl_->node_next[id] = kInvalidEClass;
    impl_->table_insert(n, id);
    return id;
}

EClassId EGraphArena::add_const(std::int64_t num, std::int64_t den) {
    if (den == 0) return kInvalidEClass;
    if (num == std::numeric_limits<std::int64_t>::min() ||
        den == std::numeric_limits<std::int64_t>::min()) {
        return kInvalidEClass; /* cannot be normalized without overflow */
    }
    if (den < 0) {
        num = -num;
        den = -den;
    }
    const std::int64_t g = gcd_i64(num, den);
    ENode n;
    n.op_tag = static_cast<std::uint16_t>(EOp::Const);
    n.arity = 0;
    n.imm_num = num / g;
    n.imm_den = den / g;
    return add(n);
}

EClassId EGraphArena::add_op(EOp op, std::span<const EClassId> children) {
    if (children.size() != op_arity(op)) return kInvalidEClass;
    ENode n;
    n.op_tag = static_cast<std::uint16_t>(op);
    n.arity = static_cast<std::uint16_t>(children.size());
    for (std::size_t i = 0; i < children.size(); ++i) n.child[i] = children[i];
    return add(n);
}

EClassId EGraphArena::merge(EClassId a, EClassId b) {
    a = find(a);
    b = find(b);
    if (a == kInvalidEClass || b == kInvalidEClass) return kInvalidEClass;
    if (a == b) return a;

    /* Union by size; ties break on the smaller id so the result is
     * deterministic and independent of call order. */
    if (impl_->class_size[a] < impl_->class_size[b] ||
        (impl_->class_size[a] == impl_->class_size[b] && b < a)) {
        std::swap(a, b);
    }
    impl_->parent[b] = a;
    impl_->class_size[a] += impl_->class_size[b];
    impl_->class_size[b] = 0;
    /* Splice b's e-node list onto a's. */
    impl_->node_next[impl_->class_tail[a]] = impl_->class_head[b];
    impl_->class_tail[a] = impl_->class_tail[b];
    impl_->class_head[b] = kInvalidEClass;
    impl_->class_tail[b] = kInvalidEClass;
    --class_count_;
    impl_->push_work(a);
    return a;
}

void EGraphArena::rebuild() {
    if (!impl_) return;
    for (;;) {
        impl_->work_top = 0;
        impl_->table_clear();
        bool merged = false;
        for (std::uint32_t i = 0; i < node_count_; ++i) {
            ENode canon = impl_->nodes[i];
            for (std::uint16_t c = 0; c < canon.arity; ++c) canon.child[c] = impl_->find(canon.child[c]);
            impl_->nodes[i] = canon; /* keep the stored key equal to the canonical key */
            const std::uint32_t root = impl_->find(i);
            const std::uint32_t hit = impl_->table_lookup(canon);
            if (hit == kInvalidEClass) {
                impl_->table_insert(canon, i);
            } else if (impl_->find(hit) != root) {
                merge(impl_->find(hit), root);
                merged = true;
            }
        }
        if (!merged) return;
    }
}

/* ==================================================================== */
/* Rewrite rules: a tiny pattern language                                */
/* ==================================================================== */

namespace {

struct Pattern {
    int kind = 0; /* 0 = variable, 1 = constant, 2 = operator */
    EOp op = EOp::Add;
    std::int64_t num = 0;
    std::string var;
    std::vector<Pattern> args;
};

class PatternParser {
public:
    explicit PatternParser(std::string_view text) : text_(text) {}

    bool parse(Pattern& out) {
        skip();
        if (!term(out)) return false;
        skip();
        return pos_ == text_.size();
    }

private:
    void skip() {
        while (pos_ < text_.size() && (text_[pos_] == ' ' || text_[pos_] == '\t' ||
                                      text_[pos_] == '\n'))
            ++pos_;
    }

    bool ident(std::string& out) {
        const std::size_t start = pos_;
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                c == '_') {
                ++pos_;
            } else {
                break;
            }
        }
        out.assign(text_.substr(start, pos_ - start));
        return !out.empty();
    }

    bool term(Pattern& out) {
        skip();
        if (pos_ >= text_.size()) return false;
        const char c = text_[pos_];
        if (c == '-' || (c >= '0' && c <= '9')) {
            const std::size_t start = pos_;
            if (c == '-') ++pos_;
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') ++pos_;
            const std::string digits(text_.substr(start, pos_ - start));
            const auto [ptr, ec] =
                std::from_chars(digits.data(), digits.data() + digits.size(), out.num);
            if (ec != std::errc() || ptr != digits.data() + digits.size()) return false;
            out.kind = 1;
            return true;
        }
        std::string name;
        if (!ident(name)) return false;
        skip();
        if (pos_ < text_.size() && text_[pos_] == '(') {
            const EOp op = op_from_string(name);
            if (static_cast<std::uint16_t>(op) == 0xFFFFu) return false;
            ++pos_;
            out = Pattern{};
            out.kind = 2;
            out.op = op;
            skip();
            if (pos_ < text_.size() && text_[pos_] == ')') {
                ++pos_;
            } else {
                for (;;) {
                    Pattern arg;
                    if (!term(arg)) return false;
                    out.args.push_back(std::move(arg));
                    skip();
                    if (pos_ < text_.size() && text_[pos_] == ',') {
                        ++pos_;
                        continue;
                    }
                    if (pos_ < text_.size() && text_[pos_] == ')') {
                        ++pos_;
                        break;
                    }
                    return false;
                }
            }
            return out.args.size() == op_arity(op);
        }
        out = Pattern{};
        out.kind = 0;
        out.var = std::move(name);
        return true;
    }

    std::string_view text_;
    std::size_t pos_ = 0;
};

using Bindings = std::map<std::string, EClassId>;

class RuleEngine {
public:
    RuleEngine(EGraphArena& arena, EGraphArena::Impl& impl) : arena_(arena), impl_(impl) {}

    /* Matches `pat` against the e-class `cls`. On success `bindings` holds the
     * variable assignment. */
    bool match(const Pattern& pat, EClassId cls, Bindings& bindings) const {
        cls = impl_.find(cls);
        if (cls == kInvalidEClass) return false;
        if (pat.kind == 0) {
            const auto it = bindings.find(pat.var);
            if (it == bindings.end()) {
                bindings.emplace(pat.var, cls);
                return true;
            }
            return impl_.find(it->second) == cls;
        }
        if (pat.kind == 1) {
            for (std::uint32_t n = impl_.class_head[cls]; n != kInvalidEClass;
                 n = impl_.node_next[n]) {
                const ENode& e = impl_.nodes[n];
                if (e.op() == EOp::Const && e.imm_num == pat.num && e.imm_den == 1) return true;
            }
            return false;
        }
        for (std::uint32_t n = impl_.class_head[cls]; n != kInvalidEClass;
             n = impl_.node_next[n]) {
            const ENode& e = impl_.nodes[n];
            if (e.op() != pat.op || e.arity != static_cast<std::uint16_t>(pat.args.size())) continue;
            Bindings trial = bindings;
            bool ok = true;
            for (std::size_t i = 0; i < pat.args.size() && ok; ++i) {
                ok = match(pat.args[i], e.child[i], trial);
            }
            if (ok) {
                bindings = std::move(trial);
                return true;
            }
        }
        return false;
    }

    /* Instantiates `pat`; kInvalidEClass when a variable is unbound. */
    EClassId instantiate(const Pattern& pat, const Bindings& bindings) {
        if (pat.kind == 0) {
            const auto it = bindings.find(pat.var);
            return it == bindings.end() ? kInvalidEClass : it->second;
        }
        if (pat.kind == 1) return arena_.add_const(pat.num, 1);
        std::array<EClassId, 4> children{};
        if (pat.args.size() > children.size()) return kInvalidEClass;
        for (std::size_t i = 0; i < pat.args.size(); ++i) {
            children[i] = instantiate(pat.args[i], bindings);
            if (children[i] == kInvalidEClass) return kInvalidEClass;
        }
        return arena_.add_op(pat.op, std::span<const EClassId>(children.data(), pat.args.size()));
    }

    /* Applies one rule once over the current e-node snapshot. Returns the
     * number of merges/additions performed. */
    std::size_t apply(const Pattern& lhs, const Pattern& rhs) {
        std::size_t changes = 0;
        const std::uint32_t count = arena_.enode_count();
        for (std::uint32_t i = 0; i < count; ++i) {
            Bindings bindings;
            if (!match(lhs, i, bindings)) continue;
            const EClassId target = instantiate(rhs, bindings);
            if (target == kInvalidEClass) continue;
            const EClassId root = impl_.find(i);
            if (impl_.find(target) != root) {
                arena_.merge(root, target);
                ++changes;
            }
        }
        return changes;
    }

private:
    EGraphArena& arena_;
    EGraphArena::Impl& impl_;
};

/* Renders a pattern as an SMT-LIB Real expression (variables are free). */
void collect_vars(const Pattern& pat, std::vector<std::string>& vars) {
    if (pat.kind == 0) {
        if (std::find(vars.begin(), vars.end(), pat.var) == vars.end()) vars.push_back(pat.var);
        return;
    }
    if (pat.kind == 2) {
        for (const Pattern& a : pat.args) collect_vars(a, vars);
    }
}

std::string pattern_smt(const Pattern& pat) {
    if (pat.kind == 0) return pat.var;
    if (pat.kind == 1) return std::to_string(pat.num);
    const std::string a = pat.args.size() > 0 ? pattern_smt(pat.args[0]) : "";
    const std::string b = pat.args.size() > 1 ? pattern_smt(pat.args[1]) : "";
    const std::string c = pat.args.size() > 2 ? pattern_smt(pat.args[2]) : "";
    switch (pat.op) {
        case EOp::Add: return "(+ " + a + " " + b + ")";
        case EOp::Mul: return "(* " + a + " " + b + ")";
        case EOp::Fma: return "(+ (* " + a + " " + b + ") " + c + ")";
        default:
            return std::string("(") + to_string(pat.op) + " " + a +
                   (pat.args.size() > 1 ? " " + b : "") +
                   (pat.args.size() > 2 ? " " + c : "") + ")";
    }
}

/* Declares the uninterpreted operators used by a pattern/expression. */
void collect_uf_ops(const Pattern& pat, std::vector<EOp>& ops) {
    if (pat.kind != 2) return;
    if (pat.op != EOp::Add && pat.op != EOp::Mul && pat.op != EOp::Fma) {
        if (std::find(ops.begin(), ops.end(), pat.op) == ops.end()) ops.push_back(pat.op);
    }
    for (const Pattern& a : pat.args) collect_uf_ops(a, ops);
}

std::string uf_declarations(const std::vector<EOp>& ops) {
    std::string out;
    for (const EOp op : ops) {
        out += "(declare-fun ";
        out += to_string(op);
        out += " (";
        for (std::uint16_t i = 0; i < op_arity(op); ++i) out += (i == 0 ? "Real" : " Real");
        out += ") Real)\n";
    }
    return out;
}

enum class Z3Verdict { Unsat, Sat, Unknown, Error };

struct Z3Answer {
    Z3Verdict verdict{Z3Verdict::Error};
    std::string witness; /* numeral of `k` (step) or of the model constant */
    std::string detail;
};

/* Runs one SMT-LIB script with a bounded timeout. Fresh context per call so
 * symbol definitions never leak between queries. */
Z3Answer run_z3(const std::string& script, const char* witness_symbol = nullptr) {
    Z3Answer answer;
    try {
        z3::context ctx;
        z3::solver solver(ctx);
        z3::params params(ctx);
        params.set("timeout", 5000u);
        solver.set(params);
        solver.from_string(script.c_str());
        const z3::check_result result = solver.check();
        if (result == z3::unsat) {
            answer.verdict = Z3Verdict::Unsat;
            return answer;
        }
        if (result == z3::unknown) {
            answer.verdict = Z3Verdict::Unknown;
            answer.detail = solver.reason_unknown();
            return answer;
        }
        answer.verdict = Z3Verdict::Sat;
        if (witness_symbol != nullptr) {
            const z3::model model = solver.get_model();
            const z3::expr symbol = ctx.int_const(witness_symbol);
            const z3::expr value = model.eval(symbol, true);
            if (value.is_numeral()) {
                std::string text;
                if (value.is_numeral(text)) answer.witness = text;
            }
        }
        return answer;
    } catch (const z3::exception& e) {
        answer.verdict = Z3Verdict::Error;
        answer.detail = e.msg();
        return answer;
    }
}

} // namespace

/* ==================================================================== */
/* Extraction                                                           */
/* ==================================================================== */

namespace {

void compute_costs(EGraphArena::Impl& impl, std::uint32_t node_count) {
    for (std::uint32_t i = 0; i < node_count; ++i) {        impl.cost[i] = kInfCost;
        impl.best[i] = kInvalidEClass;
    }
    for (;;) {
        bool changed = false;
        for (std::uint32_t i = 0; i < node_count; ++i) {
            const ENode& e = impl.nodes[i];
            const std::uint32_t root = impl.find(i);
            std::uint32_t c = 1;
            for (std::uint16_t k = 0; k < e.arity; ++k) {
                const std::uint32_t cc = impl.cost[impl.find(e.child[k])];
                if (cc == kInfCost || c > kInfCost - cc) {
                    c = kInfCost;
                    break;
                }
                c += cc;
            }
            if (c < impl.cost[root]) {
                impl.cost[root] = c;
                impl.best[root] = i;
                changed = true;
            }
        }
        if (!changed) return;
    }
}

void render_expr(EGraphArena::Impl& impl, EClassId cls, std::string& out, int depth) {
    cls = impl.find(cls);
    if (depth > 64 || out.size() > 8192) return;
    if (cls == kInvalidEClass || impl.cost[cls] == kInfCost) {
        out += "?";
        return;
    }
    const ENode& e = impl.nodes[impl.best[cls]];
    if (e.op() == EOp::Const) {
        out += rational_text(e.imm_num, e.imm_den);
        return;
    }
    out += to_string(e.op());
    out += "(";
    for (std::uint16_t i = 0; i < e.arity; ++i) {
        if (i != 0) out += ",";
        render_expr(impl, e.child[i], out, depth + 1);
    }
    out += ")";
}

/* Renders the definition of `cls` and every class it depends on as SMT-LIB
 * Real define-funs, in strictly increasing cost order (a child always has a
 * smaller cost than its parent, so the DAG renders acyclically). */
void render_smt_class(EGraphArena::Impl& impl, EClassId cls,
                      std::map<std::uint32_t, std::string>& stmts,
                      std::vector<EOp>& ufs) {
    cls = impl.find(cls);
    if (cls == kInvalidEClass || impl.cost[cls] == kInfCost) return;
    if (stmts.find(cls) != stmts.end()) return;
    const ENode& e = impl.nodes[impl.best[cls]];
    for (std::uint16_t i = 0; i < e.arity; ++i) render_smt_class(impl, e.child[i], stmts, ufs);

    std::string expr;
    if (e.op() == EOp::Const) {
        expr = rational_smt(e.imm_num, e.imm_den);
    } else {
        auto child = [&](std::uint16_t i) {
            return "e" + std::to_string(impl.find(e.child[i]));
        };
        switch (e.op()) {
            case EOp::Add: expr = "(+ " + child(0) + " " + child(1) + ")"; break;
            case EOp::Mul: expr = "(* " + child(0) + " " + child(1) + ")"; break;
            case EOp::Fma:
                expr = "(+ (* " + child(0) + " " + child(1) + ") " + child(2) + ")";
                break;
            default: {
                if (std::find(ufs.begin(), ufs.end(), e.op()) == ufs.end()) ufs.push_back(e.op());
                expr = std::string("(") + to_string(e.op());
                for (std::uint16_t i = 0; i < e.arity; ++i) expr += " " + child(i);
                expr += ")";
                break;
            }
        }
    }
    stmts.emplace(cls, "(define-fun e" + std::to_string(cls) + " () Real " + expr + ")");
}

std::string assemble_script(EGraphArena::Impl& impl, std::uint32_t node_count, EClassId lhs,
                            EClassId rhs, std::string& lhs_name, std::string& rhs_name) {
    compute_costs(impl, node_count);
    std::map<std::uint32_t, std::string> stmts;
    std::vector<EOp> ufs;
    render_smt_class(impl, lhs, stmts, ufs);
    render_smt_class(impl, rhs, stmts, ufs);

    lhs_name = "e" + std::to_string(impl.find(lhs));
    rhs_name = "e" + std::to_string(impl.find(rhs));

    /* Sort by cost, then id, so a child is always defined before its parent. */
    std::vector<std::pair<std::uint32_t, std::uint32_t>> order;
    order.reserve(stmts.size());
    for (const auto& [cls, text] : stmts) {
        (void)text;
        order.emplace_back(impl.cost[cls], cls);
    }
    std::sort(order.begin(), order.end());

    std::string script = "(set-logic ALL)\n";
    script += uf_declarations(ufs);
    for (const auto& [cost, cls] : order) {
        (void)cost;
        script += stmts[cls];
        script += "\n";
    }
    return script;
}

} // namespace

std::string EGraphArena::extract(EClassId id) {
    if (!impl_ || id >= node_count_) return {};
    compute_costs(*impl_, node_count_);
    std::string out;
    render_expr(*impl_, id, out, 0);
    return out;
}

/* ==================================================================== */
/* Saturation + Z3 certificate                                          */
/* ==================================================================== */

SaturationReceipt EGraphArena::saturate_and_prove(EClassId lhs, EClassId rhs,
                                                  std::span<const RewriteRule> rules,
                                                  std::uint32_t max_iters) {
    SaturationReceipt receipt;
    if (!impl_ || lhs >= node_count_ || rhs >= node_count_) {
        receipt.status = "NODATA:egraph-budget";
        return receipt;
    }

    /* Parse every rule up front: a malformed rule is a typed refusal, never a
     * silent skip. */
    struct CompiledRule {
        Pattern lhs;
        Pattern rhs;
        std::string name;
    };
    std::vector<CompiledRule> compiled;
    for (const RewriteRule& rule : rules) {
        Pattern l;
        Pattern r;
        PatternParser lp(rule.lhs_pattern);
        PatternParser rp(rule.rhs_pattern);
        if (!lp.parse(l) || !rp.parse(r)) {
            receipt.status = "NODATA:egraph-budget";
            return receipt;
        }
        compiled.push_back(CompiledRule{std::move(l), std::move(r), rule.name});
    }

    /* Every rule is independently checked by Z3 before it may merge anything:
     * `(not (= lhs rhs))` must be unsat for all Real instantiations. This is
     * what stops an unsound rewrite from being certified by its own merge
     * (the `requires_z3_guard` flag records intent; the guard is always on). */
    std::vector<CompiledRule> valid;
    std::size_t invalid_rules = 0;
    for (const CompiledRule& rule : compiled) {
        std::vector<std::string> vars;
        std::vector<EOp> ufs;
        collect_vars(rule.lhs, vars);
        collect_vars(rule.rhs, vars);
        collect_uf_ops(rule.lhs, ufs);
        collect_uf_ops(rule.rhs, ufs);
        std::string script = "(set-logic ALL)\n";
        for (const std::string& v : vars) script += "(declare-const " + v + " Real)\n";
        script += uf_declarations(ufs);
        script += "(assert (not (= " + pattern_smt(rule.lhs) + " " + pattern_smt(rule.rhs) +
                  ")))\n(check-sat)\n";
        const Z3Answer rule_answer = run_z3(script);
        if (rule_answer.verdict == Z3Verdict::Unsat) {
            valid.push_back(rule);
        } else {
            ++invalid_rules;
        }
    }

    RuleEngine engine(*this, *impl_);
    impl_->budget_hit = false;
    bool saturated = false;
    std::uint32_t iteration = 0;
    for (; iteration < max_iters; ++iteration) {
        std::size_t changes = 0;
        for (const CompiledRule& rule : valid) {
            changes += engine.apply(rule.lhs, rule.rhs);
        }
        rebuild();
        if (changes == 0) {
            saturated = true;
            ++iteration;
            break;
        }
    }

    receipt.iterations = iteration;
    receipt.saturated = saturated;
    receipt.eclasses = class_count_;
    receipt.enodes = node_count_;
    receipt.extracted_best_expr = extract(lhs);

    if (invalid_rules != 0) {
        receipt.status = "NODATA:z3-rule-invalid";
        return receipt;
    }

    if (!equivalent(lhs, rhs)) {
        /* A fixpoint reached only because the arena refused a node is not a
         * refutation; report the budget honestly. */
        receipt.status = (saturated && !impl_->budget_hit) ? "REFUTED:not-equivalent"
                                                           : "NODATA:egraph-budget";
        return receipt;
    }

    /* Independent judge: Z3 must prove the extracted representatives equal.
     * Saturation alone never promotes the claim. */
    std::string lhs_name;
    std::string rhs_name;
    const std::string script = assemble_script(*impl_, node_count_, lhs, rhs, lhs_name, rhs_name);
    const std::string check = script + "(assert (not (= " + lhs_name + " " + rhs_name +
                              ")))\n(check-sat)\n";
    const Z3Answer answer = run_z3(check);
    if (answer.verdict != Z3Verdict::Unsat) {
        receipt.status = "NODATA:z3-" + std::string(answer.verdict == Z3Verdict::Sat
                                                        ? "counterexample"
                                                        : answer.verdict == Z3Verdict::Unknown
                                                              ? "unknown"
                                                              : "error");
        return receipt;
    }

    receipt.equivalent = true;
    receipt.status = "PROVED_RESTRICTED";
    receipt.z3_certificate_sha256 = cyber::core::sha256_hex(check);
    return receipt;
}

SaturationReceipt EGraphArena::prove_equivalence_smt2(std::string_view lhs_smt2,
                                                      std::string_view rhs_smt2) {
    SaturationReceipt receipt;
    const std::string script = std::string(lhs_smt2) + "\n" + std::string(rhs_smt2) +
                               "\n(assert (not (= LHS RHS)))\n(check-sat)\n";
    const Z3Answer answer = run_z3(script);
    if (answer.verdict == Z3Verdict::Unsat) {
        receipt.equivalent = true;
        receipt.saturated = true;
        receipt.status = "PROVED_RESTRICTED";
        receipt.z3_certificate_sha256 = cyber::core::sha256_hex(script);
    } else if (answer.verdict == Z3Verdict::Sat) {
        receipt.status = "REFUTED:witness=model";
    } else {
        receipt.status = "NODATA:z3-unknown";
    }
    return receipt;
}

SaturationReceipt EGraphArena::prove_structural_induction(std::string_view predicate_smt2) {
    SaturationReceipt receipt;
    const std::string predicate(predicate_smt2);

    const std::string base_script =
        "(set-logic ALL)\n" + predicate + "\n(assert (not (P 0)))\n(check-sat)\n";
    const Z3Answer base = run_z3(base_script);
    if (base.verdict == Z3Verdict::Sat) {
        receipt.status = "REFUTED:witness=0";
        return receipt;
    }
    if (base.verdict != Z3Verdict::Unsat) {
        receipt.status = "NODATA:z3-base-" +
                         std::string(base.verdict == Z3Verdict::Unknown ? "unknown" : "error");
        return receipt;
    }

    const std::string step_script = "(set-logic ALL)\n" + predicate +
                                    "\n(declare-const k Int)\n(assert (>= k 0))\n"
                                    "(assert (P k))\n(assert (not (P (+ k 1))))\n"
                                    "(check-sat)\n";
    const Z3Answer step = run_z3(step_script, "k");
    if (step.verdict == Z3Verdict::Sat) {
        /* The witness for the claim is k + 1 (the first value where the step
         * fails); report it exactly, no rounding. */
        std::string witness = step.witness.empty() ? "k" : step.witness;
        if (!step.witness.empty()) {
            std::int64_t k = 0;
            const auto [ptr, ec] = std::from_chars(
                step.witness.data(), step.witness.data() + step.witness.size(), k);
            if (ec == std::errc() && ptr == step.witness.data() + step.witness.size() &&
                k < std::numeric_limits<std::int64_t>::max()) {
                witness = std::to_string(k + 1);
            }
        }
        receipt.status = "REFUTED:witness=" + witness;
        return receipt;
    }
    if (step.verdict != Z3Verdict::Unsat) {
        receipt.status = "NODATA:z3-step-" +
                         std::string(step.verdict == Z3Verdict::Unknown ? "unknown" : "error");
        return receipt;
    }

    receipt.equivalent = true;
    receipt.saturated = true;
    receipt.status = "PROVED_RESTRICTED";
    receipt.z3_certificate_sha256 =
        cyber::core::sha256_hex(base_script + "\n---\n" + step_script);
    return receipt;
}

} // namespace cyber::cognitive
