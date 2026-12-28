#include "cyber/braid_invariant.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

namespace cyber::braid {

const char* to_string(BraidStatus status) noexcept {
    switch (status) {
        case BraidStatus::Ok: return "Ok";
        case BraidStatus::InvalidStrands: return "InvalidStrands";
        case BraidStatus::WordTooLong: return "WordTooLong";
        case BraidStatus::InvalidGenerator: return "InvalidGenerator";
        case BraidStatus::AlexanderStrandCapExceeded: return "AlexanderStrandCapExceeded";
        case BraidStatus::PolynomialDegreeCapExceeded: return "PolynomialDegreeCapExceeded";
        case BraidStatus::CoefficientOverflow: return "CoefficientOverflow";
        case BraidStatus::DecompositionFailed: return "DecompositionFailed";
        case BraidStatus::Malformed: return "Malformed";
    }
    return "Unknown";
}

BraidStatus validate_word(const BraidWord& word) noexcept {
    if (word.status != BraidStatus::Ok) return word.status;
    if (word.n < kMinStrands || word.n > kMaxStrands) return BraidStatus::InvalidStrands;
    if (word.gens.size() > kMaxWordLength) return BraidStatus::WordTooLong;
    for (int8_t g : word.gens) {
        const int v = static_cast<int>(g);
        if (v == 0) return BraidStatus::InvalidGenerator;
        const int a = v < 0 ? -v : v;
        if (a >= word.n) return BraidStatus::InvalidGenerator;
    }
    return BraidStatus::Ok;
}

namespace {

using Perm = std::array<uint8_t, 8>;

Perm identity_perm(int n) noexcept {
    Perm p{};
    for (int i = 0; i < n; ++i) p[static_cast<size_t>(i)] = static_cast<uint8_t>(i);
    return p;
}

bool is_identity(const Perm& p, int n) noexcept {
    for (int i = 0; i < n; ++i) {
        if (p[static_cast<size_t>(i)] != static_cast<uint8_t>(i)) return false;
    }
    return true;
}

Perm compose_perm(const Perm& a, const Perm& b, int n) noexcept {
    /* Braid word a followed by b: array pos -> top label. */
    Perm out{};
    for (int i = 0; i < n; ++i) {
        out[static_cast<size_t>(i)] = a[static_cast<size_t>(b[static_cast<size_t>(i)])];
    }
    return out;
}

Perm inverse_perm(const Perm& p, int n) noexcept {
    Perm inv{};
    for (int i = 0; i < n; ++i) {
        inv[static_cast<size_t>(p[static_cast<size_t>(i)])] = static_cast<uint8_t>(i);
    }
    return inv;
}

int perm_length(const Perm& p, int n) noexcept {
    int len = 0;
    for (int i = 0; i < n; ++i) {
        for (int j = i + 1; j < n; ++j) {
            if (p[static_cast<size_t>(i)] > p[static_cast<size_t>(j)]) ++len;
        }
    }
    return len;
}

/* Inversion set as pairs of values (x<y with pos(x) > pos(y)); for n<=6 this
 * has at most 15 bits. Left divisibility of simple elements is subset here. */
uint16_t inversion_mask(const Perm& p, int n) noexcept {
    std::array<int, 8> pos{};
    for (int i = 0; i < n; ++i) pos[p[static_cast<size_t>(i)]] = i;
    uint16_t mask = 0;
    int bit = 0;
    for (int x = 0; x < n; ++x) {
        for (int y = x + 1; y < n; ++y) {
            if (pos[x] > pos[y]) mask |= static_cast<uint16_t>(1u << bit);
            ++bit;
        }
    }
    return mask;
}

struct PermEntry {
    Perm perm{};
    uint16_t mask = 0;
    int length = 0;
};

struct PermTable {
    std::vector<PermEntry> by_length; /* descending length */
};

const PermTable& get_perm_table(int n) {
    struct Holder {
        std::array<PermTable, kMaxStrands + 1> tables;
        Holder() {
            for (int nn = kMinStrands; nn <= kMaxStrands; ++nn) {
                std::vector<uint8_t> arr(static_cast<size_t>(nn));
                for (int i = 0; i < nn; ++i) arr[static_cast<size_t>(i)] = static_cast<uint8_t>(i);
                std::vector<PermEntry> entries;
                do {
                    Perm p{};
                    for (int i = 0; i < nn; ++i) p[static_cast<size_t>(i)] = arr[static_cast<size_t>(i)];
                    PermEntry e;
                    e.perm = p;
                    e.mask = inversion_mask(p, nn);
                    e.length = perm_length(p, nn);
                    entries.push_back(e);
                } while (std::next_permutation(arr.begin(), arr.end()));
                std::stable_sort(entries.begin(), entries.end(),
                                 [](const PermEntry& a, const PermEntry& b) {
                                     return a.length > b.length;
                                 });
                tables[static_cast<size_t>(nn)].by_length = std::move(entries);
            }
        }
    };
    static const Holder holder;
    return holder.tables[static_cast<size_t>(n)];
}

Perm atom_perm(int n, int gen_1based) noexcept {
    Perm p = identity_perm(n);
    const int idx = gen_1based - 1;
    std::swap(p[static_cast<size_t>(idx)], p[static_cast<size_t>(idx + 1)]);
    return p;
}

/* The unique maximum-length simple element whose inversion mask is a subset
 * of `subset_mask` (the weak-order meet). */
Perm meet_perm(int n, uint16_t subset_mask) {
    const PermTable& table = get_perm_table(n);
    for (const PermEntry& e : table.by_length) {
        if ((e.mask & static_cast<uint16_t>(~subset_mask)) == 0) return e.perm;
    }
    return identity_perm(n); /* identity mask 0 always matches */
}

std::vector<int> word_for_perm(const Perm& target, int n) {
    std::array<uint8_t, 8> cur{};
    for (int i = 0; i < n; ++i) cur[static_cast<size_t>(i)] = static_cast<uint8_t>(i);
    std::vector<int> word;
    for (int pos = 0; pos < n; ++pos) {
        size_t j = static_cast<size_t>(pos);
        while (j < static_cast<size_t>(n) && cur[j] != target[static_cast<size_t>(pos)]) ++j;
        while (j > static_cast<size_t>(pos)) {
            std::swap(cur[j - 1], cur[j]);
            word.push_back(static_cast<int>(j)); /* sigma_j swaps positions j-1,j */
            --j;
        }
    }
    return word;
}

class NormalFormBuilder {
public:
    explicit NormalFormBuilder(int n)
        : n_(n), delta_(delta_perm(n)) {}

    bool append_word(const std::vector<int8_t>& gens) {
        for (int8_t g : gens) {
            const int v = static_cast<int>(g);
            if (v > 0) {
                if (!append_gen(v)) return false;
            } else {
                if (!append_negative(-v)) return false;
            }
        }
        return status_ == BraidStatus::Ok;
    }

    BraidNormalForm finish() const {
        BraidNormalForm out;
        out.status = status_;
        out.strands = n_;
        out.delta_power = delta_power_;
        out.factors.reserve(factors_.size());
        for (const Perm& p : factors_) {
            std::vector<uint8_t> f(static_cast<size_t>(n_));
            for (int i = 0; i < n_; ++i) f[static_cast<size_t>(i)] = p[static_cast<size_t>(i)];
            out.factors.push_back(std::move(f));
        }
        return out;
    }

private:
    static Perm delta_perm(int n) noexcept {
        Perm p{};
        for (int i = 0; i < n; ++i) p[static_cast<size_t>(i)] = static_cast<uint8_t>(n - 1 - i);
        return p;
    }

    bool normalize_pair(const Perm& left, const Perm& right, Perm out[2], size_t& count) {
        if (is_identity(right, n_)) {
            out[0] = left;
            count = 1;
            return true;
        }
        const Perm right_complement = compose_perm(inverse_perm(left, n_), delta_, n_);
        const uint16_t subset = static_cast<uint16_t>(inversion_mask(right, n_) &
                                                       inversion_mask(right_complement, n_));
        const Perm u = meet_perm(n_, subset);
        const Perm c = compose_perm(left, u, n_);
        if (perm_length(c, n_) != perm_length(left, n_) + perm_length(u, n_)) {
            status_ = BraidStatus::DecompositionFailed;
            return false;
        }
        const Perm x = compose_perm(inverse_perm(u, n_), right, n_);
        if (perm_length(right, n_) != perm_length(u, n_) + perm_length(x, n_)) {
            status_ = BraidStatus::DecompositionFailed;
            return false;
        }
        out[0] = c;
        if (is_identity(x, n_)) {
            count = 1;
        } else {
            out[1] = x;
            count = 2;
        }
        return true;
    }

    bool normalize_fixedpoint() {
        bool changed = true;
        while (changed) {
            changed = false;
            for (size_t idx = factors_.size(); idx > 1; --idx) {
                const size_t right_idx = idx - 1;
                const size_t left_idx = right_idx - 1;
                Perm out[2];
                size_t count = 0;
                if (!normalize_pair(factors_[left_idx], factors_[right_idx], out, count)) {
                    return false;
                }
                const bool same = (count == 2 && out[0] == factors_[left_idx] &&
                                   out[1] == factors_[right_idx]);
                if (same) continue;
                factors_[left_idx] = out[0];
                if (count == 2) {
                    factors_[right_idx] = out[1];
                } else {
                    factors_.erase(factors_.begin() + static_cast<std::ptrdiff_t>(right_idx));
                }
                changed = true;
                break;
            }
        }
        return true;
    }

    bool append_gen(int gen_1based) {
        if (status_ != BraidStatus::Ok) return false;
        const Perm atom = atom_perm(n_, gen_1based);
        if (factors_.empty()) {
            factors_.push_back(atom);
        } else {
            const Perm prod = compose_perm(factors_.back(), atom, n_);
            if (perm_length(prod, n_) == perm_length(factors_.back(), n_) + 1) {
                factors_.back() = prod;
            } else {
                factors_.push_back(atom);
            }
            if (!normalize_fixedpoint()) return false;
        }
        while (!factors_.empty() && factors_.front() == delta_) {
            ++delta_power_;
            factors_.erase(factors_.begin());
        }
        return true;
    }

    bool append_negative(int gen_1based) {
        /* sigma_i^{-1} = Delta^{-2} * (Delta * P_i) with P_i = Delta*sigma_i^{-1}
         * (both Delta and P_i are simple positive elements). */
        const Perm r = atom_perm(n_, gen_1based);
        const Perm pi = compose_perm(delta_, r, n_);
        const std::vector<int> word_delta = word_for_perm(delta_, n_);
        const std::vector<int> word_pi = word_for_perm(pi, n_);
        for (int g : word_delta) {
            if (!append_gen(g)) return false;
        }
        for (int g : word_pi) {
            if (!append_gen(g)) return false;
        }
        delta_power_ -= 2;
        return true;
    }

    int n_;
    Perm delta_;
    std::vector<Perm> factors_;
    int delta_power_ = 0;
    BraidStatus status_ = BraidStatus::Ok;
};

void append_u32(std::vector<uint8_t>& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFFu));
}

void append_i32(std::vector<uint8_t>& out, int32_t v) {
    append_u32(out, static_cast<uint32_t>(v));
}

void append_u64(std::vector<uint8_t>& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFFu));
}

void append_i64(std::vector<uint8_t>& out, int64_t v) {
    append_u64(out, static_cast<uint64_t>(v));
}

/* ---------- Dense Laurent polynomial internals (Burau/Alexander) ---------- */

struct Poly {
    int offset = 0;
    std::vector<int64_t> c; /* trimmed, no leading/trailing zeros */
    BraidStatus status = BraidStatus::Ok;
};

Poly zero_poly() { return Poly{}; }

Poly const_poly(int64_t v) {
    Poly p;
    if (v != 0) {
        p.offset = 0;
        p.c.push_back(v);
    }
    return p;
}

Poly monomial_poly(int deg, int64_t v) {
    Poly p;
    if (v != 0) {
        p.offset = deg;
        p.c.push_back(v);
    }
    return p;
}

bool checked_mul_i64(int64_t a, int64_t b, int64_t* out) noexcept {
    const __int128 r = static_cast<__int128>(a) * static_cast<__int128>(b);
    if (r < static_cast<__int128>(std::numeric_limits<int64_t>::min()) ||
        r > static_cast<__int128>(std::numeric_limits<int64_t>::max())) {
        return false;
    }
    *out = static_cast<int64_t>(r);
    return true;
}

bool checked_add_i64(int64_t a, int64_t b, int64_t* out) noexcept {
    const __int128 r = static_cast<__int128>(a) + static_cast<__int128>(b);
    if (r < static_cast<__int128>(std::numeric_limits<int64_t>::min()) ||
        r > static_cast<__int128>(std::numeric_limits<int64_t>::max())) {
        return false;
    }
    *out = static_cast<int64_t>(r);
    return true;
}

void trim_poly(Poly& p) noexcept {
    while (!p.c.empty() && p.c.back() == 0) p.c.pop_back();
    size_t front = 0;
    while (front < p.c.size() && p.c[front] == 0) ++front;
    if (front == p.c.size()) {
        p.c.clear();
        p.offset = 0;
        return;
    }
    if (front > 0) {
        p.c.erase(p.c.begin(), p.c.begin() + static_cast<std::ptrdiff_t>(front));
        p.offset += static_cast<int>(front);
    }
}

Poly neg_poly(const Poly& a) {
    Poly out = a;
    if (out.status != BraidStatus::Ok) return out;
    for (int64_t& v : out.c) {
        if (v == std::numeric_limits<int64_t>::min()) {
            out.status = BraidStatus::CoefficientOverflow;
            return out;
        }
        v = -v;
    }
    return out;
}

Poly add_poly(const Poly& a, const Poly& b) {
    if (a.status != BraidStatus::Ok) return a;
    if (b.status != BraidStatus::Ok) return b;
    if (a.c.empty()) return b;
    if (b.c.empty()) return a;
    const int a_max = a.offset + static_cast<int>(a.c.size()) - 1;
    const int b_max = b.offset + static_cast<int>(b.c.size()) - 1;
    const int lo = std::min(a.offset, b.offset);
    const int hi = std::max(a_max, b_max);
    if (lo < -kMaxPolynomialDegree || hi > kMaxPolynomialDegree ||
        hi - lo + 1 > 2 * kMaxPolynomialDegree + 1) {
        Poly err;
        err.status = BraidStatus::PolynomialDegreeCapExceeded;
        return err;
    }
    Poly out;
    out.offset = lo;
    out.c.assign(static_cast<size_t>(hi - lo + 1), 0);
    for (size_t i = 0; i < a.c.size(); ++i) {
        out.c[static_cast<size_t>(a.offset - lo) + i] = a.c[i];
    }
    for (size_t i = 0; i < b.c.size(); ++i) {
        const size_t idx = static_cast<size_t>(b.offset - lo) + i;
        int64_t sum = 0;
        if (!checked_add_i64(out.c[idx], b.c[i], &sum)) {
            out.status = BraidStatus::CoefficientOverflow;
            return out;
        }
        out.c[idx] = sum;
    }
    trim_poly(out);
    return out;
}

Poly sub_poly(const Poly& a, const Poly& b) {
    if (b.status != BraidStatus::Ok) return b;
    Poly nb = neg_poly(b);
    if (nb.status != BraidStatus::Ok) return nb;
    return add_poly(a, nb);
}

Poly mul_poly(const Poly& a, const Poly& b) {
    if (a.status != BraidStatus::Ok) return a;
    if (b.status != BraidStatus::Ok) return b;
    if (a.c.empty() || b.c.empty()) return zero_poly();
    const int a_max = a.offset + static_cast<int>(a.c.size()) - 1;
    const int b_max = b.offset + static_cast<int>(b.c.size()) - 1;
    const int lo = a.offset + b.offset;
    const int hi = a_max + b_max;
    if (lo < -kMaxPolynomialDegree || hi > kMaxPolynomialDegree ||
        hi - lo + 1 > 2 * kMaxPolynomialDegree + 1) {
        Poly err;
        err.status = BraidStatus::PolynomialDegreeCapExceeded;
        return err;
    }
    Poly out;
    out.offset = lo;
    out.c.assign(static_cast<size_t>(hi - lo + 1), 0);
    for (size_t i = 0; i < a.c.size(); ++i) {
        if (a.c[i] == 0) continue;
        for (size_t j = 0; j < b.c.size(); ++j) {
            if (b.c[j] == 0) continue;
            int64_t prod = 0;
            if (!checked_mul_i64(a.c[i], b.c[j], &prod)) {
                out.status = BraidStatus::CoefficientOverflow;
                return out;
            }
            const size_t real_idx = i + j; /* degree (a.offset+i)+(b.offset+j) - lo */
            int64_t sum = 0;
            if (!checked_add_i64(out.c[real_idx], prod, &sum)) {
                out.status = BraidStatus::CoefficientOverflow;
                return out;
            }
            out.c[real_idx] = sum;
        }
    }
    trim_poly(out);
    return out;
}

Poly div_exact_poly(const Poly& num, const Poly& den) {
    if (num.status != BraidStatus::Ok) return num;
    if (den.status != BraidStatus::Ok) return den;
    if (den.c.empty()) {
        Poly err;
        err.status = BraidStatus::DecompositionFailed;
        return err;
    }
    if (num.c.empty()) return zero_poly();
    const int num_min = num.offset;
    const int num_max = num.offset + static_cast<int>(num.c.size()) - 1;
    const int den_min = den.offset;
    const int den_max = den.offset + static_cast<int>(den.c.size()) - 1;
    const int q_min = num_min - den_min;
    const int q_max = num_max - den_max;
    if (q_max < q_min) {
        Poly err;
        err.status = BraidStatus::DecompositionFailed;
        return err;
    }
    if (q_min < -kMaxPolynomialDegree || q_max > kMaxPolynomialDegree) {
        Poly err;
        err.status = BraidStatus::PolynomialDegreeCapExceeded;
        return err;
    }
    const int64_t lead = den.c.back();
    std::vector<int64_t> rem = num.c; /* index = degree - num_min */
    std::vector<int64_t> q(static_cast<size_t>(q_max - q_min + 1), 0);
    for (int deg = num_max; deg >= num_min; --deg) {
        const size_t ridx = static_cast<size_t>(deg - num_min);
        const int64_t val = rem[ridx];
        if (val == 0) continue;
        if (val % lead != 0) {
            Poly err;
            err.status = BraidStatus::DecompositionFailed;
            return err;
        }
        const int64_t coeff = val / lead;
        const int qdeg = deg - den_max;
        if (qdeg < q_min || qdeg > q_max) {
            Poly err;
            err.status = BraidStatus::DecompositionFailed;
            return err;
        }
        {
            int64_t existing = 0;
            if (!checked_add_i64(q[static_cast<size_t>(qdeg - q_min)], coeff, &existing)) {
                Poly err;
                err.status = BraidStatus::CoefficientOverflow;
                return err;
            }
            q[static_cast<size_t>(qdeg - q_min)] = existing;
        }
        for (size_t j = 0; j < den.c.size(); ++j) {
            if (den.c[j] == 0) continue;
            int64_t prod = 0;
            if (!checked_mul_i64(coeff, den.c[j], &prod)) {
                Poly err;
                err.status = BraidStatus::CoefficientOverflow;
                return err;
            }
            const int target_deg = qdeg + den_min + static_cast<int>(j);
            if (target_deg < num_min || target_deg > num_max) {
                Poly err;
                err.status = BraidStatus::DecompositionFailed;
                return err;
            }
            const size_t tidx = static_cast<size_t>(target_deg - num_min);
            int64_t diff = 0;
            if (!checked_add_i64(rem[tidx], -prod, &diff)) {
                Poly err;
                err.status = BraidStatus::CoefficientOverflow;
                return err;
            }
            rem[tidx] = diff;
        }
    }
    for (int64_t v : rem) {
        if (v != 0) {
            Poly err;
            err.status = BraidStatus::DecompositionFailed;
            return err;
        }
    }
    Poly out;
    out.offset = q_min;
    out.c = std::move(q);
    trim_poly(out);
    return out;
}

using Matrix = std::vector<Poly>;

struct GenTables {
    std::array<std::array<Matrix, kMaxAlexanderStrands>, kMaxAlexanderStrands + 1> pos;
    std::array<std::array<Matrix, kMaxAlexanderStrands>, kMaxAlexanderStrands + 1> neg;
};

Matrix build_generator_matrix(int n, int gen0, bool inverse) {
    const size_t nn = static_cast<size_t>(n);
    std::vector<Poly> u(nn * nn);
    for (int i = 0; i < n; ++i) u[static_cast<size_t>(i * n + i)] = const_poly(1);
    const size_t i = static_cast<size_t>(gen0);
    if (!inverse) {
        u[i * nn + i] = sub_poly(const_poly(1), monomial_poly(1, 1)); /* 1 - t */
        u[i * nn + (i + 1)] = monomial_poly(1, 1);                   /* t */
        u[(i + 1) * nn + i] = const_poly(1);                         /* 1 */
        u[(i + 1) * nn + (i + 1)] = zero_poly();                     /* 0 */
    } else {
        u[i * nn + i] = zero_poly(); /* 0 */
        u[i * nn + (i + 1)] = const_poly(1); /* 1 */
        u[(i + 1) * nn + i] = monomial_poly(-1, 1); /* t^-1 */
        u[(i + 1) * nn + (i + 1)] =
            sub_poly(const_poly(1), monomial_poly(-1, 1)); /* 1 - t^-1 */
    }
    const int k = n - 1;
    Matrix r(static_cast<size_t>(k * k));
    for (int row = 0; row < k; ++row) {
        for (int col = 0; col < k; ++col) {
            Poly val = sub_poly(u[static_cast<size_t>(row * n + col)],
                                u[static_cast<size_t>((n - 1) * n + col)]);
            r[static_cast<size_t>(row * k + col)] = std::move(val);
        }
    }
    return r;
}

const GenTables& get_gen_tables() {
    struct Holder {
        GenTables tables;
        Holder() {
            for (int n = kMinStrands; n <= kMaxAlexanderStrands; ++n) {
                for (int gen = 1; gen <= n - 1; ++gen) {
                    tables.pos[static_cast<size_t>(n)][static_cast<size_t>(gen - 1)] =
                        build_generator_matrix(n, gen - 1, false);
                    tables.neg[static_cast<size_t>(n)][static_cast<size_t>(gen - 1)] =
                        build_generator_matrix(n, gen - 1, true);
                }
            }
        }
    };
    static const Holder holder;
    return holder.tables;
}

BraidStatus matrix_status(const Matrix& m) noexcept {
    for (const Poly& p : m) {
        if (p.status != BraidStatus::Ok) return p.status;
    }
    return BraidStatus::Ok;
}

Matrix matmul(const Matrix& a, const Matrix& b, int k) {
    Matrix out(static_cast<size_t>(k * k));
    for (int i = 0; i < k; ++i) {
        for (int j = 0; j < k; ++j) {
            Poly sum = zero_poly();
            for (int t = 0; t < k; ++t) {
                const Poly& pa = a[static_cast<size_t>(i * k + t)];
                const Poly& pb = b[static_cast<size_t>(t * k + j)];
                if (pa.c.empty() || pb.c.empty()) continue;
                Poly prod = mul_poly(pa, pb);
                if (prod.status != BraidStatus::Ok) {
                    out[static_cast<size_t>(i * k + j)] = prod;
                    return out;
                }
                sum = add_poly(sum, prod);
                if (sum.status != BraidStatus::Ok) {
                    out[static_cast<size_t>(i * k + j)] = sum;
                    return out;
                }
            }
            out[static_cast<size_t>(i * k + j)] = std::move(sum);
        }
    }
    return out;
}

void det_rec(const Matrix& m, int k, int row, std::array<bool, 8>& used, const Poly& prod,
             bool negate, Poly& acc) {
    if (acc.status != BraidStatus::Ok || prod.status != BraidStatus::Ok) return;
    if (row == k) {
        Poly term = negate ? neg_poly(prod) : prod;
        if (term.status != BraidStatus::Ok) {
            acc = term;
            return;
        }
        acc = add_poly(acc, term);
        return;
    }
    for (int col = 0; col < k; ++col) {
        if (used[static_cast<size_t>(col)]) continue;
        const Poly& entry = m[static_cast<size_t>(row * k + col)];
        if (entry.c.empty()) continue;
        int greater = 0;
        for (int c2 = col + 1; c2 < k; ++c2) {
            if (used[static_cast<size_t>(c2)]) ++greater;
        }
        used[static_cast<size_t>(col)] = true;
        Poly np = mul_poly(prod, entry);
        det_rec(m, k, row + 1, used, np, negate ^ ((greater & 1) != 0), acc);
        used[static_cast<size_t>(col)] = false;
        if (acc.status != BraidStatus::Ok) return;
    }
}

Poly determinant(const Matrix& m, int k) {
    Poly acc = zero_poly();
    std::array<bool, 8> used{};
    det_rec(m, k, 0, used, const_poly(1), false, acc);
    return acc;
}

/* ------------------------------- SHA-256 -------------------------------- */

inline uint32_t rotr32(uint32_t x, uint32_t n) noexcept { return (x >> n) | (x << (32 - n)); }

std::array<uint8_t, 32> sha256_impl(const uint8_t* data, size_t len) noexcept {
    static constexpr std::array<uint32_t, 64> kK = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
        0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
        0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
        0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
        0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
        0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

    std::array<uint32_t, 8> h = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                                 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    const uint64_t bit_length = static_cast<uint64_t>(len) * 8u;
    const size_t padded_len = ((len + 9 + 63) / 64) * 64;
    std::vector<uint8_t> msg(padded_len, 0);
    for (size_t i = 0; i < len; ++i) msg[i] = data[i];
    msg[len] = 0x80u;
    for (int i = 0; i < 8; ++i) {
        msg[padded_len - 1 - static_cast<size_t>(i)] =
            static_cast<uint8_t>((bit_length >> (8 * i)) & 0xFFu);
    }
    for (size_t off = 0; off < padded_len; off += 64) {
        std::array<uint32_t, 64> w{};
        for (int i = 0; i < 16; ++i) {
            const size_t b = off + static_cast<size_t>(i) * 4;
            w[static_cast<size_t>(i)] = (static_cast<uint32_t>(msg[b]) << 24) |
                                        (static_cast<uint32_t>(msg[b + 1]) << 16) |
                                        (static_cast<uint32_t>(msg[b + 2]) << 8) |
                                        static_cast<uint32_t>(msg[b + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr32(w[static_cast<size_t>(i - 15)], 7) ^
                                rotr32(w[static_cast<size_t>(i - 15)], 18) ^
                                (w[static_cast<size_t>(i - 15)] >> 3);
            const uint32_t s1 = rotr32(w[static_cast<size_t>(i - 2)], 17) ^
                                rotr32(w[static_cast<size_t>(i - 2)], 19) ^
                                (w[static_cast<size_t>(i - 2)] >> 10);
            w[static_cast<size_t>(i)] = w[static_cast<size_t>(i - 16)] + s0 +
                                        w[static_cast<size_t>(i - 7)] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            const uint32_t ch = (e & f) ^ (~e & g);
            const uint32_t temp1 = hh + S1 + ch + kK[static_cast<size_t>(i)] +
                                   w[static_cast<size_t>(i)];
            const uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = S0 + maj;
            hh = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }
    std::array<uint8_t, 32> digest{};
    for (int i = 0; i < 8; ++i) {
        digest[static_cast<size_t>(i * 4)] = static_cast<uint8_t>((h[static_cast<size_t>(i)] >> 24) & 0xFFu);
        digest[static_cast<size_t>(i * 4 + 1)] = static_cast<uint8_t>((h[static_cast<size_t>(i)] >> 16) & 0xFFu);
        digest[static_cast<size_t>(i * 4 + 2)] = static_cast<uint8_t>((h[static_cast<size_t>(i)] >> 8) & 0xFFu);
        digest[static_cast<size_t>(i * 4 + 3)] = static_cast<uint8_t>(h[static_cast<size_t>(i)] & 0xFFu);
    }
    return digest;
}

} // namespace

std::array<uint8_t, kFingerprintBytes> sha256_bytes(const uint8_t* data, size_t len) noexcept {
    static const uint8_t kEmpty = 0;
    if (data == nullptr && len == 0) data = &kEmpty;
    return sha256_impl(data, len);
}

BraidNormalForm garside_normal_form(const BraidWord& word) {
    const BraidStatus st = validate_word(word);
    if (st != BraidStatus::Ok) {
        BraidNormalForm out;
        out.status = st;
        out.strands = word.n;
        return out;
    }
    NormalFormBuilder builder(word.n);
    builder.append_word(word.gens);
    return builder.finish();
}

std::vector<uint8_t> BraidNormalForm::canonical_bytes() const {
    if (status != BraidStatus::Ok) return {};
    std::vector<uint8_t> out;
    out.push_back('B');
    out.push_back('R');
    out.push_back('N');
    out.push_back('F');
    out.push_back('1');
    out.push_back(static_cast<uint8_t>(strands));
    append_i32(out, static_cast<int32_t>(delta_power));
    append_u32(out, static_cast<uint32_t>(factors.size()));
    for (const auto& f : factors) {
        for (uint8_t v : f) out.push_back(v);
    }
    return out;
}

AlexanderResult alexander_polynomial(const BraidWord& word) {
    AlexanderResult out;
    const BraidStatus st = validate_word(word);
    if (st != BraidStatus::Ok) {
        out.status = st;
        return out;
    }
    if (word.n > kMaxAlexanderStrands) {
        out.status = BraidStatus::AlexanderStrandCapExceeded;
        return out;
    }
    const int k = word.n - 1;
    const GenTables& tables = get_gen_tables();
    Matrix b(static_cast<size_t>(k * k));
    for (int i = 0; i < k; ++i) b[static_cast<size_t>(i * k + i)] = const_poly(1);
    for (int8_t g8 : word.gens) {
        const int g = static_cast<int>(g8);
        const int idx = (g < 0 ? -g : g) - 1;
        const Matrix& r = (g > 0) ? tables.pos[static_cast<size_t>(word.n)][static_cast<size_t>(idx)]
                                  : tables.neg[static_cast<size_t>(word.n)][static_cast<size_t>(idx)];
        b = matmul(b, r, k);
        const BraidStatus ms = matrix_status(b);
        if (ms != BraidStatus::Ok) {
            out.status = ms;
            return out;
        }
    }
    Matrix dmat(static_cast<size_t>(k * k));
    for (int i = 0; i < k; ++i) {
        for (int j = 0; j < k; ++j) {
            const Poly diag = (i == j) ? const_poly(1) : zero_poly();
            dmat[static_cast<size_t>(i * k + j)] =
                sub_poly(diag, b[static_cast<size_t>(i * k + j)]);
            if (dmat[static_cast<size_t>(i * k + j)].status != BraidStatus::Ok) {
                out.status = dmat[static_cast<size_t>(i * k + j)].status;
                return out;
            }
        }
    }
    Poly det = determinant(dmat, k);
    if (det.status != BraidStatus::Ok) {
        out.status = det.status;
        return out;
    }
    Poly den;
    den.offset = 0;
    den.c.assign(static_cast<size_t>(word.n), 1); /* 1 + t + ... + t^{n-1} */
    Poly quotient = div_exact_poly(det, den);
    if (quotient.status != BraidStatus::Ok) {
        out.status = quotient.status;
        return out;
    }
    if (quotient.c.empty()) {
        out.status = BraidStatus::Ok;
        return out;
    }
    if (quotient.c[0] < 0) {
        for (int64_t& v : quotient.c) {
            if (v == std::numeric_limits<int64_t>::min()) {
                out.status = BraidStatus::CoefficientOverflow;
                return out;
            }
            v = -v;
        }
    }
    /* Shift up to +/- t^k: set minimum exponent to 0. */
    for (size_t i = 0; i < quotient.c.size(); ++i) {
        if (quotient.c[i] != 0) out.polynomial.coeff[static_cast<int>(i)] = quotient.c[i];
    }
    out.status = BraidStatus::Ok;
    return out;
}

std::vector<uint8_t> AlexanderResult::canonical_bytes() const {
    if (status != BraidStatus::Ok) return {};
    std::vector<uint8_t> out;
    out.push_back('A');
    out.push_back('L');
    out.push_back('X');
    out.push_back('1');
    append_u32(out, static_cast<uint32_t>(polynomial.coeff.size()));
    for (const auto& [deg, coeff] : polynomial.coeff) {
        append_i32(out, static_cast<int32_t>(deg));
        append_i64(out, coeff);
    }
    return out;
}

BraidFingerprint braid_fingerprint(const BraidWord& word) {
    BraidFingerprint out;
    const BraidStatus v = validate_word(word);
    if (v != BraidStatus::Ok) {
        out.status = v;
        return out;
    }
    BraidNormalForm nf = garside_normal_form(word);
    if (!nf.valid()) {
        out.status = nf.status;
        return out;
    }
    AlexanderResult alex = alexander_polynomial(word);
    if (!alex.valid()) {
        out.status = alex.status;
        return out;
    }
    const std::vector<uint8_t> nf_bytes = nf.canonical_bytes();
    const std::vector<uint8_t> alex_bytes = alex.canonical_bytes();
    out.normal_form_digest = sha256_bytes(nf_bytes.data(), nf_bytes.size());
    out.alexander_digest = sha256_bytes(alex_bytes.data(), alex_bytes.size());
    std::vector<uint8_t> combined;
    combined.reserve(16 + nf_bytes.size() + alex_bytes.size());
    combined.push_back('B');
    combined.push_back('F');
    combined.push_back('P');
    combined.push_back('1');
    combined.push_back(static_cast<uint8_t>(word.n));
    append_u32(combined, static_cast<uint32_t>(nf_bytes.size()));
    combined.insert(combined.end(), nf_bytes.begin(), nf_bytes.end());
    append_u32(combined, static_cast<uint32_t>(alex_bytes.size()));
    combined.insert(combined.end(), alex_bytes.begin(), alex_bytes.end());
    out.bytes = sha256_bytes(combined.data(), combined.size());
    out.strands = word.n;
    out.delta_power = nf.delta_power;
    out.factor_count = nf.factors.size();
    out.alexander_degree = alex.polynomial.empty() ? -1 : alex.polynomial.max_degree();
    out.status = BraidStatus::Ok;
    return out;
}

bool braids_equal(const BraidWord& a, const BraidWord& b) noexcept {
    if (validate_word(a) != BraidStatus::Ok || validate_word(b) != BraidStatus::Ok) return false;
    if (a.n != b.n) return false;
    const BraidNormalForm na = garside_normal_form(a);
    const BraidNormalForm nb = garside_normal_form(b);
    if (!na.valid() || !nb.valid()) return false;
    return na.delta_power == nb.delta_power && na.factors == nb.factors;
}

} // namespace cyber::braid
