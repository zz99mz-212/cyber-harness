#pragma once

/* ============================================================================
 * E05 - Gauge-theoretic non-Abelian SO(8) Wilson-loop curvature detector.
 *
 * Plan 31 §6 (E05), Appendix C.4, cut-wire CW_31_25. Lane P31-L11.5.
 *
 * Each MAG / edit-compile-test node carries an R^8 frame fiber.  A directed
 * edge's antisymmetric feature wedge dA_e in so(8) is exponentiated to an
 * exact orthogonal parallel transporter by the rational Cayley transform
 *
 *     U_e = (I - dA_e/2)^-1 (I + dA_e/2)  in SO(8).
 *
 * Around a closed cycle gamma = (e_1, ..., e_m) the path-ordered holonomy and
 * the gauge-invariant Wilson action are
 *
 *     H(gamma) = U_{e_m} ... U_{e_1}
 *     S_W      = 1 - Tr(H)/8 = (1/16) ||H - I||_F^2  >= 0   for H in SO(8).
 *
 * For a 4-edge refactor diamond S_W ~ (1/16) ||[dA, dA']||_F^2, and S_W is
 * exactly invariant under a local basis relabelling g_v in SO(8):
 * U_e -> g_head U_e g_tail^T.  SHA-256 sees pointwise diffs and Abelian sheaf
 * cohomology sees commutative inconsistencies; the path-ordered non-Abelian
 * holonomy is what detects A o B != B o A.
 *
 * AVX2 layout: one 8x8 float32 LinkMatrixSO8 is 256 B = 4 cache lines and
 * fits entirely in ymm0..ymm7.  mul_so8_avx2 keeps all eight rows of the right
 * operand resident in ymm registers for the whole product.
 *
 * The scalar path is an independent double-accumulating oracle.  All of this
 * is a deterministic classical CPU algorithm; "gauge" and "Wilson loop" name
 * exact linear-algebra invariants, not a physical field theory.
 * ========================================================================== */

#include <cstdint>
#include <string>
#include <vector>

namespace cyber::frontier {

inline constexpr uint32_t kSo8Dim   = 8;
inline constexpr uint32_t kSo8Floats = kSo8Dim * kSo8Dim;
inline constexpr uint32_t kSo8Bytes  = kSo8Floats * 4u; // 256 B

/* 8x8 float32 link matrix, cache-line aligned (rows are 32-byte aligned). */
struct alignas(64) LinkMatrixSO8 {
    float m[kSo8Dim][kSo8Dim]{};
    static LinkMatrixSO8 identity() noexcept;
};

/* 8x8 double matrix: the independent oracle / gauge-transform representation. */
struct alignas(64) So8Double {
    double m[kSo8Dim][kSo8Dim]{};
    static So8Double identity() noexcept;
};

bool wilson_avx2_available() noexcept;

/* AVX2 kernel: rows of the right operand stay in ymm0..ymm7. */
LinkMatrixSO8 mul_so8_avx2(const LinkMatrixSO8& a, const LinkMatrixSO8& b) noexcept;
/* Scalar oracle: double accumulation, float result. */
LinkMatrixSO8 mul_so8_scalar(const LinkMatrixSO8& a, const LinkMatrixSO8& b) noexcept;
/* Dispatch: AVX2 only when requested and attested, else the scalar oracle. */
LinkMatrixSO8 mul_so8(const LinkMatrixSO8& a, const LinkMatrixSO8& b,
                      bool use_avx2) noexcept;
/* Pure double oracle product. */
So8Double mul_so8_double(const So8Double& a, const So8Double& b) noexcept;

LinkMatrixSO8 so8_transpose(const LinkMatrixSO8& a) noexcept;
So8Double     so8_transpose_double(const So8Double& a) noexcept;
So8Double     so8_to_double(const LinkMatrixSO8& a) noexcept;
LinkMatrixSO8 so8_to_float(const So8Double& a) noexcept;

/* max_ij |(A^T A - I)_ij|.  Zero for an exact SO(8) element. */
double so8_orthogonality_error(const LinkMatrixSO8& a) noexcept;
double so8_orthogonality_error(const So8Double& a) noexcept;

struct So8LinkResult {
    LinkMatrixSO8 link;
    bool          ok{false};
    std::string   reason; // "OK" | "NODATA:<reason>"
};

struct So8DoubleResult {
    So8Double   link;
    bool        ok{false};
    std::string reason; // "OK" | "NODATA:<reason>"
};

/* Rational Cayley transform of an antisymmetric generator.  A non-finite or
 * non-antisymmetric generator is refused (NODATA), never silently symmetrized
 * into a different problem. */
So8LinkResult   cayley_so8(const double generator[kSo8Dim][kSo8Dim]);
So8DoubleResult cayley_so8_double(const double generator[kSo8Dim][kSo8Dim]);

struct WilsonAction {
    double      s_w{0.0};                        // 1 - Tr(H)/8
    double      trace{0.0};
    double      s_w_frobenius{0.0};              // (1/16) ||H - I||_F^2
    double      holonomy_orthogonality_error{0.0};
    bool        ok{false};
    bool        used_avx2{false};
    std::string reason; // "OK" | "OK:scalar-fallback" | "NODATA:<reason>"
};

/* Path-ordered holonomy action using the AVX2 kernel (falls back honestly). */
WilsonAction wilson_action_avx2(const std::vector<LinkMatrixSO8>& cycle_links);
/* Path-ordered holonomy action using the float scalar oracle. */
WilsonAction wilson_action_scalar(const std::vector<LinkMatrixSO8>& cycle_links);
/* Pure double oracle: the reference value and the Frobenius identity check. */
WilsonAction wilson_action_double(const std::vector<So8Double>& cycle_links);

} // namespace cyber::frontier
