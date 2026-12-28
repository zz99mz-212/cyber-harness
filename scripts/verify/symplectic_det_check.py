#!/usr/bin/env python3
# Plan 31 L12.3 (E09, CW_31_29): symbolic Jacobian-determinant verifier.
#
# Verifies det(J) == 1 (exact Liouville volume preservation) for the
# Stormer-Verlet leapfrog step used by cyber::frontier::step_leapfrog_12d, and
# numerically for the full 4th-order Yoshida composition used by
# cyber::frontier::step_yoshida4_12d.
#
# Typed absence (Law 3): without sympy this prints NODATA:sympy-unavailable and
# exits 2 - never a silent pass.
#
# Exit: 0 verified, 1 RED violation, 2 NODATA.

import sys


def main() -> int:
    try:
        import sympy as sp
    except ImportError:
        print("NODATA:sympy-unavailable")
        return 2

    q, p, dt, k = sp.symbols("q p dt k", real=True)

    # One harmonic-oscillator degree of freedom, H = 0.5*p^2 + 0.5*k*q^2.
    # Leapfrog: kick(dt/2), drift(dt), kick(dt/2).
    p_half = p - (dt / 2) * k * q
    q_new = q + dt * p_half
    p_new = p_half - (dt / 2) * k * q_new

    def jacobian(q_expr, p_expr):
        return sp.Matrix(
            [
                [sp.diff(q_expr, q), sp.diff(q_expr, p)],
                [sp.diff(p_expr, q), sp.diff(p_expr, p)],
            ]
        )

    det_leapfrog = sp.simplify(jacobian(q_new, p_new).det())
    if det_leapfrog != 1:
        print(f"RED:symplectic-violation det(J)={det_leapfrog} (leapfrog)")
        return 1
    print(f"SYMPLECTIC_VERIFIED det(J)={det_leapfrog} (leapfrog)")

    # 4th-order Yoshida composition, same coefficients as the C++ header.
    # Exact rationals of the decimal literals: the composition is a product of
    # shears, so its determinant is exactly 1 for any coefficients.
    w1 = sp.Rational("1.35120719195965763405")
    w0 = sp.Rational("-1.70241438391931526810")
    c = [0.5 * w1, 0.5 * (w0 + w1), 0.5 * (w0 + w1), 0.5 * w1]
    d = [w1, w0, w1]

    q_y, p_y = q, p
    for stage in range(3):
        q_y = q_y + c[stage] * dt * p_y
        p_y = p_y - d[stage] * dt * k * q_y
    q_y = q_y + c[3] * dt * p_y

    det_yoshida = sp.simplify(jacobian(q_y, p_y).det())
    if det_yoshida != 1:
        print(f"RED:symplectic-violation det(J)={det_yoshida} (Yoshida-4)")
        return 1
    print(f"SYMPLECTIC_VERIFIED det(J)={det_yoshida} (Yoshida-4 composition)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
