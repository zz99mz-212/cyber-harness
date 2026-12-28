/*
 * tests/fixtures/abba_lock_inversion_neg_ctrl.cpp - CW_30_39 negative control.
 *
 * This translation unit is #included by tests/test_concurrency_litmus.cpp (it
 * is not built on its own): it is the violating fixture for the lock-order
 * detector, kept beside the test so the AB-BA inversion is a real compiled
 * artifact instead of an inline snippet that could drift.
 *
 * abba_lock_inversion_body(): acquires A then B, releases both, then acquires
 * B then A. The second acquisition closes the A->B/B->A cycle, so a debug
 * TrackedMutex must abort with exactly `RED:lock-order-inversion` before it
 * blocks. The test runs this in a forked child, never in the runner itself.
 *
 * consistent_lock_order_body(): the matched control - the same two locks are
 * always taken A->B, so the detector must stay silent. If this aborted too,
 * the negative control above would prove nothing.
 *
 * Lock ids are private to this fixture (50..53) so the process-wide lock graph
 * shared with the rest of the litmus suite cannot alias them.
 */
#include "cyber/core.hpp"

#include <mutex>

namespace abba_fixture {

inline void abba_lock_inversion_body() {
    cyber::sync::TrackedMutex a{50};
    cyber::sync::TrackedMutex b{51};
    {
        std::lock_guard<cyber::sync::TrackedMutex> first(a);
        std::lock_guard<cyber::sync::TrackedMutex> second(b);
    } // records A -> B
    {
        std::lock_guard<cyber::sync::TrackedMutex> first(b);
        std::lock_guard<cyber::sync::TrackedMutex> second(a); // B -> A closes the cycle -> abort
    }
}

inline void consistent_lock_order_body() {
    cyber::sync::TrackedMutex a{52};
    cyber::sync::TrackedMutex b{53};
    for (int i = 0; i < 2; ++i) {
        std::lock_guard<cyber::sync::TrackedMutex> first(a);
        std::lock_guard<cyber::sync::TrackedMutex> second(b);
    }
}

} // namespace abba_fixture
