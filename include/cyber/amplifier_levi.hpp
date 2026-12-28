#pragma once

#include <cstdint>
#include <string>

namespace cyber::fleet {

/* Runtime evidence for the LEVI 90/10 fleet router.
 *
 * LeviFleetRouter::route() is evaluated on the production model-selection path
 * (ModelRouter::rank). These accessors expose the call counter and the last
 * decision's lane/reason so a shipped binary can prove the router is reachable
 * and tests can assert the quiet-hours/thermal escalation without grepping
 * source.
 */
uint64_t    levi_route_call_count() noexcept;
void        reset_levi_route_telemetry_for_test() noexcept;
std::string levi_route_last_lane();
std::string levi_route_last_reason();

/* Explicit opt-in gate for applying the LEVI route decision to the ranked
 * provider list. Default (unset / 0 / false) is advisory-only: callers see
 * byte-identical ranking semantics to the pre-LEVI router. Set
 * CYBER_LEVI_ROUTER=1/on/true/enforce to let the decision reorder/filter. */
bool levi_route_enforcement_enabled() noexcept;

} // namespace cyber::fleet
