#pragma once

/* ============================================================================
 * specialist_bridge - read/write bridge between specialist solvers and models.
 *
 * Read side:
 *   - encode_physics_state(): continuous invariant descriptor + XBridge
 *     discrete Lexical Anchor Block preserving exact variable names, numbers,
 *     and dimensional units.
 *   - encode_sheaf_state(): coboundary defect descriptor + discrete anchors.
 *
 * Write side (deterministic firewall, Producer != Judge):
 *   - verify_physics_writeback(): dimensional check (cyber::physics) +
 *     adaptive conservation projection enforcing drift <= 1e-12 on
 *     linear/quadratic invariants; fails closed otherwise.
 *   - verify_math_writeback(): exact rational arithmetic check (cyber::science)
 *     + cyber::proof::prove_claim / Z3 hook when available; returns
 *     PROOF_CERTIFIED or an exact counterexample witness (0% unverified writes).
 * ========================================================================== */

#include "cyber/cellular_sheaf.hpp"
#include "cyber/physics.hpp"
#include "cyber/proof_engine.hpp"

#include <cstdint>
#include <map>
#include <span>
#include <string>
#include <vector>

namespace cyber::bridge {

/* ==========================================================================
 * Read side: specialist state -> descriptor + XBridge lexical anchors
 * ======================================================================== */

struct LexicalAnchor {
    std::string name;
    std::string value_literal;
    double      numeric_value = 0.0;
    std::string unit;
};

struct SpecialistEncoding {
    bool        ok = false;
    std::string nodata_reason;
    std::string domain;

    std::vector<double>        descriptor;
    std::vector<LexicalAnchor> anchors;
    std::string                lexical_anchor_block;
    std::string                encoding_sha256;
};

SpecialistEncoding encode_physics_state(
    const cyber::physics::TheoryModel& model,
    const std::vector<double>& state,
    const std::string& unit_override = "");

SpecialistEncoding encode_sheaf_state(
    const cyber::kg::SheafCohomologyReport& report,
    std::span<const double> coboundary_residuals = {});

/* ==========================================================================
 * Write side: deterministic firewall (Producer != Judge)
 * ======================================================================== */

struct InvariantSpec {
    enum class Kind : uint8_t {
        Linear    = 0, /* sum_i weights[i] * x[i]     == target_value */
        Quadratic = 1, /* sum_i weights[i] * x[i]^2   == target_value */
    };

    std::string         name;
    Kind                kind = Kind::Quadratic;
    std::vector<double> weights;
    double              target_value = 0.0;
    double              tolerance    = 1e-12;
};

struct PhysicsWritebackRequest {
    std::string producer_plane;
    std::string judge_plane = "physics_firewall";

    std::vector<double>        proposed_state;
    std::vector<InvariantSpec> invariants;

    bool check_dimensions = false;
    cyber::physics::SiExpr dim_lhs;
    cyber::physics::SiExpr dim_rhs;
    std::map<std::string, cyber::physics::DimensionSI> dim_env;

    bool     enable_adaptive_projection = true;
    double   max_projection_shift       = 1.0; /* <= 0 disables L2 shift cap */
    uint32_t max_newton_iters           = 50;
};

struct PhysicsWritebackVerdict {
    bool        accepted = false;
    std::string verdict; /* "ACCEPTED" | "PROJECTED_ACCEPTED" | "REJECTED" */
    std::string reason;

    std::vector<double> certified_state;
    double   pre_projection_max_drift  = 0.0;
    double   post_projection_max_drift = 0.0;
    double   projection_l2_shift       = 0.0;
    uint32_t projection_iters          = 0;

    std::string dim_receipt_code;
    std::string verdict_sha256;
};

PhysicsWritebackVerdict verify_physics_writeback(const PhysicsWritebackRequest& req);

struct MathWritebackRequest {
    std::string producer_plane;
    std::string judge_plane = "math_firewall";
    std::string claim_id    = "math_claim";
    std::string claim_json; /* JSON {"lhs":...,"rhs":...} or {"expr":"a=b"} or plain "a==b" */
    bool        allow_z3    = true;
};

struct MathWritebackVerdict {
    bool        accepted = false;
    std::string verdict; /* "PROOF_CERTIFIED" | "REJECTED" | "NODATA" */
    std::string reason;

    std::string lhs_exact;
    std::string rhs_exact;
    std::string counterexample_witness;

    cyber::proof::Certificate proof_cert;
    std::string verdict_sha256;
};

MathWritebackVerdict verify_math_writeback(const MathWritebackRequest& req);

} // namespace cyber::bridge
