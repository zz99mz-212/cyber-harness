#pragma once

/*
 * Differential property/fuzz oracle generator (Plan 31 U24, REQ-31-44).
 *
 * synthesize_property_fuzz_oracle() inspects one header and one symbol, then
 * emits a self-contained, compilable C++23 oracle driver (0 LLM tokens) that
 * checks algebraic laws of the target.  The driver is *calibrated* before it
 * may be admitted: the same driver is compiled against the untouched header
 * (the baseline must pass) and against three planted perturbations of the
 * target (U02 "verifier of the verifier", exactly the P1/P2/P3 classes of
 * cyber::metrology::calibrate_verifier):
 *
 *   P1 BoundaryOrSignFlip : flip the first comparison / sign in the body
 *   P2 EarlyReturnNoOp    : hoist `return true;` to the top of the deserializer
 *   P3 SingleFieldTamper  : drop one assignment in the deserializer
 *
 * u02_calibration_power = killed / 3.0.  A power below kPropertyOraclePowerFloor
 * (0.67, the same floor as kVerifierPowerFloor: 2/3 == 0.6667 is below it) is
 * NOT admitted.  The floor is a gate, never a claim: a driver that does not
 * reach it is reported RED:weak-oracle, not silently returned as good.
 *
 * Supported target ABI (everything else is a typed NODATA, never a fake pass):
 *   - `symbol_name` names a struct/class defined in `hdr`;
 *   - it has a zero-argument serializer member returning a
 *     std::string-convertible value (name contains one of serial / encode /
 *     to_string / dump / write / pack / str);
 *   - it has a one-argument deserializer member taking a string-like value
 *     (std::string, std::string_view, const std::string&, const char*, or a
 *     byte span) and returning bool or an integer success flag (name contains
 *     one of deserial / decode / parse / from / read / load / unpack / assign).
 *
 * Property templates and where they apply:
 *
 *   RoundTripSerialize       serializer target: every canonical payload is
 *                            accepted and re-serializes bit-identically, and
 *                            every accepted payload is a fixed point of
 *                            serialize(deserialize(.)).
 *   Idempotence              serializer target: re-encoding an object obtained
 *                            by decoding is stable.
 *   Commutativity            NODATA:not-applicable-to-serializer-target.
 *   Monotonicity             NODATA:not-applicable-to-serializer-target.
 *   DifferentialScalarParity serializer target: the wire path and the object
 *                            path agree bit-for-bit on canonical payloads.
 *   BoundsNoUb               serializer target: empty, truncated, oversized and
 *                            saturated payloads never crash.  The real UB
 *                            check needs an ASan+UBSan build; without
 *                            __SANITIZE_ADDRESS__ the driver prints
 *                            NODATA:bounds-check-requires-asan-ubsan and does
 *                            not claim a pass.
 *   SingleBitTamperReject    serializer target: every single-bit mutation of a
 *                            canonical payload is rejected.
 *
 * Inapplicable templates are reported in requested_but_inapplicable and
 * emitted as a comment, never as a passing check.
 *
 * Determinism: the driver text, its path and its SHA-256 depend only on the
 * header bytes, the symbol and the requested properties.
 */

#include <array>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <vector>

namespace cyber::metrology {

enum class PropertyTemplate : uint8_t {
    RoundTripSerialize = 0,
    Idempotence,
    Commutativity,
    Monotonicity,
    DifferentialScalarParity,
    BoundsNoUb,
    SingleBitTamperReject,
    Count
};

const char* to_string(PropertyTemplate prop) noexcept;

/* Same floor as the U02 verifier calibration gate: 2/3 is below it. */
inline constexpr double kPropertyOraclePowerFloor = 0.67;

/* U02 calibration detail, mirroring VerifierCalibrationResult. */
struct OracleCalibration {
    bool baseline_passed = false;
    uint8_t killed_mask = 0;      // bits 0..2 for P1..P3
    double power = 0.0;           // killed / 3.0
    std::array<std::string, 3> perturbation_evidence{};
    std::string verdict;          // "CALIBRATED" | "RED:weak-oracle" | "RED:baseline-fails" | "NODATA:..."
    std::string baseline_output;  // bounded excerpt of the baseline driver output
    std::string receipt_sha256;   // digest of the calibration record
};

struct GeneratedOracleDriver {
    std::string symbol_uid;
    std::vector<PropertyTemplate> properties;
    std::filesystem::path driver_cpp_path;
    double u02_calibration_power{0.0};
    std::string driver_sha256;

    /* Extensions (the five fields above are the Plan 31 contract). */
    bool admitted = false;
    std::string verdict;
    OracleCalibration calibration;
    std::vector<PropertyTemplate> requested_but_inapplicable;
    std::string serde_abi;  // "serialize=<name>() -> <ret>; deserialize=<name>(<param>) -> <ret>"
    std::string symbol;     // fully qualified as resolved in the driver
    std::string nodata_reason;
};

struct OracleGenOptions {
    /* Empty => /tmp/opencode/p31l84_prop_oracle (or the temp directory when
     * that is not writable). */
    std::string scratch_dir;
    std::string compiler = "g++";
    std::string compile_flags = "-std=c++23 -O1";
    uint32_t compile_timeout_ms = 60000;
    uint32_t run_timeout_ms = 20000;
    /* Seed the object corpus by filling trivially-copyable objects with a
     * byte pattern.  Needed for formats whose canonical payload of a
     * default-constructed object is all zeroes; disabled for targets where a
     * poisoned object would be invalid. */
    bool poison_seed_objects = true;
    /* When false, the driver is emitted but no power is measured:
     * u02_calibration_power stays 0.0 and the verdict is
     * NODATA:calibration-not-run. */
    bool run_calibration = true;
};

/* Generate the driver and measure its U02 calibration power.  Never throws:
 * an unsupported target is a driver-less result with a typed nodata_reason. */
GeneratedOracleDriver synthesize_property_fuzz_oracle(
    const std::filesystem::path& hdr,
    std::string_view symbol_name,
    std::span<const PropertyTemplate> props,
    const OracleGenOptions& options = {});

} // namespace cyber::metrology
