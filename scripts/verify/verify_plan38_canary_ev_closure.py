#!/usr/bin/env python3
"""Independent verifier for reports/receipts/plan38_canary_ev_closure.json.

Reads the persisted closure receipt only (plus current repo files it binds),
recomputes payload_sha256 over canonical sorted compact JSON without that
field, runs a one-field tamper probe on a copy, re-verifies embedded canary
non-tautology proof SHAs, the source-mutation campaign, EV design power and
E-V13 sequential e-value evidence, and checks bound file hashes.

Exit codes: 0 all checks PASS; 3 verification FAIL; 4 missing/unreadable.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def recompute_proof(proof: dict) -> str:
    keys = ["schema", "canary_id", "expected_token", "normal_token",
            "clean_control_token", "gate_active_trips", "clean_control_passed",
            "nontautological", "status"]
    s = "{" + ",".join(json.dumps(k) + ":" +
                       json.dumps(proof[k], separators=(",", ":"))
                       for k in keys) + "}"
    return sha_bytes(s.encode())


def recompute_sequential(seq: dict) -> str:
    keys = [
        "schema", "mu0", "alpha", "alternative", "delta", "exact_horizon",
        "horizon", "cfg_null_trials", "cfg_alternative_trials", "base_seed",
        "test_greater", "exact_paths", "exact_max_expected_e",
        "exact_expected_e_at_horizon", "exact_false_stop_prob",
        "supermartingale_bound_holds", "ville_bound_holds", "null_rejects",
        "null_trials", "null_stop_rate", "null_ci_lo", "null_ci_hi",
        "alt_rejects", "alt_trials", "alt_power", "alt_mean_stop_time",
        "baseline_tokens", "treatment_tokens", "token_savings",
        "token_savings_alt", "negative_control_rejects",
        "negative_control_trials", "negative_control_reject_rate",
        "negative_control_ok", "decision_verdict", "decision_reason", "ok",
        "status", "detail",
    ]
    s = "{" + ",".join(json.dumps(k) + ":" +
                       json.dumps(seq[k], separators=(",", ":"))
                       for k in keys) + "}"
    return sha_bytes(s.encode())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--receipt", default="reports/receipts/plan38_canary_ev_closure.json")
    ap.add_argument("--repo", default=".")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    repo = Path(args.repo).resolve()
    path = Path(args.receipt)
    if not path.is_absolute():
        path = repo / path
    results: list[tuple[str, str, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> bool:
        results.append((name, "PASS" if ok else "FAIL", detail))
        return ok

    try:
        raw = path.read_bytes()
    except OSError as exc:
        print("NODATA:receipt-unreadable:" + str(exc), file=sys.stderr)
        return 4
    try:
        receipt = json.loads(raw.decode())
    except Exception as exc:
        print("RED:receipt-json-invalid:" + str(exc), file=sys.stderr)
        return 3

    # 1. Payload seal + tamper detection.
    claimed = receipt.get("payload_sha256")
    check("schema", receipt.get("schema") == "cyber.plan38.canary_ev_closure.v1",
          str(receipt.get("schema")))
    check("payload_sha256_format",
          isinstance(claimed, str) and len(claimed) == 64 and
          all(c in "0123456789abcdef" for c in claimed), str(claimed))
    body = {k: v for k, v in receipt.items() if k != "payload_sha256"}
    recomputed = sha_bytes(canonical(body).encode())
    check("payload_sha256_recomputed", recomputed == claimed,
          f"claimed={str(claimed)[:16]} recomputed={recomputed[:16]}")
    tampered = copy.deepcopy(body)
    try:
        tampered["after"]["P38-CANARY-TAUTOLOGY"]["status"] = (
            "NoData" if tampered["after"]["P38-CANARY-TAUTOLOGY"].get("status") != "NoData"
            else "Observed")
    except Exception:
        tampered["tamper_probe"] = "changed"
    tampered_sha = sha_bytes(canonical(tampered).encode())
    check("one_field_tamper_detected", tampered_sha != recomputed,
          f"tampered={tampered_sha[:16]}")
    # File-byte one-byte tamper on a copy must also change raw hash.
    flip = bytearray(raw)
    idx = next((i for i, b in enumerate(flip) if b in b"abcdef0123456789"), 0)
    flip[idx] = ord("0") if flip[idx] != ord("0") else ord("1")
    check("file_byte_tamper_changes_sha", sha_bytes(bytes(flip)) != sha_bytes(raw))

    # 2. Before/after gaps.
    before_ids = [g.get("id") for g in receipt.get("before", {}).get("remaining_gaps", [])]
    check("before_plan38_gaps",
          sorted(before_ids) == ["P38-CANARY-TAUTOLOGY", "P38-EV-DESIGNS",
                                 "P38-EXTERNAL-REPLICATION"], str(before_ids))
    after = receipt.get("after", {})
    can_after = after.get("P38-CANARY-TAUTOLOGY", {})
    check("after_canary_status", can_after.get("status") == "Observed",
          str(can_after.get("status")))
    ev_after = after.get("P38-EV-DESIGNS", {})
    check("after_ev_status", ev_after.get("status") == "Partial",
          str(ev_after.get("status")))
    rep_after = after.get("P38-EXTERNAL-REPLICATION", {})
    check("after_replication_nodata",
          rep_after.get("status") == "NoData" and
          rep_after.get("token") == "NODATA:external-replication-not-independent",
          str(rep_after.get("token")))
    check("replication_same_physical_host_honest",
          rep_after.get("counts", {}).get("same_physical_host") is True,
          str(rep_after.get("counts", {}).get("same_physical_host")))
    reqmap = receipt.get("requirement_mapping", {})
    check("requirement_mapping_statuses",
          reqmap.get("P38-CANARY-TAUTOLOGY", {}).get("before_status") == "ProofObl" and
          reqmap.get("P38-CANARY-TAUTOLOGY", {}).get("after_status") == "Observed" and
          reqmap.get("P38-EV-DESIGNS", {}).get("before_status") == "NoData" and
          reqmap.get("P38-CANARY-TAUTOLOGY", {}).get("plan_requirements"))

    # 3. Embedded canary non-tautology evidence.
    ev = receipt.get("evidence", {})
    nontaut = ev.get("canary_nontautology", {})
    proofs = nontaut.get("proofs", [])
    proof_ok = len(proofs) == 14
    proof_hash_ok = 0
    for p in proofs:
        try:
            nm = (p.get("schema") == "cyber.canary_nontautology.v2" and
                  p.get("nontautological") is True and
                  p.get("gate_active_trips") is True and
                  p.get("clean_control_passed") is True and
                  p.get("normal_token") == p.get("expected_token") and
                  bool(p.get("clean_control_token")) and
                  p.get("clean_control_token") != p.get("expected_token") and
                  p.get("status") == "NON_TAUTOLOGICAL")
            if recompute_proof(p) == p.get("proof_sha256"):
                proof_hash_ok += 1
            proof_ok = proof_ok and nm
        except Exception:
            proof_ok = False
    check("canary_proofs_14_non_tautological", proof_ok,
          f"proofs={len(proofs)}")
    check("canary_proof_hashes_recomputed", proof_hash_ok == 14,
          f"{proof_hash_ok}/14")

    # 4. Embedded source-mutation campaign.
    muts_doc = ev.get("canary_source_mutations", {})
    muts = muts_doc.get("mutants", [])
    baseline = muts_doc.get("baseline", {})
    baseline_ok = (len(baseline) == 14 and all(
        b.get("tripped") is True and b.get("clean_control_passed") is True and
        b.get("observed_token") == b.get("expected_token") and
        b.get("clean_control_token") not in (None, "", b.get("expected_token"))
        for b in baseline.values()))
    mut_ok = len(muts) == 14 and all(
        m.get("guarded_invariant_load_bearing") is True and
        m.get("status") == "PASS:guarded-invariant-load-bearing" and
        not (m.get("mutant_probe", {}).get("tripped") is True and
             m.get("mutant_probe", {}).get("observed_token") ==
             m.get("expected_token") and
             m.get("mutant_probe", {}).get("clean_control_passed") is True)
        for m in muts)
    check("canary_mutation_baseline_14", baseline_ok and
          muts_doc.get("counts", {}).get("baseline_non_tautological") == 14,
          str(muts_doc.get("counts", {})))
    check("canary_source_mutations_14_load_bearing",
          muts_doc.get("ok") is True and mut_ok and
          muts_doc.get("counts", {}).get("mutants_load_bearing") == 14,
          f"mutants={len(muts)} load_bearing="
          f"{muts_doc.get('counts', {}).get('mutants_load_bearing')}")

    # 5. Embedded EV design audit + sequential e-value evidence.
    audit = ev.get("ev_design_audit", {})
    seq = audit.get("ev13_sequential_validation", {})
    audit_ok = (
        audit.get("schema") == "cyber.ev_design_registry_audit.v1" and
        audit.get("designs_expected") == 16 and
        audit.get("designs_valid") == 16 and
        audit.get("red") == 0 and
        audit.get("power_checked") == 16 and
        audit.get("power_met_count") == 16 and
        audit.get("power_red") == 0 and
        audit.get("power_fixture_sigma_delta") == 0.03 and
        "MODEL" in str(audit.get("power_fixture_label", "")) and
        len(audit.get("entries", [])) == 16 and
        all(e.get("design_valid") is True and e.get("power_met") is True and
            e.get("power_status") == "POWER_OK" and e.get("required_n", 0) > 0
            for e in audit.get("entries", [])))
    check("ev_design_audit_16_valid_power_ok", audit_ok,
          f"valid={audit.get('designs_valid')} power={audit.get('power_met_count')}")
    seq_hash_ok = False
    try:
        seq_hash_ok = recompute_sequential(seq) == seq.get("result_sha256")
    except Exception:
        pass
    seq_ok = (
        seq_hash_ok and
        seq.get("schema") == "cyber.plan38.ev_sequential_validation.v1" and
        seq.get("ok") is True and
        seq.get("status") == "SEQUENTIAL_EV_VALID" and
        seq.get("exact_paths") == 2046 and
        seq.get("supermartingale_bound_holds") is True and
        seq.get("exact_max_expected_e", 2) <= 1.0 + 1e-6 and
        seq.get("ville_bound_holds") is True and
        seq.get("exact_false_stop_prob", 1) <= 0.05 + 1e-9 and
        seq.get("null_trials") == 500 and seq.get("alt_trials") == 500 and
        seq.get("negative_control_ok") is True and
        seq.get("negative_control_reject_rate", 1) <= 0.05 and
        seq.get("alt_power", 0) > 0.5 and
        seq.get("token_savings_alt", 0) > 0.0 and
        seq.get("null_ci_hi", 1) <= seq.get("delta", 0) + 1e-12 and
        seq.get("decision_verdict") == "HELD")
    check("ev13_sequential_evalue_valid_and_hash", seq_ok,
          f"hash={seq_hash_ok} status={seq.get('status')} "
          f"decision={seq.get('decision_verdict')}")

    # 6. Probe negative controls.
    probe = ev.get("canary_ev_probe", {})
    pp = probe.get("power", {})
    ps = probe.get("sequential", {})
    pd = probe.get("ev13_decision_controls", {})
    pc = probe.get("canary_controls", {})
    probe_ok = (
        probe.get("schema") == "cyber.plan38.canary_ev_probe.v1" and
        "MODEL" in str(probe.get("model_label", "")) and
        pp.get("e_v1_default", {}).get("power_met") is True and
        pp.get("e_v1_negative_sigma", {}).get("power_met") is False and
        str(pp.get("e_v1_negative_sigma", {}).get("status", "")).startswith(
            "RED:ev-design-underpowered-at-fixture:") and
        pp.get("e_v10_zero_mde", {}).get("status") ==
            "NODATA:power-not-applicable:mde-zero" and
        pp.get("audit_negative_sigma", {}).get("power_red", 0) > 0 and
        ps.get("valid", {}).get("ok") is True and
        ps.get("json_verify_ok") is True and ps.get("tamper_rejected") is True and
        ps.get("invalid_config", {}).get("ok") is False and
        pd.get("ci_lower_gt_delta", {}).get("verdict") == "KILLED" and
        pd.get("ci_crosses_delta", {}).get("verdict") ==
            "NODATA:miscoverage-ci-inconclusive" and
        pd.get("zero_token_savings", {}).get("verdict") == "KILLED" and
        pd.get("missing_ci", {}).get("verdict") ==
            "NODATA:observation-absent:miscoverage-ci" and
        pc.get("non_tautological") == 14 and
        pc.get("clean_control_passed") == 14 and
        pc.get("unknown_canary_tripped") is False and
        pc.get("unknown_canary_clean_passed") is False)
    check("probe_negative_controls", probe_ok,
          f"seq_tamper_rejected={ps.get('tamper_rejected')}")

    # 7. Checks and bound files.
    checks = receipt.get("checks", [])
    checks_ok = bool(checks) and all(c.get("command_rc") == 0 and
                                     c.get("status") == "PASS" for c in checks)
    for c in checks:
        log = c.get("log", {})
        lp = log.get("path")
        if lp and Path(lp).exists():
            if sha_bytes(Path(lp).read_bytes()) != log.get("sha256"):
                checks_ok = False
    check("checks_all_pass_and_logs_match", checks_ok,
          f"checks={len(checks)}")
    files = receipt.get("files", [])
    files_ok = bool(files)
    bad_files = []
    for entry in files:
        p = Path(entry.get("path", ""))
        if not p.is_absolute():
            p = repo / p
        try:
            data = p.read_bytes()
            if (sha_bytes(data) != entry.get("sha256") or
                    len(data) != entry.get("bytes")):
                files_ok = False
                bad_files.append(entry.get("path"))
        except OSError:
            files_ok = False
            bad_files.append(entry.get("path"))
    check("bound_files_hashes_match", files_ok, ",".join(bad_files))
    check("limits_include_external_nodata",
          any("external-replication-not-independent" in x
              for x in receipt.get("limits", [])) and
          any("fixture-absent" in x for x in receipt.get("limits", [])) and
          any("live-model-execution" in x for x in receipt.get("limits", [])))

    failed = [r for r in results if r[1] != "PASS"]
    if args.json:
        print(json.dumps({"ok": not failed, "checks": [
            {"name": n, "status": s, "detail": d} for n, s, d in results]},
            indent=2, sort_keys=True))
    else:
        for n, s, d in results:
            print(f"[{s}] {n}" + (f" ({d})" if d else ""))
        print(f"verify_plan38_canary_ev_closure: {len(results) - len(failed)} passed, "
              f"{len(failed)} failed")
    return 0 if not failed else 3


if __name__ == "__main__":
    sys.exit(main())
