#!/usr/bin/env python3
"""Bounded localhost quality gate for the cyber-llama server.

This is an evidence producer, not a model-quality benchmark.  It asks the
already running local server for one small C++ implementation and one long
engineering memo, compiles the implementation against an independently
written deterministic harness, and emits a SHA-bound receipt.  No model,
provider, or network endpoint other than the configured localhost URL is
used.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


CODE_PROMPT = r"""Return only one fenced C++17 source block and no prose. Implement exactly this function with no main: `uint64_t rolling_checksum(const std::vector<uint32_t>& values)`. Include <cstdint> and <vector>. Use this exact body structure and keep it compile-safe: declare `uint64_t state = 0x243F6A8885A308D3ULL;`; in a range loop over `uint32_t v`, do `state ^= static_cast<uint64_t>(v);`, then `state = (state << 7) | (state >> 57);`, then `state += 0x9E3779B97F4A7C15ULL;`; return state. Unsigned overflow is intentional. Do not use `%`, do not use shifts by 64, do not add casts or a main, and do not add prose."""

LONG_PROMPT = r"""Write a concrete engineering design memo of at least 1200 words. Continue writing until you exceed 1200 words. Use these headings exactly, each on its own line: Problem, Design, Failure Modes, Validation, Next Steps. The subject is a bounded local C++ code-generation quality gate for a CPU/GPU model service. Describe deterministic prompts, extracting a generated source block, compiling it with warnings as errors, independent test vectors, receipt sealing, and the limits of inferring general coding ability from one passing task. Do not claim any test, benchmark, measurement, or production capability that was not actually run in this request. Output plain text only and keep expanding the concrete details until the word target is met."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_hash(obj: dict[str, Any]) -> str:
    body = {k: v for k, v in obj.items() if k != "payload_sha256"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return sha256_bytes(raw)


CANONICALIZATION = (
    "sha256 over canonical JSON (sort_keys=True, separators=(\",\", \":\"), "
    "ensure_ascii=False) of this receipt object without payload_sha256"
)


def write_receipt(receipt: dict[str, Any], out: Path) -> None:
    receipt["payload_sha256_canonicalization"] = CANONICALIZATION
    receipt["payload_sha256"] = canonical_hash(receipt)
    out.write_text(json.dumps(receipt, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def request_json(url: str, payload: dict[str, Any], timeout: float) -> tuple[int, dict[str, Any], float]:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    start = time.monotonic()
    with urllib.request.urlopen(req, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8"))
        return response.status, data, time.monotonic() - start


def get_json(url: str, timeout: float) -> tuple[int, dict[str, Any], float]:
    start = time.monotonic()
    with urllib.request.urlopen(url, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8"))
        return response.status, data, time.monotonic() - start


def extract_code(text: str) -> tuple[str, str]:
    fenced = re.findall(r"```(?:cpp|c\+\+|c)?\s*\n(.*?)```", text, flags=re.S | re.I)
    if fenced:
        return fenced[0].strip() + "\n", "fenced"
    start = text.find("#include")
    if start >= 0:
        return text[start:].strip() + "\n", "include-fallback"
    return "", "NODATA:code-block-not-found"


def run_compile_gate(code: str, root: Path) -> dict[str, Any]:
    harness = r"""#include <cstdint>
#include <iostream>
#include <vector>

uint64_t rolling_checksum(const std::vector<uint32_t>&);

struct Case { std::vector<uint32_t> values; uint64_t expected; };

int main() {
    const std::vector<Case> cases = {
        {{}, 0x243f6a8885a308d3ULL},
        {{0}, 0xbdecbdfc50cee5a7ULL},
        {{1}, 0xbdecbdfc50cee527ULL},
        {{1, 2, 3}, 0xe9736aacddd1f45fULL},
        {{0xffffffffU, 0x12345678U, 0U}, 0xe9720675b5a075dfULL},
        {{0U, 0U, 0U, 0U}, 0x57ecd02878856c09ULL},
    };
    for (size_t i = 0; i < cases.size(); ++i) {
        const auto got = rolling_checksum(cases[i].values);
        if (got != cases[i].expected) {
            std::cerr << "case " << i << " mismatch\\n";
            return 1;
        }
    }
    std::cout << "deterministic_cases=" << cases.size() << "\\n";
    return 0;
}
"""
    source = root / "generated.cpp"
    test = root / "harness.cpp"
    binary = root / "quality_gate_test"
    source.write_text(code, encoding="utf-8")
    test.write_text(harness, encoding="utf-8")
    compiler = subprocess.run(["c++", "--version"], capture_output=True, text=True, check=False)
    command = ["c++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror",
               str(source), str(test), "-o", str(binary)]
    build = subprocess.run(command, capture_output=True, text=True, check=False, timeout=120)
    result: dict[str, Any] = {
        "compiler": compiler.stdout.splitlines()[0] if compiler.stdout else compiler.stderr.splitlines()[0] if compiler.stderr else "NODATA:compiler-version",
        "compile_command": command,
        "compile_rc": build.returncode,
        "compile_stdout_sha256": sha256_bytes(build.stdout.encode()),
        "compile_stderr_sha256": sha256_bytes(build.stderr.encode()),
        "compile_stderr_tail": build.stderr[-2000:],
    }
    if build.returncode != 0:
        result["test_rc"] = None
        result["test_stdout"] = ""
        result["test_stderr"] = ""
        return result
    test_run = subprocess.run([str(binary)], capture_output=True, text=True, check=False, timeout=30)
    result.update({
        "test_command": [str(binary)],
        "test_rc": test_run.returncode,
        "test_stdout": test_run.stdout[-2000:],
        "test_stderr": test_run.stderr[-2000:],
        "test_stdout_sha256": sha256_bytes(test_run.stdout.encode()),
        "test_stderr_sha256": sha256_bytes(test_run.stderr.encode()),
    })
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--endpoint", default="http://127.0.0.1:8080")
    parser.add_argument("--model", default="LFM2.5-1.2B-Instruct-Q8_0.gguf")
    parser.add_argument("--out", default="reports/receipts/cyber_llama_live_quality_gate.json")
    parser.add_argument("--timeout", type=float, default=180.0)
    args = parser.parse_args()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    endpoint = args.endpoint.rstrip("/")
    receipt: dict[str, Any] = {
        "schema": "cyber.cyber_llama_live_quality_gate.v1",
        "producer_plane": "operator.localhost_quality_gate",
        "judge_plane": "independent_compile_and_deterministic_harness",
        "generated_at_epoch": int(time.time()),
        "endpoint": endpoint,
        "model": args.model,
        "claim_level": "OBSERVED:bounded-local-task",
        "limits_and_nodata": [
            "This receipt covers one generated C++ task and one long-form response only.",
            "It is not a general coding-quality, reasoning-quality, or production-readiness benchmark.",
            "No independent model, host, team, perplexity, or matched-cost control was used.",
        ],
    }
    try:
        health_status, health, health_seconds = get_json(endpoint + "/health", args.timeout)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        receipt["health"] = {"status": "NODATA:health-request-failed", "error": str(exc)}
        receipt["status"] = "NODATA:local-server-unavailable"
        write_receipt(receipt, out)
        return 2
    receipt["health"] = {"http_status": health_status, "body": health, "elapsed_s": health_seconds}
    code_payload = {"model": args.model, "messages": [{"role": "user", "content": CODE_PROMPT}],
                    "temperature": 0, "top_p": 1, "seed": 56, "max_tokens": 600, "stream": False}
    long_payload = {"model": args.model, "messages": [{"role": "user", "content": LONG_PROMPT}],
                    "temperature": 0, "top_p": 1, "seed": 100, "max_tokens": 2200, "stream": False}
    try:
        code_http, code_response, code_elapsed = request_json(endpoint + "/v1/chat/completions", code_payload, args.timeout)
        long_http, long_response, long_elapsed = request_json(endpoint + "/v1/chat/completions", long_payload, args.timeout)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        receipt["status"] = "NODATA:completion-request-failed"
        receipt["completion_error"] = str(exc)
        write_receipt(receipt, out)
        return 2
    code_text = str(code_response.get("choices", [{}])[0].get("message", {}).get("content", ""))
    long_text = str(long_response.get("choices", [{}])[0].get("message", {}).get("content", ""))
    code, extraction = extract_code(code_text)
    scratch_root = Path("/tmp/opencode")
    scratch_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="cyber_live_quality_gate_", dir=scratch_root) as tmp:
        compile_result = run_compile_gate(code, Path(tmp)) if code else {"compile_rc": None, "test_rc": None}
    receipt["code_task"] = {
        "http_status": code_http, "elapsed_s": code_elapsed,
        "request_sha256": sha256_bytes(json.dumps(code_payload, separators=(",", ":"), ensure_ascii=False).encode()),
        "response_sha256": sha256_bytes(code_text.encode()),
        "response_chars": len(code_text), "extraction": extraction,
        "extracted_code_sha256": sha256_bytes(code.encode()),
        "compile_and_test": compile_result,
    }
    words = re.findall(r"\b[\w']+\b", long_text)
    receipt["long_form"] = {
        "http_status": long_http, "elapsed_s": long_elapsed,
        "request_sha256": sha256_bytes(json.dumps(long_payload, separators=(",", ":"), ensure_ascii=False).encode()),
        "response_sha256": sha256_bytes(long_text.encode()),
        "response_chars": len(long_text), "word_count": len(words),
        "minimum_word_target": 1000, "target_met": len(words) >= 1000,
        "required_headings_present": {
            h: bool(re.search(r"^\s*(?:#+\s*)?" + re.escape(h) + r"\s*:?[ \t]*$", long_text, re.I | re.M))
            for h in ("Problem", "Design", "Failure Modes", "Validation", "Next Steps")
        },
    }
    compile_ok = compile_result.get("compile_rc") == 0 and compile_result.get("test_rc") == 0
    receipt["status"] = "PASS:bounded-task-and-long-form-observed" if compile_ok and receipt["long_form"]["target_met"] else "PARTIAL:bounded-observation"
    write_receipt(receipt, out)
    print(json.dumps({"status": receipt["status"], "out": str(out), "payload_sha256": receipt["payload_sha256"], "compile_rc": compile_result.get("compile_rc"), "test_rc": compile_result.get("test_rc"), "long_form_words": len(words)}, separators=(",", ":")))
    return 0 if receipt["status"].startswith("PASS:") else 1


if __name__ == "__main__":
    raise SystemExit(main())
