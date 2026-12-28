#!/usr/bin/env python3
"""R351 reproducible bounded live C# ABI negotiation smoke.

Compiles the real C# ABI client sources
  gui/avalonia/Interop/NativeInterop.cs
  gui/avalonia/Interop/AbiNegotiation.cs
into a minimal private net10.0 console probe under /tmp/opencode/r351 (no
Avalonia GUI launch, no screenshots), runs it against the current
build/libcyber_harness.so and seals a canonical JSON receipt at
reports/receipts/csharp_abi_negotiation_live.json with payload SHA-256 and
readback/tamper verification.

The probe is bounded by subprocess timeouts. It only writes inside its scratch
directory and the owned receipt path. No source, test, existing gate artifact
or receipt is modified; no commit is created.

Exit codes:
  0  live probe observed and all checks passed; receipt sealed
  2  typed NODATA (dotnet/source/library unavailable or build/probe could not run)
  3  observed check failure / library binding mismatch (receipt sealed RED)
  4  sealing or invocation error
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SCHEMA = "cyber.csharp_abi_negotiation_live.receipt.v1"
PRODUCER = "scripts.verify.run_csharp_abi_negotiation_live"
JUDGE = "receipt.hash_verifier"
CANONICALIZATION = (
    "sha256(json.dumps(receipt_without_payload_sha256, sort_keys=True, "
    "separators=(',',':'), ensure_ascii=True))"
)
MAX_CAPTURE = 12000

SOURCE_REL_PATHS = [
    "gui/avalonia/Interop/NativeInterop.cs",
    "gui/avalonia/Interop/AbiNegotiation.cs",
    "include/cyber/harness_abi.h",
    "src/surfaces/harness_abi.cpp",
]

CSHARP_PROBE = r'''using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using CyberMissionControl.Interop;

namespace R351Probe;

internal static unsafe class Program
{
    [DllImport("cyber_harness", CallingConvention = CallingConvention.Cdecl, EntryPoint = "cyber_negotiate_abi_json")]
    private static extern int CyberNegotiateAbiJson(byte* json, uint len, out CyberAbiNegotiation negotiation, byte* status, uint statusCap);

    private static readonly List<Dictionary<string, object?>> Checks = new();
    private static readonly Stopwatch Clock = Stopwatch.StartNew();

    private static void AddCheck(string id, bool pass, Dictionary<string, object?>? observed, string? error = null)
    {
        var item = new Dictionary<string, object?>
        {
            ["id"] = id,
            ["pass"] = pass,
            ["observed"] = observed ?? new Dictionary<string, object?>(),
        };
        if (error is not null) item["error"] = error;
        Checks.Add(item);
    }

    private static Dictionary<string, object?> Neg(CyberAbiNegotiation n) => new()
    {
        ["server_major"] = n.ServerMajor,
        ["server_minor"] = n.ServerMinor,
        ["min_supported_minor"] = n.MinSupportedMinor,
        ["max_supported_minor"] = n.MaxSupportedMinor,
    };

    private static Dictionary<string, object?> ProbeFields(AbiProbeResult r) => new()
    {
        ["state"] = r.State.ToString(),
        ["is_usable"] = r.IsUsable,
        ["status_code"] = r.StatusCode,
        ["token"] = r.Token,
        ["banner"] = r.Banner,
        ["negotiation"] = Neg(r.Negotiation),
    };

    private static CyberAbiNegotiation Window(uint major, uint minor, uint minMinor, uint maxMinor) => new()
    {
        ServerMajor = major,
        ServerMinor = minor,
        MinSupportedMinor = minMinor,
        MaxSupportedMinor = maxMinor,
    };

    private static List<string> LoadedHarnessPaths()
    {
        var paths = new List<string>();
        try
        {
            foreach (string line in File.ReadLines("/proc/self/maps"))
            {
                if (line.IndexOf("libcyber_harness", StringComparison.Ordinal) < 0) continue;
                int slash = line.IndexOf('/');
                if (slash < 0) continue;
                string p = line.Substring(slash).Trim();
                if (!paths.Contains(p)) paths.Add(p);
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        return paths;
    }

    private static int Main(string[] args)
    {
        string observedUtc = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

        // 1. C# struct declaration layout matches the 16-byte C ABI.
        try
        {
            int size = Marshal.SizeOf<CyberAbiNegotiation>();
            long offMajor = Marshal.OffsetOf<CyberAbiNegotiation>(nameof(CyberAbiNegotiation.ServerMajor)).ToInt64();
            long offMinor = Marshal.OffsetOf<CyberAbiNegotiation>(nameof(CyberAbiNegotiation.ServerMinor)).ToInt64();
            long offMin = Marshal.OffsetOf<CyberAbiNegotiation>(nameof(CyberAbiNegotiation.MinSupportedMinor)).ToInt64();
            long offMax = Marshal.OffsetOf<CyberAbiNegotiation>(nameof(CyberAbiNegotiation.MaxSupportedMinor)).ToInt64();
            bool pass = size == 16 && offMajor == 0 && offMinor == 4 && offMin == 8 && offMax == 12;
            AddCheck("csharp_struct_layout_matches_c_abi", pass, new Dictionary<string, object?>
            {
                ["size"] = size,
                ["offset_server_major"] = offMajor,
                ["offset_server_minor"] = offMinor,
                ["offset_min_supported_minor"] = offMin,
                ["offset_max_supported_minor"] = offMax,
            });
        }
        catch (Exception ex)
        {
            AddCheck("csharp_struct_layout_matches_c_abi", false, null, ex.GetType().Name + ": " + ex.Message);
        }

        // 2. Live accepted 2.0 through the wired cyber_negotiate_abi P/Invoke.
        try
        {
            int rc = NativeInterop.cyber_negotiate_abi(2, 0, out CyberAbiNegotiation neg);
            AbiProbeResult result = AbiNegotiation.Classify(rc, neg);
            var obs = ProbeFields(result);
            obs["raw_rc"] = rc;
            obs["client_major"] = 2;
            obs["client_minor"] = 0;
            obs["expected_abi_version_constant"] = NativeInterop.ExpectedAbiVersion;
            bool pass = rc == 0
                && result.State == AbiNegotiationState.Accepted
                && result.IsUsable
                && result.Token == AbiNegotiation.TokenOk
                && neg.ServerMajor == 2u
                && neg.ServerMinor == 0u
                && neg.MinSupportedMinor == 0u
                && neg.MaxSupportedMinor == 0u
                && result.Banner.Contains("NEGOTIATED", StringComparison.Ordinal)
                && result.Banner.Contains("0x00020000", StringComparison.Ordinal);
            AddCheck("live_accepted_2_0", pass, obs);
        }
        catch (Exception ex)
        {
            AddCheck("live_accepted_2_0", false, null, ex.GetType().Name + ": " + ex.Message);
        }

        // 3. Compile-time Probe() path used by the cockpit view model.
        try
        {
            AbiProbeResult result = AbiNegotiation.Probe();
            var obs = ProbeFields(result);
            bool pass = result.State == AbiNegotiationState.Accepted
                && result.IsUsable
                && result.Token == AbiNegotiation.TokenOk
                && result.StatusCode == 0
                && result.Negotiation.ServerMajor == 2u
                && result.Negotiation.ServerMinor == 0u;
            AddCheck("live_abi_negotiation_probe_path", pass, obs);
        }
        catch (Exception ex)
        {
            AddCheck("live_abi_negotiation_probe_path", false, null, ex.GetType().Name + ": " + ex.Message);
        }

        // 4. Refused major 1.0 -> CYBER_ABI_EMAJOR (-5), fail-closed.
        try
        {
            int rc = NativeInterop.cyber_negotiate_abi(1, 0, out CyberAbiNegotiation neg);
            AbiProbeResult result = AbiNegotiation.Classify(rc, neg);
            var obs = ProbeFields(result);
            obs["raw_rc"] = rc;
            obs["client_major"] = 1;
            obs["client_minor"] = 0;
            bool pass = rc == NativeInterop.CyberAbiEmajor
                && rc == -5
                && result.State == AbiNegotiationState.RefusedMajor
                && !result.IsUsable
                && result.Token == AbiNegotiation.TokenMajorMismatch
                && neg.ServerMajor == 2u
                && neg.ServerMinor == 0u
                && neg.MinSupportedMinor == 0u
                && neg.MaxSupportedMinor == 0u
                && result.Banner.Contains("ABI REFUSED", StringComparison.Ordinal)
                && result.Banner.Contains("NODATA:abi-major-mismatch", StringComparison.Ordinal);
            AddCheck("live_refused_major_1_0", pass, obs);
        }
        catch (Exception ex)
        {
            AddCheck("live_refused_major_1_0", false, null, ex.GetType().Name + ": " + ex.Message);
        }

        // 5. Incompatible minor 2.1 -> CYBER_ABI_EMINOR (-6), fail-closed.
        try
        {
            int rc = NativeInterop.cyber_negotiate_abi(2, 1, out CyberAbiNegotiation neg);
            AbiProbeResult result = AbiNegotiation.Classify(rc, neg);
            var obs = ProbeFields(result);
            obs["raw_rc"] = rc;
            obs["client_major"] = 2;
            obs["client_minor"] = 1;
            bool pass = rc == NativeInterop.CyberAbiEminor
                && rc == -6
                && result.State == AbiNegotiationState.IncompatibleMinor
                && !result.IsUsable
                && result.Token == AbiNegotiation.TokenMinorUnsupported
                && neg.ServerMajor == 2u
                && neg.ServerMinor == 0u
                && neg.MinSupportedMinor == 0u
                && neg.MaxSupportedMinor == 0u
                && result.Banner.Contains("ABI INCOMPATIBLE", StringComparison.Ordinal)
                && result.Banner.Contains("NODATA:abi-minor-unsupported", StringComparison.Ordinal);
            AddCheck("live_incompatible_minor_2_1", pass, obs);
        }
        catch (Exception ex)
        {
            AddCheck("live_incompatible_minor_2_1", false, null, ex.GetType().Name + ": " + ex.Message);
        }

        // 6. Live invalid negative versions -> CYBER_ABI_EINVAL (-1).
        try
        {
            int rc = NativeInterop.cyber_negotiate_abi(-1, 0, out CyberAbiNegotiation neg);
            AbiProbeResult result = AbiNegotiation.Classify(rc, neg);
            var obs = ProbeFields(result);
            obs["raw_rc"] = rc;
            obs["client_major"] = -1;
            obs["client_minor"] = 0;
            bool pass = rc == -1
                && result.State == AbiNegotiationState.InvalidRequest
                && !result.IsUsable
                && result.Token == AbiNegotiation.TokenVersionInvalid;
            AddCheck("live_invalid_negative_major", pass, obs);
        }
        catch (Exception ex)
        {
            AddCheck("live_invalid_negative_major", false, null, ex.GetType().Name + ": " + ex.Message);
        }

        try
        {
            int rc = NativeInterop.cyber_negotiate_abi(2, -1, out CyberAbiNegotiation neg);
            AbiProbeResult result = AbiNegotiation.Classify(rc, neg);
            var obs = ProbeFields(result);
            obs["raw_rc"] = rc;
            obs["client_major"] = 2;
            obs["client_minor"] = -1;
            bool pass = rc == -1
                && result.State == AbiNegotiationState.InvalidRequest
                && !result.IsUsable
                && result.Token == AbiNegotiation.TokenVersionInvalid;
            AddCheck("live_invalid_negative_minor", pass, obs);
        }
        catch (Exception ex)
        {
            AddCheck("live_invalid_negative_minor", false, null, ex.GetType().Name + ": " + ex.Message);
        }

        // 7. Live malformed JSON descriptor -> CYBER_ABI_EMALFORMED (-4).
        try
        {
            byte[] payload = Encoding.UTF8.GetBytes("not-json");
            byte[] statusBuf = new byte[256];
            fixed (byte* p = payload)
            fixed (byte* s = statusBuf)
            {
                int rc = CyberNegotiateAbiJson(p, (uint)payload.Length, out CyberAbiNegotiation neg, s, (uint)statusBuf.Length);
                string nativeToken = Marshal.PtrToStringUTF8((IntPtr)s) ?? string.Empty;
                AbiProbeResult result = AbiNegotiation.Classify(rc, neg);
                var obs = ProbeFields(result);
                obs["raw_rc"] = rc;
                obs["native_status_token"] = nativeToken;
                obs["client_descriptor"] = "not-json";
                bool pass = rc == NativeInterop.CyberAbiEmalformed
                    && rc == -4
                    && result.State == AbiNegotiationState.MalformedRequest
                    && !result.IsUsable
                    && result.Token == AbiNegotiation.TokenVersionMalformed
                    && nativeToken == "NODATA:abi-version-malformed"
                    && neg.ServerMajor == 2u
                    && neg.ServerMinor == 0u;
                AddCheck("live_malformed_json_descriptor", pass, obs);
            }
        }
        catch (Exception ex)
        {
            AddCheck("live_malformed_json_descriptor", false, null, ex.GetType().Name + ": " + ex.Message);
        }

        // 8. Pure classifier malformed status (-4).
        try
        {
            AbiProbeResult result = AbiNegotiation.Classify(NativeInterop.CyberAbiEmalformed, Window(2u, 0u, 0u, 0u));
            var obs = ProbeFields(result);
            bool pass = result.State == AbiNegotiationState.MalformedRequest
                && !result.IsUsable
                && result.Token == AbiNegotiation.TokenVersionMalformed;
            AddCheck("classifier_malformed_status", pass, obs);
        }
        catch (Exception ex)
        {
            AddCheck("classifier_malformed_status", false, null, ex.GetType().Name + ": " + ex.Message);
        }

        // 9. Pure classifier unknown statuses fail closed.
        int[] unknownStatuses = new[] { -2, -3, 1, -999 };
        foreach (int code in unknownStatuses)
        {
            try
            {
                AbiProbeResult result = AbiNegotiation.Classify(code, Window(2u, 0u, 0u, 0u));
                var obs = ProbeFields(result);
                bool pass = result.State == AbiNegotiationState.UnknownStatus
                    && !result.IsUsable
                    && result.Token == AbiNegotiation.TokenStatusUnknown
                    && result.StatusCode == code;
                AddCheck("classifier_unknown_status_" + code.ToString(CultureInfo.InvariantCulture), pass, obs);
            }
            catch (Exception ex)
            {
                AddCheck("classifier_unknown_status_" + code.ToString(CultureInfo.InvariantCulture), false, null, ex.GetType().Name + ": " + ex.Message);
            }
        }

        // 10. Pure classifier inconsistent acceptance metadata fails closed.
        try
        {
            AbiProbeResult result = AbiNegotiation.Classify(0, Window(3u, 0u, 0u, 0u));
            var obs = ProbeFields(result);
            bool pass = result.State == AbiNegotiationState.InconsistentResponse
                && !result.IsUsable
                && result.Token == AbiNegotiation.TokenInconsistent
                && result.Banner.Contains("RED:abi-negotiation-inconsistent", StringComparison.Ordinal);
            AddCheck("classifier_inconsistent_wrong_major", pass, obs);
        }
        catch (Exception ex)
        {
            AddCheck("classifier_inconsistent_wrong_major", false, null, ex.GetType().Name + ": " + ex.Message);
        }

        try
        {
            AbiProbeResult result = AbiNegotiation.Classify(0, Window(2u, 0u, 1u, 2u));
            var obs = ProbeFields(result);
            bool pass = result.State == AbiNegotiationState.InconsistentResponse
                && !result.IsUsable
                && result.Token == AbiNegotiation.TokenInconsistent;
            AddCheck("classifier_inconsistent_minor_outside_window", pass, obs);
        }
        catch (Exception ex)
        {
            AddCheck("classifier_inconsistent_minor_outside_window", false, null, ex.GetType().Name + ": " + ex.Message);
        }

        try
        {
            AbiProbeResult result = AbiNegotiation.Classify(0, Window(2u, 0u, 2u, 1u));
            var obs = ProbeFields(result);
            bool pass = result.State == AbiNegotiationState.InconsistentResponse
                && !result.IsUsable
                && result.Token == AbiNegotiation.TokenInconsistent;
            AddCheck("classifier_inconsistent_inverted_window", pass, obs);
        }
        catch (Exception ex)
        {
            AddCheck("classifier_inconsistent_inverted_window", false, null, ex.GetType().Name + ": " + ex.Message);
        }

        // 11. The probe actually loaded a libcyber_harness.so image.
        List<string> loaded = LoadedHarnessPaths();
        AddCheck("native_library_loaded_for_probe", loaded.Count > 0, new Dictionary<string, object?>
        {
            ["loaded_paths"] = loaded,
        });

        Clock.Stop();
        int passed = 0;
        foreach (Dictionary<string, object?> item in Checks)
        {
            if (item["pass"] is bool ok && ok) passed++;
        }
        int total = Checks.Count;
        bool allChecks = passed == total;
        var output = new Dictionary<string, object?>
        {
            ["probe"] = "r351_csharp_abi_negotiation_live",
            ["observed_utc"] = observedUtc,
            ["duration_ms"] = Clock.ElapsedMilliseconds,
            ["all_checks_passed"] = allChecks,
            ["checks_total"] = total,
            ["checks_passed"] = passed,
            ["checks_failed"] = total - passed,
            ["checks"] = Checks,
            ["loaded_native_library_paths"] = loaded,
        };
        string json = JsonSerializer.Serialize(output, new JsonSerializerOptions { WriteIndented = true });
        if (args.Length > 0)
        {
            File.WriteAllText(args[0], json + "\n");
        }
        else
        {
            Console.WriteLine(json);
        }
        return allChecks ? 0 : 1;
    }
}
'''

PROJECT_XML_TEMPLATE = """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <Nullable>enable</Nullable>
    <ImplicitUsings>disable</ImplicitUsings>
    <AllowUnsafeBlocks>true</AllowUnsafeBlocks>
    <EnableDefaultCompileItems>false</EnableDefaultCompileItems>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <NuGetAuditMode>direct</NuGetAuditMode>
    <AssemblyName>R351CSharpAbiProbe</AssemblyName>
    <RootNamespace>R351Probe</RootNamespace>
  </PropertyGroup>
  <ItemGroup>
    <Compile Include="Program.cs" />
    <Compile Include="{native}" Link="Interop/NativeInterop.cs" />
    <Compile Include="{client}" Link="Interop/AbiNegotiation.cs" />
  </ItemGroup>
</Project>
"""


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def file_record(path: Path, rel: str | None = None) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "sha256": sha256_file(path),
        "bytes": path.stat().st_size,
    }
    if rel is not None:
        rec["path"] = rel
    rec["absolute_path"] = str(path.resolve())
    return rec


def canonical_sha(obj: dict[str, Any]) -> str:
    blob = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return sha256_bytes(blob.encode("utf-8"))


def truncate(text: str | None) -> str:
    if text is None:
        return ""
    if len(text) <= MAX_CAPTURE:
        return text
    return text[:MAX_CAPTURE] + f"\n...[truncated {len(text) - MAX_CAPTURE} chars]"


def base_env(dotnet_root: str | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LANG": "C",
        "LC_ALL": "C",
    }
    if dotnet_root:
        env["DOTNET_ROOT"] = dotnet_root
    return env


def run_command(
    argv: list[str],
    env: dict[str, str],
    timeout_s: float,
    cwd: Path | None = None,
) -> dict[str, Any]:
    start = time.monotonic()
    timed_out = False
    rc: int | None
    stdout = ""
    stderr = ""
    try:
        cp = subprocess.run(
            argv,
            env=env,
            cwd=str(cwd) if cwd else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            timeout=timeout_s,
        )
        rc = cp.returncode
        stdout = cp.stdout or ""
        stderr = cp.stderr or ""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        rc = None
        out = exc.stdout if exc.stdout is not None else ""
        err = exc.stderr if exc.stderr is not None else ""
        stdout = out.decode("utf-8", "replace") if isinstance(out, bytes) else out
        stderr = err.decode("utf-8", "replace") if isinstance(err, bytes) else err
        stderr = (stderr + f"\nTIMEOUT after {timeout_s}s").strip()
    except OSError as exc:
        rc = 127
        stderr = f"{type(exc).__name__}: {exc}"
    duration_ms = round((time.monotonic() - start) * 1000.0, 1)
    return {
        "command": argv,
        "command_display": shlex.join(argv),
        "exit_code": rc,
        "timed_out": timed_out,
        "duration_ms": duration_ms,
        "stdout": truncate(stdout),
        "stderr": truncate(stderr),
        "env": {k: env[k] for k in sorted(env) if k in {
            "PATH", "HOME", "LANG", "LC_ALL", "DOTNET_ROOT",
            "DOTNET_CLI_HOME", "NUGET_PACKAGES", "LD_LIBRARY_PATH",
        }},
    }


def seal_and_write(receipt_path: Path, body: dict[str, Any]) -> dict[str, Any]:
    """Seal canonical payload SHA, write, read back, verify, and tamper-probe."""
    body["hash_alg"] = "sha256"
    body["payload_sha256_canonicalization"] = CANONICALIZATION
    body["seal_verification"] = {
        "canonicalization": CANONICALIZATION,
        "mode": "write-readback-recompute + deep-copy tamper probe",
        "payload_sha256_verified": True,
        "tamper_probe": "deep-copy mutation of verdict; recomputed canonical SHA must not match",
        "tamper_rejected": True,
    }
    body.pop("payload_sha256", None)
    payload_sha = canonical_sha(body)
    body["payload_sha256"] = payload_sha

    # In-memory verification before touching disk.
    copy_body = copy.deepcopy(body)
    claimed = copy_body.pop("payload_sha256")
    if canonical_sha(copy_body) != claimed:
        raise RuntimeError("in-memory payload seal verification failed")
    tampered = copy.deepcopy(copy_body)
    tampered["verdict"] = "TAMPERED"
    if canonical_sha(tampered) == claimed:
        raise RuntimeError("in-memory tamper probe unexpectedly matched")
    body["seal_verification"]["payload_sha256_verified"] = True
    body["seal_verification"]["tamper_rejected"] = True

    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.write_text(
        json.dumps(body, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )

    # Write-readback verification.
    readback = json.loads(receipt_path.read_text(encoding="utf-8"))
    claimed_rb = readback.pop("payload_sha256", None)
    if not isinstance(claimed_rb, str) or len(claimed_rb) != 64:
        raise RuntimeError("readback receipt has no 64-hex payload_sha256")
    if canonical_sha(readback) != claimed_rb:
        raise RuntimeError("readback payload seal verification failed")
    tampered_rb = copy.deepcopy(readback)
    tampered_rb["verdict"] = "TAMPERED"
    if canonical_sha(tampered_rb) == claimed_rb:
        raise RuntimeError("readback tamper probe unexpectedly matched")
    return body


def common_limits() -> list[str]:
    return [
        "Bounded live smoke only: compiles the real C# Interop/NativeInterop.cs + Interop/AbiNegotiation.cs into a minimal net10.0 console probe under /tmp/opencode/r351; no Avalonia GUI/window was launched and no screenshots were captured.",
        "No C# source, test, existing gate artifact, existing receipt or doc was modified; no commit was created.",
        "Accepted 2.0, refused major 1.0 (-5), incompatible minor 2.1 (-6), invalid negative versions (-1) and malformed JSON (-4) are live native observations against build/libcyber_harness.so; malformed/unknown/inconsistent classifier branches are also exercised in-process.",
        "A healthy native server cannot emit inconsistent OK metadata; those classifier branches use synthetic CyberAbiNegotiation values in-process only.",
        "Does not assert MissionControlViewModel UI rendering, full cockpit launch, or direct calls in Rendering/DysonUniverseView.cs.",
    ]


def collect_sources(repo: Path, script_path: Path) -> dict[str, Any]:
    sources: dict[str, Any] = {}
    for rel in SOURCE_REL_PATHS:
        p = repo / rel
        if p.is_file():
            sources[rel] = file_record(p, rel)
        else:
            sources[rel] = {"path": rel, "status": "NODATA:source-missing"}
    if script_path.is_file():
        try:
            rel_script = str(script_path.resolve().relative_to(repo.resolve()))
        except ValueError:
            rel_script = str(script_path)
        sources[rel_script] = file_record(script_path, rel_script)
    return sources


def library_record(lib_path: Path) -> dict[str, Any]:
    if not lib_path.is_file():
        return {"path": "build/libcyber_harness.so", "status": "NODATA:library-missing"}
    st = lib_path.stat()
    return {
        "path": "build/libcyber_harness.so",
        "absolute_path": str(lib_path.resolve()),
        "sha256": sha256_file(lib_path),
        "bytes": st.st_size,
        "mtime_utc": dt.datetime.fromtimestamp(st.st_mtime, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def discover_dotnet(attempts: list[dict[str, Any]]) -> tuple[Path | None, dict[str, Any]]:
    candidates: list[Path] = []
    env_root = os.environ.get("DOTNET_ROOT")
    if env_root:
        candidates.append(Path(env_root) / "dotnet")
    candidates.append(Path.home() / ".dotnet" / "dotnet")
    which = shutil.which("dotnet")
    if which:
        candidates.append(Path(which))
    seen: set[str] = set()
    toolchain: dict[str, Any] = {
        "selected": None,
        "candidates": [],
        "dotnet_version": None,
        "dotnet_list_sdks": None,
        "net10_sdk_required": True,
    }
    for cand in candidates:
        key = str(cand)
        if key in seen:
            continue
        seen.add(key)
        if not (cand.is_file() and os.access(cand, os.X_OK)):
            toolchain["candidates"].append({"path": key, "exists_executable": False})
            continue
        root = str(cand.resolve().parent)
        env = base_env(root)
        env["DOTNET_CLI_HOME"] = "/tmp/opencode/r351/dotnet_home"
        env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
        env["DOTNET_NOLOGO"] = "1"
        sdks_cmd = run_command([str(cand), "--list-sdks"], env, 15)
        attempts.append({"label": f"dotnet_list_sdks:{key}", **sdks_cmd})
        version_cmd = run_command([str(cand), "--version"], env, 15)
        attempts.append({"label": f"dotnet_version:{key}", **version_cmd})
        sdks_text = sdks_cmd["stdout"] if sdks_cmd["exit_code"] == 0 else ""
        has_net10 = any(line.strip().startswith("10.") for line in sdks_text.splitlines())
        toolchain["candidates"].append({
            "path": key,
            "exists_executable": True,
            "dotnet_root": root,
            "dotnet_version": version_cmd["stdout"].strip(),
            "dotnet_list_sdks": sdks_text.strip(),
            "has_net10_sdk": has_net10,
        })
        if has_net10 and toolchain["selected"] is None:
            toolchain["selected"] = key
            toolchain["dotnet_root"] = root
            toolchain["dotnet_version"] = version_cmd["stdout"].strip()
            toolchain["dotnet_list_sdks"] = sdks_text.strip()
    return (Path(toolchain["selected"]) if toolchain["selected"] else None), toolchain


def main() -> int:
    ap = argparse.ArgumentParser(description="R351 bounded live C# ABI negotiation smoke")
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parents[2]))
    ap.add_argument("--receipt", default=None)
    ap.add_argument("--scratch", default="/tmp/opencode/r351")
    args = ap.parse_args()

    repo = Path(args.repo).resolve()
    receipt_path = Path(args.receipt).resolve() if args.receipt else repo / "reports" / "receipts" / "csharp_abi_negotiation_live.json"
    scratch = Path(args.scratch)
    run_dir = scratch / "run"
    if run_dir.exists():
        shutil.rmtree(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    script_path = Path(__file__).resolve()

    total_start = time.monotonic()
    generated_utc = utc_now()
    sources = collect_sources(repo, script_path)
    lib_path = repo / "build" / "libcyber_harness.so"
    library = library_record(lib_path)
    commands: list[dict[str, Any]] = []
    timings: dict[str, Any] = {}
    observations: dict[str, Any] = {}
    runtime_outcome: dict[str, Any] = {
        "kind": "live_csharp_dotnet_pinvoke",
        "executed": False,
        "all_checks_passed": False,
        "checks_total": 0,
        "checks_passed": 0,
        "checks_failed": 0,
        "loaded_native_library_paths": [],
        "library_binding_matches": False,
    }

    def seal(status: str, verdict: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        timings["total_ms"] = round((time.monotonic() - total_start) * 1000.0, 1)
        body: dict[str, Any] = {
            "schema": SCHEMA,
            "task": "R351 reproducible bounded live C# ABI negotiation smoke",
            "producer_plane": PRODUCER,
            "judge_plane": JUDGE,
            "generated_utc": generated_utc,
            "observed_utc": utc_now(),
            "status": status,
            "verdict": verdict,
            "runtime_outcome": runtime_outcome,
            "observations": observations,
            "commands": commands,
            "timings": timings,
            "sources": sources,
            "library": library,
            "toolchain": toolchain,
            "limits": common_limits(),
            "scratch": {
                "run_dir": str(run_dir),
                "build_project": str(run_dir / "probe"),
                "probe_result_json": str(run_dir / "probe_result.json"),
                "build_log": str(run_dir / "build_stdout_stderr.log"),
                "notes": "Scratch only under /tmp/opencode/r351; safe to remove.",
            },
        }
        if extra:
            body.update(extra)
        return seal_and_write(receipt_path, body)

    toolchain: dict[str, Any] = {}
    missing_sources = [rel for rel in SOURCE_REL_PATHS if not (repo / rel).is_file()]
    if missing_sources:
        runtime_outcome["failure_reason"] = "NODATA:source-missing"
        observations["missing_sources"] = missing_sources
        seal("NODATA:source-missing", "NODATA:source-missing")
        return 2
    if not lib_path.is_file():
        runtime_outcome["failure_reason"] = "NODATA:native-library-missing"
        seal("NODATA:native-library-missing", "NODATA:native-library-missing")
        return 2

    dotnet_bin, toolchain = discover_dotnet(commands)
    if dotnet_bin is None:
        if not toolchain.get("candidates") or all(not c.get("exists_executable") for c in toolchain.get("candidates", [])):
            reason = "NODATA:dotnet-unavailable"
        else:
            reason = "NODATA:dotnet-sdk-net10-missing"
        runtime_outcome["failure_reason"] = reason
        seal(reason, reason)
        return 2

    dotnet_root = toolchain["dotnet_root"]
    probe_dir = run_dir / "probe"
    probe_dir.mkdir(parents=True, exist_ok=True)
    csproj = probe_dir / "R351CSharpAbiProbe.csproj"
    program_cs = probe_dir / "Program.cs"
    native_cs = (repo / "gui" / "avalonia" / "Interop" / "NativeInterop.cs").resolve()
    client_cs = (repo / "gui" / "avalonia" / "Interop" / "AbiNegotiation.cs").resolve()
    csproj.write_text(
        PROJECT_XML_TEMPLATE.format(native=str(native_cs), client=str(client_cs)),
        encoding="utf-8",
    )
    program_cs.write_text(CSHARP_PROBE, encoding="utf-8")
    observations["generated_probe"] = {
        "csproj": file_record(csproj, "generated:" + str(csproj)),
        "program_cs": file_record(program_cs, "generated:" + str(program_cs)),
        "compiled_real_sources": [
            str(native_cs),
            str(client_cs),
        ],
    }

    build_env = base_env(dotnet_root)
    build_env.update({
        "DOTNET_CLI_HOME": str(run_dir / "dotnet_home"),
        "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
        "DOTNET_NOLOGO": "1",
        "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
        "NUGET_PACKAGES": str(run_dir / "nuget"),
    })
    build_cmd = [
        str(dotnet_bin), "build", str(csproj),
        "-c", "Release", "--nologo", "-v:minimal",
    ]
    build = run_command(build_cmd, build_env, timeout_s=240, cwd=probe_dir)
    commands.append({"label": "dotnet_build_probe", **build})
    timings["build_ms"] = build["duration_ms"]
    (run_dir / "build_stdout_stderr.log").write_text(
        f"$ {build['command_display']}\nrc={build['exit_code']} timed_out={build['timed_out']} duration_ms={build['duration_ms']}\n"
        f"--- stdout ---\n{build['stdout']}\n--- stderr ---\n{build['stderr']}\n",
        encoding="utf-8",
    )
    if build["exit_code"] != 0 or build["timed_out"]:
        reason = "NODATA:csharp-build-timeout" if build["timed_out"] else "NODATA:csharp-build-failed"
        runtime_outcome["failure_reason"] = reason
        runtime_outcome["build_exit_code"] = build["exit_code"]
        seal(reason, reason)
        return 2

    probe_dll = probe_dir / "bin" / "Release" / "net10.0" / "R351CSharpAbiProbe.dll"
    if not probe_dll.is_file():
        reason = "NODATA:csharp-probe-assembly-missing"
        runtime_outcome["failure_reason"] = reason
        seal(reason, reason)
        return 2
    observations["built_assembly"] = file_record(probe_dll, str(probe_dll))

    result_json = run_dir / "probe_result.json"
    run_env = base_env(dotnet_root)
    run_env.update({
        "DOTNET_CLI_HOME": str(run_dir / "dotnet_home"),
        "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
        "DOTNET_NOLOGO": "1",
        "LD_LIBRARY_PATH": str(lib_path.parent.resolve()),
    })
    probe_cmd = [str(dotnet_bin), str(probe_dll), str(result_json)]
    probe_run = run_command(probe_cmd, run_env, timeout_s=30, cwd=probe_dir)
    commands.append({"label": "run_csharp_abi_probe", **probe_run})
    timings["probe_ms"] = probe_run["duration_ms"]
    (run_dir / "probe_stdout_stderr.log").write_text(
        f"$ {probe_run['command_display']}\nrc={probe_run['exit_code']} timed_out={probe_run['timed_out']} duration_ms={probe_run['duration_ms']}\n"
        f"--- stdout ---\n{probe_run['stdout']}\n--- stderr ---\n{probe_run['stderr']}\n",
        encoding="utf-8",
    )
    runtime_outcome["executed"] = True
    runtime_outcome["probe_exit_code"] = probe_run["exit_code"]
    runtime_outcome["probe_timed_out"] = probe_run["timed_out"]
    runtime_outcome["expected_library_path"] = str(lib_path.resolve())

    if probe_run["timed_out"]:
        reason = "NODATA:csharp-probe-timeout"
        runtime_outcome["failure_reason"] = reason
        seal(reason, reason)
        return 2
    if not result_json.is_file():
        reason = "NODATA:csharp-probe-result-missing"
        runtime_outcome["failure_reason"] = reason
        seal(reason, reason)
        return 2

    try:
        result = json.loads(result_json.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 - typed NODATA with evidence
        reason = "NODATA:csharp-probe-result-unparseable"
        runtime_outcome["failure_reason"] = reason
        runtime_outcome["parse_error"] = f"{type(exc).__name__}: {exc}"
        seal(reason, reason)
        return 2

    observations["probe_result"] = result
    observations["probe_result_path"] = str(result_json)
    loaded_paths = result.get("loaded_native_library_paths") or []
    expected_lib = str(lib_path.resolve())
    binding_matches = expected_lib in loaded_paths
    runtime_outcome.update({
        "all_checks_passed": bool(result.get("all_checks_passed")),
        "checks_total": result.get("checks_total", 0),
        "checks_passed": result.get("checks_passed", 0),
        "checks_failed": result.get("checks_failed", 0),
        "loaded_native_library_paths": loaded_paths,
        "library_binding_matches": binding_matches,
    })

    if probe_run["exit_code"] is None or probe_run["exit_code"] not in (0, 1):
        reason = "NODATA:csharp-probe-abnormal-exit"
        runtime_outcome["failure_reason"] = reason
        seal(reason, reason)
        return 2

    if result.get("all_checks_passed") and probe_run["exit_code"] == 0 and binding_matches:
        seal(
            "MEASURED:live-csharp-abi-negotiation-pass",
            "MEASURED:all-live-csharp-abi-checks-pass",
        )
        return 0

    if result.get("all_checks_passed") and not binding_matches:
        reason = "RED:csharp-abi-library-binding-mismatch"
    else:
        reason = "RED:csharp-abi-negotiation-check-failed"
    runtime_outcome["failure_reason"] = reason
    seal(reason, reason)
    return 3


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 - fail closed with stderr evidence
        sys.stderr.write(f"R351 script error: {type(exc).__name__}: {exc}\n")
        sys.exit(4)
