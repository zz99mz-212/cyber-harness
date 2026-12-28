using System;
using System.Globalization;
using System.Runtime.InteropServices;

namespace CyberMissionControl.Interop;

/// <summary>
/// Typed result of probing the native harness ABI. A refusal is a first-class
/// failure state, never a string-equality mismatch that still lets the cockpit
/// use other native exports.
/// </summary>
public enum AbiNegotiationState
{
    Unprobed = 0,
    Accepted,
    RefusedMajor,
    IncompatibleMinor,
    InvalidRequest,
    MalformedRequest,
    UnknownStatus,
    InconsistentResponse,
    NativeLibraryAbsent,
    NegotiationEntryPointAbsent,
    NativeImageInvalid,
    NativeInteropCallFailed,
}

public readonly record struct AbiProbeResult(
    AbiNegotiationState State,
    int StatusCode,
    CyberAbiNegotiation Negotiation,
    string Token,
    string Banner)
{
    /// <summary>True only for a validated CYBER_ABI_OK negotiation.</summary>
    public bool IsUsable => State == AbiNegotiationState.Accepted;
}

/// <summary>
/// C# client for the C ABI negotiation contract in include/cyber/harness_abi.h.
///
/// The client passes its expected major/minor to cyber_negotiate_abi() and maps
/// the typed CyberAbiStatus return code into distinct fail-closed states. The
/// server-owned status token string (cyber_abi_status_token) is deliberately
/// not marshalled: the client owns its own banner strings and never frees or
/// assumes ownership of a C string.
/// </summary>
public static class AbiNegotiation
{
    public const string TokenOk                 = "OK";
    public const string TokenMajorMismatch      = "NODATA:abi-major-mismatch";
    public const string TokenMinorUnsupported   = "NODATA:abi-minor-unsupported";
    public const string TokenVersionMalformed   = "NODATA:abi-version-malformed";
    public const string TokenVersionInvalid     = "RED:abi-version-invalid";
    public const string TokenStatusUnknown      = "RED:abi-status-unknown";
    public const string TokenInconsistent       = "RED:abi-negotiation-inconsistent";
    public const string TokenNativeAbsent       = "NODATA:native-library-absent";
    public const string TokenEntryPointAbsent   = "NODATA:abi-negotiate-entrypoint-absent";
    public const string TokenNativeImageInvalid = "NODATA:native-image-invalid";
    public const string TokenInteropFailed      = "NODATA:abi-negotiate-unavailable";

    /// <summary>
    /// Calls cyber_negotiate_abi() with the compile-time expected version. Any
    /// loader failure is a typed refusal; the caller must keep native ABI use
    /// disabled unless <see cref="AbiProbeResult.IsUsable"/> is true.
    /// </summary>
    public static AbiProbeResult Probe()
    {
        try
        {
            int rc = NativeInterop.cyber_negotiate_abi(
                (int)NativeInterop.ExpectedAbiMajor,
                (int)NativeInterop.ExpectedAbiMinor,
                out CyberAbiNegotiation negotiation);
            return Classify(rc, negotiation);
        }
        catch (DllNotFoundException)
        {
            return NativeFailure(AbiNegotiationState.NativeLibraryAbsent, TokenNativeAbsent);
        }
        catch (EntryPointNotFoundException)
        {
            return NativeFailure(AbiNegotiationState.NegotiationEntryPointAbsent, TokenEntryPointAbsent);
        }
        catch (BadImageFormatException)
        {
            return NativeFailure(AbiNegotiationState.NativeImageInvalid, TokenNativeImageInvalid);
        }
        catch (MarshalDirectiveException)
        {
            return NativeFailure(AbiNegotiationState.NativeInteropCallFailed, TokenInteropFailed);
        }
    }

    /// <summary>
    /// Pure classifier: maps a CyberAbiStatus code plus the server-reported
    /// negotiation window into a typed state and operator banner. Kept free of
    /// native calls so the refusal/compatibility/unknown branches are directly
    /// unit-testable without the shared library.
    /// </summary>
    public static AbiProbeResult Classify(int statusCode, CyberAbiNegotiation negotiation)
    {
        switch (statusCode)
        {
            case NativeInterop.CyberAbiOk:
                if (!IsConsistentAcceptance(negotiation))
                {
                    return new AbiProbeResult(
                        AbiNegotiationState.InconsistentResponse,
                        statusCode,
                        negotiation,
                        TokenInconsistent,
                        FormatFailure("ABI ERROR", TokenInconsistent, statusCode, negotiation));
                }
                return new AbiProbeResult(
                    AbiNegotiationState.Accepted,
                    statusCode,
                    negotiation,
                    TokenOk,
                    string.Format(
                        CultureInfo.InvariantCulture,
                        "ABI: 0x{0:X8} NEGOTIATED (server {1}.{2}, window {3}-{4}, SPSC RING ABI)",
                        PackedVersion(negotiation),
                        negotiation.ServerMajor,
                        negotiation.ServerMinor,
                        negotiation.MinSupportedMinor,
                        negotiation.MaxSupportedMinor));

            case NativeInterop.CyberAbiEmajor:
                return new AbiProbeResult(
                    AbiNegotiationState.RefusedMajor,
                    statusCode,
                    negotiation,
                    TokenMajorMismatch,
                    FormatFailure("ABI REFUSED", TokenMajorMismatch, statusCode, negotiation));

            case NativeInterop.CyberAbiEminor:
                return new AbiProbeResult(
                    AbiNegotiationState.IncompatibleMinor,
                    statusCode,
                    negotiation,
                    TokenMinorUnsupported,
                    FormatFailure("ABI INCOMPATIBLE", TokenMinorUnsupported, statusCode, negotiation));

            case NativeInterop.CyberAbiEmalformed:
                return new AbiProbeResult(
                    AbiNegotiationState.MalformedRequest,
                    statusCode,
                    negotiation,
                    TokenVersionMalformed,
                    FormatFailure("ABI ERROR", TokenVersionMalformed, statusCode, negotiation));

            case NativeInterop.CyberAbiEinval:
                return new AbiProbeResult(
                    AbiNegotiationState.InvalidRequest,
                    statusCode,
                    negotiation,
                    TokenVersionInvalid,
                    FormatFailure("ABI ERROR", TokenVersionInvalid, statusCode, negotiation));

            default:
                return new AbiProbeResult(
                    AbiNegotiationState.UnknownStatus,
                    statusCode,
                    negotiation,
                    TokenStatusUnknown,
                    FormatFailure("ABI ERROR", TokenStatusUnknown, statusCode, negotiation));
        }
    }

    private static bool IsConsistentAcceptance(CyberAbiNegotiation negotiation)
    {
        if (negotiation.ServerMajor != NativeInterop.ExpectedAbiMajor)
        {
            return false;
        }
        if (negotiation.MinSupportedMinor > negotiation.MaxSupportedMinor)
        {
            return false;
        }
        return NativeInterop.ExpectedAbiMinor >= negotiation.MinSupportedMinor
            && NativeInterop.ExpectedAbiMinor <= negotiation.MaxSupportedMinor;
    }

    private static uint PackedVersion(CyberAbiNegotiation negotiation)
    {
        return (negotiation.ServerMajor << 16) | (negotiation.ServerMinor & 0xFFFFu);
    }

    private static string FormatFailure(
        string prefix, string token, int statusCode, CyberAbiNegotiation negotiation)
    {
        return string.Format(
            CultureInfo.InvariantCulture,
            "{0}: {1} (status={2}, server {3}.{4}, supported window {5}-{6})",
            prefix,
            token,
            statusCode,
            negotiation.ServerMajor,
            negotiation.ServerMinor,
            negotiation.MinSupportedMinor,
            negotiation.MaxSupportedMinor);
    }

    private static AbiProbeResult NativeFailure(AbiNegotiationState state, string token)
    {
        return new AbiProbeResult(
            state,
            0,
            default,
            token,
            $"ABI: {token}");
    }
}
