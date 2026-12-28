// gui/avalonia/Tests/AbiNegotiationTests.cs
//
// R305: C# side of cyber_negotiate_abi() wiring. These tests are pure and do
// not require libcyber_harness.so: they judge the typed classifier, the
// fail-closed acceptance check, the P/Invoke declaration shape and the
// view-model's default unprobed state.

using System;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using CyberMissionControl.Interop;
using CyberMissionControl.ViewModels;
using Xunit;

namespace CyberMissionControl.Tests;

public sealed class AbiNegotiationTests
{
    private static CyberAbiNegotiation Window(
        uint serverMajor = 2u,
        uint serverMinor = 0u,
        uint minMinor = 0u,
        uint maxMinor = 0u)
    {
        return new CyberAbiNegotiation
        {
            ServerMajor = serverMajor,
            ServerMinor = serverMinor,
            MinSupportedMinor = minMinor,
            MaxSupportedMinor = maxMinor,
        };
    }

    [Fact]
    public void Constants_MatchHarnessAbiHeaderV2()
    {
        Assert.Equal(0x00020000u, NativeInterop.ExpectedAbiVersion);
        Assert.Equal(2u, NativeInterop.ExpectedAbiMajor);
        Assert.Equal(0u, NativeInterop.ExpectedAbiMinor);
        Assert.Equal(
            NativeInterop.ExpectedAbiVersion,
            (NativeInterop.ExpectedAbiMajor << 16) | NativeInterop.ExpectedAbiMinor);

        Assert.Equal(0, NativeInterop.CyberAbiOk);
        Assert.Equal(-1, NativeInterop.CyberAbiEinval);
        Assert.Equal(-2, NativeInterop.CyberAbiEbuffer);
        Assert.Equal(-3, NativeInterop.CyberAbiEreject);
        Assert.Equal(-4, NativeInterop.CyberAbiEmalformed);
        Assert.Equal(-5, NativeInterop.CyberAbiEmajor);
        Assert.Equal(-6, NativeInterop.CyberAbiEminor);
    }

    [Fact]
    public void Classify_Accepted_SameMajorInsideWindow_IsUsable()
    {
        AbiProbeResult result = AbiNegotiation.Classify(NativeInterop.CyberAbiOk, Window());

        Assert.Equal(AbiNegotiationState.Accepted, result.State);
        Assert.True(result.IsUsable);
        Assert.Equal(AbiNegotiation.TokenOk, result.Token);
        Assert.Contains("NEGOTIATED", result.Banner, StringComparison.Ordinal);
        Assert.Contains("0x00020000", result.Banner, StringComparison.Ordinal);
        Assert.Contains("2.0", result.Banner, StringComparison.Ordinal);
    }

    [Fact]
    public void Classify_RefusedMajor_IsDistinctAndFailClosed()
    {
        CyberAbiNegotiation server = Window(serverMajor: 3u, serverMinor: 4u, maxMinor: 4u);
        AbiProbeResult result = AbiNegotiation.Classify(NativeInterop.CyberAbiEmajor, server);

        Assert.Equal(AbiNegotiationState.RefusedMajor, result.State);
        Assert.False(result.IsUsable);
        Assert.Equal(AbiNegotiation.TokenMajorMismatch, result.Token);
        Assert.Contains("ABI REFUSED", result.Banner, StringComparison.Ordinal);
        Assert.Contains(AbiNegotiation.TokenMajorMismatch, result.Banner, StringComparison.Ordinal);
        // Refusal still reports the server window so the operator can diagnose it.
        Assert.Contains("3.4", result.Banner, StringComparison.Ordinal);
        Assert.Contains("0-4", result.Banner, StringComparison.Ordinal);
    }

    [Fact]
    public void Classify_IncompatibleMinor_IsDistinctAndFailClosed()
    {
        AbiProbeResult result = AbiNegotiation.Classify(
            NativeInterop.CyberAbiEminor, Window(maxMinor: 1u));

        Assert.Equal(AbiNegotiationState.IncompatibleMinor, result.State);
        Assert.False(result.IsUsable);
        Assert.Equal(AbiNegotiation.TokenMinorUnsupported, result.Token);
        Assert.Contains("ABI INCOMPATIBLE", result.Banner, StringComparison.Ordinal);
        Assert.Contains(AbiNegotiation.TokenMinorUnsupported, result.Banner, StringComparison.Ordinal);
    }

    [Fact]
    public void Classify_InvalidAndMalformedRequests_AreTypedFailures()
    {
        AbiProbeResult invalid = AbiNegotiation.Classify(NativeInterop.CyberAbiEinval, Window());
        Assert.Equal(AbiNegotiationState.InvalidRequest, invalid.State);
        Assert.False(invalid.IsUsable);
        Assert.Equal(AbiNegotiation.TokenVersionInvalid, invalid.Token);
        Assert.Contains(AbiNegotiation.TokenVersionInvalid, invalid.Banner, StringComparison.Ordinal);

        AbiProbeResult malformed = AbiNegotiation.Classify(NativeInterop.CyberAbiEmalformed, Window());
        Assert.Equal(AbiNegotiationState.MalformedRequest, malformed.State);
        Assert.False(malformed.IsUsable);
        Assert.Equal(AbiNegotiation.TokenVersionMalformed, malformed.Token);
        Assert.Contains(AbiNegotiation.TokenVersionMalformed, malformed.Banner, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(-2)]
    [InlineData(-3)]
    [InlineData(-999)]
    [InlineData(1)]
    public void Classify_UnknownStatus_FailsClosed(int statusCode)
    {
        AbiProbeResult result = AbiNegotiation.Classify(statusCode, Window());

        Assert.Equal(AbiNegotiationState.UnknownStatus, result.State);
        Assert.False(result.IsUsable);
        Assert.Equal(AbiNegotiation.TokenStatusUnknown, result.Token);
        Assert.Contains(AbiNegotiation.TokenStatusUnknown, result.Banner, StringComparison.Ordinal);
        Assert.Contains($"status={statusCode}", result.Banner, StringComparison.Ordinal);
    }

    [Fact]
    public void Classify_OkWithInconsistentServerMetadata_FailsClosed()
    {
        AbiProbeResult wrongMajor = AbiNegotiation.Classify(
            NativeInterop.CyberAbiOk, Window(serverMajor: 3u, serverMinor: 0u, maxMinor: 0u));
        Assert.Equal(AbiNegotiationState.InconsistentResponse, wrongMajor.State);
        Assert.False(wrongMajor.IsUsable);
        Assert.Equal(AbiNegotiation.TokenInconsistent, wrongMajor.Token);

        AbiProbeResult outsideWindow = AbiNegotiation.Classify(
            NativeInterop.CyberAbiOk, Window(minMinor: 1u, maxMinor: 2u));
        Assert.Equal(AbiNegotiationState.InconsistentResponse, outsideWindow.State);
        Assert.False(outsideWindow.IsUsable);

        AbiProbeResult invertedWindow = AbiNegotiation.Classify(
            NativeInterop.CyberAbiOk, Window(minMinor: 2u, maxMinor: 1u));
        Assert.Equal(AbiNegotiationState.InconsistentResponse, invertedWindow.State);
        Assert.False(invertedWindow.IsUsable);
    }

    [Fact]
    public void NativeInterop_NegotiationDeclaration_MatchesCAbiShape()
    {
        Assert.Equal(16, Marshal.SizeOf<CyberAbiNegotiation>());
        Assert.Equal(new IntPtr(0), Marshal.OffsetOf<CyberAbiNegotiation>(nameof(CyberAbiNegotiation.ServerMajor)));
        Assert.Equal(new IntPtr(4), Marshal.OffsetOf<CyberAbiNegotiation>(nameof(CyberAbiNegotiation.ServerMinor)));
        Assert.Equal(new IntPtr(8), Marshal.OffsetOf<CyberAbiNegotiation>(nameof(CyberAbiNegotiation.MinSupportedMinor)));
        Assert.Equal(new IntPtr(12), Marshal.OffsetOf<CyberAbiNegotiation>(nameof(CyberAbiNegotiation.MaxSupportedMinor)));

        MethodInfo? method = typeof(NativeInterop).GetMethod(
            "cyber_negotiate_abi",
            BindingFlags.Public | BindingFlags.Static);
        Assert.NotNull(method);
        Assert.Equal(typeof(int), method!.ReturnType);
        ParameterInfo[] parameters = method.GetParameters();
        Assert.Equal(3, parameters.Length);
        Assert.Equal(typeof(int), parameters[0].ParameterType);
        Assert.Equal(typeof(int), parameters[1].ParameterType);
        Assert.Equal(typeof(CyberAbiNegotiation).MakeByRefType(), parameters[2].ParameterType);
        Assert.True(parameters[2].IsOut);
        Assert.NotNull(method.GetCustomAttribute<LibraryImportAttribute>());
    }

    [Fact]
    public void ViewModel_StartsFailClosed_UntilProbeAccepted()
    {
        var vm = new MissionControlViewModel();

        Assert.Equal(AbiNegotiationState.Unprobed, vm.AbiState);
        Assert.False(vm.IsNativeAbiUsable);
        Assert.Equal("NODATA:abi-unprobed", vm.AbiStatusToken);
        Assert.Equal("ABI: UNPROBED", vm.AbiBanner);
    }
}
