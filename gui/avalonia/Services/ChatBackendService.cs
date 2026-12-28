using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace CyberMissionControl.Services;

/// <summary>
/// Honest bridge to the shipped <c>cyber chat</c> CLI surface. The GUI never
/// synthesises a reply: it returns exactly what the CLI printed, or a typed
/// NODATA state when the binary is absent, the call times out, or the output is
/// empty. The CLI writes its own conversation ledger under .cyber/.
/// </summary>
public sealed class ChatBackendService
{
    public const string BackendNotConnected = "NODATA:backend-not-connected";

    private static readonly TimeSpan CallTimeout = TimeSpan.FromSeconds(20);

    private readonly string _repoRoot;

    public ChatBackendService(string repoRoot)
    {
        _repoRoot = repoRoot ?? string.Empty;
    }

    /// <summary>
    /// Resolution order: $CYBER_CLI_PATH, then &lt;repo&gt;/build/cyber, then a
    /// <c>cyber</c> executable on PATH. Nothing else is guessed.
    /// </summary>
    public static string? ResolveExecutable(string repoRoot)
    {
        string? explicitPath = Environment.GetEnvironmentVariable("CYBER_CLI_PATH");
        if (!string.IsNullOrWhiteSpace(explicitPath) && File.Exists(explicitPath))
        {
            return explicitPath;
        }

        if (!string.IsNullOrWhiteSpace(repoRoot))
        {
            string built = Path.Combine(repoRoot, "build", "cyber");
            if (File.Exists(built))
            {
                return built;
            }
        }

        string? pathVar = Environment.GetEnvironmentVariable("PATH");
        if (!string.IsNullOrWhiteSpace(pathVar))
        {
            foreach (string dir in pathVar.Split(Path.PathSeparator))
            {
                if (string.IsNullOrWhiteSpace(dir))
                {
                    continue;
                }
                string candidate = Path.Combine(dir, "cyber");
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
        }

        return null;
    }

    public string DescribeAvailability()
    {
        string? exe = ResolveExecutable(_repoRoot);
        return exe == null
            ? BackendNotConnected + " (cyber CLI not found; set CYBER_CLI_PATH or build/cyber)"
            : "LINKED: " + exe + " chat";
    }

    public async Task<string> SendAsync(string input, CancellationToken cancellationToken)
    {
        string? exe = ResolveExecutable(_repoRoot);
        if (exe == null)
        {
            return BackendNotConnected + " (cyber CLI not found)";
        }

        var startInfo = new ProcessStartInfo(exe)
        {
            WorkingDirectory = string.IsNullOrWhiteSpace(_repoRoot) ? Environment.CurrentDirectory : _repoRoot,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        startInfo.ArgumentList.Add("chat");
        startInfo.ArgumentList.Add(input);

        using var process = new Process { StartInfo = startInfo };
        try
        {
            if (!process.Start())
            {
                return BackendNotConnected + " (process-start-failed)";
            }

            process.StandardInput.Close();
            Task<string> stdout = process.StandardOutput.ReadToEndAsync(cancellationToken);
            Task<string> stderr = process.StandardError.ReadToEndAsync(cancellationToken);

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(CallTimeout);
            try
            {
                await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                TryKill(process);
                return BackendNotConnected + " (timeout after " + CallTimeout.TotalSeconds.ToString("F0") + "s)";
            }

            string output = (await stdout.ConfigureAwait(false)).Trim();
            string error = (await stderr.ConfigureAwait(false)).Trim();
            if (output.Length == 0 && error.Length == 0)
            {
                return "NODATA:empty-backend-response (rc=" + process.ExitCode + ")";
            }
            if (output.Length == 0)
            {
                return "NODATA:empty-stdout (rc=" + process.ExitCode + ") stderr=" + error;
            }
            return error.Length == 0 ? output : output + "\n[stderr] " + error;
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or UnauthorizedAccessException or Win32Exception)
        {
            return BackendNotConnected + " (" + ex.GetType().Name + ": " + ex.Message + ")";
        }
    }

    private static void TryKill(Process process)
    {
        try
        {
            process.Kill(entireProcessTree: true);
        }
        catch (InvalidOperationException)
        {
            // Process already exited.
        }
        catch (Win32Exception)
        {
            // Best effort; the typed timeout result is still returned.
        }
    }
}
