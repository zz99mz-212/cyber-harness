using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace CyberMissionControl.Interop;

/// <summary>
/// Optional bounded stdio probe of the cyber-mcp <c>harness_status</c> tool (JSON-RPC).
/// Disabled by default: cyber-mcp opens the control WAL read-write, which would break the
/// cockpit's read-only guarantee. Enable explicitly with CYBER_GUI_MCP_FALLBACK=1.
/// </summary>
public static class McpStatusProbe
{
    public static string? ResolveExecutable(string repoRoot)
    {
        string? env = Environment.GetEnvironmentVariable("CYBER_MCP_PATH");
        if (!string.IsNullOrWhiteSpace(env) && File.Exists(env))
        {
            return env;
        }
        string candidate = Path.Combine(repoRoot, "build", "cyber-mcp");
        return File.Exists(candidate) ? candidate : null;
    }

    public static async Task<string> QueryAsync(string executable, string repoRoot, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var startInfo = new ProcessStartInfo(executable)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            WorkingDirectory = repoRoot,
            CreateNoWindow = true
        };
        startInfo.ArgumentList.Add("--repo");
        startInfo.ArgumentList.Add(repoRoot);

        Process? process = null;
        try
        {
            process = Process.Start(startInfo);
            if (process == null)
            {
                return "NODATA:cyber-mcp-start-failed";
            }

            await process.StandardInput.WriteLineAsync("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}").ConfigureAwait(false);
            await process.StandardInput.WriteLineAsync("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"harness_status\"}}").ConfigureAwait(false);
            await process.StandardInput.FlushAsync().ConfigureAwait(false);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(timeout);
            while (!timeoutCts.IsCancellationRequested)
            {
                string? line = await process.StandardOutput.ReadLineAsync(timeoutCts.Token).ConfigureAwait(false);
                if (line == null)
                {
                    break;
                }
                int index = line.IndexOf("rss_mib=", StringComparison.Ordinal);
                if (index >= 0)
                {
                    return "OK " + line.Substring(index);
                }
            }
            return "NODATA:cyber-mcp-no-harness_status";
        }
        catch (OperationCanceledException)
        {
            return "NODATA:cyber-mcp-timeout";
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return "NODATA:cyber-mcp-" + ex.GetType().Name;
        }
        finally
        {
            try
            {
                if (process != null && !process.HasExited)
                {
                    process.Kill(true);
                }
            }
            catch (InvalidOperationException)
            {
            }
            process?.Dispose();
        }
    }
}
