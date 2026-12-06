using System.Diagnostics;

namespace FragMirage.App.Services;

/// <summary>
/// Launches elevated Windows Service control commands on explicit user action without
/// requiring FragMirage.App itself to run elevated.
/// </summary>
public sealed class DaemonServiceLauncher
{
    public const string ServiceName = "FragMirageDaemon";

    public string? FindDaemonExecutablePath()
    {
        var baseDir = AppContext.BaseDirectory;
        var sibling = Path.Combine(baseDir, "FragMirage.Daemon.exe");
        if (File.Exists(sibling))
        {
            return sibling;
        }

        var parentDir = Directory.GetParent(baseDir)?.FullName;
        if (!string.IsNullOrEmpty(parentDir))
        {
            var daemonInSiblingFolder = Path.Combine(parentDir, "FragMirage.Daemon", "FragMirage.Daemon.exe");
            if (File.Exists(daemonInSiblingFolder))
            {
                return daemonInSiblingFolder;
            }
        }

        return null;
    }

    public (bool Launched, string Message) InstallAndStartService()
    {
        if (!OperatingSystem.IsWindows())
        {
            return (false, "Windows Service installation is only available on Windows.");
        }

        var exePath = FindDaemonExecutablePath();
        if (exePath is null)
        {
            return (false, "Could not locate FragMirage.Daemon.exe next to FragMirage.App.exe.");
        }

        var quotedBin = $"\\\"{exePath}\\\"";
        var logFile = Path.Combine(Path.GetTempPath(), $"fragmirage-sc-{Guid.NewGuid():N}.log");
        var cmd =
            $"/c (sc.exe query {ServiceName} >nul 2>&1 " +
            $"&& sc.exe config {ServiceName} binPath= \"{quotedBin}\" start= auto " +
            $"|| sc.exe create {ServiceName} binPath= \"{quotedBin}\" start= auto DisplayName= \"FragMirage Network Engine\") " +
            $"> \"{logFile}\" 2>&1 & sc.exe start {ServiceName} >> \"{logFile}\" 2>&1";
        return RunElevatedWithResult("cmd.exe", cmd, logFile, "FragMirageDaemon installed and started.");
    }

    public (bool Launched, string Message) StartService()
    {
        if (!OperatingSystem.IsWindows())
        {
            return (false, "Windows Service control is only available on Windows.");
        }

        return RunElevated("sc.exe", $"start {ServiceName}", "Requested UAC elevation to start FragMirageDaemon.");
    }

    public (bool Launched, string Message) StopService()
    {
        if (!OperatingSystem.IsWindows())
        {
            return (false, "Windows Service control is only available on Windows.");
        }

        return RunElevated("sc.exe", $"stop {ServiceName}", "Requested UAC elevation to stop FragMirageDaemon.");
    }

    public (bool Launched, string Message) UninstallService()
    {
        if (!OperatingSystem.IsWindows())
        {
            return (false, "Windows Service control is only available on Windows.");
        }

        var cmd = $"/c sc.exe stop {ServiceName} & sc.exe delete {ServiceName}";
        return RunElevated("cmd.exe", cmd, "Requested UAC elevation to stop and remove FragMirageDaemon.");
    }

    private static (bool Launched, string Message) RunElevatedWithResult(
        string fileName,
        string arguments,
        string logFile,
        string successMessage)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            };

            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return (false, "Failed to launch elevated installer process.");
            }

            if (!proc.WaitForExit(15_000))
            {
                return (true, "Service command is still running in background; please wait a moment and click Refresh.");
            }

            var output = string.Empty;
            try
            {
                if (File.Exists(logFile))
                {
                    output = File.ReadAllText(logFile).Trim();
                    File.Delete(logFile);
                }
            }
            catch
            {
                // Best-effort log read/cleanup
            }

            if (proc.ExitCode == 0 ||
                output.Contains("RUNNING", StringComparison.OrdinalIgnoreCase) ||
                output.Contains("START_PENDING", StringComparison.OrdinalIgnoreCase) ||
                output.Contains("1056", StringComparison.Ordinal)) // ERROR_SERVICE_ALREADY_RUNNING
            {
                return (true, successMessage);
            }

            var detail = string.IsNullOrWhiteSpace(output) ? $"exit code {proc.ExitCode}" : output.Replace("\r\n", " | ");
            return (false, $"Service start failed: {detail}");
        }
        catch (Exception ex)
        {
            return (false, $"Elevation cancelled or failed: {ex.Message}");
        }
    }

    private static (bool Launched, string Message) RunElevated(string fileName, string arguments, string successMessage)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            };

            Process.Start(psi);
            return (true, successMessage);
        }
        catch (Exception ex)
        {
            return (false, $"Elevation cancelled or failed: {ex.Message}");
        }
    }
}
