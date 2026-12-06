using System.Diagnostics;
using System.Runtime.InteropServices;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;

namespace FragMirage.Ingress.Windows;

/// <summary>
/// Flushes the Windows DNS Client resolver cache via native dnsapi.dll (DnsFlushResolverCache)
/// with an ipconfig /flushdns fallback, preventing stale polluted DNS records from bypassing Scoped FakeIP.
/// </summary>
public sealed class WindowsDnsCacheFlusher : IDnsCacheFlusher
{
    [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DnsFlushResolverCache();

    public DnsFlushResultDto FlushSystemDnsCache()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new DnsFlushResultDto
            {
                Success = true,
                Message = "System DNS cache flush skipped on non-Windows OS."
            };
        }

        try
        {
            if (DnsFlushResolverCache())
            {
                return new DnsFlushResultDto
                {
                    Success = true,
                    Message = "Windows DNS resolver cache flushed via DnsFlushResolverCache."
                };
            }
        }
        catch
        {
            // Fall back to ipconfig /flushdns
        }

        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = "ipconfig.exe",
                Arguments = "/flushdns",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            proc?.WaitForExit(3000);
            var ok = proc is not null && proc.ExitCode == 0;
            return new DnsFlushResultDto
            {
                Success = ok,
                Message = ok
                    ? "Windows DNS resolver cache flushed via ipconfig /flushdns."
                    : $"ipconfig /flushdns exited with code {proc?.ExitCode}."
            };
        }
        catch (Exception ex)
        {
            return new DnsFlushResultDto
            {
                Success = false,
                Message = $"Failed to flush Windows DNS cache: {ex.Message}"
            };
        }
    }
}
