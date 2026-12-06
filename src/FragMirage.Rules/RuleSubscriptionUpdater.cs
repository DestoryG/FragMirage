using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Serialization;

namespace FragMirage.Rules;

/// <summary>
/// Incrementally synchronizes builtin rules against a remote manifest.json using SHA-256 verification.
/// Never reads, modifies, or deletes files under rules/user/.
/// </summary>
public sealed class RuleSubscriptionUpdater : IDisposable
{
    private readonly string _builtinDirectory;
    private readonly IRuleEngine? _ruleEngine;
    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;

    public RuleSubscriptionUpdater(
        string builtinDirectory,
        ISelfPortRegistry? selfPortRegistry = null,
        IRuleEngine? ruleEngine = null)
        : this(builtinDirectory, CreateSelfPortHttpClient(selfPortRegistry), ownsHttpClient: true, ruleEngine)
    {
    }

    public RuleSubscriptionUpdater(
        string builtinDirectory,
        HttpClient httpClient,
        IRuleEngine? ruleEngine = null)
        : this(builtinDirectory, httpClient, ownsHttpClient: false, ruleEngine)
    {
    }

    private RuleSubscriptionUpdater(
        string builtinDirectory,
        HttpClient httpClient,
        bool ownsHttpClient,
        IRuleEngine? ruleEngine)
    {
        if (string.IsNullOrWhiteSpace(builtinDirectory))
        {
            throw new ArgumentException("Builtin directory must not be empty.", nameof(builtinDirectory));
        }

        _builtinDirectory = builtinDirectory;
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _ownsHttpClient = ownsHttpClient;
        _ruleEngine = ruleEngine;
    }

    public async Task<RuleSyncResultDto> SyncAsync(string manifestUrl, CancellationToken cancellationToken = default)
    {
        if (!Uri.TryCreate(manifestUrl, UriKind.Absolute, out var manifestUri))
        {
            return new RuleSyncResultDto
            {
                Success = false,
                ErrorMessage = $"Invalid manifest URL: '{manifestUrl}'."
            };
        }

        ManifestDocument? manifest;
        try
        {
            using var response = await _httpClient.GetAsync(manifestUri, cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            manifest = await JsonSerializer.DeserializeAsync(
                stream,
                FragMirageJsonContext.Default.ManifestDocument,
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new RuleSyncResultDto
            {
                Success = false,
                ErrorMessage = $"Failed to fetch or parse manifest: {ex.Message}"
            };
        }

        if (manifest is null)
        {
            return new RuleSyncResultDto
            {
                Success = false,
                ErrorMessage = "Manifest document was empty."
            };
        }

        Directory.CreateDirectory(_builtinDirectory);

        var addedCount = 0;
        var updatedCount = 0;
        var unchangedCount = 0;
        var failedCount = 0;
        var updatedRuleIds = new List<string>();

        foreach (var entry in manifest.Rules)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (string.IsNullOrWhiteSpace(entry.Id) ||
                string.IsNullOrWhiteSpace(entry.Sha256) ||
                string.IsNullOrWhiteSpace(entry.DownloadUrl))
            {
                failedCount++;
                continue;
            }

            try
            {
                RulesManager.ValidateRuleIdForFilePath(entry.Id);
            }
            catch (ArgumentException)
            {
                failedCount++;
                continue;
            }

            var targetPath = RulesManager.GetRuleFilePath(_builtinDirectory, entry.Id);
            var existed = File.Exists(targetPath);

            if (existed)
            {
                var localHash = await ComputeFileSha256HexAsync(targetPath, cancellationToken).ConfigureAwait(false);
                if (string.Equals(localHash, entry.Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    unchangedCount++;
                    continue;
                }
            }

            if (!Uri.TryCreate(entry.DownloadUrl, UriKind.Absolute, out var ruleUri))
            {
                failedCount++;
                continue;
            }

            try
            {
                var payload = await _httpClient.GetByteArrayAsync(ruleUri, cancellationToken).ConfigureAwait(false);
                var downloadedHash = Convert.ToHexString(SHA256.HashData(payload));

                if (!string.Equals(downloadedHash, entry.Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    failedCount++;
                    continue;
                }

                // Validate JSON schema before writing to builtin directory
                var parsed = JsonSerializer.Deserialize(payload, FragMirageJsonContext.Default.RuleDocument);
                if (parsed is null || string.IsNullOrWhiteSpace(parsed.Id))
                {
                    failedCount++;
                    continue;
                }

                var tempPath = Path.Combine(_builtinDirectory, $".{Guid.NewGuid():N}.tmp");
                try
                {
                    await File.WriteAllBytesAsync(tempPath, payload, cancellationToken).ConfigureAwait(false);
                    File.Move(tempPath, targetPath, overwrite: true);
                }
                catch
                {
                    if (File.Exists(tempPath))
                    {
                        File.Delete(tempPath);
                    }

                    throw;
                }

                if (existed)
                {
                    updatedCount++;
                }
                else
                {
                    addedCount++;
                }

                updatedRuleIds.Add(entry.Id);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                failedCount++;
            }
        }

        if ((addedCount > 0 || updatedCount > 0) && _ruleEngine is not null)
        {
            await _ruleEngine.ReloadAsync(cancellationToken).ConfigureAwait(false);
        }

        return new RuleSyncResultDto
        {
            Success = failedCount == 0,
            AddedCount = addedCount,
            UpdatedCount = updatedCount,
            UnchangedCount = unchangedCount,
            FailedCount = failedCount,
            UpdatedRuleIds = updatedRuleIds,
            ErrorMessage = failedCount > 0 ? $"{failedCount} rule(s) failed to synchronize." : null
        };
    }

    public static HttpClient CreateSelfPortHttpClient(ISelfPortRegistry? selfPortRegistry)
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectCallback = async (context, cancellationToken) =>
            {
                var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, cancellationToken).ConfigureAwait(false);
                Exception? lastException = null;

                foreach (var address in addresses)
                {
                    var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
                    {
                        NoDelay = true
                    };

                    ushort localPort = 0;
                    try
                    {
                        var bindAddr = address.AddressFamily == AddressFamily.InterNetworkV6
                            ? IPAddress.IPv6Any
                            : IPAddress.Any;
                        socket.Bind(new IPEndPoint(bindAddr, 0));

                        if (socket.LocalEndPoint is IPEndPoint localEp)
                        {
                            localPort = (ushort)localEp.Port;
                            selfPortRegistry?.RegisterPort(localPort, TimeSpan.FromMinutes(2));
                        }

                        await socket.ConnectAsync(new IPEndPoint(address, context.DnsEndPoint.Port), cancellationToken).ConfigureAwait(false);
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch (Exception ex)
                    {
                        lastException = ex;
                        if (localPort != 0)
                        {
                            selfPortRegistry?.UnregisterPort(localPort);
                        }

                        socket.Dispose();
                    }
                }

                throw lastException ?? new SocketException((int)SocketError.HostNotFound);
            }
        };

        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(15)
        };
    }

    private static async Task<string> ComputeFileSha256HexAsync(string path, CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 4096,
            useAsync: true);

        var hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
        return Convert.ToHexString(hash);
    }

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }
}
