using System.IO.Pipes;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Serialization;
using FragMirage.Contracts.Workshop;

namespace FragMirage.App.Services;

/// <summary>
/// Unprivileged Named Pipe (Windows) / Unix Domain Socket (Linux) HTTP client communicating
/// with FragMirage.Daemon over FragMirage.Ipc using source-generated JSON DTOs.
/// </summary>
public sealed class DaemonIpcClient : IDisposable
{
    public const string DefaultPipeName = "FragMirage.Ipc";
    public const int DefaultIpcPort = 28440;

    private readonly HttpClient _httpClient;
    private readonly HttpClient _streamClient;
    private int _ipcPort;

    public DaemonIpcClient(int ipcPort = DefaultIpcPort, string pipeName = DefaultPipeName)
    {
        _ipcPort = ipcPort is >= 1024 and <= 65535 ? ipcPort : DefaultIpcPort;
        _httpClient = CreateIpcHttpClient(() => _ipcPort, pipeName, TimeSpan.FromSeconds(45));
        _streamClient = CreateIpcHttpClient(() => _ipcPort, pipeName, Timeout.InfiniteTimeSpan);
    }

    public int IpcPort => Volatile.Read(ref _ipcPort);

    private string BaseUrl => $"http://127.0.0.1:{IpcPort}";

    public void UpdateIpcPort(int port)
    {
        if (port is >= 1024 and <= 65535)
        {
            Volatile.Write(ref _ipcPort, port);
        }
    }

    public async Task<DaemonStatusDto?> GetStatusAsync(CancellationToken ct = default)
        => await GetJsonAsync("/api/status", FragMirageJsonContext.Default.DaemonStatusDto, ct).ConfigureAwait(false);

    public async Task<EngineSwitchResponse?> SwitchEngineAsync(bool enable, IngressMode mode, CancellationToken ct = default)
        => await PostJsonAsync(
            "/api/engine/switch",
            new EngineSwitchRequest { Enable = enable, Mode = mode },
            FragMirageJsonContext.Default.EngineSwitchRequest,
            FragMirageJsonContext.Default.EngineSwitchResponse,
            ct).ConfigureAwait(false);

    public async Task<IReadOnlyList<RuleDocument>> GetRulesAsync(CancellationToken ct = default)
        => await GetJsonAsync("/api/rules", FragMirageJsonContext.Default.IReadOnlyListRuleDocument, ct).ConfigureAwait(false)
           ?? [];

    public async Task<RuleDocument?> SaveRuleAsync(RuleDocument rule, CancellationToken ct = default)
        => await PutJsonAsync(
            $"/api/rules/{Uri.EscapeDataString(rule.Id)}",
            rule,
            FragMirageJsonContext.Default.RuleDocument,
            FragMirageJsonContext.Default.RuleDocument,
            ct).ConfigureAwait(false);

    public async Task<bool> DeleteRuleOverrideAsync(string ruleId, CancellationToken ct = default)
    {
        using var resp = await _httpClient.DeleteAsync($"{BaseUrl}/api/rules/{Uri.EscapeDataString(ruleId)}", ct)
            .ConfigureAwait(false);
        return resp.IsSuccessStatusCode;
    }

    public async Task<RuleSyncResultDto?> SyncRulesAsync(string manifestUrl, CancellationToken ct = default)
        => await PostJsonAsync(
            "/api/rules/sync",
            new RuleSyncRequest { ManifestUrl = manifestUrl },
            FragMirageJsonContext.Default.RuleSyncRequest,
            FragMirageJsonContext.Default.RuleSyncResultDto,
            ct).ConfigureAwait(false);

    public async Task<AutoTuneResponseDto?> AutoTuneRuleAsync(string ruleId, CancellationToken ct = default)
    {
        using var resp = await _httpClient.PostAsync($"{BaseUrl}/api/rules/{Uri.EscapeDataString(ruleId)}/autotune", null, ct)
            .ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        return await JsonSerializer.DeserializeAsync(stream, FragMirageJsonContext.Default.AutoTuneResponseDto, ct)
            .ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<EdgePoolStatus>> GetEdgePoolsAsync(CancellationToken ct = default)
        => await GetJsonAsync("/api/edgeopt/pools", FragMirageJsonContext.Default.IReadOnlyListEdgePoolStatus, ct).ConfigureAwait(false)
           ?? [];

    public async Task<EdgePoolStatus?> SaveEdgePoolAsync(EdgePoolDefinition definition, CancellationToken ct = default)
        => await PostJsonAsync(
            "/api/edgeopt/pools",
            definition,
            FragMirageJsonContext.Default.EdgePoolDefinition,
            FragMirageJsonContext.Default.EdgePoolStatus,
            ct).ConfigureAwait(false);

    public async Task<EdgePoolStatus?> RefreshEdgePoolAsync(string poolKey, CancellationToken ct = default)
    {
        using var resp = await _httpClient.PostAsync($"{BaseUrl}/api/edgeopt/pools/{Uri.EscapeDataString(poolKey)}/refresh", null, ct)
            .ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        return await JsonSerializer.DeserializeAsync(stream, FragMirageJsonContext.Default.EdgePoolStatus, ct)
            .ConfigureAwait(false);
    }

    public async Task<CertActionResultDto?> InstallRootCaAsync(CancellationToken ct = default)
    {
        using var resp = await _httpClient.PostAsync($"{BaseUrl}/api/certs/install", null, ct).ConfigureAwait(false);
        await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        return await JsonSerializer.DeserializeAsync(stream, FragMirageJsonContext.Default.CertActionResultDto, ct)
            .ConfigureAwait(false);
    }

    public async Task<CertActionResultDto?> UninstallRootCaAsync(CancellationToken ct = default)
    {
        using var resp = await _httpClient.PostAsync($"{BaseUrl}/api/certs/uninstall", null, ct).ConfigureAwait(false);
        await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        return await JsonSerializer.DeserializeAsync(stream, FragMirageJsonContext.Default.CertActionResultDto, ct)
            .ConfigureAwait(false);
    }

    public async Task<DoctorCheckReportDto?> GetDoctorReportAsync(CancellationToken ct = default)
        => await GetJsonAsync("/api/doctor/check", FragMirageJsonContext.Default.DoctorCheckReportDto, ct).ConfigureAwait(false);

    public async Task<DohBenchmarkResultDto?> BenchmarkDohAsync(
        IReadOnlyList<string> urls,
        bool applyBestToDaemon = true,
        CancellationToken ct = default)
        => await PostJsonAsync(
            "/api/doh/benchmark",
            new DohBenchmarkRequest { Urls = urls, ApplyBestToDaemon = applyBestToDaemon },
            FragMirageJsonContext.Default.DohBenchmarkRequest,
            FragMirageJsonContext.Default.DohBenchmarkResultDto,
            ct).ConfigureAwait(false);

    public async Task<DnsFlushResultDto?> FlushDnsCacheAsync(CancellationToken ct = default)
    {
        using var resp = await _httpClient.PostAsync($"{BaseUrl}/api/dns/flush", null, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        return await JsonSerializer.DeserializeAsync(stream, FragMirageJsonContext.Default.DnsFlushResultDto, ct)
            .ConfigureAwait(false);
    }

    public async Task StreamTelemetryAsync(Action<TelemetryBatchDto> onBatch, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, $"{BaseUrl}/api/telemetry/stream");
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));

        using var response = await _streamClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct)
            .ConfigureAwait(false);
        response.EnsureSuccessStatusCode();

        await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        using var reader = new StreamReader(stream, Encoding.UTF8);

        while (!ct.IsCancellationRequested)
        {
            var line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
            if (line is null)
            {
                break;
            }

            if (!line.StartsWith("data: ", StringComparison.Ordinal))
            {
                continue;
            }

            var json = line["data: ".Length..];
            if (string.IsNullOrWhiteSpace(json))
            {
                continue;
            }

            try
            {
                var batch = JsonSerializer.Deserialize(json, FragMirageJsonContext.Default.TelemetryBatchDto);
                if (batch is not null && batch.Events.Count > 0)
                {
                    onBatch(batch);
                }
            }
            catch
            {
                // Ignore malformed SSE frames
            }
        }
    }

    public Task<WorkshopIndexResponseDto?> GetWorkshopIndexAsync(bool refresh = false, CancellationToken ct = default)
        => GetJsonAsync(refresh ? "/api/workshop/index?refresh=true" : "/api/workshop/index",
            FragMirageJsonContext.Default.WorkshopIndexResponseDto, ct);

    public Task<WorkshopActionResultDto?> InstallWorkshopAsync(WorkshopInstallRequestDto request, CancellationToken ct = default)
        => PostJsonAsync("/api/workshop/install", request,
            FragMirageJsonContext.Default.WorkshopInstallRequestDto,
            FragMirageJsonContext.Default.WorkshopActionResultDto, ct);

    public async Task<WorkshopActionResultDto?> UninstallWorkshopRuleAsync(string ruleId, CancellationToken ct = default)
    {
        using var resp = await _httpClient.DeleteAsync($"{BaseUrl}/api/workshop/rules/{Uri.EscapeDataString(ruleId)}", ct).ConfigureAwait(false);
        await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        return await JsonSerializer.DeserializeAsync(stream, FragMirageJsonContext.Default.WorkshopActionResultDto, ct).ConfigureAwait(false);
    }

    public async Task<WorkshopActionResultDto?> UpdateAllWorkshopAsync(CancellationToken ct = default)
    {
        using var resp = await _httpClient.PostAsync($"{BaseUrl}/api/workshop/update-all", content: null, ct).ConfigureAwait(false);
        await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        return await JsonSerializer.DeserializeAsync(stream, FragMirageJsonContext.Default.WorkshopActionResultDto, ct).ConfigureAwait(false);
    }

    private async Task<T?> GetJsonAsync<T>(string path, JsonTypeInfo<T> typeInfo, CancellationToken ct)
    {
        using var resp = await _httpClient.GetAsync($"{BaseUrl}{path}", ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        return await JsonSerializer.DeserializeAsync(stream, typeInfo, ct).ConfigureAwait(false);
    }

    private async Task<TResp?> PostJsonAsync<TReq, TResp>(
        string path,
        TReq body,
        JsonTypeInfo<TReq> reqTypeInfo,
        JsonTypeInfo<TResp> respTypeInfo,
        CancellationToken ct)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(body, reqTypeInfo);
        using var content = new ByteArrayContent(bytes);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var resp = await _httpClient.PostAsync($"{BaseUrl}{path}", content, ct).ConfigureAwait(false);
        await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        return await JsonSerializer.DeserializeAsync(stream, respTypeInfo, ct).ConfigureAwait(false);
    }

    private async Task<TResp?> PutJsonAsync<TReq, TResp>(
        string path,
        TReq body,
        JsonTypeInfo<TReq> reqTypeInfo,
        JsonTypeInfo<TResp> respTypeInfo,
        CancellationToken ct)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(body, reqTypeInfo);
        using var content = new ByteArrayContent(bytes);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var resp = await _httpClient.PutAsync($"{BaseUrl}{path}", content, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        return await JsonSerializer.DeserializeAsync(stream, respTypeInfo, ct).ConfigureAwait(false);
    }

    private static HttpClient CreateIpcHttpClient(Func<int> getPort, string pipeName, TimeSpan timeout)
    {
        var handler = new SocketsHttpHandler
        {
            ConnectCallback = async (_, ct) =>
            {
                // Prefer Named Pipe on Windows for hardened ACL IPC; fall back to loopback high port (default 28440)
                if (OperatingSystem.IsWindows())
                {
                    var pipe = new NamedPipeClientStream(
                        serverName: ".",
                        pipeName: pipeName,
                        direction: PipeDirection.InOut,
                        options: PipeOptions.Asynchronous);

                    try
                    {
                        await pipe.ConnectAsync(500, ct).ConfigureAwait(false);
                        return pipe;
                    }
                    catch
                    {
                        await pipe.DisposeAsync().ConfigureAwait(false);
                    }
                }

                var port = getPort();
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
                {
                    NoDelay = true
                };
                try
                {
                    await socket.ConnectAsync(System.Net.IPAddress.Loopback, port, ct).ConfigureAwait(false);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            }
        };

        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = timeout
        };
    }

    public void Dispose()
    {
        _httpClient.Dispose();
        _streamClient.Dispose();
    }
}
