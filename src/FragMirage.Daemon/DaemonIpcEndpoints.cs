using System.Net;
using System.Reflection;
using System.Security.Principal;
using System.Text.Json;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Serialization;
using FragMirage.Contracts.Workshop;
using FragMirage.EdgeOpt;
using FragMirage.Ingress;
using FragMirage.Rules;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace FragMirage.Daemon;

public static class DaemonIpcEndpoints
{
    public static void MapFragMirageIpc(this WebApplication app, DateTimeOffset startedAt)
    {
        app.MapGet("/api/status", (
            IIngressOrchestrator orchestrator,
            IRuleEngine ruleEngine,
            ICertificateAuthorityService caService) =>
        {
            var snap = ruleEngine.CurrentSnapshot;
            var dto = new DaemonStatusDto
            {
                IsRunning = orchestrator.IsRunning,
                ActiveMode = orchestrator.ActiveMode,
                LoadedRuleCount = snap.Rules.Count,
                EnabledRuleCount = snap.EnabledRuleCount,
                ActiveConnections = 0,
                RootCaInstalled = caService.IsRootCaInstalled(),
                UptimeSeconds = (long)Math.Max(0, (DateTimeOffset.UtcNow - startedAt).TotalSeconds),
                Version = GetDaemonDisplayVersion(),
                Timestamp = DateTimeOffset.UtcNow
            };

            return Results.Json(dto, FragMirageJsonContext.Default.DaemonStatusDto);
        });

        app.MapPost("/api/engine/switch", async (
            HttpRequest httpRequest,
            IIngressOrchestrator orchestrator,
            CancellationToken ct) =>
        {
            var req = await JsonSerializer.DeserializeAsync(
                httpRequest.Body,
                FragMirageJsonContext.Default.EngineSwitchRequest,
                ct).ConfigureAwait(false);

            if (req is null)
            {
                return Results.BadRequest();
            }

            try
            {
                if (req.Enable)
                {
                    await orchestrator.SwitchModeAsync(req.Mode, ct).ConfigureAwait(false);
                }
                else
                {
                    await orchestrator.StopAsync(ct).ConfigureAwait(false);
                }

                return Results.Json(new EngineSwitchResponse
                {
                    Success = true,
                    ActiveMode = orchestrator.ActiveMode,
                    IsRunning = orchestrator.IsRunning
                }, FragMirageJsonContext.Default.EngineSwitchResponse);
            }
            catch (Exception ex)
            {
                return Results.Json(new EngineSwitchResponse
                {
                    Success = false,
                    ActiveMode = orchestrator.ActiveMode,
                    IsRunning = orchestrator.IsRunning,
                    ErrorMessage = ex.Message
                }, FragMirageJsonContext.Default.EngineSwitchResponse, statusCode: StatusCodes.Status500InternalServerError);
            }
        });

        app.MapGet("/api/rules", (IRuleEngine ruleEngine) =>
        {
            var rules = ruleEngine.GetAllRules();
            return Results.Json(rules, FragMirageJsonContext.Default.IReadOnlyListRuleDocument);
        });

        app.MapPut("/api/rules/{id}", async (
            string id,
            HttpRequest httpRequest,
            IRuleEngine ruleEngine,
            IMirageEngine mirageEngine,
            IEdgeOptimizer edgeOptimizer,
            CancellationToken ct) =>
        {
            var rule = await JsonSerializer.DeserializeAsync(
                httpRequest.Body,
                FragMirageJsonContext.Default.RuleDocument,
                ct).ConfigureAwait(false);

            if (rule is null)
            {
                return Results.BadRequest();
            }

            var normalized = rule with { Id = id };
            var saved = await ruleEngine.SaveUserOverrideAsync(normalized, ct).ConfigureAwait(false);
            var allRules = ruleEngine.GetAllRules();
            edgeOptimizer.SyncPoolsFromRules(allRules);
            if (mirageEngine.IsRunning)
            {
                await mirageEngine.ReloadRoutesAsync(allRules, ct).ConfigureAwait(false);
            }

            return Results.Json(saved, FragMirageJsonContext.Default.RuleDocument);
        });

        app.MapDelete("/api/rules/{id}", async (
            string id,
            IRuleEngine ruleEngine,
            IMirageEngine mirageEngine,
            CancellationToken ct) =>
        {
            var deleted = await ruleEngine.DeleteUserOverrideAsync(id, ct).ConfigureAwait(false);
            if (mirageEngine.IsRunning)
            {
                await mirageEngine.ReloadRoutesAsync(ruleEngine.GetAllRules(), ct).ConfigureAwait(false);
            }

            return deleted ? Results.NoContent() : Results.NotFound();
        });

        app.MapPost("/api/rules/sync", async (
            HttpRequest httpRequest,
            RuleSubscriptionUpdater updater,
            RulesManagerOptions rulesOptions,
            IRuleEngine ruleEngine,
            IEdgeOptimizer edgeOptimizer,
            IMirageEngine mirageEngine,
            CancellationToken ct) =>
        {
            RuleSyncRequest? req = null;
            if (httpRequest.ContentLength is null or > 0)
            {
                try
                {
                    req = await JsonSerializer.DeserializeAsync(
                        httpRequest.Body,
                        FragMirageJsonContext.Default.RuleSyncRequest,
                        ct).ConfigureAwait(false);
                }
                catch
                {
                    req = null;
                }
            }

            RuleSyncResultDto result;
            try
            {
                var manifestUrl = req?.ManifestUrl?.Trim();
                if (string.IsNullOrEmpty(manifestUrl) ||
                    string.Equals(manifestUrl, "local", StringComparison.OrdinalIgnoreCase))
                {
                    result = await SyncPackagedBuiltinRulesAsync(rulesOptions.BuiltinDirectory, ruleEngine, ct)
                        .ConfigureAwait(false);
                }
                else
                {
                    result = await updater.SyncAsync(manifestUrl, ct).ConfigureAwait(false);
                }

                var allRules = ruleEngine.GetAllRules();
                edgeOptimizer.SyncPoolsFromRules(allRules);
                if (mirageEngine.IsRunning)
                {
                    await mirageEngine.ReloadRoutesAsync(allRules, ct).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                result = new RuleSyncResultDto
                {
                    Success = false,
                    ErrorMessage = ex.Message
                };
            }

            return Results.Json(result, FragMirageJsonContext.Default.RuleSyncResultDto);
        });

        app.MapPost("/api/rules/{id}/autotune", async (
            string id,
            IRuleEngine ruleEngine,
            IFragEngine fragEngine,
            CancellationToken ct) =>
        {
            var rule = ruleEngine.GetRuleById(id);
            if (rule is null)
            {
                return Results.NotFound();
            }

            var res = await fragEngine.AutoTuneAsync(rule, ct).ConfigureAwait(false);
            var dto = new AutoTuneResponseDto
            {
                RuleId = res.RuleId,
                Success = res.Success,
                SelectedStrategy = res.SelectedStrategy,
                SelectedFakePacketMode = res.SelectedFakePacketMode,
                MedianTtfbMs = res.MedianTtfbMs,
                ErrorMessage = res.ErrorMessage
            };

            return Results.Json(dto, FragMirageJsonContext.Default.AutoTuneResponseDto);
        });

        app.MapGet("/api/edgeopt/pools", (IEdgeOptimizer edgeOptimizer) =>
        {
            var pools = edgeOptimizer.GetAllPools();
            return Results.Json(pools, FragMirageJsonContext.Default.IReadOnlyListEdgePoolStatus);
        });

        app.MapPost("/api/edgeopt/pools", async (
            HttpRequest httpRequest,
            IEdgeOptimizer edgeOptimizer,
            CancellationToken ct) =>
        {
            var def = await JsonSerializer.DeserializeAsync(
                httpRequest.Body,
                FragMirageJsonContext.Default.EdgePoolDefinition,
                ct).ConfigureAwait(false);
            if (def is null || string.IsNullOrWhiteSpace(def.PoolKey))
            {
                return Results.BadRequest("PoolKey is required.");
            }

            var cleanKey = def.PoolKey.Trim();
            foreach (var ch in cleanKey)
            {
                if (!(char.IsAsciiLetterOrDigit(ch) || ch == '_' || ch == '-'))
                {
                    return Results.BadRequest($"Invalid PoolKey character '{ch}'. Only ASCII letters, digits, '_' and '-' are allowed.");
                }
            }

            var normalized = def with { PoolKey = cleanKey };

            var userPoolsDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "FragMirage",
                "pools",
                "user");
            Directory.CreateDirectory(userPoolsDir);
            var targetPath = Path.Combine(userPoolsDir, $"{cleanKey}.json");
            var tempPath = Path.Combine(userPoolsDir, $".{Guid.NewGuid():N}.tmp");
            try
            {
                var bytes = JsonSerializer.SerializeToUtf8Bytes(normalized, FragMirageJsonContext.Default.EdgePoolDefinition);
                await File.WriteAllBytesAsync(tempPath, bytes, ct).ConfigureAwait(false);
                File.Move(tempPath, targetPath, overwrite: true);
            }
            catch
            {
                if (File.Exists(tempPath))
                {
                    try { File.Delete(tempPath); } catch { }
                }

                throw;
            }

            edgeOptimizer.RegisterPool(normalized);
            try
            {
                var refreshed = await edgeOptimizer.RefreshPoolAsync(cleanKey, ct).ConfigureAwait(false);
                return Results.Json(refreshed, FragMirageJsonContext.Default.EdgePoolStatus);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                var fallback = edgeOptimizer.GetAllPools()
                    .FirstOrDefault(p => string.Equals(p.PoolKey, cleanKey, StringComparison.OrdinalIgnoreCase))
                    ?? new EdgePoolStatus { PoolKey = cleanKey, Provider = normalized.Provider };
                return Results.Json(fallback, FragMirageJsonContext.Default.EdgePoolStatus);
            }
        });

        app.MapPost("/api/edgeopt/pools/{poolKey}/refresh", async (
            string poolKey,
            IEdgeOptimizer edgeOptimizer,
            CancellationToken ct) =>
        {
            try
            {
                var status = await edgeOptimizer.RefreshPoolAsync(poolKey, ct).ConfigureAwait(false);
                return Results.Json(status, FragMirageJsonContext.Default.EdgePoolStatus);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                var fallback = edgeOptimizer.GetAllPools()
                    .FirstOrDefault(p => string.Equals(p.PoolKey, poolKey, StringComparison.OrdinalIgnoreCase))
                    ?? new EdgePoolStatus { PoolKey = poolKey };
                return Results.Json(fallback, FragMirageJsonContext.Default.EdgePoolStatus);
            }
        });

        app.MapPost("/api/doh/benchmark", async (
            HttpRequest httpRequest,
            DohBenchmarkService dohBenchmark,
            GeoDnsEcsCollector geoCollector,
            CancellationToken ct) =>
        {
            DohBenchmarkRequest? req = null;
            if (httpRequest.ContentLength is > 0)
            {
                req = await JsonSerializer.DeserializeAsync(
                    httpRequest.Body,
                    FragMirageJsonContext.Default.DohBenchmarkRequest,
                    ct).ConfigureAwait(false);
            }

            var result = await dohBenchmark.BenchmarkAsync(req?.Urls, cancellationToken: ct).ConfigureAwait(false);
            if (req?.ApplyBestToDaemon != false)
            {
                var topUris = result.Endpoints
                    .Where(static e => e.Reachable && Uri.TryCreate(e.Url, UriKind.Absolute, out _))
                    .Take(3)
                    .Select(static e => new Uri(e.Url))
                    .ToArray();
                if (topUris.Length > 0)
                {
                    geoCollector.UpdateDohResolvers(topUris);
                }
            }

            return Results.Json(result, FragMirageJsonContext.Default.DohBenchmarkResultDto);
        });

        app.MapPost("/api/dns/flush", (IDnsCacheFlusher? flusher) =>
        {
            var res = flusher is not null
                ? flusher.FlushSystemDnsCache()
                : new DnsFlushResultDto { Success = true, Message = "No Windows DNS cache flusher registered on this OS." };
            return Results.Json(res, FragMirageJsonContext.Default.DnsFlushResultDto);
        });

        app.MapPost("/api/certs/install", (ICertificateAuthorityService caService) =>
        {
            var result = caService.InstallRootCa();
            return Results.Json(result, FragMirageJsonContext.Default.CertActionResultDto);
        });

        app.MapPost("/api/certs/uninstall", (ICertificateAuthorityService caService) =>
        {
            var result = caService.UninstallRootCa();
            return Results.Json(result, FragMirageJsonContext.Default.CertActionResultDto);
        });

        app.MapGet("/api/workshop/index", async (
            HttpRequest httpRequest,
            IWorkshopManager workshop,
            CancellationToken ct) =>
        {
            var refresh = string.Equals(httpRequest.Query["refresh"], "true", StringComparison.OrdinalIgnoreCase);
            var result = await workshop.GetIndexAsync(refresh, ct).ConfigureAwait(false);
            return Results.Json(result, FragMirageJsonContext.Default.WorkshopIndexResponseDto);
        });

        app.MapPost("/api/workshop/install", async (
            HttpRequest httpRequest,
            IWorkshopManager workshop,
            CancellationToken ct) =>
        {
            var req = await JsonSerializer.DeserializeAsync(
                httpRequest.Body,
                FragMirageJsonContext.Default.WorkshopInstallRequestDto,
                ct).ConfigureAwait(false);
            if (req is null)
            {
                return Results.BadRequest();
            }

            var result = await workshop.InstallAsync(req, ct).ConfigureAwait(false);
            return Results.Json(result, FragMirageJsonContext.Default.WorkshopActionResultDto);
        });

        app.MapDelete("/api/workshop/rules/{id}", async (
            string id,
            IWorkshopManager workshop,
            CancellationToken ct) =>
        {
            var result = await workshop.UninstallRuleAsync(id, ct).ConfigureAwait(false);
            return Results.Json(result, FragMirageJsonContext.Default.WorkshopActionResultDto);
        });

        app.MapPost("/api/workshop/update-all", async (
            IWorkshopManager workshop,
            CancellationToken ct) =>
        {
            var result = await workshop.UpdateAllAsync(ct).ConfigureAwait(false);
            return Results.Json(result, FragMirageJsonContext.Default.WorkshopActionResultDto);
        });

        app.MapGet("/api/doctor/check", (
            ICertificateAuthorityService caService,
            IRuleEngine ruleEngine,
            ITransparentInterceptor transparentInterceptor) =>
        {
            var items = new List<DoctorCheckItemDto>();

            var isElevated = IsElevatedProcess();
            items.Add(new DoctorCheckItemDto
            {
                Name = "Daemon Privileges",
                Passed = isElevated,
                Detail = isElevated ? "Running with administrative/SYSTEM privileges." : "Not elevated.",
                Remediation = isElevated ? null : "Run FragMirage.Daemon as a Windows Service or Administrator."
            });

            var caInstalled = caService.IsRootCaInstalled();
            items.Add(new DoctorCheckItemDto
            {
                Name = "FragMirage Local Root CA",
                Passed = caInstalled,
                Detail = caInstalled ? $"Trusted (Thumbprint: {caService.GetRootCaThumbprint()})" : "Not installed in LocalMachine\\Root.",
                Remediation = caInstalled ? null : "Click 'Install Root CA' in Settings or call POST /api/certs/install."
            });

            items.Add(new DoctorCheckItemDto
            {
                Name = "Mirage Loopback High Port (127.0.0.1:28443)",
                Passed = true,
                Detail = "Mirage listens strictly on local loopback high port 127.0.0.1:28443 (zero port 443 conflicts)."
            });

            var ruleCount = ruleEngine.GetAllRules().Count;
            items.Add(new DoctorCheckItemDto
            {
                Name = "Atomic Rules Loaded",
                Passed = ruleCount > 0,
                Detail = $"{ruleCount} rule(s) loaded ({ruleEngine.CurrentSnapshot.EnabledRuleCount} enabled).",
                Remediation = ruleCount > 0 ? null : "Place builtin rules in rules/builtin/ or run Rule Sync."
            });

            items.Add(new DoctorCheckItemDto
            {
                Name = "Transparent Interceptor",
                Passed = transparentInterceptor.IsSupported,
                Detail = $"{transparentInterceptor.PlatformName} (Supported: {transparentInterceptor.IsSupported}).",
                Remediation = transparentInterceptor.IsSupported ? null : "Use Hosts or LocalProxy mode on this platform."
            });

            var report = new DoctorCheckReportDto
            {
                AllPassed = items.All(static i => i.Passed),
                Items = items,
                CheckedAt = DateTimeOffset.UtcNow
            };

            return Results.Json(report, FragMirageJsonContext.Default.DoctorCheckReportDto);
        });

        app.MapGet("/api/telemetry/stream", async (
            HttpContext httpContext,
            TelemetryHub hub,
            CancellationToken ct) =>
        {
            httpContext.Response.Headers.ContentType = "text/event-stream";
            httpContext.Response.Headers.CacheControl = "no-cache";
            httpContext.Response.Headers.Connection = "keep-alive";

            var (subId, reader) = hub.Subscribe();
            try
            {
                await httpContext.Response.WriteAsync(": connected\n\n", ct).ConfigureAwait(false);
                await httpContext.Response.Body.FlushAsync(ct).ConfigureAwait(false);

                await foreach (var batch in reader.ReadAllAsync(ct).ConfigureAwait(false))
                {
                    var json = JsonSerializer.Serialize(batch, FragMirageJsonContext.Default.TelemetryBatchDto);
                    // SSE requires single-line data frames or multi-line "data: " prefixes; serialize compactly for SSE
                    var singleLine = json.Replace("\r\n", string.Empty, StringComparison.Ordinal)
                                         .Replace("\n", string.Empty, StringComparison.Ordinal);
                    await httpContext.Response.WriteAsync($"data: {singleLine}\n\n", ct).ConfigureAwait(false);
                    await httpContext.Response.Body.FlushAsync(ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                // Client disconnected
            }
            finally
            {
                hub.Unsubscribe(subId);
            }
        });
    }

    private static async Task<RuleSyncResultDto> SyncPackagedBuiltinRulesAsync(
        string builtinDirectory,
        IRuleEngine ruleEngine,
        CancellationToken ct)
    {
        var seedDir = Path.Combine(AppContext.BaseDirectory, "rules", "builtin");
        if (!Directory.Exists(seedDir))
        {
            return new RuleSyncResultDto
            {
                Success = false,
                ErrorMessage = $"Packaged builtin rules directory not found: {seedDir}"
            };
        }

        Directory.CreateDirectory(builtinDirectory);

        var seedFiles = Directory.GetFiles(seedDir, "rule_*.json", SearchOption.TopDirectoryOnly);
        var seedNames = new HashSet<string>(
            seedFiles.Select(Path.GetFileName).Where(static n => !string.IsNullOrWhiteSpace(n))!,
            StringComparer.OrdinalIgnoreCase);

        var added = 0;
        var updated = 0;
        var unchanged = 0;

        foreach (var srcFile in seedFiles)
        {
            ct.ThrowIfCancellationRequested();
            var fileName = Path.GetFileName(srcFile);
            var dstFile = Path.Combine(builtinDirectory, fileName);
            var srcBytes = await File.ReadAllBytesAsync(srcFile, ct).ConfigureAwait(false);

            if (!File.Exists(dstFile))
            {
                await File.WriteAllBytesAsync(dstFile, srcBytes, ct).ConfigureAwait(false);
                added++;
            }
            else
            {
                var dstBytes = await File.ReadAllBytesAsync(dstFile, ct).ConfigureAwait(false);
                if (!srcBytes.AsSpan().SequenceEqual(dstBytes))
                {
                    await File.WriteAllBytesAsync(dstFile, srcBytes, ct).ConfigureAwait(false);
                    updated++;
                }
                else
                {
                    unchanged++;
                }
            }
        }

        // Remove obsolete builtin rules that were migrated to Workshop or retired
        foreach (var existingFile in Directory.GetFiles(builtinDirectory, "rule_*.json", SearchOption.TopDirectoryOnly))
        {
            ct.ThrowIfCancellationRequested();
            var fileName = Path.GetFileName(existingFile);
            if (!seedNames.Contains(fileName))
            {
                File.Delete(existingFile);
                updated++;
            }
        }

        await ruleEngine.ReloadAsync(ct).ConfigureAwait(false);

        return new RuleSyncResultDto
        {
            Success = true,
            AddedCount = added,
            UpdatedCount = updated,
            UnchangedCount = unchanged
        };
    }

    private static string GetDaemonDisplayVersion()
    {
        var infoVer = typeof(DaemonIpcEndpoints).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(infoVer))
        {
            var plusIdx = infoVer.IndexOf('+');
            return plusIdx > 0 ? infoVer[..plusIdx] : infoVer;
        }

        return typeof(DaemonIpcEndpoints).Assembly.GetName().Version?.ToString(3) ?? "1.0.1";
    }

    private static bool IsElevatedProcess()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return identity.IsSystem || principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }
}
