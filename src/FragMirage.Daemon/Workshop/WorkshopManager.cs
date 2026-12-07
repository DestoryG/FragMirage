using System.Text.Json;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Security;
using FragMirage.Contracts.Serialization;
using FragMirage.Contracts.Workshop;

namespace FragMirage.Daemon.Workshop;

public sealed record WorkshopManagerOptions
{
    public string WorkshopRootDirectory { get; init; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "FragMirage",
        "workshop");

    public string WorkshopRulesDirectory { get; init; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "FragMirage",
        "rules",
        "workshop");

    /// <summary>
    /// Directories holding pre-existing local/user pools that MUST NEVER be deleted or unregistered
    /// when Workshop rule reference counts reach zero.
    /// </summary>
    public IReadOnlyList<string> ProtectedLocalPoolDirectories { get; init; } = [];
}

/// <summary>
/// Manages Workshop rule/pack installation, SHA-256 verification, reference-counted CDN pool lifecycle
/// in <see cref="IEdgeOptimizer"/>, and atomic <see cref="IRuleEngine"/> / <see cref="IMirageEngine"/> reloads.
/// </summary>
public sealed class WorkshopManager : IWorkshopManager
{
    private readonly WorkshopClient _client;
    private readonly IRuleEngine _ruleEngine;
    private readonly IEdgeOptimizer _edgeOptimizer;
    private readonly IMirageEngine _mirageEngine;
    private readonly ITelemetrySink? _telemetrySink;
    private readonly WorkshopManagerOptions _options;
    private readonly SemaphoreSlim _lock = new(1, 1);

    private WorkshopIndexDocument? _cachedIndex;
    private string? _cachedSourceMirror;
    private WorkshopStateDocument _state = new();

    public WorkshopManager(
        WorkshopClient client,
        IRuleEngine ruleEngine,
        IEdgeOptimizer edgeOptimizer,
        IMirageEngine mirageEngine,
        WorkshopManagerOptions? options = null,
        ITelemetrySink? telemetrySink = null)
    {
        _client = client ?? throw new ArgumentNullException(nameof(client));
        _ruleEngine = ruleEngine ?? throw new ArgumentNullException(nameof(ruleEngine));
        _edgeOptimizer = edgeOptimizer ?? throw new ArgumentNullException(nameof(edgeOptimizer));
        _mirageEngine = mirageEngine ?? throw new ArgumentNullException(nameof(mirageEngine));
        _options = options ?? new WorkshopManagerOptions();
        _telemetrySink = telemetrySink;
    }

    private string PoolsDirectory => Path.Combine(_options.WorkshopRootDirectory, "pools");
    private string StateFilePath => Path.Combine(_options.WorkshopRootDirectory, "state.json");

    public async Task LoadInstalledPoolsAsync(CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await LoadStateCoreAsync(cancellationToken).ConfigureAwait(false);
            if (!Directory.Exists(PoolsDirectory))
            {
                return;
            }

            foreach (var file in Directory.EnumerateFiles(PoolsDirectory, "*.json", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    var bytes = await File.ReadAllBytesAsync(file, cancellationToken).ConfigureAwait(false);
                    var def = JsonSerializer.Deserialize(bytes, FragMirageJsonContext.Default.EdgePoolDefinition);
                    if (def is not null && !string.IsNullOrWhiteSpace(def.PoolKey))
                    {
                        _edgeOptimizer.RegisterPool(def);
                    }
                }
                catch
                {
                    // Skip corrupted pool files gracefully
                }
            }
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<WorkshopIndexResponseDto> GetIndexAsync(bool refresh = false, CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await LoadStateCoreAsync(cancellationToken).ConfigureAwait(false);

            if (refresh || _cachedIndex is null)
            {
                try
                {
                    var (index, mirror) = await _client.FetchVerifiedIndexAsync(cancellationToken).ConfigureAwait(false);
                    _cachedIndex = index;
                    _cachedSourceMirror = mirror;
                }
                catch (Exception ex)
                {
                    return new WorkshopIndexResponseDto
                    {
                        Success = false,
                        ErrorMessage = ex.Message
                    };
                }
            }

            return BuildIndexResponse(_cachedIndex, _cachedSourceMirror);
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<WorkshopActionResultDto> InstallAsync(
        WorkshopInstallRequestDto request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await LoadStateCoreAsync(cancellationToken).ConfigureAwait(false);

            if (_cachedIndex is null)
            {
                var (index, mirror) = await _client.FetchVerifiedIndexAsync(cancellationToken).ConfigureAwait(false);
                _cachedIndex = index;
                _cachedSourceMirror = mirror;
            }

            var targetRuleIds = new List<string>();
            if (!string.IsNullOrWhiteSpace(request.PackId))
            {
                var pack = _cachedIndex.Packs.FirstOrDefault(p =>
                    string.Equals(p.Id, request.PackId, StringComparison.OrdinalIgnoreCase));
                if (pack is null)
                {
                    return new WorkshopActionResultDto
                    {
                        Success = false,
                        ErrorMessage = $"Workshop pack '{request.PackId}' not found."
                    };
                }

                targetRuleIds.AddRange(pack.EffectiveRuleIds);
            }

            if (!string.IsNullOrWhiteSpace(request.RuleId))
            {
                targetRuleIds.Add(request.RuleId.Trim());
            }

            if (targetRuleIds.Count == 0)
            {
                return new WorkshopActionResultDto
                {
                    Success = false,
                    ErrorMessage = "Specify either RuleId or PackId to install."
                };
            }

            return await InstallRulesCoreAsync(_cachedIndex, targetRuleIds.Distinct(StringComparer.OrdinalIgnoreCase).ToArray(), cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            return new WorkshopActionResultDto
            {
                Success = false,
                ErrorMessage = ex.Message
            };
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<WorkshopActionResultDto> UninstallRuleAsync(
        string ruleId,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            return new WorkshopActionResultDto { Success = false, ErrorMessage = "RuleId is required." };
        }

        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await LoadStateCoreAsync(cancellationToken).ConfigureAwait(false);

            if (!_state.InstalledRules.Remove(ruleId, out var removedRule))
            {
                return new WorkshopActionResultDto
                {
                    Success = false,
                    ErrorMessage = $"Workshop rule '{ruleId}' is not installed."
                };
            }

            var ruleFile = GetWorkshopRuleFilePath(ruleId);
            if (File.Exists(ruleFile))
            {
                File.Delete(ruleFile);
            }

            await _ruleEngine.ReloadAsync(cancellationToken).ConfigureAwait(false);
            var remainingActiveRules = _ruleEngine.GetAllRules();
            var removedPools = RecomputePoolRefCountsAndGc(remainingActiveRules);

            await SaveStateCoreAsync(cancellationToken).ConfigureAwait(false);

            if (_mirageEngine.IsRunning)
            {
                await _mirageEngine.ReloadRoutesAsync(remainingActiveRules, cancellationToken).ConfigureAwait(false);
            }

            _telemetrySink?.Publish(new TelemetryEventDto
            {
                Kind = TelemetryEventKind.Log,
                RuleId = ruleId,
                Message = removedPools.Count > 0
                    ? $"[Workshop] Uninstalled rule '{ruleId}' and garbage-collected pools: {string.Join(", ", removedPools)}"
                    : $"[Workshop] Uninstalled rule '{ruleId}'."
            });

            return new WorkshopActionResultDto
            {
                Success = true,
                RemovedPoolKeys = removedPools,
                Message = $"Uninstalled '{ruleId}'."
            };
        }
        catch (Exception ex)
        {
            return new WorkshopActionResultDto
            {
                Success = false,
                ErrorMessage = ex.Message
            };
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<WorkshopActionResultDto> UpdateAllAsync(CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await LoadStateCoreAsync(cancellationToken).ConfigureAwait(false);

            var (index, mirror) = await _client.FetchVerifiedIndexAsync(cancellationToken).ConfigureAwait(false);
            _cachedIndex = index;
            _cachedSourceMirror = mirror;

            var installedIds = _state.InstalledRules.Keys.ToArray();
            if (installedIds.Length == 0)
            {
                return new WorkshopActionResultDto
                {
                    Success = true,
                    Message = "No installed Workshop rules to update."
                };
            }

            var outdatedIds = new List<string>();
            var poolByKey = index.Pools.ToDictionary(p => p.PoolKey, StringComparer.OrdinalIgnoreCase);

            foreach (var id in installedIds)
            {
                var entry = index.Rules.FirstOrDefault(r => string.Equals(r.Id, id, StringComparison.OrdinalIgnoreCase));
                if (entry is null)
                {
                    continue;
                }

                var installed = _state.InstalledRules[id];
                var ruleChanged = !string.Equals(installed.Sha256, entry.Sha256, StringComparison.OrdinalIgnoreCase);
                var poolChanged = entry.EffectivePoolDependencies.Any(pk =>
                    poolByKey.TryGetValue(pk, out var remotePool) &&
                    (!_state.InstalledPools.TryGetValue(pk, out var localPool) ||
                     !string.Equals(localPool.Sha256, remotePool.Sha256, StringComparison.OrdinalIgnoreCase)));

                if (ruleChanged || poolChanged)
                {
                    outdatedIds.Add(id);
                }
            }

            if (outdatedIds.Count == 0)
            {
                return new WorkshopActionResultDto
                {
                    Success = true,
                    Message = "All installed Workshop rules and pools are already up to date."
                };
            }

            return await InstallRulesCoreAsync(index, outdatedIds, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            return new WorkshopActionResultDto
            {
                Success = false,
                ErrorMessage = ex.Message
            };
        }
        finally
        {
            _lock.Release();
        }
    }

    private async Task<WorkshopActionResultDto> InstallRulesCoreAsync(
        WorkshopIndexDocument index,
        IReadOnlyList<string> ruleIds,
        CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(PoolsDirectory);
        Directory.CreateDirectory(_options.WorkshopRulesDirectory);

        var poolIndexByKey = index.Pools.ToDictionary(p => p.PoolKey, StringComparer.OrdinalIgnoreCase);
        var ruleIndexById = index.Rules.ToDictionary(r => r.Id, StringComparer.OrdinalIgnoreCase);

        var installedRuleIds = new List<string>();
        var updatedRuleIds = new List<string>();
        var newlyLoadedPoolKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var ruleId in ruleIds)
        {
            if (!ruleIndexById.TryGetValue(ruleId, out var ruleEntry))
            {
                throw new InvalidOperationException($"Workshop rule '{ruleId}' not found in index.");
            }

            ValidateSafeId(ruleEntry.Id);

            // 1. Download/update all dependency pools first
            var depPools = new HashSet<string>(ruleEntry.EffectivePoolDependencies, StringComparer.OrdinalIgnoreCase);
            foreach (var poolKey in depPools)
            {
                if (!poolIndexByKey.TryGetValue(poolKey, out var poolEntry))
                {
                    throw new InvalidOperationException($"Rule '{ruleId}' depends on missing pool '{poolKey}'.");
                }

                ValidateSafeId(poolEntry.PoolKey);

                var needsPoolDownload = !_state.InstalledPools.TryGetValue(poolKey, out var existingPool) ||
                                        !string.Equals(existingPool.Sha256, poolEntry.Sha256, StringComparison.OrdinalIgnoreCase) ||
                                        !File.Exists(GetWorkshopPoolFilePath(poolKey));

                if (needsPoolDownload)
                {
                    var poolPath = string.IsNullOrWhiteSpace(poolEntry.Path) ? $"pools/{poolKey}.json" : poolEntry.Path;
                    var poolBytes = await _client.FetchVerifiedBlobAsync(index.CommitSha, poolPath, poolEntry.Sha256, cancellationToken)
                        .ConfigureAwait(false);

                    var poolDef = JsonSerializer.Deserialize(poolBytes, FragMirageJsonContext.Default.EdgePoolDefinition)
                        ?? throw new InvalidOperationException($"Pool '{poolKey}' failed to deserialize.");

                    if (poolEntry.Vendor != CdnVendor.None && poolDef.Vendor == CdnVendor.None)
                    {
                        poolDef = poolDef with { Vendor = poolEntry.Vendor };
                    }

                    await WriteAtomicAsync(GetWorkshopPoolFilePath(poolKey), poolBytes, cancellationToken).ConfigureAwait(false);
                    _edgeOptimizer.RegisterPool(poolDef);
                    newlyLoadedPoolKeys.Add(poolKey);

                    _state.InstalledPools[poolKey] = new InstalledWorkshopPoolRecord
                    {
                        PoolKey = poolKey,
                        Sha256 = poolEntry.Sha256,
                        CommitSha = index.CommitSha,
                        RefCount = existingPool?.RefCount ?? 0,
                        InstalledAt = DateTimeOffset.UtcNow
                    };
                }
            }

            // 2. Download & verify rule blob
            var rulePath = string.IsNullOrWhiteSpace(ruleEntry.Path) ? $"rules/{ruleEntry.Id}.json" : ruleEntry.Path;
            var ruleBytes = await _client.FetchVerifiedBlobAsync(index.CommitSha, rulePath, ruleEntry.Sha256, cancellationToken)
                .ConfigureAwait(false);

            var ruleDoc = JsonSerializer.Deserialize(ruleBytes, FragMirageJsonContext.Default.RuleDocument)
                ?? throw new InvalidOperationException($"Rule '{ruleEntry.Id}' failed to deserialize.");

            // Enforce community provenance tag so Mirage Anti-MITM Gates 1/2/4/5 always apply
            var normalizedDoc = ruleDoc with
            {
                Id = ruleEntry.Id,
                Metadata = ruleDoc.Metadata with { Author = "workshop" }
            };

            // Gate 5: Validate PathTransforms against CRLF/cookie/method injection before writing to disk
            if (!PathTransformValidator.ValidateRule(normalizedDoc, out var ptViolation))
            {
                throw new InvalidOperationException($"Rule '{ruleEntry.Id}' rejected by Gate 5: {ptViolation}");
            }

            if (!string.IsNullOrWhiteSpace(normalizedDoc.IpOptimization.PoolKey))
            {
                depPools.Add(normalizedDoc.IpOptimization.PoolKey);
            }

            var serializedRule = JsonSerializer.SerializeToUtf8Bytes(normalizedDoc, FragMirageJsonContext.Default.RuleDocument);
            await WriteAtomicAsync(GetWorkshopRuleFilePath(ruleEntry.Id), serializedRule, cancellationToken).ConfigureAwait(false);

            var wasInstalled = _state.InstalledRules.ContainsKey(ruleEntry.Id);
            _state.InstalledRules[ruleEntry.Id] = new InstalledWorkshopRuleRecord
            {
                RuleId = ruleEntry.Id,
                Sha256 = ruleEntry.Sha256,
                CommitSha = index.CommitSha,
                PoolKeys = depPools.ToArray(),
                InstalledAt = DateTimeOffset.UtcNow
            };

            if (wasInstalled)
            {
                updatedRuleIds.Add(ruleEntry.Id);
            }
            else
            {
                installedRuleIds.Add(ruleEntry.Id);
            }
        }

        // 3. Reload rules snapshot (user overrides in rules/user/ automatically remain on top!)
        await _ruleEngine.ReloadAsync(cancellationToken).ConfigureAwait(false);
        var activeRules = _ruleEngine.GetAllRules();
        _edgeOptimizer.SyncPoolsFromRules(activeRules);

        // 4. Recompute accurate reference counts & GC any orphaned pools from updated rules
        var removedPools = RecomputePoolRefCountsAndGc(activeRules);
        await SaveStateCoreAsync(cancellationToken).ConfigureAwait(false);

        if (_mirageEngine.IsRunning)
        {
            await _mirageEngine.ReloadRoutesAsync(activeRules, cancellationToken).ConfigureAwait(false);
        }

        // 5. Trigger non-blocking background EdgeOpt warm-up for newly added/updated pools
        foreach (var poolKey in newlyLoadedPoolKeys)
        {
            var captured = poolKey;
            _ = Task.Run(async () =>
            {
                try
                {
                    await _edgeOptimizer.RefreshPoolAsync(captured).ConfigureAwait(false);
                }
                catch
                {
                    // Background warm-up is best-effort
                }
            });
        }

        _telemetrySink?.Publish(new TelemetryEventDto
        {
            Kind = TelemetryEventKind.Log,
            Message = $"[Workshop] Installed {installedRuleIds.Count}, updated {updatedRuleIds.Count} rule(s); warmed {newlyLoadedPoolKeys.Count} pool(s)."
        });

        return new WorkshopActionResultDto
        {
            Success = true,
            InstalledRuleIds = installedRuleIds,
            UpdatedRuleIds = updatedRuleIds,
            InstalledPoolKeys = newlyLoadedPoolKeys.ToArray(),
            RemovedPoolKeys = removedPools,
            Message = $"Installed {installedRuleIds.Count}, updated {updatedRuleIds.Count} rule(s)."
        };
    }

    private IReadOnlyList<string> RecomputePoolRefCountsAndGc(IReadOnlyList<RuleDocument> allActiveRules)
    {
        var refCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var installedRule in _state.InstalledRules.Values)
        {
            foreach (var poolKey in installedRule.PoolKeys.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                refCounts[poolKey] = refCounts.GetValueOrDefault(poolKey) + 1;
            }
        }

        // Check pools pinned by non-workshop rules (user custom rules or builtin rules)
        var nonWorkshopPinnedPools = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in allActiveRules)
        {
            if (!_state.InstalledRules.ContainsKey(rule.Id) &&
                !string.IsNullOrWhiteSpace(rule.IpOptimization.PoolKey))
            {
                nonWorkshopPinnedPools.Add(rule.IpOptimization.PoolKey);
            }
        }

        // Protect any pool that exists in local/user pool directories from being deleted on GC
        foreach (var dir in _options.ProtectedLocalPoolDirectories)
        {
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir))
            {
                continue;
            }

            foreach (var file in Directory.EnumerateFiles(dir, "*.json", SearchOption.TopDirectoryOnly))
            {
                nonWorkshopPinnedPools.Add(Path.GetFileNameWithoutExtension(file));
            }
        }

        var removedPools = new List<string>();
        foreach (var poolKey in _state.InstalledPools.Keys.ToArray())
        {
            var count = refCounts.GetValueOrDefault(poolKey);
            if (count <= 0 && !nonWorkshopPinnedPools.Contains(poolKey))
            {
                _state.InstalledPools.Remove(poolKey);
                _edgeOptimizer.UnregisterPool(poolKey);
                var poolFile = GetWorkshopPoolFilePath(poolKey);
                if (File.Exists(poolFile))
                {
                    File.Delete(poolFile);
                }

                removedPools.Add(poolKey);
            }
            else
            {
                _state.InstalledPools[poolKey] = _state.InstalledPools[poolKey] with { RefCount = count };
            }
        }

        return removedPools;
    }

    private WorkshopIndexResponseDto BuildIndexResponse(WorkshopIndexDocument index, string? mirror)
    {
        var poolByKey = index.Pools.ToDictionary(p => p.PoolKey, StringComparer.OrdinalIgnoreCase);
        var ruleViews = new List<WorkshopRuleViewDto>(index.Rules.Count);
        var ruleViewById = new Dictionary<string, WorkshopRuleViewDto>(StringComparer.OrdinalIgnoreCase);

        foreach (var entry in index.Rules)
        {
            var installed = _state.InstalledRules.TryGetValue(entry.Id, out var installedRec);
            var updateAvailable = false;
            if (installed && installedRec is not null)
            {
                var ruleChanged = !string.Equals(installedRec.Sha256, entry.Sha256, StringComparison.OrdinalIgnoreCase);
                var poolChanged = entry.EffectivePoolDependencies.Any(pk =>
                    poolByKey.TryGetValue(pk, out var rp) &&
                    (!_state.InstalledPools.TryGetValue(pk, out var lp) ||
                     !string.Equals(lp.Sha256, rp.Sha256, StringComparison.OrdinalIgnoreCase)));
                updateAvailable = ruleChanged || poolChanged;
            }

            var dto = new WorkshopRuleViewDto
            {
                Id = entry.Id,
                Title = entry.Title,
                Description = entry.Description,
                MutexGroup = entry.MutexGroup,
                Engine = entry.Engine,
                Tags = entry.Tags,
                PoolKeys = entry.EffectivePoolDependencies,
                GeositeCodes = entry.EffectiveGeositeDependencies,
                Sha256 = entry.Sha256,
                Installed = installed,
                UpdateAvailable = updateAvailable,
                InstalledSha256 = installedRec?.Sha256
            };

            ruleViews.Add(dto);
            ruleViewById[dto.Id] = dto;
        }

        var packViews = new List<WorkshopPackViewDto>(index.Packs.Count);
        foreach (var pack in index.Packs)
        {
            var installedCount = 0;
            var anyUpdate = false;
            var packRuleIds = pack.EffectiveRuleIds;
            foreach (var rid in packRuleIds)
            {
                if (ruleViewById.TryGetValue(rid, out var rv) && rv.Installed)
                {
                    installedCount++;
                    if (rv.UpdateAvailable)
                    {
                        anyUpdate = true;
                    }
                }
            }

            packViews.Add(new WorkshopPackViewDto
            {
                Id = pack.Id,
                Title = pack.Title,
                Description = pack.Description,
                Tags = pack.Tags,
                RuleIds = packRuleIds,
                InstalledCount = installedCount,
                TotalCount = packRuleIds.Count,
                UpdateAvailable = anyUpdate
            });
        }

        return new WorkshopIndexResponseDto
        {
            Success = true,
            CommitSha = index.CommitSha,
            GeneratedAt = index.GeneratedAt,
            SourceMirror = mirror,
            Pools = index.Pools,
            Rules = ruleViews,
            Packs = packViews
        };
    }

    private async Task LoadStateCoreAsync(CancellationToken ct)
    {
        if (!File.Exists(StateFilePath))
        {
            return;
        }

        try
        {
            var bytes = await File.ReadAllBytesAsync(StateFilePath, ct).ConfigureAwait(false);
            var loaded = JsonSerializer.Deserialize(bytes, FragMirageJsonContext.Default.WorkshopStateDocument);
            if (loaded is not null)
            {
                _state = loaded;
            }
        }
        catch
        {
            // Keep clean state if corrupted
        }
    }

    private async Task SaveStateCoreAsync(CancellationToken ct)
    {
        Directory.CreateDirectory(_options.WorkshopRootDirectory);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(_state, FragMirageJsonContext.Default.WorkshopStateDocument);
        await WriteAtomicAsync(StateFilePath, bytes, ct).ConfigureAwait(false);
    }

    private string GetWorkshopPoolFilePath(string poolKey) => Path.Combine(PoolsDirectory, $"{poolKey}.json");

    private string GetWorkshopRuleFilePath(string ruleId)
    {
        var fileName = ruleId.StartsWith("rule_", StringComparison.OrdinalIgnoreCase)
            ? $"{ruleId}.json"
            : $"rule_{ruleId}.json";
        return Path.Combine(_options.WorkshopRulesDirectory, fileName);
    }

    private static void ValidateSafeId(string id)
    {
        foreach (var ch in id)
        {
            if (!(char.IsAsciiLetterOrDigit(ch) || ch == '_' || ch == '-'))
            {
                throw new ArgumentException($"Invalid identifier character '{ch}' in '{id}'.");
            }
        }
    }

    private static async Task WriteAtomicAsync(string targetPath, byte[] bytes, CancellationToken ct)
    {
        var dir = Path.GetDirectoryName(targetPath)!;
        Directory.CreateDirectory(dir);
        var temp = Path.Combine(dir, $".{Guid.NewGuid():N}.tmp");
        try
        {
            await File.WriteAllBytesAsync(temp, bytes, ct).ConfigureAwait(false);
            File.Move(temp, targetPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(temp))
            {
                try { File.Delete(temp); } catch { }
            }
        }
    }
}
