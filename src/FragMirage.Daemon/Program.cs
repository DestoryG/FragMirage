using System.IO.Pipes;
using System.Net;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Serialization;
using FragMirage.Daemon.Workshop;
using FragMirage.EdgeOpt;
using FragMirage.Engine.Frag;
using FragMirage.Engine.Mirage;
using FragMirage.Ingress;
using FragMirage.Ingress.Linux;
using FragMirage.Ingress.Windows;
using FragMirage.Rules;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace FragMirage.Daemon;

public static class Program
{
    public const string IpcPipeName = "FragMirage.Ipc";
    public const int DefaultIpcPort = 28440;

    public static async Task<int> Main(string[] args)
    {
        var startedAt = DateTimeOffset.UtcNow;
        var daemonConfig = LoadDaemonConfig(args);
        var builder = WebApplication.CreateBuilder(args);

        if (OperatingSystem.IsWindows())
        {
            builder.Host.UseWindowsService(options =>
            {
                options.ServiceName = "FragMirageDaemon";
            });
        }

        ConfigureKestrelIpc(builder, daemonConfig);
        RegisterDaemonServices(builder.Services, daemonConfig);

        var app = builder.Build();

        // Startup DNS cache flush + initial rule & EdgeOpt pool load
        var dnsFlusher = app.Services.GetService<IDnsCacheFlusher>();
        dnsFlusher?.FlushSystemDnsCache();

        var ruleEngine = app.Services.GetRequiredService<IRuleEngine>();
        await ruleEngine.ReloadAsync().ConfigureAwait(false);

        var edgeOpt = app.Services.GetRequiredService<EdgeOptManager>();
        var userPoolsDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "FragMirage",
            "pools",
            "user");
        edgeOpt.LoadPoolDefinitionsFromDirectory(Path.Combine(AppContext.BaseDirectory, "pools"));
        edgeOpt.LoadPoolDefinitionsFromDirectory(userPoolsDir);

        var workshopManager = app.Services.GetRequiredService<IWorkshopManager>();
        await workshopManager.LoadInstalledPoolsAsync().ConfigureAwait(false);

        edgeOpt.SyncPoolsFromRules(ruleEngine.GetAllRules());
        edgeOpt.StartBackgroundRefresh(TimeSpan.FromMinutes(15));

        app.MapFragMirageIpc(startedAt);

        // Ensure graceful teardown on SIGTERM / ProcessExit / Service Stop
        var orchestrator = app.Services.GetRequiredService<IIngressOrchestrator>();
        app.Lifetime.ApplicationStopping.Register(() =>
        {
            try
            {
                edgeOpt.StopBackgroundRefreshAsync().GetAwaiter().GetResult();
                orchestrator.StopAsync().GetAwaiter().GetResult();
            }
            catch
            {
                // Best-effort shutdown cleanup
            }
        });

        await app.RunAsync().ConfigureAwait(false);
        return 0;
    }

    private static void ConfigureKestrelIpc(WebApplicationBuilder builder, DaemonConfigDto config)
    {
        var ipcPort = config.IpcPort is >= 1024 and <= 65535 ? config.IpcPort : DefaultIpcPort;

        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;

            // Loopback high port (default 28440, user-configurable) — never binds port 80
            kestrel.Listen(IPAddress.Loopback, ipcPort, listenOptions =>
            {
                listenOptions.Protocols = HttpProtocols.Http1AndHttp2;
            });

            if (OperatingSystem.IsWindows())
            {
                kestrel.ListenNamedPipe(config.PipeName, listenOptions =>
                {
                    listenOptions.Protocols = HttpProtocols.Http1AndHttp2;
                });
            }
            else
            {
                var sockPath = "/run/fragmirage/ipc.sock";
                if (File.Exists(sockPath))
                {
                    File.Delete(sockPath);
                }

                kestrel.ListenUnixSocket(sockPath, listenOptions =>
                {
                    listenOptions.Protocols = HttpProtocols.Http1AndHttp2;
                });
            }
        });

        if (OperatingSystem.IsWindows())
        {
            var pipeSecurity = CreateHardenedPipeSecurity();
            builder.WebHost.UseNamedPipes(options =>
            {
                options.CurrentUserOnly = false;
                options.PipeSecurity = pipeSecurity;
            });
        }
    }

    private static DaemonConfigDto LoadDaemonConfig(string[] args)
    {
        var dataRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "FragMirage");
        var configPath = Path.Combine(dataRoot, "daemon-config.json");

        DaemonConfigDto config = new();
        try
        {
            if (File.Exists(configPath))
            {
                var json = File.ReadAllText(configPath);
                config = JsonSerializer.Deserialize(json, FragMirageJsonContext.Default.DaemonConfigDto) ?? new DaemonConfigDto();
            }
            else
            {
                Directory.CreateDirectory(dataRoot);
                var json = JsonSerializer.Serialize(config, FragMirageJsonContext.Default.DaemonConfigDto);
                File.WriteAllText(configPath, json);
            }
        }
        catch
        {
            // Fall back to defaults
        }

        // Allow override via FRAGMIRAGE_IPC_PORT env var or --ipc-port <port> CLI arg
        var envPort = Environment.GetEnvironmentVariable("FRAGMIRAGE_IPC_PORT");
        if (int.TryParse(envPort, out var parsedEnvPort) && parsedEnvPort is >= 1024 and <= 65535)
        {
            config = config with { IpcPort = parsedEnvPort };
        }

        for (var i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], "--ipc-port", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(args[i + 1], out var cliPort) &&
                cliPort is >= 1024 and <= 65535)
            {
                config = config with { IpcPort = cliPort };
            }
        }

        return config;
    }

    [SupportedOSPlatform("windows")]
    public static PipeSecurity CreateHardenedPipeSecurity()
    {
        var security = new PipeSecurity();

        // FullControl for SYSTEM and Administrators
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        // ReadWrite for local Authenticated Users (interactive FragMirage.App desktop client)
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));

        // Explicitly deny remote Network logon SIDs
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Deny));

        return security;
    }

    private static void RegisterDaemonServices(IServiceCollection services, DaemonConfigDto daemonConfig)
    {
        var dataRoot = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "FragMirage");

        var builtinRulesDir = Path.Combine(dataRoot, "rules", "builtin");
        var workshopRulesDir = Path.Combine(dataRoot, "rules", "workshop");
        var userRulesDir = Path.Combine(dataRoot, "rules", "user");

        SeedBuiltinRulesIfEmpty(builtinRulesDir);

        services.AddSingleton<TelemetryHub>();
        services.AddSingleton<ITelemetrySink>(sp => sp.GetRequiredService<TelemetryHub>());

        services.AddSingleton<ISelfPortRegistry, SelfPortRegistry>();
        services.AddSingleton<IFragProbeOverrideRegistry, FragProbeOverrideRegistry>();
        services.AddSingleton<IDaemonSocketFactory, DaemonSocketFactory>();

        services.AddSingleton(new RulesManagerOptions
        {
            BuiltinDirectory = builtinRulesDir,
            WorkshopDirectory = workshopRulesDir,
            UserDirectory = userRulesDir,
            GeositeCacheDirectory = Path.Combine(dataRoot, "cache", "geosite")
        });
        services.AddSingleton(sp => new MetaRulesDatClient(
            new MetaRulesDatClientOptions
            {
                CacheDirectory = Path.Combine(dataRoot, "cache", "geosite")
            },
            sp.GetRequiredService<IDaemonSocketFactory>()));
        services.AddSingleton<RulesManager>();
        services.AddSingleton<IRuleEngine>(sp => sp.GetRequiredService<RulesManager>());
        services.AddSingleton(sp => new RuleSubscriptionUpdater(
            builtinRulesDir,
            sp.GetRequiredService<ISelfPortRegistry>(),
            sp.GetRequiredService<IRuleEngine>()));

        services.AddSingleton<AnycastCidrScanner>();
        services.AddSingleton(sp =>
        {
            var client = new BootstrappedDohClient(
                sp.GetRequiredService<IDaemonSocketFactory>(),
                fragEngine: null, // Uses TlsFragmentingStream's built-in L1 splitter (avoids DI cycle with FragAutoTuner -> EdgeOptManager)
                cloudflareDynamicIpProvider: () =>
                {
                    var edge = sp.GetService<IEdgeOptimizer>();
                    if (edge is null)
                    {
                        return [];
                    }

                    var cfPool = edge.GetAllPools()
                        .FirstOrDefault(p => edge.GetPoolVendor(p.PoolKey) == CdnVendor.Cloudflare);
                    if (cfPool is null)
                    {
                        return [];
                    }

                    var top = edge.GetTopEndpoints(cfPool.PoolKey, 3);
                    var ips = new List<IPAddress>(top.Count);
                    foreach (var ep in top)
                    {
                        if (IPAddress.TryParse(ep.IpAddress, out var ip))
                        {
                            ips.Add(ip);
                        }
                    }

                    return ips;
                });

            if (daemonConfig.CustomDohEndpoints is { Count: > 0 })
            {
                foreach (var custom in daemonConfig.CustomDohEndpoints)
                {
                    try
                    {
                        var pool = string.Equals(custom.Pool, "ecs", StringComparison.OrdinalIgnoreCase)
                            ? DohPoolKind.Ecs
                            : DohPoolKind.Clean;
                        var ips = (custom.BootstrapIps ?? [])
                            .Select(raw => IPAddress.TryParse(raw, out var ip) ? ip : null)
                            .Where(static ip => ip is not null)
                            .Cast<IPAddress>()
                            .ToArray();
                        client.AddCustomEndpoint(pool, custom.Url, ips, custom.Name);
                    }
                    catch
                    {
                        // Ignore malformed custom DoH entry
                    }
                }
            }

            return client;
        });
        services.AddSingleton(sp => new GeoDnsEcsCollector(
            sp.GetRequiredService<IDaemonSocketFactory>(),
            bootstrappedDoh: sp.GetRequiredService<BootstrappedDohClient>()));
        services.AddSingleton(sp => new DohBenchmarkService(sp.GetRequiredService<IDaemonSocketFactory>()));
        services.AddSingleton<IEndpointProber, EndpointProber>();
        services.AddSingleton<EdgeOptManager>();
        services.AddSingleton<IEdgeOptimizer>(sp => sp.GetRequiredService<EdgeOptManager>());

        services.AddSingleton<FragAutoTuner>();
        services.AddSingleton<IFragEngine, FragEngine>();

        services.AddSingleton<ICertificateAuthorityService, CertificateAuthorityService>();
        services.AddSingleton<FakeIpTable>();
        services.AddSingleton<NatSessionTable>();
        services.AddSingleton<INatSessionLookup>(sp => sp.GetRequiredService<NatSessionTable>());
        services.AddSingleton<INatDomainResolver>(sp => sp.GetRequiredService<NatSessionTable>());

        services.AddSingleton<IMirageEngine, MirageEngineHost>();

        if (OperatingSystem.IsWindows())
        {
            services.AddSingleton<ITransparentInterceptor, WinDivertInterceptor>();
            services.AddSingleton<IDnsCacheFlusher, WindowsDnsCacheFlusher>();
        }
        else
        {
            services.AddSingleton<ITransparentInterceptor, LinuxNfqueueInterceptor>();
        }

        services.AddSingleton(sp => new WorkshopClient(
            sp.GetRequiredService<IDaemonSocketFactory>(),
            sp.GetRequiredService<BootstrappedDohClient>()));
        services.AddSingleton(new WorkshopManagerOptions
        {
            WorkshopRootDirectory = Path.Combine(dataRoot, "workshop"),
            WorkshopRulesDirectory = workshopRulesDir,
            ProtectedLocalPoolDirectories =
            [
                Path.Combine(AppContext.BaseDirectory, "pools"),
                Path.Combine(dataRoot, "pools", "user")
            ]
        });
        services.AddSingleton<IWorkshopManager, WorkshopManager>();

        services.AddSingleton<IIngressOrchestrator, IngressOrchestrator>();
    }

    private static void SeedBuiltinRulesIfEmpty(string targetBuiltinDir)
    {
        try
        {
            Directory.CreateDirectory(targetBuiltinDir);

            var bundledDir = Path.Combine(AppContext.BaseDirectory, "rules", "builtin");
            if (!Directory.Exists(bundledDir))
            {
                return;
            }

            foreach (var file in Directory.GetFiles(bundledDir, "rule_*.json"))
            {
                var dest = Path.Combine(targetBuiltinDir, Path.GetFileName(file));
                // Refresh bundled builtin seed rules on startup (user overrides live separately in rules/user/)
                File.Copy(file, dest, overwrite: true);
            }
        }
        catch
        {
            // Best-effort seed copy
        }
    }
}
