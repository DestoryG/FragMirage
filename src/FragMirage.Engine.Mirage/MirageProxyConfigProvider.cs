using FragMirage.Contracts.Rules;
using Microsoft.Extensions.Primitives;
using Yarp.ReverseProxy.Configuration;

namespace FragMirage.Engine.Mirage;

/// <summary>
/// Dynamic in-memory YARP IProxyConfigProvider that compiles Mirage-enabled RuleDocuments into
/// YARP routes and clusters and triggers zero-downtime hot reload on rule snapshot updates.
/// </summary>
public sealed class MirageProxyConfigProvider : IProxyConfigProvider, IDisposable
{
    private volatile MirageProxyConfig _current = new([], []);

    public IProxyConfig GetConfig() => _current;

    public void UpdateFromRules(IReadOnlyList<RuleDocument> rules, int defaultUpstreamPort = 443)
    {
        ArgumentNullException.ThrowIfNull(rules);

        var routes = new List<RouteConfig>();
        var clusters = new List<ClusterConfig>();

        foreach (var rule in rules)
        {
            if (!rule.Enabled ||
                rule.Match.Domains.Count == 0 ||
                string.IsNullOrWhiteSpace(rule.Id))
            {
                continue;
            }

            // Include both Mirage proxy rules and Frag rules so Frag->Mirage fallback works
            // seamlessly in Hosts, LocalProxy, and WinDivert fallback paths.
            var isMirageProxy = rule.Connection?.Engine == ConnectionEngine.Mirage &&
                                (rule.Connection.MirageOptions?.Action ?? MirageAction.Proxy) == MirageAction.Proxy;
            var isFragFallback = rule.Connection?.Engine == ConnectionEngine.Frag;
            if (!isMirageProxy && !isFragFallback)
            {
                continue;
            }

            var hosts = rule.Match.Domains
                .Where(static d => !string.IsNullOrWhiteSpace(d))
                .Select(static d => d.Trim().TrimEnd('.'))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();

            if (hosts.Length == 0)
            {
                continue;
            }

            var primaryHost = SelectPrimaryHost(hosts, rule.IpOptimization.ProbeCname);
            // Use http:// as YARP's internal transport scheme so MirageForwarderHttpClientFactory.ConnectCallback
            // owns the upstream SslStream handshake and can enforce true SNI override (including empty SNI).
            var destinationAddress = $"http://{primaryHost}:{defaultUpstreamPort}/";

            routes.Add(new RouteConfig
            {
                RouteId = $"route_{rule.Id}",
                ClusterId = rule.Id,
                Order = -rule.Priority,
                Match = new RouteMatch
                {
                    Hosts = hosts,
                    Path = "{**catch-all}"
                },
                Transforms =
                [
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["RequestHeaderOriginalHost"] = "true"
                    }
                ]
            });

            clusters.Add(new ClusterConfig
            {
                ClusterId = rule.Id,
                Destinations = new Dictionary<string, DestinationConfig>(StringComparer.OrdinalIgnoreCase)
                {
                    ["primary"] = new DestinationConfig
                    {
                        Address = destinationAddress
                    }
                }
            });
        }

        var oldConfig = _current;
        _current = new MirageProxyConfig(routes, clusters);
        oldConfig.SignalChange();
    }

    private static string SelectPrimaryHost(string[] hosts, string? probeCname)
    {
        foreach (var host in hosts)
        {
            if (!host.StartsWith("*.", StringComparison.Ordinal))
            {
                return host;
            }
        }

        if (!string.IsNullOrWhiteSpace(probeCname))
        {
            return probeCname.Trim().TrimEnd('.');
        }

        return hosts[0].TrimStart('*', '.');
    }

    public void Dispose()
    {
        _current.Dispose();
    }

    private sealed class MirageProxyConfig(
        IReadOnlyList<RouteConfig> routes,
        IReadOnlyList<ClusterConfig> clusters) : IProxyConfig, IDisposable
    {
        private readonly CancellationTokenSource _cts = new();

        public IReadOnlyList<RouteConfig> Routes { get; } = routes;
        public IReadOnlyList<ClusterConfig> Clusters { get; } = clusters;
        public IChangeToken ChangeToken => new CancellationChangeToken(_cts.Token);

        public void SignalChange()
        {
            try
            {
                _cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
                // Already disposed
            }
        }

        public void Dispose() => _cts.Dispose();
    }
}
