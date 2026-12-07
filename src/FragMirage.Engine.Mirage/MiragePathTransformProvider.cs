using System.Text;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Security;
using Yarp.ReverseProxy.Transforms;
using Yarp.ReverseProxy.Transforms.Builder;

namespace FragMirage.Engine.Mirage;

/// <summary>
/// Zero-side-effect YARP <see cref="ITransformProvider"/> implementing path-scoped upstream header
/// transformations (<see cref="PathScopedHeaderTransform"/>):
/// - Mounts ONLY on routes whose rule declares non-empty <c>PathTransforms</c> (zero overhead otherwise).
/// - Uses an O(N) non-backtracking wildcard glob matcher (no per-request Regex compilation).
/// - Mutates ONLY the upstream <see cref="HttpRequestMessage"/> headers (User-Agent append, lossless
///   Cookie strip/upsert, Accept-Language override) and NEVER emits or alters downstream <c>Set-Cookie</c> headers.
/// </summary>
public sealed class MiragePathTransformProvider : ITransformProvider
{
    private readonly IRuleEngine _ruleEngine;

    public MiragePathTransformProvider(IRuleEngine ruleEngine)
    {
        _ruleEngine = ruleEngine ?? throw new ArgumentNullException(nameof(ruleEngine));
    }

    public void ValidateRoute(TransformRouteValidationContext context)
    {
        // Route-level validation handled by PathTransformValidator (Gate 5)
    }

    public void ValidateCluster(TransformClusterValidationContext context)
    {
        // Cluster-level validation handled by CdnVendorTrustBaseline (Gate 3)
    }

    public void Apply(TransformBuilderContext context)
    {
        var clusterId = context.Route.ClusterId;
        if (string.IsNullOrWhiteSpace(clusterId))
        {
            return;
        }

        var rule = _ruleEngine.GetRuleById(clusterId);
        var transforms = rule?.Connection?.MirageOptions?.PathTransforms;
        if (rule is null || transforms is null || transforms.Count == 0)
        {
            return;
        }

        // Gate 5 double-check before mounting into YARP pipeline
        if (!PathTransformValidator.ValidateRule(rule, out _))
        {
            return;
        }

        var compiled = CompileTransforms(transforms);
        if (compiled.Length == 0)
        {
            return;
        }

        context.AddRequestTransform(transformContext =>
        {
            var method = transformContext.HttpContext.Request.Method;
            var path = transformContext.HttpContext.Request.Path.Value ?? "/";
            ApplyCompiled(transformContext.ProxyRequest, method, path, compiled);
            return ValueTask.CompletedTask;
        });
    }

    /// <summary>
    /// Pure helper for applying <paramref name="transforms"/> directly to an upstream <see cref="HttpRequestMessage"/>.
    /// </summary>
    public static bool ApplyToRequest(
        HttpRequestMessage proxyRequest,
        string method,
        string path,
        IReadOnlyList<PathScopedHeaderTransform> transforms)
    {
        ArgumentNullException.ThrowIfNull(proxyRequest);
        if (transforms is null || transforms.Count == 0)
        {
            return false;
        }

        var compiled = CompileTransforms(transforms);
        return ApplyCompiled(proxyRequest, method, path, compiled);
    }

    /// <summary>
    /// Non-backtracking O(N) case-insensitive wildcard glob matcher supporting <c>*</c>
    /// (e.g. <c>/app/*</c>, <c>*/discussions*</c>, <c>/agecheck/*</c>).
    /// </summary>
    public static bool MatchesGlob(ReadOnlySpan<char> path, ReadOnlySpan<char> pattern)
    {
        if (pattern.IsEmpty)
        {
            return false;
        }

        var pIdx = 0;
        var sIdx = 0;
        var starIdx = -1;
        var matchIdx = 0;

        while (sIdx < path.Length)
        {
            if (pIdx < pattern.Length &&
                (char.ToLowerInvariant(pattern[pIdx]) == char.ToLowerInvariant(path[sIdx])))
            {
                pIdx++;
                sIdx++;
            }
            else if (pIdx < pattern.Length && pattern[pIdx] == '*')
            {
                starIdx = pIdx;
                matchIdx = sIdx;
                pIdx++;
            }
            else if (starIdx != -1)
            {
                pIdx = starIdx + 1;
                matchIdx++;
                sIdx = matchIdx;
            }
            else
            {
                return false;
            }
        }

        while (pIdx < pattern.Length && pattern[pIdx] == '*')
        {
            pIdx++;
        }

        return pIdx == pattern.Length;
    }

    private static CompiledPathTransform[] CompileTransforms(IReadOnlyList<PathScopedHeaderTransform> transforms)
    {
        var list = new List<CompiledPathTransform>(transforms.Count);
        foreach (var pt in transforms)
        {
            if (pt.PathPatterns is null || pt.PathPatterns.Length == 0)
            {
                continue;
            }

            var methods = new HashSet<string>(
                pt.Methods is { Length: > 0 } ? pt.Methods : ["GET", "HEAD"],
                StringComparer.OrdinalIgnoreCase);

            var stripKeys = pt.StripCookieKeys is { Length: > 0 }
                ? new HashSet<string>(pt.StripCookieKeys, StringComparer.OrdinalIgnoreCase)
                : null;

            list.Add(new CompiledPathTransform(
                pt.PathPatterns,
                methods,
                pt.AppendUserAgent,
                pt.UpsertCookies,
                stripKeys,
                pt.AcceptLanguageOverride));
        }

        return list.ToArray();
    }

    private static bool ApplyCompiled(
        HttpRequestMessage proxyRequest,
        string method,
        string path,
        CompiledPathTransform[] compiled)
    {
        var anyMatched = false;
        var pathSpan = string.IsNullOrEmpty(path) ? "/".AsSpan() : path.AsSpan();

        foreach (var item in compiled)
        {
            if (!item.Methods.Contains(method))
            {
                continue;
            }

            var matchedPath = false;
            foreach (var pattern in item.PathPatterns)
            {
                if (MatchesGlob(pathSpan, pattern.AsSpan()))
                {
                    matchedPath = true;
                    break;
                }
            }

            if (!matchedPath)
            {
                continue;
            }

            anyMatched = true;

            // 1. Append User-Agent (idempotent — avoids duplicating suffix if already present)
            if (!string.IsNullOrWhiteSpace(item.AppendUserAgent))
            {
                var currentUa = proxyRequest.Headers.TryGetValues("User-Agent", out var uaVals)
                    ? string.Join(" ", uaVals)
                    : string.Empty;

                if (!currentUa.Contains(item.AppendUserAgent, StringComparison.OrdinalIgnoreCase))
                {
                    var nextUa = string.IsNullOrWhiteSpace(currentUa)
                        ? item.AppendUserAgent
                        : $"{currentUa} {item.AppendUserAgent}";
                    proxyRequest.Headers.Remove("User-Agent");
                    proxyRequest.Headers.TryAddWithoutValidation("User-Agent", nextUa);
                }
            }

            // 2. Lossless upstream Cookie strip + upsert (never touches downstream Set-Cookie)
            if ((item.StripCookieKeys is { Count: > 0 }) || (item.UpsertCookies is { Count: > 0 }))
            {
                RewriteUpstreamCookies(proxyRequest, item.StripCookieKeys, item.UpsertCookies);
            }

            // 3. Optional Accept-Language override
            if (!string.IsNullOrWhiteSpace(item.AcceptLanguageOverride))
            {
                proxyRequest.Headers.Remove("Accept-Language");
                proxyRequest.Headers.TryAddWithoutValidation("Accept-Language", item.AcceptLanguageOverride);
            }
        }

        return anyMatched;
    }

    private static void RewriteUpstreamCookies(
        HttpRequestMessage proxyRequest,
        HashSet<string>? stripKeys,
        Dictionary<string, string>? upsertCookies)
    {
        var orderedKeys = new List<string>();
        var cookieMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        if (proxyRequest.Headers.TryGetValues("Cookie", out var existingHeaders))
        {
            foreach (var header in existingHeaders)
            {
                if (string.IsNullOrWhiteSpace(header))
                {
                    continue;
                }

                var pairs = header.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                foreach (var pair in pairs)
                {
                    var eq = pair.IndexOf('=');
                    if (eq <= 0)
                    {
                        continue;
                    }

                    var key = pair[..eq].Trim();
                    var val = pair[(eq + 1)..].Trim();
                    if (stripKeys is not null && stripKeys.Contains(key))
                    {
                        continue;
                    }

                    if (!cookieMap.ContainsKey(key))
                    {
                        orderedKeys.Add(key);
                    }

                    cookieMap[key] = val;
                }
            }
        }

        if (upsertCookies is not null)
        {
            foreach (var (key, val) in upsertCookies)
            {
                if (!cookieMap.ContainsKey(key))
                {
                    orderedKeys.Add(key);
                }

                cookieMap[key] = val;
            }
        }

        proxyRequest.Headers.Remove("Cookie");
        if (orderedKeys.Count > 0)
        {
            var sb = new StringBuilder(orderedKeys.Count * 24);
            for (var i = 0; i < orderedKeys.Count; i++)
            {
                if (i > 0)
                {
                    sb.Append("; ");
                }

                var k = orderedKeys[i];
                sb.Append(k).Append('=').Append(cookieMap[k]);
            }

            proxyRequest.Headers.TryAddWithoutValidation("Cookie", sb.ToString());
        }
    }

    private sealed record CompiledPathTransform(
        string[] PathPatterns,
        HashSet<string> Methods,
        string? AppendUserAgent,
        Dictionary<string, string>? UpsertCookies,
        HashSet<string>? StripCookieKeys,
        string? AcceptLanguageOverride);
}
