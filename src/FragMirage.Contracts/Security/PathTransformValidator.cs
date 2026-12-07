using FragMirage.Contracts.Rules;

namespace FragMirage.Contracts.Security;

/// <summary>
/// Gate 5 — Header/CRLF Injection Defense for <see cref="PathScopedHeaderTransform"/>.
/// Strictly blocks control characters (<c>\r</c>, <c>\n</c>, <c>\0</c>), cookie delimiter injection,
/// forbidden sensitive header overrides, excessive lengths/counts, and mutating HTTP methods
/// (<c>POST</c>, <c>PUT</c>, <c>DELETE</c>, etc.) in community rules.
/// </summary>
public static class PathTransformValidator
{
    public const int MaxAppendUserAgentLength = 128;
    public const int MaxAcceptLanguageLength = 128;
    public const int MaxUpsertCookieKeys = 10;

    private static readonly HashSet<string> AllowedReadOnlyMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "GET",
        "HEAD"
    };

    private static readonly HashSet<string> ForbiddenOverrideHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host",
        "Authorization",
        "Origin",
        "True-Client-IP"
    };

    public static bool IsForbiddenOverrideHeader(string? headerName)
    {
        if (string.IsNullOrWhiteSpace(headerName))
        {
            return true;
        }

        var trimmed = headerName.Trim();
        return ForbiddenOverrideHeaders.Contains(trimmed) ||
               trimmed.StartsWith("X-Forwarded-", StringComparison.OrdinalIgnoreCase);
    }

    public static bool ValidateRule(RuleDocument? rule, out string? violationReason)
    {
        violationReason = null;
        if (rule is null)
        {
            return true;
        }

        var transforms = rule.Connection?.MirageOptions?.PathTransforms;
        if (transforms is null || transforms.Count == 0)
        {
            return true;
        }

        return Validate(transforms, rule.IsCommunityRule, out violationReason);
    }

    public static bool Validate(
        IReadOnlyList<PathScopedHeaderTransform>? transforms,
        bool enforceReadOnlyMethods,
        out string? violationReason)
    {
        violationReason = null;
        if (transforms is null || transforms.Count == 0)
        {
            return true;
        }

        for (var i = 0; i < transforms.Count; i++)
        {
            var pt = transforms[i];
            if (pt is null)
            {
                violationReason = $"PathTransform[{i}] is null.";
                return false;
            }

            if (pt.PathPatterns is null || pt.PathPatterns.Length == 0)
            {
                violationReason = $"PathTransform[{i}] must specify at least one path pattern.";
                return false;
            }

            foreach (var pattern in pt.PathPatterns)
            {
                if (string.IsNullOrWhiteSpace(pattern) || ContainsControlChars(pattern))
                {
                    violationReason = $"PathTransform[{i}] contains an empty or control-character path pattern.";
                    return false;
                }
            }

            var methods = pt.Methods is { Length: > 0 } ? pt.Methods : ["GET", "HEAD"];
            foreach (var method in methods)
            {
                if (string.IsNullOrWhiteSpace(method) || ContainsControlChars(method))
                {
                    violationReason = $"PathTransform[{i}] contains an invalid HTTP method.";
                    return false;
                }

                // Always disallow mutating HTTP methods when stripping/upserting cookies or in community rules
                var hasIdentityMutation = (pt.StripCookieKeys is { Length: > 0 }) || (pt.UpsertCookies is { Count: > 0 });
                if ((enforceReadOnlyMethods || hasIdentityMutation) && !AllowedReadOnlyMethods.Contains(method.Trim()))
                {
                    violationReason = $"[Security][Gate5] PathTransform[{i}] forbids HTTP method '{method}' (only GET/HEAD allowed).";
                    return false;
                }
            }

            if (pt.AppendUserAgent is not null)
            {
                if (pt.AppendUserAgent.Length > MaxAppendUserAgentLength)
                {
                    violationReason = $"[Security][Gate5] AppendUserAgent exceeds {MaxAppendUserAgentLength} characters.";
                    return false;
                }

                if (ContainsControlChars(pt.AppendUserAgent))
                {
                    violationReason = "[Security][Gate5] AppendUserAgent contains forbidden CRLF/Null control characters.";
                    return false;
                }
            }

            if (pt.AcceptLanguageOverride is not null)
            {
                if (pt.AcceptLanguageOverride.Length > MaxAcceptLanguageLength)
                {
                    violationReason = $"[Security][Gate5] AcceptLanguageOverride exceeds {MaxAcceptLanguageLength} characters.";
                    return false;
                }

                if (ContainsControlChars(pt.AcceptLanguageOverride))
                {
                    violationReason = "[Security][Gate5] AcceptLanguageOverride contains forbidden CRLF/Null control characters.";
                    return false;
                }
            }

            if (pt.UpsertCookies is not null)
            {
                if (pt.UpsertCookies.Count > MaxUpsertCookieKeys)
                {
                    violationReason = $"[Security][Gate5] UpsertCookies exceeds maximum of {MaxUpsertCookieKeys} keys.";
                    return false;
                }

                foreach (var (key, val) in pt.UpsertCookies)
                {
                    if (!IsValidCookieKey(key))
                    {
                        violationReason = $"[Security][Gate5] Invalid cookie key '{key}' (contains control char or delimiter).";
                        return false;
                    }

                    if (val is null || val.Contains(';') || ContainsControlChars(val))
                    {
                        violationReason = $"[Security][Gate5] Invalid cookie value for key '{key}' (semicolon or CRLF/Null injection).";
                        return false;
                    }
                }
            }

            if (pt.StripCookieKeys is not null)
            {
                foreach (var key in pt.StripCookieKeys)
                {
                    if (!IsValidCookieKey(key))
                    {
                        violationReason = $"[Security][Gate5] Invalid stripCookieKeys entry '{key}'.";
                        return false;
                    }
                }
            }
        }

        return true;
    }

    private static bool IsValidCookieKey(string? key)
    {
        if (string.IsNullOrEmpty(key))
        {
            return false;
        }

        foreach (var ch in key)
        {
            if (ch is '=' or ';' or ' ' or '\t' or '\r' or '\n' or '\0' || ch < 0x20 || ch == 0x7F)
            {
                return false;
            }
        }

        return true;
    }

    private static bool ContainsControlChars(string value)
    {
        foreach (var ch in value)
        {
            if (ch is '\r' or '\n' or '\0' || ch < 0x20 || ch == 0x7F)
            {
                return true;
            }
        }

        return false;
    }
}
