using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Security;

namespace FragMirage.Engine.Mirage;

/// <summary>
/// Validates upstream server certificates during Mirage TLS handshakes, enforcing:
/// - Gate 1: Mandatory WebPKI X509Chain verification for community rules + explicit Self-CA thumbprint blacklist.
/// - Gate 2: Enum-locked <see cref="UpstreamCertPolicy"/> (<c>StrictTargetDomain</c> or <c>VendorSharedEdgeCert</c>).
/// </summary>
public static class UpstreamCertificateValidator
{
    public static bool Validate(
        X509Certificate? certificate,
        X509Chain? chain,
        SslPolicyErrors sslPolicyErrors,
        MirageOptions mirageOptions,
        IReadOnlyList<string> fallbackAllowedDomains,
        X509Certificate2? additionalTrustedRoot = null,
        string? blacklistedLocalRootThumbprint = null,
        bool isCommunityRule = false,
        CdnVendor poolVendor = CdnVendor.None,
        string? targetHost = null)
    {
        ArgumentNullException.ThrowIfNull(mirageOptions);

        // Gate 1: Community rules can NEVER bypass upstream WebPKI certificate validation
        if (!isCommunityRule && !mirageOptions.VerifyUpstreamCert)
        {
            return true;
        }

        if (certificate is null)
        {
            return false;
        }

        var cert2 = certificate as X509Certificate2 ?? new X509Certificate2(certificate);
        var ownsCert2 = !ReferenceEquals(cert2, certificate);

        try
        {
            // Gate 1: Explicitly reject any certificate chaining to FragMirage Local Root CA (anti-loopback self-trust)
            if (IsSignedByBlacklistedRoot(cert2, chain, blacklistedLocalRootThumbprint))
            {
                return false;
            }

            if (!ValidateChainTrust(cert2, sslPolicyErrors, additionalTrustedRoot, blacklistedLocalRootThumbprint))
            {
                return false;
            }

            // Gate 2: Enum-locked UpstreamCertPolicy
            var certPolicy = mirageOptions.EffectiveCertPolicy;
            if (certPolicy == UpstreamCertPolicy.VendorSharedEdgeCert)
            {
                // VendorSharedEdgeCert is permitted ONLY when sniOverride is empty AND pool declares a supported vendor
                if (!string.IsNullOrEmpty(mirageOptions.SniOverride))
                {
                    return false;
                }

                if (CdnVendorTrustBaseline.GetVendorSharedCertPatterns(poolVendor).Count == 0)
                {
                    return false;
                }

                var sharedCertNames = ExtractCertificateDnsNames(cert2);
                if (sharedCertNames.Count == 0)
                {
                    return false;
                }

                foreach (var certName in sharedCertNames)
                {
                    // Multi-level vendor shared edge suffix match (e.g. *.a.ssl.fastly.net, *.global.ssl.fastly.net, default.ssl.fastly.net)
                    if (CdnVendorTrustBaseline.IsVendorSharedCertNameAllowed(poolVendor, certName))
                    {
                        return true;
                    }

                    if (!string.IsNullOrWhiteSpace(targetHost) &&
                        MatchesDomainPattern(certName, targetHost.Trim().TrimEnd('.')))
                    {
                        return true;
                    }
                }

                return false;
            }

            IReadOnlyList<string> allowedDomains;
            if (isCommunityRule)
            {
                // Gate 2: Community rules in StrictTargetDomain mode ignore free-form AllowedCertDomains
                allowedDomains = !string.IsNullOrWhiteSpace(targetHost)
                    ? [targetHost.Trim().TrimEnd('.')]
                    : fallbackAllowedDomains;
            }
            else
            {
                allowedDomains = mirageOptions.AllowedCertDomains.Count > 0
                    ? mirageOptions.AllowedCertDomains
                    : fallbackAllowedDomains;
            }

            if (allowedDomains.Count == 0)
            {
                return sslPolicyErrors == SslPolicyErrors.None;
            }

            var certNames = ExtractCertificateDnsNames(cert2);
            if (certNames.Count == 0)
            {
                return false;
            }

            foreach (var certName in certNames)
            {
                foreach (var allowed in allowedDomains)
                {
                    if (MatchesDomainPattern(certName, allowed))
                    {
                        return true;
                    }
                }
            }

            return false;
        }
        finally
        {
            if (ownsCert2)
            {
                cert2.Dispose();
            }
        }
    }

    public static bool IsSignedByBlacklistedRoot(
        X509Certificate2 leafCert,
        X509Chain? chain,
        string? blacklistedThumbprint)
    {
        if (string.IsNullOrWhiteSpace(blacklistedThumbprint))
        {
            return false;
        }

        var normalized = blacklistedThumbprint.Trim();
        if (string.Equals(leafCert.Thumbprint, normalized, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (chain is not null)
        {
            foreach (var element in chain.ChainElements)
            {
                if (string.Equals(element.Certificate.Thumbprint, normalized, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public static IReadOnlyList<string> ExtractCertificateDnsNames(X509Certificate2 certificate)
    {
        var names = new List<string>();

        foreach (var ext in certificate.Extensions)
        {
            if (ext is X509SubjectAlternativeNameExtension sanExt)
            {
                foreach (var dnsName in sanExt.EnumerateDnsNames())
                {
                    if (!string.IsNullOrWhiteSpace(dnsName))
                    {
                        names.Add(dnsName.Trim().TrimEnd('.'));
                    }
                }
            }
        }

        if (names.Count == 0)
        {
            var cn = certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
            if (!string.IsNullOrWhiteSpace(cn))
            {
                names.Add(cn.Trim().TrimEnd('.'));
            }
        }

        return names;
    }

    public static bool MatchesDomainPattern(string certName, string allowedPattern)
    {
        if (string.IsNullOrWhiteSpace(certName) || string.IsNullOrWhiteSpace(allowedPattern))
        {
            return false;
        }

        var certSpan = certName.AsSpan().Trim().TrimEnd('.');
        var allowedSpan = allowedPattern.AsSpan().Trim().TrimEnd('.');

        if (certSpan.Equals(allowedSpan, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        // Case 1: Certificate SAN is a wildcard (*.example.com) and allowedPattern is a concrete host (sub.example.com)
        if (certSpan.StartsWith("*.") && !allowedSpan.StartsWith("*."))
        {
            return MatchesSingleLabelWildcard(certSpan[2..], allowedSpan);
        }

        // Case 2: AllowedPattern is a wildcard (*.example.com) and certificate SAN is a concrete host (sub.example.com)
        if (allowedSpan.StartsWith("*.") && !certSpan.StartsWith("*."))
        {
            return MatchesSingleLabelWildcard(allowedSpan[2..], certSpan);
        }

        return false;
    }

    private static bool MatchesSingleLabelWildcard(ReadOnlySpan<char> wildcardBase, ReadOnlySpan<char> host)
    {
        if (wildcardBase.IsEmpty || host.Length <= wildcardBase.Length + 1)
        {
            return false;
        }

        // Host must end with ".{wildcardBase}" and have exactly one label before that dot (RFC 6125)
        var dotPos = host.Length - wildcardBase.Length - 1;
        if (host[dotPos] != '.')
        {
            return false;
        }

        if (!host[(dotPos + 1)..].Equals(wildcardBase, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var prefixLabel = host[..dotPos];
        return !prefixLabel.IsEmpty && prefixLabel.IndexOf('.') < 0;
    }

    private static bool ValidateChainTrust(
        X509Certificate2 cert2,
        SslPolicyErrors sslPolicyErrors,
        X509Certificate2? additionalTrustedRoot,
        string? blacklistedLocalRootThumbprint)
    {
        if (additionalTrustedRoot is not null)
        {
            using var customChain = new X509Chain();
            customChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            customChain.ChainPolicy.CustomTrustStore.Add(additionalTrustedRoot);
            customChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            customChain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
            if (!customChain.Build(cert2))
            {
                return false;
            }

            return !IsSignedByBlacklistedRoot(cert2, customChain, blacklistedLocalRootThumbprint);
        }

        // Ignore RemoteCertificateNameMismatch because SniOverride intentionally alters TargetHost;
        // SAN matching is strictly verified against UpstreamCertPolicy / original domains afterward.
        var nonNameErrors = sslPolicyErrors & ~SslPolicyErrors.RemoteCertificateNameMismatch;
        return nonNameErrors == SslPolicyErrors.None;
    }
}
