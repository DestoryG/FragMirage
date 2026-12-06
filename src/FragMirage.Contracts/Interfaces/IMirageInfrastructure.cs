using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using FragMirage.Contracts.Ipc;

namespace FragMirage.Contracts.Interfaces;

public interface ICertificateAuthorityService
{
    bool IsRootCaInstalled();
    string? GetRootCaThumbprint();
    CertActionResultDto InstallRootCa();
    CertActionResultDto UninstallRootCa();
    X509Certificate2 GetOrCreateRootCa();
    X509Certificate2 GetOrCreateLeafCertificate(string hostName);
}

public interface INatDomainResolver
{
    bool TryResolveDomain(IPEndPoint remoteEndPoint, [NotNullWhen(true)] out string? domain);
}

public readonly record struct NatSessionMetadata(string Domain, string? RuleId);

/// <summary>
/// Unified transparent NAT metadata lookup for Mirage (Kestrel leaf cert selection & YARP routing):
/// - Windows (WinDivert): maps client source port -> (Domain, RuleId).
/// - Linux (nftables/nfqueue): maps SO_ORIGINAL_DST FakeIP -> (Domain, RuleId).
/// </summary>
public interface INatSessionLookup : INatDomainResolver
{
    bool TryLookupByClientPort(ushort clientSourcePort, out NatSessionMetadata metadata);
    bool TryLookupByOriginalDestination(IPAddress originalDestIp, out NatSessionMetadata metadata);
}
