using System.Net;
using System.Security.Cryptography.X509Certificates;
using FragMirage.Contracts.Interfaces;
using Microsoft.AspNetCore.Connections;

namespace FragMirage.Engine.Mirage;

/// <summary>
/// Kestrel ServerCertificateSelector that issues leaf certificates from the TLS ClientHello SNI,
/// falling back to NAT-correlated original domain when SNI is absent.
/// </summary>
public sealed class DynamicLeafCertificateSelector
{
    private readonly ICertificateAuthorityService _caService;
    private readonly INatDomainResolver? _natDomainResolver;

    public DynamicLeafCertificateSelector(
        ICertificateAuthorityService caService,
        INatDomainResolver? natDomainResolver = null)
    {
        _caService = caService ?? throw new ArgumentNullException(nameof(caService));
        _natDomainResolver = natDomainResolver;
    }

    public X509Certificate2 SelectCertificate(ConnectionContext? connectionContext, string? hostName)
    {
        var effectiveHost = ResolveEffectiveHost(connectionContext, hostName);
        return _caService.GetOrCreateLeafCertificate(effectiveHost);
    }

    public string ResolveEffectiveHost(ConnectionContext? connectionContext, string? hostName)
    {
        if (!string.IsNullOrWhiteSpace(hostName))
        {
            return hostName.Trim().TrimEnd('.');
        }

        if (connectionContext?.RemoteEndPoint is IPEndPoint remoteEp &&
            _natDomainResolver is not null &&
            _natDomainResolver.TryResolveDomain(remoteEp, out var natDomain) &&
            !string.IsNullOrWhiteSpace(natDomain))
        {
            return natDomain.Trim().TrimEnd('.');
        }

        return "localhost";
    }
}
