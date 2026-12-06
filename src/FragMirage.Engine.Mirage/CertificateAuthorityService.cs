using System.Net;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;

namespace FragMirage.Engine.Mirage;

public sealed record CertificateAuthorityOptions
{
    public string CertDirectory { get; init; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "FragMirage",
        "certs");

    public string RootCaCommonName { get; init; } = "FragMirage Local Root CA";
    public int LeafCacheCapacity { get; init; } = 512;
    public TimeSpan LeafValidity { get; init; } = TimeSpan.FromDays(7);
}

/// <summary>
/// Manages per-machine ECDSA P-256 Root CA generation/persistence, Windows Root Store installation,
/// and on-the-fly 7-day leaf certificate issuance backed by a 512-entry thread-safe LRU cache.
/// </summary>
public sealed class CertificateAuthorityService : ICertificateAuthorityService, IDisposable
{
    private const string RootCertFileName = "fragmirage_root_ca.crt";
    private const string RootKeyFileName = "fragmirage_root_ca.key";

    private static readonly Oid ServerAuthOid = new("1.3.6.1.5.5.7.3.1");

    private readonly CertificateAuthorityOptions _options;
    private readonly object _rootLock = new();
    private readonly object _cacheLock = new();
    private readonly Dictionary<string, LinkedListNode<LeafCacheEntry>> _leafCacheMap;
    private readonly LinkedList<LeafCacheEntry> _leafCacheLru = new();

    private X509Certificate2? _rootCaWithKey;
    private ECDsa? _rootKey;
    private bool _disposed;

    public CertificateAuthorityService(CertificateAuthorityOptions? options = null)
    {
        _options = options ?? new CertificateAuthorityOptions();
        _leafCacheMap = new Dictionary<string, LinkedListNode<LeafCacheEntry>>(
            Math.Max(16, _options.LeafCacheCapacity),
            StringComparer.OrdinalIgnoreCase);
    }

    public int CachedLeafCount
    {
        get
        {
            lock (_cacheLock)
            {
                return _leafCacheMap.Count;
            }
        }
    }

    public X509Certificate2 GetOrCreateRootCa()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (_rootCaWithKey is not null)
        {
            return _rootCaWithKey;
        }

        lock (_rootLock)
        {
            if (_rootCaWithKey is not null)
            {
                return _rootCaWithKey;
            }

            Directory.CreateDirectory(_options.CertDirectory);
            TryHardenDirectoryAcl(_options.CertDirectory);

            var certPath = Path.Combine(_options.CertDirectory, RootCertFileName);
            var keyPath = Path.Combine(_options.CertDirectory, RootKeyFileName);

            if (File.Exists(certPath) && File.Exists(keyPath))
            {
                var certPem = File.ReadAllText(certPath);
                var keyPem = File.ReadAllText(keyPath);

                var ecdsa = ECDsa.Create();
                ecdsa.ImportFromPem(keyPem);
                var cert = X509Certificate2.CreateFromPem(certPem, keyPem);

                _rootKey = ecdsa;
                _rootCaWithKey = cert;
                return _rootCaWithKey;
            }

            var newKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var subject = new X500DistinguishedName($"CN={_options.RootCaCommonName}, O=FragMirage");
            var req = new CertificateRequest(subject, newKey, HashAlgorithmName.SHA256);

            req.CertificateExtensions.Add(
                new X509BasicConstraintsExtension(
                    certificateAuthority: true,
                    hasPathLengthConstraint: true,
                    pathLengthConstraint: 0,
                    critical: true));

            req.CertificateExtensions.Add(
                new X509KeyUsageExtension(
                    X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature,
                    critical: true));

            req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, critical: false));

            var now = DateTimeOffset.UtcNow;
            var rootCert = req.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(10));

            File.WriteAllText(certPath, rootCert.ExportCertificatePem());
            File.WriteAllText(keyPath, newKey.ExportPkcs8PrivateKeyPem());

            _rootKey = newKey;
            _rootCaWithKey = rootCert;
            return _rootCaWithKey;
        }
    }

    public string? GetRootCaThumbprint()
    {
        try
        {
            return GetOrCreateRootCa().Thumbprint;
        }
        catch
        {
            return null;
        }
    }

    public bool IsRootCaInstalled()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        var rootCa = GetOrCreateRootCa();
        using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly);
        var matches = store.Certificates.Find(X509FindType.FindByThumbprint, rootCa.Thumbprint, validOnly: false);
        return matches.Count > 0;
    }

    public CertActionResultDto InstallRootCa()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new CertActionResultDto
            {
                Success = false,
                Message = "Automatic LocalMachine Root CA installation is only supported on Windows."
            };
        }

        try
        {
            var rootCa = GetOrCreateRootCa();
            // Import public certificate ONLY into LocalMachine\Root (never expose private key in store)
            using var publicOnlyCert = new X509Certificate2(rootCa.RawData);
            using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadWrite);

            var existing = store.Certificates.Find(X509FindType.FindByThumbprint, rootCa.Thumbprint, validOnly: false);
            if (existing.Count == 0)
            {
                store.Add(publicOnlyCert);
            }

            return new CertActionResultDto
            {
                Success = true,
                Thumbprint = rootCa.Thumbprint,
                Message = "FragMirage Local Root CA installed into LocalMachine\\Root."
            };
        }
        catch (Exception ex)
        {
            return new CertActionResultDto
            {
                Success = false,
                Message = $"Failed to install Root CA: {ex.Message}"
            };
        }
    }

    public CertActionResultDto UninstallRootCa()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new CertActionResultDto
            {
                Success = false,
                Message = "Automatic LocalMachine Root CA uninstallation is only supported on Windows."
            };
        }

        try
        {
            var thumbprint = GetRootCaThumbprint();
            using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadWrite);

            var removed = 0;
            foreach (var cert in store.Certificates)
            {
                if ((!string.IsNullOrEmpty(thumbprint) &&
                     string.Equals(cert.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase)) ||
                    cert.Subject.Contains($"CN={_options.RootCaCommonName}", StringComparison.OrdinalIgnoreCase))
                {
                    store.Remove(cert);
                    removed++;
                }
            }

            return new CertActionResultDto
            {
                Success = true,
                Thumbprint = thumbprint,
                Message = $"Removed {removed} FragMirage Root CA certificate(s) from LocalMachine\\Root."
            };
        }
        catch (Exception ex)
        {
            return new CertActionResultDto
            {
                Success = false,
                Message = $"Failed to uninstall Root CA: {ex.Message}"
            };
        }
    }

    public X509Certificate2 GetOrCreateLeafCertificate(string hostName)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var normalizedHost = string.IsNullOrWhiteSpace(hostName)
            ? "localhost"
            : hostName.Trim().TrimEnd('.').ToLowerInvariant();

        var now = DateTimeOffset.UtcNow;

        lock (_cacheLock)
        {
            if (_leafCacheMap.TryGetValue(normalizedHost, out var node))
            {
                if (node.Value.ExpiresAt > now.AddHours(1))
                {
                    _leafCacheLru.Remove(node);
                    _leafCacheLru.AddFirst(node);
                    return node.Value.Certificate;
                }

                // Expired or expiring soon: evict and re-issue
                _leafCacheLru.Remove(node);
                _leafCacheMap.Remove(normalizedHost);
                node.Value.Certificate.Dispose();
            }
        }

        var issued = IssueLeafCertificate(normalizedHost, now);

        lock (_cacheLock)
        {
            if (_leafCacheMap.TryGetValue(normalizedHost, out var existing))
            {
                issued.Dispose();
                _leafCacheLru.Remove(existing);
                _leafCacheLru.AddFirst(existing);
                return existing.Value.Certificate;
            }

            var capacity = Math.Max(1, _options.LeafCacheCapacity);
            while (_leafCacheMap.Count >= capacity && _leafCacheLru.Last is { } lruNode)
            {
                _leafCacheLru.RemoveLast();
                _leafCacheMap.Remove(lruNode.Value.HostName);
                // Note: keep recently evicted cert alive briefly or dispose if no longer needed
            }

            var entry = new LeafCacheEntry(normalizedHost, issued, now.Add(_options.LeafValidity));
            var newNode = new LinkedListNode<LeafCacheEntry>(entry);
            _leafCacheLru.AddFirst(newNode);
            _leafCacheMap[normalizedHost] = newNode;
            return issued;
        }
    }

    private X509Certificate2 IssueLeafCertificate(string hostName, DateTimeOffset now)
    {
        var rootCa = GetOrCreateRootCa();
        var rootKey = _rootKey ?? throw new InvalidOperationException("Root CA private key is not initialized.");

        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var subject = new X500DistinguishedName($"CN={hostName}");
        var req = new CertificateRequest(subject, leafKey, HashAlgorithmName.SHA256);

        req.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(false, false, 0, critical: true));

        req.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));

        req.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(new OidCollection { ServerAuthOid }, critical: false));

        var sanBuilder = new SubjectAlternativeNameBuilder();
        if (IPAddress.TryParse(hostName, out var ip))
        {
            sanBuilder.AddIpAddress(ip);
        }
        else
        {
            sanBuilder.AddDnsName(hostName);
        }

        req.CertificateExtensions.Add(sanBuilder.Build(critical: false));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, critical: false));

        Span<byte> serial = stackalloc byte[16];
        RandomNumberGenerator.Fill(serial);
        serial[0] &= 0x7F; // Ensure positive ASN.1 integer

        var generator = X509SignatureGenerator.CreateForECDsa(rootKey);
        using var signedPublic = req.Create(
            rootCa.SubjectName,
            generator,
            now.AddMinutes(-5),
            now.Add(_options.LeafValidity),
            serial);

        using var withKey = signedPublic.CopyWithPrivateKey(leafKey);

        // Round-trip via PKCS#12 so Windows SChannel can reliably bind the ECDSA private key
        var pfxBytes = withKey.Export(X509ContentType.Pfx);
        var storageFlags = OperatingSystem.IsWindows()
            ? X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable
            : X509KeyStorageFlags.Exportable;

        return new X509Certificate2(pfxBytes, (string?)null, storageFlags);
    }

    private static void TryHardenDirectoryAcl(string directoryPath)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            var isElevatedOrSystem = identity.IsSystem || principal.IsInRole(WindowsBuiltInRole.Administrator);
            if (!isElevatedOrSystem)
            {
                // Do not strip current user's access when running unprivileged (e.g., unit tests)
                return;
            }

            var dirInfo = new DirectoryInfo(directoryPath);
            var security = dirInfo.GetAccessControl();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

            security.AddAccessRule(new FileSystemAccessRule(
                systemSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            security.AddAccessRule(new FileSystemAccessRule(
                adminsSid,
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));

            dirInfo.SetAccessControl(security);
        }
        catch
        {
            // Best-effort ACL hardening
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;

        lock (_cacheLock)
        {
            foreach (var entry in _leafCacheLru)
            {
                entry.Certificate.Dispose();
            }

            _leafCacheLru.Clear();
            _leafCacheMap.Clear();
        }

        lock (_rootLock)
        {
            _rootCaWithKey?.Dispose();
            _rootCaWithKey = null;
            _rootKey?.Dispose();
            _rootKey = null;
        }
    }

    private sealed record LeafCacheEntry(string HostName, X509Certificate2 Certificate, DateTimeOffset ExpiresAt);
}
