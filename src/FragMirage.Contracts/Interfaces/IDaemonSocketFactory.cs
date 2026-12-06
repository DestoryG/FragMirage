using System.Net;
using System.Net.Security;
using System.Net.Sockets;

namespace FragMirage.Contracts.Interfaces;

/// <summary>
/// Creates outbound Daemon sockets and HTTP handlers that always bind an ephemeral local port
/// and register it in <see cref="ISelfPortRegistry"/> before initiating any network connection.
/// </summary>
public interface IDaemonSocketFactory
{
    Task<Socket> ConnectTcpAsync(
        IPAddress address,
        int port,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);

    Task<Socket> ConnectTcpAsync(
        string host,
        int port,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);

    SocketsHttpHandler CreateHttpHandler(
        TimeSpan? connectTimeout = null,
        RemoteCertificateValidationCallback? certValidationCallback = null,
        string? sniTargetHost = null,
        IPAddress? overrideConnectIp = null);

    HttpClient CreateHttpClient(
        TimeSpan? timeout = null,
        RemoteCertificateValidationCallback? certValidationCallback = null);
}
