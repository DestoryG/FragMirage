using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using FragMirage.Contracts.Interfaces;

namespace FragMirage.Ingress;

/// <summary>
/// Outbound socket and HTTP handler factory that enforces binding an ephemeral local port
/// and registering it in <see cref="ISelfPortRegistry"/> before initiating any TCP connect.
/// </summary>
public sealed class DaemonSocketFactory : IDaemonSocketFactory
{
    private readonly ISelfPortRegistry _selfPortRegistry;
    private readonly TimeSpan _portRegistrationTtl;

    public DaemonSocketFactory(ISelfPortRegistry selfPortRegistry, TimeSpan? portRegistrationTtl = null)
    {
        _selfPortRegistry = selfPortRegistry ?? throw new ArgumentNullException(nameof(selfPortRegistry));
        _portRegistrationTtl = portRegistrationTtl ?? TimeSpan.FromMinutes(3);
    }

    public async Task<Socket> ConnectTcpAsync(
        IPAddress address,
        int port,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(address);

        var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true
        };

        ushort localPort = 0;
        try
        {
            if (OperatingSystem.IsLinux())
            {
                // Apply reserved Linux SO_MARK (0x464d) so nftables/nfqueue rules bypass Daemon's own outbound traffic.
                // On Linux: SOL_SOCKET = 1, SO_MARK = 36.
                try
                {
                    socket.SetRawSocketOption(1, 36, BitConverter.GetBytes(TransparentInterceptorOptions.LinuxOutboundSocketMark));
                }
                catch
                {
                    // Non-privileged Linux test environments may lack CAP_NET_ADMIN; SelfPortRegistry still guards loopback.
                }
            }

            var bindAddress = address.AddressFamily == AddressFamily.InterNetworkV6
                ? IPAddress.IPv6Any
                : IPAddress.Any;

            socket.Bind(new IPEndPoint(bindAddress, 0));

            if (socket.LocalEndPoint is IPEndPoint localEndPoint)
            {
                localPort = (ushort)localEndPoint.Port;
                _selfPortRegistry.RegisterPort(localPort, _portRegistrationTtl);
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            if (timeout > TimeSpan.Zero && timeout != Timeout.InfiniteTimeSpan)
            {
                timeoutCts.CancelAfter(timeout);
            }

            await socket.ConnectAsync(new IPEndPoint(address, port), timeoutCts.Token).ConfigureAwait(false);
            return socket;
        }
        catch
        {
            if (localPort != 0)
            {
                _selfPortRegistry.UnregisterPort(localPort);
            }

            socket.Dispose();
            throw;
        }
    }

    public async Task<Socket> ConnectTcpAsync(
        string host,
        int port,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            throw new ArgumentException("Host must not be empty.", nameof(host));
        }

        if (IPAddress.TryParse(host, out var parsedIp))
        {
            return await ConnectTcpAsync(parsedIp, port, timeout, cancellationToken).ConfigureAwait(false);
        }

        var addresses = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
        if (addresses.Length == 0)
        {
            throw new SocketException((int)SocketError.HostNotFound);
        }

        Exception? lastException = null;
        foreach (var address in addresses)
        {
            try
            {
                return await ConnectTcpAsync(address, port, timeout, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                lastException = ex;
            }
        }

        throw lastException ?? new SocketException((int)SocketError.HostNotFound);
    }

    public SocketsHttpHandler CreateHttpHandler(
        TimeSpan? connectTimeout = null,
        RemoteCertificateValidationCallback? certValidationCallback = null,
        string? sniTargetHost = null,
        IPAddress? overrideConnectIp = null)
    {
        var effectiveConnectTimeout = connectTimeout ?? TimeSpan.FromSeconds(5);

        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectTimeout = effectiveConnectTimeout,
            AllowAutoRedirect = false,
            ConnectCallback = async (context, cancellationToken) =>
            {
                Socket socket;
                if (overrideConnectIp is not null)
                {
                    socket = await ConnectTcpAsync(
                        overrideConnectIp,
                        context.DnsEndPoint.Port,
                        effectiveConnectTimeout,
                        cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    socket = await ConnectTcpAsync(
                        context.DnsEndPoint.Host,
                        context.DnsEndPoint.Port,
                        effectiveConnectTimeout,
                        cancellationToken).ConfigureAwait(false);
                }

                return new NetworkStream(socket, ownsSocket: true);
            }
        };

        if (certValidationCallback is not null || sniTargetHost is not null)
        {
            handler.SslOptions = new SslClientAuthenticationOptions();
            if (certValidationCallback is not null)
            {
                handler.SslOptions.RemoteCertificateValidationCallback = certValidationCallback;
            }

            if (sniTargetHost is not null)
            {
                handler.SslOptions.TargetHost = sniTargetHost;
            }
        }

        return handler;
    }

    public HttpClient CreateHttpClient(
        TimeSpan? timeout = null,
        RemoteCertificateValidationCallback? certValidationCallback = null)
    {
        var handler = CreateHttpHandler(
            connectTimeout: timeout ?? TimeSpan.FromSeconds(5),
            certValidationCallback: certValidationCallback);

        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = timeout ?? TimeSpan.FromSeconds(10)
        };
    }
}
