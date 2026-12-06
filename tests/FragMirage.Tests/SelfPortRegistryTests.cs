using System.Net;
using System.Net.Sockets;
using FragMirage.Ingress;
using Xunit;

namespace FragMirage.Tests;

public sealed class SelfPortRegistryTests
{
    [Fact]
    public void RegisterAndUnregister_BoundaryPorts_WorkInO1()
    {
        var clock = new ManualTimeProvider();
        var registry = new SelfPortRegistry(clock, TimeSpan.FromSeconds(30));

        Assert.False(registry.IsSelfPort(0));
        Assert.False(registry.IsSelfPort(12345));
        Assert.False(registry.IsSelfPort(65535));

        registry.RegisterPort(0);
        registry.RegisterPort(12345);
        registry.RegisterPort(65535);

        Assert.True(registry.IsSelfPort(0));
        Assert.True(registry.IsSelfPort(12345));
        Assert.True(registry.IsSelfPort(65535));

        registry.UnregisterPort(12345);
        Assert.False(registry.IsSelfPort(12345));
        Assert.True(registry.IsSelfPort(65535));
    }

    [Fact]
    public void PortRegistration_ExpiresDeterministicallyAfterTtl()
    {
        var clock = new ManualTimeProvider();
        var registry = new SelfPortRegistry(clock, TimeSpan.FromSeconds(10));

        registry.RegisterPort(40000, TimeSpan.FromSeconds(5));
        Assert.True(registry.IsSelfPort(40000));

        clock.Advance(TimeSpan.FromSeconds(4));
        Assert.True(registry.IsSelfPort(40000));

        clock.Advance(TimeSpan.FromSeconds(2));
        Assert.False(registry.IsSelfPort(40000));
    }

    [Fact]
    public async Task ConcurrentRegistrations_RemainConsistent()
    {
        var registry = new SelfPortRegistry();
        var tasks = Enumerable.Range(10000, 200).Select(port => Task.Run(() =>
        {
            var p = (ushort)port;
            registry.RegisterPort(p, TimeSpan.FromSeconds(60));
            Assert.True(registry.IsSelfPort(p));
        }));

        await Task.WhenAll(tasks);

        for (ushort p = 10000; p < 10200; p++)
        {
            Assert.True(registry.IsSelfPort(p));
        }
    }

    [Fact]
    public async Task DaemonSocketFactory_BindsAndRegistersLocalPort_BeforeConnecting()
    {
        var registry = new SelfPortRegistry();
        var factory = new DaemonSocketFactory(registry);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var listenPort = ((IPEndPoint)listener.LocalEndpoint).Port;

        var acceptTask = listener.AcceptSocketAsync();
        using var clientSocket = await factory.ConnectTcpAsync(IPAddress.Loopback, listenPort, TimeSpan.FromSeconds(3));
        using var serverSocket = await acceptTask;

        var localEndPoint = Assert.IsType<IPEndPoint>(clientSocket.LocalEndPoint);
        Assert.True(registry.IsSelfPort((ushort)localEndPoint.Port));
    }

    internal sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _utcNow = DateTimeOffset.Parse("2026-12-05T00:00:00Z");
        private long _timestamp = 1_000_000;

        public override long TimestampFrequency => 10_000_000; // 100ns ticks

        public override long GetTimestamp() => Interlocked.Read(ref _timestamp);

        public override DateTimeOffset GetUtcNow() => _utcNow;

        public void Advance(TimeSpan delta)
        {
            _utcNow = _utcNow.Add(delta);
            Interlocked.Add(ref _timestamp, delta.Ticks);
        }
    }
}
