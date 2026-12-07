using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;

namespace FragMirage.Ingress.Windows;

/// <summary>
/// Full WinDivert 2.2 transparent packet interceptor implementing:
/// 1. O(1) SelfPortRegistry loopback-storm prevention.
/// 2. Scoped FakeIP (198.18.0.0/15) companion UDP/53 DNS responder.
/// 3. Stateful bidirectional NAT for Mirage (127.24.0.1:28443) and Frag (EdgeOpt best IP) flows.
/// 4. Inbound SYN-ACK TTL hop estimation for L4 AutoTtl.
/// 5. Direct SNI fallback inspection for non-FakeIP public TCP/443 connections.
/// 6. QUIC UDP/443 policy enforcement (pass / reject_icmp / frag_initial).
/// </summary>
public sealed class WinDivertInterceptor : ITransparentInterceptor, IDisposable
{
    private const int MaxPacketSize = 65535;
    private const byte IpProtoTcp = 6;
    private const byte IpProtoUdp = 17;

    private readonly ISelfPortRegistry _selfPortRegistry;
    private readonly IRuleEngine _ruleEngine;
    private readonly IEdgeOptimizer _edgeOptimizer;
    private readonly IFragEngine _fragEngine;
    private readonly FakeIpTable _fakeIpTable;
    private readonly NatSessionTable _natTable;
    private readonly ITelemetrySink? _telemetrySink;
    private readonly IFragProbeOverrideRegistry? _probeOverrides;

    private nint _handle = WinDivertNative.InvalidHandleValue;
    private CancellationTokenSource? _cts;
    private Task[]? _workerTasks;
    private uint _mirageBindIpHostOrder;
    private ushort _mirageBindPort;
    private ushort _mirageHttp80BindPort;
    private bool _enableScopedFakeIp;

    public WinDivertInterceptor(
        ISelfPortRegistry selfPortRegistry,
        IRuleEngine ruleEngine,
        IEdgeOptimizer edgeOptimizer,
        IFragEngine fragEngine,
        FakeIpTable? fakeIpTable = null,
        NatSessionTable? natTable = null,
        ITelemetrySink? telemetrySink = null,
        IFragProbeOverrideRegistry? probeOverrides = null)
    {
        _selfPortRegistry = selfPortRegistry ?? throw new ArgumentNullException(nameof(selfPortRegistry));
        _ruleEngine = ruleEngine ?? throw new ArgumentNullException(nameof(ruleEngine));
        _edgeOptimizer = edgeOptimizer ?? throw new ArgumentNullException(nameof(edgeOptimizer));
        _fragEngine = fragEngine ?? throw new ArgumentNullException(nameof(fragEngine));
        _fakeIpTable = fakeIpTable ?? new FakeIpTable();
        _natTable = natTable ?? new NatSessionTable();
        _telemetrySink = telemetrySink;
        _probeOverrides = probeOverrides;
    }

    public string PlatformName => "Windows (WinDivert 2.2)";
    public bool IsSupported => OperatingSystem.IsWindows();
    public bool IsRunning => _handle != WinDivertNative.InvalidHandleValue && _cts is { IsCancellationRequested: false };
    public FakeIpTable FakeIpTable => _fakeIpTable;
    public NatSessionTable NatSessionTable => _natTable;

    public Task StartAsync(TransparentInterceptorOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("WinDivert is only supported on Windows.");
        }

        if (IsRunning)
        {
            return Task.CompletedTask;
        }

        _mirageBindIpHostOrder = FakeIpTable.ToHostOrderUInt32(options.MirageBindAddress);
        _mirageBindPort = (ushort)options.MirageBindPort;
        _mirageHttp80BindPort = (ushort)options.MirageHttp80BindPort;
        _enableScopedFakeIp = options.EnableScopedFakeIp;

        // Note: In WinDivert 2.2, loopback packets are always reported as outbound (Loopback=1, Outbound=1),
        // so replies from local Mirage listeners (28443 / 28080) must be matched under outbound.
        // Also capture ALL outbound TCP targeting Scoped FakeIP (198.18.0.0/15, including dynamic non-443 ports
        // such as *.hath.network:8443 or :28500) and inbound TCP for reverse NAT on any port.
        var filter =
            $"(outbound and (udp.DstPort == 53 or udp.DstPort == 443 or tcp.DstPort == 443 or tcp.DstPort == 80 or (ip.DstAddr >= 198.18.0.0 and ip.DstAddr <= 198.19.255.255 and tcp) or tcp.SrcPort == {_mirageBindPort} or tcp.SrcPort == {_mirageHttp80BindPort})) or " +
            "(inbound and tcp)";

        var handle = WinDivertNative.WinDivertOpen(filter, WinDivertLayer.Network, priority: 0, WinDivertOpenFlags.None);
        if (handle == WinDivertNative.InvalidHandleValue || handle == 0)
        {
            var err = Marshal.GetLastWin32Error();
            throw new InvalidOperationException($"WinDivertOpen failed with Win32 error {err}. Ensure Administrator privileges and WinDivert.dll/WinDivert64.sys are present.");
        }

        _handle = handle;
        _cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

        var workerCount = Math.Clamp(options.WorkerThreadCount, 1, 8);
        _workerTasks = new Task[workerCount];
        for (var i = 0; i < workerCount; i++)
        {
            _workerTasks[i] = Task.Factory.StartNew(
                () => WorkerLoop(_cts.Token),
                _cts.Token,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default);
        }

        return Task.CompletedTask;
    }

    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        if (_handle == WinDivertNative.InvalidHandleValue)
        {
            return;
        }

        var handle = _handle;
        _handle = WinDivertNative.InvalidHandleValue;

        if (_cts is not null)
        {
            await _cts.CancelAsync().ConfigureAwait(false);
        }

        WinDivertNative.WinDivertShutdown(handle, WinDivertShutdownHow.Both);

        if (_workerTasks is not null)
        {
            try
            {
                await Task.WhenAll(_workerTasks).ConfigureAwait(false);
            }
            catch
            {
                // Expected on shutdown
            }
        }

        WinDivertNative.WinDivertClose(handle);
        _cts?.Dispose();
        _cts = null;
        _workerTasks = null;
        _natTable.Clear();
    }

    private unsafe void WorkerLoop(CancellationToken ct)
    {
        // Pre-allocate per-worker pinned buffers (zero per-packet heap allocations on hot path)
        var recvBuf = GC.AllocateArray<byte>(MaxPacketSize, pinned: true);
        var outBuf0 = GC.AllocateArray<byte>(MaxPacketSize, pinned: true);
        var outBuf1 = GC.AllocateArray<byte>(MaxPacketSize, pinned: true);
        var outBuf2 = GC.AllocateArray<byte>(MaxPacketSize, pinned: true);

        fixed (byte* pRecv = recvBuf)
        fixed (byte* pOut0 = outBuf0)
        fixed (byte* pOut1 = outBuf1)
        fixed (byte* pOut2 = outBuf2)
        {
            var addr = default(WinDivertAddress);
            var addrSize = (uint)Marshal.SizeOf<WinDivertAddress>();

            while (!ct.IsCancellationRequested)
            {
                var currentAddrLen = addrSize;
                if (!WinDivertNative.WinDivertRecvEx(
                        _handle,
                        pRecv,
                        MaxPacketSize,
                        out var recvLen,
                        0,
                        &addr,
                        ref currentAddrLen,
                        0))
                {
                    if (ct.IsCancellationRequested)
                    {
                        break;
                    }

                    continue;
                }

                if (recvLen < 20)
                {
                    SendRaw(pRecv, recvLen, ref addr);
                    continue;
                }

                var packet = new Span<byte>(pRecv, (int)recvLen);
                var buf0 = new Span<byte>(pOut0, MaxPacketSize);
                var buf1 = new Span<byte>(pOut1, MaxPacketSize);
                var buf2 = new Span<byte>(pOut2, MaxPacketSize);

                ProcessPacket(packet, ref addr, buf0, buf1, buf2);
            }
        }
    }

    private void ProcessPacket(
        Span<byte> packet,
        ref WinDivertAddress addr,
        Span<byte> out0,
        Span<byte> out1,
        Span<byte> out2)
    {
        var ipVersion = (byte)(packet[0] >> 4);
        if (ipVersion != 4 && ipVersion != 6)
        {
            SendSpan(packet, ref addr);
            return;
        }

        var ipHeaderLen = ipVersion == 4 ? (packet[0] & 0x0F) * 4 : 40;
        if (ipHeaderLen < 20 || ipHeaderLen + 8 > packet.Length)
        {
            SendSpan(packet, ref addr);
            return;
        }

        var protocol = ipVersion == 4 ? packet[9] : packet[6];
        var srcPort = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(ipHeaderLen, 2));
        var dstPort = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(ipHeaderLen + 2, 2));

        // 1. MANDATORY FIRST STEP: O(1) SelfPortRegistry check to prevent loopback storms
        if (addr.Outbound && (protocol == IpProtoTcp || protocol == IpProtoUdp) && _selfPortRegistry.IsSelfPort(srcPort))
        {
            // Explicit FragAutoTuner probe sockets on TCP/443: apply requested L2–L4 FragOptions directly
            // to the ClientHello (still bypassing FakeIP/NAT/Mirage so zero loopback storm is possible).
            if (protocol == IpProtoTcp && dstPort == 443 &&
                _probeOverrides is not null &&
                _probeOverrides.TryGet(srcPort, out var probeOptions) &&
                TryHandleAutoTuneProbeClientHello(packet, ipHeaderLen, probeOptions, ref addr, out0, out1, out2))
            {
                return;
            }

            SendSpan(packet, ref addr);
            return;
        }

        // 1.5. Loopback TCP replies from local Mirage listener (28443 / 28080) -> Reverse NAT back to client as inbound
        if (addr.Outbound && addr.Loopback && ipVersion == 4 && protocol == IpProtoTcp &&
            (srcPort == _mirageBindPort || srcPort == _mirageHttp80BindPort))
        {
            var serverIp = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(12, 4));
            if (_natTable.TryGetInboundMatch(serverIp, srcPort, dstPort, out var mirageSession))
            {
                BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(12, 4), mirageSession.OriginalFakeIp);
                BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(16, 4), mirageSession.ClientIp);
                BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(ipHeaderLen, 2), mirageSession.OriginalDstPort);

                var inboundAddr = addr;
                inboundAddr.Outbound = false;
                inboundAddr.Loopback = false;
                inboundAddr.NetworkIfIdx = mirageSession.OriginalIfIdx;
                inboundAddr.NetworkSubIfIdx = mirageSession.OriginalSubIfIdx;
                WinDivertNative.CalcChecksums(packet, ref inboundAddr);
                SendSpan(packet, ref inboundAddr);
                return;
            }
        }

        // 2. Outbound UDP 53: Scoped FakeIP DNS Responder (IPv4 & IPv6)
        if (addr.Outbound && protocol == IpProtoUdp && dstPort == 53 && _enableScopedFakeIp)
        {
            if (TryHandleOutboundDns(packet, ipVersion, ipHeaderLen, ref addr, out0))
            {
                return;
            }

            SendSpan(packet, ref addr);
            return;
        }

        // 3. Outbound UDP 443: QUIC Policy Control
        if (addr.Outbound && protocol == IpProtoUdp && dstPort == 443)
        {
            if (TryHandleOutboundQuic(packet, ipVersion, ref addr, out0))
            {
                return;
            }

            SendSpan(packet, ref addr);
            return;
        }

        // 4. Outbound TCP: FakeIP Primary Path (ANY TCP port, preserving non-443 ports like :8443/:28500) & Direct SNI Fallback (443)
        if (addr.Outbound && protocol == IpProtoTcp)
        {
            if (ipVersion == 4 && TryHandleOutboundFakeIpTcp(packet, ipHeaderLen, srcPort, dstPort, ref addr, out0, out1, out2))
            {
                return;
            }

            if (dstPort == 443 && TryHandleDirectSniFallback(packet, ipHeaderLen, ref addr, out0, out1, out2))
            {
                return;
            }

            SendSpan(packet, ref addr);
            return;
        }

        // 5. Inbound TCP from Mirage or NAT'd EdgeOpt IP: Reverse NAT + SYN-ACK TTL Capture
        if (!addr.Outbound && ipVersion == 4 && protocol == IpProtoTcp)
        {
            var serverIp = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(12, 4));
            if (_natTable.TryGetInboundMatch(serverIp, srcPort, dstPort, out var session))
            {
                var tcpFlags = packet[ipHeaderLen + 13];
                if ((tcpFlags & 0x12) == 0x12) // SYN + ACK
                {
                    session.ObservedInboundTtl = packet[8];
                }

                // Rewrite SrcIP -> OriginalFakeIp, SrcPort -> 443
                BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(12, 4), session.OriginalFakeIp);
                BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(ipHeaderLen, 2), session.OriginalDstPort);
                WinDivertNative.CalcChecksums(packet, ref addr);
                SendSpan(packet, ref addr);
                return;
            }
        }

        SendSpan(packet, ref addr);
    }

    private bool TryHandleOutboundDns(
        Span<byte> packet,
        byte ipVersion,
        int ipHeaderLen,
        ref WinDivertAddress addr,
        Span<byte> outBuf)
    {
        var dnsOffset = ipHeaderLen + 8;
        if (dnsOffset >= packet.Length)
        {
            return false;
        }

        var dnsPayload = packet[dnsOffset..];
        if (!ScopedDnsResponder.TryParseQuery(dnsPayload, out _, out var qtype, out var qname, out var qEnd))
        {
            return false;
        }

        if (qtype != ScopedDnsResponder.QTypeA && qtype != ScopedDnsResponder.QTypeAaaa)
        {
            return false;
        }

        if (!_ruleEngine.TryMatchDomain(qname, out var rule))
        {
            return false;
        }

        // Only allocate FakeIP when we have a guaranteed NAT target (Mirage, CaptureHttp80, or an active EdgeOpt IP).
        // For CleanDoh subdomains whose first async DoH lookup is in flight (~80ms), drop the single UDP/53 query
        // so ISP DNS poison never enters Windows DNS cache; Windows retries after 1s and immediately gets the FakeIP.
        var hasMirageTarget = rule.Connection.Engine == ConnectionEngine.Mirage || rule.Match.CaptureHttp80;
        var hasEdgeOptTarget = rule.IpOptimization.Enabled &&
                               !string.IsNullOrWhiteSpace(rule.IpOptimization.PoolKey) &&
                               _edgeOptimizer.GetBestIpForDomain(rule.IpOptimization.PoolKey, qname) is not null;
        if (!hasMirageTarget && !hasEdgeOptTarget)
        {
            if (rule.IpOptimization.Enabled &&
                rule.IpOptimization.Provider == IpOptimizationProvider.CleanDoh &&
                !string.IsNullOrWhiteSpace(rule.IpOptimization.PoolKey) &&
                _edgeOptimizer.IsDomainResolutionPending(rule.IpOptimization.PoolKey, qname))
            {
                return true;
            }

            return false;
        }

        var mapping = _fakeIpTable.AllocateOrGet(qname, rule);
        var inboundAddr = addr;
        inboundAddr.Outbound = false;

        var built = ipVersion == 4
            ? ScopedDnsResponder.TryBuildInboundIpv4Response(
                packet,
                ipHeaderLen,
                dnsPayload,
                qEnd,
                qtype,
                mapping.FakeIpHostOrder,
                outBuf,
                out var respLen,
                p => WinDivertNative.CalcChecksums(p, ref inboundAddr))
            : ScopedDnsResponder.TryBuildInboundIpv6Response(
                packet,
                ipHeaderLen,
                dnsPayload,
                qEnd,
                qtype,
                mapping.FakeIpHostOrder,
                outBuf,
                out respLen,
                p => WinDivertNative.CalcChecksums(p, ref inboundAddr));

        if (!built)
        {
            return false;
        }

        SendSpan(outBuf[..respLen], ref inboundAddr);
        return true;
    }

    private bool TryHandleOutboundQuic(
        Span<byte> packet,
        byte ipVersion,
        ref WinDivertAddress addr,
        Span<byte> outBuf)
    {
        if (ipVersion != 4)
        {
            return false;
        }

        var dstIp = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(16, 4));
        if (!FakeIpTable.IsFakeIp(dstIp) || !_fakeIpTable.TryLookupByIp(dstIp, out var mapping))
        {
            return false;
        }

        var rule = _ruleEngine.GetRuleById(mapping.RuleId);
        if (rule is null || !rule.Enabled || rule.QuicPolicy == QuicPolicy.Pass)
        {
            return false;
        }

        var decision = _fragEngine.HandleQuicPacket(
            packet,
            rule.QuicPolicy,
            outBuf,
            out var genLen);

        if (decision == QuicPacketDecision.DropAndInjectInboundIcmp)
        {
            var inboundAddr = addr;
            inboundAddr.Outbound = false;
            var icmpSlice = outBuf[..genLen];
            WinDivertNative.CalcChecksums(icmpSlice, ref inboundAddr);
            SendSpan(icmpSlice, ref inboundAddr);
            return true;
        }

        if (decision == QuicPacketDecision.PrependDecoyAndPass)
        {
            var decoySlice = outBuf[..genLen];
            WinDivertNative.CalcChecksums(decoySlice, ref addr);
            SendSpan(decoySlice, ref addr);
            SendSpan(packet, ref addr);
            return true;
        }

        return false;
    }

    private bool TryHandleOutboundFakeIpTcp(
        Span<byte> packet,
        int ipHeaderLen,
        ushort clientPort,
        ushort dstPort,
        ref WinDivertAddress addr,
        Span<byte> out0,
        Span<byte> out1,
        Span<byte> out2)
    {
        var dstIp = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(16, 4));
        if (!FakeIpTable.IsFakeIp(dstIp) || !_fakeIpTable.TryLookupByIp(dstIp, out var mapping))
        {
            return false;
        }

        var rule = _ruleEngine.GetRuleById(mapping.RuleId);
        if (rule is null || !rule.Enabled)
        {
            return false;
        }

        var clientIp = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(12, 4));
        // Always route matched port-80 FakeIP traffic to local Mirage (28080) for zero-RST HTTP->HTTPS HSTS upgrade
        var isMirageRedirect =
            dstPort == 80 ||
            (dstPort == 443 && rule.Connection.Engine == ConnectionEngine.Mirage);

        var tcpFlags = packet[ipHeaderLen + 13];
        var isPureSyn = (tcpFlags & 0x12) == 0x02;

        uint targetIp;
        ushort targetPort;
        NatSession session;

        // Reuse existing NAT session target IP for non-SYN packets so background EdgeOpt refreshes
        // never switch an established TCP connection's destination IP mid-stream.
        if (!isMirageRedirect &&
            !isPureSyn &&
            _natTable.TryGetByClientPort(clientPort, out var existingSession) &&
            existingSession.OriginalFakeIp == dstIp &&
            existingSession.OriginalDstPort == dstPort)
        {
            session = existingSession;
            targetIp = existingSession.TargetIp;
            targetPort = existingSession.TargetPort;
        }
        else
        {
            if (isMirageRedirect)
            {
                targetIp = _mirageBindIpHostOrder;
                targetPort = dstPort == 80 ? _mirageHttp80BindPort : _mirageBindPort;
            }
            else
            {
                IPAddress? demotedIp = null;
                if (isPureSyn &&
                    !string.IsNullOrWhiteSpace(rule.IpOptimization.PoolKey) &&
                    _natTable.TryGetByClientPort(clientPort, out var prevSession) &&
                    prevSession.OriginalFakeIp == dstIp &&
                    prevSession.OriginalDstPort == dstPort &&
                    prevSession.TargetIp != 0)
                {
                    demotedIp = new IPAddress(BinaryPrimitives.ReverseEndianness(prevSession.TargetIp));
                    _edgeOptimizer.ReportFailure(rule.IpOptimization.PoolKey, demotedIp);
                }

                var bestIp = !string.IsNullOrWhiteSpace(rule.IpOptimization.PoolKey)
                    ? (_edgeOptimizer.GetBestIpForDomain(rule.IpOptimization.PoolKey, mapping.Domain) ??
                       _edgeOptimizer.GetBestIp(rule.IpOptimization.PoolKey))
                    : null;

                if (bestIp is null)
                {
                    return false;
                }

                if (demotedIp is not null)
                {
                    _telemetrySink?.Publish(new TelemetryEventDto
                    {
                        Kind = TelemetryEventKind.Log,
                        Domain = mapping.Domain,
                        RuleId = rule.Id,
                        Engine = rule.Connection.Engine,
                        Message = $"TCP SYN retry failover: demoted unreachable {demotedIp} -> switched to {bestIp}"
                    });
                }

                targetIp = FakeIpTable.ToHostOrderUInt32(bestIp);
                targetPort = dstPort;
            }

            session = _natTable.GetOrCreate(
                clientIp,
                clientPort,
                dstIp,
                dstPort,
                targetIp,
                targetPort,
                mapping.Domain,
                rule.Id,
                rule.Connection.Engine,
                originalIfIdx: addr.NetworkIfIdx,
                originalSubIfIdx: addr.NetworkSubIfIdx,
                isLoopbackRedirect: isMirageRedirect);
        }

        if (isMirageRedirect)
        {
            // Redirect to local Mirage loopback listener: rewrite both SrcIP and DstIP to 127.24.0.1
            // so the reply returns on loopback (Outbound=1, Loopback=1) and gets reverse-NAT'd cleanly.
            BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(12, 4), targetIp);
            BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(16, 4), targetIp);
            BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(ipHeaderLen + 2, 2), targetPort);

            var loopAddr = addr;
            loopAddr.Outbound = true;
            loopAddr.Loopback = true;
            loopAddr.NetworkIfIdx = 0;
            loopAddr.NetworkSubIfIdx = 0;
            WinDivertNative.CalcChecksums(packet, ref loopAddr);
            SendSpan(packet, ref loopAddr);
            return true;
        }

        // Rewrite DstIP -> TargetIp, DstPort -> TargetPort (443 or 80)
        BinaryPrimitives.WriteUInt32BigEndian(packet.Slice(16, 4), targetIp);
        BinaryPrimitives.WriteUInt16BigEndian(packet.Slice(ipHeaderLen + 2, 2), targetPort);

        // Frag rule on ANY non-80 TCP port (443, 8443, 28500, etc.): apply PacketFragManipulator on first TLS ClientHello
        if (dstPort != 80 && rule.Connection.Engine == ConnectionEngine.Frag)
        {
            var tcpHeaderLen = (packet[ipHeaderLen + 12] >> 4) * 4;
            var payloadOffset = ipHeaderLen + tcpHeaderLen;
            var payloadLen = packet.Length - payloadOffset;

            if (payloadLen >= 43 &&
                packet[payloadOffset] == 0x16 &&
                packet[payloadOffset + 1] == 0x03 &&
                packet[payloadOffset + 5] == 0x01)
            {
                var tcpSeq = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(ipHeaderLen + 4, 4));
                if (!session.ClientHelloProcessed || session.ClientHelloSeq == tcpSeq)
                {
                    session.ClientHelloSeq = tcpSeq;
                    session.ClientHelloProcessed = true;
                    if (ApplyAndInjectFrag(packet, rule, session.ObservedInboundTtl, ref addr, out0, out1, out2))
                    {
                        _telemetrySink?.Publish(new TelemetryEventDto
                        {
                            Kind = TelemetryEventKind.StrategyApplied,
                            Domain = mapping.Domain,
                            RuleId = rule.Id,
                            Engine = ConnectionEngine.Frag,
                            Strategy = rule.Connection.FragOptions.LockedStrategy,
                            TargetIp = FakeIpTable.ToIPAddress(targetIp).ToString(),
                            Message = $"Frag {rule.Connection.FragOptions.LockedStrategy} ({rule.Connection.FragOptions.FakePacketMode}, inboundTtl={session.ObservedInboundTtl?.ToString() ?? "n/a"}, len={payloadLen})"
                        });
                        return true;
                    }
                    else
                    {
                        _telemetrySink?.Publish(new TelemetryEventDto
                        {
                            Kind = TelemetryEventKind.Log,
                            Domain = mapping.Domain,
                            RuleId = rule.Id,
                            Engine = ConnectionEngine.Frag,
                            TargetIp = FakeIpTable.ToIPAddress(targetIp).ToString(),
                            Message = $"Frag TryManipulate returned false (len={payloadLen}, strategy={rule.Connection.FragOptions.LockedStrategy})"
                        });
                    }
                }
            }
        }

        WinDivertNative.CalcChecksums(packet, ref addr);
        SendSpan(packet, ref addr);
        return true;
    }

    private bool TryHandleDirectSniFallback(
        Span<byte> packet,
        int ipHeaderLen,
        ref WinDivertAddress addr,
        Span<byte> out0,
        Span<byte> out1,
        Span<byte> out2)
    {
        if (ipHeaderLen + 20 > packet.Length)
        {
            return false;
        }

        var tcpHeaderLen = (packet[ipHeaderLen + 12] >> 4) * 4;
        var payloadOffset = ipHeaderLen + tcpHeaderLen;
        var payloadLen = packet.Length - payloadOffset;
        if (payloadLen < 43 || packet[payloadOffset] != 0x16 || packet[payloadOffset + 1] != 0x03)
        {
            return false;
        }

        var payload = packet.Slice(payloadOffset, payloadLen);
        if (!_fragEngine.TryExtractSni(payload, out var sniOffset, out var sniLength) || sniLength > 255)
        {
            return false;
        }

        Span<char> sniChars = stackalloc char[sniLength];
        Encoding.ASCII.GetChars(payload.Slice(sniOffset, sniLength), sniChars);

        if (!_ruleEngine.TryMatchDomain(sniChars, out var rule) ||
            rule.Connection.Engine != ConnectionEngine.Frag)
        {
            return false;
        }

        return ApplyAndInjectFrag(packet, rule, observedInboundTtl: null, ref addr, out0, out1, out2);
    }

    private bool TryHandleAutoTuneProbeClientHello(
        Span<byte> packet,
        int ipHeaderLen,
        FragOptions probeOptions,
        ref WinDivertAddress addr,
        Span<byte> out0,
        Span<byte> out1,
        Span<byte> out2)
    {
        if (ipHeaderLen + 20 > packet.Length)
        {
            return false;
        }

        var tcpHeaderLen = (packet[ipHeaderLen + 12] >> 4) * 4;
        var payloadOffset = ipHeaderLen + tcpHeaderLen;
        var payloadLen = packet.Length - payloadOffset;
        if (payloadLen < 43 ||
            packet[payloadOffset] != 0x16 ||
            packet[payloadOffset + 1] != 0x03 ||
            packet[payloadOffset + 5] != 0x01)
        {
            return false;
        }

        return ApplyAndInjectFragOptions(packet, probeOptions, observedInboundTtl: null, ref addr, out0, out1, out2);
    }

    private bool ApplyAndInjectFrag(
        Span<byte> packet,
        RuleDocument rule,
        byte? observedInboundTtl,
        ref WinDivertAddress addr,
        Span<byte> out0,
        Span<byte> out1,
        Span<byte> out2)
        => ApplyAndInjectFragOptions(packet, rule.Connection.FragOptions, observedInboundTtl, ref addr, out0, out1, out2);

    private bool ApplyAndInjectFragOptions(
        Span<byte> packet,
        FragOptions fragOptions,
        byte? observedInboundTtl,
        ref WinDivertAddress addr,
        Span<byte> out0,
        Span<byte> out1,
        Span<byte> out2)
    {
        var localAddr = addr;
        if (!_fragEngine.TryManipulateTcpPacket(
                packet,
                fragOptions,
                out0,
                out1,
                out2,
                out var summary,
                observedInboundTtl,
                p => WinDivertNative.CalcChecksums(p, ref localAddr)))
        {
            return false;
        }

        // Match zapret/goodbyedpi WinDivert send flags: mark checksums as valid so NIC never recomputes BadSum
        localAddr.Outbound = true;
        localAddr.IPChecksum = true;
        localAddr.TCPChecksum = true;

        if (summary.PacketCount >= 1)
        {
            SendSpan(out0[..summary.Packet0Length], ref localAddr);
        }

        if (summary.PacketCount == 3)
        {
            // Brief spacing after L4 decoy packet before real disordered segments
            Thread.SpinWait(8000);
        }

        if (summary.PacketCount >= 2)
        {
            SendSpan(out1[..summary.Packet1Length], ref localAddr);
        }

        if (summary.PacketCount >= 3)
        {
            SendSpan(out2[..summary.Packet2Length], ref localAddr);
        }

        return true;
    }

    private unsafe void SendSpan(Span<byte> packet, ref WinDivertAddress addr)
    {
        fixed (byte* p = packet)
        {
            SendRaw(p, (uint)packet.Length, ref addr);
        }
    }

    private unsafe void SendRaw(byte* pPacket, uint len, ref WinDivertAddress addr)
    {
        fixed (WinDivertAddress* pAddr = &addr)
        {
            WinDivertNative.WinDivertSendEx(_handle, pPacket, len, out _, 0, pAddr, (uint)Marshal.SizeOf<WinDivertAddress>(), 0);
        }
    }

    public void Dispose()
    {
        StopAsync().GetAwaiter().GetResult();
    }
}
