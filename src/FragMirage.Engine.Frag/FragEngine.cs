using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Rules;

namespace FragMirage.Engine.Frag;

/// <summary>
/// Implements IFragEngine, combining zero-allocation SNI parsing, L1–L4 packet/record manipulation,
/// QUIC policy handling, and FragAutoTuner orchestration.
/// </summary>
public sealed class FragEngine : IFragEngine
{
    private readonly FragAutoTuner? _autoTuner;

    public FragEngine(FragAutoTuner? autoTuner = null)
    {
        _autoTuner = autoTuner;
    }

    public bool TryExtractSni(ReadOnlySpan<byte> tlsPayload, out int sniOffset, out int sniLength)
        => TlsClientHelloParser.TryParse(tlsPayload, out sniOffset, out sniLength);

    public FragPlan BuildPlan(ReadOnlySpan<byte> tlsPayload, FragOptions options, byte? observedInboundTtl = null)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (!TlsClientHelloParser.TryParse(tlsPayload, out var sniOffset, out var sniLength))
        {
            return new FragPlan(false, options.LockedStrategy, options.FakePacketMode, 0, 0, 0, null);
        }

        var splitOffset = options.LockedStrategy is FragStrategy.L1_TlsRecordSplit or FragStrategy.L1_MultiRecordChunk
            ? sniOffset + Math.Max(1, sniLength / 2)
            : Math.Clamp(sniOffset + 2, 1, tlsPayload.Length - 1);

        byte? fakeTtl = options.LockedStrategy == FragStrategy.L4_FakePacketDisorder &&
                        options.FakePacketMode == FakePacketMode.AutoTtl
            ? PacketFragManipulator.ComputeAutoTtl(observedInboundTtl)
            : null;

        return new FragPlan(
            ShouldManipulate: true,
            Strategy: options.LockedStrategy,
            FakePacketMode: options.FakePacketMode,
            SplitOffset: splitOffset,
            SniOffset: sniOffset,
            SniLength: sniLength,
            FakePacketTtl: fakeTtl);
    }

    public bool TrySplitTlsRecordL1(
        ReadOnlySpan<byte> input,
        Span<byte> destination,
        out int bytesWritten,
        out int firstRecordLength)
        => TlsRecordSplitter.TrySplit(input, destination, out bytesWritten, out firstRecordLength);

    public bool TryManipulateTcpPacket(
        ReadOnlySpan<byte> originalPacket,
        FragOptions options,
        Span<byte> outPacket0,
        Span<byte> outPacket1,
        Span<byte> outPacket2,
        out PacketTransformSummary summary,
        byte? observedInboundTtl = null,
        SpanChecksumCalculator? checksumCalculator = null)
    {
        summary = default;
        PacketChecksumCalculator? calc = checksumCalculator is null ? null : p => checksumCalculator(p);

        if (!PacketFragManipulator.TryManipulate(
                originalPacket,
                options.LockedStrategy,
                options.FakePacketMode,
                outPacket0,
                outPacket1,
                outPacket2,
                out var result,
                observedInboundTtl,
                calc,
                options.CustomFakeTtl))
        {
            return false;
        }

        summary = new PacketTransformSummary(
            result.PacketCount,
            result.Packet0Length,
            result.Packet1Length,
            result.Packet2Length);
        return true;
    }

    public QuicPacketDecision HandleQuicPacket(
        ReadOnlySpan<byte> outboundUdpPacket,
        QuicPolicy policy,
        Span<byte> generatedPacketBuffer,
        out int generatedLength,
        SpanChecksumCalculator? checksumCalculator = null)
    {
        PacketChecksumCalculator? calc = checksumCalculator is null ? null : p => checksumCalculator(p);
        var action = QuicPacketHandler.Handle(outboundUdpPacket, policy, generatedPacketBuffer, out generatedLength, calc);
        return action switch
        {
            QuicAction.DropAndInjectInboundIcmp => QuicPacketDecision.DropAndInjectInboundIcmp,
            QuicAction.PrependDecoyAndPass => QuicPacketDecision.PrependDecoyAndPass,
            _ => QuicPacketDecision.Pass
        };
    }

    public Task<FragAutoTuneResult> AutoTuneAsync(RuleDocument rule, CancellationToken cancellationToken = default)
    {
        if (_autoTuner is null)
        {
            return Task.FromResult(new FragAutoTuneResult(
                rule.Id,
                Success: false,
                SelectedStrategy: null,
                SelectedFakePacketMode: null,
                MedianTtfbMs: null,
                ErrorMessage: "FragAutoTuner is not configured."));
        }

        return _autoTuner.TuneAsync(rule, onProgress: null, cancellationToken);
    }
}
