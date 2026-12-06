using FragMirage.Contracts.Rules;

namespace FragMirage.Contracts.Interfaces;

public readonly record struct FragPlan(
    bool ShouldManipulate,
    FragStrategy Strategy,
    FakePacketMode FakePacketMode,
    int SplitOffset,
    int SniOffset,
    int SniLength,
    byte? FakePacketTtl);

public readonly record struct PacketTransformSummary(
    int PacketCount,
    int Packet0Length,
    int Packet1Length,
    int Packet2Length);

public enum QuicPacketDecision
{
    Pass,
    DropAndInjectInboundIcmp,
    PrependDecoyAndPass
}

public sealed record FragAutoTuneResult(
    string RuleId,
    bool Success,
    FragStrategy? SelectedStrategy,
    FakePacketMode? SelectedFakePacketMode,
    double? MedianTtfbMs,
    string? ErrorMessage = null);

public delegate void SpanChecksumCalculator(Span<byte> packet);

public interface IFragEngine
{
    bool TryExtractSni(ReadOnlySpan<byte> tlsPayload, out int sniOffset, out int sniLength);

    FragPlan BuildPlan(ReadOnlySpan<byte> tlsPayload, FragOptions options, byte? observedInboundTtl = null);

    bool TrySplitTlsRecordL1(
        ReadOnlySpan<byte> input,
        Span<byte> destination,
        out int bytesWritten,
        out int firstRecordLength);

    bool TryManipulateTcpPacket(
        ReadOnlySpan<byte> originalPacket,
        FragOptions options,
        Span<byte> outPacket0,
        Span<byte> outPacket1,
        Span<byte> outPacket2,
        out PacketTransformSummary summary,
        byte? observedInboundTtl = null,
        SpanChecksumCalculator? checksumCalculator = null);

    QuicPacketDecision HandleQuicPacket(
        ReadOnlySpan<byte> outboundUdpPacket,
        QuicPolicy policy,
        Span<byte> generatedPacketBuffer,
        out int generatedLength,
        SpanChecksumCalculator? checksumCalculator = null);

    Task<FragAutoTuneResult> AutoTuneAsync(RuleDocument rule, CancellationToken cancellationToken = default);
}
