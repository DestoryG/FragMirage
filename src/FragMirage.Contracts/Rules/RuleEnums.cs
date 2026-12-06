using System.Text.Json;
using System.Text.Json.Serialization;

namespace FragMirage.Contracts.Rules;

[JsonConverter(typeof(QuicPolicyJsonConverter))]
public enum QuicPolicy
{
    Pass,
    RejectIcmp,
    FragInitial
}

[JsonConverter(typeof(IpOptimizationProviderJsonConverter))]
public enum IpOptimizationProvider
{
    None,
    CidrAnycast,
    GeoDnsEcs,
    Static,
    CleanDoh
}

[JsonConverter(typeof(ConnectionEngineJsonConverter))]
public enum ConnectionEngine
{
    Direct,
    Frag,
    Mirage
}

[JsonConverter(typeof(FragModeJsonConverter))]
public enum FragMode
{
    AutoTuned,
    Manual
}

[JsonConverter(typeof(JsonStringEnumConverter<FragStrategy>))]
public enum FragStrategy
{
    L1_TlsRecordSplit,
    L1_MultiRecordChunk,
    L2_TcpSplitSni,
    L3_TcpDisorderSni,
    L4_FakePacketDisorder
}

[JsonConverter(typeof(FakePacketModeJsonConverter))]
public enum FakePacketMode
{
    BadSum,
    AutoTtl,
    WrongSeq,
    Md5Sig
}

[JsonConverter(typeof(MirageActionJsonConverter))]
public enum MirageAction
{
    Proxy,
    Redirect302,
    StaticRespond
}

[JsonConverter(typeof(JsonStringEnumConverter<CdnVendor>))]
public enum CdnVendor
{
    None,
    Cloudflare,
    Fastly,
    Akamai,
    CloudFront
}

[JsonConverter(typeof(JsonStringEnumConverter<UpstreamCertPolicy>))]
public enum UpstreamCertPolicy
{
    StrictTargetDomain,
    VendorSharedEdgeCert
}

internal sealed class QuicPolicyJsonConverter : JsonConverter<QuicPolicy>
{
    public override QuicPolicy Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var value = reader.GetString();
        return value switch
        {
            "pass" => QuicPolicy.Pass,
            "reject_icmp" => QuicPolicy.RejectIcmp,
            "frag_initial" => QuicPolicy.FragInitial,
            _ => throw new JsonException($"Unknown QuicPolicy value '{value}'.")
        };
    }

    public override void Write(Utf8JsonWriter writer, QuicPolicy value, JsonSerializerOptions options)
    {
        writer.WriteStringValue(value switch
        {
            QuicPolicy.Pass => "pass",
            QuicPolicy.RejectIcmp => "reject_icmp",
            QuicPolicy.FragInitial => "frag_initial",
            _ => throw new JsonException($"Unsupported QuicPolicy value '{value}'.")
        });
    }
}

internal sealed class IpOptimizationProviderJsonConverter : JsonConverter<IpOptimizationProvider>
{
    public override IpOptimizationProvider Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var value = reader.GetString();
        return value switch
        {
            "none" => IpOptimizationProvider.None,
            "cidr_anycast" => IpOptimizationProvider.CidrAnycast,
            "geodns_ecs" => IpOptimizationProvider.GeoDnsEcs,
            "static" => IpOptimizationProvider.Static,
            "clean_doh" => IpOptimizationProvider.CleanDoh,
            _ => throw new JsonException($"Unknown IpOptimizationProvider value '{value}'.")
        };
    }

    public override void Write(Utf8JsonWriter writer, IpOptimizationProvider value, JsonSerializerOptions options)
    {
        writer.WriteStringValue(value switch
        {
            IpOptimizationProvider.None => "none",
            IpOptimizationProvider.CidrAnycast => "cidr_anycast",
            IpOptimizationProvider.GeoDnsEcs => "geodns_ecs",
            IpOptimizationProvider.Static => "static",
            IpOptimizationProvider.CleanDoh => "clean_doh",
            _ => throw new JsonException($"Unsupported IpOptimizationProvider value '{value}'.")
        });
    }
}

internal sealed class ConnectionEngineJsonConverter : JsonConverter<ConnectionEngine>
{
    public override ConnectionEngine Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var value = reader.GetString();
        return value switch
        {
            "direct" => ConnectionEngine.Direct,
            "frag" => ConnectionEngine.Frag,
            "mirage" => ConnectionEngine.Mirage,
            _ => throw new JsonException($"Unknown ConnectionEngine value '{value}'.")
        };
    }

    public override void Write(Utf8JsonWriter writer, ConnectionEngine value, JsonSerializerOptions options)
    {
        writer.WriteStringValue(value switch
        {
            ConnectionEngine.Direct => "direct",
            ConnectionEngine.Frag => "frag",
            ConnectionEngine.Mirage => "mirage",
            _ => throw new JsonException($"Unsupported ConnectionEngine value '{value}'.")
        });
    }
}

internal sealed class FragModeJsonConverter : JsonConverter<FragMode>
{
    public override FragMode Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var value = reader.GetString();
        return value switch
        {
            "auto_tuned" => FragMode.AutoTuned,
            "manual" => FragMode.Manual,
            _ => throw new JsonException($"Unknown FragMode value '{value}'.")
        };
    }

    public override void Write(Utf8JsonWriter writer, FragMode value, JsonSerializerOptions options)
    {
        writer.WriteStringValue(value switch
        {
            FragMode.AutoTuned => "auto_tuned",
            FragMode.Manual => "manual",
            _ => throw new JsonException($"Unsupported FragMode value '{value}'.")
        });
    }
}

internal sealed class FakePacketModeJsonConverter : JsonConverter<FakePacketMode>
{
    public override FakePacketMode Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var value = reader.GetString();
        return value switch
        {
            "badsum" => FakePacketMode.BadSum,
            "auto_ttl" => FakePacketMode.AutoTtl,
            "wrong_seq" => FakePacketMode.WrongSeq,
            "md5sig" => FakePacketMode.Md5Sig,
            _ => throw new JsonException($"Unknown FakePacketMode value '{value}'.")
        };
    }

    public override void Write(Utf8JsonWriter writer, FakePacketMode value, JsonSerializerOptions options)
    {
        writer.WriteStringValue(value switch
        {
            FakePacketMode.BadSum => "badsum",
            FakePacketMode.AutoTtl => "auto_ttl",
            FakePacketMode.WrongSeq => "wrong_seq",
            FakePacketMode.Md5Sig => "md5sig",
            _ => throw new JsonException($"Unsupported FakePacketMode value '{value}'.")
        });
    }
}

internal sealed class MirageActionJsonConverter : JsonConverter<MirageAction>
{
    public override MirageAction Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var value = reader.GetString();
        return value switch
        {
            "proxy" => MirageAction.Proxy,
            "redirect_302" => MirageAction.Redirect302,
            "static_respond" => MirageAction.StaticRespond,
            _ => throw new JsonException($"Unknown MirageAction value '{value}'.")
        };
    }

    public override void Write(Utf8JsonWriter writer, MirageAction value, JsonSerializerOptions options)
    {
        writer.WriteStringValue(value switch
        {
            MirageAction.Proxy => "proxy",
            MirageAction.Redirect302 => "redirect_302",
            MirageAction.StaticRespond => "static_respond",
            _ => throw new JsonException($"Unsupported MirageAction value '{value}'.")
        });
    }
}
