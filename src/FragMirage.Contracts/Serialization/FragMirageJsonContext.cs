using System.Text.Json.Serialization;
using FragMirage.Contracts.Interfaces;
using FragMirage.Contracts.Ipc;
using FragMirage.Contracts.Rules;
using FragMirage.Contracts.Workshop;

namespace FragMirage.Contracts.Serialization;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    WriteIndented = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    PropertyNameCaseInsensitive = true,
    ReadCommentHandling = System.Text.Json.JsonCommentHandling.Skip,
    AllowTrailingCommas = true)]
[JsonSerializable(typeof(RuleDocument))]
[JsonSerializable(typeof(PathScopedHeaderTransform))]
[JsonSerializable(typeof(IReadOnlyList<PathScopedHeaderTransform>))]
[JsonSerializable(typeof(IReadOnlyList<RuleDocument>))]
[JsonSerializable(typeof(List<RuleDocument>))]
[JsonSerializable(typeof(ManifestDocument))]
[JsonSerializable(typeof(ManifestRuleEntry))]
[JsonSerializable(typeof(EdgePoolDefinition))]
[JsonSerializable(typeof(IReadOnlyList<EdgePoolDefinition>))]
[JsonSerializable(typeof(Dictionary<string, string>))]
[JsonSerializable(typeof(DaemonConfigDto))]
[JsonSerializable(typeof(CustomDohEndpointDto))]
[JsonSerializable(typeof(DaemonStatusDto))]
[JsonSerializable(typeof(EngineSwitchRequest))]
[JsonSerializable(typeof(EngineSwitchResponse))]
[JsonSerializable(typeof(RuleSyncRequest))]
[JsonSerializable(typeof(RuleSyncResultDto))]
[JsonSerializable(typeof(AutoTuneResponseDto))]
[JsonSerializable(typeof(EdgeEndpointScore))]
[JsonSerializable(typeof(EdgePoolStatus))]
[JsonSerializable(typeof(IReadOnlyList<EdgePoolStatus>))]
[JsonSerializable(typeof(CertActionResultDto))]
[JsonSerializable(typeof(DoctorCheckItemDto))]
[JsonSerializable(typeof(DoctorCheckReportDto))]
[JsonSerializable(typeof(TelemetryEventDto))]
[JsonSerializable(typeof(TelemetryBatchDto))]
[JsonSerializable(typeof(DohBenchmarkRequest))]
[JsonSerializable(typeof(DohEndpointScoreDto))]
[JsonSerializable(typeof(DohBenchmarkResultDto))]
[JsonSerializable(typeof(DnsFlushResultDto))]
[JsonSerializable(typeof(WorkshopIndexDocument))]
[JsonSerializable(typeof(WorkshopPoolEntry))]
[JsonSerializable(typeof(WorkshopRuleEntry))]
[JsonSerializable(typeof(WorkshopPackEntry))]
[JsonSerializable(typeof(WorkshopStateDocument))]
[JsonSerializable(typeof(InstalledWorkshopRuleRecord))]
[JsonSerializable(typeof(InstalledWorkshopPoolRecord))]
[JsonSerializable(typeof(WorkshopRuleViewDto))]
[JsonSerializable(typeof(WorkshopPackViewDto))]
[JsonSerializable(typeof(WorkshopIndexResponseDto))]
[JsonSerializable(typeof(WorkshopInstallRequestDto))]
[JsonSerializable(typeof(WorkshopActionResultDto))]
public sealed partial class FragMirageJsonContext : JsonSerializerContext
{
}
