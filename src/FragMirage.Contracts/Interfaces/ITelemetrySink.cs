using FragMirage.Contracts.Ipc;

namespace FragMirage.Contracts.Interfaces;

public interface ITelemetrySink
{
    void Publish(TelemetryEventDto telemetryEvent);
}
