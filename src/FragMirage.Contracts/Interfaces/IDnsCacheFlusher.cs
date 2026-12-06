using FragMirage.Contracts.Ipc;

namespace FragMirage.Contracts.Interfaces;

public interface IDnsCacheFlusher
{
    DnsFlushResultDto FlushSystemDnsCache();
}
