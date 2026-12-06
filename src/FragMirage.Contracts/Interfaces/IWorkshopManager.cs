using FragMirage.Contracts.Workshop;

namespace FragMirage.Contracts.Interfaces;

public interface IWorkshopManager
{
    Task LoadInstalledPoolsAsync(CancellationToken cancellationToken = default);
    Task<WorkshopIndexResponseDto> GetIndexAsync(bool refresh = false, CancellationToken cancellationToken = default);
    Task<WorkshopActionResultDto> InstallAsync(WorkshopInstallRequestDto request, CancellationToken cancellationToken = default);
    Task<WorkshopActionResultDto> UninstallRuleAsync(string ruleId, CancellationToken cancellationToken = default);
    Task<WorkshopActionResultDto> UpdateAllAsync(CancellationToken cancellationToken = default);
}
