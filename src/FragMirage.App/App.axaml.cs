using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using FragMirage.App.Services;
using FragMirage.App.ViewModels;
using FragMirage.App.Views;

namespace FragMirage.App;

public sealed partial class App : Application
{
    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var savedIpcPort = LocalizationService.Instance.LoadDaemonIpcPort();
            var ipcClient = new DaemonIpcClient(savedIpcPort);
            var serviceLauncher = new DaemonServiceLauncher();
            var mainVm = new MainWindowViewModel(ipcClient, serviceLauncher);

            desktop.MainWindow = new MainWindow
            {
                DataContext = mainVm
            };

            desktop.ShutdownRequested += (_, _) =>
            {
                mainVm.Dispose();
                ipcClient.Dispose();
            };

            mainVm.StartBackgroundLoops();
        }

        base.OnFrameworkInitializationCompleted();
    }
}
