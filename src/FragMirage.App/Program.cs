using Avalonia;

namespace FragMirage.App;

public static class Program
{
    [STAThread]
    public static void Main(string[] args)
        => BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);

    public static AppBuilder BuildAvaloniaApp()
    {
        var builder = AppBuilder.Configure<App>();
#if AVALONIA_WIN_ONLY
        builder = builder.UseWin32().UseSkia();
#elif AVALONIA_LINUX_ONLY
        builder = builder.UseX11().UseSkia();
#elif AVALONIA_OSX_ONLY
        builder = builder.UseAvaloniaNative().UseSkia();
#else
        builder = builder.UsePlatformDetect();
#endif
        return builder
            .WithInterFont()
            .LogToTrace();
    }
}
