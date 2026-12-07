using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Platform.Storage;
using FluentAvalonia.UI.Controls;
using FragMirage.App.Services;
using FragMirage.App.ViewModels;

namespace FragMirage.App.Views;

public sealed partial class RulesView : UserControl
{
    public RulesView()
    {
        InitializeComponent();
        AddHandler(DragDrop.DropEvent, OnFileDropped);
    }

    private async void OnFileDropped(object? sender, DragEventArgs e)
    {
        if (DataContext is not RulesViewModel vm)
        {
            return;
        }

        var files = e.Data.GetFiles();
        if (files is null)
        {
            return;
        }

        var localJsonPaths = new List<string>();
        foreach (var file in files)
        {
            var localPath = file.TryGetLocalPath();
            if (!string.IsNullOrWhiteSpace(localPath) &&
                localPath.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            {
                localJsonPaths.Add(localPath);
            }
        }

        if (localJsonPaths.Count == 0)
        {
            return;
        }

        var loc = LocalizationService.Instance;
        var fileListText = string.Join("\n", localJsonPaths.Select(p => $"• {Path.GetFileName(p)}"));
        var dialog = new ContentDialog
        {
            Title = loc["Rules_ImportWarningTitle"],
            Content = new TextBlock
            {
                Text = $"{loc["Rules_ImportWarningBody"]}\n\n{fileListText}",
                TextWrapping = Avalonia.Media.TextWrapping.Wrap,
                MaxWidth = 440
            },
            PrimaryButtonText = loc["Rules_ImportWarningConfirm"],
            CloseButtonText = loc["Rules_ImportWarningCancel"],
            DefaultButton = ContentDialogButton.Close
        };

        var result = await dialog.ShowAsync();
        if (result != ContentDialogResult.Primary)
        {
            return;
        }

        foreach (var localPath in localJsonPaths)
        {
            await vm.ImportRuleFileAsync(localPath);
        }
    }
}
