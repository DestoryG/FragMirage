using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Platform.Storage;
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

        foreach (var file in files)
        {
            var localPath = file.TryGetLocalPath();
            if (!string.IsNullOrWhiteSpace(localPath))
            {
                await vm.ImportRuleFileAsync(localPath);
            }
        }
    }
}
