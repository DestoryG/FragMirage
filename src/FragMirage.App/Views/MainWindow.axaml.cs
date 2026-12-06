using Avalonia.Controls;
using FluentAvalonia.UI.Controls;
using FragMirage.App.ViewModels;

namespace FragMirage.App.Views;

public sealed partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
    }

    private void OnNavigationSelectionChanged(object? sender, NavigationViewSelectionChangedEventArgs e)
    {
        if (DataContext is MainWindowViewModel vm &&
            e.SelectedItem is NavigationViewItem item)
        {
            vm.NavigateToTag(item.Tag as string);
        }
    }
}
