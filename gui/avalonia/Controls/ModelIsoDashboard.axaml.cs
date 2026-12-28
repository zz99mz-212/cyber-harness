using Avalonia.Controls;

namespace CyberMissionControl.Controls;

/// <summary>
/// Glass-box model-isomorphism dashboard. Its runtime DataContext is file-backed
/// by <see cref="ModelIsoDashboardViewModel.FromRepo"/>; absent artifacts stay
/// typed NODATA.
/// </summary>
public partial class ModelIsoDashboard : UserControl
{
    public ModelIsoDashboard()
    {
        InitializeComponent();
        DataContext = ModelIsoDashboardViewModel.FromRepo();
    }
}
