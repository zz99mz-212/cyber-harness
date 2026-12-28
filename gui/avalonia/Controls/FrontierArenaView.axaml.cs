using Avalonia.Controls;

namespace CyberMissionControl.Controls;

/// <summary>
/// Glass-box frontier arena. Runtime rows are the real frontier bars when
/// <c>.cyber/frontier_bars.toml</c> exists, typed NODATA otherwise.
/// </summary>
public partial class FrontierArenaView : UserControl
{
    public FrontierArenaView()
    {
        InitializeComponent();
        DataContext = FrontierArenaViewModel.FromRepo();
    }
}
