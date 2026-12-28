using Avalonia.Controls;

namespace CyberMissionControl.Controls;

/// <summary>
/// Glass-box immune console. Rows are the real certify-v2 immune/red-team gates
/// plus the lockdown audit when those files exist; otherwise every field is a
/// typed NODATA string. It never claims a canary catch rate that was not read.
/// </summary>
public partial class ImmuneConsoleView : UserControl
{
    public ImmuneConsoleView()
    {
        InitializeComponent();
        DataContext = ImmuneConsoleViewModel.FromRepo();
    }
}
