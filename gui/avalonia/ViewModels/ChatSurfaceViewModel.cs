using System;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Input;
using CyberMissionControl.Services;

namespace CyberMissionControl.ViewModels;

public sealed class ChatMessage
{
    public string Role { get; init; } = "SYSTEM";
    public string Glyph { get; init; } = "::";
    public string Timestamp { get; init; } = string.Empty;
    public string Text { get; init; } = string.Empty;
    public string ReceiptId { get; init; } = Nodata.NoReceipt;
    public bool IsOperator { get; init; }
    public string Header => Role + "  " + Timestamp + "  " + ReceiptId;
}

/// <summary>
/// Primary operator interaction surface. Deterministic "/" intents resolve in-process
/// against real cockpit state; free text is forwarded to the shipped cyber chat CLI.
/// There is no simulated reply and no hidden model call.
/// </summary>
public sealed class ChatSurfaceViewModel : ObservableObject
{
    public const int MaxMessages = 400;

    private readonly Func<string, string> _deterministic;
    private readonly ChatBackendService _backend;
    private readonly CancellationTokenSource _cts = new();

    private string _input = string.Empty;
    private string _streamingStatus = "IDLE: awaiting operator input";
    private string _backendStatus;
    private bool _isBusy;

    public ChatSurfaceViewModel(string repoRoot, Func<string, string> deterministic)
    {
        _deterministic = deterministic;
        _backend = new ChatBackendService(repoRoot);
        _backendStatus = _backend.DescribeAvailability();
        Messages = new ObservableCollection<ChatMessage>();
        SendCommand = new RelayCommand(() => _ = SendAsync());

        Append("SYSTEM", "::",
            "Cockpit chat surface online. Deterministic intents (/status, /vram, /dag, /tost, /wip, /blast, /proofs, /honeypots, /quarantine, /replay, /spinout, /levi) resolve locally; free text is forwarded to the cyber chat CLI when linked. " + _backendStatus,
            false);
    }

    public ObservableCollection<ChatMessage> Messages { get; }
    public ICommand SendCommand { get; }

    public string Input
    {
        get => _input;
        set => SetProperty(ref _input, value);
    }

    public string StreamingStatus
    {
        get => _streamingStatus;
        private set => SetProperty(ref _streamingStatus, value);
    }

    public string BackendStatus
    {
        get => _backendStatus;
        private set => SetProperty(ref _backendStatus, value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (SetProperty(ref _isBusy, value))
            {
                OnPropertyChanged(nameof(SendLabel));
            }
        }
    }

    public string SendLabel => IsBusy ? "WAIT" : "TRANSMIT";

    private async Task SendAsync()
    {
        string input = Input.Trim();
        if (input.Length == 0 || IsBusy)
        {
            return;
        }

        Input = string.Empty;
        Append("OPERATOR", ">", input, true);

        if (input.StartsWith("/", StringComparison.Ordinal))
        {
            string reply = _deterministic(input);
            Append("CONTROLLER", "<", reply, false);
            StreamingStatus = "IDLE: deterministic intent resolved (0 LLM tokens)";
            return;
        }

        IsBusy = true;
        StreamingStatus = "STREAMING: cyber chat CLI ...";
        try
        {
            string result = await _backend.SendAsync(input, _cts.Token);
            Append("CONTROLLER", "<", result, false);
            BackendStatus = _backend.DescribeAvailability();
            StreamingStatus = result.StartsWith("NODATA:", StringComparison.Ordinal)
                ? "IDLE: backend returned typed absence"
                : "IDLE: response received";
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void Append(string role, string glyph, string text, bool isOperator)
    {
        Messages.Add(new ChatMessage
        {
            Role = role,
            Glyph = glyph,
            Timestamp = DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture),
            Text = text,
            ReceiptId = Nodata.NoReceipt,
            IsOperator = isOperator
        });
        while (Messages.Count > MaxMessages)
        {
            Messages.RemoveAt(0);
        }
    }
}
