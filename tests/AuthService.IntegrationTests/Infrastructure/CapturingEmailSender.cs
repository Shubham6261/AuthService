using AuthService.Application.Abstractions;

namespace AuthService.IntegrationTests.Infrastructure;

public sealed class CapturingEmailSender : IEmailSender
{
    private readonly List<EmailMessage> _messages = [];

    public IReadOnlyList<EmailMessage> Messages
    {
        get
        {
            lock (_messages)
            {
                return _messages.ToList();
            }
        }
    }

    public IReadOnlyList<EmailMessage> For(string to) => Messages.Where(m => string.Equals(m.To, to, StringComparison.OrdinalIgnoreCase)).ToList();

    public Task SendAsync(EmailMessage message, CancellationToken ct)
    {
        lock (_messages)
        {
            _messages.Add(message);
        }

        return Task.CompletedTask;
    }

    /// <summary>Token from the newest link (…?token=XYZ) emailed to the address.</summary>
    public string LastTokenFor(string to)
    {
        var body = For(to).Last(m => m.TextBody.Contains("token=", StringComparison.Ordinal)).TextBody;
        var start = body.IndexOf("token=", StringComparison.Ordinal) + "token=".Length;
        var end = body.IndexOfAny([' ', '\n', '\r', '&'], start);
        return Uri.UnescapeDataString(end < 0 ? body[start..] : body[start..end]);
    }
}
