using System.ComponentModel.DataAnnotations;
using AuthService.Application.Abstractions;
using MailKit.Net.Smtp;
using MailKit.Security;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using MimeKit;

namespace AuthService.Infrastructure.Email;

public enum EmailProvider
{
    Console,
    Smtp,
}

/// <summary>Section: "Email".</summary>
public sealed class EmailOptions
{
    public const string SectionName = "Email";

    public EmailProvider Provider { get; set; } = EmailProvider.Console;

    [Required, EmailAddress]
    public string FromAddress { get; set; } = "no-reply@auth.local";

    public string FromName { get; set; } = "AuthService";

    public SmtpOptions Smtp { get; set; } = new();
}

public sealed class SmtpOptions
{
    public string Host { get; set; } = "localhost";

    [Range(1, 65535)]
    public int Port { get; set; } = 587;

    /// <summary>"StartTls" (port 587), "SslOnConnect" (port 465) or "None" (only for local tools like MailHog).</summary>
    public string Security { get; set; } = "StartTls";

    public string? Username { get; set; }
    public string? Password { get; set; }
}

/// <summary>
/// Development sender: writes the email to the log instead of sending it.
/// Outside Development only the recipient and subject are logged, never the body (it contains tokens).
/// </summary>
public sealed class ConsoleEmailSender(ILogger<ConsoleEmailSender> logger, IHostEnvironment environment) : IEmailSender
{
    public Task SendAsync(EmailMessage message, CancellationToken ct)
    {
        if (environment.IsDevelopment())
        {
            logger.LogInformation("[DEV EMAIL] To: {To} | Subject: {Subject}\n{Body}", message.To, message.Subject, message.TextBody);
        }
        else
        {
            logger.LogWarning("Email provider is 'Console'; email to {To} with subject '{Subject}' was NOT sent. Configure Email:Provider=Smtp.", message.To, message.Subject);
        }

        return Task.CompletedTask;
    }
}

/// <summary>Sends email through any SMTP server (MailHog locally, SendGrid/SES/Office 365 in production) with MailKit.</summary>
public sealed class SmtpEmailSender(IOptions<EmailOptions> options) : IEmailSender
{
    public async Task SendAsync(EmailMessage message, CancellationToken ct)
    {
        var settings = options.Value;
        var mime = new MimeMessage();
        mime.From.Add(new MailboxAddress(settings.FromName, settings.FromAddress));
        mime.To.Add(MailboxAddress.Parse(message.To));
        mime.Subject = message.Subject;
        mime.Body = new TextPart("plain") { Text = message.TextBody };

        var security = settings.Smtp.Security switch
        {
            "SslOnConnect" => SecureSocketOptions.SslOnConnect,
            "None" => SecureSocketOptions.None,
            _ => SecureSocketOptions.StartTls,
        };

        using var client = new SmtpClient();
        await client.ConnectAsync(settings.Smtp.Host, settings.Smtp.Port, security, ct);
        if (!string.IsNullOrEmpty(settings.Smtp.Username))
        {
            await client.AuthenticateAsync(settings.Smtp.Username, settings.Smtp.Password ?? string.Empty, ct);
        }

        await client.SendAsync(FormatOptions.Default, new MailKit.SendRequest(mime), ct);
        await client.DisconnectAsync(true, ct);
    }
}
