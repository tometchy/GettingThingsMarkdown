using System.Net;
using System.Net.Mail;
using System.Security.Cryptography;
using System.Text;

namespace GettingThingsMarkdown.ControlPlane;

/// <summary>Email validation is required before any paid cloud tenant is
/// provisioned. Verification tokens are stored only as SHA256; Git-mode
/// recovery derives a token with an independent secret and committed identity.</summary>
public sealed class EmailVerificationService(IConfiguration config)
{
    private readonly Func<MailMessage, CancellationToken, Task>? transport;

    // One transport seam for integration tests; production DI uses the
    // public constructor and the native STARTTLS SMTP client.
    internal EmailVerificationService(IConfiguration config,
        Func<MailMessage, CancellationToken, Task> transport) : this(config)
    {
        this.transport = transport;
    }

    public static string NewToken() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    public static string Hash(string token) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    public static bool Matches(string token, string storedHash)
    {
        if (token.Length > 256) return false;
        try
        {
            byte[] actual = Convert.FromHexString(storedHash);
            var candidate = SHA256.HashData(Encoding.UTF8.GetBytes(token));
            return CryptographicOperations.FixedTimeEquals(candidate, actual);
        }
        catch (FormatException) { return false; }
    }

    public static bool IsConfigured(IConfiguration config) =>
        !string.IsNullOrWhiteSpace(config["GTM_SMTP_HOST"]) &&
        !string.IsNullOrWhiteSpace(config["GTM_SMTP_USERNAME"]) &&
        !string.IsNullOrWhiteSpace(config["GTM_SMTP_PASSWORD"]) &&
        !string.IsNullOrWhiteSpace(config["GTM_SMTP_FROM"]) &&
        Uri.TryCreate(config["GTM_PUBLIC_URL"], UriKind.Absolute, out var uri) &&
        uri.Scheme == Uri.UriSchemeHttps;

    public async Task SendAsync(string address, string token, CancellationToken ct)
    {
        if (!IsConfigured(config))
            throw new InvalidOperationException("SMTP not configured.");
        var url = config["GTM_PUBLIC_URL"]!.TrimEnd('/') +
            "/api/auth/verify-email?email=" + Uri.EscapeDataString(address) +
            "&token=" + Uri.EscapeDataString(token);
        // Retry at most once while the original committed token is still in
        // memory. SMTP may have accepted DATA before its ACK was lost:
        // duplicate mail is safe, but a different token would invalidate it.
        for (var attempt = 0; attempt < 2; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(TimeSpan.FromSeconds(12));
            using var message = new MailMessage(config["GTM_SMTP_FROM"]!, address)
            {
                Subject = "GettingThingsMarkdown — potwierdź adres e-mail / verify email",
                Body = "Otwórz link, aby aktywować miesięczny trial:\n" + url +
                       "\n\nOpen this link to activate your one-month free trial:\n" + url +
                       "\n\nLink wygasa po 24 godzinach / valid for 24 hours."
            };
            try
            {
                if (transport is null) await SendOnceAsync(message, deadline.Token);
                else await transport(message, deadline.Token);
                return;
            }
            catch (Exception ex) when (attempt == 0 && !ct.IsCancellationRequested &&
                (ex is SmtpException smtp &&
                    (smtp.StatusCode == SmtpStatusCode.GeneralFailure ||
                     (int)smtp.StatusCode is >= 400 and < 500) ||
                 ex is OperationCanceledException && deadline.IsCancellationRequested))
            {
                // Transport failure/timeout or transient SMTP error. Open
                // a fresh connection, without changing token or account.
            }
        }
    }

    private async Task SendOnceAsync(MailMessage message, CancellationToken ct)
    {
        using var client = new SmtpClient(config["GTM_SMTP_HOST"]!,
            int.TryParse(config["GTM_SMTP_PORT"], out int port) ? port : 587)
        {
            EnableSsl = true, UseDefaultCredentials = false,
            Credentials = new NetworkCredential(config["GTM_SMTP_USERNAME"],
                config["GTM_SMTP_PASSWORD"]),
            Timeout = 12000
        };
        await client.SendMailAsync(message, ct);
    }
}
