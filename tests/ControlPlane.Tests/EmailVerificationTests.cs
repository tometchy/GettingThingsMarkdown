using GettingThingsMarkdown.ControlPlane;
using System.Net.Mail;
using Microsoft.Extensions.Configuration;

namespace GettingThingsMarkdown.Tests;

public sealed class EmailVerificationTests
{
    [Fact]
    public void TokenIsRandomHashedAndTimeSafe()
    {
        var token = EmailVerificationService.NewToken();
        var other = EmailVerificationService.NewToken();
        Assert.Equal(64, token.Length);
        Assert.NotEqual(token, other);
        Assert.True(EmailVerificationService.Matches(token,
            EmailVerificationService.Hash(token)));
        Assert.False(EmailVerificationService.Matches(other,
            EmailVerificationService.Hash(token)));
        Assert.False(EmailVerificationService.Matches("bad", "invalid!"));
    }

    [Fact]
    public void UnverifiedAccountsHaveNoWriteEntitlement()
    {
        var a = new Account { Plan = "basic",
            TrialUntilUtc = DateTimeOffset.UtcNow.AddDays(30) };
        var entitlement = PlanCatalog.View(a, DateTimeOffset.UtcNow);
        Assert.False(entitlement.CanWrite);
        Assert.Equal("email_unverified", entitlement.Entitlement);
    }
    [Fact]
    public async Task PermanentSmtpRejectionIsNotRetried()
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["GTM_SMTP_HOST"] = "127.0.0.1",
            ["GTM_SMTP_USERNAME"] = "fixture",
            ["GTM_SMTP_PASSWORD"] = "fixture",
            ["GTM_SMTP_FROM"] = "fixture@example.test",
            ["GTM_PUBLIC_URL"] = "https://example.test"
        }).Build();
        var attempts = 0;
        var service = new EmailVerificationService(config, (message, ct) =>
        {
            attempts++;
            throw new SmtpException(SmtpStatusCode.MailboxUnavailable);
        });
        await Assert.ThrowsAsync<SmtpException>(() =>
            service.SendAsync("test@example.test", EmailVerificationService.NewToken(), CancellationToken.None));
        Assert.Equal(1, attempts);
        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            service.SendAsync("test@example.test", EmailVerificationService.NewToken(), canceled.Token));
        Assert.Equal(1, attempts);
    }

}
