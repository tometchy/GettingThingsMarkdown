using System.Text.Json;
using GettingThingsMarkdown.ControlPlane;
using Microsoft.AspNetCore.Identity;

namespace GettingThingsMarkdown.Tests;

public sealed class AccountGitSnapshotTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1800000000);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private const string Password = "a synthetic long password";

    [Fact]
    public void ActualRegistrationStateRoundTripsBeforeAndAfterVerification()
    {
        var hasher = new PasswordHasher<Account>();
        Guid id = Guid.NewGuid();
        var (account, token) = AccountRegistration.Create(id, "User+tag@example.test",
            "plus", Password, Now, false, true, hasher);
        Assert.NotNull(token);
        Assert.Equal(id, account.Id);
        Assert.False(PlanCatalog.View(account, Now).CanWrite);
        var snapshot = AccountGitSnapshot.Capture(account);
        Assert.Null(snapshot.TrialUntilUnix);
        Assert.Null(snapshot.EmailVerifiedUnix);
        Assert.Equal(84, snapshot.PasswordHash.Length);
        using var document = JsonDocument.Parse(JsonSerializer.SerializeToUtf8Bytes(snapshot, Json));
        string[] fields = ["email", "passwordHash", "plan", "createdUnix", "trialUntilUnix",
            "emailVerifiedUnix", "verificationTokenHash", "verificationExpiresUnix",
            "verificationSentUnix", "giftQuotaGiB", "giftQuotaExpiresUnix", "historyHoldUntilUnix",
            "paidUntilUnix", "stripeCustomerId", "stripeSubscriptionId", "stripeStatus"];
        Assert.Equal(fields.Order(), document.RootElement.EnumerateObject().Select(p => p.Name).Order());
        Assert.DoesNotContain(Password, document.RootElement.GetRawText());
        Assert.DoesNotContain(token!, document.RootElement.GetRawText());
        Assert.DoesNotContain(snapshot.PasswordHash, snapshot.ToString());
        var restored = JsonSerializer.Deserialize<AccountGitSnapshot>(document.RootElement.GetRawText(), Json)!.Restore(id);
        Assert.Equal(DateTimeOffset.MinValue, restored.TrialUntilUtc);
        Assert.Equal(PasswordVerificationResult.Success,
            hasher.VerifyHashedPassword(restored, restored.PasswordHash, Password));
        Assert.False(AccountRegistration.TryVerify(restored, "wrong", Now.AddMinutes(1)));
        var expiry = restored.VerificationExpiresUtc;
        restored.VerificationExpiresUtc = null;
        Assert.False(AccountRegistration.TryVerify(restored, token!, Now.AddMinutes(1)));
        restored.VerificationExpiresUtc = expiry;
        Assert.False(AccountRegistration.TryVerify(restored, token!, Now.AddHours(24)));
        var newToken = AccountRegistration.IssueVerification(restored, Now.AddMinutes(10));
        Assert.False(AccountRegistration.TryVerify(restored, token!, Now.AddMinutes(11)));
        var verified = Now.AddMinutes(11);
        Assert.True(AccountRegistration.TryVerify(restored, newToken, verified));
        Assert.False(AccountRegistration.TryVerify(restored, newToken, verified));
        var active = AccountGitSnapshot.Capture(restored);
        Assert.Equal(verified.AddMonths(1).ToUnixTimeSeconds(), active.TrialUntilUnix);
        Assert.Null(active.VerificationTokenHash);
        Assert.Null(active.VerificationExpiresUnix);
        var reloaded = active.Restore(id);
        Assert.Equal(PlanCatalog.View(restored, verified), PlanCatalog.View(reloaded, verified));
    }

    [Fact]
    public void VerificationRecoveryKeepsDeadlineAndBindsIdentityAcrossSnapshot()
    {
        var key = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var otherKey = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
        var (account, token) = AccountRegistration.Create(Guid.NewGuid(), "User@example.test",
            "basic", Password, Now, false, false, new PasswordHasher<Account>(), key);
        var snapshot = AccountGitSnapshot.Capture(account);
        var restored = snapshot.Restore(account.Id);
        Assert.Equal(token, AccountRegistration.IssueVerification(restored, Now.AddMinutes(11), key));
        Assert.Equal(snapshot.VerificationTokenHash, restored.VerificationTokenHash);
        Assert.Equal(account.VerificationExpiresUtc, restored.VerificationExpiresUtc);
        Assert.Equal(Now.AddMinutes(11), restored.VerificationSentUtc);
        var changedKey = snapshot.Restore(account.Id);
        var replacement = AccountRegistration.IssueVerification(changedKey, Now.AddMinutes(11), otherKey);
        Assert.NotEqual(token, replacement);
        Assert.False(AccountRegistration.TryVerify(changedKey, token!, Now.AddMinutes(12)));
        var changedId = snapshot.Restore(Guid.NewGuid());
        Assert.NotEqual(token, AccountRegistration.IssueVerification(changedId, Now.AddMinutes(11), key));
        var expired = snapshot.Restore(account.Id);
        Assert.NotEqual(token, AccountRegistration.IssueVerification(expired, Now.AddHours(24), key));
        Assert.False(AccountRegistration.TryVerify(restored, token!, Now.AddHours(24)));
        Assert.True(AccountRegistration.TryVerify(restored, token!, Now.AddMinutes(12)));
        Assert.Throws<InvalidOperationException>(() => AccountRegistration.ReadVerificationKey(null));
        Assert.Throws<InvalidOperationException>(() => AccountRegistration.ReadVerificationKey("invalid"));
    }

    [Fact]
    public void SnapshotPreservesEntitlementAndRejectsLegacyQuotaAndInvalidTrial()
    {
        var hasher = new PasswordHasher<Account>();
        var (account, token) = AccountRegistration.Create(Guid.NewGuid(), "dev@example.test",
            "pro", Password, Now, true, true, hasher);
        Assert.Null(token);
        TemporaryQuotaPolicy.Grant(account, 2, 7, Now);
        account.PaidUntilUtc = Now.AddMonths(1);
        account.StripeStatus = "active";
        account.StripeCustomerId = "cus_test";
        account.StripeSubscriptionId = "sub_test";
        account.HistoryHoldUntilUtc = Now.AddDays(10);
        var snapshot = AccountGitSnapshot.Capture(account);
        Assert.Equal(Now.AddYears(100).ToUnixTimeSeconds(), snapshot.TrialUntilUnix);
        var reloaded = snapshot.Restore(account.Id);
        Assert.Equal(snapshot, AccountGitSnapshot.Capture(reloaded));
        Assert.Equal(PlanCatalog.View(account, Now), PlanCatalog.View(reloaded, Now));
        Assert.Throws<InvalidOperationException>(() => (snapshot with { TrialUntilUnix = null }).Restore(account.Id));
        Assert.Throws<InvalidOperationException>(() => (snapshot with { EmailVerifiedUnix = null }).Restore(account.Id));
        Assert.Throws<InvalidOperationException>(() => snapshot.Restore(Guid.Empty));
        account.QuotaOverrideBytes = 1;
        Assert.Throws<InvalidOperationException>(() => AccountGitSnapshot.Capture(account));
    }
}
