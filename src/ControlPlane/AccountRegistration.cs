using Microsoft.AspNetCore.Identity;

namespace GettingThingsMarkdown.ControlPlane;

/// <summary>Account transitions shared by the current API and the future Git
/// transaction. Persistence and sending verification email belong to the caller.</summary>
public static class AccountRegistration
{
    public static (Account Account, string? VerificationToken) Create(Guid id, string email,
        string plan, string password, DateTimeOffset now, bool development, bool longTrial,
        IPasswordHasher<Account> hasher)
    {
        if (id == Guid.Empty || AccountEmail.Canonicalize(email) != email ||
            !PlanCatalog.IsValid(plan))
            throw new ArgumentException("invalid_registration_identity");
        var account = new Account
        {
            Id = id, Email = email, Plan = plan, CreatedUtc = now,
            EmailVerifiedUtc = development ? now : null,
            TrialUntilUtc = development ? TrialPolicy.NewTrialEnd(now, true, longTrial)
                : DateTimeOffset.MinValue
        };
        var token = development ? null : IssueVerification(account, now);
        account.PasswordHash = hasher.HashPassword(account, password);
        return (account, token);
    }

    public static string IssueVerification(Account account, DateTimeOffset now)
    {
        if (account.EmailVerifiedUtc is not null)
            throw new InvalidOperationException("account_already_verified");
        var token = EmailVerificationService.NewToken();
        account.VerificationTokenHash = EmailVerificationService.Hash(token);
        account.VerificationExpiresUtc = now.AddHours(24);
        account.VerificationSentUtc = now;
        return token;
    }

    public static bool TryVerify(Account account, string token, DateTimeOffset now)
    {
        if (account.EmailVerifiedUtc is not null ||
            account.VerificationTokenHash is not { } hash ||
            account.VerificationExpiresUtc is not { } expires || expires <= now ||
            !EmailVerificationService.Matches(token, hash))
            return false;
        account.EmailVerifiedUtc = now;
        account.TrialUntilUtc = TrialPolicy.NewTrialEnd(now, false, false);
        account.VerificationTokenHash = null;
        account.VerificationExpiresUtc = null;
        return true;
    }
}
