using Microsoft.AspNetCore.Identity;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace GettingThingsMarkdown.ControlPlane;

/// <summary>Account transitions shared by the current API and the future Git
/// transaction. Persistence and sending verification email belong to the caller.</summary>
public static class AccountRegistration
{
    public static (Account Account, string? VerificationToken) Create(Guid id, string email,
        string plan, string password, DateTimeOffset now, bool development, bool longTrial,
        IPasswordHasher<Account> hasher, byte[]? verificationKey = null)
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
        var token = development ? null : IssueVerification(account, now, verificationKey);
        account.PasswordHash = hasher.HashPassword(account, password);
        return (account, token);
    }

    // Independent infrastructure key, not the JWT key, routing key,
    // user's password or any user encryption key. The closed Git schema
    // remains hash-only. Seconds are stable across the JSON roundtrip.
    public static byte[] ReadVerificationKey(string? configured)
    {
        try
        {
            if (configured is not null)
            {
                var key = Convert.FromBase64String(configured);
                if (key.Length == 32 && Convert.ToBase64String(key) == configured)
                    return key;
            }
        }
        catch (FormatException) { }
        throw new InvalidOperationException("Configure an independent 32-byte GTM_VERIFICATION_TOKEN_KEY in base64.");
    }

    private static string DeriveToken(Account account, DateTimeOffset expiry, byte[] key)
    {
        if (key.Length != 32 || account.Id == Guid.Empty ||
            AccountEmail.Canonicalize(account.Email) != account.Email)
            throw new InvalidOperationException("invalid_verification_identity_or_key");
        var payload = "gtmd:email-verification:v1:" + account.Id.ToString("N") + ":" +
            expiry.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture) + ":" + account.Email;
        return Convert.ToHexString(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(payload)));
    }

    public static string IssueVerification(Account account, DateTimeOffset now, byte[]? verificationKey = null)
    {
        if (account.EmailVerifiedUtc is not null)
            throw new InvalidOperationException("account_already_verified");
        if (verificationKey is not null && account.VerificationExpiresUtc is { } existingExpiry &&
            existingExpiry.ToUnixTimeSeconds() > now.ToUnixTimeSeconds() &&
            account.VerificationTokenHash is { } existingHash)
        {
            var recovered = DeriveToken(account, existingExpiry, verificationKey);
            if (EmailVerificationService.Matches(recovered, existingHash))
            {
                // Retry after a process restart or uncertain SMTP ACK:
                // preserve the previously issued link and its deadline.
                // The caller must commit the cooldown update before sending.
                account.VerificationSentUtc = now;
                return recovered;
            }
        }
        // Expired token, old random-token snapshot or changed key: the
        // existing resend transition issues a new link after the cooldown.
        var expiry = now.AddHours(24);
        var token = verificationKey is null ? EmailVerificationService.NewToken() :
            DeriveToken(account, expiry, verificationKey);
        account.VerificationTokenHash = EmailVerificationService.Hash(token);
        account.VerificationExpiresUtc = expiry;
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
