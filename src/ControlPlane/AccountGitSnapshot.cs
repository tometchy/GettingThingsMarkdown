namespace GettingThingsMarkdown.ControlPlane;

/// <summary>Closed account portion of tenant.json.age schema 2. Use web JSON
/// camelCase names. The UUID comes from the independently verified signed
/// envelope, never the account payload. This is not a storage or trust API:
/// restore only after signature, tenant binding and witness validation.</summary>
public sealed record AccountGitSnapshot(
    string Email, string PasswordHash, string Plan, long CreatedUnix,
    long? TrialUntilUnix, long? EmailVerifiedUnix, string? VerificationTokenHash,
    long? VerificationExpiresUnix, long? VerificationSentUnix, int GiftQuotaGiB,
    long? GiftQuotaExpiresUnix, long? HistoryHoldUntilUnix, long? PaidUntilUnix,
    string? StripeCustomerId, string? StripeSubscriptionId, string StripeStatus)
{
    public override string ToString() => "AccountGitSnapshot [redacted]";

    public static AccountGitSnapshot Capture(Account a)
    {
        if (a.Id == Guid.Empty || AccountEmail.Canonicalize(a.Email) != a.Email ||
            !PlanCatalog.IsValid(a.Plan) || a.QuotaOverrideBytes is not null)
            throw new InvalidOperationException("account_snapshot_identity_or_legacy_quota");
        if ((a.EmailVerifiedUtc is null && a.TrialUntilUtc != DateTimeOffset.MinValue) ||
            (a.EmailVerifiedUtc is { } verified && (verified < a.CreatedUtc || a.TrialUntilUtc <= verified)))
            throw new InvalidOperationException("account_snapshot_trial_state");
        return new(a.Email, a.PasswordHash, a.Plan, a.CreatedUtc.ToUnixTimeSeconds(),
            a.EmailVerifiedUtc is null ? null : a.TrialUntilUtc.ToUnixTimeSeconds(),
            Unix(a.EmailVerifiedUtc), a.VerificationTokenHash, Unix(a.VerificationExpiresUtc),
            Unix(a.VerificationSentUtc), a.GiftQuotaGiB, Unix(a.GiftQuotaExpiresUtc),
            Unix(a.HistoryHoldUntilUtc), Unix(a.PaidUntilUtc), a.StripeCustomerId,
            a.StripeSubscriptionId, a.StripeStatus);
    }

    public Account Restore(Guid verifiedTenantId)
    {
        var account = new Account
        {
            Id = verifiedTenantId, Email = Email, PasswordHash = PasswordHash, Plan = Plan,
            CreatedUtc = DateTimeOffset.FromUnixTimeSeconds(CreatedUnix),
            TrialUntilUtc = Date(TrialUntilUnix) ?? DateTimeOffset.MinValue,
            EmailVerifiedUtc = Date(EmailVerifiedUnix), VerificationTokenHash = VerificationTokenHash,
            VerificationExpiresUtc = Date(VerificationExpiresUnix),
            VerificationSentUtc = Date(VerificationSentUnix), GiftQuotaGiB = GiftQuotaGiB,
            GiftQuotaExpiresUtc = Date(GiftQuotaExpiresUnix), HistoryHoldUntilUtc = Date(HistoryHoldUntilUnix),
            PaidUntilUtc = Date(PaidUntilUnix), StripeCustomerId = StripeCustomerId,
            StripeSubscriptionId = StripeSubscriptionId, StripeStatus = StripeStatus
        };
        // Do not silently normalize an invalid signed identity or trial state.
        if (Capture(account) != this)
            throw new InvalidOperationException("account_snapshot_roundtrip_mismatch");
        return account;
    }

    private static long? Unix(DateTimeOffset? value) => value?.ToUnixTimeSeconds();
    private static DateTimeOffset? Date(long? value) =>
        value is { } seconds ? DateTimeOffset.FromUnixTimeSeconds(seconds) : null;
}
