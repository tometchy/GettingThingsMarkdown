using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Mail;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Configuration;
using GettingThingsMarkdown.ControlPlane;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace GettingThingsMarkdown.Tests;

[Collection("Integration environment")]
public sealed class GitAccountAuthModeTests
{
    // Tests the real HTTP routes with a private coordinator contract fixture.
    // The native dual Git/age/witness implementation is tested separately in
    // tests/integration/tenant-config.py; this is not a two-host HTTP E2E.
    private sealed class Store(Account account) : IAccountAuthStore
    {
        private AccountGitSnapshot current = AccountGitSnapshot.Capture(account);
        private long version = 1;
        public bool BlockWrites { get; set; }
        public bool RateLimited { get; set; }
        public Account Snapshot => current.Restore(account.Id);
        public int Attempts { get; private set; }

        public Task<AuthAccountRecord?> FindByEmailAsync(string email, CancellationToken ct) =>
            RateLimited ? throw new AccountRateLimitedException() :
            Task.FromResult<AuthAccountRecord?>(email == current.Email
                ? new(Snapshot, version, new string('a', 64)) : null);
        public Task<AuthAccountRecord?> FindByIdAsync(Guid id, CancellationToken ct) =>
            Task.FromResult<AuthAccountRecord?>(id == account.Id
                ? new(Snapshot, version, new string('a', 64)) : null);
        public Task<AuthAccountRecord?> FindForReauthenticationAsync(Guid id, CancellationToken ct) =>
            RateLimited ? throw new AccountRateLimitedException() : FindByIdAsync(id, ct);
        public Task ChangePasswordAsync(AuthAccountRecord record, CancellationToken ct) => SaveAsync(record, ct);
        public Task<bool> CreateAsync(Account candidate, CancellationToken ct)
        {
            Attempts++;
            Assert.Null(candidate.EmailVerifiedUtc);
            Assert.Equal(DateTimeOffset.MinValue, candidate.TrialUntilUtc);
            Assert.NotNull(candidate.VerificationTokenHash);
            throw new AccountStoreUnavailableException();
        }
        public Task SaveAsync(AuthAccountRecord record, CancellationToken ct)
        {
            Attempts++;
            Assert.Equal(version, record.Version);
            if (BlockWrites) throw new AccountStoreUnavailableException();
            current = AccountGitSnapshot.Capture(record.Account);
            version++;
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task GitModeUsesOnlySharedAuthRoutesAndNeverAcksUncommittedWrites()
    {
        var db = Path.Combine(Path.GetTempPath(), "gtm-git-auth-" + Guid.NewGuid() + ".db");
        var settings = new Dictionary<string, string>
        {
            ["GTM_DB"] = "Data Source=" + db,
            ["GTM_JWT_SECRET"] = "isolated-git-auth-tests-only-secret-over-32-bytes",
            ["GTM_GIT_ACCOUNT_CONFIG"] = "/test-only/coordinator.json",
            ["GTM_VERIFICATION_TOKEN_KEY"] = Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes("isolated verification key fixture"))),
            ["GTM_SMTP_HOST"] = "127.0.0.1",
            ["GTM_SMTP_PORT"] = "1",
            ["GTM_SMTP_USERNAME"] = "fixture",
            ["GTM_SMTP_PASSWORD"] = "fixture",
            ["GTM_SMTP_FROM"] = "fixture@example.test",
            ["GTM_PUBLIC_URL"] = "https://example.test",
            ["GTM_DEV_LONG_TRIAL"] = "true"
        };
        var previous = settings.Keys.ToDictionary(k => k, Environment.GetEnvironmentVariable);
        try
        {
            foreach (var (key, value) in settings) Environment.SetEnvironmentVariable(key, value);
            var (seed, verificationToken) = AccountRegistration.Create(Guid.NewGuid(),
                "User@example.test", "basic", "a long fixture password", DateTimeOffset.UtcNow.AddMinutes(-11),
                false, false, new PasswordHasher<Account>());
            var store = new Store(seed) { BlockWrites = true };
            using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(host =>
            {
                host.UseEnvironment("Development");
                host.ConfigureTestServices(services =>
                {
                    services.RemoveAll<IAccountAuthStore>();
                    services.AddSingleton<IAccountAuthStore>(store);
                });
            });
            using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
                { AllowAutoRedirect = false });
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.GetAsync("/readyz")).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/storage/logical-history")).StatusCode);
            using var registration = await client.PostAsJsonAsync("/api/auth/register",
                new { email = "other@example.test", password = "another fixture password", plan = "basic" });
            Assert.Equal(HttpStatusCode.ServiceUnavailable, registration.StatusCode);
            using var resend = await client.PostAsJsonAsync("/api/auth/resend-verification",
                new { email = seed.Email });
            Assert.Equal(HttpStatusCode.ServiceUnavailable, resend.StatusCode);
            Assert.Equal(seed.VerificationTokenHash, store.Snapshot.VerificationTokenHash);
            var link = "/api/auth/verify-email?email=" + Uri.EscapeDataString(seed.Email) +
                "&token=" + Uri.EscapeDataString(verificationToken!);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.GetAsync(link)).StatusCode);
            Assert.Null(store.Snapshot.EmailVerifiedUtc);
            store.BlockWrites = false;
            Assert.Equal(HttpStatusCode.Redirect, (await client.GetAsync(link)).StatusCode);
            Assert.NotNull(store.Snapshot.EmailVerifiedUtc);
            Assert.Null(store.Snapshot.VerificationTokenHash);
            Assert.Equal(4, store.Attempts);
            using var wrong = await client.PostAsJsonAsync("/api/auth/login",
                new { email = seed.Email, password = "wrong" });
            Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
            using var login = await client.PostAsJsonAsync("/api/auth/login",
                new { email = "User@EXAMPLE.TEST", password = "a long fixture password" });
            Assert.Equal(HttpStatusCode.OK, login.StatusCode);
            var response = (await login.Content.ReadFromJsonAsync<AuthResponse>())!;
            Assert.True(response.Account.EmailVerified);
            Assert.False(response.Account.CanWrite);
            Assert.Equal("pre_writer", response.Account.Entitlement);
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", response.AccessToken);
            var view = await client.GetFromJsonAsync<AccountView>("/api/account");
            Assert.Equal(seed.Id, view!.Id);
            Assert.False(view.CanWrite);
            var tenant = await client.GetFromJsonAsync<TenantStatusView>("/api/tenant");
            Assert.Equal("Pending", tenant!.Status);
            Assert.Null(tenant.ServerDeviceId);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.GetAsync("/api/storage/logical-history")).StatusCode);
            Assert.False(File.Exists(db));
            using var scope = factory.Services.CreateScope();
            Assert.Null(scope.ServiceProvider.GetService<AppDb>());
            store.RateLimited = true;
            using var limited = await client.PostAsJsonAsync("/api/auth/login",
                new { email = seed.Email, password = "a long fixture password" });
            Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
            Assert.Equal(4, store.Attempts);
            store.RateLimited = false;
            var change = new { currentPassword = "a long fixture password", newPassword = "a different fixture password" };
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.PostAsJsonAsync("/api/account/password",
                new { currentPassword = "incorrect", newPassword = change.newPassword })).StatusCode);
            var oldHash = store.Snapshot.PasswordHash;
            store.BlockWrites = true;
            Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.PostAsJsonAsync("/api/account/password", change)).StatusCode);
            Assert.Equal(oldHash, store.Snapshot.PasswordHash);
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/api/account")).StatusCode);
            store.BlockWrites = false;
            using var changed = await client.PostAsJsonAsync("/api/account/password", change);
            Assert.Equal(HttpStatusCode.OK, changed.StatusCode);
            Assert.Equal(6, store.Attempts);
            Assert.NotEqual(oldHash, store.Snapshot.PasswordHash);
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/account")).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/tenant")).StatusCode);
            var newSession = (await changed.Content.ReadFromJsonAsync<AuthResponse>())!;
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", newSession.AccessToken);
            Assert.Equal(seed.Id, (await client.GetFromJsonAsync<AccountView>("/api/account"))!.Id);
        }
        finally
        {
            foreach (var (key, value) in previous) Environment.SetEnvironmentVariable(key, value);
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                if (File.Exists(db + suffix)) File.Delete(db + suffix);
        }
    }
    [Theory]
    [InlineData(false, false, false)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(true, true, false)]
    [InlineData(false, true, true)]
    [InlineData(true, true, true)]
    public async Task ResendAfterLostSmtpAckReusesCommittedToken(bool loseBothAcks, bool nativeSmtp,
        bool recoverExisting)
    {
        var db = Path.Combine(Path.GetTempPath(), "gtm-git-ack-" + Guid.NewGuid() + ".db");
        var settings = new Dictionary<string, string>
        {
            ["GTM_DB"] = "Data Source=" + db,
            ["GTM_JWT_SECRET"] = "isolated-git-auth-tests-only-secret-over-32-bytes",
            ["GTM_GIT_ACCOUNT_CONFIG"] = "/test-only/coordinator.json",
            ["GTM_VERIFICATION_TOKEN_KEY"] = Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes("isolated verification key fixture"))),
            ["GTM_SMTP_HOST"] = "127.0.0.1",
            ["GTM_SMTP_PORT"] = "1",
            ["GTM_SMTP_USERNAME"] = "fixture",
            ["GTM_SMTP_PASSWORD"] = "fixture",
            ["GTM_SMTP_FROM"] = "fixture@example.test",
            ["GTM_PUBLIC_URL"] = "https://example.test"
        };
        var previous = settings.Keys.ToDictionary(k => k, Environment.GetEnvironmentVariable);
        try
        {
            foreach (var (key, value) in settings) Environment.SetEnvironmentVariable(key, value);
            var (seed, oldToken) = AccountRegistration.Create(Guid.NewGuid(), "User@example.test",
                "basic", "a long fixture password", DateTimeOffset.UtcNow.AddMinutes(-11),
                false, false, new PasswordHasher<Account>(), recoverExisting
                    ? AccountRegistration.ReadVerificationKey(settings["GTM_VERIFICATION_TOKEN_KEY"]) : null);
            // Simulate process loss after a committed registration: only
            // the signed account fields and independently loaded key survive.
            var store = new Store(AccountGitSnapshot.Capture(seed).Restore(seed.Id));
            var delivered = new List<string>();
            void Accept(string body)
            {
                var match = Regex.Match(body, @"&token=([A-F0-9]{64})");
                Assert.True(match.Success);
                var token = match.Groups[1].Value;
                Assert.Equal(1, store.Attempts);
                Assert.True(EmailVerificationService.Matches(token,
                    store.Snapshot.VerificationTokenHash!));
                delivered.Add(token);
            }
            using var smtp = nativeSmtp ? new NativeVerificationSmtp(loseBothAcks, Accept) : null;
            if (smtp is not null)
                Environment.SetEnvironmentVariable("GTM_SMTP_PORT", smtp.Port.ToString());
            using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(host =>
            {
                host.UseEnvironment("Development");
                host.ConfigureTestServices(services =>
                {
                    services.RemoveAll<IAccountAuthStore>();
                    services.AddSingleton<IAccountAuthStore>(store);
                    if (!nativeSmtp)
                    {
                        services.RemoveAll<EmailVerificationService>();
                        services.AddSingleton(sp => new EmailVerificationService(
                            sp.GetRequiredService<IConfiguration>(), (message, ct) =>
                            {
                                ct.ThrowIfCancellationRequested();
                                Accept(message.Body);
                                if (delivered.Count == 1 || loseBothAcks)
                                    throw new SmtpException(SmtpStatusCode.GeneralFailure, "fixture_lost_smtp_ack");
                                return Task.CompletedTask;
                            }));
                    }
                    // Native cases use the normal DI registration and SmtpClient.
                });
            });
            using var client = factory.CreateClient(new WebApplicationFactoryClientOptions
                { AllowAutoRedirect = false });
            using var resend = await client.PostAsJsonAsync("/api/auth/resend-verification",
                new { email = seed.Email });
            if (smtp is not null) await smtp.Completion;
            Assert.Equal(loseBothAcks ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK, resend.StatusCode);
            Assert.Equal(2, delivered.Count);
            Assert.Equal(delivered[0], delivered[1]);
            if (recoverExisting)
            {
                Assert.Equal(oldToken, delivered[0]);
                Assert.Equal(seed.VerificationExpiresUtc!.Value.ToUnixTimeSeconds(),
                    store.Snapshot.VerificationExpiresUtc!.Value.ToUnixTimeSeconds());
            }
            else Assert.NotEqual(oldToken, delivered[0]);
            Assert.Equal(1, store.Attempts);
            Assert.Null(store.Snapshot.EmailVerifiedUtc);
            // Even two uncertain ACKs never cause a third immediate send or
            // rotate the token. A message accepted by SMTP remains usable.
            using var cooldown = await client.PostAsJsonAsync("/api/auth/resend-verification",
                new { email = seed.Email });
            Assert.Equal(HttpStatusCode.OK, cooldown.StatusCode);
            Assert.Equal(2, delivered.Count);
            Assert.Equal(1, store.Attempts);
            var link = "/api/auth/verify-email?email=" + Uri.EscapeDataString(seed.Email) + "&token=";
            if (!recoverExisting)
                Assert.Equal(HttpStatusCode.BadRequest, (await client.GetAsync(link + oldToken)).StatusCode);
            Assert.Equal(HttpStatusCode.Redirect, (await client.GetAsync(link + delivered[0])).StatusCode);
            Assert.NotNull(store.Snapshot.EmailVerifiedUtc);
            Assert.Null(store.Snapshot.VerificationTokenHash);
            Assert.Equal(2, store.Attempts);
            Assert.False(File.Exists(db));
        }
        finally
        {
            foreach (var (key, value) in previous) Environment.SetEnvironmentVariable(key, value);
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                if (File.Exists(db + suffix)) File.Delete(db + suffix);
        }
    }

}
