using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using GettingThingsMarkdown.ControlPlane;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(o => o.Limits.MaxRequestBodySize = MailInboxPolicy.MaxRawMailBytes);

string? jwtSecret = builder.Configuration["GTM_JWT_SECRET"];
if (string.IsNullOrWhiteSpace(jwtSecret))
    throw new InvalidOperationException("Set GTM_JWT_SECRET to a random string of at least 32 bytes.");
var tokenService = new TokenService(jwtSecret);
builder.Services.AddSingleton(tokenService);
builder.Services.AddSingleton<IPasswordHasher<Account>, PasswordHasher<Account>>();
// The pre-writer Git auth path is deliberately exclusive: no SQLite or
// provisioning worker is initialized, and unfinished live endpoints are not mapped.
var gitAccountMode = !string.IsNullOrWhiteSpace(builder.Configuration["GTM_GIT_ACCOUNT_CONFIG"]);
byte[]? verificationKey = null;
if (gitAccountMode)
{
    if (!builder.Environment.IsDevelopment())
        throw new InvalidOperationException("Git pre-writer account mode is development-only.");
    if (!EmailVerificationService.IsConfigured(builder.Configuration))
        throw new InvalidOperationException("Git account tests require an isolated verification SMTP configuration.");
    verificationKey = AccountRegistration.ReadVerificationKey(builder.Configuration["GTM_VERIFICATION_TOKEN_KEY"]);
    builder.Services.AddHttpContextAccessor();
    builder.Services.AddScoped<IAccountAuthStore, GitAccountAuthStore>();
    // Verification URLs contain a token. Do not log request query strings.
    builder.Logging.AddFilter("Microsoft.AspNetCore.Hosting.Diagnostics", LogLevel.Warning);
}
else
{
    builder.Services.AddDbContext<AppDb>(o => o.UseSqlite(
        builder.Configuration["GTM_DB"] ?? "Data Source=gtm.sqlite"));
    builder.Services.AddScoped<IAccountAuthStore, PreviewAccountAuthStore>();
    builder.Services.AddScoped<TenantProjection>();
    builder.Services.AddHostedService<ProvisioningWorker>();
}
// Mail is user history. Never auto-expire acknowledged ciphertext.
builder.Services.AddHttpClient<StripeGateway>(client => client.Timeout = TimeSpan.FromSeconds(20));
builder.Services.AddSingleton<EmailVerificationService>();
builder.Services.AddSingleton<RetentionWitnessClient>();
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(o => o.TokenValidationParameters = tokenService.Validation);
builder.Services.AddAuthorization();
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.AddPolicy("auth", context => RateLimitPartition.GetFixedWindowLimiter(
        context.Connection.RemoteIpAddress?.ToString() ?? "unknown", _ =>
            new FixedWindowRateLimiterOptions
            {
                PermitLimit = 10, Window = TimeSpan.FromMinutes(1), QueueLimit = 0
            }));
    // Expensive dual native Git scans have a separate Development budget.
    // No queue, no shared login lockout; production ingress/abuse limits
    // are still required and this local limit is not a distributed quota.
    o.AddPolicy("history-accounting", context => RateLimitPartition.GetFixedWindowLimiter(
        context.Connection.RemoteIpAddress?.ToString() ?? "unknown", _ =>
            new FixedWindowRateLimiterOptions
            {
                PermitLimit = 3, Window = TimeSpan.FromMinutes(1), QueueLimit = 0
            }));
});
builder.Services.AddCors(o => o.AddPolicy("browser", policy =>
{
    var allowed = builder.Configuration["GTM_WEB_ORIGIN"];
    if (!string.IsNullOrWhiteSpace(allowed))
        policy.WithOrigins(allowed).AllowAnyHeader().AllowAnyMethod();
}));

if (!builder.Environment.IsDevelopment() &&
    !EmailVerificationService.IsConfigured(builder.Configuration))
    throw new InvalidOperationException(
        "Production registration requires GTM_SMTP_HOST, GTM_SMTP_FROM, " +
        "GTM_SMTP_USERNAME, GTM_SMTP_PASSWORD and an HTTPS GTM_PUBLIC_URL.");
var app = builder.Build();
// Validate explicitly enabled retention credentials on startup.
if (!gitAccountMode) _ = app.Services.GetRequiredService<RetentionWitnessClient>();
if (!app.Environment.IsDevelopment()) app.UseHsts();
app.UseHttpsRedirection();
app.UseCors("browser");
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.UseDefaultFiles();
app.UseStaticFiles();
app.Use(async (context, next) =>
{
    try { await next(); }
    catch (AccountRateLimitedException) when (!context.Response.HasStarted)
    {
        await Results.Problem("Too many account requests.", statusCode: 429).ExecuteAsync(context);
    }
    catch (AccountStoreUnavailableException) when (!context.Response.HasStarted)
    {
        await Results.Problem("Account temporarily unavailable.", statusCode: 503).ExecuteAsync(context);
    }
});

if (!gitAccountMode)
{
    using var scope = app.Services.CreateScope();
    var accountsDb = scope.ServiceProvider.GetRequiredService<AppDb>();
    await accountsDb.Database.EnsureCreatedAsync();
    // EnsureCreated does not migrate pre-existing SQLite schemas. On an old
    // database, retain every existing subscriber's original quota before
    // activating the new 10/75/500 GiB catalog. This operation is idempotent.
    var connection = accountsDb.Database.GetDbConnection();
    await accountsDb.Database.OpenConnectionAsync();
    bool quotaColumnExists = false;
    using (var inspect = connection.CreateCommand())
    {
        inspect.CommandText = "PRAGMA table_info('Accounts')";
        using var reader = await inspect.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            if (string.Equals(reader.GetString(1), "QuotaOverrideBytes",
                StringComparison.OrdinalIgnoreCase)) quotaColumnExists = true;
        }
    }
    if (!quotaColumnExists)
    {
        await accountsDb.Database.ExecuteSqlRawAsync(
            "ALTER TABLE Accounts ADD COLUMN QuotaOverrideBytes INTEGER NULL");
        await accountsDb.Database.ExecuteSqlRawAsync(
            "UPDATE Accounts SET QuotaOverrideBytes = CASE Plan " +
            "WHEN 'basic' THEN 16106127360 WHEN 'plus' THEN 214748364800 " +
            "WHEN 'pro' THEN 1099511627776 ELSE NULL END " +
            "WHERE QuotaOverrideBytes IS NULL");
    }
    // Grandfather previously created accounts as email-verified. Only accounts
    // registered *after* this migration require a new confirmation token.
    var columns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    using (var inspect = connection.CreateCommand())
    {
        inspect.CommandText = "PRAGMA table_info('Accounts')";
        using var reader = await inspect.ExecuteReaderAsync();
        while (await reader.ReadAsync()) columns.Add(reader.GetString(1));
    }
    if (!columns.Contains("EmailVerifiedUtc"))
    {
        await accountsDb.Database.ExecuteSqlRawAsync(
            "ALTER TABLE Accounts ADD COLUMN EmailVerifiedUtc TEXT NULL");
        await accountsDb.Database.ExecuteSqlRawAsync(
            "UPDATE Accounts SET EmailVerifiedUtc = CreatedUtc WHERE EmailVerifiedUtc IS NULL");
    }
    // Idempotent migration of optional, expiring bonus quota; old users start
    // with zero gift. Never alter their existing base allowance.
    foreach (var field in new[] { ("GiftQuotaGiB", "INTEGER NOT NULL DEFAULT 0"),
                                  ("GiftQuotaExpiresUtc", "TEXT") })
        if (!columns.Contains(field.Item1))
            await accountsDb.Database.ExecuteSqlRawAsync(
                $"ALTER TABLE Accounts ADD COLUMN {field.Item1} {field.Item2}");
    foreach (var field in new[] {
        ("VerificationTokenHash", "TEXT"), ("VerificationExpiresUtc", "TEXT"),
        ("VerificationSentUtc", "TEXT") })
        if (!columns.Contains(field.Item1))
            await accountsDb.Database.ExecuteSqlRawAsync(
                $"ALTER TABLE Accounts ADD COLUMN {field.Item1} {field.Item2} NULL");
    if (!columns.Contains("HistoryHoldUntilUtc"))
        await accountsDb.Database.ExecuteSqlRawAsync(
            "ALTER TABLE Accounts ADD COLUMN HistoryHoldUntilUtc TEXT NULL");
    // EnsureCreated does not add new tables to existing installations.
    // This durable intent table stores only opaque encrypted paths and no passwords.
    await accountsDb.Database.ExecuteSqlRawAsync("""
        CREATE TABLE IF NOT EXISTS "HistoryDeletionIntents" (
            "Id" TEXT NOT NULL CONSTRAINT "PK_HistoryDeletionIntents" PRIMARY KEY,
            "AccountId" TEXT NOT NULL,
            "OpaquePath" TEXT NOT NULL,
            "State" TEXT NOT NULL,
            "RequestedUtc" TEXT NOT NULL,
            "PurgeNotBeforeUtc" TEXT NOT NULL,
            "CanceledUtc" TEXT NULL
        )
        """);
    await accountsDb.Database.ExecuteSqlRawAsync("""
        CREATE UNIQUE INDEX IF NOT EXISTS "IX_HistoryDeletionIntents_AccountId_OpaquePath"
        ON "HistoryDeletionIntents" ("AccountId", "OpaquePath")
        """);
    // Old customer SQLite databases predate encrypted SMTP mailboxes.
    await accountsDb.Database.ExecuteSqlRawAsync("""
        CREATE TABLE IF NOT EXISTS "MailInboxes" (
            "AccountId" TEXT NOT NULL CONSTRAINT "PK_MailInboxes" PRIMARY KEY,
            "LocalPart" TEXT NOT NULL,
            "PublicKeyBase64" TEXT NOT NULL,
            "Enabled" INTEGER NOT NULL,
            "CreatedUtc" TEXT NOT NULL
        )
        """);
    await accountsDb.Database.ExecuteSqlRawAsync("""
        CREATE UNIQUE INDEX IF NOT EXISTS "IX_MailInboxes_LocalPart"
        ON "MailInboxes" ("LocalPart")
        """);
    await accountsDb.Database.ExecuteSqlRawAsync("""
        CREATE TABLE IF NOT EXISTS "EncryptedInboundMails" (
            "Id" TEXT NOT NULL CONSTRAINT "PK_EncryptedInboundMails" PRIMARY KEY,
            "AccountId" TEXT NOT NULL,
            "DedupSha256" TEXT NOT NULL,
            "WrappedKey" BLOB NOT NULL,
            "Nonce" BLOB NOT NULL,
            "Tag" BLOB NOT NULL,
            "Ciphertext" BLOB NOT NULL,
            "ReceivedUtc" TEXT NOT NULL,
            "AcknowledgedUtc" TEXT NULL,
            "StoredInGit" INTEGER NOT NULL DEFAULT 0
        )
        """);
    await accountsDb.Database.ExecuteSqlRawAsync("""
        CREATE UNIQUE INDEX IF NOT EXISTS "IX_EncryptedInboundMails_AccountId_DedupSha256"
        ON "EncryptedInboundMails" ("AccountId", "DedupSha256")
        """);
    // Existing SQLite databases must retain queued encrypted mail when
    // introducing the non-destructive ACK and recovery archive.
    bool hasMailAckColumn = false, hasStoredInGitColumn = false;
    using (var inspect = connection.CreateCommand())
    {
        inspect.CommandText = "PRAGMA table_info('EncryptedInboundMails')";
        using var reader = await inspect.ExecuteReaderAsync();
        while (await reader.ReadAsync())
        {
            hasMailAckColumn |= string.Equals(reader.GetString(1), "AcknowledgedUtc",
                StringComparison.OrdinalIgnoreCase);
            hasStoredInGitColumn |= string.Equals(reader.GetString(1), "StoredInGit",
                StringComparison.OrdinalIgnoreCase);
        }
    }
    if (!hasMailAckColumn)
        await accountsDb.Database.ExecuteSqlRawAsync(
            "ALTER TABLE EncryptedInboundMails ADD COLUMN AcknowledgedUtc TEXT NULL");
    if (!hasStoredInGitColumn)
    {
        await accountsDb.Database.ExecuteSqlRawAsync(
            "ALTER TABLE EncryptedInboundMails ADD COLUMN StoredInGit INTEGER NOT NULL DEFAULT 0");
        // A previous draft stored Git-only rows with empty ciphertext.
        await accountsDb.Database.ExecuteSqlRawAsync(
            "UPDATE EncryptedInboundMails SET StoredInGit = 1 WHERE length(Ciphertext) = 0");
    }
    await accountsDb.Database.CloseConnectionAsync();
}

var clock = TimeProvider.System;
// This explicitly enabled local development mode has a recovery vault but
// must never contact Stripe, even if a developer accidentally supplies keys.
var localPreview = builder.Environment.IsDevelopment() &&
    builder.Configuration.GetValue<bool>("GTM_LOCAL_PREVIEW_VAULT");
app.MapGet("/healthz", () => Results.Ok(new { status = "alive" }));
// Liveness must not be mistaken for a database-backed readiness signal.
if (gitAccountMode)
    app.MapGet("/readyz", () => Results.Json(new { status = "pre_writer_only" }, statusCode: 503));
else
app.MapGet("/readyz", async (AppDb accounts, CancellationToken ct) =>
{
    try
    {
        var ready = await accounts.Database.CanConnectAsync(ct);
        return ready ? Results.Ok(new { status = "ready" }) : Results.StatusCode(503);
    }
    catch (Exception) { return Results.StatusCode(503); }
});
app.MapGet("/api/plans", () => Results.Ok(PlanCatalog.Tiers.Values.Select(p =>
    new { id = p.Id, name = p.Name, quotaBytes = p.QuotaBytes,
        currency = "usd", monthlyCents = p.MonthlyUsdCents,
        annualCents = p.AnnualUsdCents, trialMonths = 1 })));

AccountView AuthView(Account account, DateTimeOffset now)
{
    var view = PlanCatalog.View(account, now);
    return gitAccountMode ? view with { CanWrite = false,
        Entitlement = view.EmailVerified ? "pre_writer" : view.Entitlement } : view;
}

app.MapPost("/api/auth/register", async (RegisterRequest input, IAccountAuthStore store,
    IPasswordHasher<Account> hasher, TokenService tokens,
    EmailVerificationService emailer, CancellationToken ct) =>
{
    var email = AccountEmail.Canonicalize(input.Email);
    var plan = (input.Plan ?? "").Trim().ToLowerInvariant();
    if (email is null ||
        input.Password is null || input.Password.Length < 12 || input.Password.Length > 1024 ||
        !PlanCatalog.IsValid(plan))
        return Results.BadRequest(new { error = "Invalid email, plan or password (minimum 12 characters)." });

    var now = clock.GetUtcNow();
    bool longTrial = app.Environment.IsDevelopment() &&
        builder.Configuration.GetValue<bool>("GTM_DEV_LONG_TRIAL");
    var (account, verificationToken) = AccountRegistration.Create(Guid.NewGuid(), email, plan,
        input.Password, now, app.Environment.IsDevelopment() && !gitAccountMode, longTrial, hasher, verificationKey);
    if (!await store.CreateAsync(account, ct))
        return Results.Conflict(new { error = "Account already exists." });
    if (verificationToken is not null)
    {
        try { await emailer.SendAsync(account.Email, verificationToken, ct); }
        catch (Exception)
        {
            // Account is still unverified (and cannot provision a tenant);
            // the customer can use resend once SMTP is healthy.
            return Results.Problem("Verification email temporarily unavailable.", statusCode: 503);
        }
    }
    return Results.Created("/api/account", new AuthResponse(tokens.Issue(account),
        AuthView(account, now)));
}).RequireRateLimiting("auth");

app.MapGet("/api/auth/verify-email", async (string email, string token,
    IAccountAuthStore store, CancellationToken ct) =>
{
    var normalized = AccountEmail.Canonicalize(email);
    if (normalized is null) return Results.BadRequest(new { error = "Link expired or invalid." });
    var stored = await store.FindByEmailAsync(normalized, ct);
    var account = stored?.Account;
    var now = clock.GetUtcNow();
    if (account is null || !AccountRegistration.TryVerify(account, token, now))
        return Results.BadRequest(new { error = "Link expired or invalid." });
    await store.SaveAsync(stored!, ct);
    return Results.Redirect("/app/?verified=1");
}).RequireRateLimiting("auth");

app.MapPost("/api/auth/resend-verification", async (ResendVerificationRequest request,
    IAccountAuthStore store, EmailVerificationService emailer, CancellationToken ct) =>
{
    var email = AccountEmail.Canonicalize(request.Email);
    if (email is null) return Results.Ok(new { message = "Check your inbox if verification is needed." });
    var stored = await store.FindByEmailAsync(email, ct);
    var account = stored?.Account;
    if (account is null || account.EmailVerifiedUtc is not null)
        return Results.Ok(new { message = "Check your inbox if verification is needed." });
    var now = clock.GetUtcNow();
    if (account.VerificationSentUtc is { } last && now - last < TimeSpan.FromMinutes(10))
        return Results.Ok(new { message = "Check your inbox if verification is needed." });
    var token = AccountRegistration.IssueVerification(account, now, verificationKey);
    await store.SaveAsync(stored!, ct);
    try { await emailer.SendAsync(account.Email, token, ct); }
    catch (Exception) { return Results.Problem("Verification mail unavailable.", statusCode: 503); }
    return Results.Ok(new { message = "Check your inbox if verification is needed." });
}).RequireRateLimiting("auth");

app.MapPost("/api/auth/login", async (LoginRequest input, IAccountAuthStore store,
    IPasswordHasher<Account> hasher, TokenService tokens, CancellationToken ct) =>
{
    var email = AccountEmail.Canonicalize(input.Email);
    if (email is null) return Results.Unauthorized();
    var account = (await store.FindByEmailAsync(email, ct))?.Account;
    if (account is null || input.Password is null ||
        hasher.VerifyHashedPassword(account, account.PasswordHash, input.Password)
            == PasswordVerificationResult.Failed)
        return Results.Unauthorized();
    return Results.Ok(new AuthResponse(tokens.Issue(account),
        AuthView(account, clock.GetUtcNow())));
}).RequireRateLimiting("auth");

var authenticated = app.MapGroup("/api").RequireAuthorization();
// Git mode never authorizes an old credential stamp against a newer
// committed password. Load once per request; never cache across requests.
if (gitAccountMode)
{
    authenticated.AddEndpointFilter(async (invocation, next) =>
    {
        var context = invocation.HttpContext;
        var id = AdminSecurity.UserId(context.User);
        if (id is null) return Results.Unauthorized();
        var store = context.RequestServices.GetRequiredService<IAccountAuthStore>();
        var reauthenticate = context.GetEndpoint()?.Metadata.GetMetadata<PasswordReauthentication>() is not null;
        var record = reauthenticate
            ? await store.FindForReauthenticationAsync(id.Value, context.RequestAborted)
            : await store.FindByIdAsync(id.Value, context.RequestAborted);
        if (record is null || !tokenService.IsCurrent(context.User, record.Account))
            return Results.Unauthorized();
        context.Items[typeof(AuthAccountRecord)] = record;
        return await next(invocation);
    });
}
authenticated.MapGet("/account", async (HttpContext context, IAccountAuthStore store, CancellationToken ct) =>
{
    var id = AdminSecurity.UserId(context.User);
    var account = gitAccountMode ? ((AuthAccountRecord)context.Items[typeof(AuthAccountRecord)]!).Account
        : id is null ? null : (await store.FindByIdAsync(id.Value, ct))?.Account;
    return account is null ? Results.NotFound() :
        Results.Ok(AuthView(account, clock.GetUtcNow()));
});

// The original private writers may already be running. Do not mistake
// signed private runtime readiness for authorization of public routing.
// Keep public readiness false until the remaining stage-2 operations are integrated.
if (gitAccountMode)
{
    authenticated.MapGet("/tenant", () => Results.Ok(new TenantStatusView(
        "Pending", null, "Public device routing is not authorized.", TenantNames.FolderId, null)));
    authenticated.MapPost("/account/password", async (ChangePasswordRequest input, HttpContext context,
        IAccountAuthStore store, IPasswordHasher<Account> hasher, TokenService tokens, CancellationToken ct) =>
    {
        var record = (AuthAccountRecord)context.Items[typeof(AuthAccountRecord)]!;
        var account = record.Account;
        if (input.CurrentPassword is not { Length: >= 1 and <= 1024 } ||
            input.NewPassword is not { Length: >= 12 and <= 1024 } ||
            input.CurrentPassword == input.NewPassword)
            return Results.BadRequest();
        if (account.EmailVerifiedUtc is null ||
            hasher.VerifyHashedPassword(account, account.PasswordHash, input.CurrentPassword)
                == PasswordVerificationResult.Failed)
            return Results.Unauthorized();
        account.PasswordHash = hasher.HashPassword(account, input.NewPassword);
        await store.ChangePasswordAsync(record, ct);
        return Results.Ok(new AuthResponse(tokens.Issue(account), AuthView(account, clock.GetUtcNow())));
    }).WithMetadata(new PasswordReauthentication()).RequireRateLimiting("auth");
    async Task<IResult> GitVaultAsync(HttpContext context, IAccountAuthStore store, CancellationToken ct)
    {
        var record = (AuthAccountRecord)context.Items[typeof(AuthAccountRecord)]!;
        if (store is not GitAccountAuthStore gitStore) return Results.StatusCode(503);
        if (record.Account.EmailVerifiedUtc is null) return Results.StatusCode(403);
        string? ciphertext = null;
        if (HttpMethods.IsPost(context.Request.Method))
        {
            if (!PlanCatalog.View(record.Account, clock.GetUtcNow()).CanWrite)
                return Results.StatusCode(403);
            if (context.Request.ContentLength is null or <= 0 or > 1024)
                return Results.StatusCode(413);
            try
            {
                using var json = await JsonDocument.ParseAsync(context.Request.Body, cancellationToken: ct);
                if (json.RootElement.ValueKind != JsonValueKind.Object ||
                    json.RootElement.EnumerateObject().Count() != 1 ||
                    !json.RootElement.TryGetProperty("ciphertext", out var value) ||
                    value.ValueKind != JsonValueKind.String)
                    return Results.BadRequest();
                ciphertext = value.GetString();
                if (!GitAccountAuthStore.ValidVault(ciphertext)) return Results.BadRequest();
            }
            catch (JsonException) { return Results.BadRequest(); }
        }
        var result = await gitStore.VaultAsync(record, ciphertext, ct);
        return result.Status switch
        {
            200 => Results.Ok(new { ciphertext = result.Ciphertext, replicated = true }),
            404 => Results.NotFound(),
            409 => Results.Conflict(new { error = "Vault not ready or already exists." }),
            403 => Results.StatusCode(403),
            _ => Results.StatusCode(503)
        };
    }
    authenticated.MapGet("/vault", GitVaultAsync);
    authenticated.MapPost("/vault", GitVaultAsync).RequireRateLimiting("auth");
    // Expose an independently measured signed generation, not physical
    // LV bytes, current unanchored content, or a quota-admission guarantee.
    authenticated.MapGet("/storage/logical-history", async (HttpContext context, IAccountAuthStore store,
        CancellationToken ct) =>
    {
        var record = (AuthAccountRecord)context.Items[typeof(AuthAccountRecord)]!;
        if (record.Account.EmailVerifiedUtc is null) return Results.StatusCode(403);
        if (store is not GitAccountAuthStore gitStore) return Results.StatusCode(503);
        var (status, reading) = await gitStore.HistoryAccountingAsync(record, ct);
        if (status != 200) return Results.StatusCode(status);
        if (reading is null) return Results.StatusCode(503);
        var quota = PlanCatalog.View(record.Account, clock.GetUtcNow()).QuotaBytes;
        return Results.Ok(new { reading.Generation, reading.AsOfUnix, reading.LogicalHistoryBytes,
            reading.BlobCount, reading.ObjectCount, reading.Representation, quotaBytes = quota,
            overQuota = reading.LogicalHistoryBytes > quota, admissionEnforced = false });
    }).RequireRateLimiting("history-accounting");
    app.Run();
    return;
}

authenticated.MapGet("/tenant", async (ClaimsPrincipal user, TenantProjection db, CancellationToken ct) =>
{
    var id = AdminSecurity.UserId(user);
    if (id is null) return Results.Unauthorized();
    var tenant = await db.FindAsync(id.Value, ct);
    return Results.Ok(tenant is null
        ? new TenantStatusView("Pending", null, "Provisioning not started.", TenantNames.FolderId, null)
        : new TenantStatusView(tenant.Status, tenant.ServerDeviceId,
            tenant.Status == "Failed" ? tenant.LastError : null, TenantNames.FolderId,
            builder.Configuration["GTM_SYNC_PUBLIC_ADDRESS"]));
});

authenticated.MapGet("/storage", async (ClaimsPrincipal user, TenantProjection states,
    AppDb accounts, CancellationToken ct) =>
{
    var id = AdminSecurity.UserId(user);
    if (id is null) return Results.Unauthorized();
    var tenant = await states.FindAsync(id.Value, ct);
    var account = await accounts.Accounts.FindAsync([id.Value], ct);
    if (tenant is null || account is null || !KubeApi.Available) return Results.StatusCode(503);
    using var kube = new KubeApi();
    var creds = await kube.SecretAsync(tenant.Namespace, "gtm-credentials", ct);
    if (creds is null) return Results.StatusCode(503);
    using var storage = new TenantStorage(tenant.Namespace, creds["sync-api-key"]);
    try { return Results.Ok(await storage.UsageAsync(ct)); }
    catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidOperationException)
    { return Results.StatusCode(503); }
});

authenticated.MapPost("/devices", async (AddDeviceRequest input, ClaimsPrincipal user,
    TenantProjection db, CancellationToken ct) =>
{
    var id = AdminSecurity.UserId(user);
    var tenant = id is null ? null : await db.FindAsync(id.Value, ct);
    if (tenant is null || tenant.Status != "Ready") return Results.Problem(
        "Tenant not yet ready.", statusCode: 409);
    if (!builder.Configuration.GetValue<bool>("GTM_KUBE_ENABLED"))
        return Results.Problem("Kubernetes not enabled.", statusCode: 503);
    using var kube = new KubeApi();
    var credentials = await kube.SecretAsync(tenant.Namespace, "gtm-credentials", ct);
    if (credentials is null) return Results.Problem("Missing tenant credentials.", statusCode: 503);
    using var syncthing = new SyncthingTenantApi(tenant.Namespace, credentials["sync-api-key"]);
    try
    {
        await syncthing.AddDeviceAsync(input.DeviceId, input.Name, ct);
        return Results.Ok(new PairResponse(TenantNames.FolderId,
            tenant.ServerDeviceId ?? await syncthing.DeviceIdAsync(ct),
            builder.Configuration["GTM_SYNC_PUBLIC_ADDRESS"] ?? "",
            "Syncthing Untrusted Device Encryption; key remains on trusted clients"));
    }
    catch (ArgumentException) { return Results.BadRequest(new { error = "Invalid device ID." }); }
    catch (HttpRequestException) { return Results.Problem("Syncthing pairing failed.", statusCode: 503); }
});

authenticated.MapGet("/devices", async (ClaimsPrincipal user,
    TenantProjection db, CancellationToken ct) =>
{
    var id = AdminSecurity.UserId(user);
    var tenant = id is null ? null : await db.FindAsync(id.Value, ct);
    if (tenant is null || tenant.Status != "Ready")
        return Results.Problem("Tenant not ready.", statusCode: 409);
    if (!KubeApi.Available) return Results.Problem("Kubernetes unavailable.", statusCode: 503);
    using var kube = new KubeApi();
    var credentials = await kube.SecretAsync(tenant.Namespace, "gtm-credentials", ct);
    if (credentials is null) return Results.Problem("Tenant unavailable.", statusCode: 503);
    using var sync = new SyncthingTenantApi(tenant.Namespace, credentials["sync-api-key"]);
    return Results.Ok(await sync.ListPairedDeviceIdsAsync(ct));
});

authenticated.MapDelete("/devices/{deviceId}", async (string deviceId,
    ClaimsPrincipal user, TenantProjection db, CancellationToken ct) =>
{
    var id = AdminSecurity.UserId(user);
    var tenant = id is null ? null : await db.FindAsync(id.Value, ct);
    if (tenant is null || tenant.Status != "Ready")
        return Results.Problem("Tenant not ready.", statusCode: 409);
    if (!KubeApi.Available) return Results.Problem("Kubernetes unavailable.", statusCode: 503);
    using var kube = new KubeApi();
    var credentials = await kube.SecretAsync(tenant.Namespace, "gtm-credentials", ct);
    if (credentials is null) return Results.Problem("Tenant unavailable.", statusCode: 503);
    using var sync = new SyncthingTenantApi(tenant.Namespace, credentials["sync-api-key"]);
    try { await sync.RemoveDeviceAsync(deviceId, ct); }
    catch (ArgumentException) { return Results.BadRequest(new { error = "Invalid device ID." }); }
    return Results.NoContent();
});

// Gitea is never reachable directly from untrusted clients. The API exposes
// only bounded read-only encrypted Git objects belonging to the current account.
async Task<IResult> GetHistoryAsync(ClaimsPrincipal user, string? sha, string kind,
    TenantProjection states, CancellationToken ct)
{
    var id = AdminSecurity.UserId(user);
    if (id is null) return Results.Unauthorized();
    var tenant = await states.FindAsync(id.Value, ct, historyOnly: true);
    if (tenant is null || tenant.Status is not ("Ready" or "Suspended"))
        return Results.Problem("History tenant not ready.", statusCode: 409);
    if (sha is not null && !GitHistoryProxy.ValidGitOid(sha))
        return Results.BadRequest(new { error = "Invalid Git SHA." });
    if (!KubeApi.Available)
        return Results.Problem("History access requires Kubernetes.", statusCode: 503);
    using var kube = new KubeApi();
    var cert = await kube.SecretAsync(tenant.Namespace, "history-ca", ct);
    var secrets = await kube.SecretAsync(tenant.Namespace, "gtm-credentials", ct);
    if (cert is null || secrets is null)
        return Results.Problem("Missing tenant history credentials.", statusCode: 503);
    using var history = new GitHistoryProxy(tenant.Namespace,
        cert["tls.crt"], secrets["reader-pass"]);
    try
    {
        string body = kind switch
        {
            "commits" => await history.RecentCommitsAsync(ct),
            "tree" => await history.TreeAsync(sha!, ct),
            "blob" => await history.EncryptedBlobAsync(sha!, ct),
            _ => throw new InvalidOperationException("Unknown history action")
        };
        return Results.Content(body, "application/json");
    }
    catch (HttpRequestException)
    {
        return Results.Problem("Encrypted history unavailable.", statusCode: 503);
    }
    catch (InvalidOperationException)
    {
        return Results.Problem("Encrypted history response rejected.", statusCode: 413);
    }
}

authenticated.MapGet("/history/commits", (ClaimsPrincipal user,
    TenantProjection states, CancellationToken ct) =>
    GetHistoryAsync(user, null, "commits", states, ct));
authenticated.MapGet("/history/tree/{sha}", (ClaimsPrincipal user, string sha,
    TenantProjection states, CancellationToken ct) =>
    GetHistoryAsync(user, sha, "tree", states, ct));
authenticated.MapGet("/history/blob/{sha}", (ClaimsPrincipal user, string sha,
    TenantProjection states, CancellationToken ct) =>
    GetHistoryAsync(user, sha, "blob", states, ct));


// Stage 1 development-only, create-once encrypted vault. Authentication
// and recovery code remain separate; the API never receives a recovery key.
async Task<IResult> PreviewVaultAsync(HttpContext context, ClaimsPrincipal user,
    TenantProjection states, AppDb accounts, CancellationToken ct)
{
    if (!localPreview || !KubeApi.Available)
        return Results.NotFound();
    var id = AdminSecurity.UserId(user);
    if (id is null) return Results.Unauthorized();
    var account = await accounts.Accounts.FindAsync([id.Value], ct);
    var tenant = await states.FindAsync(id.Value, ct);
    if (account is null || tenant is null || tenant.Status is not ("Ready" or "Suspended"))
        return Results.Problem("Vault tenant not ready.", statusCode: 409);
    string? ciphertext = null;
    if (HttpMethods.IsPost(context.Request.Method))
    {
        if (!PlanCatalog.View(account, clock.GetUtcNow()).CanWrite || tenant.Status != "Ready")
            return Results.StatusCode(403);
        if (context.Request.ContentLength is null or <= 0 or > 1024)
            return Results.StatusCode(413);
        try
        {
            using var json = await JsonDocument.ParseAsync(context.Request.Body, cancellationToken: ct);
            if (json.RootElement.ValueKind != JsonValueKind.Object ||
                json.RootElement.EnumerateObject().Count() != 1 ||
                !json.RootElement.TryGetProperty("ciphertext", out var value) ||
                value.ValueKind != JsonValueKind.String)
                return Results.BadRequest();
            ciphertext = value.GetString();
            if (ciphertext is null || ciphertext.Length != 188) return Results.BadRequest();
            var bytes = Convert.FromBase64String(ciphertext);
            if (bytes.Length != 141 || !bytes.AsSpan(0, 5).SequenceEqual("GTMV\u0001"u8))
                return Results.BadRequest();
        }
        catch (Exception ex) when (ex is JsonException or FormatException)
        { return Results.BadRequest(); }
    }
    try
    {
        var result = await TenantMailFiles.VaultAsync(id.Value, ciphertext, ct);
        return result.Status switch
        {
            200 => Results.Content(result.Body, "application/json"),
            404 => Results.NotFound(),
            409 => Results.Conflict(new { error = "Vault already exists or historical data prevents initialization." }),
            _ => Results.Problem("Vault replicas not available or inconsistent.", statusCode: 503)
        };
    }
    catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or TaskCanceledException)
    { return Results.Problem("Vault unavailable.", statusCode: 503); }
}
authenticated.MapGet("/vault", PreviewVaultAsync);
authenticated.MapPost("/vault", PreviewVaultAsync).RequireRateLimiting("auth");

//// HISTORY PROTECTION (fail-closed: intent/undo only; no privileged Git rewrite yet).
// The frontend supplies the encrypted Git-relative path, never a plaintext name.
// Access to historical ciphertext remains independent of paid entitlement.
authenticated.MapGet("/history/deletion-requests", async (
    ClaimsPrincipal user, AppDb db, CancellationToken ct) =>
{
    var id = AdminSecurity.UserId(user);
    var account = id is null ? null : await db.Accounts.FindAsync([id.Value], ct);
    if (account is null) return Results.NotFound();
    var intents = await db.HistoryDeletionIntents.AsNoTracking()
        .Where(x => x.AccountId == account.Id).ToListAsync(ct);
    return Results.Ok(new {
        tenantHoldUntilUtc = account.HistoryHoldUntilUtc,
        physicalPurgeAvailable = false,
        notice = "Removal from Git history is NOT yet implemented. Dates are minimum local intent deadlines, not proof of dual witness confirmation. No automatic purge occurs.",
        requests = intents.OrderByDescending(x => x.RequestedUtc).Take(100).Select(x =>
            new HistoryDeletionView(x.Id, x.OpaquePath, x.State, x.RequestedUtc,
                x.PurgeNotBeforeUtc,
                HistoryProtectionPolicy.EffectiveNotBefore(x, account), false))
    });
});

authenticated.MapPost("/history/deletion-requests", async (
    RequestHistoryDeletion request, ClaimsPrincipal user, AppDb db,
    IPasswordHasher<Account> hasher, RetentionWitnessClient retention, CancellationToken ct) =>
{
    var id = AdminSecurity.UserId(user);
    if (id is null) return Results.Unauthorized();
    var account = await db.Accounts.FindAsync([id.Value], ct);
    if (account is null) return Results.NotFound();
    // Every request requires fresh verification; a 12-hour bearer alone is
    // insufficient. Neither password nor decrypted name is ever persisted.
    if (request.Password is null || request.Password.Length > 1024 ||
        hasher.VerifyHashedPassword(account, account.PasswordHash, request.Password)
            == PasswordVerificationResult.Failed)
        return Results.Unauthorized();
    if (!HistoryProtectionPolicy.ValidOpaquePath(request.OpaquePath))
        return Results.BadRequest(new { error = "Provide a valid encrypted relative path." });
    var existing = await db.HistoryDeletionIntents.SingleOrDefaultAsync(x =>
        x.AccountId == id.Value && x.OpaquePath == request.OpaquePath, ct);
    var now = clock.GetUtcNow();
    if (existing is null)
    {
        if (await db.HistoryDeletionIntents.CountAsync(x =>
            x.AccountId == id.Value && x.State == "Pending", ct) >= 100)
            return Results.Problem("Maximum 100 pending requests per account.", statusCode: 429);
        existing = HistoryProtectionPolicy.New(account.Id, request.OpaquePath, now);
        db.HistoryDeletionIntents.Add(existing);
    }
    else if (existing.State == "Canceled")
        HistoryProtectionPolicy.RestartCanceled(existing, now);
    else if (existing.State != "Pending")
        return Results.Conflict(new { error = "Path already processed." });
    else
    {
        if (!await retention.OpenAsync(existing, ct))
            return Results.Problem("Intent saved; witness protection not confirmed. Retry the same request.", statusCode: 503);
        return Results.Accepted($"/api/history/deletion-requests/{existing.Id}",
            new HistoryDeletionView(existing.Id, existing.OpaquePath, existing.State,
                existing.RequestedUtc, existing.PurgeNotBeforeUtc,
                HistoryProtectionPolicy.EffectiveNotBefore(existing, account), false));
    }

    db.Audit.Add(new AuditEntry { AccountId = account.Id,
        Action = "history-deletion-intent", Actor = "account-password",
        OccurredUtc = now,
        Details = $"intent={existing.Id};encryptedPathSha256Prefix={HistoryProtectionPolicy.Fingerprint(existing.OpaquePath)};notBefore={existing.PurgeNotBeforeUtc:O}" });
    try { await db.SaveChangesAsync(ct); }
    catch (DbUpdateException)
    {
        return Results.Conflict(new { error = "Concurrent request; reload history protection status." });
    }
    // Only publish the exact persisted, freshly password-authorized attempt.
    // Failure is retryable; no physical purge or confirmation is implied.
    if (!await retention.OpenAsync(existing, ct))
        return Results.Problem("Intent saved; witness protection not confirmed. Retry the same request.", statusCode: 503);
    return Results.Accepted($"/api/history/deletion-requests/{existing.Id}",
        new HistoryDeletionView(existing.Id, existing.OpaquePath, existing.State,
            existing.RequestedUtc, existing.PurgeNotBeforeUtc,
            HistoryProtectionPolicy.EffectiveNotBefore(existing, account), false));
}).RequireRateLimiting("auth");

authenticated.MapDelete("/history/deletion-requests/{requestId:guid}", async (
    Guid requestId, ClaimsPrincipal user, AppDb db, RetentionWitnessClient retention, CancellationToken ct) =>
{
    var id = AdminSecurity.UserId(user);
    if (id is null) return Results.Unauthorized();
    var intent = await db.HistoryDeletionIntents.SingleOrDefaultAsync(x =>
        x.Id == requestId && x.AccountId == id.Value, ct);
    if (intent is null) return Results.NotFound();
    if (intent.State != "Pending")
        return Results.Conflict(new { error = "Request is not pending." });
    var now = clock.GetUtcNow();
    if (!await retention.CancelAsync(intent, ct))
        return Results.Problem("Witness unavailable; cancellation not confirmed. Retry.", statusCode: 503);
    HistoryProtectionPolicy.Cancel(intent, now);
    db.Audit.Add(new AuditEntry { AccountId = id.Value,
        Action = "history-deletion-undone", Actor = "account",
        OccurredUtc = now, Details = $"intent={intent.Id}" });
    await db.SaveChangesAsync(ct);
    return Results.NoContent();
});


// Store mailbox settings encrypted under two independent recovery public keys.
async Task<bool> PersistMailSettingsAsync(MailInbox inbox, CancellationToken ct)
{
    if (!builder.Configuration.GetValue<bool>("GTM_KUBE_ENABLED"))
        return builder.Environment.IsDevelopment();
    if (!TenantManifests.ValidRecoveryRecipients(builder.Configuration["GTM_RECOVERY_AGE_RECIPIENT"]))
        return builder.Environment.IsDevelopment(); // kind without real recovery identities
    try { await TenantMailFiles.PersistSettingsAsync(inbox, ct); return true; }
    catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or TaskCanceledException)
    { return false; }
}

// NEW: The SMTP gateway encrypts at ingest, without the Syncthing E2EE
// secret or any tenant private key. A local trusted client imports the
// decrypted task into its ordinary Syncthing Send/Receive workspace.
authenticated.MapGet("/mail/inbox", async (ClaimsPrincipal user, AppDb db,
    CancellationToken ct) =>
{
    var id = AdminSecurity.UserId(user);
    var account = id is null ? null : await db.Accounts.FindAsync([id.Value], ct);
    if (account is null) return Results.NotFound();
    if (!MailInboxPolicy.IsEligible(account, clock.GetUtcNow()))
        return Results.StatusCode(403);
    var domain = builder.Configuration["GTM_INBOUND_MAIL_DOMAIN"];
    if (string.IsNullOrWhiteSpace(domain))
        return Results.Problem("Inbound mail is not configured.", statusCode: 503);
    var inbox = await db.MailInboxes.FindAsync([account.Id], ct);
    if (inbox is null)
        return Results.Ok(new MailInboxView(false, "", 0, false));
    var pending = await db.EncryptedInboundMails.CountAsync(x =>
        x.AccountId == account.Id && x.AcknowledgedUtc == null && !x.StoredInGit, ct);
    return Results.Ok(new MailInboxView(inbox.Enabled,
        inbox.LocalPart + "@" + domain, pending, true));
});

authenticated.MapPost("/mail/inbox", async (RegisterMailInbox request, ClaimsPrincipal user,
    AppDb db, IPasswordHasher<Account> hasher, CancellationToken ct) =>
{
    var id = AdminSecurity.UserId(user);
    var account = id is null ? null : await db.Accounts.FindAsync([id.Value], ct);
    if (account is null) return Results.NotFound();
    if (!MailInboxPolicy.IsEligible(account, clock.GetUtcNow()))
        return Results.StatusCode(403);
    var domain = builder.Configuration["GTM_INBOUND_MAIL_DOMAIN"];
    if (string.IsNullOrWhiteSpace(domain))
        return Results.Problem("Inbound mail domain is not configured.", statusCode: 503);
    var publicKey = request.PublicKeyBase64 ?? "";
    if (!MailEncryption.ValidatePublicKey(publicKey))
        return Results.BadRequest(new { error = "Expected 3072/4096-bit RSA SPKI public key." });
    var inbox = await db.MailInboxes.FindAsync([account.Id], ct);
    if (inbox is not null && !MailKeySet.Read(inbox.PublicKeyBase64).Contains(publicKey, StringComparer.Ordinal))
    {
        if (string.IsNullOrEmpty(request.Password) || request.Password.Length > 1024 ||
            hasher.VerifyHashedPassword(account, account.PasswordHash, request.Password) == PasswordVerificationResult.Failed)
            return Results.Conflict(new { error = "Reauthenticate to add this device's independent key." });
        try { inbox.PublicKeyBase64 = MailKeySet.Append(inbox.PublicKeyBase64, publicKey); }
        catch (InvalidOperationException) { return Results.Conflict(new { error = "Mailbox device limit reached." }); }
        db.Audit.Add(new AuditEntry { AccountId = account.Id, Action = "mail-device-key-added",
            Actor = "account-password", OccurredUtc = clock.GetUtcNow(), Details = "Independent public key" });
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateConcurrencyException) { return Results.Conflict(new { error = "Concurrent key registration; retry." }); }
    }
    if (inbox is null)
    {
        inbox = new MailInbox {
            AccountId = account.Id, PublicKeyBase64 = publicKey,
            LocalPart = MailInboxPolicy.NewLocalPart(), Enabled = true,
            CreatedUtc = clock.GetUtcNow()
        };
        db.MailInboxes.Add(inbox);
        await db.SaveChangesAsync(ct);
        db.Audit.Add(new AuditEntry { AccountId = account.Id,
            Action = "mail-inbox-created", Actor = "account",
            OccurredUtc = clock.GetUtcNow(), Details = "rsa3072-public-key" });
        await db.SaveChangesAsync(ct);
    }
    if (!await PersistMailSettingsAsync(inbox, ct))
        return Results.StatusCode(503);
    return Results.Ok(new MailInboxView(inbox.Enabled,
        inbox.LocalPart + "@" + domain,
        await db.EncryptedInboundMails.CountAsync(x =>
            x.AccountId == account.Id && x.AcknowledgedUtc == null && !x.StoredInGit, ct),
        true));
}).RequireRateLimiting("auth");

authenticated.MapPost("/mail/inbox/rotate-address", async (RotateMailAddress request,
    ClaimsPrincipal user, AppDb db, IPasswordHasher<Account> hasher, CancellationToken ct) =>
{
    var id = AdminSecurity.UserId(user);
    var account = id is null ? null : await db.Accounts.FindAsync([id.Value], ct);
    if (account is null) return Results.NotFound();
    if (!MailInboxPolicy.IsEligible(account, clock.GetUtcNow()))
        return Results.StatusCode(403);
    if (string.IsNullOrEmpty(request.Password) ||
        hasher.VerifyHashedPassword(account, account.PasswordHash, request.Password) ==
            PasswordVerificationResult.Failed)
        return Results.Unauthorized();
    var inbox = await db.MailInboxes.FindAsync([account.Id], ct);
    if (inbox is null) return Results.NotFound();
    inbox.LocalPart = MailInboxPolicy.NewLocalPart();
    inbox.Enabled = true;
    db.Audit.Add(new AuditEntry { AccountId = account.Id, Action = "mail-alias-rotated",
        Actor = "account-password", OccurredUtc = clock.GetUtcNow(),
        Details = "Old alias disabled; no private key change." });
    await db.SaveChangesAsync(ct);
    if (!await PersistMailSettingsAsync(inbox, ct))
        return Results.StatusCode(503);
    return Results.Ok(new MailInboxView(true,
        inbox.LocalPart + "@" + builder.Configuration["GTM_INBOUND_MAIL_DOMAIN"],
        await db.EncryptedInboundMails.CountAsync(x =>
            x.AccountId == account.Id && x.AcknowledgedUtc == null && !x.StoredInGit, ct), true));
}).RequireRateLimiting("auth");

// Discover new mail directly from the same tenant Git history used for notes.
// The authenticated account determines the repository; clients never receive
// Git writer credentials or read an arbitrary tenant/path.
async Task<IResult> ReadGitMailAsync(ClaimsPrincipal user, TenantProjection states,
    string? revision, int page, string? digest, CancellationToken ct)
{
    var id = AdminSecurity.UserId(user);
    if (id is null) return Results.Unauthorized();
    if (page < 1 || page > 100000 ||
        (revision is not null && !GitHistoryProxy.ValidGitOid(revision)) ||
        (digest is not null && (!GitHistoryProxy.ValidMailDigest(digest) || revision is null)))
        return Results.BadRequest();
    if (!builder.Configuration.GetValue<bool>("GTM_KUBE_ENABLED"))
        return builder.Environment.IsDevelopment() && digest is null
            ? Results.Ok(new GitMailPage(null, [], false))
            : Results.StatusCode(503);
    var tenant = await states.FindAsync(id.Value, ct, historyOnly: true);
    if (tenant is null || tenant.Status is not ("Ready" or "Suspended"))
        return Results.StatusCode(409);
    if (!KubeApi.Available) return Results.StatusCode(503);
    using var kube = new KubeApi();
    var cert = await kube.SecretAsync(tenant.Namespace, "history-ca", ct);
    var secrets = await kube.SecretAsync(tenant.Namespace, "gtm-credentials", ct);
    if (cert is null || secrets is null) return Results.StatusCode(503);
    using var history = new GitHistoryProxy(tenant.Namespace, cert["tls.crt"], secrets["reader-pass"]);
    try
    {
        if (digest is null)
            return Results.Ok(await history.MailPageAsync(revision, page, ct));
        return Results.Content(await history.MailFileAsync(revision!, digest, ct), "application/json");
    }
    catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound)
    { return Results.NotFound(); }
    catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or
        System.Text.Json.JsonException or TaskCanceledException)
    { return Results.StatusCode(503); }
}

authenticated.MapGet("/history/mail", (ClaimsPrincipal user, TenantProjection states,
    string? revision, int? page, CancellationToken ct) =>
    ReadGitMailAsync(user, states, revision, page ?? 1, null, ct));
authenticated.MapGet("/history/mail/{digest}", (ClaimsPrincipal user, TenantProjection states,
    string digest, string? revision, CancellationToken ct) =>
    ReadGitMailAsync(user, states, revision, 1, digest, ct));

// Legacy SQLite envelopes only. New deliveries are discovered via Git.
authenticated.MapGet("/mail/messages", async (int? skip, ClaimsPrincipal user, AppDb db,
    CancellationToken ct) =>
{
    var id = AdminSecurity.UserId(user);
    var account = id is null ? null : await db.Accounts.FindAsync([id.Value], ct);
    if (account is null) return Results.NotFound();
    if (!MailInboxPolicy.IsEligible(account, clock.GetUtcNow()))
        return Results.StatusCode(403);
    if (skip is < 0 or > MailInboxPolicy.MaxPendingMessages) return Results.BadRequest();
    var messages = await db.EncryptedInboundMails.AsNoTracking()
        .Where(x => x.AccountId == account.Id && x.AcknowledgedUtc == null && !x.StoredInGit)
        .OrderBy(x => x.Id).Skip(skip ?? 0).Take(1).ToListAsync(ct);
    return Results.Ok(messages.Select(MailEncryption.View).ToArray());
});

// A device can re-import mail after losing its local folder during the
// recovery window. Archived bodies remain ciphertext and are tenant-scoped.
authenticated.MapGet("/mail/messages/archived", async (
    int? skip, ClaimsPrincipal user, AppDb db, CancellationToken ct) =>
{
    var id = AdminSecurity.UserId(user);
    if (id is null) return Results.Unauthorized();
    if (skip is < 0)
        return Results.BadRequest(new { error = "Invalid archive offset." });
    var mails = await db.EncryptedInboundMails.AsNoTracking()
        .Where(x => x.AccountId == id.Value && x.AcknowledgedUtc != null && !x.StoredInGit)
        .OrderBy(x => x.Id).Skip(skip ?? 0).Take(1).ToListAsync(ct);
    return Results.Ok(mails.Select(MailEncryption.View).ToArray());
});

authenticated.MapDelete("/mail/messages/{messageId:guid}", async (Guid messageId,
    ClaimsPrincipal user, AppDb db, CancellationToken ct) =>
{
    var id = AdminSecurity.UserId(user);
    if (id is null) return Results.Unauthorized();
    var message = await db.EncryptedInboundMails.SingleOrDefaultAsync(x =>
        x.Id == messageId && x.AccountId == id.Value, ct);
    if (message is null) return Results.NoContent(); // Retry after ACK is safe.
    // Do NOT erase a message merely because it was written to a local disk.
    // The Syncthing/Git replicas may still be offline. Acknowledgement moves
    // it into the recoverable encrypted archive, without changing ciphertext.
    if (message.AcknowledgedUtc is null)
    {
        message.AcknowledgedUtc = clock.GetUtcNow();
        await db.SaveChangesAsync(ct);
    }
    return Results.NoContent();
});

// Internal endpoints must be reachable only from the SMTP gateway network
// identity. The dedicated ingress token is NOT an administrator or account key.
bool MailGatewayAuthorized(HttpContext context)
{
    var expected = builder.Configuration["GTM_MAIL_INGRESS_TOKEN"];
    var supplied = context.Request.Headers["X-GTM-Mail-Token"].ToString();
    if (string.IsNullOrWhiteSpace(expected) || expected.Length < 32 ||
        string.IsNullOrWhiteSpace(supplied)) return false;
    return CryptographicOperations.FixedTimeEquals(
        System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(expected)),
        System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(supplied)));
}

app.MapGet("/internal/mail/recipient", async (
    string recipient, HttpContext context, AppDb db, CancellationToken ct) =>
{
    if (!MailGatewayAuthorized(context)) return Results.Unauthorized();
    if (!MailInboxPolicy.ValidRecipient(recipient,
            builder.Configuration["GTM_INBOUND_MAIL_DOMAIN"], out var localPart))
        return Results.NotFound();
    var inbox = await db.MailInboxes.AsNoTracking()
        .SingleOrDefaultAsync(x => x.LocalPart == localPart && x.Enabled, ct);
    var account = inbox is null ? null : await db.Accounts.FindAsync([inbox.AccountId], ct);
    if (account is null || !MailInboxPolicy.IsEligible(account, clock.GetUtcNow()))
        return Results.NotFound();
    return Results.Ok(new { accepted = true });
});

app.MapPost("/internal/mail/receive", async (
    string recipient, HttpContext context, AppDb db, CancellationToken ct) =>
{
    if (!MailGatewayAuthorized(context)) return Results.Unauthorized();
    if (!MailInboxPolicy.ValidRecipient(recipient,
            builder.Configuration["GTM_INBOUND_MAIL_DOMAIN"], out var localPart))
        return Results.NotFound();
    var inbox = await db.MailInboxes.AsNoTracking()
        .SingleOrDefaultAsync(x => x.LocalPart == localPart && x.Enabled, ct);
    var account = inbox is null ? null : await db.Accounts.FindAsync([inbox.AccountId], ct);
    if (account is null || !MailInboxPolicy.IsEligible(account, clock.GetUtcNow()))
        return Results.NotFound();
    if (context.Request.ContentLength is > MailInboxPolicy.MaxRawMailBytes)
        return Results.StatusCode(413);
    await using var raw = new MemoryStream();
    var buffer = new byte[16384];
    int received;
    while ((received = await context.Request.Body.ReadAsync(buffer.AsMemory(), ct)) > 0)
    {
        if (raw.Length + received > MailInboxPolicy.MaxRawMailBytes)
            return Results.StatusCode(413);
        raw.Write(buffer, 0, received);
    }
    if (raw.Length == 0) return Results.BadRequest();
    byte[] bytes = raw.ToArray();
    var digest = Convert.ToHexString(
        System.Security.Cryptography.SHA256.HashData(bytes));
    var now = clock.GetUtcNow();
    bool gitBacked = builder.Configuration.GetValue<bool>("GTM_KUBE_ENABLED");
    // New deliveries are deduplicated and rate-limited atomically by the
    // single tenant Git writer, not by a second SQLite delivery index.
    if (!gitBacked)
    {
        if (await db.EncryptedInboundMails.AnyAsync(x =>
                x.AccountId == account.Id && x.DedupSha256 == digest, ct))
            return Results.Ok(new { duplicate = true });
        var messages = await db.EncryptedInboundMails.AsNoTracking()
            .Where(x => x.AccountId == account.Id)
            .Select(x => x.ReceivedUtc).ToListAsync(ct);
        if (messages.Count >= MailInboxPolicy.MaxRetainedMessages ||
            await db.EncryptedInboundMails.CountAsync(x =>
                x.AccountId == account.Id && x.AcknowledgedUtc == null && !x.StoredInGit, ct)
                >= MailInboxPolicy.MaxPendingMessages ||
            messages.Count(x => x >= now.AddDays(-1)) >= MailInboxPolicy.MaxDailyMessages)
            return Results.StatusCode(429);
    }
    EncryptedInboundMail encrypted;
    try { encrypted = await MailEncryption.EncryptAsync(account.Id,
        inbox!.PublicKeyBase64, bytes, now, ct); }
    catch (Exception ex) when (ex is ArgumentException or MimeKit.ParseException)
    {
        return Results.BadRequest(new { error = "Invalid MIME message." });
    }
    finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
    if (builder.Configuration.GetValue<bool>("GTM_KUBE_ENABLED"))
    {
        if (!KubeApi.Available) return Results.StatusCode(503);
        try
        {
            if (!await PersistMailSettingsAsync(inbox!, ct)) return Results.StatusCode(503);
            await TenantMailFiles.PersistAsync(account.Id, PlanCatalog.EffectiveQuotaBytes(account, now), digest,
                MailEncryption.View(encrypted), ct);
            // Both Git replicas contain the mail. No SQLite delivery row is
            // needed or written, including on retry after losing an HTTP ACK.
            return Results.Ok(new { stored = true });
        }
        catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or TaskCanceledException)
        { return Results.StatusCode(503); }
    }
    else if (!builder.Environment.IsDevelopment())
        return Results.StatusCode(503);
    db.EncryptedInboundMails.Add(encrypted);
    try { await db.SaveChangesAsync(ct); }
    catch (DbUpdateException) { return Results.Conflict(new { error = "Retry mail delivery." }); }
    return Results.Ok(new { stored = true });
});

authenticated.MapPost("/billing/checkout", async (CheckoutRequest request,
    ClaimsPrincipal user, AppDb db, StripeGateway stripe, CancellationToken ct) =>
{
    if (localPreview)
        return Results.Conflict(new { error = "Payments disabled in local preview." });
    var id = AdminSecurity.UserId(user);
    var account = id is null ? null : await db.Accounts.FindAsync([id.Value], ct);
    if (account is null) return Results.NotFound();
    if (account.EmailVerifiedUtc is null)
        return Results.Conflict(new { error = "Confirm your email before checkout." });
    var plan = (request.Plan ?? "").ToLowerInvariant();
    if (!PlanCatalog.IsValid(plan) || !PlanCatalog.ValidInterval(request.BillingInterval))
        return Results.BadRequest(new { error = "Unknown plan or billing interval." });
    if (!stripe.Configured) return Results.Problem("Stripe is not configured.", statusCode: 503);
    if (account.StripeStatus == "active" && account.PaidUntilUtc > clock.GetUtcNow())
        return Results.Conflict(new { error = "Subscription is active. Use the billing portal to change plans." });
    try { return Results.Ok(await stripe.CheckoutAsync(account, plan, request.BillingInterval, ct)); }
    catch (InvalidOperationException) { return Results.Problem("Checkout unavailable.", statusCode: 503); }
});

authenticated.MapPost("/billing/portal", async (ClaimsPrincipal user, AppDb db,
    StripeGateway stripe, CancellationToken ct) =>
{
    if (localPreview)
        return Results.Conflict(new { error = "Payments disabled in local preview." });
    var id = AdminSecurity.UserId(user);
    var account = id is null ? null : await db.Accounts.FindAsync([id.Value], ct);
    if (account is null) return Results.NotFound();
    if (!stripe.Configured || account.StripeCustomerId is null)
        return Results.Problem("Customer portal unavailable.", statusCode: 503);
    try { return Results.Ok(await stripe.PortalAsync(account, ct)); }
    catch (InvalidOperationException) { return Results.Problem("Customer portal unavailable.", statusCode: 503); }
});

// Emergency/admin operations require a separate server-only secret, never a user account flag.
app.MapGet("/api/admin/accounts", async (string? email, HttpContext context,
    AppDb db, CancellationToken ct) =>
{
    if (!AdminSecurity.IsAuthorized(context, builder.Configuration)) return Results.Unauthorized();
    var query = db.Accounts.AsNoTracking();
    if (!string.IsNullOrWhiteSpace(email))
    {
        var normalized = AccountEmail.Canonicalize(email);
        if (normalized is null) return Results.BadRequest(new { error = "Invalid email." });
        query = query.Where(a => a.Email == normalized);
    }
    var accounts = await query.OrderBy(x => x.Email).Take(50).ToListAsync(ct);
    return Results.Ok(accounts.Select(a => PlanCatalog.View(a, clock.GetUtcNow())));
});

app.MapGet("/api/admin/accounts/{id:guid}/audit", async (Guid id, HttpContext context,
    AppDb db, CancellationToken ct) =>
{
    if (!AdminSecurity.IsAuthorized(context, builder.Configuration)) return Results.Unauthorized();
    var entries = await db.Audit.AsNoTracking()
        // SQLite EF cannot translate ORDER BY DateTimeOffset. Audit IDs are
        // monotonically increasing insert order and are indexed by the PK.
        .Where(x => x.AccountId == id).OrderByDescending(x => x.Id)
        .Take(50).ToListAsync(ct);
    return Results.Ok(entries);
});

app.MapPost("/api/admin/accounts/{id:guid}/extend-trial", async (
    Guid id, ExtendTrialRequest request, HttpContext context,
    AppDb db, CancellationToken ct) =>
{
    if (!AdminSecurity.IsAuthorized(context, builder.Configuration)) return Results.Unauthorized();
    if (request.Days is < 1 or > 36500) return Results.BadRequest(new { error = "Invalid days." });
    var account = await db.Accounts.FindAsync([id], ct);
    if (account is null) return Results.NotFound();
    var now = clock.GetUtcNow();
    var before = account.TrialUntilUtc;
    account.TrialUntilUtc = TrialPolicy.Extend(before, now, request.Days);
    db.Audit.Add(new AuditEntry
    {
        AccountId = id, Action = "extend-trial", Actor = "admin-token",
        OccurredUtc = now,
        Details = $"days={request.Days};before={before:O};after={account.TrialUntilUtc:O};reason={request.Reason?.Replace(';', ',').Substring(0, Math.Min(request.Reason.Length, 120))}"
    });
    await db.SaveChangesAsync(ct);
    return Results.Ok(PlanCatalog.View(account, now));
});

// A temporary discretionary capacity gift is independent of the Stripe price,
// must be audited and never rewrites a paid plan or the original quota.
app.MapPost("/api/admin/accounts/{id:guid}/temporary-quota", async (
    Guid id, TemporaryQuotaRequest request, HttpContext context,
    AppDb db, CancellationToken ct) =>
{
    if (!AdminSecurity.IsAuthorized(context, builder.Configuration)) return Results.Unauthorized();
    if (request.ExtraGiB is < 1 or > TemporaryQuotaPolicy.MaxGiftGiB ||
        request.Days is < 1 or > TemporaryQuotaPolicy.MaxDays ||
        string.IsNullOrWhiteSpace(request.Reason) || request.Reason.Length > 200)
        return Results.BadRequest(new { error = "Provide 1..1024 GiB, 1..30 days and a reason (max 200 chars)." });
    var account = await db.Accounts.FindAsync([id], ct);
    if (account is null) return Results.NotFound();
    var now = clock.GetUtcNow();
    try { TemporaryQuotaPolicy.Grant(account, request.ExtraGiB, request.Days, now); }
    catch (ArgumentOutOfRangeException) { return Results.BadRequest(new { error = "Invalid quota allowance." }); }
    db.Audit.Add(new AuditEntry {
        AccountId = id, Action = "temporary-quota-granted", Actor = "admin-token",
        OccurredUtc = now, Details = $"extraGiB={request.ExtraGiB};days={request.Days};until={account.GiftQuotaExpiresUtc:O};reason={request.Reason.Replace(';', ',')}"
    });
    await db.SaveChangesAsync(ct);
    return Results.Ok(PlanCatalog.View(account, now));
});

app.MapDelete("/api/admin/accounts/{id:guid}/temporary-quota", async (
    Guid id, HttpContext context, AppDb db, CancellationToken ct) =>
{
    if (!AdminSecurity.IsAuthorized(context, builder.Configuration)) return Results.Unauthorized();
    var account = await db.Accounts.FindAsync([id], ct);
    if (account is null) return Results.NotFound();
    var now = clock.GetUtcNow();
    db.Audit.Add(new AuditEntry { AccountId = id, Action = "temporary-quota-revoked",
        Actor = "admin-token", OccurredUtc = now,
        Details = $"previousGiB={account.GiftQuotaGiB};previousUntil={account.GiftQuotaExpiresUtc:O}" });
    TemporaryQuotaPolicy.Revoke(account);
    await db.SaveChangesAsync(ct);
    return Results.Ok(PlanCatalog.View(account, now));
});


//// OPERATIONS: administrators see aggregate status, not ciphertext or tenant
// filesystem access. Incident holds can only be extended, never shortened.
app.MapGet("/api/admin/observability", async (
    HttpContext context, AppDb accounts, TenantProjection states, CancellationToken ct) =>
{
    if (!AdminSecurity.IsAuthorized(context, builder.Configuration)) return Results.Unauthorized();
    var now = clock.GetUtcNow();
    var tenants = await states.ReadAllAsync(ct);
    var pendingTimes = await accounts.HistoryDeletionIntents.AsNoTracking()
        .Where(x => x.State == "Pending").Select(x => x.PurgeNotBeforeUtc).ToListAsync(ct);
    var holds = await accounts.Accounts.AsNoTracking()
        .Where(a => a.HistoryHoldUntilUtc != null)
        .Select(a => a.HistoryHoldUntilUtc).ToListAsync(ct);
    var mail = await accounts.EncryptedInboundMails.AsNoTracking()
        .Select(m => new { m.AccountId, m.ReceivedUtc, m.AcknowledgedUtc, m.StoredInGit })
        .ToListAsync(ct);
    var legacyMail = mail.Where(m => !m.StoredInGit).ToList();
    var mailPending = legacyMail.Where(m => m.AcknowledgedUtc is null).ToList();
    return Results.Ok(new {
        checkedUtc = now,
        accounts = await accounts.Accounts.CountAsync(ct),
        tenants = new {
            total = tenants.Count,
            ready = tenants.Count(t => t.Status == "Ready"),
            failed = tenants.Count(t => t.Status == "Failed"),
            provisioning = tenants.Count(t => t.Status is "Pending" or "Provisioning"),
            suspended = tenants.Count(t => t.Status == "Suspended"),
            staleReconciliation = (int?)null, // No durable reconciliation timestamp in the preview.
            source = "live_kubernetes_and_native_services"
        },
        encryptedMail = new {
            awaitingTrustedImport = mailPending.Count,
            oldestPendingHours = mailPending.Count == 0 ? (double?)null :
                mailPending.Max(m => Math.Max(0, (now - m.ReceivedUtc).TotalHours)),
            recoverableAfterImport = legacyMail.Count(m => m.AcknowledgedUtc is not null),
            gitMailReceipts = mail.Count(m => m.StoredInGit),
            accountsApproachingArchiveLimit = legacyMail.GroupBy(m => m.AccountId)
                .Count(g => g.Count() >= MailInboxPolicy.MaxRetainedMessages * 9 / 10),
            accountsAtPendingLimit = mailPending.GroupBy(m => m.AccountId)
                .Count(g => g.Count() >= MailInboxPolicy.MaxPendingMessages),
            automaticMailExpiryEnabled = false,
            legacyQueueIndependentlyReplicated = false
        },
        historyProtection = new {
            pendingDeletionIntents = pendingTimes.Count,
            deadlinesElapsedWithoutPurge = pendingTimes.Count(t => t < now),
            activeIncidentHolds = holds.Count(t => t > now),
            physicalPurgeEnabled = false,
            immutableRetentionVerified = false
        },
        resilience = new {
            kubernetesConfigured = builder.Configuration.GetValue<bool>("GTM_KUBE_ENABLED"),
            automaticCrossCloudFailoverEnabled = false,
            controlPlaneCrossCloudReplicationVerified = false
        }
    });
});

app.MapGet("/api/admin/accounts/{id:guid}/history-protection", async (
    Guid id, HttpContext context, AppDb db, CancellationToken ct) =>
{
    if (!AdminSecurity.IsAuthorized(context, builder.Configuration)) return Results.Unauthorized();
    var account = await db.Accounts.FindAsync([id], ct);
    if (account is null) return Results.NotFound();
    var pending = await db.HistoryDeletionIntents.AsNoTracking()
        .Where(x => x.AccountId == id && x.State == "Pending")
        .Select(x => new { x.Id, x.RequestedUtc, x.PurgeNotBeforeUtc }).ToListAsync(ct);
    return Results.Ok(new {
        accountId = id, holdUntilUtc = account.HistoryHoldUntilUtc,
        pendingRequests = pending.Select(x => new { x.Id, x.RequestedUtc,
            effectiveNotBeforeUtc = account.HistoryHoldUntilUtc > x.PurgeNotBeforeUtc
                ? account.HistoryHoldUntilUtc : x.PurgeNotBeforeUtc }),
        physicalPurgeEnabled = false
    });
});

app.MapPost("/api/admin/accounts/{id:guid}/history-hold", async (
    Guid id, HistoryProtectionHoldRequest request, HttpContext context,
    AppDb db, RetentionWitnessClient retention, CancellationToken ct) =>
{
    if (!AdminSecurity.IsAuthorized(context, builder.Configuration)) return Results.Unauthorized();
    if (request.Days is < 1 or > HistoryProtectionPolicy.MaxIncidentHoldDays ||
        string.IsNullOrWhiteSpace(request.Reason) || request.Reason.Length is < 5 or > 200)
        return Results.BadRequest(new { error = "Provide 1..365 days and a 5..200 character reason." });
    var account = await db.Accounts.FindAsync([id], ct);
    if (account is null) return Results.NotFound();
    var now = clock.GetUtcNow();
    var previous = account.HistoryHoldUntilUtc;
    var until = HistoryProtectionPolicy.ExtendTenantHold(account, now, request.Days);
    if (!await retention.ExtendAsync(id, until, ct))
        return Results.Problem("Witness unavailable; hold extension not confirmed. Retry.", statusCode: 503);
    db.Audit.Add(new AuditEntry {
        AccountId = id, Action = "history-incident-hold-extended", Actor = "admin-token",
        OccurredUtc = now,
        Details = $"before={previous:O};after={until:O};days={request.Days};reason={request.Reason.Replace(';', ',')}"
    });
    await db.SaveChangesAsync(ct);
    return Results.Ok(new {
        accountId = id, holdUntilUtc = until,
        physicalPurgeEnabled = false,
        notice = "The hold is persisted; physical Git erasure is currently disabled."
    });
});

// Webhooks are authoritative only after signature verification. Do not trust redirect success URLs.
app.MapPost("/api/webhooks/stripe", async (HttpContext context,
    AppDb db, StripeGateway stripe, CancellationToken ct) =>
{
    const int limit = 1048576;
    if (context.Request.ContentLength is > limit)
        return Results.StatusCode(413);
    // Also bound chunked requests. Verify the exact UTF-8 bytes before parsing.
    using var body = new MemoryStream();
    var buffer = new byte[8192];
    int read;
    while ((read = await context.Request.Body.ReadAsync(buffer.AsMemory(), ct)) != 0)
    {
        if (body.Length + read > limit) return Results.StatusCode(413);
        body.Write(buffer, 0, read);
    }
    string payload;
    try { payload = new UTF8Encoding(false, true).GetString(body.ToArray()); }
    catch (DecoderFallbackException) { return Results.BadRequest(); }
    var signature = context.Request.Headers["Stripe-Signature"].ToString();
    if (!stripe.VerifySignature(payload, signature, clock.GetUtcNow()))
        return Results.Unauthorized();

    JsonDocument document;
    try { document = JsonDocument.Parse(payload); }
    catch (JsonException) { return Results.BadRequest(); }
    using var parsedDocument = document;
    var root = document.RootElement;
    string? eventId = StripeGateway.String(root, "id");
    string? type = StripeGateway.String(root, "type");
    var data = StripeGateway.Nested(root, "data", "object");
    if (!StripeGateway.ValidId(eventId, "evt_") || data.ValueKind != JsonValueKind.Object)
        return Results.BadRequest();
    bool checkout = type == "checkout.session.completed";
    bool invoice = type is "invoice.paid" or "invoice.payment_failed";
    if (!checkout && !invoice && type is not ("customer.subscription.created" or
        "customer.subscription.updated" or "customer.subscription.deleted"))
        return Results.Ok(new { ignored = true });

    var customerId = StripeGateway.String(data, "customer");
    var parent = StripeGateway.String(StripeGateway.Nested(data, "parent", "subscription_details"), "subscription");
    var direct = StripeGateway.String(data, "subscription");
    if (invoice && direct is not null && parent is not null && direct != parent)
        return Results.Conflict(new { error = "stripe_subscription_reference_conflict" });
    var subscriptionId = checkout || invoice ? direct ?? parent : StripeGateway.String(data, "id");
    // A one-off invoice has no subscription and cannot affect entitlement.
    if (invoice && subscriptionId is null) return Results.Ok(new { ignored = true });
    if (!StripeGateway.ValidId(customerId, "cus_") || !StripeGateway.ValidId(subscriptionId, "sub_"))
        return Results.BadRequest(new { error = "stripe_identity_invalid" });

    try
    {
        // Preview only: serialize lookup + write + idempotency in the existing
        // SQLite transaction. Stage 2 replaces this with per-tenant dual Git CAS.
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        if (await db.HandledStripeEvents.AnyAsync(x => x.Id == eventId, ct))
            return Results.Ok(new { duplicate = true });

        var current = await stripe.SubscriptionAsync(subscriptionId!, ct);
        var metadata = StripeGateway.String(StripeGateway.Nested(data, "metadata"), "gtm_account_id");
        var reference = checkout ? StripeGateway.String(data, "client_reference_id") : null;
        if (current.CustomerId != customerId ||
            (metadata is not null && (!Guid.TryParse(metadata, out var m) || m != current.AccountId)) ||
            (reference is not null && (!Guid.TryParse(reference, out var v) || v != current.AccountId)))
            return Results.Conflict(new { error = "stripe_ownership_conflict" });

        var account = current.AccountId is { } owner
            ? await db.Accounts.FindAsync([owner], ct) : null;
        Guid? resolvedId = account?.Id;
        var otherOwner = await db.Accounts.AnyAsync(x =>
            x.Id != resolvedId &&
            (x.StripeCustomerId == customerId || x.StripeSubscriptionId == subscriptionId), ct);
        if (otherOwner || (account is not null && account.StripeCustomerId is not null &&
            account.StripeCustomerId != customerId))
            return Results.Conflict(new { error = "stripe_ownership_conflict" });
        if (account is null)
        {
            // Unrelated Stripe subscriptions are ignored; a GTMD UUID that is
            // temporarily unavailable is retried rather than acknowledged/lost.
            return current.AccountId is null
                ? Results.Ok(new { ignored = true })
                : Results.StatusCode(503);
        }

        if (account.StripeSubscriptionId is { } previous && previous != current.Id)
        {
            // Never replace a live subscription or rebind on a delayed event
            // for a canceled subscription. A replacement must have the same
            // owner/customer and the former subscription must actually be ended.
            if (current.Status is "canceled" or "incomplete_expired")
                return Results.Ok(new { ignored = true });
            var prior = await stripe.SubscriptionAsync(previous, ct);
            if (prior.AccountId != account.Id || prior.CustomerId != customerId ||
                prior.Status is not ("canceled" or "incomplete_expired"))
                return Results.Conflict(new { error = "stripe_subscription_conflict" });
        }

        bool newBinding = account.StripeSubscriptionId != current.Id;
        account.StripeCustomerId = current.CustomerId;
        account.StripeSubscriptionId = current.Id;
        if (!checkout)
        {
            account.StripeStatus = current.Status;
            account.PaidUntilUtc = current.PaidUntil;
            if (current.Plan is not null && current.PaidUntil > clock.GetUtcNow())
                account.Plan = current.Plan;
        }
        else if (newBinding)
        {
            // Checkout is not payment confirmation. Do not retain paid status
            // from a previous subscription when binding its replacement.
            account.StripeStatus = "none";
            account.PaidUntilUtc = null;
        }

        db.HandledStripeEvents.Add(new HandledStripeEvent { Id = eventId!, HandledUtc = clock.GetUtcNow() });
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return Results.Ok();
    }
    catch (Exception ex) when (ex is HttpRequestException or InvalidOperationException or JsonException or
        DbUpdateException or Microsoft.Data.Sqlite.SqliteException ||
        (ex is OperationCanceledException && !ct.IsCancellationRequested))
    {
        // Do not log event bodies, billing identifiers or provider responses.
        // A non-2xx asks Stripe to retry; no acknowledgement on partial failure.
        return Results.Json(new { error = "stripe_reconciliation_unavailable" }, statusCode: 503);
    }
});

app.Run();

public partial class Program { }
