using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using GettingThingsMarkdown.ControlPlane;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace GettingThingsMarkdown.Tests;

[Collection("Integration environment")]
public sealed class BillingFlowTests
{
    private const string WebhookSecret = "whsec_fixture_nonlive";
    private const string Price = "price_fixture_plus";

    [Fact]
    public async Task TrialCheckoutSignedSubscriptionPortalAndCancellationWithoutNetwork()
    {
        var root = Directory.CreateTempSubdirectory("gtmd-billing-").FullName;
        var settings = new Dictionary<string, string?>
        {
            ["GTM_DB"] = "Data Source=" + Path.Combine(root, "accounts.db"),
            ["GTM_PROVISIONING_DB"] = "Data Source=" + Path.Combine(root, "provisioning.db"),
            ["GTM_JWT_SECRET"] = "test-only-signing-secret-with-over-32-characters",
            ["GTM_KUBE_ENABLED"] = "false",
            ["GTM_DEV_LONG_TRIAL"] = "false",
            ["GTM_LOCAL_PREVIEW_VAULT"] = "false",
            ["GTM_STRIPE_SECRET_KEY"] = "sk_test_fixture_nonlive",
            ["GTM_STRIPE_WEBHOOK_SECRET"] = WebhookSecret,
            ["GTM_STRIPE_PRICE_PLUS_MONTH"] = Price,
            ["GTM_PUBLIC_URL"] = "https://fixture.example.invalid"
        };
        var previous = settings.Keys.ToDictionary(k => k, Environment.GetEnvironmentVariable);
        try
        {
            foreach (var (key, value) in settings) Environment.SetEnvironmentVariable(key, value);
            var transport = new FakeStripe();
            using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(host =>
            {
                host.UseEnvironment("Development");
                host.ConfigureTestServices(services =>
                    services.AddHttpClient<StripeGateway>()
                        .ConfigurePrimaryHttpMessageHandler(() => transport));
            });
            using var client = factory.CreateClient();
            using var registration = await client.PostAsJsonAsync("/api/auth/register",
                new { email = "billing@example.invalid", password = "fixture-test-password", plan = "basic" });
            Assert.Equal(HttpStatusCode.Created, registration.StatusCode);
            var login = (await registration.Content.ReadFromJsonAsync<AuthResponse>())!;
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", login.AccessToken);
            async Task<AccountView> Current() => (await client.GetFromJsonAsync<AccountView>("/api/account"))!;

            Assert.Equal("trial", (await Current()).Entitlement);
            using var checkout = await client.PostAsJsonAsync("/api/billing/checkout",
                new { plan = "plus", billingInterval = "month" });
            Assert.Equal(HttpStatusCode.OK, checkout.StatusCode);
            Assert.Contains("checkout.stripe.com", await checkout.Content.ReadAsStringAsync());
            Assert.Equal(1, transport.Checkouts);
            Assert.Equal("trial", (await Current()).Entitlement);
            Assert.Equal("basic", (await Current()).Plan);

            const string customer = "cus_fixture";
            const string subscription = "sub_fixture";
            var metadata = new { gtm_account_id = login.Account.Id.ToString() };
            transport.SetSubscription(subscription, customer, login.Account.Id, "active");
            var checkoutEvent = new { customer, subscription, client_reference_id = login.Account.Id.ToString() };
            using var completed = await Event(client, "evt_checkout", "checkout.session.completed", checkoutEvent);
            Assert.Equal(HttpStatusCode.OK, completed.StatusCode);
            Assert.Equal("trial", (await Current()).Entitlement);

            var subscriptionEvent = new
            {
                id = subscription, customer, metadata, status = "active",
                items = new { data = new[] { new {
                    price = new { id = Price },
                    current_period_end = DateTimeOffset.UtcNow.AddDays(40).ToUnixTimeSeconds()
                } } }
            };
            using var tampered = await Event(client, "evt_sub", "customer.subscription.created", subscriptionEvent, valid: false);
            Assert.Equal(HttpStatusCode.Unauthorized, tampered.StatusCode);
            Assert.Equal("basic", (await Current()).Plan);
            using var paid = await Event(client, "evt_sub", "customer.subscription.created", subscriptionEvent);
            Assert.Equal(HttpStatusCode.OK, paid.StatusCode);
            var account = await Current();
            Assert.Equal("paid", account.Entitlement);
            Assert.Equal("plus", account.Plan);
            Assert.Equal(75L * 1024 * 1024 * 1024, account.QuotaBytes);
            // Signed events are notifications; conflicting UUID/customer and
            // invoices for other subscriptions must never mutate this account.
            using var wrongOwner = await Event(client, "evt_wrong_owner", "customer.subscription.updated",
                new { id = subscription, customer, metadata = new { gtm_account_id = Guid.NewGuid().ToString() } });
            Assert.Equal(HttpStatusCode.Conflict, wrongOwner.StatusCode);
            using var wrongCustomer = await Event(client, "evt_wrong_customer", "customer.subscription.updated",
                new { id = subscription, customer = "cus_other", metadata });
            Assert.Equal(HttpStatusCode.Conflict, wrongCustomer.StatusCode);
            using var oneOffInvoice = await Event(client, "evt_oneoff", "invoice.payment_failed", new { customer });
            Assert.Equal(HttpStatusCode.OK, oneOffInvoice.StatusCode);
            using var otherInvoice = await Event(client, "evt_other", "invoice.paid",
                new { customer, subscription = "sub_unknown" });
            Assert.Equal(HttpStatusCode.ServiceUnavailable, otherInvoice.StatusCode);
            Assert.Equal("paid", (await Current()).Entitlement);
            // Simulate transient lookup failure; same event ID must be retryable.
            transport.FailLookup = true;
            using var unavailable = await Event(client, "evt_retry", "invoice.payment_failed",
                new { customer, subscription });
            Assert.Equal(HttpStatusCode.ServiceUnavailable, unavailable.StatusCode);
            transport.FailLookup = false;
            using var retry = await Event(client, "evt_retry", "invoice.payment_failed",
                new { customer, subscription });
            Assert.Equal(HttpStatusCode.OK, retry.StatusCode);
            Assert.Equal("paid", (await Current()).Entitlement);
            using var duplicate = await Event(client, "evt_sub", "customer.subscription.created", subscriptionEvent);
            Assert.Contains("duplicate", await duplicate.Content.ReadAsStringAsync());
            Assert.Equal(account.PaidUntilUtc, (await Current()).PaidUntilUtc);

            using var portal = await client.PostAsync("/api/billing/portal", null);
            Assert.Equal(HttpStatusCode.OK, portal.StatusCode);
            Assert.Contains("billing.stripe.com", await portal.Content.ReadAsStringAsync());
            Assert.Equal(1, transport.Portals);
            transport.SetSubscription(subscription, customer, login.Account.Id, "canceled");
            using var canceled = await Event(client, "evt_cancel", "customer.subscription.deleted",
                new { id = subscription, customer, metadata });
            Assert.Equal(HttpStatusCode.OK, canceled.StatusCode);
            Assert.Equal("canceled", (await Current()).PaymentStatus);
            Assert.Equal("trial", (await Current()).Entitlement);
            // Delayed signed active/paid events must not resurrect a canceled subscription.
            using var delayed = await Event(client, "evt_delayed", "customer.subscription.updated", subscriptionEvent);
            Assert.Equal(HttpStatusCode.OK, delayed.StatusCode);
            using var delayedInvoice = await Event(client, "evt_delayed_invoice", "invoice.paid",
                new { customer, parent = new { subscription_details = new { subscription } } });
            Assert.Equal(HttpStatusCode.OK, delayedInvoice.StatusCode);
            Assert.Equal("canceled", (await Current()).PaymentStatus);
            Assert.Equal("trial", (await Current()).Entitlement);
        }
        finally
        {
            foreach (var (key, value) in previous) Environment.SetEnvironmentVariable(key, value);
            Directory.Delete(root, recursive: true);
        }
    }

    private static async Task<HttpResponseMessage> Event(HttpClient client, string id, string type, object value,
        bool valid = true)
    {
        var payload = JsonSerializer.Serialize(new { id, type, data = new { @object = value } });
        var time = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var signature = Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes(WebhookSecret),
            Encoding.UTF8.GetBytes(time + "." + payload))).ToLowerInvariant();
        if (!valid) signature = new string('0', 64);
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/webhooks/stripe")
        {
            Content = new StringContent(payload, Encoding.UTF8, "application/json")
        };
        request.Headers.Add("Stripe-Signature", $"t={time},v1={signature}");
        return await client.SendAsync(request);
    }

    private sealed class FakeStripe : HttpMessageHandler
    {
        public int Checkouts { get; private set; }
        public int Portals { get; private set; }
        public bool FailLookup { get; set; }
        private readonly Dictionary<string, string> subscriptions = new();
        public void SetSubscription(string id, string customer, Guid accountId, string status)
        {
            subscriptions[id] = JsonSerializer.Serialize(new
            {
                id, customer, status, metadata = new { gtm_account_id = accountId.ToString() },
                latest_invoice = new { status = "paid" },
                items = new { data = new[] { new {
                    quantity = 1,
                    price = new { id = Price, currency = "usd", unit_amount = 599,
                        recurring = new { interval = "month", interval_count = 1 } },
                    current_period_end = DateTimeOffset.UtcNow.AddDays(40).ToUnixTimeSeconds()
                } } }
            });
        }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.Equal("api.stripe.com", request.RequestUri!.Host);
            Assert.Equal("sk_test_fixture_nonlive", request.Headers.Authorization?.Parameter);
            var path = request.RequestUri.AbsolutePath;
            string json;
            if (request.Method == HttpMethod.Get && path == "/v1/prices/" + Price)
                json = "{\"id\":\"" + Price + "\",\"currency\":\"usd\",\"active\":true,\"unit_amount\":599,\"recurring\":{\"interval\":\"month\"}}";
            else if (request.Method == HttpMethod.Get && path.StartsWith("/v1/subscriptions/"))
            {
                Assert.Contains("latest_invoice", request.RequestUri.Query);
                if (FailLookup || !subscriptions.TryGetValue(path["/v1/subscriptions/".Length..], out var value))
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
                json = value;
            }
            else if (request.Method == HttpMethod.Post && path == "/v1/checkout/sessions")
            {
                Checkouts++;
                json = "{\"url\":\"https://checkout.stripe.com/c/pay/cs_test_fixture\"}";
            }
            else if (request.Method == HttpMethod.Post && path == "/v1/billing_portal/sessions")
            {
                Portals++;
                json = "{\"url\":\"https://billing.stripe.com/p/session/test_fixture\"}";
            }
            else throw new InvalidOperationException("Unexpected fake Stripe request.");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            });
        }
    }
}
