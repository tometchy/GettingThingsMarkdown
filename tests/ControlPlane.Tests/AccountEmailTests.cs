using GettingThingsMarkdown.ControlPlane;

namespace GettingThingsMarkdown.Tests;

public sealed class AccountEmailTests
{
    [Theory]
    [InlineData("  Alice+tag@BÜCHER.example ", "Alice+tag@xn--bcher-kva.example")]
    [InlineData("a.b@example.COM", "a.b@example.com")]
    [InlineData("A@example.com", "A@example.com")]
    public void CanonicalizesOnlyDomain(string input, string expected) =>
        Assert.Equal(expected, AccountEmail.Canonicalize(input));

    [Theory]
    [InlineData("a..b@example.com")]
    [InlineData("a@example.com.")]
    [InlineData("a@-example.com")]
    [InlineData("a@x..com")]
    [InlineData("a@x_y.com")]
    [InlineData("a@b@c")]
    [InlineData("ą@example.com")]
    [InlineData("a\r\nb@example.com")]
    [InlineData("\"a\"@example.com")]
    public void RejectsUnsupportedOrMalformedAddresses(string input) =>
        Assert.Null(AccountEmail.Canonicalize(input));

    [Fact]
    public void AliasIsPrivateDnsCompatibleAndStableAcrossDomainSpellings()
    {
        var key = Enumerable.Range(0, 32).Select(x => (byte)x).ToArray();
        var alias = AccountEmail.RoutingAlias("Alice@bücher.example", key);
        Assert.Equal(54, alias.Length);
        Assert.Matches("^e-[a-z2-7]{52}$", alias);
        Assert.Equal(alias, AccountEmail.RoutingAlias("Alice@xn--bcher-kva.example", key));
        Assert.NotEqual(alias, AccountEmail.RoutingAlias("alice@bücher.example", key));
        Assert.NotEqual(alias, AccountEmail.RoutingAlias("Alice+tag@bücher.example", key));
        Assert.NotEqual(alias, AccountEmail.RoutingAlias("Alice@bücher.example", new byte[32]));
        Assert.Throws<ArgumentException>(() => AccountEmail.RoutingAlias("Alice@bücher.example", new byte[31]));
    }
}
