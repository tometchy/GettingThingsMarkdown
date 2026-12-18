using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace GettingThingsMarkdown.ControlPlane;

/// <summary>One identity spelling for registration, verification, login and routing.
/// Do not conflate distinct mailbox local-parts. SMTPUTF8 and quoted local-parts
/// are not supported by this preview; reject rather than silently rewrite.</summary>
public static class AccountEmail
{
    private const string AtomSpecials = "!#$%&'*+-/=?^_`{|}~";
    public static string? Canonicalize(string? value)
    {
        if (value is null || value.Length > 1024) return null;
        var address = value.Trim();
        var at = address.IndexOf('@');
        if (at <= 0 || at != address.LastIndexOf('@') || at == address.Length - 1) return null;
        var local = address[..at];
        if (local.Length > 64 || local.StartsWith('.') || local.EndsWith('.') ||
            local.Contains("..", StringComparison.Ordinal) ||
            local.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '.' && !AtomSpecials.Contains(c)))
            return null;

        string domain;
        try
        {
            domain = new IdnMapping { UseStd3AsciiRules = true }
                .GetAscii(address[(at + 1)..]).ToLowerInvariant();
        }
        catch (ArgumentException) { return null; }

        if (domain.Length > 253 || domain.Split('.').Any(label =>
            label.Length is < 1 or > 63 || label.StartsWith('-') || label.EndsWith('-') ||
            label.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '-')))
            return null;
        var canonical = local + "@" + domain;
        return canonical.Length <= 254 ? canonical : null;
    }

    /// <summary>Full HMAC-SHA256 in unpadded lowercase base32, a 54-character
    /// DNS label. A routing alias is not authorization or a reservation.</summary>
    public static string RoutingAlias(string address, ReadOnlySpan<byte> key)
    {
        if (key.Length < 32) throw new ArgumentException("routing_key_too_short", nameof(key));
        var canonical = Canonicalize(address) ?? throw new ArgumentException("invalid_email", nameof(address));
        var hash = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes("gtmd:email-routing:v1:" + canonical));
        const string alphabet = "abcdefghijklmnopqrstuvwxyz234567";
        var output = new StringBuilder("e-", 54);
        int bits = 0, buffer = 0;
        foreach (byte octet in hash)
        {
            buffer = (buffer << 8) | octet;
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                output.Append(alphabet[(buffer >> bits) & 31]);
            }
            buffer &= (1 << bits) - 1;
        }
        if (bits != 0) output.Append(alphabet[(buffer << (5 - bits)) & 31]);
        return output.ToString();
    }
}
