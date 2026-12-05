using System.Security.Cryptography;
using System.Text;

namespace GettingThingsMarkdown.Client.Desktop;

/// <summary>V1 fixed 141-byte envelope: random recovery code wraps an
/// independent vault key, which encrypts an independent folder key.
/// Account and purpose are authenticated; only ciphertext goes to Git.</summary>
public static class RecoveryVault
{
    private const int Size = 141;
    private static ReadOnlySpan<byte> Magic => "GTMV\u0001"u8;
    private static byte[] Context(Guid account, string purpose) =>
        Encoding.ASCII.GetBytes("GTMD:vault:1:" + account.ToString("N") + ":" + purpose);

    public static (string Code, string Ciphertext) Create(Guid account)
    {
        if (account == Guid.Empty) throw new ArgumentException("Invalid vault account.");
        var recovery = RandomNumberGenerator.GetBytes(32);
        var vault = RandomNumberGenerator.GetBytes(32);
        var folder = RandomNumberGenerator.GetBytes(32);
        var data = new byte[Size];
        Magic.CopyTo(data);
        RandomNumberGenerator.Fill(data.AsSpan(5, 28));
        RandomNumberGenerator.Fill(data.AsSpan(81, 12));
        byte[]? wrap = null;
        try
        {
            wrap = HKDF.DeriveKey(HashAlgorithmName.SHA256, recovery, 32,
                data.AsSpan(5, 16).ToArray(), Context(account, "derive"));
            using (var cipher = new AesGcm(wrap, 16))
                cipher.Encrypt(data.AsSpan(21, 12), vault, data.AsSpan(33, 32),
                    data.AsSpan(65, 16), Context(account, "wrap"));
            using (var cipher = new AesGcm(vault, 16))
                cipher.Encrypt(data.AsSpan(81, 12), folder, data.AsSpan(93, 32),
                    data.AsSpan(125, 16), Context(account, "folder"));
            return (Convert.ToBase64String(recovery), Convert.ToBase64String(data));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(recovery);
            CryptographicOperations.ZeroMemory(vault);
            CryptographicOperations.ZeroMemory(folder);
            if (wrap is not null) CryptographicOperations.ZeroMemory(wrap);
        }
    }

    public static string Unlock(Guid account, string ciphertext, string code)
    {
        if (account == Guid.Empty || ciphertext.Length != 188)
            throw new CryptographicException("Invalid encrypted vault.");
        var data = Convert.FromBase64String(ciphertext);
        if (data.Length != Size || !data.AsSpan(0, 5).SequenceEqual(Magic))
            throw new CryptographicException("Invalid encrypted vault.");
        var recovery = Convert.FromBase64String(code.Trim());
        var vault = new byte[32];
        var folder = new byte[32];
        byte[]? wrap = null;
        try
        {
            if (recovery.Length != 32) throw new CryptographicException("Invalid recovery code.");
            wrap = HKDF.DeriveKey(HashAlgorithmName.SHA256, recovery, 32,
                data.AsSpan(5, 16).ToArray(), Context(account, "derive"));
            using (var cipher = new AesGcm(wrap, 16))
                cipher.Decrypt(data.AsSpan(21, 12), data.AsSpan(33, 32), data.AsSpan(65, 16),
                    vault, Context(account, "wrap"));
            using (var cipher = new AesGcm(vault, 16))
                cipher.Decrypt(data.AsSpan(81, 12), data.AsSpan(93, 32), data.AsSpan(125, 16),
                    folder, Context(account, "folder"));
            return Convert.ToBase64String(folder);
        }
        catch (CryptographicException)
        { throw new CryptographicException("Recovery code or encrypted vault is invalid."); }
        finally
        {
            CryptographicOperations.ZeroMemory(recovery);
            CryptographicOperations.ZeroMemory(vault);
            CryptographicOperations.ZeroMemory(folder);
            if (wrap is not null) CryptographicOperations.ZeroMemory(wrap);
        }
    }
}
