using System.Security.Cryptography;
using GettingThingsMarkdown.Client.Desktop;

namespace GettingThingsMarkdown.Tests;
public sealed class RecoveryVaultTests
{
    [Fact]
    public void IndependentCodeAndAuthenticatedEnvelope()
    {
        var account = Guid.NewGuid();
        var vault = RecoveryVault.Create(account);
        var key = RecoveryVault.Unlock(account, vault.Ciphertext, vault.Code);
        Assert.Equal(32, Convert.FromBase64String(key).Length);
        Assert.NotEqual(key, vault.Code);
        Assert.Equal(141, Convert.FromBase64String(vault.Ciphertext).Length);
        Assert.Throws<CryptographicException>(() => RecoveryVault.Unlock(Guid.NewGuid(), vault.Ciphertext, vault.Code));
        Assert.Throws<CryptographicException>(() => RecoveryVault.Unlock(account, vault.Ciphertext, RecoveryVault.Create(account).Code));
        var data = Convert.FromBase64String(vault.Ciphertext);
        foreach (var offset in new[] {5, 21, 33, 65, 81, 93, 125})
        {
            data[offset] ^= 1;
            Assert.Throws<CryptographicException>(() => RecoveryVault.Unlock(account, Convert.ToBase64String(data), vault.Code));
            data[offset] ^= 1;
        }
    }
}
