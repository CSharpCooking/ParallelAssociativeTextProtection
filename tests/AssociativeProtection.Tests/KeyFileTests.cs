using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Xunit;

namespace AssociativeProtection.Tests;

/// <summary>Файл ключа, зашифрованный паролем (PBKDF2-HMAC-SHA256 + AES-256-GCM).</summary>
public class KeyFileTests
{
    // Для скорости тестов — меньше итераций; по умолчанию 600 000.
    private const int Iterations = 1000;
    private const string Password = "Пароль-123 ё";

    private static string TempFile() => Path.Combine(Path.GetTempPath(), $"key-{Guid.NewGuid():N}.json");

    private static void AssertSameKey(ProtectionKey a, ProtectionKey b)
    {
        Assert.Equal(a.Secret.ToArray(), b.Secret.ToArray());
        Assert.Equal(a.Codec.MaskUnitPositions, b.Codec.MaskUnitPositions);
    }

    [Fact]
    public void PasswordProtected_SaveLoad_RoundTrip()
    {
        var key = ProtectionKey.Create();
        var path = TempFile();
        try
        {
            ProtectionKeyFile.FromKey(key, Password, Iterations).Save(path);
            var json = File.ReadAllText(path);
            Assert.DoesNotContain("Masks", json);
            Assert.DoesNotContain("\"Secret\"", json);
            Assert.DoesNotContain(Convert.ToBase64String(key.Secret), json);
            Assert.True(ProtectionKeyFile.Load(path).IsPasswordProtected);

            AssertSameKey(key, ProtectionKeyFile.LoadKey(path, Password));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void DefaultIterations_AreStrong()
    {
        var file = ProtectionKeyFile.FromKey(ProtectionKey.Create(), Password);
        Assert.Equal(600_000, file.Encryption!.Iterations);
        Assert.Equal("PBKDF2-HMAC-SHA256", file.Encryption.Kdf);
        Assert.Equal("AES-256-GCM", file.Encryption.Cipher);
    }

    [Fact]
    public void WrongOrMissingPassword_IsRejected()
    {
        var file = ProtectionKeyFile.FromKey(ProtectionKey.Create(), Password, Iterations);
        var wrong = Assert.Throws<KeyPasswordException>(() => file.ToKey("пароль-123 ё"));
        Assert.Contains("Неверный пароль", wrong.Message);
        var missing = Assert.Throws<KeyPasswordException>(() => file.ToKey());
        Assert.Contains("укажите пароль", missing.Message);
    }

    [Theory]
    [InlineData("Iterations")]
    [InlineData("Salt")]
    [InlineData("Data")]
    [InlineData("Tag")]
    [InlineData("EtalonLengthHeader")]
    public void TamperedFile_IsRejected(string field)
    {
        var key = ProtectionKey.Create();
        var path = TempFile();
        try
        {
            ProtectionKeyFile.FromKey(key, Password, Iterations).Save(path);
            var node = JsonNode.Parse(File.ReadAllText(path))!;
            var enc = node["Encryption"]!;
            switch (field)
            {
                case "Iterations": enc["Iterations"] = Iterations + 1; break;
                case "Salt": enc["Salt"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)); break;
                case "Tag": enc["Tag"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)); break;
                case "Data":
                    var data = Convert.FromBase64String((string)node["Data"]!);
                    data[5] ^= 1;
                    node["Data"] = Convert.ToBase64String(data);
                    break;
                case "EtalonLengthHeader": node["Alphabet"] = "hex16x"; break;
            }
            File.WriteAllText(path, node.ToJsonString());
            Assert.ThrowsAny<CryptographicException>(() => ProtectionKeyFile.LoadKey(path, Password));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void ChangePassword_And_RemovePassword()
    {
        var key = ProtectionKey.Create();
        var file = ProtectionKeyFile.FromKey(key, Password, Iterations);
        var oldData = file.Data;

        file.RemovePassword(Password);
        Assert.False(file.IsPasswordProtected);
        AssertSameKey(key, file.ToKey());

        file.Encrypt("новый", Iterations);
        Assert.NotEqual(oldData, file.Data); // новая соль и nonce
        AssertSameKey(key, file.ToKey("новый"));
        Assert.Throws<KeyPasswordException>(() => file.ToKey(Password));
    }

    [Fact]
    public void Version2_PlainKey_IsStillReadable()
    {
        var key = ProtectionKey.Create();
        var path = TempFile();
        try
        {
            var file = ProtectionKeyFile.FromKey(key);
            file.Version = 2;
            file.Save(path);
            AssertSameKey(key, ProtectionKeyFile.LoadKey(path));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void PasswordProtectedKey_DisclosesData()
    {
        var key = ProtectionKey.Create();
        var path = TempFile();
        try
        {
            ProtectionKeyFile.FromKey(key, Password, Iterations).Save(path);
            const string text = "Секрет 4815162342";
            var data = ParallelAssociativeTextProtection.TextProtector.Protect(text, key);
            Assert.Equal(text, ParallelAssociativeTextProtection.TextProtector.Restore(data, ProtectionKeyFile.LoadKey(path, Password)));
        }
        finally { File.Delete(path); }
    }
}
