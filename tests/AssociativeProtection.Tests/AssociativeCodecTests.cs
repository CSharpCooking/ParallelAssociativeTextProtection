using ParallelAssociativeTextProtection;
using AssociativeProtection;
using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace AssociativeProtection.Tests;

public class AssociativeCodecTests
{
    private static AssociativeCodec NewCodec() => ProtectionKey.Create().Codec;

    [Fact]
    public void Etalons_AreSixteenDistinct_OfExpectedLength()
    {
        Assert.Equal(16, HexEtalons.All.Count);
        Assert.All(HexEtalons.All, e => Assert.Equal(HexEtalons.BitLength, e.Length));
        Assert.Equal(16, HexEtalons.All.Distinct().Count());
    }

    [Fact]
    public void CreateKey_IsAlwaysUnambiguous()
    {
        for (int t = 0; t < 50; t++)
            NewCodec().ValidateKeyOrThrow();
    }

    [Fact]
    public void HideDisclose_AllByteValues()
    {
        var s = NewCodec();
        Assert.Equal(66, s.HiddenByteLength);
        for (int round = 0; round < 5; round++)
            for (int b = 0; b < 256; b++)
                Assert.Equal((byte)b, s.DiscloseByte(s.HideByte((byte)b)));
    }

    [Fact]
    public void HideByte_ProducesDifferentContainersEachTime()
    {
        var s = NewCodec();
        Assert.NotEqual(s.HideByte(0x4D), s.HideByte(0x4D));
    }

    [Fact]
    public void Key_SaveLoad_DisclosesInAnotherInstance()
    {
        var a = ProtectionKey.Create();
        var path = Path.GetTempFileName();
        try
        {
            ProtectionKeyFile.FromKey(a).Save(path);
            var b = ProtectionKeyFile.LoadKey(path);
            Assert.Equal(a.Secret.ToArray(), b.Secret.ToArray());
            for (int v = 0; v < 256; v++)
                Assert.Equal((byte)v, b.Codec.DiscloseByte(a.Codec.HideByte((byte)v)));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Key_ForOtherEtalons_IsRejected()
    {
        var key = ProtectionKeyFile.FromKey(ProtectionKey.Create());
        key.EtalonsSha256 = new string('0', 64);
        Assert.Throws<InvalidDataException>(() => key.ToKey());
    }

    [Fact]
    public void Key_Version1_IsRejectedWithClearMessage()
    {
        var key = ProtectionKeyFile.FromKey(ProtectionKey.Create());
        key.Version = 1;
        key.Secret = "";
        var ex = Assert.Throws<InvalidDataException>(() => key.ToKey());
        Assert.Contains("версии 1", ex.Message);
    }

    [Fact]
    public void KeyedGamma_IsDeterministic_AndDependsOnCounter()
    {
        var k = RandomNumberGenerator.GetBytes(KeyedGamma.KeyLength);
        var iv1 = RandomNumberGenerator.GetBytes(KeyedGamma.CounterLength);
        var iv2 = RandomNumberGenerator.GetBytes(KeyedGamma.CounterLength);
        var data = Encoding.UTF8.GetBytes("Сумма 12345 руб., счёт 40817810099910004312.");

        var a = data.ToArray(); KeyedGamma.Apply(k, iv1, a);
        var b = data.ToArray(); KeyedGamma.Apply(k, iv1, b);
        var c = data.ToArray(); KeyedGamma.Apply(k, iv2, c);
        Assert.Equal(a, b);
        Assert.NotEqual(a, c);
        Assert.NotEqual(data, a);

        KeyedGamma.Apply(k, iv1, a);
        Assert.Equal(data, a);
    }

    [Fact]
    public void KeyedGamma_MatchesAesCtrDefinition_AcrossCounterCarry()
    {
        // Начальное значение счётчика с переносом через младшие байты.
        var k = RandomNumberGenerator.GetBytes(KeyedGamma.KeyLength);
        var iv = new byte[16];
        iv[0] = 0x11;
        for (int i = 12; i < 16; i++) iv[i] = 0xFF;
        var gamma = new byte[48];
        KeyedGamma.Apply(k, iv, gamma);

        using var aes = Aes.Create();
        aes.Key = k;
        var c1 = (byte[])iv.Clone();
        var c2 = new byte[16]; c2[0] = 0x11; c2[11] = 0x01;
        var c3 = (byte[])c2.Clone(); c3[15] = 0x01;
        var expected = aes.EncryptEcb(c1.Concat(c2).Concat(c3).ToArray(), PaddingMode.None);
        Assert.Equal(expected, gamma);
    }

    [Fact]
    public void AssociativeStream_Read_RespectsOffset()
    {
        var s = NewCodec();
        var data = new byte[] { 1, 2, 3, 250 };
        var ms = new MemoryStream();
        using (var w = new AssociativeStream(ms, s, leaveOpen: true)) w.Write(data, 0, data.Length);

        ms.Position = 0;
        var buffer = new byte[10];
        using var r = new AssociativeStream(ms, s);
        int n = r.Read(buffer, 3, 4);
        Assert.Equal(4, n);
        Assert.Equal(new byte[] { 0, 0, 0, 1, 2, 3, 250, 0, 0, 0 }, buffer);
        Assert.Equal(0, r.Read(buffer, 0, 1)); // конец потока
    }

    [Fact]
    public void AssociativeStream_TruncatedContainer_Throws()
    {
        var s = NewCodec();
        var hidden = s.HideByte(7);
        using var r = new AssociativeStream(new MemoryStream(hidden[..^1]), s);
        Assert.Throws<EndOfStreamException>(() => r.ReadByte());
    }

    [Theory]
    [InlineData(@"\d+", 7)]
    [InlineData(@"\d+", 1)]
    [InlineData(@"[А-ЯЁ][а-яё]+", 20)]
    [InlineData(@"\p{Lu}{2,}", 3)]
    public void ProtectRestore_RoundTrip_ThroughJsonAndSavedKey(string regex, int blockSize)
    {
        const string text = "Гарри Каспаров (род. 13 апреля 1963, Баку, СССР) — 13-й чемпион мира.\r\nТел: +7 999 123-45-67 😀";
        var a = ProtectionKey.Create();
        var dir = Directory.CreateTempSubdirectory().FullName;
        try
        {
            var keyPath = Path.Combine(dir, "key.json");
            var dataPath = Path.Combine(dir, "data.json");
            ProtectionKeyFile.FromKey(a).Save(keyPath);

            var document = TextProtector.Protect(text, regex, blockSize, a);
            TextProtector.Save(document, dataPath);

            var restored = TextProtector.Restore(TextProtector.Load(dataPath), ProtectionKeyFile.LoadKey(keyPath));
            Assert.Equal(text, restored);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void ProtectRestore_EmptyText()
    {
        var key = ProtectionKey.Create();
        var document = TextProtector.Protect("", @"\d+", 7, key);
        Assert.Empty(document.Fragments);
        Assert.Equal("", TextProtector.Restore(document, key));
    }

    [Fact]
    public void Protect_HidesMatchesAndKeepsTheRestOpen()
    {
        var fragments = TextProtector.Protect("Код 4815 и 162342 тут", @"\d+", 7, ProtectionKey.Create()).Fragments;

        Assert.Equal(2, fragments.Count(f => f.IsPrivateText));
        Assert.DoesNotContain(fragments, f => f.Text.Contains("4815") || f.Text.Contains("162342"));
        Assert.Contains(fragments, f => !f.IsPrivateText && f.Text.Contains("Код"));
    }

    [Fact]
    public void Gamma_HidesPlaintextEvenFromMasksAlone()
    {
        // Одних масок (без секрета) недостаточно: под ассоциативным слоем лежит гамма,
        // и одинаковые цифры дают разные полубайты.
        var key = ProtectionKey.Create();
        var number = new string('7', 64);
        var fragment = Assert.Single(TextProtector.Protect(number, @"\d+", 1000, key).Fragments, f => f.IsPrivateText);

        var underlying = new MemoryStream();
        using (var r = new AssociativeStream(new MemoryStream(Convert.FromBase64String(fragment.Text)), key.Codec))
            r.CopyTo(underlying);

        var bytes = underlying.ToArray();
        Assert.Equal(64, bytes.Length);
        Assert.NotEqual(Encoding.UTF8.GetBytes(number), bytes);
        Assert.True(bytes.Distinct().Count() > 16, "Гамма должна давать разные байты для одинаковых символов.");
    }

    [Fact]
    public void Protect_SameText_GivesDifferentOutputEachTime()
    {
        var key = ProtectionKey.Create();
        var a = TextProtector.Protect("12345", @"\d+", 7, key);
        var b = TextProtector.Protect("12345", @"\d+", 7, key);
        Assert.NotEqual(a.DocumentId, b.DocumentId);
        Assert.NotEqual(a.Fragments[0].Nonce, b.Fragments[0].Nonce);
        Assert.NotEqual(a.Fragments[0].Text, b.Fragments[0].Text);
    }
}
