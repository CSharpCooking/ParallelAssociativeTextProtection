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

    [Fact]
    public void FastHide_MatchesBitVectorFormula()
    {
        // Побайтное скрытие и раскрытие совместимы с векторной формулой прототипа.
        var s = NewCodec();
        int len = s.ContainerByteLength;
        for (int b = 0; b < 256; b++)
        {
            var hidden = s.HideByte((byte)b);
            Assert.Equal(b >> 4, s.DiscloseEtalon(new BitVectorLib.BitVector(hidden[..len], s.EtalonLength)));
            Assert.Equal(b & 0x0F, s.DiscloseEtalon(new BitVectorLib.BitVector(hidden[len..], s.EtalonLength)));

            var viaVectors = s.HideEtalon(b >> 4).ToByteArray().Concat(s.HideEtalon(b & 0x0F).ToByteArray()).ToArray();
            Assert.Equal((byte)b, s.DiscloseByte(viaVectors));
        }
    }

    [Fact]
    public void Hide_Disclose_Bulk()
    {
        var s = NewCodec();
        var data = RandomNumberGenerator.GetBytes(5000);
        var hidden = s.Hide(data);
        Assert.Equal(data.Length * 66, hidden.Length);
        Assert.Equal(data, s.Disclose(hidden));
        hidden[^1] ^= 0xFF; // может остаться распознаваемым, но не обязано
        Assert.Throws<InvalidOperationException>(() => s.Disclose(hidden[..^1]));
    }

    [Fact]
    public void SecureShuffle_IsPermutation_AndRoughlyUniform()
    {
        var a = Enumerable.Range(0, 100_000).ToArray();
        SecureShuffle.Shuffle(a.AsSpan());
        Assert.Equal(Enumerable.Range(0, 100_000), a.OrderBy(x => x));
        Assert.NotEqual(Enumerable.Range(0, 100_000), a);

        // Позиция элемента 0 в массиве из 4 элементов распределена равномерно.
        var counts = new int[4];
        for (int t = 0; t < 40_000; t++)
        {
            var b = new[] { 0, 1, 2, 3 };
            SecureShuffle.Shuffle(b.AsSpan());
            counts[Array.IndexOf(b, 0)]++;
        }
        Assert.All(counts, c => Assert.InRange(c, 9_400, 10_600));
    }

    [Fact]
    public void KeyedGamma_Offset_IsSliceOfTheSameStream()
    {
        var k = RandomNumberGenerator.GetBytes(KeyedGamma.KeyLength);
        var iv = RandomNumberGenerator.GetBytes(KeyedGamma.CounterLength);
        iv[15] = 0xFE; // перенос при сдвиге
        var full = new byte[200];
        KeyedGamma.Apply(k, iv, full);
        foreach (var (offset, length) in new[] { (0, 5), (3, 20), (16, 16), (17, 100), (31, 1), (150, 50) })
        {
            var part = new byte[length];
            KeyedGamma.Apply(k, iv, part, offset);
            Assert.Equal(full.AsSpan(offset, length).ToArray(), part);
        }
    }

    [Theory]
    [InlineData(@"\d+", 7)]
    [InlineData(@"\d+", 1)]
    [InlineData(@"[А-ЯЁ][а-яё]+", 20)]
    [InlineData(@"\p{Lu}{2,}", 3)]
    public void ProtectRestore_RoundTrip_ThroughFilesAndSavedKey(string regex, int blockSize)
    {
        const string text = "Гарри Каспаров (род. 13 апреля 1963, Баку, СССР) — 13-й чемпион мира.\r\nТел: +7 999 123-45-67 😀";
        var a = ProtectionKey.Create();
        var dir = Directory.CreateTempSubdirectory().FullName;
        try
        {
            var keyPath = Path.Combine(dir, "key.json");
            var textPath = Path.Combine(dir, "text.txt");
            var dataPath = Path.Combine(dir, "data.hxap");
            var restoredPath = Path.Combine(dir, "restored.txt");
            ProtectionKeyFile.FromKey(a).Save(keyPath);
            File.WriteAllText(textPath, text);

            TextProtector.ProtectFile(textPath, dataPath, a, new ProtectionOptions { Regex = regex, BlockSize = blockSize });
            TextProtector.RestoreFile(dataPath, restoredPath, ProtectionKeyFile.LoadKey(keyPath));
            Assert.Equal(text, File.ReadAllText(restoredPath));
            Assert.Equal(4, Directory.GetFiles(dir).Length); // key, text, data, restored — временных файлов не осталось
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void ProtectRestore_EmptyText()
    {
        var key = ProtectionKey.Create();
        var data = TextProtector.Protect("", key);
        Assert.Empty(ProtectedDocument.FromBytes(data).Chunks);
        Assert.Equal("", TextProtector.Restore(data, key));
    }

    [Fact]
    public void Protect_HidesMatchesAndKeepsTheRestOpen()
    {
        var key = ProtectionKey.Create();
        var data = TextProtector.Protect("Код 4815 и 162342 тут", key, new ProtectionOptions { Regex = @"\d+" });
        var fragments = ProtectedDocument.FromBytes(data).Fragments.ToList();

        Assert.Equal(2, fragments.Count(f => f.IsPrivate));
        Assert.All(fragments.Where(f => f.IsPrivate), f => Assert.Null(f.Text));
        Assert.DoesNotContain(fragments, f => f.Text is not null && (f.Text.Contains("4815") || f.Text.Contains("162342")));
        Assert.Contains(fragments, f => !f.IsPrivate && f.Text!.Contains("Код"));
    }

    [Fact]
    public void Gamma_HidesPlaintextEvenFromMasksAlone()
    {
        // Одних масок (без секрета) недостаточно: под ассоциативным слоем лежит гамма,
        // и одинаковые цифры дают разные байты.
        var key = ProtectionKey.Create();
        var number = new string('7', 64);
        var data = TextProtector.Protect(number, key, new ProtectionOptions { BlockSize = 1000, Compress = false });
        var fragment = Assert.Single(ProtectedDocument.FromBytes(data).Fragments, f => f.IsPrivate);

        var underlying = key.Codec.Disclose(fragment.Hidden.Span);
        Assert.True(underlying.Length >= 2 + 1 + 64);
        Assert.False(underlying.AsSpan().IndexOf(Encoding.UTF8.GetBytes(number)) >= 0);
        Assert.True(underlying.Distinct().Count() > 16, "Гамма должна давать разные байты для одинаковых символов.");
    }

    [Fact]
    public void Protect_SameText_GivesDifferentOutputEachTime()
    {
        var key = ProtectionKey.Create();
        var a = ProtectedDocument.FromBytes(TextProtector.Protect("12345", key));
        var b = ProtectedDocument.FromBytes(TextProtector.Protect("12345", key));
        Assert.NotEqual(a.DocumentId, b.DocumentId);
        Assert.NotEqual(a.Chunks[0].Nonce, b.Chunks[0].Nonce);
        Assert.NotEqual(a.Fragments.Single().Hidden.ToArray(), b.Fragments.Single().Hidden.ToArray());
    }
}
