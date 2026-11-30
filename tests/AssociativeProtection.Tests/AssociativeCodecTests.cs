using ParallelAssociativeTextProtection;
using AssociativeProtection;
using Xunit;

namespace AssociativeProtection.Tests;

public class AssociativeCodecTests
{
    private static AssociativeCodec NewCodec()
    {
        var s = new AssociativeCodec();
        s.CreateKey();
        return s;
    }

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
        var a = NewCodec();
        var path = Path.GetTempFileName();
        try
        {
            ProtectionKeyFile.FromCodec(a).Save(path);
            var b = ProtectionKeyFile.LoadCodec(path);
            for (int v = 0; v < 256; v++)
                Assert.Equal((byte)v, b.DiscloseByte(a.HideByte((byte)v)));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Key_ForOtherEtalons_IsRejected()
    {
        var key = ProtectionKeyFile.FromCodec(NewCodec());
        key.EtalonsSha256 = new string('0', 64);
        Assert.Throws<InvalidDataException>(() => key.ApplyTo(new AssociativeCodec()));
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
        var a = NewCodec();
        var dir = Directory.CreateTempSubdirectory().FullName;
        try
        {
            var keyPath = Path.Combine(dir, "key.json");
            var dataPath = Path.Combine(dir, "data.json");
            ProtectionKeyFile.FromCodec(a).Save(keyPath);

            var fragments = TextProtector.Protect(text, regex, blockSize, a);
            TextProtector.Save(fragments, dataPath);

            var restored = TextProtector.Restore(TextProtector.Load(dataPath), ProtectionKeyFile.LoadCodec(keyPath));
            Assert.Equal(text, restored);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Protect_HidesMatchesAndKeepsTheRestOpen()
    {
        var s = NewCodec();
        var fragments = TextProtector.Protect("Код 4815 и 162342 тут", @"\d+", 7, s);

        Assert.Equal(2, fragments.Count(f => f.IsPrivateText));
        Assert.DoesNotContain(fragments, f => f.Text.Contains("4815") || f.Text.Contains("162342"));
        Assert.Contains(fragments, f => !f.IsPrivateText && f.Text.Contains("Код"));
    }

    [Fact]
    public void Restore_WithOtherKey_DoesNotRevealText()
    {
        const string text = "Сумма 12345 руб., счёт 40817810099910004312.";
        var fragments = TextProtector.Protect(text, @"\d+", 7, NewCodec());
        string? restored = null;
        try { restored = TextProtector.Restore(fragments, NewCodec()); }
        catch (Exception) { /* чужой ключ может и не распознать контейнер */ }
        Assert.NotEqual(text, restored);
        if (restored is not null)
            Assert.DoesNotContain("40817810099910004312", restored);
    }
}
