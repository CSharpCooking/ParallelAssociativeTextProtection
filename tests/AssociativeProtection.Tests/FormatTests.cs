using System.Text;
using ParallelAssociativeTextProtection;
using Xunit;

namespace AssociativeProtection.Tests;

/// <summary>Формат 3: дополнение длины, сжатие, двоичный контейнер, потоковая обработка.</summary>
public class FormatTests
{
    private static readonly ProtectionKey Key = ProtectionKey.Create();

    private static List<ProtectedFragment> PrivateFragments(string text, ProtectionOptions options) =>
        ProtectedDocument.FromBytes(TextProtector.Protect(text, Key, options)).Fragments.Where(f => f.IsPrivate).ToList();

    [Fact]
    public void Padding_HidesLengthOfShortFragments()
    {
        // Суммы из 2 и 6 цифр (и 15 цифр) по размеру неразличимы.
        var hidden = PrivateFragments("Итого 77 и 123456 и 123456789012345 руб.", new ProtectionOptions())
            .Select(f => f.Hidden.Length).Distinct().ToList();
        Assert.Single(hidden);
        Assert.Equal((2 + 16) * 66, hidden[0]);
    }

    [Fact]
    public void Padding_One_DisablesPadding()
    {
        var sizes = PrivateFragments("Итого 77 и 123456 руб.", new ProtectionOptions { Padding = 1 })
            .Select(f => f.Hidden.Length).OrderBy(x => x).ToList();
        Assert.Equal(new[] { (2 + 1 + 2) * 66, (2 + 1 + 6) * 66 }, sizes);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(64)]
    [InlineData(4096)]
    public void Padding_RoundTrips(int padding)
    {
        const string text = "Счёт 40817810099910004312, сумма 1 руб. и 999999 руб., телефон 79991234567.";
        var options = new ProtectionOptions { Padding = padding };
        Assert.Equal(text, TextProtector.Restore(TextProtector.Protect(text, Key, options), Key));
        Assert.All(PrivateFragments(text, options), f => Assert.Equal(0, (f.Hidden.Length / 66 - 2) % padding));
    }

    [Fact]
    public void Compression_ShrinksLongPrivateFragments()
    {
        // Защищается весь длинный абзац (одним блоком): со сжатием контейнеров заметно меньше.
        var paragraph = string.Concat(Enumerable.Repeat("Секретный абзац о поставке, сроках и ценах. ", 40));
        var text = "[" + paragraph + "]";
        var options = new ProtectionOptions { Regex = @"\[[^\]]*\]", BlockSize = 16_000 };
        var packed = PrivateFragments(text, options).Single().Hidden.Length;
        var plain = PrivateFragments(text, options with { Compress = false }).Single().Hidden.Length;
        Assert.True(packed * 5 < plain, $"Сжатие: {packed} против {plain} байт.");
        Assert.Equal(text, TextProtector.Restore(TextProtector.Protect(text, Key, options), Key));
    }

    [Fact]
    public void Compression_IsNotUsed_ForShortFragments()
    {
        // Короткие фрагменты (меньше 32 байт) не сжимаются: выигрыша нет.
        var options = new ProtectionOptions { Regex = @"\S+", BlockSize = 1000, Padding = 1 };
        const string word = "ааааааааааааааа"; // 30 байт UTF-8
        Assert.Equal((2 + 1 + 30) * 66, PrivateFragments(word, options).Single().Hidden.Length);
    }

    [Fact]
    public void BinaryFormat_IsMuchSmallerThanPreviousJson()
    {
        // Прежний формат: на фрагмент ~900 байт JSON (Id 8×66 в Base64, Nonce, Mac, имена полей)
        // плюс 88 байт Base64 на закрытый байт. Здесь: 2×66 на фрагмент и 66 на закрытый байт.
        var text = SyntheticText.Generate(targetLength: 50_000);
        var data = TextProtector.Protect(text, Key, new ProtectionOptions { Regex = @"\w+!" });
        var document = ProtectedDocument.FromBytes(data);
        int fragments = document.Fragments.Count();
        Assert.True(data.Length < fragments * 200 + document.Fragments.Count(f => f.IsPrivate) * 18 * 66,
            $"Размер {data.Length} при {fragments} фрагментах.");
        Assert.StartsWith("HXAP", Encoding.ASCII.GetString(data, 0, 4));
    }

    [Fact]
    public void Streaming_SmallBatches_ManyChunks_RoundTrip()
    {
        var text = SyntheticText.Generate(targetLength: 30_000);
        var options = new ProtectionOptions { Regex = @"\w+!", BatchChars = 500, ChunkFragments = 50 };
        var data = TextProtector.Protect(text, Key, options);
        Assert.True(ProtectedDocument.FromBytes(data).Chunks.Count > 100);
        Assert.Equal(text, TextProtector.Restore(data, Key));
    }

    [Fact]
    public void Streaming_ReadsFromNonSeekableStream()
    {
        var text = SyntheticText.Generate(targetLength: 20_000);
        var data = TextProtector.Protect(text, Key, new ProtectionOptions { Regex = @"\w+!", ChunkFragments = 100 });
        var output = new StringWriter();
        TextProtector.Restore(new NonSeekableStream(data), output, Key);
        Assert.Equal(text, output.ToString());
    }

    [Fact]
    public void LongTextWithoutSeparators_IsCutIntoBlocks_AndRestored()
    {
        var text = string.Concat(Enumerable.Repeat("абв😀", 10_000)) + " 12345";
        var blocks = TextBlockReader.Split(text, new[] { ' ' }, 7);
        Assert.All(blocks, b => Assert.True(b.Length <= ProtectionOptions.MaxBlockLength + 1));
        Assert.All(blocks, b => Assert.False(char.IsHighSurrogate(b[^1]) && b != blocks[^1]));
        Assert.Equal(text, string.Concat(blocks));
        Assert.Equal(text, TextProtector.Restore(TextProtector.Protect(text, Key), Key));
    }

    [Fact]
    public void SplitText_MatchesPreviousRule()
    {
        Assert.Equal(new[] { "раз два ", "три", }, TextProtector.SplitText("раз два три", new[] { ' ' }, 7));
        Assert.Equal(new[] { "a ", "b ", "c" }, TextProtector.SplitText("a b c", new[] { ' ' }, 1));
    }

    [Fact]
    public void Sequential_And_Parallel_GiveSameText()
    {
        var text = SyntheticText.Generate(targetLength: 20_000);
        var data = TextProtector.Protect(text, Key, new ProtectionOptions { Regex = @"\w+!", MaxDegreeOfParallelism = 1 });
        Assert.Equal(text, TextProtector.Restore(data, Key, maxDegreeOfParallelism: 1));
        Assert.Equal(text, TextProtector.Restore(data, Key));
    }

    private sealed class NonSeekableStream(byte[] data) : Stream
    {
        private readonly MemoryStream _inner = new(data);
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        // Отдаёт данные мелкими порциями, как сеть.
        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, Math.Min(count, 7));
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
