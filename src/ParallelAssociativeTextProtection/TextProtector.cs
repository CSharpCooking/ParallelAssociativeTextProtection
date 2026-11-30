using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Text.Unicode;
using AssociativeProtection;

namespace ParallelAssociativeTextProtection;

/// <summary>Фрагмент защищённого JSON-контейнера.</summary>
public sealed record ProtectedFragment(bool IsPrivateText, string Id, string Text);

/// <summary>
/// Выборочная защита текста: фрагменты, совпавшие с регулярным выражением,
/// скрываются ассоциативной защитой, остальные хранятся открыто.
/// Позиции всех фрагментов (блок, совпадение) скрываются всегда.
/// </summary>
public static class TextProtector
{
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.Create(UnicodeRanges.All),
    };

    public static List<ProtectedFragment> Protect(string text, string baseRegex, int blockSize, AssociativeCodec codec,
        char[]? separators = null)
    {
        separators ??= new[] { ' ' };
        var blocks = SplitText(text, separators, blockSize);
        // Группа 1 — совпадение с базовым выражением, группа 2 — участок без совпадений.
        var regex = new Regex($@"({baseRegex})|((.(?!{baseRegex}))*.)", RegexOptions.Singleline);

        var fragments = new ConcurrentBag<ProtectedFragment>();

        Parallel.ForEach(blocks, (block, _, blockIndex) =>
        {
            var matches = regex.Matches(block).ToList();
            Parallel.ForEach(matches, (match, _, matchIndex) =>
            {
                bool isPrivate = match.Groups[1].Success;
                fragments.Add(new ProtectedFragment(
                    isPrivate,
                    EncryptId((int)blockIndex, (int)matchIndex, codec),
                    isPrivate ? Encrypt(match.Value, codec) : match.Value));
            });
        });

        // ConcurrentBag не гарантирует случайного порядка, поэтому перемешиваем явно.
        var result = fragments.ToArray();
        RandomNumberGenerator.Shuffle(result.AsSpan());
        return result.ToList();
    }

    public static string Restore(IEnumerable<ProtectedFragment> fragments, AssociativeCodec codec)
    {
        var ordered = fragments
            .AsParallel()
            .Select(f =>
            {
                var (block, match) = DecryptId(f.Id, codec);
                return (block, match, text: f.IsPrivateText ? Decrypt(f.Text, codec) : f.Text);
            })
            .OrderBy(x => x.block)
            .ThenBy(x => x.match)
            .Select(x => x.text);

        return string.Concat(ordered);
    }

    public static void Save(IEnumerable<ProtectedFragment> fragments, string path) =>
        File.WriteAllText(path, JsonSerializer.Serialize(fragments, JsonOptions));

    public static List<ProtectedFragment> Load(string path) =>
        JsonSerializer.Deserialize<List<ProtectedFragment>>(File.ReadAllText(path), JsonOptions)
        ?? throw new InvalidDataException("Пустой защищённый файл.");

    public static string Encrypt(string text, AssociativeCodec codec) =>
        Convert.ToBase64String(Hide(Encoding.UTF8.GetBytes(text), codec));

    public static string Decrypt(string base64, AssociativeCodec codec) =>
        Encoding.UTF8.GetString(Disclose(Convert.FromBase64String(base64), codec));

    /// <summary>Индексы блока и совпадения кодируются 8 байтами (2 × Int32, little-endian).</summary>
    private static string EncryptId(int block, int match, AssociativeCodec codec)
    {
        Span<byte> data = stackalloc byte[8];
        BinaryPrimitives.WriteInt32LittleEndian(data, block);
        BinaryPrimitives.WriteInt32LittleEndian(data[4..], match);
        return Convert.ToBase64String(Hide(data.ToArray(), codec));
    }

    private static (int block, int match) DecryptId(string base64, AssociativeCodec codec)
    {
        var data = Disclose(Convert.FromBase64String(base64), codec);
        if (data.Length != 8)
            throw new InvalidDataException("Повреждён идентификатор фрагмента.");
        return (BinaryPrimitives.ReadInt32LittleEndian(data), BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(4)));
    }

    private static byte[] Hide(byte[] data, AssociativeCodec codec)
    {
        using var ms = new MemoryStream(data.Length * codec.HiddenByteLength);
        using (var s = new AssociativeStream(ms, codec, leaveOpen: true))
            s.Write(data);
        return ms.ToArray();
    }

    private static byte[] Disclose(byte[] hidden, AssociativeCodec codec)
    {
        using var input = new AssociativeStream(new MemoryStream(hidden), codec);
        using var output = new MemoryStream();
        input.CopyTo(output);
        return output.ToArray();
    }

    /// <summary>Разбиение текста на блоки: блок закрывается на разделителе, когда достиг maxBlockSize.</summary>
    public static List<string> SplitText(string text, char[] delimiters, int maxBlockSize)
    {
        var blocks = new List<string>();
        var current = new StringBuilder();

        foreach (var ch in text)
        {
            current.Append(ch);
            if (Array.IndexOf(delimiters, ch) >= 0 && current.Length >= maxBlockSize)
            {
                blocks.Add(current.ToString());
                current.Clear();
            }
        }

        if (current.Length > 0)
            blocks.Add(current.ToString());

        return blocks;
    }
}
