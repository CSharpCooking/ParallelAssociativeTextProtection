using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Text.Unicode;
using System.Runtime.ExceptionServices;
using AssociativeProtection;

namespace ParallelAssociativeTextProtection;

/// <summary>
/// Фрагмент защищённого документа. <see cref="Nonce"/> — случайное начальное значение
/// счётчика гаммы (16 байт, Base64); <see cref="Id"/> — скрытые позиции (блок, совпадение);
/// <see cref="Text"/> — скрытый (Base64) или открытый текст; <see cref="Mac"/> — HMAC-SHA256.
/// </summary>
public sealed record ProtectedFragment(bool IsPrivateText, string Nonce, string Id, string Text, string Mac);

/// <summary>
/// Защищённый документ: идентификатор документа, HMAC самого документа
/// (идентификатор и число фрагментов) и фрагменты в случайном порядке.
/// </summary>
public sealed record ProtectedDocument(string Format, string DocumentId, string Mac, List<ProtectedFragment> Fragments);

/// <summary>
/// Выборочная защита текста: фрагменты, совпавшие с регулярным выражением,
/// скрываются, остальные хранятся открыто. Позиции всех фрагментов (блок,
/// совпадение) скрываются всегда.
/// </summary>
/// <remarks>
/// Каждый фрагмент: позиции и закрытый текст сначала складываются с ключевой
/// гаммой AES-256-CTR (своё случайное начальное значение счётчика на фрагмент),
/// затем каждый байт скрывается ассоциативно в двух контейнерах. HMAC-SHA256
/// фрагмента охватывает идентификатор документа, число фрагментов, признак
/// закрытости, начальное значение счётчика, скрытый Id и текст. Поэтому изменение
/// любого поля, перенос Id или текста в другой фрагмент, удаление, дублирование,
/// подстановка фрагмента из другого документа и неверный ключ дают
/// <see cref="ProtectionIntegrityException"/>, а не искажённый текст.
/// </remarks>
public static class TextProtector
{
    public const string Format = "hex16-associative/2";

    private const int DocumentIdLength = 16;
    private const int IdLength = 8;
    private static readonly byte[] DocumentDomain = Encoding.ASCII.GetBytes(Format + " document");
    private static readonly byte[] FragmentDomain = Encoding.ASCII.GetBytes(Format + " fragment");

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.Create(UnicodeRanges.All),
    };

    public static ProtectedDocument Protect(string text, string baseRegex, int blockSize, ProtectionKey key,
        char[]? separators = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        separators ??= new[] { ' ' };
        var blocks = SplitText(text, separators, blockSize);
        // Группа 1 — совпадение с базовым выражением, группа 2 — участок без совпадений.
        var regex = new Regex($@"({baseRegex})|((.(?!{baseRegex}))*.)", RegexOptions.Singleline);

        var parts = new ConcurrentBag<(int Block, int Match, bool IsPrivate, string Value)>();

        Parallel.ForEach(blocks, (block, _, blockIndex) =>
        {
            var matches = regex.Matches(block).ToList();
            Parallel.ForEach(matches, (match, _, matchIndex) =>
                parts.Add(((int)blockIndex, (int)matchIndex, match.Groups[1].Success, match.Value)));
        });

        // Число фрагментов входит в HMAC каждого фрагмента, поэтому сначала собираем все части.
        var items = parts.ToArray();
        var documentId = RandomNumberGenerator.GetBytes(DocumentIdLength);
        var fragments = new ProtectedFragment[items.Length];
        Parallel.For(0, items.Length, i =>
        {
            var p = items[i];
            fragments[i] = Seal(p.Block, p.Match, p.IsPrivate, p.Value, documentId, items.Length, key);
        });

        // ConcurrentBag не гарантирует случайного порядка, поэтому перемешиваем явно.
        RandomNumberGenerator.Shuffle(fragments.AsSpan());

        return new ProtectedDocument(
            Format,
            Convert.ToBase64String(documentId),
            Convert.ToBase64String(DocumentMac(key, documentId, fragments.Length)),
            fragments.ToList());
    }

    public static string Restore(ProtectedDocument document, ProtectionKey key)
    {
        var (documentId, fragments) = OpenDocument(document, key);

        var parts = new (int Block, int Match, string Text)[fragments.Count];
        Exception? failure = null;
        Parallel.For(0, fragments.Count, (i, state) =>
        {
            try { parts[i] = Open(fragments[i], documentId, fragments.Count, key); }
            catch (Exception ex)
            {
                Interlocked.CompareExchange(ref failure, ex, null);
                state.Stop();
            }
        });
        if (failure is not null)
            ExceptionDispatchInfo.Throw(failure);

        // Все HMAC верны, число фрагментов совпадает; остаётся исключить повтор
        // фрагмента на месте удалённого.
        var seen = new HashSet<(int, int)>();
        foreach (var p in parts)
            if (!seen.Add((p.Block, p.Match)))
                throw new ProtectionIntegrityException("Проверка целостности не пройдена: фрагмент повторяется.");

        return string.Concat(parts.OrderBy(p => p.Block).ThenBy(p => p.Match).Select(p => p.Text));
    }

    /// <summary>Проверяет и раскрывает один фрагмент документа.</summary>
    public static (int Block, int Match, string Text) RevealFragment(ProtectedDocument document,
        ProtectedFragment fragment, ProtectionKey key)
    {
        var (documentId, fragments) = OpenDocument(document, key);
        return Open(fragment, documentId, fragments.Count, key);
    }

    public static void Save(ProtectedDocument document, string path) =>
        File.WriteAllText(path, JsonSerializer.Serialize(document, JsonOptions));

    public static ProtectedDocument Load(string path)
    {
        var json = File.ReadAllText(path);
        using (var probe = JsonDocument.Parse(json))
        {
            if (probe.RootElement.ValueKind == JsonValueKind.Array)
                throw new InvalidDataException(
                    "Файл создан прежней версией (массив фрагментов без контроля целостности) и не читается. " +
                    "Восстановите его прежней версией программы и защитите заново.");
        }

        return JsonSerializer.Deserialize<ProtectedDocument>(json, JsonOptions)
               ?? throw new InvalidDataException("Пустой защищённый файл.");
    }

    private static (byte[] DocumentId, List<ProtectedFragment> Fragments) OpenDocument(ProtectedDocument document,
        ProtectionKey key)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentNullException.ThrowIfNull(key);
        if (document.Format != Format)
            throw new InvalidDataException($"Неизвестный формат защищённого файла: {document.Format ?? "(не указан)"}.");
        if (document.Fragments is null)
            throw new ProtectionIntegrityException("Проверка целостности не пройдена: нет списка фрагментов.");

        var documentId = DecodeBase64(document.DocumentId);
        if (documentId.Length != DocumentIdLength ||
            !MacEquals(DocumentMac(key, documentId, document.Fragments.Count), document.Mac))
            throw new ProtectionIntegrityException();

        return (documentId, document.Fragments);
    }

    private static ProtectedFragment Seal(int block, int match, bool isPrivate, string value,
        byte[] documentId, int total, ProtectionKey key)
    {
        var nonce = RandomNumberGenerator.GetBytes(KeyedGamma.CounterLength);
        int textLength = isPrivate ? Encoding.UTF8.GetByteCount(value) : 0;

        // Id и закрытый текст закрываются одной гаммой: Id — первые 8 байт, текст — остальные.
        var payload = new byte[IdLength + textLength];
        BinaryPrimitives.WriteInt32LittleEndian(payload, block);
        BinaryPrimitives.WriteInt32LittleEndian(payload.AsSpan(4), match);
        if (isPrivate)
            Encoding.UTF8.GetBytes(value, payload.AsSpan(IdLength));
        key.ApplyGamma(nonce, payload);

        var hiddenId = Hide(payload.AsSpan(0, IdLength), key.Codec);
        byte[] textData;
        string text;
        if (isPrivate)
        {
            textData = Hide(payload.AsSpan(IdLength), key.Codec);
            text = Convert.ToBase64String(textData);
        }
        else
        {
            textData = Encoding.UTF8.GetBytes(value);
            text = value;
        }
        CryptographicOperations.ZeroMemory(payload);

        var mac = FragmentMac(key, documentId, total, isPrivate, nonce, hiddenId, textData);
        return new ProtectedFragment(isPrivate, Convert.ToBase64String(nonce), Convert.ToBase64String(hiddenId), text,
            Convert.ToBase64String(mac));
    }

    private static (int Block, int Match, string Text) Open(ProtectedFragment f, byte[] documentId, int total,
        ProtectionKey key)
    {
        if (f is null || f.Text is null)
            throw new ProtectionIntegrityException("Проверка целостности не пройдена: фрагмент повреждён.");

        var nonce = DecodeBase64(f.Nonce);
        var hiddenId = DecodeBase64(f.Id);
        var textData = f.IsPrivateText ? DecodeBase64(f.Text) : Encoding.UTF8.GetBytes(f.Text);

        // Сначала проверка HMAC (encrypt-then-MAC), и только потом раскрытие.
        if (nonce.Length != KeyedGamma.CounterLength ||
            !MacEquals(FragmentMac(key, documentId, total, f.IsPrivateText, nonce, hiddenId, textData), f.Mac))
            throw new ProtectionIntegrityException();

        byte[] payload;
        try
        {
            var id = Disclose(hiddenId, key.Codec);
            if (id.Length != IdLength)
                throw new InvalidDataException("Повреждён идентификатор фрагмента.");
            var body = f.IsPrivateText ? Disclose(textData, key.Codec) : Array.Empty<byte>();
            payload = new byte[IdLength + body.Length];
            id.CopyTo(payload, 0);
            body.CopyTo(payload, IdLength);
        }
        catch (Exception ex) when (ex is InvalidOperationException or EndOfStreamException)
        {
            throw new InvalidDataException("Не удалось раскрыть фрагмент: " + ex.Message, ex);
        }

        key.ApplyGamma(nonce, payload);
        int block = BinaryPrimitives.ReadInt32LittleEndian(payload);
        int match = BinaryPrimitives.ReadInt32LittleEndian(payload.AsSpan(4));
        string text = f.IsPrivateText ? Encoding.UTF8.GetString(payload, IdLength, payload.Length - IdLength) : f.Text;
        CryptographicOperations.ZeroMemory(payload);
        return (block, match, text);
    }

    private static byte[] DocumentMac(ProtectionKey key, byte[] documentId, int total)
    {
        using var h = key.CreateMac();
        h.AppendData(DocumentDomain);
        h.AppendData(documentId);
        AppendInt32(h, total);
        return h.GetHashAndReset();
    }

    private static byte[] FragmentMac(ProtectionKey key, byte[] documentId, int total, bool isPrivate,
        byte[] nonce, byte[] hiddenId, byte[] textData)
    {
        using var h = key.CreateMac();
        h.AppendData(FragmentDomain);
        h.AppendData(documentId);
        AppendInt32(h, total);
        h.AppendData(new[] { isPrivate ? (byte)1 : (byte)0 });
        AppendBlock(h, nonce);
        AppendBlock(h, hiddenId);
        AppendBlock(h, textData);
        return h.GetHashAndReset();
    }

    private static void AppendInt32(IncrementalHash h, int value)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(b, value);
        h.AppendData(b);
    }

    /// <summary>Поле с префиксом длины, чтобы границы полей нельзя было сдвинуть.</summary>
    private static void AppendBlock(IncrementalHash h, byte[] data)
    {
        AppendInt32(h, data.Length);
        h.AppendData(data);
    }

    private static bool MacEquals(byte[] expected, string? actualBase64)
    {
        if (actualBase64 is null) return false;
        Span<byte> actual = stackalloc byte[64];
        return Convert.TryFromBase64String(actualBase64, actual, out int n) && n == expected.Length &&
               CryptographicOperations.FixedTimeEquals(expected, actual[..n]);
    }

    private static byte[] DecodeBase64(string? value)
    {
        if (value is null)
            throw new ProtectionIntegrityException("Проверка целостности не пройдена: отсутствует поле фрагмента.");
        try { return Convert.FromBase64String(value); }
        catch (FormatException ex)
        {
            throw new ProtectionIntegrityException("Проверка целостности не пройдена: поле повреждено (не Base64).", ex);
        }
    }

    private static byte[] Hide(ReadOnlySpan<byte> data, AssociativeCodec codec)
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
