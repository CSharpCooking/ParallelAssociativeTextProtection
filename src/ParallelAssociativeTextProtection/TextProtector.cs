using System.Buffers.Binary;
using System.IO.Compression;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using AssociativeProtection;

namespace ParallelAssociativeTextProtection;

/// <summary>Итог защиты или восстановления.</summary>
public sealed record ProtectionStats(long Chars, long Chunks, long Fragments, long PrivateFragments);

/// <summary>Раскрытый фрагмент: кусок, порядковый номер в куске, признак закрытости, текст.</summary>
public sealed record RevealedFragment(long Chunk, int Sequence, bool IsPrivate, string Text);

/// <summary>
/// Выборочная защита текста: фрагменты, совпавшие с регулярным выражением,
/// скрываются, остальные хранятся открыто. Порядок всех фрагментов скрыт.
/// </summary>
/// <remarks>
/// Текст читается потоком и обрабатывается порциями (<see cref="ProtectionOptions.BatchChars"/>
/// символов); порция делится на куски не более чем по 65 535 фрагментов. Внутри куска:
/// <list type="number">
/// <item>блоки параллельно делятся регулярным выражением на совпадения и остальной текст;</item>
/// <item>каждому фрагменту присваивается порядковый номер в куске (2 байта), закрытый текст
/// сжимается (если это выгодно) и дополняется до кратной <see cref="ProtectionOptions.Padding"/> длины;</item>
/// <item>фрагменты перемешиваются (<see cref="RandomNumberGenerator.Shuffle{T}(Span{T})"/>);</item>
/// <item>номер и тело закрываются гаммой AES-256-CTR (одно случайное начальное значение
/// счётчика на кусок, у каждого фрагмента свой непересекающийся участок гаммы) и
/// ассоциативно скрываются в контейнерах — параллельно;</item>
/// <item>кусок записывается с HMAC-SHA256 (см. <see cref="ProtectedFile"/>).</item>
/// </list>
/// Восстановление читает кусок, проверяет HMAC, параллельно раскрывает фрагменты, упорядочивает
/// их по номеру и сразу пишет текст — весь документ в памяти не держится.
/// </remarks>
public static class TextProtector
{
    public const string Format = ProtectedFile.FormatName;

    private const int CompressThreshold = 32;

    public static ProtectionStats Protect(TextReader input, Stream output, ProtectionKey key, ProtectionOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(key);
        options ??= new ProtectionOptions();
        options.Validate();

        // Группа 1 — совпадение с базовым выражением, группа 2 — участок без совпадений.
        var regex = new Regex($@"({options.Regex})|((.(?!{options.Regex}))*.)", RegexOptions.Singleline | RegexOptions.Compiled);
        var parallel = new ParallelOptions { MaxDegreeOfParallelism = options.MaxDegreeOfParallelism };
        var documentId = RandomNumberGenerator.GetBytes(ProtectedFile.DocumentIdLength);
        var reader = new TextBlockReader(input, options.Separators, options.BlockSize);

        ProtectedFile.WriteHeader(output, documentId);
        long chunkIndex = 0, fragmentCount = 0, privateCount = 0;

        while (true)
        {
            var blocks = reader.ReadBatch(options.BatchChars);
            if (blocks.Count == 0) break;

            var parts = new List<(bool IsPrivate, string Value)>[blocks.Count];
            For(blocks.Count, parallel, b =>
            {
                var list = new List<(bool, string)>();
                foreach (Match m in regex.Matches(blocks[b]))
                    list.Add((m.Groups[1].Success, m.Value));
                parts[b] = list;
            });

            // Куски не более options.ChunkFragments фрагментов, границы — по блокам.
            var chunk = new List<(bool IsPrivate, string Value)>();
            foreach (var list in parts)
            {
                if (list.Count > options.ChunkFragments)
                    throw new InvalidOperationException(
                        $"Блок дал {list.Count} фрагментов, больше допустимого в куске ({options.ChunkFragments}).");
                if (chunk.Count + list.Count > options.ChunkFragments)
                {
                    WriteChunk(output, key, documentId, chunkIndex++, chunk, options, parallel);
                    chunk = new List<(bool IsPrivate, string Value)>();
                }
                chunk.AddRange(list);
                fragmentCount += list.Count;
                privateCount += list.Count(p => p.Item1);
            }
            if (chunk.Count > 0)
                WriteChunk(output, key, documentId, chunkIndex++, chunk, options, parallel);
        }

        ProtectedFile.WriteEnd(output, chunkIndex);
        output.Write(ProtectedFile.EndMac(key, documentId, chunkIndex));
        output.Flush();
        return new ProtectionStats(reader.CharsRead, chunkIndex, fragmentCount, privateCount);
    }

    public static ProtectionStats Restore(Stream input, TextWriter output, ProtectionKey key, int maxDegreeOfParallelism = -1)
    {
        ArgumentNullException.ThrowIfNull(output);
        long chars = 0, chunks = 0, fragments = 0, priv = 0;
        foreach (var texts in RestoreChunks(input, key, maxDegreeOfParallelism))
        {
            chunks++;
            foreach (var f in texts)
            {
                output.Write(f.Text);
                chars += f.Text.Length;
                fragments++;
                if (f.IsPrivate) priv++;
            }
        }
        output.Flush();
        return new ProtectionStats(chars, chunks, fragments, priv);
    }

    /// <summary>
    /// Раскрывает все фрагменты (в порядке текста). Каждый кусок проверяется по HMAC до раскрытия.
    /// Последовательность выдаёт куски по мере чтения: при ошибке в середине файла уже выданные
    /// данные нужно отбросить.
    /// </summary>
    public static IEnumerable<RevealedFragment> RevealFragments(Stream input, ProtectionKey key, int maxDegreeOfParallelism = -1) =>
        RestoreChunks(input, key, maxDegreeOfParallelism).SelectMany(x => x);

    /// <summary>Защищает строку целиком в памяти.</summary>
    public static byte[] Protect(string text, ProtectionKey key, ProtectionOptions? options = null)
    {
        var ms = new MemoryStream();
        Protect(new StringReader(text), ms, key, options);
        return ms.ToArray();
    }

    /// <summary>Восстанавливает строку из защищённых данных в памяти.</summary>
    public static string Restore(byte[] data, ProtectionKey key, int maxDegreeOfParallelism = -1)
    {
        var sw = new StringWriter();
        Restore(new MemoryStream(data, writable: false), sw, key, maxDegreeOfParallelism);
        return sw.ToString();
    }

    /// <summary>Защищает файл (UTF-8, BOM распознаётся) потоково.</summary>
    public static ProtectionStats ProtectFile(string inputPath, string outputPath, ProtectionKey key, ProtectionOptions? options = null)
    {
        using var input = new StreamReader(inputPath, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return WriteAtomically(outputPath, s => Protect(input, s, key, options));
    }

    /// <summary>
    /// Восстанавливает файл потоково. Результат пишется во временный файл и переименовывается
    /// только после проверки всего документа, поэтому при ошибке целостности частичного текста не остаётся.
    /// </summary>
    public static ProtectionStats RestoreFile(string inputPath, string outputPath, ProtectionKey key, int maxDegreeOfParallelism = -1)
    {
        using var input = new FileStream(inputPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 20);
        return WriteAtomically(outputPath, s =>
        {
            using var writer = new StreamWriter(s, new UTF8Encoding(false), 1 << 16, leaveOpen: true);
            return Restore(input, writer, key, maxDegreeOfParallelism);
        });
    }

    private static ProtectionStats WriteAtomically(string path, Func<Stream, ProtectionStats> write)
    {
        var full = Path.GetFullPath(path);
        var temp = Path.Combine(Path.GetDirectoryName(full)!, $".{Path.GetFileName(full)}.{Guid.NewGuid():N}.tmp");
        try
        {
            ProtectionStats stats;
            using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 20))
                stats = write(output);
            File.Move(temp, full, overwrite: true);
            return stats;
        }
        finally
        {
            if (File.Exists(temp)) File.Delete(temp);
        }
    }

    private static void WriteChunk(Stream output, ProtectionKey key, byte[] documentId, long index,
        List<(bool IsPrivate, string Value)> items, ProtectionOptions options, ParallelOptions parallel)
    {
        int n = items.Count;
        var codec = key.Codec;

        // Тела закрытых фрагментов: заголовок, данные (сжатые, если выгодно), дополнение.
        var bodies = new byte[n][];
        For(n, parallel, i =>
        {
            bodies[i] = items[i].IsPrivate
                ? BuildBody(items[i].Value, options.Padding, options.Compress)
                : Array.Empty<byte>();
        });

        // Порядок в файле: position -> порядковый номер фрагмента в тексте.
        var order = new int[n];
        for (int i = 0; i < n; i++) order[i] = i;
        RandomNumberGenerator.Shuffle(order.AsSpan());

        var offsets = new long[n];
        long offset = 0;
        for (int p = 0; p < n; p++)
        {
            offsets[p] = offset;
            offset += ProtectedFile.SequenceLength + bodies[order[p]].Length;
        }

        var nonce = RandomNumberGenerator.GetBytes(KeyedGamma.CounterLength);
        var fragments = new ProtectedFragment[n];
        For(n, parallel, p =>
        {
            int seq = order[p];
            var body = bodies[seq];
            var payload = new byte[ProtectedFile.SequenceLength + body.Length];
            BinaryPrimitives.WriteUInt16LittleEndian(payload, (ushort)seq);
            body.CopyTo(payload, ProtectedFile.SequenceLength);
            CryptographicOperations.ZeroMemory(body);

            key.ApplyGamma(nonce, payload, offsets[p]);
            var hidden = codec.Hide(payload);
            CryptographicOperations.ZeroMemory(payload);

            var (isPrivate, value) = items[seq];
            fragments[p] = new ProtectedFragment(isPrivate, isPrivate ? null : value, hidden);
        });

        using var mac = ProtectedFile.ChunkMac(key, documentId);
        ProtectedFile.WriteChunk(output, index, nonce, fragments, compress: true, mac);
        output.Write(mac.GetHashAndReset());
    }

    /// <summary>
    /// Тело закрытого фрагмента: varint((длина данных &lt;&lt; 1) | сжато), при сжатии ещё
    /// varint(исходная длина), затем данные и нули до кратной <paramref name="padding"/> длины.
    /// </summary>
    internal static byte[] BuildBody(string value, int padding, bool compress)
    {
        var raw = Encoding.UTF8.GetBytes(value);
        byte[] data = raw;
        bool compressed = false;
        if (compress && raw.Length >= CompressThreshold)
        {
            var packed = new byte[BrotliEncoder.GetMaxCompressedLength(raw.Length)];
            if (BrotliEncoder.TryCompress(raw, packed, out int written, quality: 9, window: 22) &&
                written + VarIntLength((ulong)raw.Length) < raw.Length)
            {
                data = packed.AsSpan(0, written).ToArray();
                compressed = true;
            }
        }

        var header = new MemoryStream();
        ProtectedFile.WriteVarInt(header, ((ulong)data.Length << 1) | (compressed ? 1UL : 0UL));
        if (compressed) ProtectedFile.WriteVarInt(header, (ulong)raw.Length);

        int length = (int)header.Length + data.Length;
        int padded = (length + padding - 1) / padding * padding;
        var body = new byte[padded];
        header.ToArray().CopyTo(body, 0);
        data.CopyTo(body, (int)header.Length);
        if (!ReferenceEquals(data, raw)) CryptographicOperations.ZeroMemory(raw);
        CryptographicOperations.ZeroMemory(data);
        return body;
    }

    private static string ParseBody(ReadOnlySpan<byte> body)
    {
        int pos = 0;
        int h = ProtectedFile.ReadVarInt(body, ref pos);
        int length = h >> 1;
        bool compressed = (h & 1) != 0;
        int rawLength = compressed ? ProtectedFile.ReadVarInt(body, ref pos) : length;
        if (length > body.Length - pos || rawLength > ProtectedFile.MaxBodyLength * 8)
            throw ProtectedFile.Corrupted("неверное тело фрагмента");
        var data = body.Slice(pos, length);
        if (body[(pos + length)..].ContainsAnyExcept((byte)0))
            throw ProtectedFile.Corrupted("неверное дополнение");
        if (!compressed)
            return Encoding.UTF8.GetString(data);

        var raw = new byte[rawLength];
        if (!BrotliDecoder.TryDecompress(data, raw, out int written) || written != rawLength)
            throw ProtectedFile.Corrupted("неверные сжатые данные");
        var text = Encoding.UTF8.GetString(raw);
        CryptographicOperations.ZeroMemory(raw);
        return text;
    }

    private static IEnumerable<RevealedFragment[]> RestoreChunks(Stream input, ProtectionKey key, int maxDegreeOfParallelism)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(key);
        var parallel = new ParallelOptions { MaxDegreeOfParallelism = maxDegreeOfParallelism };
        var reader = new ProtectedFileReader(input, key);
        while (reader.ReadChunk() is { } chunk)
            yield return OpenChunk(chunk, key, parallel);
    }

    /// <summary>Раскрывает уже проверенный по HMAC кусок.</summary>
    private static RevealedFragment[] OpenChunk(ProtectedChunk chunk, ProtectionKey key, ParallelOptions parallel)
    {
        var fragments = chunk.Fragments;
        int n = fragments.Count;
        int hiddenByte = key.Codec.HiddenByteLength;

        var offsets = new long[n];
        long offset = 0;
        for (int p = 0; p < n; p++)
        {
            offsets[p] = offset;
            offset += fragments[p].Hidden.Length / hiddenByte;
        }

        var result = new RevealedFragment?[n];
        For(n, parallel, p =>
        {
            var f = fragments[p];
            byte[] payload;
            try { payload = key.Codec.Disclose(f.Hidden); }
            catch (InvalidOperationException ex)
            {
                // HMAC уже проверен, поэтому сюда можно попасть только с испорченным ключом.
                throw new InvalidDataException("Не удалось раскрыть фрагмент: " + ex.Message, ex);
            }
            key.ApplyGamma(chunk.Nonce, payload, offsets[p]);

            int seq = BinaryPrimitives.ReadUInt16LittleEndian(payload);
            if (seq >= n)
                throw ProtectedFile.Corrupted("неверный номер фрагмента");
            string text = f.IsPrivate ? ParseBody(payload.AsSpan(ProtectedFile.SequenceLength)) : f.Text!;
            CryptographicOperations.ZeroMemory(payload);

            // Номера различны и меньше n — значит, это перестановка; повтор фрагмента даёт ошибку.
            if (Interlocked.CompareExchange(ref result[seq], new RevealedFragment(chunk.Index, seq, f.IsPrivate, text), null) is not null)
                throw ProtectedFile.Corrupted("фрагмент повторяется");
        });
        return result!;
    }

    /// <summary>Parallel.For, но с исходным исключением вместо AggregateException.</summary>
    private static void For(int count, ParallelOptions options, Action<int> body)
    {
        try { Parallel.For(0, count, options, body); }
        catch (AggregateException ex) when (ex.InnerExceptions.Count > 0)
        {
            ExceptionDispatchInfo.Throw(ex.InnerExceptions[0]);
        }
    }

    private static int VarIntLength(ulong v)
    {
        int n = 1;
        while (v >= 0x80) { v >>= 7; n++; }
        return n;
    }

    /// <summary>Разбиение текста на блоки: блок закрывается на разделителе, когда достиг maxBlockSize.</summary>
    public static List<string> SplitText(string text, char[] delimiters, int maxBlockSize) =>
        TextBlockReader.Split(text, delimiters, maxBlockSize);
}
