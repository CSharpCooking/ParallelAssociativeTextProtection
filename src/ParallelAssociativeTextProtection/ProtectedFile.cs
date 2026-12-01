using System.Buffers.Binary;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using AssociativeProtection;

namespace ParallelAssociativeTextProtection;

/// <summary>
/// Фрагмент защищённого документа. <see cref="Hidden"/> — ассоциативно скрытые
/// (после гаммы) порядковый номер фрагмента в куске и, для закрытого фрагмента,
/// его тело: заголовок, данные (возможно, сжатые) и дополнение. <see cref="Text"/> —
/// открытый текст (у закрытого фрагмента null).
/// </summary>
public sealed record ProtectedFragment(bool IsPrivate, string? Text, ReadOnlyMemory<byte> Hidden);

/// <summary>Кусок документа: номер, начальное значение счётчика гаммы, фрагменты в случайном порядке, HMAC.</summary>
public sealed record ProtectedChunk(long Index, byte[] Nonce, IReadOnlyList<ProtectedFragment> Fragments, byte[] Mac);

/// <summary>Защищённый документ целиком в памяти (для анализа и проверок; обработка идёт потоково).</summary>
public sealed record ProtectedDocument(byte[] DocumentId, IReadOnlyList<ProtectedChunk> Chunks, byte[] Mac)
{
    public IEnumerable<ProtectedFragment> Fragments => Chunks.SelectMany(c => c.Fragments);

    public static ProtectedDocument Read(Stream stream)
    {
        var reader = new ProtectedFileReader(stream, key: null);
        var chunks = new List<ProtectedChunk>();
        while (reader.ReadChunk() is { } chunk)
            chunks.Add(chunk);
        return new ProtectedDocument(reader.DocumentId, chunks, reader.EndMac!);
    }

    public static ProtectedDocument FromBytes(byte[] data) => Read(new MemoryStream(data, writable: false));

    /// <summary>Записывает документ как есть (HMAC берутся из модели, а не вычисляются).</summary>
    public void Write(Stream stream)
    {
        ProtectedFile.WriteHeader(stream, DocumentId);
        foreach (var c in Chunks)
        {
            var meta = ProtectedFile.BuildMeta(c.Fragments);
            ProtectedFile.WriteChunk(stream, c.Index, c.Nonce, c.Fragments.Count, meta, ProtectedFile.Pack(meta),
                c.Fragments.Select(f => f.Hidden), hash: null);
            stream.Write(c.Mac);
        }
        ProtectedFile.WriteEnd(stream, Chunks.Count);
        stream.Write(Mac);
    }

    public byte[] ToBytes()
    {
        var ms = new MemoryStream();
        Write(ms);
        return ms.ToArray();
    }
}

/// <summary>
/// Двоичный формат защищённого файла (версия 3).
/// </summary>
/// <remarks>
/// <code>
/// Заголовок: "HXAP" | версия (1 байт) = 3 | DocumentId (16)
/// Кусок:     'C' | номер (varint) | Nonce (16) | число фрагментов (varint)
///            | длина сведений (varint) | длина сжатых сведений (varint, 0 — не сжаты) | сведения
///            | скрытые данные фрагментов подряд | HMAC (32)
/// Конец:     'E' | число кусков (varint) | HMAC (32)
/// </code>
/// Сведения — по каждому фрагменту в порядке файла: varint((длина &lt;&lt; 1) | закрытый),
/// у открытого за ним UTF-8 текст этой длины; у закрытого длина — это длина тела.
/// Скрытые данные фрагмента: (2 + длина тела) × 66 байт (у открытого — 2 × 66).
/// Сведения сжимаются Brotli, если это их уменьшает.
/// <para>
/// HMAC куска охватывает DocumentId, номер, Nonce, число фрагментов, несжатые сведения
/// (признаки, длины, открытый текст) и все скрытые данные; HMAC конца — DocumentId и число
/// кусков. Кусок проверяется до раскрытия; удаление, перестановка и повтор кусков, обрыв
/// файла дают ошибку целостности.
/// </para>
/// </remarks>
public static class ProtectedFile
{
    public const byte Version = 3;
    public const string FormatName = "hex16-associative/3";
    public const int DocumentIdLength = 16;
    public const int SequenceLength = 2;
    public const int MacLength = 32;

    private const byte ChunkTag = (byte)'C';
    private const byte EndTag = (byte)'E';
    internal const int MaxMetaLength = 64 << 20;
    internal const int MaxBodyLength = 1 << 20;
    internal const long MaxChunkHiddenLength = int.MaxValue - 64;

    private static readonly byte[] Magic = "HXAP"u8.ToArray();
    private static readonly byte[] ChunkDomain = Encoding.ASCII.GetBytes(FormatName + " chunk");
    private static readonly byte[] EndDomain = Encoding.ASCII.GetBytes(FormatName + " end");

    internal static void WriteHeader(Stream s, byte[] documentId)
    {
        s.Write(Magic);
        s.WriteByte(Version);
        s.Write(documentId);
    }

    /// <summary>
    /// Пишет кусок без HMAC; если передан <paramref name="hash"/>, в него добавляется содержимое для HMAC.
    /// Скрытые данные передаются непрерывными участками (в порядке файла).
    /// </summary>
    internal static void WriteChunk(Stream s, long index, byte[] nonce, int count, byte[] meta, byte[]? packed,
        IEnumerable<ReadOnlyMemory<byte>> hiddenRuns, IncrementalHash? hash)
    {
        s.WriteByte(ChunkTag);
        WriteVarInt(s, (ulong)index);
        s.Write(nonce);
        WriteVarInt(s, (ulong)count);
        WriteVarInt(s, (ulong)meta.Length);
        WriteVarInt(s, (ulong)(packed?.Length ?? 0));
        s.Write(packed ?? meta);

        hash?.AppendData(ChunkHeaderForMac(index, nonce, count, meta.Length));
        hash?.AppendData(meta);
        foreach (var run in hiddenRuns)
        {
            s.Write(run.Span);
            hash?.AppendData(run.Span);
        }
    }

    internal static void WriteEnd(Stream s, long chunkCount)
    {
        s.WriteByte(EndTag);
        WriteVarInt(s, (ulong)chunkCount);
    }

    internal static byte[] ChunkHeaderForMac(long index, byte[] nonce, int count, int metaLength)
    {
        var b = new byte[ChunkDomain.Length + 8 + nonce.Length + 4 + 4];
        ChunkDomain.CopyTo(b, 0);
        int p = ChunkDomain.Length;
        BinaryPrimitives.WriteInt64LittleEndian(b.AsSpan(p), index); p += 8;
        nonce.CopyTo(b, p); p += nonce.Length;
        BinaryPrimitives.WriteInt32LittleEndian(b.AsSpan(p), count); p += 4;
        BinaryPrimitives.WriteInt32LittleEndian(b.AsSpan(p), metaLength);
        return b;
    }

    internal static byte[] EndMac(ProtectionKey key, byte[] documentId, long chunkCount)
    {
        using var h = key.CreateMac();
        h.AppendData(EndDomain);
        h.AppendData(documentId);
        Span<byte> n = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(n, chunkCount);
        h.AppendData(n);
        return h.GetHashAndReset();
    }

    internal static IncrementalHash ChunkMac(ProtectionKey key, byte[] documentId)
    {
        var h = key.CreateMac();
        h.AppendData(documentId);
        return h;
    }

    internal static byte[] BuildMeta(IReadOnlyList<ProtectedFragment> fragments) =>
        BuildMeta(fragments.Select(f => (f.IsPrivate, f.Text,
            f.IsPrivate ? f.Hidden.Length / AssociativeCodecLayout.HiddenByteLength - SequenceLength : 0)));

    /// <summary>Сведения: varint((длина &lt;&lt; 1) | закрытый) и у открытого — UTF-8 текст.</summary>
    internal static byte[] BuildMeta(IEnumerable<(bool IsPrivate, string? Text, int BodyLength)> fragments)
    {
        var ms = new MemoryStream();
        foreach (var (isPrivate, text, bodyLength) in fragments)
        {
            if (isPrivate)
            {
                WriteVarInt(ms, ((ulong)bodyLength << 1) | 1);
            }
            else
            {
                var bytes = Encoding.UTF8.GetBytes(text ?? "");
                WriteVarInt(ms, (ulong)bytes.Length << 1);
                ms.Write(bytes);
            }
        }
        return ms.ToArray();
    }

    /// <summary>Сжатие сведений Brotli (качество 4); null — если не уменьшает.</summary>
    internal static byte[]? Pack(byte[] meta)
    {
        if (meta.Length < 64) return null;
        var packed = new byte[BrotliEncoder.GetMaxCompressedLength(meta.Length)];
        return BrotliEncoder.TryCompress(meta, packed, out int written, quality: 4, window: 22) && written < meta.Length
            ? packed.AsSpan(0, written).ToArray()
            : null;
    }

    internal static void WriteVarInt(Stream s, ulong v)
    {
        while (v >= 0x80)
        {
            s.WriteByte((byte)(v | 0x80));
            v >>= 7;
        }
        s.WriteByte((byte)v);
    }

    internal static ulong ReadVarInt(Stream s)
    {
        ulong v = 0;
        for (int shift = 0; shift < 64; shift += 7)
        {
            int b = s.ReadByte();
            if (b < 0) throw Corrupted("файл оборван");
            v |= (ulong)(b & 0x7F) << shift;
            if ((b & 0x80) == 0) return v;
        }
        throw Corrupted("неверное число");
    }

    internal static int ReadVarInt(ReadOnlySpan<byte> s, ref int pos)
    {
        ulong v = 0;
        for (int shift = 0; shift < 35; shift += 7)
        {
            if (pos >= s.Length) throw Corrupted("сведения оборваны");
            byte b = s[pos++];
            v |= (ulong)(b & 0x7F) << shift;
            if ((b & 0x80) == 0)
                return v <= int.MaxValue ? (int)v : throw Corrupted("неверное число");
        }
        throw Corrupted("неверное число");
    }

    internal static ProtectionIntegrityException Corrupted(string what) =>
        new($"Проверка целостности не пройдена: защищённый файл повреждён ({what}).");

    internal static bool StartsWithMagic(ReadOnlySpan<byte> b) => b.StartsWith(Magic);
}

/// <summary>Размеры ассоциативного контейнера (эталоны hex16: 258 бит → 33 байта, байт → 66 байт).</summary>
internal static class AssociativeCodecLayout
{
    public static readonly int HiddenByteLength = ((HexEtalons.BitLength + 7) >> 3) * 2;
}

/// <summary>
/// Последовательное чтение защищённого файла по кускам. С ключом каждый кусок и конец
/// файла проверяются по HMAC сразу при чтении (до раскрытия).
/// </summary>
public sealed class ProtectedFileReader
{
    private readonly Stream _s;
    private readonly ProtectionKey? _key;
    private long _expectedIndex;
    private bool _ended;

    public ProtectedFileReader(Stream stream, ProtectionKey? key)
    {
        _s = stream ?? throw new ArgumentNullException(nameof(stream));
        _key = key;

        Span<byte> head = stackalloc byte[5];
        int n = stream.ReadAtLeast(head, head.Length, throwOnEndOfStream: false);
        if (!ProtectedFile.StartsWithMagic(head[..n]))
        {
            var start = head[..n];
            if (start.StartsWith("﻿"u8)) start = start[3..];
            start = start.TrimStart(" \t\r\n"u8);
            if (!start.IsEmpty && (start[0] == (byte)'{' || start[0] == (byte)'['))
                throw new InvalidDataException(
                    "Файл создан прежней версией программы (текстовый формат JSON) и новой версией не читается. " +
                    "Восстановите его прежней версией и защитите заново.");
            throw new InvalidDataException("Это не защищённый файл (нет заголовка HXAP).");
        }
        if (n < head.Length || head[4] != ProtectedFile.Version)
            throw new InvalidDataException($"Неподдерживаемая версия формата защищённого файла: {(n < 5 ? "?" : head[4])}.");

        DocumentId = ReadExactly(ProtectedFile.DocumentIdLength);
    }

    public byte[] DocumentId { get; }

    /// <summary>HMAC конца файла (после того как <see cref="ReadChunk"/> вернул null).</summary>
    public byte[]? EndMac { get; private set; }

    /// <summary>Читает следующий кусок; null — достигнут конец файла (и он проверен, если задан ключ).</summary>
    public ProtectedChunk? ReadChunk()
    {
        if (_ended) return null;
        int tag = _s.ReadByte();
        if (tag == 'E')
        {
            var chunkCount = ProtectedFile.ReadVarInt(_s);
            EndMac = ReadExactly(ProtectedFile.MacLength);
            if (_key is not null)
            {
                if (!CryptographicOperations.FixedTimeEquals(
                        ProtectedFile.EndMac(_key, DocumentId, (long)Math.Min(chunkCount, long.MaxValue)), EndMac))
                    throw new ProtectionIntegrityException();
                if (chunkCount != (ulong)_expectedIndex)
                    throw ProtectedFile.Corrupted("не хватает кусков");
                if (_s.ReadByte() >= 0)
                    throw ProtectedFile.Corrupted("лишние данные после конца");
            }
            _ended = true;
            return null;
        }
        if (tag != 'C')
            throw ProtectedFile.Corrupted(tag < 0 ? "файл оборван, нет конца" : "неизвестная запись");

        ulong index = ProtectedFile.ReadVarInt(_s);
        var nonce = ReadExactly(KeyedGamma.CounterLength);
        ulong count = ProtectedFile.ReadVarInt(_s);
        ulong metaLength = ProtectedFile.ReadVarInt(_s);
        ulong packedLength = ProtectedFile.ReadVarInt(_s);
        if (count > ProtectionOptions.MaxChunkFragments || metaLength > ProtectedFile.MaxMetaLength ||
            packedLength > ProtectedFile.MaxMetaLength || index > long.MaxValue)
            throw ProtectedFile.Corrupted("неверные размеры куска");

        byte[] meta = packedLength == 0
            ? ReadExactly((int)metaLength)
            : Unpack(ReadExactly((int)packedLength), (int)metaLength);

        using var hash = _key is null ? null : ProtectedFile.ChunkMac(_key, DocumentId);
        hash?.AppendData(ProtectedFile.ChunkHeaderForMac((long)index, nonce, (int)count, meta.Length));
        hash?.AppendData(meta);

        int hiddenByte = AssociativeCodecLayout.HiddenByteLength;
        var kinds = new (bool IsPrivate, string? Text, long Length)[(int)count];
        long total = 0;
        int pos = 0;
        for (int i = 0; i < kinds.Length; i++)
        {
            int v = ProtectedFile.ReadVarInt(meta, ref pos);
            bool isPrivate = (v & 1) != 0;
            int length = v >> 1;
            string? text = null;
            long hiddenLength = (long)ProtectedFile.SequenceLength * hiddenByte;
            if (isPrivate)
            {
                if (length > ProtectedFile.MaxBodyLength)
                    throw ProtectedFile.Corrupted("неверная длина фрагмента");
                hiddenLength += (long)length * hiddenByte;
            }
            else
            {
                if (length > meta.Length - pos)
                    throw ProtectedFile.Corrupted("сведения оборваны");
                text = Encoding.UTF8.GetString(meta, pos, length);
                pos += length;
            }
            kinds[i] = (isPrivate, text, hiddenLength);
            total += hiddenLength;
        }
        if (pos != meta.Length)
            throw ProtectedFile.Corrupted("лишние сведения");
        if (total > ProtectedFile.MaxChunkHiddenLength)
            throw ProtectedFile.Corrupted("неверные размеры куска");

        // Скрытые данные куска читаются и проверяются одним участком; фрагменты ссылаются на его части.
        var hidden = ReadExactly((int)total);
        hash?.AppendData(hidden);
        var fragments = new ProtectedFragment[kinds.Length];
        long at = 0;
        for (int i = 0; i < kinds.Length; i++)
        {
            fragments[i] = new ProtectedFragment(kinds[i].IsPrivate, kinds[i].Text,
                hidden.AsMemory((int)at, (int)kinds[i].Length));
            at += kinds[i].Length;
        }

        var mac = ReadExactly(ProtectedFile.MacLength);
        if (hash is not null)
        {
            if (!CryptographicOperations.FixedTimeEquals(hash.GetHashAndReset(), mac))
                throw new ProtectionIntegrityException();
            // HMAC верен, значит номер настоящий; остаётся проверить порядок кусков.
            if ((long)index != _expectedIndex)
                throw ProtectedFile.Corrupted("куски переставлены, удалены или повторяются");
        }
        _expectedIndex++;
        return new ProtectedChunk((long)index, nonce, fragments, mac);
    }

    private static byte[] Unpack(byte[] packed, int length)
    {
        var result = new byte[length];
        try
        {
            using var b = new BrotliStream(new MemoryStream(packed), CompressionMode.Decompress);
            b.ReadExactly(result);
            if (b.ReadByte() >= 0) throw ProtectedFile.Corrupted("неверные сжатые сведения");
        }
        catch (Exception ex) when (ex is InvalidDataException or EndOfStreamException or IOException)
        {
            throw ProtectedFile.Corrupted("неверные сжатые сведения");
        }
        return result;
    }

    private byte[] ReadExactly(int length)
    {
        // Чтение частями: искажённая длина в повреждённом файле не приведёт к выделению гигантского буфера.
        const int Step = 16 << 20;
        if (length <= Step)
        {
            var b = new byte[length];
            if (_s.ReadAtLeast(b, length, throwOnEndOfStream: false) < length)
                throw ProtectedFile.Corrupted("файл оборван");
            return b;
        }
        var ms = new MemoryStream();
        var buffer = new byte[Step];
        while (ms.Length < length)
        {
            int want = (int)Math.Min(Step, length - ms.Length);
            int got = _s.ReadAtLeast(buffer.AsSpan(0, want), want, throwOnEndOfStream: false);
            if (got < want) throw ProtectedFile.Corrupted("файл оборван");
            ms.Write(buffer, 0, got);
        }
        return ms.ToArray();
    }
}
