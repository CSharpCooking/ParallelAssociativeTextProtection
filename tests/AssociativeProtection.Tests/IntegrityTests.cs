using System.Security.Cryptography;
using System.Text;
using ParallelAssociativeTextProtection;
using Xunit;

namespace AssociativeProtection.Tests;

/// <summary>
/// Контроль целостности (HMAC-SHA256 кусков и конца файла): любое изменение защищённого
/// файла и неверный ключ дают ошибку, а не искажённый текст.
/// </summary>
public class IntegrityTests
{
    private const string Text = "Сумма 12345 руб., счёт 40817810099910004312, договор 77 от 01.12.2026. " +
                                "Аванс 500 руб. до 15 декабря, остаток 11845 руб. до 31 декабря.";

    // Маленькие куски, чтобы в документе их было несколько.
    private static readonly ProtectionOptions Options = new() { Regex = @"\d+", BlockSize = 7, ChunkFragments = 8 };

    private static (ProtectionKey Key, ProtectedDocument Document) Protect(string text = Text)
    {
        var key = ProtectionKey.Create();
        return (key, ProtectedDocument.FromBytes(TextProtector.Protect(text, key, Options)));
    }

    private static void AssertRejected(byte[] data, ProtectionKey key) =>
        Assert.ThrowsAny<CryptographicException>(() => TextProtector.Restore(data, key));

    private static void AssertRejected(ProtectedDocument document, ProtectionKey key) =>
        AssertRejected(document.ToBytes(), key);

    private static ProtectedDocument ReplaceChunk(ProtectedDocument d, int index, Func<ProtectedChunk, ProtectedChunk> change)
    {
        var chunks = d.Chunks.ToList();
        chunks[index] = change(chunks[index]);
        return d with { Chunks = chunks };
    }

    private static ProtectedDocument ReplaceFragment(ProtectedDocument d, Func<ProtectedFragment, bool> where,
        Func<ProtectedFragment, ProtectedFragment> change)
    {
        for (int c = 0; c < d.Chunks.Count; c++)
        {
            var list = d.Chunks[c].Fragments.ToList();
            int i = list.FindIndex(f => where(f));
            if (i < 0) continue;
            list[i] = change(list[i]);
            return ReplaceChunk(d, c, ch => ch with { Fragments = list });
        }
        throw new InvalidOperationException("Фрагмент не найден.");
    }

    [Fact]
    public void Untouched_Document_Restores_AfterRewrite()
    {
        var (key, document) = Protect();
        Assert.True(document.Chunks.Count >= 3);
        Assert.Equal(Text, TextProtector.Restore(document.ToBytes(), key));
    }

    [Fact]
    public void WrongKey_IsDetected()
    {
        var (_, document) = Protect();
        AssertRejected(document, ProtectionKey.Create());
    }

    [Fact]
    public void WrongKey_IsDetected_EvenForEmptyText()
    {
        var (_, document) = Protect("");
        AssertRejected(document, ProtectionKey.Create());
    }

    [Fact]
    public void KeyWithOtherSecret_IsDetected()
    {
        var (key, document) = Protect();
        var other = new ProtectionKey(key.Codec, RandomNumberGenerator.GetBytes(ProtectionKey.SecretLength));
        AssertRejected(document, other);
    }

    [Fact]
    public void KeyWithOtherMasks_IsDetected()
    {
        var (key, document) = Protect();
        var other = new ProtectionKey(ProtectionKey.Create().Codec, key.Secret);
        AssertRejected(document, other);
    }

    [Fact]
    public void ChangedOpenText_IsDetected()
    {
        var (key, document) = Protect();
        AssertRejected(ReplaceFragment(document, f => f.Text?.Contains("руб") == true,
            f => f with { Text = f.Text!.Replace("руб", "USD") }), key);
    }

    [Fact]
    public void ChangedPrivateFlag_IsDetected()
    {
        var (key, document) = Protect();
        AssertRejected(ReplaceFragment(document, f => !f.IsPrivate, f => f with { IsPrivate = true, Text = null }), key);
    }

    [Fact]
    public void ChangedHiddenData_IsDetected()
    {
        var (key, document) = Protect();
        AssertRejected(ReplaceFragment(document, f => f.IsPrivate, f =>
        {
            var h = f.Hidden.ToArray();
            h[h.Length / 2] ^= 1;
            return f with { Hidden = h };
        }), key);
    }

    [Fact]
    public void SwappedHiddenData_BetweenFragments_IsDetected()
    {
        var (key, document) = Protect();
        var c = document.Chunks.First(ch => ch.Fragments.Count >= 2);
        var list = c.Fragments.ToList();
        (list[0], list[1]) = (list[0] with { Hidden = list[1].Hidden }, list[1] with { Hidden = list[0].Hidden });
        AssertRejected(ReplaceChunk(document, (int)c.Index, ch => ch with { Fragments = list }), key);
    }

    [Fact]
    public void ReorderedFragments_InsideChunk_AreDetected()
    {
        // Порядок фрагментов в куске случайный (позиции скрыты в номерах), но он входит
        // в HMAC куска, а гамма привязана к позиции, поэтому перестановка обнаруживается.
        var (key, document) = Protect();
        var c = document.Chunks.First(ch => ch.Fragments.Count >= 2);
        var list = c.Fragments.Reverse().ToList();
        AssertRejected(ReplaceChunk(document, (int)c.Index, ch => ch with { Fragments = list }), key);
    }

    [Fact]
    public void RemovedFragment_IsDetected()
    {
        var (key, document) = Protect();
        AssertRejected(ReplaceChunk(document, 0, ch => ch with { Fragments = ch.Fragments.Skip(1).ToList() }), key);
    }

    [Fact]
    public void DuplicatedFragment_IsDetected()
    {
        var (key, document) = Protect();
        AssertRejected(ReplaceChunk(document, 0, ch => ch with
        {
            Fragments = ch.Fragments.Take(ch.Fragments.Count - 1).Append(ch.Fragments[0]).ToList(),
        }), key);
    }

    [Fact]
    public void RemovedChunk_IsDetected()
    {
        var (key, document) = Protect();
        AssertRejected(document with { Chunks = document.Chunks.Where((_, i) => i != 1).ToList() }, key);
        AssertRejected(document with { Chunks = document.Chunks.Take(document.Chunks.Count - 1).ToList() }, key);
    }

    [Fact]
    public void SwappedChunks_AreDetected()
    {
        var (key, document) = Protect();
        var chunks = document.Chunks.ToList();
        (chunks[0], chunks[1]) = (chunks[1], chunks[0]);
        AssertRejected(document with { Chunks = chunks }, key);
    }

    [Fact]
    public void DuplicatedChunk_IsDetected()
    {
        var (key, document) = Protect();
        var chunks = document.Chunks.ToList();
        chunks[1] = chunks[0];
        AssertRejected(document with { Chunks = chunks }, key);
    }

    [Fact]
    public void ChunkFromOtherDocument_IsDetected()
    {
        var (key, a) = Protect();
        var b = ProtectedDocument.FromBytes(TextProtector.Protect(Text, key, Options));
        AssertRejected(ReplaceChunk(a, 0, _ => b.Chunks[0]), key);
    }

    [Fact]
    public void ChangedDocumentId_IsDetected()
    {
        var (key, document) = Protect();
        var id = document.DocumentId.ToArray();
        id[3] ^= 0x10;
        AssertRejected(document with { DocumentId = id }, key);
    }

    [Fact]
    public void EmptiedDocument_IsDetected()
    {
        var (key, document) = Protect();
        AssertRejected(document with { Chunks = new List<ProtectedChunk>() }, key);
    }

    [Fact]
    public void TruncatedFile_IsDetected()
    {
        var (key, document) = Protect();
        var bytes = document.ToBytes();
        foreach (int cut in new[] { 1, 10, 33, bytes.Length / 2, bytes.Length - 40 })
            Assert.ThrowsAny<Exception>(() => TextProtector.Restore(bytes[..^cut], key));
        AssertRejected(bytes[..^1], key);
        AssertRejected(bytes[..^33], key); // отрезан конец целиком
    }

    [Fact]
    public void AppendedData_IsDetected()
    {
        var (key, document) = Protect();
        AssertRejected(document.ToBytes().Append((byte)0).ToArray(), key);
    }

    [Fact]
    public void AnyFlippedByte_IsDetected()
    {
        var key = ProtectionKey.Create();
        var bytes = TextProtector.Protect("Код 4815, сумма 162342 руб.", key, Options with { ChunkFragments = 3 });
        for (int i = 0; i < bytes.Length; i += 7)
        {
            var tampered = bytes.ToArray();
            tampered[i] ^= 0x04;
            var ex = Record.Exception(() => TextProtector.Restore(tampered, key));
            Assert.True(ex is CryptographicException or InvalidDataException,
                $"Байт {i}: ожидалась ошибка целостности, получено {ex?.GetType().Name ?? "успешное восстановление"}.");
        }
    }

    [Fact]
    public void FailedRestore_LeavesNoPartialFile()
    {
        var (key, document) = Protect();
        var dir = Directory.CreateTempSubdirectory().FullName;
        try
        {
            var data = Path.Combine(dir, "data.hxap");
            var output = Path.Combine(dir, "out.txt");
            var truncated = document with { Chunks = document.Chunks.Take(document.Chunks.Count - 1).ToList() };
            File.WriteAllBytes(data, truncated.ToBytes());
            Assert.ThrowsAny<CryptographicException>(() => TextProtector.RestoreFile(data, output, key));
            Assert.Equal(new[] { data }, Directory.GetFiles(dir));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void OldJsonFormat_IsRejectedWithClearMessage()
    {
        var key = ProtectionKey.Create();
        foreach (var json in new[] { """{"Format":"hex16-associative/2","Fragments":[]}""", """[{"IsPrivateText":false}]""" })
        {
            var ex = Assert.Throws<InvalidDataException>(() => TextProtector.Restore(Encoding.UTF8.GetBytes(json), key));
            Assert.Contains("прежней версией", ex.Message);
        }
    }
}
