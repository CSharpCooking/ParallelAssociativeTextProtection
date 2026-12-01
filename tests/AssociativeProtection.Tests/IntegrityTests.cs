using ParallelAssociativeTextProtection;
using Xunit;

namespace AssociativeProtection.Tests;

/// <summary>
/// Контроль целостности (HMAC-SHA256): любое изменение защищённого документа
/// и неверный ключ дают <see cref="ProtectionIntegrityException"/>, а не мусор.
/// </summary>
public class IntegrityTests
{
    private const string Text = "Сумма 12345 руб., счёт 40817810099910004312, договор 77 от 01.12.2026.";
    private const string Regex = @"\d+";

    private static (ProtectionKey Key, ProtectedDocument Document) Protect()
    {
        var key = ProtectionKey.Create();
        return (key, TextProtector.Protect(Text, Regex, 7, key));
    }

    private static ProtectedDocument Copy(ProtectedDocument d) => d with { Fragments = d.Fragments.ToList() };

    private static int IndexOf(ProtectedDocument d, bool isPrivate, int skip = 0) =>
        d.Fragments.Select((f, i) => (f, i)).Where(x => x.f.IsPrivateText == isPrivate).Skip(skip).First().i;

    /// <summary>Меняет один символ Base64 в середине строки (результат остаётся корректным Base64).</summary>
    private static string FlipBase64(string s)
    {
        int i = s.Length / 2;
        return s[..i] + (s[i] == 'A' ? 'B' : 'A') + s[(i + 1)..];
    }

    private static void AssertRejected(ProtectedDocument document, ProtectionKey key) =>
        Assert.Throws<ProtectionIntegrityException>(() => TextProtector.Restore(document, key));

    [Fact]
    public void Untouched_Document_Restores()
    {
        var (key, document) = Protect();
        Assert.Equal(Text, TextProtector.Restore(Copy(document), key));
    }

    [Fact]
    public void WrongKey_IsDetected()
    {
        var (_, document) = Protect();
        AssertRejected(document, ProtectionKey.Create());
    }

    [Fact]
    public void WrongSecret_WithSameMasks_IsDetected()
    {
        var (key, document) = Protect();
        var file = ProtectionKeyFile.FromKey(key);
        file.Secret = Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        AssertRejected(document, file.ToKey());
    }

    [Fact]
    public void WrongMasks_WithSameSecret_IsDetected()
    {
        var (key, document) = Protect();
        var other = new ProtectionKey(ProtectionKey.Create().Codec, key.Secret);
        AssertRejected(document, other);
    }

    [Fact]
    public void WrongKey_FromFile_GivesClearErrorMessage()
    {
        var (_, document) = Protect();
        var ex = Assert.Throws<ProtectionIntegrityException>(() => TextProtector.Restore(document, ProtectionKey.Create()));
        Assert.Contains("целостности", ex.Message);
    }

    [Fact]
    public void ChangedPrivateText_IsDetected()
    {
        var (key, document) = Protect();
        var d = Copy(document);
        int i = IndexOf(d, true);
        d.Fragments[i] = d.Fragments[i] with { Text = FlipBase64(d.Fragments[i].Text) };
        AssertRejected(d, key);
    }

    [Fact]
    public void ChangedOpenText_IsDetected()
    {
        var (key, document) = Protect();
        var d = Copy(document);
        int i = IndexOf(d, false);
        d.Fragments[i] = d.Fragments[i] with { Text = d.Fragments[i].Text + "!" };
        AssertRejected(d, key);
    }

    [Fact]
    public void ChangedId_IsDetected()
    {
        var (key, document) = Protect();
        var d = Copy(document);
        d.Fragments[0] = d.Fragments[0] with { Id = FlipBase64(d.Fragments[0].Id) };
        AssertRejected(d, key);
    }

    [Fact]
    public void ChangedNonce_IsDetected()
    {
        var (key, document) = Protect();
        var d = Copy(document);
        d.Fragments[0] = d.Fragments[0] with { Nonce = FlipBase64(d.Fragments[0].Nonce) };
        AssertRejected(d, key);
    }

    [Fact]
    public void FlippedPrivateFlag_IsDetected()
    {
        var (key, document) = Protect();
        var d = Copy(document);
        int i = IndexOf(d, true);
        d.Fragments[i] = d.Fragments[i] with { IsPrivateText = false };
        AssertRejected(d, key);
    }

    [Fact]
    public void SwappedTexts_BetweenFragments_AreDetected()
    {
        var (key, document) = Protect();
        var d = Copy(document);
        int a = IndexOf(d, true), b = IndexOf(d, true, 1);
        var (ta, tb) = (d.Fragments[a].Text, d.Fragments[b].Text);
        d.Fragments[a] = d.Fragments[a] with { Text = tb };
        d.Fragments[b] = d.Fragments[b] with { Text = ta };
        AssertRejected(d, key);
    }

    [Fact]
    public void SwappedIds_BetweenFragments_AreDetected()
    {
        var (key, document) = Protect();
        var d = Copy(document);
        var (ia, ib) = (d.Fragments[0].Id, d.Fragments[1].Id);
        d.Fragments[0] = d.Fragments[0] with { Id = ib };
        d.Fragments[1] = d.Fragments[1] with { Id = ia };
        AssertRejected(d, key);
    }

    [Fact]
    public void ReorderedFragments_AreAccepted()
    {
        // Порядок фрагментов в файле случайный и не защищается: позиции скрыты в Id.
        var (key, document) = Protect();
        var d = Copy(document);
        d.Fragments.Reverse();
        Assert.Equal(Text, TextProtector.Restore(d, key));
    }

    [Fact]
    public void RemovedFragment_IsDetected()
    {
        var (key, document) = Protect();
        var d = Copy(document);
        d.Fragments.RemoveAt(IndexOf(d, true));
        AssertRejected(d, key);
    }

    [Fact]
    public void DuplicatedFragment_InPlaceOfAnother_IsDetected()
    {
        var (key, document) = Protect();
        var d = Copy(document);
        d.Fragments[1] = d.Fragments[0];
        AssertRejected(d, key);
    }

    [Fact]
    public void FragmentFromAnotherDocument_IsDetected()
    {
        var key = ProtectionKey.Create();
        var a = TextProtector.Protect(Text, Regex, 7, key);
        var b = TextProtector.Protect(Text, Regex, 7, key);
        var d = Copy(a);
        d.Fragments[0] = b.Fragments[0];
        AssertRejected(d, key);
    }

    [Fact]
    public void ChangedDocumentId_IsDetected()
    {
        var (key, document) = Protect();
        AssertRejected(Copy(document) with { DocumentId = FlipBase64(document.DocumentId) }, key);
    }

    [Fact]
    public void EmptiedDocument_IsDetected()
    {
        var (key, document) = Protect();
        AssertRejected(document with { Fragments = new List<ProtectedFragment>() }, key);
    }

    [Fact]
    public void NotBase64_IsDetected()
    {
        var (key, document) = Protect();
        var d = Copy(document);
        int i = IndexOf(d, true);
        d.Fragments[i] = d.Fragments[i] with { Text = "@@@" };
        AssertRejected(d, key);
    }

    [Fact]
    public void TamperedFile_OnDisk_IsDetected()
    {
        var (key, document) = Protect();
        var path = Path.GetTempFileName();
        try
        {
            TextProtector.Save(document, path);
            var json = File.ReadAllText(path);
            // Подменяем открытый фрагмент прямо в JSON.
            var open = document.Fragments.First(f => !f.IsPrivateText && f.Text.Contains("руб"));
            File.WriteAllText(path, json.Replace(open.Text, open.Text.Replace("руб", "USD")));
            AssertRejected(TextProtector.Load(path), key);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void OldArrayFormat_IsRejectedWithClearMessage()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, """[{"IsPrivateText":false,"Id":"AAAA","Text":"x"}]""");
            var ex = Assert.Throws<InvalidDataException>(() => TextProtector.Load(path));
            Assert.Contains("прежней версией", ex.Message);
        }
        finally { File.Delete(path); }
    }
}
