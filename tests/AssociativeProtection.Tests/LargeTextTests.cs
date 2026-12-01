using System.Text.RegularExpressions;
using ParallelAssociativeTextProtection;
using Xunit;

namespace AssociativeProtection.Tests;

/// <summary>
/// Верификация на большом тексте: О. Селянкин, «Когда труба зовёт» (≈340 тыс. символов).
/// Защищаются все слова, оканчивающиеся восклицательным знаком.
/// </summary>
public class LargeTextTests
{
    private const string ExclamationWordRegex = @"\w+!";
    private static readonly string BookPath =
        Path.Combine(AppContext.BaseDirectory, "TestData", "Selyankin_Kogda-truba-zovet.txt");

    [Theory]
    [InlineData(7)]     // размер блока по умолчанию
    [InlineData(1000)]  // крупные блоки
    public void Book_ExclamationWords_AreHiddenAndRestoredExactly(int blockSize)
    {
        var text = File.ReadAllText(BookPath);
        var expectedWords = Regex.Matches(text, ExclamationWordRegex).Select(m => m.Value).ToList();
        Assert.True(expectedWords.Count > 300, "В тексте должно быть много слов с «!».");

        var key = ProtectionKey.Create();

        var dir = Directory.CreateTempSubdirectory().FullName;
        try
        {
            var keyPath = Path.Combine(dir, "key.json");
            var dataPath = Path.Combine(dir, "book.json");
            ProtectionKeyFile.FromKey(key).Save(keyPath);

            var document = TextProtector.Protect(text, ExclamationWordRegex, blockSize, key);
            var fragments = document.Fragments;
            TextProtector.Save(document, dataPath);

            // 1. Защищено ровно столько фрагментов, сколько слов с «!» в тексте.
            Assert.Equal(expectedWords.Count, fragments.Count(f => f.IsPrivateText));

            // 2. Ни в одном открытом фрагменте нет слова с «!».
            Assert.DoesNotContain(fragments, f => !f.IsPrivateText && Regex.IsMatch(f.Text, ExclamationWordRegex));

            // 3. В JSON-файле слова с «!» не встречаются открытым текстом.
            var json = File.ReadAllText(dataPath);
            Assert.DoesNotContain(expectedWords, w => json.Contains(w));

            // 4. С ключом, прочитанным из файла, текст восстанавливается побайтно.
            // Перед раскрытием проверяется HMAC каждого фрагмента и документа.
            var restoringKey = ProtectionKeyFile.LoadKey(keyPath);
            var loaded = TextProtector.Load(dataPath);
            Assert.Equal(text, TextProtector.Restore(loaded, restoringKey));

            // 5. Раскрытые закрытые фрагменты — это в точности слова с «!» (как мультимножество).
            var disclosed = loaded.Fragments.Where(f => f.IsPrivateText)
                .Select(f => TextProtector.RevealFragment(loaded, f, restoringKey).Text)
                .OrderBy(w => w, StringComparer.Ordinal);
            Assert.Equal(expectedWords.OrderBy(w => w, StringComparer.Ordinal), disclosed);
        }
        finally { Directory.Delete(dir, true); }
    }
}
