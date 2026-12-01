using System.Text.RegularExpressions;
using ParallelAssociativeTextProtection;
using Xunit;

namespace AssociativeProtection.Tests;

/// <summary>
/// Верификация на большом тексте (≈340 тыс. символов), который строит
/// <see cref="SyntheticText"/> из собственного словаря.
/// Защищаются все слова, оканчивающиеся восклицательным знаком.
/// </summary>
public class LargeTextTests
{
    private const string ExclamationWordRegex = @"\w+!";

    [Theory]
    [InlineData(7, ProtectionOptions.MaxChunkFragments)]   // размер блока по умолчанию, один кусок
    [InlineData(1000, ProtectionOptions.MaxChunkFragments)] // крупные блоки
    [InlineData(7, 1000)]                                  // много кусков (потоковая обработка)
    public void LargeText_ExclamationWords_AreHiddenAndRestoredExactly(int blockSize, int chunkFragments)
    {
        var text = SyntheticText.Generate();
        Assert.True(text.Length >= 340_000);
        var expectedWords = Regex.Matches(text, ExclamationWordRegex).Select(m => m.Value).ToList();
        Assert.True(expectedWords.Count > 300, "В тексте должно быть много слов с «!».");

        var key = ProtectionKey.Create();
        var dir = Directory.CreateTempSubdirectory().FullName;
        try
        {
            var keyPath = Path.Combine(dir, "key.json");
            var textPath = Path.Combine(dir, "book.txt");
            var dataPath = Path.Combine(dir, "book.hxap");
            var restoredPath = Path.Combine(dir, "restored.txt");
            ProtectionKeyFile.FromKey(key).Save(keyPath);
            File.WriteAllText(textPath, text);

            var options = new ProtectionOptions
            {
                Regex = ExclamationWordRegex, BlockSize = blockSize, ChunkFragments = chunkFragments,
                BatchChars = 50_000, // текст читается порциями
            };
            var stats = TextProtector.ProtectFile(textPath, dataPath, key, options);
            // Поток закрывается сразу: на Windows открытый файл не даёт удалить временную папку.
            ProtectedDocument document;
            using (var stream = File.OpenRead(dataPath))
                document = ProtectedDocument.Read(stream);
            var fragments = document.Fragments.ToList();

            // 1. Защищено ровно столько фрагментов, сколько слов с «!» в тексте.
            Assert.Equal(expectedWords.Count, fragments.Count(f => f.IsPrivate));
            Assert.Equal(expectedWords.Count, stats.PrivateFragments);
            Assert.Equal(text.Length, stats.Chars);
            if (chunkFragments < 2000) Assert.True(document.Chunks.Count > 10);

            // 2. Ни в одном открытом фрагменте нет слова с «!».
            Assert.DoesNotContain(fragments, f => !f.IsPrivate && Regex.IsMatch(f.Text!, ExclamationWordRegex));

            // 3. С ключом, прочитанным из файла, текст восстанавливается побайтно (потоково, через файл).
            var restoringKey = ProtectionKeyFile.LoadKey(keyPath);
            TextProtector.RestoreFile(dataPath, restoredPath, restoringKey);
            Assert.Equal(text, File.ReadAllText(restoredPath));

            // 4. Раскрытые закрытые фрагменты — это в точности слова с «!» и в том же порядке.
            using (var input = File.OpenRead(dataPath))
            {
                var disclosed = TextProtector.RevealFragments(input, restoringKey).Where(f => f.IsPrivate).Select(f => f.Text).ToList();
                Assert.Equal(expectedWords, disclosed);
            }

            // 5. Последовательная обработка даёт тот же результат.
            Assert.Equal(text, TextProtector.Restore(File.ReadAllBytes(dataPath), restoringKey, maxDegreeOfParallelism: 1));
        }
        finally { Directory.Delete(dir, true); }
    }
}
