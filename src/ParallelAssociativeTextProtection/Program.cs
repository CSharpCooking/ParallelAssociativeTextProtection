using System.Diagnostics;
using System.Text;
using ParallelAssociativeTextProtection;
using AssociativeProtection;

Console.OutputEncoding = Encoding.UTF8;

const string DefaultRegex = @"\d+";
const int DefaultBlockSize = 7;

try
{
    return args.Length == 0 ? Demo() : Run(args);
}
catch (Exception ex) when (ex is ArgumentException or IOException or InvalidDataException or InvalidOperationException
                               or FormatException or UnauthorizedAccessException
                               or System.Security.Cryptography.CryptographicException or System.Text.Json.JsonException)
{
    Console.Error.WriteLine($"Ошибка: {ex.Message}");
    return 1;
}

int Run(string[] a)
{
    var command = a[0].ToLowerInvariant();
    var opts = ParseOptions(a.Skip(1).ToArray());
    bool Flag(string name) => opts.ContainsKey(name);
    string Opt(string name, string? def = null) =>
        opts.TryGetValue(name, out var v) ? v : def ?? throw new ArgumentException($"Не задан параметр --{name}.");

    switch (command)
    {
        case "keygen":
        {
            var key = ProtectionKey.Create();
            var path = Opt("key");
            ProtectionKeyFile.FromKey(key).Save(path);
            Console.WriteLine($"Ключ сохранён: {path}");
            return 0;
        }
        case "protect":
        {
            var key = ProtectionKeyFile.LoadKey(Opt("key"));
            var options = new ProtectionOptions
            {
                Regex = Opt("regex", DefaultRegex),
                BlockSize = int.Parse(Opt("block-size", DefaultBlockSize.ToString())),
                Padding = int.Parse(Opt("pad", "16")),
                Compress = !Flag("no-compress"),
                MaxDegreeOfParallelism = int.Parse(Opt("threads", "-1")),
            };
            var sw = Stopwatch.StartNew();
            var stats = TextProtector.ProtectFile(Opt("in"), Opt("out"), key, options);
            Console.WriteLine($"Символов: {stats.Chars}, фрагментов: {stats.Fragments}, защищено: {stats.PrivateFragments}, " +
                              $"кусков: {stats.Chunks}, время: {sw.ElapsedMilliseconds} мс.");
            Console.WriteLine($"Размер: {new FileInfo(Opt("in")).Length} -> {new FileInfo(Opt("out")).Length} байт. Результат: {Opt("out")}");
            return 0;
        }
        case "restore":
        {
            var key = ProtectionKeyFile.LoadKey(Opt("key"));
            int threads = int.Parse(Opt("threads", "-1"));
            if (opts.TryGetValue("out", out var outPath))
            {
                var sw = Stopwatch.StartNew();
                var stats = TextProtector.RestoreFile(Opt("in"), outPath, key, threads);
                Console.WriteLine($"Восстановлено символов: {stats.Chars}, время: {sw.ElapsedMilliseconds} мс. Результат: {outPath}");
            }
            else
            {
                // В консоль текст выводится по мере проверки кусков.
                using var input = File.OpenRead(Opt("in"));
                TextProtector.Restore(input, Console.Out, key, threads);
            }
            return 0;
        }
        default:
            PrintUsage();
            return 2;
    }
}

int Demo()
{
    const string sourceText = """
        Га́рри Ки́мович Каспа́ров (фамилия при рождении Вайнште́йн; род. 13 апреля 1963,
        Баку, Азербайджанская ССР, СССР) — советский и российский шахматист,
        13-й чемпион мира по шахматам, шахматный литератор и политик, часто
        признаваемый величайшим шахматистом.
        """;
    const string keyPath = "protection-key.json";
    const string protectedPath = "PrivateText.hxap";

    var key = ProtectionKey.Create();
    ProtectionKeyFile.FromKey(key).Save(keyPath);

    File.WriteAllBytes(protectedPath, TextProtector.Protect(sourceText, key,
        new ProtectionOptions { Regex = DefaultRegex, BlockSize = DefaultBlockSize }));

    // Восстановление с ключом, заново прочитанным из файла, — как в отдельном запуске.
    // Перед раскрытием проверяется HMAC каждого куска и всего документа.
    var restored = TextProtector.Restore(File.ReadAllBytes(protectedPath), ProtectionKeyFile.LoadKey(keyPath));

    Console.WriteLine(restored);
    Console.WriteLine();
    Console.WriteLine($"Ключ: {keyPath}; защищённый текст: {protectedPath} ({new FileInfo(protectedPath).Length} байт, " +
                      $"исходный текст {Encoding.UTF8.GetByteCount(sourceText)} байт)");
    Console.WriteLine($"Контейнер на 1 байт: {key.Codec.HiddenByteLength} байт (2 × {key.Codec.EtalonLength} бит); " +
                      "гамма AES-256-CTR, целостность HMAC-SHA256, дополнение фрагментов до 16 байт");
    Console.WriteLine(restored == sourceText ? "Проверка: текст восстановлен без изменений." : "Проверка: ОШИБКА, текст отличается!");
    return restored == sourceText ? 0 : 3;
}

static Dictionary<string, string> ParseOptions(string[] a)
{
    var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    for (int i = 0; i < a.Length; i++)
    {
        if (!a[i].StartsWith("--"))
            throw new ArgumentException($"Неверный аргумент: {a[i]}");
        // Флаг без значения (--no-compress) или параметр со значением (--pad 16).
        if (i + 1 >= a.Length || a[i + 1].StartsWith("--"))
            result[a[i][2..]] = "";
        else
            result[a[i][2..]] = a[++i];
    }
    return result;
}

static void PrintUsage() => Console.WriteLine("""
    Использование:
      ParallelAssociativeTextProtection                     демо: ключ, защита, восстановление, проверка
      ParallelAssociativeTextProtection keygen  --key key.json
      ParallelAssociativeTextProtection protect --key key.json --in text.txt --out text.hxap
                                        [--regex "\d+"] [--block-size 7] [--pad 16] [--no-compress] [--threads N]
      ParallelAssociativeTextProtection restore --key key.json --in text.hxap [--out restored.txt] [--threads N]

    --pad N       длина закрытых фрагментов округляется до кратной N байт (1 — без дополнения)
    --no-compress не сжимать закрытые фрагменты
    --threads N   число потоков (1 — последовательно, по умолчанию все ядра)
    """);
