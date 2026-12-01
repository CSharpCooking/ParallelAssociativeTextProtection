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
            var text = File.ReadAllText(Opt("in"));
            var sw = Stopwatch.StartNew();
            var document = TextProtector.Protect(text, Opt("regex", DefaultRegex),
                int.Parse(Opt("block-size", DefaultBlockSize.ToString())), key);
            var fragments = document.Fragments;
            TextProtector.Save(document, Opt("out"));
            Console.WriteLine($"Фрагментов: {fragments.Count}, защищено: {fragments.Count(f => f.IsPrivateText)}, " +
                              $"время: {sw.ElapsedMilliseconds} мс. Результат: {Opt("out")}");
            return 0;
        }
        case "restore":
        {
            var key = ProtectionKeyFile.LoadKey(Opt("key"));
            var text = TextProtector.Restore(TextProtector.Load(Opt("in")), key);
            if (opts.TryGetValue("out", out var outPath)) File.WriteAllText(outPath, text);
            else Console.Write(text);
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
    const string protectedPath = "PrivateText.json";

    var key = ProtectionKey.Create();
    ProtectionKeyFile.FromKey(key).Save(keyPath);

    var document = TextProtector.Protect(sourceText, DefaultRegex, DefaultBlockSize, key);
    TextProtector.Save(document, protectedPath);

    // Восстановление с ключом, заново прочитанным из файла, — как в отдельном запуске.
    // Перед раскрытием проверяется HMAC каждого фрагмента и документа.
    var restored = TextProtector.Restore(TextProtector.Load(protectedPath), ProtectionKeyFile.LoadKey(keyPath));

    Console.WriteLine(restored);
    Console.WriteLine();
    Console.WriteLine($"Ключ: {keyPath}; защищённый текст: {protectedPath}");
    Console.WriteLine($"Контейнер на 1 байт: {key.Codec.HiddenByteLength} байт (2 × {key.Codec.EtalonLength} бит); " +
                      "гамма AES-256-CTR, целостность HMAC-SHA256");
    Console.WriteLine(restored == sourceText ? "Проверка: текст восстановлен без изменений." : "Проверка: ОШИБКА, текст отличается!");
    return restored == sourceText ? 0 : 3;
}

static Dictionary<string, string> ParseOptions(string[] a)
{
    var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    for (int i = 0; i < a.Length; i++)
    {
        if (!a[i].StartsWith("--") || i + 1 >= a.Length)
            throw new ArgumentException($"Неверный аргумент: {a[i]}");
        result[a[i][2..]] = a[++i];
    }
    return result;
}

static void PrintUsage() => Console.WriteLine("""
    Использование:
      ParallelAssociativeTextProtection                     демо: ключ, защита, восстановление, проверка
      ParallelAssociativeTextProtection keygen  --key key.json
      ParallelAssociativeTextProtection protect --key key.json --in text.txt --out protected.json [--regex "\d+"] [--block-size 7]
      ParallelAssociativeTextProtection restore --key key.json --in protected.json [--out restored.txt]
    """);
