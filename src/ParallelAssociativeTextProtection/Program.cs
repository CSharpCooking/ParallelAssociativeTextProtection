using System.Diagnostics;
using System.Text;
using ParallelAssociativeTextProtection;
using AssociativeProtection;

Console.OutputEncoding = Encoding.UTF8;

const string DefaultRegex = @"\d+";
const int DefaultBlockSize = 7;
const string PasswordEnv = "ASSOCIATIVE_KEY_PASSWORD";
const string NoPasswordSource =
    "Нужен пароль файла ключа: укажите --password-file, переменную окружения ASSOCIATIVE_KEY_PASSWORD " +
    "или запустите в консоли для ввода пароля (для ключа без пароля — --no-password).";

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
            var path = Opt("key");
            string? password = null;
            if (!Flag("no-password"))
                password = ReadPassword(opts, "password-file", PasswordEnv, "Пароль для файла ключа: ", confirm: true)
                           ?? throw new ArgumentException(NoPasswordSource);
            var key = ProtectionKey.Create();
            ProtectionKeyFile.FromKey(key, password).Save(path);
            Console.WriteLine(password is null
                ? $"Ключ сохранён без пароля: {path}. Храните файл в секрете."
                : $"Ключ сохранён и зашифрован паролем (PBKDF2-SHA256, AES-256-GCM): {path}");
            return 0;
        }
        case "passwd":
        {
            var path = Opt("key");
            var file = ProtectionKeyFile.Load(path);
            if (file.IsPasswordProtected)
            {
                var old = ReadPassword(opts, "password-file", PasswordEnv, "Текущий пароль: ", confirm: false)
                          ?? throw new ArgumentException(NoPasswordSource);
                file.RemovePassword(old);
            }
            string? password = null;
            if (!Flag("no-password"))
            {
                password = ReadPassword(opts, "new-password-file", null, "Новый пароль: ", confirm: true)
                           ?? throw new ArgumentException("Укажите --new-password-file или введите новый пароль в консоли.");
                file.Encrypt(password);
            }
            file.ToKey(password); // проверка перед сохранением
            file.Save(path);
            Console.WriteLine(password is null ? $"Пароль снят: {path}" : $"Пароль установлен: {path}");
            return 0;
        }
        case "protect":
        {
            var key = LoadKey(Opt("key"), opts);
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
            var key = LoadKey(Opt("key"), opts);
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

static ProtectionKey LoadKey(string path, Dictionary<string, string> opts)
{
    var file = ProtectionKeyFile.Load(path);
    if (!file.IsPasswordProtected)
        return file.ToKey();
    var password = ReadPassword(opts, "password-file", PasswordEnv, "Пароль файла ключа: ", confirm: false)
                   ?? throw new ArgumentException(NoPasswordSource);
    return file.ToKey(password);
}

/// <summary>Пароль: из файла (первая строка), из переменной окружения или с консоли без отображения.</summary>
static string? ReadPassword(Dictionary<string, string> opts, string fileOption, string? env, string prompt, bool confirm)
{
    if (opts.TryGetValue(fileOption, out var file))
        return File.ReadLines(file).FirstOrDefault() is { Length: > 0 } p ? p : throw new ArgumentException($"Пустой пароль в {file}.");
    if (env is not null && Environment.GetEnvironmentVariable(env) is { Length: > 0 } fromEnv)
        return fromEnv;
    if (Console.IsInputRedirected)
        return null;

    var first = Prompt(prompt);
    if (first.Length == 0)
        throw new ArgumentException("Пустой пароль.");
    if (confirm && Prompt("Повторите пароль: ") != first)
        throw new ArgumentException("Пароли не совпадают.");
    return first;

    static string Prompt(string text)
    {
        Console.Error.Write(text);
        var sb = new StringBuilder();
        while (true)
        {
            var k = Console.ReadKey(intercept: true);
            if (k.Key == ConsoleKey.Enter) break;
            if (k.Key == ConsoleKey.Backspace) { if (sb.Length > 0) sb.Length--; }
            else if (!char.IsControl(k.KeyChar)) sb.Append(k.KeyChar);
        }
        Console.Error.WriteLine();
        return sb.ToString();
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

    const string demoPassword = "демо-пароль";

    var key = ProtectionKey.Create();
    ProtectionKeyFile.FromKey(key, demoPassword).Save(keyPath);

    File.WriteAllBytes(protectedPath, TextProtector.Protect(sourceText, key,
        new ProtectionOptions { Regex = DefaultRegex, BlockSize = DefaultBlockSize }));

    // Восстановление с ключом, заново прочитанным из файла, — как в отдельном запуске.
    // Перед раскрытием проверяется HMAC каждого куска и всего документа.
    var restored = TextProtector.Restore(File.ReadAllBytes(protectedPath), ProtectionKeyFile.LoadKey(keyPath, demoPassword));

    Console.WriteLine(restored);
    Console.WriteLine();
    Console.WriteLine($"Ключ: {keyPath} (зашифрован паролем «{demoPassword}»); защищённый текст: {protectedPath} ({new FileInfo(protectedPath).Length} байт, " +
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
      ParallelAssociativeTextProtection keygen  --key key.json [--password-file pass.txt | --no-password]
      ParallelAssociativeTextProtection passwd  --key key.json [--password-file old.txt] [--new-password-file new.txt | --no-password]
      ParallelAssociativeTextProtection protect --key key.json --in text.txt --out text.hxap
                                        [--regex "\d+"] [--block-size 7] [--pad 16] [--no-compress] [--threads N]
      ParallelAssociativeTextProtection restore --key key.json --in text.hxap [--out restored.txt] [--threads N]

    --pad N       длина закрытых фрагментов округляется до кратной N байт (1 — без дополнения)
    --no-compress не сжимать закрытые фрагменты
    --threads N   число потоков (1 — последовательно, по умолчанию все ядра)

    Пароль файла ключа берётся из --password-file (первая строка), из переменной окружения
    ASSOCIATIVE_KEY_PASSWORD или запрашивается в консоли.
    """);
