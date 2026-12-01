using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using AssociativeProtection;
using AssociativeProtection.Tests;
using ParallelAssociativeTextProtection;

// Замеры скорости: последовательная (1 поток) и параллельная (все ядра) защита и
// восстановление на текстах разного объёма. Результат — таблица Markdown.
//
//   dotnet run -c Release --project benchmarks/AssociativeProtection.Benchmarks
//   dotnet run -c Release --project benchmarks/AssociativeProtection.Benchmarks -- --sizes 100000,1000000 --runs 5
//   dotnet run -c Release --project benchmarks/AssociativeProtection.Benchmarks -- --generate 20000000 --out big.txt
//   dotnet run -c Release --project benchmarks/AssociativeProtection.Benchmarks -- --file big.txt   (потоково, с пиковой памятью)

Console.OutputEncoding = Encoding.UTF8;
var opts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
for (int i = 0; i + 1 < args.Length; i += 2) opts[args[i].TrimStart('-')] = args[i + 1];

string regex = opts.GetValueOrDefault("regex", @"\w+!");
int blockSize = int.Parse(opts.GetValueOrDefault("block-size", "7"));
int runs = int.Parse(opts.GetValueOrDefault("runs", "3"));
var key = ProtectionKey.Create();

PrintEnvironment();

if (opts.TryGetValue("generate", out var generate))
{
    // Текст для потокового замера: --generate 20000000 --out big.txt
    File.WriteAllText(opts["out"], SyntheticText.Generate(targetLength: int.Parse(generate)));
    Console.WriteLine($"Записан {opts["out"]}: {new FileInfo(opts["out"]).Length / 1e6:F1} МБ");
    return;
}

if (opts.TryGetValue("file", out var file))
{
    StreamFile(file);
    return;
}

var sizes = opts.GetValueOrDefault("sizes", "100000,1000000,4000000").Split(',').Select(int.Parse).ToArray();
Console.WriteLine($"Регулярное выражение `{regex}`, размер блока {blockSize}, медиана {runs} запусков после прогрева; " +
                  "текст в памяти, без диска; защита пишет в Stream.Null, восстановление — в StringWriter.");
Console.WriteLine();
Console.WriteLine("| Текст, символов | UTF-8, МБ | Фрагментов | Защищено | Защита 1 поток, с | Защита {0} потоков, с | Ускорение | Восстановление 1 поток, с | Восстановление {0} потоков, с | Ускорение | Результат, МБ | Отношение |"
    .Replace("{0}", Environment.ProcessorCount.ToString()));
Console.WriteLine("|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");

foreach (var chars in sizes)
{
    var text = SyntheticText.Generate(targetLength: chars);
    double utf8 = Encoding.UTF8.GetByteCount(text);
    var seqOptions = new ProtectionOptions { Regex = regex, BlockSize = blockSize, MaxDegreeOfParallelism = 1 };
    var parOptions = seqOptions with { MaxDegreeOfParallelism = -1 };

    byte[] data = TextProtector.Protect(text, key, parOptions); // прогрев
    TextProtector.Restore(data, key);
    var document = ProtectedDocument.FromBytes(data);

    // Защита пишет в «пустой» поток: замеряется обработка, а не рост MemoryStream.
    double protectSeq = Median(() => TextProtector.Protect(new StringReader(text), Stream.Null, key, seqOptions));
    double protectPar = Median(() => TextProtector.Protect(new StringReader(text), Stream.Null, key, parOptions));
    double restoreSeq = Median(() => Check(TextProtector.Restore(data, key, 1), text));
    double restorePar = Median(() => Check(TextProtector.Restore(data, key), text));

    Console.WriteLine($"| {text.Length:N0} | {utf8 / 1e6:F2} | {document.Fragments.Count():N0} | {document.Fragments.Count(f => f.IsPrivate):N0} " +
                      $"| {protectSeq:F2} | {protectPar:F2} | {protectSeq / protectPar:F1}× " +
                      $"| {restoreSeq:F2} | {restorePar:F2} | {restoreSeq / restorePar:F1}× " +
                      $"| {data.Length / 1e6:F1} | {data.Length / utf8:F1} |");
}

double Median(Action action)
{
    var times = new List<double>();
    for (int r = 0; r < runs; r++)
    {
        GC.Collect();
        GC.WaitForPendingFinalizers();
        var sw = Stopwatch.StartNew();
        action();
        times.Add(sw.Elapsed.TotalSeconds);
    }
    times.Sort();
    return times[times.Count / 2];
}

static void Check(string restored, string text)
{
    if (restored != text) throw new InvalidOperationException("Текст восстановлен с ошибкой.");
}

void StreamFile(string path)
{
    var output = path + ".hxap";
    var restored = path + ".restored.txt";
    var sw = Stopwatch.StartNew();
    var stats = TextProtector.ProtectFile(path, output, key, new ProtectionOptions { Regex = regex, BlockSize = blockSize });
    var protect = sw.Elapsed.TotalSeconds;
    sw.Restart();
    TextProtector.RestoreFile(output, restored, key);
    var restore = sw.Elapsed.TotalSeconds;
    long peak = Process.GetCurrentProcess().PeakWorkingSet64; // до сравнения файлов, которое читает их целиком
    bool same = File.ReadAllBytes(path).AsSpan().SequenceEqual(File.ReadAllBytes(restored));
    Console.WriteLine($"Файл: {new FileInfo(path).Length / 1e6:F1} МБ, символов {stats.Chars:N0}, кусков {stats.Chunks:N0}, " +
                      $"фрагментов {stats.Fragments:N0}");
    Console.WriteLine($"Защита: {protect:F1} с; восстановление: {restore:F1} с; результат {new FileInfo(output).Length / 1e6:F1} МБ; " +
                      $"совпадает: {same}");
    Console.WriteLine($"Пиковая память процесса: {peak / 1e6:F0} МБ");
    File.Delete(output);
    File.Delete(restored);
}

static void PrintEnvironment()
{
    string cpu = RuntimeInformation.ProcessArchitecture.ToString();
    if (File.Exists("/proc/cpuinfo"))
        cpu = File.ReadLines("/proc/cpuinfo").FirstOrDefault(l => l.StartsWith("model name"))?.Split(':', 2)[1].Trim() ?? cpu;
    Console.WriteLine($"Процессор: {cpu}; логических ядер: {Environment.ProcessorCount}; " +
                      $"ОС: {RuntimeInformation.OSDescription}; .NET {Environment.Version}");
    Console.WriteLine();
}
