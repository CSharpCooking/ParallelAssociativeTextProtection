using System.Text.Json;

namespace AssociativeProtection;

/// <summary>
/// Файл ключа: позиции единичных битов масок для каждого эталона 0..F
/// и отпечаток набора эталонов. Это секрет: кто владеет файлом, тот раскроет данные.
/// </summary>
public sealed class ProtectionKeyFile
{
    public const int CurrentVersion = 1;

    public int Version { get; set; } = CurrentVersion;
    public string Alphabet { get; set; } = "hex16";
    public int EtalonLength { get; set; }
    public string EtalonsSha256 { get; set; } = "";
    public int[][] Masks { get; set; } = Array.Empty<int[]>();

    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    public static ProtectionKeyFile FromCodec(AssociativeCodec codec) => new()
    {
        EtalonLength = codec.EtalonLength,
        EtalonsSha256 = codec.EtalonsFingerprint,
        Masks = codec.MaskUnitPositions.Select(m => m.ToArray()).ToArray(),
    };

    public void ApplyTo(AssociativeCodec codec)
    {
        if (Version != CurrentVersion)
            throw new InvalidDataException($"Неподдерживаемая версия ключа: {Version}.");
        if (EtalonLength != codec.EtalonLength ||
            !string.Equals(EtalonsSha256, codec.EtalonsFingerprint, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Ключ создан для другого набора эталонов.");

        codec.LoadKey(Masks);
    }

    public void Save(string path) => File.WriteAllText(path, JsonSerializer.Serialize(this, Options));

    public static ProtectionKeyFile Load(string path) =>
        JsonSerializer.Deserialize<ProtectionKeyFile>(File.ReadAllText(path), Options)
        ?? throw new InvalidDataException("Пустой файл ключа.");

    /// <summary>Создаёт кодек с эталонами 0..F и ключом из файла.</summary>
    public static AssociativeCodec LoadCodec(string path)
    {
        var codec = new AssociativeCodec();
        Load(path).ApplyTo(codec);
        return codec;
    }
}
