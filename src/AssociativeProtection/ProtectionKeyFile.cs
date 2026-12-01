using System.Text.Json;

namespace AssociativeProtection;

/// <summary>
/// Файл ключа: позиции единичных битов масок для каждого эталона 0..F,
/// отпечаток набора эталонов и 256-битный секрет (Base64), из которого выводятся
/// ключ гаммы и ключ HMAC. Это секрет: кто владеет файлом, тот раскроет данные.
/// </summary>
/// <remarks>
/// Версия 2. Ключи версии 1 (только маски, без секрета) не поддерживаются:
/// нужно создать новый ключ и защитить данные заново.
/// </remarks>
public sealed class ProtectionKeyFile
{
    public const int CurrentVersion = 2;

    public int Version { get; set; } = CurrentVersion;
    public string Alphabet { get; set; } = "hex16";
    public int EtalonLength { get; set; }
    public string EtalonsSha256 { get; set; } = "";
    public int[][] Masks { get; set; } = Array.Empty<int[]>();
    public string Secret { get; set; } = "";

    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    public static ProtectionKeyFile FromKey(ProtectionKey key) => new()
    {
        EtalonLength = key.Codec.EtalonLength,
        EtalonsSha256 = key.Codec.EtalonsFingerprint,
        Masks = key.Codec.MaskUnitPositions.Select(m => m.ToArray()).ToArray(),
        Secret = Convert.ToBase64String(key.Secret),
    };

    /// <summary>Создаёт ключ: кодек с эталонами 0..F, маски и секрет из этого файла.</summary>
    public ProtectionKey ToKey()
    {
        if (Version == 1)
            throw new InvalidDataException(
                "Ключ версии 1 (без секрета гаммы и HMAC) больше не поддерживается. " +
                "Создайте новый ключ командой keygen и защитите данные заново.");
        if (Version != CurrentVersion)
            throw new InvalidDataException($"Неподдерживаемая версия ключа: {Version}.");

        var codec = new AssociativeCodec();
        if (EtalonLength != codec.EtalonLength ||
            !string.Equals(EtalonsSha256, codec.EtalonsFingerprint, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Ключ создан для другого набора эталонов.");

        byte[] secret;
        try { secret = Convert.FromBase64String(Secret); }
        catch (FormatException) { throw new InvalidDataException("Секрет ключа повреждён (не Base64)."); }
        if (secret.Length != ProtectionKey.SecretLength)
            throw new InvalidDataException($"Секрет ключа должен занимать {ProtectionKey.SecretLength} байта.");

        codec.LoadKey(Masks);
        return new ProtectionKey(codec, secret);
    }

    public void Save(string path) => File.WriteAllText(path, JsonSerializer.Serialize(this, Options));

    public static ProtectionKeyFile Load(string path) =>
        JsonSerializer.Deserialize<ProtectionKeyFile>(File.ReadAllText(path), Options)
        ?? throw new InvalidDataException("Пустой файл ключа.");

    /// <summary>Читает файл ключа и создаёт по нему ключ защиты.</summary>
    public static ProtectionKey LoadKey(string path) => Load(path).ToKey();
}
