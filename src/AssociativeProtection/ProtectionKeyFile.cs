using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AssociativeProtection;

/// <summary>
/// Файл ключа: позиции единичных битов масок для каждого эталона 0..F,
/// отпечаток набора эталонов и 256-битный секрет (Base64), из которого выводятся
/// ключ гаммы и ключ HMAC. Маски и секрет можно зашифровать паролем.
/// </summary>
/// <remarks>
/// <para>Версия 3. Без пароля маски и секрет лежат открыто (как в версии 2). С паролем
/// они хранятся в поле <see cref="Data"/>, зашифрованные AES-256-GCM на ключе, выведенном
/// из пароля PBKDF2-HMAC-SHA256 (по умолчанию 600 000 итераций, случайная соль 16 байт).
/// Заголовок файла (версия, алфавит, эталоны, параметры PBKDF2) входит в
/// аутентифицируемые данные GCM, поэтому его подмена, как и неверный пароль, даёт ошибку.
/// Украденный файл без пароля бесполезен: остаётся только перебор пароля, замедленный PBKDF2.</para>
/// <para>Ключи версии 2 (без пароля) читаются. Ключи версии 1 не поддерживаются.</para>
/// </remarks>
public sealed class ProtectionKeyFile
{
    public const int CurrentVersion = 3;
    public const int DefaultIterations = 600_000;
    public const string KdfName = "PBKDF2-HMAC-SHA256";
    public const string CipherName = "AES-256-GCM";

    public int Version { get; set; } = CurrentVersion;
    public string Alphabet { get; set; } = "hex16";
    public int EtalonLength { get; set; }
    public string EtalonsSha256 { get; set; } = "";

    /// <summary>Параметры шифрования паролем; null — ключ хранится открыто.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public KeyEncryption? Encryption { get; set; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int[][]? Masks { get; set; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Secret { get; set; }

    /// <summary>Зашифрованные маски и секрет (Base64), если ключ защищён паролем.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Data { get; set; }

    [JsonIgnore]
    public bool IsPasswordProtected => Encryption is not null;

    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>Файл ключа без пароля.</summary>
    public static ProtectionKeyFile FromKey(ProtectionKey key) => new()
    {
        EtalonLength = key.Codec.EtalonLength,
        EtalonsSha256 = key.Codec.EtalonsFingerprint,
        Masks = key.Codec.MaskUnitPositions.Select(m => m.ToArray()).ToArray(),
        Secret = Convert.ToBase64String(key.Secret),
    };

    /// <summary>Файл ключа, зашифрованный паролем (null или пустой пароль — без шифрования).</summary>
    public static ProtectionKeyFile FromKey(ProtectionKey key, string? password, int iterations = DefaultIterations)
    {
        var file = FromKey(key);
        if (!string.IsNullOrEmpty(password))
            file.Encrypt(password, iterations);
        return file;
    }

    /// <summary>Создаёт ключ: кодек с эталонами 0..F, маски и секрет из этого файла.</summary>
    public ProtectionKey ToKey(string? password = null)
    {
        if (Version == 1)
            throw new InvalidDataException(
                "Ключ версии 1 (без секрета гаммы и HMAC) больше не поддерживается. " +
                "Создайте новый ключ командой keygen и защитите данные заново.");
        if (Version != 2 && Version != CurrentVersion)
            throw new InvalidDataException($"Неподдерживаемая версия ключа: {Version}.");

        var codec = new AssociativeCodec();
        if (EtalonLength != codec.EtalonLength ||
            !string.Equals(EtalonsSha256, codec.EtalonsFingerprint, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Ключ создан для другого набора эталонов.");

        var content = IsPasswordProtected
            ? Decrypt(password ?? throw new KeyPasswordException(KeyPasswordException.Required))
            : new KeyContent { Masks = Masks, Secret = Secret };

        byte[] secret;
        try { secret = Convert.FromBase64String(content.Secret ?? ""); }
        catch (FormatException) { throw new InvalidDataException("Секрет ключа повреждён (не Base64)."); }
        if (secret.Length != ProtectionKey.SecretLength)
            throw new InvalidDataException($"Секрет ключа должен занимать {ProtectionKey.SecretLength} байта.");
        if (content.Masks is null)
            throw new InvalidDataException("В файле ключа нет масок.");

        codec.LoadKey(content.Masks);
        var key = new ProtectionKey(codec, secret);
        CryptographicOperations.ZeroMemory(secret);
        return key;
    }

    /// <summary>Шифрует маски и секрет паролем (или меняет пароль, если файл уже расшифрован в памяти).</summary>
    public void Encrypt(string password, int iterations = DefaultIterations)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        ArgumentOutOfRangeException.ThrowIfLessThan(iterations, 1);
        if (IsPasswordProtected)
            throw new InvalidOperationException("Файл ключа уже зашифрован.");

        var plain = JsonSerializer.SerializeToUtf8Bytes(new KeyContent { Masks = Masks, Secret = Secret });
        Version = CurrentVersion;
        Encryption = new KeyEncryption
        {
            Kdf = KdfName,
            Iterations = iterations,
            Salt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)),
            Cipher = CipherName,
            Nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(AesGcm.NonceByteSizes.MaxSize)),
        };

        var aesKey = DeriveKey(password, Encryption);
        var cipher = new byte[plain.Length];
        var tag = new byte[AesGcm.TagByteSizes.MaxSize];
        using (var gcm = new AesGcm(aesKey, tag.Length))
            gcm.Encrypt(Convert.FromBase64String(Encryption.Nonce), plain, cipher, tag, AssociatedData());
        Encryption.Tag = Convert.ToBase64String(tag);
        Data = Convert.ToBase64String(cipher);
        Masks = null;
        Secret = null;
        CryptographicOperations.ZeroMemory(plain);
        CryptographicOperations.ZeroMemory(aesKey);
    }

    /// <summary>Снимает шифрование (маски и секрет снова хранятся открыто).</summary>
    public void RemovePassword(string password)
    {
        if (!IsPasswordProtected) return;
        var content = Decrypt(password);
        Masks = content.Masks;
        Secret = content.Secret;
        Encryption = null;
        Data = null;
        Version = CurrentVersion;
    }

    public void Save(string path) => File.WriteAllText(path, JsonSerializer.Serialize(this, Options));

    public static ProtectionKeyFile Load(string path) =>
        JsonSerializer.Deserialize<ProtectionKeyFile>(File.ReadAllText(path), Options)
        ?? throw new InvalidDataException("Пустой файл ключа.");

    /// <summary>Читает файл ключа и создаёт по нему ключ защиты.</summary>
    public static ProtectionKey LoadKey(string path, string? password = null) => Load(path).ToKey(password);

    private KeyContent Decrypt(string password)
    {
        var e = Encryption!;
        if (e.Kdf != KdfName || e.Cipher != CipherName)
            throw new InvalidDataException($"Неподдерживаемая защита ключа: {e.Kdf}, {e.Cipher}.");
        if (e.Iterations < 1 || e.Iterations > 100_000_000)
            throw new InvalidDataException("Неверное число итераций PBKDF2 в файле ключа.");

        byte[] cipher, nonce, tag;
        try
        {
            cipher = Convert.FromBase64String(Data ?? "");
            nonce = Convert.FromBase64String(e.Nonce ?? "");
            tag = Convert.FromBase64String(e.Tag ?? "");
        }
        catch (FormatException) { throw new InvalidDataException("Файл ключа повреждён (не Base64)."); }
        if (nonce.Length != AesGcm.NonceByteSizes.MaxSize || tag.Length != AesGcm.TagByteSizes.MaxSize)
            throw new InvalidDataException("Файл ключа повреждён.");

        var aesKey = DeriveKey(password, e);
        var plain = new byte[cipher.Length];
        try
        {
            using var gcm = new AesGcm(aesKey, tag.Length);
            gcm.Decrypt(nonce, cipher, tag, plain, AssociatedData());
            return JsonSerializer.Deserialize<KeyContent>(plain)
                   ?? throw new InvalidDataException("Файл ключа повреждён.");
        }
        catch (AuthenticationTagMismatchException)
        {
            throw new KeyPasswordException(KeyPasswordException.Wrong);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(aesKey);
        }
    }

    private static byte[] DeriveKey(string password, KeyEncryption e) =>
        Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), Convert.FromBase64String(e.Salt ?? ""),
            e.Iterations, HashAlgorithmName.SHA256, 32);

    /// <summary>Заголовок файла, защищённый от подмены тегом GCM.</summary>
    private byte[] AssociatedData() => Encoding.UTF8.GetBytes(string.Join("|",
        "hex16-associative key", Version, Alphabet, EtalonLength, EtalonsSha256,
        Encryption!.Kdf, Encryption.Iterations, Encryption.Salt, Encryption.Cipher));

    public sealed class KeyEncryption
    {
        public string Kdf { get; set; } = KdfName;
        public int Iterations { get; set; }
        public string? Salt { get; set; }
        public string Cipher { get; set; } = CipherName;
        public string? Nonce { get; set; }
        public string? Tag { get; set; }
    }

    private sealed class KeyContent
    {
        public int[][]? Masks { get; set; }
        public string? Secret { get; set; }
    }
}

/// <summary>Файл ключа защищён паролем, а пароль не указан или неверен.</summary>
public sealed class KeyPasswordException : CryptographicException
{
    public const string Required = "Файл ключа защищён паролем: укажите пароль.";
    public const string Wrong = "Неверный пароль или файл ключа повреждён.";

    public KeyPasswordException(string message) : base(message) { }
}
