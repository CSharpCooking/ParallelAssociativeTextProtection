using System.Security.Cryptography;
using System.Text;

namespace AssociativeProtection;

/// <summary>
/// Полный ключ защиты: маски ассоциативного кодека (эталоны 0..F) и 256-битный
/// секрет, из которого через HKDF-SHA256 выводятся два независимых подключа:
/// ключ гаммы AES-256-CTR и ключ HMAC-SHA256 для контроля целостности.
/// </summary>
/// <remarks>
/// В соль HKDF входят отпечаток эталонов и маски, поэтому подмена любой части
/// ключа (секрета или масок) даёт другие подключи и обнаруживается проверкой HMAC.
/// </remarks>
public sealed class ProtectionKey
{
    public const int SecretLength = 32;

    private const string GammaInfo = "hex16-associative/2 gamma";
    private const string MacInfo = "hex16-associative/2 mac";

    private readonly byte[] _secret;

    public ProtectionKey(AssociativeCodec codec, ReadOnlySpan<byte> secret)
    {
        Codec = codec ?? throw new ArgumentNullException(nameof(codec));
        if (!codec.HasKey)
            throw new ArgumentException("У кодека нет ключа (масок).", nameof(codec));
        if (secret.Length != SecretLength)
            throw new ArgumentException($"Секрет должен занимать {SecretLength} байта.", nameof(secret));

        _secret = secret.ToArray();
        var salt = SHA256.HashData(Encoding.ASCII.GetBytes(
            codec.EtalonsFingerprint + "|" +
            string.Join(";", codec.MaskUnitPositions.Select(m => string.Join(",", m)))));

        GammaKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, _secret, KeyedGamma.KeyLength, salt, Encoding.ASCII.GetBytes(GammaInfo));
        MacKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, _secret, 32, salt, Encoding.ASCII.GetBytes(MacInfo));
        _aes = new ThreadLocal<Aes>(() =>
        {
            var aes = Aes.Create();
            aes.Key = GammaKey;
            return aes;
        });
    }

    // Свой экземпляр AES на поток: создание экземпляра дороже самой гаммы короткого фрагмента.
    private readonly ThreadLocal<Aes> _aes;

    /// <summary>Ассоциативный кодек с загруженными масками.</summary>
    public AssociativeCodec Codec { get; }

    /// <summary>Подключ гаммы AES-256-CTR.</summary>
    internal byte[] GammaKey { get; }

    /// <summary>Подключ HMAC-SHA256.</summary>
    internal byte[] MacKey { get; }

    public ReadOnlySpan<byte> Secret => _secret;

    /// <summary>Создаёт новый ключ: дихотомические маски и случайный секрет (CSPRNG).</summary>
    public static ProtectionKey Create()
    {
        var codec = new AssociativeCodec();
        codec.CreateKey();
        return new ProtectionKey(codec, RandomNumberGenerator.GetBytes(SecretLength));
    }

    /// <summary>Накладывает (или снимает) ключевую гамму.</summary>
    public void ApplyGamma(ReadOnlySpan<byte> initialCounter, Span<byte> data) =>
        ApplyGamma(initialCounter, data, 0);

    /// <summary>Накладывает (или снимает) ключевую гамму, начиная с байта <paramref name="offset"/> потока гаммы.</summary>
    public void ApplyGamma(ReadOnlySpan<byte> initialCounter, Span<byte> data, long offset) =>
        KeyedGamma.Apply(_aes.Value!, initialCounter, data, offset);

    /// <summary>Создаёт HMAC-SHA256 на подключе целостности.</summary>
    public IncrementalHash CreateMac() => IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, MacKey);
}
