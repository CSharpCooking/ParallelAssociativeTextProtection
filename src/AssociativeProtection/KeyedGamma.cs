using System.Security.Cryptography;

namespace AssociativeProtection;

/// <summary>
/// Ключевая гамма AES-256 в режиме счётчика (CTR). Гамма определяется ключом и
/// начальным значением счётчика (16 байт), поэтому при восстановлении с тем же
/// ключом получается та же самая последовательность. Наложение и снятие гаммы —
/// одна и та же операция (XOR).
/// </summary>
/// <remarks>
/// Начальное значение счётчика должно быть уникальным для каждого сообщения на
/// одном ключе; здесь оно случайное (128 бит) для каждого фрагмента.
/// Метод не хранит состояния и безопасен для параллельного вызова.
/// </remarks>
public static class KeyedGamma
{
    public const int KeyLength = 32;
    public const int CounterLength = 16;

    public static void Apply(ReadOnlySpan<byte> key, ReadOnlySpan<byte> initialCounter, Span<byte> data)
    {
        if (key.Length != KeyLength)
            throw new ArgumentException($"Ключ гаммы должен занимать {KeyLength} байта.", nameof(key));
        if (initialCounter.Length != CounterLength)
            throw new ArgumentException($"Начальное значение счётчика должно занимать {CounterLength} байт.", nameof(initialCounter));
        if (data.IsEmpty)
            return;

        int blocks = (data.Length + CounterLength - 1) / CounterLength;
        var counters = new byte[blocks * CounterLength];
        Span<byte> counter = stackalloc byte[CounterLength];
        initialCounter.CopyTo(counter);
        for (int i = 0; i < blocks; i++)
        {
            counter.CopyTo(counters.AsSpan(i * CounterLength));
            Increment(counter);
        }

        using var aes = Aes.Create();
        aes.Key = key.ToArray();
        var gamma = aes.EncryptEcb(counters, PaddingMode.None);

        for (int i = 0; i < data.Length; i++)
            data[i] ^= gamma[i];

        CryptographicOperations.ZeroMemory(gamma);
    }

    /// <summary>Увеличение 128-битного счётчика (big-endian) на единицу.</summary>
    private static void Increment(Span<byte> counter)
    {
        for (int i = counter.Length - 1; i >= 0; i--)
            if (++counter[i] != 0) break;
    }
}
