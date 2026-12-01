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

    public static void Apply(ReadOnlySpan<byte> key, ReadOnlySpan<byte> initialCounter, Span<byte> data) =>
        Apply(key, initialCounter, data, 0);

    /// <summary>
    /// Накладывает гамму, начиная с байта <paramref name="offset"/> потока гаммы. Так несколько
    /// фрагментов на одном начальном значении счётчика получают непересекающиеся участки гаммы.
    /// </summary>
    public static void Apply(ReadOnlySpan<byte> key, ReadOnlySpan<byte> initialCounter, Span<byte> data, long offset)
    {
        if (key.Length != KeyLength)
            throw new ArgumentException($"Ключ гаммы должен занимать {KeyLength} байта.", nameof(key));
        using var aes = Aes.Create();
        aes.Key = key.ToArray();
        Apply(aes, initialCounter, data, offset);
    }

    /// <summary>Вариант с уже настроенным экземпляром AES (ключ задан); экземпляр не должен использоваться другими потоками.</summary>
    public static void Apply(Aes aes, ReadOnlySpan<byte> initialCounter, Span<byte> data, long offset)
    {
        if (initialCounter.Length != CounterLength)
            throw new ArgumentException($"Начальное значение счётчика должно занимать {CounterLength} байт.", nameof(initialCounter));
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        if (data.IsEmpty)
            return;

        int skip = (int)(offset % CounterLength);
        int blocks = (skip + data.Length + CounterLength - 1) / CounterLength;
        var counters = new byte[blocks * CounterLength];
        Span<byte> counter = stackalloc byte[CounterLength];
        initialCounter.CopyTo(counter);
        Add(counter, (ulong)(offset / CounterLength));
        for (int i = 0; i < blocks; i++)
        {
            counter.CopyTo(counters.AsSpan(i * CounterLength));
            Increment(counter);
        }

        var gamma = aes.EncryptEcb(counters, PaddingMode.None);
        for (int i = 0; i < data.Length; i++)
            data[i] ^= gamma[skip + i];

        CryptographicOperations.ZeroMemory(gamma);
    }

    /// <summary>Прибавление к 128-битному счётчику (big-endian).</summary>
    private static void Add(Span<byte> counter, ulong value)
    {
        for (int i = counter.Length - 1; i >= 0 && value != 0; i--)
        {
            ulong sum = counter[i] + (value & 0xFF);
            counter[i] = (byte)sum;
            value = (value >> 8) + (sum >> 8);
        }
    }

    /// <summary>Увеличение 128-битного счётчика (big-endian) на единицу.</summary>
    private static void Increment(Span<byte> counter)
    {
        for (int i = counter.Length - 1; i >= 0; i--)
            if (++counter[i] != 0) break;
    }
}
