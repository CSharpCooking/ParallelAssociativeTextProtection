using System.Buffers.Binary;
using System.Security.Cryptography;

namespace AssociativeProtection;

/// <summary>
/// Перемешивание Фишера–Йейтса на криптографически стойких случайных числах.
/// В отличие от <see cref="RandomNumberGenerator.Shuffle{T}(Span{T})"/>, который обращается
/// к генератору за каждым индексом, случайные байты берутся из CSPRNG пачками;
/// выбор индекса без смещения (отбраковка, метод Лемира).
/// </summary>
public static class SecureShuffle
{
    public static void Shuffle<T>(Span<T> items)
    {
        var buffer = new byte[Math.Min(items.Length, 4096) * 4 + 64];
        int pos = buffer.Length;

        uint Next()
        {
            if (pos + 4 > buffer.Length)
            {
                RandomNumberGenerator.Fill(buffer);
                pos = 0;
            }
            uint v = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(pos));
            pos += 4;
            return v;
        }

        for (int i = items.Length - 1; i > 0; i--)
        {
            // Равномерное число в [0, i] без смещения.
            uint range = (uint)i + 1;
            ulong m = (ulong)Next() * range;
            uint low = (uint)m;
            if (low < range)
            {
                uint threshold = (0u - range) % range;
                while (low < threshold)
                {
                    m = (ulong)Next() * range;
                    low = (uint)m;
                }
            }
            int j = (int)(m >> 32);
            (items[i], items[j]) = (items[j], items[i]);
        }
        CryptographicOperations.ZeroMemory(buffer);
    }
}
