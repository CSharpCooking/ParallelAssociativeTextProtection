namespace ParallelAssociativeTextProtection;

/// <summary>Параметры защиты текста.</summary>
public sealed record ProtectionOptions
{
    /// <summary>Наибольшая длина блока без разделителя: длиннее блок обрезается принудительно.</summary>
    public const int MaxBlockLength = 16_384;

    /// <summary>Наибольшее число фрагментов в одном куске (порядковый номер фрагмента занимает 2 байта).</summary>
    public const int MaxChunkFragments = ushort.MaxValue;

    /// <summary>Регулярное выражение: совпадения скрываются, остальной текст хранится открыто.</summary>
    public string Regex { get; init; } = @"\d+";

    /// <summary>Блок закрывается на разделителе, когда достиг этой длины (символов).</summary>
    public int BlockSize { get; init; } = 7;

    /// <summary>Разделители блоков.</summary>
    public char[] Separators { get; init; } = { ' ' };

    /// <summary>
    /// Дополнение закрытых фрагментов: длина тела фрагмента (заголовок + данные) округляется
    /// вверх до кратной этому числу байт. 1 — без дополнения. По умолчанию 16: все фрагменты
    /// короче 16 байт (например, любые суммы до 15 цифр) неразличимы по размеру.
    /// </summary>
    public int Padding { get; init; } = 16;

    /// <summary>Сжимать закрытые фрагменты (Brotli) перед гаммой и ассоциативным скрытием, если это уменьшает их.</summary>
    public bool Compress { get; init; } = true;

    /// <summary>
    /// Сколько символов текста читается и обрабатывается за раз. Ограничивает расход памяти при
    /// потоковой обработке; перемешивание фрагментов идёт внутри куска (не более
    /// <see cref="MaxChunkFragments"/> фрагментов).
    /// </summary>
    public int BatchChars { get; init; } = 1 << 20;

    /// <summary>Наибольшее число фрагментов в куске (для проверок; не больше <see cref="MaxChunkFragments"/>).</summary>
    public int ChunkFragments { get; init; } = MaxChunkFragments;

    /// <summary>Число потоков: -1 — все ядра, 1 — последовательная обработка.</summary>
    public int MaxDegreeOfParallelism { get; init; } = -1;

    internal void Validate()
    {
        ArgumentException.ThrowIfNullOrEmpty(Regex);
        if (BlockSize < 1 || BlockSize > MaxBlockLength)
            throw new ArgumentOutOfRangeException(nameof(BlockSize), $"Размер блока должен быть от 1 до {MaxBlockLength}.");
        if (Separators is null || Separators.Length == 0)
            throw new ArgumentException("Нужен хотя бы один разделитель блоков.", nameof(Separators));
        if (Padding < 1 || Padding > 4096)
            throw new ArgumentOutOfRangeException(nameof(Padding), "Дополнение должно быть от 1 до 4096 байт.");
        if (BatchChars < 1)
            throw new ArgumentOutOfRangeException(nameof(BatchChars));
        if (ChunkFragments < 1 || ChunkFragments > MaxChunkFragments)
            throw new ArgumentOutOfRangeException(nameof(ChunkFragments), $"Не более {MaxChunkFragments} фрагментов в куске.");
        if (MaxDegreeOfParallelism == 0 || MaxDegreeOfParallelism < -1)
            throw new ArgumentOutOfRangeException(nameof(MaxDegreeOfParallelism));
    }
}
