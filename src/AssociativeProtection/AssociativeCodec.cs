using System.Security.Cryptography;
using BitVectorLib;

namespace AssociativeProtection;

/// <summary>
/// Ассоциативная защита на шестнадцатеричных кодовых представлениях.
/// Байт делится на два полубайта (0..F); каждый полубайт скрывается в отдельном
/// контейнере: случайный контейнер (CSPRNG) перезаписывается битами эталона
/// цифры в позициях маски-ключа этой цифры.
/// </summary>
/// <remarks>
/// Ключ строится дихотомическим алгоритмом: на каждом шаге множество эталонов
/// делится на два подмножества, различающихся в одной случайно выбранной позиции,
/// и эта позиция добавляется в маски всех эталонов шага. Поэтому любые два эталона
/// различаются хотя бы в одной общей позиции своих масок, и раскрытие однозначно.
/// Hide/Disclose только читают состояние и безопасны для параллельного вызова.
/// </remarks>
public sealed class AssociativeCodec
{
    private readonly BitVector[] _etalons;
    private readonly int _etalonLength;
    private List<int>[] _maskUnitPositions;
    private BitVector[]? _key;

    public AssociativeCodec() : this(HexEtalons.All) { }

    public AssociativeCodec(IReadOnlyList<string> etalons)
    {
        if (etalons is null || etalons.Count < 2)
            throw new ArgumentException("Нужно не менее двух эталонов.", nameof(etalons));

        _etalonLength = etalons[0].Length;
        if (etalons.Any(s => s is null || s.Length != _etalonLength))
            throw new ArgumentException("Все эталоны должны иметь одинаковую длину.", nameof(etalons));

        _etalons = etalons.Select(s => new BitVector(s)).ToArray();
        _maskUnitPositions = NewPositionLists(_etalons.Length);
        EtalonsFingerprint = Convert.ToHexString(
            SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(string.Join("\n", etalons))));
    }

    public int EtalonCount => _etalons.Length;
    public int EtalonLength => _etalonLength;

    /// <summary>Длина одного контейнера (полубайта) в байтах.</summary>
    public int ContainerByteLength => (_etalonLength + 7) >> 3;

    /// <summary>Сколько байт занимает один скрытый байт исходных данных.</summary>
    public int HiddenByteLength => ContainerByteLength * 2;

    /// <summary>SHA-256 набора эталонов; хранится в файле ключа для проверки совместимости.</summary>
    public string EtalonsFingerprint { get; }

    public bool HasKey => _key is not null;

    /// <summary>Позиции единичных битов маски каждого эталона (это и есть ключ).</summary>
    public IReadOnlyList<IReadOnlyList<int>> MaskUnitPositions =>
        _maskUnitPositions.Select(l => (IReadOnlyList<int>)l.OrderBy(x => x).ToArray()).ToArray();

    /// <summary>Генерирует новый ключ (маски для всех эталонов).</summary>
    public void CreateKey()
    {
        _maskUnitPositions = NewPositionLists(_etalons.Length);
        BuildMasks(Enumerable.Range(0, _etalons.Length).ToList());
        ApplyPositions();
        ValidateKeyOrThrow();
    }

    /// <summary>Загружает ранее сохранённый ключ (позиции единичных битов масок).</summary>
    public void LoadKey(IReadOnlyList<IReadOnlyList<int>> maskUnitPositions)
    {
        ArgumentNullException.ThrowIfNull(maskUnitPositions);
        if (maskUnitPositions.Count != _etalons.Length)
            throw new ArgumentException("Число масок должно совпадать с числом эталонов.", nameof(maskUnitPositions));

        var lists = NewPositionLists(_etalons.Length);
        for (int i = 0; i < lists.Length; i++)
        {
            foreach (var p in maskUnitPositions[i])
            {
                if (p < 0 || p >= _etalonLength)
                    throw new ArgumentOutOfRangeException(nameof(maskUnitPositions), $"Позиция {p} вне эталона.");
                lists[i].Add(p);
            }
        }

        _maskUnitPositions = lists;
        ApplyPositions();
        ValidateKeyOrThrow();
    }

    /// <summary>
    /// Проверяет однозначность раскрытия: для любой пары эталонов i, j найдётся
    /// общая позиция их масок, в которой эталоны различаются.
    /// </summary>
    public void ValidateKeyOrThrow()
    {
        for (int i = 0; i < _etalons.Length; i++)
        {
            var mi = new HashSet<int>(_maskUnitPositions[i]);
            for (int j = i + 1; j < _etalons.Length; j++)
            {
                bool separated = _maskUnitPositions[j].Any(p =>
                    mi.Contains(p) && _etalons[i].GetBit(p) != _etalons[j].GetBit(p));
                if (!separated)
                    throw new InvalidOperationException($"Неоднозначный ключ: эталоны {i:X} и {j:X} не разделяются масками.");
            }
        }
    }

    public BitVector HideEtalon(int index)
    {
        var key = Key;
        var container = GenerateContainer();
        return container ^ ((container ^ _etalons[index]) & key[index]);
    }

    public int DiscloseEtalon(BitVector container)
    {
        var key = Key;
        for (int i = 0; i < _etalons.Length; i++)
        {
            if (EqualsData(container & key[i], _etalons[i] & key[i]))
                return i;
        }
        return -1;
    }

    /// <summary>Скрывает байт в двух контейнерах: старший полубайт, затем младший.</summary>
    public void HideByte(byte value, Span<byte> destination)
    {
        if (destination.Length < HiddenByteLength)
            throw new ArgumentException("Недостаточный размер буфера.", nameof(destination));

        int len = ContainerByteLength;
        HideEtalon((value >> 4) & 0x0F).ToByteArray().AsSpan(0, len).CopyTo(destination);
        HideEtalon(value & 0x0F).ToByteArray().AsSpan(0, len).CopyTo(destination.Slice(len));
    }

    public byte[] HideByte(byte value)
    {
        var result = new byte[HiddenByteLength];
        HideByte(value, result);
        return result;
    }

    public bool TryDiscloseByte(ReadOnlySpan<byte> hidden, out byte value)
    {
        value = 0;
        int len = ContainerByteLength;
        if (hidden.Length != len * 2)
            return false;

        int hi = DiscloseEtalon(new BitVector(hidden.Slice(0, len).ToArray(), _etalonLength));
        int lo = DiscloseEtalon(new BitVector(hidden.Slice(len, len).ToArray(), _etalonLength));
        if (hi < 0 || lo < 0)
            return false;

        value = (byte)((hi << 4) | lo);
        return true;
    }

    public byte DiscloseByte(ReadOnlySpan<byte> hidden) =>
        TryDiscloseByte(hidden, out var v)
            ? v
            : throw new InvalidOperationException("Не удалось распознать скрытый байт: неверный контейнер или ключ.");

    private BitVector[] Key => _key ?? throw new InvalidOperationException("Ключ ещё не сгенерирован и не загружен.");

    private void BuildMasks(List<int> indexes)
    {
        if (indexes.Count < 2) return;

        // Случайная перестановка (Фишер–Йейтс, криптографический выбор индекса).
        var c = indexes.ToArray();
        RandomNumberGenerator.Shuffle(c.AsSpan());

        var d1 = new List<int> { c[0] };
        var a0 = _etalons[c[0]] ^ _etalons[c[1]];

        // Формирование дихотомических множеств.
        for (int i = 2; i < c.Length; i++)
        {
            var a1 = _etalons[c[0]] ^ _etalons[c[i]];
            var a3 = a0 & a1;
            // В прототипе здесь было сравнение с нулевым вектором длиной 264 бита;
            // BitVector сравнивает и длину, поэтому условие никогда не выполнялось.
            if (a3.CountSetBits() == 0) d1.Add(c[i]);
            else a0 = a3;
        }

        if (a0.CountSetBits() == 0)
            throw new InvalidOperationException("Эталоны совпадают, разделить их невозможно.");

        int bit = GetRandomOneBitIndex(a0);

        // Каждый вызов работает со своим непересекающимся набором эталонов,
        // поэтому списки позиций не разделяются между потоками.
        foreach (var idx in c)
            _maskUnitPositions[idx].Add(bit);

        var d2 = c.Except(d1).ToList();

        Parallel.Invoke(
            () => BuildMasks(d1),
            () => BuildMasks(d2));
    }

    private void ApplyPositions()
    {
        _key = _maskUnitPositions.Select(p => CreateVector(_etalonLength, p)).ToArray();
    }

    private BitVector GenerateContainer()
    {
        var bytes = new byte[ContainerByteLength];
        RandomNumberGenerator.Fill(bytes);
        return new BitVector(bytes, _etalonLength);
    }

    private static bool EqualsData(BitVector a, BitVector b) => a.Equals(b, EqualityMode.CompareDataOnly);

    private static int GetRandomOneBitIndex(BitVector v)
    {
        var ones = new List<int>();
        for (int i = 0; i < v.BitLength; i++)
            if (v.GetBit(i)) ones.Add(i);
        return ones[RandomNumberGenerator.GetInt32(ones.Count)];
    }

    private static BitVector CreateVector(int bitLength, IEnumerable<int> unitIndexes)
    {
        int bufferLength = (bitLength + 7) / 8;
        var buffer = new byte[bufferLength];
        foreach (var bitIndex in unitIndexes)
            buffer[bufferLength - 1 - bitIndex / 8] |= (byte)(1 << (bitIndex % 8));
        return new BitVector(buffer, bitLength);
    }

    private static List<int>[] NewPositionLists(int count) =>
        Enumerable.Range(0, count).Select(_ => new List<int>()).ToArray();
}
