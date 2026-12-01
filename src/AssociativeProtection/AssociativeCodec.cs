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
/// <para>
/// Скрытие и раскрытие выполняются побайтно, без промежуточных BitVector: контейнеры
/// заполняются случайными байтами одним вызовом CSPRNG, затем в каждом контейнере
/// заменяются только байты, где у маски цифры есть единицы (обычно 3–6 байт из 33).
/// Раскрытие сравнивает только биты маски. Результат совпадает с векторной формулой
/// <c>container ^ ((container ^ etalon) &amp; mask)</c> (см. <see cref="HideEtalon"/>).
/// </para>
/// </remarks>
public sealed class AssociativeCodec
{
    private readonly BitVector[] _etalons;
    private readonly int _etalonLength;
    private List<int>[] _maskUnitPositions;
    private BitVector[]? _key;
    private MaskByte[][]? _maskBytes;

    /// <summary>Байт контейнера, затронутый маской: индекс, биты маски и биты эталона под маской.</summary>
    private readonly record struct MaskByte(int Index, byte Mask, byte Value);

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

        ReadOnlySpan<byte> one = stackalloc byte[] { value };
        Hide(one, destination);
    }

    /// <summary>
    /// Скрывает последовательность байтов: каждый байт занимает <see cref="HiddenByteLength"/>
    /// байт результата (старший полубайт, затем младший).
    /// </summary>
    public void Hide(ReadOnlySpan<byte> data, Span<byte> destination)
    {
        var masks = MaskBytes;
        int len = ContainerByteLength;
        if (destination.Length < data.Length * HiddenByteLength)
            throw new ArgumentException("Недостаточный размер буфера.", nameof(destination));

        var output = destination[..(data.Length * HiddenByteLength)];
        RandomNumberGenerator.Fill(output);
        for (int i = 0; i < data.Length; i++)
        {
            var container = output.Slice(i * HiddenByteLength, HiddenByteLength);
            Embed(masks[data[i] >> 4], container[..len]);
            Embed(masks[data[i] & 0x0F], container[len..]);
        }
    }

    public byte[] Hide(ReadOnlySpan<byte> data)
    {
        var result = new byte[data.Length * HiddenByteLength];
        Hide(data, result);
        return result;
    }

    /// <summary>Раскрывает последовательность контейнеров; false, если хотя бы один не распознан.</summary>
    public bool TryDisclose(ReadOnlySpan<byte> hidden, Span<byte> destination)
    {
        var masks = MaskBytes;
        int len = ContainerByteLength;
        if (hidden.Length % HiddenByteLength != 0 || destination.Length < hidden.Length / HiddenByteLength)
            return false;

        for (int i = 0, n = hidden.Length / HiddenByteLength; i < n; i++)
        {
            var container = hidden.Slice(i * HiddenByteLength, HiddenByteLength);
            int hi = Recognize(masks, container[..len]);
            int lo = Recognize(masks, container[len..]);
            if (hi < 0 || lo < 0)
                return false;
            destination[i] = (byte)((hi << 4) | lo);
        }
        return true;
    }

    public byte[] Disclose(ReadOnlySpan<byte> hidden)
    {
        if (hidden.Length % HiddenByteLength != 0)
            throw new InvalidOperationException("Длина скрытых данных не кратна размеру пары контейнеров.");
        var result = new byte[hidden.Length / HiddenByteLength];
        return TryDisclose(hidden, result)
            ? result
            : throw new InvalidOperationException("Не удалось распознать скрытый байт: неверный контейнер или ключ.");
    }

    private static void Embed(MaskByte[] mask, Span<byte> container)
    {
        foreach (var m in mask)
            container[m.Index] = (byte)((container[m.Index] & ~m.Mask) | m.Value);
    }

    private static int Recognize(MaskByte[][] masks, ReadOnlySpan<byte> container)
    {
        for (int i = 0; i < masks.Length; i++)
        {
            bool match = true;
            foreach (var m in masks[i])
            {
                if ((container[m.Index] & m.Mask) != m.Value) { match = false; break; }
            }
            if (match) return i;
        }
        return -1;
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
        if (hidden.Length != HiddenByteLength)
            return false;
        Span<byte> one = stackalloc byte[1];
        if (!TryDisclose(hidden, one))
            return false;
        value = one[0];
        return true;
    }

    public byte DiscloseByte(ReadOnlySpan<byte> hidden) =>
        TryDiscloseByte(hidden, out var v)
            ? v
            : throw new InvalidOperationException("Не удалось распознать скрытый байт: неверный контейнер или ключ.");

    private BitVector[] Key => _key ?? throw new InvalidOperationException("Ключ ещё не сгенерирован и не загружен.");

    private MaskByte[][] MaskBytes =>
        _maskBytes ?? throw new InvalidOperationException("Ключ ещё не сгенерирован и не загружен.");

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

        // Побайтное представление в той же раскладке, что и BitVector.ToByteArray().
        int len = ContainerByteLength;
        _maskBytes = new MaskByte[_etalons.Length][];
        for (int i = 0; i < _etalons.Length; i++)
        {
            var mask = _key[i].ToByteArray();
            var etalon = _etalons[i].ToByteArray();
            var list = new List<MaskByte>();
            for (int k = 0; k < len; k++)
                if (mask[k] != 0)
                    list.Add(new MaskByte(k, mask[k], (byte)(etalon[k] & mask[k])));
            _maskBytes[i] = list.ToArray();
        }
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
