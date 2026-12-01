using System.Text;

namespace ParallelAssociativeTextProtection;

/// <summary>
/// Потоковое разбиение текста на блоки: блок закрывается на разделителе, когда достиг
/// размера блока (как прежде <c>SplitText</c>), но не длиннее
/// <see cref="ProtectionOptions.MaxBlockLength"/> символов — длинный участок без
/// разделителей обрезается принудительно (не разрывая суррогатную пару).
/// </summary>
public sealed class TextBlockReader
{
    private readonly TextReader _reader;
    private readonly char[] _separators;
    private readonly int _blockSize;
    private readonly char[] _buffer = new char[64 * 1024];
    private int _bufferPos, _bufferLength;
    private readonly StringBuilder _current = new();

    public TextBlockReader(TextReader reader, char[] separators, int blockSize)
    {
        _reader = reader ?? throw new ArgumentNullException(nameof(reader));
        _separators = separators;
        _blockSize = blockSize;
    }

    /// <summary>Число прочитанных символов.</summary>
    public long CharsRead { get; private set; }

    /// <summary>Читает очередные блоки общей длиной не меньше <paramref name="batchChars"/> (кроме последней порции).</summary>
    public List<string> ReadBatch(int batchChars)
    {
        var blocks = new List<string>();
        long total = 0;
        while (total < batchChars && ReadBlock() is { } block)
        {
            blocks.Add(block);
            total += block.Length;
        }
        return blocks;
    }

    /// <summary>Следующий блок или null в конце текста.</summary>
    public string? ReadBlock()
    {
        while (true)
        {
            if (_bufferPos == _bufferLength)
            {
                _bufferLength = _reader.Read(_buffer, 0, _buffer.Length);
                _bufferPos = 0;
                if (_bufferLength == 0)
                    return _current.Length > 0 ? Take() : null;
                CharsRead += _bufferLength;
            }

            char ch = _buffer[_bufferPos++];
            _current.Append(ch);
            if (_current.Length >= _blockSize && Array.IndexOf(_separators, ch) >= 0)
                return Take();
            if (_current.Length >= ProtectionOptions.MaxBlockLength && !char.IsHighSurrogate(ch))
                return Take();
        }
    }

    private string Take()
    {
        var s = _current.ToString();
        _current.Clear();
        return s;
    }

    /// <summary>Разбиение строки целиком (для проверок и совместимости).</summary>
    public static List<string> Split(string text, char[] separators, int blockSize)
    {
        var r = new TextBlockReader(new StringReader(text), separators, blockSize);
        var blocks = new List<string>();
        while (r.ReadBlock() is { } b) blocks.Add(b);
        return blocks;
    }
}
