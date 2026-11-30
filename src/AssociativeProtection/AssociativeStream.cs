namespace AssociativeProtection;

/// <summary>
/// Декоратор потока: при записи каждый байт превращается в два контейнера
/// (<see cref="AssociativeCodec.HiddenByteLength"/> байт), при чтении — раскрывается обратно.
/// </summary>
public sealed class AssociativeStream : Stream
{
    private readonly Stream _stream;
    private readonly AssociativeCodec _codec;
    private readonly bool _leaveOpen;
    private readonly byte[] _chunk;

    public AssociativeStream(Stream stream, AssociativeCodec codec, bool leaveOpen = false)
    {
        _stream = stream ?? throw new ArgumentNullException(nameof(stream));
        _codec = codec ?? throw new ArgumentNullException(nameof(codec));
        _leaveOpen = leaveOpen;
        _chunk = new byte[codec.HiddenByteLength];
    }

    public override bool CanRead => _stream.CanRead;
    public override bool CanWrite => _stream.CanWrite;
    public override bool CanSeek => false;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush() => _stream.Flush();

    public override int Read(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        return Read(buffer.AsSpan(offset, count));
    }

    public override int Read(Span<byte> buffer)
    {
        for (int i = 0; i < buffer.Length; i++)
        {
            int read = _stream.ReadAtLeast(_chunk, _chunk.Length, throwOnEndOfStream: false);
            if (read == 0)
                return i;
            if (read < _chunk.Length)
                throw new EndOfStreamException("Поток оборвался посреди контейнера.");

            buffer[i] = _codec.DiscloseByte(_chunk);
        }
        return buffer.Length;
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        Write(buffer.AsSpan(offset, count));
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        foreach (var b in buffer)
        {
            _codec.HideByte(b, _chunk);
            _stream.Write(_chunk, 0, _chunk.Length);
        }
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_leaveOpen)
            _stream.Dispose();
        base.Dispose(disposing);
    }
}
