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
    private const int BatchBytes = 1024;
    private readonly byte[] _chunk;

    public AssociativeStream(Stream stream, AssociativeCodec codec, bool leaveOpen = false)
    {
        _stream = stream ?? throw new ArgumentNullException(nameof(stream));
        _codec = codec ?? throw new ArgumentNullException(nameof(codec));
        _leaveOpen = leaveOpen;
        _chunk = new byte[BatchBytes * codec.HiddenByteLength];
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
        int done = 0;
        while (done < buffer.Length)
        {
            int want = Math.Min(buffer.Length - done, BatchBytes);
            int read = _stream.ReadAtLeast(_chunk.AsSpan(0, want * _codec.HiddenByteLength),
                want * _codec.HiddenByteLength, throwOnEndOfStream: false);
            if (read % _codec.HiddenByteLength != 0)
                throw new EndOfStreamException("Поток оборвался посреди контейнера.");

            int n = read / _codec.HiddenByteLength;
            if (!_codec.TryDisclose(_chunk.AsSpan(0, read), buffer.Slice(done, n)))
                throw new InvalidOperationException("Не удалось распознать скрытый байт: неверный контейнер или ключ.");
            done += n;
            if (n < want)
                break; // конец потока
        }
        return done;
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        Write(buffer.AsSpan(offset, count));
    }

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        while (!buffer.IsEmpty)
        {
            int n = Math.Min(buffer.Length, BatchBytes);
            int hidden = n * _codec.HiddenByteLength;
            _codec.Hide(buffer[..n], _chunk.AsSpan(0, hidden));
            _stream.Write(_chunk, 0, hidden);
            buffer = buffer[n..];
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
