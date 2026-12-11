// Translate the lowered stream plan to typed parsers, rank checks and framing.
export function emitCsRelocation(ir, message, { access, csType, property, compareKeys, numericTypes }) {
  const { branches, order, orderDomain, unique, size, header, payload, crc, incomplete, trailing, parse } = message.stream;
  const q = JSON.stringify;
  const type = csType(message.name);
  const rank = (field) => branches.findIndex((branch) => branch.field === field);
  const attachmentCases = payload.attachments.map(({ type, rule, path, matches, record, metadata, metadataBound }) => {
    const branch = access(message, path, 'header');
    const parsed = csType(type);
    const comparisons = matches.map(([left, right]) =>
      `${access(message, `${record}.${left}`, 'header').value} != ${access(ir.messages.get(type), right, 'parsed').value}`);
    return `        if (${branch.present})
        {
            ${parsed} parsed;
            try { parsed = ${parsed}.Parser.ParseFrom(bytes); }
            catch (InvalidProtocolBufferException) { return new(${q(rule)}, "payload"); }
            if (Validate(parsed, context) is { } error) return At(error, "attachment");
            var metadataBytes = KnownEncodedSize(${access(ir.messages.get(type), metadata, 'parsed').value});
            if (metadataBytes == 0 || metadataBytes > BOUNDS.${metadataBound})
                return new(${q(rule)}, "metadataEncodedBytes");
            if (${comparisons.join('\n                || ')})
                return new(${q(rule)}, "source");
            attachment = new RelocationAttachment(${type.split('.').at(-1)}: parsed);
        }`;
  });
  const attachmentFields = payload.attachments.map(({ type }) => `${csType(type)}? ${type.split('.').at(-1)} = null`);
  const attachmentDecl = attachmentFields.length ? '(' + attachmentFields.join(', ') + ')' : '';
  const branchesWithKeys = branches.filter((branch) => branch.keys?.length);
  const fields = (branch) => branch.keys.map((key) => access(message, `${branch.field}.${key}`));
  const keyNames = (branch) => branch.keys.map((_, i) => `Item${i + 1}`);
  const keyTypes = (branch) => fields(branch).map(({ field }) => {
    if (field.type === 'string') return 'string';
    if (field.type === 'bytes') return 'ByteString';
    if (numericTypes[field.type]) return numericTypes[field.type];
    throw new Error(`unsupported relocation order key type ${field.type}`);
  });
  const keyType = (branch) => {
    const types = keyTypes(branch);
    return types.length === 1 ? types[0] : '(' + types.join(', ') + ')';
  };
  const keyValue = (branch) => {
    const values = fields(branch).map(({ value }) => value.replace(/^m\./, 'current.'));
    return values.length === 1 ? values[0] : '(' + values.join(', ') + ')';
  };
  const keyField = (branch) => '_previous' + property(branch.field) + 'Key';
  const compare = (branch, left, right) => compareKeys(fields(branch).map(({ field }, i) => ({
    field,
    prefix: (base) => branch.keys.length === 1 ? base : `${base}.${keyNames(branch)[i]}`,
  })), left, right);
  const rankCases = branches.map(({ field }, i) => `        if (${access(message, field, 'record').present}) return ${i};`);
  const first = branches[rank(orderDomain.first)], second = branches[rank(orderDomain.second)];
  if (keyType(first) !== keyType(second) || keyTypes(first).some((t) => t === 'string' || t === 'ByteString'))
    throw new Error('relocation order-domain keys require matching numeric components');
  const compareCases = branchesWithKeys.map((branch) => {
    const domain = branch === first
      ? '\n                    (_savedOrders ??= new()).Add(key);'
      : branch === second
        ? `\n                    if (_savedOrders?.BinarySearch(key) >= 0) return new(${q(orderDomain.rule)}, "order");`
        : '';
    return `                case ${rank(branch.field)}:
                {
                    var key = ${keyValue(branch)};
                    if (rank == _lastRank)
                    {
${compare(branch, keyField(branch), 'key').map((line) => '                        ' + line).join('\n')}
                        if (comparison > 0) return new(${q(branch.rule ?? order)}, "record");
                        if (comparison == 0) return new(${q(unique)}, "record");
                    }
                    ${keyField(branch)} = key;${domain}
                    break;
                }`;
  });
  const length = (base) => access(message, payload.length, base).value;

  return `
    internal readonly record struct RelocationAttachment${attachmentDecl};

    public static ValidationError? ValidateRelocationRecordPayload(
        ${type} header, ReadOnlySpan<byte> bytes, out RelocationAttachment attachment,
        ValidatorContext context = default)
    {
        attachment = default;
        if (Validate(header, context) is { } error) return error;
        if ((ulong)bytes.Length != ${length('header')}) return new(${q(payload.rule)}, "payloadLength");
        return ParseAttachment(header, bytes, context, out attachment);
    }

    private static ValidationError? ParseAttachment(
        ${type} header, ReadOnlySpan<byte> bytes, ValidatorContext context, out RelocationAttachment attachment)
    {
        attachment = default;
${attachmentCases.join('\n')}
        return null;
    }

    private static int RecordRank(${type} record)
    {
${rankCases.join('\n')}
        return -1;
    }

    /// <summary>The payload is borrowed for the callback. Stage work until Finish succeeds.</summary>
    public delegate void RelocationRecordHandler(${type} header, ReadOnlySpan<byte> payload, RelocationAttachment attachment);

    /// <summary>Dispose to return scratch storage used for split headers and payloads.</summary>
    internal sealed class RelocationStreamValidator : IDisposable
    {
        private enum Stage { Prefix, Header, Payload }

        private readonly ulong _declaredBytes;
        private readonly ulong _expectedCrc32C;
        private readonly ValidatorContext _context;
        private readonly RelocationRecordHandler? _onRecord;

        private Stage _stage;
        private ValidationError? _error;
        private bool _finished;
        private bool _disposed;
        private ulong _received;
        private ulong _consumed;
        private uint _crc = uint.MaxValue;
        private int _headerLength;
        private int _prefixBytes;
        private int _offset;
        private int _payloadLength;
        private int _lastRank = -1;
        private byte[]? _headerBytes;
        private byte[]? _payloadBytes;
        private List<${keyType(first)}>? _savedOrders;
        private ${type}? _current;
${branchesWithKeys.map((branch) => `        private ${keyType(branch)} ${keyField(branch)}${keyTypes(branch).includes('string') || keyTypes(branch).includes('ByteString') ? ' = default!' : ''};`).join('\n')}

        public RelocationStreamValidator(ulong declaredBytes, ulong expectedCrc32C, ValidatorContext context = default,
            RelocationRecordHandler? onRecord = null)
        {
            _declaredBytes = declaredBytes;
            _expectedCrc32C = expectedCrc32C;
            _context = context;
            _onRecord = onRecord;
            if (declaredBytes > BOUNDS.${size.bound}) _error = new(${q(size.rule)}, "declaredBytes");
            else if (expectedCrc32C > uint.MaxValue) _error = new(${q(crc)}, "expectedCrc32c");
        }

        private ValidationError? AcceptHeader(ReadOnlySpan<byte> bytes)
        {
            ${type} current;
            try { current = ${type}.Parser.ParseFrom(bytes); }
            catch (InvalidProtocolBufferException) { return new(${q(parse)}, "header"); }
            if (Validate(current, _context) is { } error) return error;
            var rank = RecordRank(current);
            if ((_lastRank < 0 && rank != 0) || (_lastRank >= 0 && (rank == 0 || rank < _lastRank)))
                return new(${q(order)}, "record");

            // Retain typed keys before invoking the callback, which has access to the mutable protobuf header.
            switch (rank)
            {
${compareCases.join('\n')}
                default:
                    if (rank == _lastRank) return new(${q(unique)}, "record");
                    break;
            }
            if (rank > ${rank(orderDomain.second)}) _savedOrders?.Clear();
            _lastRank = rank;
            if (${length('current')} > _declaredBytes - _consumed) return new(${q(size.rule)}, "payloadLength");
            _current = current;
            _payloadLength = (int)${length('current')};
            _offset = 0;
            _stage = Stage.Payload;
            return null;
        }

        private ValidationError? CompleteRecord(ReadOnlySpan<byte> bytes)
        {
            var scratch = _payloadBytes;
            _payloadBytes = null;
            try
            {
                var current = _current!;
                if (ParseAttachment(current, bytes, _context, out var attachment) is { } error) return error;
                _current = null;
                _stage = Stage.Prefix;
                _headerLength = 0;
                _prefixBytes = 0;
                _offset = 0;
                _onRecord?.Invoke(current, bytes, attachment);
                return null;
            }
            finally
            {
                if (scratch is not null) ArrayPool<byte>.Shared.Return(scratch);
            }
        }

        public ValidationError? Push(ReadOnlySpan<byte> chunk)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_error is { } priorError) return priorError;
            if (_finished) return new(${q(order)}, "afterFinish");
            var remaining = (int)(_declaredBytes - _received);
            var extraBytes = chunk.Length > remaining;
            if (extraBytes) chunk = chunk[..remaining];
            _received += (ulong)chunk.Length;
            _crc = UpdateCrc32C(_crc, chunk);

            while (!chunk.IsEmpty)
            {
                if (_stage == Stage.Prefix)
                {
                    var value = chunk[0];
                    chunk = chunk[1..];
                    _consumed++;
                    var part = (ulong)(value & 0x7f);
                    var shift = 7 * _prefixBytes++;
                    if (part > ((ulong)(BOUNDS.${header.bound} - _headerLength) >> shift)
                        || (_prefixBytes == 10 && (value & 0x80) != 0))
                        return _error = new(${q(header.rule)}, "headerLength");
                    _headerLength += (int)(part << shift);
                    if ((value & 0x80) != 0) continue;
                    if (_headerLength == 0) return _error = new(${q(parse)}, "record");
                    if ((ulong)_headerLength > _declaredBytes - _consumed)
                        return _error = new(${q(size.rule)}, "headerLength");
                    _stage = Stage.Header;
                }

                if (_stage == Stage.Header)
                {
                    var bytes = TakeRecordPart(ref chunk, ref _headerBytes, _headerLength);
                    if (_offset != _headerLength) continue;
                    if (AcceptHeader(bytes) is { } error) return _error = error;
                }

                var payload = TakeRecordPart(ref chunk, ref _payloadBytes, _payloadLength);
                if (_offset == _payloadLength && CompleteRecord(payload) is { } payloadError)
                    return _error = payloadError;
            }

            if (extraBytes)
            {
                ReleasePayload();
                var rule = _stage == Stage.Prefix && _prefixBytes == 0 && _lastRank >= 0 ? ${q(trailing)} : ${q(size.rule)};
                return _error = new(rule, "receivedBytes");
            }

            return null;
        }

        // Borrow contiguous input. Rent the validated length once when the part is split.
        private ReadOnlySpan<byte> TakeRecordPart(ref ReadOnlySpan<byte> chunk, ref byte[]? scratch, int length)
        {
            var count = Math.Min(length - _offset, chunk.Length);
            var part = chunk[..count];
            chunk = chunk[count..];
            _consumed += (ulong)count;
            if (_offset == 0 && count == length)
            {
                _offset = count;
                return part;
            }

            if (count == 0) return default;
            scratch ??= ArrayPool<byte>.Shared.Rent(_stage == Stage.Header ? (int)BOUNDS.${header.bound} : length);
            part.CopyTo(scratch.AsSpan(_offset));
            _offset += count;
            return scratch.AsSpan(0, _offset);
        }

        public ValidationError? Finish()
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_error is not null || _finished) return _error;
            if (_stage != Stage.Prefix || _prefixBytes != 0)
            {
                ReleasePayload();
                return _error = new(${q(incomplete)}, "record");
            }
            if (_received != _declaredBytes) return _error = new(${q(size.rule)}, "receivedBytes");
            if (_lastRank < 0) return _error = new(${q(order)}, "root");
            if (~_crc != _expectedCrc32C) return _error = new(${q(crc)}, "crc32c");
            _finished = true;
            return null;
        }

        private void ReleasePayload()
        {
            if (_payloadBytes is not null) ArrayPool<byte>.Shared.Return(_payloadBytes);
            _payloadBytes = null;
        }

        public void Dispose()
        {
            _disposed = true;
            if (_headerBytes is not null) ArrayPool<byte>.Shared.Return(_headerBytes);
            _headerBytes = null;
            ReleasePayload();
            _current = null;
            _savedOrders = null;
        }
    }
`;
}
