// Translate the stream plan from IR. The generated reader delegates protobuf parsing to its caller.
export function emitRelocationStream(message, accessor, validatorName) {
  const { branches, order, orderDomain, unique, size, header, payload, crc: crcRule, incomplete, trailing, parse } = message.stream;
  const rank = (field) => branches.findIndex((branch) => branch.field === field);
  const branchCases = branches.map(({ field, rule, keys }, i) => {
    const name = accessor(field);
    const key = keys ? `[${keys.map((part) => `record.${name}.${accessor(part)}`).join(', ')}]` : '[]';
    return `    if (record.${name} != null) return { rank: ${i}, key: ${key}, rule: ${JSON.stringify(rule ?? order)} };`;
  });

  const access = (base, path) => base + '?.' + path.split('.').map(accessor).join('?.');
  const decoders = payload.attachments.map(({ type }) =>
    `  ${type}?: (bytes: Uint8Array) => { message: Msg; metadataEncodedBytes: number };`);
  const attachmentCases = payload.attachments.map(({ type, rule, path, matches, record, metadataBound }) => {
    const equality = matches.map(([left, right]) =>
      `${access(access('header', record), left)} !== ${access('parsed.message', right)}`).join(' || ');
    return `  if (${access('header', path)} != null) {
    const decode = parsers.${type};
    if (!decode) return fail(${JSON.stringify(rule)}, 'parser');
    let parsed;
    try { parsed = decode(bytes); }
    catch { return fail(${JSON.stringify(rule)}, 'payload'); }
    if (parsed?.message == null || typeof parsed.message !== 'object') return fail(${JSON.stringify(rule)}, 'payload');
    const e = ${validatorName(type)}(parsed.message, context);
    if (e) return at(e, 'attachment');
    if (!Number.isSafeInteger(parsed.metadataEncodedBytes) || parsed.metadataEncodedBytes <= 0
        || parsed.metadataEncodedBytes > BOUNDS.${metadataBound}) return fail(${JSON.stringify(rule)}, 'metadataEncodedBytes');
    if (${equality}) return fail(${JSON.stringify(rule)}, 'source');
    return { attachment: parsed.message };
  }`;
  });

  return `
export interface RelocationAttachmentParsers {
  /** Standard parser and serialized metadata size from the schema's generated codec. */
${decoders.join('\n')}
}

type RelocationAttachment = { attachment?: Msg };

function parseRelocationAttachment(header: Msg, bytes: Uint8Array, parsers: RelocationAttachmentParsers, context: ValidatorContext): RelocationAttachment | ValidationError {
${attachmentCases.join('\n')}
  return {};
}

export function validateRelocationRecordPayload(
  header: Msg, bytes: Uint8Array, parsers: RelocationAttachmentParsers = {}, context: ValidatorContext = {},
): RelocationAttachment | ValidationError {
  const error = ${validatorName(message.name)}(header, context);
  if (error) return error;
  if (BigInt(bytes.length) !== (header.${accessor(payload.length)} ?? 0n)) {
    return fail(${JSON.stringify(payload.rule)}, 'payloadLength');
  }
  return parseRelocationAttachment(header, bytes, parsers, context);
}

export interface RelocationStreamOptions {
  declaredBytes: number;
  expectedCrc32c: number;
  /** Parse the bounded header buffer with the standard protobuf parser. */
  parseHeader: (header: Uint8Array) => Msg;
  /** Stage a validated record. Commit staged work only after finish succeeds. */
  onRecord?: (header: Msg, payload: Uint8Array, attachment?: Msg) => void;
  attachmentParsers?: RelocationAttachmentParsers;
  validation?: ValidatorContext;
}

export function createRelocationStreamValidator(options: RelocationStreamOptions) {
  const { declaredBytes, expectedCrc32c, parseHeader, onRecord, attachmentParsers = {}, validation = {} } = options;
  const sizeRule = ${JSON.stringify(size.rule)};
  const headerRule = ${JSON.stringify(header.rule)};
  const orderRule = ${JSON.stringify(order)};
  let error: ValidationError | null = null;
  if (!Number.isSafeInteger(declaredBytes) || declaredBytes < 0 || declaredBytes > BOUNDS.${size.bound}) {
    error = fail(sizeRule, 'declaredBytes');
  } else if (!Number.isInteger(expectedCrc32c) || expectedCrc32c < 0 || expectedCrc32c > 0xffffffff) {
    error = fail(${JSON.stringify(crcRule)}, 'expectedCrc32c');
  }

  let received = 0;
  let consumed = 0;
  let crc = 0xffffffff;
  let finished = false;
  let lastRank = -1;
  let lastKey: (bigint | string)[] = [];
  const savedOrders = new Set<string>();
  const keyOf = (record: Msg): { rank: number; key: (bigint | string)[]; rule: string } => {
${branchCases.join('\n')}
    throw new Error('validated header has no record');
  };

  let stage: 'prefix' | 'header' | 'payload' = 'prefix';
  let headerLength = 0;
  let prefixBytes = 0;
  let offset = 0;
  let buffer = EMPTY;
  let record: Msg;

  function completeRecord() {
    const header = record;
    const payload = buffer;
    buffer = EMPTY;
    const parsed = parseRelocationAttachment(header, payload, attachmentParsers, validation);
    if ('rule' in parsed) return parsed;
    record = undefined;
    stage = 'prefix';
    headerLength = 0;
    prefixBytes = 0;
    offset = 0;
    onRecord?.(header, payload, parsed.attachment);
    return null;
  }

  function push(chunk: Uint8Array): ValidationError | null {
    if (error) return error;
    if (finished) return fail(orderRule, 'afterFinish');
    // Parse through the declared end to distinguish a complete stream plus extra bytes from a size mismatch.
    const remaining = declaredBytes - received;
    const hasExtraBytes = chunk.length > remaining;
    if (hasExtraBytes) chunk = chunk.subarray(0, remaining);
    received += chunk.length;
    crc = updateCrc32c(crc, chunk);
    let at = 0;
    while (at < chunk.length) {
      if (stage === 'prefix') {
        const byte = chunk[at++];
        consumed++;
        headerLength += (byte & 0x7f) * 2 ** (7 * prefixBytes++);
        if (headerLength > BOUNDS.${header.bound} || (prefixBytes === 10 && (byte & 0x80))) {
          return error = fail(headerRule, 'headerLength');
        }
        if (byte & 0x80) continue;
        if (headerLength === 0) return error = fail(${JSON.stringify(parse)}, 'record');
        if (headerLength > declaredBytes - consumed) return error = fail(sizeRule, 'headerLength');
        buffer = new Uint8Array(headerLength);
        stage = 'header';
      }
      const count = Math.min(buffer.length - offset, chunk.length - at);
      buffer.set(chunk.subarray(at, at + count), offset);
      at += count;
      consumed += count;
      offset += count;
      if (offset !== buffer.length) continue;

      if (stage === 'header') {
        try { record = parseHeader(buffer); }
        catch { return error = fail(${JSON.stringify(parse)}, 'header'); }
        if (record == null || typeof record !== 'object') return error = fail(${JSON.stringify(parse)}, 'header');
        error = ${validatorName(message.name)}(record, validation);
        if (error) return error;
        const { rank, key, rule } = keyOf(record);
        if ((lastRank < 0 && rank !== 0) || (lastRank >= 0 && (rank === 0 || rank < lastRank))) {
          return error = fail(orderRule, 'record');
        }
        if (rank === lastRank) {
          const comparison = cmpKeys(lastKey, key, validation);
          if (comparison === 0) return error = fail(${JSON.stringify(unique)}, 'record');
          if (comparison > 0) return error = fail(rule, 'record');
        }
        if (rank === ${rank(orderDomain.first)} || rank === ${rank(orderDomain.second)}) {
          const token = keyString(key, validation);
          if (rank === ${rank(orderDomain.first)}) savedOrders.add(token);
          else if (savedOrders.has(token)) return error = fail(${JSON.stringify(orderDomain.rule)}, 'order');
        } else if (rank > ${rank(orderDomain.second)}) {
          savedOrders.clear();
        }
        lastRank = rank;
        lastKey = key;
        const length = Number(record.${accessor(payload.length)} ?? 0n);
        if (!Number.isSafeInteger(length) || length < 0 || length > declaredBytes - consumed) {
          return error = fail(sizeRule, 'payloadLength');
        }
        offset = 0;
        buffer = length === 0 ? EMPTY : new Uint8Array(length);
        stage = 'payload';
        if (length > 0) continue;
      }
      error = completeRecord();
      if (error) return error;
    }
    if (hasExtraBytes) {
      buffer = EMPTY;
      return error = stage === 'prefix' && prefixBytes === 0 && lastRank >= 0
        ? fail(${JSON.stringify(trailing)}, 'receivedBytes') : fail(sizeRule, 'receivedBytes');
    }
    return null;
  }

  function finish(): ValidationError | null {
    if (error || finished) return error;
    if (stage !== 'prefix' || prefixBytes !== 0) {
      buffer = EMPTY;
      return error = fail(${JSON.stringify(incomplete)}, 'record');
    }
    if (received !== declaredBytes) return error = fail(sizeRule, 'receivedBytes');
    if (lastRank < 0) return error = fail(orderRule, 'root');
    if (((crc ^ 0xffffffff) >>> 0) !== expectedCrc32c) return error = fail(${JSON.stringify(crcRule)}, 'crc32c');
    finished = true;
    return null;
  }
  return { push, finish };
}`;
}
