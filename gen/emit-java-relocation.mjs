// Lower the IR's relocation stream plan to a chunk reader and typed attachment checks.
export function emitJavaRelocation(ir, message, { notice, javaPackage, access, javaType, pascal, equality, comparison }) {
  const { branches, order, orderDomain, unique, size, header, payload, crc, incomplete, trailing, parse } = message.stream;
  const q = JSON.stringify;
  const rank = (field) => branches.findIndex((branch) => branch.field === field);
  const type = javaType(message.name);
  const attachmentType = payload.attachments.length === 1 ? javaType(payload.attachments[0].type) : 'MessageLite';
  const attachmentCases = payload.attachments.map(({ type, rule, path, matches, record, metadata, metadataBound }) => {
    const branch = access(message, path, 'header');
    const checks = matches.map(([left, right]) => {
      const a = access(message, `${record}.${left}`, 'header');
      const b = access(ir.messages.get(type), right, 'parsed');
      return `!(${equality(a.field, a.value, b.value)})`;
    });
    return `        if (${branch.present}) {
            ${javaType(type)} parsed;
            try {
                parsed = ${javaType(type)}.parser().parseFrom(bytes, offset, length);
            } catch (InvalidProtocolBufferException invalid) {
                return fail(${q(rule)}, "payload");
            }
            ValidationError error = validate(parsed, context);
            if (error != null) return at(error, "attachment");
            long metadataBytes = knownEncodedSize(${access(ir.messages.get(type), metadata, 'parsed').value});
            if (metadataBytes == 0 || metadataBytes > BOUNDS.${metadataBound}) {
                return fail(${q(rule)}, "metadataEncodedBytes");
            }
            if (${checks.join('\n                || ')}) {
                return fail(${q(rule)}, "source");
            }
            attachment = parsed;
        }`;
  });
  const record = message.oneofs.find((oneof) => branches.every(({ field }) => oneof.members.includes(field)));
  if (!record) throw new Error('Java relocation branches require a common oneof');
  const rankCases = branches.map(({ field }, i) => `            case ${field.toUpperCase()} -> ${i};`);
  const key = (base, branch) => (branch.keys ?? []).map((k) => access(message, `${branch.field}.${k}`, base));
  const compareCases = branches.map((branch, i) => {
    if (!branch.keys?.length) return '';
    const from = key('previous', branch);
    const to = key('current', branch);
    const parts = from.map(({ field, value }, j) => comparison(field, value, to[j].value));
    return `            case ${i} -> {
                int cmp = ${parts[0]};
${parts.slice(1).map((part) => `                if (cmp == 0) cmp = ${part};\n`).join('')}                if (cmp > 0) return fail(${q(branch.rule ?? order)}, "record");
                if (cmp < 0) return null;
            }`;
  }).filter(Boolean);
  const firstRank = rank(orderDomain.first);
  const secondRank = rank(orderDomain.second);
  const first = key('current', branches[firstRank]);
  const second = key('current', branches[secondRank]);
  if ([first, second].some((parts) => parts.length !== 2 || parts.some(({ field }) => !['uint64', 'fixed64'].includes(field.type)))) {
    throw new Error('Java relocation order-domain storage requires two unsigned 64-bit keys');
  }
  const payloadLength = (base) => {
    const { field, value } = access(message, payload.length, base);
    if (['uint64', 'fixed64'].includes(field.type)) return value;
    if (['uint32', 'fixed32'].includes(field.type)) return `Integer.toUnsignedLong(${value})`;
    throw new Error('Java relocation payload length requires an unsigned field');
  };

  return `${notice}
package ${javaPackage};

import com.google.protobuf.InvalidProtocolBufferException;
${attachmentType === 'MessageLite' ? 'import com.google.protobuf.MessageLite;\n' : ''}import java.util.Arrays;
import java.util.Objects;
import ${ir.package}.ServiceWireV1;

import static ${javaPackage}.ServiceWireValidator.*;

/** Incrementally validates one relocation envelope. Instances are confined to one caller. */
public final class RelocationStreamValidator {
    @FunctionalInterface
    public interface RecordConsumer {
        /** The byte range is read-only and borrowed for this call. Stage effects until finish succeeds. */
        void onRecord(${type} header, byte[] bytes, int offset, int length, ${attachmentType} attachment);
    }

    private enum Stage { PREFIX, HEADER, PAYLOAD }

    private final long declaredBytes;
    private final long expectedCrc32c;
    private final ValidatorContext context;
    private final RecordConsumer consumer;
    private final byte[] headerBytes = new byte[(int) BOUNDS.${header.bound}];
    private byte[] payloadBytes;
    private long[] savedParticipants;
    private long[] savedOrders;
    private int savedCount;
    private Stage stage = Stage.PREFIX;
    private ValidationError error;
    private boolean finished;
    private long received;
    private long consumed;
    private int crcState = -1;
    private int prefixBytes;
    private int headerLength;
    private int headerOffset;
    private int payloadLength;
    private int payloadOffset;
    private int lastRank = -1;
    private ${type} current;
    private ${type} previous;

    public RelocationStreamValidator(long declaredBytes, long expectedCrc32c, ValidatorContext context,
                                     RecordConsumer consumer) {
        this.declaredBytes = declaredBytes;
        this.expectedCrc32c = expectedCrc32c;
        this.context = Objects.requireNonNull(context);
        this.consumer = consumer;
        if (declaredBytes < 0 || declaredBytes > BOUNDS.${size.bound}) {
            error = fail(${q(size.rule)}, "declaredBytes");
        } else if (expectedCrc32c < 0 || expectedCrc32c > 0xffffffffL) {
            error = fail(${q(crc)}, "expectedCrc32c");
        }
    }

    public static ValidationError validateRecordPayload(${type} header, byte[] bytes, int offset,
                                                        int length, ValidatorContext context, RecordConsumer consumer) {
        Objects.checkFromIndexSize(offset, length, bytes.length);
        ValidationError error = validate(header, context);
        if (error != null) return error;
        if (length != ${payloadLength('header')}) return fail(${q(payload.rule)}, "payloadLength");
        return parseAttachment(header, bytes, offset, length, context, consumer);
    }

    private static ValidationError parseAttachment(${type} header, byte[] bytes, int offset, int length,
                                                   ValidatorContext context, RecordConsumer consumer) {
        ${attachmentType} attachment = null;
${attachmentCases.join('\n')}
        if (consumer != null) consumer.onRecord(header, bytes, offset, length, attachment);
        return null;
    }

    private static int recordRank(${type} record) {
        return switch (record.get${pascal(record.name)}Case()) {
${rankCases.join('\n')}
            default -> -1;
        };
    }

    private static ValidationError compareRecords(int rank, ${type} previous, ${type} current) {
        switch (rank) {
${compareCases.join('\n')}
            default -> { }
        }
        return fail(${q(unique)}, "record");
    }

    private void saveOrder(long participant, long order) {
        if (savedParticipants == null) {
            savedParticipants = new long[16];
            savedOrders = new long[16];
        } else if (savedCount == savedParticipants.length) {
            int capacity = savedCount * 2;
            savedParticipants = Arrays.copyOf(savedParticipants, capacity);
            savedOrders = Arrays.copyOf(savedOrders, capacity);
        }
        savedParticipants[savedCount] = participant;
        savedOrders[savedCount++] = order;
    }

    private boolean hasSavedOrder(long participant, long order) {
        int low = 0;
        int high = savedCount;
        while (low < high) {
            int mid = (low + high) >>> 1;
            int cmp = Long.compareUnsigned(savedParticipants[mid], participant);
            if (cmp == 0) cmp = Long.compareUnsigned(savedOrders[mid], order);
            if (cmp == 0) return true;
            if (cmp < 0) low = mid + 1;
            else high = mid;
        }
        return false;
    }

    private ValidationError acceptHeader() {
        try {
            current = ${type}.parser().parseFrom(headerBytes, 0, headerLength);
        } catch (InvalidProtocolBufferException invalid) {
            return fail(${q(parse)}, "header");
        }
        ValidationError result = validate(current, context);
        if (result != null) return result;
        int rank = recordRank(current);
        if ((lastRank < 0 && rank != 0) || (lastRank >= 0 && (rank == 0 || rank < lastRank))) {
            return fail(${q(order)}, "record");
        }
        if (rank == lastRank) {
            result = compareRecords(rank, previous, current);
            if (result != null) return result;
        }
        if (rank == ${firstRank}) {
            saveOrder(${first.map(({ value }) => value).join(', ')});
        } else if (rank == ${secondRank} && hasSavedOrder(${second.map(({ value }) => value).join(', ')})) {
            return fail(${q(orderDomain.rule)}, "order");
        } else if (rank > ${secondRank}) {
            savedCount = 0;
        }
        lastRank = rank;
        long length = ${payloadLength('current')};
        if (Long.compareUnsigned(length, declaredBytes - consumed) > 0) return fail(${q(size.rule)}, "payloadLength");
        payloadLength = (int) length;
        stage = Stage.PAYLOAD;
        return null;
    }

    private ValidationError completeRecord(byte[] bytes, int offset) {
        ValidationError result = parseAttachment(current, bytes, offset, payloadLength, context, consumer);
        if (result != null) return result;
        previous = current;
        current = null;
        stage = Stage.PREFIX;
        prefixBytes = 0;
        headerLength = 0;
        headerOffset = 0;
        payloadOffset = 0;
        return null;
    }

    public ValidationError push(byte[] bytes, int offset, int length) {
        Objects.checkFromIndexSize(offset, length, bytes.length);
        if (error != null) return error;
        if (finished) return fail(${q(order)}, "afterFinish");
        int accepted = (int) Math.min(length, declaredBytes - received);
        int end = offset + accepted;
        received += accepted;
        crcState = updateCrc32c(crcState, bytes, offset, accepted);
        while (offset < end) {
            if (stage == Stage.PREFIX) {
                int next = bytes[offset++] & 255;
                ++consumed;
                int part = next & 127;
                int shift = 7 * prefixBytes++;
                long capacity = BOUNDS.${header.bound} - headerLength;
                if (part > (capacity >>> shift) || (prefixBytes == 10 && (next & 128) != 0)) {
                    return error = fail(${q(header.rule)}, "headerLength");
                }
                headerLength += (int) ((long) part << shift);
                if ((next & 128) != 0) continue;
                if (headerLength == 0) return error = fail(${q(parse)}, "record");
                if (headerLength > declaredBytes - consumed) return error = fail(${q(size.rule)}, "headerLength");
                stage = Stage.HEADER;
            }

            if (stage == Stage.HEADER) {
                int count = Math.min(headerLength - headerOffset, end - offset);
                System.arraycopy(bytes, offset, headerBytes, headerOffset, count);
                offset += count;
                consumed += count;
                headerOffset += count;
                if (headerOffset != headerLength) continue;
                error = acceptHeader();
                if (error != null) return error;
            }

            if (payloadOffset == 0 && end - offset >= payloadLength) {
                consumed += payloadLength;
                error = completeRecord(bytes, offset);
                if (error != null) return error;
                offset += payloadLength;
            } else {
                int count = Math.min(payloadLength - payloadOffset, end - offset);
                if (count == 0) continue;
                int needed = payloadOffset + count;
                if (payloadBytes == null) {
                    payloadBytes = new byte[Math.min(payloadLength, Math.max(256, needed))];
                } else if (needed > payloadBytes.length) {
                    int capacity = Math.min(payloadLength, Math.max(payloadBytes.length * 2, needed));
                    payloadBytes = Arrays.copyOf(payloadBytes, capacity);
                }
                System.arraycopy(bytes, offset, payloadBytes, payloadOffset, count);
                offset += count;
                consumed += count;
                payloadOffset = needed;
                if (payloadOffset == payloadLength) {
                    error = completeRecord(payloadBytes, 0);
                    if (error != null) return error;
                }
            }
        }
        if (accepted != length) {
            String rule = stage == Stage.PREFIX && prefixBytes == 0 && lastRank >= 0
                ? ${q(trailing)} : ${q(size.rule)};
            return error = fail(rule, "receivedBytes");
        }
        return null;
    }

    public ValidationError finish() {
        if (error != null || finished) return error;
        if (stage != Stage.PREFIX || prefixBytes != 0) return error = fail(${q(incomplete)}, "record");
        if (received != declaredBytes) return error = fail(${q(size.rule)}, "receivedBytes");
        if (lastRank < 0) return error = fail(${q(order)}, "root");
        if (Integer.toUnsignedLong(~crcState) != expectedCrc32c) return error = fail(${q(crc)}, "crc32c");
        finished = true;
        return null;
    }
}
`;
}
