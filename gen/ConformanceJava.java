package systems.zlink.framework.runtime.internal.service;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.protobuf.ByteString;
import com.google.protobuf.CodedInputStream;
import com.google.protobuf.InvalidProtocolBufferException;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import zlink.framework.channel.v1.ChannelHeaderV1.ChannelHeader;
import zlink.framework.service.v1.ServiceWireV1;
import zlink.framework.service.v1.ServiceWireV1.CreationOperationTerminalV2;
import zlink.framework.service.v1.ServiceWireV1.FrozenRecord;
import zlink.framework.service.v1.ServiceWireV1.JoinRelocationSavedWorkPayload;
import zlink.framework.service.v1.ServiceWireV1.MetadataEntry;
import zlink.framework.service.v1.ServiceWireV1.MetadataFrame;
import zlink.framework.service.v1.ServiceWireV1.RelocationRecordHeader;

import static systems.zlink.framework.runtime.internal.service.ServiceWireValidator.*;

final class ConformanceJava {
    private static final byte[] EMPTY = new byte[0];
    private static String caseId;
    private static int canonicalCount;
    private static int namedRejects;
    private static int parseRejects;
    private static int boundaries;
    private static int checksums;
    private static int runtimeOwned;
    private static int enumRows;
    private static int streamCases;
    private static int streamSplits;

    @FunctionalInterface
    interface Checker {
        ValidationError check(byte[] bytes, int offset, int length, byte[] payload, ValidatorContext context)
            throws InvalidProtocolBufferException;
    }

    record Fixture(Checker checker, DurableFormat format) {}

    private static void require(boolean success, String detail) {
        if (!success) throw new AssertionError(caseId + ": " + detail);
    }

    private static String string(JsonObject row, String key, String fallback) {
        return row.has(key) ? row.get(key).getAsString() : fallback;
    }

    private static JsonArray rows(JsonObject file, String key) {
        return file.has(key) ? file.getAsJsonArray(key) : new JsonArray();
    }

    private static long number(JsonObject row, String key, long fallback) {
        return row.has(key) ? row.get(key).getAsLong() : fallback;
    }

    private static byte[] unhex(JsonElement value) {
        return HexFormat.of().parseHex(value.getAsString());
    }

    private static void checkError(ValidationError actual, String rule, String field) {
        require(Objects.equals(actual == null ? null : actual.rule(), rule), "expected " + rule + ", got " + actual);
        if (field != null) require(actual != null && field.equals(actual.field()), "expected field " + field + ", got " + actual);
    }

    private static ValidatorContext contextFor(JsonObject row, int frameCount, byte[] payload) {
        JsonObject options = row.has("validation") ? row.getAsJsonObject("validation") : new JsonObject();
        JsonObject contexts = options.has("contexts") ? options.getAsJsonObject("contexts") : new JsonObject();
        int operation = NO_CONTEXT;
        if (contexts.has("originalOperationKind")) {
            operation = ServiceWireV1.MeshOperationKind.valueOf(contexts.get("originalOperationKind").getAsString()).getNumber();
        }
        return new ValidatorContext(number(options, "frameCount", frameCount),
            number(options, "payloadBytes", frameCount == 2 ? payload.length : -1),
            options.has("maxPayloadBytes"), number(options, "maxPayloadBytes", 0),
            operation, (int) number(contexts, "terminalResult", NO_CONTEXT));
    }

    static ValidationError checkHeader(RelocationRecordHeader header, byte[] bytes, ValidatorContext context) {
        if (context.frameCount() != 2) return validate(header, context);
        boolean expectsAttachment = header.getSavedWork().getRecord().getBody().hasJoinRelocationSavedWork();
        return RelocationStreamValidator.validateRecordPayload(header, bytes, 0, bytes.length, context,
            (ignored, input, offset, length, attachment) -> {
                if (expectsAttachment) require(attachment != null && attachment.hasRequest(), "missing typed join recovery attachment");
            });
    }

    private record Record(RelocationRecordHeader header, ByteString payload, JoinRelocationSavedWorkPayload attachment) {}

    private static List<Record> expectedRecords(byte[] bytes) throws IOException {
        // Read each fixture's framing independently of the generated chunk reader.
        List<Record> records = new ArrayList<>();
        CodedInputStream input = CodedInputStream.newInstance(bytes);
        while (!input.isAtEnd()) {
            int length = input.readRawVarint32();
            RelocationRecordHeader header = RelocationRecordHeader.parseFrom(input.readRawBytes(length));
            var payload = ByteString.copyFrom(input.readRawBytes(Math.toIntExact(header.getPayloadLength())));
            var attachment = header.getSavedWork().getRecord().getBody().hasJoinRelocationSavedWork()
                ? JoinRelocationSavedWorkPayload.parseFrom(payload) : null;
            records.add(new Record(header, payload, attachment));
        }
        return records;
    }

    private static void checkOrderDomain(List<Record> records) throws IOException {
        RelocationRecordHeader saved = null;
        boolean tested = false;
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        for (Record record : records) {
            RelocationRecordHeader current = record.header();
            if (current.hasSavedWork()) saved = current;
            if (current.hasPendingTimerTick()) {
                require(saved != null, "fixture needs saved work before the timer tick");
                var builder = current.toBuilder();
                builder.getPendingTimerTickBuilder().setParticipantId(saved.getSavedWork().getParticipantId())
                    .setOrder(saved.getSavedWork().getOrder());
                current = builder.build();
                tested = true;
            }
            current.writeDelimitedTo(bytes);
            record.payload().writeTo(bytes);
        }
        require(tested, "missing stream order-domain fixture");
        byte[] input = bytes.toByteArray();
        var reader = new RelocationStreamValidator(input.length, crc32c(input, 0, input.length), ValidatorContext.EMPTY, null);
        checkError(reader.push(input, 0, input.length), "saved-work-order-domain", "order");
    }

    private static ValidationError checkStream(JsonObject row, String rule) throws IOException {
        byte[] bytes = unhex(row.get("streamHex"));
        boolean canonical = rule == null;
        long declaredBytes = row.get(canonical ? "streamLength" : "declaredBytes").getAsLong();
        long crc = row.get(canonical ? "streamCrc32c" : "expectedCrc32c").getAsLong();
        List<Record> expected = canonical ? expectedRecords(bytes) : List.of();
        if (canonical) {
            require(declaredBytes == bytes.length, "stream length");
            require(crc == crc32c(bytes, 0, bytes.length), "stream CRC-32C");
            require(expected.size() == row.get("records").getAsInt(), "stream record count");
            if (row.get("name").getAsString().equals("envelopeStream")) {
                checkOrderDomain(expected);
                var badCrc = new RelocationStreamValidator(declaredBytes, crc ^ 1, ValidatorContext.EMPTY, null);
                checkError(badCrc.push(bytes, 0, bytes.length), null, null);
                checkError(badCrc.finish(), "relocation-stream-crc32c", "crc32c");
            }
        }

        List<Record> actual = new ArrayList<>();
        RelocationStreamValidator.RecordConsumer consumer = canonical ? (header, input, offset, length, attachment) -> {
            if (header.getSavedWork().getRecord().getBody().hasJoinRelocationSavedWork()) {
                require(attachment != null && attachment.hasRequest(), "missing typed join recovery attachment");
            } else {
                require(attachment == null, "unexpected typed attachment");
            }
            actual.add(new Record(header, ByteString.copyFrom(input, offset, length), attachment));
        } : null;
        var reader = new RelocationStreamValidator(declaredBytes, crc, ValidatorContext.EMPTY, consumer);
        ValidationError whole = finishStream(reader, reader.push(bytes, 0, bytes.length), rule, expected, actual);
        for (int split = 0; split <= bytes.length; ++split) {
            actual.clear();
            reader = new RelocationStreamValidator(declaredBytes, crc, ValidatorContext.EMPTY, consumer);
            ValidationError error = reader.push(bytes, 0, split);
            if (error == null) error = reader.push(bytes, split, bytes.length - split);
            var splitError = finishStream(reader, error, rule, expected, actual);
            require(Objects.equals(splitError, whole), "stream rejection field changed at split " + split);
            ++streamSplits;
        }
        actual.clear();
        reader = new RelocationStreamValidator(declaredBytes, crc, ValidatorContext.EMPTY, consumer);
        ValidationError error = null;
        for (int i = 0; i < bytes.length && error == null; ++i) error = reader.push(bytes, i, 1);
        var bytewiseError = finishStream(reader, error, rule, expected, actual);
        require(Objects.equals(bytewiseError, whole), "stream rejection field changed with bytewise input");
        ++streamCases;
        return whole;
    }

    private static ValidationError finishStream(RelocationStreamValidator reader, ValidationError error, String rule,
                                               List<Record> expected, List<Record> actual) {
        if (error == null) error = reader.finish();
        checkError(error, rule, null);
        if (rule == null) require(expected.equals(actual), "stream record contents changed with chunk boundaries");
        return error;
    }

    private static void checkBoundaries(JsonObject file) throws InvalidProtocolBufferException {
        for (JsonElement entry : rows(file, "metadata")) {
            var row = entry.getAsJsonObject();
            caseId = "metadata boundary " + row.get("encodedBytes");
            var metadata = MetadataEntry.newBuilder().setKey(row.get("key").getAsString())
                .setValue(row.get("unit").getAsString().repeat(row.get("repeat").getAsInt())).build();
            // ChannelHeader encodes the actual metadata field tag and framing.
            var channel = ChannelHeader.newBuilder();
            channel.addMetadataBuilder().setKey(metadata.getKey()).setValue(metadata.getValue());
            require(channel.build().getSerializedSize() == row.get("encodedBytes").getAsInt(), "metadata wire size");
            var frame = MetadataFrame.newBuilder().addItems(metadata).build();
            checkError(validate(frame), row.get("error").isJsonNull() ? null : row.get("error").getAsString(), null);
            ++boundaries;
        }
        for (JsonElement entry : rows(file, "wireUtf8")) {
            var row = entry.getAsJsonObject();
            caseId = "wire UTF-8 " + row.get("hex");
            byte[] bytes = unhex(row.get("hex"));
            if (row.get("value").isJsonNull()) {
                try {
                    MetadataEntry.parseFrom(bytes);
                    throw new AssertionError(caseId + ": accepted invalid UTF-8");
                } catch (InvalidProtocolBufferException expected) {
                    // Java protobuf rejects invalid UTF-8 bytes before constructing a string.
                }
            } else {
                var value = MetadataEntry.parseFrom(bytes);
                require(value.getKey().equals(row.get("value").getAsString()), "UTF-8 parser changed bytes");
                checkError(validate(value.toBuilder().setValue("").build()), null, null);
            }
            ++boundaries;
        }

        caseId = "Java UTF-16 and UTF-8 ordering";
        checkError(validate(MetadataEntry.newBuilder().setKey("\uD800").setValue("").build()), "text8", "key");
        var ordered = ServiceWireV1.SortedText8Vector.newBuilder().addItems("\uE000").addItems("\uD800\uDC00").build();
        checkError(validate(ordered), null, null);
        var reversed = ordered.toBuilder().setItems(0, ordered.getItems(1)).setItems(1, ordered.getItems(0)).build();
        checkError(validate(reversed), "sorted-text8-vector-items-order", "items[1]");

        caseId = "indexed nested validation path";
        var frame = MetadataFrame.newBuilder().addItems(MetadataEntry.newBuilder().setKey("ok").setValue(""))
            .addItems(MetadataEntry.newBuilder().setKey("missing-value")).build();
        checkError(validate(frame), "required", "items[1].value");
    }

    private static void checkEncodedSize(JsonObject file) throws IOException {
        int limit = Math.toIntExact(BOUNDS.creationTerminalEnvelopeBytes);
        for (JsonElement entry : rows(file, "canonical")) {
            var row = entry.getAsJsonObject();
            if (!row.get("name").getAsString().equals("creationTerminalWithInlinePayload")) continue;
            caseId = "creation terminal encoded-size boundary";
            var message = CreationOperationTerminalV2.parseFrom(unhex(row.getAsJsonArray("framesHex").get(0))).toBuilder();
            byte[] bytes = new byte[limit];
            int overhead = message.setPayload(ByteString.copyFrom(bytes)).build().getSerializedSize() - limit;
            var exact = message.setPayload(ByteString.copyFrom(bytes, 0, limit - overhead)).build();
            require(exact.getSerializedSize() == limit, "fixture does not reach encoded-size boundary");
            checkError(validate(exact), null, null);
            var tooLarge = message.setPayload(ByteString.copyFrom(bytes, 0, limit - overhead + 1)).build();
            checkError(validate(tooLarge), "creation-operation-terminal-v2-encoded-size", "encodedBytes");

            ByteArrayOutputStream output = new ByteArrayOutputStream();
            exact.writeTo(output);
            var coded = com.google.protobuf.CodedOutputStream.newInstance(output);
            coded.writeBytes(999, ByteString.copyFromUtf8("x"));
            coded.flush();
            var withUnknown = CreationOperationTerminalV2.parseFrom(output.toByteArray());
            require(withUnknown.getSerializedSize() > limit, "unknown field should be retained by Java protobuf");
            checkError(validate(withUnknown), null, null);
            return;
        }
        require(false, "missing encoded-size fixture");
    }

    private static void checkChecksum(JsonObject row) throws IOException {
        byte[] input = unhex(row.get("inputHex"));
        long actual = crc32c(input, 0, input.length);
        require(actual == row.get("crc32c").getAsLong(), "checksum vector mismatch");
        long expected = row.get("expectedCrc32c").getAsLong();
        if (row.has("rule")) {
            String rule = row.get("rule").getAsString();
            require(RUNTIME_RULES.stream().anyMatch(entry -> entry.name().equals(rule)), "unknown runtime checksum rule");
            require(actual != expected, "runtime checksum reject matched");
        } else {
            require(actual == expected, "canonical checksum differs");
            JsonArray records = row.getAsJsonArray("frozenRecordHex");
            require(records.size() == row.get("boundaryRecordCount").getAsInt(), "boundary record count");
            var concatenated = new ByteArrayOutputStream();
            for (JsonElement entry : records) {
                byte[] bytes = unhex(entry);
                checkError(validate(FrozenRecord.parseFrom(bytes)), null, null);
                concatenated.write(bytes);
            }
            require(Arrays.equals(concatenated.toByteArray(), input), "checksum input differs from ordered records");
        }
        ++checksums;
    }

    private static void checkCase(JsonObject row, boolean canonical) throws IOException {
        String rule = string(row, "rule", null);
        String layer = string(row, "layer", "");
        if (row.has("inputHex")) {
            checkChecksum(row);
            return;
        }
        if (row.has("enum")) {
            require(row.get("enum").getAsString().equals("FrameworkErrorCode"), "unknown enum table");
            for (JsonElement entry : rows(row, "values")) {
                var value = entry.getAsJsonObject();
                int code = ServiceWireV1.FrameworkErrorCode.valueOf(value.get("protoName").getAsString()).getNumber();
                int publicValue = value.get("publicValue").getAsInt();
                require(code == value.get("number").getAsInt(), "wrong wire enum value");
                require(code - 1 == publicValue && publicValue == value.get("legacyWireValue").getAsInt(), "wrong public enum value");
                ++enumRows;
            }
            return;
        }
        if (canonical && row.has("value")) {
            ++runtimeOwned;
            return;
        }

        ValidationError error;
        if (row.has("streamHex")) {
            error = checkStream(row, rule);
        } else {
            Fixture fixture = ConformanceJavaMessages.FIXTURES.get(row.get("message").getAsString());
            require(fixture != null, "missing typed entry point");
            if (row.has("framesHex")) {
                JsonArray frames = row.getAsJsonArray("framesHex");
                require(frames.size() == 1 || frames.size() == 2, "unexpected frame count");
                byte[] bytes = unhex(frames.get(0));
                byte[] payload = frames.size() == 2 ? unhex(frames.get(1)) : EMPTY;
                try {
                    error = fixture.checker().check(bytes, 0, bytes.length, payload, contextFor(row, frames.size(), payload));
                    require(!layer.equals("parse"), "protobuf parser accepted a parse reject");
                } catch (InvalidProtocolBufferException invalid) {
                    require(layer.equals("parse") && rule == null, "unexpected protobuf parse failure: " + invalid);
                    ++parseRejects;
                    return;
                }
            } else {
                require(fixture.format() != null, "missing durable format");
                byte[] bytes = unhex(row.get("hex"));
                error = openDurable(fixture.format(), bytes, 0, bytes.length);
                if (!layer.equals("durable-envelope")) {
                    require(canonical && error == null, "canonical envelope rejected: " + error);
                    int bodyLength = bytes.length - DURABLE_OVERHEAD;
                    error = fixture.checker().check(bytes, DURABLE_BODY_OFFSET, bodyLength, EMPTY, contextFor(row, 1, EMPTY));
                    byte[] sealed = new byte[bytes.length + 2];
                    checkError(sealDurable(fixture.format(), bytes, DURABLE_BODY_OFFSET, bodyLength, sealed, 1), null, null);
                    require(Arrays.equals(bytes, 0, bytes.length, sealed, 1, sealed.length - 1), "durable seal changed bytes");
                    checkError(openDurable(fixture.format(), sealed, 1, bytes.length), null, null);
                }
            }
        }
        require(canonical || rule != null, "missing expected validator rule");
        checkError(error, rule, layer.equals("durable-envelope") ? row.get("field").getAsString() : null);
        if (canonical) ++canonicalCount;
        else {
            ++namedRejects;
            var result = new JsonArray();
            result.add(caseId);
            result.add(error.rule());
            result.add(error.field());
            System.out.println("rule " + result);
        }
    }

    private static void checkFile(Path path) throws IOException {
        JsonObject file;
        try (var input = Files.newBufferedReader(path)) {
            file = JsonParser.parseReader(input).getAsJsonObject();
        }
        String name = path.getFileName().toString();
        caseId = name;
        if (file.has("metadata")) {
            checkBoundaries(file);
        } else if (file.has("cases")) {
            for (JsonElement entry : rows(file, "cases")) {
                var row = entry.getAsJsonObject();
                require(row.has("aggregate") && row.has("name") && row.has("expect"), "bad runtime storage fixture");
                ++runtimeOwned;
            }
        } else {
            for (String key : List.of("canonical", "reject")) {
                for (JsonElement entry : rows(file, key)) {
                    var row = entry.getAsJsonObject();
                    caseId = name.substring(0, name.length() - ".json".length()) + "/" + row.get("name").getAsString();
                    checkCase(row, key.equals("canonical"));
                }
            }
            if (name.equals("creation-operation-terminal-v2.json")) checkEncodedSize(file);
            if (file.has("passthrough")) {
                for (JsonElement value : file.getAsJsonObject("passthrough").asMap().values()) {
                    require(value.isJsonArray() || value.isJsonObject(), "bad runtime passthrough");
                    runtimeOwned += value.isJsonArray() ? value.getAsJsonArray().size() : 1;
                }
            }
        }
    }

    public static void main(String[] args) throws IOException {
        JsonArray terminalCases;
        try (var reader = Files.newBufferedReader(Path.of(args[1]))) {
            terminalCases = JsonParser.parseReader(reader).getAsJsonArray();
        }
        for (var entry : terminalCases) {
            var row = entry.getAsJsonObject();
            caseId = row.get("id").getAsString();
            var code = row.get("failure");
            Integer failure = code.isJsonNull() ? null : code.getAsInt();
            require(validTerminalFailure(row.get("terminal").getAsInt(), failure) == row.get("valid").getAsBoolean(),
                "standalone terminal/failure predicate");
        }
        System.out.printf("%d standalone terminal/failure cases matched%n", terminalCases.size());
        List<Path> paths;
        try (var listing = Files.list(Path.of(args[0]))) {
            paths = listing.filter(path -> path.getFileName().toString().endsWith("-v2.json")).sorted().toList();
        }
        for (Path path : paths) checkFile(path);
        caseId = "fixture inventory";
        System.out.printf("counts %d %d %d%n", canonicalCount, namedRejects, parseRejects);
        require(RUNTIME_RULES.size() == ConformanceJavaMessages.EXPECTED_RUNTIME_RULE_COUNT, "runtime rule count");
        System.out.printf("Java validator: %d canonical passed; %d named rejects matched; %d parse rejects%n",
            canonicalCount, namedRejects, parseRejects);
        System.out.printf("%d golden files; %d metadata/UTF-8 boundaries; %d runtime checksum vectors; "
            + "%d enum rows; %d runtime-owned fixture entries inventoried%n",
            paths.size(), boundaries, checksums, enumRows, runtimeOwned);
        System.out.printf("Relocation: %d streams (whole and bytewise), %d split points, and duplicate order-domain coverage%n",
            streamCases, streamSplits);
    }
}
