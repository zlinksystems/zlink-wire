using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Google.Protobuf;
using Zlink.Framework.Runtime.Protocol.ServiceWire;
using Channel = Zlink.Framework.Runtime.Protocol.ChannelHeaderV1;
using Pb = Zlink.Framework.Runtime.Protocol.ServiceWireV1;
using static Zlink.Framework.Runtime.Protocol.ServiceWire.ServiceWireValidator;

internal static partial class Conformance
{
    private record struct MessageResult(bool Parsed, ValidationError? Error);
    private delegate MessageResult MessageCheck(ReadOnlySpan<byte> bytes, ReadOnlySpan<byte> payload, ValidatorContext context);
    private sealed record Fixture(MessageCheck Check, DurableFormat? Durable);

    private static int _canonical, _named, _parseRejects, _boundaries, _checksums, _enumRows, _runtimeOwned;
    private static int _streamCases, _streamReads;
    private static string _caseId = "";

    private static void Require(bool condition, string detail)
    {
        if (!condition) throw new InvalidOperationException($"{_caseId}: {detail}");
    }

    private static string? Text(JsonElement row, string key) =>
        row.TryGetProperty(key, out var value) ? value.GetString() : null;
    private static byte[] Unhex(JsonElement value) => Convert.FromHexString(value.GetString()!);
    private static void CheckError(ValidationError? error, string? rule, string? field = null)
    {
        Require(error?.Rule == rule, $"expected rule {rule ?? "none"}, got {error}");
        if (field is not null) Require(error?.Field == field, $"expected field {field}, got {error?.Field}");
    }

    private static ValidatorContext ContextFor(JsonElement row, int frames, int payloadLength)
    {
        var context = new ValidatorContext { FrameCount = frames, PayloadBytes = frames == 2 ? payloadLength : null };
        if (!row.TryGetProperty("validation", out var options)) return context;
        if (options.TryGetProperty("frameCount", out var count)) context = context with { FrameCount = count.GetInt64() };
        if (options.TryGetProperty("payloadBytes", out var length)) context = context with { PayloadBytes = length.GetInt64() };
        if (options.TryGetProperty("maxPayloadBytes", out var limit)) context = context with { MaxPayloadBytes = limit.GetInt64() };
        if (options.TryGetProperty("contexts", out var values))
        {
            if (Text(values, "originalOperationKind") is { } kind)
                context = context with { OriginalOperationKind = OperationKind(kind) };
            if (values.TryGetProperty("terminalResult", out var result))
                context = context with { TerminalResult = result.GetInt32() };
        }
        return context;
    }

    private static MessageResult CheckMessage<T>(MessageParser<T> parser, Func<T, ValidatorContext, ValidationError?> validate,
        ReadOnlySpan<byte> bytes, ReadOnlySpan<byte> payload, ValidatorContext context) where T : IMessage<T>
    {
        T message;
        try { message = parser.ParseFrom(bytes); }
        catch (InvalidProtocolBufferException) { return new(false, null); }
        if (message is Pb.RelocationRecordHeader header && context.FrameCount == 2)
        {
            var error = ValidateRelocationRecordPayload(header, payload, out var attachment, context);
            if (error is null) CheckAttachment(header, attachment);
            return new(true, error);
        }
        return new(true, validate(message, context));
    }

    private static void CheckAttachment(Pb.RelocationRecordHeader header, RelocationAttachment attachment)
    {
        if (header.SavedWork?.Record?.Body?.JoinRelocationSavedWork is not null)
            Require(attachment.JoinRelocationSavedWorkPayload?.Request is not null, "expected typed join recovery attachment");
        else
            Require(attachment.JoinRelocationSavedWorkPayload is null, "unexpected typed attachment");
    }

    private sealed record StreamRecord(Pb.RelocationRecordHeader Header, byte[] Payload);

    private static List<StreamRecord> ExpectedRecords(ReadOnlySpan<byte> input)
    {
        // Read fixture framing independently of the stream validator.
        var result = new List<StreamRecord>();
        while (!input.IsEmpty)
        {
            int length = 0, shift = 0;
            byte part;
            do
            {
                Require(!input.IsEmpty && shift < 28, "invalid canonical header prefix");
                part = input[0];
                input = input[1..];
                length |= (part & 127) << shift;
                shift += 7;
            } while ((part & 128) != 0);

            Require(length <= input.Length, "truncated canonical header");
            var header = Pb.RelocationRecordHeader.Parser.ParseFrom(input[..length]);
            input = input[length..];
            Require(header.PayloadLength <= (ulong)input.Length, "truncated canonical payload");
            result.Add(new(header, input[..(int)header.PayloadLength].ToArray()));
            input = input[(int)header.PayloadLength..];
        }
        return result;
    }

    private static byte[] EncodeRecords(IEnumerable<StreamRecord> records)
    {
        using var stream = new MemoryStream();
        using (var output = new CodedOutputStream(stream, leaveOpen: true))
        {
            foreach (var record in records)
            {
                output.WriteMessage(record.Header); // WriteMessage emits a length prefix.
                output.Flush();
                stream.Write(record.Payload);
            }
        }
        return stream.ToArray();
    }

    private static void CheckStreamOrderDomain(IReadOnlyList<StreamRecord> records)
    {
        var saved = records.First(record => record.Header.SavedWork is not null).Header.SavedWork;
        var withDuplicate = records.ToArray();
        var index = Array.FindIndex(withDuplicate, record => record.Header.PendingTimerTick is not null);
        Require(index >= 0, "fixture needs a pending timer tick");
        var header = withDuplicate[index].Header.Clone();
        header.PendingTimerTick.ParticipantId = saved.ParticipantId;
        header.PendingTimerTick.Order = saved.Order;
        withDuplicate[index] = withDuplicate[index] with { Header = header };
        var bytes = EncodeRecords(withDuplicate);
        using var reader = new RelocationStreamValidator((ulong)bytes.Length, Crc32C(bytes));
        CheckError(reader.Push(bytes), "saved-work-order-domain", "order");
    }

    private static ValidationError? CheckStream(JsonElement row, string? rule)
    {
        var bytes = Unhex(row.GetProperty("streamHex"));
        var canonical = rule is null;
        var declared = row.GetProperty(canonical ? "streamLength" : "declaredBytes").GetUInt64();
        var crc = row.GetProperty(canonical ? "streamCrc32c" : "expectedCrc32c").GetUInt64();
        List<StreamRecord>? expected = null;
        if (canonical)
        {
            Require(declared == (ulong)bytes.Length && crc == Crc32C(bytes), "stream length or CRC changed");
            expected = ExpectedRecords(bytes);
            Require(expected.Count == row.GetProperty("records").GetInt32(), "stream record count");
            if (Text(row, "name") == "envelopeStream") CheckStreamOrderDomain(expected);
        }

        _streamCases++;
        return CheckStreamChunks(bytes, declared, crc, rule, expected);
    }

    private static ValidationError? CheckStreamChunks(byte[] bytes, ulong declared, ulong crc, string? rule,
        IReadOnlyList<StreamRecord>? expected = null)
    {
        var count = 0;
        void OnRecord(Pb.RelocationRecordHeader header, ReadOnlySpan<byte> payload, RelocationAttachment attachment)
        {
            if (expected is null) return;
            Require(count < expected.Count, "unexpected callback");
            var record = expected[count++];
            Require(header.Equals(record.Header) && payload.SequenceEqual(record.Payload), "stream record contents changed");
            CheckAttachment(header, attachment);
        }

        ValidationError? Run(int? split, bool bytewise = false)
        {
            count = 0;
            using var reader = new RelocationStreamValidator(declared, crc, onRecord: OnRecord);
            ValidationError? error = null;
            if (bytewise)
            {
                for (var i = 0; i < bytes.Length && error is null; i++) error = reader.Push(bytes.AsSpan(i, 1));
            }
            else if (split is int cut)
            {
                error = reader.Push(bytes.AsSpan(0, cut)) ?? reader.Push(bytes.AsSpan(cut));
            }
            else
            {
                error = reader.Push(bytes);
            }

            error ??= reader.Finish();
            CheckError(error, rule);
            if (expected is not null) Require(count == expected.Count, "stream reader missed records");
            _streamReads++;
            return error;
        }

        var result = Run(null);
        for (var i = 0; i <= bytes.Length; i++)
            Require(Run(i) == result, $"stream diagnostic changed at cut {i}");
        Require(Run(null, bytewise: true) == result, "stream diagnostic changed with bytewise input");
        return result;
    }

    private static void CheckStreamAttachment(string directory)
    {
        using var envelope = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(directory, "relocation-envelope-v2.json")));
        var stream = envelope.RootElement.GetProperty("canonical").EnumerateArray().Single(row => Text(row, "name") == "envelopeStream");
        var root = ExpectedRecords(Unhex(stream.GetProperty("streamHex")))[0];
        using var join = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(directory, "zljr-v2.json")));
        var frames = join.RootElement.GetProperty("canonical").EnumerateArray()
            .Single(row => Text(row, "name") == "nodeFrozenActorJoinRecovery").GetProperty("framesHex");
        var saved = new StreamRecord(Pb.RelocationRecordHeader.Parser.ParseFrom(Unhex(frames[0])), Unhex(frames[1]));
        StreamRecord[] records = [root, saved];

        _caseId = "stream with typed join recovery attachment";
        var bytes = EncodeRecords(records);
        var crc = Crc32C(bytes);
        CheckStreamChunks(bytes, (ulong)bytes.Length, crc, null, records);

        _caseId = "stream CRC mismatch after valid records and attachment";
        CheckError(CheckStreamChunks(bytes, (ulong)bytes.Length, crc ^ 1, "relocation-stream-crc32c", records),
            "relocation-stream-crc32c", "crc32c");

        _caseId = "stream attachment source mismatch";
        var attachment = Pb.JoinRelocationSavedWorkPayload.Parser.ParseFrom(saved.Payload);
        attachment.Metadata.ActorNodeGeneration ^= 1;
        var payload = attachment.ToByteArray();
        var header = saved.Header.Clone();
        header.PayloadLength = (ulong)payload.Length;
        bytes = EncodeRecords([root, new(header, payload)]);
        CheckError(CheckStreamChunks(bytes, (ulong)bytes.Length, Crc32C(bytes), "join-relocation-attachment"),
            "join-relocation-attachment", "source");
    }

    private static void CheckBoundaries(JsonElement file)
    {
        foreach (var row in file.GetProperty("metadata").EnumerateArray())
        {
            _caseId = "metadata boundary " + row.GetProperty("encodedBytes");
            var value = string.Concat(Enumerable.Repeat(Text(row, "unit"), row.GetProperty("repeat").GetInt32()));
            var key = Text(row, "key")!;
            var channel = new Channel.ChannelHeader { Metadata = { new Channel.MetadataEntry { Key = key, Value = value } } };
            Require(channel.CalculateSize() == row.GetProperty("encodedBytes").GetInt32(), "metadata wire size");
            var frame = new Pb.MetadataFrame { Items = { new Pb.MetadataEntry { Key = key, Value = value } } };
            CheckError(Validate(frame), Text(row, "error"));
            _boundaries++;
        }
        foreach (var row in file.GetProperty("wireUtf8").EnumerateArray())
        {
            _caseId = "wire UTF-8 " + row.GetProperty("hex");
            var bytes = Unhex(row.GetProperty("hex"));
            var value = Text(row, "value");
            Pb.MetadataEntry? entry = null;
            try { entry = Pb.MetadataEntry.Parser.ParseFrom(bytes); }
            catch (InvalidProtocolBufferException) { }
            Require((entry is null) == (value is null), "strict UTF-8 parse result");
            if (entry is not null)
            {
                Require(entry.Key == value, "UTF-8 parser changed bytes");
                entry.Value = "";
                CheckError(Validate(entry), null);
            }
            _boundaries++;
        }

        _caseId = "typed UTF-16 and indexed paths";
        CheckError(Validate(new Pb.MetadataEntry { Key = "\ud800", Value = "" }), "text8", "key");
        var frameWithInvalidValue = new Pb.MetadataFrame
        {
            Items = { new Pb.MetadataEntry { Key = "ok", Value = "" }, new Pb.MetadataEntry { Key = "missing-value" } },
        };
        CheckError(Validate(frameWithInvalidValue), "required", "items[1].value");

        _caseId = "UTF-8 order across the supplementary-plane boundary";
        var texts = new Pb.SortedText8Vector { Items = { "\ue000", "\U00010000" } };
        CheckError(Validate(texts), null);
        (texts.Items[0], texts.Items[1]) = (texts.Items[1], texts.Items[0]);
        Require(Validate(texts)?.Field == "items[1]", "UTF-8 vector order must use Unicode scalar values");
    }

    private static void CheckEncodedSize(JsonElement file)
    {
        _caseId = "creation terminal encoded-size boundary";
        var row = file.GetProperty("canonical").EnumerateArray().Single(c => Text(c, "name") == "creationTerminalWithInlinePayload");
        var message = Pb.CreationOperationTerminalV2.Parser.ParseFrom(Unhex(row.GetProperty("framesHex")[0]));
        var limit = BOUNDS.creationTerminalEnvelopeBytes;
        var buffer = new byte[limit];
        message.Payload = ByteString.CopyFrom(buffer);
        var length = limit - (message.CalculateSize() - limit);
        message.Payload = ByteString.CopyFrom(buffer, 0, length);
        Require(message.CalculateSize() == limit, "fixture does not reach encoded-size boundary");
        CheckError(Validate(message), null);
        message.Payload = ByteString.CopyFrom(buffer, 0, length + 1);
        CheckError(Validate(message), "creation-operation-terminal-v2-encoded-size", "encodedBytes");
        message.Payload = ByteString.CopyFrom(buffer, 0, length);
        using var serialized = new MemoryStream();
        using (var output = new CodedOutputStream(serialized, leaveOpen: true))
        {
            message.WriteTo(output);
            output.WriteTag(999, WireFormat.WireType.LengthDelimited);
            output.WriteBytes(ByteString.CopyFromUtf8("x"));
        }
        var withUnknown = Pb.CreationOperationTerminalV2.Parser.ParseFrom(serialized.ToArray());
        Require(withUnknown.CalculateSize() > limit, "expected parser to preserve unknown field");
        CheckError(Validate(withUnknown), null);

        // Warm up the generated paths before measuring steady-state allocations.
        var metadata = new Pb.MetadataFrame { Items = { new Pb.MetadataEntry { Key = "ok", Value = "value" } } };
        for (var i = 0; i < 10000; i++)
        {
            CheckError(Validate(withUnknown), null);
            CheckError(Validate(metadata), null);
        }
        var start = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 1000; i++)
        {
            if (Validate(withUnknown) is not null || Validate(metadata) is not null)
                throw new InvalidOperationException("allocation probe rejected valid input");
        }
        var allocated = GC.GetAllocatedBytesForCurrentThread() - start;
        Require(allocated == 0, $"successful typed validation allocated {allocated} bytes");
        Console.WriteLine("Allocation probe: 0 bytes for 2,000 successful typed validations");
    }

    private static void CheckChecksum(JsonElement row)
    {
        var bytes = Unhex(row.GetProperty("inputHex"));
        var actual = Crc32C(bytes);
        Require(actual == row.GetProperty("crc32c").GetUInt32(), "checksum vector mismatch");
        var expected = row.GetProperty("expectedCrc32c").GetUInt32();
        if (Text(row, "rule") is { } rule)
        {
            var known = false;
            foreach (var entry in RUNTIME_RULES) known |= entry.Name == rule;
            Require(known && actual != expected, "runtime checksum reject matched or unknown rule");
        }
        else
        {
            Require(actual == expected, "canonical checksum differs");
            var records = row.GetProperty("frozenRecordHex");
            Require(records.GetArrayLength() == row.GetProperty("boundaryRecordCount").GetInt32(), "boundary record count");
            using var concatenated = new MemoryStream();
            foreach (var entry in records.EnumerateArray())
            {
                var record = Unhex(entry);
                CheckError(Validate(Pb.FrozenRecord.Parser.ParseFrom(record)), null);
                concatenated.Write(record);
            }
            Require(bytes.AsSpan().SequenceEqual(concatenated.ToArray()), "checksum input differs from ordered records");
        }
        _checksums++;
    }

    private static void CheckCase(JsonElement row, bool canonical)
    {
        var rule = Text(row, "rule");
        var layer = Text(row, "layer");
        if (row.TryGetProperty("inputHex", out _))
        {
            CheckChecksum(row);
            return;
        }
        if (Text(row, "enum") is { } enumName)
        {
            Require(enumName == "FrameworkErrorCode", "unknown enum table");
            var descriptor = Pb.ServiceWireV1Reflection.Descriptor.EnumTypes.Single(e => e.Name == enumName);
            foreach (var value in row.GetProperty("values").EnumerateArray())
            {
                var code = descriptor.FindValueByName(Text(value, "protoName")!).Number;
                Require(code == value.GetProperty("number").GetInt32() && code - 1 == value.GetProperty("publicValue").GetInt32()
                    && value.GetProperty("publicValue").GetInt32() == value.GetProperty("legacyWireValue").GetInt32(), "wrong enum value");
                _enumRows++;
            }
            return;
        }
        if (canonical && row.TryGetProperty("value", out _))
        {
            _runtimeOwned++;
            return;
        }

        ValidationError? error;
        if (row.TryGetProperty("streamHex", out _))
        {
            error = CheckStream(row, rule);
        }
        else
        {
            var fixture = Messages[Text(row, "message")!];
            if (row.TryGetProperty("framesHex", out var frames))
            {
                var frameCount = frames.GetArrayLength();
                Require(frameCount is 1 or 2, "unexpected frame count");
                var bytes = Unhex(frames[0]);
                var payload = frameCount == 2 ? Unhex(frames[1]) : [];
                var result = fixture.Check(bytes, payload, ContextFor(row, frameCount, payload.Length));
                if (layer == "parse")
                {
                    Require(!result.Parsed && rule is null, "parse reject was accepted or named as validator reject");
                    _parseRejects++;
                    return;
                }
                Require(result.Parsed, "protobuf parse failed before validation");
                error = result.Error;
            }
            else
            {
                var format = fixture.Durable ?? throw new InvalidOperationException("missing durable format");
                var envelope = Unhex(row.GetProperty("hex"));
                error = OpenDurable(format, envelope, out var body);
                if (layer == "durable-envelope")
                {
                    Require(error is not null, "durable reject opened");
                }
                else
                {
                    Require(canonical && error is null, "canonical envelope rejected");
                    var result = fixture.Check(body, default, ContextFor(row, 1, 0));
                    Require(result.Parsed, "durable body failed to parse");
                    error = result.Error;
                    var output = new byte[envelope.Length];
                    CheckError(SealDurable(format, body, output, out var written), null);
                    Require(written == output.Length && envelope.AsSpan().SequenceEqual(output), "durable seal changed bytes");
                    envelope.CopyTo(output, 0);
                    CheckError(SealDurable(format, output.AsSpan(11, body.Length), output, out written), null);
                    Require(written == output.Length && envelope.AsSpan().SequenceEqual(output), "overlapping durable seal changed bytes");
                }
            }
        }

        if (!canonical) Require(rule is not null, "missing expected validator rule");
        CheckError(error, rule, layer == "durable-envelope" ? Text(row, "field") : null);
        if (canonical) _canonical++;
        else
        {
            _named++;
            var reject = error!.Value;
            Console.WriteLine("rule " + JsonSerializer.Serialize(new[] { _caseId, reject.Rule, reject.Field }));
        }
    }

    private static void CheckFile(string path)
    {
        using var document = JsonDocument.Parse(File.ReadAllBytes(path));
        var file = document.RootElement;
        _caseId = Path.GetFileName(path);
        if (file.TryGetProperty("metadata", out _))
        {
            CheckBoundaries(file);
            return;
        }
        if (file.TryGetProperty("cases", out var cases))
        {
            foreach (var row in cases.EnumerateArray())
            {
                Require(row.TryGetProperty("aggregate", out _) && row.TryGetProperty("name", out _)
                    && row.TryGetProperty("expect", out _), "bad runtime storage fixture");
                _runtimeOwned++;
            }
            return;
        }
        foreach (var kind in new[] { "canonical", "reject" })
        {
            if (!file.TryGetProperty(kind, out var rows)) continue;
            foreach (var row in rows.EnumerateArray())
            {
                _caseId = Path.GetFileNameWithoutExtension(path) + '/' + Text(row, "name");
                CheckCase(row, kind == "canonical");
            }
        }
        if (Path.GetFileName(path) == "creation-operation-terminal-v2.json") CheckEncodedSize(file);
        if (!file.TryGetProperty("passthrough", out var passthrough)) return;
        foreach (var item in passthrough.EnumerateObject())
        {
            Require(item.Value.ValueKind is JsonValueKind.Array or JsonValueKind.Object, $"bad runtime passthrough {item.Name}");
            _runtimeOwned += item.Value.ValueKind == JsonValueKind.Array ? item.Value.GetArrayLength() : 1;
        }
    }

    public static int Main(string[] args)
    {
        try
        {
            var directory = args[0];
            using var terminalCases = JsonDocument.Parse(File.ReadAllText(args[1]));
            foreach (var row in terminalCases.RootElement.EnumerateArray())
            {
                _caseId = Text(row, "id")!;
                var code = row.GetProperty("failure");
                int? failure = code.ValueKind == JsonValueKind.Null ? null : code.GetInt32();
                Require(ValidTerminalFailure(row.GetProperty("terminal").GetInt32(), failure) == row.GetProperty("valid").GetBoolean(),
                    "standalone terminal/failure predicate");
            }
            Console.WriteLine($"{terminalCases.RootElement.GetArrayLength()} standalone terminal/failure cases matched");
            var paths = Directory.GetFiles(directory, "*-v2.json");
            Array.Sort(paths, StringComparer.Ordinal);
            foreach (var path in paths) CheckFile(path);
            var goldenStreamReads = _streamReads;
            CheckStreamAttachment(directory);
            _caseId = "fixture inventory";
            Console.WriteLine($"counts {_canonical} {_named} {_parseRejects}");
            Require(RUNTIME_RULES.Length == ExpectedRuntimeRuleCount, "runtime rule count");
            Console.WriteLine($"C# validator: {_canonical} canonical passed; {_named} named rejects matched; {_parseRejects} parse rejects");
            Console.WriteLine($"{paths.Length} golden files; {_boundaries} metadata/UTF-8 boundaries; {_checksums} runtime checksum vectors; "
                + $"{_enumRows} enum rows; {_runtimeOwned} runtime-owned fixture entries inventoried");
            Console.WriteLine($"{_streamCases} golden relocation stream cases in {goldenStreamReads} runs (whole, every cut, and bytewise)");
            Console.WriteLine($"{_streamReads - goldenStreamReads} additional split runs for typed attachment, CRC and source mismatch");
            return 0;
        }
        catch (Exception error)
        {
            Console.Error.WriteLine($"Case {_caseId}: {error}");
            return 1;
        }
    }
}
