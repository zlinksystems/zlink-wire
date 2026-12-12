#include "service_wire_validator.generated.hpp"
#include "channel-header-v1.pb.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <type_traits>

namespace fs = std::filesystem;
namespace wire = zlink::framework::runtime::protocol::service_wire;
using Json = nlohmann::json;
using wire::ByteView;
using wire::ValidationResult;

namespace {
struct Counts {
    unsigned canonical = 0;
    unsigned named_rejects = 0;
    unsigned parse_rejects = 0;
    unsigned boundaries = 0;
    unsigned runtime_checks = 0;
    unsigned runtime_owned = 0;
    unsigned enum_rows = 0;
};

std::string case_id;

void require(bool success, std::string_view detail) {
    if (!success) throw std::runtime_error(case_id + ": " + std::string(detail));
}

std::string unhex(const std::string& hex) {
    require(hex.size() % 2 == 0, "odd hex length");
    std::string result(hex.size() / 2, '\0');
    for (std::size_t i = 0; i < result.size(); ++i) {
        unsigned byte = 0;
        const char* from = hex.data() + 2 * i;
        auto [end, error] = std::from_chars(from, from + 2, byte, 16);
        require(error == std::errc{} && end == from + 2, "invalid hex byte");
        result[i] = static_cast<char>(byte);
    }
    return result;
}

ByteView view(std::string_view bytes) { return std::as_bytes(std::span(bytes)); }

std::string to_string(ByteView bytes) {
    if (bytes.empty()) return {};
    return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

void check_error(const ValidationResult& result, std::string_view rule, std::optional<std::string_view> field = std::nullopt) {
    if (result) {
        const auto location = result->field.view();
        require(result->rule == rule, "expected " + std::string(rule) + ", got "
            + std::string(result->rule) + " at " + std::string(location));
        if (field) require(location == *field, "expected field " + std::string(*field) + ", got " + std::string(location));
    } else {
        require(rule.empty(), "expected rejection " + std::string(rule));
    }
}

wire::ValidatorContext context_for(const Json& row, std::size_t frame_count, ByteView payload) {
    wire::ValidatorContext context;
    context.frameCount = frame_count;
    if (frame_count == 2) context.payloadBytes = payload.size();
    const auto options = row.value("validation", Json::object());
    if (options.contains("frameCount")) context.frameCount = options.at("frameCount").get<std::uint64_t>();
    if (options.contains("payloadBytes")) context.payloadBytes = options.at("payloadBytes").get<std::uint64_t>();
    if (options.contains("maxPayloadBytes")) context.maxPayloadBytes = options.at("maxPayloadBytes").get<std::uint64_t>();
    if (options.contains("contexts")) {
        const auto& values = options.at("contexts");
        if (values.contains("originalOperationKind")) {
            wire::pb::MeshOperationKind kind;
            require(wire::pb::MeshOperationKind_Parse(values.at("originalOperationKind").get<std::string>(), &kind),
                    "unknown operation context enum name");
            context.originalOperationKind = kind;
        }
        if (values.contains("terminalResult")) context.terminalResult = values.at("terminalResult").get<std::int32_t>();
    }
    return context;
}

struct MessageResult {
    bool parsed;
    ValidationResult error;
};

template <typename Message>
MessageResult check_message(ByteView bytes, ByteView payload, const wire::ValidatorContext& context) {
    Message message;
    if (!message.ParseFromArray(bytes.data(), static_cast<int>(bytes.size()))) return {false, {}};
    if constexpr (std::is_same_v<Message, wire::pb::RelocationRecordHeader>) {
        if (context.frameCount == 2) {
            wire::RelocationAttachment attachment;
            auto error = wire::validate_relocation_record_payload(message, payload, attachment, context);
            if (!error && message.has_saved_work() && message.saved_work().record().body().has_join_relocation_saved_work()) {
                const auto* value = std::get_if<wire::pb::JoinRelocationSavedWorkPayload>(&attachment);
                require(value != nullptr && value->has_request(), "expected typed join recovery attachment");
            }
            return {true, error};
        }
    }
    return {true, wire::validate(message, context)};
}

struct MessageFixture {
    MessageResult (*check)(ByteView, ByteView, const wire::ValidatorContext&);
    const wire::DurableFormat* durable;
};
const std::map<std::string_view, MessageFixture> messages = {
#include "conformance_messages.inc"
};

using Record = std::pair<std::string, std::string>;

void on_record(void* state, const wire::pb::RelocationRecordHeader& header, ByteView payload,
               const wire::RelocationAttachment&) {
    static_cast<std::vector<Record>*>(state)->emplace_back(header.SerializeAsString(), to_string(payload));
}

std::vector<Record> expected_records(ByteView bytes) {
    // Read fixture framing independently and compare each callback's parsed header and payload.
    std::vector<Record> result;
    while (!bytes.empty()) {
        std::size_t length = 0;
        unsigned shift = 0;
        unsigned byte = 0;
        do {
            require(!bytes.empty() && shift < 32, "invalid canonical header prefix");
            byte = std::to_integer<unsigned>(bytes.front());
            bytes = bytes.subspan(1);
            length |= static_cast<std::size_t>(byte & 127) << shift;
            shift += 7;
        } while (byte & 128);
        require(length <= bytes.size(), "truncated canonical header");
        wire::pb::RelocationRecordHeader header;
        require(header.ParseFromArray(bytes.data(), static_cast<int>(length)), "canonical header parse failed");
        bytes = bytes.subspan(length);
        require(header.payload_length() <= bytes.size(), "truncated canonical payload");
        result.emplace_back(header.SerializeAsString(), to_string(bytes.first(header.payload_length())));
        bytes = bytes.subspan(header.payload_length());
    }
    return result;
}

void append_varint(std::string& bytes, std::uint64_t n) {
    while (n >= 128) {
        bytes.push_back(static_cast<char>((n & 127) | 128));
        n >>= 7;
    }
    bytes.push_back(static_cast<char>(n));
}

void check_stream_order_domain(const std::vector<Record>& records) {
    wire::pb::RelocationRecordHeader saved;
    std::string input;
    bool tested = false;
    for (const auto& [header, payload] : records) {
        wire::pb::RelocationRecordHeader current;
        require(current.ParseFromString(header), "parse stream order-domain fixture");
        if (current.has_saved_work()) saved = current;
        if (current.has_pending_timer_tick()) {
            require(saved.has_saved_work(), "fixture needs saved work before timer tick");
            auto* tick = current.mutable_pending_timer_tick();
            tick->set_participant_id(saved.saved_work().participant_id());
            tick->set_order(saved.saved_work().order());
            tested = true;
        }
        const auto bytes = current.SerializeAsString();
        append_varint(input, bytes.size());
        input += bytes;
        input += payload;
    }
    require(tested, "missing stream order-domain fixture");
    wire::RelocationStreamOptions options;
    options.declaredBytes = input.size();
    options.expectedCrc32c = wire::crc32c(view(input));
    wire::RelocationStreamValidator stream(options);
    check_error(stream.push(view(input)), "saved-work-order-domain", "order");
}

ValidationResult check_stream(const Json& row, std::string_view rule) {
    const auto bytes = unhex(row.at("streamHex"));
    const auto input = view(bytes);
    const bool canonical = rule.empty();
    const auto declared = canonical ? row.at("streamLength") : row.at("declaredBytes");
    const auto expected_crc = canonical ? row.at("streamCrc32c") : row.at("expectedCrc32c");
    std::vector<Record> actual;
    std::array<std::byte, 64 * 1024> scratch_bytes;
    std::pmr::monotonic_buffer_resource scratch(scratch_bytes.data(), scratch_bytes.size(),
                                                std::pmr::null_memory_resource());
    auto reader = [&] {
        actual.clear();
        return wire::RelocationStreamValidator({declared.get<std::uint64_t>(), expected_crc.get<std::uint64_t>(),
                                                {}, on_record, &actual, &scratch});
    };
    const auto expected = canonical ? expected_records(input) : std::vector<Record>{};
    if (canonical) {
        require(declared == input.size(), "stream length");
        require(expected_crc == wire::crc32c(input), "stream CRC-32C");
        require(expected.size() == row.at("records"), "stream record count");
        if (row.at("name") == "envelopeStream") check_stream_order_domain(expected);
    }
    auto verify = [&](wire::RelocationStreamValidator& stream, ValidationResult error) {
        if (!error) error = stream.finish();
        check_error(error, rule);
        if (canonical) require(actual == expected, "stream record contents changed with chunk boundaries");
        return error;
    };
    ValidationResult result;
    {
        auto whole = reader();
        result = verify(whole, whole.push(input));
    }
    scratch.release();
    for (std::size_t split = 0; split <= input.size(); ++split) {
        {
            auto stream = reader();
            auto error = stream.push(input.first(split));
            if (!error) error = stream.push(input.subspan(split));
            const auto split_result = verify(stream, error);
            if (result) check_error(split_result, result->rule, result->field.view());
        }
        scratch.release();
    }
    auto bytewise = reader();
    ValidationResult error;
    for (const auto& byte : input) {
        error = bytewise.push(ByteView(&byte, 1));
        if (error) break;
    }
    const auto bytewise_result = verify(bytewise, error);
    if (result) check_error(bytewise_result, result->rule, result->field.view());
    return result;
}

void check_boundaries(const Json& file, Counts& counts) {
    for (const auto& row : file.at("metadata")) {
        case_id = "metadata boundary " + row.at("encodedBytes").dump();
        std::string value;
        for (unsigned i = 0; i < row.at("repeat").get<unsigned>(); ++i) value += row.at("unit").get<std::string>();
        zlink::framework::channel::v1::ChannelHeader channel;
        auto* part = channel.add_metadata();
        part->set_key(row.at("key").get<std::string>());
        part->set_value(value);
        require(channel.ByteSizeLong() == row.at("encodedBytes"), "metadata wire size");
        wire::pb::MetadataFrame frame;
        frame.add_items()->set_key(part->key());
        frame.mutable_items(0)->set_value(value);
        check_error(wire::validate(frame), row.at("error").is_null() ? "" : row.at("error").get<std::string>());
        ++counts.boundaries;
    }
    for (const auto& row : file.at("wireUtf8")) {
        case_id = "wire UTF-8 " + row.at("hex").dump();
        const auto bytes = unhex(row.at("hex"));
        wire::pb::MetadataEntry entry;
        const bool parsed = entry.ParseFromString(bytes);
        require(parsed != row.at("value").is_null(), "strict UTF-8 parse result");
        if (parsed) {
            require(entry.key() == row.at("value").get<std::string>(), "UTF-8 parser changed bytes");
            entry.set_value("");
            check_error(wire::validate(entry), "");
        } else {
            entry.set_key(bytes.substr(2));
            entry.set_value("");
            check_error(wire::validate(entry), "text8", "key");
        }
        ++counts.boundaries;
    }

    case_id = "indexed nested validation path";
    wire::pb::MetadataFrame frame;
    frame.add_items()->set_key("ok");
    frame.mutable_items(0)->set_value("");
    frame.add_items()->set_key("missing-value");
    check_error(wire::validate(frame), "required", "items[1].value");
}

void check_encoded_size(const Json& file) {
    constexpr auto limit = wire::BOUNDS.creationTerminalEnvelopeBytes;
    for (const auto& row : file.at("canonical")) {
        if (row.at("name") != "creationTerminalWithInlinePayload") continue;
        case_id = "creation terminal encoded-size boundary";
        const auto bytes = unhex(row.at("framesHex").at(0));
        wire::pb::CreationOperationTerminalV2 message;
        require(message.ParseFromString(bytes), "parse encoded-size fixture");
        message.set_payload(std::string(limit, 'x'));
        message.mutable_payload()->resize(limit - (message.ByteSizeLong() - limit));
        require(message.ByteSizeLong() == limit, "fixture does not reach encoded-size boundary");
        check_error(wire::validate(message), "");
        message.mutable_payload()->push_back('x');
        check_error(wire::validate(message), "creation-operation-terminal-v2-encoded-size", "encodedBytes");
        message.mutable_payload()->pop_back();

        auto with_unknown = message.SerializeAsString();
        append_varint(with_unknown, (999U << 3) | 2);
        append_varint(with_unknown, 1);
        with_unknown.push_back('x');
        require(message.ParseFromString(with_unknown) && message.ByteSizeLong() > limit,
                "unknown field should be retained by the C++ parser");
        check_error(wire::validate(message), "");
        return;
    }
    require(false, "missing encoded-size fixture");
}

void check_checksum(const Json& row, Counts& counts) {
    const auto input = unhex(row.at("inputHex"));
    const auto actual = wire::crc32c(view(input));
    require(actual == row.at("crc32c"), "checksum vector mismatch");
    if (row.contains("rule")) {
        const auto rule = row.at("rule").get<std::string>();
        require(std::ranges::any_of(wire::RUNTIME_RULES, [&](const auto& entry) { return entry.name == rule; }),
                "unknown runtime checksum rule");
        require(actual != row.at("expectedCrc32c"), "runtime checksum reject matched");
    } else {
        require(actual == row.at("expectedCrc32c"), "canonical checksum differs");
        require(row.at("frozenRecordHex").size() == row.at("boundaryRecordCount"), "boundary record count");
        std::string concatenated;
        for (const auto& entry : row.at("frozenRecordHex")) {
            const auto bytes = unhex(entry);
            const auto record = check_message<wire::pb::FrozenRecord>(view(bytes), {}, {});
            require(record.parsed, "frozen record parse failed");
            check_error(record.error, "");
            concatenated += bytes;
        }
        require(concatenated == input, "checksum input differs from the ordered records");
    }
    ++counts.runtime_checks;
}

void check_case(const Json& row, bool canonical, Counts& counts) {
    const auto rule = row.value("rule", std::string{});
    const auto layer = row.value("layer", std::string{});
    if (row.contains("inputHex")) {
        check_checksum(row, counts);
        return;
    }
    if (row.contains("enum")) {
        require(row.at("enum") == "FrameworkErrorCode", "unknown enum table");
        for (const auto& value : row.at("values")) {
            wire::pb::FrameworkErrorCode code;
            require(wire::pb::FrameworkErrorCode_Parse(value.at("protoName").get<std::string>(), &code), "unknown error enum");
            require(static_cast<int>(code) == value.at("number"), "wrong wire enum value");
            require(static_cast<int>(code) - 1 == value.at("publicValue") &&
                    value.at("publicValue") == value.at("legacyWireValue"), "wrong public enum value");
            ++counts.enum_rows;
        }
        return;
    }
    if (canonical && row.contains("value")) {
        ++counts.runtime_owned; // Legacy storage/input fixture, covered by its owning consumer.
        return;
    }

    ValidationResult error;
    if (row.contains("streamHex")) {
        error = check_stream(row, rule);
    } else {
        const auto& fixture = messages.at(row.at("message").get<std::string>());
        if (row.contains("framesHex")) {
            const auto& frames = row.at("framesHex");
            require(frames.size() == 1 || frames.size() == 2, "unexpected frame count");
            const auto bytes = unhex(frames.at(0));
            const auto payload = frames.size() == 2 ? unhex(frames.at(1)) : std::string{};
            const auto result = fixture.check(view(bytes), view(payload), context_for(row, frames.size(), view(payload)));
            if (layer == "parse") {
                require(!result.parsed && rule.empty(), "parse reject was accepted or named as validator reject");
                ++counts.parse_rejects;
                return;
            }
            require(result.parsed, "protobuf parse failed before validation");
            error = result.error;
        } else {
            require(fixture.durable != nullptr, "missing durable format");
            const auto envelope = unhex(row.at("hex"));
            const auto opened = wire::open_durable(*fixture.durable, view(envelope));
            if (layer == "durable-envelope") {
                require(std::holds_alternative<wire::ValidationError>(opened), "durable reject opened");
                error = std::get<wire::ValidationError>(opened);
            } else {
                require(canonical && std::holds_alternative<ByteView>(opened), "canonical envelope rejected");
                const auto body = std::get<ByteView>(opened);
                const auto result = fixture.check(body, {}, context_for(row, 1, {}));
                require(result.parsed, "durable body failed to parse");
                error = result.error;
                std::vector<std::byte> buffer(envelope.size());
                const auto sealed = wire::seal_durable(*fixture.durable, body, buffer);
                require(std::holds_alternative<ByteView>(sealed)
                        && std::ranges::equal(view(envelope), std::get<ByteView>(sealed)), "durable seal changed bytes");
            }
        }
    }
    if (!canonical) require(!rule.empty(), "missing expected validator rule");
    check_error(error, rule);
    if (layer == "durable-envelope") {
        check_error(error, rule, row.at("field").get_ref<const std::string&>());
    }
    if (canonical) ++counts.canonical;
    else {
        ++counts.named_rejects;
        std::cout << "rule " << Json::array({case_id, error->rule, error->field.view()}).dump() << '\n';
    }
}

void check_file(const fs::path& path, Counts& counts) {
    std::ifstream input(path);
    const auto file = Json::parse(input);
    case_id = path.filename().string();
    if (file.contains("metadata")) {
        check_boundaries(file, counts);
    } else if (file.contains("cases")) {
        for (const auto& row : file.at("cases")) {
            require(row.contains("aggregate") && row.contains("name") && row.contains("expect"), "bad runtime storage fixture");
            ++counts.runtime_owned;
        }
    } else {
        for (const auto* key : {"canonical", "reject"}) {
            for (const auto& row : file.value(key, Json::array())) {
                case_id = path.stem().string() + '/' + row.at("name").get<std::string>();
                check_case(row, std::string_view(key) == "canonical", counts);
            }
        }
        if (path.filename() == "creation-operation-terminal-v2.json") check_encoded_size(file);
        const auto passthrough = file.value("passthrough", Json::object());
        for (const auto& [name, value] : passthrough.items()) {
            require(value.is_array() || value.is_object(), "bad runtime passthrough " + name);
            counts.runtime_owned += value.is_array() ? value.size() : 1;
        }
    }
}
} // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 3) throw std::runtime_error("expected golden directory and terminal/failure fixture paths");
        const auto terminal_cases = Json::parse(std::ifstream(argv[2]));
        for (const auto& row : terminal_cases) {
            case_id = row.at("id").get<std::string>();
            const auto& code = row.at("failure");
            const auto failure = code.is_null() ? std::nullopt : std::optional<int>{code.get<int>()};
            require(wire::valid_terminal_failure(row.at("terminal").get<int>(), failure) == row.at("valid").get<bool>(),
                    "standalone terminal/failure predicate");
        }
        std::cout << terminal_cases.size() << " standalone terminal/failure cases matched\n";
        Counts counts;
        std::vector<fs::path> paths;
        for (const auto& entry : fs::directory_iterator(argv[1])) {
            if (entry.path().filename().string().ends_with("-v2.json")) paths.push_back(entry.path());
        }
        std::ranges::sort(paths);
        for (const auto& path : paths) check_file(path, counts);
        case_id = "fixture inventory";
        std::cout << "counts " << counts.canonical << ' ' << counts.named_rejects << ' ' << counts.parse_rejects << '\n';
        std::cout << "C++ validator: " << counts.canonical << " canonical passed; "
                  << counts.named_rejects << " named rejects matched; " << counts.parse_rejects << " parse rejects\n"
                  << paths.size() << " golden files; " << counts.boundaries << " metadata/UTF-8 boundaries; "
                  << counts.runtime_checks << " runtime checksum vectors; " << counts.enum_rows << " enum rows; "
                  << counts.runtime_owned << " runtime-owned fixture entries inventoried\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
