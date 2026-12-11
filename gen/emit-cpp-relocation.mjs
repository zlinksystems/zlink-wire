// The stream state machine is shared by all the branches in the lowered stream plan.
export function emitCppRelocation(ir, message, { access, cppType, getter }) {
  const { branches, order, orderDomain, unique, size, header, payload, crc, incomplete, trailing, parse } = message.stream;
  const q = JSON.stringify;
  const rank = (field) => branches.findIndex((branch) => branch.field === field);
  const type = cppType(message.name);
  const attachmentTypes = payload.attachments.map(({ type }) => cppType(type));
  const attachmentCases = payload.attachments.map(({ type, rule, path, matches, record, metadata, metadataBound }) => {
    const branch = access(message, path, 'header');
    const checks = matches.map(([left, right]) => {
      const a = access(message, `${record}.${left}`, 'header');
      const b = access(ir.messages.get(type), right, 'parsed');
      return `${a.value} != ${b.value}`;
    });
    return `    if (${branch.present}) {
        ${cppType(type)} parsed;
        if (!parsed.ParseFromArray(bytes.data(), static_cast<int>(bytes.size())))
            return fail(${q(rule)}, "payload");
        if (auto error = validate(parsed, context)) return at(*error, "attachment");
        const auto metadata_bytes = known_encoded_size(${getter('parsed', metadata)});
        if (metadata_bytes == 0 || metadata_bytes > BOUNDS.${metadataBound})
            return fail(${q(rule)}, "metadataEncodedBytes");
        if (${checks.join('\n            || ')})
            return fail(${q(rule)}, "source");
        attachment.emplace<${cppType(type)}>(std::move(parsed));
        return std::nullopt;
    }`;
  });
  const key = (base, branch) => `std::tuple{${(branch.keys ?? []).map((k) => {
    const { value, field } = access(message, `${branch.field}.${k}`, base);
    return field.type === 'string' || field.type === 'bytes' ? `std::string_view(${value})` : value;
  }).join(', ')}}`;
  const rankCases = branches.map(({ field }, i) => `    if (record.has_${field}()) return ${i};`);
  const compareCases = branches.map((branch, i) => {
    if (!branch.keys?.length) return '';
    const a = key('previous', branch), b = key('current', branch);
    return `    case ${i}:
        if (const auto comparison = ${a} <=> ${b}; comparison != 0) {
            if (comparison > 0) return fail(${q(branch.rule ?? order)}, "record");
            return std::nullopt;
        }
        break;`;
  }).filter(Boolean);
  const first = branches[rank(orderDomain.first)], second = branches[rank(orderDomain.second)];
  const orderTypes = (branch) => branch.keys.map((k) => {
    const { field } = access(message, `${branch.field}.${k}`);
    switch (field.type) {
      case 'uint32': case 'fixed32': return 'std::uint32_t';
      case 'uint64': case 'fixed64': return 'std::uint64_t';
      default: throw new Error(`unsupported relocation order-domain key type ${field.type}`);
    }
  }).join(', ');
  if (orderTypes(first) !== orderTypes(second)) throw new Error('incompatible relocation order-domain keys');

  return {
    header: `
using RelocationAttachment = std::variant<std::monostate${attachmentTypes.map((t) => ', ' + t).join('')}>;
[[nodiscard]] ValidationResult validate_relocation_record_payload(
    const ${type}& header, ByteView bytes, RelocationAttachment& attachment,
    const ValidatorContext& context = {});

struct RelocationStreamOptions {
    std::uint64_t declaredBytes = 0;
    std::uint64_t expectedCrc32c = 0;
    ValidatorContext validation;
    // Views and messages are borrowed for the duration of this call. Stage work until finish succeeds.
    void (*onRecord)(void*, const ${type}&, ByteView, const RelocationAttachment&) = nullptr;
    void* userData = nullptr;
    // The resource must outlive the reader. Supply fixed backing storage to avoid heap allocation
    // for split payloads and order keys when that storage can hold the working set.
    std::pmr::memory_resource* scratch = std::pmr::get_default_resource();
};

// Fixed header storage, per-record split payload storage and reusable order keys.
// The protobuf parser owns the memory used by parsed messages.
class RelocationStreamValidator {
public:
    explicit RelocationStreamValidator(RelocationStreamOptions options);
    [[nodiscard]] ValidationResult push(ByteView chunk);
    [[nodiscard]] ValidationResult finish();
private:
    enum class Stage { prefix, header, payload };
    [[nodiscard]] ValidationResult accept_header();
    [[nodiscard]] ValidationResult complete_record(ByteView payload);

    RelocationStreamOptions options_;
    ValidationResult error_;
    Stage stage_ = Stage::prefix;
    bool finished_ = false;
    std::size_t received_ = 0;
    std::size_t consumed_ = 0;
    std::uint32_t crc_ = 0xffffffffU;
    std::size_t header_length_ = 0;
    unsigned prefix_bytes_ = 0;
    std::size_t offset_ = 0;
    std::size_t payload_length_ = 0;
    int last_rank_ = -1;
    std::array<std::byte, BOUNDS.${header.bound}> header_bytes_;
    std::pmr::vector<std::byte> payload_bytes_;
    std::pmr::vector<std::tuple<${orderTypes(first)}>> saved_orders_;
    ${type} current_;
    ${type} previous_;
};
`,
    source: `
namespace {
ValidationResult parse_attachment(const ${type}& header, ByteView bytes,
                                  RelocationAttachment& attachment, const ValidatorContext& context) {
    // Both callers supply an empty result.
${attachmentCases.join('\n')}
    return std::nullopt;
}

int record_rank(const ${type}& record) {
${rankCases.join('\n')}
    return -1;
}

ValidationResult compare_records(int rank, const ${type}& previous, const ${type}& current) {
    switch (rank) {
${compareCases.join('\n')}
    }
    return fail(${q(unique)}, "record");
}
} // namespace

ValidationResult validate_relocation_record_payload(const ${type}& header, ByteView bytes,
                                                     RelocationAttachment& attachment, const ValidatorContext& context) {
    attachment.emplace<std::monostate>();
    if (auto error = validate(header, context)) return error;
    if (bytes.size() != ${getter('header', payload.length)}) return fail(${q(payload.rule)}, "payloadLength");
    return parse_attachment(header, bytes, attachment, context);
}

RelocationStreamValidator::RelocationStreamValidator(RelocationStreamOptions options)
    : options_(options), payload_bytes_(options.scratch), saved_orders_(options.scratch) {
    if (options.declaredBytes > BOUNDS.${size.bound}) error_ = fail(${q(size.rule)}, "declaredBytes");
    else if (options.expectedCrc32c > 0xffffffffU) error_ = fail(${q(crc)}, "expectedCrc32c");
}

ValidationResult RelocationStreamValidator::accept_header() {
    if (!current_.ParseFromArray(header_bytes_.data(), static_cast<int>(header_length_)))
        return fail(${q(parse)}, "header");
    if (auto error = validate(current_, options_.validation)) return error;
    const int rank = record_rank(current_);
    if ((last_rank_ < 0 && rank != 0) || (last_rank_ >= 0 && (rank == 0 || rank < last_rank_)))
        return fail(${q(order)}, "record");
    if (rank == last_rank_) {
        if (auto error = compare_records(rank, previous_, current_)) return error;
    }
    // Within the first branch the keys have already been checked in ascending order.
    if (rank == ${rank(orderDomain.first)}) saved_orders_.push_back(${key('current_', first)});
    else if (rank == ${rank(orderDomain.second)}) {
        if (std::ranges::binary_search(saved_orders_, ${key('current_', second)}))
            return fail(${q(orderDomain.rule)}, "order");
    } else if (rank > ${rank(orderDomain.second)}) saved_orders_.clear();

    last_rank_ = rank;
    const auto length = ${getter('current_', payload.length)};
    if (length > options_.declaredBytes - consumed_) return fail(${q(size.rule)}, "payloadLength");
    payload_length_ = static_cast<std::size_t>(length);
    offset_ = 0;
    stage_ = Stage::payload;
    return std::nullopt;
}

ValidationResult RelocationStreamValidator::complete_record(ByteView payload_bytes) {
    // Keep borrowed bytes valid through the callback while detaching the record's scratch.
    std::pmr::vector<std::byte> scratch(options_.scratch);
    scratch.swap(payload_bytes_);
    RelocationAttachment attachment;
    if (auto error = parse_attachment(current_, payload_bytes, attachment, options_.validation)) return error;
    current_.Swap(&previous_);
    stage_ = Stage::prefix;
    header_length_ = 0;
    prefix_bytes_ = 0;
    offset_ = 0;
    if (options_.onRecord) options_.onRecord(options_.userData, previous_, payload_bytes, attachment);
    return std::nullopt;
}

ValidationResult RelocationStreamValidator::push(ByteView chunk) {
    if (error_) return error_;
    if (finished_) return fail(${q(order)}, "afterFinish");
    const auto remaining = static_cast<std::size_t>(options_.declaredBytes) - received_;
    const bool extra_bytes = chunk.size() > remaining;
    if (extra_bytes) chunk = chunk.first(remaining);
    received_ += chunk.size();
    crc_ = update_crc32c(crc_, chunk);
    while (!chunk.empty()) {
        if (stage_ == Stage::prefix) {
            const auto byte = std::to_integer<unsigned>(chunk.front());
            chunk = chunk.subspan(1);
            ++consumed_;
            const auto part = static_cast<std::uint64_t>(byte & 0x7f);
            const unsigned shift = 7 * prefix_bytes_++;
            const auto cap = BOUNDS.${header.bound};
            if (part > ((cap - header_length_) >> shift) || (prefix_bytes_ == 10 && (byte & 0x80)))
                return error_ = fail(${q(header.rule)}, "headerLength");
            header_length_ += static_cast<std::size_t>(part << shift);
            if (byte & 0x80) continue;
            if (header_length_ == 0) return error_ = fail(${q(parse)}, "record");
            if (header_length_ > options_.declaredBytes - consumed_)
                return error_ = fail(${q(size.rule)}, "headerLength");
            stage_ = Stage::header;
        }

        if (stage_ == Stage::header) {
            const auto count = std::min(header_length_ - offset_, chunk.size());
            if (count != 0) std::memcpy(header_bytes_.data() + offset_, chunk.data(), count);
            chunk = chunk.subspan(count);
            consumed_ += count;
            offset_ += count;
            if (offset_ != header_length_) continue;
            if (auto error = accept_header()) return error_ = error;
        }

        if (offset_ == 0 && chunk.size() >= payload_length_) {
            const auto bytes = chunk.first(payload_length_);
            chunk = chunk.subspan(payload_length_);
            consumed_ += bytes.size();
            if (auto error = complete_record(bytes)) return error_ = error;
        } else {
            const auto count = std::min(payload_length_ - offset_, chunk.size());
            if (count == 0) continue;
            if (offset_ == 0) payload_bytes_.resize(payload_length_);
            std::memcpy(payload_bytes_.data() + offset_, chunk.data(), count);
            chunk = chunk.subspan(count);
            consumed_ += count;
            offset_ += count;
            if (offset_ == payload_length_) {
                if (auto error = complete_record(payload_bytes_)) return error_ = error;
            }
        }
    }
    if (extra_bytes) {
        std::pmr::vector<std::byte>(options_.scratch).swap(payload_bytes_);
        const auto rule = stage_ == Stage::prefix && prefix_bytes_ == 0 && last_rank_ >= 0
            ? ${q(trailing)} : ${q(size.rule)};
        return error_ = fail(rule, "receivedBytes");
    }
    return std::nullopt;
}

ValidationResult RelocationStreamValidator::finish() {
    if (error_ || finished_) return error_;
    if (stage_ != Stage::prefix || prefix_bytes_ != 0) {
        std::pmr::vector<std::byte>(options_.scratch).swap(payload_bytes_);
        return error_ = fail(${q(incomplete)}, "record");
    }
    if (received_ != options_.declaredBytes) return error_ = fail(${q(size.rule)}, "receivedBytes");
    if (last_rank_ < 0) return error_ = fail(${q(order)}, "root");
    if ((crc_ ^ 0xffffffffU) != options_.expectedCrc32c) return error_ = fail(${q(crc)}, "crc32c");
    finished_ = true;
    return std::nullopt;
}
`,
  };
}
