// Generated from service-wire-v1.schema.json. Do not edit.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace zlink::framework::runtime::protocol {
inline constexpr std::uint8_t magic[] = {90, 77};
inline constexpr std::uint8_t wire_major = 1;
inline constexpr const char required_capability[] = "framework-service-v14";
inline constexpr const char framework_multipart_packet_name[] = "ZLinkFrameworkMultipart";
inline constexpr const char framework_multipart_content_type[] = "application/x-zlink-multipart";
enum class command : std::uint8_t {
    hello = 1,
    admit = 2,
    reject = 3,
    update = 4,
    livenessProbe = 5,
    livenessAck = 6,
    nodeSend = 16,
    nodeRequest = 17,
    channelSend = 18,
    channelRequest = 19,
    reply = 20,
    spotSend = 21,
    spotRequest = 22,
    logicalMulticast = 23,
    actorSend = 24,
    actorRequest = 25,
    actorLookup = 26,
    actorDestroy = 27,
    actorJoin = 28,
    actorLeft = 29,
    relocationReady = 30,
    relocationData = 31,
    replyRelay = 33,
    relocationCutover = 34,
    boundSessionSend = 36,
    actorJoined = 37,
    boundSessionBind = 38,
    instanceSpot = 39,
    relocationPrepare = 40,
    sessionRelocationSeal = 42,
    sessionRelocationSealed = 43,
    sessionRelocationRoute = 44,
    replyRelayAck = 46,
    userSpotCreate = 47,
    userSpotClose = 48,
    actorCreate = 49,
    messageFollow = 50,
    boundSessionReplaced = 51,
    relocationState = 52,
    relocationFailed = 53,
    boundSessionClose = 54,
    instanceSpotFollow = 55,
};
enum class flag : std::uint8_t {
    metadata = 1,
    boundSession = 2,
    sourceSpotId = 4,
    extension = 8,
    unreliable = 16,
};
enum class framework_error_code : std::uint32_t {
    none = 0,
    actorRouteNotFound = 1,
    actorCreateFailed = 2,
    actorAlreadyExists = 3,
    actorTypeMismatch = 4,
    spotCreateFailed = 5,
    spotRouteNotFound = 6,
    spotTypeMismatch = 7,
    actorSessionNotBound = 8,
    handlerNotFound = 9,
    routeHandlerNotFound = 10,
    actorDispatchHandlerNotFound = 11,
    payloadDecodeFailed = 12,
    routeNotConnected = 13,
    requestTargetNotFound = 14,
    requestRejected = 15,
    requestProtocolError = 16,
    requestFailed = 17,
    workerQueueFull = 18,
    workerTimedOut = 19,
    workerFailed = 20,
    actorLocationStale = 21,
    actorCreateRejected = 22,
    spotGenerationStale = 33,
    spotMoving = 34,
    relocationDataLost = 35,
};
enum class request_terminal_result : std::uint32_t {
    ok = 0,
    timedOut = 101,
    notFound = 102,
    terminated = 103,
    protocolError = 104,
    internalError = 105,
    rejected = 106,
    conflict = 107,
    busy = 108,
    notConnected = 109,
    invalidArgument = 110,
    invalidState = 111,
    notSupported = 112,
    backpressured = 113,
};
inline constexpr bool valid_terminal_failure(
  std::uint32_t terminal, framework_error_code failure) noexcept
{
    const auto result = static_cast<request_terminal_result>(terminal);
    if (result == request_terminal_result::ok)
        return failure == framework_error_code::none;
    switch (result) {
        case request_terminal_result::timedOut:
        case request_terminal_result::terminated:
        case request_terminal_result::busy:
        case request_terminal_result::notConnected:
        case request_terminal_result::invalidArgument:
        case request_terminal_result::invalidState:
        case request_terminal_result::notSupported:
        case request_terminal_result::backpressured:
            return failure == framework_error_code::none;
        default:
            break;
    }
    if (failure == framework_error_code::none)
        return false;
    switch (failure) {
        case framework_error_code::actorRouteNotFound:
        case framework_error_code::spotRouteNotFound:
        case framework_error_code::actorSessionNotBound:
        case framework_error_code::handlerNotFound:
        case framework_error_code::routeHandlerNotFound:
        case framework_error_code::actorDispatchHandlerNotFound:
        case framework_error_code::requestTargetNotFound:
            return terminal == static_cast<std::uint32_t>(request_terminal_result::notFound);
        case framework_error_code::actorCreateFailed:
        case framework_error_code::spotCreateFailed:
        case framework_error_code::routeNotConnected:
        case framework_error_code::requestFailed:
        case framework_error_code::workerTimedOut:
        case framework_error_code::workerFailed:
        case framework_error_code::relocationDataLost:
            return terminal == static_cast<std::uint32_t>(request_terminal_result::internalError);
        case framework_error_code::actorAlreadyExists:
        case framework_error_code::actorTypeMismatch:
        case framework_error_code::spotTypeMismatch:
        case framework_error_code::actorLocationStale:
        case framework_error_code::spotGenerationStale:
        case framework_error_code::spotMoving:
            return terminal == static_cast<std::uint32_t>(request_terminal_result::conflict);
        case framework_error_code::payloadDecodeFailed:
        case framework_error_code::requestProtocolError:
            return terminal == static_cast<std::uint32_t>(request_terminal_result::protocolError);
        case framework_error_code::requestRejected:
        case framework_error_code::workerQueueFull:
        case framework_error_code::actorCreateRejected:
            return terminal == static_cast<std::uint32_t>(request_terminal_result::rejected);
        default:
            return false;
    }
}
inline constexpr std::uint64_t ridBytes = 255ULL;
inline constexpr std::uint64_t shortTextBytes = 255ULL;
inline constexpr std::uint64_t endpointBytes = 4096ULL;
inline constexpr std::uint64_t blobBytes = 65535ULL;
inline constexpr std::uint64_t metadataBytes = 1024ULL;
inline constexpr std::uint64_t packetNameBytes = 255ULL;
inline constexpr std::uint64_t contentTypeBytes = 255ULL;
inline constexpr std::uint64_t relocationReferenceBytes = 4096ULL;
inline constexpr std::uint64_t creationContentReferenceBytes = 4096ULL;
inline constexpr std::uint64_t authorityStoreVersionBytes = 4096ULL;
inline constexpr std::uint64_t wireU32CompleteMessageBytes = 4294967295ULL;
inline constexpr std::uint64_t applicationPayloadAbsoluteBytes = 4294966774ULL;
inline constexpr std::uint64_t descriptorEnvelopeBytes = 1048576ULL;
inline constexpr std::uint64_t authorityEnvelopeBytes = 1048576ULL;
inline constexpr std::uint64_t descriptorPageBytes = 4194304ULL;
inline constexpr std::uint64_t authorityScanPageBytes = 4194304ULL;
inline constexpr std::uint64_t relocationChunkBytes = 67108864ULL;
inline constexpr std::uint64_t relocationChunkEnvelopeBytes = 67108887ULL;
inline constexpr std::uint64_t relocationChunkCount = 4096ULL;
inline constexpr std::uint64_t relocationLogicalBytes = 274877906944ULL;
inline constexpr std::uint64_t relocationManifestBytes = 33554432ULL;
inline constexpr std::uint64_t weightMax = 10000ULL;
inline constexpr std::uint64_t creationIntentBytes = 1048576ULL;
inline constexpr std::uint64_t creationTerminalEnvelopeBytes = 1048576ULL;
inline constexpr std::uint64_t maintenanceAggregateParticipants = 1024ULL;
inline constexpr std::uint64_t maintenanceAggregateBytes = 1048576ULL;
inline constexpr std::uint64_t messageFollowHopCount = 8ULL;
inline constexpr std::uint64_t messageFollowControlEnvelopeBytes = 16777216ULL;
inline constexpr std::uint64_t routingIdCollisionAttempts = 8ULL;
inline constexpr std::uint64_t nodeActiveCapacityDefault = 10000ULL;
inline constexpr std::uint64_t nodePendingCapacityDefault = 128ULL;
inline constexpr std::uint64_t objectTypeCapacityMaximum = 2147483647ULL;
inline std::optional<std::uint64_t> recover_request_correlation(std::span<const std::uint8_t> bytes) {
    if (bytes.size() < 13 || bytes[0] != magic[0] || bytes[1] != magic[1] || bytes[2] != wire_major)
        return std::nullopt;
    switch (static_cast<command>(bytes[3])) {
        case command::nodeRequest:
        case command::channelRequest:
        case command::spotRequest:
        case command::actorRequest:
        case command::actorLookup:
        case command::actorDestroy:
        case command::actorJoin:
        case command::boundSessionBind:
        case command::userSpotCreate:
        case command::userSpotClose:
        case command::actorCreate:
        case command::boundSessionClose:
            break;
        default: return std::nullopt;
    }
    std::uint64_t correlation = 0;
    for (std::size_t index = 5; index < 13; ++index)
        correlation = (correlation << 8) | bytes[index];
    return correlation == 0 ? std::nullopt : std::optional<std::uint64_t>{correlation};
}
} // namespace zlink::framework::runtime::protocol
