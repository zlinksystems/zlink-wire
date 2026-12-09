// Generated from service-wire-v1.schema.json. Do not edit.
namespace Systems.Zlink.Framework.Runtime.Protocol;

internal static class ServiceWireConstants
{
    internal const byte Magic0 = 90;
    internal const byte Magic1 = 77;
    internal const byte WireMajor = 1;
    internal const int MetadataBytes = 1024;
    internal const string RequiredCapability = "framework-service-v14";
    internal const string FrameworkMultipartPacketName = "ZLinkFrameworkMultipart";
    internal const string FrameworkMultipartContentType = "application/x-zlink-multipart";
    internal const ulong RelocationReferenceBytes = 4096UL;
    internal const ulong AuthorityEnvelopeBytes = 1048576UL;
    internal const ulong RelocationChunkBytes = 67108864UL;
    internal const ulong RelocationChunkCount = 4096UL;
    internal const ulong RelocationLogicalBytes = 274877906944UL;
    internal const ulong CreationIntentBytes = 1048576UL;
    internal const ulong CreationTerminalEnvelopeBytes = 1048576UL;
    internal const ulong MessageFollowHopCount = 8UL;
    internal const ulong NodeActiveCapacityDefault = 10000UL;
    internal const ulong NodePendingCapacityDefault = 128UL;
    internal const int SortedText8VectorMaximumItems = 1024;
    internal const int StatefulCapabilityVectorMaximumItems = 1024;
    internal enum DescriptorExtensionField : byte
    {
        RuntimeState = 1,
        ApplicationVersion = 2,
        SpotTypes = 3,
        StatefulCapabilities = 4,
        MaintenanceWave = 5,
        ProtocolCapabilities = 6,
        ObjectRole = 7,
        PlacementWeight = 8,
        ActiveCapacityLimit = 9,
        PendingCapacityLimit = 10,
        ActiveCapacityUsed = 11,
        PendingCapacityUsed = 12,
    }
    internal enum Command : byte
    {
        Hello = 1,
        Admit = 2,
        Reject = 3,
        Update = 4,
        LivenessProbe = 5,
        LivenessAck = 6,
        NodeSend = 16,
        NodeRequest = 17,
        ChannelSend = 18,
        ChannelRequest = 19,
        Reply = 20,
        SpotSend = 21,
        SpotRequest = 22,
        LogicalMulticast = 23,
        ActorSend = 24,
        ActorRequest = 25,
        ActorLookup = 26,
        ActorDestroy = 27,
        ActorJoin = 28,
        ActorLeft = 29,
        RelocationReady = 30,
        RelocationData = 31,
        ReplyRelay = 33,
        RelocationCutover = 34,
        BoundSessionSend = 36,
        ActorJoined = 37,
        BoundSessionBind = 38,
        InstanceSpot = 39,
        RelocationPrepare = 40,
        SessionRelocationSeal = 42,
        SessionRelocationSealed = 43,
        SessionRelocationRoute = 44,
        ReplyRelayAck = 46,
        UserSpotCreate = 47,
        UserSpotClose = 48,
        ActorCreate = 49,
        MessageFollow = 50,
        BoundSessionReplaced = 51,
        RelocationState = 52,
        RelocationFailed = 53,
        BoundSessionClose = 54,
        InstanceSpotFollow = 55,
    }
    [System.Flags]
    internal enum Flag : byte
    {
        None = 0,
        Metadata = 1,
        BoundSession = 2,
        SourceSpotId = 4,
        Extension = 8,
        Unreliable = 16,
    }
    internal enum FrameworkErrorCode : uint
    {
        None = 0,
        ActorRouteNotFound = 1,
        ActorCreateFailed = 2,
        ActorAlreadyExists = 3,
        ActorTypeMismatch = 4,
        SpotCreateFailed = 5,
        SpotRouteNotFound = 6,
        SpotTypeMismatch = 7,
        ActorSessionNotBound = 8,
        HandlerNotFound = 9,
        RouteHandlerNotFound = 10,
        ActorDispatchHandlerNotFound = 11,
        PayloadDecodeFailed = 12,
        RouteNotConnected = 13,
        RequestTargetNotFound = 14,
        RequestRejected = 15,
        RequestProtocolError = 16,
        RequestFailed = 17,
        WorkerQueueFull = 18,
        WorkerTimedOut = 19,
        WorkerFailed = 20,
        ActorLocationStale = 21,
        ActorCreateRejected = 22,
        SpotGenerationStale = 33,
        SpotMoving = 34,
        RelocationDataLost = 35,
    }
    //  Schema terminal-failure-integrity: success is ok+none, boundary
    //  terminals carry none, typed failures must match their exact terminal,
    //  and an unknown failure code is a protocol error before dispatch.
    internal static bool ValidTerminalFailure(uint terminal, uint failureCode)
    {
        if (terminal == 0u)
            return failureCode == 0u;
        switch (terminal)
        {
            case 101u:
            case 103u:
            case 108u:
            case 109u:
            case 110u:
            case 111u:
            case 112u:
            case 113u:
                return failureCode == 0u;
        }
        if (failureCode == 0u)
            return false;
        switch (failureCode)
        {
            case 1u: // actorRouteNotFound
            case 6u: // spotRouteNotFound
            case 8u: // actorSessionNotBound
            case 9u: // handlerNotFound
            case 10u: // routeHandlerNotFound
            case 11u: // actorDispatchHandlerNotFound
            case 14u: // requestTargetNotFound
                return terminal == 102u;
            case 2u: // actorCreateFailed
            case 5u: // spotCreateFailed
            case 13u: // routeNotConnected
            case 17u: // requestFailed
            case 19u: // workerTimedOut
            case 20u: // workerFailed
            case 35u: // relocationDataLost
                return terminal == 105u;
            case 3u: // actorAlreadyExists
            case 4u: // actorTypeMismatch
            case 7u: // spotTypeMismatch
            case 21u: // actorLocationStale
            case 33u: // spotGenerationStale
            case 34u: // spotMoving
                return terminal == 107u;
            case 12u: // payloadDecodeFailed
            case 16u: // requestProtocolError
                return terminal == 104u;
            case 15u: // requestRejected
            case 18u: // workerQueueFull
            case 22u: // actorCreateRejected
                return terminal == 106u;
            default:
                return false;
        }
    }
    internal static bool TryRecoverRequestCorrelation(System.ReadOnlySpan<byte> bytes, out ulong correlation)
    {
        correlation = 0;
        if (bytes.Length < 13 || bytes[0] != Magic0 || bytes[1] != Magic1 || bytes[2] != WireMajor)
            return false;
        switch ((Command)bytes[3])
        {
            case Command.NodeRequest:
            case Command.ChannelRequest:
            case Command.SpotRequest:
            case Command.ActorRequest:
            case Command.ActorLookup:
            case Command.ActorDestroy:
            case Command.ActorJoin:
            case Command.BoundSessionBind:
            case Command.UserSpotCreate:
            case Command.UserSpotClose:
            case Command.ActorCreate:
            case Command.BoundSessionClose:
                break;
            default: return false;
        }
        correlation = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(bytes.Slice(5, 8));
        return correlation != 0;
    }
}
