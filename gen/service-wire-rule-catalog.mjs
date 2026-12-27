// Validator predicates and their operands. The proto annotations select where each name applies.
export const durableEnvelopeOverhead = 15;
const relocationChunkBytes = 64 * 1024 * 1024;
const creationIntentBytes = 1024 * 1024;
const uint32Max = 2 ** 32 - 1;
const uint32VarintBytes = Math.ceil(32 / 7);
// RelocationDataChunkV2 has two one-byte tags, a uint32 order and a bounded bytes length.
const chunkLengthVarintBytes = Math.ceil(Math.log2(relocationChunkBytes + 1) / 7);
const relocationChunkBodyOverhead = 2 + uint32VarintBytes + chunkLengthVarintBytes;
// Location Runtime §5 defaults (01-location-runtime.en.md, "Setting (per host)" table).
const ownerLeaseRenewIntervalMs = 5000;
const ownerLeaseTtlMs = 30000;
const ownerLeaseRenewTimeoutMs = 3000;
const ownerLeaseFencingMarginMs = 5000;

export const bounds = {
  // Payload byte context must be representable as an exact TypeScript integer.
  maxSafeContextInteger: Number.MAX_SAFE_INTEGER,
  joinRelocationMetadataBytes: 256 * 1024,
  "applicationPayloadAbsoluteBytes": 4294966774,
  "signed64Max": "9223372036854775807",
  "authorityStoreVersionBytes": 4096,
  "blobBytes": 65535,
  "contentTypeBytes": 255,
  creationIntentBytes,
  creationIntentEnvelopeBytes: creationIntentBytes + durableEnvelopeOverhead,
  "creationTerminalEnvelopeBytes": 1048576,
  "descriptorEnvelopeBytes": 1048576,
  "endpointBytes": 4096,
  "messageFollowControlEnvelopeBytes": 16777216,
  "messageFollowHopCount": 8,
  "metadataBytes": 1024,
  "objectTypeCapacityMaximum": 2147483647,
  "packetNameBytes": 255,
  relocationChunkBytes,
  "relocationChunkCount": 4096,
  "relocationChunkEnvelopeBytes": relocationChunkBytes + relocationChunkBodyOverhead + durableEnvelopeOverhead,
  "relocationEnvelopeBytes": 268435456,
  "relocationManifestBytes": 33554432,
  "relocationParticipantStateBytes": 67108864,
  "relocationRecordHeaderBytes": 16384,
  "relocationReferenceBytes": 4096,
  "ridBytes": 255,
  "shortTextBytes": 255,
  "weightMax": 10000,
  uint32Max,
  "textVectorItemsMax": 1024,
  statefulCapabilityVectorItemsMax: 1024,
};

export const constants = {
  "requiredCapability": "framework-service-v15",
  "wireMajor": 2,
  frameworkMultipartPacketName: 'ZLinkFrameworkMultipart',
  frameworkMultipartContentType: 'application/x-zlink-multipart',
  nodeActiveCapacityDefault: 10000,
  nodePendingCapacityDefault: 128,
  descriptorPageBytes: 4194304,
  joinRecoveryPacketName: '__zlink.actor.routed_join.recovery',
  joinRecoveryContentType: 'application/x-zlink-actor-routed-join-recovery-v2',
  joinRelocationRecreateContentType: 'application/vnd.zlink.actor-relocation.recreate',
  joinRelocationSnapshotContentType: 'application/vnd.zlink.actor-relocation.snapshot',
};

export const framePayloadLimit = { $bound: 'applicationPayloadAbsoluteBytes' };

export const limitsByName = {
  'join-reservation-token': { kind: 'string', minBytes: 1, nul: 'forbidden', utf8: true },
  "complete-message-size": {"kind": "int", "min": 1},
  "relocation-chunk-limit": {"kind": "int", "min": 1, "max": {"$bound": "relocationChunkBytes"}},
  "application-version": {"kind": "int", "max": {"$bound": "signed64Max"}, "min": 0},
  "authority-store-version": {"kind": "string", "maxBytes": {"$bound": "authorityStoreVersionBytes"}, "minBytes": 1, "nul": "forbidden", "utf8": true},
  "content-type": {"kind": "string", "maxBytes": {"$bound": "contentTypeBytes"}, "minBytes": 1, "nul": "forbidden", "utf8": true},
  "durable-blob": {"kind": "bytes", "maxBytes": {"$bound": "relocationChunkBytes"}, "minBytes": 0},
  "endpoint": {"kind": "string", "maxBytes": {"$bound": "endpointBytes"}, "minBytes": 1, "nul": "forbidden", "utf8": true},
  "metadata-value": {"kind": "string", "maxBytes": {"$bound": "metadataBytes"}, "minBytes": 0, "nul": "forbidden", "utf8": true},
  "nonempty-text16": {"kind": "string", "maxBytes": {"$bound": "blobBytes"}, "minBytes": 1, "nul": "forbidden", "utf8": true},
  "nonzero-u64": {"kind": "int", "min": 1},
  "bounded-nonzero-u64": {"kind": "int", "max": {"$bound": "signed64Max"}, "min": 1},
  "object-capacity-limit": {"kind": "int", "max": {"$bound": "objectTypeCapacityMaximum"}, "min": 1},
  "object-pending-capacity-limit": {"kind": "int", "max": {"$bound": "objectTypeCapacityMaximum"}, "min": 0},
  "ordinal-or-zero": {"kind": "int", "max": {"$bound": "signed64Max"}, "min": 0},
  "packet-name": {"kind": "string", "maxBytes": {"$bound": "packetNameBytes"}, "minBytes": 1, "nul": "forbidden", "utf8": true},
  "relocation-chunk-count": {"kind": "int", "max": {"$bound": "relocationChunkCount"}, "min": 0},
  "relocation-logical-length": {"kind": "int", "max": {"$bound": "relocationEnvelopeBytes"}, "min": 0},
  "relocation-reference": {"kind": "string", "maxBytes": {"$bound": "relocationReferenceBytes"}, "minBytes": 1, "nul": "forbidden", "utf8": true},
  "rid": {"kind": "bytes", "maxBytes": {"$bound": "ridBytes"}, "minBytes": 1},
  "sha256-bytes": {"kind": "bytes", "maxBytes": 32, "minBytes": 32},
  "store-id": {"kind": "bytes", "maxBytes": 16, "minBytes": 16},
  "text8": {"kind": "string", "maxBytes": {"$bound": "shortTextBytes"}, "minBytes": 1, "nul": "forbidden", "utf8": true},
  "u32": {"kind": "int", "max": {"$bound": "uint32Max"}, "min": 0},
  "u64": {"kind": "int", "max": "18446744073709551615", "min": 0},
  "u8": {"kind": "int", "max": 255, "min": 0},
};

const present = (path) => ({ op: 'present', path });
const absent = (path) => ({ op: 'absent', path });
const equal = (path, value) => ({ op: 'equal', path, value });
const enumValue = (name) => ({ enum: name });
const matchOperation = (name) => name === null
  ? absent('operation_kind') : equal('operation_kind', enumValue('MESH_OPERATION_KIND_' + name));
const all = (...terms) => ({ op: 'all', terms });
const any = (...terms) => ({ op: 'any', terms });
const not = (term) => ({ op: 'not', term });
const assertWhen = (when, must, field) => ({ when, must, field });
const assertion = (when, must, field) => ({ checks: [assertWhen(when, must, field)] });
const structure = (...absentNames) => ({ structure: absentNames.map((name) => ({ absentName: name })) });
const nonzeroU64ByKind = new Map([
  ...['random token', 'random prefix', 'random identity', 'hash'].map((kind) => [kind, 'nonzero-u64']),
  ...['counter', 'count', 'length', 'ordinal', 'timestamp', 'small value'].map((kind) => [kind, 'bounded-nonzero-u64']),
]);

export const fieldRules = {
  'saved-work-stream-order': { streamKey: { rule: 'saved-work-stream-order', keys: ['participant_id', 'order'] } },
  'relocation-participant-application-state-stream-order': { streamKey: { rule: 'relocation-participant-application-state-stream-order', keys: ['participant_id'] } },
  'relocation-timer-registration-stream-order': { streamKey: { rule: 'relocation-timer-registration-stream-order', keys: ['participant_id', 'name'] } },
  'relocation-pending-timer-tick-stream-order': { streamKey: { rule: 'relocation-pending-timer-tick-stream-order', keys: ['participant_id', 'order'] } },
  'relocation-session-binding-stream-order': { streamKey: { rule: 'relocation-session-binding-stream-order', keys: ['participant_id'] } },
  'join-reservation-token': { rule: 'join-reservation-token' },
  'join-relocation-attachment': {
    attachment: {
      type: 'JoinRelocationSavedWorkPayload',
      metadata: 'metadata',
      rule: 'join-relocation-attachment',
      matches: [
        ['record.source.case_1.source_node_generation', 'metadata.actor_node_generation'],
        ['record.source.case_1.source_owner_id', 'metadata.coordinator.coordinator_owner_id'],
        ['record.source.case_1.source_owner_lease_generation', 'metadata.coordinator.coordinator_lease_generation'],
      ],
    },
  },
  "metadata-entry-total": {"metadataTotal": {"max": {"$bound": "metadataBytes"}, "key": "key", "value": "value", "entryTag": 13}},
  "relocation-chunk-limit": {"rule": "relocation-chunk-limit"},
  "complete-message-size": {"rule": "complete-message-size"},
  "stateful-capability-vector-count": {"maxItems": {"$bound": "statefulCapabilityVectorItemsMax"}},
  "stateful-capability-vector-items-order": {"constraints": [{"comparison": "wire-value-then-utf-8-bytes", "fields": ["object_kind", "type"], "kind": "sorted"}, {"fields": ["object_kind", "type"], "kind": "unique"}]},
  "sorted-text8-vector-count": {"maxItems": {"$bound": "textVectorItemsMax"}},
  "sorted-text8-vector-items-order": {"constraints": [{"comparison": "utf-8-bytes", "kind": "sorted"}, {"comparison": "utf-8-bytes", "kind": "unique"}]},
  "relocation-chunk-vector-v1-count": {"maxItems": {"$bound": "relocationChunkCount"}},
  "relocation-chunk-vector-v1-items-order": {"constraints": [{"comparison": "unsigned-wire-value", "field": "order", "kind": "sorted"}, {"field": "order", "kind": "unique"}]},
  "metadata-frame-items-order": {"constraints": [{"comparison": "utf-8-bytes", "field": "key", "kind": "unique"}]},
  "channel-vector-items-order": {"constraints": [{"comparison": "utf-8-bytes", "field": "channel_name", "kind": "sorted"}, {"comparison": "utf-8-bytes", "field": "channel_name", "kind": "unique"}]},
  "application-version": {"rule": "application-version"},
  "authority-store-version": {"rule": "authority-store-version"},
  "content-type": {"rule": "content-type"},
  "durable-blob": {"rule": "durable-blob"},
  "relocation-chunk": {"rule": "durable-blob"},
  "endpoint": {"rule": "endpoint"},
  "metadata-value": {"rule": "metadata-value"},
  "nonempty-text16": {"rule": "nonempty-text16"},
  // Select the bounds from the annotated kind while preserving the rule name in diagnostics.
  'nonzero-u64': { rule: 'nonzero-u64', ruleByKind: nonzeroU64ByKind },
  "object-capacity-limit": {"rule": "object-capacity-limit"},
  "object-pending-capacity-limit": {"rule": "object-pending-capacity-limit"},
  "ordinal-or-zero": {"rule": "ordinal-or-zero"},
  "packet-name": {"rule": "packet-name"},
  "relocation-chunk-count": {"rule": "relocation-chunk-count"},
  "relocation-logical-length": {"rule": "relocation-logical-length"},
  "relocation-reference": {"rule": "relocation-reference"},
  "rid": {"rule": "rid"},
  "sha256-bytes": {"rule": "sha256-bytes"},
  "store-id": {"rule": "store-id"},
  "text8": {"rule": "text8"},
  "u32": {"rule": "u32"},
  "u64": {"rule": "u64"},
  "u8": {"rule": "u8"},
  "required": {"required": true},
  "wire-major": {"const": {"$constant": "wireMajor"}},
  "reject-reason": {"closedEnum": "reject-reason"},
  "request-terminal-result": {"closedEnum": "request-terminal-result"},
  "framework-error-code": {"closedEnum": "framework-error-code"},
  "hop-count-zero-based": {"rule": "u8", "limits": {"max": {"$bound": "messageFollowHopCount"}, "min": 0}},
  "relocation-role": {"closedEnum": "relocation-role"},
  "instance-operation-kind": {"closedEnum": "instance-operation-kind"},
  "session-seal-result": {"closedEnum": "session-seal-result"},
  "reply-relay-ack-status": {"closedEnum": "reply-relay-ack-status"},
  "hop-count": {"rule": "u8", "limits": {"max": {"$bound": "messageFollowHopCount"}, "min": 1}},
  "weight": {"rule": "u32", "limits": {"max": {"$bound": "weightMax"}, "min": 0}},
  "text8-items": {"itemRule": "text8"},
  "stateful-object-kind": {"closedEnum": "stateful-object-kind"},
  "relocation-policy-kind": {"closedEnum": "relocation-policy-kind"},
  "runtime-state": {"closedEnum": "runtime-state"},
  "contains-protocol-required-capability": {"constraints": [{"kind": "contains-protocol-required-capability"}]},
  "object-role": {"closedEnum": "object-role"},
  "client-server-direction": {"closedEnum": "client-server-direction"},
  "client-to-server": {"const": "clientToServer"},
  "relocation-phase": {"closedEnum": "relocation-phase"},
  "user-spot-create-result": {"closedEnum": "user-spot-create-result"},
  "mesh-operation-kind": {"closedEnum": "mesh-operation-kind"},
  "timer-overrun-policy-kind": {"closedEnum": "timer-overrun-policy-kind"},
  "record-payload-length": {
    payloadLengthByCase: {
      application_state: { max: { $bound: 'relocationParticipantStateBytes' } },
      pending_timer_tick: 0, root: 0, saved_work: { max: { $bound: 'relocationEnvelopeBytes' } },
      session_binding: 0, timer_registration: 0,
    },
    checks: [assertWhen(all(present('application_state'), absent('application_state.application_state')), equal('payload_length', 0), 'payload_length')],
  },
};

// Error model §2.1 distinguishes the error kind from the terminal result.
export const terminalFailureResults = {
  "FRAMEWORK_ERROR_CODE_ACTOR_ROUTE_NOT_FOUND": "REQUEST_TERMINAL_RESULT_NOT_FOUND",
  "FRAMEWORK_ERROR_CODE_ACTOR_CREATE_FAILED": "REQUEST_TERMINAL_RESULT_INTERNAL_ERROR",
  "FRAMEWORK_ERROR_CODE_ACTOR_ALREADY_EXISTS": "REQUEST_TERMINAL_RESULT_CONFLICT",
  "FRAMEWORK_ERROR_CODE_ACTOR_TYPE_MISMATCH": "REQUEST_TERMINAL_RESULT_CONFLICT",
  "FRAMEWORK_ERROR_CODE_SPOT_CREATE_FAILED": "REQUEST_TERMINAL_RESULT_INTERNAL_ERROR",
  "FRAMEWORK_ERROR_CODE_SPOT_ROUTE_NOT_FOUND": "REQUEST_TERMINAL_RESULT_NOT_FOUND",
  "FRAMEWORK_ERROR_CODE_SPOT_TYPE_MISMATCH": "REQUEST_TERMINAL_RESULT_CONFLICT",
  "FRAMEWORK_ERROR_CODE_ACTOR_SESSION_NOT_BOUND": "REQUEST_TERMINAL_RESULT_NOT_FOUND",
  "FRAMEWORK_ERROR_CODE_HANDLER_NOT_FOUND": "REQUEST_TERMINAL_RESULT_NOT_FOUND",
  "FRAMEWORK_ERROR_CODE_ROUTE_HANDLER_NOT_FOUND": "REQUEST_TERMINAL_RESULT_NOT_FOUND",
  "FRAMEWORK_ERROR_CODE_ACTOR_DISPATCH_HANDLER_NOT_FOUND": "REQUEST_TERMINAL_RESULT_NOT_FOUND",
  "FRAMEWORK_ERROR_CODE_PAYLOAD_DECODE_FAILED": "REQUEST_TERMINAL_RESULT_PROTOCOL_ERROR",
  "FRAMEWORK_ERROR_CODE_ROUTE_NOT_CONNECTED": "REQUEST_TERMINAL_RESULT_INTERNAL_ERROR",
  "FRAMEWORK_ERROR_CODE_REQUEST_TARGET_NOT_FOUND": "REQUEST_TERMINAL_RESULT_NOT_FOUND",
  "FRAMEWORK_ERROR_CODE_REQUEST_REJECTED": "REQUEST_TERMINAL_RESULT_REJECTED",
  "FRAMEWORK_ERROR_CODE_REQUEST_PROTOCOL_ERROR": "REQUEST_TERMINAL_RESULT_PROTOCOL_ERROR",
  "FRAMEWORK_ERROR_CODE_REQUEST_FAILED": "REQUEST_TERMINAL_RESULT_INTERNAL_ERROR",
  "FRAMEWORK_ERROR_CODE_WORKER_QUEUE_FULL": "REQUEST_TERMINAL_RESULT_REJECTED",
  "FRAMEWORK_ERROR_CODE_WORKER_TIMED_OUT": "REQUEST_TERMINAL_RESULT_INTERNAL_ERROR",
  "FRAMEWORK_ERROR_CODE_WORKER_FAILED": "REQUEST_TERMINAL_RESULT_INTERNAL_ERROR",
  "FRAMEWORK_ERROR_CODE_ACTOR_LOCATION_STALE": "REQUEST_TERMINAL_RESULT_CONFLICT",
  "FRAMEWORK_ERROR_CODE_ACTOR_CREATE_REJECTED": "REQUEST_TERMINAL_RESULT_REJECTED",
  "FRAMEWORK_ERROR_CODE_SPOT_GENERATION_STALE": "REQUEST_TERMINAL_RESULT_CONFLICT",
  "FRAMEWORK_ERROR_CODE_SPOT_MOVING": "REQUEST_TERMINAL_RESULT_CONFLICT",
  "FRAMEWORK_ERROR_CODE_RELOCATION_DATA_LOST": "REQUEST_TERMINAL_RESULT_INTERNAL_ERROR",
};
export const codeFreeTerminalResults = [
  'REQUEST_TERMINAL_RESULT_OK',
  'REQUEST_TERMINAL_RESULT_TIMED_OUT',
  'REQUEST_TERMINAL_RESULT_TERMINATED',
  'REQUEST_TERMINAL_RESULT_BUSY',
  'REQUEST_TERMINAL_RESULT_NOT_CONNECTED',
  'REQUEST_TERMINAL_RESULT_INVALID_ARGUMENT',
  'REQUEST_TERMINAL_RESULT_INVALID_STATE',
  'REQUEST_TERMINAL_RESULT_NOT_SUPPORTED',
  'REQUEST_TERMINAL_RESULT_BACKPRESSURED',
];


const frozenShape = 'frozen-record-operation-shape';
const frozenMatrix = [
  ['case_1', null, false],
  ['case_2', 'NODE_REQUEST', true],
  ['case_3', null, false],
  ['case_4', 'CHANNEL_REQUEST', true],
  ['case_5', null, true],
  ['case_6', 'SPOT_REQUEST', true],
  ['case_7', null, false],
  ['case_9', null, true],
  ['case_10', 'ACTOR_REQUEST', true],
  ['case_12', null, false],
  ['case_13', null, false],
];
const replyKinds = ['NODE_REQUEST', 'CHANNEL_REQUEST', 'SPOT_REQUEST', 'ACTOR_REQUEST', 'INSTANCE_SPOT_REQUEST'];
const routeRequired = any(...replyKinds.map(matchOperation));
const isSend = equal('operation_kind', enumValue('INSTANCE_OPERATION_KIND_SEND'));
const ready = present('route.case_1');
const sameActor = (previous, current) => all(
  equal(previous + '.actor_id', { field: current + '.actor_id' }),
  equal(previous + '.actor_object_generation', { field: current + '.actor_object_generation' }),
);

export const messageRules = {
  'instance-reply-route': assertion(
    null, any(all(isSend, absent('reply_route')), all(not(isSend), present('reply_route'))), 'reply_route',
  ),
  'ready-send-operation-id-zero': assertion(all(ready, isSend), absent('operation'), 'operation'),
  'ready-request-operation-id-nonzero': assertion(all(ready, not(isSend)), present('operation'), 'operation'),
  'cold-activation-operation-id-nonzero-for-send-and-request': assertion(
    present('route.case_2'), present('operation'), 'operation',
  ),
  'cold-activation-target-does-not-contain-authority-generation-fence': structure('authority'),
  'ready-target-does-not-contain-deadline': structure('deadline_unix_ms'),
  'admission-reject-integrity': structure('errno', 'local_errno'),
  'cold-activation-failure-only': assertion(
    present('context.case_1'), not(equal('terminal_result', enumValue('REQUEST_TERMINAL_RESULT_OK'))), 'terminal_result',
  ),
  'terminal-failure-integrity': {
    terminal: {
      result: 'terminal_result', failure: 'failure_code', payload: 'payload_descriptor',
      success: 'REQUEST_TERMINAL_RESULT_OK', codeFree: codeFreeTerminalResults, pairing: terminalFailureResults,
    },
  },
  [frozenShape]: {
    checks: [
      ...frozenMatrix.map(([body, kind, operation]) => assertWhen(
        present('body.' + body), all(matchOperation(kind), operation ? present('operation_id') : absent('operation_id')), 'operation_id',
      )),
      assertWhen(present('body.case_8'),
        any(all(absent('operation_kind'), absent('operation_id')),
          all(any(...['ACTOR_JOIN', 'ACTOR_LEAVE', 'ACTOR_DESTROY'].map(matchOperation)), present('operation_id'))), 'operation_id'),
      assertWhen(present('body.case_11'), all(present('operation_kind'), present('operation_id')), 'operation_id'),
      assertWhen(present('body.case_14'), any(
        all(equal('body.case_14.operation_kind', enumValue('INSTANCE_OPERATION_KIND_SEND')), absent('operation_kind'), absent('operation_id')),
        all(equal('body.case_14.operation_kind', enumValue('INSTANCE_OPERATION_KIND_REQUEST')), matchOperation('INSTANCE_SPOT_REQUEST'), present('operation_id')),
      ), 'operation_id'),
      assertWhen(routeRequired, present('reply_route'), 'reply_route'),
      assertWhen(not(routeRequired), absent('reply_route'), 'reply_route'),
      assertWhen(any(...['case_8', 'case_11', 'case_12', 'case_13'].map((branch) => present('body.' + branch))),
        all(present('source.case_1'), absent('metadata')), 'source'),
    ],
  },
  'relocation-stream-record-order': { streamOrder: 'relocation-stream-record-order' },
  'relocation-stream-participant-order-unique': { streamUnique: 'relocation-stream-participant-order-unique' },
  'relocation-stream-envelope-size': { streamSize: { rule: 'relocation-stream-envelope-size', max: { $bound: 'relocationEnvelopeBytes' } } },
  'relocation-stream-crc32c': { streamCrc: 'relocation-stream-crc32c' },
  'relocation-stream-trailing-bytes': { streamTrailing: 'relocation-stream-trailing-bytes' },
  'relocation-data-payload-frame': { frameDescriptorBody: 'record.body' },
  'relocation-record-incomplete': { streamIncomplete: 'relocation-record-incomplete' },
  'relocation-record-header-size': { streamHeader: { rule: 'relocation-record-header-size', max: { $bound: 'relocationRecordHeaderBytes' } } },
  'saved-work-order-domain': { streamOrderDomain: { rule: 'saved-work-order-domain', first: 'saved_work', second: 'pending_timer_tick' } },
  'relocation-saved-work-payload-length-matches-descriptor': {
    streamPayload: {
      rule: 'relocation-saved-work-payload-length-matches-descriptor',
      length: 'payload_length', record: 'saved_work', body: 'saved_work.record.body', descriptor: 'payload_descriptor',
    },
  },
  'relocation-source-sender': assertion(null, equal('sender_role', enumValue('RELOCATION_ROLE_SOURCE')), 'sender_role'),
  'relocation-target-sender': assertion(null, equal('sender_role', enumValue('RELOCATION_ROLE_TARGET')), 'sender_role'),
  'route-mesh-complete-message-size-absent': structure('normalized_effective_max_message_bytes'),
  'reply-existing-has-no-application-payload': assertion(
    any(equal('tail.case_5.create_result', enumValue('USER_SPOT_CREATE_RESULT_EXISTING')), present('tail.case_7.creation.case_1')),
    absent('payload_descriptor'), 'payload_descriptor',
  ),
  'bound-session-replied-integrity': assertion(
    present('tail.otherwise_case.bound_session_replied'),
    all(
      { op: 'context', name: 'originalOperationKind', value: enumValue('MESH_OPERATION_KIND_ACTOR_REQUEST') },
      equal('terminal_result', enumValue('REQUEST_TERMINAL_RESULT_OK')), absent('payload_descriptor'),
    ), 'tail',
  ),
  'joined-actor-identity': assertion(
    present('previous'),
    sameActor('previous', 'current'), 'previous',
  ),
  'left-actor-identity': assertion(
    null, sameActor('previous', 'current'), 'previous',
  ),
  'session-relocation-commit-generation': assertion(
    null,
    { op: 'greater', path: 'target_authority_owner_generation', value: { field: 'previous_authority_owner_generation' } },
  'target_authority_owner_generation',
  ),
  'relocation-source-initiator': assertion(
    null, equal('initiator_role', enumValue('RELOCATION_ROLE_SOURCE')), 'initiator_role',
  ),
  'join-relocation-saved-work': assertion(null, all(
    equal('payload_descriptor.packet_name', { $constant: 'joinRecoveryPacketName' }),
    equal('payload_descriptor.content_type', { $constant: 'joinRecoveryContentType' }),
  ), 'payload_descriptor'),
  'join-relocation-saved-work-metadata': {
  encodedBytesLimit: { $bound: 'joinRelocationMetadataBytes' },
  ...assertion(null, any(
    equal('relocation_content_type', { $constant: 'joinRelocationRecreateContentType' }),
    equal('relocation_content_type', { $constant: 'joinRelocationSnapshotContentType' }),
  ), 'relocation_content_type'),
},
'join-relocation-frozen-shape': assertion(
  present('body.join_relocation_saved_work'),
  all(present('source.case_1'), absent('metadata'), absent('operation_id'), absent('reply_route'), absent('operation_kind')),
'body.join_relocation_saved_work',
),
'relocation-data-excludes-join-attachment': assertion(
  null, absent('record.body.join_relocation_saved_work'), 'record.body',
),
  "actor-control-data": {"oneof": {"name": "actor-control-data", "required": true}},
  "actor-create-terminal": {"oneof": {"name": "actor-create-terminal", "required": true}},
  "actor-join-reply-tail": {"oneof": {"name": "actor-join-reply-tail", "required": true}},
  "bound-session-binding-transition": {"oneof": {"name": "bound-session-binding-transition", "required": true}},
  "channel-vector": {"name": "channel-vector"},
  "client-server-admission": {"oneof": {"name": "client-server-admission", "required": true}},
  "cold-activation-reply-context": {"oneof": {"name": "cold-activation-reply-context", "required": true}},
  "creation-operation-terminal-v2": {"name": "creation-operation-terminal-v2"},
  "creation-terminal-shape": {"constraints": [{"kind": "terminal-success-shape", "requires": [{"present": "creation"}], "when": {"enumName": "REQUEST_TERMINAL_RESULT_OK", "field": "terminal_result"}}, {"kind": "terminal-failure-shape", "requires": [{"absent": "creation"}, {"absent": "payload_descriptor"}], "when": {"field": "terminal_result", "notEnumName": "REQUEST_TERMINAL_RESULT_OK"}}, {"kind": "existing-has-no-application-payload", "requires": [{"absent": "payload_descriptor"}], "when": {"oneofCase": "case_1", "path": "creation"}}]},
  "creation-operation-terminal-v2-encoded-size": {"maxEncodedBytes": {"$bound": "creationTerminalEnvelopeBytes"}},
  "payload-descriptor-inline": {"payload": {"bytes": "payload", "descriptor": "payload_descriptor", "kind": "inline", "name": "payload-descriptor-inline"}},
  "descriptor-extension-encoded-size": {"maxEncodedBytes": {"$bound": "descriptorEnvelopeBytes"}},
  "descriptor-extension": {"name": "descriptor-extension"},
  "frozen-record-body": {"oneof": {"name": "frozen-record-body", "required": true}},
  "frozen-reply-route": {"oneof": {"contexts": [{"enum": "mesh-operation-kind", "name": "originalOperationKind", "source": {"enclosingField": "operation_kind"}}], "name": "frozen-reply-route", "required": true}},
  "frozen-source-identity": {"oneof": {"name": "frozen-source-identity", "required": true}},
  "instance-activation-recovery-v2-encoded-size": {"maxEncodedBytes": {"$bound": "creationIntentBytes"}},
  "instance-activation-recovery-v2": {"name": "instance-activation-recovery-v2"},
  "instance-route-v1": {"oneof": {"name": "instance-route-v1", "required": true}},
  "message-follow-route": {"oneof": {"name": "message-follow-route", "required": true}},
  "message-follow-route-v1-encoded-size": {"maxEncodedBytes": {"$bound": "messageFollowControlEnvelopeBytes"}},
  "message-follow-route-v1": {"name": "message-follow-route-v1"},
  "metadata-frame": {"name": "metadata-frame"},
  "not-both-zero": {"constraints": [{"kind": "not-both-zero"}]},
  "operation-id": {"name": "operation-id"},
  "relocation-chunk-vector-v1": {"name": "relocation-chunk-vector-v1"},
  "relocation-id": {"name": "relocation-id"},
  "relocation-object-identity": {"oneof": {"name": "relocation-object-identity", "required": true}},
  "relocation-record-header": {"name": "relocation-record-header", "oneof": {"name": "relocation-record-header", "required": true}},
  "reply-relay-context": {"oneof": {"name": "reply-relay-context", "required": true}},
  "request-specific-tail": {"oneof": {"contexts": [{"enum": "mesh-operation-kind", "name": "originalOperationKind", "source": {"context": "originalOperationKind"}}, {"enum": "request-terminal-result", "name": "terminalResult", "source": {"enclosingField": "terminal_result"}}], "name": "request-specific-tail", "required": true}},
  "send-ready-destination": {"oneof": {"name": "send-ready-destination", "required": true}},
  "service-admission": {"name": "service-admission", "oneof": {"name": "service-admission", "required": true}},
  "service-admission-encoded-size": {"maxEncodedBytes": {"$bound": "descriptorEnvelopeBytes"}},
  "payload-descriptor-frame": { frameRule: "payload-descriptor-frame" },
  "payload-frame-size": { frameSizeRule: "payload-frame-size" },
  "ServiceRecord": {"oneof": {"name": "ServiceRecord", "required": true}},
  "session-relocation-route-update": {"oneof": {"name": "session-relocation-route-update", "required": true}},
  "sorted-text8-vector": {"name": "sorted-text8-vector"},
  "stateful-capability-vector": {"name": "stateful-capability-vector"},
  "durable-instance-activation-recovery-v2": {"durable": {"magic": "5a4c4941", "maxEnvelopeBytes": {"$bound": "creationIntentEnvelopeBytes"}, "name": "instance-activation-recovery-v2"}},
  "durable-relocation-data-chunk-v2": {"durable": {"magic": "5a4c5443", "maxEnvelopeBytes": {"$bound": "relocationChunkEnvelopeBytes"}, "name": "relocation-data-chunk-v2"}},
  "durable-relocation-manifest-v2": {"durable": {"magic": "5a4c544d", "maxEnvelopeBytes": {"$bound": "relocationManifestBytes"}, "name": "relocation-manifest-v2"}},
};

export const runtimeRules = {
  "checksum-framing": {"owner": "framework/doc/framework/common/spec/server/02-channel-transport/06-wire-protocol.en.md#crc-32c-convention-and-capability", "tuple": []},
  "checksum-order": {"owner": "framework/doc/framework/common/spec/server/02-channel-transport/06-wire-protocol.en.md#crc-32c-convention-and-capability", "tuple": []},
  "replacement-binding-installed-before-send": {"owner": "framework/doc/framework/common/spec/server/04-session/02-session-actor-binding.en.md#6-rebind-and-replacing-the-previous-connection", "tuple": []},
  "one-way-does-not-delay-bind-terminal": {"owner": "framework/doc/framework/common/spec/server/04-session/02-session-actor-binding.en.md#6-rebind-and-replacing-the-previous-connection", "tuple": []},
  "transport-source-matches-actor-authority-target": {"owner": "framework/doc/framework/common/spec/server/04-session/02-session-actor-binding.en.md#6-rebind-and-replacing-the-previous-connection", "tuple": []},
  "receiver-applies-only-to-exact-retired-binding": {"owner": "framework/doc/framework/common/spec/server/04-session/02-session-actor-binding.en.md#6-rebind-and-replacing-the-previous-connection", "tuple": []},
  "same-current-physical-session-is-idempotent-and-does-not-self-notify": {"owner": "framework/doc/framework/common/spec/server/04-session/02-session-actor-binding.en.md#6-rebind-and-replacing-the-previous-connection", "tuple": []},
  "receiver-enters-closing-before-callback-and-rejects-new-inbound-application-dispatch": {"owner": "framework/doc/framework/common/spec/server/04-session/02-session-actor-binding.en.md#6-rebind-and-replacing-the-previous-connection", "tuple": []},
  "callback-terminal-then-fixed-100ms-delay-then-framework-close": {"owner": "framework/doc/framework/common/spec/server/04-session/02-session-actor-binding.en.md#6-rebind-and-replacing-the-previous-connection", "tuple": [100]},
  "delay-uses-nonblocking-timer-never-sleep-or-serial-lane-occupation": {"owner": "framework/doc/framework/common/spec/server/04-session/02-session-actor-binding.en.md#6-rebind-and-replacing-the-previous-connection", "tuple": []},
  "timer-revalidates-exact-retired-session-before-close": {"owner": "framework/doc/framework/common/spec/server/04-session/02-session-actor-binding.en.md#6-rebind-and-replacing-the-previous-connection", "tuple": []},
  "replacement-notification-one-way-submit": {"owner": "framework/doc/framework/common/spec/server/04-session/02-session-actor-binding.en.md#6-rebind-and-replacing-the-previous-connection", "tuple": []},
  "physical-close-cleans-other-bindings-without-removing-replacement": {"owner": "framework/doc/framework/common/spec/server/04-session/02-session-actor-binding.en.md#6-rebind-and-replacing-the-previous-connection", "tuple": []},
  "callback-notification-or-close-failure-does-not-rollback-replacement": {"owner": "framework/doc/framework/common/spec/server/04-session/02-session-actor-binding.en.md#6-rebind-and-replacing-the-previous-connection", "tuple": []},
  "reply-only-to-matching-relocationPrepare": {"owner": "framework/doc/framework/common/spec/server/02-channel-transport/06-wire-protocol.en.md#relocation-manifest-and-direct-chunk-transfer", "tuple": []},
  "target-cleans-partial-chunks-and-prepared-resources-before-send": {"owner": "framework/doc/framework/common/spec/server/02-channel-transport/06-wire-protocol.en.md#relocation-manifest-and-direct-chunk-transfer", "tuple": []},
  "source-restores-captured-payload-and-finishes-operation-failure": {"owner": "framework/doc/framework/common/spec/server/05-location-relocation/04-relocation-flow.en.md#9-timeout-failure-and-cancellation", "tuple": []},
  "authority-operation-state-integrity": {"owner": "framework/doc/framework/common/spec/server/05-location-relocation/01-location-runtime.en.md#32-object-re-creation-and-owner-change-use-different-generation-numbers", "tuple": []},
  "spot-authority-aggregate-integrity": {"owner": "framework/doc/framework/common/spec/server/05-location-relocation/01-location-runtime.en.md#32-object-re-creation-and-owner-change-use-different-generation-numbers", "tuple": []},
  "relocation-saved-work-integrity": {"owner": "framework/doc/framework/common/spec/server/05-location-relocation/04-relocation-flow.en.md#42-stop-source-execution-not-message-reception", "tuple": []},
  "location-relocation-storage-integrity": {"owner": "framework/doc/framework/common/spec/server/05-location-relocation/01-location-runtime.en.md#34-how-different-languages-read-and-write-the-same-redis-record", "tuple": []},
  "reply-relay-context-integrity": {"owner": "framework/doc/framework/common/spec/server/02-channel-transport/06-wire-protocol.en.md#terminal-completion-tracking", "tuple": ["terminalReceived", "alreadyTerminal"]},
  "instance-placement-authority-fence": {"owner": "framework/doc/framework/common/spec/server/02-channel-transport/06-wire-protocol.en.md#command-39-route-kind", "tuple": []},
  "actor-route-authority-fence": {"owner": "framework/doc/framework/common/spec/server/02-channel-transport/06-wire-protocol.en.md#receiver-stable-type-resolution", "tuple": []},
  "instance-operation-timeout-ownership": {"owner": "framework/doc/framework/common/spec/server/03-spot-actor/06-spot-address-messaging.en.md#5-direct-call-to-an-existing-owner-and-the-completion-boundary", "tuple": []},
  "user-spot-terminal-operation-integrity": {"owner": "framework/doc/framework/common/spec/server/02-channel-transport/06-wire-protocol.en.md#command-47--remote-create", "tuple": []},
  "actor-create-terminal-operation-integrity": {"owner": "framework/doc/framework/common/spec/server/05-location-relocation/01-location-runtime.en.md#7-creating-an-actor-or-user-spot", "tuple": [{"$bound": "creationTerminalEnvelopeBytes"}, 300000]},
  "relocation-authority-phase-boundaries": {"owner": "framework/doc/framework/common/spec/server/05-location-relocation/04-relocation-flow.en.md#44-ordered-relay-and-one-way-cutover", "tuple": ["preparing", "captured", "prepared", "committed", "completed", "aborted"]},
  "complete-message-bound-integrity": {"owner": "framework/doc/framework/common/spec/server/02-channel-transport/06-wire-protocol.en.md#decode-validation-and-size-limits", "tuple": [0, {"$bound": "uint32Max"}]},
  "route-mesh-message-size-integrity": {"owner": "framework/doc/framework/common/spec/server/02-channel-transport/06-wire-protocol.en.md#decode-validation-and-size-limits", "tuple": ["routeMesh"]},
  "relocation-handoff-integrity": {"owner": "framework/doc/framework/common/spec/server/05-location-relocation/04-relocation-flow.en.md#42-stop-source-execution-not-message-reception", "tuple": []},
  "relocation-target-attempt-integrity": {"owner": "framework/doc/framework/common/spec/server/05-location-relocation/04-relocation-flow.en.md#44-ordered-relay-and-one-way-cutover", "tuple": []},
  "relocation-coordinator-authorization-integrity": {"owner": "framework/doc/framework/common/spec/server/05-location-relocation/04-relocation-flow.en.md#45-only-the-prepared-target-changes-the-location-store", "tuple": []},
  "bound-session-reply-order-integrity": {"owner": "framework/doc/framework/common/spec/server/04-session/02-session-actor-binding.en.md#5-bind-and-relay", "tuple": []},
  "bound-session-relocation-barrier-integrity": {"owner": "framework/doc/framework/common/spec/server/04-session/02-session-actor-binding.en.md#83-sealing-an-already-cleaned-binding", "tuple": []},
  "transport-admission-integrity": {"owner": "framework/doc/framework/common/spec/server/02-channel-transport/06-wire-protocol.en.md#admission-procedure", "tuple": [{"$constant": "requiredCapability"}]},
  "frozen-record-integrity": {"owner": "framework/doc/framework/common/spec/server/05-location-relocation/04-relocation-flow.en.md#42-stop-source-execution-not-message-reception", "tuple": []},
  "durable-operation-identity-integrity": {"owner": "framework/doc/framework/common/spec/server/02-channel-transport/06-wire-protocol.en.md#11-request-terminal-identity", "tuple": []},
  "owner-lease-timing-integrity": {"owner": "framework/doc/framework/common/spec/server/05-location-relocation/01-location-runtime.en.md#5-execution-rights-and-admission-during-a-store-outage", "tuple": [ownerLeaseRenewIntervalMs, ownerLeaseTtlMs, ownerLeaseRenewTimeoutMs, ownerLeaseFencingMarginMs]},
  "local-creation-publication-integrity": {"owner": "framework/doc/framework/common/spec/server/05-location-relocation/01-location-runtime.en.md#7-creating-an-actor-or-user-spot", "tuple": []},
  "contract-amendment-limit-integrity": {"owner": "framework/doc/framework/common/spec/server/05-location-relocation/01-location-runtime.en.md#4-finding-running-nodes-and-their-capabilities", "tuple": []},
  "actor-retire-membership-integrity": {"owner": "framework/doc/framework/common/spec/server/05-location-relocation/04-relocation-flow.en.md#45-only-the-prepared-target-changes-the-location-store", "tuple": []},
  "stateful-capability-integrity": {"owner": "framework/doc/framework/common/spec/server/05-location-relocation/01-location-runtime.en.md#4-finding-running-nodes-and-their-capabilities", "tuple": []},
  "relocation-application-state-integrity": {"owner": "framework/doc/framework/common/spec/server/05-location-relocation/04-relocation-flow.en.md#42-stop-source-execution-not-message-reception", "tuple": []},
  "framework-json-v1-integrity": {"owner": "framework/doc/framework/common/spec/server/00-foundation/05-message-model.en.md#5-the-framework-json-v1-typed-payload-profile", "tuple": ["application/json"]},
  "service-admission-update-integrity": {"owner": "framework/doc/framework/common/spec/server/02-channel-transport/06-wire-protocol.en.md#descriptorrevision-ordering", "tuple": ["weight"]},
};

export const durableProtocol = { formatVersion: 2, flags: 0 };
