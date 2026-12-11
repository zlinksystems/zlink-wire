import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { goldenDirectory, schemaDirectory } from './paths.mjs';
import { BOUNDS, CONSTANTS } from '../generated/validators/ts/service_wire_validator.generated.ts';

const readGolden = (name) => JSON.parse(fs.readFileSync(path.join(goldenDirectory, name + '.json'), 'utf8'));
const proto = path.join(schemaDirectory, 'service-wire-v1.proto');
const pkg = 'zlink.framework.service.v1';

export function protobufFixture(mode, type, input) {
  return execFileSync(process.env.PROTOC || 'protoc', ['-I', schemaDirectory, `--${mode}=${pkg}.${type}`, proto], { input });
}

function textProto(dto) {
  return Object.entries(dto).flatMap(([name, values]) => (Array.isArray(values) ? values : [values]).map((value) => {
    const field = name.replace(/[A-Z]/g, (c) => '_' + c.toLowerCase());
    if (value instanceof Uint8Array) {
      const escaped = Array.from(value, (byte) => '\\' + byte.toString(8).padStart(3, '0')).join('');
      return `${field}: "${escaped}"`;
    }
    if (typeof value === 'object') return `${field} { ${textProto(value)} }`;
    return `${field}: ${typeof value === 'string' ? JSON.stringify(value) : value}`;
  })).join('\n');
}

export function encodeFixture(type, dto) {
  return protobufFixture('encode', type, textProto(dto));
}

export function legacyJoinRecoveryDto() {
  const { canonical } = readGolden('zljr-v1');
  const bytes = Buffer.from(canonical.hex, 'hex');
  assert.equal(bytes.subarray(152, 157).toString('hex'), '5a4c4a5201');
  const endMetadata = 169 + bytes.readUInt32BE(157);
  const endRequest = endMetadata + bytes.readUInt32BE(161);
  const endReply = endRequest + bytes.readUInt32BE(165);
  assert.equal(endReply, bytes.length);
  const decoded = JSON.parse(bytes.subarray(169, endMetadata));
  assert.deepEqual(decoded, canonical.decoded.metadata);
  const request = bytes.subarray(endMetadata, endRequest);
  const reply = bytes.subarray(endRequest, endReply);
  assert.equal(request.toString('hex'), canonical.decoded.requestHex);
  assert.equal(reply.toString('hex'), canonical.decoded.replyHex);
  const input = decoded.Request;
  const source = {
    sourceNodeRid: Buffer.from(bytes.subarray(5, 11).toString('ascii'), 'hex'),
    sourceNodeGeneration: bytes.readBigUInt64BE(11),
    sourceOwnerId: bytes.subarray(20, 27).toString('utf8'),
    sourceOwnerLeaseGeneration: bytes.readBigUInt64BE(27),
  };
  assert.equal(source.sourceNodeRid.toString('base64'), input.SourceNodeRid);
  assert.equal(source.sourceNodeGeneration, BigInt(input.ActorNodeGeneration));
  assert.equal(source.sourceOwnerId, input.RelocationCoordinatorOwnerId);
  assert.equal(source.sourceOwnerLeaseGeneration, BigInt(input.RelocationCoordinatorLeaseGeneration));
  const metadata = {
    actorId: input.ActorId,
    actorType: input.ActorType,
    sourceSpotId: input.SourceSpotId,
    actorGeneration: BigInt(input.ActorGeneration),
    actorAuthorityOwnerGeneration: BigInt(input.ActorAuthorityOwnerGeneration),
    expectedOwnerLeaseGeneration: BigInt(input.ExpectedOwnerLeaseGeneration),
    actorNodeGeneration: BigInt(input.ActorNodeGeneration),
    relocationContentType: input.RelocationContentType,
    requestContentType: input.RequestContentType,
    reservationToken: input.ReservationToken,
    reservedPayloadBytes: BigInt(input.ReservedPayloadBytes),
    targetSpotId: decoded.TargetSpotId,
    targetNodeRid: Buffer.from(decoded.TargetNodeRid, 'base64'),
    targetNodeGeneration: BigInt(decoded.TargetNodeGeneration),
    targetSpotGeneration: BigInt(decoded.TargetSpotGeneration),
    targetAuthorityOwnerGeneration: BigInt(decoded.TargetAuthorityOwnerGeneration),
    targetSpotAuthorityOwnerGeneration: BigInt(input.TargetSpotAuthorityOwnerGeneration),
    coordinator: {
      coordinatorOwnerId: input.RelocationCoordinatorOwnerId,
      coordinatorLeaseGeneration: BigInt(input.RelocationCoordinatorLeaseGeneration),
      coordinatorNodeRid: Buffer.from(input.RelocationCoordinatorNodeRid, 'base64'),
      coordinatorNodeGeneration: BigInt(input.RelocationCoordinatorNodeGeneration),
      expectedAuthorityStoreVersion: input.RelocationCoordinatorExpectedAuthorityStoreVersion,
    },
  };
  for (const name of ['TargetNodeRid', 'TargetNodeGeneration', 'TargetSpotGeneration', 'TargetAuthorityOwnerGeneration']) {
    assert.equal(decoded[name], input[name]);
  }
  const id = (uuid) => {
    const hex = uuid.replaceAll('-', '');
    assert.equal(hex.length, 32);
    return { high: BigInt('0x' + hex.slice(0, 16)), low: BigInt('0x' + hex.slice(16)) };
  };
  assert.equal(canonical.decoded.packetName, CONSTANTS.joinRecoveryPacketName);
  const frozenRecord = {
    source: { case_1: source },
    body: { joinRelocationSavedWork: {
      relocation: id(input.RelocationAggregateId),
      handoffId: id(input.HandoffId),
      operation: { high: BigInt(decoded.OperationIdHigh), low: BigInt(decoded.OperationIdLow) },
      payloadDescriptor: {
        packetName: CONSTANTS.joinRecoveryPacketName,
        contentType: CONSTANTS.joinRecoveryContentType,
      },
    } },
  };
  return { frozenRecord, attachment: { metadata, request, replyContentType: decoded.ReplyContentType, reply } };
}

export function verifyZljrV2() {
  const golden = JSON.parse(fs.readFileSync(new URL('./fixtures/join-recovery-test.json', import.meta.url)));
  const { frozenRecord, attachment } = legacyJoinRecoveryDto();
  const payload = Buffer.from(golden.attachmentHex, 'hex');
  const header = Buffer.from(golden.headerHex, 'hex');
  assert.equal(encodeFixture('JoinRelocationSavedWorkPayload', attachment).toString('hex'), golden.attachmentHex);
  const dto = { payloadLength: BigInt(payload.length), savedWork: { participantId: 1n, order: 1n, record: frozenRecord } };
  assert.equal(encodeFixture('RelocationRecordHeader', dto).toString('hex'), golden.headerHex);
  for (const [type, bytes] of [['RelocationRecordHeader', header], ['JoinRelocationSavedWorkPayload', payload]]) {
    const decoded = protobufFixture('decode', type, bytes);
    if (type === 'RelocationRecordHeader') assert.match(decoded.toString(), /join_relocation_saved_work \{/);
    assert.deepEqual(protobufFixture('encode', type, decoded), bytes);
  }
  assert.equal(encodeFixture('JoinRelocationSavedWorkMetadata', attachment.metadata).length, golden.metadataBytes);
  assert.equal(payload.includes(Buffer.from('ZLJR')), false);
  assert.ok(header.length <= BOUNDS.relocationRecordHeaderBytes);
  return { golden, dto, attachment, header, payload };
}
