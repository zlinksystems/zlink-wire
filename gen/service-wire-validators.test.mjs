// Self-test of the generator: builds the IR, emits the TypeScript validator, imports it, then derives valid samples and
// one violating mutation per rule from the IR itself and runs them through the emitted code.
//   node --test gen/service-wire-validators.test.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { loadIr, defaultPaths } from './service-wire-ir.mjs';
import { emitTypeScript } from './emit-typescript.mjs';
import { generate } from './generate-service-wire-validators.mjs';
import { repositoryRoot } from './paths.mjs';
import { encodeFixture, protobufFixture, verifyZljrV2 } from './zljr-v2-fixture.mjs';
import { runtimeRules } from './service-wire-rule-catalog.mjs';
import { terminalFailureFixtures } from './terminal-failure-fixtures.mjs';

const ir = loadIr(defaultPaths(repositoryRoot));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'zlink-wire-validator-test-'));
const file = path.join(tmp, 'validator.generated.ts');
fs.writeFileSync(file, emitTypeScript(ir));
const V = await import(pathToFileURL(file).href);
test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const js = (n) => n.replace(/_([a-z])/g, (_, c) => c.toUpperCase());
const INT64 = new Set(['uint64', 'int64', 'sint64', 'fixed64', 'sfixed64']);
const big = (f) => f.kind === 'scalar' && INT64.has(f.type);
const num = (f, n) => (big(f) ? BigInt(n) : Number(n));
const I64 = [-(2n ** 63n), 2n ** 63n - 1n], I32 = [-(2n ** 31n), 2n ** 31n - 1n];
const RANGE = { uint32: [0n, 0xffffffffn], fixed32: [0n, 0xffffffffn], uint64: [0n, 2n ** 64n - 1n], fixed64: [0n, 2n ** 64n - 1n], int64: I64, sint64: I64, sfixed64: I64, int32: I32, sint32: I32, sfixed32: I32 };

// ---- sample builder: a valid object (and context) for a message ----------------------------------------
function validValue(f) {
  const r = f.rule;
  if (f.type === 'string') return 'a'.repeat(Math.max(Number(r?.minBytes ?? 0), 1));
  if (f.type === 'bytes') return new Uint8Array(Math.max(Number(r?.minBytes ?? 0), 1));
  if (f.type === 'bool') return false;
  const lo = r?.min !== undefined ? BigInt(r.min) : 0n;
  return num(f, lo === 0n && r?.ruleName?.startsWith('nonzero') ? 1n : lo);
}

function sample(name, cvOut = {}) {
  const m = ir.messages.get(name);
  const obj = {};
  const ctx = { serializedSize: (name, value) => encodeFixture(name, value).length };
  for (const f of m.fields) {
    if (f.oneof) continue;
    const key = js(f.name);
    if (f.kind === 'message') {
      if (f.required) {
        const s = sample(f.typeMessage, cvOut);
        obj[key] = s.obj; Object.assign(ctx, s.ctx);
        for (const o of ir.messages.get(f.typeMessage).oneofs) for (const cx of o.contexts) {
          const first = o.members[0];
          const v = cx.caseValues[first]?.[0];
          if (v !== undefined) { if (cx.source.enclosingField) obj[js(cx.source.enclosingField)] = v; else (ctx.contexts ??= {})[cx.name] = v; }
        }
      }
    } else if (f.closedEnum && !f.optional) obj[key] = f.closedEnum.allowed[0];
    else if (f.const !== undefined) obj[key] = f.const;
    else if (f.required || (f.rule && !f.optional)) obj[key] = validValue(f);
    if (f.constraints.some((c) => c.kind === 'contains-protocol-required-capability')) obj[key] = { items: [V.CONSTANTS.requiredCapability] };
  }
  for (const o of m.oneofs) {
    const first = o.members[0];
    const f = m.fields.find((x) => x.name === first);
    obj[js(first)] = f.kind === 'message' ? (() => { const s = sample(f.typeMessage, cvOut); Object.assign(ctx, s.ctx); return s.obj; })() : validValue(f);
  }
  if (m.frame) ctx.payloadBytes = 0;
  if (m.payload?.kind === 'frame' && m.payload.frame === 'required') {
    obj[js(m.payload.descriptor)] = sample('PayloadDescriptor').obj;
  }
  if (name === 'MetadataFrame') obj.items = [sample('MetadataEntry').obj];
  if (m.checks.some((check) => check.rule === 'relocation-target-sender')) obj.senderRole = 3;
  if (name === 'SessionRelocationRouteUpdate.Case1') obj.targetAuthorityOwnerGeneration = 2n;
  if (name === 'ReplyRelay') obj.context = { case_2: sample('ReplyRelayContext.Case2').obj };
  if (name === 'JoinRelocationSavedWork') obj.payloadDescriptor = {
    packetName: V.CONSTANTS.joinRecoveryPacketName, contentType: V.CONSTANTS.joinRecoveryContentType,
  };
  if (name === 'JoinRelocationSavedWorkMetadata') obj.relocationContentType = V.CONSTANTS.joinRelocationSnapshotContentType;
  for (const c of m.constraints) if (c.kind === 'terminal-success-shape') for (const r of c.requires) if (r.present) { const f = m.fields.find((x) => x.name === r.present); obj[js(r.present)] = sample(f.typeMessage).obj; }
  for (const c of m.constraints) if (c.kind === 'not-both-zero') { const f = m.fields.find((x) => x.type !== 'string' && x.type !== 'bytes' && x.kind === 'scalar'); obj[js(f.name)] = num(f, 1); }
  return { obj, ctx };
}

let ran = 0;
const expectFail = (msg, obj, ctx, rule, field, what) => {
  const e = V.validators[msg](obj, ctx);
  assert.ok(e, `${msg}: ${what} must be rejected`);
  assert.equal(e.rule, rule, `${msg}: ${what} rule`);
  assert.equal(e.field, field, `${msg}: ${what} field`);
  ran++;
};

test('every message has a valid sample the emitted validator accepts', () => {
  let n = 0;
  for (const m of ir.messages.values()) {
    const { obj, ctx } = sample(m.name);
    // union members that need a parent enclosing-field context are validated through the parent below
    if (m.oneofs.some((o) => o.contexts.length)) continue;
    assert.equal(V.validators[m.name](obj, ctx), null, `${m.name} sample rejected: ${JSON.stringify(V.validators[m.name](obj, ctx))}`);
    n++;
  }
  assert.equal(n, 170, `validated ${n} messages`);
});

test('field rules reject their violations (per rule, derived from the IR)', () => {
  for (const m of ir.messages.values()) {
    if (m.oneofs.some((o) => o.contexts.length)) continue;
    for (const f of m.fields) {
      if (f.oneof) continue;
      const key = js(f.name);
      const mut = (value) => { const s = sample(m.name); if (value === undefined) delete s.obj[key]; else s.obj[key] = value; return s; };
      if (f.required) { const s = mut(undefined); expectFail(m.name, s.obj, s.ctx, 'required', key, `${f.name} missing`); }
      const r = f.rule;
      if (r && f.kind === 'scalar' && !f.repeated && f.const === undefined) {
        if (f.type === 'string') {
          if (r.minBytes !== undefined && Number(r.minBytes) > 0) { const s = mut(''); expectFail(m.name, s.obj, s.ctx, r.ruleName, key, `${f.name} empty`); }
          if (r.maxBytes !== undefined && Number(r.maxBytes) < 200000) { const s = mut('a'.repeat(Number(r.maxBytes) + 1)); expectFail(m.name, s.obj, s.ctx, r.ruleName, key, `${f.name} too long`); }
          if (r.noNul) { const s = mut('a\u0000'); expectFail(m.name, s.obj, s.ctx, r.ruleName, key, `${f.name} NUL`); }
          if (r.maxBytes !== undefined && Number(r.maxBytes) > 1) { const s = mut('é'.repeat(Math.floor(Number(r.maxBytes) / 2) + 1)); if (Number(r.maxBytes) < 200000) expectFail(m.name, s.obj, s.ctx, r.ruleName, key, `${f.name} multibyte too long`); }
        } else if (f.type === 'bytes') {
          if (r.minBytes !== undefined && Number(r.minBytes) > 0) { const s = mut(new Uint8Array(Number(r.minBytes) - 1)); expectFail(m.name, s.obj, s.ctx, r.ruleName, key, `${f.name} short bytes`); }
          if (r.maxBytes !== undefined && Number(r.maxBytes) < 200000) { const s = mut(new Uint8Array(Number(r.maxBytes) + 1)); expectFail(m.name, s.obj, s.ctx, r.ruleName, key, `${f.name} long bytes`); }
        } else {
          const [tmin, tmax] = RANGE[f.type] ?? [null, null];
          if (r.min !== undefined && (tmin === null || BigInt(r.min) > tmin)) { const s = mut(num(f, BigInt(r.min) - 1n)); expectFail(m.name, s.obj, s.ctx, r.ruleName, key, `${f.name} below min`); }
          if (r.max !== undefined && (tmax === null || BigInt(r.max) < tmax)) { const s = mut(num(f, BigInt(r.max) + 1n)); expectFail(m.name, s.obj, s.ctx, r.ruleName, key, `${f.name} above max`); }
        }
      }
      if (f.closedEnum && f.const === undefined) {
        for (const bad of [0, 987654]) { const s = mut(bad); expectFail(m.name, s.obj, s.ctx, f.closedEnum.ruleName, key, `${f.name} enum ${bad}`); }
      }
      if (f.const !== undefined) { const s = mut(num(f, 12345)); expectFail(m.name, s.obj, s.ctx, f.ruleNames.const, key, `${f.name} constant`); }
    }
    for (const o of m.oneofs) {
      const key = js(o.name);
      if (o.required) { const s = sample(m.name); for (const mem of o.members) delete s.obj[js(mem)]; expectFail(m.name, s.obj, s.ctx, o.ruleName ?? o.name, key, 'oneof empty'); }
      if (o.members.length > 1) {
        const s = sample(m.name);
        for (const mem of o.members.slice(0, 2)) { const f = m.fields.find((x) => x.name === mem); s.obj[js(mem)] = f.kind === 'message' ? sample(f.typeMessage).obj : validValue(f); }
        expectFail(m.name, s.obj, s.ctx, o.ruleName ?? o.name, key, 'oneof two members');
      }
    }
    if (m.payload?.kind === 'frame') {
      const s = sample(m.name);
      if (m.payload.body) s.obj.record.body = { case_12: sample('FrozenRecordBody.Case12').obj };
      else delete s.obj[js(m.payload.descriptor)];
      s.ctx.payloadBytes = m.payload.frame === 'required' ? 0 : 1;
      expectFail(m.name, s.obj, s.ctx, 'payload-descriptor-frame', m.frame.field.split('.').map(js).join('.'), 'payload/descriptor mismatch');
    }
    if (m.payload?.kind === 'inline') {
      const s = sample(m.name); s.obj[js(m.payload.bytes)] = new Uint8Array(1);
      expectFail(m.name, s.obj, s.ctx, 'payload-descriptor-inline', js(m.payload.bytes), 'inline payload without descriptor');
    }
    if (m.constraints.some((c) => c.kind === 'not-both-zero')) {
      const s = sample(m.name); for (const f of m.fields) s.obj[js(f.name)] = num(f, 0);
      expectFail(m.name, s.obj, s.ctx, 'not-both-zero', '', 'both zero');
    }
  }
  assert.ok(ran > 600, `ran ${ran} negative cases`);
});

test('message constraints: sorted/unique vectors, max items, terminal shape', () => {
  const v = V.validators;
  assert.equal(v.SortedText8Vector({ items: ['a', 'b'] }), null);
  assert.equal(v.SortedText8Vector({ items: ['b', 'a'] }).rule, 'sorted-text8-vector-items-order');
  assert.equal(v.SortedText8Vector({ items: ['a', 'a'] }).rule, 'sorted-text8-vector-items-order');
  assert.equal(v.SortedText8Vector({ items: ['é', 'z'] }).rule, 'sorted-text8-vector-items-order'); // UTF-8 byte order: z (7a) < é (c3 a9)
  assert.equal(v.SortedText8Vector({ items: ['z', 'é'] }), null);
  assert.equal(v.SortedText8Vector({ items: Array.from({ length: 1025 }, (_, i) => String(i).padStart(5, '0')) }).rule, 'sorted-text8-vector-count');
  assert.equal(v.SortedText8Vector({ items: [''] }).rule, 'text8-items');
  assert.equal(v.MetadataFrame({ items: [{ key: 'k', value: 'a' }, { key: 'k', value: 'b' }] }).rule, 'metadata-frame-items-order');
  assert.equal(v.MetadataFrame({ items: [{ key: 'k', value: 'a' }, { key: 'j', value: 'b' }] }), null);
  const base = sample('CreationOperationTerminalV2').obj;
  assert.equal(v.CreationOperationTerminalV2(base, sample('CreationOperationTerminalV2').ctx), null);
  assert.equal(v.CreationOperationTerminalV2({ ...base, creation: undefined }).rule, 'creation-terminal-shape');
  ran += 9;
});

test('nested paths and enclosing-field oneof contexts (FrozenRecord.replyRoute must match operationKind)', () => {
  const sr = V.validateServiceRecord({ channelSend: { channelName: '', payloadDescriptor: sample('PayloadDescriptor').obj } }, { payloadBytes: 0 });
  assert.deepEqual(sr, { rule: 'text8', field: 'channelSend.channelName' });
  const fr = ir.messages.get('FrozenRecord');
  const s = sample('FrozenRecord');
  assert.equal(V.validators.FrozenRecord(s.obj, s.ctx), null, JSON.stringify(V.validators.FrozenRecord(s.obj, s.ctx)));
  s.obj.body = { case_2: { payloadDescriptor: s.obj.body.case_1.payloadDescriptor } };
  s.obj.operationId = { high: 1n, low: 0n };
  s.obj.operationKind = 2;
  s.obj.replyRoute = { case_1: { replyRouteId: 1n } };
  assert.equal(V.validators.FrozenRecord(s.obj, s.ctx), null);
  s.obj.operationKind = 3;
  const e = V.validators.FrozenRecord(s.obj, s.ctx);
  assert.equal(e?.rule, 'frozen-reply-route');
  assert.equal(e?.field, 'replyRoute.case_1');
  assert.ok(fr);
  ran += 2;
});

test('durable envelope seal/open and CRC-32C vector', () => {
  assert.equal(V.crc32c(new TextEncoder().encode('123456789')), 0xe3069283);
  const body = new Uint8Array([1, 2, 3, 4, 5]);
  for (const d of Object.keys(V.DURABLE)) {
    const sealed = V.sealDurable(d, body);
    assert.deepEqual(Array.from(V.openDurable(d, sealed).body), [1, 2, 3, 4, 5]);
    const bad = sealed.slice(); bad[bad.length - 1] ^= 1;
    assert.equal(V.openDurable(d, bad).field, 'crc32c');
    const badMagic = sealed.slice(); badMagic[0] ^= 1;
    assert.equal(V.openDurable(d, badMagic).field, 'magic');
  }
  assert.equal(Object.keys(V.DURABLE).length, 3);
  ran += 6;
});

test('command table matches the proto and excludes reserved command IDs', () => {
  const c = Object.values(V.COMMANDS);
  assert.equal(c.length, 40);
  assert.deepEqual(c.map(({ id }) => id), ir.commands.map(({ id }) => id));
  assert.ok(c.every(({ id }) => id !== 26 && id !== 37));
  assert.deepEqual(c.map(({ transfer }) => transfer), ir.commands.map(({ transfer }) => transfer));
  for (const x of c) assert.equal(ir.messages.get(x.message).payload?.kind === 'frame', x.payloadFrame !== 'forbidden');
  assert.equal(V.CONSTANTS.wireMajor, 2);
  assert.equal(V.BOUNDS.relocationRecordHeaderBytes, 16384);
  assert.equal(V.BOUNDS.relocationEnvelopeBytes, 268435456);
  assert.equal(V.BOUNDS.relocationParticipantStateBytes, 67108864);
  console.log(`negative cases executed: ${ran}`);
  assert.equal(V.validators.Hello({ wireMajor: 1, admission: sample('ServiceAdmission').obj }).rule, 'wire-major');
});

for (const [lang, declaration, row, transfer] of [
  ['cpp', /constexpr std::array<command_info_t, \d+> COMMANDS/, /\{(\d+), "([^"]+)", "([^"]+)", "([^"]+)", "([^"]+)", command_transfer::(\w+)\}/g,
    (value) => value.replace(/_([a-z])/g, (_, letter) => letter.toUpperCase())],
  ['cs', /IReadOnlyList<CommandInfo> Commands/, /new\((\d+), "([^"]+)", "([^"]+)", "([^"]+)", "([^"]+)", CommandTransfer\.(\w+)\)/g,
    (value) => value[0].toLowerCase() + value.slice(1)],
  ['java', /List<CommandInfo> COMMANDS/, /new CommandInfo\((\d+), "([^"]+)", "([^"]+)", "([^"]+)", "([^"]+)", CommandTransfer\.(\w+)\)/g,
    (value) => js(value.toLowerCase())],
]) {
  test(`${lang} validator exports the complete command table`, () => {
    const [{ text }] = generate(lang).outputs;
    assert.ok(declaration.test(text), `${lang} command table declaration is missing`);
    const commands = Array.from(text.matchAll(row), ([, id, field, message, layer, payloadFrame, kind]) =>
      [Number(id), field, message, layer, payloadFrame, transfer(kind)]);
    assert.deepEqual(commands, Object.entries(V.COMMANDS).map(([field, info]) =>
      [info.id, field, info.message, info.layer, info.payloadFrame, info.transfer]));
  });
}

const boundaryGolden = JSON.parse(fs.readFileSync(new URL('../golden/protobuf-validator-boundaries-v2.json', import.meta.url)));
const payloadDescriptor = { packetName: 'p', contentType: 'application/octet-stream' };

test('payload bytes and descriptor agree on service and command entry points', () => {
  const nodeSend = { payloadDescriptor };
  for (const payloadBytes of [0, 1]) {
    assert.equal(V.validateServiceRecord({ nodeSend }, { payloadBytes }), null);
    assert.equal(V.validators.NodeSend(nodeSend, { payloadBytes }), null);
    assert.equal(V.validateServiceRecord({ nodeSend: {} }, { payloadBytes })?.rule, 'payload-descriptor-frame');
    assert.equal(V.validators.NodeSend({}, { payloadBytes })?.rule, 'payload-descriptor-frame');
  }
  assert.equal(V.validators.NodeSend(nodeSend), null);

  const livenessProbe = { probeId: 1n };
  assert.equal(V.validators.LivenessProbe(livenessProbe, { payloadBytes: 0 }), null);
  assert.equal(V.validators.LivenessProbe(livenessProbe, { payloadBytes: 1 })?.rule, 'payload-descriptor-frame');
  assert.deepEqual(V.validateServiceRecord({ livenessProbe }, { payloadBytes: 1 }),
    { rule: 'payload-descriptor-frame', field: 'livenessProbe.payloadBytes' });

  const join = sample('ActorJoin').obj;
  for (const payloadBytes of [0, 1]) for (const present of [false, true]) {
    const result = V.validators.ActorJoin({ ...join, payloadDescriptor: present ? payloadDescriptor : undefined }, { payloadBytes });
    assert.equal(result?.rule ?? null, present || payloadBytes === 0 ? null : 'payload-descriptor-frame');
  }
  for (const [payloadBytes, maxPayloadBytes, rule] of [
    [-1, undefined, 'payload-frame-size'],
    [0.5, undefined, 'payload-frame-size'],
    [4294966774, undefined, null],
    [4294966775, undefined, 'payload-frame-size'],
    [128, 128, null],
    [129, 128, 'payload-frame-size'],
  ]) assert.equal(V.validators.NodeSend(nodeSend, { payloadBytes, maxPayloadBytes })?.rule ?? null, rule);
});

test('forbidden policy rejects a descriptor even with zero trailing bytes', async () => {
  // Forbidden commands have no descriptor field in the proto. Exercise the policy branch with a synthetic IR.
  const nodeSend = ir.messages.get('NodeSend');
  const messages = new Map(ir.messages);
  messages.set(nodeSend.name, { ...nodeSend, frame: { ...nodeSend.frame, policy: 'forbidden' } });
  const file = path.join(tmp, 'forbidden-descriptor.ts');
  fs.writeFileSync(file, emitTypeScript({ ...ir, messages }));
  const { validators } = await import(pathToFileURL(file).href);
  assert.equal(validators.NodeSend({}, { payloadBytes: 0 }), null);
  for (const payloadBytes of [0, 1]) {
    assert.deepEqual(validators.NodeSend({ payloadDescriptor }, { payloadBytes }),
      { rule: 'payload-descriptor-frame', field: 'payloadDescriptor' });
  }
});

test('metadata matches the field 13 wire size, rejects empty and measures UTF-8 bytes', async () => {
  const { execFileSync } = await import('node:child_process');
  assert.equal(V.validators.MetadataFrame({ items: [] })?.rule, 'metadata-entry-total');
  const proto = path.join(repositoryRoot, 'schema/channel-header-v1.proto');
  const packageName = /^package ([^;]+);/m.exec(fs.readFileSync(proto, 'utf8'))[1];
  for (const vector of boundaryGolden.metadata) {
    const entry = { key: vector.key, value: vector.unit.repeat(vector.repeat) };
    const wire = execFileSync(process.env.PROTOC || 'protoc', [
      '-I', path.dirname(proto), '--encode=' + packageName + '.ChannelHeader', proto,
    ], { input: `metadata { key: ${JSON.stringify(entry.key)} value: ${JSON.stringify(entry.value)} }` });
    assert.equal(wire.length, vector.encodedBytes);
    assert.equal(V.validators.MetadataFrame({ items: [entry] })?.rule ?? null, vector.error);
  }
  assert.equal(V.validators.MetadataFrame({ items: Array.from({ length: 6 }, (_, i) => ({ key: 'k' + i, value: 'é'.repeat(100) })) })?.rule, 'metadata-entry-total');
});

test('fatal UTF-8 callback preserves replacement character and BOM from wire', () => {
  for (const vector of boundaryGolden.wireUtf8) {
    const bytes = Buffer.from(vector.hex, 'hex');
    assert.equal(bytes[0], 10);
    assert.equal(bytes[1], bytes.length - 2);
    if (vector.value === null) assert.throws(() => V.decodeProtobufUtf8(bytes.subarray(2)), TypeError);
    else assert.equal(V.decodeProtobufUtf8(bytes.subarray(2)), vector.value);
  }
  for (const key of ['\ud800', '\udc00']) assert.equal(V.validators.MetadataEntry({ key, value: '' })?.rule, 'text8');
  assert.equal(V.validators.MetadataEntry({ key: '�', value: '' }), null);
});

test('contextual oneofs require declared context even at standalone entry points', () => {
  const route = { case_1: { replyRouteId: 1n } };
  for (const originalOperationKind of [undefined, 0, 999, 3]) {
    assert.equal(V.validators.FrozenReplyRoute(route, { contexts: { originalOperationKind } })?.rule, 'frozen-reply-route');
  }
  assert.equal(V.validators.FrozenReplyRoute(route)?.rule, 'frozen-reply-route');
  assert.equal(V.validators.FrozenReplyRoute(route, { contexts: { originalOperationKind: 2 } }), null);
  for (const originalOperationKind of [undefined, 999, 6]) {
    assert.equal(V.validators.RequestSpecificTail({ otherwiseCase: {} }, { contexts: { originalOperationKind, terminalResult: 1 } })?.rule, 'request-specific-tail');
  }
  assert.equal(V.validators.RequestSpecificTail({ otherwiseCase: {} }, { contexts: { originalOperationKind: 2, terminalResult: 1 } }), null);
});

test('generation rejects text rules on singular and repeated bytes', () => {
  const { protoFile } = defaultPaths(repositoryRoot);
  const proto = fs.readFileSync(protoFile, 'utf8');
  for (const [original, replacement, field] of [
    ['// text; rules: text8\n    string channel_name = 1;',
      '// bytes; rules: text8\n    bytes channel_name = 1;', 'SendReadyDestination.Case2.channel_name'],
    ['repeated string items = 1;', 'repeated bytes items = 1;', 'SortedText8Vector.items'],
  ]) {
    const messageStart = proto.indexOf('message ' + field.split('.')[0] + ' {');
    const index = proto.indexOf(original, messageStart);
    assert.ok(messageStart >= 0 && index >= messageStart);
    const mutated = path.join(tmp, 'invalid-bytes-rule.proto');
    fs.writeFileSync(mutated, proto.slice(0, index) + replacement + proto.slice(index + original.length));
    assert.throws(() => loadIr({ protoFile: mutated }), (error) =>
      error.message.includes(field) && error.message.includes('bytes fields cannot use utf8 or noNul rules'));
  }
});

test('enclosing context applies to the child oneof without overriding its descendants', async () => {
  const { protoFile } = defaultPaths(repositoryRoot);
  const proto = fs.readFileSync(protoFile, 'utf8');
  const nested = path.join(tmp, 'nested-context.proto');
  const start = proto.indexOf('message FrozenReplyRoute {');
  const index = proto.indexOf('uint64 reply_route_id = 1;', start) + 'uint64 reply_route_id = 1;'.length;
  assert.ok(start >= 0 && index > start);
  fs.writeFileSync(nested, proto.slice(0, index) + `
    // enum; rules: request-terminal-result
    RequestTerminalResult terminal_result = 2;
    // message; rules: -
    RequestSpecificTail tail = 3;
` + proto.slice(index) + `
message ContextProbe {
  // enum; rules: mesh-operation-kind
  MeshOperationKind operation_kind = 1;
  // message; rules: required
  FrozenReplyRoute route = 2;
}
`);
  const target = path.join(tmp, 'nested-context.ts');
  fs.writeFileSync(target, emitTypeScript(loadIr({ protoFile: nested })));
  const { validators } = await import(pathToFileURL(target));
  const obj = { operationKind: 2, route: { case_1: {
    replyRouteId: 1n, terminalResult: 1, tail: { otherwiseCase: {} },
  } } };
  assert.equal(validators.ContextProbe(obj, { contexts: { originalOperationKind: 4 } }), null);
  assert.deepEqual(validators.ContextProbe(obj, { contexts: { originalOperationKind: 6 } }),
    { rule: 'request-specific-tail', field: 'route.case_1.tail.otherwiseCase' });
  assert.deepEqual(validators.ContextProbe(obj),
    { rule: 'request-specific-tail', field: 'route.case_1.tail.originalOperationKind' });
});

test('counts and sorting apply to the annotated repeated field under a different name', async () => {
  const vectorIr = loadIr(defaultPaths(repositoryRoot));
  const vector = vectorIr.messages.get('SortedText8Vector');
  vector.fields[0].name = 'entries';
  vector.fields[0].maxItems = 2;
  const target = path.join(tmp, 'renamed-vector.ts');
  fs.writeFileSync(target, emitTypeScript(vectorIr));
  const { validators } = await import(pathToFileURL(target));
  assert.equal(validators.SortedText8Vector({ entries: ['a', 'b'] }), null);
  assert.deepEqual(validators.SortedText8Vector({ entries: ['a', 'b', 'c'] }), { rule: 'sorted-text8-vector-count', field: 'entries' });
  assert.deepEqual(validators.SortedText8Vector({ entries: ['b', 'a'] }), { rule: 'sorted-text8-vector-items-order', field: 'entries[1]' });
});

test('advertisement, chunk command and durable chunk use the same chunk size', () => {
  const limit = 67108864;
  assert.equal(V.BOUNDS.relocationChunkBytes, limit);
  const advertised = sample('ActorJoinReplyTail.Case1').obj;
  assert.equal(V.validators['ActorJoinReplyTail.Case1']({ ...advertised, receiveChunkLimitBytes: limit }), null);
  assert.equal(V.validators['ActorJoinReplyTail.Case1']({ ...advertised, receiveChunkLimitBytes: limit + 1 })?.rule, 'relocation-chunk-limit');
  for (const [msg, field, rule] of [
    ['RelocationState', 'chunkData', 'relocation-chunk'],
    ['RelocationDataChunkV2', 'data', 'durable-blob'],
  ]) {
    const { obj, ctx } = sample(msg);
    assert.equal(V.validators[msg]({ ...obj, [field]: new Uint8Array(limit) }, ctx), null);
    assert.equal(V.validators[msg]({ ...obj, [field]: new Uint8Array(limit + 1) }, ctx)?.rule, rule);
  }
  assert.equal((emitTypeScript(ir).match(/\b67108864\b/g) ?? []).length, 2, 'only the chunk and independent participant-state bounds have this value');
});

test('durable header rejects independently mutated version, flags and body length', async () => {
  const checks = {
    formatVersion: "if (bytes[4] !== d.formatVersion) return e('formatVersion');",
    flags: "if (v.getUint16(5) !== d.flags) return e('flags');",
    bodyLength: "if (bytes.length !== DURABLE_OVERHEAD + n) return e('bodyLength');",
  };
  for (const [field, check] of Object.entries(checks)) {
    const target = path.join(tmp, `durable-without-${field}.ts`);
    const rendered = emitTypeScript(ir);
    assert.ok(rendered.includes(check));
    fs.writeFileSync(target, rendered.replace(check, ''));
    const mutant = await import(pathToFileURL(target));
    for (const [message, format] of Object.entries(V.DURABLE)) {
      const bytes = V.sealDurable(message, Uint8Array.of(1));
      const view = new DataView(bytes.buffer);
      if (field === 'formatVersion') bytes[4] = 1;
      if (field === 'flags') view.setUint16(5, 1);
      if (field === 'bodyLength') view.setUint32(7, 0);
      view.setUint32(bytes.length - 4, V.crc32c(bytes.subarray(0, -4)));
      assert.equal(V.openDurable(message, bytes).field, field);
      assert.throws(() => assert.equal(mutant.openDurable(message, bytes).field, field), assert.AssertionError);
      assert.throws(() => V.sealDurable(message, new Uint8Array(format.maxEnvelopeBytes - 14)), RangeError);
    }
  }
});

const relocationGolden = JSON.parse(fs.readFileSync(new URL('./fixtures/relocation-stream-test.json', import.meta.url)));

test('terminal pairs use exact failure codes and no-code results require absence', () => {
  const tail = { otherwiseCase: {} };
  const ctx = { payloadBytes: 0, contexts: { originalOperationKind: 2 } };
  for (const { result, failure, accept } of relocationGolden.terminalPairs) {
    const reply = { correlation: 1n, terminalResult: result, tail };
    if (failure !== null) reply.failureCode = failure;
    assert.equal(V.validators.Reply(reply, ctx) === null, accept, JSON.stringify({ result, failure }));
    assert.equal(V.validators['FrozenRecordBody.Case11'](reply) === null, accept);
    assert.equal(V.validators.RelocationControlData({ ...sample('RelocationControlData').obj, ...reply }) === null, accept);
  }
  assert.equal(V.validators.Reply({ correlation: 1n, terminalResult: 106, failureCode: 36, tail, payloadDescriptor },
    { ...ctx, payloadBytes: 0 })?.rule, 'terminal-failure-integrity');
  const failed = sample('RelocationFailed');
  assert.equal(V.validators.RelocationFailed({ ...failed.obj, failureCode: 26 }, failed.ctx)?.rule, 'framework-error-code');
  assert.equal(V.validators.RelocationFailed({ ...failed.obj, failureCode: 0 }, failed.ctx)?.rule, 'framework-error-code');
  const relay = sample('ReplyRelay');
  assert.equal(V.validators.ReplyRelay({ ...relay.obj, context: sample('ReplyRelayContext').obj }, relay.ctx)?.rule, 'cold-activation-failure-only');
});

test('InstanceSpot operation is absent on Ready send and present on other paths', () => {
  const { obj, ctx } = sample('InstanceSpot');
  const send = { operationKind: 2, replyRoute: undefined };
  const request = { operationKind: 3, replyRoute: { replyRouteId: 1n } };
  const operation = { high: 1n, low: 0n };
  const cold = { ...obj, route: { case_2: sample('InstanceRouteV1.Case2').obj } };
  assert.equal(V.validators.InstanceSpot({ ...obj, ...send }, ctx), null);
  assert.equal(V.validators.InstanceSpot({ ...obj, ...send, operation }, ctx)?.rule, 'ready-send-operation-id-zero');
  assert.equal(V.validators.InstanceSpot({ ...obj, ...send, operation: { high: 0n, low: 0n } }, ctx)?.rule, 'not-both-zero');
  assert.equal(V.validators.InstanceSpot({ ...obj, ...request }, ctx)?.rule, 'ready-request-operation-id-nonzero');
  assert.equal(V.validators.InstanceSpot({ ...obj, ...request, operation }, ctx), null);
  for (const inputs of [send, request]) {
    assert.equal(V.validators.InstanceSpot({ ...cold, ...inputs }, ctx)?.rule, 'cold-activation-operation-id-nonzero-for-send-and-request');
    assert.equal(V.validators.InstanceSpot({ ...cold, ...inputs, operation }, ctx), null);
  }
});

test('relocation record headers validate shape and payload bounds', () => {
  const v = V.validators.RelocationRecordHeader;
  const app = (body) => ({ participantId: 1n, applicationState: body });
  assert.equal(v({ applicationState: app(undefined), payloadLength: 0n }), null);
  assert.equal(v({ applicationState: app(undefined), payloadLength: 1n })?.rule, 'record-payload-length');
  for (const payloadLength of [0n, 67108864n]) assert.equal(v({ applicationState: app({}), payloadLength }), null);
  assert.equal(v({ applicationState: app({}), payloadLength: 67108865n })?.rule, 'record-payload-length');
  const savedWork = sample('SavedWorkEntry').obj;
  assert.equal(v({ savedWork, payloadLength: 1n }), null);
  assert.equal(v({ savedWork, payloadLength: 0n }), null);
  savedWork.record.body = { case_12: sample('FrozenRecordBody.Case12').obj };
  assert.equal(v({ savedWork, payloadLength: 0n }), null);
  assert.equal(v({ savedWork, payloadLength: 1n })?.rule, 'relocation-saved-work-payload-length-matches-descriptor');
});

test('relocation stream produces the same records, CRC result and errors at every byte split', () => {
  const root = { root: { relocation: { high: 1n, low: 2n }, object: { case_1: {
    actorId: 'a', actorObjectGeneration: 1n, expectedAuthorityOwnerGeneration: 2n,
  } }, applicationVersion: 0n } };
  const app = { payloadLength: 3n, applicationState: { participantId: 1n, applicationState: {} } };
  const headers = new Map();
  for (const [i, dto] of [root, app].entries()) {
    const { headerHex } = relocationGolden.records[i];
    assert.equal(encodeFixture('RelocationRecordHeader', dto).toString('hex'), headerHex);
    headers.set(headerHex, dto);
  }
  const bytes = Buffer.from(relocationGolden.streamHex, 'hex');
  assert.equal(V.crc32c(bytes), relocationGolden.crc32c);
  for (const corrupt of [false, true]) {
    const wire = Buffer.from(bytes);
    if (corrupt) wire[wire.length - 1] ^= 1;
    const chunks = Array.from({ length: wire.length + 1 }, (_, split) =>
      [wire.subarray(0, split), wire.subarray(split)]);
    chunks.push(Array.from(wire, (_, i) => wire.subarray(i, i + 1)));
    for (const input of chunks) {
      const records = [];
      const stream = V.createRelocationStreamValidator({
        declaredBytes: wire.length,
        expectedCrc32c: relocationGolden.crc32c,
        parseHeader: (data) => headers.get(Buffer.from(data).toString('hex')),
        onRecord: (body, payload) => records.push([body, Buffer.from(payload).toString('hex')]),
      });
      for (const chunk of input) assert.equal(stream.push(chunk), null);
      assert.equal(stream.finish()?.rule ?? null, corrupt ? 'relocation-stream-crc32c' : null);
      assert.deepEqual(records, [[root, ''], [app, corrupt ? '6100fe' : '6100ff']]);
    }
  }

  const records = [];
  const truncated = V.createRelocationStreamValidator({
    declaredBytes: bytes.length,
    expectedCrc32c: relocationGolden.crc32c,
    parseHeader: (data) => headers.get(Buffer.from(data).toString('hex')),
    onRecord: (body) => records.push(body),
  });
  assert.equal(truncated.push(bytes.subarray(0, -1)), null);
  assert.deepEqual(records, [root]);
  assert.equal(truncated.finish()?.rule, 'relocation-record-incomplete');

  const trailing = Buffer.concat([bytes, Buffer.of(1)]);
  for (let split = 0; split <= trailing.length; split++) {
    const stream = V.createRelocationStreamValidator({
      declaredBytes: bytes.length,
      expectedCrc32c: relocationGolden.crc32c,
      parseHeader: (data) => headers.get(Buffer.from(data).toString('hex')),
    });
    const error = stream.push(trailing.subarray(0, split)) ?? stream.push(trailing.subarray(split)) ?? stream.finish();
    assert.deepEqual(error, { rule: 'relocation-stream-trailing-bytes', field: 'receivedBytes' });
  }
});

test('stream checks order, cross-vector order and framing before consuming payload bytes', () => {
  const root = { root: sample('RelocationStreamRoot').obj };
  const saved = { savedWork: sample('SavedWorkEntry').obj, payloadLength: 1n };
  const tick = { pendingTimerTick: sample('RelocationPendingTimerTick').obj };
  const app = { applicationState: { participantId: 1n } };
  const records = [root, saved, tick, app];
  const run = (ids) => {
    const bytes = Uint8Array.from(ids.flatMap((id) => id === 1 ? [1, id, 42] : [1, id]));
    const stream = V.createRelocationStreamValidator({ declaredBytes: bytes.length, expectedCrc32c: V.crc32c(bytes), parseHeader: (b) => records[b[0]] });
    return stream.push(bytes) ?? stream.finish();
  };
  assert.equal(run([0, 3, 1]), null);
  for (const ids of [[3], [0, 0], [0, 2, 3]]) assert.equal(run(ids)?.rule, 'relocation-stream-record-order');
  assert.equal(run([0, 3, 3])?.rule, 'relocation-stream-participant-order-unique');
  assert.equal(run([0, 1, 2])?.rule, 'saved-work-order-domain');
  assert.equal(run([])?.field, 'root');
  const stream = (declaredBytes) => V.createRelocationStreamValidator({ declaredBytes, expectedCrc32c: 0, parseHeader: () => root });
  assert.equal(stream(268435457).finish()?.rule, 'relocation-stream-envelope-size');
  assert.equal(stream(268435456).push(Uint8Array.of(129, 128, 1))?.rule, 'relocation-record-header-size');
  assert.equal(stream(16387).push(Uint8Array.of(128, 128, 1)), null);
  assert.equal(stream(4096).push(Uint8Array.of(128, 128, 1))?.rule, 'relocation-stream-envelope-size');
  assert.equal(stream(1).push(Uint8Array.of(1))?.rule, 'relocation-stream-envelope-size');
  assert.deepEqual(stream(1).push(Uint8Array.of(0)), { rule: 'relocation-record-header', field: 'record' });
  const shortEnvelope = stream(3);
  assert.equal(shortEnvelope.push(Uint8Array.of(1, 0)), null);
  assert.equal(shortEnvelope.finish()?.rule, 'relocation-stream-envelope-size');
  const partial = stream(1);
  assert.equal(partial.push(Uint8Array.of(128)), null);
  assert.equal(partial.finish()?.rule, 'relocation-record-incomplete');
});

test('runtime rules export literal tuples, each with a normative owner in the IR', () => {
  assert.equal(Object.keys(V.RUNTIME_RULES).length, 45);
  assert.equal(ir.runtimeRules.length, 45);
  for (const { name, owner, tuple } of ir.runtimeRules) {
    assert.match(owner, /^framework\/doc\/.*\.en\.md#[a-z0-9-]+$/);
    assert.deepEqual(V.RUNTIME_RULES[name], tuple);
  }
  assert.deepEqual(V.RUNTIME_RULES['checksum-framing'], []);
  assert.deepEqual(V.RUNTIME_RULES['checksum-order'], []);
  assert.deepEqual(V.RUNTIME_RULES['transport-admission-integrity'], ['ServiceAdmission', V.CONSTANTS.requiredCapability]);
  assert.deepEqual(V.RUNTIME_RULES['callback-terminal-then-fixed-100ms-delay-then-framework-close'], [51, 'boundSessionReplaced', 100]);
  assert.deepEqual(V.RUNTIME_RULES['complete-message-bound-integrity'], ['ServiceRecord', 0, 4294967295]);
  assert.equal(Object.hasOwn(V.RUNTIME_RULES, 'terminal-failure-integrity'), false);
  assert.equal(Object.hasOwn(V.RUNTIME_RULES, 'failed-send-admission-retries-asynchronously-by-exact-retired-identity'), false);
});

const namedRuntimeConstants = [
  ['actorBindingReplacementCloseDelayMs', 'callback-terminal-then-fixed-100ms-delay-then-framework-close', 2],
  ['actorCreationTerminalRetentionMs', 'actor-create-terminal-operation-integrity', 3],
  ['ownerLeaseRenewIntervalMs', 'owner-lease-timing-integrity', 1],
  ['ownerLeaseTtlMs', 'owner-lease-timing-integrity', 2],
  ['ownerLeaseRenewTimeoutMs', 'owner-lease-timing-integrity', 3],
  ['ownerLeaseFencingMarginMs', 'owner-lease-timing-integrity', 4],
  ['unspecifiedCompleteMessageBound', 'complete-message-bound-integrity', 1],
  ['frameworkJsonContentType', 'framework-json-v1-integrity', 1],
];

test('ts validator exports named constants from runtime rule tuple elements', () => {
  const source = fs.readFileSync(file, 'utf8');
  for (const [name, rule, index] of namedRuntimeConstants) {
    assert.ok(Object.hasOwn(V.CONSTANTS, name), `CONSTANTS.${name} is missing`);
    assert.equal(V.CONSTANTS[name], V.RUNTIME_RULES[rule][index], name);
    assert.ok(source.includes(`  ${name}: RUNTIME_RULES[${JSON.stringify(rule)}][${index}],`), name);
  }
});

const snake = (name) => name.replace(/[A-Z]/g, (letter) => '_' + letter.toLowerCase());
for (const [lang, table, member, initializer] of [
  ['cpp', /inline constexpr struct \{([^}]+)\} CONSTANTS/, snake,
    (row, index, isText) => `std::get<${isText ? 'std::string_view' : 'std::int64_t'}>(RUNTIME_RULES[${row}].tuple[${index}])`],
  ['cs', /public static class CONSTANTS\s*\{([^}]+)\}/, (name) => name[0].toUpperCase() + name.slice(1),
    (row, index, isText) => `RUNTIME_RULES[${row}].Tuple[${index}].${isText ? 'Text!' : 'Number!.Value'}`],
  ['java', /public static final class CONSTANTS \{\s*private CONSTANTS\(\) \{\}([^}]+)\}/, (name) => snake(name).toUpperCase(),
    (row, index, isText) => `(${isText ? 'String' : 'long'}) RUNTIME_RULES.get(${row}).tuple().get(${index})`],
]) {
  test(`${lang} validator exports named constants from runtime rule tuple elements`, () => {
    const [{ text }] = generate(lang).outputs;
    const declarations = text.match(table)?.[1];
    assert.ok(declarations, 'CONSTANTS is missing');
    for (const [name, rule, index] of namedRuntimeConstants) {
      const field = member(name);
      const declaration = declarations.split('\n').find((line) => new RegExp(`\\b${field}\\b`).test(line));
      assert.ok(declaration, `CONSTANTS.${field} is missing`);
      const row = Object.keys(V.RUNTIME_RULES).indexOf(rule);
      const isText = typeof V.RUNTIME_RULES[rule][index] === 'string';
      assert.equal(declaration.split(' = ')[1], initializer(row, index, isText) + ';', field);
    }
  });
}

// Framework multipart application profile in the zlink wire protocol spec.
const multipartConstants = {
  frameworkMultipartPacketName: 'ZLinkFrameworkMultipart',
  frameworkMultipartContentType: 'application/x-zlink-multipart',
};

test('ts validator exports the framework multipart descriptor constants', () => {
  for (const [name, value] of Object.entries(multipartConstants)) {
    assert.equal(V.CONSTANTS[name], value, `CONSTANTS.${name}`);
  }
});

test('cpp validator exports the framework multipart descriptor constants', () => {
  const [{ text }] = generate('cpp').outputs;
  const table = text.match(/inline constexpr struct \{([^}]+)\} CONSTANTS = \{([^}]+)\};/);
  assert.ok(table, 'CONSTANTS is missing');
  const members = [...table[1].matchAll(/^    \S+ (\w+);$/gm)].map((match) => match[1]);
  const values = table[2].trim().split(/,\s*/);
  for (const [name, value] of Object.entries(multipartConstants)) {
    const index = members.indexOf(name);
    assert.notEqual(index, -1, `CONSTANTS.${name} is missing`);
    assert.equal(values[index], JSON.stringify(value), `CONSTANTS.${name}`);
  }
});

const nodeCapacityDefaults = {
  nodeActiveCapacityDefault: 10000,
  nodePendingCapacityDefault: 128,
};

const descriptorLimitExports = [
  ['BOUNDS', 'statefulCapabilityVectorItemsMax', 1_024],
  ['CONSTANTS', 'descriptorPageBytes', 4_194_304],
];

test('ts validator exports descriptor limits and uses the named vector bound', () => {
  for (const [table, name, value] of descriptorLimitExports) {
    assert.equal(V[table][name], value, `${table}.${name}`);
  }
  assert.match(fs.readFileSync(file, 'utf8'), /> BOUNDS\.statefulCapabilityVectorItemsMax\b/);
});

test('ts standalone terminal/failure predicate agrees with golden cases', () => {
  assert.equal(typeof V.validTerminalFailure, 'function');
  assert.match(fs.readFileSync(file, 'utf8'), /!validTerminalFailure\(m\.terminalResult, m\.failureCode\)/);
  for (const { id, terminal, failure, valid } of terminalFailureFixtures(ir)) {
    assert.equal(V.validTerminalFailure(terminal, failure), valid, id);
  }
});

for (const [lang, signature, call, numberSuffix] of [
  ['cpp', /\bbool valid_terminal_failure\(/, /!valid_terminal_failure\(/, 'LL'],
  ['java', /public static boolean validTerminalFailure\(/, /!validTerminalFailure\(/, 'L'],
  ['cs', /public static bool ValidTerminalFailure\(/, /!ValidTerminalFailure\(/, ''],
]) {
  test(`${lang} validator exports and delegates to the terminal/failure predicate`, () => {
    const [{ text }, implementation] = generate(lang).outputs;
    assert.match(text, signature);
    assert.match(lang === 'cpp' ? implementation.text : text, call);
  });
  test(`${lang} validator exports descriptor limits and uses the named vector bound`, () => {
    const [{ text }, implementation] = generate(lang).outputs;
    const source = lang === 'cpp' ? implementation.text : text;
    for (const [table, name, value] of descriptorLimitExports) {
      if (lang === 'cpp') {
        const structs = text.match(new RegExp(`inline constexpr struct \\{([^}]+)\\} ${table} = \\{([^}]+)\\};`));
        assert.ok(structs, table);
        const members = [...structs[1].matchAll(/^    \S+ (\w+);$/gm)].map((m) => m[1]);
        assert.equal(structs[2].trim().split(/,\s*/)[members.indexOf(name)], `${value}${numberSuffix}`, name);
      } else {
        const declaration = text.match(new RegExp(`class ${table}\\s*\\{(?:\\s*private ${table}\\(\\) \\{\\})?([^}]+)\\}`));
        assert.ok(declaration, table);
        assert.match(declaration[1], new RegExp(`\\b${name} = ${value}${numberSuffix};`));
      }
    }
    assert.match(source, /> BOUNDS\.statefulCapabilityVectorItemsMax\b/);
  });
}

test('ts validator exports the node capacity defaults', () => {
  for (const [name, value] of Object.entries(nodeCapacityDefaults)) {
    assert.equal(V.CONSTANTS[name], value, `CONSTANTS.${name}`);
  }
});

test('cpp validator exports the node capacity defaults', () => {
  const [{ text }] = generate('cpp').outputs;
  const table = text.match(/inline constexpr struct \{([^}]+)\} CONSTANTS = \{([^}]+)\};/);
  assert.ok(table, 'CONSTANTS is missing');
  const members = [...table[1].matchAll(/^    \S+ (\w+);$/gm)].map((match) => match[1]);
  const values = table[2].trim().split(/,\s*/);
  for (const [name, value] of Object.entries(nodeCapacityDefaults)) {
    const index = members.indexOf(name);
    assert.notEqual(index, -1, `CONSTANTS.${name} is missing`);
    assert.equal(values[index], `${value}LL`, `CONSTANTS.${name}`);
  }
});

for (const [lang, table, declaration, suffix] of [
  ['cs', /public static class CONSTANTS\s*\{([^}]+)\}/, 'public const int', ''],
  ['java', /public static final class CONSTANTS \{\s*private CONSTANTS\(\) \{\}([^}]+)\}/, 'public static final long', 'L'],
]) {
  test(`${lang} validator exports the node capacity defaults`, () => {
    const [{ text }] = generate(lang).outputs;
    const declarations = text.match(table)?.[1].split('\n').map((line) => line.trim());
    assert.ok(declarations, 'CONSTANTS is missing');
    for (const [name, value] of Object.entries(nodeCapacityDefaults)) {
      assert.ok(declarations.includes(`${declaration} ${name} = ${value}${suffix};`), `CONSTANTS.${name}`);
    }
  });
}

for (const [lang, table, declaration] of [
  ['cs', /public static class CONSTANTS\s*\{([^}]+)\}/, 'public const string'],
  ['java', /public static final class CONSTANTS \{\s*private CONSTANTS\(\) \{\}([^}]+)\}/, 'public static final String'],
]) {
  test(`${lang} validator exports the framework multipart descriptor constants`, () => {
    const [{ text }] = generate(lang).outputs;
    const declarations = text.match(table)?.[1].split('\n').map((line) => line.trim());
    assert.ok(declarations, 'CONSTANTS is missing');
    for (const [name, value] of Object.entries(multipartConstants)) {
      assert.ok(declarations.includes(`${declaration} ${name} = ${JSON.stringify(value)};`), `CONSTANTS.${name}`);
    }
  });
}

// Pinned to zlink spec 01-location-runtime.en.md §5 defaults table (renew interval 5 s, owner lease TTL 30 s,
// renew timeout 3 s, fencing margin 5 s); the spec lives in the zlink repository, not here.
test('owner lease timing tuple follows the normative Location Runtime defaults', () => {
  const expected = [5000, 30000, 3000, 5000];
  assert.deepEqual(runtimeRules['owner-lease-timing-integrity'].tuple, expected);
  assert.deepEqual(V.RUNTIME_RULES['owner-lease-timing-integrity'], ['ServiceRecord', ...expected]);
});

test('ZLJR case 15 round-trips the pinned v1 recovery fields through header and attachment', () => {
  const { golden, dto, attachment, header, payload } = verifyZljrV2();
  const parse = { JoinRelocationSavedWorkPayload: (bytes) => {
    assert.deepEqual(Buffer.from(bytes), payload);
    return { message: attachment, metadataEncodedBytes: golden.metadataBytes };
  } };
  assert.deepEqual(V.validateRelocationRecordPayload(dto, payload, parse), { attachment });
  const wrongActorGeneration = { ...attachment, metadata: {
    ...attachment.metadata, actorNodeGeneration: attachment.metadata.actorNodeGeneration + 1n,
  } };
  const wrongPayload = encodeFixture('JoinRelocationSavedWorkPayload', wrongActorGeneration);
  const wrongMetadataBytes = encodeFixture('JoinRelocationSavedWorkMetadata', wrongActorGeneration.metadata).length;
  assert.deepEqual(V.validateRelocationRecordPayload({ ...dto, payloadLength: BigInt(wrongPayload.length) }, wrongPayload, {
    JoinRelocationSavedWorkPayload: () => ({ message: wrongActorGeneration, metadataEncodedBytes: wrongMetadataBytes }),
  }), { rule: 'join-relocation-attachment', field: 'source' });
  assert.equal(V.validateRelocationRecordPayload(dto, payload).field, 'parser');
  assert.equal(V.validateRelocationRecordPayload(dto, payload.subarray(1), parse).field, 'payloadLength');
  const { record } = dto.savedWork;
  const relocationData = { ...sample('RelocationData').obj, record };
  assert.equal(V.validators.RelocationData(relocationData, { payloadBytes: 0 })?.rule, 'relocation-data-excludes-join-attachment');
  const mismatch = structuredClone(dto);
  mismatch.savedWork.record.source.case_1.sourceOwnerLeaseGeneration++;
  assert.equal(V.validateRelocationRecordPayload(mismatch, payload, parse).field, 'source');
  mismatch.savedWork.record.source.case_1.sourceOwnerLeaseGeneration--;
  mismatch.savedWork.record.source.case_1.sourceOwnerId += '-other';
  assert.equal(V.validateRelocationRecordPayload(mismatch, payload, parse).field, 'source');

  const source = { case_2: sample('FrozenSourceIdentity.Case2').obj };
  for (const changed of [
    { ...record, source },
    { ...record, metadata: sample('MetadataFrame').obj },
    { ...record, operationId: { high: 1n, low: 0n } },
  ]) assert.equal(V.validators.FrozenRecord(changed)?.rule, 'join-relocation-frozen-shape');
  const badDescriptor = structuredClone(dto);
  badDescriptor.savedWork.record.body.joinRelocationSavedWork.payloadDescriptor.contentType = 'application/json';
  assert.equal(V.validators.RelocationRecordHeader(badDescriptor)?.rule, 'join-relocation-saved-work');
  const duplicateBody = { ...record.body, case_1: { payloadDescriptor } };
  assert.equal(V.validators.FrozenRecord({ ...record, body: duplicateBody })?.rule, 'frozen-record-body');

  const root = { root: sample('RelocationStreamRoot').obj };
  const rootWire = encodeFixture('RelocationRecordHeader', root);
  const withLength = (bytes) => Buffer.concat([Buffer.from([bytes.length & 127 | (bytes.length > 127 ? 128 : 0),
    ...(bytes.length > 127 ? [bytes.length >> 7] : [])]), bytes]);
  const bytes = Buffer.concat([withLength(rootWire), withLength(header), payload]);
  for (let split = 0; split <= bytes.length; split++) {
    const seen = [];
    const stream = V.createRelocationStreamValidator({
      declaredBytes: bytes.length, expectedCrc32c: V.crc32c(bytes), attachmentParsers: parse,
      parseHeader: (wire) => Buffer.from(wire).equals(rootWire) ? root : dto,
      onRecord: (_header, _payload, decoded) => seen.push(decoded),
    });
    assert.equal(stream.push(bytes.subarray(0, split)), null);
    assert.equal(stream.push(bytes.subarray(split)), null);
    assert.equal(stream.finish(), null);
    assert.deepEqual(seen, [undefined, attachment]);
  }
});

test('ZLJR preserves empty bytes and large requests while rejecting malformed or oversize metadata', () => {
  const { golden, dto, attachment } = verifyZljrV2();
  const wireFor = (message) => encodeFixture('JoinRelocationSavedWorkPayload', message);
  const headerFor = (payload) => ({ ...dto, payloadLength: BigInt(payload.length) });
  const options = (message, metadataEncodedBytes) => ({
    JoinRelocationSavedWorkPayload: () => ({ message, metadataEncodedBytes }),
  });
  const validProof = { ...attachment.metadata, reservationToken: 'r'.repeat(V.BOUNDS.relocationRecordHeaderBytes) };
  const metadataBytes = encodeFixture('JoinRelocationSavedWorkMetadata', validProof).length;
  assert.equal(metadataBytes, golden.headerOverflowProof.typedMetadataBytes);
  assert.ok(metadataBytes > V.BOUNDS.relocationRecordHeaderBytes);
  assert.ok(V.BOUNDS.relocationRecordHeaderBytes - V.BOUNDS.metadataBytes < metadataBytes);
  for (const message of [
    { ...attachment, request: Buffer.from(golden.vectors.emptyRequestHex, 'hex'), reply: Buffer.from(golden.vectors.emptyReplyHex, 'hex') },
    { ...attachment, request: Buffer.alloc(golden.vectors.largeRequestBytes, 0xa5) },
    { ...attachment, metadata: validProof, replyContentType: undefined },
  ]) {
    if (message.replyContentType === undefined) delete message.replyContentType;
    const bytes = wireFor(message);
    const header = headerFor(bytes);
    const metaBytes = encodeFixture('JoinRelocationSavedWorkMetadata', message.metadata).length;
    assert.ok(encodeFixture('RelocationRecordHeader', header).length <= V.BOUNDS.relocationRecordHeaderBytes);
    const recoded = protobufFixture('encode', 'JoinRelocationSavedWorkPayload', protobufFixture('decode', 'JoinRelocationSavedWorkPayload', bytes));
    assert.deepEqual(recoded, bytes);
    assert.deepEqual(V.validateRelocationRecordPayload(header, bytes, options(message, metaBytes)), { attachment: message });
  }
  const missing = { ...attachment };
  delete missing.request;
  const absent = wireFor(missing);
  assert.deepEqual(V.validateRelocationRecordPayload(headerFor(absent), absent, options(missing, golden.metadataBytes)),
    { rule: 'required', field: 'attachment.request' });
  const malformed = Buffer.from(golden.vectors.malformedAttachmentHex, 'hex');
  assert.deepEqual(V.validateRelocationRecordPayload(headerFor(malformed), malformed, {
    JoinRelocationSavedWorkPayload: (bytes) => {
      protobufFixture('decode', 'JoinRelocationSavedWorkPayload', bytes);
      return { message: attachment, metadataEncodedBytes: golden.metadataBytes };
    },
  }), { rule: 'join-relocation-attachment', field: 'payload' });
  const measuredOverhead = metadataBytes - validProof.reservationToken.length;
  for (const [size, error] of [[262144, null], [262145, 'metadataEncodedBytes']]) {
    const metadata = { ...validProof, reservationToken: 'r'.repeat(size - measuredOverhead) };
    const measured = encodeFixture('JoinRelocationSavedWorkMetadata', metadata).length;
    assert.equal(measured, size);
    const message = { ...attachment, metadata };
    const bytes = wireFor(message);
    assert.equal(V.validateRelocationRecordPayload(headerFor(bytes), bytes, options(message, measured)).field ?? null, error);
  }
});

test('a full relocation chunk fits the durable envelope with a multi-byte order', () => {
  const dataLength = V.BOUNDS.relocationChunkBytes;
  const order = 0xffffffff;
  assert.equal(V.validators.RelocationDataChunkV2({ data: new Uint8Array(dataLength), order }), null);
  // Field 1 is a five-byte order varint, field 2 a four-byte length varint.
  const prefix = Buffer.of(8, 0xff, 0xff, 0xff, 0xff, 0x0f, 18, 0x80, 0x80, 0x80, 0x20);
  const body = Buffer.alloc(prefix.length + dataLength);
  prefix.copy(body);
  const sealed = V.sealDurable('RelocationDataChunkV2', body);
  const opened = V.openDurable('RelocationDataChunkV2', sealed);
  assert.ok('body' in opened);
  assert.equal(body.equals(opened.body), true);
});

test('source and maintenance text distinguish omitted fields from empty strings', () => {
  for (const [message, field] of [
    ['InstanceSpot', 'sourceSpotId'], ['InstanceSpotFollow', 'sourceSpotId'], ['DescriptorExtension', 'maintenanceWave'],
  ]) {
    const { obj, ctx } = sample(message);
    assert.equal(V.validators[message](obj, ctx), null);
    assert.equal(V.validators[message]({ ...obj, [field]: '' }, ctx)?.rule, 'text8');
  }
});

test('optional enum fields reject explicitly encoded absence sentinels', () => {
  for (const [message, field, rule] of [
    ['RelocationControlData', 'phase', 'relocation-phase'], ['FrozenRecord', 'operationKind', 'mesh-operation-kind'],
  ]) {
    const { obj, ctx } = sample(message);
    assert.equal(V.validators[message](obj, ctx), null);
    for (const value of [0, 999]) assert.equal(V.validators[message]({ ...obj, [field]: value }, ctx)?.rule, rule);
  }
});

test('optional references validate a present message and accept omission', () => {
  const cases = [
    ['ActorSend', 'sourceActor', 'ActorRef'],
    ['ActorRequest', 'sourceActor', 'ActorRef'],
    ['ActorSend', 'boundSessionTail', 'BoundSessionTail'],
    ['ActorRequest', 'boundSessionTail', 'BoundSessionTail'],
    ['ActorJoinReplyTail.Case2', 'spot', 'SpotRef'],
    ['ActorControlData.Case2', 'previous', 'ActorMembershipSnapshot'],
  ];
  for (const [message, field, type] of cases) {
    const { obj, ctx } = sample(message);
    assert.equal(V.validators[message](obj, ctx), null, `${message}.${field} absent`);
    const value = sample(type).obj;
    assert.equal(V.validators[message]({ ...obj, [field]: value }, ctx), null, `${message}.${field} present`);
    assert.ok(V.validators[message]({ ...obj, [field]: {} }, ctx)?.field.startsWith(field + '.'));
  }
  assert.deepEqual(V.validators.ActorRef({ actorId: 'a' }), { rule: 'nonzero-u64', field: 'generation' });
  const { obj } = sample('ActorControlData.Case2');
  assert.deepEqual(V.validators['ActorControlData.Case2']({
    ...obj, previous: { ...obj.current, actorObjectGeneration: 2n },
  }), { rule: 'joined-actor-identity', field: 'previous' });
});

test('instance sends omit reply routes and requests carry a nonzero reply route', () => {
  for (const message of ['InstanceSpot', 'InstanceActivationRecoveryV2']) {
    const { obj, ctx } = sample(message);
    const send = { ...obj, operationKind: 2 };
    const request = { ...obj, operationKind: 3, operation: { high: 1n, low: 0n } };
    const replyRoute = { replyRouteId: 1n };
    const mismatch = { rule: 'instance-reply-route', field: 'replyRoute' };
    assert.equal(V.validators[message](send, ctx), null);
    assert.deepEqual(V.validators[message]({ ...send, replyRoute }, ctx), mismatch);
    assert.deepEqual(V.validators[message](request, ctx), mismatch);
    assert.equal(V.validators[message]({ ...request, replyRoute }, ctx), null);
    assert.deepEqual(V.validators[message]({ ...request, replyRoute: {} }, ctx),
      { rule: 'nonzero-u64', field: 'replyRoute.replyRouteId' });
  }
});

test('encoded-size rules require standard protobuf size and accept their exact bound', () => {
  for (const m of ir.messages.values()) {
    if (!m.encodedSizeRule) continue;
    const { obj, ctx } = sample(m.name);
    const validate = V.validators[m.name];
    const error = { rule: m.encodedSizeRule, field: 'encodedBytes' };
    assert.equal(validate(obj, ctx), null);
    assert.equal(validate(obj)?.rule.endsWith('-encoded-size'), true);
    assert.equal(validate(obj, { serializedSize: (name, value) => name === m.name ? m.maxEncodedBytes : ctx.serializedSize(name, value) }), null);
    assert.deepEqual(validate(obj, { serializedSize: (name, value) => name === m.name ? m.maxEncodedBytes + 1 : ctx.serializedSize(name, value) }), error);
  }
  const body = new Uint8Array(V.BOUNDS.creationIntentBytes);
  const envelope = V.sealDurable('InstanceActivationRecoveryV2', body);
  assert.equal(envelope.length, V.BOUNDS.creationIntentEnvelopeBytes);
  assert.deepEqual(V.openDurable('InstanceActivationRecoveryV2', envelope).body, body);
});

test('relocation data uses the frozen descriptor to identify trailing payload bytes', () => {
  const { obj } = sample('RelocationData');
  assert.equal(V.validators.RelocationData(obj, { payloadBytes: 0 }), null);
  assert.equal(V.validators.RelocationData(obj, { payloadBytes: 1 }), null);
  obj.record.body = { case_12: sample('FrozenRecordBody.Case12').obj };
  assert.equal(V.validators.RelocationData(obj, { payloadBytes: 0 }), null);
  assert.equal(V.validators.RelocationData(obj, { payloadBytes: 1 })?.rule, 'payload-descriptor-frame');
});
