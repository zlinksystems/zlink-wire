import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { defaultPaths, loadIr } from './service-wire-ir.mjs';
import { emitTypeScript } from './emit-typescript.mjs';
import { repositoryRoot } from './paths.mjs';

const source = fs.readFileSync(defaultPaths(repositoryRoot).protoFile, 'utf8');

function assertEnumSourceNumbers(proto) {
  for (const match of proto.matchAll(/^enum (\w+) \{([\s\S]*?)^}/gm)) {
    const [, name, body] = match;
    for (const line of body.split('\n')) {
      const value = line.match(/^\s*(\w+)\s*=\s*(\d+)\s*;\s*\/\/ source (\d+)\s*$/);
      if (value && Number(value[2]) !== Number(value[3]) + 1) {
        throw new Error(`${name}.${value[1]} must equal source ${value[3]} + 1`);
      }
    }
  }
}

function fixture(t, edit) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'service-wire-comments-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const protoFile = path.join(dir, 'service-wire-v1.proto');
  const updated = edit(source);
  assert.notEqual(updated, source, 'fixture must change the proto');
  fs.writeFileSync(protoFile, updated);
  return loadIr({ protoFile });
}

const hello = /    (\/\/ [^\n]+; rules: -\n    Hello hello = 1;)/;
const helloTransfer = /(?:\/\/ transfer: [^\n]+\n)?(?=message Hello \{)/;
const invalid = [
  ['missing transfer', helloTransfer, '// Connection admission command.\n', /Hello: missing transfer annotation/],
  ['invalid transfer value', helloTransfer, '// transfer: broadcast\n', /Hello: invalid transfer annotation/],
  ['transfer differing from the command table', helloTransfer, '// transfer: request\n', /Hello: command transfer differs from 06 §3/],
  ['invalid source path', / — [^;]+; rules: wire-major/, ' — framework/languages/cpp/../invalid.cpp:1; rules: wire-major', /invalid source path/],
  ['spec citation', / — [^;]+; rules: wire-major/, ' — framework/doc/spec.md:159; rules: wire-major', /not a framework code file/],
  ['missing integer citation', /small value — [^;]+; rules: wire-major/, 'small value; rules: wire-major', /requires a production citation/],
  ['non-integer citation', /(message; rules: required\n  ActorRouteFence actor = 1;)/, 'message — framework/languages/cpp/framework/src/runtime/mesh/raw_mesh_node_owner.cpp:3339; rules: required\n  ActorRouteFence actor = 1;', /non-integer field annotation must not cite/],
  ['missing annotation', /  \/\/ [^\n]+; rules: wire-major\n/, '', /Hello.wire_major: missing field annotation/],
  ['multiple field citations', /(  \/\/ small value — framework\/languages\/dotnet\/src\/Zlink.Framework\/Runtime\/Streams\/ZLinkSessionStreamCalls.cs:72; rules: u8\n)/, '  // small value — framework/languages/cpp/framework/src/runtime/channels/channel_host_service.cpp:895; present only for an unreliable send, absent for a reliable one\n$1', /BoundSessionSend.channel: field annotation contains multiple source citations/],
  ['unknown rule', /(message MetadataEntry \{\n[^\n]+rules: )text8/, '$1txt8', /MetadataEntry.key: unknown rule txt8/],
  ['wire type', /(message OperationId \{[\s\S]*?optional )fixed64 high/, '$1uint64 high', /OperationId.high: annotation kind "random prefix" does not fit/],
  ['reserved range', 'reserved 7 to 15;', 'reserved 8 to 15;', /reserved IDs differ/],
  ['changed command name', 'Hello hello = 1;', 'Hello hello_renamed = 1;', /ServiceRecord.hello_renamed: command identity/],
  ['other real oneof', null, null, /sole real oneof/],
  ['detached annotation', /(  \/\/ [^\n]+; rules: wire-major\n)/, '$1\n', /Hello(?:.wire_major)?: detached or trailing annotation/],
  ['duplicate field annotation', /(  \/\/ [^\n]+; rules: wire-major\n)/, '$1$1', /Hello.wire_major: duplicate rules/],
  ['wrong predicate type', /(message MetadataEntry \{\n[^\n]+rules: )text8/, '$1nonzero-u64', /MetadataEntry.key: rule nonzero-u64 kind int/],
  ['missing case row', /    \/\/ case: originalOperationKind=MESH_OPERATION_KIND_NODE_REQUEST\n/, '', /FrozenReplyRoute.case_1: missing case annotation/],
  ['unknown enum value', 'case: originalOperationKind=MESH_OPERATION_KIND_NODE_REQUEST', 'case: originalOperationKind=UNKNOWN_ENUM_MEMBER', /FrozenReplyRoute.case_1: unknown context value/],
];
for (const [name, pattern, replacement, reason] of invalid) {
  const edit = name === 'other real oneof'
    ? (text) => text.replace(/  oneof command \{\n/, '').replace(hello, '  oneof other {\n    $1\n  }\n  oneof command {')
    : (text) => text.replace(pattern, replacement);
  test(`descriptor annotation rejects ${name}`, (t) => {
    assert.throws(() => fixture(t, edit), (error) =>
      /^schema\/service-wire-v1\.proto:\d+:/.test(error.message) && reason.test(error.message));
  });
}

test('changing a rule annotation changes the generated validator', async (t) => {
  const ir = fixture(t, (text) => text.replace(
    /(message MetadataEntry \{\n[^\n]+rules: )text8/, '$1packet-name',
  ));
  const rendered = emitTypeScript(ir);
  const { validators } = await import(`data:text/javascript,${encodeURIComponent(
    (await import('node:module')).stripTypeScriptTypes(rendered),
  )}`);
  assert.equal(validators.MetadataEntry({ key: 'k'.repeat(256), value: '' })?.rule, 'packet-name');
  assert.equal(validators.MetadataEntry({ key: 'k', value: '' }), null);
});

test('required capability follows the repeated field in its annotated vector', (t) => {
  const ir = fixture(t, (text) => text.replace(
    /(message SortedText8Vector \{[^}]*repeated string )items = 1;/, '$1entries = 1;',
  ));
  assert.match(emitTypeScript(ir), /protocolCapabilities\.entries \?\? \[\]\)\.includes\(CONSTANTS\.requiredCapability\)/);
});

test('protobuf schema numbers fields densely and reserves only retired IDs', () => {
  const ir = loadIr(defaultPaths(repositoryRoot));
  const reservedFields = new Map([
    ['UserSpotCreate', [7]],
    ['ActorCreate', [7]],
  ]);
  for (const message of ir.messages.values()) {
    if (message.name === 'ServiceRecord') continue;
    const reserved = new Set(reservedFields.get(message.name) ?? []);
    const expected = [];
    for (let number = 1; expected.length < message.fields.length; number++) {
      if (!reserved.has(number)) expected.push(number);
    }
    assert.deepEqual(message.fields.map((field) => field.number), expected, message.name);
  }
  for (const name of ['RelocationPhase', 'MeshOperationKind', 'FrameworkErrorCode']) {
    const { values } = ir.enums.get(ir.package + '.' + name);
    assert.match(values[0].name, /_UNSPECIFIED$/);
  }
  for (const match of source.matchAll(/^message (\w+) \{[\s\S]*?^}|^enum (\w+) \{[\s\S]*?^}/gm)) {
    const name = match[1] ?? match[2];
    if (name === 'ServiceRecord') continue;
    const reserved = [...match[0].matchAll(/^\s*(reserved\s.*)$/gm)].map((line) => line[1]);
    assert.deepEqual(reserved, reservedFields.has(name) ? ['reserved 7;', 'reserved "reservation";'] : [], name);
  }
});

test('every annotated enum value is source + 1 and rejects a mismatch', () => {
  assert.doesNotThrow(() => assertEnumSourceNumbers(source));
  const invalid = source.replace(
    'RELOCATION_PHASE_PREPARING = 2; // source 1',
    'RELOCATION_PHASE_PREPARING = 1; // source 1',
  );
  assert.throws(() => assertEnumSourceNumbers(invalid), /RelocationPhase\.RELOCATION_PHASE_PREPARING must equal source 1 \+ 1/);
});
