// Regenerate service wire protobuf conformance fixtures.
// Every encodable case is encoded two independent ways and the run fails unless the bytes are identical:
//   A) `protoc --encode` fed with a text-format rendering of the case value
//   B) protobufjs (reflection over the same .proto) encoding the same value
// Both parsers must also accept the canonical bytes (protoc --decode, protobufjs decode) and reject the
// bytes of every parse-layer reject case; protoc decode -> encode must reproduce the canonical bytes.
// Input: cases.json. Output: golden/<name>-v2.json.
// Usage: node generate.mjs --proto <service-wire-v1.proto> [--cases cases.json] [--out <dir>] [--validator-generator <module>] [--check]
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createRequire, stripTypeScriptTypes } from "node:module";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const opt = (name, fallback) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : fallback; };
const protoPath = path.resolve(opt("--proto", path.join(here, "../../schema/service-wire-v1.proto")));
const casesPath = path.resolve(opt("--cases", path.join(here, "cases.json")));
const outDir = path.resolve(opt("--out", path.join(here, "../../golden")));
const check = args.includes("--check");
const printValidatorRejects = args.includes("--print-validator-rejects");
const PKG = "zlink.framework.service.v1";

const require = createRequire(path.join(here, "package.json"));
const protobuf = require("protobufjs");

if (!existsSync(protoPath)) throw new Error(`proto not found: ${protoPath}`);
const protoText = readFileSync(protoPath, "utf8");
const protoSha256 = createHash("sha256").update(protoText).digest("hex");
const root = protobuf.parse(protoText, { keepCase: true }).root;
root.resolveAll();

function validatorGeneratorPath() {
  const explicit = opt("--validator-generator", process.env.SERVICE_WIRE_VALIDATOR_GENERATOR);
  if (explicit) return path.resolve(explicit);
  const local = path.resolve(here, "../generate-service-wire-validators.mjs");
  if (existsSync(local)) return local;
  const worktrees = spawnSync("git", ["worktree", "list", "--porcelain", "-z"], { cwd: here, encoding: "utf8" });
  for (const record of (worktrees.stdout ?? "").split("\0\0")) {
    const fields = record.split("\0");
    if (fields.includes("branch refs/heads/wire/66-protobuf-schema")) {
      return path.join(fields[0].slice("worktree ".length), "gen/generate-service-wire-validators.mjs");
    }
  }
  throw new Error("service wire validator generator is required; pass --validator-generator <module>");
}

const generator = await import(pathToFileURL(validatorGeneratorPath()).href);
const source = stripTypeScriptTypes(generator.generate("ts", { protoFile: protoPath }).text);
const validator = await import(`data:text/javascript;base64,${Buffer.from(source).toString("base64")}`);

// ---------- helpers ----------
const hex = (b) => Buffer.from(b).toString("hex");
const bytesOf = (v) => {
  if (v && typeof v === "object" && "hex" in v) return Buffer.from(v.hex, "hex");
  if (v && typeof v === "object" && "utf8" in v) return Buffer.from(v.utf8, "utf8");
  throw new Error(`bytes value must be {"hex"} or {"utf8"}: ${JSON.stringify(v)}`);
};
const u32be = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n >>> 0); return b; };
const varint = (n) => { const out = []; let v = BigInt(n); while (v >= 0x80n) { out.push(Number(v & 0x7fn) | 0x80); v >>= 7n; } out.push(Number(v)); return Buffer.from(out); };

// CRC-32C (Castagnoli): two independent implementations (table, bitwise) that must agree.
const crcTable = (() => { const t = new Uint32Array(256); for (let i = 0; i < 256; i++) { let c = i; for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0x82f63b78 : c >>> 1; t[i] = c >>> 0; } return t; })();
function updateCrc32c(state, bytes) {
  for (const x of bytes) state = crcTable[(state ^ x) & 0xff] ^ (state >>> 8);
  return state;
}
const finishCrc32c = (state) => (state ^ 0xffffffff) >>> 0;
const crc32cTable = (buf) => finishCrc32c(updateCrc32c(0xffffffff, buf));
const crc32cBitwise = (buf) => { let c = 0xffffffff; for (const x of buf) { c ^= x; for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0x82f63b78 : c >>> 1; } return (c ^ 0xffffffff) >>> 0; };
const crc32c = (buf) => { const a = crc32cTable(buf), b = crc32cBitwise(buf); if (a !== b) throw new Error("crc32c implementations disagree"); return a; };
if (crc32c(Buffer.from("123456789")) !== 0xe3069283) throw new Error("crc32c self-test failed");

// ---------- value preparation / text rendering ----------
const typeOf = (name) => root.lookupType(`${PKG}.${name}`);
function quote(buf) { let s = '"'; for (const b of buf) s += b >= 0x20 && b < 0x7f && b !== 0x22 && b !== 0x5c ? String.fromCharCode(b) : "\\" + b.toString(8).padStart(3, "0"); return s + '"'; }

function lintAndPrepare(type, value, where) {
  const obj = {};
  const text = [];
  for (const [key, v] of Object.entries(value)) {
    const f = type.fields[key];
    if (!f) throw new Error(`${where}: ${type.name} has no field ${key}`);
    f.resolve();
    if (f.repeated && !Array.isArray(v)) throw new Error(`${where}.${key}: repeated field needs an array`);
    const items = f.repeated ? v : [v];
    const objItems = [];
    for (const item of items) {
      if (f.resolvedType instanceof protobuf.Type) {
        const sub = lintAndPrepare(f.resolvedType, item, `${where}.${key}`);
        objItems.push(sub.obj);
        text.push(`${key} {`, ...sub.text.map((l) => "  " + l), "}");
      } else if (f.resolvedType instanceof protobuf.Enum) {
        if (typeof item === "number") { objItems.push(item); text.push(`${key}: ${item}`); }
        else {
          if (!(item in f.resolvedType.values)) throw new Error(`${where}.${key}: unknown enum value ${item}`);
          if (f.resolvedType.values[item] === 0) throw new Error(`${where}.${key}: UNSPECIFIED (0) is omitted, never written`);
          objItems.push(item); text.push(`${key}: ${item}`);
        }
      } else if (f.type === "string") {
        objItems.push(item); text.push(`${key}: ${quote(Buffer.from(item, "utf8"))}`);
      } else if (f.type === "bytes") {
        const b = bytesOf(item); objItems.push(b); text.push(`${key}: ${quote(b)}`);
      } else if (f.type === "bool") {
        objItems.push(Boolean(item)); text.push(`${key}: ${Boolean(item)}`);
      } else {
        const s = String(item);
        if (!/^-?\d+$/.test(s)) throw new Error(`${where}.${key}: integer expected, got ${s}`);
        objItems.push(s); text.push(`${key}: ${s}`);
      }
      // implicit-presence scalars: an explicit default is dropped by the encoders -> refuse it in the case list.
      if (!f.resolvedType && !f.partOf && !f.repeated) {
        const isDefault = f.type === "bool" ? item === false : f.type === "string" ? item === "" : f.type === "bytes" ? bytesOf(item).length === 0 : /^-?0+$/.test(String(item));
        if (isDefault) throw new Error(`${where}.${key}: explicit default value on a field without presence (omit it from the case)`);
      }
      if (f.resolvedType instanceof protobuf.Enum && f.resolvedType.values && item === 0) throw new Error(`${where}.${key}: enum 0 is the default`);
    }
    obj[key] = f.repeated ? objItems : objItems[0];
  }
  return { obj, text };
}

const run = (argv, input) => spawnSync("protoc", [`--proto_path=${path.dirname(protoPath)}`, ...argv, path.basename(protoPath)], { input });
function encodeA(name, value, where) {
  const { text } = lintAndPrepare(typeOf(name), value, where);
  const r = run([`--encode=${PKG}.${name}`], text.join("\n") + "\n");
  if (r.status !== 0) throw new Error(`${where}: protoc --encode failed: ${r.stderr}`);
  return Buffer.from(r.stdout);
}
function encodeB(name, value, where) {
  const T = typeOf(name);
  const { obj } = lintAndPrepare(T, value, where);
  return Buffer.from(T.encode(T.fromObject(obj)).finish());
}
const decodesA = (name, bytes) => { const r = run([`--decode=${PKG}.${name}`], bytes); return r.status === 0 ? r.stdout.toString() : null; };
function decodeB(name, bytes) {
  const reader = protobuf.Reader.create(bytes);
  // Protobuf strings must be UTF-8. protobufjs otherwise replaces malformed bytes.
  reader.string = () => validator.decodeProtobufUtf8(reader.bytes());
  return typeOf(name).decode(reader);
}
const decodesB = (name, bytes) => { try { decodeB(name, bytes); return true; } catch { return false; } };
let agreed = 0, parsed = 0, verifiedCanonical = 0, verifiedRejects = 0, verifiedParseRejects = 0;
function encode2(name, value, where) {
  const a = encodeA(name, value, where), b = encodeB(name, value, where);
  if (!a.equals(b)) throw new Error(`ENCODER DISAGREEMENT ${where}: protoc ${hex(a)} vs protobufjs ${hex(b)}`);
  agreed++;
  // both parsers accept; protoc decode -> protoc encode reproduces the bytes
  const text = decodesA(name, a);
  if (text === null || !decodesB(name, a)) throw new Error(`${where}: canonical bytes rejected by a parser`);
  const again = run([`--encode=${PKG}.${name}`], text);
  if (again.status !== 0 || !Buffer.from(again.stdout).equals(a)) throw new Error(`${where}: protoc decode/encode round trip differs`);
  parsed++;
  return a;
}

// ---------- derived values ($ref) ----------
const derived = new Map();
function resolveRefs(v) {
  if (Array.isArray(v)) return v.map(resolveRefs);
  if (v && typeof v === "object") {
    if ("$ref" in v) {
      const [id, what] = v.$ref.split("#");
      const d = derived.get(id);
      if (!d) throw new Error(`$ref to unknown or later case: ${id}`);
      if (what === "length") return String(d.length);
      if (what === "payloadLength") return String(d.payloadLength);
      if (what === "crc32c") return String(d.crc32c);
      if (what === "bytes") return { hex: d.hex };
      throw new Error(`bad $ref selector ${what}`);
    }
    return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, resolveRefs(x)]));
  }
  return v;
}

// ---------- framing ----------
function durableBytes(magicHex, body) {
  const head = Buffer.concat([Buffer.from(magicHex, "hex"), Buffer.from([2]), Buffer.from([0, 0]), u32be(body.length), body]);
  return Buffer.concat([head, u32be(crc32c(head))]);
}
function relocationStream(records, where) {
  const encoded = records.map((r, i) => {
    const payload = r.payload ? bytesOf(r.payload) : Buffer.alloc(0);
    const rec = { ...r.record };
    if (payload.length > 0) rec.payload_length = String(payload.length);
    const header = encode2("RelocationRecordHeader", rec, `${where}[${i}]`);
    return { header, payload };
  });
  const rootRecord = Buffer.concat([varint(encoded[0].header.length), encoded[0].header, encoded[0].payload]);
  const stream = Buffer.concat(encoded.flatMap(({ header, payload }) => [varint(header.length), header, payload]));
  return { rootRecord, stream, crc: crc32c(stream), encoded };
}

function parseRelocationChunks(chunks) {
  const type = typeOf("RelocationRecordHeader");
  const read = chunks[Symbol.iterator]();
  let remaining = chunks.reduce((size, part) => size + part.length, 0);
  let chunk = Buffer.alloc(0), offset = 0, crc = 0xffffffff;
  function hasByte() {
    while (offset === chunk.length) {
      const next = read.next();
      if (next.done) return false;
      chunk = next.value;
      offset = 0;
      crc = updateCrc32c(crc, chunk);
    }
    return true;
  }
  function take(length) {
    if (!Number.isSafeInteger(length) || length < 0 || length > remaining) throw new Error("incomplete relocation record");
    const out = Buffer.alloc(length);
    remaining -= length;
    for (let written = 0; written < length;) {
      if (!hasByte()) throw new Error("incomplete relocation record");
      const size = Math.min(length - written, chunk.length - offset);
      chunk.copy(out, written, offset, offset + size);
      written += size;
      offset += size;
    }
    return out;
  }
  const records = [];
  while (hasByte()) {
    let size = 0, shift = 0, byte;
    do {
      if (shift > 28 || !hasByte()) throw new Error("invalid relocation header length varint");
      byte = chunk[offset++];
      remaining--;
      size += (byte & 0x7f) * 2 ** shift;
      shift += 7;
    } while (byte & 0x80);
    if (size === 0 || size > 0xffffffff) throw new Error("invalid relocation header length");
    const header = type.decode(take(size));
    records.push({
      header: type.toObject(header, { longs: String, bytes: String, oneofs: true }),
      payload: take(Number(header.payload_length)),
    });
  }
  return { records, crc: finishCrc32c(crc) };
}

function checkStreamSplits(stream, encoded, crc, id) {
  const type = typeOf("RelocationRecordHeader");
  const expected = {
    crc,
    records: encoded.map(({ header, payload }) => ({
      header: type.toObject(type.decode(header), { longs: String, bytes: String, oneofs: true }),
      payload,
    })),
  };
  assert.deepEqual(parseRelocationChunks([stream]), expected, `${id}: unsplit records and CRC`);
  assert.deepEqual(parseRelocationChunks(Array.from(stream, (_, i) => stream.subarray(i, i + 1))),
    expected, `${id}: one-byte chunk records and CRC`);
  for (let split = 0; split <= stream.length; split++) {
    assert.deepEqual(parseRelocationChunks([stream.subarray(0, split), stream.subarray(split)]),
      expected, `${id}: split ${split} records and CRC`);
  }
}

// Keep the standard protobuf message alongside each validator DTO for serialized-size checks.
const parsedMessages = new WeakMap();
function validatorDto(type, message) {
  const dto = Object.fromEntries(Object.entries(message).map(([name, value]) => {
    const field = type.fields[name];
    function convert(item) {
      if (field.resolvedType instanceof protobuf.Type) return validatorDto(field.resolvedType, item);
      if (protobuf.util.Long?.isLong(item)) return BigInt(item.toString());
      return item;
    }
    return [name.replace(/_([a-z])/g, (_, letter) => letter.toUpperCase()),
      field.repeated ? value.map(convert) : convert(value)];
  }));
  parsedMessages.set(dto, { type, message });
  return dto;
}

function decodeDto(name, bytes) {
  const type = typeOf(name);
  return validatorDto(type, decodeB(name, bytes));
}

function serializedSize(name, dto) {
  const { type, message } = parsedMessages.get(dto);
  assert.equal(type, typeOf(name));
  return type.encode(message).finish().length;
}

const attachmentParsers = {
  JoinRelocationSavedWorkPayload(bytes) {
    const message = decodeDto("JoinRelocationSavedWorkPayload", bytes);
    return { message, metadataEncodedBytes: message.metadata ? serializedSize("JoinRelocationSavedWorkMetadata", message.metadata) : 0 };
  },
};

function checkValidator(error, rule, id, field, reportId = id) {
  assert.equal(error?.rule ?? null, rule ?? null, `${id}: validator rule (field ${error?.field ?? "none"})`);
  if (field !== undefined) assert.equal(error?.field, field, `${id}: validator field`);
  if (rule) {
    verifiedRejects++;
    if (printValidatorRejects) console.log("rule " + JSON.stringify([reportId, error.rule, error.field]));
  }
  else verifiedCanonical++;
}

function validateMessage(c, bytes, payload) {
  const dto = decodeDto(c.message, bytes);
  const context = {
    serializedSize,
    frameCount: payload === null ? 1 : 2,
    payloadBytes: payload?.length,
    ...c.validation,
  };
  if (context.contexts?.originalOperationKind) {
    context.contexts = { ...context.contexts, originalOperationKind: root.lookupEnum(`${PKG}.MeshOperationKind`).values[context.contexts.originalOperationKind] };
  }
  if (c.message === "RelocationRecordHeader" && payload !== null) {
    const result = validator.validateRelocationRecordPayload(dto, payload, attachmentParsers, context);
    return "rule" in result ? result : null;
  }
  return validator.validators[c.message](dto, context);
}

function relocationReader(declaredBytes, expectedCrc32c, onHeader = () => {}) {
  return validator.createRelocationStreamValidator({
    declaredBytes, expectedCrc32c, attachmentParsers,
    parseHeader: (bytes) => {
      onHeader();
      return decodeDto("RelocationRecordHeader", bytes);
    },
    validation: { serializedSize },
  });
}

function streamRejects(faults, { rootRecord, stream, encoded }, id) {
  return faults.map(({ id: name, fault, rule, declaredLimit, recordIndex, legacy }) => {
    let bytes, declaredBytes;
    switch (fault) {
      case "header-limit":
        bytes = varint(BigInt(declaredLimit) + 1n);
        break;
      case "payload-limit": {
        const payloadLength = declaredLimit + 1;
        const header = encode2("RelocationRecordHeader", {
          application_state: { participant_id: "1", application_state: {} },
          payload_length: String(payloadLength),
        }, `${id}/${name}`);
        bytes = Buffer.concat([rootRecord, varint(header.length), header]);
        declaredBytes = bytes.length + payloadLength;
        break;
      }
      case "envelope-limit":
        bytes = Buffer.alloc(0);
        declaredBytes = declaredLimit + 1;
        break;
      case "duplicate-record": {
        const records = encoded.map(({ header, payload }) => Buffer.concat([varint(header.length), header, payload]));
        assert.ok(records[recordIndex], `${id}/${name}: record index out of range`);
        records.splice(recordIndex, 0, records[recordIndex]);
        bytes = Buffer.concat(records);
        break;
      }
      case "incomplete":
        declaredBytes = stream.length;
        bytes = stream.subarray(0, -1);
        break;
      case "trailing":
        declaredBytes = stream.length;
        bytes = Buffer.concat([stream, Buffer.of(1)]);
        break;
      default:
        throw new Error(`${id}/${name}: unknown stream fault ${fault}`);
    }
    if (!rule) throw new Error(`${id}/${name}: missing stream rule`);
    declaredBytes ??= bytes.length;
    const expectedCrc32c = fault === "incomplete" || fault === "trailing" ? crc32c(stream) : crc32c(bytes);
    let headersParsed = 0;
    const reader = relocationReader(declaredBytes, expectedCrc32c, () => { headersParsed++; });
    const error = reader.push(bytes) ?? reader.finish();
    const file = id.slice(0, id.indexOf("/"));
    checkValidator(error, rule, `${id}/${name}`, undefined, `${file}/${name}`);
    if (fault === "payload-limit") assert.equal(headersParsed, 2, `${id}/${name}: root and snapshot header parsed`);
    if (fault === "envelope-limit") assert.equal(headersParsed, 0, `${id}/${name}: declaration rejected before parsing`);
    return { name, legacy: legacy ?? `reject.${name}`, layer: "relocation-stream", rule, declaredBytes, expectedCrc32c, streamHex: hex(bytes) };
  });
}

function embeddedMessageBytes(type, bytes, fieldName) {
  const fieldId = typeOf(type).fields[fieldName].id;
  const reader = protobuf.Reader.create(bytes);
  while (reader.pos < reader.len) {
    const tag = reader.uint32();
    if ((tag >>> 3) === fieldId && (tag & 7) === 2) return reader.bytes();
    reader.skipType(tag & 7);
  }
  throw new Error(`${type} has no encoded ${fieldName}`);
}

function boundaryInputs(relayCases) {
  const frames = relayCases.map((ref) => bytesOf(resolveRefs({ $ref: `${ref}#bytes` })));
  const records = frames.map((frame) => embeddedMessageBytes("RelocationData",
    embeddedMessageBytes("ServiceRecord", frame, "relocation_data"), "record"));
  if (records.length < 2) throw new Error("boundary checksum vector needs at least two relay records");
  return { frames, records };
}

function damageBytes(bytes, d, durableCase) {
  let b = Buffer.from(bytes);
  if (d.truncate != null) b = b.subarray(0, b.length - d.truncate);
  if (d.append) b = Buffer.concat([b, Buffer.from(d.append, "hex")]);
  if (d.setByte) { b = Buffer.from(b); b[d.setByte.index] = d.setByte.value; }
  if (d.lengthDelta && durableCase) { b = Buffer.from(b); b.writeUInt32BE(b.readUInt32BE(7) + d.lengthDelta, 7); }
  if (d.recrc) { const head = b.subarray(0, b.length - 4); b = Buffer.concat([head, u32be(crc32c(head))]); }
  if (d.flipLast) { b = Buffer.from(b); b[b.length - 1] ^= 0xff; }
  if (d.replace) b = Buffer.from(d.replace, "hex");
  return b;
}

// ---------- main ----------
const spec = JSON.parse(readFileSync(casesPath, "utf8"));
const summary = [];
for (const file of spec.files) {
  const out = { format: file.out, sourceGolden: file.legacy, generator: "gen/golden-v2/generate.mjs", protoSha256 };
  if (file.encoding) out.encoding = file.encoding;
  if (file.passthrough) out.passthrough = file.passthrough;
  out.canonical = []; out.reject = [];
  const counts = { canonical: 0, reject: 0, dropped: 0, pending: 0 };
  for (const c of file.cases) {
    const id = `${file.out}/${c.id}`;
    if (c.disposition === "dropped") { counts.dropped++; (out.dropped ??= []).push({ name: c.id, legacy: c.legacy, reason: c.reason }); continue; }
    if (c.disposition === "pending") { counts.pending++; (out.pending ??= []).push({ name: c.id, legacy: c.legacy, reason: c.reason }); continue; }
    if (c.kind === "passthrough") { out.canonical.push({ name: c.id, legacy: c.legacy, value: c.value }); counts.canonical++; continue; }
    if (c.kind === "enum-table") {
      const E = root.lookupEnum(`${PKG}.${c.enum}`);
      const rows = c.legacyNames.map(([legacyName, legacyWire], index) => {
        const protoName = `${c.prefix}${legacyName.replace(/([A-Z])/g, "_$1").toUpperCase()}`;
        const num = E.values[protoName];
        if (num === undefined) throw new Error(`${id}: ${protoName} missing in ${c.enum}`);
        if (num !== legacyWire + 1) throw new Error(`${id}: ${protoName}=${num} but legacy wire ${legacyWire} (+1 rule)`);
        return { name: legacyName, protoName, number: num, legacyWireValue: legacyWire, publicValue: legacyWire };
      });
      const known = new Set(rows.map((r) => r.protoName));
      const extra = Object.keys(E.values).filter((k) => !known.has(k) && E.values[k] !== 0);
      if (E.values[c.prefix + "UNSPECIFIED"] !== 0) throw new Error(`${id}: UNSPECIFIED must be 0`);
      if (extra.length) throw new Error(`${id}: proto has values not in the legacy table: ${extra.join(",")}`);
      out.canonical.push({ name: c.id, legacy: c.legacy, enum: c.enum, rule: "number = legacy wire value + 1; public value = legacy wire value", values: rows });
      counts.canonical++; continue;
    }
    if (c.kind === "boundary-checksum") {
      const { frames, records } = boundaryInputs(c.relayCases);
      const input = Buffer.concat(records);
      const expected = crc32c(input);
      const inputs = { records: input, reordered: Buffer.concat([...records].reverse()), framed: Buffer.concat(frames) };
      const data = inputs[c.input];
      if (!data) throw new Error(`${id}: unknown boundary checksum input ${c.input}`);
      const actual = crc32c(data);
      if ((actual !== expected) !== (c.expect === "reject")) throw new Error(`${id}: unexpected checksum result`);
      const row = { name: c.id, legacy: c.legacy, inputHex: hex(data), crc32c: actual, expectedCrc32c: expected };
      if (c.expect === "reject") {
        assert.ok(Object.hasOwn(validator.RUNTIME_RULES, c.rule), `${id}: unknown runtime checksum rule`);
        out.reject.push({ ...row, layer: "runtime", rule: c.rule });
        counts.reject++;
      } else {
        out.canonical.push({ ...row, boundaryRecordCount: records.length, frozenRecordHex: records.map(hex) });
        counts.canonical++;
      }
      derived.set(id, { hex: hex(data), length: data.length, crc32c: actual });
      continue;
    }
    let payloadBytes = c.payload ? bytesOf(c.payload) : null;
    if (c.payloadMessage) {
      const payloadValue = resolveRefs(c.payloadMessage.value ?? {});
      payloadBytes = encode2(c.payloadMessage.message, payloadValue, `${id}/payload`);
      derived.set(id, { hex: hex(payloadBytes), length: payloadBytes.length, payloadLength: payloadBytes.length });
    }
    const value = resolveRefs(c.value ?? {});
    if (c.boundaryChecksumCases) {
      const { records } = boundaryInputs(c.boundaryChecksumCases);
      value.relocation_cutover.boundary_record_count = records.length;
      value.relocation_cutover.boundary_checksum_crc32c = crc32c(Buffer.concat(records));
    }
    let entry, mainBytes;
    if (c.kind === "durable") {
      const body = encode2(c.message, value, id);
      mainBytes = durableBytes(c.magic, body);
      entry = { name: c.id, legacy: c.legacy, message: c.message, magic: c.magic, hex: hex(mainBytes) };
    } else if (c.kind === "relocation-stream") {
      const built = relocationStream(c.records.map((r) => ({ ...r, record: resolveRefs(r.record) })), id);
      const { stream, crc, encoded } = built;
      mainBytes = stream;
      checkStreamSplits(stream, encoded, crc, id);
      const reader = relocationReader(stream.length, crc);
      checkValidator(reader.push(stream) ?? reader.finish(), null, id);
      entry = { name: c.id, legacy: c.legacy, records: c.records.length, streamHex: hex(stream), streamLength: stream.length, streamCrc32c: crc };
      const rejected = streamRejects(c.streamRejects ?? [], built, id);
      out.reject.push(...rejected);
      counts.reject += rejected.length;
    } else {
      mainBytes = encode2(c.message, value, id);
      entry = { name: c.id, legacy: c.legacy, message: c.message, framesHex: [hex(mainBytes), ...(payloadBytes ? [hex(payloadBytes)] : [])] };
    }
    derived.set(id, { hex: hex(mainBytes), length: mainBytes.length, crc32c: crc32c(mainBytes) });
    if (c.note) entry.note = c.note;
    if (c.validation) entry.validation = c.validation;
    if (c.expect === "reject") {
      const damage = c.damage ?? {};
      const damaged = damageBytes(mainBytes, damage, c.kind === "durable");
      const rejectPayload = damage.dropPayloadFrame ? null : payloadBytes;
      if (c.layer === "parse") {
        assert.equal(c.rule, undefined, `${id}: parse failures have no rule name`);
        assert.equal(decodesA(c.message, damaged), null, `${id}: protoc accepted parse reject`);
        assert.equal(decodesB(c.message, damaged), false, `${id}: protobufjs accepted parse reject`);
        verifiedParseRejects++;
      } else {
        assert.ok(c.rule, `${id}: missing validator rule`);
        if (c.layer === "durable-envelope") {
          checkValidator(validator.openDurable(c.message, damaged), c.rule, id, c.field);
        } else {
          assert.equal(c.layer, "validator", `${id}: unknown reject layer`);
          const body = c.kind === "durable" ? validator.openDurable(c.message, damaged).body : damaged;
          assert.ok(body && decodesA(c.message, body) !== null && decodesB(c.message, body), `${id}: validator reject must parse`);
          checkValidator(validateMessage(c, body, rejectPayload), c.rule, id);
        }
      }
      const r = { name: c.id, legacy: c.legacy, layer: c.layer, message: c.message };
      if (c.field) r.field = c.field;
      if (c.rule) r.rule = c.rule;
      if (c.validation) r.validation = c.validation;
      if (entry.framesHex) r.framesHex = [hex(damaged), ...(damage.dropPayloadFrame ? [] : entry.framesHex.slice(1))];
      else if (entry.streamHex) r.streamHex = hex(damaged);
      else r.hex = hex(damaged);
      out.reject.push(r); counts.reject++;
    } else {
      if (c.kind === "durable") {
        const opened = validator.openDurable(c.message, mainBytes);
        assert.ok("body" in opened, `${id}: durable envelope: ${JSON.stringify(opened)}`);
        checkValidator(validateMessage(c, opened.body, null), null, id);
      } else if (c.kind !== "relocation-stream") {
        checkValidator(validateMessage(c, mainBytes, payloadBytes), null, id);
      }
      out.canonical.push(entry); counts.canonical++;
    }
  }
  if (!out.reject.length) delete out.reject;
  const target = path.join(outDir, `${file.out}.json`);
  const body = JSON.stringify(out, null, 2) + "\n";
  if (check) {
    const cur = existsSync(target) ? readFileSync(target, "utf8") : null;
    if (cur !== body) { console.error(`STALE ${target}`); process.exitCode = 1; }
  } else { mkdirSync(outDir, { recursive: true }); writeFileSync(target, body); }
  summary.push([file.out, counts]);
}
let orphans = 0;
if (check) {
  const expected = new Set(spec.files.map((f) => `${f.out}.json`));
  for (const item of spec.inventory ?? []) if (item.file.endsWith("-v2")) expected.add(`${item.file}.json`);
  for (const name of readdirSync(outDir).filter((n) => n.endsWith("-v2.json"))) {
    if (!expected.has(name)) { orphans++; console.error(`ORPHAN ${path.join(outDir, name)}`); process.exitCode = 1; }
  }
}
console.log(`two-encoder agreement: ${agreed} encodings identical (protoc --encode == protobufjs); ${parsed} encoded byte strings accepted by both parsers; proto sha256 ${protoSha256}`);
console.log(`validator: ${verifiedCanonical} canonical passed; ${verifiedRejects} rejects matched; ${verifiedParseRejects} parse rejects rejected by both parsers`);
if (check) console.log(`orphan golden files: ${orphans}`);
for (const [n, c] of summary) console.log(n.padEnd(40), JSON.stringify(c));
