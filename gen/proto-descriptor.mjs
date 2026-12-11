// Minimal reader for a protoc FileDescriptorSet (descriptor.proto subset), no dependencies.
// protoc is the only parser of .proto text; this module only decodes the descriptor bytes it emits.
// Output (plain objects):
//   { messages: Map<fullName, Message>, enums: Map<fullName, Enum>, order: [fullName...] }
//   Message = { name, fullName, fields: [Field], oneofs: [name], nested: [fullName], reserved: [[from,to]] }
//   Field   = { name, number, label, type, typeName, oneofIndex, oneof, optional, repeated, kind }
//   kind: 'scalar' | 'enum' | 'message'; type = 'uint64' | 'string' | ... | typeName for message/enum.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const SCALAR = {
  1: 'double', 2: 'float', 3: 'int64', 4: 'uint64', 5: 'int32', 6: 'fixed64', 7: 'fixed32', 8: 'bool',
  9: 'string', 12: 'bytes', 13: 'uint32', 15: 'sfixed32', 16: 'sfixed64', 17: 'sint32', 18: 'sint64',
};

class Reader {
  constructor(buf, pos = 0, end = buf.length) { this.buf = buf; this.pos = pos; this.end = end; }
  varint() {
    let r = 0n, s = 0n;
    while (this.pos < this.end && s <= 63n) {
      const b = this.buf[this.pos++];
      r |= BigInt(b & 0x7f) << s;
      if (!(b & 0x80)) return r;
      s += 7n;
    }
    throw new Error('invalid descriptor varint');
  }
  // Calls fn(fieldNumber, wireType, value) where value is bigint (varint) or Uint8Array (len-delimited).
  each(fn) {
    while (this.pos < this.end) {
      const tag = Number(this.varint());
      const num = tag >>> 3, wt = tag & 7;
      if (wt === 0) fn(num, wt, this.varint());
      else if (wt === 2) {
        const len = Number(this.varint());
        if (len > this.end - this.pos) throw new Error('truncated descriptor field');
        fn(num, wt, this.buf.subarray(this.pos, this.pos + len));
        this.pos += len;
      } else if (wt === 1) { this.pos += 8; } else if (wt === 5) { this.pos += 4; } else throw new Error('wire type ' + wt);
    }
  }
}
const str = (b) => Buffer.from(b).toString('utf8');
const sub = (b) => new Reader(b);

function readEnum(b, prefix) {
  const e = { name: '', fullName: '', values: [] };
  sub(b).each((n, w, v) => {
    if (n === 1) { e.name = str(v); e.fullName = prefix + e.name; }
    else if (n === 2) {
      const val = { name: '', number: 0 };
      sub(v).each((n2, w2, v2) => { if (n2 === 1) val.name = str(v2); else if (n2 === 2) val.number = Number(BigInt.asIntN(32, v2)); });
      e.values.push(val);
    }
  });
  return e;
}

function readField(b) {
  const f = { name: '', number: 0, label: 1, typeCode: 0, typeName: '', oneofIndex: null, proto3Optional: false };
  sub(b).each((n, w, v) => {
    if (n === 1) f.name = str(v); else if (n === 3) f.number = Number(v); else if (n === 4) f.label = Number(v);
    else if (n === 5) f.typeCode = Number(v); else if (n === 6) f.typeName = str(v);
    else if (n === 9) f.oneofIndex = Number(v); else if (n === 17) f.proto3Optional = v !== 0n;
  });
  return f;
}

function readLocations(b) {
  const locations = new Map();
  sub(b).each((number, wire, value) => {
    if (number !== 1) return;
    const location = { path: [], span: [], leading: '', trailing: '', detached: [] };
    sub(value).each((field, type, data) => {
      if (field === 1 || field === 2) {
        const values = field === 1 ? location.path : location.span;
        if (type === 0) values.push(Number(data));
        else {
          const packed = sub(data);
          while (packed.pos < packed.end) values.push(Number(packed.varint()));
        }
      } else if (field === 3) location.leading = str(data);
      else if (field === 4) location.trailing = str(data);
      else if (field === 6) location.detached.push(str(data));
    });
    locations.set(location.path.join(','), location);
  });
  return locations;
}

function readMessage(b, prefix, out, locations, sourcePath) {
  const m = { name: '', fullName: '', fields: [], oneofs: [], nested: [], reserved: [] };
  m.location = locations.get(sourcePath.join(','));
  const rawFields = [], nestedBufs = [], enumBufs = [];
  sub(b).each((n, w, v) => {
    if (n === 1) { m.name = str(v); m.fullName = prefix + m.name; }
    else if (n === 2) rawFields.push(v);
    else if (n === 3) nestedBufs.push(v);
    else if (n === 4) enumBufs.push(v);
    else if (n === 8) sub(v).each((n2, w2, v2) => { if (n2 === 1) m.oneofs.push(str(v2)); });
    else if (n === 9) { const r = []; sub(v).each((n2, w2, v2) => r.push(Number(v2))); m.reserved.push(r); }
  });
  out.messages.set(m.fullName, m);
  out.order.push(m.fullName);
  for (const [index, fb] of rawFields.entries()) {
    const f = readField(fb);
    const repeated = f.label === 3;
    const type = SCALAR[f.typeCode] ?? (f.typeName.replace(/^\./, ''));
    const kind = SCALAR[f.typeCode] ? 'scalar' : f.typeCode === 14 ? 'enum' : 'message';
    // proto3 `optional` is a synthetic single-field oneof: report it as optional, not as a real oneof.
    const realOneof = f.oneofIndex !== null && !f.proto3Optional;
    m.fields.push({
      name: f.name, number: f.number, repeated, kind, type,
      optional: f.proto3Optional, oneof: realOneof ? m.oneofs[f.oneofIndex] : null,
      location: locations.get([...sourcePath, 2, index].join(',')),
    });
  }
  m.oneofs = m.oneofs.filter((o) => m.fields.some((f) => f.oneof === o));
  for (const [index, nb] of nestedBufs.entries()) {
    const nm = readMessage(nb, m.fullName + '.', out, locations, [...sourcePath, 3, index]);
    m.nested.push(nm.fullName);
  }
  for (const eb of enumBufs) { const e = readEnum(eb, m.fullName + '.'); out.enums.set(e.fullName, e); }
  return m;
}

export function readDescriptorSet(buf) {
  const out = { messages: new Map(), enums: new Map(), order: [], package: '' };
  sub(buf).each((n, w, file) => {
    if (n !== 1) return; // FileDescriptorSet.file
    const msgBufs = [], enumBufs = [];
    let pkg = '';
    let locations = new Map();
    sub(file).each((n2, w2, v2) => {
      if (n2 === 2) pkg = str(v2); else if (n2 === 4) msgBufs.push(v2); else if (n2 === 5) enumBufs.push(v2);
      else if (n2 === 9) locations = readLocations(v2);
    });
    out.package = pkg;
    const prefix = pkg ? pkg + '.' : '';
    for (const eb of enumBufs) { const e = readEnum(eb, prefix); out.enums.set(e.fullName, e); }
    out.locations = locations;
    for (const [index, mb] of msgBufs.entries()) readMessage(mb, prefix, out, locations, [4, index]);
  });
  return out;
}

export function loadDescriptorSet(file) { return readDescriptorSet(new Uint8Array(fs.readFileSync(file))); }

// Run protoc on a .proto file and return the decoded descriptor set (protoc is the only .proto parser).
export function compileProto(protoFile, { protoc = process.env.PROTOC || 'protoc' } = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'zlink-wire-desc-'));
  const out = path.join(tmp, 'set.pb');
  try {
    execFileSync(protoc, [`-I${path.dirname(protoFile)}`, '--include_source_info', `--descriptor_set_out=${out}`, protoFile], { stdio: ['ignore', 'inherit', 'inherit'] });
    return loadDescriptorSet(out);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}
