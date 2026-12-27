// IR builder: annotated protobuf descriptors and named predicates -> a language-neutral IR.
//
// IR shape (all names are proto names; emitters own accessor spelling):
//   ir.package, ir.constants {name: number|string}, ir.bounds {name: number|bigint}
//   ir.terminalFailure holds the shared terminal/failure predicate, when annotated.
//   ir.runtimeConstantRefs: [{ name, rule, row, index, type }]
//   ir.messages: Map<shortName, Msg>        shortName = dotted nested path, e.g. "ActorJoinReplyTail.Case1"
//   Msg = { name, fullName, topLevel, fields: [Field], oneofs: [Oneof], maxEncodedBytes,
//           constraints: [..], frame: {policy, paths, field} | undefined, payload: {kind:'frame'|'inline', frame?, descriptor, bytes?} | null, ruleName }
//   Field = { name, number, kind:'scalar'|'enum'|'message', type, repeated, optional, oneof, typeMessage?, typeEnum?,
//             rule: Limits|null, required, closedEnum: {ruleName, allowed:[number]}|null,
//             const, itemRule: Limits|null, constraints }
//   Limits = { ruleName, kind, min, max, minBytes, maxBytes, noNul, utf8 }     numbers are number or bigint
//   Oneof = { name, members: [fieldName], required, ruleName, contexts: [{name, source, enumName, caseValues:{member: [enumNumber]}}] }
//   ir.commands: [{ field, id, message, name, layer, payloadFrame, transfer }]    ir.durable: [...]   ir.runtimeRules: [...]
import path from 'node:path';
import { compileProto } from './proto-descriptor.mjs';
import { locationError, readServiceWireAnnotations } from './service-wire-comments.mjs';
import { durableEnvelopeOverhead, framePayloadLimit } from './service-wire-rule-catalog.mjs';

// Zero-based indices in the exported tuples, including any command/message prefix.
const runtimeConstantSlots = {
  actorBindingReplacementCloseDelayMs: ['callback-terminal-then-fixed-100ms-delay-then-framework-close', 2],
  actorCreationTerminalRetentionMs: ['actor-create-terminal-operation-integrity', 3],
  ownerLeaseRenewIntervalMs: ['owner-lease-timing-integrity', 1],
  ownerLeaseTtlMs: ['owner-lease-timing-integrity', 2],
  ownerLeaseRenewTimeoutMs: ['owner-lease-timing-integrity', 3],
  ownerLeaseFencingMarginMs: ['owner-lease-timing-integrity', 4],
  unspecifiedCompleteMessageBound: ['complete-message-bound-integrity', 1],
  frameworkJsonContentType: ['framework-json-v1-integrity', 1],
};

const toNum = (v) => {
  if (typeof v === 'bigint') return v;
  if (typeof v === 'number') return Number.isSafeInteger(v) ? v : BigInt(v);
  if (typeof v === 'string' && /^-?\d+$/.test(v)) { const b = BigInt(v); return b >= -(2n ** 53n) + 1n && b <= 2n ** 53n - 1n ? Number(b) : b; }
  throw new Error(`not a numeric value: ${JSON.stringify(v)}`);
};
const collectionKeys = (constraint) => constraint.fields ?? (constraint.field ? [constraint.field] : []);
const tagSize = (number) => Math.ceil(Math.log2(number * 8 + 3) / 7);
const norm = (s) => s.toLowerCase().replace(/[^a-z0-9]/g, '');
// enum value whose name, minus the shared ENUM_PREFIX_, equals the source name (nodeSend -> NODE_SEND)
const enumByName = (values, name) => {
  let p = values[0].name;
  for (const v of values) while (!v.name.startsWith(p)) p = p.slice(0, -1);
  p = p.slice(0, p.lastIndexOf('_') + 1);
  return values.filter((v) => v.number !== 0 && norm(v.name.slice(p.length)) === norm(name));
};

export function loadIr({ protoFile }) {
  const desc = compileProto(protoFile);
  const rules = readServiceWireAnnotations(desc);
  const problems = [];
  const bad = (m) => problems.push(m);
  const usedBounds = new Set();
  const P = desc.package + '.';

  const resolve = (v, where) => {
    if (v && typeof v === 'object') {
      if ('$bound' in v) { usedBounds.add(v.$bound); if (!Object.hasOwn(rules.bounds, v.$bound)) { bad(`${where}: unknown bound ${v.$bound}`); return 0; } return toNum(rules.bounds[v.$bound]); }
      if ('$constant' in v) { if (!(v.$constant in rules.constants)) { bad(`${where}: unknown constant ${v.$constant}`); return 0; } return rules.constants[v.$constant]; }
      bad(`${where}: unsupported value ${JSON.stringify(v)}`); return 0;
    }
    return toNum(v);
  };
  const limits = (ruleName, extra, where) => {
    const base = ruleName ? rules.rules[ruleName] : null;
    if (ruleName && !base) { bad(`${where}: unknown rule ${ruleName}`); return null; }
    const o = { ruleName: ruleName ?? null, kind: base?.kind ?? null, noNul: base?.nul === 'forbidden', utf8: !!base?.utf8 };
    for (const k of ['min', 'max', 'minBytes', 'maxBytes']) {
      const v = extra && k in extra ? extra[k] : base?.[k];
      if (v !== undefined) {
        o[k] = resolve(v, `${where}.${k}`);
        if (v.$bound) (o.boundRefs ??= {})[k] = v.$bound;
      }
    }
    return o;
  };

  // short-name table
  const shortOf = (full) => full.slice(P.length);
  const msgs = new Map();
  for (const full of desc.order) {
    const d = desc.messages.get(full);
    msgs.set(shortOf(full), d);
  }

  const enumValues = (typeName) => {
    const e = desc.enums.get(typeName);
    return e ? e.values : null;
  };

  const ir = { package: desc.package, constants: rules.constants, bounds: {}, framePayloadLimit: framePayloadLimit.$bound, messages: new Map(), commands: [], durable: [], runtimeRules: rules.runtime_rules, enums: desc.enums };
  const serviceRules = rules.messages.ServiceRecord;
  if (!serviceRules.frameRule || !serviceRules.frameSizeRule) {
    throw locationError(msgs.get('ServiceRecord'), 'ServiceRecord', 'missing frame validation rule annotation');
  }
  ir.frameRule = serviceRules.frameRule;
  ir.frameSizeRule = serviceRules.frameSizeRule;
  ir.durableEnvelopeOverhead = durableEnvelopeOverhead;
  resolve(framePayloadLimit, 'framePayloadLimit');
  resolve({ $bound: 'maxSafeContextInteger' }, 'payload byte context');
  for (const [k, v] of Object.entries(rules.bounds)) ir.bounds[k] = toNum(v);

  for (const [name, d] of msgs) {
    const mr = rules.messages[name] ?? {};
    for (const check of mr.structure ?? []) {
      if (d.fields.some((field) => field.name === check.absentName)) {
        throw locationError(d, name, `forbidden descriptor field ${check.absentName}`);
      }
    }
    const m = { name, fullName: d.fullName, topLevel: !name.includes('.'), ruleName: mr.name ?? null, fields: [], oneofs: [],
      checks: mr.checks ?? [], terminal: mr.terminal ?? null,
      maxEncodedBytes: mr.maxEncodedBytes ? resolve(mr.maxEncodedBytes, `${name}.maxEncodedBytes`) : null,
      encodedSizeRule: mr.ruleNames?.maxEncodedBytes,
      constraints: mr.constraints ?? [], payload: mr.payload ?? null, encodedBytesLimit: mr.streamHeader || mr.encodedBytesLimit ? resolve(mr.streamHeader?.max ?? mr.encodedBytesLimit, name) : null };
    for (const f of d.fields) {
      const key = `${name}.${f.name}`;
      const fr = rules.fields[key] ?? {};
      if (fr.maxItems !== undefined) resolve(fr.maxItems, `${key}.maxItems`);
      const fld = { name: f.name, number: f.number, tagSize: tagSize(f.number), kind: f.kind, type: f.type, repeated: f.repeated, optional: f.optional, oneof: f.oneof,
        typeMessage: f.kind === 'message' ? shortOf(f.type) : null, typeEnum: f.kind === 'enum' ? f.type : null,
        rule: null, required: !!fr.required, closedEnum: null, const: undefined, itemRule: null,
        constraints: fr.constraints ?? [], ruleNames: fr.ruleNames ?? {},
        maxItems: fr.maxItems ?? null,
        metadataTotal: fr.metadataTotal ?? null, streamKey: fr.streamKey ?? null, attachment: fr.attachment ?? null, payloadLengthByCase: fr.payloadLengthByCase ?? null, hasRules: !!rules.fields[key] };
      if (fr.rule || fr.limits) {
        fld.rule = limits(fr.rule, fr.limits, key);
        fld.rule.ruleName = fr.ruleNames.rule;
      }
      if (fr.itemRule) {
        fld.itemRule = limits(fr.itemRule, null, `${key}[*]`);
        fld.itemRule.ruleName = fr.ruleNames.itemRule;
      }
      if (f.type === 'bytes' && [fld.rule, fld.itemRule].some((rule) => rule?.utf8 || rule?.noNul)) {
        throw locationError(f, key, 'bytes fields cannot use utf8 or noNul rules');
      }
      if (fr.const !== undefined) {
        if (f.kind === 'enum' && typeof fr.const === 'string') {
          const hit = enumByName(enumValues(f.type) ?? [], fr.const);
          if (hit.length !== 1) bad(`${key}: const ${fr.const} matches ${hit.length} values of ${f.type}`); else fld.const = hit[0].number;
        } else fld.const = resolve(fr.const, `${key}.const`);
      }
      if (fr.closedEnum) {
        if (f.kind !== 'enum') throw locationError(f, key, 'closed enum on non-enum field');
        fld.closedEnum = {
          ruleName: fr.closedEnum,
          allowed: enumValues(f.type).map(({ number }) => number).filter((number) => number !== 0),
        };
      }
      if (fld.required && (f.repeated || !(f.kind === 'message' || f.optional || f.oneof))) throw locationError(f, key, 'required on a field without presence');
      if (fld.rule?.kind) {
        const fam = f.kind === 'scalar' ? (f.type === 'string' ? 'string' : f.type === 'bytes' ? 'bytes' : 'int') : f.kind;
        if (!fld.rule.kind.split('|').includes(fam)) throw locationError(f, key, `rule ${fld.rule.ruleName} kind ${fld.rule.kind} does not fit proto type ${f.type}`);
      }
      const repeatedChecks = fld.itemRule || fld.maxItems !== null || fld.metadataTotal || fld.constraints.some((c) => c.kind === 'unique' || c.kind === 'sorted');
      if (repeatedChecks && !fld.repeated) throw locationError(f, key, 'collection rule on a non-repeated field');
      const itemFields = msgs.get(fld.typeMessage)?.fields ?? [];
      const requireItemField = (part, kind) => {
        if (!itemFields.some((item) => item.name === part && !item.repeated && (!kind || item.type === kind))) {
          throw locationError(f, key, `unknown or incompatible item key ${part}`);
        }
      };
      for (const c of fld.constraints) {
        if (c.kind === 'unique' || c.kind === 'sorted') {
          for (const part of collectionKeys(c)) requireItemField(part);
        }
      }
      if (fld.metadataTotal) {
        requireItemField(fld.metadataTotal.key, 'string');
        requireItemField(fld.metadataTotal.value, 'string');
        resolve(fld.metadataTotal.max, key);
        fld.metadataTotal = { ...fld.metadataTotal, tagSize: tagSize(fld.metadataTotal.entryTag) };
      }
      const collectionId = (c) => JSON.stringify([c.ruleName, collectionKeys(c)]);
      const sorted = new Set(fld.constraints.filter((c) => c.kind === 'sorted').map(collectionId));
      const unique = new Set(fld.constraints.filter((c) => c.kind === 'unique').map(collectionId));
      fld.constraints = fld.constraints
        .filter((c) => c.kind !== 'unique' || !sorted.has(collectionId(c)))
        .map((c) => ({ ...c, keys: collectionKeys(c), strict: c.kind === 'sorted' && unique.has(collectionId(c)) }));
      if (fld.payloadLengthByCase) for (const value of Object.values(fld.payloadLengthByCase)) {
        if (value !== 0) resolve(value.max, key);
      }
      m.fields.push(fld);
    }
    const oneofRule = mr.oneof ?? null;
    for (const on of d.oneofs) {
      const members = d.fields.filter((f) => f.oneof === on).map((f) => f.name);
      m.oneofs.push({ name: on, members, required: !!oneofRule?.required, ruleName: oneofRule?.name ?? null, contexts: [], caseWhen: oneofRule?.caseWhen ?? null,
        rawContexts: oneofRule?.contexts ?? [] });
    }
    if (oneofRule && !m.oneofs.length) bad(`${name}: oneof rule on a message without oneof`);
    ir.messages.set(name, m);
  }

  // oneof contexts: enclosingField discriminators resolve against a sibling enum field of every parent of the union type
  for (const m of ir.messages.values()) for (const o of m.oneofs) {
    const where = msgs.get(m.name);
    const invalid = (reason, f = where) => { throw locationError(f, m.name + (f === where ? '' : '.' + f.name), reason); };
    if (o.rawContexts.length && m.oneofs.length !== 1) invalid('contextual rules require a sole real oneof');
    let domainSize = 1;
    for (const c of o.rawContexts) {
      const ctx = { name: c.name, source: c.source, enumName: c.enum, caseValues: {} };
      o.contexts.push(ctx);
      if (c.source.enclosingField) {
        const parents = [...ir.messages.values()].flatMap((p) => p.fields.filter((f) => f.typeMessage === m.name).map((f) => ({ p, f })));
        if (!parents.length) invalid(`no parent holds this union with ${c.source.enclosingField}`);
        const enumTypes = new Set(parents.map(({ p }) => p.fields.find((f) => f.name === c.source.enclosingField)?.typeEnum));
        if (enumTypes.size !== 1 || enumTypes.has(null) || enumTypes.has(undefined)) invalid(`parents lack a shared enum field ${c.source.enclosingField}`);
        ctx.parents = parents.map(({ p, f }) => ({ message: p.name, field: f.name }));
        ctx.enumType = [...enumTypes][0];
      } else {
        ctx.enumType = [...desc.enums.keys()].find((k) => norm(k.slice(P.length)) === norm(c.enum));
      }
      const vals = ctx.enumType ? enumValues(ctx.enumType) : null;
      if (!vals) invalid(`cannot resolve enum for context ${c.name}`);
      const domain = vals.filter((v) => v.number !== 0);
      domainSize *= domain.length;
      ctx.values = domain.map(({ number }) => number);
      for (const [member, cond] of Object.entries(o.caseWhen ?? {})) {
        if (!(c.name in cond)) continue;
        const value = domain.find((v) => v.name === cond[c.name]);
        if (!value) invalid(`unknown context value ${c.name}=${cond[c.name]}`, where.fields.find((f) => f.name === member));
        ctx.caseValues[member] = [value.number];
      }
    }
    if (o.rawContexts.length) {
      const branches = Object.values(o.caseWhen);
      const explicit = branches.filter((condition) => Object.keys(condition).length > 0).length;
      if (branches.length === explicit && domainSize !== explicit) invalid('missing otherwise branch for uncovered context tuples');
      if (branches.length !== explicit && domainSize <= explicit) invalid('otherwise branch has no valid context tuples');
    }
  }

  function getPath(m, path) {
    let current = m;
    let field;
    for (const part of path.split('.')) {
      field = current?.fields.find((candidate) => candidate.name === part);
      if (!field || field.repeated) throw locationError(msgs.get(m.name), m.name, `invalid rule path ${path}`);
      current = ir.messages.get(field.typeMessage);
    }
    return field;
  }
  function payloadDescriptorPaths(m, body, descriptor) {
    const cases = ir.messages.get(getPath(m, body).typeMessage);
    return cases.fields.flatMap((f) => {
      const child = ir.messages.get(f.typeMessage);
      const field = child?.fields.find((part) => part.name === descriptor);
      if (!field) return [];
      if (field.typeMessage !== 'PayloadDescriptor' || field.repeated) {
        throw locationError(msgs.get(child.name), child.name, `${descriptor} must be a singular PayloadDescriptor`);
      }
      return [`${body}.${f.name}.${descriptor}`];
    });
  }
  const enumNumber = (m, field, name) => {
    const value = enumValues(field.typeEnum)?.find((entry) => entry.name === name && entry.number !== 0);
    if (!value) throw locationError(msgs.get(m.name), m.name, `unknown enum value ${name} at ${field.name}`);
    return value.number;
  };
  function compileCondition(m, condition) {
    if (!condition) return null;
    if (condition.terms) return { ...condition, terms: condition.terms.map((term) => compileCondition(m, term)) };
    if (condition.term) return { ...condition, term: compileCondition(m, condition.term) };
    if (condition.op === 'context') {
      const context = [...ir.messages.values()].flatMap((owner) => owner.oneofs.flatMap((o) => o.contexts))
        .find(({ name }) => name === condition.name);
      const value = context && enumValues(context.enumType)?.find((entry) => entry.name === condition.value.enum && entry.number !== 0);
      if (!value) throw locationError(msgs.get(m.name), m.name, `unknown context condition ${condition.name}`);
      if (m.oneofs.some((o) => o.contexts.some((cx) => cx.source.enclosingField))) {
        throw locationError(msgs.get(m.name), m.name, `context condition ${condition.name} is ambiguous beside enclosing-field contexts`);
      }
      return { ...condition, value: value.number };
    }
    const field = getPath(m, condition.path);
    if (condition.op === 'present' || condition.op === 'absent') {
      if (!(field.kind === 'message' || field.optional || field.oneof)) {
        throw locationError(msgs.get(m.name), m.name, `rule requires presence at ${condition.path}`);
      }
      return condition;
    }
    const value = condition.value;
    if (value?.$constant) resolve(value, `${m.name}.${condition.path}`);
    if (value?.enum) return { ...condition, value: enumNumber(m, field, value.enum) };
    if (value?.field) {
      const other = getPath(m, value.field);
      if (other.type !== field.type) throw locationError(msgs.get(m.name), m.name, `type mismatch at ${condition.path}`);
    }
    return condition;
  }

  for (const m of ir.messages.values()) {
    const mr = rules.messages[m.name];
    m.constraints = m.constraints.map((constraint) => {
      if (constraint.kind !== 'not-both-zero') return constraint;
      const fields = m.fields.filter((f) => f.kind === 'scalar' && !['string', 'bytes', 'bool'].includes(f.type));
      return { ...constraint, fields: fields.map(({ name }) => name) };
    });
    m.hasEnclosingContext = m.oneofs.some((o) => o.contexts.some((cx) => cx.source.enclosingField));
    for (const f of m.fields) {
      if (!f.typeMessage) continue;
      const child = ir.messages.get(f.typeMessage);
      f.childContexts = new Map(child.oneofs.flatMap((o) => o.contexts)
        .map(({ name, source }) => [name, source.enclosingField]));
    }
    const fieldChecks = m.fields.flatMap((f) => rules.fields[`${m.name}.${f.name}`]?.checks ?? []);
    m.checks = [...m.checks, ...fieldChecks].map((check) => {
      getPath(m, check.field);
      return { ...check, rule: check.ruleName, when: compileCondition(m, check.when), must: compileCondition(m, check.must) };
    });
    if (m.terminal) {
      const t = m.terminal;
      const result = getPath(m, t.result);
      const failure = getPath(m, t.failure);
      const payload = m.fields.find((f) => f.name === t.payload)?.name ?? null;
      if (!failure.optional) throw locationError(msgs.get(m.name), m.name, 'terminal failure code must support absence');
      if (!ir.terminalFailure) {
        const pairing = Object.fromEntries(Object.entries(t.pairing).map(([code, terminal]) =>
          [enumNumber(m, failure, code), enumNumber(m, result, terminal)]));
        const noCode = t.codeFree.map((terminal) => enumNumber(m, result, terminal));
        const pairedResults = new Map();
        for (const [code, terminal] of Object.entries(pairing)) {
          if (!pairedResults.has(terminal)) pairedResults.set(terminal, []);
          pairedResults.get(terminal).push(Number(code));
        }
        ir.terminalFailure = { resultEnum: result.typeEnum, failureEnum: failure.typeEnum,
          success: enumNumber(m, result, t.success), noCode, pairing, pairedResults };
      }
      const { resultEnum, failureEnum, success, noCode, pairing } = ir.terminalFailure;
      if (result.typeEnum !== resultEnum || failure.typeEnum !== failureEnum) {
        throw locationError(msgs.get(m.name), m.name, 'terminal mapping must use the same result and failure enums');
      }
      const uncovered = result.closedEnum.allowed.filter((number) =>
        !noCode.includes(number) && !Object.values(pairing).includes(number));
      if (uncovered.length || Object.keys(pairing).length !== failure.closedEnum.allowed.length) {
        throw locationError(msgs.get(m.name), m.name, 'terminal mapping must cover the declared results and failure codes');
      }
      m.terminal = { ruleName: mr.ruleNames.terminal, result: t.result, failure: t.failure, payload, success };
    }
    for (const f of m.fields) {
      for (const constraint of f.constraints) {
        if (constraint.kind !== 'contains-protocol-required-capability') continue;
        const entries = ir.messages.get(f.typeMessage)?.fields.filter((item) => item.repeated && item.type === 'string');
        if (entries?.length !== 1) {
          throw locationError(msgs.get(m.name), m.name, `${f.name} needs exactly one repeated string field`);
        }
        constraint.itemField = entries[0].name;
      }
    }
    if (mr.streamOrder) {
      if (!mr.streamCrc || !mr.streamIncomplete || !mr.streamTrailing) throw locationError(msgs.get(m.name), m.name, 'missing stream validation rule annotation');
      const branches = m.oneofs[0].members.map((member) => {
        const field = getPath(m, member);
        if (field.streamKey) for (const key of field.streamKey.keys) getPath(m, member + '.' + key);
        return { field: member, ...field.streamKey };
      });
      const { length, record, body, descriptor, rule } = mr.streamPayload;
      getPath(m, length);
      getPath(m, record);
      const cases = ir.messages.get(getPath(m, body).typeMessage);
      const descriptorPaths = payloadDescriptorPaths(m, body, descriptor);
      const attachments = cases.fields.filter((field) => field.attachment).map((field) => {
        const attachment = field.attachment;
        const type = ir.messages.get(attachment.type);
        if (!type || !field.oneof) throw locationError(msgs.get(cases.name), cases.name, 'attachment requires a oneof case and a declared payload type');
        const metaType = getPath(type, attachment.metadata).typeMessage;
        const metadataBound = rules.messages[metaType]?.encodedBytesLimit?.$bound;
        if (!metadataBound) throw locationError(msgs.get(type.name), type.name, 'attachment metadata requires an encoded bound');
        const streamCase = ir.messages.get(getPath(m, record).typeMessage);
        for (const [left, right] of attachment.matches) {
          if (getPath(streamCase, left).type !== getPath(type, right).type) {
            throw locationError(msgs.get(type.name), type.name, `attachment fence types differ for ${left} and ${right}`);
          }
        }
        return { ...attachment, path: body + '.' + field.name, record, metadataBound, metadataType: metaType };
      });
      m.stream = {
        branches, order: mr.streamOrder, unique: mr.streamUnique, orderDomain: mr.streamOrderDomain,
        crc: mr.streamCrc, incomplete: mr.streamIncomplete, trailing: mr.streamTrailing, parse: mr.oneof.name,
        size: { rule: mr.streamSize.rule, bound: mr.streamSize.max.$bound },
        header: { rule: mr.streamHeader.rule, bound: mr.streamHeader.max.$bound },
        payload: { rule, length, record, descriptorPaths, attachments },
      };
      resolve(mr.streamSize.max, m.name);
    }
  }
  for (const r of ir.runtimeRules) {
    r.tuple = r.tuple.map((value) => (value?.$bound || value?.$constant) ? resolve(value, r.name) : value);
  }
  ir.runtimeConstantRefs = [];
  for (const [name, [rule, index]] of Object.entries(runtimeConstantSlots)) {
    const row = ir.runtimeRules.findIndex((entry) => entry.name === rule);
    const value = ir.runtimeRules[row]?.tuple[index];
    if (Object.hasOwn(ir.constants, name) || !(typeof value === 'string' || Number.isSafeInteger(value))) {
      bad(`invalid runtime constant ${name}: ${rule}[${index}]`);
      continue;
    }
    ir.runtimeConstantRefs.push({ name, rule, row, index, type: typeof value });
  }

  // commands, durable
  for (const [field, c] of Object.entries(rules.commands)) {
    ir.commands.push({ field, ...c });
  }
  for (const d of rules.durable) {
    if (!msgs.has(d.message)) bad(`durable ${d.name}: unknown message ${d.message}`);
    ir.durable.push({ ...d, maxEnvelopeBytes: resolve(d.maxEnvelopeBytes, `durable ${d.name}`) });
  }
  const policyByMessage = new Map(ir.commands.map(({ message, payloadFrame }) => [message, payloadFrame]));
  // Resolve payload descriptor presence and the reported field once for every emitter.
  for (const m of ir.messages.values()) {
    const { body, descriptor } = m.payload ?? {};
    let paths = descriptor ? [descriptor] : [];
    if (body) {
      paths = payloadDescriptorPaths(m, body, 'payload_descriptor');
      if (!paths.length) bad(`${m.name}: frozen payload descriptor field missing`);
    } else if (m.payload && !m.fields.some((f) => f.name === m.payload.descriptor)) {
      bad(`${m.name}: payload descriptor field missing`);
    }
    const policy = policyByMessage.get(m.name);
    if (policy) m.frame = { policy, paths, field: descriptor ?? body ?? 'payloadBytes' };
    for (const c of m.constraints) if (c.field && !m.fields.some((f) => f.name === c.field) && !(c.kind === 'unique' || c.kind === 'sorted')) bad(`${m.name}: constraint field ${c.field}`);
  }
  const sized = new Set();
  function includeSize(m) {
    if (sized.has(m)) return;
    sized.add(m);
    for (const f of m.fields) if (f.typeMessage) includeSize(ir.messages.get(f.typeMessage));
  }
  for (const m of ir.messages.values()) if (m.encodedSizeRule) includeSize(m);
  for (const m of ir.messages.values()) for (const attachment of m.stream?.payload.attachments ?? []) {
    includeSize(ir.messages.get(attachment.metadataType));
  }
  ir.sizedMessages = [...sized];

  for (const bound of Object.keys(rules.bounds)) {
    if (!usedBounds.has(bound)) bad(`unused bound ${bound}`);
  }
  if (problems.length) throw new Error(`rules/proto cross-check failed (${problems.length}):\n  ${problems.slice(0, 40).join('\n  ')}`);
  return ir;
}

// Fields of the proto that no rule mentions at all (review aid, not an error: bools, plain counters, unconstrained enums).
export function unruledFields(ir) {
  const out = [];
  for (const m of ir.messages.values()) for (const f of m.fields) if (!f.hasRules && f.kind !== 'message' && f.name !== m.payload?.bytes) out.push(`${m.name}.${f.name}:${f.type}`);
  return out;
}

export const defaultPaths = (root) => ({ protoFile: path.join(root, 'schema', 'service-wire-v1.proto') });
