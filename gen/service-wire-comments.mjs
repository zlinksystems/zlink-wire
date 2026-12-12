import { readFileSync } from 'node:fs';
import { repositoryRoot } from './paths.mjs';
import { bounds, constants, durableProtocol, fieldRules, limitsByName, messageRules, runtimeRules } from './service-wire-rule-catalog.mjs';

const namePattern = '[A-Za-z][A-Za-z0-9-]*';
const namesPattern = `(?:-|${namePattern}(?:, ${namePattern})*)`;
const annotationEdge = /(?:^\s*(?:rules|frame|layer|transfer|case|runtime):| — .*; rules:)/m;
export const commandTransfers = Object.freeze(['request', 'send', 'reply', 'operationKind']);
const fieldPattern = new RegExp(`^([a-z ]+)(?: — ([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+):([1-9][0-9]*))?; rules: (${namesPattern})$`);
const messagePattern = new RegExp(`^rules: (${namesPattern})$`);
const runtimePattern = new RegExp(`^runtime: (${namesPattern})$`);
const casePart = /^([a-z][A-Za-z0-9]*)=([A-Z][A-Z0-9_]*)$/;
const kinds = new Map([
  ...['counter', 'count', 'length', 'ordinal', 'timestamp', 'small value']
    .map((kind) => [kind, /^(uint32|uint64)$/]),
  ...['random token', 'random prefix', 'random identity', 'hash']
    .map((kind) => [kind, /^(fixed32|fixed64)$/]),
  ['signed value', /^sint(32|64)$/], ['boolean', /^bool$/], ['text', /^string$/], ['bytes', /^bytes$/],
  ['enum', /^enum$/], ['message', /^message$/],
]);

const fixture = readFileSync(new URL('./fixtures/service-wire-command-table.txt', import.meta.url), 'utf8');
const [reservedRow, ...commandRows] = fixture.split('\n').filter((line) => line && !line.startsWith('#'));
const reservedIds = reservedRow.slice('reserved '.length).split(',').flatMap((part) => {
  const [first, last = first] = part.split('..').map(Number);
  return Array.from({ length: last - first + 1 }, (_, i) => first + i);
});
const expectedCommands = new Map(commandRows.map((row) => {
  const [id, name, layer, frame, metadata, transfer] = row.split(' ');
  return [Number(id), { name, layer, frame: frame === 'none' ? 'forbidden' : frame, metadata: metadata === 'allowed', transfer }];
}));

const camel = (value) => value.replace(/_([a-z])/g, (_, c) => c.toUpperCase());
const lines = (text) => text.split('\n').map((line) => line.trim());
function readNames(value) {
  return value === '-' ? [] : value.split(', ');
}

export function locationError(node, name, reason) {
  return new Error(`schema/service-wire-v1.proto:${(node?.location?.span[0] ?? 0) + 1}: ${name}: ${reason}`);
}

function mergeRules(names, table, bad, selectRuntime, kind) {
  const result = {};
  const seen = new Set();
  for (const name of names) {
    if (seen.has(name)) bad(`duplicate rule ${name}`);
    seen.add(name);
    if (!Object.hasOwn(table, name)) {
      if (selectRuntime && Object.hasOwn(runtimeRules, name)) {
        selectRuntime(name);
        continue;
      }
      bad(`unknown rule ${name}`);
    }
    const { ruleByKind, ...config } = table[name];
    if (ruleByKind) {
      const rule = ruleByKind.get(kind);
      if (!rule) bad(`rule ${name} kind ${limitsByName[config.rule].kind} does not fit annotation kind "${kind}"`);
      config.rule = rule;
    }
    for (const [key, value] of Object.entries(config)) {
      if (key === 'checks' || key === 'structure' || key === 'constraints') {
        result[key] = [...(result[key] ?? []), ...value.map((entry) => ({ ...entry, ruleName: name }))];
      }
      else {
        if (Object.hasOwn(result, key)) bad(`conflicting rules set ${key}`);
        result[key] = value;
        (result.ruleNames ??= {})[key] = name;
      }
    }
  }
  return result;
}

function sourceCitationChecker() {
  return (file, line, bad) => {
    if (file.split('/').some((part) => part === '..' || part === '.' || part === '')) bad('invalid source path');
    if (!/^framework\/languages\/(cpp|dotnet|java|node)\//.test(file)
        || !/\.(?:cpp|hpp|h|cs|java|ts|js)$/.test(file)) {
      bad(`source citation is not a framework code file: ${file}`);
    }
    if (!Number.isSafeInteger(line) || line < 1) bad(`invalid source line: ${line}`);
  };
}

function annotations(node, subject, kind, visited, checkCitation) {
  const bad = (reason) => { throw locationError(node, subject, reason); };
  const location = node.location;
  visited.add(location);
  if (location?.detached.some((line) => annotationEdge.test(line))
    || annotationEdge.test(location?.trailing ?? '')) bad('detached or trailing annotation');
  const result = {};
  const set = (key, value) => {
    if (Object.hasOwn(result, key)) bad(`duplicate ${key} annotation`);
    result[key] = value;
  };
  const leading = location?.leading ?? '';
  for (const line of lines(leading)) {
    const rules = (kind === 'field' ? fieldPattern : messagePattern).exec(line);
    if (rules) {
      if (kind === 'field') {
        const expected = node.kind === 'scalar' ? node.type : node.kind;
        const integer = node.kind === 'scalar' && /^(u?int(32|64)|sint(32|64)|fixed(32|64)|sfixed(32|64))$/.test(node.type);
        if (integer && !rules[2]) bad('integer field annotation requires a production citation');
        if (!integer && rules[2]) bad('non-integer field annotation must not cite a production source');
        if (rules[2]) checkCitation(rules[2], Number(rules[3]), bad);
        const matches = rules[1] === 'oneof case' ? Boolean(node.oneof)
          : rules[1] === 'vector' ? node.repeated
          : !node.oneof && !node.repeated && kinds.get(rules[1])?.test(expected);
        if (!matches) bad(`annotation kind "${rules[1]}" does not fit ${node.type}`);
        result.kind = rules[1];
      }
      set('rules', readNames(rules.at(-1)));
      continue;
    }
    const frame = /^frame: (forbidden|optional|required)$/.exec(line);
    const layer = /^layer: (application|infrastructure)$/.exec(line);
    const transfer = /^transfer: (\S+)$/.exec(line);
    const runtime = runtimePattern.exec(line);
    const condition = /^case: (.+)$/.exec(line);
    if (kind === 'message' && frame) set('frame', frame[1]);
    else if (kind === 'message' && layer) set('layer', layer[1]);
    else if (kind === 'message' && line.startsWith('transfer:')) {
      if (!transfer || !commandTransfers.includes(transfer[1])) bad('invalid transfer annotation');
      set('transfer', transfer[1]);
    } else if (kind === 'message' && runtime) (result.runtime ??= []).push(...readNames(runtime[1]));
    else if (kind === 'field' && condition && node.oneof) {
      const terms = condition[1] === 'otherwise' ? [] : condition[1].split(', ').map((part) => {
        const matched = casePart.exec(part);
        if (!matched) bad(`invalid case condition ${part}`);
        return matched.slice(1);
      });
      if (new Set(terms.map(([name]) => name)).size !== terms.length) bad('duplicate case context');
      set('case', Object.fromEntries(terms));
    } else if (annotationEdge.test(line)) bad('invalid or misplaced annotation');
  }
  if (kind === 'field') {
    const comments = [leading, location?.trailing ?? '', ...(location?.detached ?? [])].join('\n');
    if ((comments.match(/[A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+:[1-9][0-9]*/g) ?? []).length > 1) {
      bad('field annotation contains multiple source citations');
    }
  }
  if (kind === 'field' && !result.rules) bad('missing field annotation');
  return result;
}

export function readServiceWireAnnotations(desc) {
  const checkCitation = sourceCitationChecker();
  const prefix = desc.package + '.';
  const short = (name) => name.slice(prefix.length);
  const result = { bounds, constants, rules: limitsByName, fields: {}, messages: {}, commands: {}, durable: [], runtime_rules: [] };
  const visited = new Set();
  const messageAnnotations = new Map();
  const selectedRuntime = new Map();
  const selectRuntime = (rule, node, subject, message) => {
    if (!Object.hasOwn(runtimeRules, rule)) throw locationError(node, subject, `unknown runtime rule ${rule}`);
    if (selectedRuntime.has(rule)) throw locationError(node, subject, `duplicate runtime rule ${rule}`);
    selectedRuntime.set(rule, message);
  };
  for (const m of desc.messages.values()) {
    const name = short(m.fullName);
    const annotation = annotations(m, name, 'message', visited);
    messageAnnotations.set(name, annotation);
    for (const rule of annotation.runtime ?? []) {
      selectRuntime(rule, m, name, name);
    }
    const combined = mergeRules(annotation.rules ?? [], messageRules, (why) => { throw locationError(m, name, why); });
    const { durable, ...rules } = combined;
    if (durable) result.durable.push({ ...durableProtocol, ...durable, ruleName: combined.ruleNames.durable, message: name });
    result.messages[name] = rules;
    const contexts = rules.oneof?.contexts ?? [];
    const caseWhen = {};
    let otherwise = false;
    for (const f of m.fields) {
      const subject = `${name}.${f.name}`;
      const a = annotations(f, subject, 'field', visited, checkCitation);
      if (a.rules.length) {
        result.fields[subject] = mergeRules(
          a.rules, fieldRules, (why) => { throw locationError(f, subject, why); },
          (rule) => selectRuntime(rule, f, subject, null), a.kind,
        );
      }
      if (contexts.length && f.oneof) {
        if (!a.case) throw locationError(f, subject, 'missing case annotation');
        if (Object.keys(a.case).length === 0) {
          if (otherwise) throw locationError(f, subject, 'duplicate otherwise branch');
          otherwise = true;
        } else if (Object.keys(a.case).length !== contexts.length || contexts.some((c) => !Object.hasOwn(a.case, c.name))) {
          throw locationError(f, subject, 'case does not declare each context');
        }
        caseWhen[f.name] = a.case;
      } else if (a.case) throw locationError(f, subject, 'case annotation without a contextual oneof');
    }
    if (contexts.length) {
      const tuples = Object.values(caseWhen).map((branch) => JSON.stringify(contexts.map(({ name }) => branch[name])));
      if (new Set(tuples).size !== tuples.length) throw locationError(m, name, 'duplicate case discriminator tuple');
      rules.oneof = { ...rules.oneof, caseWhen };
    }
  }

  const service = desc.messages.get(prefix + 'ServiceRecord');
  if (service?.oneofs.length !== 1 || service.oneofs[0] !== 'command') {
    throw locationError(service, 'ServiceRecord', 'commands must belong to the sole real oneof named command');
  }
  const actualReserved = service.reserved.flatMap(([start, end]) => {
    if (start < 1 || end > 256 || start >= end) throw locationError(service, 'ServiceRecord', 'reserved command IDs outside 1..255');
    return Array.from({ length: end - start }, (_, i) => start + i);
  }).sort((a, b) => a - b);
  if (JSON.stringify(actualReserved) !== JSON.stringify(reservedIds)) {
    throw locationError(service, 'ServiceRecord', 'reserved IDs differ from 06 §3');
  }
  const covered = new Set(actualReserved);
  for (const f of service.fields) {
    const message = short(f.type);
    const command = expectedCommands.get(f.number);
    const a = messageAnnotations.get(message);
    const name = camel(f.name);
    const subject = `ServiceRecord.${f.name}`;
    if (f.oneof !== 'command' || covered.has(f.number) || !command || command.name !== name || !a
        || message !== name[0].toUpperCase() + name.slice(1)) {
      throw locationError(f, subject, 'command identity or oneof differs from 06 §3');
    }
    const body = desc.messages.get(f.type);
    if (!a.transfer) throw locationError(body, message, 'missing transfer annotation');
    if (a.transfer !== command.transfer) throw locationError(body, message, 'command transfer differs from 06 §3');
    const descriptor = body.fields.find((field) => field.name === 'payload_descriptor');
    const nestedFrame = result.messages[message].frameDescriptorBody;
    const metadata = body.fields.find((field) => field.name === 'metadata');
    if (a.frame !== command.frame || a.layer !== command.layer || Boolean(metadata) !== command.metadata
        || Boolean(descriptor || nestedFrame) !== (a.frame !== 'forbidden')
        || (descriptor && (nestedFrame || descriptor.type !== prefix + 'PayloadDescriptor'))
        || (metadata && metadata.type !== prefix + 'MetadataFrame')) {
      throw locationError(body, message, 'command layer, frame policy, or metadata differs from 06 §3');
    }
    covered.add(f.number);
    result.commands[f.name] = { id: f.number, message, name, layer: a.layer, payloadFrame: a.frame, transfer: a.transfer };
    if (descriptor || nestedFrame) {
      result.messages[message].payload = { descriptor: descriptor?.name, body: nestedFrame, frame: a.frame, kind: 'frame', name: 'payload-descriptor-frame' };
    }
  }
  if (covered.size !== 255) throw locationError(service, 'ServiceRecord', 'command table has missing IDs');
  const commandMessages = new Set(Object.values(result.commands).map((command) => command.message));
  for (const [name, a] of messageAnnotations) {
    if ((a.frame || a.layer || a.transfer) && !commandMessages.has(name)) {
      throw locationError(desc.messages.get(prefix + name), name, 'command annotation on a non-command message');
    }
  }
  for (const location of desc.locations.values()) {
    if (!visited.has(location) && [location.leading, location.trailing, ...location.detached].some((s) => annotationEdge.test(s))) {
      throw locationError({ location }, 'annotation', 'annotation must lead a field or message');
    }
  }
  const byMessage = new Map(Object.entries(result.commands).map(([field, command]) => [command.message, { field, ...command }]));
  for (const [name, rule] of Object.entries(runtimeRules)) {
    const message = selectedRuntime.get(name);
    if (!selectedRuntime.has(name) || !/^[\w./-]+\.en\.md#[a-z0-9]+(?:-+[a-z0-9]+)*$/.test(rule.owner)) {
      throw locationError(service, 'ServiceRecord', `runtime rule ${name} has no annotation or owner`);
    }
    const command = byMessage.get(message);
    const context = command ? [command.id, command.name] : message ? [message] : [];
    const tuple = [...context, ...rule.tuple];
    result.runtime_rules.push({ name, owner: rule.owner, tuple });
  }
  return result;
}
