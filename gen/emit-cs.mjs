import { emitCsRelocation } from './emit-cs-relocation.mjs';
import { loadCommandTable } from './service-wire-command-table.mjs';
import { commandTransfers } from './service-wire-comments.mjs';

const quote = JSON.stringify;
const camel = (name) => name.replace(/_([a-z])/g, (_, c) => c.toUpperCase());
const fieldPath = (path) => quote(path.split('.').map(camel).join('.'));
const property = (name) => name.split('_').map((part) => part.replace(/(?:^|(?<=[0-9]))([a-z])/g, (_, c) => c.toUpperCase())).join('');
export const csType = (name) => 'Pb.' + name.replaceAll('.', '.Types.');
const namespace = 'Zlink.Framework.Runtime.Protocol.ServiceWire';

const numericTypes = {
  int32: 'int', sint32: 'int', sfixed32: 'int',
  int64: 'long', sint64: 'long', sfixed64: 'long',
  uint32: 'uint', fixed32: 'uint', uint64: 'ulong', fixed64: 'ulong',
};
const numericRanges = {
  int: [-(2n ** 31n), 2n ** 31n - 1n],
  long: [-(2n ** 63n), 2n ** 63n - 1n],
  uint: [0n, 2n ** 32n - 1n],
  ulong: [0n, 2n ** 64n - 1n],
};
const constantType = (value) => typeof value === 'string' ? 'string' : typeof value === 'boolean' ? 'bool'
  : ['int', 'uint', 'long', 'ulong'].find((type) => {
    const [min, max] = numericRanges[type];
    return BigInt(value) >= min && BigInt(value) <= max;
  });
const literal = (value) => typeof value === 'string' ? quote(value)
  : String(value) + ({ uint: 'U', long: 'L', ulong: 'UL' }[constantType(value)] ?? '');
const getter = (base, field, owner) => {
  const name = property(field.name);
  // protoc reserves these names for the generated type and its infrastructure.
  const reserved = ['Descriptor', 'Parser', 'Types', owner.name.split('.').at(-1)];
  return `${base}.${name}${reserved.includes(name) ? '_' : ''}`;
};
const enumNumber = (value, field) => field.kind === 'enum' ? '(int)' + value : value;

export function emitCs(ir) {
  const messages = [...ir.messages.values()];
  const contextsOf = (m) => m.oneofs.flatMap((o) => o.contexts);
  const contexts = new Set(messages.flatMap((m) => contextsOf(m).map((cx) => cx.name)));
  const fieldOf = (m, name) => {
    const field = m.fields.find((f) => f.name === name);
    if (!field) throw new Error(`${m.name}: unknown C# accessor ${name}`);
    return field;
  };
  const caseProperty = (base, name) => `${base}.${property(name)}Case`;
  function access(m, path, base = 'm') {
    let optionalBase = base;
    let field, present;
    for (const [i, name] of path.split('.').entries()) {
      field = fieldOf(m, name);
      const value = getter(base, field, m);
      const member = value.split('.').at(-1);
      const prefix = i === 0 ? optionalBase + '.' : optionalBase + '?.';
      optionalBase = prefix + member;
      if (field.kind === 'message') {
        // A generated oneof message getter returns null when its case is inactive.
        present = optionalBase + ' != null';
      } else if (field.oneof) {
        present = `${prefix}${property(field.oneof)}Case == ${csType(m.name)}.${property(field.oneof)}OneofCase.${property(field.name)}`;
      } else if (field.optional) {
        present = `${prefix}Has${member}${i === 0 ? '' : ' == true'}`;
      } else {
        present = i === 0 ? '' : prefix.slice(0, -2) + ' != null';
      }
      base = value;
      m = ir.messages.get(field.typeMessage);
    }
    return { value: base, present, field };
  }

  function predicate(m, check) {
    const { op, path, value } = check;
    if (op === 'all' || op === 'any') {
      return '(' + check.terms.map((term) => predicate(m, term)).join(op === 'all' ? ' && ' : ' || ') + ')';
    }
    if (op === 'not') return `!(${predicate(m, check.term)})`;
    const a = access(m, path);
    if (op === 'present' || op === 'absent') {
      if (!a.present) throw new Error(`${m.name}.${path}: predicate needs presence`);
      return `${op === 'absent' ? '!' : ''}(${a.present})`;
    }
    const b = value?.field ? access(m, value.field) : null;
    const lhs = enumNumber(a.value, a.field);
    const rhs = b ? enumNumber(b.value, b.field) : value?.$constant ? `CONSTANTS.${value.$constant}` : literal(value);
    if (op === 'greater') return '(' + [a.present, b?.present, `${lhs} > ${rhs}`].filter(Boolean).join(' && ') + ')';
    if (op === 'equal') {
      const equal = `${lhs} == ${rhs}`;
      if (!b && value === 0) return a.present ? `(!(${a.present}) || ${equal})` : `(${equal})`;
      const defined = [a.present, b?.present, equal].filter(Boolean).join(' && ');
      if (a.present && b?.present) return `((!(${a.present}) && !(${b.present})) || (${defined}))`;
      return `(${defined})`;
    }
    throw new Error(`unsupported predicate operator ${op}`);
  }

  function scalarChecks(rule, field, value, byteCount) {
    const bound = (key) => rule.boundRefs?.[key] ? `BOUNDS.${rule.boundRefs[key]}` : literal(rule[key]);
    const checks = [];
    if (field.type === 'string' || field.type === 'bytes') {
      const size = field.type === 'string' ? byteCount : `${value}.Length`;
      if (field.type === 'string' && rule.utf8) checks.push(`${size} < 0`);
      if (rule.minBytes > 0) checks.push(`${size} < ${bound('minBytes')}`);
      if (rule.maxBytes !== undefined) checks.push(`${size} > ${bound('maxBytes')}`);
      if (field.type === 'string' && rule.noNul) checks.push(`${value}.Contains('\\0')`);
    } else {
      const range = numericRanges[numericTypes[field.type]];
      if (!range) throw new Error(`unsupported scalar rule type ${field.type}`);
      if (rule.min === 1 && rule.max === undefined && range === numericRanges.ulong) checks.push(`${value} == 0`);
      else if (rule.min !== undefined && rule.min > range[0]) checks.push(`${value} < ${bound('min')}`);
      if (rule.max !== undefined && rule.max < range[1]) checks.push(`${value} > ${bound('max')}`);
    }
    return checks.join(' || ');
  }

  function compareKeys(parts, previous, current) {
    const comparisons = parts.map(({ field, prefix }) => {
      const a = prefix(previous), b = prefix(current);
      if (field.type === 'string') return `CompareUtf8(${a}, ${b})`;
      if (field.type === 'bytes') return `${a}.Span.SequenceCompareTo(${b}.Span)`;
      if (numericTypes[field.type] || field.kind === 'enum') {
        return `${field.kind === 'enum' ? '(' + enumNumber(a, field) + ')' : a}.CompareTo(${enumNumber(b, field)})`;
      }
      throw new Error(`unsupported C# order key type ${field.type}`);
    });
    return comparisons.map((expr, i) => i === 0
      ? `var comparison = ${expr};` : `if (comparison == 0) comparison = ${expr};`);
  }

  function emitMessage(m) {
    const type = csType(m.name);
    const lines = [];
    if (m.hasEnclosingContext) {
      lines.push(`    public static ValidationError? Validate(${type} m, ValidatorContext c = default) => Validate(m, c, c);`, '');
      lines.push(`    private static ValidationError? Validate(${type} m, ValidatorContext c, ValidatorContext local)`);
    } else {
      lines.push(`    public static ValidationError? Validate(${type} m, ValidatorContext c = default)`);
    }
    lines.push('    {');
    const w = (line) => lines.push('        ' + line);
    const failure = (rule, path) => `new ValidationError(${quote(rule)}, ${path})`;
    const check = (condition, rule, path = '""') => w(`if (${condition}) return ${failure(rule, path)};`);
    const present = (name) => access(m, name).present;
    const get = (name) => access(m, name).value;
    const num = (name) => enumNumber(get(name), fieldOf(m, name));
    const enumValue = (name, value) => ir.enums.get(fieldOf(m, name).typeEnum)
      .values.find((entry) => entry.name === value).number;

    for (const f of m.fields) {
      const a = get(f.name), path = fieldPath(f.name), exists = present(f.name);
      if (f.required && !f.oneof) check(`!(${exists})`, f.ruleNames.required, path);
      if (f.const !== undefined) check(`${num(f.name)} != ${literal(f.const)}`, f.ruleNames.const, path);
      if (f.closedEnum && f.const === undefined) {
        const allowed = f.closedEnum.allowed;
        check(`${f.optional ? exists + ' && ' : ''}${num(f.name)} is not (${allowed.join(' or ')})`, f.closedEnum.ruleName, path);
      }
      if (f.kind === 'message') {
        const overrides = [...f.childContexts].filter(([, parent]) => parent);
        w(f.repeated ? `for (var i = 0; i < ${a}.Count; i++)` : `if (${exists})`);
        w('{');
        if (overrides.length) {
          w('    var nested = c with');
          w('    {');
          for (const [name, parentField] of overrides) {
            const parent = access(m, parentField);
            const converted = `(int)${parent.value}`;
            w(`        ${property(name)} = ${parent.present ? `${parent.present} ? ${converted} : null` : converted},`);
          }
          w('    };');
        }
        const item = f.repeated ? `${a}[i]` : a;
        w(`    if (Validate(${item}, c${overrides.length ? ', nested' : ''}) is { } error)`);
        w(`        return At(error, ${path}${f.repeated ? ', i' : ''});`);
        w('}');
      } else if (f.repeated && f.itemRule) {
        const checks = scalarChecks(f.itemRule, f, 'item', 'byteCount');
        if (checks) {
          w(`for (var i = 0; i < ${a}.Count; i++)`);
          w('{');
          w(`    var item = ${a}[i];`);
          if (checks.includes('byteCount')) w('    var byteCount = Utf8Length(item);');
          w(`    if (${checks}) return At(${failure(f.itemRule.ruleName, '""')}, ${path}, i);`);
          w('}');
        }
      } else if (f.rule && f.kind === 'scalar') {
        const checks = scalarChecks(f.rule, f, a, 'byteCount');
        if (!checks) continue;
        const guard = f.optional || f.oneof ? exists : '';
        if (checks.includes('byteCount')) {
          if (guard) w(`if (${guard})`);
          w('{');
          w(`    var byteCount = Utf8Length(${a});`);
          w(`    if (${checks}) return ${failure(f.rule.ruleName, path)};`);
          w('}');
        } else {
          check(guard ? `${guard} && (${checks})` : checks, f.rule.ruleName, path);
        }
      }
    }

    for (const o of m.oneofs) {
      if (o.required) {
        check(`${caseProperty('m', o.name)} == ${csType(m.name)}.${property(o.name)}OneofCase.None`, o.ruleName ?? o.name, fieldPath(o.name));
      }
      const contextSource = m.hasEnclosingContext ? 'local' : 'c';
      for (const cx of o.contexts) {
        check(`${contextSource}.${property(cx.name)} is not (${cx.values.join(' or ')})`, o.ruleName, quote(cx.name));
      }
      if (o.contexts.length) {
        const matches = (member) => o.contexts.flatMap((cx) => {
          const values = cx.caseValues[member];
          return values?.length ? [`(${contextSource}.${property(cx.name)} is ${values.join(' or ')})`] : [];
        }).join(' && ');
        const explicit = o.members.map(matches).filter(Boolean);
        for (const member of o.members) {
          const condition = matches(member);
          const rejected = condition ? `!(${condition})` : `(${explicit.map((expr) => `(${expr})`).join(' || ')})`;
          check(`${present(member)} && ${rejected}`, o.ruleName, fieldPath(member));
        }
      }
    }

    for (const f of m.fields.filter((field) => field.payloadLengthByCase)) {
      for (const [member, limit] of Object.entries(f.payloadLengthByCase)) {
        const exceeds = limit === 0 ? '!= 0' : `> BOUNDS.${limit.max.$bound}`;
        check(`${present(member)} && ${get(f.name)} ${exceeds}`, f.ruleNames.payloadLengthByCase, fieldPath(f.name));
      }
    }
    if (m.stream) {
      const { rule, length, record, descriptorPaths } = m.stream.payload;
      const withDescriptor = descriptorPaths.map(present).join('\n                || ');
      w(`if (${present(record)} && ${get(length)} > 0
            && !(${withDescriptor}))
            return ${failure(rule, fieldPath(length))};`);
    }
    if (m.terminal) {
      const { result, failure: code, payload, success, ruleName } = m.terminal;
      check(`!ValidTerminalFailure(${num(result)}, ${present(code)} ? ${num(code)} : null)`, ruleName, fieldPath(code));
      if (payload) check(`${num(result)} != ${success} && ${present(payload)}`, ruleName, fieldPath(payload));
    }
    for (const { rule, when, must, field } of m.checks) {
      check(`${when ? predicate(m, when) + ' && ' : ''}!(${predicate(m, must)})`, rule, fieldPath(field));
    }
    if (m.frame) {
      const { policy, paths, field } = m.frame;
      const hasDescriptor = paths.map(present).join('\n                    || ') || 'false';
      const path = fieldPath(field);
      w(`if (PayloadFrameError(c, FramePolicy.${property(policy)}, ${hasDescriptor}, ${path}) is { } frameError) return frameError;`);
    } else if (m.payload?.kind === 'inline') {
      const { descriptor, bytes, name } = m.payload;
      check(`(${present(descriptor)}) != (${present(bytes)})`, name, fieldPath(bytes));
    }

    for (const { kind, ruleName, when, requires, fields } of m.constraints) {
      if (kind === 'not-both-zero') {
        check(fields.map((name) => `${get(name)} == 0`).join(' && '), ruleName);
      } else if (kind.endsWith('-shape') || kind === 'existing-has-no-application-payload') {
        const condition = when.oneofCase ? present(`${when.path}.${when.oneofCase}`)
          : `${num(when.field)} ${when.enumName ? '==' : '!='} ${enumValue(when.field, when.enumName ?? when.notEnumName)}`;
        const failed = requires.map((r) => r.present ? `!(${present(r.present)})`
          : r.absent ? present(r.absent) : `${num(r.field)} != ${enumValue(r.field, r.enumName)}`);
        check(`(${condition}) && (${failed.join(' || ')})`, ruleName);
      } else throw new Error(`${m.name}: unsupported constraint ${kind}`);
    }

    for (const f of m.fields) {
      const path = fieldPath(f.name), a = get(f.name);
      if (f.maxItems !== null) {
        const max = f.maxItems.$bound ? `BOUNDS.${f.maxItems.$bound}` : f.maxItems;
        check(`${a}.Count > ${max}`, f.ruleNames.maxItems, path);
      }
      if (f.metadataTotal) {
        const { key, value, tagSize, max } = f.metadataTotal;
        const item = ir.messages.get(f.typeMessage);
        check(`${a}.Count == 0`, f.ruleNames.metadataTotal, path);
        w('{');
        w('    long total = 0;');
        w(`    for (var i = 0; i < ${a}.Count; i++)`);
        w('    {');
        w(`        var item = ${a}[i];`);
        w(`        var keyBytes = Utf8Length(${access(item, key, 'item').value});`);
        w(`        var valueBytes = Utf8Length(${access(item, value, 'item').value});`);
        w('        var size = LengthDelimitedSize(1, keyBytes)');
        w('            + (valueBytes == 0 ? 0 : LengthDelimitedSize(1, valueBytes));');
        w(`        total += LengthDelimitedSize(${tagSize}, size);`);
        w(`        if (total > BOUNDS.${max.$bound}) return ${failure(f.ruleNames.metadataTotal, path)};`);
        w('    }');
        w('}');
      }
      for (const constraint of f.constraints) {
        const { kind, ruleName } = constraint;
        if (kind === 'contains-protocol-required-capability') {
          const list = access(m, `${f.name}.${constraint.itemField}`).value;
          check(`${present(f.name)} && !${list}.Contains(CONSTANTS.requiredCapability)`, ruleName, path);
          continue;
        }
        if (kind !== 'unique' && kind !== 'sorted') throw new Error(`${m.name}.${f.name}: unsupported constraint ${kind}`);
        if (constraint.comparison === 'canonical-authority-key-bytes') {
          throw new Error(`${m.name}.${f.name}: canonical key comparison requires a typed encoder`);
        }
        const sorted = kind === 'sorted';
        const item = ir.messages.get(f.typeMessage);
        const parts = constraint.keys.map((key) => ({ field: fieldOf(item, key), prefix: (base) => access(item, key, base).value }));
        if (!parts.length) parts.push({ field: f, prefix: (base) => base });
        w(`for (var i = 1; i < ${a}.Count; i++)`);
        w('{');
        w(`    var current = ${a}[i];`);
        if (!sorted) {
          w('    for (var j = 0; j < i; j++)');
          w('    {');
        }
        const indent = sorted ? '    ' : '        ';
        w(indent + `var previous = ${a}[${sorted ? 'i - 1' : 'j'}];`);
        for (const line of compareKeys(parts, 'previous', 'current')) w(indent + line);
        w(indent + `if (comparison ${sorted ? (constraint.strict ? '>=' : '>') : '=='} 0)`);
        w(indent + `    return At(${failure(ruleName, '""')}, ${path}, i);`);
        if (!sorted) w('    }');
        w('}');
      }
    }
    if (m.encodedSizeRule) {
      check(`KnownEncodedSize(m) > ${m.maxEncodedBytes ?? m.encodedBytesLimit}`, m.encodedSizeRule, '"encodedBytes"');
    }
    w('return null;');
    lines.push('    }');
    return lines.join('\n');
  }

  function emitSize(m) {
    const lines = [`    private static long KnownEncodedSize(${csType(m.name)} m)`, '    {', '        long total = 0;'];
    for (const f of m.fields) {
      const { value, present } = access(m, f.name);
      const tag = f.tagSize;
      const size = (expr) => {
        if (f.kind === 'message') return `LengthDelimitedSize(${tag}, KnownEncodedSize(${expr}))`;
        if (f.type === 'string') return `LengthDelimitedSize(${tag}, Utf8Length(${expr}))`;
        if (f.type === 'bytes') return `LengthDelimitedSize(${tag}, ${expr}.Length)`;
        if (/^s?fixed(32|64)$/.test(f.type)) return String(tag + Number(f.type.slice(-2)) / 8);
        if (f.type === 'bool') return String(tag + 1);
        if (f.type === 'sint32' || f.type === 'sint64') {
          const unsigned = f.type === 'sint32' ? 'uint' : 'ulong';
          return `${tag} + VarintSize(unchecked((${unsigned})((${expr} << 1) ^ (${expr} >> ${f.type.slice(-2) - 1}))))`;
        }
        if (f.kind === 'enum' || numericTypes[f.type]) return `${tag} + VarintSize(unchecked((ulong)${enumNumber(expr, f)}))`;
        throw new Error(`${m.name}.${f.name}: unsupported protobuf size for ${f.type}`);
      };
      if (f.repeated) {
        if (f.kind !== 'message' && !['string', 'bytes'].includes(f.type)) {
          throw new Error(`${m.name}.${f.name}: packed size requires a descriptor packing policy`);
        }
        lines.push(`        for (var i = 0; i < ${value}.Count; i++) total += ${size(value + '[i]')};`);
      } else {
        const guard = present || (['string', 'bytes'].includes(f.type) ? `${value}.Length != 0`
          : f.type === 'bool' ? value : `${enumNumber(value, f)} != 0`);
        lines.push(`        if (${guard}) total += ${size(value)};`);
      }
    }
    return [...lines, '        return total;', '    }'].join('\n');
  }

  const stream = messages.find((m) => m.stream);
  const relocation = stream ? emitCsRelocation(ir, stream, { access, csType, property, compareKeys, numericTypes }) : '';
  const runtimeConstantMembers = ir.runtimeConstantRefs.map(({ name, row, index, type }) => {
    const value = `RUNTIME_RULES[${row}].Tuple[${index}]`;
    return type === 'string'
      ? `        public static readonly string ${property(name)} = ${value}.Text!;`
      : `        public static readonly long ${property(name)} = ${value}.Number!.Value;`;
  });
  const constants = (name, values, members = []) => `    public static class ${name}
    {
${Object.entries(values).map(([key, value]) => `        public const ${constantType(value)} ${key} = ${literal(value)};`).concat(members).join('\n')}
    }`;
  const runtimeRows = ir.runtimeRules.map(({ name, tuple }) =>
    `        new(${quote(name)}, Array.AsReadOnly<RuntimeRuleValue>([${tuple.map((value) => `new(${literal(value)})`).join(', ')}])),`);
  const commandRows = loadCommandTable(ir).map(({ id, field, message, layer, payloadFrame, transfer }) =>
    `        new(${id}, ${quote(field)}, ${quote(message)}, ${quote(layer)}, ${quote(payloadFrame)}, CommandTransfer.${property(transfer)}),`);
  const durableRows = ir.durable.map((d) =>
    `        public static readonly DurableFormat ${d.message} = new(${quote(d.name)}, ${quote(d.ruleName)}, 0x${d.magic}U, ${d.formatVersion}, ${d.flags}, ${d.maxEnvelopeBytes});`);

  return [`// <auto-generated> by gen/generate-service-wire-validators.mjs from annotated schema/service-wire-v1.proto and the rule catalog. Do not edit.
#nullable enable

using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using Google.Protobuf;
using Pb = global::Zlink.Framework.Runtime.Protocol.ServiceWireV1;

namespace ${namespace};

internal readonly record struct ValidationError(string Rule, string Field);

internal readonly record struct ValidatorContext
{
    public long FrameCount { get; init; }
    public long? PayloadBytes { get; init; }
    public long? MaxPayloadBytes { get; init; }
${[...contexts].map((name) => `    public int? ${property(name)} { get; init; }`).join('\n')}
}

internal readonly record struct DurableFormat(string Name, string Rule, uint Magic, byte FormatVersion, ushort Flags, int MaxEnvelopeBytes);

internal readonly record struct RuntimeRuleValue(long? Number, string? Text)
{
    public RuntimeRuleValue(long value) : this(value, null) {}
    public RuntimeRuleValue(string value) : this(null, value) {}
}

internal readonly record struct RuntimeRule(string Name, IReadOnlyList<RuntimeRuleValue> Tuple);

internal static class ServiceWireValidator
{
${constants('CONSTANTS', ir.constants, runtimeConstantMembers)}

${constants('BOUNDS', ir.bounds)}

    public enum CommandTransfer { ${commandTransfers.map(property).join(', ')} }
    public readonly record struct CommandInfo(byte Id, string Field, string Message, string Layer, string PayloadFrame, CommandTransfer Transfer);

    public static readonly IReadOnlyList<CommandInfo> Commands = Array.AsReadOnly<CommandInfo>(
    [
${commandRows.join('\n')}
    ]);

    private static readonly RuntimeRule[] RuntimeRules =
    [
${runtimeRows.join('\n')}
    ];

    public static ReadOnlySpan<RuntimeRule> RUNTIME_RULES => RuntimeRules;

    internal static class DURABLE
    {
${durableRows.join('\n')}
    }

    public const int DURABLE_OVERHEAD = ${ir.durableEnvelopeOverhead};

    private static ValidationError At(ValidationError error, string prefix, int index = -1)
    {
        if (index >= 0) prefix = string.Create(CultureInfo.InvariantCulture, $"{prefix}[{index}]");
        return error with
        {
            Field = error.Field.Length == 0 ? prefix
                : error.Field[0] == '[' ? prefix + error.Field : prefix + "." + error.Field,
        };
    }

    // Return -1 for an unpaired surrogate in a directly constructed protobuf message.
    private static long Utf8Length(string text)
    {
        long length = 0;
        var remaining = text.AsSpan();
        while (!remaining.IsEmpty)
        {
            if (Rune.DecodeFromUtf16(remaining, out var rune, out var consumed) != OperationStatus.Done) return -1;
            length += rune.Utf8SequenceLength;
            remaining = remaining[consumed..];
        }
        return length;
    }

    private static int CompareUtf8(string left, string right)
    {
        // UTF-8 byte ordering is Unicode scalar ordering.
        var a = left.AsSpan().EnumerateRunes();
        var b = right.AsSpan().EnumerateRunes();
        while (a.MoveNext())
        {
            if (!b.MoveNext()) return 1;
            var comparison = a.Current.Value.CompareTo(b.Current.Value);
            if (comparison != 0) return comparison;
        }
        return b.MoveNext() ? -1 : 0;
    }

    private static int VarintSize(ulong value)
    {
        var size = 1;
        for (; value >= 128; value >>= 7) size++;
        return size;
    }

    private static long LengthDelimitedSize(int tagSize, long length) =>
        tagSize + VarintSize((ulong)length) + length;

    // Size only known protobuf fields. CalculateSize also includes retained unknown fields.
${ir.sizedMessages.map(emitSize).join('\n\n')}

    private enum FramePolicy { Forbidden, Optional, Required }

    private static ValidationError? PayloadFrameError(ValidatorContext c, FramePolicy policy, bool hasDescriptor, string field)
    {
        if ((c.FrameCount != 1 && c.FrameCount != 2)
            || (c.FrameCount == 2 && policy == FramePolicy.Forbidden)
            || (c.FrameCount == 1 && policy == FramePolicy.Required)
            || ((c.FrameCount == 2) != hasDescriptor))
            return new ValidationError(${quote(ir.frameRule)}, field);
        if (c.FrameCount == 2 && (c.PayloadBytes is null or < 0 || c.PayloadBytes > BOUNDS.${ir.framePayloadLimit}
            || (c.MaxPayloadBytes is long max && (max < 0 || max > BOUNDS.maxSafeContextInteger || c.PayloadBytes > max))))
            return new ValidationError(${quote(ir.frameSizeRule)}, "payloadBytes");
        return null;
    }

    private static readonly uint[] CrcTable = CreateCrcTable();

    private static uint[] CreateCrcTable()
    {
        var table = new uint[256];
        for (uint i = 0; i < table.Length; i++)
        {
            var crc = i;
            for (var bit = 0; bit < 8; bit++) crc = (crc >> 1) ^ ((crc & 1) != 0 ? 0x82f63b78U : 0);
            table[i] = crc;
        }
        return table;
    }

    private static uint UpdateCrc32C(uint crc, ReadOnlySpan<byte> bytes)
    {
        foreach (var value in bytes) crc = CrcTable[(crc ^ value) & 0xff] ^ (crc >> 8);
        return crc;
    }

    public static uint Crc32C(ReadOnlySpan<byte> bytes) => ~UpdateCrc32C(uint.MaxValue, bytes);

    // The returned body borrows the input envelope.
    public static ValidationError? OpenDurable(DurableFormat format, ReadOnlySpan<byte> bytes, out ReadOnlySpan<byte> body)
    {
        body = default;
        if (bytes.Length < DURABLE_OVERHEAD || bytes.Length > format.MaxEnvelopeBytes) return new(format.Rule, "length");
        if (BinaryPrimitives.ReadUInt32BigEndian(bytes) != format.Magic) return new(format.Rule, "magic");
        if (bytes[4] != format.FormatVersion) return new(format.Rule, "formatVersion");
        if (BinaryPrimitives.ReadUInt16BigEndian(bytes[5..]) != format.Flags) return new(format.Rule, "flags");
        if (BinaryPrimitives.ReadUInt32BigEndian(bytes[7..]) != bytes.Length - DURABLE_OVERHEAD) return new(format.Rule, "bodyLength");
        if (BinaryPrimitives.ReadUInt32BigEndian(bytes[^4..]) != Crc32C(bytes[..^4])) return new(format.Rule, "crc32c");
        body = bytes[11..^4];
        return null;
    }

    // The caller supplies output storage. The body may overlap the destination.
    public static ValidationError? SealDurable(DurableFormat format, ReadOnlySpan<byte> body, Span<byte> output, out int written)
    {
        written = 0;
        if (format.MaxEnvelopeBytes < DURABLE_OVERHEAD || body.Length > format.MaxEnvelopeBytes - DURABLE_OVERHEAD
            || output.Length < DURABLE_OVERHEAD + body.Length) return new(format.Rule, "length");
        written = DURABLE_OVERHEAD + body.Length;
        output = output[..written];
        body.CopyTo(output[11..]);
        BinaryPrimitives.WriteUInt32BigEndian(output, format.Magic);
        output[4] = format.FormatVersion;
        BinaryPrimitives.WriteUInt16BigEndian(output[5..], format.Flags);
        BinaryPrimitives.WriteUInt32BigEndian(output[7..], (uint)body.Length);
        BinaryPrimitives.WriteUInt32BigEndian(output[^4..], Crc32C(output[..^4]));
        return null;
    }

${ir.terminalFailure ? `    // Pass null when the protobuf failure code is absent.
    public static bool ValidTerminalFailure(int terminal, int? failure) => terminal switch
    {
        ${ir.terminalFailure.noCode.join(' or ')} => failure is null,
${[...ir.terminalFailure.pairedResults].map(([terminal, codes]) =>
    `        ${terminal} => failure is ${codes.join(' or ')},`).join('\n')}
        _ => false,
    };
` : ''}
${messages.map(emitMessage).join('\n\n')}
${relocation}
}
`];
}
