import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

export function terminalFailureFixtures(ir) {
  const { files } = JSON.parse(readFileSync(new URL('./golden-v2/cases.json', import.meta.url)));
  const rule = 'terminal-failure-integrity';
  const rows = [];
  function number(field, value) {
    if (typeof value === 'number') return value;
    const entry = ir.enums.get(field.typeEnum).values.find(({ name }) => name === value);
    assert.ok(entry, `unknown ${field.typeEnum} value ${value}`);
    return entry.number;
  }
  function collect(message, value, id, valid) {
    const m = ir.messages.get(message);
    if (!m || !value) return;
    const t = m.terminal;
    if (t && Object.hasOwn(value, t.result)) {
      const result = m.fields.find(({ name }) => name === t.result);
      const failure = m.fields.find(({ name }) => name === t.failure);
      rows.push({ id, terminal: number(result, value[t.result]),
        failure: Object.hasOwn(value, t.failure) ? number(failure, value[t.failure]) : null, valid });
    }
    for (const f of m.fields.filter(({ typeMessage, repeated }) => typeMessage && !repeated)) {
      collect(f.typeMessage, value[f.name], `${id}.${f.name}`, valid);
    }
  }
  for (const file of files) {
    for (const c of file.cases ?? []) {
      const valid = c.expect !== 'reject';
      if (!valid && c.rule !== rule) continue;
      // The predicate covers the result and failure code only. A failed result with a payload keeps a valid pair.
      if (!valid && c.field?.endsWith('.payload_descriptor')) continue;
      const before = rows.length;
      collect(c.message, c.value, `${file.out}/${c.id}`, valid);
      if (c.rule === rule) assert.equal(rows.length - before, 1, c.id);
    }
  }
  assert.ok(rows.some(({ valid }) => valid) && rows.some(({ valid }) => !valid));
  const { fields } = ir.messages.get('Reply');
  const terminalField = fields.find(({ name }) => name === 'terminal_result');
  const failureField = fields.find(({ name }) => name === 'failure_code');
  const notFound = number(terminalField, 'REQUEST_TERMINAL_RESULT_NOT_FOUND');
  const routeNotFound = number(failureField, 'FRAMEWORK_ERROR_CODE_ACTOR_ROUTE_NOT_FOUND');
  const ok = number(terminalField, 'REQUEST_TERMINAL_RESULT_OK');
  rows.push(
    { id: 'matching typed failure', terminal: notFound, failure: routeNotFound, valid: true },
    { id: 'unknown failure code', terminal: notFound, failure: -1, valid: false },
    { id: 'present unspecified failure code', terminal: ok, failure: 0, valid: false },
    { id: 'unknown terminal', terminal: -1, failure: null, valid: false },
  );
  return rows;
}
