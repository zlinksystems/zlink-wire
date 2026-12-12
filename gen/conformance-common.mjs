import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { repositoryRoot } from './paths.mjs';
import { terminalFailureFixtures } from './terminal-failure-fixtures.mjs';

export const golden = path.join(repositoryRoot, 'golden');

export function writeTerminalFailureFixtures(buildDir, ir) {
  const fixtureFile = path.join(buildDir, 'terminal-failure.json');
  writeFileSync(fixtureFile, JSON.stringify(terminalFailureFixtures(ir)));
  return fixtureFile;
}

// Runtime checksum vectors can name a rule but have no protobuf, durable or stream input.
const validatorFixture = (row) => 'framesHex' in row || 'streamHex' in row || ('message' in row && 'hex' in row);

function goldenCounts() {
  let canonical = 0, named = 0, parse = 0;
  for (const file of readdirSync(golden).filter((name) => name.endsWith('-v2.json'))) {
    const fixtures = JSON.parse(readFileSync(path.join(golden, file), 'utf8'));
    canonical += (fixtures.canonical ?? []).filter(validatorFixture).length;
    for (const row of (fixtures.reject ?? []).filter(validatorFixture)) {
      if (row.layer === 'parse') parse++;
      else if (row.rule) named++;
    }
  }
  const counts = [canonical, named, parse];
  assert.ok(counts.every((count) => count > 0), 'empty golden conformance category');
  return counts;
}

function rejectRows(output, expected) {
  const rows = output.split(/\r?\n/).filter((line) => line.startsWith('rule ')).map((line) => JSON.parse(line.slice(5)));
  for (const row of rows) {
    assert.ok(Array.isArray(row) && row.length === 3 && row.every((part) => typeof part === 'string'),
      'expected [fixture ID, rule, field]');
  }
  assert.equal(rows.length, expected, 'reject count differs from golden');
  assert.equal(new Set(rows.map(([id]) => id)).size, rows.length, 'duplicate reject fixture ID');
  return rows.sort(([a], [b]) => a.localeCompare(b));
}

export function checkConformance(language, output, recordName) {
  process.stdout.write(output);
  const expected = goldenCounts();
  const countRows = output.split(/\r?\n/).filter((line) => line.startsWith('counts '));
  assert.equal(countRows.length, 1, 'expected one conformance count record');
  assert.deepEqual(countRows[0].slice(7).split(' ').map(Number), expected, 'conformance counts differ from golden');
  const actual = rejectRows(output, expected[1]);
  const ts = execFileSync(process.execPath,
    [path.join(repositoryRoot, 'gen/golden-v2/generate.mjs'), '--check', '--print-validator-rejects'],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'], maxBuffer: 32 * 1024 * 1024 });
  const reference = rejectRows(ts, expected[1]);
  for (const row of reference) console.log('ts rule ' + JSON.stringify(row));
  const directory = process.env.CONFORMANCE_RECORD_DIR;
  if (directory) {
    for (const [name, rows] of [[recordName, actual], ['ts', reference]]) {
      writeFileSync(path.join(directory, name + '-rule-fields.jsonl'), rows.map((row) => JSON.stringify(row)).join('\n') + '\n');
    }
  }
  assert.deepEqual(actual, reference, `${language} and TS validator fixture IDs, rules or fields differ`);
  console.log(`${language}/TS parity: ${expected[1]} independently recorded fixture IDs, rules and fields matched`);
}
