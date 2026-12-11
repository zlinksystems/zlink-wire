#!/usr/bin/env node
// Validator generator: annotated schema/service-wire-v1.proto + the rule catalog -> one IR -> per-language emitters.
//
//   node gen/generate-service-wire-validators.mjs --lang ts [--out <file>]   write generated validator
//   node gen/generate-service-wire-validators.mjs --lang ts --check           fail when the checked-in output is stale
//   node gen/generate-service-wire-validators.mjs --report                    IR summary + proto fields no rule mentions
//
// Extension points for other languages: add an entry to `emitters` (emit(ir, options) -> string, default output file).
// An emitter only translates accessors and the small rule vocabulary (see emit-typescript.mjs); it must not add rules.
import fs from 'node:fs';
import path from 'node:path';
import { loadIr, unruledFields, defaultPaths } from './service-wire-ir.mjs';
import { emitTypeScript } from './emit-typescript.mjs';
import { repositoryRoot, generatedDirectory } from './paths.mjs';

export const emitters = {
  ts: { emit: emitTypeScript, file: path.join(generatedDirectory, 'validators', 'ts', 'service_wire_validator.generated.ts') },
};

export function generate(lang) {
  const e = emitters[lang];
  if (!e) throw new Error(`no emitter for "${lang}" (have: ${Object.keys(emitters).join(', ')})`);
  const ir = loadIr(defaultPaths(repositoryRoot));
  return { ir, text: e.emit(ir), file: e.file };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  const opt = (n) => { const i = args.indexOf(`--${n}`); return i < 0 ? null : args[i + 1]; };
  if (args.includes('--report')) {
    const ir = loadIr(defaultPaths(repositoryRoot));
    const fields = [...ir.messages.values()].reduce((n, m) => n + m.fields.length, 0);
    console.log(`messages ${ir.messages.size}, fields ${fields}, commands ${ir.commands.length}, durable ${ir.durable.length}, runtime rules ${ir.runtimeRules.length}`);
    console.log(`unresolved field sources (${ir.unresolvedSources.length}): ${ir.unresolvedSources.join(', ') || 'none'}`);
    console.log(`proto fields with no rule entry (non-message): ${unruledFields(ir).join(', ') || 'none'}`);
  } else {
    const lang = opt('lang') ?? 'ts';
    const { text, file } = generate(lang);
    const target = opt('out') ?? file;
    if (args.includes('--check')) {
      if (!fs.existsSync(target) || fs.readFileSync(target, 'utf8') !== text) { console.error(`stale: ${path.relative(repositoryRoot, target)} (run without --check)`); process.exit(1); }
      console.log(`up to date: ${path.relative(repositoryRoot, target)}`);
    } else {
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, text);
      console.log(`wrote ${path.relative(repositoryRoot, target)} (${text.split('\n').length} lines)`);
    }
  }
}
