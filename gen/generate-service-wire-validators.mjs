#!/usr/bin/env node
// Validator generator: annotated schema/service-wire-v1.proto + the rule catalog -> one IR -> per-language emitters.
//
//   node gen/generate-service-wire-validators.mjs --lang <language> [--out <file>]   write generated validator
//   node gen/generate-service-wire-validators.mjs --lang <language> --check           fail when the checked-in output is stale
//   node gen/generate-service-wire-validators.mjs --report                    IR summary + proto fields no rule mentions
//
// Register each language with its filenames and an emitter returning one source string per file.
// An emitter only translates accessors and the small rule vocabulary (see emit-typescript.mjs); it must not add rules.
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { loadIr, unruledFields, defaultPaths } from './service-wire-ir.mjs';
import { emitTypeScript } from './emit-typescript.mjs';
import { emitCpp } from './emit-cpp.mjs';
import { emitJava } from './emit-java.mjs';
import { emitCs } from './emit-cs.mjs';
import { repositoryRoot, generatedDirectory } from './paths.mjs';

function registerEmitter(lang, filenames, emit) {
  return {
    files: filenames.map((name) => path.join(generatedDirectory, 'validators', lang, name)),
    emit,
  };
}

export const emitters = {
  ts: registerEmitter('ts', ['service_wire_validator.generated.ts'], (ir) => [emitTypeScript(ir)]),
  cpp: registerEmitter('cpp', ['service_wire_validator.generated.hpp', 'service_wire_validator.generated.cpp'], emitCpp),
  java: registerEmitter('java', ['ServiceWireValidator.java', 'RelocationStreamValidator.java'], emitJava),
  cs: registerEmitter('cs', ['ServiceWireValidator.g.cs'], emitCs),
};

export function generate(lang, paths = defaultPaths(repositoryRoot)) {
  if (!Object.hasOwn(emitters, lang)) {
    throw new Error(`no emitter for "${lang}" (have: ${Object.keys(emitters).join(', ')})`);
  }
  const { emit, files } = emitters[lang];
  const ir = loadIr(paths);
  const sources = emit(ir);
  if (sources.length !== files.length) throw new Error(`${lang}: emitter output count differs from the manifest`);
  const outputs = files.map((file, i) => ({ file, text: sources[i] }));
  // Keep the single-file result used by the golden generator.
  return { ir, outputs, ...(outputs.length === 1 ? outputs[0] : {}) };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  const opt = (n) => { const i = args.indexOf(`--${n}`); return i < 0 ? null : args[i + 1]; };
  if (args.includes('--report')) {
    const ir = loadIr(defaultPaths(repositoryRoot));
    const fields = [...ir.messages.values()].reduce((n, m) => n + m.fields.length, 0);
    console.log(`messages ${ir.messages.size}, fields ${fields}, commands ${ir.commands.length}, durable ${ir.durable.length}, runtime rules ${ir.runtimeRules.length}`);
    console.log(`proto fields with no rule entry (non-message): ${unruledFields(ir).join(', ') || 'none'}`);
  } else {
    const lang = opt('lang') ?? 'ts';
    const { outputs } = generate(lang);
    const out = opt('out');
    if (out !== null && outputs.length !== 1) throw new Error('--out requires a single-file emitter');
    for (const { file, text } of outputs) {
      const target = out ?? file;
      const relative = path.relative(repositoryRoot, target);
      if (args.includes('--check')) {
        if (!fs.existsSync(target) || fs.readFileSync(target, 'utf8') !== text) {
          console.error(`stale: ${relative} (run without --check)`);
          process.exitCode = 1;
        } else {
          console.log(`up to date: ${relative}`);
        }
      } else {
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.writeFileSync(target, text);
        console.log(`wrote ${relative} (${text.trimEnd().split('\n').length} lines)`);
      }
    }
  }
}
