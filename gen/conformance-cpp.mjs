#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadIr, defaultPaths } from './service-wire-ir.mjs';
import { repositoryRoot } from './paths.mjs';
import { checkConformance, golden, writeTerminalFailureFixtures } from './conformance-common.mjs';

const buildDir = mkdtempSync(path.join(os.tmpdir(), 'zlink-wire-cpp-'));
const cxx = process.env.CXX || 'g++';
const protoc = process.env.PROTOC || 'protoc';
const schema = path.join(repositoryRoot, 'schema');
const generated = path.join(repositoryRoot, 'generated/validators/cpp');
const protobufFlags = (option) => execFileSync('pkg-config', [option, 'protobuf'], { encoding: 'utf8' })
  .trim().split(/\s+/).filter(Boolean);
const build = (label, program, args) => {
  const start = performance.now();
  execFileSync(program, args, { stdio: 'inherit' });
  console.log(`${label}: ${((performance.now() - start) / 1000).toFixed(2)} s`);
};

try {
  const ir = loadIr(defaultPaths(repositoryRoot));
  // This table only maps fixture names to typed test entry points. Validator dispatch stays static.
  const durable = new Set(ir.durable.map(({ message }) => message));
  const rows = [...ir.messages.keys()].map((name) => {
    const type = 'wire::pb::' + name.replaceAll('.', '::');
    const format = durable.has(name) ? `&wire::DURABLE::${name}` : 'nullptr';
    return `    {"${name}", {check_message<${type}>, ${format}}},`;
  });
  writeFileSync(path.join(buildDir, 'conformance_messages.inc'), rows.join('\n') + '\n');

  const protos = ['service-wire-v1', 'channel-header-v1'];
  build('protoc', protoc, ['-I', schema, '--cpp_out=' + buildDir, ...protos.map((p) => path.join(schema, p + '.proto'))]);
  const flags = ['-std=c++20', '-O2', '-I', buildDir, ...protobufFlags('--cflags')];
  const validator = path.join(buildDir, 'validator.o');
  build('validator compile', cxx, [...flags, '-Wall', '-Wextra', '-Werror', '-c',
    path.join(generated, 'service_wire_validator.generated.cpp'), '-o', validator]);
  const executable = path.join(buildDir, 'conformance');
  build('protobuf messages and conformance compile/link', cxx, [...flags, '-I', generated,
    ...protos.map((p) => path.join(buildDir, p + '.pb.cc')), validator,
    path.join(repositoryRoot, 'gen/conformance-cpp.cpp'), ...protobufFlags('--libs'), '-pthread', '-o', executable]);
  const output = execFileSync(executable, [golden, writeTerminalFailureFixtures(buildDir, ir)],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] });
  checkConformance('C++', output, 'cpp');
} finally {
  rmSync(buildDir, { recursive: true, force: true });
}
