#!/usr/bin/env node
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { repositoryRoot } from './paths.mjs';
import { loadIr, defaultPaths } from './service-wire-ir.mjs';

const buildDir = mkdtempSync(path.join(os.tmpdir(), 'zlink-wire-java-'));
const gen = path.join(repositoryRoot, 'gen');
const schema = path.join(repositoryRoot, 'schema');
const golden = path.join(repositoryRoot, 'golden');
const generated = path.join(repositoryRoot, 'generated/validators/java');
const hostJdk = '/usr/lib/jvm/temurin-25-jdk-amd64';
const javaHome = process.env.JAVA_HOME || (existsSync(hostJdk) ? hostJdk : null);
const jdkTool = (name) => javaHome ? path.join(javaHome, 'bin', name) : name;

function build(label, program, args, capture = false) {
  const start = performance.now();
  let output;
  try {
    output = execFileSync(program, args, { encoding: 'utf8', stdio: ['ignore', capture ? 'pipe' : 'inherit', 'inherit'] });
  } catch (error) {
    if (error.stdout) process.stdout.write(error.stdout);
    throw error;
  }
  console.log(`${label}: ${((performance.now() - start) / 1000).toFixed(2)} s`);
  return output;
}

function mavenArtifact(group, artifact, version, filename, sha256) {
  const cache = path.join(process.env.GRADLE_USER_HOME || path.join(os.homedir(), '.gradle'),
    'caches/modules-2/files-2.1', group, artifact, version);
  const matches = (file) => existsSync(file) && createHash('sha256').update(readFileSync(file)).digest('hex') === sha256;
  if (existsSync(cache)) {
    for (const entry of readdirSync(cache)) {
      const candidate = path.join(cache, entry, filename);
      if (matches(candidate)) return candidate;
    }
  }
  const downloaded = path.join(buildDir, filename);
  const coordinates = [group.replaceAll('.', '/'), artifact, version, filename].join('/');
  execFileSync('curl', ['--fail', '--silent', '--show-error', '--location', '--connect-timeout', '10',
    '--max-time', '60', '--output', downloaded, `https://repo.maven.apache.org/maven2/${coordinates}`], { stdio: 'inherit' });
  assert.ok(matches(downloaded), `Maven artifact checksum mismatch: ${filename}`);
  return downloaded;
}

function javaProtoc() {
  if (process.env.PROTOC) return process.env.PROTOC;
  if (process.platform === 'linux' && process.arch === 'x64') {
    let binary;
    try {
      binary = mavenArtifact('com.google.protobuf', 'protoc', '4.30.2', 'protoc-4.30.2-linux-x86_64.exe',
        '319dee0c80d3738a2d5f220ee2e08900fef0a2feba88d88be2c33d8ddfb52691');
    } catch (error) {
      if (error.code === 'ERR_ASSERTION') throw error;
      console.log('Maven protoc 30.2 unavailable, using protoc from PATH');
      return 'protoc';
    }
    // A Gradle cache may lack execute permission. Use a private copy in that case.
    const executable = path.join(buildDir, 'protoc');
    writeFileSync(executable, readFileSync(binary));
    chmodSync(executable, 0o755);
    return executable;
  }
  return 'protoc';
}

function rejectRows(output) {
  const rows = output.split('\n').filter((line) => line.startsWith('rule ')).map((line) => JSON.parse(line.slice(5)));
  assert.equal(rows.length, 68);
  assert.equal(new Set(rows.map(([id]) => id)).size, rows.length, 'duplicate reject fixture ID');
  return rows.sort(([a], [b]) => a.localeCompare(b));
}

try {
  const protobuf = mavenArtifact('com.google.protobuf', 'protobuf-java', '4.30.2', 'protobuf-java-4.30.2.jar',
    '0f3a4e9264db07cec429f2a68a66030e9b7487277b76863cdd0e9238cece249b');
  const gson = mavenArtifact('com.google.code.gson', 'gson', '2.13.1', 'gson-2.13.1.jar',
    '94855942d4992f112946d3de1c334e709237b8126d8130bf07807c018a4a2120');
  const protoc = javaProtoc();

  const ir = loadIr(defaultPaths(repositoryRoot));
  const durable = new Set(ir.durable.map(({ message }) => message));
  // Fixture lookup selects typed parser + overload pairs. The runtime validators use static dispatch.
  const rows = [...ir.messages.keys()].map((name) => {
    const type = `ServiceWireV1.${name}`;
    const parse = `${type}.parser().parseFrom(bytes, offset, length)`;
    const check = name === 'RelocationRecordHeader' ? `checkHeader(${parse}, payload, context)` : `validate(${parse}, context)`;
    return `        Map.entry("${name}", new Fixture((bytes, offset, length, payload, context) ->
            ${check}, ${durable.has(name) ? `DURABLE.${name}` : 'null'}))`;
  });
  const dispatch = path.join(buildDir, 'ConformanceJavaMessages.java');
  writeFileSync(dispatch, `package systems.zlink.framework.runtime.internal.service;

import java.util.Map;
import ${ir.package}.ServiceWireV1;
import static systems.zlink.framework.runtime.internal.service.ConformanceJava.*;
import static systems.zlink.framework.runtime.internal.service.ServiceWireValidator.*;

final class ConformanceJavaMessages {
    static final Map<String, Fixture> FIXTURES = Map.ofEntries(
${rows.join(',\n')}
    );
}
`);

  build('protoc version', protoc, ['--version']);
  build('JDK version', jdkTool('javac'), ['-version']);
  build('protoc', protoc, ['-I', schema, '--java_out=' + buildDir,
    ...['service-wire-v1', 'channel-header-v1'].map((name) => path.join(schema, name + '.proto'))]);
  const sources = ['zlink/framework/service/v1/ServiceWireV1.java', 'zlink/framework/channel/v1/ChannelHeaderV1.java']
    .map((file) => path.join(buildDir, file));
  const classes = path.join(buildDir, 'classes');
  build('protobuf messages compile', jdkTool('javac'), ['-cp', protobuf, '-d', classes, ...sources]);
  const cp = [classes, protobuf, gson].join(path.delimiter);
  build('validators and conformance compile', jdkTool('javac'), ['-Xlint:all,-classfile', '-Werror', '-cp', cp, '-d', classes,
    ...['ServiceWireValidator.java', 'RelocationStreamValidator.java'].map((file) => path.join(generated, file)),
    dispatch, path.join(gen, 'ConformanceJava.java')]);
  const java = build('Java golden conformance', jdkTool('java'), ['-cp', cp,
    'systems.zlink.framework.runtime.internal.service.ConformanceJava', golden], true);
  const ts = build('independent TS golden validation', process.execPath,
    [path.join(gen, 'golden-v2/generate.mjs'), '--check', '--print-validator-rejects'], true);
  console.log(java.trimEnd());
  for (const [id, rule, field] of rejectRows(ts)) console.log('ts rule ' + JSON.stringify([id, rule, field]));
  assert.deepEqual(rejectRows(java), rejectRows(ts), 'Java and TS reject rules or fields differ');
  console.log('Java/TS parity: 68 independently recorded fixture IDs, rules and fields matched');
} finally {
  rmSync(buildDir, { recursive: true, force: true });
}
