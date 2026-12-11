#!/usr/bin/env node
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { csType } from './emit-cs.mjs';
import { repositoryRoot } from './paths.mjs';
import { loadIr, defaultPaths } from './service-wire-ir.mjs';

const main = path.join(repositoryRoot, 'gen');
const buildDir = mkdtempSync(path.join(os.tmpdir(), 'zlink-wire-cs-'));
const homeDotnet = path.join(os.homedir(), '.dotnet/dotnet');
const dotnet = process.env.DOTNET || (existsSync(homeDotnet) ? homeDotnet : 'dotnet');
const golden = path.join(repositoryRoot, 'golden');
const run = (label, program, args, capture = false) => {
  const start = performance.now();
  const result = execFileSync(program, args, {
    encoding: 'utf8',
    stdio: capture ? ['ignore', 'pipe', 'inherit'] : 'inherit',
  });
  console.log(`${label}: ${((performance.now() - start) / 1000).toFixed(2)} s`);
  return result;
};

try {
  const ir = loadIr(defaultPaths(repositoryRoot));
  const durable = new Set(ir.durable.map(({ message }) => message));
  const rows = [...ir.messages.keys()].map((name) => {
    const type = csType(name);
    const format = durable.has(name) ? `DURABLE.${name}` : 'null';
    return `        [${JSON.stringify(name)}] = new((bytes, payload, context) =>
            CheckMessage(${type}.Parser, Validate, bytes, payload, context), ${format}),`;
  });
  const contextEnum = ir.enums.get(ir.package + '.MeshOperationKind');
  writeFileSync(path.join(buildDir, 'FixtureDispatch.cs'), `using System.Collections.Generic;
using Pb = Zlink.Framework.Runtime.Protocol.ServiceWireV1;
using static Zlink.Framework.Runtime.Protocol.ServiceWire.ServiceWireValidator;

internal static partial class Conformance
{
    private static readonly Dictionary<string, Fixture> Messages = new()
    {
${rows.join('\n')}
    };

    private static int OperationKind(string protoName) => protoName switch
    {
${contextEnum.values.map(({ name, number }) => `        "${name}" => ${number},`).join('\n')}
        _ => throw new System.ArgumentException("unknown operation context " + protoName),
    };
}
`);
  copyFileSync(path.join(main, 'conformance-cs.cs'), path.join(buildDir, 'Conformance.cs'));
  copyFileSync(path.join(repositoryRoot, 'generated/validators/cs/ServiceWireValidator.g.cs'),
    path.join(buildDir, 'ServiceWireValidator.g.cs'));

  const nuget = process.env.NUGET_PACKAGES || path.join(os.homedir(), '.nuget/packages');
  const architecture = { x64: 'x64', arm64: 'arm64', ia32: 'x86' }[process.arch];
  const platform = { linux: 'linux', darwin: 'macosx', win32: 'windows' }[process.platform];
  const pinned = path.join(nuget, 'grpc.tools/2.62.0/tools', `${platform}_${architecture}`,
    process.platform === 'win32' ? 'protoc.exe' : 'protoc');
  const protoc = process.env.PROTOC || (existsSync(pinned) ? pinned : 'protoc');
  const schema = path.join(repositoryRoot, 'schema');
  run('protoc version', protoc, ['--version']);
  run('protoc C# generation', protoc, ['-I', schema, '--csharp_out=' + buildDir,
    ...['service-wire-v1.proto', 'channel-header-v1.proto'].map((file) => path.join(schema, file))]);

  const project = path.join(buildDir, 'Conformance.csproj');
  writeFileSync(project, `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <Nullable>enable</Nullable>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Google.Protobuf" Version="3.30.0" />
  </ItemGroup>
</Project>
`);
  run('.NET SDK version', dotnet, ['--version']);
  run('validator, protobuf messages and conformance build', dotnet, ['build', project, '-c', 'Release', '--nologo']);
  const cs = run('C# golden conformance', dotnet, [path.join(buildDir, 'bin/Release/net10.0/Conformance.dll'), golden], true);
  process.stdout.write(cs);
  // Run the existing TS harness independently against its own decoder and generated validator.
  const ts = run('TS golden conformance', process.execPath,
    [path.join(main, 'golden-v2/generate.mjs'), '--check', '--print-validator-rejects'], true);
  const records = (out) => out.split(/\r?\n/).filter((line) => line.startsWith('rule '))
    .map((line) => JSON.stringify(JSON.parse(line.slice(5)))).sort();
  if (process.env.CONFORMANCE_RECORD_DIR) {
    const directory = process.env.CONFORMANCE_RECORD_DIR;
    writeFileSync(path.join(directory, 'cs-rule-fields.jsonl'), records(cs).join('\n') + '\n');
    writeFileSync(path.join(directory, 'ts-rule-fields.jsonl'), records(ts).join('\n') + '\n');
  }
  assert.equal(records(cs).length, 68);
  assert.equal(new Set(records(cs).map((record) => JSON.parse(record)[0])).size, 68);
  assert.deepEqual(records(cs), records(ts), 'C# and TS validator rule or field mismatch');
  console.log('C# and TS: all 68 independent fixture ID, rule and field records match');
} finally {
  rmSync(buildDir, { recursive: true, force: true });
}
