import assert from "node:assert/strict";
import { readdirSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { generatedDirectory, repositoryRoot, schemaPath } from "./paths.mjs";
import { lowerSchema } from "./service-wire-lowering.mjs";
import {
  assertCppCodecOutputSet,
  cppCodecGroupNames,
  cppCodecGroupOutputs,
  manifestRendererSummary,
  serviceWireOutputManifest,
} from "./service-wire-output-manifest.mjs";

const ir = lowerSchema(JSON.parse((await import("node:fs")).readFileSync(schemaPath, "utf8")));
const cppEntry = serviceWireOutputManifest.generators.find(({ id }) => id === "cpp");
const output = path.resolve(repositoryRoot, "generated/cpp/service_wire_codec.hpp");
const renderedCppFiles = [output, ...cppCodecGroupOutputs(ir, output).values()];

test("manifest C++ outputs exactly match the renderer file set", () => {
  const declared = cppEntry.outputs.map((file) => path.resolve(repositoryRoot, file));
  assertCppCodecOutputSet(declared, renderedCppFiles);
  const generated = readdirSync(path.join(generatedDirectory, "cpp"))
    .filter((file) => /^service_wire_codec(?:_.*)?\.hpp$/.test(file))
    .map((file) => path.join(generatedDirectory, "cpp", file)).sort();
  assert.deepEqual([...renderedCppFiles].sort(), generated);
});

test("duplicate, missing, and orphan C++ outputs fail manifest comparison", () => {
  assert.throws(() => assertCppCodecOutputSet(["a", "a"], ["a"]), /destinations differ/);
  assert.throws(() => assertCppCodecOutputSet(["a"], ["a", "b"]), /destinations differ/);
  assert.throws(() => assertCppCodecOutputSet(["a", "b"], ["a"]), /destinations differ/);
});

test("C++ groups follow IR command domain order and retain required groups", () => {
  const names = cppCodecGroupNames({ commands: [
    { domain: "zeta" }, { domain: "alpha" }, { domain: "zeta" },
  ] });
  assert.deepEqual(names, ["common", "zeta", "alpha", "formats", "types"]);
});

test("output manifest counts the C++ generator among the four language renderers", () => {
  assert.equal(manifestRendererSummary(serviceWireOutputManifest), "4 renderers");
});

test("a command domain named like a reserved group is rejected", () => {
  assert.throws(() => cppCodecGroupNames({ commands: [{ domain: "formats" }] }), /reserved C\+\+ codec group/);
});

test("manifest runs each validator emitter as an independent producer", async () => {
  const { emitters } = await import("./generate-service-wire-validators.mjs");
  const entries = serviceWireOutputManifest.generators.filter(({ id }) => id.startsWith("validators-"));
  assert.deepEqual(entries.map(({ standaloneArgs, outputs }) => ({
    standaloneArgs, files: outputs.map((file) => path.resolve(repositoryRoot, file)),
  })), Object.entries(emitters).map(([lang, { files }]) => ({
    standaloneArgs: ["--lang", lang], files,
  })));
});
