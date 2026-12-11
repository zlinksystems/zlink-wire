import path from "node:path";
import { readFileSync } from "node:fs";
import { lowerSchema } from "./service-wire-lowering.mjs";
import { emitters } from "./generate-service-wire-validators.mjs";
import { repositoryRoot } from "./paths.mjs";

const manifestIr = lowerSchema(JSON.parse(readFileSync(
  new URL("../schema/service-wire-v1.schema.json", import.meta.url), "utf8",
)));

export function cppCodecGroupNames(ir) {
  const reserved = ["common", "formats", "types"];
  const domains = [...new Set(ir.commands.map(({ domain }) => domain))];
  const clash = domains.find((domain) => reserved.includes(domain));
  if (clash) throw new Error(`command domain collides with a reserved C++ codec group: ${clash}`);
  return ["common", ...domains, "formats", "types"];
}

export function cppCodecGroupOutputs(ir, output) {
  const { dir, name, ext } = path.parse(output);
  return new Map(cppCodecGroupNames(ir).map((group) =>
    [group, path.join(dir, `${name}_${group}${ext}`)],
  ));
}

export function assertCppCodecOutputSet(manifestOutputs, rendererOutputs) {
  const sortedManifest = [...manifestOutputs].sort();
  const sortedRenderer = [...rendererOutputs].sort();
  if (new Set(sortedManifest).size !== sortedManifest.length
      || JSON.stringify(sortedManifest) !== JSON.stringify(sortedRenderer)) {
    throw new Error("C++ codec destinations differ from the output manifest");
  }
}

// 언어 renderer는 languages 항목과 renderer 도구를 쓰는 generators 항목(C++)이다.
export function manifestRenderersCount(manifest) {
  return manifest.languages.length
    + manifest.generators.filter(({ tool }) => path.basename(tool).startsWith("render-service-wire-")).length;
}

export function manifestRendererSummary(manifest) {
  return `${manifestRenderersCount(manifest)} renderers`;
}

const cppCodecOutput = "generated/cpp/service_wire_codec.hpp";

export const serviceWireOutputManifest = Object.freeze({
  schema: "schema/service-wire-v1.schema.json",
  languages: Object.freeze([
    Object.freeze({
      id: "typescript",
      tool: "gen/render-service-wire-typescript.mjs",
      output: "generated/node/service_wire_codec.generated.ts",
      runtimeOutputs: Object.freeze([]),
    }),
    Object.freeze({
      id: "dotnet",
      tool: "gen/render-service-wire-dotnet.mjs",
      output: "generated/dotnet/ServiceWireCodec.g.cs",
      runtimeOutputs: Object.freeze([]),
    }),
    Object.freeze({
      id: "java",
      tool: "gen/render-service-wire-java.mjs",
      output: "generated/jvm/ServiceWireCodec.java",
      runtimeOutputs: Object.freeze([]),
    }),
  ]),
  generators: Object.freeze([
    ...Object.entries(emitters).map(([lang, { files }]) => Object.freeze({
      id: `validators-${lang}`,
      tool: "gen/generate-service-wire-validators.mjs",
      standaloneArgs: Object.freeze(["--lang", lang]),
      outputs: Object.freeze(files.map((file) => path.relative(repositoryRoot, file))),
    })),
    Object.freeze({
      id: "cpp",
      tool: "gen/render-service-wire-cpp.mjs",
      outputs: Object.freeze([
        cppCodecOutput,
        ...cppCodecGroupOutputs(manifestIr, cppCodecOutput).values(),
      ]),
    }),
    Object.freeze({
      id: "aggregate-storage",
      tool: "gen/generate-aggregate-storage-fixtures.mjs",
      outputs: Object.freeze(["golden/aggregate-storage-v1.json"]),
    }),
    Object.freeze({
      id: "fixtures",
      tool: "gen/generate-service-wire-fixtures.mjs",
      outputs: Object.freeze(["generated/fixtures/index.json"]),
    }),
    Object.freeze({
      id: "assets",
      tool: "gen/generate-service-wire-assets.mjs",
      outputs: Object.freeze([
        "generated/cpp/service_wire_constants.hpp",
        "generated/dotnet/ServiceWireConstants.g.cs",
        "generated/jvm/ServiceWireConstants.java",
        "generated/node/service_wire_constants.ts",
        "generated/node/service_wire_constants.js",
        "generated/node/service_wire_constants.d.ts",
        "generated/node/runtime-copy/service-wire-constants.generated.ts",
        "golden/service-decoder-fixtures-v1.json",
        "golden/bound-session-replaced-v1.json",
        "golden/user-spot-create-v1.json",
        "golden/user-spot-close-v1.json",
        "golden/actor-create-v1.json",
        "golden/zljr-v1.json",
        "golden/bound-session-send-v1.json",
      ]),
    }),
    Object.freeze({
      id: "pilot",
      tool: "gen/generate-service-wire-pilot-codecs.mjs",
      legacy: Object.freeze({ removalStage: 4, reason: "runtime adapters consume this API" }),
      outputs: Object.freeze([
        "generated/node/service_wire_pilot_codec.generated.ts",
        "generated/node/runtime-copy/service_wire_pilot_codec.generated.ts",
        "generated/jvm/ServiceWirePilotCodec.java",
        "generated/dotnet/ServiceWirePilotCodec.g.cs",
        "generated/cpp/service_wire_pilot_codec.hpp",
        "generated/fixtures/relocation-envelope-v1-pilot.json",
        "generated/fixtures/relocation-data-chunk-v1-pilot.json",
        "generated/fixtures/relocation-manifest-v1-pilot.json",
        "generated/fixtures/actor-join-28-pilot.json",
        "generated/fixtures/user-spot-create-v1-pilot.json",
        "generated/fixtures/user-spot-close-v1-pilot.json",
        "generated/fixtures/actor-create-v1-pilot.json",
        "generated/fixtures/zljr-v1-pilot.json",
      ]),
    }),
  ]),
});
