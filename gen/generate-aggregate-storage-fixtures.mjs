#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { goldenDirectory, schemaPath as defaultSchemaPath } from "./paths.mjs";
import { jcsBytes, sha256, storageValidators } from "./aggregate-storage.mjs";


export function generateAggregateStorageFixtures(schema) {
  const storage = schema.jsonStorageFormats;
  const validators = storageValidators(storage);
  const pageSize = storage.pagePartition.maximumItems;
  const prefix = "golden:";
  const aggregateId = "01234567-89ab-cdef-0123-456789abcdef";
  // Deliberately exceed JSON's exact integer range.
  const aggregateGeneration = "9007199254740993";
  const keyFor = (kind, fields) => storage.keys[kind].replace(/\{([^}]+)\}/g, (_, name) =>
    ({ prefix, aggregateId, aggregateGeneration, ...fields })[name]);
  // Location runtime §3.4: a marker-less Direct Join keys its inventory by the RelocationId and generation 1.
  const directJoinKeyFields = { aggregateId: "fedcba98-7654-3210-fedc-ba9876543210", aggregateGeneration: "1" };
  const reference = (page) => ({
    level: page.decoded.level, index: page.decoded.index, startIndex: page.decoded.startIndex,
    entryCount: page.decoded.entryCount, sha256: page.sha256,
  });
  const rootRecord = (body, keyFields) => record("root", { ...body, digestSha256: sha256(jcsBytes(body)) }, keyFields);

  function record(kind, decoded, keyFields = {}) {
    assert(validators[kind](decoded), JSON.stringify(validators[kind].errors));
    const bytes = jcsBytes(decoded);
    if (kind === "page") assert(bytes.length <= storage.pageMaximumEncodedBytes);
    const key = keyFor(kind, { ...decoded, ...keyFields });
    return { key, decoded, jcsUtf8: bytes.toString("utf8"), jcsHex: bytes.toString("hex"), sha256: sha256(bytes) };
  }
  // §8.3: a participant without a membership change stores the UTF-8 body `[]`.
  const NO_MEMBERSHIP_CHANGE_HEX = Buffer.from("[]", "utf8").toString("hex");
  function inventory(
    name, count, longEntries = false, keyFields = undefined,
    membershipMutationHex = "0100fe806d75746174696f6e",
  ) {
    // §8.3 stores participant records verbatim, outside JSON canonicalization.
    const authorityPayloadHex = "00ff807061796c6f6164";
    const authorityPayloadSha256 = sha256(Buffer.from(authorityPayloadHex, "hex"));
    const membershipMutationSha256 = sha256(Buffer.from(membershipMutationHex, "hex"));
    const entries = Array.from({ length: count }, (_, index) => ({
      index, authorityKey: longEntries
        ? `zla1:a:255:${"%EA%B0%80".repeat(84)}${[...Buffer.from(String.fromCharCode(0xAC00 + index))].map((b) => `%${b.toString(16).toUpperCase()}`).join("")}`
        : `zla1:a:11:golden-${String(index).padStart(4, "0")}`,
      expectedStoreVersion: longEntries ? "v".repeat(4096) : `opaque:${index}:한글`,
      ownerTransition: index % 2 === 0 ? "preserve" : "newOwner",
      authorityPayloadSha256, membershipMutationSha256,
    }));
    const pages = [];
    // One partition rule for entries and references, using the whole stored page.
    function partition(items, level) {
      const result = [];
      const makePage = (group) => ({
        level, index: result.length,
        startIndex: level === 0 ? group[0].index : group[0].startIndex,
        entryCount: level === 0 ? group.length : group.reduce((sum, child) => sum + child.entryCount, 0),
        entries: level === 0 ? group : [], children: level === 0 ? [] : group,
      });
      const flush = (group) => {
        const page = record("page", makePage(group), keyFields);
        pages.push(page);
        result.push(reference(page));
      };
      let group = [];
      for (const item of items) {
        const candidate = [...group, item];
        if (group.length && (candidate.length > pageSize
          || jcsBytes(makePage(candidate)).length > storage.pageMaximumEncodedBytes)) {
          flush(group);
          group = [];
        }
        group.push(item);
      }
      if (group.length) flush(group);
      return result;
    }
    let current = partition(entries, 0);
    let topLevel = 0;
    while (current.length > 1) current = partition(current, ++topLevel);
    const digestInput = { totalCount: count, topLevel, topPages: current };
    const digestInputBytes = jcsBytes(digestInput);
    const root = rootRecord(digestInput, keyFields);
    if (keyFields) {
      return {
        name, relocationId: keyFields.aggregateId, aggregateGeneration: keyFields.aggregateGeneration, root, pages,
        participantKeys: entries.map(({ index }) => ({
          authorityPayload: keyFor("authorityPayload", { index, ...keyFields }),
          membershipMutation: keyFor("membershipMutation", { index, ...keyFields }),
        })),
        rootDigestInputJcsHex: digestInputBytes.toString("hex"),
        participantHashInputs: { authorityPayloadHex, membershipMutationHex },
      };
    }
    const aggregate = record("aggregate", {
      aggregateId, aggregateGeneration, state: "prepared", participantCount: count,
      inventoryDigestSha256: root.decoded.digestSha256,
      targetDescriptor: { meshName: "golden-mesh", routingIdHex: "00ff1020" },
      targetDescriptorLifecycleGeneration: "18446744073709551615",
      targetOwner: { ownerId: "golden-owner", ownerLeaseGeneration: "9223372036854775807" },
      capacity: { actors: count, spots: 0, spotType: null },
    });
    return {
      name, aggregate, root, pages,
      rootDigestInputJcsHex: digestInputBytes.toString("hex"),
      participantHashInputs: { authorityPayloadHex, membershipMutationHex },
    };
  }
  const small = inventory("small-3", 3);
  const multiPage = inventory("two-level-1025", 1025);
  const storageKeyInput = {
    prefix: "zlink:v11:",
    aggregateId: aggregateId.toUpperCase(),
    aggregateGeneration,
    level: 1,
    pageIndex: 0,
    participantIndex: 1024,
  };
  const storageKeyFields = { ...storageKeyInput, aggregateId: storageKeyInput.aggregateId.toLowerCase() };
  const storageKeys = {
    caseName: multiPage.name,
    input: storageKeyInput,
    expected: {
      aggregate: keyFor("aggregate", storageKeyFields),
      root: keyFor("root", storageKeyFields),
      page: keyFor("page", { ...storageKeyFields, index: storageKeyInput.pageIndex }),
      authorityPayload: keyFor("authorityPayload", { ...storageKeyFields, index: storageKeyInput.participantIndex }),
      membershipMutation: keyFor("membershipMutation", { ...storageKeyFields, index: storageKeyInput.participantIndex }),
    },
  };
  const standaloneActorCommit = {
    input: {
      relocationId: "fedcba98-7654-3210-fedc-ba9876543210",
      actorId: "golden-actor",
      stableType: "Game.Actor",
      objectGeneration: "1",
      sourceAuthorityOwnerGeneration: "1",
      expectedStoreVersion: "1",
      source: {
        meshName: "mesh", routingIdHex: "73", nodeGeneration: "3",
        ownerId: "owner-src", ownerLeaseGeneration: "1",
        entrySpot: { id: "entry", generation: "3" },
      },
      target: {
        meshName: "mesh", routingIdHex: "74", nodeGeneration: "4",
        ownerId: "owner-tgt", ownerLeaseGeneration: "2",
        approvedUserSpot: { id: "golden-spot", generation: "1" },
      },
    },
    provenance: {
      input: "The single inventory entry hashes the stored Ready Actor payload at the source Entry Spot and UTF-8 []. The target owner, node, and approved User Spot belong to the target attempt.",
      codec: "Java ZLinkActorAuthorityPayloadCodec and ZLinkAggregateInventoryStore.digest",
      command: "cd framework/languages/java && ZLINK_STANDALONE_ACTOR_GOLDEN_OUTPUT=\"$JOB/standalone-actor-commit.json\" ./gradlew --no-daemon --max-workers=4 :zlink-framework-core:test --tests '*.ZLinkAggregateInventoryStoreTest.exportStandaloneActorCommitGolden' --rerun",
    },
    expected: {
      sourceAuthorityPayloadHex: "5a4c415501000000000057000100280a47616d652e4163746f720c676f6c64656e2d6163746f720105656e747279000000000000000301096f776e65722d7372630000000000000001046d657368017300000000000000030000000000000000000009addc4c",
      digestSha256: "e3165555f274f234d220bfdfe38c1cd3f84d8996f86787b2e7c98f7d96a0e786",
    },
  };
  const opaqueVersionInput = {
    actorId: standaloneActorCommit.input.actorId,
    expectedStoreVersion: "v\"\u2028\u{1f680}\n\u0001",
    payloadHex: Buffer.from("abc", "utf8").toString("hex"),
  };
  const opaqueVersionPage = record("page", {
    level: 0, index: 0, startIndex: 0, entryCount: 1, children: [],
    entries: [{
      index: 0,
      authorityKey: `zla1:a:${Buffer.byteLength(opaqueVersionInput.actorId)}:${opaqueVersionInput.actorId}`,
      expectedStoreVersion: opaqueVersionInput.expectedStoreVersion,
      ownerTransition: "newOwner",
      authorityPayloadSha256: sha256(Buffer.from(opaqueVersionInput.payloadHex, "hex")),
      membershipMutationSha256: sha256(Buffer.from(NO_MEMBERSHIP_CHANGE_HEX, "hex")),
    }],
  });
  const standaloneActorOpaqueStoreVersion = {
    input: opaqueVersionInput,
    expected: {
      digestSha256: rootRecord({
        totalCount: 1, topLevel: 0, topPages: [reference(opaqueVersionPage)],
      }).decoded.digestSha256,
    },
  };
  const aggregateOwnerLocationCommit = {
    input: {
      relocationId: "fedcba98-7654-3210-fedc-ba9876543210",
      source: { meshName: "source-mesh", routingIdHex: "73", nodeGeneration: "3",
        ownerId: "owner-src", ownerLeaseGeneration: "1" },
      target: { meshName: "target-mesh", routingIdHex: "74", nodeGeneration: "4",
        ownerId: "owner-tgt", ownerLeaseGeneration: "2" },
      participants: [
        { authorityKey: "zla1:a:12:golden-actor", stableType: "Game.Actor", objectGeneration: "8",
          currentSpot: { id: "golden-spot", generation: "7", kind: "user" },
          expectedStoreVersion: "actor-version", ownerTransition: "newOwner" },
        { authorityKey: "zla1:s:11:golden-spot", stableType: "Game.Spot", objectGeneration: "7",
          expectedStoreVersion: "spot-version", ownerTransition: "newOwner" },
      ],
    },
    provenance: {
      input: "Ready User Spot and its Ready Actor; SpotWide host relocation preserves membership and current Spot.",
      codec: "Java ZLinkActorAuthorityPayloadCodec and ZLinkServiceAuthorityPayloadCodec; decoded source fields are re-encoded with only the five owner location values replaced. Java ZLinkAggregateInventoryStore.digest computes the inventory digest. Protocol tooling has no authority payload codec; Java verifies the decoded fields.",
      command: "cd framework/languages/java && ZLINK_AGGREGATE_OWNER_LOCATION_GOLDEN_OUTPUT=\"$JOB/aggregate-owner-location.json\" ./gradlew --no-daemon --max-workers=4 :zlink-framework-core:test --tests '*.ZLinkAggregateOwnerLocationGoldenTest.exportAggregateOwnerLocationGolden' --rerun",
    },
    expected: {
      "digestSha256": "4cabfe737709c295c7ab52a1f4fa10da5f3fd538cf87d7a48e740570465db17b",
      "participants": [
        {
          "commitAuthorityPayloadHex": "5a4c4155010000000000640001002e0a47616d652e4163746f720c676f6c64656e2d6163746f72010b676f6c64656e2d73706f74000000000000000702096f776e65722d74677400000000000000020b7461726765742d6d65736801740000000000000004000000000000000000007fc2d1c0",
          "authorityPayloadSha256": "e555930314ae982165332ea6a862732dec28c59e9cd42b678521565f4cf0ea96",
          "sealAuthorityPayloadHex": "5a4c4155010000000000640001002e0a47616d652e4163746f720c676f6c64656e2d6163746f72010b676f6c64656e2d73706f74000000000000000702096f776e65722d73726300000000000000010b736f757263652d6d65736801730000000000000003000000000000000000006505d856",
          "membershipMutationHex": "5b5d"
        },
        {
          "commitAuthorityPayloadHex": "5a4c4155010000000000500002001a0200170b676f6c64656e2d73706f740947616d652e53706f7401096f776e65722d74677400000000000000020b7461726765742d6d657368017400000000000000040000000000000000000063e18301",
          "authorityPayloadSha256": "6ca57f07f6cf025dfe48b8fcbb0b889005bbb0066adfdfc029b0881b002e5693",
          "sealAuthorityPayloadHex": "5a4c4155010000000000500002001a0200170b676f6c64656e2d73706f740947616d652e53706f7401096f776e65722d73726300000000000000010b736f757263652d6d657368017300000000000000030000000000000000000079268a97",
          "membershipMutationHex": "5b5d"
        }
      ]
    },
  };
  const leaf = small.pages[0];
  const top = multiPage.pages.at(-1);

  // Rehash the modified pages so the order cases reach structural validation.
  function reordered(name, base, page) {
    const { totalCount, topLevel } = base.root.decoded;
    const root = rootRecord({ totalCount, topLevel, topPages: [reference(page)] });
    return {
      name, base: base.name, rootDigestSha256: root.decoded.digestSha256,
      replaceRecords: [root, page].map(({ key, jcsHex }) => ({ key, hex: jcsHex })),
    };
  }
  const rejected = [
    { name: "missing-page", base: small.name, removeKeys: [leaf.key] },
    { name: "missing-participant", base: small.name, removeKeys: [keyFor("membershipMutation", { index: 0 })] },
    { name: "damaged-participant", base: small.name, replaceRecords: [
      { key: keyFor("authorityPayload", { index: 1 }), hex: "00fe" },
    ] },
    { name: "damaged-page", base: small.name, replaceRecords: [{ key: leaf.key, hex: "7b" }] },
    reordered("reordered-leaf-entries", small, record("page", {
      ...leaf.decoded, entries: leaf.decoded.entries.toReversed(),
    })),
    reordered("reordered-page-index", multiPage, record("page", {
      ...top.decoded, children: top.decoded.children.toReversed(),
    })),
  ];

  const authorityId = "user:42";
  const readAggregateId = "44444444-4444-4444-8444-444444444444";
  const readKeyFields = { prefix: "zlink:v11:", aggregateId: readAggregateId, aggregateGeneration: "1" };
  // Encoded with ZLinkActorAuthorityPayloadCodec for this vector's target owner and node.
  const authorityReadPayloadHex = "5a4c415501000000000055000100230a47616d652e4163746f7207757365723a34320105656e747279000000000000000301096f776e65722d746774000000000000000806746172676574020c0d000000000000000500000000000000000000264c8230";
  const authorityReadPayloadSha256 = sha256(Buffer.from(authorityReadPayloadHex, "hex"));
  const readAggregateRecord = {
    "aggregateId": readAggregateId,
    "aggregateGeneration": "1",
    "state": "committed",
    "participantCount": 1,
    "inventoryDigestSha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "targetDescriptor": {
      "meshName": "target",
      "routingIdHex": "0c0d"
    },
    "targetDescriptorLifecycleGeneration": "5",
    "targetOwner": {
      "ownerId": "owner-tgt",
      "ownerLeaseGeneration": "8"
    },
    "capacity": {
      "actors": 1,
      "spots": 0,
      "spotType": null
    }
  };
  const authorityReadCases = [{
    "name": "committed-aggregate-prepared-participant",
    "notes": "§8.1, §8.2, §8.3: aggregate commit determines owner and payload; storeVersion and phase are not asserted.",
    "authorityKey": `zla1:a:${Buffer.byteLength(authorityId)}:${encodeURIComponent(authorityId)}`,
    "participantRow": {
      "originalKey": `authority\u0000actor\u0000${authorityId}`,
      "record": {
        "recordVersion": 1,
        "payload": "3q2+78r+8A0=",
        "objectGeneration": "7",
        "authorityOwnerGeneration": "3",
        "ownerId": "owner-a",
        "ownerLeaseGeneration": "5",
        "allocation": {
          "state": "active",
          "objectKind": "actor",
          "stableType": "chat",
          "descriptor": {
            "meshName": "main",
            "routingIdHex": "01020304"
          },
          "descriptorLifecycleGeneration": "1",
          "capacity": {
            "actors": 1,
            "spots": 0,
            "spotType": null
          }
        },
        "pendingCreation": null,
        "aggregate": {
          "aggregateId": readAggregateId,
          "aggregateGeneration": "1",
          "index": 0,
          "expectedStoreVersion": "9",
          "ownerTransition": "newOwner",
          "targetAuthorityOwnerGeneration": "4",
          "authorityPayloadSha256": authorityReadPayloadSha256,
          "membershipMutationSha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
          "relocation": {
            "relocationId": readAggregateId,
            "phase": "prepared",
            "source": {
              "nodeRid": "0a0b",
              "nodeGeneration": "3",
              "ownerId": "owner-a",
              "ownerLeaseGeneration": "5"
            },
            "target": {
              "nodeRid": "0c0d",
              "nodeGeneration": "5",
              "ownerId": "owner-tgt",
              "ownerLeaseGeneration": "8",
              "attemptGeneration": "2"
            },
            "coordinator": {
              "nodeRid": "0a0b",
              "nodeGeneration": "3",
              "ownerId": "owner-a",
              "ownerLeaseGeneration": "5",
              "expectedStoreVersion": "opaque-v1"
            },
            "sourceInventorySha256": "abababababababababababababababababababababababababababababababab",
            "applicationVersion": "42"
          }
        },
        "visibleStoreVersion": "9"
      },
      "storeVersion": "10"
    },
    "aggregateRow": {
      "key": keyFor("aggregate", readKeyFields),
      "jcsHex": jcsBytes(readAggregateRecord).toString("hex"),
      "record": readAggregateRecord
    },
    "participantPayloadRow": {
      "key": keyFor("authorityPayload", { ...readKeyFields, index: 0 }),
      "hex": authorityReadPayloadHex
    },
    "expected": {
      "ownerId": readAggregateRecord.targetOwner.ownerId,
      "ownerLeaseGeneration": readAggregateRecord.targetOwner.ownerLeaseGeneration,
      "authorityOwnerGeneration": "4",
      "descriptor": readAggregateRecord.targetDescriptor,
      "descriptorLifecycleGeneration": readAggregateRecord.targetDescriptorLifecycleGeneration,
      "objectGeneration": "7",
      "payload": authorityReadPayloadHex
    }
  }];

  return {
    spec: storage.spec, canonicalization: "RFC8785 (canonicalize@2.1.0)",
    byteEncoding: "jcsHex is exact UTF-8 storage bytes; no BOM or trailing newline",
    storageKeys,
    standaloneActorCommit,
    standaloneActorOpaqueStoreVersion,
    aggregateOwnerLocationCommit,
    cases: [small, multiPage, inventory("empty-0", 0), inventory("byte-limited-256", 256, true),
      inventory("no-membership-change-1", 1, false, undefined, NO_MEMBERSHIP_CHANGE_HEX)],
    rejected,
    directJoin: inventory("direct-join-1", 1, false, directJoinKeyFields),
    authorityReadCases,
  };
}

function main() {
  const [mode, schemaArgument, outputArgument] = process.argv.slice(2);
  assert(["--write", "--check"].includes(mode), "expected --write or --check");
  const schemaPath = path.resolve(schemaArgument ?? defaultSchemaPath);
  const outputPath = path.resolve(outputArgument ?? path.join(goldenDirectory, "aggregate-storage-v1.json"));
  const fixture = generateAggregateStorageFixtures(JSON.parse(fs.readFileSync(schemaPath, "utf8")));
  const expected = `${JSON.stringify(fixture, null, 2)}\n`;
  if (mode === "--write") fs.writeFileSync(outputPath, expected);
  else assert(fs.readFileSync(outputPath, "utf8") === expected, "aggregate storage golden fixture drift");
  const pages = fixture.cases.reduce((sum, inventory) => sum + inventory.pages.length, 0);
  console.log(`aggregate storage fixtures ${mode === "--write" ? "written" : "verified"}: ${fixture.cases.length} inventories, ${pages} pages, ${fixture.rejected.length} rejected vectors`);
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
