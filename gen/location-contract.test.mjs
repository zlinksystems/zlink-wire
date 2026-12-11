import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { generatedDirectory, repositoryRoot, schemaPath } from "./paths.mjs";
import { jcsBytes, sha256, storageValidators } from "./aggregate-storage.mjs";
import { generateAggregateStorageFixtures } from "./generate-aggregate-storage-fixtures.mjs";
import { validateSchema, SchemaValidationError } from "./validate-service-wire-schema.mjs";

const schema = JSON.parse(readFileSync(schemaPath));

test("Actor authority preserves existing values and represents Closing as two", () => {
  assert.deepEqual(schema.types.find((entry) => entry.name === "actor-authority-state").values, [
    { name: "creating", value: 0 },
    { name: "ready", value: 1 },
    { name: "closing", value: 2 },
  ]);
});

test("one close rule covers Actor and every Spot kind without relocation or recovery", () => {
  const integrity = schema.semanticConstraints.find(
    (entry) => entry.kind === "authority-operation-state-integrity",
  );
  assert.deepEqual(integrity.rules.filter((entry) => entry.operationKind === "close"), [{
    operationKind: "close",
    objectKinds: ["actor", "spot"],
    spotKinds: ["entry", "user", "instance"],
    relocationState: "absent",
    authorityStates: ["closing"],
    activationRecoveryState: "absent",
  }]);
});

test("validator rejects a Spot-only close rule", () => {
  const candidate = structuredClone(schema);
  const close = candidate.semanticConstraints.find(
    (entry) => entry.kind === "authority-operation-state-integrity",
  ).rules.find((entry) => entry.operationKind === "close");
  delete close.objectKinds;
  close.objectKind = "spot";
  assert.throws(() => validateSchema(candidate), (error) =>
    error instanceof SchemaValidationError
    && error.errors.some((message) => message.includes("authority-operation-state-integrity")));
});

test("validator rejects a missing or renumbered Actor Closing state", () => {
  for (const value of [undefined, 3]) {
    const candidate = structuredClone(schema);
    const state = candidate.types.find((entry) => entry.name === "actor-authority-state");
    state.values = state.values.filter((entry) => entry.name !== "closing");
    if (value !== undefined) state.values.push({ name: "closing", value });
    assert.throws(() => validateSchema(candidate), (error) =>
      error instanceof SchemaValidationError
      && error.errors.some((message) => message.includes("Actor authority state")));
  }
});

test("location defaults retain the start-based lease timing contract", () => {
  validateSchema(schema);
  const lease = schema.semanticConstraints.find((entry) => entry.kind === "owner-lease-timing-integrity");
  assert.equal(lease.startupRelation,
    "max-renewInterval-renewTimeout-plus-renewTimeout-strictly-less-than-ttl-minus-fencingMargin");
});

test("lease timeout longer than interval fails the timing relation itself", () => {
  const candidate = structuredClone(schema);
  const lease = candidate.semanticConstraints.find((entry) => entry.kind === "owner-lease-timing-integrity");
  lease.renewIntervalMs = 1000;
  lease.renewTimeoutMs = 13000;
  assert.throws(() => validateSchema(candidate), (error) =>
    error instanceof SchemaValidationError
    && error.errors.some((message) => message.includes("max(renew interval, renew timeout)")));
});

test("weight bound follows the glossary", () => {
  assert.equal(schema.bounds.find((entry) => entry.name === "weightMax").value, 10000);
});

test("obsolete weight bound is rejected by its owning validator", () => {
  const candidate = structuredClone(schema);
  candidate.bounds.find((entry) => entry.name === "weightMax").value = 100;
  assert.throws(() => validateSchema(candidate), (error) =>
    error instanceof SchemaValidationError
    && error.errors.some((message) => message.includes("bound weightMax must equal 10000")));
});

test("generated weight rejection uses the schema boundary", () => {
  const fixtures = JSON.parse(readFileSync(path.join(generatedDirectory, "fixtures/index.json")));
  const range = fixtures.operationCases.find((entry) => entry.name === "tlv-encode-field-range");
  assert.equal(range.input.placementWeight,
    schema.bounds.find((entry) => entry.name === "weightMax").value + 1);
});

test("aggregate storage has a separate closed JSON contract", () => {
  const storage = schema.jsonStorageFormats;
  assert.equal(storage?.canonicalization, "RFC8785");
  assert.equal(Object.keys(storage.keys).length, 5);
  assert.deepEqual(Object.keys(storage.records.$defs.aggregate.properties), [
    "aggregateId", "aggregateGeneration", "state", "participantCount", "inventoryDigestSha256",
    "targetDescriptor", "targetDescriptorLifecycleGeneration", "targetOwner", "capacity",
  ]);
});

test("participant records retain raw bytes and inventory partition is deterministic", () => {
  assert.deepEqual(schema.jsonStorageFormats.rawBytesRecords, {
    authorityPayload: "framework-authority-payload-zlau",
    membershipMutation: "aggregate-participant-mutation-bytes",
  });
  assert.deepEqual(schema.jsonStorageFormats.pagePartition, {
    maximumItems: 1024,
    leaf: "greedy-entry-index-order-until-next-item-exceeds-byte-or-item-limit",
    parent: "greedy-child-page-index-order-until-next-item-exceeds-byte-or-item-limit",
    promotion: "only-when-current-level-has-multiple-pages",
    root: "single-highest-page-reference",
    empty: { totalCount: 0, topLevel: 0, topPages: [] },
  });
  const empty = storageGolden.cases.find((fixture) => fixture.name === "empty-0");
  assert(empty, "zero-participant inventory fixture is required");
  assert.deepEqual(empty.pages, []);
  const { digestSha256, ...root } = empty.root.decoded;
  assert.deepEqual(root, { totalCount: 0, topLevel: 0, topPages: [] });
  for (const fixture of storageGolden.cases) {
    for (const hex of Object.values(fixture.participantHashInputs)) {
      assert.notEqual(hex, "7b7d", "participant input must exercise non-JSON bytes");
    }
  }
});

test("application snapshots do not require durable relocation roots", () => {
  const integrity = schema.semanticConstraints.find(
    (entry) => entry.kind === "location-relocation-storage-integrity",
  );
  assert.equal(integrity.publicationOrder, undefined);
  assert.equal(schema.relocationRetentionPolicy, undefined);
  assert.equal(schema.relocationStorageProfile.writeOrder, undefined);
});


const validators = storageValidators(schema.jsonStorageFormats);
const storageGoldenBytes = readFileSync(
  path.join(repositoryRoot, schema.jsonStorageFormats.goldenFixture), "utf8",
);
const storageGolden = JSON.parse(storageGoldenBytes);

test("aggregate storage keys use lowercase UUIDs and unpadded decimal components", () => {
  const { caseName, input, expected } = storageGolden.storageKeys;
  assert.deepEqual(input, {
    prefix: "zlink:v11:",
    aggregateId: "01234567-89AB-CDEF-0123-456789ABCDEF",
    aggregateGeneration: "9007199254740993",
    level: 1,
    pageIndex: 0,
    participantIndex: 1024,
  });
  assert.deepEqual(expected, {
    aggregate: "zlink:v11:aggregate:01234567-89ab-cdef-0123-456789abcdef:9007199254740993",
    root: "zlink:v11:aggregate-inventory:01234567-89ab-cdef-0123-456789abcdef:9007199254740993:root",
    page: "zlink:v11:aggregate-inventory:01234567-89ab-cdef-0123-456789abcdef:9007199254740993:page:1:0",
    authorityPayload: "zlink:v11:aggregate-inventory:01234567-89ab-cdef-0123-456789abcdef:9007199254740993:participant:1024:authorityPayload",
    membershipMutation: "zlink:v11:aggregate-inventory:01234567-89ab-cdef-0123-456789abcdef:9007199254740993:participant:1024:membershipMutation",
  });
  const inventory = storageGolden.cases.find(({ name }) => name === caseName);
  const providerKey = (key) => key.replace(/^golden:/, input.prefix);
  assert.equal(providerKey(inventory.aggregate.key), expected.aggregate);
  assert.equal(providerKey(inventory.root.key), expected.root);
  const page = inventory.pages.find(({ decoded }) =>
    decoded.level === input.level && decoded.index === input.pageIndex);
  assert.equal(providerKey(page.key), expected.page);
  assert(inventory.pages.some(({ decoded }) =>
    decoded.entries.some(({ index }) => index === input.participantIndex)));
});

test("standalone Actor inventory hashes the source authority payload", () => {
  const { input, provenance, expected } = storageGolden.standaloneActorCommit;
  assert.match(input.relocationId, /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
  assert.match(input.actorId, /^[a-z0-9-]+$/);
  assert.notEqual(input.target.approvedUserSpot.id, input.source.entrySpot.id);
  for (const spot of [input.source.entrySpot, input.target.approvedUserSpot]) {
    assert.match(spot.id, /^[a-z0-9-]+$/);
    assert.match(spot.generation, /^[1-9][0-9]*$/);
  }
  assert.match(provenance.command, /exportStandaloneActorCommitGolden/);
  const { sourceAuthorityPayloadHex, digestSha256 } = expected;
  assert.match(sourceAuthorityPayloadHex, /^5a4c4155(?:[0-9a-f]{2})+$/);
  assert.match(digestSha256, /^[0-9a-f]{64}$/);
  const authorityPayload = Buffer.from(sourceAuthorityPayloadHex, "hex");
  const idBytes = Buffer.from(input.actorId);
  const page = {
    level: 0, index: 0, startIndex: 0, entryCount: 1, children: [],
    entries: [{
      index: 0,
      authorityKey: `zla1:a:${idBytes.length}:${input.actorId}`,
      expectedStoreVersion: input.expectedStoreVersion,
      ownerTransition: "newOwner",
      authorityPayloadSha256: sha256(authorityPayload),
      membershipMutationSha256: sha256(Buffer.from("[]")),
    }],
  };
  assert(validators.page(page), JSON.stringify(validators.page.errors));
  const rootBody = {
    totalCount: 1, topLevel: 0,
    topPages: [{ level: 0, index: 0, startIndex: 0, entryCount: 1, sha256: sha256(jcsBytes(page)) }],
  };
  assert.equal(digestSha256, sha256(jcsBytes(rootBody)));
  assert(validators.root({ ...rootBody, digestSha256 }), JSON.stringify(validators.root.errors));
});

test("aggregate relocation seals source payloads and hashes the two-participant inventory", () => {
  const { input, expected } = storageGolden.aggregateOwnerLocationCommit;
  assert.notEqual(input.source.meshName, input.target.meshName);
  assert.equal(input.participants.length, 2);
  const entries = input.participants.map((participant, index) => {
    const value = expected.participants[index];
    assert.equal(value.membershipMutationHex, "5b5d");
    assert.equal(value.authorityPayloadSha256, sha256(Buffer.from(value.sealAuthorityPayloadHex, "hex")));
    assert.notEqual(value.sealAuthorityPayloadHex, value.commitAuthorityPayloadHex);
    return { index, authorityKey: participant.authorityKey, expectedStoreVersion: participant.expectedStoreVersion,
      ownerTransition: participant.ownerTransition, authorityPayloadSha256: value.authorityPayloadSha256,
      membershipMutationSha256: sha256(Buffer.from(value.membershipMutationHex, "hex")) };
  });
  const page = { level: 0, index: 0, startIndex: 0, entryCount: entries.length, entries, children: [] };
  assert(validators.page(page), JSON.stringify(validators.page.errors));
  const body = { totalCount: entries.length, topLevel: 0, topPages: [
    { level: 0, index: 0, startIndex: 0, entryCount: entries.length, sha256: sha256(jcsBytes(page)) },
  ] };
  assert.equal(expected.digestSha256, sha256(jcsBytes(body)));
});

test("aggregate storage generator reproduces the accepted and rejected fixture bytes", () => {
  assert(storageGolden.rejected, "aggregate storage fixture must include rejection vectors");
  assert.deepEqual(storageGolden.rejected.map(({ name }) => name), [
    "missing-page", "missing-participant", "damaged-participant", "damaged-page",
    "reordered-leaf-entries", "reordered-page-index",
  ]);
  assert.equal(storageGoldenBytes, `${JSON.stringify(generateAggregateStorageFixtures(schema), null, 2)}\n`);
});

// Read the storage bytes as a consumer does, including referenced participants.
function verifyInventory(fixture, changes = {}) {
  const records = new Map([[fixture.root.key, Buffer.from(fixture.root.jcsHex, "hex")],
    ...fixture.pages.map((page) => [page.key, Buffer.from(page.jcsHex, "hex")])]);
  const prefix = fixture.root.key.slice(0, -"root".length);
  for (const page of fixture.pages) for (const entry of page.decoded.entries) {
    for (const kind of ["authorityPayload", "membershipMutation"]) {
      records.set(`${prefix}participant:${entry.index}:${kind}`,
        Buffer.from(fixture.participantHashInputs[`${kind}Hex`], "hex"));
    }
  }
  for (const key of changes.removeKeys ?? []) records.delete(key);
  for (const { key, hex } of changes.replaceRecords ?? []) records.set(key, Buffer.from(hex, "hex"));
  const read = (key) => { const value = records.get(key); assert(value, `missing ${key}`); return value; };
  const root = JSON.parse(read(fixture.root.key));
  const { digestSha256, ...body } = root;
  assert.equal(sha256(jcsBytes(body)), digestSha256);
  assert.equal(digestSha256, changes.rootDigestSha256 ?? fixture.aggregate.decoded.inventoryDigestSha256);
  let nextEntry = 0;
  const visit = (ref) => {
    const bytes = read(`${prefix}page:${ref.level}:${ref.index}`);
    assert.equal(sha256(bytes), ref.sha256);
    const page = JSON.parse(bytes);
    assert(validators.page(page));
    for (const field of ["level", "index", "startIndex", "entryCount"]) assert.equal(page[field], ref[field]);
    const items = page.level === 0 ? page.entries : page.children;
    for (const [index, item] of items.entries()) {
      if (page.level === 0) {
        assert.equal(item.index, nextEntry++);
        for (const kind of ["authorityPayload", "membershipMutation"]) {
          assert.equal(sha256(read(`${prefix}participant:${item.index}:${kind}`)), item[`${kind}Sha256`]);
        }
      } else {
        assert.equal(item.index, index);
        visit(item);
      }
    }
  };
  for (const ref of root.topPages) visit(ref);
  assert.equal(nextEntry, root.totalCount);
}

test("aggregate inventory accepts its original records", () => {
  for (const fixture of storageGolden.cases) verifyInventory(fixture);
});
for (const vector of storageGolden.rejected) {
  test(`aggregate inventory rejects ${vector.name}`, () => {
    const fixture = storageGolden.cases.find(({ name }) => name === vector.base);
    assert(fixture, vector.name);
    assert.throws(() => verifyInventory(fixture, vector));
  });
}

test("marker-less Direct Join inventory keys use the RelocationId and generation 1", () => {
  const { directJoin } = storageGolden;
  const prefix = `golden:aggregate-inventory:${directJoin.relocationId}:1:`;
  assert.equal(directJoin.aggregateGeneration, "1");
  assert.equal(directJoin.root.decoded.totalCount, 1);
  for (const key of [directJoin.root.key, ...directJoin.pages.map(({ key }) => key),
    ...directJoin.participantKeys.flatMap(({ authorityPayload, membershipMutation }) => [authorityPayload, membershipMutation])]) {
    assert(key.startsWith(prefix), key);
  }
});

test("JCS uses RFC 8785 number serialization and UTF-16 property ordering", () => {
  assert.equal(jcsBytes({ numbers: [333333333.33333329, 1e30, 4.50, 2e-3, 1e-27] }).toString(),
    '{"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27]}');
  assert.equal(jcsBytes({ "דּ": 1, "😀": 2, "€": 3, "ö": 4, "1": 5, "\r": 6 }).toString(),
    '{"\\r":6,"1":5,"ö":4,"€":3,"😀":2,"דּ":1}');
});

for (const fixture of storageGolden.cases) {
  test(`aggregate JCS bytes and the entire hash tree agree: ${fixture.name}`, () => {
    const records = [["aggregate", fixture.aggregate], ["root", fixture.root],
      ...fixture.pages.map((page) => ["page", page])];
    for (const [kind, record] of records) {
      assert(validators[kind](record.decoded), JSON.stringify(validators[kind].errors));
      assert.equal(jcsBytes(record.decoded).toString("hex"), record.jcsHex);
      assert.equal(Buffer.from(record.jcsHex, "hex").toString("utf8"), record.jcsUtf8);
      assert.equal(sha256(Buffer.from(record.jcsHex, "hex")), record.sha256);
    }
    const { digestSha256, ...input } = fixture.root.decoded;
    assert.equal(jcsBytes(input).toString("hex"), fixture.rootDigestInputJcsHex);
    assert.equal(sha256(Buffer.from(fixture.rootDigestInputJcsHex, "hex")), digestSha256);
    assert.equal(fixture.aggregate.decoded.inventoryDigestSha256, digestSha256);
    const pages = new Map(fixture.pages.map((page) => [`${page.decoded.level}:${page.decoded.index}`, page]));
    const references = [...fixture.root.decoded.topPages, ...fixture.pages.flatMap((p) => p.decoded.children)];
    for (const reference of references) {
      const page = pages.get(`${reference.level}:${reference.index}`);
      assert.equal(reference.sha256, page.sha256);
      for (const field of ["level", "index", "startIndex", "entryCount"]) {
        assert.equal(reference[field], page.decoded[field]);
      }
    }
    assert.equal(fixture.root.decoded.topPages.reduce((sum, p) => sum + p.entryCount, 0), fixture.root.decoded.totalCount);
    for (const page of fixture.pages) {
      const value = page.decoded;
      assert(Buffer.from(page.jcsHex, "hex").length <= 1048576);
      assert.equal(value.entryCount, value.level === 0 ? value.entries.length
        : value.children.reduce((sum, child) => sum + child.entryCount, 0));
      for (const child of value.children) assert.equal(child.level, value.level - 1);
      const expectedKey = schema.jsonStorageFormats.keys.page.replace(/\{([^}]+)\}/g, (_, name) =>
        ({ prefix: "golden:", ...fixture.aggregate.decoded, ...value })[name]);
      assert.equal(page.key, expectedKey);
    }
    const entries = fixture.pages.flatMap((page) => page.decoded.entries);
    assert.equal(entries.length, fixture.root.decoded.totalCount);
    assert(entries.every((entry) => entry.authorityKey.startsWith("zla1:a:")));
    assert.deepEqual(entries.map((entry) => entry.index), Array.from({ length: entries.length }, (_, i) => i));
    assert.deepEqual(entries.map((entry) => entry.authorityKey), entries.map((entry) => entry.authorityKey)
      .sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b))));
    let level = 0;
    let pageCount = 0;
    while (entries.length > 0) {
      const levelPages = fixture.pages.filter((page) => page.decoded.level === level);
      let itemIndex = 0;
      for (const [index, page] of levelPages.entries()) {
        const value = page.decoded;
        assert.equal(value.index, index);
        const items = level === 0 ? value.entries : value.children;
        assert(items.length > 0 && items.length <= 1024);
        assert.deepEqual(items.map((item) => item.index),
          Array.from({ length: items.length }, (_, i) => itemIndex + i));
        itemIndex += items.length;
        assert.equal(value.startIndex, level === 0 ? items[0].index : items[0].startIndex);
        const next = levelPages[index + 1]?.decoded;
        if (next && items.length < 1024) {
          const candidate = structuredClone(value);
          if (level === 0) {
            candidate.entries.push(next.entries[0]);
            candidate.entryCount += 1;
          } else {
            candidate.children.push(next.children[0]);
            candidate.entryCount += next.children[0].entryCount;
          }
          assert(jcsBytes(candidate).length > 1048576, "page must include every item that fits");
        }
      }
      pageCount += levelPages.length;
      if (levelPages.length === 1) break;
      level += 1;
    }
    assert.equal(fixture.pages.length, pageCount);
    assert.equal(fixture.root.decoded.topLevel, level);
    assert.equal(fixture.root.decoded.topPages.length, entries.length === 0 ? 0 : 1);
    for (const entry of entries) {
      assert.equal(entry.authorityPayloadSha256, sha256(Buffer.from(fixture.participantHashInputs.authorityPayloadHex, "hex")));
      assert.equal(entry.membershipMutationSha256, sha256(Buffer.from(fixture.participantHashInputs.membershipMutationHex, "hex")));
    }
  });
}

test("storage validator rejects missing, additional, mistyped and obsolete fields", () => {
  const mutations = [
    (s) => delete s.jsonStorageFormats,
    (s) => { s.jsonStorageFormats.canonicalization = "JSON.stringify"; },
    (s) => { s.jsonStorageFormats.keys.page += ":v1"; },
    (s) => { s.jsonStorageFormats.rawBytesRecords = { authorityPayload: "JSON", membershipMutation: "JSON" }; },
    (s) => { s.jsonStorageFormats.pagePartition = {}; },
    (s) => { s.jsonStorageFormats.records.$defs.aggregate.properties.version = { type: "integer" }; },
    (s) => { s.jsonStorageFormats.records.$defs.aggregate.required.pop(); },
    (s) => { s.jsonStorageFormats.records.$defs.aggregate.properties.aggregateGeneration = { type: "number" }; },
    (s) => { s.jsonStorageFormats.records.$defs.page.allOf = []; },
    (s) => { s.jsonStorageFormats.hashInputs["root.digestSha256"] = "entries-only"; },
    (s) => { s.relocationRetentionPolicy = {}; },
    (s) => { s.relocationStorageProfile.writeOrder = ["location-authority-reference-cas"]; },
  ];
  for (const mutate of mutations) {
    const candidate = structuredClone(schema);
    mutate(candidate);
    assert.throws(() => validateSchema(candidate), SchemaValidationError);
  }
});

test("JSON record schemas reject corrupt storage records", () => {
  const valid = storageGolden.cases[0];
  for (const [kind, record] of [["aggregate", valid.aggregate], ["root", valid.root], ["page", valid.pages[0]]]) {
    for (const mutate of [
      (value) => { value.version = 1; },
      (value) => { delete value[Object.keys(value)[0]]; },
    ]) {
      const bad = structuredClone(record.decoded);
      mutate(bad);
      assert.equal(validators[kind](bad), false);
    }
  }
  for (const [kind, value] of [
    ["aggregate", { ...valid.aggregate.decoded, aggregateGeneration: 9007199254740992 }],
    ["aggregate", { ...valid.aggregate.decoded, aggregateGeneration: "01" }],
    ["aggregate", { ...valid.aggregate.decoded, state: "staging" }],
    ["root", { ...valid.root.decoded, digestSha256: "AB".repeat(32) }],
    ["page", { ...valid.pages[0].decoded, children: valid.root.decoded.topPages }],
    ["page", { ...valid.pages[0].decoded, level: 1 }],
    ["page", { ...valid.pages[0].decoded, entries: Array(1025).fill(valid.pages[0].decoded.entries[0]) }],
    ["page", { ...valid.pages[0].decoded, index: 2147483648 }],
  ]) assert.equal(validators[kind](value), false);
});


test("generation decimal strings stay within unsigned 64-bit range", () => {
  const value = structuredClone(storageGolden.cases[0].aggregate.decoded);
  value.aggregateGeneration = "18446744073709551615";
  assert.equal(validators.aggregate(value), true);
  value.aggregateGeneration = "18446744073709551616";
  assert.equal(validators.aggregate(value), false);
});

test("source inventory digest semantics cannot be omitted or changed", () => {
  assert.deepEqual(schema.jsonStorageFormats.sourceInventorySha256, {
    authorityField: "aggregate.relocation.sourceInventorySha256",
    value: "sealed-inventory-root.digestSha256",
    immutableAfter: "preparing",
    singleActorWithoutAggregate: "single-actor-entry-inventory-root.digestSha256",
  });
  for (const field of Object.keys(schema.jsonStorageFormats.sourceInventorySha256)) {
    for (const replacement of [undefined, "wrong"]) {
      const candidate = structuredClone(schema);
      if (replacement === undefined) delete candidate.jsonStorageFormats.sourceInventorySha256[field];
      else candidate.jsonStorageFormats.sourceInventorySha256[field] = replacement;
      assert.throws(() => validateSchema(candidate), SchemaValidationError);
    }
  }
});

test("terminal completion persistence survives application snapshot rule removal", () => {
  const ack = schema.semanticConstraints.find((e) => e.kind === "reply-relay-context-integrity").acknowledgement;
  assert.equal(ack.targetPersistence, "relocation-root-cas-before-ack-effect");
  assert.equal(ack.retireWhileSourceLeaseValid,
    "forceStopped-and-retain-relocation-root-and-reply-bytes-for-retention-window");
  for (const field of ["targetPersistence", "retireWhileSourceLeaseValid"]) {
    const candidate = structuredClone(schema);
    delete candidate.semanticConstraints.find((e) => e.kind === "reply-relay-context-integrity").acknowledgement[field];
    assert.throws(() => validateSchema(candidate), SchemaValidationError);
  }
});

test("byte-limited inventory splits before 1024 entries", () => {
  const fixture = generateAggregateStorageFixtures(schema).cases.find((c) => c.name === "byte-limited-256");
  assert(fixture, "long authority key and StoreVersion fixture is required");
  const leaves = fixture.pages.filter((p) => p.decoded.level === 0);
  assert(leaves.length > 1);
  assert(leaves[0].decoded.entries.length < 256);
  assert.equal(Buffer.byteLength(leaves[0].decoded.entries[0].authorityKey), 776);
  assert.equal(Buffer.byteLength(leaves[0].decoded.entries[0].expectedStoreVersion), 4096);
});

test("storage spec link uses the actual section anchor", () => {
  const anchor = "01-location-runtime.ko.md#83-aggregate-기록과-이동-대상-목록의-저장-형식";
  assert.equal(schema.jsonStorageFormats.spec, anchor);
  assert.equal(generateAggregateStorageFixtures(schema).spec, anchor);
});

test("completion roots retain verified replacement and authority-before-delete order", () => {
  const rules = {
    replacement: "write-and-verify-new-root-before-one-location-authority-cas-replaces-reference",
    orphanCleanup: "unpublished-or-replaced-root-is-not-authority-and-is-deleted-or-expires",
    deleteOrder: "release-or-replace-location-authority-reference-before-idempotent-relocation-root-delete",
  };
  const integrity = schema.semanticConstraints.find((e) => e.kind === "location-relocation-storage-integrity");
  for (const [field, value] of Object.entries(rules)) {
    assert.equal(integrity[field], value);
    const candidate = structuredClone(schema);
    delete candidate.semanticConstraints.find((e) => e.kind === "location-relocation-storage-integrity")[field];
    assert.throws(() => validateSchema(candidate), SchemaValidationError);
  }
});
