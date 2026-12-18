# Service wire protobuf golden fixtures

The generator reads `cases.json` and writes the shared conformance fixtures in `golden/`.
The inventory records the disposition of legacy fixtures and operation cases.

For protobuf service records, the fixture key `framesHex` holds the encoded protobuf head and, when supplied, trailing raw bytes as separate hex strings. These are byte segments of one Core message part. The validator context takes the trailing byte count (zero for empty or omitted bytes). The descriptor in the head determines payload presence.

- `protoc` and protobufjs must produce identical bytes, both parsers must accept the encoded input, and the protoc decode/encode round trip must preserve the bytes. Parse rejects must fail in both parsers.
- Every run generates the TypeScript validator from the same proto used by both encoders. The validator must accept each canonical protobuf case and match the rule named by each validator, durable envelope, and relocation stream reject.
- The relocation stream gate checks identical records and CRC-32C with unsplit input, every two-chunk split, and one-byte chunks. The boundary checksum covers the encoded frozen records in relay order.
- The enum table, checksum vectors, and unchanged Store JSON cases keep their own checks and fixture formats.

Use Node 22 with TypeScript stripping and protoc 3.21.12. Install the generator dependencies and run the repository checks from the root.

```sh
npm --prefix gen ci --ignore-scripts
node gen/golden-v2/generate.mjs
npm --prefix gen test
```

To check the goldens alone, run `node gen/golden-v2/generate.mjs --check`.
Before the schema generator is integrated into the same checkout, the golden generator uses the local
`wire/66-protobuf-schema` worktree. Use `--validator-generator <module>` to point to a different checkout.
The supplied generator always reads the golden checkout's proto, or the file selected by `--proto`.
