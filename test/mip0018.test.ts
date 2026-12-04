import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import {
  classifyEvent,
  commonFieldRecords,
  commonFields,
  decodePayload,
  EVENT_NAME,
  encodePayload,
  isRfc3986Uri,
  KIND,
  TOKEN_DOMAIN,
} from "../src/mip0018.ts";

const VECTORS = path.join(import.meta.dirname, "vectors", "mip-0018");
const fromHex = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"));
const toHex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");

interface Vector {
  id: string;
  event: { type: string; name_hex: string; payload_hex: string };
  expect:
    | { result: "accept"; header: { domainSep: string; kind: number }; records: { offset: number; key_hex: string; valType: number; value_hex: string }[]; contentEnd: number }
    | { result: "reject"; reason: string; offset: number }
    | { result: "ignore"; reason: string };
}

const vectors: Vector[] = readdirSync(VECTORS)
  .filter((f) => f.endsWith(".json"))
  .map((f) => JSON.parse(readFileSync(path.join(VECTORS, f), "utf8")));

test("there are 41 normative payload vectors", () => assert.equal(vectors.length, 41));

for (const v of vectors) {
  test(`vector ${v.id}: ${v.expect.result}`, () => {
    const payload = fromHex(v.event.payload_hex);
    const got = classifyEvent(v.event.type, fromHex(v.event.name_hex), payload);
    const e = v.expect;
    if (e.result === "accept") {
      assert.equal(got.result, "accept");
      if (got.result !== "accept") return;
      assert.equal(toHex(got.domainSep), e.header.domainSep);
      assert.equal(got.kind, e.header.kind);
      assert.equal(got.contentEnd, e.contentEnd);
      assert.deepEqual(
        got.records.map((r) => ({ offset: r.offset, key_hex: toHex(r.key), valType: r.valType, value_hex: toHex(r.value) })),
        e.records.map(({ offset, key_hex, valType, value_hex }) => ({ offset, key_hex, valType, value_hex })),
      );
      // The encoder rebuilds exactly the vector's bytes from its records.
      const records = e.records.map((r) => ({ key: fromHex(r.key_hex), valType: r.valType, value: fromHex(r.value_hex) }));
      assert.equal(toHex(encodePayload(fromHex(e.header.domainSep), e.header.kind, records)), v.event.payload_hex);
    } else {
      assert.deepEqual(got, e);
    }
  });
}

test("the event name is the MIP's", () =>
  assert.equal(toHex(EVENT_NAME), "6d69702d303031383a746f6b656e2d6d657461646174615b76315d0000000000"));

test("a payload with its trailing zeros dropped decodes as the full one", () => {
  const full = encodePayload(TOKEN_DOMAIN, KIND.contractToken, commonFieldRecords("Test Dollar", "TUSD", 2));
  const short = full.slice(0, 76);
  assert.deepEqual(classifyEvent("Misc", EVENT_NAME.slice(0, 27), short), decodePayload(full));
});

test("the token's payload: name, symbol, decimals for kind 3", () => {
  const payload = encodePayload(TOKEN_DOMAIN, KIND.contractToken, commonFieldRecords("Test Dollar", "TUSD", 2));
  assert.equal(
    toHex(payload.slice(0, 76)),
    toHex(Buffer.from("cft-client:token".padEnd(32, "\0"))) +
      "03" +
      "046e616d6501" + "0b" + toHex(Buffer.from("Test Dollar")) +
      "0673796d626f6c01" + "04" + toHex(Buffer.from("TUSD")) +
      "08646563696d616c73020102",
  );
  assert.ok(payload.slice(76).every((b) => b === 0));
  const decoded = decodePayload(payload);
  assert.equal(decoded.result, "accept");
  if (decoded.result !== "accept") return;
  assert.deepEqual(commonFields([decoded]), { name: "Test Dollar", symbol: "TUSD", decimals: 2n, unusable: [] });
});

test("common fields are held to the MIP's lengths, in characters", () => {
  assert.throws(() => commonFieldRecords("", "X", 0), /1-64 characters/);
  assert.throws(() => commonFieldRecords("x".repeat(65), "X", 0), /1-64 characters/);
  assert.throws(() => commonFieldRecords("X", "ABCDEFGHIJKLM", 0), /1-12 characters/);
  assert.throws(() => commonFieldRecords("X", "X", 256), /Uint<8>/);
  // Twelve flags are 12 characters (96 bytes): allowed.
  assert.doesNotThrow(() => commonFieldRecords("Flags", "🇫🇷".repeat(12), 0));
});

test("the encoder refuses records that do not fit", () => {
  const big = { key: new TextEncoder().encode("k"), valType: 0, value: new Uint8Array(220) };
  assert.throws(() => encodePayload(TOKEN_DOMAIN, KIND.contractToken, [big]), /a payload holds 223/);
});

test("a Null record deletes its field; an identity with no field left is not referenced", () => {
  const set = decodePayload(encodePayload(TOKEN_DOMAIN, 3, commonFieldRecords("A", "B", 1)));
  const del = (key: string) => ({ key: new TextEncoder().encode(key), valType: 5, value: new Uint8Array() });
  const withdrawName = decodePayload(encodePayload(TOKEN_DOMAIN, 3, [del("name")]));
  const withdrawAll = decodePayload(encodePayload(TOKEN_DOMAIN, 3, [del("symbol"), del("decimals")]));
  assert.ok(set.result === "accept" && withdrawName.result === "accept" && withdrawAll.result === "accept");
  assert.deepEqual(commonFields([set, withdrawName]), { symbol: "B", decimals: 1n, unusable: [] });
  assert.equal(commonFields([set, withdrawName, withdrawAll]), null);
});

test("RFC 3986 URIs", () => {
  for (const ok of ["https://example.org/acme.png", "ipfs://bafy/x", "urn:isbn:0451450523", "http://[::1]:8080/a?b#c", "data:,x"])
    assert.ok(isRfc3986Uri(ok), ok);
  for (const bad of ["/relative/path", "example.org", "https://exa mple.org", "https://example.org/%zz", "https://é.org", "http://[::g]/"])
    assert.ok(!isRfc3986Uri(bad), bad);
});
