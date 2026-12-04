/**
 * MIP-0018 on-chain token metadata: builds the 256-byte payload the token's `publishMetadata` circuit emits, and
 * reads such events back as a consumer does.
 *
 * The rules are those of the pinned MIP text, midnightntwrk/midnight-improvement-proposals@338ea194
 * (mips/mip-0018-on-chain-token-metadata.md). The circuit emits whatever payload the minter passes, so the client
 * must build exactly the MIP's bytes: `encodePayload` re-reads its own output with `decodePayload` and refuses any
 * payload a consumer would reject.
 */

import { isIPv6 } from "node:net";

export const PAYLOAD_SIZE = 256;
const HEADER_SIZE = 33;

/** pad(32, "mip-0018:token-metadata[v1]"). */
export const EVENT_NAME = padRight(new TextEncoder().encode("mip-0018:token-metadata[v1]"), 32);

export const KIND = { shieldedUtxo: 1, unshieldedUtxo: 2, contractToken: 3 } as const;
export const VALTYPE = { bytes: 0, utf8: 1, uint: 2, json: 3, uri: 4, null: 5 } as const;

/** pad(32, "cft-client:token"): the one contract token of a CftToken contract. */
export const TOKEN_DOMAIN = padRight(new TextEncoder().encode("cft-client:token"), 32);

export interface MetadataRecord {
  readonly key: Uint8Array;
  readonly valType: number;
  readonly value: Uint8Array;
}

export interface DecodedRecord extends MetadataRecord {
  /** The offset of the record's keyLen byte. */
  readonly offset: number;
}

export type Decoded =
  | { readonly result: "accept"; readonly domainSep: Uint8Array; readonly kind: number; readonly records: DecodedRecord[]; readonly contentEnd: number }
  | { readonly result: "reject"; readonly reason: string; readonly offset: number };

export type Classified = Decoded | { readonly result: "ignore"; readonly reason: "not-misc" | "other-name" };

function padRight(bytes: Uint8Array, size: number): Uint8Array {
  if (bytes.length > size) throw new Error(`${bytes.length} bytes do not fit in ${size}`);
  const out = new Uint8Array(size);
  out.set(bytes);
  return out;
}

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const encodeUtf8 = (text: string): Uint8Array => new TextEncoder().encode(text);

function decodeUtf8(bytes: Uint8Array): string | null {
  try {
    return utf8.decode(bytes);
  } catch {
    return null;
  }
}

/** Characters as the MIP counts them: grapheme clusters (UAX #29). */
export function characters(text: string): string[] {
  return Array.from(new Intl.Segmenter(undefined, { granularity: "grapheme" }).segment(text), (s) => s.segment);
}

// RFC 3986 `URI`: scheme ":" hier-part [ "?" query ] [ "#" fragment ], ASCII only.
const PCT = "%[0-9A-Fa-f]{2}";
const UNRESERVED = "A-Za-z0-9\\-._~";
const SUB_DELIMS = "!$&'()*+,;=";
const PCHAR = `(?:[${UNRESERVED}${SUB_DELIMS}:@]|${PCT})`;
const SEGMENT = `${PCHAR}*`;
const PATH_ABEMPTY = new RegExp(`^(?:/${SEGMENT})*$`);
const PATH_ROOTLESS_OR_ABSOLUTE = new RegExp(`^/?(?:${PCHAR}+(?:/${SEGMENT})*)?$`);
const QUERY_OR_FRAGMENT = new RegExp(`^(?:${PCHAR}|[/?])*$`);
const USERINFO = new RegExp(`^(?:[${UNRESERVED}${SUB_DELIMS}:]|${PCT})*$`);
const REG_NAME = new RegExp(`^(?:[${UNRESERVED}${SUB_DELIMS}]|${PCT})*$`);
const IPV_FUTURE = new RegExp(`^v[0-9A-Fa-f]+\\.[${UNRESERVED}${SUB_DELIMS}:]+$`);

export function isRfc3986Uri(text: string): boolean {
  if (!/^[\x00-\x7f]*$/.test(text)) return false;
  const scheme = /^[A-Za-z][A-Za-z0-9+\-.]*:/.exec(text);
  if (scheme === null) return false;
  let rest = text.slice(scheme[0].length);
  const hash = rest.indexOf("#");
  if (hash >= 0) {
    if (!QUERY_OR_FRAGMENT.test(rest.slice(hash + 1))) return false;
    rest = rest.slice(0, hash);
  }
  const question = rest.indexOf("?");
  if (question >= 0) {
    if (!QUERY_OR_FRAGMENT.test(rest.slice(question + 1))) return false;
    rest = rest.slice(0, question);
  }
  if (!rest.startsWith("//")) return PATH_ROOTLESS_OR_ABSOLUTE.test(rest);
  rest = rest.slice(2);
  const slash = rest.indexOf("/");
  const authority = slash >= 0 ? rest.slice(0, slash) : rest;
  if (!PATH_ABEMPTY.test(slash >= 0 ? rest.slice(slash) : "")) return false;
  const at = authority.indexOf("@");
  if (at >= 0 && !USERINFO.test(authority.slice(0, at))) return false;
  const hostPort = at >= 0 ? authority.slice(at + 1) : authority;
  let host = hostPort;
  let port = "";
  if (hostPort.startsWith("[")) {
    const close = hostPort.indexOf("]");
    if (close < 0) return false;
    host = hostPort.slice(0, close + 1);
    const after = hostPort.slice(close + 1);
    if (after !== "" && !after.startsWith(":")) return false;
    port = after.slice(1);
    const literal = host.slice(1, -1);
    if (!isIPv6(literal) && !IPV_FUTURE.test(literal)) return false;
  } else {
    const colon = hostPort.lastIndexOf(":");
    if (colon >= 0) {
      host = hostPort.slice(0, colon);
      port = hostPort.slice(colon + 1);
    }
    if (!REG_NAME.test(host)) return false;
  }
  return /^[0-9]*$/.test(port);
}

/** Why a value breaks its type's rule ("Value types"), or null when it follows it. */
function valueError(valType: number, value: Uint8Array): string | null {
  switch (valType) {
    case VALTYPE.bytes:
      return null;
    case VALTYPE.utf8:
      return decodeUtf8(value) === null ? "invalid-utf8" : null;
    case VALTYPE.uint:
      return value.length >= 1 && value.length <= 31 ? null : "bad-integer-length";
    case VALTYPE.json: {
      const text = decodeUtf8(value);
      if (text === null) return "invalid-utf8";
      try {
        JSON.parse(text);
        return null;
      } catch {
        return "invalid-json";
      }
    }
    case VALTYPE.uri: {
      const text = decodeUtf8(value);
      if (text === null) return "invalid-utf8";
      return isRfc3986Uri(text) ? null : "invalid-uri";
    }
    case VALTYPE.null:
      return value.length === 0 ? null : "bad-null-length";
    default:
      return "reserved-valtype";
  }
}

/** The MIP's three payload checks, on exactly 256 bytes. */
export function decodePayload(payload: Uint8Array): Decoded {
  if (payload.length !== PAYLOAD_SIZE) return { result: "reject", reason: "bad-payload-length", offset: 0 };
  const kind = payload[32]!;
  if (kind < 1 || kind > 3) return { result: "reject", reason: "bad-kind", offset: 32 };
  const records: DecodedRecord[] = [];
  let at = HEADER_SIZE;
  while (at < PAYLOAD_SIZE) {
    const offset = at;
    const keyLen = payload[at]!;
    if (keyLen === 0) {
      for (let i = at + 1; i < PAYLOAD_SIZE; i++) {
        if (payload[i] !== 0) return { result: "reject", reason: "nonzero-padding", offset: i };
      }
      break;
    }
    const keyStart = at + 1;
    if (keyStart + keyLen > PAYLOAD_SIZE) return { result: "reject", reason: "key-out-of-bounds", offset };
    const typeAt = keyStart + keyLen;
    if (typeAt >= PAYLOAD_SIZE) return { result: "reject", reason: "valtype-out-of-bounds", offset };
    if (typeAt + 1 >= PAYLOAD_SIZE) return { result: "reject", reason: "vallen-out-of-bounds", offset };
    const valType = payload[typeAt]!;
    const valLen = payload[typeAt + 1]!;
    const valueStart = typeAt + 2;
    if (valueStart + valLen > PAYLOAD_SIZE) return { result: "reject", reason: "value-out-of-bounds", offset };
    const key = payload.slice(keyStart, typeAt);
    const value = payload.slice(valueStart, valueStart + valLen);
    const error = valueError(valType, value);
    if (error !== null) return { result: "reject", reason: error, offset };
    if (decodeUtf8(key) === null) return { result: "reject", reason: "invalid-utf8-key", offset };
    records.push({ offset, key, valType, value });
    at = valueStart + valLen;
  }
  if (records.length === 0) return { result: "reject", reason: "no-records", offset: HEADER_SIZE };
  return { result: "accept", domainSep: payload.slice(0, 32), kind, records, contentEnd: at };
}

/**
 * A MIP-0002 event as a consumer classifies it. Missing trailing bytes of `name` and `payload` are zero, as some
 * sources drop them ("Consuming"); a longer name is another name, a longer payload cannot be decoded.
 */
export function classifyEvent(type: string, name: Uint8Array, payload: Uint8Array): Classified {
  if (type !== "Misc") return { result: "ignore", reason: "not-misc" };
  if (name.length > 32 || !padRight(name, 32).every((b, i) => b === EVENT_NAME[i])) return { result: "ignore", reason: "other-name" };
  if (payload.length > PAYLOAD_SIZE) return { result: "reject", reason: "bad-payload-length", offset: PAYLOAD_SIZE };
  return decodePayload(padRight(payload, PAYLOAD_SIZE));
}

/** The 256-byte payload for one token identity; throws rather than build bytes a consumer would reject. */
export function encodePayload(domainSep: Uint8Array, kind: number, records: readonly MetadataRecord[]): Uint8Array {
  if (domainSep.length !== 32) throw new Error("domainSep is 32 bytes");
  if (records.length === 0) throw new Error("a payload needs at least one record");
  const out = new Uint8Array(PAYLOAD_SIZE);
  out.set(domainSep);
  out[32] = kind;
  let at = HEADER_SIZE;
  for (const { key, valType, value } of records) {
    if (key.length < 1 || key.length > 255) throw new Error("a key is 1-255 bytes");
    if (value.length > 255) throw new Error("a value is at most 255 bytes");
    const size = 3 + key.length + value.length;
    if (at + size > PAYLOAD_SIZE) throw new Error(`the records need ${at + size - HEADER_SIZE} bytes; a payload holds ${PAYLOAD_SIZE - HEADER_SIZE}`);
    out[at] = key.length;
    out.set(key, at + 1);
    out[at + 1 + key.length] = valType;
    out[at + 2 + key.length] = value.length;
    out.set(value, at + 3 + key.length);
    at += size;
  }
  const check = decodePayload(out);
  if (check.result !== "accept") throw new Error(`the payload would be rejected: ${check.reason} at byte ${check.offset}`);
  return out;
}

export const utf8Record = (key: string, value: string): MetadataRecord => ({ key: encodeUtf8(key), valType: VALTYPE.utf8, value: encodeUtf8(value) });

/** `decimals` as a `Uint<8>`, as the MIP recommends. */
export function uint8Record(key: string, value: number): MetadataRecord {
  if (!Number.isInteger(value) || value < 0 || value > 255) throw new Error(`${key} must fit in a Uint<8>`);
  return { key: encodeUtf8(key), valType: VALTYPE.uint, value: Uint8Array.of(value) };
}

/** The three common fields, held to the lengths the MIP asks emitters to keep. */
export function commonFieldRecords(name: string, symbol: string, decimals: number): MetadataRecord[] {
  const n = characters(name).length;
  const s = characters(symbol).length;
  if (n < 1 || n > 64) throw new Error(`a name is 1-64 characters; "${name}" has ${n}`);
  if (s < 1 || s > 12) throw new Error(`a symbol is 1-12 characters; "${symbol}" has ${s}`);
  return [utf8Record("name", name), utf8Record("symbol", symbol), uint8Record("decimals", decimals)];
}

// ---------------------------------------------------------------------------
// The metadata a consumer serves for one token identity ("Applying records", "Common fields")
// ---------------------------------------------------------------------------

export interface CommonFields {
  readonly name?: string;
  readonly symbol?: string;
  readonly decimals?: bigint;
  readonly standards?: string[];
  readonly image?: string;
  readonly image_sha256?: string;
  /** Common keys whose current value lacks the MIP's type or form: shown as no value. */
  readonly unusable: string[];
}

const COMMON_KEYS = ["name", "symbol", "decimals", "standards", "image", "image_sha256"] as const;

const readUint = (value: Uint8Array): bigint => value.reduceRight((acc, b) => (acc << 8n) | BigInt(b), 0n);

/**
 * Applies the accepted payloads of one identity in chain order and returns its common fields, or null when no
 * field has a value (the identity is then not referenced at all). A token declaring no standard serves only the
 * common keys.
 */
export function commonFields(payloads: readonly Extract<Decoded, { result: "accept" }>[]): CommonFields | null {
  const current = new Map<string, MetadataRecord>();
  for (const p of payloads) {
    for (const r of p.records) {
      const key = Buffer.from(r.key).toString("utf8");
      if (r.valType === VALTYPE.null) current.delete(key);
      else current.set(key, r);
    }
  }
  if (current.size === 0) return null;
  const out: Record<string, unknown> = {};
  const unusable: string[] = [];
  for (const key of COMMON_KEYS) {
    const r = current.get(key);
    if (r === undefined) continue;
    const text = r.valType === VALTYPE.utf8 ? decodeUtf8(r.value) : null;
    switch (key) {
      case "name":
      case "symbol": {
        const chars = text === null ? [] : characters(text);
        if (chars.length === 0) unusable.push(key);
        else out[key] = chars.slice(0, key === "name" ? 64 : 12).join("");
        break;
      }
      case "decimals":
        if (r.valType === VALTYPE.uint) out.decimals = readUint(r.value);
        else unusable.push(key);
        break;
      case "standards":
        if (text !== null && (text === "" || /^[^\x00-\x20\x7f]+( [^\x00-\x20\x7f]+)*$/.test(text))) out.standards = text === "" ? [] : text.split(" ");
        else unusable.push(key);
        break;
      case "image":
        if (r.valType === VALTYPE.uri) out.image = decodeUtf8(r.value);
        else unusable.push(key);
        break;
      case "image_sha256":
        if (r.valType === VALTYPE.bytes && r.value.length === 32) out.image_sha256 = Buffer.from(r.value).toString("hex");
        else unusable.push(key);
        break;
    }
  }
  return { ...out, unusable } as CommonFields;
}
