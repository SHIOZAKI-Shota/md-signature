import { bytesEqual, concat, decodePrefixedBinary, gzip, toBase64 } from "./encoding.ts";
import { MAX_DECODED_BYTES } from "./registry.ts";
import { digest, sha256, type HashAlg } from "./crypto.ts";
import { parseDer, type Der } from "./der.ts";
import { verifyTsaSignedData, type TsaRootInput, type TsaVerifyOptions } from "./tsa-cms.ts";

export { parseDer, type Der };

// --- DER encoding

function derLen(n: number): Uint8Array {
  if (n < 0x80) return new Uint8Array([n]);
  const out: number[] = [];
  while (n > 0) {
    out.unshift(n & 0xff);
    n = Math.floor(n / 256);
  }
  return new Uint8Array([0x80 | out.length, ...out]);
}

const tlv = (tag: number, content: Uint8Array) => concat(new Uint8Array([tag]), derLen(content.length), content);
const seq = (...items: Uint8Array[]) => tlv(0x30, concat(...items));

function derInt(bytes: Uint8Array): Uint8Array {
  let b = bytes;
  while (b.length > 1 && b[0] === 0 && (b[1]! & 0x80) === 0) b = b.subarray(1);
  if (b[0]! & 0x80) b = concat(new Uint8Array([0]), b);
  return tlv(0x02, b);
}

// OID 2.16.840.1.101.3.4.2.1 (sha256) and .3 (sha512)
const OID_SHA256 = new Uint8Array([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]);
const OID_SHA512 = new Uint8Array([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03]);
const IMPRINT_OID: Record<HashAlg, { der: Uint8Array; dotted: string }> = {
  sha256: { der: OID_SHA256, dotted: "2.16.840.1.101.3.4.2.1" },
  sha512: { der: OID_SHA512, dotted: "2.16.840.1.101.3.4.2.3" },
};
// OID 1.2.840.113549.1.9.16.1.4 (id-ct-TSTInfo)
const OID_TSTINFO = new Uint8Array([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04]);

export function buildTimeStampReq(imprint: Uint8Array, nonce?: Uint8Array, hashAlg: HashAlg = "sha256"): Uint8Array {
  const n = nonce ?? globalThis.crypto.getRandomValues(new Uint8Array(8));
  return seq(
    derInt(new Uint8Array([1])),
    seq(seq(IMPRINT_OID[hashAlg].der, new Uint8Array([0x05, 0x00])), tlv(0x04, imprint)),
    derInt(n),
    new Uint8Array([0x01, 0x01, 0xff]), // certReq TRUE
  );
}

export interface TstInfo {
  status: number;
  hashOid: string;
  imprint: Uint8Array;
  genTime: string;
  policy: string;
  serial: string;
  nonce?: Uint8Array;
  // TSTInfo accuracy in milliseconds, rounded up; 0 when absent (SPEC 4.6)
  accuracyMs: number;
  // the ContentInfo and the TSTInfo bytes inside it, as found by this lenient reader
  token: Uint8Array;
  eContent: Uint8Array;
}

function oidToString(content: Uint8Array): string {
  const parts: number[] = [];
  const first = content[0]!;
  parts.push(Math.floor(first / 40), first % 40);
  let v = 0;
  for (let i = 1; i < content.length; i++) {
    v = v * 128 + (content[i]! & 0x7f);
    if (!(content[i]! & 0x80)) {
      parts.push(v);
      v = 0;
    }
  }
  return parts.join(".");
}

function parseGeneralizedTime(s: string): string {
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\.\d+)?Z$/.exec(s);
  if (!m) throw new Error("timestamp token: genTime is not a GeneralizedTime");
  return `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}${m[7] ?? ""}Z`;
}

const derUint = (b: Uint8Array) => b.reduce((a, x) => a * 256 + x, 0);

// Accuracy ::= SEQUENCE { seconds INTEGER OPTIONAL, millis [0] INTEGER OPTIONAL, micros [1] INTEGER OPTIONAL }
function accuracyMs(acc: Der | undefined): number {
  if (!acc?.children) return 0;
  let us = 0;
  for (const c of acc.children) {
    if (c.tag === 0x02) us += derUint(c.content) * 1_000_000;
    else if (c.tag === 0x80) us += derUint(c.content) * 1000;
    else if (c.tag === 0x81) us += derUint(c.content);
  }
  return Math.ceil(us / 1000);
}

export function parseTimeStampResp(der: Uint8Array): TstInfo {
  const root = parseDer(der).node;
  let status = 0;
  let token: Der;
  // TimeStampResp = { PKIStatusInfo, ContentInfo }, or a bare ContentInfo
  const c0 = root.children?.[0];
  if (c0 && c0.tag === 0x30) {
    status = c0.children?.[0]?.content[0] ?? 2;
    const t = root.children?.[1];
    if (!t) throw new Error(`TSA response has no token (status ${status})`);
    token = t;
  } else {
    token = root;
  }
  // ContentInfo = { OID, [0] SignedData }; SignedData[2] = encapContentInfo
  const signedData = token.children?.[1]?.children?.[0];
  if (!signedData?.children) throw new Error("timestamp token: SignedData not found");
  const encap = signedData.children[2];
  const eType = encap?.children?.[0];
  if (!eType || !bytesEqual(eType.content, OID_TSTINFO.subarray(0))) {
    throw new Error("timestamp token: content is not TSTInfo");
  }
  const octets = encap!.children?.[1]?.children?.[0];
  if (!octets) throw new Error("timestamp token: eContent missing");
  const tst = parseDer(octets.content).node;
  // TSTInfo = { version, policy, messageImprint, serialNumber, genTime, accuracy?, ordering?, nonce?, ... }
  const [, policy, mi, serial, gen, ...opt] = tst.children ?? [];
  if (!policy || !mi || !serial || !gen) throw new Error("timestamp token: malformed TSTInfo");
  const alg = mi.children?.[0]?.children?.[0];
  const hashed = mi.children?.[1];
  return {
    status,
    hashOid: alg ? oidToString(alg.content) : "",
    imprint: hashed?.content ?? new Uint8Array(),
    genTime: parseGeneralizedTime(new TextDecoder().decode(gen.content)),
    policy: oidToString(policy.content),
    serial: Array.from(serial.content, (x) => x.toString(16).padStart(2, "0")).join(""),
    nonce: opt.find((n) => n.tag === 0x02)?.content,
    accuracyMs: accuracyMs(opt.find((n) => n.tag === 0x30)),
    token: token.bytes,
    eContent: octets.content,
  };
}

export interface TsaCheck {
  status: "ok" | "mismatch" | "error";
  // true when the TSA's CMS signature and certificate chain were verified
  verified: boolean;
  // set only when verified, so an unauthenticated time is never shown as evidence
  genTime?: string;
  // set with genTime
  accuracyMs?: number;
  signer?: string;
  detail: string;
}

class ImprintError extends Error {}

// info is set once the imprint matched, also when the CMS check then fails
async function verifyTimeStampResp(der: Uint8Array, imprint: Uint8Array, o: TsaVerifyOptions, hashAlg: HashAlg = "sha256"): Promise<{ info: TstInfo; signer?: string; error?: string }> {
  const info = parseTimeStampResp(der);
  // PKIStatus 0 = granted, 1 = grantedWithMods
  if (info.status !== 0 && info.status !== 1) throw new Error(`TSA status ${info.status} (not granted)`);
  if (info.hashOid !== IMPRINT_OID[hashAlg].dotted) throw new Error(`unsupported imprint hash ${info.hashOid}`);
  if (!bytesEqual(imprint, info.imprint)) throw new ImprintError("timestamp token is for a different imprint");
  const genTime = Date.parse(info.genTime);
  if (Number.isNaN(genTime)) return { info, error: "genTime is not a valid date" };
  try {
    const { eContent, cert } = await verifyTsaSignedData(info.token, genTime, o);
    // the fields above count only if they come from the signed bytes
    if (!bytesEqual(eContent, info.eContent)) return { info, error: "TSTInfo is encoded ambiguously" };
    return { info, signer: cert.name };
  } catch (e) {
    return { info, error: (e as Error).message };
  }
}

// a token whose imprint is H(data); the HTTP API (CLI_SPEC 3.6) and VerifyOptions.tsaVerifier use this form
export async function checkTsaToken(tsaToken: string, data: Uint8Array, o: TsaVerifyOptions & { hash?: HashAlg } = {}): Promise<TsaCheck> {
  const h = o.hash ?? "sha256";
  return checkTimestampOver(tsaToken, await digest(h, data), h, o, `message imprint does not match ${h.toUpperCase()}(data)`);
}

// a token over an imprint the caller computed, e.g. the payload of a tsa block (SPEC 4.6)
export async function checkTimestampOver(token: string, imprint: Uint8Array, hashAlg: HashAlg, o: TsaVerifyOptions = {}, mismatchDetail = "message imprint does not match"): Promise<TsaCheck> {
  try {
    const der = await decodePrefixedBinary(token);
    const r = await verifyTimeStampResp(der, imprint, o, hashAlg);
    if (r.error !== undefined) return { status: "error", verified: false, detail: `imprint matched; TSA signature not verified: ${r.error}` };
    return { status: "ok", verified: true, genTime: r.info.genTime, accuracyMs: r.info.accuracyMs, signer: r.signer, detail: `imprint matched; TSA signature verified (${r.signer})` };
  } catch (e) {
    if (e instanceof ImprintError) return { status: "mismatch", verified: false, detail: mismatchDetail };
    return { status: "error", verified: false, detail: (e as Error).message };
  }
}

export const DEFAULT_TSA_URL = "http://ts.ssl.com";

function sameNonce(a: Uint8Array | undefined, b: Uint8Array): boolean {
  const strip = (v: Uint8Array) => {
    let x = v;
    while (x.length > 1 && x[0] === 0) x = x.subarray(1);
    return x;
  };
  return !!a && a.length > 0 && !(a[0]! & 0x80) && bytesEqual(strip(a), strip(b));
}

// most TSAs send no CORS headers, so this usually fails in browsers
export async function requestTimestamp(data: Uint8Array, tsaUrl = DEFAULT_TSA_URL, fetchFn: typeof fetch = globalThis.fetch, o: TsaVerifyOptions = {}): Promise<string> {
  return requestTimestampOver(await sha256(data), "sha256", tsaUrl, fetchFn, o);
}

export async function requestTimestampOver(imprint: Uint8Array, hashAlg: HashAlg, tsaUrl = DEFAULT_TSA_URL, fetchFn: typeof fetch = globalThis.fetch, o: TsaVerifyOptions = {}): Promise<string> {
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(8));
  const res = await fetchFn(tsaUrl, {
    method: "POST",
    headers: { "Content-Type": "application/timestamp-query" },
    body: buildTimeStampReq(imprint, nonce, hashAlg) as BufferSource,
  });
  if (!res.ok) throw new Error(`TSA HTTP ${res.status}`);
  const der = new Uint8Array(await res.arrayBuffer());
  // a larger token could not be decoded again by a verifier
  if (der.length > MAX_DECODED_BYTES) throw new Error(`TSA response is larger than ${MAX_DECODED_BYTES} bytes`);
  let r;
  try {
    r = await verifyTimeStampResp(der, imprint, o, hashAlg);
  } catch (e) {
    throw new Error(`TSA response rejected: ${(e as Error).message}`);
  }
  if (r.error !== undefined) throw new Error(`TSA response rejected: ${r.error}`);
  // RFC 3161 2.4.2: the nonce binds the response to this request (no replay of an older token)
  if (!sameNonce(r.info.nonce, nonce)) throw new Error("TSA response rejected: nonce does not match the request");
  return "gzip+base64:" + toBase64(await gzip(der));
}

export type { TsaVerifyOptions, TsaRootInput };
export { readTsaRoots } from "./tsa-cms.ts";
export { DEFAULT_TSA_ROOTS, type TsaRoot } from "./tsa-roots.ts";
