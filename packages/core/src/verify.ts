import { SUPPORTED_VERSIONS, TS_RE, isValidTimestamp, normalizedBytes, signedPayload, unfoldBinary } from "./canonical.ts";
import { digest, ed25519Verify, isSupportedHash, keyFingerprint, sha256, sshFingerprint, type HashAlg } from "./crypto.ts";
import { bytesEqual, decodePrefixedBinary, fromBase64, toHex, utf8 } from "./encoding.ts";
import { KEY_SNAPSHOT_METHODS, KNOWN_METHODS } from "./methods.ts";
import { parseDocument, type ParsedBlock } from "./parser.ts";
import { DEFAULT_RESOLVERS, ResolutionError, decodePublicKey, keyTypeFor, type CandidateKey, type Resolver, type ResolveOptions } from "./resolvers.ts";
import { checkTimestampOver, type TsaCheck, type TsaRootInput, type TsaVerifyOptions } from "./tsa.ts";
import { parseScope, scopedHashInput } from "./scope.ts";
import { checkResources, parseResources, type ResourceCheckOptions, type ResourceResult } from "./resources.ts";
import { evaluateAgreement, membershipQueries, parseRequire, parseRosterRef, type Agreement, type Membership } from "./agreement.ts";
import { checkWebAuthnData, verifyWebAuthnSignature, type WebAuthnInfo } from "./webauthn.ts";
import { FPR_RE, checkSignaturePacket, verifyPgpSignature, type PgpAttempt, type PgpInfo } from "./pgp-verify.ts";
import { ROLE_RE, ROLE_RULE, checkDisplayNameLength, checkSignerId, isRpId, isSelector, sameKeyValue } from "./identity.ts";
import { fetchSignedList, lookupDnsMember, parseSignedList, type FetchedList, type SignedListType } from "./signed-list.ts";
import { findSignatureMarker } from "./signature-table.ts";
import { ALGORITHM_KEY_TYPES, MAX_CHAIN_BLOCKS, MAX_ROSTERS, MAX_ROSTER_QUERIES } from "./registry.ts";

export type BlockStatus = "valid" | "invalid" | "malformed" | "unresolved" | "unsupported";

export type BlockCode =
  | "malformed"
  | "unknown-field"
  | "hash-mismatch"
  | "bad-signature"
  | "scope-missing"
  | "resource-mismatch"
  | "resource-missing"
  | "expired"
  | "revoked"
  | "key-changed"
  | "key-not-published"
  | "unsupported-version"
  | "unsupported-alg"
  | "unsupported-hash"
  | "unsupported-method"
  | "network"
  | "not-found"
  | "offline";

export interface RevocationCheck {
  status: "not-revoked" | "revoked" | "not-checked";
  detail?: string;
  // set when the list was wanted but could not be used; the block is then unresolved
  failure?: "network" | "not-found";
}

export type TofuStatus = "known" | "new" | "replaced";

// SPEC 4.6: T(k), the earliest genTime + accuracy of a valid tsa block after this one
export interface BlockTime {
  at: string;
  block: number;
  genTime: string;
  accuracyMs: number;
  signer?: string;
}

export interface BlockResult {
  index: number;
  line: number;
  status: BlockStatus;
  code?: BlockCode;
  message?: string;
  fields: Record<string, string>;
  hashOk?: boolean;
  computedHash?: string;
  partial?: { sections: string[] };
  key?: { source: string };
  // SPEC 4.4: whether a tofu key matched the stored binding, was seen for the first time, or replaced it
  tofu?: { status: TofuStatus; fingerprint: string };
  webauthn?: WebAuthnInfo;
  pgp?: Partial<PgpInfo>;
  resources?: ResourceResult[];
  revocation?: RevocationCheck;
  // a tsa block: the check of its own token
  tsa?: TsaCheck;
  time?: BlockTime;
  warnings: string[];
}

export interface VerifyResult {
  ok: boolean;
  signatures: BlockResult[];
  agreement: Agreement;
  warnings: string[];
  error?: string;
}

export interface LoadedList {
  ok: boolean;
  error?: string;
  // SPEC 5.10: fetched, but not a signed document with nothing after its last block
  untrusted?: string;
  body?: string;
  signatures?: BlockResult[];
}

export interface VerifyOptions extends ResolveOptions, ResourceCheckOptions {
  resolvers?: Record<string, Resolver>;
  checkTsa?: boolean;
  // SPEC 4.6: trust anchors for TSA certificates (DER or PEM); replaces the built-in DEFAULT_TSA_ROOTS
  tsaRoots?: TsaRootInput[];
  // trusted in addition to tsaRoots or, without it, to DEFAULT_TSA_ROOTS
  extraTsaRoots?: TsaRootInput[];
  // replaces the built-in token check, e.g. remoteTsaVerifier(); the imprint is H(data) with opts.hash
  tsaVerifier?: (token: string, data: Uint8Array, opts: TsaVerifyOptions & { hash?: HashAlg }) => Promise<TsaCheck>;
  checkRevocation?: boolean;
  now?: Date;
  skipAgreement?: boolean;
  // SPEC 5.10: signed lists (revocation lists, rosters) fetched during one call, by URL
  signedListCache?: Map<string, Promise<LoadedList>>;
}

const SUPPORTED_ALGS = new Set(Object.keys(ALGORITHM_KEY_TYPES));
const WEBAUTHN_KEYS = ["rp_id", "webauthn_authenticator_data", "webauthn_client_data"];

// SPEC 4.6: a tsa block carries no signer key, so only these fields mean something in it
const TSA_BLOCK_KEYS = new Set(["v", "method", "signer", "ts", "alg", "hash", "sig", "reason"]);
// SPEC 4.5: methods whose block may carry a snapshot of the public key

function validateSemantics(f: Record<string, string>): string | null {
  // SPEC 4.6: method tsa and alg rfc3161 only go together
  const isTsa = f.method === "tsa";
  if (isTsa !== (f.alg === "rfc3161")) return isTsa ? "method tsa requires alg rfc3161" : "alg rfc3161 requires method tsa";
  // SPEC 3.4: signers are compared exactly, so they must already be in canonical form
  if (KNOWN_METHODS.has(f.method!)) {
    const se = checkSignerId(f.method!, f.signer!);
    if (se) return se;
  }
  if (isTsa) {
    const extra = Object.keys(f).find((k) => !TSA_BLOCK_KEYS.has(k) && !k.startsWith("x_"));
    if (extra) return `field "${extra}" is not allowed with method tsa`;
    return null;
  }
  if (f.selector !== undefined && (f.method !== "dns" || !isSelector(f.selector))) return f.method !== "dns" ? "selector is only allowed with method dns" : "selector must be lower-case LDH labels and must not start with \"_\"";
  if (f.role !== undefined && !ROLE_RE.test(f.role)) return ROLE_RULE;
  if (f.display_name !== undefined) {
    const e = checkDisplayNameLength(f.display_name);
    if (e) return e;
  }
  // an unknown method is reported as unsupported later, not as a misplaced pubkey
  if (f.pubkey !== undefined && f.method === "pgp") return "pubkey is not allowed with method pgp";
  if (f.pubkey !== undefined && (f.method === "tofu" || KEY_SNAPSHOT_METHODS.has(f.method!))) {
    const kalg = f.pubkey.includes(":") ? f.pubkey.slice(0, f.pubkey.indexOf(":")) : "";
    const want = keyTypeFor(f.alg!);
    // an unknown alg is reported as unsupported later
    if (want && kalg !== want) return `pubkey key type "${kalg}" does not match alg "${f.alg}"`;
  }
  if (f.expires !== undefined && !isValidTimestamp(f.expires)) return `expires "${f.expires}" is not a valid YYYY-MM-DDTHH:MM:SSZ date-time`;
  if (f.revocation_url !== undefined && !/^https:\/\/\S+$/.test(f.revocation_url)) return "revocation_url must be an https:// URL";
  if (f.scope !== undefined && !parseScope(f.scope)) return "scope must list one section id per line, each id unique";
  if (f.require !== undefined) {
    const { errors } = parseRequire(f.require, 0);
    if (errors.length) return errors.join("; ");
  }
  if (f.resources !== undefined) {
    const { errors } = parseResources(f.resources);
    if (errors.length) return errors.join("; ");
  }
  // SPEC 4.3: method pgp and alg openpgp only go together
  const isPgp = f.method === "pgp";
  if (isPgp !== (f.alg === "openpgp")) return isPgp ? "method pgp requires alg openpgp" : "alg openpgp requires method pgp";
  if (isPgp && (!f.fpr || !FPR_RE.test(f.fpr))) return "pgp requires fpr: 40 or 64 upper-case hex digits";
  const isWebAuthn = f.alg === "webauthn-es256";
  for (const k of WEBAUTHN_KEYS) {
    if (isWebAuthn && f[k] === undefined) return `alg webauthn-es256 requires "${k}"`;
    if (!isWebAuthn && f[k] !== undefined) return `"${k}" is only allowed with alg webauthn-es256`;
  }
  if (isWebAuthn && !isRpId(f.rp_id!)) return "rp_id must be a lower-case domain name";
  return null;
}

// advice for blocks written in an older format; verdicts do not change (CLI_SPEC, hints)
export function legacyHints(block: Pick<ParsedBlock, "fields" | "raw">): string[] {
  const f = block.fields;
  const out: string[] = [];
  if (f.v !== undefined && /^0\.0\.[0-9]+$/.test(f.v)) out.push(`format ${f.v} is not supported by format 0.1 verifiers; verify this document with mdsig v0.0.5`);
  if (f.tsa_token !== undefined || f.tsa_url !== undefined) out.push("tsa_token and tsa_url were removed in format 0.1; a timestamp is a separate tsa block (mdsig timestamp)");
  if (f.scope !== undefined && /section:|,/.test(f.scope)) out.push('scope lists one section id per line without "section:" (format 0.1)');
  if (f.resources !== undefined && /^ *sha256:[0-9a-f]{64} /m.test(f.resources)) out.push('resources lines are "<ref> hash=sha256:<hex>" (format 0.1)');
  if (f.require !== undefined) out.push(...parseRequire(f.require).hints);
  if (block.raw.includes("\t")) out.push("tabs are not allowed in a signature block; use spaces");
  return [...new Set(out)].map((h) => `hint: ${h}`);
}

// --- signed lists (SPEC 5.10)

async function loadList(url: string, opts: VerifyOptions): Promise<LoadedList> {
  const cache = opts.signedListCache ?? new Map<string, Promise<LoadedList>>();
  let p = cache.get(url);
  if (!p) {
    p = (async () => {
      const fetched: FetchedList = await fetchSignedList(url, opts.fetch ?? globalThis.fetch, new Map());
      if (!fetched.ok) return { ok: false, error: fetched.error };
      // SPEC 5.10: no revocation, no resources, no agreement, so a list never leads to another list
      const r = await verifyDocument(fetched.text!, { ...opts, checkRevocation: false, fetchResources: false, loadResource: undefined, tofuStore: undefined, skipAgreement: true });
      if (r.error) return { ok: true, untrusted: `the list does not verify: ${r.error}` };
      return { ok: true, body: parseDocument(fetched.text!).body, signatures: r.signatures };
    })();
    cache.set(url, p);
  }
  return p;
}

type TrustedList = { ok: true; entries: Set<string> } | { ok: false; failure: "network" | "not-found"; error: string };

// SPEC 5.10: trusted only with a valid unscoped block from the expected issuer
async function trustedList(url: string, type: SignedListType, isIssuer: (s: BlockResult) => boolean, opts: VerifyOptions): Promise<TrustedList> {
  const l = await loadList(url, opts);
  if (!l.ok) return { ok: false, failure: "network", error: l.error! };
  if (l.untrusted) return { ok: false, failure: "not-found", error: `${url}: ${l.untrusted}` };
  if (!l.signatures!.some((s) => s.status === "valid" && s.fields.scope === undefined && isIssuer(s))) return { ok: false, failure: "not-found", error: `${url} is not signed by the expected issuer` };
  const p = parseSignedList(l.body!, type);
  if (!p.ok) return { ok: false, failure: "not-found", error: `${url}: ${p.error}` };
  return { ok: true, entries: new Set(p.entries) };
}

// SPEC 5.9: computed from the payload, because sig bytes can be changed without the key
export async function revocationId(fields: Record<string, string>): Promise<string> {
  return toHex(await sha256(signedPayload(fields)));
}

async function checkRevocation(f: Record<string, string>, opts: VerifyOptions): Promise<RevocationCheck> {
  const url = f.revocation_url!;
  if (opts.offline) return { status: "not-checked", detail: "revocation list not fetched (offline)" };
  if (opts.checkRevocation === false) return { status: "not-checked", detail: "revocation check disabled" };
  // SPEC 5.9: same method:signer; tofu ids are self-asserted, so also the same key
  const list = await trustedList(url, "revocation", (s) => s.fields.method === f.method && s.fields.signer === f.signer && (f.method !== "tofu" || (!!s.fields.pubkey && sameKeyValue(s.fields.pubkey, f.pubkey ?? ""))), opts);
  if (!list.ok) return { status: "not-checked", detail: list.error, failure: list.failure };
  const id = await revocationId(f);
  return list.entries.has(id) ? { status: "revoked", detail: `sha256:${id} is on the signer's revocation list` } : { status: "not-revoked" };
}

// --- rosters (SPEC 5.8 member_of)


async function lookupMemberships(queries: { roster: string; id: string }[], opts: VerifyOptions, warnings: string[]): Promise<Map<string, Membership>> {
  const out = new Map<string, Membership>();
  const key = (roster: string, id: string) => `${roster}\n${id}`;
  const rosters = [...new Set(queries.map((q) => q.roster))];
  if (opts.offline) {
    for (const q of queries) out.set(key(q.roster, q.id), "unavailable");
    if (queries.length) warnings.push("member_of: rosters not consulted (offline)");
    return out;
  }
  // SPEC 5.8.10: 8 https roster URLs and 256 lookups (URL fetches and DNS queries together); beyond that the agreement is undetermined
  const httpsRosters = rosters.filter((r) => r.startsWith("https:")).length;
  const lookups = httpsRosters + queries.filter((q) => q.roster.startsWith("dns:")).length;
  if (httpsRosters > MAX_ROSTERS || lookups > MAX_ROSTER_QUERIES) {
    warnings.push(`member_of: ${httpsRosters} roster URLs and ${lookups} lookups exceed the limits (${MAX_ROSTERS} URLs, ${MAX_ROSTER_QUERIES} lookups)`);
    for (const q of queries) out.set(key(q.roster, q.id), "unavailable");
    return out;
  }
  for (const roster of rosters) {
    const ref = parseRosterRef(roster)!;
    const ids = queries.filter((q) => q.roster === roster).map((q) => q.id);
    if (ref.kind === "dns") {
      for (const id of ids) out.set(key(roster, id), await lookupDnsMember(id, ref.domain, opts));
      continue;
    }
    // SPEC 5.8.8: the issuer is the host of the URL as written, not of a redirect target
    const list = await trustedList(ref.url, "members", (s) => s.fields.method === "dns" && s.fields.signer === ref.host, opts);
    if (!list.ok) warnings.push(`member_of: roster ${roster} cannot be used: ${list.error}`);
    for (const id of ids) out.set(key(roster, id), list.ok ? (list.entries.has(id) ? "member" : "not-member") : "unavailable");
  }
  return out;
}

// --- blocks

// SPEC 5.4; same steps as verifyBlock in verify_block.go
interface BlockFailure {
  status: BlockStatus;
  code: BlockCode;
  message: string;
}

const failure = (status: BlockStatus, code: BlockCode, message: string): BlockFailure => ({ status, code, message });

interface BlockCheck {
  readonly text: string;
  readonly block: ParsedBlock;
  readonly f: Record<string, string>;
  readonly opts: VerifyOptions;
  readonly r: BlockResult;
  hashAlg: HashAlg;
  alg: string;
  sig: Uint8Array;
  payload: Uint8Array;
  webauthn?: { authData: Uint8Array; clientData: Uint8Array };
  snapshot?: CandidateKey; // SPEC 4.5
  keys: CandidateKey[];
  notPublished?: string;
  tofuStatus?: TofuStatus;
}

type BlockStep = (c: BlockCheck) => BlockFailure | undefined | Promise<BlockFailure | undefined>;

export async function verifyBlock(text: string, block: ParsedBlock, opts: VerifyOptions = {}): Promise<BlockResult> {
  const f = block.fields;
  const c: BlockCheck = {
    text, block, f, opts,
    r: { index: block.index, line: block.line, status: "valid", fields: f, warnings: [] },
    hashAlg: "sha256", alg: "", sig: new Uint8Array(), payload: new Uint8Array(), keys: [],
  };
  const fail = (fl: BlockFailure): BlockResult => {
    if (fl.status === "malformed" || fl.status === "unsupported") c.r.warnings.push(...legacyHints(block));
    return Object.assign(c.r, fl);
  };
  const run = async (steps: BlockStep[]): Promise<BlockFailure | undefined> => {
    for (const step of steps) {
      const fl = await step(c);
      if (fl) return fl;
    }
    return undefined;
  };
  const early = await run([checkFields, checkHash]);
  if (early) return fail(early);
  // SPEC 4.6: a tsa block is checked against its token; there is no key to resolve
  if (f.method === "tsa") return verifyTsaBlock(c.r, f, c.hashAlg, opts, (status, code, message) => fail(failure(status, code, message)));
  const fl = await run([decodeSignature, checkKeySnapshot, resolveKeys, checkSignature, checkTofu, checkExpiry, checkBlockResources, checkBlockRevocation, checkKeyPublished]);
  if (fl) return fail(fl);
  await recordTofu(c);
  return c.r;
}

function checkFields({ f, block, r }: BlockCheck): BlockFailure | undefined {
  // SPEC 5.4 step 1: an unknown version comes first, so fields added by later formats read as "unsupported", not "malformed"
  if (f.v !== undefined && !block.errors.includes(`duplicate key "v"`) && !SUPPORTED_VERSIONS.has(f.v)) return failure("unsupported", "unsupported-version", `unsupported version "${f.v}"`);
  if (block.unknownKeys?.length) return failure("malformed", "unknown-field", block.errors.join("; "));
  if (block.errors.length) return failure("malformed", "malformed", block.errors.join("; "));
  if (!TS_RE.test(f.ts!)) r.warnings.push(`ts "${f.ts}" is not in YYYY-MM-DDTHH:MM:SSZ form`);
  const sem = validateSemantics(f);
  if (sem) return failure("malformed", "malformed", sem);
  // SPEC 5.7: a resource hash prefix this version does not define
  const resHash = f.resources !== undefined ? parseResources(f.resources).unsupportedHash : undefined;
  if (resHash) return failure("unsupported", "unsupported-hash", `unsupported resource hash "${resHash}"`);
  return undefined;
}

async function checkHash(c: BlockCheck): Promise<BlockFailure | undefined> {
  const { f, r } = c;
  const hi = f.hash!.indexOf(":");
  const hashAlg = f.hash!.slice(0, hi);
  if (hi < 0 || !isSupportedHash(hashAlg)) return failure("unsupported", "unsupported-hash", `unsupported hash "${f.hash}"`);
  c.hashAlg = hashAlg;
  const slice = c.text.slice(0, c.block.start);
  let input: Uint8Array;
  if (f.scope !== undefined) {
    const sc = scopedHashInput(slice, f.scope);
    if (!sc.ok) return failure(sc.code === "malformed" ? "malformed" : "invalid", sc.code, sc.message);
    input = utf8(sc.input);
    r.partial = { sections: sc.ids };
  } else {
    input = normalizedBytes(slice);
  }
  r.computedHash = `${hashAlg}:${toHex(await digest(hashAlg, input))}`;
  // SPEC 5.3: uppercase hex is rejected, not normalized
  r.hashOk = r.computedHash === f.hash!.toLowerCase() && f.hash === f.hash!.toLowerCase();
  if (!r.hashOk) return failure("invalid", "hash-mismatch", r.partial ? "a signed section was modified after this signature" : "document content was modified after this signature");
  return undefined;
}

async function decodeSignature(c: BlockCheck): Promise<BlockFailure | undefined> {
  const { f, r } = c;
  c.alg = f.alg!;
  if (!SUPPORTED_ALGS.has(c.alg)) return failure("unsupported", "unsupported-alg", `unsupported alg "${c.alg}"`);
  const sigText = unfoldBinary(f.sig!);
  if (!sigText.startsWith("base64:")) return failure("malformed", "malformed", 'sig must start with "base64:"');
  try {
    c.sig = fromBase64(sigText.slice(7));
  } catch {
    return failure("malformed", "malformed", "sig is not valid base64");
  }
  if (c.alg === "openpgp") {
    const pre = checkSignaturePacket(c.sig, f.fpr!);
    if (!pre.ok) return failure(pre.status, pre.code, pre.message);
  }
  c.payload = signedPayload(f);
  if (c.alg === "webauthn-es256") {
    const wa = await checkWebAuthnData(f, c.payload);
    if (wa.info) r.webauthn = wa.info;
    if (!wa.ok) return failure(wa.code === "malformed" ? "malformed" : "invalid", wa.code, wa.message);
    c.webauthn = { authData: wa.authData!, clientData: wa.clientData! };
    if (wa.info.rpId === "localhost") r.warnings.push("webauthn: rp_id is localhost (development signature)");
  }
  return undefined;
}

// ed25519 and webauthn-es256; a string is a malformed signature
async function findKey(c: BlockCheck, cands: CandidateKey[]): Promise<CandidateKey | undefined | string> {
  try {
    for (const k of cands) {
      if (c.webauthn ? await verifyWebAuthnSignature(k.key, c.sig, c.webauthn.authData, c.webauthn.clientData) : await ed25519Verify(k.key, c.sig, c.payload)) return k;
    }
  } catch (e) {
    return (e as Error).message;
  }
  return undefined;
}

// SPEC 4.5: a key snapshot is checked first, so a bad signature is invalid even when the published key cannot be reached
async function checkKeySnapshot(c: BlockCheck): Promise<BlockFailure | undefined> {
  if (c.f.pubkey === undefined || !KEY_SNAPSHOT_METHODS.has(c.f.method!)) return undefined;
  const s = await keySnapshot(c.f, c.alg);
  if (typeof s === "string") return failure("malformed", "malformed", s);
  const m = await findKey(c, [s]);
  if (typeof m === "string") return failure("malformed", "malformed", m);
  if (!m) return failure("invalid", "bad-signature", "signature does not verify with the embedded key");
  c.snapshot = s;
  return undefined;
}

async function resolveKeys(c: BlockCheck): Promise<BlockFailure | undefined> {
  const { f, opts } = c;
  const resolver = (opts.resolvers ?? {})[f.method!] ?? DEFAULT_RESOLVERS[f.method!];
  if (!resolver) return failure("unsupported", "unsupported-method", `unknown method "${f.method}"`);
  try {
    const res = await resolver(f, opts);
    c.keys = res.keys.filter((k) => k.alg === keyTypeFor(c.alg));
    c.r.warnings.push(...res.warnings);
  } catch (e) {
    if (!(e instanceof ResolutionError)) return failure("unresolved", "network", (e as Error).message);
    if (e.kind === "unsupported") return failure("unsupported", "unsupported-method", e.message);
    if (e.kind === "malformed") return failure("malformed", "malformed", e.message);
    if (e.kind !== "not-found" || !c.snapshot) return failure("unresolved", e.kind, e.message);
    c.notPublished = e.message;
  }
  const snapshot = c.snapshot;
  if (snapshot) {
    const published = c.keys.find((k) => bytesEqual(k.key, snapshot.key));
    if (published) c.keys = [published];
    else {
      c.notPublished ??= `${f.signer} does not publish the embedded key now`;
      c.keys = [snapshot];
    }
  }
  return undefined;
}

async function checkSignature(c: BlockCheck): Promise<BlockFailure | undefined> {
  const { f, r, keys } = c;
  let matched: CandidateKey | undefined;
  if (c.alg === "openpgp") {
    const now = Math.floor((c.opts.now ?? new Date()).getTime() / 1000);
    const certs = keys.map((k) => ({ bytes: k.key, source: k.source.split(" ")[0] as PgpAttempt["source"] }));
    const chk = await verifyPgpSignature(c.sig, f, c.payload, certs, now);
    if (chk.info) r.pgp = chk.info;
    if (chk.status !== "valid") return failure(chk.status, chk.code, chk.message);
    r.warnings.push(...chk.warnings);
    matched = keys.find((k) => k.source.startsWith(chk.info.keySource)) ?? keys[0];
  } else {
    const m = await findKey(c, keys);
    if (typeof m === "string") return failure("malformed", "malformed", m);
    matched = m;
  }
  if (!matched) return failure("invalid", "bad-signature", c.snapshot ? "signature does not verify with the embedded key" : "signature does not verify with the signer's key(s)");
  r.key = { source: matched.source };
  return undefined;
}

// SPEC 4.4: a stored tofu binding must match, and is only written once the whole block verified (recordTofu)
async function checkTofu(c: BlockCheck): Promise<BlockFailure | undefined> {
  const { f, opts } = c;
  if (f.method !== "tofu" || !f.pubkey || !opts.tofuStore) return undefined;
  // SPEC 4.4: an unconfirmed key from an earlier block of this document counts as recorded for the blocks after it
  const unconfirmed = PENDING_TOFU.get(opts)?.get(f.signer!);
  const prev = unconfirmed ?? (await opts.tofuStore.get(f.signer!));
  if (prev !== undefined && prev !== f.pubkey && !opts.acceptNewTofuKey) return failure("invalid", "key-changed", `tofu: the key for signer "${f.signer}" differs from the ${unconfirmed ? "one in an earlier signature" : "stored one"} (${prev})`);
  c.tofuStatus = prev === undefined || (unconfirmed !== undefined && unconfirmed === f.pubkey) ? "new" : prev === f.pubkey ? "known" : "replaced";
  return undefined;
}

function checkExpiry({ f, opts }: BlockCheck): BlockFailure | undefined {
  if (f.expires && (opts.now ?? new Date()).getTime() > Date.parse(f.expires)) return failure("invalid", "expired", `signature expired at ${f.expires}`);
  return undefined;
}

async function checkBlockResources({ f, r, opts }: BlockCheck): Promise<BlockFailure | undefined> {
  if (!f.resources) return undefined;
  r.resources = await checkResources(parseResources(f.resources).entries, opts);
  const bad = r.resources.find((x) => x.status === "mismatch");
  if (bad) return failure("invalid", "resource-mismatch", `resource ${bad.ref} does not match its hash`);
  const missing = r.resources.find((x) => x.status === "missing");
  if (missing) return failure("invalid", "resource-missing", `resource ${missing.ref} is missing`);
  const unreachable = r.resources.find((x) => x.status === "unreachable");
  if (unreachable) return failure("unresolved", "network", `resource ${unreachable.ref} could not be fetched: ${unreachable.detail}`);
  const unchecked = r.resources.filter((x) => x.status === "not-checked");
  if (unchecked.length) r.warnings.push(`${unchecked.length} resource(s) not checked: ${unchecked.map((x) => x.ref).join(", ")}`);
  return undefined;
}

async function checkBlockRevocation({ f, r, opts }: BlockCheck): Promise<BlockFailure | undefined> {
  if (!f.revocation_url) return undefined;
  const rev = await checkRevocation(f, opts);
  r.revocation = rev;
  if (rev.status === "revoked") return failure("invalid", "revoked", `signature was revoked by its signer (${f.revocation_url})`);
  // SPEC 5.9 step 4: blocking the fetch must not hide a revocation
  if (rev.failure) return failure("unresolved", rev.failure, `revocation list could not be checked: ${rev.detail}`);
  if (rev.status === "not-checked") r.warnings.push(`revocation not checked: ${rev.detail}`);
  return undefined;
}

// SPEC 4.5: the signature holds with the embedded key, but nobody vouches for that key now; verifyDocument adds T(k)
function checkKeyPublished({ f, r, notPublished }: BlockCheck): BlockFailure | undefined {
  if (r.partial) r.warnings.push(`partial signature: covers only section(s) ${r.partial.sections.join(", ")}`);
  if (notPublished) return failure("unresolved", "key-not-published", `the signature verifies with the embedded key, which ${f.signer} does not publish now (${notPublished})`);
  return undefined;
}

async function recordTofu({ f, r, opts, tofuStatus }: BlockCheck): Promise<void> {
  if (!tofuStatus) return;
  r.tofu = { status: tofuStatus, fingerprint: await keyFingerprint(f.pubkey!) };
  if (tofuStatus === "new" && opts.confirmNewTofuKeys) PENDING_TOFU.get(opts)?.set(f.signer!, f.pubkey!);
  else if (tofuStatus !== "known") await opts.tofuStore!.set(f.signer!, f.pubkey!);
}

async function keySnapshot(f: Record<string, string>, alg: string): Promise<CandidateKey | string> {
  const pk = f.pubkey!;
  const i = pk.indexOf(":");
  const kalg = i < 0 ? "" : pk.slice(0, i);
  if (kalg !== keyTypeFor(alg)) return `pubkey key type "${kalg}" does not match alg "${alg}"`;
  let key: Uint8Array;
  try {
    key = decodePublicKey(kalg, fromBase64(pk.slice(i + 1)));
  } catch (e) {
    return `invalid pubkey: ${(e as Error).message}`;
  }
  // SPEC 4.2: key_fp names a key, so it has to name this one
  if (f.method === "git-hosting" && f.key_fp !== undefined && kalg === "ed25519" && (await sshFingerprint(key)) !== f.key_fp) return "key_fp does not match the embedded pubkey";
  return { alg: kalg, key, source: "embedded pubkey" };
}

async function verifyTsaBlock(r: BlockResult, f: Record<string, string>, hashAlg: HashAlg, opts: VerifyOptions, fail: (status: BlockStatus, code: BlockCode, message: string) => BlockResult): Promise<BlockResult> {
  let token: string;
  try {
    await decodePrefixedBinary(unfoldBinary(f.sig!));
    token = unfoldBinary(f.sig!);
  } catch (e) {
    return fail("malformed", "malformed", `sig is not a timestamp token: ${(e as Error).message}`);
  }
  const tsaOpts = { roots: opts.tsaRoots, extraRoots: opts.extraTsaRoots };
  const payload = signedPayload(f);
  // SPEC 4.6: the token's imprint is the digest of the signed payload, with the block's hash algorithm
  try {
    r.tsa = opts.tsaVerifier
      ? await opts.tsaVerifier(token, payload, { ...tsaOpts, hash: hashAlg })
      : await checkTimestampOver(token, await digest(hashAlg, payload), hashAlg, tsaOpts, `message imprint does not match ${hashAlg.toUpperCase()}(payload)`);
  } catch (e) {
    r.tsa = { status: "error", verified: false, detail: (e as Error).message };
  }
  // SPEC 4.6: a time is evidence only when the token was verified
  if (!r.tsa.verified) {
    delete r.tsa.genTime;
    delete r.tsa.accuracyMs;
  }
  if (r.tsa.status === "mismatch") return fail("invalid", "bad-signature", `timestamp token does not cover this block: ${r.tsa.detail}`);
  if (r.tsa.status === "error" || !r.tsa.verified) {
    // a token whose imprint matched but whose TSA cannot be trusted is unresolved, like a key that was not found
    if (r.tsa.detail.startsWith("imprint matched") || r.tsa.status === "ok") return fail("unresolved", "not-found", `timestamp could not be verified: ${r.tsa.detail}`);
    // an outside verifier that fails says nothing about the token
    if (opts.tsaVerifier) return fail("unresolved", "network", `timestamp could not be verified: ${r.tsa.detail}`);
    return fail("invalid", "bad-signature", `timestamp token is unusable: ${r.tsa.detail}`);
  }
  r.key = { source: `TSA ${r.tsa.signer}` };
  return r;
}

// --- T(k) (SPEC 4.6)

// milliseconds since the epoch; a fraction finer than 1 ms is rounded up, so the bound stays an upper bound
export function genTimeMs(genTime: string): number {
  const m = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z$/.exec(genTime);
  if (!m) return NaN;
  const base = Date.parse(m[1]! + "Z");
  const frac = m[2] ?? "";
  const ms = Number((frac + "000").slice(0, 3));
  const rest = /[1-9]/.test(frac.slice(3)) ? 1 : 0;
  return base + ms + rest;
}

export function formatTimeMs(ms: number): string {
  const s = new Date(ms).toISOString();
  return s.endsWith(".000Z") ? s.replace(/\.000Z$/, "Z") : s;
}

function blockTimes(sigs: BlockResult[]): void {
  for (const k of sigs) {
    let best: BlockTime | undefined;
    let bestMs = Infinity;
    for (const j of sigs) {
      if (j.index <= k.index || j.fields.method !== "tsa" || j.status !== "valid" || !j.tsa?.verified || !j.tsa.genTime) continue;
      const t = genTimeMs(j.tsa.genTime) + (j.tsa.accuracyMs ?? 0);
      if (t < bestMs) {
        bestMs = t;
        best = { at: formatTimeMs(t), block: j.index, genTime: j.tsa.genTime, accuracyMs: j.tsa.accuracyMs ?? 0, ...(j.tsa.signer ? { signer: j.tsa.signer } : {}) };
      }
    }
    if (best) k.time = best;
  }
}


const PENDING_TOFU = new WeakMap<VerifyOptions, Map<string, string>>();

export async function verifyDocument(text: string, opts: VerifyOptions = {}): Promise<VerifyResult> {
  const doc = parseDocument(text);
  const warnings: string[] = [];
  const none: Agreement = { status: "none", required: [], missing: [], violations: [], next: [], satisfied: [], declarations: [] };
  if (doc.chain.length > MAX_CHAIN_BLOCKS) return { ok: false, signatures: [], agreement: none, warnings, error: `too many signature blocks (${doc.chain.length}; the limit is ${MAX_CHAIN_BLOCKS})` };
  if (doc.chain.length === 0) {
    return {
      ok: false,
      signatures: [],
      agreement: none,
      warnings,
      error: doc.strayMarker
        ? `unsigned content after the last signature (signature block at line ${doc.strayMarkerLine} is followed by other text)`
        : "no signatures found",
    };
  }
  if (doc.strayMarker) warnings.push(`line ${doc.strayMarkerLine}: an md-signature marker inside the body is treated as document content, not as a signature`);
  // SPEC 5.5: a renderer shows every block of such a document as code
  if (doc.unclosedFence) warnings.push("the body ends inside an open code fence, so Markdown renderers show the signature blocks as code");
  warnings.push(...findSignatureMarker(doc.body).warnings);
  const o: VerifyOptions = { ...opts, signedListCache: opts.signedListCache ?? new Map() };
  if (o.tofuStore && o.confirmNewTofuKeys) PENDING_TOFU.set(o, new Map());
  const signatures: BlockResult[] = [];
  for (const b of doc.chain) signatures.push(await verifyBlock(doc.text, b, o));

  if (o.checkTsa !== false) blockTimes(signatures);
  for (const s of signatures) {
    if (s.code === "key-not-published" && s.time) s.message += `; the signature existed at ${s.time.at} (TSA, block #${s.time.block})`;
  }

  let agreement = none;
  if (!opts.skipAgreement) {
    const blocks = signatures.map((s) => ({ index: s.index, status: s.status, code: s.code, fields: s.fields, userVerified: s.webauthn?.userVerified }));
    const memberships = await lookupMemberships(membershipQueries(blocks), o, warnings);
    agreement = evaluateAgreement(blocks, (roster, id) => memberships.get(`${roster}\n${id}`) ?? "unavailable");
  }
  // SPEC 5.4, 5.8.9: a violated, undetermined, or unsupported agreement is not a success
  const ok = signatures.every((s) => s.status === "valid") && !["violated", "undetermined", "unsupported"].includes(agreement.status);
  return { ok, signatures, agreement, warnings };
}
