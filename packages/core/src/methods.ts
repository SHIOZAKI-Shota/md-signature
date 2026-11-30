import { METHOD_TABLE, type MethodTraits } from "./registry.ts";

// --- methods (SPEC 4) and the rules that depend on the method

const methodsWhere = (keep: (m: MethodTraits) => boolean | undefined): ReadonlySet<string> =>
  new Set(METHOD_TABLE.filter(keep).map((m) => m.name));

export const KNOWN_METHODS = methodsWhere(() => true);
export const REQUIRE_METHODS = methodsWhere((m) => m.signerKey);
export const KEY_SNAPSHOT_METHODS = methodsWhere((m) => m.keySnapshot);
export const USER_VERIFIED_METHODS = methodsWhere((m) => m.userVerified);
export const HANDOFF_METHODS = methodsWhere((m) => m.handoff);
export const SIGNER_METHODS: readonly string[] = METHOD_TABLE.filter((m) => m.signerKey).map((m) => m.name);
