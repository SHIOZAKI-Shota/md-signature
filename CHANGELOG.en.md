# Changelog

[日本語](CHANGELOG.md)

Releases of the `mdsig` CLI, the Go library `mdsig.dev/mdsig`, and `@mdsig/core` share one version number. The signature format has its own version, shown in parentheses.

## Unreleased (format 0.1)

### Added

- `mdsig completion bash|zsh|fish|powershell` prints a Tab completion script for the shell. Besides commands and flags, it completes values such as `--method`, Markdown files, and the stored signers of `known remove`. The release archives include the scripts for bash, zsh, and fish.
- `--help` and `help` are available in Japanese. The descriptions of commands and flags, default values, usage error messages, and messages such as a missing file are printed in the UI language, and the main commands have examples.
- `mdsig sign -m pgp` with an RSA key prints a hint that an Ed25519 key gives a shorter signature. The public-key algorithm of the signature packet is available as `SignResult.PGPAlgorithm` in Go.
- Method lists: `KNOWN_METHODS`, `SIGNER_METHODS`, `KEY_SNAPSHOT_METHODS`, and `USER_VERIFIED_METHODS` in TS (`REQUIRE_METHODS` and `HANDOFF_METHODS` as before), and `SignerMethods` in Go. Role checks: `ROLE_RULE` in TS and `CheckRole` in Go. SPEC 6.2 gained a note on key types and the length of `sig` (informative; the verification rules do not change).

### Changed

- The definitions of methods, algorithms, hashes, and limits live in `mdsig/registry.json`; `npm run build:registry` generates the TS (`src/registry.ts`) and Go (`mdsig/registry_gen.go`) definitions from it, and both test suites catch a stale file. No value changes.
- A role that breaks the rule now gives one message, `role must be one word: [a-z0-9][a-z0-9._-]*` (prefixed with `require line N: ` in require values, followed by `, got "…"` when signing).
- Block verification (`verifyBlock`), require parsing and evaluation, signature preparation, and the CLI `sign` and `revoke` commands are split into the same steps in TS and Go. Behavior does not change. The flags that `verify`, `render`, and `serve`, or `sign` and `revoke`, share have one description.
- The website moved to a separate repository. The pages to read (top, documentation, getting started) stay at https://mdsig.dev/; the playground, the editor, the key directory, and the signing page are served from https://keys.mdsig.dev/. Old URLs such as `mdsig.dev/playground/` redirect to the new ones. The passkey RP ID becomes `keys.mdsig.dev`, so passkeys made on the old playground (`mdsig.dev`) do not work on the new pages. Existing signatures stay verifiable.
- Removed `npm run build:docs` and the generation of `docs/tsa-roots.json` from `packages/core`.

### Fixed

- The signing-page check `payloadMatchesKey` / `PayloadMatchesKey` compared the payload's `pubkey` as a string. It now compares decoded key bytes, as SPEC 3.4 says, so the raw and SPKI forms of the same key match. Before, a valid request whose key differed only in form was refused.

## 0.1.2 (format 0.1), 2026-11-28

### Added

- A key in a key directory can now be removed at once with a signature by that key. Only the signing key is removed, without a confirmation email. Removal by email stays for cases such as a lost key.
  - TypeScript: `createRemoval`, `verifyRemoval`, `removeWithKey`, and `removalMessage` (the signed content is `md-signature/keydir/remove/v1`, the challenge, and the address, kept apart from registration proofs), plus `discoverablePasskeySigner`, which signs with a passkey whose public key is not known.
  - Go: `RemoveKeyWithProof`. CLI: `mdsig directory remove --email <addr> --with-key` (`--with-key=<file>` names the private key).

### Changed

- `mdsig directory register --label` is now described as "sent to the directory (whether it is shown depends on the directory)". keys.mdsig.dev does not show labels in confirmation emails.

## 0.1.1 (format 0.1), 2026-11-28

### Breaking changes

- A local resource reference whose decoded form contains `:` is now malformed, because on Windows a name such as `notes.txt:hidden` refers to an alternate data stream (SPEC 5.7).

### Added

- Each agreement declaration now reports the status of each step, `steps` (signers needed, signers counted, whether the step is complete, the step it waits for, and the assignment of each line). In JSON this is `declarations[].steps` (CLI_SPEC 5).
- New rejection reason `unresolved`. Unresolved blocks used to be reported as `not-valid`; they can now be told apart from blocks that are invalid, for example after tampering (SPEC 5.8.9).
- `documentVerdict` / `DocumentVerdict` give the verdict on a whole document, following the exit codes of CLI_SPEC 4. The CLI uses it.
- `serializeRequire` (the inverse of `parseRequire`) and `checkSignInput`, which checks signing-form input before signing (signer canonicalization, display name, and the explanation and errors of `require`).
- `localizeMessage` / `LocalizeMessage` turn user-facing messages into Japanese. One catalog, `mdsig/messages_ja.json`, is shared by TypeScript and Go. In Japanese, the CLI shows warnings, verdict details, and errors in Japanese (`--json` stays English).
- `findHiddenCharacters` finds characters that do not show on screen, and `HIDDEN_CHARACTER_RE` matches them for display. They are the class of SPEC 3.2 rule 4 (without tab and line breaks), noncharacters, and characters such as variation selectors and Hangul fillers. Emoji sequences (ZWJ), the tag characters of flag emoji, ZWJ and ZWNJ inside words of Arabic or Indic scripts, and variation selectors get a `context`, so a tool can report only the ones without one, such as tag characters or a ZWJ hidden in a Latin word (SPEC 9.5).
- `documentLayout` gives the line spans of the blocks, what each block covers (including `scope` sections), and the text no signature covers. `describeRequirement` describes one requirement line in English or Japanese.
- `@mdsig/core` now ships the cross-implementation vectors (`@mdsig/core/examples/*`), and `vectorOptions` (`@mdsig/core/testing`) builds the test keys and network stubs for them.

## 0.1.0 (format 0.1), 2026-11-27

Format 0.1 is a breaking cleanup made while there are still few users. Blocks written by 0.0.x releases do not verify with this release and cannot be co-signed with it.

### Breaking changes

- `v` must be `0.1`. Blocks with `v: 0.0.1`, `0.0.2`, or `0.0.4` are `unsupported-version`, and the verifier prints a hint to use mdsig v0.0.5. The format version now changes only with incompatible changes and becomes `1` when the specification is published as an RFC (SPEC 3.3).
- `alg` is required. `hash` and `alg` no longer have defaults.
- Values may not contain `-->`, `--!>`, or `<!--`. `--` alone is allowed again, so internationalized domain names (`xn--…`) can be signers. Values also reject characters of general category Cf, Zl, Zp, and noncharacters (zero-width characters, tag characters), not only C0/C1 controls and bidi controls (SPEC 3.2).
- A continuation line with trailing whitespace is malformed; parsers used to strip it silently. Whitespace after the two-space indent is part of the value.
- `role` is a single word matching `[a-z0-9][a-z0-9._-]*`.
- Signer identifiers are compared exactly, in a canonical form: lower-case ASCII domains (`ldh-domain`, A-labels for IDNs), lower-case `git-hosting` user names, and no `*` anywhere. Non-canonical values are malformed. Generators lower-case ASCII input for every method except `tofu` (SPEC 3.4).
- `scope`, `resources`, and `require` use one list-line grammar: a target followed by `name=value` attributes, separated by single spaces (SPEC 3.5).
  - `scope`: one section id per line. The `section:` prefix and comma-separated values are gone.
  - `resources`: `<ref> hash=sha256:<hex>`, with the reference first. Local references are percent-decoded (write a space as `%20`); `%2F`, `%5C`, `%00`, `.` and `..` segments, and `./` prefixes are malformed (generators strip `./`).
  - `require`: see the next section.
- `require` was rewritten (SPEC 5.8):
  - `order mode=pending|guide|strict` replaces `order pending|guide|strict`.
  - `step` and `step any=<m>` replace `step <n>` and `step <n> any <m>`. Steps are numbered by position, and the lines of a step are written indented below it (indentation is optional when reading).
  - Roles are attributes: `dns:example.com role=approver`, not `dns:example.com approver`.
  - A step without `any` needs every line; one block counts for one line of a declaration. Blocks are assigned to lines deterministically by maximum matching (SPEC Appendix C), so the result no longer depends on the order the verifier tries lines in.
  - `order mode=strict` may not be combined with pattern lines (anyone could sign early and cause a violation that cannot be undone).
- Timestamps live only in `tsa` blocks. The in-block fields `tsa_url` and `tsa_token` are removed. `mdsig sign --tsa` and `tsaUrl` now append a `tsa` block after the signature block. The time of a block, `T(k)`, is the earliest `genTime` plus accuracy of a valid `tsa` block after it; the JSON `tsa` member of a signature, key-snapshot times, and the signature table all use it (SPEC 4.6).
- Revocation lists are signed lists: the entries are in a single code fence with the info string `mdsig-list`, starting with `type: revocation`, one `revoked: sha256:<hex>` per line. Lists are fetched over https only, up to 10 MB (SPEC 5.10).
- The `zstd+base64:` prefix is no longer reserved.
- Agreement statuses add `undetermined` (a roster or the network was needed and not available; exit code 3) and `unsupported` (a requirement uses a method or attribute the verifier does not know; exit code 1). In both cases `ok` is `false`.
- JSON (CLI_SPEC 5): requirement attributes are in an `attributes` object; missing requirements carry `rejected: [{index, reason}]` instead of `early`; new `next`, `satisfied`, and `declarations`; signatures carry `display_name`, and `tsa` carries `time` and `block`.
- Go: `ParseRequire(value, declaredBy)` returns `*ParsedRequire` (no version argument); `Requirement`, `MissingRequirement`, `OrderViolation`, and `Agreement` changed shape; `CheckTSAToken` and `RequestTimestamp` take the data to timestamp (the signed payload of the chain) instead of the `sig` bytes; `ResourceLoader` receives the decoded path. TypeScript changed in the same way.

### Added

- `require` attributes and patterns (SPEC 5.8.2, 5.8.3):
  - `user_verified`: the block is a passkey signature with UP and UV set. Signing tools ask the authenticator for user verification when a document requires it, and the signing-page handoff carries `user_verification=required` (CLI_SPEC 8).
  - `member_of=<https URL>` (a signed roster document, `type: members`) and `member_of=dns:<domain>` (one TXT record per member at `<label>._member._mdsig.<domain>`, `v=mdsig1; m=<method:signer>`).
  - `pubkey=` on `tofu` lines, recommended so that a self-chosen name cannot satisfy the line.
  - Patterns `dns:*`, `dns:*.<domain>`, `directory:*`, `directory:*@<domain>`, `pgp:*`, `pgp:*@<domain>`, `git-hosting:*`. Pattern lines never count the declaring signer.
- `display_name`: a self-declared name, at most 64 code points (RFC 8266 Nickname profile). Viewers must show it next to the verified signer and mark it as declared.
- Signature table: `<!-- mdsig:signatures -->` in the body marks where viewers draw a table built from the verified blocks. Nothing is written into the body, and the table is built outside the rendered body so body HTML cannot imitate it (SPEC 5.11, 9.5).
- CLI commands:
  - `mdsig render <file>` writes one HTML file with the verification summary, the body, and the signature table.
  - `mdsig require explain <value>` describes a `require` value step by step (`--json` available).
  - `mdsig member-record <method:signer> <domain>` prints the TXT record for a DNS roster; `--check` looks it up.
  - `mdsig sign --display-name`.
- Library: `signatureTable` / `SignatureTable`, `renderSignatureTableHtml` / `RenderSignatureTableHTML`, `explainRequire` / `ExplainRequire`, `memberRecordName` / `MemberRecordName`, `parseSignedList`, `CheckSignerID`, `CheckMemberRecord`.
- Hints for old syntax: positional roles, `order strict`, `step 1`, `section:` in `scope`, the old `resources` order, `tsa_token`, and `v: 0.0.x` produce a message that names the 0.1 form. The verdict does not change.
- A body that ends inside a code fence (which would show every signature block as code) is refused by signers and warned about by verifiers (SPEC 5.5).
- `AGENT_COMMERCE.md` (informative): using md-signature to sign and accept terms between AI agents, alongside LCP, x402, AP2, and PACT.
- SPEC sections on identifier normalization, privacy considerations (RFC 6973), implementation status (RFC 7942), IANA registries, and minimum limits (64 `require` lines, 16 steps, 8 roster URLs, 256 roster lookups, 100,000 list entries).
- `mdsig revoke` accepts `-m directory`.
- Go dependencies: `github.com/yuin/goldmark` (CLI only, for `mdsig render`) and `golang.org/x/text` (now a direct dependency of the library, for the Unicode normalization of `display_name`).

### Removed

- Verification of format 0.0.1, 0.0.2, and 0.0.4 blocks, including the rules that only applied to them (duplicate requirement lines, one block satisfying several lines).
- `tsa_url` and `tsa_token` fields; the `zstd+base64:` reservation.
- The `tsa_token` key in the `POST /v1/tsa` request body (renamed to `token`).
- Case-insensitive signer comparison (`sameSigner`).

### Migrating from 0.0.x

- Documents signed with 0.0.x cannot be re-signed or co-signed by others with this release: appending a 0.1 block leaves the earlier blocks `unsupported-version`, so the document never verifies. Keep verifying them with mdsig v0.0.5 or `@mdsig/core` 0.0.5.
- To carry on with such a document under 0.1, start a new signed document, for example one that binds the old file with `resources`.
- Scripts that pass `--require` need the new syntax: `--require "step"`, `--require "dns:example.com role=approver"`, `--require "step any=2"`, `--require "order mode=strict"`. `mdsig require explain` shows how a value reads.
- Scripts that read the JSON output should read requirement attributes from `attributes`, use `rejected` instead of `early`, and treat `undetermined` and `unsupported` as failures.
- Revocation lists must be re-published in the `mdsig-list` fence form and signed with format 0.1.
