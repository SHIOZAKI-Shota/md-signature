package mdsig

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// --- one block (SPEC 5.4); same steps as verifyBlock in verify.ts

type blockFailure struct{ status, code, msg string }

func failure(status, code, msg string) *blockFailure { return &blockFailure{status, code, msg} }

type blockCheck struct {
	ctx   context.Context
	text  string
	block *ParsedBlock
	f     map[string]string
	opts  *VerifyOptions
	r     *BlockResult

	hashAlg      string
	alg          string
	sig          []byte
	payload      []byte
	webauthn     *webAuthnCheck
	snapshot     *CandidateKey // SPEC 4.5
	keys         []CandidateKey
	notPublished string
	tofuStatus   string
}

func verifyBlock(ctx context.Context, text string, block *ParsedBlock, opts *VerifyOptions) *BlockResult {
	if opts == nil {
		opts = &VerifyOptions{}
	}
	c := &blockCheck{ctx: ctx, text: text, block: block, f: block.Fields, opts: opts,
		r: &BlockResult{Index: block.Index, Line: block.Line, Status: StatusValid, Fields: block.Fields, Warnings: []string{}}}
	if fl := c.checkFields(); fl != nil {
		return c.fail(fl)
	}
	if fl := c.checkHash(); fl != nil {
		return c.fail(fl)
	}
	// SPEC 4.6: a tsa block is checked against its token; there is no key to resolve
	if c.f["method"] == "tsa" {
		return verifyTsaBlock(ctx, c.r, c.f, c.hashAlg, opts, func(status, code, msg string) *BlockResult {
			return c.fail(failure(status, code, msg))
		})
	}
	for _, step := range []func() *blockFailure{
		c.decodeSignature, c.checkKeySnapshot, c.resolveKeys, c.checkSignature,
		c.checkTofu, c.checkExpiry, c.checkBlockResources, c.checkBlockRevocation, c.checkKeyPublished,
	} {
		if fl := step(); fl != nil {
			return c.fail(fl)
		}
	}
	c.recordTofu()
	return c.r
}

func (c *blockCheck) fail(fl *blockFailure) *BlockResult {
	if fl.status == StatusMalformed || fl.status == StatusUnsupported {
		c.r.Warnings = append(c.r.Warnings, legacyHints(c.block)...)
	}
	c.r.Status, c.r.Code, c.r.Message = fl.status, fl.code, fl.msg
	return c.r
}

func (c *blockCheck) warn(msgs ...string) { c.r.Warnings = append(c.r.Warnings, msgs...) }

func (c *blockCheck) now() time.Time {
	if c.opts.Now.IsZero() {
		return time.Now()
	}
	return c.opts.Now
}

func (c *blockCheck) checkFields() *blockFailure {
	f, block := c.f, c.block
	// SPEC 5.4 step 1: an unknown version comes first, so fields added by later formats read as "unsupported", not "malformed"
	if v, ok := f["v"]; ok && !slices.Contains(block.Errors, `duplicate key "v"`) && !supportedVersions[v] {
		return failure(StatusUnsupported, "unsupported-version", fmt.Sprintf("unsupported version %q", v))
	}
	if len(block.UnknownKeys) > 0 {
		return failure(StatusMalformed, "unknown-field", strings.Join(block.Errors, "; "))
	}
	if len(block.Errors) > 0 {
		return failure(StatusMalformed, "malformed", strings.Join(block.Errors, "; "))
	}
	if !tsRe.MatchString(f["ts"]) {
		c.warn(fmt.Sprintf("ts %q is not in YYYY-MM-DDTHH:MM:SSZ form", f["ts"]))
	}
	if sem := validateSemantics(f); sem != "" {
		return failure(StatusMalformed, "malformed", sem)
	}
	// SPEC 5.7: a resource hash prefix this version does not define
	if v, ok := f["resources"]; ok {
		if _, _, uh := parseResources(v); uh != "" {
			return failure(StatusUnsupported, "unsupported-hash", fmt.Sprintf("unsupported resource hash %q", uh))
		}
	}
	return nil
}

func (c *blockCheck) checkHash() *blockFailure {
	h := c.f["hash"]
	hi := strings.IndexByte(h, ':')
	if hi < 0 || !IsSupportedHash(h[:hi]) {
		return failure(StatusUnsupported, "unsupported-hash", fmt.Sprintf("unsupported hash %q", h))
	}
	c.hashAlg = h[:hi]
	computed, partial, se := ComputeBlockHash(c.text, c.block, c.hashAlg)
	if se != nil {
		if se.Code == "malformed" {
			return failure(StatusMalformed, se.Code, se.Msg)
		}
		return failure(StatusInvalid, se.Code, se.Msg)
	}
	c.r.Partial = partial
	c.r.ComputedHash = computed
	// SPEC 5.3: uppercase hex is rejected, not normalized
	ok := computed == strings.ToLower(h) && h == strings.ToLower(h)
	c.r.HashOk = &ok
	switch {
	case ok:
		return nil
	case partial != nil:
		return failure(StatusInvalid, "hash-mismatch", "a signed section was modified after this signature")
	}
	return failure(StatusInvalid, "hash-mismatch", "document content was modified after this signature")
}

func (c *blockCheck) decodeSignature() *blockFailure {
	f := c.f
	c.alg = f["alg"]
	if _, ok := algorithmKeyTypes[c.alg]; !ok {
		return failure(StatusUnsupported, "unsupported-alg", fmt.Sprintf("unsupported alg %q", c.alg))
	}
	sigText := UnfoldBinary(f["sig"])
	if !strings.HasPrefix(sigText, "base64:") {
		return failure(StatusMalformed, "malformed", `sig must start with "base64:"`)
	}
	sig, err := fromBase64(sigText[7:])
	if err != nil {
		return failure(StatusMalformed, "malformed", "sig is not valid base64")
	}
	c.sig = sig
	if c.alg == "openpgp" {
		if pre := CheckPGPSignaturePacket(sig, f["fpr"]); !pre.OK {
			return failure(pre.Status, pre.Code, pre.Message)
		}
	}
	c.payload = SignedPayload(f)
	if c.alg == "webauthn-es256" {
		wa := checkWebAuthnData(f, c.payload)
		if wa.info != nil {
			c.r.WebAuthn = wa.info
		}
		if !wa.ok {
			if wa.code == "malformed" {
				return failure(StatusMalformed, wa.code, wa.msg)
			}
			return failure(StatusInvalid, wa.code, wa.msg)
		}
		c.webauthn = &wa
		if wa.info.RPID == "localhost" {
			c.warn("webauthn: rp_id is localhost (development signature)")
		}
	}
	return nil
}

// ed25519 and webauthn-es256; an error is a malformed signature
func (c *blockCheck) findKey(cands []CandidateKey) (*CandidateKey, error) {
	for i := range cands {
		if c.webauthn != nil {
			good, err := verifyWebAuthnSignature(cands[i].Key, c.sig, c.webauthn.authData, c.webauthn.clientData)
			if err != nil {
				return nil, err
			}
			if good {
				return &cands[i], nil
			}
		} else if ed25519Verify(cands[i].Key, c.sig, c.payload) {
			return &cands[i], nil
		}
	}
	return nil, nil
}

// SPEC 4.5: a key snapshot is checked first, so a bad signature is invalid even when the published key cannot be reached
func (c *blockCheck) checkKeySnapshot() *blockFailure {
	if _, ok := c.f["pubkey"]; !ok || !keySnapshotMethods[c.f["method"]] {
		return nil
	}
	s, msg := keySnapshot(c.f, c.alg)
	if msg != "" {
		return failure(StatusMalformed, "malformed", msg)
	}
	m, err := c.findKey([]CandidateKey{*s})
	if err != nil {
		return failure(StatusMalformed, "malformed", err.Error())
	}
	if m == nil {
		return failure(StatusInvalid, "bad-signature", "signature does not verify with the embedded key")
	}
	c.snapshot = s
	return nil
}

func (c *blockCheck) resolveKeys() *blockFailure {
	f := c.f
	resolver := c.opts.Resolvers[f["method"]]
	if resolver == nil {
		resolver = DefaultResolvers()[f["method"]]
	}
	if resolver == nil {
		return failure(StatusUnsupported, "unsupported-method", fmt.Sprintf("unknown method %q", f["method"]))
	}
	res, err := resolver.Resolve(c.ctx, f, &c.opts.ResolveOptions)
	if err != nil {
		var re *ResolutionError
		switch {
		case !errors.As(err, &re):
			return failure(StatusUnresolved, "network", err.Error())
		case re.Kind == KindUnsupported:
			return failure(StatusUnsupported, "unsupported-method", re.Msg)
		case re.Kind == KindMalformed:
			return failure(StatusMalformed, "malformed", re.Msg)
		case re.Kind == KindNotFound && c.snapshot != nil:
			c.notPublished = re.Msg
		default:
			return failure(StatusUnresolved, re.Kind, re.Msg)
		}
	} else {
		for _, k := range res.Keys {
			if k.Alg == keyTypeFor(c.alg) {
				c.keys = append(c.keys, k)
			}
		}
		c.warn(res.Warnings...)
	}
	if c.snapshot != nil {
		if i := slices.IndexFunc(c.keys, func(k CandidateKey) bool { return bytes.Equal(k.Key, c.snapshot.Key) }); i >= 0 {
			c.keys = c.keys[i : i+1]
		} else {
			if c.notPublished == "" {
				c.notPublished = f["signer"] + " does not publish the embedded key now"
			}
			c.keys = []CandidateKey{*c.snapshot}
		}
	}
	return nil
}

func (c *blockCheck) checkSignature() *blockFailure {
	var matched *CandidateKey
	if c.alg == "openpgp" {
		certs := make([]pgpCertSource, len(c.keys))
		for i, k := range c.keys {
			certs[i] = pgpCertSource{bytes: k.Key, source: strings.SplitN(k.Source, " ", 2)[0]}
		}
		chk := verifyPgpSignature(c.sig, c.f, c.payload, certs, c.now().Unix())
		c.r.PGP = chk.info
		if chk.status != StatusValid {
			return failure(chk.status, chk.code, chk.message)
		}
		c.warn(chk.warnings...)
		for i := range c.keys {
			if strings.HasPrefix(c.keys[i].Source, chk.info.KeySource) {
				matched = &c.keys[i]
				break
			}
		}
		if matched == nil && len(c.keys) > 0 {
			matched = &c.keys[0]
		}
	} else {
		m, err := c.findKey(c.keys)
		if err != nil {
			return failure(StatusMalformed, "malformed", err.Error())
		}
		matched = m
	}
	if matched == nil {
		if c.snapshot != nil {
			return failure(StatusInvalid, "bad-signature", "signature does not verify with the embedded key")
		}
		return failure(StatusInvalid, "bad-signature", "signature does not verify with the signer's key(s)")
	}
	c.r.KeySource = matched.Source
	return nil
}

// SPEC 4.4: a stored tofu binding must match, and is only written once the whole block verified (recordTofu)
func (c *blockCheck) checkTofu() *blockFailure {
	f, opts := c.f, c.opts
	pk, ok := f["pubkey"]
	if !ok || f["method"] != "tofu" || opts.TofuStore == nil {
		return nil
	}
	// SPEC 4.4: an unconfirmed key from an earlier block of this document counts as recorded for the blocks after it
	prev, unconfirmed := opts.pendingTofu[f["signer"]]
	known := unconfirmed
	if !unconfirmed {
		prev, known = opts.TofuStore.Get(f["signer"])
	}
	if known && prev != pk && !opts.AcceptNewTofuKey {
		from := "the stored one"
		if unconfirmed {
			from = "the one in an earlier signature"
		}
		return failure(StatusInvalid, "key-changed", fmt.Sprintf("tofu: the key for signer %q differs from %s (%s)", f["signer"], from, prev))
	}
	switch {
	case !known || (unconfirmed && prev == pk):
		c.tofuStatus = TofuNew
	case prev == pk:
		c.tofuStatus = TofuKnown
	default:
		c.tofuStatus = TofuReplaced
	}
	return nil
}

func (c *blockCheck) checkExpiry() *blockFailure {
	exp := c.f["expires"]
	if exp == "" {
		return nil
	}
	if t, err := time.Parse(tsLayout, exp); err == nil && c.now().UnixMilli() > t.UnixMilli() {
		return failure(StatusInvalid, "expired", "signature expired at "+exp)
	}
	return nil
}

func (c *blockCheck) checkBlockResources() *blockFailure {
	v := c.f["resources"]
	if v == "" {
		return nil
	}
	entries, _, _ := parseResources(v)
	c.r.Resources = checkResources(c.ctx, entries, &c.opts.ResourceCheckOptions)
	firstWith := func(status string) *ResourceResult {
		for i := range c.r.Resources {
			if c.r.Resources[i].Status == status {
				return &c.r.Resources[i]
			}
		}
		return nil
	}
	if bad := firstWith(ResourceMismatch); bad != nil {
		return failure(StatusInvalid, "resource-mismatch", fmt.Sprintf("resource %s does not match its hash", bad.Ref))
	}
	if missing := firstWith(ResourceMissing); missing != nil {
		return failure(StatusInvalid, "resource-missing", fmt.Sprintf("resource %s is missing", missing.Ref))
	}
	if un := firstWith(ResourceUnreachable); un != nil {
		return failure(StatusUnresolved, "network", fmt.Sprintf("resource %s could not be fetched: %s", un.Ref, un.Detail))
	}
	var unchecked []string
	for _, x := range c.r.Resources {
		if x.Status == ResourceNotChecked {
			unchecked = append(unchecked, x.Ref)
		}
	}
	if len(unchecked) > 0 {
		c.warn(fmt.Sprintf("%d resource(s) not checked: %s", len(unchecked), strings.Join(unchecked, ", ")))
	}
	return nil
}

func (c *blockCheck) checkBlockRevocation() *blockFailure {
	if c.f["revocation_url"] == "" {
		return nil
	}
	rev := checkRevocation(c.ctx, c.f, c.opts)
	c.r.Revocation = rev
	if rev.Status == RevocationRevoked {
		return failure(StatusInvalid, "revoked", fmt.Sprintf("signature was revoked by its signer (%s)", c.f["revocation_url"]))
	}
	// SPEC 5.9 step 4: blocking the fetch must not hide a revocation
	if rev.Failure != "" {
		return failure(StatusUnresolved, rev.Failure, "revocation list could not be checked: "+rev.Detail)
	}
	if rev.Status == RevocationNotChecked {
		c.warn("revocation not checked: " + rev.Detail)
	}
	return nil
}

// SPEC 4.5: the signature holds with the embedded key, but nobody vouches for that key now; VerifyDocument adds T(k)
func (c *blockCheck) checkKeyPublished() *blockFailure {
	if c.r.Partial != nil {
		c.warn("partial signature: covers only section(s) " + strings.Join(c.r.Partial, ", "))
	}
	if c.notPublished != "" {
		return failure(StatusUnresolved, "key-not-published", fmt.Sprintf("the signature verifies with the embedded key, which %s does not publish now (%s)", c.f["signer"], c.notPublished))
	}
	return nil
}

func (c *blockCheck) recordTofu() {
	if c.tofuStatus == "" {
		return
	}
	f, opts := c.f, c.opts
	c.r.Tofu = &TofuInfo{Status: c.tofuStatus, Fingerprint: KeyFingerprint(f["pubkey"])}
	if c.tofuStatus == TofuNew && opts.ConfirmNewTofuKeys {
		opts.pendingTofu[f["signer"]] = f["pubkey"]
	} else if c.tofuStatus != TofuKnown {
		if err := opts.TofuStore.Set(f["signer"], f["pubkey"]); err != nil {
			c.warn("tofu: could not record key: " + err.Error())
		}
	}
}
