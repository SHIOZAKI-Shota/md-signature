package mdsig

// --- methods (SPEC 4) and the rules that depend on the method

type methodTraits struct {
	name         string
	signerKey    bool // a signer's key is resolved; false for tsa (SPEC 4.6)
	keySnapshot  bool // SPEC 4.5: the block may carry the public key
	userVerified bool // SPEC 5.8.4: user_verified is allowed on require lines
	handoff      bool // CLI_SPEC 8: a signing page may sign with a passkey
}

// methodTable is in registry_gen.go

func methodsWhere(keep func(methodTraits) bool) map[string]bool {
	out := map[string]bool{}
	for _, m := range methodTable {
		if keep(m) {
			out[m.name] = true
		}
	}
	return out
}

var (
	knownMethods       = methodsWhere(func(methodTraits) bool { return true })
	requireMethods     = methodsWhere(func(m methodTraits) bool { return m.signerKey })
	keySnapshotMethods = methodsWhere(func(m methodTraits) bool { return m.keySnapshot })
	userVerifiedMethod = methodsWhere(func(m methodTraits) bool { return m.userVerified })
	handoffMethods     = methodsWhere(func(m methodTraits) bool { return m.handoff })
)

func SignerMethods() []string {
	var out []string
	for _, m := range methodTable {
		if m.signerKey {
			out = append(out, m.name)
		}
	}
	return out
}
