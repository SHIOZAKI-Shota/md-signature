package cli

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"mdsig.dev/internal/i18n"
	"mdsig.dev/mdsig"
)

type revokeOptions struct {
	keyOptions
	list  string
	index int
}

func newRevokeCmd() *cobra.Command {
	o := &revokeOptions{}
	c := &cobra.Command{
		Use:   "revoke <file> --list <list.md>",
		Short: "Add your signatures in a file to your revocation list and sign the list",
		Long: `Adds your signatures in <file> to the revocation list and signs the list with the
same method and signer. Publish the list at the revocation_url your signatures carry.`,
		Example: `  mdsig revoke contract.md --list revoked.md -s github.com/alice
  mdsig revoke contract.md --list revoked.md -s github.com/alice --index 2`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRevoke(o, args[0])
		},
	}
	f := c.Flags()
	f.StringVar(&o.list, "list", "", "the revocation list file (created if it does not exist; required)")
	o.keyOptions.addFlags(f, "signer ID whose signatures are revoked (required; pgp: defaults to the key's email)")
	f.IntVar(&o.index, "index", 0, "revoke only signature #n of <file> (default: every signature by the signer)")
	_ = c.MarkFlagRequired("list")
	return c
}

func readTextFile(path string) (text string, ok bool, err error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, ioErr(err)
	}
	if !utf8.Valid(b) {
		return "", false, exitf(exitFail, "%s", i18n.T("file.not_utf8", path))
	}
	return string(b), true, nil
}

func runRevoke(o *revokeOptions, file string) error {
	if err := o.keyOptions.check(); err != nil {
		return err
	}
	isPgp := o.method == "pgp"
	so := &signOptions{keyOptions: o.keyOptions}
	if o.list == "" {
		return exitf(exitUsage, "%s", i18n.T("revoke.list_required"))
	}

	text, ok, err := readTextFile(file)
	if err != nil {
		return err
	}
	if !ok {
		return exitf(exitIO, "%s", i18n.T("revoke.no_file", file))
	}
	doc := mdsig.ParseDocument(text)

	ctx := context.Background()
	var pgpKey *pgpKeyChoice
	if isPgp {
		if pgpKey, err = loadPgpKey(ctx, so, time.Now()); err != nil {
			return err
		}
		if o.signer == "" {
			if o.signer, err = choosePgpEmail(so, pgpKey.emails); err != nil {
				return err
			}
			so.signer = o.signer
		}
	}
	// SPEC 3.4: signers compare exactly, in the canonical form generators write
	o.signer = mdsig.CanonicalSignerInput(o.method, o.signer)
	so.signer = o.signer
	if o.index < 0 || o.index > len(doc.Chain) {
		return exitf(exitUsage, "%s", i18n.T("revoke.bad_index", o.index, len(doc.Chain)))
	}

	rv, err := selectRevoked(o, doc, file)
	if err != nil {
		return err
	}
	if rv.list, rv.added, err = revocationListBody(o, rv.ids); err != nil {
		return err
	}
	if isPgp {
		return signPgpRevocation(o, so, pgpKey, rv)
	}
	return signKeyRevocation(ctx, o, so, rv)
}

type revocation struct {
	file         string
	ids, indexes []string
	urls         []string            // the revocation_url values the signatures name
	keyHints     []map[string]string // the fields of the revoked blocks
	list         string
	added        int
}

func selectRevoked(o *revokeOptions, doc *mdsig.ParsedDocument, file string) (*revocation, error) {
	rv := &revocation{file: file}
	seenURL := map[string]bool{}
	for _, b := range doc.Chain {
		if o.index != 0 && b.Index != o.index {
			continue
		}
		if b.Fields["method"] != o.method || b.Fields["signer"] != o.signer {
			if o.index != 0 {
				return nil, exitf(exitUsage, "%s", i18n.T("revoke.not_yours", o.index, safeText(b.Fields["method"]), safeText(b.Fields["signer"])))
			}
			continue
		}
		rv.ids = append(rv.ids, mdsig.RevocationID(b.Fields))
		rv.indexes = append(rv.indexes, fmt.Sprintf("#%d", b.Index))
		rv.keyHints = append(rv.keyHints, b.Fields)
		if u := b.Fields["revocation_url"]; u != "" && !seenURL[u] {
			seenURL[u] = true
			rv.urls = append(rv.urls, u)
		}
	}
	if len(rv.ids) == 0 {
		return nil, exitf(exitFail, "%s", i18n.T("revoke.none", safeText(file), o.method, safeText(o.signer)))
	}
	return rv, nil
}

// SPEC 5.10: entries live in the list's mdsig-list fence; a list that does not follow the format is left alone
func revocationListBody(o *revokeOptions, ids []string) (string, int, error) {
	listText, exists, err := readTextFile(o.list)
	if err != nil {
		return "", 0, err
	}
	var body string
	if exists {
		body = mdsig.ParseDocument(listText).Body
	}
	body, added, err := mdsig.AddToRevocationList(body, "# Revoked md-signature signatures: "+o.signer, ids)
	if err != nil {
		return "", 0, exitf(exitFail, "%s: %s", safeText(o.list), localize(err.Error()))
	}
	return strings.TrimRight(body, "\n \t") + "\n", added, nil
}

func signKeyRevocation(ctx context.Context, o *revokeOptions, so *signOptions, rv *revocation) error {
	signer, err := discoverSigner(ctx, so)
	if err != nil {
		return err
	}
	pub := signer.PublicKey()
	// SPEC 5.9: tofu lists are trusted only with the same pubkey, the other methods by method + signer
	for _, f := range rv.keyHints {
		if o.method == "tofu" && f["pubkey"] != "ed25519:"+base64.StdEncoding.EncodeToString(pub) {
			return exitf(exitUsage, "%s", i18n.T("revoke.tofu_key_mismatch", safeText(f["pubkey"])))
		}
	}
	for _, f := range rv.keyHints {
		if o.method == "git-hosting" && f["key_fp"] != "" && f["key_fp"] != mdsig.SSHFingerprint(pub) {
			fmt.Fprintln(stderr, "mdsig: "+i18n.T("revoke.key_mismatch", safeText(f["key_fp"])))
			break
		}
	}
	// SPEC 5.9: a revocation list must not carry its own revocation_url
	res, err := mdsig.SignDocument(ctx, rv.list, mdsig.SignOptions{Signer: signer, Method: o.method, SignerID: o.signer, Selector: o.selector})
	if err != nil {
		return signErr(err, exitFail)
	}
	return finishRevoke(o, rv, res.Text)
}

func signPgpRevocation(o *revokeOptions, so *signOptions, key *pgpKeyChoice, rv *revocation) error {
	for _, f := range rv.keyHints {
		if f["fpr"] != key.fpr {
			fmt.Fprintln(stderr, "mdsig: "+i18n.T("revoke.pgp_key_mismatch", safeText(f["fpr"])))
			break
		}
	}
	ps, dispose, err := key.signer(so)
	if err != nil {
		return err
	}
	defer dispose()
	res, err := mdsig.SignDocument(context.Background(), rv.list, mdsig.SignOptions{PGP: ps, Method: "pgp", SignerID: o.signer})
	if err != nil {
		return signErr(err, exitFail)
	}
	return finishRevoke(o, rv, res.Text)
}

func finishRevoke(o *revokeOptions, rv *revocation, signed string) error {
	if err := writeAtomic(o.list, []byte(signed)); err != nil {
		return ioErr(err)
	}
	fmt.Fprintln(stderr, i18n.T("revoke.done", strings.Join(rv.indexes, ", "), rv.file, o.list, rv.added))
	if len(rv.urls) == 0 {
		fmt.Fprintln(stderr, "mdsig: "+i18n.T("revoke.no_url"))
	} else {
		fmt.Fprintln(stderr, i18n.T("revoke.publish"))
		for _, u := range rv.urls {
			fmt.Fprintln(stderr, "  "+safeText(u))
		}
	}
	return nil
}
