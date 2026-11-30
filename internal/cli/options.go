package cli

import (
	"crypto/x509"
	"slices"

	"github.com/spf13/pflag"

	"mdsig.dev/internal/i18n"
	"mdsig.dev/mdsig"
)

// --- flags shared by several commands

const keyFileUsage = "OpenSSH Ed25519 private key file (default: ssh-agent, then ~/.ssh/id_ed25519)"

type keyOptions struct {
	method, signer, keyPath, selector string
	localUser, pgpKey                 string
}

func (o *keyOptions) addFlags(f *pflag.FlagSet, signerUsage string) {
	f.StringVarP(&o.method, "method", "m", "git-hosting", "git-hosting, dns, tofu, pgp, or directory")
	f.StringVarP(&o.signer, "signer", "s", "", signerUsage)
	f.StringVarP(&o.keyPath, "key", "k", "", keyFileUsage)
	f.StringVar(&o.selector, "selector", "", "dns only: DNS selector")
	f.StringVarP(&o.localUser, "local-user", "u", "", "pgp only: key for gpg to sign with (fingerprint or user ID; default: gpg's default key)")
	f.StringVar(&o.pgpKey, "pgp-key", "", "pgp only: ASCII-armored OpenPGP secret key file to sign with directly instead of gpg")
}

func (o *keyOptions) check() error {
	if !slices.Contains(mdsig.SignerMethods(), o.method) {
		return exitf(exitUsage, "%s", i18n.T("sign.bad_method", o.method))
	}
	if o.signer == "" && o.method != "pgp" {
		return exitf(exitUsage, "%s", i18n.T("sign.signer_required"))
	}
	if o.selector != "" && o.method != "dns" {
		return exitf(exitUsage, "%s", i18n.T("sign.selector_dns_only"))
	}
	if o.method != "pgp" {
		for flag, v := range map[string]string{"--local-user": o.localUser, "--pgp-key": o.pgpKey} {
			if v != "" {
				return exitf(exitUsage, "%s", i18n.T("sign.pgp_only", flag))
			}
		}
	} else if o.keyPath != "" {
		return exitf(exitUsage, "%s", i18n.T("sign.key_not_pgp"))
	} else if o.localUser != "" && o.pgpKey != "" {
		return exitf(exitUsage, "%s", i18n.T("sign.pgp_key_and_local_user"))
	}
	// validate before any passphrase prompt or agent access
	for k, v := range map[string]string{"signer": o.signer, "selector": o.selector} {
		if e := mdsig.ValidateValue(v); v != "" && e != "" {
			return exitf(exitUsage, "%s: %s", k, localize(e))
		}
	}
	return nil
}

type networkOptions struct {
	offline, fetchResources, noRevocation bool
	keyserver                             string
	keyDirectories, tsaRoots              []string
}

func (o *networkOptions) addFlags(f *pflag.FlagSet) {
	f.BoolVar(&o.offline, "offline", false, "do not use the network (tofu, pgp from the local keyring, and tsa blocks can still be checked)")
	f.BoolVar(&o.fetchResources, "fetch-resources", false, "fetch https:// resources and check their hashes (tells the server the document is being verified)")
	f.BoolVar(&o.noRevocation, "no-revocation", false, "do not fetch revocation lists")
	f.StringVar(&o.keyserver, "keyserver", "", "pgp only: https:// keyserver to look keys up on (default "+mdsig.DefaultKeyserver+"); use one that confirms email addresses")
	f.StringArrayVar(&o.keyDirectories, "key-directory", nil, "directory only: also trust this https:// key directory (repeatable; see mdsig directory trust)")
	addTSARootFlag(f, &o.tsaRoots)
}

func (o *networkOptions) load() (roots []*x509.Certificate, keyDirs []string, err error) {
	if roots, err = loadTSARoots(o.tsaRoots); err != nil {
		return nil, nil, err
	}
	if o.keyserver != "" && !mdsig.IsValidRevocationURL(o.keyserver) {
		return nil, nil, exitf(exitUsage, "%s", i18n.T("verify.bad_keyserver", o.keyserver))
	}
	if keyDirs, err = trustedDirectories(o.keyDirectories); err != nil {
		return nil, nil, err
	}
	return roots, keyDirs, nil
}

func addTSARootFlag(f *pflag.FlagSet, p *[]string) {
	f.StringArrayVar(p, "tsa-root", nil, "also trust this root certificate when checking a timestamp token (PEM or DER file; repeatable)")
}

func loadTSARoots(paths []string) ([]*x509.Certificate, error) {
	roots, err := mdsig.LoadTSARoots(paths)
	if err != nil {
		return nil, exitf(exitUsage, "%s", i18n.T("tsa.bad_root", err))
	}
	return roots, nil
}
