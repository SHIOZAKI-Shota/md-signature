package cli

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"mdsig.dev/internal/i18n"
)

func TestHelpJapaneseComplete(t *testing.T) {
	i18n.Set(i18n.JA)
	defer i18n.Set(i18n.EN)
	used := map[string]bool{}
	visitCommands(newRootCmd(), func(c *cobra.Command) {
		if c.Hidden {
			return
		}
		key := helpKey(c)
		for _, k := range []string{"short." + key, "long." + key, "example." + key} {
			if _, ok := i18n.Help(k); ok {
				used[k] = true
			}
		}
		if _, ok := i18n.Help("short." + key); !ok {
			t.Errorf("no Japanese short help for %q", key)
		}
		if c.Long != "" {
			if _, ok := i18n.Help("long." + key); !ok {
				t.Errorf("no Japanese long help for %q", key)
			}
		}
		if c.Example != "" {
			if _, ok := i18n.Help("example." + key); !ok {
				t.Errorf("no Japanese example for %q", key)
			}
		}
		visitOwnFlags(c, func(f *pflag.Flag) {
			if f.Name == "help" || f.Name == "version" {
				return
			}
			k := "flag." + key + " --" + f.Name
			if _, ok := i18n.Help(k); ok {
				used[k] = true
			} else if _, ok := i18n.Help("flag.--" + f.Name); ok {
				used["flag.--"+f.Name] = true
			} else {
				t.Errorf("no Japanese help for %s", k)
			}
		})
	})
	for _, k := range i18n.HelpKeys(i18n.JA) {
		if !used[k] {
			t.Errorf("unused Japanese help %q", k)
		}
	}
}

func TestHelpJapaneseOutput(t *testing.T) {
	i18n.Set(i18n.JA)
	defer i18n.Set(i18n.EN)
	root := newRootCmd()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetArgs([]string{"sign", "--help"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"使用方法：", "例：", "フラグ：", "共通フラグ：", "（既定：git-hosting）", "sign のヘルプを表示", "  -m, --method string"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "(default") {
		t.Errorf("English default in:\n%s", out.String())
	}
}

func TestUsageErrorsLocalized(t *testing.T) {
	i18n.Set(i18n.JA)
	defer i18n.Set(i18n.EN)
	for _, args := range [][]string{{"sign"}, {"verify", "--nope"}, {"keygen", "-x"}, {"siign"}, {"revoke", "a.md"}, {"inspect", "a", "b"}, {"timestamp", "a.md", "--tsa"}} {
		root := newRootCmd()
		root.SetArgs(args)
		root.SetOut(&bytes.Buffer{})
		err := root.Execute()
		i18n.Set(i18n.JA)
		var ee *exitError
		if err == nil || errors.As(err, &ee) {
			t.Errorf("%v: %v", args, err)
			continue
		}
		if got := localizeUsageError(err.Error()); got == err.Error() {
			t.Errorf("%v: not localized: %s", args, got)
		}
	}
}

func TestIOMessage(t *testing.T) {
	i18n.Set(i18n.JA)
	defer i18n.Set(i18n.EN)
	_, err := os.ReadFile("no-such-file.md")
	if got := ioMessage(err); got != "no-such-file.md が存在しません" {
		t.Error(got)
	}
}

func TestCompletion(t *testing.T) {
	complete := func(args ...string) []string {
		root := newRootCmd()
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetArgs(append([]string{cobra.ShellCompNoDescRequestCmd}, args...))
		if err := root.Execute(); err != nil {
			t.Fatal(err)
		}
		return strings.Split(strings.TrimSpace(out.String()), "\n")
	}
	if got := complete("sign", "-m", ""); !slices.Contains(got, "pgp") || !slices.Contains(got, ":4") {
		t.Errorf("method: %v", got)
	}
	if got := complete("--lang", ""); !slices.Contains(got, "ja") {
		t.Errorf("lang: %v", got)
	}
	if got := complete("verify", ""); !slices.Contains(got, "md") || !slices.Contains(got, ":8") {
		t.Errorf("markdown files: %v", got)
	}
	if got := complete("sign", "a.md", ""); slices.Contains(got, "md") {
		t.Errorf("second file: %v", got)
	}
	if got := complete("sign", "--signer", ""); got[len(got)-1] != ":4" {
		t.Errorf("signer: %v", got)
	}
	if got := complete("si"); !slices.Contains(got, "sign") {
		t.Errorf("commands: %v", got)
	}
	if got := complete("completion", ""); !slices.Contains(got, "zsh") {
		t.Errorf("completion: %v", got)
	}
}
