package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"mdsig.dev/internal/i18n"
)

// --- UI language before the command tree is built (CLI_SPEC 7)

func isCompletionRequest(args []string) bool {
	return len(args) > 0 && strings.HasPrefix(args[0], "__complete")
}

// help and usage errors print before PersistentPreRunE runs, so the language is chosen from the raw arguments
func presetLanguage(args []string) {
	flag := ""
	for i, a := range args {
		if a == "--" {
			break
		}
		if v, ok := strings.CutPrefix(a, "--lang="); ok {
			flag = v
		} else if a == "--lang" && i+1 < len(args) {
			flag = args[i+1]
		}
	}
	if _, ok := i18n.Parse(flag); !ok {
		flag = ""
	}
	l := i18n.Detect(flag)
	// CLI_SPEC 7: completion candidates are read by a person, though the shell captures stdout
	if !stdoutIsTTY() && !isCompletionRequest(args) {
		l = i18n.EN
	}
	i18n.Set(l)
}

// --- help text

func visitCommands(c *cobra.Command, f func(*cobra.Command)) {
	f(c)
	for _, s := range c.Commands() {
		visitCommands(s, f)
	}
}

func helpKey(c *cobra.Command) string {
	if !c.HasParent() {
		return "mdsig"
	}
	return strings.TrimPrefix(c.CommandPath(), c.Root().Name()+" ")
}

func visitOwnFlags(c *cobra.Command, f func(*pflag.Flag)) {
	c.LocalFlags().VisitAll(f)
}

// English stays in the command definitions; other languages replace it from the catalog
func localizeCommands(root *cobra.Command) {
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	root.InitDefaultVersionFlag()
	visitCommands(root, func(c *cobra.Command) { c.InitDefaultHelpFlag() })
	if i18n.Current() == i18n.EN {
		return
	}
	root.SetUsageTemplate(usageTemplate())
	visitCommands(root, func(c *cobra.Command) {
		if c.Hidden {
			return
		}
		key := helpKey(c)
		if s, ok := i18n.Help("short." + key); ok {
			c.Short = s
		}
		if s, ok := i18n.Help("long." + key); ok {
			c.Long = s
		}
		if s, ok := i18n.Help("example." + key); ok {
			c.Example = s
		}
		visitOwnFlags(c, func(f *pflag.Flag) {
			switch f.Name {
			case "help":
				f.Usage = fmt.Sprintf(i18n.T("flag.help"), c.Name())
			case "version":
				f.Usage = fmt.Sprintf(i18n.T("flag.version"), c.Name())
			default:
				if s, ok := i18n.Help("flag." + key + " --" + f.Name); ok {
					f.Usage = s
				}
			}
		})
	})
}

// cobra's default usage template with the headings from the catalog and our own flag table
func usageTemplate() string {
	return i18n.T("usage.usage") + `{{if .Runnable}}
  {{.UseLine}}{{end}}{{if .HasAvailableSubCommands}}
  {{.CommandPath}} [command]{{end}}{{if gt (len .Aliases) 0}}

` + i18n.T("usage.aliases") + `
  {{.NameAndAliases}}{{end}}{{if .HasExample}}

` + i18n.T("usage.examples") + `
{{.Example}}{{end}}{{if .HasAvailableSubCommands}}

` + i18n.T("usage.commands") + `{{range .Commands}}{{if (or .IsAvailableCommand (eq .Name "help"))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{if .HasAvailableLocalFlags}}

` + i18n.T("usage.flags") + `
{{localFlagUsages .LocalFlags | trimTrailingWhitespaces}}{{end}}{{if .HasAvailableInheritedFlags}}

` + i18n.T("usage.global_flags") + `
{{localFlagUsages .InheritedFlags | trimTrailingWhitespaces}}{{end}}{{if .HasAvailableSubCommands}}

` + i18n.T("usage.more", "{{.CommandPath}}") + `{{end}}
`
}

func init() {
	cobra.AddTemplateFunc("localFlagUsages", localFlagUsages)
}

// pflag's layout, with the default value in the UI language
func localFlagUsages(fs *pflag.FlagSet) string {
	type row struct{ left, usage string }
	var rows []row
	width := 0
	fs.VisitAll(func(f *pflag.Flag) {
		if f.Hidden {
			return
		}
		left := "      --" + f.Name
		if f.Shorthand != "" && f.ShorthandDeprecated == "" {
			left = "  -" + f.Shorthand + ", --" + f.Name
		}
		varname, usage := pflag.UnquoteUsage(f)
		if varname != "" {
			left += " " + varname
		}
		if f.NoOptDefVal != "" && f.Value.Type() != "bool" {
			left += "[=" + f.NoOptDefVal + "]"
		}
		switch f.DefValue {
		case "", "false", "0", "[]":
		default:
			usage += i18n.T("usage.default", f.DefValue)
		}
		rows = append(rows, row{left, usage})
		width = max(width, len(left))
	})
	var b strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&b, "%-*s   %s\n", width, r.left, strings.ReplaceAll(r.usage, "\n", "\n"+strings.Repeat(" ", width+3)))
	}
	return b.String()
}

// --- usage errors from cobra and pflag

var usageErrors = []struct {
	re  *regexp.Regexp
	key string
}{
	{regexp.MustCompile(`^unknown command "([^"]*)" for "([^"]*)"`), "usage.err.unknown_command"},
	{regexp.MustCompile(`^unknown flag: (\S+)$`), "usage.err.unknown_flag"},
	{regexp.MustCompile(`^unknown shorthand flag: '(.)' in (\S+)$`), "usage.err.unknown_shorthand"},
	{regexp.MustCompile(`^flag needs an argument: '(.)' in (\S+)$`), "usage.err.needs_argument_short"},
	{regexp.MustCompile(`^flag needs an argument: (\S+)$`), "usage.err.needs_argument"},
	{regexp.MustCompile(`^invalid argument "([^"]*)" for "([^"]*)" flag: (.*)$`), "usage.err.invalid_argument"},
	{regexp.MustCompile(`^required flag\(s\) (.*) not set$`), "usage.err.required_flag"},
	{regexp.MustCompile(`^accepts (\d+) arg\(s\), received (\d+)$`), "usage.err.exact_args"},
	{regexp.MustCompile(`^accepts at most (\d+) arg\(s\), received (\d+)$`), "usage.err.max_args"},
	{regexp.MustCompile(`^requires at least (\d+) arg\(s\), only received (\d+)$`), "usage.err.min_args"},
	{regexp.MustCompile(`^accepts between (\d+) and (\d+) arg\(s\), received (\d+)$`), "usage.err.range_args"},
}

func localizeUsageError(msg string) string {
	if i18n.Current() == i18n.EN {
		return msg
	}
	first, rest, _ := strings.Cut(msg, "\n")
	for _, u := range usageErrors {
		if m := u.re.FindStringSubmatch(first); m != nil {
			args := make([]any, len(m)-1)
			for i, s := range m[1:] {
				args[i] = s
			}
			out := i18n.T(u.key, args...)
			// cobra's suggestions ("Did you mean this?") follow on later lines
			if s, ok := strings.CutPrefix(strings.TrimSpace(rest), "Did you mean this?"); ok {
				out += "\n\n" + i18n.T("usage.err.did_you_mean") + "\n\t" + strings.Join(strings.Fields(s), "\n\t")
			}
			return out
		}
	}
	return msg
}

// --- file errors

func ioMessage(err error) string {
	var pe *fs.PathError
	path := ""
	if errors.As(err, &pe) {
		path = safeText(pe.Path)
	}
	switch {
	case path == "":
	case errors.Is(err, fs.ErrNotExist):
		return i18n.T("io.not_exist", path)
	case errors.Is(err, fs.ErrPermission):
		return i18n.T("io.permission", path)
	case errors.Is(err, syscall.EISDIR):
		return i18n.T("io.is_dir", path)
	}
	return err.Error()
}

func ioErr(err error) error { return &exitError{code: exitIO, msg: ioMessage(err)} }

// --- shell completion (CLI_SPEC 3.13)

func completeMarkdown(max int) cobra.CompletionFunc {
	return func(_ *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
		if max > 0 && len(args) >= max {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return []string{"md", "markdown"}, cobra.ShellCompDirectiveFilterFileExt
	}
}

func completeWords(words ...string) cobra.CompletionFunc {
	return func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return words, cobra.ShellCompDirectiveNoFileComp
	}
}

func completeOnce(f func() []string) cobra.CompletionFunc {
	return func(_ *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return f(), cobra.ShellCompDirectiveNoFileComp
	}
}

var fileFlags = map[string]bool{"key": true, "pgp-key": true, "tsa-root": true, "out": true, "list": true, "with-key": true}

var methods = []string{"git-hosting", "dns", "tofu", "pgp", "directory"}

func addCompletions(root *cobra.Command) {
	args := map[string]cobra.CompletionFunc{
		"sign": completeMarkdown(1), "verify": completeMarkdown(0), "inspect": completeMarkdown(1), "revoke": completeMarkdown(1),
		"timestamp": completeMarkdown(1), "render": completeMarkdown(1),
		"known remove": completeOnce(func() []string {
			var out []string
			for _, k := range knownList() {
				out = append(out, k.Signer)
			}
			return out
		}),
		"directory trust remove": completeOnce(func() []string { return openDirectoryStore().list }),
	}
	values := map[string]cobra.CompletionFunc{
		"lang": completeWords("en", "ja"), "method": completeWords(methods...), "hash": completeWords("sha256", "sha512"),
		"role": completeWords("author", "reviewer", "approver", "witness"),
	}
	visitCommands(root, func(c *cobra.Command) {
		if f, ok := args[helpKey(c)]; ok {
			c.ValidArgsFunction = f
		} else if c.ValidArgsFunction == nil && c.ValidArgs == nil && !c.HasSubCommands() {
			c.ValidArgsFunction = cobra.NoFileCompletions
		}
		visitOwnFlags(c, func(f *pflag.Flag) {
			if f.Value.Type() == "bool" || fileFlags[f.Name] {
				return
			}
			fn, ok := values[f.Name]
			if !ok {
				fn = cobra.NoFileCompletions
			}
			_ = c.RegisterFlagCompletionFunc(f.Name, fn)
		})
	})
}
