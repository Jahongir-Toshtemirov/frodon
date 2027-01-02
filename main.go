// Frodon — the intent-first HTTP/API testing, misconfiguration-audit and
// security/QA scripting language. This is the single-binary CLI runner.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Jahongir-Toshtemirov/frodon/internal/interp"
	"github.com/Jahongir-Toshtemirov/frodon/internal/keywords"
	"github.com/Jahongir-Toshtemirov/frodon/internal/parser"
)

// loadBaseline reads a baseline file: either {"baseline":[hashes]} written
// by --create-baseline, or a full findings report (.json).
func loadBaseline(path string) map[string]bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var bf struct {
		Baseline []string `json:"baseline"`
	}
	if json.Unmarshal(data, &bf) == nil && bf.Baseline != nil {
		m := map[string]bool{}
		for _, h := range bf.Baseline {
			m[h] = true
		}
		return m
	}
	var rep struct {
		Findings []interp.Finding `json:"findings"`
	}
	if json.Unmarshal(data, &rep) == nil {
		m := map[string]bool{}
		for _, f := range rep.Findings {
			m[f.Hash()] = true
		}
		return m
	}
	return nil
}

func saveBaseline(path string, hashes map[string]bool) {
	list := []string{}
	for h := range hashes {
		list = append(list, h)
	}
	sortStrings(list)
	b, _ := json.MarshalIndent(struct {
		Baseline []string `json:"baseline"`
	}{list}, "", "  ")
	os.WriteFile(path, b, 0o600)
}

func sortStrings(s []string) {
	for i := 0; i < len(s); i++ {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
}

const version = "0.4.1"

const usageText = `Frodon v%[1]s — intent-first security & API testing language (.frd)

usage:
  frodon run <script.frd> [flags]
  frodon <script.frd> [flags]        (shorthand for run)
  frodon keywords                    list all 100 keywords
  frodon version
  frodon help

run flags:
  --verbose          print every request, pass and failure
  --debug            verbose + engine internals
  --silent           print nothing, findings only
  --insecure         skip TLS verification for this run
  --base <url>       override/set the target base URL
  --timeout <dur>    per-request timeout (default 30s)
  --report <file>    write a report (supports .md, .json and .sarif)
  --allow <host>     scope allowlist: only request these hosts
                     (repeatable, * wildcards on subdomains accepted)
  --baseline <file>  diff mode: only NEW findings since the baseline file
                     are reported (perfect as a CI gate)
  --create-baseline <file>
                     run normally but absorb all findings into a new
                     baseline file instead of reporting them
  --var <k>=<v>      preset a variable (repeatable)

learn the language:  https://github.com/Jahongir-Toshtemirov/frodon
`

func main() {
	os.Exit(realMain(os.Args[1:]))
}

func realMain(args []string) int {
	if len(args) == 0 {
		fmt.Printf(usageText, version)
		return 2
	}
	switch args[0] {
	case "run":
		return runCmd(args[1:])
	case "keywords", "kw":
		return keywordsCmd()
	case "version", "--version", "-v":
		fmt.Printf("Frodon v%s\n", version)
		return 0
	case "help", "--help", "-h":
		fmt.Printf(usageText, version)
		return 0
	default:
		if strings.HasSuffix(args[0], ".frd") {
			return runCmd(args)
		}
		fmt.Fprintf(os.Stderr, "frodon: unknown command %q\n\n", args[0])
		fmt.Printf(usageText, version)
		return 2
	}
}

func keywordsCmd() int {
	n := keywords.Count()
	fmt.Printf("Frodon v%s — %d keywords\n\n", version, n)
	lastCat := ""
	for _, k := range keywords.All {
		if k.Cat != lastCat {
			lastCat = k.Cat
			fmt.Printf("\n  %s\n", strings.ToUpper(k.Cat))
			fmt.Println("  " + strings.Repeat("-", 66))
		}
		fmt.Printf("  %-12s %s\n", k.Name, k.Brief)
	}
	fmt.Printf("\n  total: %d keywords — that is the whole language.\n\n", n)
	return 0
}

func runCmd(args []string) int {
	var opts interp.Options
	preset := map[string]string{}
	var script string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--verbose", "-v":
			opts.Verbose = true
			continue
		case "--debug":
			opts.Verbose = true
			opts.Debug = true
			continue
		case "--silent":
			opts.Silent = true
			continue
		case "--insecure":
			opts.Insecure = true
			continue
		case "--base", "--timeout", "--report", "--var", "--allow", "--baseline", "--create-baseline":
			if i+1 >= len(args) {
				fmt.Fprintf(os.Stderr, "frodon: %s needs a value\n", a)
				return 2
			}
			i++
			val := args[i]
			switch a {
			case "--base":
				opts.Base = val
			case "--report":
				opts.ReportPath = val
			case "--timeout":
				d, err := time.ParseDuration(val)
				if err != nil {
					fmt.Fprintf(os.Stderr, "frodon: bad --timeout %q\n", val)
					return 2
				}
				opts.Timeout = d
			case "--allow":
				for _, h := range strings.Split(val, ",") {
					if h = strings.TrimSpace(h); h != "" {
						opts.Allow = append(opts.Allow, h)
					}
				}
			case "--baseline", "--create-baseline":
				opts.BaselinePath = val
				opts.CreateBaseline = a == "--create-baseline"
			case "--var":
				k, v, ok := strings.Cut(val, "=")
				if !ok {
					fmt.Fprintf(os.Stderr, "frodon: --var expects k=v, got %q\n", val)
					return 2
				}
				preset[k] = v
			}
			continue
		}
		if strings.HasPrefix(a, "-") {
			fmt.Fprintf(os.Stderr, "frodon: unknown flag %q\n", a)
			return 2
		}
		script = a
	}
	if script == "" {
		fmt.Fprintln(os.Stderr, "frodon: no .frd script given")
		return 2
	}
	if !strings.HasSuffix(script, ".frd") {
		fmt.Fprintln(os.Stderr, "frodon: scripts must end in .frd")
		return 2
	}

	data, err := os.ReadFile(script)
	if err != nil {
		fmt.Fprintf(os.Stderr, "frodon: %v\n", err)
		return 2
	}
	prog, err := parser.Parse(script, string(data))
	if err != nil {
		fmt.Fprintf(os.Stderr, "frodon: parse error:\n  %v\n", err)
		return 2
	}

	opts.Vars = preset
	if opts.BaselinePath != "" && !opts.CreateBaseline {
		opts.Baseline = loadBaseline(opts.BaselinePath)
	}
	r := interp.New(opts)
	abs, _ := filepath.Abs(script)
	r.Dir = filepath.Dir(abs)
	if rerr := r.Run(prog); rerr != nil {
		fmt.Fprintf(os.Stderr, "frodon: runtime error:\n  %v\n", rerr)
	}

	c := r.Counts()
	if !opts.Silent {
		fmt.Println("\n────────────── frodon ──────────────")
		fmt.Printf("  PASS %d   INFO %d   WARN %d   FAIL %d", c["pass"], c["info"], c["warn"], c["fail"])
		if c["known"] > 0 {
			fmt.Printf("   (KNOWN %d suppressed by baseline)", c["known"])
		}
		fmt.Println()
		if opts.CreateBaseline {
			fmt.Println("  BASELINE CREATED — all findings absorbed; next run with --baseline diff will show only new ones")
		}
		fmt.Println("────────────────────────────────────")
	}
	if opts.CreateBaseline && opts.BaselinePath != "" {
		saveBaseline(opts.BaselinePath, r.BaselineHashes())
		if !opts.Silent {
			fmt.Printf("  baseline: %s\n", opts.BaselinePath)
		}
	}
	report := opts.ReportPath
	if report == "" {
		report = r.ReportPath()
	}
	if report != "" {
		if werr := r.WriteReport(report); werr != nil {
			fmt.Fprintf(os.Stderr, "frodon: writing report: %v\n", werr)
		} else if !opts.Silent {
			fmt.Printf("  report: %s\n", report)
		}
	}
	if c["fail"] > 0 {
		return 1
	}
	return 0
}
