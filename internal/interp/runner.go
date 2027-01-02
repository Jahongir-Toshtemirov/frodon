package interp

// runner.go — the Frodon runtime core types.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

// Sentinel control-flow results.
var (
	ErrBreak = errors.New("break")
	ErrAbort = errors.New("abort")
)

// Options configures a run.
type Options struct {
	Verbose    bool
	Debug      bool
	Silent     bool
	Insecure   bool
	Timeout    time.Duration
	Base       string
	Vars       map[string]string
	ReportPath string
	Allow      []string // scope allowlist: only these hosts may be requested
	Baseline   map[string]bool // finding hashes known from a previous run (diff mode)
	CreateBaseline bool    // record all findings as the new baseline instead of reporting
	BaselinePath string
}

// Finding is one recorded result.
type Finding struct {
	Level      string `json:"level"`                // pass | info | warn | fail
	Severity   string `json:"severity"`             // critical | high | medium | low | info
	Confidence string `json:"confidence"`           // confirmed | candidate
	Scan       string `json:"scan"`                 // owning scan name
	Msg        string `json:"message"`              // human-readable description
	Kind       string `json:"kind,omitempty"`       // detector kind (sqli, ssrf, jwt, ...)
	OWASP      string `json:"owasp,omitempty"`      // OWASP Top 10 2021 category
	CWE        string `json:"cwe,omitempty"`        // CWE identifier
	CVSS       string `json:"cvss,omitempty"`       // CVSS-style base score
}

// Hash is a stable identity of a finding, used by baseline/diff mode.
func (f Finding) Hash() string {
	sum := sha256.Sum256([]byte(f.Scan + "\x00" + f.Msg))
	return hex.EncodeToString(sum[:12])
}

// Runner executes a parsed program.
type Runner struct {
	Opts Options
	Dir  string

	global      map[string]any
	mapMu       sync.RWMutex
	base        string
	defHeaders  map[string]string
	defQuery    map[string]string
	defCookies  map[string]string
	authKind    string
	authVal     string
	authUser    string
	authPass    string
	timeout     time.Duration
	retries     int
	insecure    bool
	followMax   int
	proxy       string
	rate        float64
	delay       time.Duration
	concurrency int
	lastReq     time.Time
	client      *http.Client
	clientKey   string
	clientMu    sync.Mutex

	findings   []Finding
	counts     map[string]int
	mu         sync.Mutex
	includes    map[string]*ast.Program
	depth       int
	reportPath  string
	baselineHashes map[string]bool
}

// Ctx carries the scope chain through execution.
type Ctx struct {
	R      *Runner
	Scopes []map[string]any
}

func (c *Ctx) child(m map[string]any) *Ctx {
	scopes := make([]map[string]any, len(c.Scopes)+1)
	copy(scopes, c.Scopes)
	scopes[len(c.Scopes)] = m
	return &Ctx{R: c.R, Scopes: scopes}
}

func (c *Ctx) lookup(name string) (any, bool) {
	c.R.mapMu.RLock()
	defer c.R.mapMu.RUnlock()
	for i := len(c.Scopes) - 1; i >= 0; i-- {
		if v, ok := c.Scopes[i][name]; ok {
			return v, true
		}
	}
	return nil, false
}

func (c *Ctx) setGlobal(name string, v any) {
	c.R.mapMu.Lock()
	c.Scopes[0][name] = v
	c.R.mapMu.Unlock()
}

func (c *Ctx) setLocal(name string, v any) {
	c.R.mapMu.Lock()
	c.Scopes[len(c.Scopes)-1][name] = v
	c.R.mapMu.Unlock()
}

// New builds a Runner with defaults applied.
func New(opts Options) *Runner {
	if opts.Timeout <= 0 {
		opts.Timeout = 30 * time.Second
	}
	global := map[string]any{}
	for k, v := range opts.Vars {
		global[k] = v
	}
	return &Runner{
		Opts:        opts,
		global:      global,
		base:        opts.Base,
		defHeaders:  map[string]string{},
		defQuery:    map[string]string{},
		defCookies:  map[string]string{},
		timeout:     opts.Timeout,
		followMax:   10,
		concurrency: 1,
		counts:      map[string]int{"pass": 0, "info": 0, "warn": 0, "fail": 0},
		includes:    map[string]*ast.Program{},
	}
}

// Counts returns a copy of the level counters.
func (r *Runner) Counts() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]int{}
	for k, v := range r.counts {
		out[k] = v
	}
	return out
}

// Findings returns recorded (non-pass) findings.
func (r *Runner) Findings() []Finding {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Finding{}, r.findings...)
}

// ReportPath returns the report file requested by the script, if any.
func (r *Runner) ReportPath() string { return r.reportPath }

func (r *Runner) logf(format string, a ...any) {
	if r.Opts.Silent {
		return
	}
	fmt.Printf(format, a...)
}

func (r *Runner) vlogf(format string, a ...any) {
	if r.Opts.Verbose && !r.Opts.Silent {
		fmt.Fprintf(os.Stderr, "[frodon] "+format, a...)
	}
}

func (r *Runner) record(f Finding) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// vulnerability classification: findings without explicit metadata get
	// OWASP/CWE/CVSS resolved from their message prefix (detect sqli:,
	// cors:, misconfig:, probe:, ...) via the vuln registry.
	if f.Kind == "" {
		f.Kind = classifyKind(f.Msg)
	}
	if f.Kind != "" && f.OWASP == "" {
		m := vulnFor(f.Kind)
		f.OWASP = m.OWASP
		f.CWE = m.CWE
		f.CVSS = m.CVSS
		if f.Severity == "" {
			f.Severity = m.Sev
		}
	}
	// baseline/diff mode: findings already present in the baseline are
	// counted as "known"; in baseline-creation mode everything is absorbed
	// into the baseline instead of being reported.
	if len(r.Opts.Baseline) > 0 {
		if r.Opts.Baseline[f.Hash()] {
			r.counts["known"]++
			return
		}
	}
	if r.Opts.CreateBaseline {
		if r.baselineHashes == nil {
			r.baselineHashes = map[string]bool{}
		}
		r.baselineHashes[f.Hash()] = true
		r.counts["known"]++
		return
	}
	r.counts[f.Level]++
	if f.Level != "pass" {
		r.findings = append(r.findings, f)
	}
}

// classifyKind infers the detector kind from a finding message prefix.
func classifyKind(msg string) string {
	kinds := []string{"sqli time", "sqli bool", "sqli", "xss", "ssrf", "traversal",
		"redirect", "access", "jwt", "nosqli", "cmdi", "ssti", "xxe", "hostheader",
		"idor", "race", "csrf", "mass", "graphql", "exposure", "session"}
	for _, k := range kinds {
		if strings.HasPrefix(msg, "detect "+k+":") {
			return k
		}
	}
	switch {
	case strings.HasPrefix(msg, "cors:"):
		return "cors"
	case strings.HasPrefix(msg, "misconfig tls"):
		return "tls"
	case strings.HasPrefix(msg, "misconfig"):
		if strings.Contains(msg, "Set-Cookie") {
			return "cookies"
		}
		return "headers"
	case strings.HasPrefix(msg, "probe:"):
		return "paths"
	}
	return ""
}

// BaselineHashes returns the hashes absorbed while creating a baseline.
func (r *Runner) BaselineHashes() map[string]bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]bool{}
	for k := range r.baselineHashes {
		out[k] = true
	}
	return out
}

// Run executes a program.
func (r *Runner) Run(prog *ast.Program) error {
	ctx := &Ctx{R: r, Scopes: []map[string]any{r.global}}
	for _, st := range prog.Stmts {
		if err := r.execStmt(ctx, st, "main"); err != nil {
			if err == ErrAbort {
				return nil
			}
			return err
		}
	}
	return nil
}
