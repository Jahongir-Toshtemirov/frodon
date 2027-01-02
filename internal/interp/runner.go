package interp

// runner.go — the Frodon runtime core types.

import (
	"errors"
	"fmt"
	"net/http"
	"os"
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
}

// Finding is one recorded result.
type Finding struct {
	Level      string `json:"level"`                // pass | info | warn | fail
	Severity   string `json:"severity"`             // critical | high | medium | low | info
	Confidence string `json:"confidence"`           // confirmed | candidate
	Scan       string `json:"scan"`                 // owning scan name
	Msg        string `json:"message"`              // human-readable description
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
	includes   map[string]*ast.Program
	depth      int
	reportPath string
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
	r.counts[f.Level]++
	if f.Level != "pass" {
		r.findings = append(r.findings, f)
	}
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
