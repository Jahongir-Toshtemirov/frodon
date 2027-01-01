package interp

// loops.go — iteration, fuzzing, includes and wordlists.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
	"github.com/Jahongir-Toshtemirov/frodon/internal/parser"
)

func (r *Runner) execIter(ctx *Ctx, s *ast.IterStmt, scan string) error {
	list, err := r.evalExpr(ctx, s.List)
	if err != nil {
		return fmt.Errorf("iterate: %w", err)
	}
	items, ok := list.([]any)
	if !ok {
		return fmt.Errorf("iterate: expected a list, got %T", list)
	}
	for _, item := range items {
		c2 := ctx.child(map[string]any{s.Var: item})
		err := r.execStmts(c2, s.Body, scan)
		if err == ErrBreak {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *Runner) execFuzz(ctx *Ctx, s *ast.FuzzStmt, scan string) error {
	lists := make([][]any, len(s.Lists))
	for i, le := range s.Lists {
		v, err := r.evalExpr(ctx, le)
		if err != nil {
			return fmt.Errorf("fuzz: %w", err)
		}
		items, ok := v.([]any)
		if !ok {
			return fmt.Errorf("fuzz: binding %q needs a list, got %T", s.Vars[i], v)
		}
		if len(items) == 0 {
			return nil // nothing to fuzz
		}
		lists[i] = items
	}
	combos := product(lists)
	if len(combos) > 20000 {
		return fmt.Errorf("fuzz: %d combinations exceeds the 20000 limit", len(combos))
	}
	workers := r.concurrency
	if workers < 1 {
		workers = 1
	}
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for _, combo := range combos {
		wg.Add(1)
		go func(combo []any) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			m := map[string]any{}
			for j := range combo {
				m[s.Vars[j]] = combo[j]
			}
			c2 := ctx.child(m)
			err := r.execStmts(c2, s.Body, scan)
			if err != nil && err != ErrBreak && err != ErrAbort {
				r.record(Finding{Level: "fail", Severity: "low", Confidence: "confirmed", Scan: scan, Msg: "fuzz: " + err.Error()})
			}
		}(combo)
	}
	wg.Wait()
	return nil
}

// product computes the cartesian product of lists.
func product(lists [][]any) [][]any {
	total := 1
	for _, l := range lists {
		total *= len(l)
	}
	out := make([][]any, 0, total)
	idx := make([]int, len(lists))
	for n := 0; n < total; n++ {
		combo := make([]any, len(lists))
		for i, l := range lists {
			combo[i] = l[idx[i]]
		}
		out = append(out, combo)
		for i := len(lists) - 1; i >= 0; i-- {
			idx[i]++
			if idx[i] < len(lists[i]) {
				break
			}
			idx[i] = 0
		}
	}
	return out
}

func (r *Runner) execInclude(ctx *Ctx, s *ast.IncludeStmt, scan string) error {
	if r.depth > 16 {
		return errors.New("include depth exceeded (cycle?)")
	}
	path, err := r.interpString(s.Path, ctx)
	if err != nil {
		return err
	}
	full := path
	if !filepath.IsAbs(full) {
		full = filepath.Join(r.Dir, path)
	}
	prog, ok := r.includes[full]
	if !ok {
		data, err := os.ReadFile(full)
		if err != nil {
			return fmt.Errorf("include %s: %w", path, err)
		}
		prog, err = parser.Parse(full, string(data))
		if err != nil {
			return fmt.Errorf("include %s: %w", path, err)
		}
		r.includes[full] = prog
	}
	r.depth++
	defer func() { r.depth-- }()
	return r.execStmts(ctx, prog.Stmts, scan)
}

func (r *Runner) execWordlist(ctx *Ctx, s *ast.WordlistStmt, scan string) error {
	if s.File != "" {
		full := s.File
		if !filepath.IsAbs(full) {
			full = filepath.Join(r.Dir, s.File)
		}
		data, err := os.ReadFile(full)
		if err != nil {
			return fmt.Errorf("wordlist %s: %w", s.File, err)
		}
		lines := []any{}
		for _, ln := range strings.Split(string(data), "\n") {
			ln = strings.TrimSpace(ln)
			if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, "//") {
				continue
			}
			lines = append(lines, ln)
		}
		ctx.setGlobal(s.Name, lines)
		return nil
	}
	v, err := r.evalExpr(ctx, s.X)
	if err != nil {
		return fmt.Errorf("wordlist %s: %w", s.Name, err)
	}
	ctx.setGlobal(s.Name, v)
	return nil
}
