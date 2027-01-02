package interp

// exec.go — statement execution.

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

func (r *Runner) execStmts(ctx *Ctx, stmts []ast.Stmt, scan string) error {
	for _, st := range stmts {
		if err := r.execStmt(ctx, st, scan); err != nil {
			return err
		}
	}
	return nil
}

func (r *Runner) execStmt(ctx *Ctx, st ast.Stmt, scan string) error {
	switch s := st.(type) {
	case *ast.SetStmt:
		v, err := r.evalExpr(ctx, s.X)
		if err != nil {
			return fmt.Errorf("set %s: %w", s.Name, err)
		}
		if s.Name == "base" {
			if b, ok := v.(string); ok {
				r.base = b
			}
		}
		if s.Local {
			ctx.setLocal(s.Name, v)
		} else {
			ctx.setGlobal(s.Name, v)
		}
		return nil
	case *ast.ScanStmt:
		err := r.execStmts(ctx.child(map[string]any{}), s.Body, s.Name)
		if err == ErrBreak || err == ErrAbort {
			return nil
		}
		return err
	case *ast.IncludeStmt:
		return r.execInclude(ctx, s, scan)
	case *ast.RequestStmt:
		return r.execRequestStmt(ctx, s, scan)
	case *ast.HeaderStmt:
		v, err := r.interpString(s.Val, ctx)
		if err != nil {
			return err
		}
		r.defHeaders[s.Key] = v
		return nil
	case *ast.QueryStmt:
		v, err := r.interpString(s.Val, ctx)
		if err != nil {
			return err
		}
		r.defQuery[s.Key] = v
		return nil
	case *ast.CookieStmt:
		v, err := r.interpString(s.Val, ctx)
		if err != nil {
			return err
		}
		r.defCookies[s.Key] = v
		return nil
	case *ast.AuthStmt:
		return r.execAuth(ctx, s)
	case *ast.TimeoutStmt:
		r.timeout = s.D
		return nil
	case *ast.RetriesStmt:
		r.retries = s.N
		return nil
	case *ast.InsecureStmt:
		r.insecure = true
		return nil
	case *ast.FollowStmt:
		r.followMax = s.Max
		return nil
	case *ast.ProxyStmt:
		r.proxy = s.URL
		return nil
	case *ast.RateStmt:
		r.rate = s.PerSec
		return nil
	case *ast.DelayStmt:
		r.delay = s.D
		return nil
	case *ast.ConcurrencyStmt:
		r.concurrency = s.N
		return nil
	case *ast.SleepStmt:
		time.Sleep(s.D)
		return nil
	case *ast.AssertStmt:
		return r.execAssert(ctx, s, scan)
	case *ast.ExtractStmt:
		return r.execExtract(ctx, s, scan)
	case *ast.LogStmt:
		return r.execLog(ctx, s, scan)
	case *ast.ReportStmt:
		r.reportPath = s.Path
		return nil
	case *ast.FlagStmt:
		switch s.Name {
		case "verbose":
			r.Opts.Verbose = true
		case "debug":
			r.Opts.Verbose = true
			r.Opts.Debug = true
		case "silent":
			r.Opts.Silent = true
		}
		return nil
	case *ast.IterStmt:
		return r.execIter(ctx, s, scan)
	case *ast.FuzzStmt:
		return r.execFuzz(ctx, s, scan)
	case *ast.IfStmt:
		cond, err := r.evalExpr(ctx, s.Cond)
		if err != nil {
			return fmt.Errorf("if: %w", err)
		}
		if truthy(cond) {
			return r.execStmts(ctx, s.Then, scan)
		}
		return r.execStmts(ctx, s.Else, scan)
	case *ast.WhileStmt:
		return r.execWhile(ctx, s, scan)
	case *ast.BreakStmt:
		return ErrBreak
	case *ast.AbortStmt:
		return ErrAbort
	case *ast.ProbeStmt:
		return r.execProbe(ctx, s, scan)
	case *ast.DetectStmt:
		return r.execDetect(ctx, s, scan)
	case *ast.MisconfigStmt:
		return r.execMisconfig(ctx, s, scan)
	case *ast.WordlistStmt:
		return r.execWordlist(ctx, s, scan)
	}
	return fmt.Errorf("unsupported statement")
}

func (r *Runner) execAuth(ctx *Ctx, s *ast.AuthStmt) error {
	switch s.Kind {
	case "bearer":
		v, err := r.interpString(s.Val, ctx)
		if err != nil {
			return err
		}
		r.authKind, r.authVal = "bearer", v
	case "basic":
		u, err := r.interpString(s.User, ctx)
		if err != nil {
			return err
		}
		p, err := r.interpString(s.Pass, ctx)
		if err != nil {
			return err
		}
		r.authKind, r.authUser, r.authPass = "basic", u, p
	default:
		v, err := r.interpString(s.Val, ctx)
		if err != nil {
			return err
		}
		r.authKind, r.authVal = "apikey", v
	}
	return nil
}

func (r *Runner) execWhile(ctx *Ctx, s *ast.WhileStmt, scan string) error {
	for i := 0; i < 100000; i++ {
		cond, err := r.evalExpr(ctx, s.Cond)
		if err != nil {
			return fmt.Errorf("while: %w", err)
		}
		if !truthy(cond) {
			return nil
		}
		err = r.execStmts(ctx, s.Body, scan)
		if err == ErrBreak {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return fmt.Errorf("while loop exceeded 100000 iterations")
}

// buildTarget resolves a request path (with interpolation) against the base,
// then enforces the scope allowlist when one is configured.
func (r *Runner) buildTarget(path string) (string, error) {
	var full string
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		full = path
	} else {
		base := strings.TrimSuffix(r.base, "/")
		if base == "" {
			return "", fmt.Errorf("no base set — add `set base = \"https://host\"` before relative path %q", path)
		}
		full = base + path
	}
	if len(r.Opts.Allow) > 0 {
		u, perr := url.Parse(full)
		if perr == nil && u.Host != "" && !hostAllowed(u.Host, r.Opts.Allow) {
			return "", fmt.Errorf("out of scope: host %q is not on the --allow list (add --allow %s to test it)", u.Host, u.Host)
		}
	}
	return full, nil
}

// hostAllowed matches a request host against the allowlist. Entries may be
// bare hosts ("api.example.com") or host:port ("127.0.0.1:8099").
func hostAllowed(host string, allow []string) bool {
	h := strings.ToLower(host)
	for _, a := range allow {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" {
			continue
		}
		if a == h || strings.TrimPrefix(a, "*.") == strings.TrimPrefix(h, "*.") || strings.HasSuffix(h, "."+strings.TrimPrefix(a, "*.")) {
			return true
		}
	}
	return false
}

// applyDefaults fills defQuery into a parsed URL.
func applyDefaults(u *url.URL, defQuery map[string]string) {
	q := u.Query()
	for k, v := range defQuery {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
}
