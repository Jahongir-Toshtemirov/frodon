package interp

// blocks.go — assert/extract/log execution.

import (
	"fmt"
	"regexp"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

func (r *Runner) execAssert(ctx *Ctx, s *ast.AssertStmt, scan string) error {
	v, err := r.evalExpr(ctx, s.X)
	if err != nil {
		return fmt.Errorf("assert: %w", err)
	}
	if truthy(v) {
		r.record(Finding{Level: "pass", Scan: scan, Msg: renderExpr(s.X)})
		r.vlogf("PASS  [%s] %s\n", scan, renderExpr(s.X))
		return nil
	}
	detail := r.respDetail(ctx)
	r.record(Finding{Level: "fail", Confidence: "confirmed", Scan: scan, Msg: "assert " + renderExpr(s.X) + " — " + detail})
	r.vlogf("FAIL  [%s] assert %s — %s\n", scan, renderExpr(s.X), detail)
	return nil
}

func (r *Runner) respDetail(ctx *Ctx) string {
	sc := ctx.Scopes[len(ctx.Scopes)-1]
	status := sc["status"]
	if status == nil {
		return "no successful response (request failed or not run)"
	}
	body, _ := sc["body"].(string)
	tm, _ := sc["time_ms"].(float64)
	return fmt.Sprintf("got status=%v time_ms=%.0f body=%.120q", status, tm, body)
}

func (r *Runner) execLog(ctx *Ctx, s *ast.LogStmt, scan string) error {
	msg, err := r.interpString(s.Msg, ctx)
	if err != nil {
		return err
	}
	switch s.Level {
	case 0:
		r.logf("%s\n", msg)
	case 1:
		r.record(Finding{Level: "warn", Severity: "low", Confidence: "confirmed", Scan: scan, Msg: msg})
		r.logf("[warn] %s\n", msg)
	default:
		r.record(Finding{Level: "fail", Severity: "high", Confidence: "confirmed", Scan: scan, Msg: msg})
		r.logf("[error] %s\n", msg)
		return ErrAbort
	}
	return nil
}

func (r *Runner) execExtract(ctx *Ctx, s *ast.ExtractStmt, scan string) error {
	var v any
	switch s.Source {
	case "json":
		base, _ := ctx.lookup("__json")
		found, ok := jsonPathLookup(base, s.Pattern)
		if !ok {
			r.record(Finding{Level: "warn", Scan: scan, Msg: fmt.Sprintf("extract: json path %q not found", s.Pattern)})
		}
		v = found
	case "header":
		m, _ := ctx.lookup("__headers")
		if hm, ok := m.(map[string]string); ok {
			if hv, ok := hm[httpCanonical(s.Pattern)]; ok {
				v = hv
			}
		}
	case "regex":
		body, _ := ctx.lookup("body")
		bs, _ := body.(string)
		re, err := regexp.Compile(s.Pattern)
		if err != nil {
			return fmt.Errorf("extract: bad regex: %w", err)
		}
		if mm := re.FindStringSubmatch(bs); mm != nil {
			if len(mm) > 1 {
				v = mm[1]
			} else {
				v = mm[0]
			}
		} else {
			r.record(Finding{Level: "warn", Scan: scan, Msg: "extract: regex did not match"})
		}
	case "body":
		body, _ := ctx.lookup("body")
		v = body
	case "status":
		v, _ = ctx.lookup("status")
	default:
		return fmt.Errorf("extract: unknown source %q", s.Source)
	}
	ctx.setLocal(s.Var, v)
	r.vlogf("SET   [%s] %s = %v\n", scan, s.Var, v)
	return nil
}
