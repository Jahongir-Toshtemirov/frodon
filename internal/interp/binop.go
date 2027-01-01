package interp

// binop.go — binary operators, regex matching and expression rendering.

import (
	"fmt"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

func (r *Runner) evalBinary(ctx *Ctx, x *ast.Binary) (any, error) {
	switch x.Op {
	case "and":
		lv, err := r.evalExpr(ctx, x.L)
		if err != nil {
			return nil, err
		}
		if !truthy(lv) {
			return false, nil
		}
		rv, err := r.evalExpr(ctx, x.R)
		if err != nil {
			return nil, err
		}
		return truthy(rv), nil
	case "or":
		lv, err := r.evalExpr(ctx, x.L)
		if err != nil {
			return nil, err
		}
		if truthy(lv) {
			return true, nil
		}
		rv, err := r.evalExpr(ctx, x.R)
		if err != nil {
			return nil, err
		}
		return truthy(rv), nil
	}
	l, err := r.evalExpr(ctx, x.L)
	if err != nil {
		return nil, err
	}
	rhs, err := r.evalExpr(ctx, x.R)
	if err != nil {
		return nil, err
	}
	switch x.Op {
	case "==":
		return eqVal(l, rhs), nil
	case "!=":
		return !eqVal(l, rhs), nil
	case ">", "<", ">=", "<=":
		c, ok := cmpOrder(l, rhs)
		if !ok {
			return false, nil
		}
		switch x.Op {
		case ">":
			return c > 0, nil
		case "<":
			return c < 0, nil
		case ">=":
			return c >= 0, nil
		default:
			return c <= 0, nil
		}
	case "contains", "not-contains":
		res := containsVal(l, rhs)
		if x.Op == "not-contains" {
			return !res, nil
		}
		return res, nil
	case "matches", "not-matches":
		res, err := matchesVal(l, rhs)
		if err != nil {
			return nil, err
		}
		if x.Op == "not-matches" {
			return !res, nil
		}
		return res, nil
	case "in", "not-in":
		list, ok := rhs.([]any)
		if !ok {
			return nil, fmt.Errorf("`in` needs a list on the right side")
		}
		found := false
		for _, el := range list {
			if eqVal(l, el) {
				found = true
				break
			}
		}
		if x.Op == "not-in" {
			return !found, nil
		}
		return found, nil
	case "between":
		list, ok := rhs.([]any)
		if !ok || len(list) != 2 {
			return nil, fmt.Errorf("between needs two bounds: x between A and B")
		}
		lo, ok1 := cmpOrder(list[0], l)
		hi, ok2 := cmpOrder(l, list[1])
		return ok1 && ok2 && lo <= 0 && hi <= 0, nil
	}
	return nil, fmt.Errorf("unknown operator %q", x.Op)
}

func containsVal(l, r any) bool {
	if ls, ok := l.(string); ok {
		return strings.Contains(ls, asString(r))
	}
	if ll, ok := l.([]any); ok {
		for _, el := range ll {
			if eqVal(el, r) {
				return true
			}
		}
	}
	return false
}

var reCache sync.Map

func matchesVal(l, pattern any) (bool, error) {
	ls, ok1 := l.(string)
	ps, ok2 := pattern.(string)
	if !ok1 || !ok2 {
		return false, nil
	}
	var re *regexp.Regexp
	if cached, ok := reCache.Load(ps); ok {
		re = cached.(*regexp.Regexp)
	} else {
		var err error
		re, err = regexp.Compile(ps)
		if err != nil {
			return false, fmt.Errorf("bad regex %q: %v", ps, err)
		}
		reCache.Store(ps, re)
	}
	return re.MatchString(ls), nil
}

// httpCanonical normalizes a header name for map lookups.
func httpCanonical(name string) string {
	return textproto.CanonicalMIMEHeaderKey(name)
}

// renderExpr produces a human-readable form of an expression for findings.
func renderExpr(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Lit:
		if x.IsDur {
			return x.Dur.String()
		}
		if x.IsBool {
			return strconv.FormatBool(x.Bool)
		}
		return x.Text
	case *ast.Str:
		return strconv.Quote(x.Raw)
	case *ast.Ident:
		return x.Name
	case *ast.Call:
		parts := make([]string, len(x.Args))
		for i, a := range x.Args {
			parts[i] = renderExpr(a)
		}
		return x.Fn + "(" + strings.Join(parts, ", ") + ")"
	case *ast.ListLit:
		parts := make([]string, len(x.Elems))
		for i, a := range x.Elems {
			parts[i] = renderExpr(a)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case *ast.ObjLit:
		return "{...}"
	case *ast.RangeExpr:
		return renderExpr(x.From) + ".." + renderExpr(x.To)
	case *ast.Unary:
		return "not " + renderExpr(x.X)
	case *ast.Binary:
		return renderExpr(x.L) + " " + x.Op + " " + renderExpr(x.R)
	case *ast.Postfix:
		return renderExpr(x.X) + " " + x.Op
	}
	return "?"
}
