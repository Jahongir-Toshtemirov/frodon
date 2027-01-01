package interp

// eval.go — expression evaluation core.

import (
	"fmt"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

// evalExpr evaluates an expression against the current context.
func (r *Runner) evalExpr(ctx *Ctx, e ast.Expr) (any, error) {
	switch x := e.(type) {
	case *ast.Lit:
		if x.IsBool {
			return x.Bool, nil
		}
		if x.IsDur {
			return x.Dur, nil
		}
		return x.Num, nil
	case *ast.Str:
		return r.interpString(x.Raw, ctx)
	case *ast.Ident:
		if x.Name == "code" {
			if v, ok := ctx.lookup("status"); ok {
				return v, nil
			}
		}
		if v, ok := ctx.lookup(x.Name); ok {
			return v, nil
		}
		return nil, fmt.Errorf("unknown variable %q", x.Name)
	case *ast.Call:
		return r.evalCall(ctx, x)
	case *ast.ListLit:
		out := make([]any, 0, len(x.Elems))
		for _, el := range x.Elems {
			v, err := r.evalExpr(ctx, el)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case *ast.ObjLit:
		out := make(map[string]any, len(x.Keys))
		for i, k := range x.Keys {
			v, err := r.evalExpr(ctx, x.Vals[i])
			if err != nil {
				return nil, err
			}
			out[k] = v
		}
		return out, nil
	case *ast.RangeExpr:
		from, err := r.evalExpr(ctx, x.From)
		if err != nil {
			return nil, err
		}
		to, err := r.evalExpr(ctx, x.To)
		if err != nil {
			return nil, err
		}
		f, ok1 := from.(float64)
		t, ok2 := to.(float64)
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("a..b needs two numbers")
		}
		return rangeList(f, t), nil
	case *ast.Unary:
		v, err := r.evalExpr(ctx, x.X)
		if err != nil {
			return nil, err
		}
		return !truthy(v), nil
	case *ast.Binary:
		return r.evalBinary(ctx, x)
	case *ast.Postfix:
		v, err := r.evalExpr(ctx, x.X)
		if err != nil {
			return nil, err
		}
		switch x.Op {
		case "exists":
			return v != nil, nil
		case "missing":
			return v == nil, nil
		case "empty":
			return isEmpty(v), nil
		case "truthy":
			return truthy(v), nil
		case "falsy":
			return !truthy(v), nil
		case "length":
			return float64(lengthOf(v)), nil
		}
	}
	return nil, fmt.Errorf("unsupported expression")
}

func rangeList(f, t float64) []any {
	out := []any{}
	if f <= t {
		for i := f; i <= t; i++ {
			out = append(out, i)
		}
	} else {
		for i := f; i >= t; i-- {
			out = append(out, i)
		}
	}
	return out
}
