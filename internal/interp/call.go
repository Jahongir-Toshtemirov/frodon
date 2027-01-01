package interp

// call.go — builtin function calls.

import (
	"fmt"
	"math/rand"
	"os"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

func (r *Runner) evalCall(ctx *Ctx, x *ast.Call) (any, error) {
	args := make([]any, len(x.Args))
	for i, a := range x.Args {
		v, err := r.evalExpr(ctx, a)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", x.Fn, err)
		}
		args[i] = v
	}
	arg := func(i int) any {
		if i < len(args) {
			return args[i]
		}
		return nil
	}
	need := func(n int) error {
		if len(args) != n {
			return fmt.Errorf("%s takes %d argument(s), got %d", x.Fn, n, len(args))
		}
		return nil
	}
	switch x.Fn {
	case "env":
		if err := need(1); err != nil {
			return nil, err
		}
		name, _ := args[0].(string)
		if v, ok := os.LookupEnv(name); ok {
			return v, nil
		}
		return "", nil
	case "json":
		if err := need(1); err != nil {
			return nil, err
		}
		path, _ := args[0].(string)
		base, _ := ctx.lookup("__json")
		v, _ := jsonPathLookup(base, path)
		return v, nil
	case "header":
		if err := need(1); err != nil {
			return nil, err
		}
		name, _ := args[0].(string)
		m, _ := ctx.lookup("__headers")
		if hm, ok := m.(map[string]string); ok {
			if v, ok := hm[httpCanonical(name)]; ok {
				return v, nil
			}
		}
		return nil, nil
	case "shuffle":
		if err := need(1); err != nil {
			return nil, err
		}
		list, ok := args[0].([]any)
		if !ok {
			return nil, fmt.Errorf("shuffle needs a list")
		}
		out := append([]any{}, list...)
		rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
		return out, nil
	case "sample":
		if err := need(2); err != nil {
			return nil, err
		}
		list, ok := args[0].([]any)
		if !ok {
			return nil, fmt.Errorf("sample needs a list")
		}
		n, _ := args[1].(float64)
		if n < 0 || int(n) > len(list) {
			n = float64(len(list))
		}
		shuf := append([]any{}, list...)
		rand.Shuffle(len(shuf), func(i, j int) { shuf[i], shuf[j] = shuf[j], shuf[i] })
		return shuf[:int(n)], nil
	case "unique":
		if err := need(1); err != nil {
			return nil, err
		}
		list, ok := args[0].([]any)
		if !ok {
			return nil, fmt.Errorf("unique needs a list")
		}
		seen := map[string]bool{}
		out := []any{}
		for _, v := range list {
			k := formatValue(v)
			if !seen[k] {
				seen[k] = true
				out = append(out, v)
			}
		}
		return out, nil
	case "generate":
		if err := need(2); err != nil {
			return nil, err
		}
		n, _ := args[0].(float64)
		pat, _ := args[1].(string)
		if n < 0 || n > 100000 {
			return nil, fmt.Errorf("generate: n out of range")
		}
		out := make([]any, 0, int(n))
		for i := 1; i <= int(n); i++ {
			s, err := r.interpString(pat, ctx, map[string]any{"i": float64(i)})
			if err != nil {
				return nil, err
			}
			out = append(out, s)
		}
		return out, nil
	case "range":
		if err := need(2); err != nil {
			return nil, err
		}
		f, ok1 := arg(0).(float64)
		t, ok2 := arg(1).(float64)
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("range(a, b) needs two numbers")
		}
		return rangeList(f, t), nil
	case "length":
		if err := need(1); err != nil {
			return nil, err
		}
		return float64(lengthOf(args[0])), nil
	}
	return nil, fmt.Errorf("unknown function %q — available: env, json, header, shuffle, sample, unique, generate, range, length", x.Fn)
}
