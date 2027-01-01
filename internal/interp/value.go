package interp

// value.go — value helpers, interpolation and JSON paths.

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var reInterp = regexp.MustCompile(`\{\{\s*([^{}\s]+)\s*\}\}`)

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0
	case time.Duration:
		return x != 0
	case string:
		return x != ""
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	default:
		return true
	}
}

func isEmpty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	case float64:
		return x == 0
	}
	return false
}

func lengthOf(v any) int {
	switch x := v.(type) {
	case nil:
		return 0
	case string:
		return len(x)
	case []any:
		return len(x)
	case map[string]any:
		return len(x)
	}
	return 0
}

func asString(v any) string { return formatValue(v) }

func formatValue(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case time.Duration:
		return x.String()
	default:
		return fmt.Sprint(x)
	}
}

// eqVal is deep-ish equality for == and list membership.
func eqVal(l, r any) bool {
	if l == nil || r == nil {
		return l == nil && r == nil
	}
	switch a := l.(type) {
	case float64:
		if b, ok := r.(float64); ok {
			return a == b
		}
	case string:
		if b, ok := r.(string); ok {
			return a == b
		}
	case bool:
		if b, ok := r.(bool); ok {
			return a == b
		}
	case time.Duration:
		if b, ok := r.(time.Duration); ok {
			return a == b
		}
	}
	return formatValue(l) == formatValue(r)
}

// cmpOrder returns -1/0/1 when l and r are comparable; ok=false otherwise.
func cmpOrder(l, r any) (int, bool) {
	num := func(v any) (float64, bool) {
		switch x := v.(type) {
		case float64:
			return x, true
		case time.Duration:
			return x.Seconds(), true
		}
		return 0, false
	}
	if a, ok := num(l); ok {
		if b, ok2 := num(r); ok2 {
			switch {
			case a < b:
				return -1, true
			case a > b:
				return 1, true
			default:
				return 0, true
			}
		}
		return 0, false
	}
	if a, ok := l.(string); ok {
		if b, ok2 := r.(string); ok2 {
			return strings.Compare(a, b), true
		}
	}
	return 0, false
}

var reBracket = regexp.MustCompile(`^([^\[\]]*)\[(\d+)\]$`)

// jsonPathLookup walks a decoded JSON value by a dot/bracket path.
func jsonPathLookup(v any, path string) (any, bool) {
	segs := strings.Split(path, ".")
	for _, seg := range segs {
		name := seg
		idx := -1
		if m := reBracket.FindStringSubmatch(seg); m != nil {
			name = m[1]
			idx, _ = strconv.Atoi(m[2])
		}
		if name != "" {
			m, ok := v.(map[string]any)
			if !ok {
				return nil, false
			}
			v, ok = m[name]
			if !ok {
				return nil, false
			}
		}
		if idx >= 0 {
			list, ok := v.([]any)
			if !ok || idx >= len(list) {
				return nil, false
			}
			v = list[idx]
		}
	}
	return v, true
}

// interpString expands {{name}} and {{obj.field}} placeholders.
func (r *Runner) interpString(raw string, ctx *Ctx, extra ...map[string]any) (string, error) {
	var ex map[string]any
	if len(extra) > 0 {
		ex = extra[0]
	}
	var firstErr error
	out := reInterp.ReplaceAllStringFunc(raw, func(m string) string {
		name := reInterp.FindStringSubmatch(m)[1]
		if ex != nil {
			if v, ok := ex[name]; ok {
				return formatValue(v)
			}
		}
		if v, ok := r.resolvePath(ctx, name); ok {
			return formatValue(v)
		}
		if r.Opts.Verbose && !r.Opts.Silent {
			fmt.Fprintf(os.Stderr, "[frodon] warning: unresolved %s\n", m)
		}
		if firstErr == nil {
			firstErr = fmt.Errorf("unresolved placeholder %s", m)
		}
		return ""
	})
	return out, firstErr
}

func (r *Runner) resolvePath(ctx *Ctx, name string) (any, bool) {
	if v, ok := ctx.lookup(name); ok {
		return v, true
	}
	parts := strings.Split(name, ".")
	if len(parts) > 1 {
		if v, ok := ctx.lookup(parts[0]); ok {
			return jsonPathLookup(v, strings.Join(parts[1:], "."))
		}
	}
	return nil, false
}
