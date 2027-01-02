package interp

// detect.go — the v0.2/v0.3 differential detection engine.
//
// Every detection follows the same 3-phase protocol so that findings are
// precise (no signature-only guessing) and complete (blind injection is
// caught through response *differences*, not just error strings):
//
//	1. BASELINE — a benign request, fingerprinted (status, length, hash, timing);
//	              measured TWICE so dynamic/noisy pages are detected and
//	              candidate findings are suppressed on them
//	2. PROBE    — each payload, fingerprinted the same way
//	3. DIFF     — only meaningful deviations become findings, tagged
//	              confirmed (unambiguous) or candidate (needs manual check)
//
// Payloads can be injected into query parameters, JSON bodies, form bodies,
// headers and cookies.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

// respFingerprint is the observable fingerprint of one response.
type respFingerprint struct {
	ok     bool
	status float64
	length int
	hash   string
	millis float64
	body   string
}

// injectPoint describes where a detection payload is placed.
type injectPoint struct {
	target string // param | json | form | header | cookie
	field  string
}

func resultFingerprint(res *Result) respFingerprint {
	if res == nil || res.Err != nil {
		return respFingerprint{}
	}
	sum := sha256.Sum256(res.Body)
	return respFingerprint{
		ok:     true,
		status: float64(res.Status),
		length: len(res.Body),
		hash:   hex.EncodeToString(sum[:8]),
		millis: float64(res.Dur.Milliseconds()),
		body:   string(res.Body),
	}
}

// fingerprintAt injects one payload through the injection point and
// fingerprints the response.
func (r *Runner) fingerprintAt(ctx *Ctx, path string, ip injectPoint, payload string) (respFingerprint, error) {
	switch ip.target {
	case "param":
		res, err := r.doRequest(ctx, "GET", withParam(path, ip.field, payload), "", nil, nil)
		return resultFingerprint(res), err
	case "json", "form":
		obj := &ast.ObjLit{Pos: ast.Pos{}, Keys: []string{ip.field}, Vals: []ast.Expr{&ast.Str{Pos: ast.Pos{}, Raw: payload}}}
		res, err := r.doRequest(ctx, "POST", path, ip.target, obj, nil)
		return resultFingerprint(res), err
	case "jsonraw":
		// payload IS the full JSON body (used by nosqli operator injection,
		// where the value itself must be an object like {"$ne": ""})
		res, err := r.doRequest(ctx, "POST", path, "rawjson", &ast.Str{Pos: ast.Pos{}, Raw: payload}, nil)
		return resultFingerprint(res), err
	case "xml":
		// payload IS the full XML body (used by xxe)
		res, err := r.doRequest(ctx, "POST", path, "xml", &ast.Str{Pos: ast.Pos{}, Raw: payload}, nil)
		return resultFingerprint(res), err
	case "header":
		res, err := r.doRequest(ctx, "GET", path, "", nil, map[string]string{ip.field: payload})
		return resultFingerprint(res), err
	case "cookie":
		res, err := r.doRequestFull(ctx, "GET", path, "", nil, nil, map[string]string{ip.field: payload}, false)
		return resultFingerprint(res), err
	}
	return respFingerprint{}, fmt.Errorf("unknown injection point %q", ip.target)
}

// stableBaseline measures the benign response twice; the second return value
// is false when the page is dynamic/noisy (two identical benign requests
// already produce different fingerprints).
func (r *Runner) stableBaseline(ctx *Ctx, path string, ip injectPoint, benign string) (respFingerprint, bool, error) {
	b1, err := r.fingerprintAt(ctx, path, ip, benign)
	if err != nil {
		return b1, false, err
	}
	b2, err := r.fingerprintAt(ctx, path, ip, benign)
	if err != nil {
		return b1, false, err
	}
	return b1, similar(b1, b2), nil
}

// toleranceFor returns the length tolerance for two response sizes. Small
// responses (under 100 bytes) are compared almost exactly — a flat 16-byte
// floor is too forgiving there and lets short leaked responses wave through
// as "similar" to a short baseline.
func toleranceFor(a, b int) int {
	avg := (a + b) / 2
	if avg < 100 {
		return 2
	}
	return 4 + avg*3/200 // 4 bytes or 3%, whichever is larger
}

// byteDiffRatio is the raw-byte-diff fallback for the length-based check:
// the fraction of differing bytes between two bodies (positional comparison
// plus the extra tail). Dynamic pages (timestamps, tokens, counters) differ
// in a tiny fraction of bytes; genuinely different responses differ wholesale.
func byteDiffRatio(a, b respFingerprint) float64 {
	total := a.length
	if b.length > total {
		total = b.length
	}
	if total == 0 {
		return 0
	}
	n := a.length
	if b.length < n {
		n = b.length
	}
	diff := 0
	for i := 0; i < n; i++ {
		if a.body[i] != b.body[i] {
			diff++
		}
	}
	extra := a.length - b.length
	if extra < 0 {
		extra = -extra
	}
	return float64(diff+extra) / float64(total)
}

// similar reports whether two fingerprints are indistinguishable.
func similar(a, b respFingerprint) bool {
	if !a.ok || !b.ok {
		return false
	}
	if a.status != b.status {
		return false
	}
	d := a.length - b.length
	if d < 0 {
		d = -d
	}
	if d > toleranceFor(a.length, b.length) {
		return false
	}
	// raw-byte-diff fallback: a small length drift can still hide a
	// completely different body
	if byteDiffRatio(a, b) > 0.25 {
		return false
	}
	return true
}

// withParam appends param=payload to a path (handles existing query strings).
func withParam(path, param, payload string) string {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return path + sep + url.QueryEscape(param) + "=" + url.QueryEscape(payload)
}

var reSQLError = regexp.MustCompile(`(?i)(you have an error in your sql|warning: mysql|unclosed quotation mark|quoted string not properly terminated|unterminated string|sqlite[23]?\.?error|no such table|unrecognized token|psql:|pg_query|org\.postgresql\.util|postgre(sql)? syntax error|ora-\d{5}|microsoft sql server|incorrect syntax near|conversion failed|odbc.*error)`)

func (r *Runner) execDetect(ctx *Ctx, s *ast.DetectStmt, scan string) error {
	path, err := r.interpString(s.Path, ctx)
	if err != nil {
		return fmt.Errorf("detect path: %w", err)
	}
	st := *s
	st.Path = path
	s = &st
	ip := injectPoint{target: s.Target, field: s.Param}
	if ip.target == "" {
		ip.target = "param"
	}
	switch s.Kind {
	case "sqli":
		return r.detectSQLiError(ctx, s, scan, ip)
	case "sqli-time":
		return r.detectSQLiTime(ctx, s, scan, ip)
	case "sqli-bool":
		return r.detectSQLiBool(ctx, s, scan, ip)
	case "nosqli":
		return r.detectNoSQLi(ctx, s, scan, ip)
	case "cmdi":
		return r.detectCmdi(ctx, s, scan, ip)
	case "xxe":
		return r.detectXXE(ctx, s, scan, ip)
	case "ssti":
		return r.detectSSTI(ctx, s, scan, ip)
	case "hostheader":
		return r.detectHostHeader(ctx, s, scan)
	case "xss":
		return r.detectXSS(ctx, s, scan, ip)
	case "ssrf":
		return r.detectSSRF(ctx, s, scan, ip)
	case "traversal":
		return r.detectTraversal(ctx, s, scan, ip)
	case "redirect":
		return r.detectRedirect(ctx, s, scan, ip)
	case "access":
		return r.detectAccess(ctx, s, scan)
	case "jwt":
		return r.detectJWT(ctx, s, scan)
	case "session":
		return r.detectSession(ctx, s, scan)
	case "idor":
		return r.detectIDOR(ctx, s, scan, ip)
	case "race":
		return r.detectRace(ctx, s, scan)
	case "csrf":
		return r.detectCSRF(ctx, s, scan)
	case "mass":
		return r.detectMass(ctx, s, scan)
	case "graphql":
		return r.detectGraphQL(ctx, s, scan)
	case "exposure":
		return r.detectExposure(ctx, s, scan)
	}
	return fmt.Errorf("detect: unknown kind %q", s.Kind)
}

func (r *Runner) detectFail(scan, msg string, err error) {
	r.record(Finding{Level: "fail", Severity: "low", Confidence: "confirmed", Scan: scan, Msg: fmt.Sprintf("detect: %s: %v", msg, err)})
}
