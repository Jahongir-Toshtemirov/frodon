package interp

// detect.go — the v0.2 differential detection engine.
//
// Every detection follows the same 3-phase protocol so that findings are
// precise (no signature-only guessing) and complete (blind injection is
// caught through response *differences*, not just error strings):
//
//	1. BASELINE — a benign request, fingerprinted (status, length, hash, timing)
//	2. PROBE    — each payload, fingerprinted the same way
//	3. DIFF     — only meaningful deviations become findings, tagged
//	              confirmed (unambiguous) or candidate (needs manual check)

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

func (r *Runner) fingerprint(ctx *Ctx, path string) (respFingerprint, error) {
	res, err := r.doRequest(ctx, "GET", path, "", nil, nil)
	if err != nil {
		return respFingerprint{}, err
	}
	if res == nil {
		return respFingerprint{}, fmt.Errorf("no response")
	}
	if res.Err != nil {
		return respFingerprint{}, res.Err
	}
	sum := sha256.Sum256(res.Body)
	return respFingerprint{
		ok:     true,
		status: float64(res.Status),
		length: len(res.Body),
		hash:   hex.EncodeToString(sum[:8]),
		millis: float64(res.Dur.Milliseconds()),
		body:   string(res.Body),
	}, nil
}

// similar reports whether two fingerprints are indistinguishable.
func similar(a, b respFingerprint) bool {
	if !a.ok || !b.ok {
		return false
	}
	if a.status != b.status {
		return false
	}
	tol := 16 + (a.length+b.length)*3/200 // 16 bytes or 3%, whichever is larger
	d := a.length - b.length
	if d < 0 {
		d = -d
	}
	return d <= tol
}

// withParam appends param=payload to a path (handles existing query strings).
func withParam(path, param, payload string) string {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return path + sep + url.QueryEscape(param) + "=" + url.QueryEscape(payload)
}

var reSQLError = regexp.MustCompile(`(?i)(you have an error in your sql|warning: mysql|unclosed quotation mark|quoted string not properly terminated|unterminated string|sqlite[23]?\.?error|psql:|ora-\d{5}|sql syntax error|odbc.*error)`)

func (r *Runner) execDetect(ctx *Ctx, s *ast.DetectStmt, scan string) error {
	switch s.Kind {
	case "sqli":
		return r.detectSQLiError(ctx, s, scan)
	case "sqli-time":
		return r.detectSQLiTime(ctx, s, scan)
	case "sqli-bool":
		return r.detectSQLiBool(ctx, s, scan)
	case "xss":
		return r.detectXSS(ctx, s, scan)
	case "ssrf":
		return r.detectSSRF(ctx, s, scan)
	}
	return fmt.Errorf("detect: unknown kind %q", s.Kind)
}

func (r *Runner) detectFail(scan, msg string, err error) {
	r.record(Finding{Level: "fail", Severity: "low", Confidence: "confirmed", Scan: scan, Msg: fmt.Sprintf("detect: %s: %v", msg, err)})
}
