package interp

// detectblind.go — differential SQL injection detections (error, time, boolean).

import (
	"fmt"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

// detectSQLiError — error-based SQL injection via error signatures and
// unexpected 5xx responses, verified against a double-measured baseline so
// dynamic/noisy pages do not produce false candidates.
func (r *Runner) detectSQLiError(ctx *Ctx, s *ast.DetectStmt, scan string, ip injectPoint) error {
	base, stable, err := r.stableBaseline(ctx, s.Path, ip, "frodon-baseline-9981")
	if err != nil {
		r.detectFail(scan, "baseline request failed", err)
		return nil
	}
	baseErr := reSQLError.MatchString(base.body)
	payloads := []string{`'`, `' OR '1'='1`, `" OR "1"="1`, `' ORDER BY 1-- -`}
	for _, p := range payloads {
		fp, err := r.fingerprintAt(ctx, s.Path, ip, p)
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		if fp.status >= 500 && base.status < 500 {
			r.record(Finding{Level: "fail", Severity: "critical", Confidence: "confirmed", Scan: scan,
				Msg: fmt.Sprintf("detect sqli: error-based SQL injection — %s responded %d (baseline %d) with payload %q (injected into %s %q)", s.Path, int(fp.status), int(base.status), p, ip.target, ip.field)})
			return nil
		}
		if reSQLError.MatchString(fp.body) && !baseErr {
			r.record(Finding{Level: "fail", Severity: "critical", Confidence: "confirmed", Scan: scan,
				Msg: fmt.Sprintf("detect sqli: SQL error signature appears only with payload %q on %s (injected into %s %q)", p, s.Path, ip.target, ip.field)})
			return nil
		}
		if !similar(fp, base) && stable {
			r.record(Finding{Level: "warn", Severity: "medium", Confidence: "candidate", Scan: scan,
				Msg: fmt.Sprintf("detect sqli: response changed with payload %q on %s (injected into %s %q) but no signature matched — investigate manually", p, s.Path, ip.target, ip.field)})
		}
	}
	return nil
}

// detectSQLiTime — blind time-based SQL injection via SLEEP/pg_sleep/WAITFOR,
// measured as a timing delta against the baseline request.
func (r *Runner) detectSQLiTime(ctx *Ctx, s *ast.DetectStmt, scan string, ip injectPoint) error {
	base, _, err := r.stableBaseline(ctx, s.Path, ip, "frodon-baseline-9981")
	if err != nil {
		r.detectFail(scan, "baseline request failed", err)
		return nil
	}
	type timePayload struct {
		p  string
		db string
	}
	payloads := []timePayload{
		{`1' AND SLEEP(5)-- -`, "MySQL"},
		{`'; SELECT pg_sleep(5)--`, "PostgreSQL"},
		{`'; WAITFOR DELAY '0:0:5'--`, "MSSQL"},
	}
	for _, tp := range payloads {
		fp, err := r.fingerprintAt(ctx, s.Path, ip, tp.p)
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		if delta := fp.millis - base.millis; delta >= 4000 {
			r.record(Finding{Level: "fail", Severity: "critical", Confidence: "confirmed", Scan: scan,
				Msg: fmt.Sprintf("detect sqli time: time-based BLIND SQL injection confirmed — %s took %+.0f ms longer with payload %q (%s syntax, injected into %s %q)", s.Path, delta, tp.p, tp.db, ip.target, ip.field)})
			return nil
		}
	}
	return nil
}

// detectSQLiBool — blind boolean-based SQL injection, v0.3 logic.
//
// The injection is confirmed when the response to a TRUTHY condition differs
// from the response to the matching FALSY condition (the app evaluates the
// injected SQL), AND a CONTROL condition (a second, different truthy
// condition) reproduces the truthy response. The control pair filters out
// dynamic/noisy pages: if two truthy responses already differ from each
// other, the page is unstable and we downgrade to candidate.
//
// (v0.2 bug: required the truthy response to match a baseline that returned
// no rows, which silently suppressed findings on textbook-vulnerable
// endpoints where a true condition returns rows.)
func (r *Runner) detectSQLiBool(ctx *Ctx, s *ast.DetectStmt, scan string, ip injectPoint) error {
	type boolPair struct {
		truthy, falsy, control, style string
	}
	pairs := []boolPair{
		{`1' AND '1'='1`, `1' AND '1'='2`, `1' AND '2'='2`, "string"},
		{`1 AND 1=1`, `1 AND 1=2`, `1 AND 2=2`, "numeric"},
	}
	for _, bp := range pairs {
		ft, err := r.fingerprintAt(ctx, s.Path, ip, bp.truthy)
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		ff, err := r.fingerprintAt(ctx, s.Path, ip, bp.falsy)
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		fc, err := r.fingerprintAt(ctx, s.Path, ip, bp.control)
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		if similar(ft, ff) {
			continue // app did not evaluate the condition for this style
		}
		if similar(fc, ft) {
			r.record(Finding{Level: "fail", Severity: "critical", Confidence: "confirmed", Scan: scan,
				Msg: fmt.Sprintf("detect sqli bool: boolean-based BLIND SQL injection confirmed — %s (injected into %s %q): truthy %q and falsy %q produce different responses while two truthy conditions agree (%s style)", s.Path, ip.target, ip.field, bp.truthy, bp.falsy, bp.style)})
			return nil
		}
		r.record(Finding{Level: "warn", Severity: "critical", Confidence: "candidate", Scan: scan,
			Msg: fmt.Sprintf("detect sqli bool: truthy and falsy conditions differ on %s (injected into %s %q) but the page is dynamic — verify manually", s.Path, ip.target, ip.field)})
		return nil
	}
	return nil
}
