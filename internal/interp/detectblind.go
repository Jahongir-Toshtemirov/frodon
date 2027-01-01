package interp

// detectblind.go — differential SQL injection detections (error, time, boolean).

import (
	"fmt"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

// detectSQLiError — error-based SQL injection via error signatures and
// unexpected 5xx responses, verified against a clean baseline.
func (r *Runner) detectSQLiError(ctx *Ctx, s *ast.DetectStmt, scan string) error {
	base, err := r.fingerprint(ctx, withParam(s.Path, s.Param, "frodon-baseline-9981"))
	if err != nil {
		r.detectFail(scan, "baseline request failed", err)
		return nil
	}
	baseErr := reSQLError.MatchString(base.body)
	payloads := []string{`'`, `' OR '1'='1`, `" OR "1"="1`, `' ORDER BY 1-- -`}
	for _, p := range payloads {
		fp, err := r.fingerprint(ctx, withParam(s.Path, s.Param, p))
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		if fp.status >= 500 && base.status < 500 {
			r.record(Finding{Level: "fail", Severity: "critical", Confidence: "confirmed", Scan: scan,
				Msg: fmt.Sprintf("detect sqli: error-based SQL injection — %s responded %d (baseline %d) with payload %q (parameter %s)", s.Path, int(fp.status), int(base.status), p, s.Param)})
			return nil
		}
		if reSQLError.MatchString(fp.body) && !baseErr {
			r.record(Finding{Level: "fail", Severity: "critical", Confidence: "confirmed", Scan: scan,
				Msg: fmt.Sprintf("detect sqli: SQL error signature appears only with payload %q on %s (parameter %s)", p, s.Path, s.Param)})
			return nil
		}
		if !similar(fp, base) {
			r.record(Finding{Level: "warn", Severity: "medium", Confidence: "candidate", Scan: scan,
				Msg: fmt.Sprintf("detect sqli: response changed with payload %q on %s (parameter %s) but no signature matched — investigate manually", p, s.Path, s.Param)})
		}
	}
	return nil
}

// detectSQLiTime — blind time-based SQL injection via SLEEP/pg_sleep/WAITFOR,
// measured as a timing delta against the baseline request.
func (r *Runner) detectSQLiTime(ctx *Ctx, s *ast.DetectStmt, scan string) error {
	base, err := r.fingerprint(ctx, withParam(s.Path, s.Param, "frodon-baseline-9981"))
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
		fp, err := r.fingerprint(ctx, withParam(s.Path, s.Param, tp.p))
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		if delta := fp.millis - base.millis; delta >= 4000 {
			r.record(Finding{Level: "fail", Severity: "critical", Confidence: "confirmed", Scan: scan,
				Msg: fmt.Sprintf("detect sqli time: time-based BLIND SQL injection confirmed — %s took %+.0f ms longer with payload %q (%s syntax, parameter %s)", s.Path, delta, tp.p, tp.db, s.Param)})
			return nil
		}
	}
	return nil
}

// detectSQLiBool — blind boolean-based SQL injection: a truthy condition must
// reproduce the baseline response while the falsy condition differs.
func (r *Runner) detectSQLiBool(ctx *Ctx, s *ast.DetectStmt, scan string) error {
	base, err := r.fingerprint(ctx, withParam(s.Path, s.Param, "frodon-baseline-9981"))
	if err != nil {
		r.detectFail(scan, "baseline request failed", err)
		return nil
	}
	type boolPair struct {
		truthy, falsy, style string
	}
	pairs := []boolPair{
		{`1' AND '1'='1`, `1' AND '1'='2`, "string"},
		{`1 AND 1=1`, `1 AND 1=2`, "numeric"},
	}
	for _, bp := range pairs {
		ft, err := r.fingerprint(ctx, withParam(s.Path, s.Param, bp.truthy))
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		ff, err := r.fingerprint(ctx, withParam(s.Path, s.Param, bp.falsy))
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		if similar(ft, base) && !similar(ff, ft) && !similar(ff, base) {
			r.record(Finding{Level: "fail", Severity: "critical", Confidence: "confirmed", Scan: scan,
				Msg: fmt.Sprintf("detect sqli bool: boolean-based BLIND SQL injection confirmed — %s (parameter %s): truthy %q matches baseline but falsy %q changes the response (%s style)", s.Path, s.Param, bp.truthy, bp.falsy, bp.style)})
			return nil
		}
	}
	return nil
}
