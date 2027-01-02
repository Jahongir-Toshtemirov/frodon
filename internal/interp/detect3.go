package interp

// detect3.go — path traversal, open redirect and broken-access-control
// detections (v0.3).

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

var (
	reTraversalLeak = regexp.MustCompile(`(?i)(root:[x*]?:|daemon:x:|bin:x:|\{?"?root"?\s*:|:\/bin\/(bash|sh)|\[drivers\]|WINDOWS[/\\]system32)`)
	reCanaryHost    = "frodon.probe.invalid"
)

// detectTraversal — path traversal / local file inclusion probes with
// encoded variants, all differential against the baseline.
func (r *Runner) detectTraversal(ctx *Ctx, s *ast.DetectStmt, scan string, ip injectPoint) error {
	base, stable, err := r.stableBaseline(ctx, s.Path, ip, "frodon-baseline-9981")
	if err != nil {
		r.detectFail(scan, "baseline request failed", err)
		return nil
	}
	payloads := []string{
		`../../../../etc/passwd`,
		`../../../../../../etc/passwd`,
		`....//....//....//etc/passwd`,
		`%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd`,
		`..%2f..%2f..%2fetc%2fpasswd`,
		`/etc/passwd`,
	}
	for _, p := range payloads {
		fp, err := r.fingerprintAt(ctx, s.Path, ip, p)
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		if reTraversalLeak.MatchString(fp.body) && !similar(fp, base) {
			r.record(Finding{Level: "fail", Severity: "critical", Confidence: "confirmed", Scan: scan,
				Msg: fmt.Sprintf("detect traversal: path traversal / LFI confirmed — /etc/passwd contents returned with payload %q on %s (injected into %s %q)", p, s.Path, ip.target, ip.field)})
			return nil
		}
		if !similar(fp, base) && stable {
			r.record(Finding{Level: "warn", Severity: "high", Confidence: "candidate", Scan: scan,
				Msg: fmt.Sprintf("detect traversal: response changed with payload %q on %s (injected into %s %q) — investigate manually", p, s.Path, ip.target, ip.field)})
		}
	}
	return nil
}

// detectRedirect — open redirect: inject a canary URL and verify the server
// actually redirects there (Location header, or the HTTP client followed the
// redirect and failed DNS on the canary host).
func (r *Runner) detectRedirect(ctx *Ctx, s *ast.DetectStmt, scan string, ip injectPoint) error {
	canary := "https://" + reCanaryHost + "/canary"
	res, err := r.doRequest(ctx, "GET", withParam(s.Path, ip.field, canary), "", nil, nil)
	if err != nil {
		r.detectFail(scan, "probe request failed", err)
		return nil
	}
	if res == nil {
		return nil
	}
	redirected := false
	if res.Err != nil && strings.Contains(res.Err.Error(), reCanaryHost) {
		redirected = true // the engine followed the redirect to the canary host
	}
	if res.Headers != nil {
		for _, loc := range res.Headers.Values("Location") {
			if strings.Contains(loc, reCanaryHost) {
				redirected = true
			}
		}
	}
	if redirected {
		r.record(Finding{Level: "fail", Severity: "medium", Confidence: "confirmed", Scan: scan,
			Msg: fmt.Sprintf("detect redirect: OPEN REDIRECT confirmed — %s redirects to the canary host with payload %q (injected into %s %q)", s.Path, canary, ip.target, ip.field)})
		return nil
	}
	// differential fallback: an unexplained response change is a candidate
	base, stable, berr := r.stableBaseline(ctx, s.Path, ip, "https://example-benign.invalid")
	if berr == nil && stable && res.Err == nil {
		fp := resultFingerprint(res)
		if !similar(fp, base) {
			r.record(Finding{Level: "warn", Severity: "low", Confidence: "candidate", Scan: scan,
				Msg: fmt.Sprintf("detect redirect: response changed with canary redirect payload on %s (injected into %s %q) but no redirect to the canary was observed — investigate manually", s.Path, ip.target, ip.field)})
		}
	}
	return nil
}

// detectAccess — broken access control: fetch the path with ALL
// authentication stripped (no bearer/basic/apikey/cookies) and flag the
// endpoint as reachable-by-anyone when it answers 2xx.
func (r *Runner) detectAccess(ctx *Ctx, s *ast.DetectStmt, scan string) error {
	res, err := r.doRequestFull(ctx, "GET", s.Path, "", nil, nil, nil, true)
	if err != nil {
		r.detectFail(scan, "probe request failed", err)
		return nil
	}
	if res == nil || res.Err != nil {
		return nil
	}
	if res.Status >= 200 && res.Status < 300 {
		r.record(Finding{Level: "warn", Severity: "high", Confidence: "confirmed", Scan: scan,
			Msg: fmt.Sprintf("detect access: %s is reachable WITHOUT any authentication (status %d, %d bytes) — verify whether this endpoint should be public", s.Path, res.Status, len(res.Body))})
	} else if res.Status == 401 || res.Status == 403 {
		r.record(Finding{Level: "info", Severity: "info", Confidence: "confirmed", Scan: scan,
			Msg: fmt.Sprintf("detect access: %s correctly rejects unauthenticated access (%d)", s.Path, res.Status)})
	}
	return nil
}
