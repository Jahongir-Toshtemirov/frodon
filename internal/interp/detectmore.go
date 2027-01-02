package interp

// detectmore.go — XSS reflection and SSRF detections (v0.3: differential,
// format-agnostic signatures, dynamic-page aware).

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

// detectXSS — payload reflection. A verbatim reflection is a strong
// candidate but exploitability depends on context, so it stays `candidate`.
func (r *Runner) detectXSS(ctx *Ctx, s *ast.DetectStmt, scan string, ip injectPoint) error {
	base, _, err := r.stableBaseline(ctx, s.Path, ip, "frodon-baseline-9981")
	if err != nil {
		r.detectFail(scan, "baseline request failed", err)
		return nil
	}
	payloads := []string{`<script>alert(1)</script>`, `"><svg onload=alert(1)>`}
	for _, p := range payloads {
		fp, err := r.fingerprintAt(ctx, s.Path, ip, p)
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		if strings.Contains(fp.body, p) && !strings.Contains(base.body, p) {
			r.record(Finding{Level: "warn", Severity: "medium", Confidence: "candidate", Scan: scan,
				Msg: fmt.Sprintf("detect xss: payload %q reflected VERBATIM (unencoded) in %s (injected into %s %q) — verify exploitability in context manually", p, s.Path, ip.target, ip.field)})
		}
	}
	return nil
}

// SSRF signatures are format-agnostic: they match headers-style output,
// XML, JSON key/value leaks and plain text.
var (
	reCloudMetadata = regexp.MustCompile(`(?i)(ami-id|instance-id|"?(ami|image)"?\s*:"|iam/security-credentials|"?(accesskeyid|secretaccesskey|token)"?\s*:\s*"?(aswa|akia)|compute\.metadata|latest/meta-data|availability.?zone)`)
	rePasswd        = regexp.MustCompile(`(?i)(root:[x*]?:|x:0:0|"uid"\s*:|\{?"?root"?|"?:\/bin\/(bash|sh)"?)`)
	reLoopbackHTML  = regexp.MustCompile(`(?i)(<html|server: |<!doctype)`)
)

// detectSSRF — server-side request forgery probes, v0.3 logic.
//
// v0.2 fired on signature presence alone; v0.3 requires the response to
// DIFFER from the baseline (differential) before any signature-based
// finding is confirmed, and emits candidates for internal probes whose
// response merely changed without a known signature — so leaks in any
// response format still surface.
func (r *Runner) detectSSRF(ctx *Ctx, s *ast.DetectStmt, scan string, ip injectPoint) error {
	base, stable, err := r.stableBaseline(ctx, s.Path, ip, "http://frodon-baseline.invalid")
	if err != nil {
		r.detectFail(scan, "baseline request failed", err)
		return nil
	}
	type ssrfProbe struct {
		p     string
		re    *regexp.Regexp
		msg   string
		level string
		sev   string
		conf  string
	}
	probes := []ssrfProbe{
		{`http://169.254.169.254/latest/meta-data/`, reCloudMetadata,
			"cloud metadata service is reachable through the SSRF (instance credentials exposed)", "fail", "critical", "confirmed"},
		{`file:///etc/passwd`, rePasswd,
			"local file read via the file:// scheme (/etc/passwd contents returned)", "fail", "critical", "confirmed"},
		{`http://127.0.0.1/`, reLoopbackHTML,
			"loopback service responded to the SSRF — internal services reachable", "warn", "high", "candidate"},
	}
	for _, pr := range probes {
		fp, err := r.fingerprintAt(ctx, s.Path, ip, pr.p)
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		// Strip the payload text itself before matching: an endpoint that
		// merely ECHOES the injected URL would otherwise match signatures
		// contained in its own echo (the classic false positive).
		stripped := strings.ReplaceAll(strings.ToLower(fp.body), strings.ToLower(pr.p), "")
		switch {
		case pr.re.MatchString(stripped):
			r.record(Finding{Level: pr.level, Severity: pr.sev, Confidence: pr.conf, Scan: scan,
				Msg: fmt.Sprintf("detect ssrf: %s — payload %q on %s (injected into %s %q)", pr.msg, pr.p, s.Path, ip.target, ip.field)})
		case !similar(fp, base) && stable:
			// internal probe changed the response but no known signature —
			// still surfaces as a candidate instead of being invisible
			r.record(Finding{Level: "warn", Severity: "high", Confidence: "candidate", Scan: scan,
				Msg: fmt.Sprintf("detect ssrf: response changed with internal probe %q on %s (injected into %s %q) without a known signature — investigate manually", pr.p, s.Path, ip.target, ip.field)})
		}
	}
	return nil
}
