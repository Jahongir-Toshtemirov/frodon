package interp

// detectmore.go — XSS reflection and SSRF detections.

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

// detectXSS — payload reflection. A verbatim reflection is a strong
// candidate but exploitability depends on context, so it stays `candidate`.
func (r *Runner) detectXSS(ctx *Ctx, s *ast.DetectStmt, scan string) error {
	base, err := r.fingerprint(ctx, withParam(s.Path, s.Param, "frodon-baseline-9981"))
	if err != nil {
		r.detectFail(scan, "baseline request failed", err)
		return nil
	}
	payloads := []string{`<script>alert(1)</script>`, `"><svg onload=alert(1)>`}
	for _, p := range payloads {
		fp, err := r.fingerprint(ctx, withParam(s.Path, s.Param, p))
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		if strings.Contains(fp.body, p) && !strings.Contains(base.body, p) {
			r.record(Finding{Level: "warn", Severity: "medium", Confidence: "candidate", Scan: scan,
				Msg: fmt.Sprintf("detect xss: payload %q reflected VERBATIM (unencoded) in %s (parameter %s) — verify exploitability in context manually", p, s.Path, s.Param)})
		}
	}
	return nil
}

var (
	reCloudMetadata = regexp.MustCompile(`(?i)(ami-id|instance-id|iam/security-credentials|compute\.metadata|latest/meta-data)`)
	rePasswd        = regexp.MustCompile(`root:[x*]?:`)
	reLoopbackHTML  = regexp.MustCompile(`(?i)(<html|server: |<!doctype)`)
)

// detectSSRF — server-side request forgery probes: cloud metadata,
// file-scheme reads and loopback reachability, all response-verified.
func (r *Runner) detectSSRF(ctx *Ctx, s *ast.DetectStmt, scan string) error {
	type ssrfProbe struct {
		p       string
		re      *regexp.Regexp
		msg     string
		level   string
		sev     string
		conf    string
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
		fp, err := r.fingerprint(ctx, withParam(s.Path, s.Param, pr.p))
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		if pr.re.MatchString(fp.body) {
			r.record(Finding{Level: pr.level, Severity: pr.sev, Confidence: pr.conf, Scan: scan,
				Msg: fmt.Sprintf("detect ssrf: %s — payload %q on %s (parameter %s)", pr.msg, pr.p, s.Path, s.Param)})
		}
	}
	return nil
}
