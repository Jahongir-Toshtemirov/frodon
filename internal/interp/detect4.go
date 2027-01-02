package interp

// detect4.go — command injection, XXE and SSTI detectors (v0.4).

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

// detectCmdi — OS command injection, two techniques:
//  1. TIME-BASED: `; sleep 5` style payloads measured against the baseline
//  2. ECHO-BASED: `; echo canary` reflected verbatim in the response
func (r *Runner) detectCmdi(ctx *Ctx, s *ast.DetectStmt, scan string, ip injectPoint) error {
	base, stable, err := r.stableBaseline(ctx, s.Path, ip, "frodon-baseline-9981")
	if err != nil {
		r.detectFail(scan, "baseline request failed", err)
		return nil
	}
	timePayloads := []string{`; sleep 5`, `| sleep 5`, `&& sleep 5`, "`sleep 5`", "$(sleep 5)"}
	for _, p := range timePayloads {
		fp, err := r.fingerprintAt(ctx, s.Path, ip, p)
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		if delta := fp.millis - base.millis; delta >= 4000 {
			r.recordVuln("fail", "confirmed", scan, "cmdi",
				fmt.Sprintf("detect cmdi: TIME-BASED OS command injection confirmed — %s took %+.0f ms longer with payload %q (injected into %s %q)", s.Path, delta, p, ip.target, ip.field))
			return nil
		}
	}
	canary := "; echo frodon-cmd-9981"
	fp, err := r.fingerprintAt(ctx, s.Path, ip, canary)
	if err != nil {
		return nil
	}
	if strings.Contains(fp.body, "frodon-cmd-9981") && !strings.Contains(base.body, "frodon-cmd-9981") {
		r.recordVuln("warn", "candidate", scan, "cmdi",
			fmt.Sprintf("detect cmdi: canary command output reflected in %s (injected into %s %q) — verify command execution manually", s.Path, ip.target, ip.field))
	} else if !stable {
		r.recordVuln("warn", "candidate", scan, "cmdi",
			fmt.Sprintf("detect cmdi: baseline is dynamic on %s — command injection candidates suppressed, inspect manually", s.Path))
	}
	return nil
}

var rePasswd2 = regexp.MustCompile(`(?i)(root:[x*]?:|x:0:0|"uid"\s*:)`)

// detectXXE — XML external entity: inject an XXE doctype that reads
// file:///etc/passwd or the cloud metadata service and diff the response.
func (r *Runner) detectXXE(ctx *Ctx, s *ast.DetectStmt, scan string, ip injectPoint) error {
	if ip.target != "xml" {
		ip = injectPoint{target: "xml", field: ""}
	}
	base, stable, err := r.stableBaseline(ctx, s.Path, ip, "<?xml version=\"1.0\"?><r>frodon</r>")
	if err != nil {
		r.detectFail(scan, "baseline request failed", err)
		return nil
	}
	payloads := []struct {
		p   string
		re  *regexp.Regexp
		msg string
	}{
		{`<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>`, rePasswd2, "/etc/passwd contents returned through the XXE"},
		{`<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">]><r>&xxe;</r>`, reCloudMetadata, "cloud metadata service returned through the XXE"},
	}
	for _, pl := range payloads {
		fp, err := r.fingerprintAt(ctx, s.Path, ip, pl.p)
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		stripped := strings.ReplaceAll(strings.ToLower(fp.body), strings.ToLower(pl.p), "")
		if pl.re.MatchString(stripped) && !similar(fp, base) {
			r.recordVuln("fail", "confirmed", scan, "xxe",
				fmt.Sprintf("detect xxe: %s — payload injected into the XML body of %s", pl.msg, s.Path))
			return nil
		}
		if !similar(fp, base) && stable {
			r.recordVuln("warn", "candidate", scan, "xxe",
				fmt.Sprintf("detect xxe: response changed with entity payload on %s but no known signature — investigate manually", s.Path))
		}
	}
	return nil
}

// detectSSTI — server-side template injection: engines evaluate 7*7 to 49;
// an echoed (non-evaluated) payload is stripped before checking so only
// REAL evaluation confirms.
func (r *Runner) detectSSTI(ctx *Ctx, s *ast.DetectStmt, scan string, ip injectPoint) error {
	base, stable, err := r.stableBaseline(ctx, s.Path, ip, "frodon-baseline-9981")
	if err != nil {
		r.detectFail(scan, "baseline request failed", err)
		return nil
	}
	if strings.Contains(base.body, "49") {
		return nil // page already contains 49 — cannot distinguish evaluation
	}
	payloads := []string{`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}`, `{7*7}`}
	for _, p := range payloads {
		fp, err := r.fingerprintAt(ctx, s.Path, ip, p)
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		stripped := strings.ReplaceAll(fp.body, p, "")
		if strings.Contains(stripped, "49") && !similar(fp, base) {
			r.recordVuln("fail", "confirmed", scan, "ssti",
				fmt.Sprintf("detect ssti: server-side template injection confirmed — template expression %q was EVALUATED (49 appears) on %s (injected into %s %q)", p, s.Path, ip.target, ip.field))
			return nil
		}
		if !similar(fp, base) && stable {
			r.recordVuln("warn", "candidate", scan, "ssti",
				fmt.Sprintf("detect ssti: response changed with template payload %q on %s but no evaluation marker — investigate manually", p, s.Path))
		}
	}
	return nil
}
