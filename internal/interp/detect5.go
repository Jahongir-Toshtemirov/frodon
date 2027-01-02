package interp

// detect5.go — NoSQL (Mongo operator) injection and Host header injection.

import (
	"fmt"
	"strings"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

// detectNoSQLi — Mongo-style operator injection. For json targets the value
// itself is injected as an object ({"field": {"$ne": ""}}); for param targets
// the classic bracket syntax field[$ne]= is appended. Boolean logic with a
// control condition mirrors the blind-SQLi engine.
func (r *Runner) detectNoSQLi(ctx *Ctx, s *ast.DetectStmt, scan string, ip injectPoint) error {
	if ip.target == "json" {
		ip.target = "jsonraw"
	}
	if ip.target == "jsonraw" {
		mk := func(op string) func() (respFingerprint, error) {
			return func() (respFingerprint, error) {
				body := `{ "` + ip.field + `": ` + op + ` }`
				return r.fingerprintAt(ctx, s.Path, ip, body)
			}
		}
		return r.nosqlBoolean(ctx, s, scan, mk(`{"$ne": ""}`), mk(`{"$regex": "^zzz-no-match$"}`), mk(`{"$ne": "b"}`), ip)
	}
	// param target → bracket syntax field[$op]=value appended to the query
	truthy := func() (respFingerprint, error) {
		return r.fingerprintAt(ctx, s.Path, injectPoint{target: "param", field: ip.field + "[$ne]"}, "a")
	}
	falsy := func() (respFingerprint, error) {
		return r.fingerprintAt(ctx, s.Path, injectPoint{target: "param", field: ip.field + "[$regex]"}, "^zzz-no-match$")
	}
	control := func() (respFingerprint, error) {
		return r.fingerprintAt(ctx, s.Path, injectPoint{target: "param", field: ip.field + "[$ne]"}, "b")
	}
	return r.nosqlBoolean(ctx, s, scan, truthy, falsy, control, ip)
}

func (r *Runner) nosqlBoolean(ctx *Ctx, s *ast.DetectStmt, scan string, truthy, falsy, control func() (respFingerprint, error), ip injectPoint) error {
	ft, err := truthy()
	if err != nil {
		r.detectFail(scan, "probe request failed", err)
		return nil
	}
	ff, err := falsy()
	if err != nil {
		r.detectFail(scan, "probe request failed", err)
		return nil
	}
	if similar(ft, ff) {
		return nil // app ignored the operators
	}
	fc, err := control()
	if err != nil {
		r.detectFail(scan, "probe request failed", err)
		return nil
	}
	if similar(fc, ft) {
		r.recordVuln("fail", "confirmed", scan, "nosqli",
			fmt.Sprintf("detect nosqli: boolean-based NoSQL (Mongo operator) injection confirmed — %s (injected into %s %q): truthy and falsy Mongo operators produce different responses while two truthy operators agree", s.Path, ip.target, ip.field))
		return nil
	}
	r.recordVuln("warn", "candidate", scan, "nosqli",
		fmt.Sprintf("detect nosqli: truthy and falsy Mongo operators differ on %s (injected into %s %q) but the page is dynamic — verify manually", s.Path, ip.target, ip.field))
	return nil
}

// detectHostHeader — Host header / cache-key poisoning: override Host and
// X-Forwarded-Host with a canary and look for it reflected in the response
// (generated links, redirects, JSON).
func (r *Runner) detectHostHeader(ctx *Ctx, s *ast.DetectStmt, scan string) error {
	canary := "frodon.probe.invalid"
	base, stable, err := r.stableBaseline(ctx, s.Path, injectPoint{target: "param", field: "q"}, "frodon-baseline-9981")
	if err != nil {
		r.detectFail(scan, "baseline request failed", err)
		return nil
	}
	probes := []struct {
		name string
		hdr  map[string]string
	}{
		{"Host", map[string]string{"Host": canary}},
		{"X-Forwarded-Host", map[string]string{"X-Forwarded-Host": canary}},
	}
	for _, pr := range probes {
		res, err := r.doRequest(ctx, "GET", s.Path, "", nil, pr.hdr)
		if err != nil {
			r.detectFail(scan, "probe request failed", err)
			continue
		}
		if res == nil || res.Err != nil {
			continue
		}
		body := string(res.Body)
		loc := strings.Join(res.Headers.Values("Location"), ";")
		if strings.Contains(body, canary) || strings.Contains(loc, canary) {
			r.recordVuln("fail", "confirmed", scan, "hostheader",
				fmt.Sprintf("detect hostheader: %s header injection reflected — the canary host %q appears in the response of %s (links/redirects will point at attacker domains)", pr.name, canary, s.Path))
		} else if stable && !similar(resultFingerprint(res), base) {
			r.recordVuln("warn", "candidate", scan, "hostheader",
				fmt.Sprintf("detect hostheader: response changed with %s override on %s but the canary is not reflected — investigate cache-key behavior manually", pr.name, s.Path))
		}
	}
	return nil
}
