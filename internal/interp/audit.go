package interp

// audit.go — misconfiguration audits (headers, TLS).

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

var headerAudit = []struct{ Name, Why string }{
	{"Strict-Transport-Security", "forces HTTPS-only connections"},
	{"Content-Security-Policy", "mitigates XSS and injection"},
	{"X-Content-Type-Options", "prevents MIME-type sniffing"},
	{"X-Frame-Options", "protects against clickjacking"},
	{"Referrer-Policy", "limits referrer data leakage"},
	{"Permissions-Policy", "locks down powerful browser APIs"},
}

func (r *Runner) execMisconfig(ctx *Ctx, s *ast.MisconfigStmt, scan string) error {
	path, err := r.interpString(s.Path, ctx)
	if err != nil {
		return fmt.Errorf("misconfig path: %w", err)
	}
	st := *s
	st.Path = path
	s = &st
	switch s.Kind {
	case "headers":
		if _, err := r.doRequest(ctx, "GET", s.Path, "", nil, nil); err != nil {
			return err
		}
		m, _ := ctx.lookup("__headers")
		hm, _ := m.(map[string]string)
		for _, h := range headerAudit {
			if hm[h.Name] == "" {
				r.record(Finding{Level: "warn", Severity: "low", Confidence: "confirmed", Scan: scan, Msg: fmt.Sprintf("misconfig: missing %s on %s — %s", h.Name, s.Path, h.Why)})
			}
		}
		if cookie := hm["Set-Cookie"]; cookie != "" {
			lc := strings.ToLower(cookie)
			if !strings.Contains(lc, "secure") {
				r.record(Finding{Level: "warn", Severity: "low", Confidence: "confirmed", Scan: scan, Msg: "misconfig: Set-Cookie without the Secure flag"})
			}
			if !strings.Contains(lc, "httponly") {
				r.record(Finding{Level: "warn", Severity: "low", Confidence: "confirmed", Scan: scan, Msg: "misconfig: Set-Cookie without HttpOnly"})
			}
			if !strings.Contains(lc, "samesite") {
				r.record(Finding{Level: "warn", Severity: "low", Confidence: "confirmed", Scan: scan, Msg: "misconfig: Set-Cookie without SameSite"})
			}
		}
		return nil
	case "cookies":
		if _, err := r.doRequest(ctx, "GET", s.Path, "", nil, nil); err != nil {
			return err
		}
		m, _ := ctx.lookup("__headers")
		hm, _ := m.(map[string]string)
		authNames := []string{"session", "sess", "sid", "jsessionid", "phpsessid", "asp.net_sessionid", "auth", "token", "jwt", "connect.sid", "laravel_session", "csrftoken"}
		lc := strings.ToLower(hm["Set-Cookie"])
		if lc == "" {
			return nil
		}
		name := lc
		if eq := strings.Index(lc, "="); eq > 0 {
			name = lc[:eq]
		}
		isAuth := false
		for _, a := range authNames {
			if strings.Contains(name, a) {
				isAuth = true
			}
		}
		// auth cookies deserve their own first-class audit: every missing
		// flag on an auth cookie is a fail, not a warn
		lvl, sev := "warn", "low"
		if isAuth {
			lvl, sev = "fail", "high"
		}
		if !strings.Contains(lc, "secure") {
			r.record(Finding{Level: lvl, Severity: sev, Confidence: "confirmed", Scan: scan, Kind: "cookies",
				Msg: fmt.Sprintf("misconfig: cookie %q without the Secure flag (%s) — transmitted over plain HTTP", name, cookieClass(isAuth))})
		}
		if !strings.Contains(lc, "httponly") {
			r.record(Finding{Level: lvl, Severity: sev, Confidence: "confirmed", Scan: scan, Kind: "cookies",
				Msg: fmt.Sprintf("misconfig: cookie %q without HttpOnly (%s) — readable by injected scripts", name, cookieClass(isAuth))})
		}
		if !strings.Contains(lc, "samesite") {
			r.record(Finding{Level: lvl, Severity: sev, Confidence: "confirmed", Scan: scan, Kind: "cookies",
				Msg: fmt.Sprintf("misconfig: cookie %q without SameSite (%s) — CSRF-vulnerable by default", name, cookieClass(isAuth))})
		}
		return nil
	case "tls":
		return r.auditTLS(s, scan)
	}
	return fmt.Errorf("misconfig: unknown kind %q", s.Kind)
}

func cookieClass(auth bool) string {
	if auth {
		return "AUTH cookie"
	}
	return "non-auth cookie"
}

func (r *Runner) auditTLS(s *ast.MisconfigStmt, scan string) error {
	raw := s.Path
	hostPort := raw
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		hostPort = u.Host
	}
	if !strings.Contains(hostPort, ":") {
		hostPort += ":443"
	}
	dialer := &net.Dialer{Timeout: r.timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", hostPort, &tls.Config{InsecureSkipVerify: true}) // #nosec — we read the chain ourselves
	if err != nil {
		r.record(Finding{Level: "fail", Severity: "critical", Confidence: "confirmed", Scan: scan, Msg: fmt.Sprintf("misconfig tls: handshake with %s failed: %v", hostPort, err)})
		return nil
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		r.record(Finding{Level: "fail", Severity: "critical", Confidence: "confirmed", Scan: scan, Msg: fmt.Sprintf("misconfig tls: no certificate presented by %s", hostPort)})
		return nil
	}
	cert := state.PeerCertificates[0]
	days := time.Until(cert.NotAfter).Hours() / 24
	r.record(Finding{Level: "info", Severity: "info", Confidence: "confirmed", Scan: scan, Msg: fmt.Sprintf("misconfig tls: %s — issuer %q, expires in %.0f days (%s)", hostPort, cert.Issuer.CommonName, days, cert.NotAfter.Format("2006-01-02"))})
	switch {
	case days < 0:
		r.record(Finding{Level: "fail", Severity: "critical", Confidence: "confirmed", Scan: scan, Msg: fmt.Sprintf("misconfig tls: certificate of %s EXPIRED", hostPort)})
	case days < 14:
		r.record(Finding{Level: "warn", Severity: "medium", Confidence: "confirmed", Scan: scan, Msg: fmt.Sprintf("misconfig tls: certificate of %s expires in less than 14 days", hostPort)})
	}
	hostName := hostPort
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		hostName = h
	}
	if _, err2 := tls.DialWithDialer(dialer, "tcp", hostPort, &tls.Config{ServerName: hostName}); err2 != nil {
		r.record(Finding{Level: "warn", Severity: "high", Confidence: "confirmed", Scan: scan, Msg: fmt.Sprintf("misconfig tls: %s is not trusted by the system chain (self-signed?): %v", hostPort, err2)})
	}
	return nil
}
