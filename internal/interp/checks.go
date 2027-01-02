package interp

// checks.go — security probes and injection detections.

import (
	"fmt"
	"strings"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

var probePaths = []string{
	"/.env", "/.env.local", "/.env.bak", "/.git/config", "/.git/HEAD",
	"/.aws/credentials", "/.ssh/id_rsa", "/id_rsa", "/.htaccess", "/.npmrc",
	"/.DS_Store", "/composer.lock", "/config.json", "/config.php",
	"/admin", "/admin/", "/administrator", "/admin.php",
	"/wp-admin/", "/wp-login.php", "/phpmyadmin/", "/manager/html", "/jenkins/",
	"/actuator", "/actuator/health", "/actuator/env", "/debug/vars", "/debug/pprof/",
	"/server-status", "/server-info", "/backup.zip", "/backup.sql", "/dump.sql",
	"/api", "/api/v1", "/graphql", "/swagger.json", "/openapi.json", "/api-docs",
	"/metrics", "/health", "/status", "/robots.txt", "/sitemap.xml",
	"/.well-known/security.txt",
}

var sensitiveBits = []string{
	".env", ".git", "aws", "ssh", "id_rsa", "backup", "dump", ".sql",
	"htaccess", "npmrc", "credentials", "server-status", "actuator", "debug",
	"config.php", "manager/html",
}

func isSensitive(p string) bool {
	lp := strings.ToLower(p)
	for _, s := range sensitiveBits {
		if strings.Contains(lp, s) {
			return true
		}
	}
	return false
}

func (r *Runner) execProbe(ctx *Ctx, s *ast.ProbeStmt, scan string) error {
	path, err := r.interpString(s.Path, ctx)
	if err != nil {
		return fmt.Errorf("probe path: %w", err)
	}
	st := *s
	st.Path = path
	s = &st
	switch s.Kind {
	case "paths":
		for _, pp := range probePaths {
			if _, err := r.doRequest(ctx, "GET", pp, "", nil, nil); err != nil {
				r.record(Finding{Level: "fail", Severity: "low", Confidence: "confirmed", Scan: scan, Msg: fmt.Sprintf("probe %s: %v", pp, err)})
				continue
			}
			st, _ := ctx.lookup("status")
			code, _ := st.(float64)
			switch {
			case code == 200:
				if isSensitive(pp) {
					r.record(Finding{Level: "warn", Severity: "high", Confidence: "confirmed", Scan: scan, Msg: fmt.Sprintf("probe: sensitive path %s is exposed (200)", pp)})
				} else {
					r.record(Finding{Level: "info", Severity: "info", Confidence: "confirmed", Scan: scan, Msg: fmt.Sprintf("probe: found %s (200)", pp)})
				}
			case code == 401 || code == 403:
				r.record(Finding{Level: "info", Severity: "info", Confidence: "confirmed", Scan: scan, Msg: fmt.Sprintf("probe: %s exists but is protected (%d)", pp, int(code))})
			}
		}
		return nil
	case "cors":
		evil := "https://frodon.probe.invalid"
		if _, err := r.doRequest(ctx, "GET", s.Path, "", nil, map[string]string{"Origin": evil}); err != nil {
			return err
		}
		m, _ := ctx.lookup("__headers")
		hm, _ := m.(map[string]string)
		acao := hm["Access-Control-Allow-Origin"]
		cred := strings.EqualFold(hm["Access-Control-Allow-Credentials"], "true")
		switch {
		case acao == "*":
			lvl, sev := "warn", "medium"
			if cred {
				lvl, sev = "fail", "high"
			}
			r.record(Finding{Level: lvl, Severity: sev, Confidence: "confirmed", Scan: scan, Msg: fmt.Sprintf("cors: wildcard Access-Control-Allow-Origin on %s (credentials=%v)", s.Path, cred)})
		case acao == evil:
			r.record(Finding{Level: "fail", Severity: "high", Confidence: "confirmed", Scan: scan, Msg: fmt.Sprintf("cors: arbitrary origin %s is reflected on %s", evil, s.Path)})
		}
		return nil
	}
	return fmt.Errorf("probe: unknown kind %q", s.Kind)
}

