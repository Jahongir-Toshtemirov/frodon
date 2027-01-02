package interp

// vulnmeta.go — vulnerability classification: every finding maps to an
// OWASP Top 10 2021 category, a CWE identifier and a CVSS-style base score,
// so reports are triage-ready instead of just a wall of messages.

// VulnMeta classifies one detector kind.
type VulnMeta struct {
	OWASP string // OWASP Top 10 2021 category, e.g. "A03:2021 — Injection"
	CWE   string // CWE identifier, e.g. "CWE-89"
	CVSS  string // CVSS v3.1 style base score
	Sev   string // default severity when a detector does not override it
}

// vulnRegistry maps detector/report kinds to vulnerability metadata.
var vulnRegistry = map[string]VulnMeta{
	"sqli":      {"A03:2021 — Injection", "CWE-89", "9.8", "critical"},
	"sqli-time": {"A03:2021 — Injection", "CWE-89", "9.8", "critical"},
	"sqli-bool": {"A03:2021 — Injection", "CWE-89", "9.8", "critical"},
	"nosqli":    {"A03:2021 — Injection", "CWE-943", "8.8", "critical"},
	"cmdi":      {"A03:2021 — Injection", "CWE-78", "9.8", "critical"},
	"xxe":       {"A05:2021 — Security Misconfiguration", "CWE-611", "9.1", "critical"},
	"ssti":      {"A03:2021 — Injection", "CWE-1336", "9.8", "critical"},
	"xss":       {"A03:2021 — Injection", "CWE-79", "6.1", "medium"},
	"ssrf":      {"A10:2021 — SSRF", "CWE-918", "9.0", "critical"},
	"traversal": {"A01:2021 — Broken Access Control", "CWE-22", "8.6", "critical"},
	"redirect":  {"A01:2021 — Broken Access Control", "CWE-601", "6.1", "medium"},
	"access":    {"A01:2021 — Broken Access Control", "CWE-284", "7.5", "high"},
	"idor":      {"A01:2021 — Broken Access Control", "CWE-639", "7.5", "high"},
	"jwt":       {"A07:2021 — Identification & Authentication Failures", "CWE-347", "9.1", "critical"},
	"session":   {"A07:2021 — Identification & Authentication Failures", "CWE-384", "7.5", "high"},
	"csrf":      {"A01:2021 — Broken Access Control", "CWE-352", "6.5", "medium"},
	"race":      {"A04:2021 — Insecure Design", "CWE-362", "7.5", "high"},
	"mass":      {"A01:2021 — Broken Access Control", "CWE-915", "7.5", "high"},
	"graphql":   {"A01:2021 — Broken Access Control", "CWE-200", "5.3", "medium"},
	"exposure":  {"A01:2021 — Broken Access Control", "CWE-200", "5.3", "medium"},
	"cors":      {"A05:2021 — Security Misconfiguration", "CWE-942", "7.5", "medium"},
	"headers":   {"A05:2021 — Security Misconfiguration", "CWE-693", "5.3", "low"},
	"cookies":   {"A05:2021 — Security Misconfiguration", "CWE-1004", "5.3", "low"},
	"paths":     {"A05:2021 — Security Misconfiguration", "CWE-538", "7.5", "high"},
	"tls":       {"A02:2021 — Cryptographic Failures", "CWE-295", "7.5", "high"},
}

// vulnFor returns metadata for a detector kind (defaults for unknown kinds).
func vulnFor(kind string) VulnMeta {
	if m, ok := vulnRegistry[kind]; ok {
		return m
	}
	return VulnMeta{"A00:2021 — Quality Check", "CWE-REF", "0.0", "info"}
}

// recordVuln records a vulnerability finding with its OWASP/CWE/CVSS
// classification resolved from the detector kind.
func (r *Runner) recordVuln(level, conf, scan, kind, msg string) {
	m := vulnFor(kind)
	sev := m.Sev
	if level == "info" {
		sev = "info"
	}
	r.record(Finding{Level: level, Severity: sev, Confidence: conf, Scan: scan, Msg: msg, Kind: kind, OWASP: m.OWASP, CWE: m.CWE, CVSS: m.CVSS})
}
