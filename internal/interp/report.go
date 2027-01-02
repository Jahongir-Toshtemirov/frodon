package interp

// report.go — findings reports: markdown, JSON and SARIF 2.1.0.

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// severityOf returns the effective severity of a finding.
func severityOf(f Finding) string {
	if f.Severity != "" {
		return f.Severity
	}
	switch f.Level {
	case "fail":
		return "high"
	case "warn":
		return "medium"
	default:
		return "info"
	}
}

func confidenceOf(f Finding) string {
	if f.Confidence != "" {
		return f.Confidence
	}
	return "confirmed"
}

// WriteReport writes a report; the file extension selects the format:
// .md → markdown, .json → JSON, .sarif → SARIF 2.1.0 (GitHub Code Scanning).
func (r *Runner) WriteReport(path string) error {
	switch {
	case strings.HasSuffix(strings.ToLower(path), ".json"):
		return r.writeJSON(path)
	case strings.HasSuffix(strings.ToLower(path), ".sarif"):
		return r.writeSARIF(path)
	default:
		return r.writeMarkdown(path)
	}
}

func (r *Runner) writeMarkdown(path string) error {
	c := r.Counts()
	f := r.Findings()
	out := "# Frodon Report\n\n"
	out += "- Generated: " + time.Now().Format("2006-01-02 15:04:05") + "\n"
	out += fmt.Sprintf("- Checks passed: **%d**\n", c["pass"])
	out += fmt.Sprintf("- Info: **%d**\n", c["info"])
	out += fmt.Sprintf("- Warnings: **%d**\n", c["warn"])
	out += fmt.Sprintf("- Failures: **%d**\n", c["fail"])
	if len(f) > 0 {
		out += "\n| Level | Severity | CVSS | Confidence | OWASP | CWE | Scan | Finding |\n|---|---|---|---|---|---|---|---|\n"
		for _, fi := range f {
			msg := strings.ReplaceAll(fi.Msg, "|", "\\|")
			out += fmt.Sprintf("| %s | %s | %s | %s | %s | %s | %s | %s |\n",
				fi.Level, severityOf(fi), fi.CVSS, confidenceOf(fi), fi.OWASP, fi.CWE, fi.Scan, msg)
		}
	}
	return os.WriteFile(path, []byte(out), 0o600)
}

type jsonReport struct {
	Generated string         `json:"generated"`
	Counts    map[string]int `json:"counts"`
	Findings  []Finding      `json:"findings"`
}

func (r *Runner) writeJSON(path string) error {
	rep := jsonReport{
		Generated: time.Now().UTC().Format(time.RFC3339),
		Counts:    r.Counts(),
		Findings:  r.Findings(),
	}
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func sarifLevel(f Finding) string {
	switch f.Level {
	case "fail":
		return "error"
	case "warn":
		return "warning"
	default:
		return "note"
	}
}

// writeSARIF emits SARIF 2.1.0 so findings appear natively in GitHub Code
// Scanning and any other SARIF-compatible platform.
func (r *Runner) writeSARIF(path string) error {
	f := r.Findings()
	rules := []map[string]any{}
	results := []map[string]any{}
	seen := map[string]bool{}
	for _, fi := range f {
		id := "FRODON-" + strings.ToUpper(fi.Level)
		if !seen[id] {
			seen[id] = true
			rules = append(rules, map[string]any{
				"id":                   id,
				"shortDescription":     map[string]string{"text": "Frodon " + fi.Level + " finding"},
				"defaultConfiguration": map[string]string{"level": sarifLevel(fi)},
			})
		}
		results = append(results, map[string]any{
			"ruleId":  id,
			"level":   sarifLevel(fi),
			"message": map[string]string{"text": fi.Msg},
			"properties": map[string]string{
				"scan":       fi.Scan,
				"severity":   severityOf(fi),
				"confidence": confidenceOf(fi),
				"owasp":      fi.OWASP,
				"cwe":        fi.CWE,
				"cvss":       fi.CVSS,
			},
		})
	}
	doc := map[string]any{
		"$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name":            "Frodon",
				"version":         "0.2.0",
				"informationUri":  "https://github.com/Jahongir-Toshtemirov/frodon",
				"rules":           rules,
			}},
			"results": results,
		}},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}
