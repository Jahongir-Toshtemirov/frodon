package interp

// detect8.go — GraphQL abuse, excessive data exposure, session fixation.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

// detectGraphQL — introspection enabled and query batching abuse.
func (r *Runner) detectGraphQL(ctx *Ctx, s *ast.DetectStmt, scan string) error {
	res, err := r.doRequest(ctx, "POST", s.Path, "rawjson",
		&ast.Str{Pos: ast.Pos{}, Raw: `{"query":"{ __schema { types { name } } }"}`}, nil)
	if err != nil || res == nil || res.Err != nil {
		r.detectFail(scan, "graphql probe failed", err)
		return nil
	}
	if strings.Contains(string(res.Body), "__schema") {
		r.recordVuln("warn", "confirmed", scan, "graphql",
			fmt.Sprintf("detect graphql: INTROSPECTION ENABLED on %s — the full schema is readable by anyone; disable introspection in production", s.Path))
	}
	res2, err := r.doRequest(ctx, "POST", s.Path, "rawjson",
		&ast.Str{Pos: ast.Pos{}, Raw: `[{"query":"{ __typename }"},{"query":"{ __typename }"}]`}, nil)
	if err == nil && res2 != nil && res2.Err == nil {
		var arr []any
		if json.Unmarshal(res2.Body, &arr) == nil && len(arr) >= 2 {
			r.recordVuln("warn", "confirmed", scan, "graphql",
				fmt.Sprintf("detect graphql: QUERY BATCHING accepted on %s — array-of-queries requests are processed; batch depth/complexity limits should be enforced", s.Path))
		}
	}
	return nil
}

// NOTE: value tolerance — `:\s*"` matches both "key":"v" and pretty-printed
// "key": "v" (json.dumps et al.). The v0.4 regex required a touching colon,
// which made obviously-leaking pretty-printed responses invisible.
var reSensitiveKeys = regexp.MustCompile(`(?i)"(pass(word|_hash)?|pwd|ssn|api_?key|apikey|secret|token|credit_?card|dob|salary|private_?key)"\s*:\s*"`)

// detectExposure — excessive data exposure: the response leaks fields the
// client should never see (password hashes, API keys, PII).
func (r *Runner) detectExposure(ctx *Ctx, s *ast.DetectStmt, scan string) error {
	res, err := r.doRequest(ctx, "GET", s.Path, "", nil, nil)
	if err != nil || res == nil || res.Err != nil {
		r.detectFail(scan, "exposure probe failed", err)
		return nil
	}
	seen := map[string]bool{}
	keys := []string{}
	for _, m := range reSensitiveKeys.FindAllStringSubmatch(string(res.Body), -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			keys = append(keys, `"`+m[1]+`"`)
		}
	}
	if len(keys) > 0 {
		r.recordVuln("warn", "candidate", scan, "exposure",
			fmt.Sprintf("detect exposure: %s response leaks sensitive fields %s — verify whether the client actually needs them (excessive data exposure)", s.Path, strings.Join(keys, ", ")))
	}
	return nil
}

// detectSession — session fixation: present an attacker-chosen session id
// before authentication; if the server echoes it back instead of rotating,
// fixation is possible.
func (r *Runner) detectSession(ctx *Ctx, s *ast.DetectStmt, scan string) error {
	fixed := "frodonfix9981"
	res, err := r.doRequestFull(ctx, "GET", s.Path, "", nil, nil, map[string]string{s.Param: fixed}, false)
	if err != nil || res == nil || res.Err != nil {
		r.detectFail(scan, "session probe failed", err)
		return nil
	}
	for _, sc := range res.Headers.Values("Set-Cookie") {
		if strings.Contains(sc, fixed) {
			r.recordVuln("warn", "candidate", scan, "session",
				fmt.Sprintf("detect session: SESSION FIXATION possible on %s — the server accepted the attacker-supplied %s value instead of rotating the id: %q", s.Path, s.Param, sc))
			return nil
		}
	}
	r.recordVuln("info", "confirmed", scan, "session",
		fmt.Sprintf("detect session: %s did not accept the attacker-supplied %s — session id rotation looks enforced", s.Path, s.Param))
	return nil
}
