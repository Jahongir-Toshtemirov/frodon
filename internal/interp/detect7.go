package interp

// detect7.go — IDOR, race conditions, CSRF and mass assignment (v0.4).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

// ---------- IDOR (first-class, not folded into access) ----------

// detectIDOR — probe sequential object identifiers and flag cases where
// several distinct objects are returned 200 with different content, i.e.
// the server does not verify ownership.
func (r *Runner) detectIDOR(ctx *Ctx, s *ast.DetectStmt, scan string, ip injectPoint) error {
	if ip.target == "" {
		ip.target = "param"
	}
	hashes := map[string]bool{}
	ok200 := 0
	for _, id := range []string{"1", "2", "3"} {
		fp, err := r.fingerprintAt(ctx, s.Path, ip, id)
		if err != nil {
			continue
		}
		if int(fp.status) == 200 {
			ok200++
			hashes[fp.hash] = true
		}
	}
	if ok200 >= 2 && len(hashes) >= 2 {
		r.recordVuln("fail", "candidate", scan, "idor",
			fmt.Sprintf("detect idor: %s (injected into %s %q) returns %d different objects for sequential ids 1-3 with no ownership verification — confirm with two real accounts: send the same request as both users and diff", s.Path, ip.target, ip.field, len(hashes)))
	} else if ok200 >= 2 {
		r.recordVuln("info", "confirmed", scan, "idor",
			fmt.Sprintf("detect idor: sequential ids 1-3 on %s all return identical content — looks properly scoped", s.Path))
	}
	return nil
}

// sendStateChange performs ONE state-changing POST with the script body and
// reports the status — used by csrf and mass assignment.
func (r *Runner) sendStateChange(ctx *Ctx, s *ast.DetectStmt) (int, error) {
	res, err := r.doRequest(ctx, "POST", s.Path, "json", s.Body, nil)
	if err != nil || res == nil {
		return 0, err
	}
	if res.Err != nil {
		return 0, res.Err
	}
	return res.Status, nil
}

func bodyOf(o *ast.ObjLit) string {
	out := "{"
	for i, k := range o.Keys {
		if i > 0 {
			out += ", "
		}
		out += k + ": ..."
	}
	return out + "}"
}

// detectRace — business-logic race conditions: fire the script-provided
// JSON body 16 times CONCURRENTLY; more than one success on a single-use
// action means the server does not serialize the operation.
func (r *Runner) detectRace(ctx *Ctx, s *ast.DetectStmt, scan string) error {
	if s.Body == nil {
		return fmt.Errorf("detect race needs a JSON body: detect race \"/pay\" json { code: \"X\" }")
	}
	v, err := r.evalExpr(ctx, s.Body)
	if err != nil {
		return err
	}
	bodyBytes, err := json.Marshal(v)
	if err != nil {
		return err
	}
	path, err := r.interpString(s.Path, ctx)
	if err != nil {
		return err
	}
	full, err := r.buildTarget(path)
	if err != nil {
		return err
	}
	client := r.buildClient()
	ok := atomic.Int32{}
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, rerr := http.NewRequest("POST", full, strings.NewReader(string(bodyBytes)))
			if rerr != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			<-start
			resp, derr := client.Do(req)
			if derr == nil {
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					ok.Add(1)
				}
				resp.Body.Close()
			}
		}()
	}
	close(start)
	wg.Wait()
	succeeded := int(ok.Load())
	if succeeded >= 2 {
		r.recordVuln("fail", "candidate", scan, "race",
			fmt.Sprintf("detect race: possible RACE CONDITION on %s — %d of 16 concurrent identical requests succeeded (body %s); a single-use action should allow only one — verify business impact manually", s.Path, succeeded, bodyOf(s.Body)))
	} else {
		r.recordVuln("info", "confirmed", scan, "race",
			fmt.Sprintf("detect race: only %d of 16 concurrent requests succeeded on %s — action looks correctly serialized", succeeded, s.Path))
	}
	return nil
}

// detectCSRF — send the state-changing request WITHOUT any CSRF token and
// see whether the server still processes it.
func (r *Runner) detectCSRF(ctx *Ctx, s *ast.DetectStmt, scan string) error {
	if s.Body == nil {
		return fmt.Errorf("detect csrf needs a JSON body: detect csrf \"/transfer\" json { amount: 1 }")
	}
	code, err := r.sendStateChange(ctx, s)
	if err != nil {
		r.detectFail(scan, "csrf probe failed", err)
		return nil
	}
	if code >= 200 && code < 300 {
		r.recordVuln("warn", "candidate", scan, "csrf",
			fmt.Sprintf("detect csrf: %s accepted a state-changing POST (status %d) with NO CSRF token — verify the action is real and that tokens are checked server-side", s.Path, code))
	} else {
		r.recordVuln("info", "confirmed", scan, "csrf",
			fmt.Sprintf("detect csrf: %s rejected the token-less POST (status %d)", s.Path, code))
	}
	return nil
}

// detectMass — mass assignment: send extra fields the API never exposed;
// if the server accepts them, flag for manual privilege verification.
func (r *Runner) detectMass(ctx *Ctx, s *ast.DetectStmt, scan string) error {
	if s.Body == nil {
		return fmt.Errorf("detect mass needs a JSON body: detect mass \"/api/profile\" json { role: \"admin\" }")
	}
	code, err := r.sendStateChange(ctx, s)
	if err != nil {
		r.detectFail(scan, "mass assignment probe failed", err)
		return nil
	}
	if code >= 200 && code < 300 {
		r.recordVuln("fail", "candidate", scan, "mass",
			fmt.Sprintf("detect mass: MASS ASSIGNMENT — %s accepted extra fields (status %d): %s — verify whether a privilege was actually escalated", s.Path, code, bodyOf(s.Body)))
	} else {
		r.recordVuln("info", "confirmed", scan, "mass",
			fmt.Sprintf("detect mass: %s rejected the extra fields (status %d)", s.Path, code))
	}
	return nil
}
