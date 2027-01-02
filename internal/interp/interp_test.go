package interp

// interp_test.go — end-to-end runtime tests against net/http/httptest.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Jahongir-Toshtemirov/frodon/internal/parser"
)

func newServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test", "yes")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprint(w, `{"status":"ok","user":{"name":"frodon"},"items":[1,2,3],"access_token":"abc123"}`)
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "echo:%s:%s", r.URL.Query().Get("q"), r.Method)
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			w.WriteHeader(405)
			return
		}
		if strings.Contains(r.Header.Get("Content-Type"), "json") {
			w.WriteHeader(200)
			fmt.Fprint(w, `{"ok":true}`)
			return
		}
		w.WriteHeader(400)
	})
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "alert") {
			fmt.Fprintf(w, "results for %s", q)
			return
		}
		if strings.Contains(q, "'") {
			w.WriteHeader(500)
			fmt.Fprint(w, `Warning: mysql error: you have an error in your sql syntax`)
			return
		}
		fmt.Fprintf(w, "results for %s", q)
	})
	mux.HandleFunc("/cors", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		fmt.Fprint(w, "cors")
	})
	mux.HandleFunc("/blind", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, `'1'='2`) {
			fmt.Fprint(w, "NO-RESULTS "+strings.Repeat("x", 60))
			return
		}
		fmt.Fprint(w, "RESULT "+q)
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "SLEEP(5)") {
			time.Sleep(5 * time.Second)
		}
		fmt.Fprint(w, "ok")
	})
	mux.HandleFunc("/ssrf-fetch", func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		switch {
		case strings.Contains(u, "169.254.169.254"):
			fmt.Fprint(w, "ami-id instance-id iam/security-credentials")
		case strings.HasPrefix(u, "file://"):
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash")
		case u == "http://127.0.0.1/":
			fmt.Fprint(w, "<html>internal dashboard</html>")
		default:
			fmt.Fprint(w, "fetched: "+u)
		}
	})
	mux.HandleFunc("/vulnbool", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, `'1'='2`) || strings.Contains(q, `1=2`) {
			fmt.Fprint(w, "0 results")
			return
		}
		// textbook-vulnerable endpoint: a TRUE condition returns rows
		fmt.Fprint(w, "25 products found "+strings.Repeat("product;", 40))
	})
	mux.HandleFunc("/ssrf-json", func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		if strings.Contains(u, "169.254.169.254") {
			fmt.Fprint(w, `{"metadata":{"ami-id":"ami-123456","AccessKeyId":"AKIAEXAMPLE","SecretAccessKey":"secret"}}`)
			return
		}
		fmt.Fprint(w, `{"fetched":"`+u+`"}`)
	})
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		f := r.URL.Query().Get("f")
		if strings.Contains(f, "../") || strings.Contains(f, "/etc/passwd") || strings.Contains(f, "%2e%2e") {
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin")
			return
		}
		w.WriteHeader(404)
		fmt.Fprint(w, "not found")
	})
	mux.HandleFunc("/go", func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		if strings.Contains(u, "frodon.probe.invalid") {
			w.Header().Set("Location", u)
			w.WriteHeader(302)
			return
		}
		fmt.Fprint(w, "staying here")
	})
	mux.HandleFunc("/admin-portal", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "admin dashboard — no auth required!")
	})
	mux.HandleFunc("/api/echo", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Q string `json:"q"`
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		if strings.Contains(body.Q, "'") {
			w.WriteHeader(500)
			fmt.Fprint(w, `Warning: mysql: you have an error in your SQL syntax`)
			return
		}
		fmt.Fprintf(w, `{"echoed":%q}`, body.Q)
	})
	mux.HandleFunc("/ssrf-nosig", func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		if strings.Contains(u, "169.254.169.254") {
			// leak in a format with NO known signature, 16 bytes longer than
			// the baseline echo — the exact v0.3 regression report case
			fmt.Fprint(w, `{"internal":"10.0.0.7 db-01"}`)
			return
		}
		fmt.Fprint(w, `{"fetched":"`+u+`"}`)
	})
	mux.HandleFunc("/plain", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "plain")
		// no security headers on purpose
	})
	return httptest.NewServer(mux)
}

func runScript(t *testing.T, srv *httptest.Server, src string) *Runner {
	t.Helper()
	prog, err := parser.Parse("test.frd", src)
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	r := New(Options{Verbose: false, Timeout: 15 * time.Second})
	r.Dir = "."
	r.global["base"] = srv.URL
	r.base = srv.URL
	if err := r.Run(prog); err != nil {
		t.Fatalf("runtime error: %v", err)
	}
	return r
}

func TestAssertionsAndExtraction(t *testing.T) {
	srv := newServer()
	defer srv.Close()
	r := runScript(t, srv, `
		scan "api" {
			get "/health"
			assert status == 200
			assert json "status" == "ok"
			assert json "user.name" == "frodon"
			assert json "items[1]" == 2
			assert header "X-Test" == "yes"
			assert body contains "access_token"
			assert time_ms > -1
			extract token from json "access_token"
			extract xtest from header "X-Test"
			extract id3 from json "items[2]"
			assert token == "abc123"
			assert xtest == "yes"
			assert id3 == 3
			set full = "{{token}}-{{xtest}}"
			assert full == "abc123-yes"
		}
	`)
	c := r.Counts()
	if c["fail"] != 0 {
		for _, f := range r.Findings() {
			if f.Level == "fail" {
				t.Errorf("unexpected failure: %s", f.Msg)
			}
		}
	}
	if c["pass"] < 11 {
		t.Errorf("pass count = %d, want >= 11", c["pass"])
	}
}

func TestFailuresRecorded(t *testing.T) {
	srv := newServer()
	defer srv.Close()
	r := runScript(t, srv, `
		scan "bad" {
			get "/health"
			assert status == 404
			assert body contains "nope"
		}
	`)
	c := r.Counts()
	if c["fail"] != 2 {
		t.Errorf("fail count = %d, want 2", c["fail"])
	}
}

func TestMethodsAndBodies(t *testing.T) {
	srv := newServer()
	defer srv.Close()
	runScript(t, srv, `
		scan "methods" {
			post "/login" json { user: "admin" }
			assert status == 200
			post "/login" form { user: "admin" }
			assert status == 400
			request "POST" "/echo" body "raw-here"
			assert body contains "echo:raw-here:POST"
			get "/echo?q=hello"
			assert body contains "echo:hello:GET"
		}
	`)
}

func TestFuzzAndIteration(t *testing.T) {
	srv := newServer()
	defer srv.Close()
	r := runScript(t, srv, `
		list users = ["a", "b", "c"]
		scan "fuzz" {
			concurrency 4
			fuzz {
				post "/login" json { u: "{{u}}" }
				assert status == 200
			} with u in users
			for i in 1..3 {
				get "/health"
				assert status == 200
			}
			iterate u in unique(users) {
				get "/health"
			}
		}
	`)
	c := r.Counts()
	if c["pass"] < 6 {
		t.Errorf("pass = %d, want >= 6", c["pass"])
	}
}

func TestDetectAndMisconfig(t *testing.T) {
	srv := newServer()
	defer srv.Close()
	r := runScript(t, srv, `
		scan "sec" {
			detect sqli "/search" param "q"
			detect xss "/search" param "q"
			probe cors "/cors"
			misconfig headers "/plain"
			probe paths "/"
		}
	`)
	var gotSQLi, gotXSS, gotCORS, gotHeaders bool
	for _, f := range r.Findings() {
		switch {
		case strings.Contains(f.Msg, "error-based SQL injection"):
			gotSQLi = true
		case strings.Contains(f.Msg, "reflected"):
			gotXSS = true
		case strings.Contains(f.Msg, "wildcard Access-Control-Allow-Origin"):
			gotCORS = true
		case strings.Contains(f.Msg, "missing Content-Security-Policy"):
			gotHeaders = true
		}
	}
	if !gotSQLi {
		t.Error("expected sqli detection finding")
	}
	if !gotXSS {
		t.Error("expected xss reflection finding")
	}
	if !gotCORS {
		t.Error("expected cors wildcard finding")
	}
	if !gotHeaders {
		t.Error("expected missing header warning")
	}
}

func TestBlindSQLiAndSSRF(t *testing.T) {
	srv := newServer()
	defer srv.Close()
	r := runScript(t, srv, `
		scan "blind" {
			detect sqli time "/slow" param "q"
			detect sqli bool "/blind" param "q"
			detect ssrf "/ssrf-fetch" param "url"
		}
	`)
	var timeConfirmed, boolConfirmed, metaSSRF, fileSSRF bool
	for _, f := range r.Findings() {
		switch {
		case strings.Contains(f.Msg, "time-based BLIND SQL injection"):
			timeConfirmed = f.Confidence == "confirmed"
		case strings.Contains(f.Msg, "boolean-based BLIND SQL injection"):
			boolConfirmed = f.Confidence == "confirmed"
		case strings.Contains(f.Msg, "cloud metadata"):
			metaSSRF = f.Confidence == "confirmed"
		case strings.Contains(f.Msg, "file:// scheme"):
			fileSSRF = f.Confidence == "confirmed"
		}
	}
	if !timeConfirmed {
		t.Error("expected CONFIRMED time-based blind SQLi finding")
	}
	if !boolConfirmed {
		t.Error("expected CONFIRMED boolean-based blind SQLi finding")
	}
	if !metaSSRF {
		t.Error("expected CONFIRMED cloud-metadata SSRF finding")
	}
	if !fileSSRF {
		t.Error("expected CONFIRMED file-scheme SSRF finding")
	}
}

func TestV03Detections(t *testing.T) {
	srv := newServer()
	defer srv.Close()
	r := runScript(t, srv, `
		scan "v03" {
			detect sqli bool "/vulnbool" param "q"
			detect ssrf "/ssrf-json" param "url"
			detect ssrf "/ssrf-nosig" param "url"
			detect traversal "/download" param "f"
			detect redirect "/go" param "url"
			detect access "/admin-portal"
			detect sqli "/api/echo" json "q"
		}
	`)
	has := func(substr string) bool {
		for _, f := range r.Findings() {
			if strings.Contains(f.Msg, substr) {
				return f.Confidence == "confirmed"
			}
		}
		return false
	}
	if !has("boolean-based BLIND SQL injection confirmed") {
		t.Error("bool SQLi not confirmed on the textbook-vulnerable endpoint (v0.2 silent-fail repro)")
	}
	if !has("cloud metadata service is reachable") {
		t.Error("SSRF JSON-format leak not confirmed")
	}
	if !has("path traversal / LFI confirmed") {
		t.Error("traversal not confirmed")
	}
	if !has("OPEN REDIRECT confirmed") {
		t.Error("open redirect not confirmed")
	}
	if !has("reachable WITHOUT any authentication") {
		t.Error("unauthenticated access not flagged")
	}
	if !has("error-based SQL injection") {
		t.Error("error-based SQLi via JSON body injection not confirmed")
	}
	// the v0.3.1 regression case: a leak with NO known signature must still
	// surface as a candidate (previously waved through by the 16-byte floor)
	foundNosigCandidate := false
	for _, f := range r.Findings() {
		if strings.Contains(f.Msg, "internal probe") && strings.Contains(f.Msg, "/ssrf-nosig") && f.Confidence == "candidate" {
			foundNosigCandidate = true
		}
	}
	if !foundNosigCandidate {
		t.Error("unsignatured SSRF leak was not flagged as candidate (tolerance regression)")
	}
}

func TestSimilarTolerance(t *testing.T) {
	mk := func(s string) respFingerprint {
		return respFingerprint{ok: true, status: 200, length: len(s), body: s}
	}
	// the exact reviewer case: small responses, 16-byte drift — must differ
	a := mk("fetched: http://frodon-baseline.invalid")
	b := mk(strings.Repeat("x", 56)) // 56 vs 40 bytes = 16-byte drift
	if similar(a, b) {
		t.Error("16-byte drift on small responses was judged similar (flat-floor regression)")
	}
	// tiny drift (1 byte) on small responses stays similar
	c := mk("fetched: http://frodon-baseline.invalid!") // 1 byte longer
	if !similar(a, c) {
		t.Error("1-byte drift on small responses was judged different")
	}
	// same length, different content: raw-byte-diff fallback catches it
	d := mk(strings.Repeat("a", 500) + strings.Repeat("z", 500))
	e := mk(strings.Repeat("a", 500) + strings.Repeat("q", 500))
	if similar(d, e) {
		t.Error("same-length different-content bodies were judged similar")
	}
	// dynamic page: a few drifting bytes (timestamp) stays similar
	f := mk("page " + strings.Repeat("x", 990) + "12:03")
	g := mk("page " + strings.Repeat("x", 990) + "12:04")
	if !similar(f, g) {
		t.Error("dynamic-page timestamp drift was judged different")
	}
}

func TestScopeAllowlist(t *testing.T) {
	srv := newServer()
	defer srv.Close()
	prog, err := parser.Parse("t.frd", "get \"/health\"\n")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	r := New(Options{Timeout: 5 * time.Second, Allow: []string{"example.com"}})
	r.base = srv.URL
	err = r.Run(prog)
	if err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Fatalf("expected out-of-scope error, got %v", err)
	}
}

func TestReportFormats(t *testing.T) {
	srv := newServer()
	defer srv.Close()
	r := runScript(t, srv, `
		report "out.md"
		scan "one" {
			get "/health"
			assert status == 200
			warn "manual warning"
		}
	`)
	for _, name := range []string{"test-out.md", "test-out.json", "test-out.sarif"} {
		if err := r.WriteReport(name); err != nil {
			t.Fatalf("WriteReport %s: %v", name, err)
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if name == "test-out.json" && !strings.Contains(string(data), `"findings"`) {
			t.Error("json report missing findings array")
		}
		if name == "test-out.sarif" && !strings.Contains(string(data), `"2.1.0"`) {
			t.Error("sarif report missing version")
		}
		os.Remove(name)
	}
}

func TestIfAndBreakAndAbort(t *testing.T) {
	srv := newServer()
	defer srv.Close()
	r := runScript(t, srv, `
		scan "flow" {
			get "/health"
			if status == 200 {
				log "healthy"
			} else {
				error "unhealthy"
			}
			for i in 1..5 {
				if i == 2 {
					break
				}
			}
		}
	`)
	c := r.Counts()
	if c["fail"] != 0 {
		t.Errorf("fail = %d", c["fail"])
	}
	if _, ok := r.Counts()["pass"]; !ok {
		t.Error("no counters")
	}
}
