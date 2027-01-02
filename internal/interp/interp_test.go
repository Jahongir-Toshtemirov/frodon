package interp

// interp_test.go — end-to-end runtime tests against net/http/httptest.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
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
	mux.HandleFunc("/cmdi", func(w http.ResponseWriter, r *http.Request) {
		c := r.URL.Query().Get("cmd")
		if strings.Contains(c, "sleep 5") {
			time.Sleep(5 * time.Second)
			fmt.Fprint(w, "done")
			return
		}
		if strings.Contains(c, "echo") {
			fmt.Fprintf(w, "ran: %s", c)
			return
		}
		fmt.Fprint(w, "ran: frodon-baseline-9981")
	})
	mux.HandleFunc("/xml-in", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "&xxe;") {
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash")
			return
		}
		fmt.Fprint(w, "<r>ok</r>")
	})
	mux.HandleFunc("/ssti", func(w http.ResponseWriter, r *http.Request) {
		t := r.URL.Query().Get("tpl")
		fmt.Fprint(w, "hello "+strings.ReplaceAll(t, "{{7*7}}", "49"))
	})
	mux.HandleFunc("/nosql-login", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &body)
		u, _ := body["user"].(map[string]any)
		if u != nil && u["$ne"] != nil {
			fmt.Fprint(w, `{"logged":"in","role":"admin"}`)
			return
		}
		w.WriteHeader(401)
		fmt.Fprint(w, `{"error":"bad credentials"}`)
	})
	mux.HandleFunc("/host-in", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "Welcome! Visit http://%s/about for more", r.Host)
	})
	jwtValid := func(tok string) bool {
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			return false
		}
		// alg:none is REJECTED by the mock — only the weak-secret path
		// should succeed
		if dec, err := base64.RawURLEncoding.DecodeString(parts[0]); err == nil && strings.Contains(string(dec), `"none"`) {
			return false
		}
		return true
	}
	mux.HandleFunc("/jwt-check", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			w.WriteHeader(401)
			return
		}
		if jwtValid(strings.TrimPrefix(auth, "Bearer ")) {
			fmt.Fprint(w, `{"user":"admin"}`)
			return
		}
		w.WriteHeader(401)
	})
	mux.HandleFunc("/orders", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		fmt.Fprintf(w, "order %s details — items: widget, price: 99", id)
	})
	mux.HandleFunc("/coupon", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		fmt.Fprint(w, `{"redeemed":true}`)
	})
	mux.HandleFunc("/api/transfer", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		fmt.Fprint(w, `{"transferred":true}`)
	})
	mux.HandleFunc("/api/profile", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &body)
		if role, ok := body["role"]; ok && role == "admin" {
			fmt.Fprint(w, `{"updated":true,"role":"admin"}`)
			return
		}
		fmt.Fprint(w, `{"updated":true}`)
	})
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.HasPrefix(strings.TrimSpace(string(b)), "[") {
			fmt.Fprint(w, `[{"data":{"__typename":"Query"}},{"data":{"__typename":"Query"}}]`)
			return
		}
		fmt.Fprint(w, `{"data":{"__schema":{"types":[{"name":"Query"},{"name":"User"}]}}}`)
	})
	mux.HandleFunc("/me", func(w http.ResponseWriter, r *http.Request) {
		// pretty-printed with a space after the colon — the exact format
		// that slipped past the v0.4 exposure regex
		fmt.Fprint(w, "{\n  \"user\": \"bob\",\n  \"email\": \"bob@x.com\",\n  \"password_hash\": \"$2a$10$...\",\n  \"api_key\": \"sk-123\"\n}")
	})
	mux.HandleFunc("/fixation", func(w http.ResponseWriter, r *http.Request) {
		for _, c := range r.Cookies() {
			if c.Name == "sid" {
				http.SetCookie(w, &http.Cookie{Name: "sid", Value: c.Value})
			}
		}
		fmt.Fprint(w, "login page")
	})
	mux.HandleFunc("/cookies-test", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sessionid", Value: "abc123"})
		fmt.Fprint(w, "session started")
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

func TestV04Detections(t *testing.T) {
	srv := newServer()
	defer srv.Close()
	prog, err := parser.Parse("t.frd", `
		scan "v04" {
			detect cmdi "/cmdi" param "cmd"
			detect xxe "/xml-in" xml
			detect ssti "/ssti" param "tpl"
			detect nosqli "/nosql-login" json "user"
			detect hostheader "/host-in"
			detect jwt "/jwt-check" token "{{tok}}"
			detect idor "/orders" param "id"
			detect race "/coupon" json { code: "SAVE10" }
			detect csrf "/api/transfer" json { amount: 100 }
			detect mass "/api/profile" json { role: "admin" }
			detect graphql "/graphql"
			detect exposure "/me"
			detect session "/fixation" cookie "sid"
			misconfig cookies "/cookies-test"
		}
	`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	r := New(Options{Timeout: 15 * time.Second})
	r.base = srv.URL
	r.global["tok"] = mkJWT("changeme", time.Now().Add(time.Hour).Unix())
	if err := r.Run(prog); err != nil {
		t.Fatalf("runtime: %v", err)
	}
	any := func(substr string) bool {
		for _, f := range r.Findings() {
			if strings.Contains(f.Msg, substr) {
				return true
			}
		}
		return false
	}
	confirmed := func(substr string) bool {
		for _, f := range r.Findings() {
			if strings.Contains(f.Msg, substr) && f.Confidence == "confirmed" {
				return true
			}
		}
		return false
	}
	checks := []struct {
		msg string
		c   bool // must be confirmed
		rn  string
	}{
		{"TIME-BASED OS command injection confirmed", true, "cmdi timing"},
		{"/etc/passwd contents returned through the XXE", true, "xxe"},
		{"template injection confirmed", true, "ssti"},
		{"NoSQL (Mongo operator) injection confirmed", true, "nosqli"},
		{"header injection reflected", true, "hostheader"},
		{"WEAK signing secret confirmed", true, "jwt weak secret"},
		{"EXPIRY NOT ENFORCED", true, "jwt expiry"},
		{"possible RACE CONDITION", false, "race"},
		{"accepted a state-changing POST", false, "csrf"},
		{"MASS ASSIGNMENT", false, "mass"},
		{"INTROSPECTION ENABLED", true, "graphql introspection"},
		{"QUERY BATCHING", true, "graphql batching"},
		{"leaks sensitive fields", false, "exposure"},
		{"SESSION FIXATION possible", false, "session fixation"},
		{"sessionid", false, "auth cookie flags"},
		{"different objects for sequential ids", false, "idor"},
	}
	for _, c := range checks {
		if !any(c.msg) {
			t.Errorf("v0.4 %s: finding missing entirely", c.rn)
			continue
		}
		if c.c && !confirmed(c.msg) {
			t.Errorf("v0.4 %s: found but not confirmed", c.rn)
		}
	}
	// classification: fail/warn findings must carry OWASP/CWE/CVSS metadata
	for _, f := range r.Findings() {
		if (f.Level == "fail" || f.Level == "warn") && f.Kind != "" && f.OWASP == "" {
			t.Errorf("finding %q classified as %q but missing OWASP/CWE/CVSS", f.Msg, f.Kind)
		}
	}
}

func mkJWT(secret string, exp int64) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pl := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"user":"bob","exp":%d}`, exp)))
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(hdr + "." + pl))
	return hdr + "." + pl + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestBaselineDiff(t *testing.T) {
	srv := newServer()
	defer srv.Close()
	prog, err := parser.Parse("t.frd", `
		scan "one" {
			get "/health"
			assert status == 200
			warn "manual warning"
		}
	`)
	if err != nil {
		t.Fatal(err)
	}
	// run 1: create the baseline — findings are absorbed, not reported
	r1 := New(Options{CreateBaseline: true, Timeout: 5 * time.Second})
	r1.base = srv.URL
	if err := r1.Run(prog); err != nil {
		t.Fatal(err)
	}
	if len(r1.BaselineHashes()) == 0 {
		t.Fatal("baseline creation absorbed nothing")
	}
	// run 2: diff mode — the same findings must be suppressed as known
	r2 := New(Options{Baseline: r1.BaselineHashes(), Timeout: 5 * time.Second})
	r2.base = srv.URL
	if err := r2.Run(prog); err != nil {
		t.Fatal(err)
	}
	if len(r2.Findings()) != 0 {
		t.Errorf("diff mode reported %d findings that should be suppressed as known", len(r2.Findings()))
	}
	if r2.Counts()["known"] == 0 {
		t.Error("diff mode counted no known findings")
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
