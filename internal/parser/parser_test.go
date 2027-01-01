package parser

import (
	"strings"
	"testing"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
)

func parse(t *testing.T, src string) *ast.Program {
	t.Helper()
	prog, err := Parse("test.frd", src)
	if err != nil {
		t.Fatalf("parse error: %v\nsource:\n%s", err, src)
	}
	return prog
}

func TestParseRequests(t *testing.T) {
	prog := parse(t, `
		get "/health"
		post "/login" json { user: "admin", pass: "x" }
		put "/thing" form { a: "1" }
		delete "/thing/2"
		request "TRACE" "/x"
		url "https://example.com/ping"
		path "/rel"
	`)
	if len(prog.Stmts) != 7 {
		t.Fatalf("got %d stmts, want 7", len(prog.Stmts))
	}
	r0 := prog.Stmts[0].(*ast.RequestStmt)
	if r0.Method != "GET" || r0.Path != "/health" {
		t.Errorf("r0 = %s %s", r0.Method, r0.Path)
	}
	r1 := prog.Stmts[1].(*ast.RequestStmt)
	if r1.Method != "POST" || r1.Kind != "json" || r1.Body == nil {
		t.Errorf("r1 bad: %+v", r1)
	}
}

func TestParseScanAndAssertions(t *testing.T) {
	prog := parse(t, `
		scan "smoke" {
			get "/x"
			assert status == 200
			expect status 200
			assert body contains "ok"
			assert json "user.name" == "frodon"
			assert header "X-Test" exists
			assert header "X-Missing" missing
			assert time_ms < 500
			assert status in [200, 204]
			assert status between 200 and 299
			assert body not contains "error"
			verify code equals 200
			must status truthy
		}
	`)
	sc := prog.Stmts[0].(*ast.ScanStmt)
	if sc.Name != "smoke" || len(sc.Body) != 13 {
		t.Fatalf("scan has %d stmts, want 13", len(sc.Body))
	}
}

func TestParseControlFlowAndFuzz(t *testing.T) {
	prog := parse(t, `
		list users = ["admin", "root"]
		wordlist pw from file "pw.txt"
		iterate u in users {
			if status == 200 then {
				log "ok {{u}}"
			} else {
				warn "bad"
			}
		}
		for i in 1..10 {
			while status > 0 {
				break
			}
		}
		fuzz {
			post "/login" json { u: "{{u}}", p: "{{p}}" }
		} with u in users with p in pw
		rotate tok in users {
			abort
		}
	`)
	if len(prog.Stmts) != 6 {
		t.Fatalf("got %d stmts, want 6", len(prog.Stmts))
	}
	fz := prog.Stmts[4].(*ast.FuzzStmt)
	if len(fz.Vars) != 2 || fz.Vars[0] != "u" || fz.Vars[1] != "p" {
		t.Errorf("fuzz bindings = %v", fz.Vars)
	}
}

func TestParseExtractAndConfig(t *testing.T) {
	prog := parse(t, `
		target "https://api.example.com"
		base = "https://other.example.com"
		set base = "https://third.example.com"
		set token = env("API_TOKEN")
		header "X-Token" = "{{token}}"
		spoof "Origin" = "https://evil.com"
		query "page" = "1"
		param "per" = "10"
		cookie "sid" = "abc"
		bearer "tok123"
		basic "u" "p"
		apikey "key"
		auth token "t2"
		timeout 5s
		retries 3
		rate 10
		delay 250ms
		concurrency 8
		sleep 1s
		insecure
		follow
		redirects 2
		proxy "http://127.0.0.1:8080"
		verbose
		silent
		extract tok from json "access_token"
		save host from header "X-Host"
		extract id from regex "\\d+"
		extract raw from body
		log "hi"
		print "also hi"
		warn "careful"
		report "out.md"
		include "other.frd"
	`)
	if len(prog.Stmts) != 34 {
		t.Fatalf("got %d stmts, want 34", len(prog.Stmts))
	}
}

func TestParseSecurityStatements(t *testing.T) {
	prog := parse(t, `
		scan "audit" {
			probe paths "/"
			probe cors "/api"
			detect sqli "/search" param "q"
			detect xss "/search" param "q"
			misconfig headers "/"
			misconfig tls "example.com"
			probe cors "https://x.dev/api"
		}
	`)
	sc := prog.Stmts[0].(*ast.ScanStmt)
	if len(sc.Body) != 7 {
		t.Fatalf("got %d stmts, want 7", len(sc.Body))
	}
}

func TestParseErrors(t *testing.T) {
	bad := []string{
		`scan "x" {`,              // unterminated
		`get`,                     // missing path
		`assert`,                  // missing expression
		`extract x from json`,     // missing pattern
		`fuzz { }`,                // no binding
		`detect sqli "/x" param`,  // missing param
		`post "/x" json "str"`,    // json body needs object
		`unknownword`,             // not a keyword
	}
	for _, src := range bad {
		if _, err := Parse("bad.frd", src); err == nil {
			t.Errorf("expected parse error for: %s", src)
		}
	}
}

func TestExpressions(t *testing.T) {
	prog := parse(t, `
		if a == 1 and b or not c {
			let x = [1, 2, 3]
			let y = { k: "v", n: 2 }
			set z = shuffle(x)
		} else if d {
			abort
		}
	`)
	ifs := prog.Stmts[0].(*ast.IfStmt)
	if len(ifs.Else) != 1 {
		t.Fatalf("expected else-if chain")
	}
}

func TestNoKeywordCollisionInObjKeys(t *testing.T) {
	prog := parse(t, `post "/x" json { status: "ok", code: 1, in: true }`)
	r := prog.Stmts[0].(*ast.RequestStmt)
	obj := r.Body.(*ast.ObjLit)
	if obj.Keys[0] != "status" || obj.Keys[1] != "code" || obj.Keys[2] != "in" {
		t.Errorf("keys = %v", obj.Keys)
	}
}

var _ = strings.TrimSpace
