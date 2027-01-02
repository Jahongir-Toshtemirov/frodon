# Frodon

**Frodon** (`.frd`) is an open-source, ultra-fast, single-binary DSL and CLI
runner for **declarative HTTP/API testing, misconfiguration auditing and
security/QA validation**. Built by **UzMMAI**.

It is the *"Intent-First"* security & pentest scripting language: instead of
stitching together `curl`, `bash`, Python `requests` and regex, you declare
**what to check** — and Frodon compiles it to an ultra-fast Go HTTP runner
under the hood.

```frd
target "https://api.github.com"

scan "api is healthy" {
    get "/zen"
    assert status == 200
    assert time_ms < 3000
    extract version from header "X-GitHub-Media-Type"
}
```

```console
$ frodon run quickstart.frd
────────────── frodon ──────────────
  PASS 12   INFO 0   WARN 0   FAIL 0
────────────────────────────────────
```

## Why Frodon

- **Single binary.** No runtime, no pip install, no dependencies.
- **Exactly 100 keywords.** The whole language fits on one page — AI models
  generate safe, readable security checks in one shot with zero ambiguity.
- **Declarative & intent-first.** `scan`, `assert status`, `extract`,
  `wordlist`, `rate`, `fuzz` — the script says *what*, the engine decides *how*.
- **Fast.** Compiled Go HTTP engine with rate limiting, retries, concurrency.
- **Readable under version control.** Frodon is to Nuclei YAML what a real
  language is to config files — it has loops, logic and variables.

## Install

**One command — works everywhere (Windows, macOS, Linux):**

```console
go install github.com/Jahongir-Toshtemirov/frodon@latest
```

Requires only Go 1.22+ (`winget install GoLang.Go` / `brew install go` / your
package manager). The `frodon` binary lands in your Go bin folder
(`%USERPROFILE%\go\bin` on Windows, `~/go/bin` on macOS/Linux). It is a
single static binary — but note it only runs on the OS and CPU type it was
built for (`GOOS`/`GOARCH`); use `go install` on each platform you need.

## Quickstart

```
frodon run examples/quickstart.frd
frodon examples/quickstart.frd --verbose
frodon run examples/security_audit.frd --base https://your-own-site.com
frodon keywords        # print all 100 keywords with one-line docs
```

## The language, in 100 keywords

Run `frodon keywords` for this table live.

| Category | Keywords |
|---|---|
| **verb (8)** | get post put patch delete head options request |
| **request (11)** | url path header body json form query param cookie auth timeout |
| **transport (8)** | bearer basic token apikey insecure proxy follow redirects |
| **pacing (5)** | retries rate delay concurrency sleep |
| **script (7)** | scan target base set let env include |
| **assertion (8)** | assert expect must should verify status equals not |
| **operator (11)** | contains matches exists missing empty truthy greater less between in length |
| **extract (3)** | extract from save |
| **data (10)** | wordlist iterate for range list shuffle sample unique generate each |
| **control (8)** | if then else and or while break abort |
| **report (8)** | log print warn error report verbose debug silent |
| **security (10)** | fuzz with probe detect misconfig cors brute rotate spoof payload |
| **literal (3)** | true false code |

### Requests

```frd
set base = "https://api.example.com"     # or: target "https://..."

get "/health"
post "/login" json { user: "admin", pass: "{{pass}}" }
put "/thing/1" form { name: "x" }
patch "/thing/1" body "{\"flag\":true}"
delete "/thing/1"
head "/health"
options "/health"
request "TRACE" "/debug"

header "X-Custom" = "1"                  # default header for all requests
query "page" = "2"                       # default query param
cookie "sid" = "abc"                     # default cookie
auth bearer "{{token}}"                  # Authorization: Bearer ...
basic "user" "pass"                      # Basic auth
apikey "KEY"                             # X-API-Key header

timeout 5s
retries 3
rate 10                                  # max 10 req/s
delay 250ms
insecure                                 # skip TLS verify
proxy "http://127.0.0.1:8080"
follow redirects 2
```

### Assertions & extraction

```frd
get "/health"

assert status == 200                     # ==, !=, >, <, >=, <=
expect status 200                        # sugar for the line above
verify code in [200, 204]                # aliases welcome
must status between 200 and 299
should status != 500

assert body contains "ok"
assert body not contains "error"
assert header "Content-Type" contains "json"
assert header "X-Frame-Options" missing  # great for audits
assert json "user.name" == "frodon"
assert json "items" length > 0
assert time_ms < 500                     # response latency in ms

extract token from json "access_token"
extract host from header "X-Host"
extract id from regex "id=(\\d+)"
extract raw from body
save token from json "access_token"      # save == extract
log "logged in as {{user.name}} with {{token}}"
```

### Iteration, fuzzing, control flow

```frd
list users = ["admin", "root", "test"]
wordlist passwords from file "wordlists/common.txt"
generate ids = generate(10, "user{{i}}")

iterate u in users {                     # for / each / rotate also work
    get "/u/{{u}}"
    assert status != 500
}
for i in 1..10 { }
for i in range(1, 10) { }

fuzz {                                   # brute is an alias — combinatorial
    post "/login" json { u: "{{u}}", p: "{{p}}" }
    assert status != 500
} with u in users with p in passwords

if status == 200 then { } else { }
while cond { break }
abort                                    # stop this scan now
```

### Security & pentest blocks

```frd
probe paths "/"                          # 45 common exposed paths
probe cors "/api"                        # wildcard / reflected-origin checks
detect sqli "/search" param "q"          # error-based SQLi (differential)
detect sqli time "/search" param "q"     # BLIND time-based SQLi (SLEEP/pg_sleep/WAITFOR)
detect sqli bool "/search" param "q"     # BLIND boolean-based SQLi (true/false response diff)
detect xss "/search" param "q"           # payload reflection
detect ssrf "/fetch" param "url"         # SSRF: cloud metadata, file://, loopback
misconfig headers "/"                    # HSTS, CSP, XCTO, XFO, RP, PP + cookie flags
misconfig tls "https://host"             # expiry, self-signed chain
spoof "Origin" = "https://evil.com"      # header alias, pentest idiom
payload "raw-body"                       # body alias, pentest idiom
```

### The differential detection engine (v0.2 → v0.3)

Every `detect` runs a **3-phase protocol** instead of naive signature matching:

```
1. BASELINE  → benign request, fingerprinted TWICE (status, length, hash, timing);
               if the two baselines disagree, the page is dynamic and
               candidate-level findings are suppressed on it
2. PROBE     → each payload, fingerprinted the same way
3. DIFF      → only meaningful deviations become findings
```

Findings carry a **severity** (`critical|high|medium|low|info`) and a
**confidence** (`confirmed` — verified by an unambiguous deviation, or
`candidate` — needs a manual exploitability check).

**v0.3 detection additions:**

- **Injection points beyond query params** — every detection accepts
  `param | json | form | header | cookie`:

  ```frd
  detect sqli "/api/search" json "q"       # inject into a JSON body field
  detect sqli "/login" form "user"         # inject into a form field
  detect sqli "/api" header "X-Q"          # inject into a header
  detect sqli "/api" cookie "sid"          # inject into a cookie
  ```

- **Fixed boolean-based blind SQLi** — v0.3 compares truthy vs falsy
  responses and uses a second truthy CONTROL condition to filter dynamic
  pages (v0.2 required the truthy response to match a no-rows baseline,
  which silently suppressed findings on vulnerable endpoints).

- **`detect traversal`** — path traversal/LFI with encoded variants and
  differential confirmation.

- **`detect redirect`** — open redirect: verifies the server actually
  redirects to a canary host (Location header or followed redirect).

- **`detect access`** — broken access control: fetches the path with ALL
  authentication stripped and flags 2xx responses reachable by anyone.

- **Format-agnostic SSRF signatures** — cloud metadata / file-read leaks
  matched in JSON, XML, headers or plain text, with the injected payload
  text stripped before matching so pure echo endpoints can't false-positive.

- **Broader DB error signatures** — PostgreSQL (`psql:`, `pg_query`,
  `org.postgresql.util`, syntax errors), MSSQL (`Incorrect syntax near`,
  `Conversion failed`), SQLite (`unrecognized token`, `no such table`).

- **Scope allowlist** — `--allow host` (repeatable, `*.sub` wildcards):
  any request outside the allowlist fails the run with `out of scope`,
  so a scan can never wander off-target.

- **`examples/dvwa.frd`** — an accuracy benchmark script for DVWA: every
  planted LOW-level vulnerability in scope should produce a CONFIRMED
  finding. Run it and publish the receipts.

**v0.3.1 — similarity tolerance fix:** the flat 16-byte length floor was too
forgiving for short responses (a 16-byte-drift leak was waved through as
"similar"). Tolerance is now 2 bytes for responses under ~100 bytes, 4+3%
above, plus a **raw-byte-diff fallback**: same-length responses whose
*content* differs wholesale are no longer judged similar, while genuinely
dynamic pages (timestamps, tokens — a few drifting bytes) still are.

### Reports: markdown, JSON and SARIF

```
report "out.md"       # human-readable markdown with severity/confidence columns
report "out.json"     # machine-readable: counts + findings array
report "out.sarif"    # SARIF 2.1.0 — plug straight into GitHub Code Scanning
```

…or `frodon run x.frd --report out.sarif`.

**v0.4 — auth/session, API and business-logic detectors:**

- **`detect cmdi`** — OS command injection: time-based (`; sleep 5` variants) plus an echo canary
- **`detect xxe "/api" xml`** — XXE via a dedicated XML body injection point (`file:///etc/passwd`, cloud metadata)
- **`detect ssti`** — template injection across Jinja2/Freemarker/ERB-style engines, confirmed only when the expression is *evaluated* (49 appears), never when merely echoed
- **`detect nosqli`** — Mongo operator injection (`{"$ne": ""}`, `[$ne]=` bracket syntax) with truthy/falsy/control boolean logic
- **`detect hostheader`** — Host / X-Forwarded-Host injection with canary reflection (cache-key poisoning)
- **`detect jwt`** — first-class JWT analysis: alg:none bypass, weak signing secret (offline HMAC verification against a candidate list), expiry-not-enforced (forges an expired token once the secret is found)
- **`detect idor`** — first-class IDOR: sequential-id probing, distinct-object detection, two-account confirmation guidance
- **`detect race "/pay" json { code: "X" }`** — business-logic race conditions: fires the script's own request body 16 times CONCURRENTLY and counts successes
- **`detect csrf "/transfer" json { ... }`** — sends the real state-changing request without a CSRF token
- **`detect mass "/api/profile" json { role: "admin" }`** — mass assignment with the script's own field payload
- **`detect graphql`** — introspection enabled + query batching abuse
- **`detect exposure`** — excessive data exposure (password hashes, API keys, PII fields in responses)
- **`detect session "/login" cookie "sid"`** — session fixation (attacker-supplied session id acceptance)
- **`misconfig cookies "/x"`** — auth-cookie flag audit: missing Secure/HttpOnly/SameSite on auth cookies are FAIL, not warn

**Reporting — the trust layer:**

- Every finding is classified with the **OWASP Top 10 2021** category, a **CWE ID** and a **CVSS-style base score** — in the CLI summary, markdown, JSON and SARIF
- **Baseline/diff mode for CI gates:**
  ```console
  frodon run audit.frd --create-baseline baseline.json   # absorb current findings
  frodon run audit.frd --baseline baseline.json          # only NEW findings are reported
  ```
  Old findings are counted as `KNOWN` and suppressed — a pipeline only fails when something *new* appears.

## CLI

```
frodon run script.frd [--verbose] [--debug] [--silent] [--insecure]
                      [--base URL] [--timeout 30s] [--report out.md]
                      [--allow host] [--var key=value]...
frodon keywords          # the whole language, documented
frodon version
```

`--allow` (repeatable, `*.sub` wildcards accepted) is the scope allowlist:
any request to a host not on the list hard-fails the run, so a scan can
never wander off-target.

Exit code is `0` when no FAIL-level findings were recorded, `1` otherwise —
so Frodon plugs straight into CI.

## How it works (pipeline)

```
   script.frd
      │
      ▼
 ┌─────────┐   ┌──────────┐   ┌────────────┐
 │  lexer  │──▶│  parser  │──▶│    AST     │
 └─────────┘   └──────────┘   └─────┬──────┘
                                    ▼
                          ┌──────────────────┐
                          │  interpreter     │  scope chain, {{interp}},
                          │  (Go runtime)    │  rate limiter, retries
                          └─────┬────────────┘
                                ▼
                       net/http engine ──▶ findings → CLI summary
                                          ├──▶ markdown report
                                          ├──▶ JSON report
                                          └──▶ SARIF report (GitHub Code Scanning)
```

1. **Lexer** — tokenizes `.frd` source; words matched against the 100-keyword
   registry become keyword tokens; everything else is identifiers, strings
   (with `{{interp}}` kept raw), numbers (`250ms` duration units included),
   symbols and comments (`#`, `//`).
2. **Parser** — recursive descent over tokens. Statements start with a
   keyword; blocks are `{ ... }`; expressions support `==, !=, >, <, >=, <=,
   contains, matches, in, between, and, or, not` plus postfix
   `exists / missing / empty / truthy / falsy / length`.
3. **Interpreter** — walks the AST with a chain of scopes (global → scan →
   iteration). Each request records `status`, `body`, `headers`, `time_ms`,
   `url`, `method` and the decoded JSON into the current scope; assertions
   and extractions read them. Fuzz blocks expand the cartesian product of
   their bindings and run on a worker pool (`concurrency`).
4. **Engine** — one `net/http.Client` per settings-tuple; rate limiter
   (`rate`), pacing (`delay`), backoff retries (`retries`), proxy support,
   redirect caps, TLS control.
5. **Findings** — `pass / info / warn / fail` levels, printed as a summary,
   optionally written as markdown, JSON or SARIF.

## Project layout

```
main.go                     CLI: run / keywords / version
internal/keywords/          the 100-keyword registry (+ test locking it)
internal/lexer/             tokenizer
internal/parser/            recursive-descent parser (dispatch, stmts, expr)
internal/ast/               syntax tree
internal/interp/            runtime: runner, eval, http engine, checks, audit
examples/                   quickstart, api_check, security_audit,
                            login_fuzz, dvwa benchmark
```

## Testing

```
go test ./...
```

Includes a contract test that the language has **exactly 100 unique
keywords** — bump that test when the language grows.

## License

MIT © UzMMAI

