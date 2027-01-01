// Package keywords holds the complete Frodon v0.1 keyword registry.
//
// Frodon v0.1 ships with EXACTLY 100 keywords, deliberately capped so the
// whole language fits on one page — easy for humans and AI models to learn,
// generate and review in a single sitting.
package keywords

// Keyword describes one Frodon keyword.
type Keyword struct {
	Name  string // the literal word
	Cat   string // category
	Brief string // one-line description
}

// partA is the first half of the registry.
var partA = []Keyword{
	// ---- HTTP verbs (8) ------------------------------------------------
	{"get", "verb", "send an HTTP GET request"},
	{"post", "verb", "send an HTTP POST request"},
	{"put", "verb", "send an HTTP PUT request"},
	{"patch", "verb", "send an HTTP PATCH request"},
	{"delete", "verb", "send an HTTP DELETE request"},
	{"head", "verb", "send an HTTP HEAD request"},
	{"options", "verb", "send an HTTP OPTIONS request"},
	{"request", "verb", "send a request with any custom METHOD"},

	// ---- request shaping (11) ------------------------------------------
	{"url", "request", "statement form: url \"https://...\" issues a GET to a full URL (also accepted after a verb)"},
	{"path", "request", "statement form: path \"/x\" issues a GET to that path (also accepted after a verb)"},
	{"header", "request", "header \"X\" = \"v\" — set a default request header"},
	{"body", "request", "attach a raw request body: post \"/x\" body \"raw\""},
	{"json", "request", "attach a JSON body: post \"/x\" json { k: v } (also the assert/extract subject)"},
	{"form", "request", "attach a form-encoded body: post \"/x\" form { k: v }"},
	{"query", "request", "query \"k\" = \"v\" — add a default query parameter"},
	{"param", "request", "alias of query"},
	{"cookie", "request", "cookie \"k\" = \"v\" — add a default request cookie"},
	{"auth", "request", "auth bearer|basic|token|apikey ... — configure authentication"},
	{"timeout", "request", "timeout 5s — per-request timeout (bare number = seconds)"},

	// ---- transport (8) ---------------------------------------------------
	{"bearer", "transport", "bearer \"TOKEN\" — shorthand for auth bearer"},
	{"basic", "transport", "basic \"USER\" \"PASS\" — shorthand for auth basic"},
	{"token", "transport", "token \"KEY\" — shorthand for auth token (X-API-Key)"},
	{"apikey", "transport", "apikey \"KEY\" — sets the X-API-Key header"},
	{"insecure", "transport", "skip TLS certificate verification"},
	{"proxy", "transport", "proxy \"http://host:port\" — route traffic through a proxy"},
	{"follow", "transport", "follow redirects (on by default, max 10)"},
	{"redirects", "transport", "redirects N — set the redirect limit (0 disables)"},

	// ---- pacing (5) --------------------------------------------------------
	{"retries", "pacing", "retries 3 — retry failed/5xx requests with backoff"},
	{"rate", "pacing", "rate 10 — max requests per second"},
	{"delay", "pacing", "delay 250ms — sleep between every request"},
	{"concurrency", "pacing", "concurrency 8 — parallel workers for fuzz blocks"},
	{"sleep", "pacing", "sleep 2s — pause the script (bare number = seconds)"},

	// ---- script structure (7) -----------------------------------------------
	{"scan", "script", "scan \"name\" { ... } — a named block of checks"},
	{"target", "script", "target \"https://host\" — shorthand for set base (also a set target variable)"},
	{"base", "script", "base \"https://host\" — shorthand for set base"},
	{"set", "script", "set name = value — assign a global variable"},
	{"let", "script", "let name = value — assign a scan-local variable"},
	{"env", "script", "env(\"NAME\") — read an environment variable"},
	{"include", "script", "include \"other.frd\" — inline another script"},

	// ---- assertions (8) --------------------------------------------------
	{"assert", "assertion", "assert <expr> — fail the scan unless the expression holds"},
	{"expect", "assertion", "alias of assert (sugar: expect status 200)"},
	{"must", "assertion", "alias of assert"},
	{"should", "assertion", "alias of assert"},
	{"verify", "assertion", "alias of assert"},
	{"status", "assertion", "the HTTP status code of the last response (code is an alias)"},
	{"equals", "assertion", "alias of == : assert status equals 200"},
	{"not", "assertion", "negate an operator or expression: body not contains \"err\""},
}
