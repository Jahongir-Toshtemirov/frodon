package keywords

// partB is the second half of the registry.
var partB = []Keyword{
	// ---- operators (11) ---------------------------------------------------
	{"contains", "operator", "string/list containment: body contains \"ok\""},
	{"matches", "operator", "regex match: body matches \"^\\d+$\""},
	{"exists", "operator", "value is present: header \"X-Test\" exists"},
	{"missing", "operator", "value is absent (great for security checks)"},
	{"empty", "operator", "value is nil/\"\"/empty list"},
	{"truthy", "operator", "value is truthy"},
	{"greater", "operator", "alias of >"},
	{"less", "operator", "alias of <"},
	{"between", "operator", "status between 200 and 299"},
	{"in", "operator", "membership: status in [200, 204]"},
	{"length", "operator", "length of string/list/json: json \"items\" length > 0"},

	// ---- extraction (3) ------------------------------------------------------
	{"extract", "extract", "extract token from json \"access_token\" — capture into a variable"},
	{"from", "extract", "used by extract: from json|header|regex|body|status"},
	{"save", "extract", "alias of extract"},

	// ---- data & iteration (10) ----------------------------------------------
	{"wordlist", "data", "wordlist users = [...] or wordlist pw from file \"list.txt\""},
	{"iterate", "data", "iterate item in items { ... }"},
	{"for", "data", "alias of iterate: for item in items { ... }"},
	{"range", "data", "range i in 1..10 { ... } and range(1, 10) builtin"},
	{"list", "data", "list users = [...] — declare a list variable"},
	{"shuffle", "data", "shuffle(users) — randomize a list"},
	{"sample", "data", "sample(users, 10) — take N random entries"},
	{"unique", "data", "unique(users) — de-duplicate a list"},
	{"generate", "data", "generate(10, \"user{{i}}\") — build a list"},
	{"each", "data", "alias of iterate"},

	// ---- control flow (8) ---------------------------------------------------
	{"if", "control", "if cond { ... } else { ... }"},
	{"then", "control", "optional before the if-block: if x then { ... }"},
	{"else", "control", "else { ... } / else if ..."},
	{"and", "control", "logical AND in expressions"},
	{"or", "control", "logical OR in expressions"},
	{"while", "control", "while cond { ... } (safety-capped)"},
	{"break", "control", "exit the current loop or scan"},
	{"abort", "control", "stop the current scan immediately"},

	// ---- reporting & output (8) ---------------------------------------------
	{"log", "report", "log \"message {{var}}\" — print info"},
	{"print", "report", "alias of log"},
	{"warn", "report", "warn \"...\" — record a warning finding"},
	{"error", "report", "error \"...\" — record a failure and abort the scan"},
	{"report", "report", "report \"out.md\" — write a markdown findings report at the end"},
	{"verbose", "report", "verbose — print every request and assertion"},
	{"debug", "report", "debug — verbose plus engine internals"},
	{"silent", "report", "silent — suppress output, findings only"},

	// ---- security & pentest (10) ---------------------------------------------
	{"fuzz", "security", "fuzz { ... } with u in users with p in passwords — combinatorial testing"},
	{"with", "security", "binds a fuzz variable: fuzz { ... } with u in users"},
	{"probe", "security", "probe paths \"/\" / probe cors \"/api\" — discovery & CORS misconfig"},
	{"detect", "security", "20+ detector kinds: sqli, sqli time, sqli bool, nosqli, cmdi, xxe, ssti, xss, ssrf, traversal, redirect, hostheader, jwt, idor, race, csrf, mass, graphql, exposure, session, access — with param/json/form/header/cookie/xml injection points"},
	{"misconfig", "security", "misconfig headers \"path\" / misconfig tls \"host\" — hardening audit"},
	{"cors", "security", "CORS check kind used with probe"},
	{"brute", "security", "alias of fuzz (credential/format brute-forcing)"},
	{"rotate", "security", "alias of iterate (credential rotation idiom)"},
	{"spoof", "security", "spoof \"Origin\" = \"...\" — alias of header (spoofing idiom)"},
	{"payload", "security", "payload \"...\" — alias of body (injection idiom)"},

	// ---- literals & aliases (3) -----------------------------------------------
	{"true", "literal", "boolean true"},
	{"false", "literal", "boolean false"},
	{"code", "literal", "alias of status: assert code == 404"},
}

var index map[string]Keyword

func init() {
	All = append(append(make([]Keyword, 0, len(partA)+len(partB)), partA...), partB...)
	index = make(map[string]Keyword, len(All))
	for _, k := range All {
		if _, dup := index[k.Name]; dup {
			panic("duplicate keyword: " + k.Name)
		}
		index[k.Name] = k
	}
}

// All lists every keyword of Frodon v0.1 (exactly 100, all unique).
var All []Keyword

// IsKeyword reports whether w is a reserved Frodon word.
func IsKeyword(w string) bool {
	_, ok := index[w]
	return ok
}

// Lookup returns the registry entry for w.
func Lookup(w string) (Keyword, bool) {
	k, ok := index[w]
	return k, ok
}

// Count returns the number of keywords (must be exactly 100 for v0.1).
func Count() int { return len(All) }
