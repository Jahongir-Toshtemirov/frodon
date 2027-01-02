// Package ast defines the Frodon syntax tree.
package ast

import "time"

// Pos is a source position. It satisfies both Stmt and Expr marker
// interfaces so every AST node can simply embed it.
type Pos struct{ Line, Col int }

// LineCol exposes the position.
func (p Pos) LineCol() (int, int) { return p.Line, p.Col }

// stmtPos implements Stmt.
func (p Pos) stmtPos() Pos { return p }

// exprPos implements Expr.
func (p Pos) exprPos() Pos { return p }

// Program is a parsed Frodon script.
type Program struct{ Stmts []Stmt }

// Stmt is any statement.
type Stmt interface{ stmtPos() Pos }

type (
	// SetStmt assigns a variable; Local marks `let`.
	SetStmt struct {
		Pos
		Name  string
		Local bool
		X     Expr
	}
	// ScanStmt is a named block of checks.
	ScanStmt struct {
		Pos
		Name string
		Body []Stmt
	}
	// IncludeStmt inlines another script file at runtime.
	IncludeStmt struct {
		Pos
		Path string
	}
	// RequestStmt performs one HTTP request.
	RequestStmt struct {
		Pos
		Method string
		Path   string
		Kind   string // "", "json", "form", "body"
		Body   Expr
	}
	// HeaderStmt sets a default request header (spoof is folded in).
	HeaderStmt struct {
		Pos
		Key, Val string
	}
	// QueryStmt sets a default query parameter.
	QueryStmt struct {
		Pos
		Key, Val string
	}
	// CookieStmt sets a default request cookie.
	CookieStmt struct {
		Pos
		Key, Val string
	}
	// AuthStmt configures authentication.
	AuthStmt struct {
		Pos
		Kind         string // bearer | basic | apikey
		Val          string
		User, Pass   string
	}
	// TimeoutStmt sets the per-request timeout.
	TimeoutStmt struct {
		Pos
		D time.Duration
	}
	// RetriesStmt sets the retry count.
	RetriesStmt struct {
		Pos
		N int
	}
	// InsecureStmt disables TLS verification.
	InsecureStmt struct{ Pos }
	// FollowStmt sets redirect behaviour.
	FollowStmt struct {
		Pos
		Max int
	}
	// ProxyStmt routes traffic through a proxy.
	ProxyStmt struct {
		Pos
		URL string
	}
	// RateStmt caps requests per second.
	RateStmt struct {
		Pos
		PerSec float64
	}
	// DelayStmt sleeps between requests.
	DelayStmt struct {
		Pos
		D time.Duration
	}
	// ConcurrencyStmt sets fuzz worker count.
	ConcurrencyStmt struct {
		Pos
		N int
	}
	// SleepStmt pauses the script.
	SleepStmt struct {
		Pos
		D time.Duration
	}
	// AssertStmt runs a boolean expression against the last response.
	AssertStmt struct {
		Pos
		X Expr
	}
	// ExtractStmt captures a value into a variable.
	ExtractStmt struct {
		Pos
		Var     string
		Source  string // json | header | regex | body | status
		Pattern string
	}
	// LogStmt prints or records a message.
	LogStmt struct {
		Pos
		Level int // 0 info, 1 warn, 2 error
		Msg   string
	}
	// ReportStmt requests a markdown report at the end.
	ReportStmt struct {
		Pos
		Path string
	}
	// FlagStmt toggles verbose / debug / silent.
	FlagStmt struct {
		Pos
		Name string
	}
	// IterStmt loops over a list.
	IterStmt struct {
		Pos
		Var  string
		List Expr
		Body []Stmt
	}
	// FuzzStmt runs a body over the cartesian product of bindings.
	FuzzStmt struct {
		Pos
		Body  []Stmt
		Vars  []string
		Lists []Expr
	}
	// IfStmt is a conditional block.
	IfStmt struct {
		Pos
		Cond       Expr
		Then, Else []Stmt
	}
	// WhileStmt loops while a condition holds.
	WhileStmt struct {
		Pos
		Cond Expr
		Body []Stmt
	}
	// BreakStmt exits the current loop/scan.
	BreakStmt struct{ Pos }
	// AbortStmt stops the current scan.
	AbortStmt struct{ Pos }
	// ProbeStmt runs discovery probes (paths / cors).
	ProbeStmt struct {
		Pos
		Kind string // paths | cors
		Path string
	}
	// DetectStmt runs security detections. Kind selects the technique;
	// Target selects the injection point; Body optionally carries a JSON
	// object literal (race/csrf/mass); Token carries a JWT string (jwt).
	DetectStmt struct {
		Pos
		Kind   string // sqli sqli-time sqli-bool nosqli cmdi xxe ssti xss ssrf traversal redirect access jwt idor race csrf mass graphql exposure
		Path   string
		Param  string
		Target string  // param | json | form | header | cookie | xml (injection point)
		Body   *ObjLit // JSON object literal for race/csrf/mass
		Token  string  // JWT string for jwt detection
	}
	// MisconfigStmt runs hardening audits (headers / tls).
	MisconfigStmt struct {
		Pos
		Kind string // headers | tls
		Path string
	}
	// WordlistStmt declares a list variable.
	WordlistStmt struct {
		Pos
		Name string
		X    Expr
		File string // when loaded from file
	}
)

// Expr is any expression.
type Expr interface{ exprPos() Pos }

type (
	// Lit is a number, duration or boolean literal.
	Lit struct {
		Pos
		Num    float64
		Dur    time.Duration
		Bool   bool
		IsDur  bool
		IsBool bool
		Text   string // original text
	}
	// Str is an interpolated string literal.
	Str struct {
		Pos
		Raw string
	}
	// ListLit is [a, b, c].
	ListLit struct {
		Pos
		Elems []Expr
	}
	// ObjLit is { k: v, ... }.
	ObjLit struct {
		Pos
		Keys []string
		Vals []Expr
	}
	// Ident is a variable reference.
	Ident struct {
		Pos
		Name string
	}
	// Call is a builtin function call.
	Call struct {
		Pos
		Fn   string
		Args []Expr
	}
	// RangeExpr is a..b (inclusive).
	RangeExpr struct {
		Pos
		From, To Expr
	}
	// Unary is `not x`.
	Unary struct {
		Pos
		Op string
		X  Expr
	}
	// Binary is a comparison or logical operation.
	Binary struct {
		Pos
		Op   string // == != > < >= <= contains matches in between and or not-contains not-matches not-in
		L, R Expr
	}
	// Postfix is exists/missing/empty/truthy/falsy/length applied to an expression.
	Postfix struct {
		Pos
		Op string // exists missing empty truthy falsy length
		X  Expr
	}
)
