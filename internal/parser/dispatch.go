package parser

// dispatch.go — statement dispatch.

import (
	"strings"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
	"github.com/Jahongir-Toshtemirov/frodon/internal/lexer"
)

func (p *Parser) parseStmt() ast.Stmt {
	t := p.cur()
	if t.Kind != lexer.KW {
		p.fail(t, "statements must start with a Frodon keyword, got %q (run `frodon keywords` for the list)", t.String())
	}
	p.next() // consume the statement keyword
	switch t.Text {
	case "scan":
		return p.parseScan()
	case "set", "let":
		return p.parseSet(t.Text == "let")
	case "list", "wordlist":
		return p.parseWordlist()
	case "include":
		pos := p.posOf(t)
		return &ast.IncludeStmt{Pos: pos, Path: p.expectStr("include path").Text}
	case "get", "post", "put", "patch", "delete", "head", "options":
		return p.parseRequest(strings.ToUpper(t.Text))
	case "request":
		return p.parseCustomRequest()
	case "url", "path":
		pos := p.posOf(t)
		s := p.expectStr("request url/path")
		return p.finishRequest(pos, "GET", s.Text)
	case "header", "spoof":
		return p.parseHeader()
	case "query", "param", "cookie":
		return p.parseKV()
	case "auth":
		return p.parseAuth()
	case "bearer":
		return p.parseAuthShort("bearer")
	case "basic":
		return p.parseAuthShort("basic")
	case "token", "apikey":
		return p.parseAuthShort("apikey")
	case "timeout":
		return &ast.TimeoutStmt{Pos: p.posOf(t), D: p.parseDuration("timeout")}
	case "retries":
		n := p.parseNumber("retries")
		return &ast.RetriesStmt{Pos: p.posOf(t), N: int(n)}
	case "rate":
		n := p.parseNumber("rate")
		if n <= 0 {
			p.fail(p.cur(), "rate must be > 0")
		}
		return &ast.RateStmt{Pos: p.posOf(t), PerSec: n}
	case "delay":
		return &ast.DelayStmt{Pos: p.posOf(t), D: p.parseDuration("delay")}
	case "sleep":
		return &ast.SleepStmt{Pos: p.posOf(t), D: p.parseDuration("sleep")}
	case "concurrency":
		n := p.parseNumber("concurrency")
		return &ast.ConcurrencyStmt{Pos: p.posOf(t), N: int(n)}
	case "insecure":
		return &ast.InsecureStmt{Pos: p.posOf(t)}
	case "follow":
		return &ast.FollowStmt{Pos: p.posOf(t), Max: 10}
	case "redirects":
		n := p.parseNumber("redirects")
		return &ast.FollowStmt{Pos: p.posOf(t), Max: int(n)}
	case "proxy":
		return &ast.ProxyStmt{Pos: p.posOf(t), URL: p.expectStr("proxy URL").Text}
	case "assert", "expect", "must", "should", "verify":
		return p.parseAssert()
	case "extract", "save":
		return p.parseExtract()
	case "log", "print":
		return &ast.LogStmt{Pos: p.posOf(t), Level: 0, Msg: p.expectStr("log message").Text}
	case "warn":
		return &ast.LogStmt{Pos: p.posOf(t), Level: 1, Msg: p.expectStr("warn message").Text}
	case "error":
		return &ast.LogStmt{Pos: p.posOf(t), Level: 2, Msg: p.expectStr("error message").Text}
	case "report":
		return &ast.ReportStmt{Pos: p.posOf(t), Path: p.expectStr("report path").Text}
	case "verbose", "debug", "silent":
		return &ast.FlagStmt{Pos: p.posOf(t), Name: t.Text}
	case "iterate", "each", "rotate", "for", "range":
		return p.parseIter()
	case "if":
		return p.parseIf()
	case "while":
		return p.parseWhile()
	case "break":
		return &ast.BreakStmt{Pos: p.posOf(t)}
	case "abort":
		return &ast.AbortStmt{Pos: p.posOf(t)}
	case "fuzz", "brute":
		return p.parseFuzz()
	case "probe":
		return p.parseProbe()
	case "detect":
		return p.parseDetect()
	case "misconfig":
		return p.parseMisconfig()
	case "target", "base":
		if p.isSym("=") {
			p.next() // consume '='
			x := p.parseExpr()
			return &ast.SetStmt{Pos: p.posOf(t), Name: t.Text, X: x}
		}
		s := p.expectStr("base URL")
		return &ast.SetStmt{Pos: p.posOf(t), Name: "base", X: &ast.Str{Pos: p.posOf(t), Raw: s.Text}}
	case "true", "false", "code":
		pos := p.posOf(t)
		return &ast.SetStmt{Pos: pos, Name: t.Text, X: p.parseExpr()}
	}
	p.fail(t, "unexpected keyword %q", t.Text)
	return nil
}
