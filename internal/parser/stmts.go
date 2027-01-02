package parser

// stmts.go — remaining statement parsers and numeric helpers.

import (
	"fmt"
	"strconv"
	"time"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
	"github.com/Jahongir-Toshtemirov/frodon/internal/lexer"
)

func (p *Parser) parseHeader() ast.Stmt {
	t := p.cur()
	k := p.expectStr("header name")
	p.expectSym("=")
	v := p.expectStr("header value")
	return &ast.HeaderStmt{Pos: p.posOf(t), Key: k.Text, Val: v.Text}
}

func (p *Parser) parseKV() ast.Stmt {
	t := p.cur()
	k := p.expectStr("parameter name")
	p.expectSym("=")
	v := p.expectStr("parameter value")
	pos := p.posOf(t)
	if t.Text == "query" || t.Text == "param" {
		return &ast.QueryStmt{Pos: pos, Key: k.Text, Val: v.Text}
	}
	return &ast.CookieStmt{Pos: pos, Key: k.Text, Val: v.Text}
}

func (p *Parser) parseAuth() ast.Stmt {
	t := p.cur()
	kind := p.next()
	if kind.Kind == lexer.KW {
		switch kind.Text {
		case "bearer":
			v := p.expectStr("bearer token")
			return &ast.AuthStmt{Pos: p.posOf(t), Kind: "bearer", Val: v.Text}
		case "basic":
			u := p.expectStr("basic auth user")
			pw := p.expectStr("basic auth password")
			return &ast.AuthStmt{Pos: p.posOf(t), Kind: "basic", User: u.Text, Pass: pw.Text}
		case "token", "apikey":
			v := p.expectStr("API key")
			return &ast.AuthStmt{Pos: p.posOf(t), Kind: "apikey", Val: v.Text}
		}
	}
	p.fail(kind, "auth must be followed by bearer, basic or token/apikey")
	return nil
}

func (p *Parser) parseAuthShort(kind string) ast.Stmt {
	t := p.cur()
	switch kind {
	case "bearer":
		v := p.expectStr("bearer token")
		return &ast.AuthStmt{Pos: p.posOf(t), Kind: "bearer", Val: v.Text}
	case "basic":
		u := p.expectStr("basic auth user")
		pw := p.expectStr("basic auth password")
		return &ast.AuthStmt{Pos: p.posOf(t), Kind: "basic", User: u.Text, Pass: pw.Text}
	default:
		v := p.expectStr("API key")
		return &ast.AuthStmt{Pos: p.posOf(t), Kind: "apikey", Val: v.Text}
	}
}

func (p *Parser) parseAssert() ast.Stmt {
	t := p.cur()
	x := p.parseExpr()
	// sugar: `expect status 200` / `assert status 200`
	if nt := p.cur(); nt.Kind == lexer.NUM {
		if _, isBin := x.(*ast.Binary); !isBin {
			if _, isPost := x.(*ast.Postfix); !isPost {
				p.next()
				x = &ast.Binary{Pos: p.posOf(nt), Op: "==", L: x, R: numLit(nt)}
			}
		}
	}
	return &ast.AssertStmt{Pos: p.posOf(t), X: x}
}

func (p *Parser) parseExtract() ast.Stmt {
	t := p.cur()
	name := p.nameTok("variable name after extract")
	p.expectKw("from")
	src := p.next()
	switch src.Text {
	case "json", "header", "regex", "body", "status":
		pat := ""
		if src.Text != "body" && src.Text != "status" {
			pat = p.expectStr("extraction pattern").Text
		}
		return &ast.ExtractStmt{Pos: p.posOf(t), Var: name.Text, Source: src.Text, Pattern: pat}
	}
	p.fail(src, "extract source must be json, header, regex, body or status, got %q", src.String())
	return nil
}

func (p *Parser) parseIter() ast.Stmt {
	t := p.cur()
	name := p.nameTok("loop variable")
	p.expectKw("in")
	list := p.parseExpr()
	body := p.parseBlock()
	return &ast.IterStmt{Pos: p.posOf(t), Var: name.Text, List: list, Body: body}
}

func (p *Parser) parseFuzz() ast.Stmt {
	t := p.cur()
	body := p.parseBlock()
	fs := &ast.FuzzStmt{Pos: p.posOf(t), Body: body}
	for {
		p.skipNL()
		if !p.isKw("with") {
			break
		}
		p.next()
		v := p.nameTok("fuzz binding variable")
		p.expectKw("in")
		list := p.parseExpr()
		fs.Vars = append(fs.Vars, v.Text)
		fs.Lists = append(fs.Lists, list)
	}
	if len(fs.Vars) == 0 {
		p.fail(p.cur(), "fuzz needs at least one binding: fuzz { ... } with u in users")
	}
	return fs
}

func (p *Parser) parseIf() ast.Stmt {
	t := p.cur()
	if p.isKw("if") {
		p.next() // nested `else if` — the keyword was not consumed yet
	}
	cond := p.parseExpr()
	if p.isKw("then") {
		p.next()
	}
	thenB := p.parseBlock()
	st := &ast.IfStmt{Pos: p.posOf(t), Cond: cond, Then: thenB}
	p.skipNL()
	if p.isKw("else") {
		p.next()
		if p.isKw("if") {
			st.Else = []ast.Stmt{p.parseIf()}
			return st
		}
		st.Else = p.parseBlock()
	}
	return st
}

func (p *Parser) parseWhile() ast.Stmt {
	t := p.cur()
	cond := p.parseExpr()
	body := p.parseBlock()
	return &ast.WhileStmt{Pos: p.posOf(t), Cond: cond, Body: body}
}

func (p *Parser) parseProbe() ast.Stmt {
	t := p.cur()
	kind := p.next()
	if kind.Text == "paths" || kind.Text == "cors" {
		path := p.expectStr("probe path")
		return &ast.ProbeStmt{Pos: p.posOf(t), Kind: kind.Text, Path: path.Text}
	}
	p.fail(kind, "probe kind must be `paths` or `cors`")
	return nil
}

func (p *Parser) parseDetect() ast.Stmt {
	t := p.cur()
	kind := p.next()
	// parseInjectionPoint reads the optional injection point (param|json|
	// form|header|cookie) followed by the field name. Defaults to param.
	ipTarget := "param"
	field := ""
	readIP := func() {
		tk := p.cur()
		if tk.Kind == lexer.KW && (tk.Text == "param" || tk.Text == "json" || tk.Text == "form" || tk.Text == "header" || tk.Text == "cookie") {
			ipTarget = tk.Text
			p.next()
		} else if tk.Kind == lexer.IDENT && tk.Text == "param" {
			ipTarget = "param"
			p.next()
		}
		field = p.expectStr("field name for detection").Text
	}
	switch kind.Text {
	case "sqli":
		// optional blind-mode modifier: `detect sqli time "..." param "..."`
		mod := ""
		if p.cur().Kind == lexer.IDENT && (p.cur().Text == "time" || p.cur().Text == "bool") {
			mod = p.next().Text
		}
		path := p.expectStr("detect path")
		readIP()
		k := "sqli"
		if mod != "" {
			k = "sqli-" + mod
		}
		return &ast.DetectStmt{Pos: p.posOf(t), Kind: k, Path: path.Text, Param: field, Target: ipTarget}
	case "nosqli", "cmdi", "ssti", "idor":
		path := p.expectStr("detect path")
		readIP()
		return &ast.DetectStmt{Pos: p.posOf(t), Kind: kind.Text, Path: path.Text, Param: field, Target: ipTarget}
	case "xxe":
		path := p.expectStr("detect path")
		// `detect xxe "/api/xml" xml` — XML body injection point, no field
		if tk := p.cur(); (tk.Kind == lexer.KW || tk.Kind == lexer.IDENT) && tk.Text == "xml" {
			p.next()
			ipTarget = "xml"
			field = ""
		}
		return &ast.DetectStmt{Pos: p.posOf(t), Kind: "xxe", Path: path.Text, Param: field, Target: ipTarget}
	case "xss", "ssrf", "traversal", "redirect":
		path := p.expectStr("detect path")
		readIP()
		return &ast.DetectStmt{Pos: p.posOf(t), Kind: kind.Text, Path: path.Text, Param: field, Target: ipTarget}
	case "hostheader", "graphql", "exposure":
		path := p.expectStr("detect path")
		return &ast.DetectStmt{Pos: p.posOf(t), Kind: kind.Text, Path: path.Text, Target: "param"}
	case "jwt":
		path := p.expectStr("detect path")
		p.expectKw("token")
		tok := p.expectStr("JWT token (may be a {{var}})")
		return &ast.DetectStmt{Pos: p.posOf(t), Kind: "jwt", Path: path.Text, Token: tok.Text, Target: "param"}
	case "session":
		path := p.expectStr("detect path")
		p.expectKw("cookie")
		name := p.expectStr("session cookie name")
		return &ast.DetectStmt{Pos: p.posOf(t), Kind: "session", Path: path.Text, Param: name.Text, Target: "cookie"}
	case "race", "csrf", "mass":
		path := p.expectStr("detect path")
		p.expectKw("json")
		body, isObj := p.parseObjLit().(*ast.ObjLit)
		if !isObj {
			p.fail(p.cur(), "race/csrf/mass need a JSON object literal body: json { k: v }")
		}
		return &ast.DetectStmt{Pos: p.posOf(t), Kind: kind.Text, Path: path.Text, Body: body, Target: "param"}
	case "access":
		path := p.expectStr("path to check for unauthenticated access")
		return &ast.DetectStmt{Pos: p.posOf(t), Kind: "access", Path: path.Text, Target: "param"}
	}
	p.fail(kind, "detect kind must be sqli, sqli time, sqli bool, nosqli, cmdi, xxe, ssti, xss, ssrf, traversal, redirect, hostheader, jwt, idor, race, csrf, mass, graphql, exposure, session or access")
	return nil
}

func (p *Parser) parseMisconfig() ast.Stmt {
	t := p.cur()
	kind := p.next()
	switch kind.Text {
	case "headers":
		path := p.expectStr("path to audit")
		return &ast.MisconfigStmt{Pos: p.posOf(t), Kind: "headers", Path: path.Text}
	case "cookies":
		path := p.expectStr("path to audit for auth cookie flags")
		return &ast.MisconfigStmt{Pos: p.posOf(t), Kind: "cookies", Path: path.Text}
	case "tls":
		host := p.expectStr("TLS host (https://host[:port])")
		return &ast.MisconfigStmt{Pos: p.posOf(t), Kind: "tls", Path: host.Text}
	}
	p.fail(kind, "misconfig kind must be `headers`, `cookies` or `tls`")
	return nil
}

func (p *Parser) parseDuration(what string) time.Duration {
	t := p.expectNum(what)
	d, err := parseDurText(t.Text)
	if err != nil {
		p.fail(t, "bad duration %q", t.Text)
	}
	return d
}

func (p *Parser) parseNumber(what string) float64 {
	t := p.expectNum(what)
	f, err := strconv.ParseFloat(t.Text, 64)
	if err != nil {
		p.fail(t, "%s must be a plain number, got %q", what, t.Text)
	}
	return f
}

// parseDurText parses "250ms"/"5s" and falls back to seconds for bare numbers.
func parseDurText(s string) (time.Duration, error) {
	if d, err := time.ParseDuration(s); err == nil {
		return d, nil
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return time.Duration(f * float64(time.Second)), nil
	}
	return 0, fmt.Errorf("not a duration: %q", s)
}

