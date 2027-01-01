// Package parser turns Frodon tokens into an AST.
package parser

import (
	"fmt"
	"strings"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
	"github.com/Jahongir-Toshtemirov/frodon/internal/keywords"
	"github.com/Jahongir-Toshtemirov/frodon/internal/lexer"
)

type parseErr struct{ msg string }

// Parser is a recursive-descent parser for .frd scripts.
type Parser struct {
	toks []lexer.Tok
	i    int
	file string
}

// Parse parses a complete script. Parse errors carry file:line:col context.
func Parse(file, src string) (prog *ast.Program, err error) {
	lx := lexer.New(src, keywords.IsKeyword)
	toks, err := lx.Tokens()
	if err != nil {
		return nil, err
	}
	p := &Parser{toks: toks, file: file}
	defer func() {
		if r := recover(); r != nil {
			if pe, ok := r.(parseErr); ok {
				prog, err = nil, fmt.Errorf("%s", pe.msg)
				return
			}
			panic(r)
		}
	}()
	return p.parseProgram()
}

func (p *Parser) fail(t lexer.Tok, format string, a ...any) {
	panic(parseErr{fmt.Sprintf("%s:%d:%d: %s", p.file, t.Line, t.Col, fmt.Sprintf(format, a...))})
}

func (p *Parser) cur() lexer.Tok { return p.toks[p.i] }
func (p *Parser) peek() lexer.Tok {
	if p.i+1 < len(p.toks) {
		return p.toks[p.i+1]
	}
	return p.toks[p.i]
}
func (p *Parser) next() lexer.Tok {
	t := p.toks[p.i]
	if p.i < len(p.toks)-1 {
		p.i++
	}
	return t
}
func (p *Parser) atEnd() bool { return p.cur().Kind == lexer.EOF }
func (p *Parser) skipNL() {
	for p.cur().Kind == lexer.NL {
		p.next()
	}
}
func (p *Parser) isSym(s string) bool {
	t := p.cur()
	return t.Kind == lexer.SYM && t.Text == s
}
func (p *Parser) isKw(s string) bool {
	t := p.cur()
	return t.Kind == lexer.KW && t.Text == s
}
func (p *Parser) expectSym(s string) lexer.Tok {
	if p.isSym(s) {
		return p.next()
	}
	p.fail(p.cur(), "expected %q, got %q", s, p.cur().String())
	return p.cur()
}
func (p *Parser) expectStr(what string) lexer.Tok {
	if p.cur().Kind == lexer.STR {
		return p.next()
	}
	p.fail(p.cur(), "expected %s (a string), got %q", what, p.cur().String())
	return p.cur()
}
func (p *Parser) expectNum(what string) lexer.Tok {
	if p.cur().Kind == lexer.NUM {
		return p.next()
	}
	p.fail(p.cur(), "expected %s (a number), got %q", what, p.cur().String())
	return p.cur()
}
func (p *Parser) expectKw(s string) lexer.Tok {
	if p.isKw(s) {
		return p.next()
	}
	p.fail(p.cur(), "expected keyword %q, got %q", s, p.cur().String())
	return p.cur()
}
// nameTok accepts identifiers and keywords as names.
func (p *Parser) nameTok(what string) lexer.Tok {
	t := p.cur()
	if t.Kind == lexer.IDENT || t.Kind == lexer.KW {
		return p.next()
	}
	p.fail(t, "expected %s, got %q", what, t.String())
	return t
}
func (p *Parser) posOf(t lexer.Tok) ast.Pos { return ast.Pos{Line: t.Line, Col: t.Col} }

func (p *Parser) parseProgram() (*ast.Program, error) {
	var stmts []ast.Stmt
	for {
		p.skipNL()
		if p.atEnd() {
			break
		}
		stmts = append(stmts, p.parseStmt())
	}
	return &ast.Program{Stmts: stmts}, nil
}

func (p *Parser) parseBlock() []ast.Stmt {
	p.skipNL()
	p.expectSym("{")
	var out []ast.Stmt
	for {
		p.skipNL()
		if p.isSym("}") {
			p.next()
			return out
		}
		if p.atEnd() {
			p.fail(p.cur(), "unterminated block: missing }")
		}
		out = append(out, p.parseStmt())
	}
}

func (p *Parser) parseSet(local bool) ast.Stmt {
	t := p.cur()
	name := p.nameTok("variable name after set/let")
	p.expectSym("=")
	x := p.parseExpr()
	return &ast.SetStmt{Pos: p.posOf(t), Name: name.Text, Local: local, X: x}
}

func (p *Parser) parseWordlist() ast.Stmt {
	t := p.cur()
	name := p.nameTok("wordlist name")
	if p.isKw("from") {
		p.next()
		ft := p.cur()
		if ft.Kind != lexer.IDENT || ft.Text != "file" {
			p.fail(ft, "expected `file` after `from` in wordlist declaration")
		}
		p.next()
		path := p.expectStr("wordlist file path")
		return &ast.WordlistStmt{Pos: p.posOf(t), Name: name.Text, File: path.Text}
	}
	p.expectSym("=")
	x := p.parseExpr()
	return &ast.WordlistStmt{Pos: p.posOf(t), Name: name.Text, X: x}
}

func (p *Parser) parseScan() ast.Stmt {
	t := p.cur()
	name := p.expectStr("scan name")
	body := p.parseBlock()
	return &ast.ScanStmt{Pos: p.posOf(t), Name: name.Text, Body: body}
}

// finishRequest completes a request statement with its optional body.
func (p *Parser) finishRequest(pos ast.Pos, method, path string) ast.Stmt {
	kind, body := p.parseBodyOpt()
	return &ast.RequestStmt{Pos: pos, Method: method, Path: path, Kind: kind, Body: body}
}

func (p *Parser) parseRequest(method string) ast.Stmt {
	t := p.cur()
	// allow `get url "https://..."` / `get path "/x"` sugar
	if p.cur().Kind == lexer.KW && (p.cur().Text == "url" || p.cur().Text == "path") {
		p.next()
	}
	s := p.expectStr("request path")
	return p.finishRequest(p.posOf(t), method, s.Text)
}

func (p *Parser) parseCustomRequest() ast.Stmt {
	t := p.cur()
	m := p.expectStr("METHOD for request")
	path := p.expectStr("request path")
	return p.finishRequest(p.posOf(t), strings.ToUpper(m.Text), path.Text)
}

// parseBodyOpt parses the optional json/form/body/payload part of a request.
func (p *Parser) parseBodyOpt() (kind string, body ast.Expr) {
	switch {
	case p.isKw("json"):
		p.next()
		return "json", p.parseObjLit()
	case p.isKw("form"):
		p.next()
		return "form", p.parseObjLit()
	case p.isKw("body"), p.isKw("payload"):
		p.next()
		s := p.expectStr("raw body string")
		return "body", &ast.Str{Pos: p.posOf(s), Raw: s.Text}
	}
	return "", nil
}
