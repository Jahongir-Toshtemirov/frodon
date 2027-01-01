package parser

// expr.go — the expression grammar.

import (
	"strconv"
	"time"

	"github.com/Jahongir-Toshtemirov/frodon/internal/ast"
	"github.com/Jahongir-Toshtemirov/frodon/internal/lexer"
)

func (p *Parser) parseExpr() ast.Expr { return p.parseOr() }

func (p *Parser) parseOr() ast.Expr {
	l := p.parseAnd()
	for p.isKw("or") {
		pos := p.posOf(p.next())
		r := p.parseAnd()
		l = &ast.Binary{Pos: pos, Op: "or", L: l, R: r}
	}
	return l
}

func (p *Parser) parseAnd() ast.Expr {
	l := p.parseCmp()
	for p.isKw("and") {
		pos := p.posOf(p.next())
		r := p.parseCmp()
		l = &ast.Binary{Pos: pos, Op: "and", L: l, R: r}
	}
	return l
}

func (p *Parser) parseCmp() ast.Expr {
	l := p.parseUnary()
	nt := p.cur()
	// negated operator: `body not contains "x"`
	neg := false
	if nt.Kind == lexer.KW && nt.Text == "not" {
		p.next()
		nt = p.cur()
		neg = true
	}
	op := ""
	if nt.Kind == lexer.SYM {
		switch nt.Text {
		case "==", "!=", ">", "<", ">=", "<=":
			op = nt.Text
		}
	} else if nt.Kind == lexer.KW {
		switch nt.Text {
		case "contains":
			op = "contains"
		case "matches":
			op = "matches"
		case "in":
			op = "in"
		case "between":
			op = "between"
		case "equals":
			op = "=="
		case "greater":
			op = ">"
		case "less":
			op = "<"
		}
	}
	if op == "" {
		if neg {
			p.fail(nt, "expected an operator after `not`")
		}
		return l
	}
	p.next()
	if op == "between" {
		lo := p.parseUnary()
		p.expectKw("and")
		hi := p.parseUnary()
		r := &ast.ListLit{Pos: p.posOf(nt), Elems: []ast.Expr{lo, hi}}
		return &ast.Binary{Pos: p.posOf(nt), Op: "between", L: l, R: r}
	}
	r := p.parseUnary()
	if neg {
		if op == "==" {
			op = "!="
		} else {
			op = "not-" + op
		}
	}
	return &ast.Binary{Pos: p.posOf(nt), Op: op, L: l, R: r}
}

func (p *Parser) parseUnary() ast.Expr {
	if p.isKw("not") {
		pos := p.posOf(p.next())
		x := p.parseUnary()
		return &ast.Unary{Pos: pos, Op: "not", X: x}
	}
	return p.parsePostfix()
}

func (p *Parser) parsePostfix() ast.Expr {
	x := p.parsePrimary()
	// range literal: a..b
	if p.isSym("..") {
		pos := p.posOf(p.next())
		to := p.parsePrimary()
		x = &ast.RangeExpr{Pos: pos, From: x, To: to}
	}
	for p.cur().Kind == lexer.KW {
		var op string
		switch p.cur().Text {
		case "exists":
			op = "exists"
		case "missing":
			op = "missing"
		case "empty":
			op = "empty"
		case "truthy":
			op = "truthy"
		case "falsy":
			op = "falsy"
		case "length":
			op = "length"
		}
		if op == "" {
			return x
		}
		pos := p.posOf(p.next())
		x = &ast.Postfix{Pos: pos, Op: op, X: x}
	}
	return x
}

func (p *Parser) parsePrimary() ast.Expr {
	// negative numbers: -1, -2.5
	if p.isSym("-") {
		neg := p.next()
		nt := p.cur()
		if nt.Kind == lexer.NUM {
			p.next()
			lit := numLit(nt)
			lit.Num = -lit.Num
			lit.Pos = p.posOf(neg)
			return lit
		}
		p.fail(neg, "expected a number after '-'")
	}
	t := p.cur()
	switch t.Kind {
	case lexer.STR:
		p.next()
		return &ast.Str{Pos: p.posOf(t), Raw: t.Text}
	case lexer.NUM:
		p.next()
		return numLit(t)
	case lexer.SYM:
		switch t.Text {
		case "(":
			p.next()
			x := p.parseExpr()
			p.expectSym(")")
			return x
		case "[":
			return p.parseListLit()
		case "{":
			return p.parseObjLit()
		}
	case lexer.IDENT:
		p.next()
		if p.isSym("(") {
			args := p.parseCallArgs()
			return &ast.Call{Pos: p.posOf(t), Fn: t.Text, Args: args}
		}
		return &ast.Ident{Pos: p.posOf(t), Name: t.Text}
	case lexer.KW:
		switch t.Text {
		case "true":
			p.next()
			return &ast.Lit{Pos: p.posOf(t), Bool: true, IsBool: true, Text: "true"}
		case "false":
			p.next()
			return &ast.Lit{Pos: p.posOf(t), Bool: false, IsBool: true, Text: "false"}
		case "env", "shuffle", "sample", "unique", "generate", "range", "length", "json", "header":
			p.next()
			var args []ast.Expr
			if p.isSym("(") {
				args = p.parseCallArgs()
			} else if p.cur().Kind == lexer.STR {
				s := p.next()
				args = []ast.Expr{&ast.Str{Pos: p.posOf(s), Raw: s.Text}}
			}
			return &ast.Call{Pos: p.posOf(t), Fn: t.Text, Args: args}
		}
		// any other keyword used as a value (status, body, url, code, ...)
		p.next()
		return &ast.Ident{Pos: p.posOf(t), Name: t.Text}
	}
	p.fail(t, "unexpected token %q in an expression", t.String())
	return nil
}

func (p *Parser) parseCallArgs() []ast.Expr {
	p.expectSym("(")
	var args []ast.Expr
	for {
		p.skipNL()
		if p.isSym(")") {
			p.next()
			return args
		}
		args = append(args, p.parseExpr())
		p.skipNL()
		if p.isSym(",") {
			p.next()
			continue
		}
		p.expectSym(")")
		return args
	}
}

func (p *Parser) parseListLit() ast.Expr {
	t := p.expectSym("[")
	var elems []ast.Expr
	for {
		p.skipNL()
		if p.isSym("]") {
			p.next()
			break
		}
		elems = append(elems, p.parseExpr())
		p.skipNL()
		if p.isSym(",") {
			p.next()
			continue
		}
		p.expectSym("]")
		break
	}
	return &ast.ListLit{Pos: p.posOf(t), Elems: elems}
}

func (p *Parser) parseObjLit() ast.Expr {
	t := p.expectSym("{")
	obj := &ast.ObjLit{Pos: p.posOf(t)}
	for {
		p.skipNL()
		if p.isSym("}") {
			p.next()
			break
		}
		kt := p.next()
		if kt.Kind != lexer.IDENT && kt.Kind != lexer.KW && kt.Kind != lexer.STR {
			p.fail(kt, "expected an object key, got %q", kt.String())
		}
		key := kt.Text
		if kt.Kind == lexer.STR {
			key = kt.Text
		}
		p.expectSym(":")
		v := p.parseExpr()
		obj.Keys = append(obj.Keys, key)
		obj.Vals = append(obj.Vals, v)
		p.skipNL()
		if p.isSym(",") {
			p.next()
			continue
		}
		p.expectSym("}")
		break
	}
	return obj
}

// numLit converts a number token (optionally with duration unit) to a literal.
func numLit(t lexer.Tok) *ast.Lit {
	base := ast.Pos{Line: t.Line, Col: t.Col}
	hasUnit := false
	for i := 0; i < len(t.Text); i++ {
		c := t.Text[i]
		if !(c >= '0' && c <= '9') && c != '.' {
			hasUnit = true
			break
		}
	}
	if hasUnit {
		d, _ := time.ParseDuration(t.Text)
		return &ast.Lit{Pos: base, Dur: d, IsDur: true, Text: t.Text}
	}
	f, _ := strconv.ParseFloat(t.Text, 64)
	return &ast.Lit{Pos: base, Num: f, Text: t.Text}
}

