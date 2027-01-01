// Package lexer tokenizes Frodon (.frd) source code.
package lexer

import (
	"fmt"
	"strings"
)

// Kind is the type of a token.
type Kind int

const (
	EOF Kind = iota
	NL       // newline (statements are newline friendly)
	IDENT    // identifier / variable name
	KW       // registered keyword
	STR      // string literal, contents unescaped but {{interp}} kept raw
	NUM      // numeric literal, optionally with a duration unit (250ms, 5s)
	SYM      // punctuation / operator
)

// Tok is a single token.
type Tok struct {
	Kind Kind
	Text string
	Line int
	Col  int
}

// String renders the token for error messages.
func (t Tok) String() string {
	switch t.Kind {
	case EOF:
		return "<end of file>"
	case NL:
		return "<newline>"
	default:
		return t.Text
	}
}

// Lexer scans Frodon source into tokens.
type Lexer struct {
	src      string
	pos      int
	line     int
	col      int
	isKwFunc func(string) bool
}

// New builds a lexer; isKeyword decides which words are reserved.
func New(src string, isKeyword func(string) bool) *Lexer {
	return &Lexer{src: src, line: 1, col: 1, isKwFunc: isKeyword}
}

// Tokens scans the whole source, returning tokens ending with EOF.
func (l *Lexer) Tokens() ([]Tok, error) {
	var out []Tok
	for {
		t, err := l.next()
		if err != nil {
			return nil, err
		}
		out = append(out, t)
		if t.Kind == EOF {
			return out, nil
		}
	}
}

func (l *Lexer) skipSpacesAndComments() error {
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			l.pos++
			l.col++
		case c == '\n':
			return nil // caller handles
		case c == '#':
			l.skipLine()
		case c == '/' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '/':
			l.skipLine()
		default:
			return nil
		}
	}
	return nil
}

func (l *Lexer) skipLine() {
	for l.pos < len(l.src) && l.src[l.pos] != '\n' {
		l.pos++
		l.col++
	}
}

func (l *Lexer) next() (Tok, error) {
	// consume whitespace/comments, emitting newlines as tokens
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if c == ' ' || c == '\t' || c == '\r' {
			l.pos++
			l.col++
			continue
		}
		if c == '\n' {
			t := Tok{Kind: NL, Text: "\n", Line: l.line, Col: l.col}
			l.pos++
			l.line++
			l.col = 1
			return t, nil
		}
		if c == '#' || (c == '/' && l.pos+1 < len(l.src) && l.src[l.pos+1] == '/') {
			l.skipLine()
			continue
		}
		break
	}

	line, col := l.line, l.col
	if l.pos >= len(l.src) {
		return Tok{Kind: EOF, Line: line, Col: col}, nil
	}

	c := l.src[l.pos]
	switch {
	case c == '"' || c == '\'':
		return l.lexString(line, col), nil
	case isIdentStart(c):
		start := l.pos
		for l.pos < len(l.src) && isIdentPart(l.src[l.pos]) {
			l.pos++
			l.col++
		}
		word := l.src[start:l.pos]
		kind := IDENT
		if l.isKwFunc != nil && l.isKwFunc(word) {
			kind = KW
		}
		return Tok{Kind: kind, Text: word, Line: line, Col: col}, nil
	case c >= '0' && c <= '9':
		return l.lexNumber(line, col), nil
	default:
		return l.lexSym(line, col), nil
	}
}

func (l *Lexer) lexString(line, col int) Tok {
	quote := l.src[l.pos]
	l.pos++
	l.col++
	var b strings.Builder
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if c == '\\' && l.pos+1 < len(l.src) {
			n := l.src[l.pos+1]
			switch n {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '"', '\'', '\\':
				b.WriteByte(n)
			default:
				b.WriteByte('\\')
				b.WriteByte(n)
			}
			l.pos += 2
			l.col += 2
			continue
		}
		if c == quote {
			l.pos++
			l.col++
			break
		}
		if c == '\n' {
			break // unterminated string ends at newline (permissive)
		}
		b.WriteByte(c)
		l.pos++
		l.col++
	}
	return Tok{Kind: STR, Text: b.String(), Line: line, Col: col}
}

func (l *Lexer) lexNumber(line, col int) Tok {
	start := l.pos
	dotSeen := false
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		if c >= '0' && c <= '9' {
			l.pos++
			l.col++
			continue
		}
		if c == '.' && !dotSeen {
			// "1..10" — do not eat the range dots
			if l.pos+1 < len(l.src) && l.src[l.pos+1] == '.' {
				break
			}
			dotSeen = true
			l.pos++
			l.col++
			continue
		}
		break
	}
	// optional duration unit attached directly: 250ms, 5s, 2m, 1h
	for _, u := range []string{"ms", "s", "m", "h"} {
		if strings.HasPrefix(l.src[l.pos:], u) {
			after := l.pos + len(u)
			if after >= len(l.src) || !isIdentPart(l.src[after]) {
				l.pos += len(u)
				l.col += len(u)
				break
			}
		}
	}
	return Tok{Kind: NUM, Text: l.src[start:l.pos], Line: line, Col: col}
}

func (l *Lexer) lexSym(line, col int) Tok {
	if l.pos+1 < len(l.src) {
		two := l.src[l.pos : l.pos+2]
		switch two {
		case "==", "!=", ">=", "<=", "..":
			l.pos += 2
			l.col += 2
			return Tok{Kind: SYM, Text: two, Line: line, Col: col}
		}
	}
	c := l.src[l.pos]
	l.pos++
	l.col++
	return Tok{Kind: SYM, Text: string(c), Line: line, Col: col}
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentPart(c byte) bool { return isIdentStart(c) || (c >= '0' && c <= '9') }

// Position formats a token position for error messages.
func Position(file string, t Tok) string {
	return fmt.Sprintf("%s:%d:%d", file, t.Line, t.Col)
}
