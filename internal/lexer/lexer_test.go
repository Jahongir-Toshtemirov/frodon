package lexer

import (
	"strings"
	"testing"

	"github.com/Jahongir-Toshtemirov/frodon/internal/keywords"
)

func lex(t *testing.T, src string) []Tok {
	t.Helper()
	toks, err := New(src, keywords.IsKeyword).Tokens()
	if err != nil {
		t.Fatalf("lex error: %v", err)
	}
	return toks
}

func kinds(toks []Tok) []Kind {
	out := []Kind{}
	for _, t := range toks {
		out = append(out, t.Kind)
	}
	return out
}

func TestLexerVerbsAndStrings(t *testing.T) {
	toks := lex(t, "get \"/x\" # comment\n// also comment\npost '/y'")
	want := []Kind{KW, STR, NL, NL, KW, STR, EOF}
	if len(toks) != len(want) {
		t.Fatalf("got %d tokens, want %d: %v", len(toks), len(want), kinds(toks))
	}
	for i := range want {
		if toks[i].Kind != want[i] {
			t.Errorf("token %d: got kind %d (text %q), want %d", i, toks[i].Kind, toks[i].Text, want[i])
		}
	}
}

func TestLexerStringEscapesAndInterp(t *testing.T) {
	toks := lex(t, `"a\nb\"c\\{{var}}"`)
	if len(toks) != 2 { // string + EOF
		t.Fatalf("got %d tokens, want 2", len(toks))
	}
	if toks[0].Text != "a\nb\"c\\{{var}}" {
		t.Errorf("string contents = %q", toks[0].Text)
	}
}

func TestLexerNumbersAndDurations(t *testing.T) {
	cases := map[string]string{
		"250ms": "250ms", "5s": "5s", "1.5m": "1.5m", "2h": "2h",
		"42": "42", "3.14": "3.14",
	}
	for src, want := range cases {
		toks := lex(t, src)
		if toks[0].Kind != NUM || toks[0].Text != want {
			t.Errorf("lex(%q): got %q kind %d, want NUM %q", src, toks[0].Text, toks[0].Kind, want)
		}
	}
}

func TestLexerRangeAndOperators(t *testing.T) {
	toks := lex(t, "1..10 == != >= <= < > =")
	texts := []string{"1", "..", "10", "==", "!=", ">=", "<=", "<", ">", "="}
	for i, want := range texts {
		if toks[i].Text != want {
			t.Errorf("token %d = %q, want %q", i, toks[i].Text, want)
		}
	}
}

func TestLexerKeywordsVsIdentifiers(t *testing.T) {
	toks := lex(t, "scan status myvar get getter")
	if toks[0].Kind != KW || toks[1].Kind != KW || toks[2].Kind != IDENT || toks[3].Kind != KW || toks[4].Kind != IDENT {
		t.Errorf("kind mismatch: %v", kinds(toks))
	}
}

func TestLexerPositionTracking(t *testing.T) {
	toks := lex(t, "get \"/x\"\nassert status == 200")
	// the KW `assert` is on line 2, column 1
	secondLine := toks[3]
	if secondLine.Text != "assert" || secondLine.Line != 2 || secondLine.Col != 1 {
		t.Errorf("assert token position = %d:%d", secondLine.Line, secondLine.Col)
	}
}

func TestLexerUnterminatedStringEndsAtNewline(t *testing.T) {
	toks := lex(t, "\"abc\ndef")
	if toks[0].Kind != STR || toks[0].Text != "abc" {
		t.Errorf("unterminated string = %q", toks[0].Text)
	}
}

func TestLexerEmptyAndOnlyComments(t *testing.T) {
	for _, src := range []string{"", "# nothing", "// nothing", "   \n\n  "} {
		toks := lex(t, src)
		last := toks[len(toks)-1]
		if last.Kind != EOF {
			t.Errorf("lex(%q): last token is not EOF", src)
		}
	}
}

var _ = strings.TrimSpace
