package keywords

import "testing"

// TestExactly100 verifies the language contract: v0.1 has exactly 100
// unique keywords.
func TestExactly100(t *testing.T) {
	if got := Count(); got != 100 {
		t.Fatalf("keyword count = %d, want exactly 100", got)
	}
	seen := map[string]bool{}
	for _, k := range All {
		if seen[k.Name] {
			t.Errorf("duplicate keyword %q", k.Name)
		}
		seen[k.Name] = true
		if k.Cat == "" || k.Brief == "" {
			t.Errorf("keyword %q missing category or brief", k.Name)
		}
	}
	for _, w := range []string{"get", "scan", "assert", "fuzz", "status", "true", "code"} {
		if !IsKeyword(w) {
			t.Errorf("IsKeyword(%q) = false, want true", w)
		}
	}
	for _, w := range []string{"statusbar", "apple", "", "GET"} {
		if IsKeyword(w) {
			t.Errorf("IsKeyword(%q) = true, want false", w)
		}
	}
}
