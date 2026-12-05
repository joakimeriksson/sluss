package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestChain(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := l.Write(Entry{"event": "x", "n": i}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	l, _ = Open(p) // continues the chain after a restart
	_ = l.Write(Entry{"event": "y"})
	l.Close()
	if n, err := Verify(p); err != nil || n != 4 {
		t.Fatalf("verify: %d %v", n, err)
	}
	raw, _ := os.ReadFile(p)
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	tampered := strings.Join(append(lines[:1], lines[2:]...), "\n") + "\n" // drop a line
	_ = os.WriteFile(p, []byte(tampered), 0o600)
	if _, err := Verify(p); err == nil {
		t.Fatal("a removed line must break the chain")
	}
}
