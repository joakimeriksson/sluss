package agents

import (
	"net"
	"testing"
)

func TestConnSetCutsEveryOpenConnection(t *testing.T) {
	var s ConnSet
	a1, b1 := net.Pipe()
	a2, b2 := net.Pipe()
	defer b1.Close()
	defer b2.Close()
	c1, c2 := s.add(a1), s.add(a2)
	_ = c1.Close() // closed by the agent: no longer counted
	if n := s.CloseAll(); n != 1 {
		t.Fatalf("CloseAll cut %d, want 1", n)
	}
	if _, err := c2.Write([]byte("x")); err == nil {
		t.Fatal("a cut connection still writes")
	}
	if n := s.CloseAll(); n != 0 {
		t.Fatalf("second CloseAll cut %d", n)
	}
}
