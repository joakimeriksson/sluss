package server

import (
	"fmt"

	"github.com/joakimeriksson/sluss/gate"
	"github.com/joakimeriksson/sluss/internal/audit"
)

// Use builds extensions into the gate (before it serves). Each is initialised once; an error stops the gate.
func (s *Server) Use(exts ...gate.Extension) error {
	for _, e := range exts {
		if err := gate.Call(e.Name(), func() error { return e.Init(s, nil) }); err != nil {
			return fmt.Errorf("extension %s: %w", e.Name(), err)
		}
		s.exts = append(s.exts, e)
	}
	return nil
}

// Audit is gate.Host's audit log.
func (s *Server) Audit(e map[string]any) error { return s.log.Write(audit.Entry(e)) }

// DataDir is gate.Host's data folder.
func (s *Server) DataDir() string { return s.cfg.DataDir }

// extCheck asks every extension that has the check; the first refusal wins (with the extension's name). A panic is
// a refusal.
func (s *Server) extCheck(check func(e gate.Extension) error) (string, error) {
	for _, e := range s.exts {
		if err := gate.Call(e.Name(), func() error { return check(e) }); err != nil {
			return e.Name(), err
		}
	}
	return "", nil
}

// extDenied is every folder the extensions deny to agents.
func (s *Server) extDenied() []string {
	var out []string
	for _, e := range s.exts {
		if d, ok := e.(gate.PathDenier); ok {
			_ = gate.Call(e.Name(), func() error { out = append(out, d.DeniedPaths()...); return nil })
		}
	}
	return out
}
