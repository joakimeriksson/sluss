// Package gate is the core's extension interface. The core is a sandbox for AI coding agents: what files and
// network they reach, questions to the person, the sessions and their messages, all in an audit log. An extension
// adds its own checks on top (for example an organisation's information classes, or a check for personal data in
// messages); the core never imports an extension.
//
// Extensions are compiled in, not loaded at run time: a build lists the ones it has. Their checks can only add
// refusals: an extension cannot let through what the core refuses, a check that fails or panics is a refusal, and
// every refusal is in the audit log with the extension's name.
package gate

import (
	"encoding/json"
	"fmt"

	"github.com/joakimeriksson/sluss/internal/mail"
)

// Host is what the core gives an extension.
type Host interface {
	// Audit writes an entry to the gate's hash-chained audit log; an error means the action must not happen.
	Audit(entry map[string]any) error
	// DataDir is the gate's data folder (no agent can read or write it).
	DataDir() string
}

// Extension is a part built into the gate.
type Extension interface {
	Name() string // short, lower case: used in rules ("ext.<name>") and in gate.json
	// Init is called once before the gate serves; an error stops the gate from starting (fail closed).
	Init(h Host, cfg json.RawMessage) error
	Close() error
}

// BoxStart is a container session about to start (`sluss claude`).
type BoxStart struct {
	Agent   string // the agent's id in gate.json
	Project string // the folder mounted at /work, resolved
	Pane    string // herdr pane, if any
	// With are the other folders in the box (/projects/<name>), resolved, with ":ro" for a read-only one.
	With []string
}

// BoxChecker may refuse to start a container session.
type BoxChecker interface {
	CheckBox(b BoxStart) error
}

// Peer is an agent connected to sluss-mail.
type Peer = mail.Peer

// MailChecker may refuse a message between agents.
type MailChecker interface {
	CheckMail(from, to Peer, text string) error
}

// HookEvent is a Claude Code tool call on this computer, as its hook reported it, after the core's own rules let
// it pass.
type HookEvent struct {
	Session string         // Claude Code's session id
	Tool    string         // Read, Bash, mcp__server__tool, …
	Cwd     string         // the session's folder
	Pane    string         // herdr pane, if any
	Target  string         // the path the call reads or writes, resolved, if any
	Input   map[string]any // the tool's input as the hook sent it: paths, a URL, a command; never file contents
}

// HookChecker may refuse a Claude Code tool call.
type HookChecker interface {
	CheckHook(ev HookEvent) error
}

// PathDenier names folders no agent may read or write (e.g. the extension's policy).
type PathDenier interface {
	DeniedPaths() []string
}

// Call runs one extension's check: a panic is a refusal, never a pass.
func Call(name string, check func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("extension %s failed: %v", name, r)
		}
	}()
	return check()
}
