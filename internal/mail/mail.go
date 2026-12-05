// Package mail is the gate's mailbox between AI agents: Claude Code on this computer, Claude Code in the gate's
// containers, Codex. Each agent has a mailbox while it is connected (through the gate's MCP service sluss-mail);
// messages are kept in memory only, read once, and go only to agents that are connected now.
//
// Who sent a message is the gate's to say: a container's mailbox is one the gate started (verified); a process on
// this computer only says who it is (not verified), since any program of this user could connect.
package mail

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	MaxText  = 32 << 10         // bytes in one message
	MaxInbox = 100              // unread messages per mailbox
	MaxWait  = 10 * time.Minute // longest an inbox call waits
	recent   = 200              // metadata kept for the dashboard
)

// Peer is a connected agent.
type Peer struct {
	Name     string    `json:"name"`
	Kind     string    `json:"kind"`    // claude, codex, agent (this computer) or claude-box (a container)
	Project  string    `json:"project"` // the project folder's name
	Cwd      string    `json:"cwd,omitempty"`
	Pane     string    `json:"pane,omitempty"`
	Verified bool      `json:"verified"`          // the gate started it; false: a process on this computer says so
	Session  string    `json:"session,omitempty"` // the container session
	Since    time.Time `json:"since"`
	Unread   int       `json:"unread"`
	Waiting  bool      `json:"waiting"` // in an inbox call now
}

// Message is one message, as its recipient gets it.
type Message struct {
	ID       string    `json:"id"`
	From     string    `json:"from"`
	FromKind string    `json:"from_kind"`
	Verified bool      `json:"from_verified"`
	To       string    `json:"to"`
	At       time.Time `json:"at"`
	ReplyTo  string    `json:"reply_to,omitempty"`
	Text     string    `json:"text"`
}

// Meta is what the dashboard shows of a message: never its text.
type Meta struct {
	ID    string    `json:"id"`
	From  string    `json:"from"`
	To    string    `json:"to"`
	At    time.Time `json:"at"`
	Bytes int       `json:"bytes"`
	Read  bool      `json:"read"`
}

var (
	ErrNoPeer = errors.New("no such agent is connected now (peers lists them)")
	ErrSelf   = errors.New("that is your own mailbox")
	ErrEmpty  = errors.New("empty message")
	ErrLong   = fmt.Errorf("message longer than %d bytes: send a path or a summary instead", MaxText)
	ErrFull   = errors.New("the recipient's inbox is full (it has not read its messages)")
	ErrGone   = errors.New("this mailbox is closed")
)

type mailbox struct {
	peer    Peer
	inbox   []Message
	wake    chan struct{}
	waiting int
	closed  bool
}

// Hub holds the mailboxes.
type Hub struct {
	mu     sync.Mutex
	boxes  map[string]*mailbox
	recent []Meta
	seq    int
}

func NewHub() *Hub { return &Hub{boxes: map[string]*mailbox{}} }

// Join opens a mailbox for p, under a name made from its kind and project (claude:sluss, codex:site-2);
// leave closes it, and its unread messages go with it.
func (h *Hub) Join(p Peer) (name string, leave func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	base := slug(p.Kind) + ":" + slug(p.Project)
	name = base
	for i := 2; h.boxes[name] != nil; i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	p.Name, p.Since = name, time.Now()
	b := &mailbox{peer: p, wake: make(chan struct{}, 1)}
	h.boxes[name] = b
	var once sync.Once
	return name, func() {
		once.Do(func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			b.closed = true
			delete(h.boxes, name)
			select {
			case b.wake <- struct{}{}:
			default:
			}
		})
	}
}

// Peers lists the connected agents.
func (h *Hub) Peers() []Peer {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Peer, 0, len(h.boxes))
	for _, b := range h.boxes {
		p := b.peer
		p.Unread, p.Waiting = len(b.inbox), b.waiting > 0
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Peer returns one connected agent.
func (h *Hub) Peer(name string) (Peer, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if b := h.boxes[name]; b != nil {
		return b.peer, true
	}
	return Peer{}, false
}

// Send puts a message in to's inbox and wakes it if it waits.
func (h *Hub) Send(from, to, text, replyTo string) (Message, error) {
	switch {
	case strings.TrimSpace(text) == "":
		return Message{}, ErrEmpty
	case len(text) > MaxText:
		return Message{}, ErrLong
	case !utf8.ValidString(text):
		return Message{}, errors.New("the text is not UTF-8")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	src := h.boxes[from]
	if src == nil {
		return Message{}, ErrGone
	}
	if to == from {
		return Message{}, ErrSelf
	}
	dst := h.boxes[to]
	if dst == nil {
		return Message{}, ErrNoPeer
	}
	if len(dst.inbox) >= MaxInbox {
		return Message{}, ErrFull
	}
	h.seq++
	m := Message{ID: fmt.Sprintf("m%d", h.seq), From: from, FromKind: src.peer.Kind, Verified: src.peer.Verified, To: to,
		At: time.Now().UTC(), ReplyTo: clip(replyTo, 40), Text: text}
	dst.inbox = append(dst.inbox, m)
	h.recent = append(h.recent, Meta{ID: m.ID, From: from, To: to, At: m.At, Bytes: len(text)})
	if len(h.recent) > recent {
		h.recent = h.recent[len(h.recent)-recent:]
	}
	select {
	case dst.wake <- struct{}{}:
	default:
	}
	return m, nil
}

// SlussName is the sender of notes from sluss itself.
const SlussName = "sluss"

// Notice puts a note from sluss itself in the mailbox of a box session (Peer.Session), if it has one open now.
func (h *Hub) Notice(session, text string) error {
	if strings.TrimSpace(text) == "" || len(text) > MaxText || !utf8.ValidString(text) {
		return ErrEmpty
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for name, dst := range h.boxes {
		if dst.peer.Session != session || session == "" {
			continue
		}
		if len(dst.inbox) >= MaxInbox {
			return ErrFull
		}
		h.seq++
		m := Message{ID: fmt.Sprintf("m%d", h.seq), From: SlussName, FromKind: "sluss", Verified: true, To: name,
			At: time.Now().UTC(), Text: text}
		dst.inbox = append(dst.inbox, m)
		h.recent = append(h.recent, Meta{ID: m.ID, From: SlussName, To: name, At: m.At, Bytes: len(text)})
		if len(h.recent) > recent {
			h.recent = h.recent[len(h.recent)-recent:]
		}
		select {
		case dst.wake <- struct{}{}:
		default:
		}
		return nil
	}
	return ErrNoPeer
}

// Inbox takes name's unread messages; with none, it waits up to wait (at most MaxWait) for one.
func (h *Hub) Inbox(ctx context.Context, name string, wait time.Duration) ([]Message, error) {
	wait = min(max(wait, 0), MaxWait)
	var timer <-chan time.Time
	if wait > 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		timer = t.C
	}
	h.mu.Lock()
	b := h.boxes[name]
	if b == nil {
		h.mu.Unlock()
		return nil, ErrGone
	}
	b.waiting++
	defer func() { h.mu.Lock(); b.waiting--; h.mu.Unlock() }()
	for {
		if b.closed {
			h.mu.Unlock()
			return nil, ErrGone
		}
		if len(b.inbox) > 0 || timer == nil {
			out := b.inbox
			b.inbox = nil
			read := map[string]bool{}
			for _, m := range out {
				read[m.ID] = true
			}
			for i := range h.recent {
				if read[h.recent[i].ID] {
					h.recent[i].Read = true
				}
			}
			h.mu.Unlock()
			return out, nil
		}
		h.mu.Unlock()
		select {
		case <-b.wake:
		case <-timer:
			timer = nil // one last look, then return what there is
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		h.mu.Lock()
	}
}

// Take takes name's unread messages without waiting, oldest first, as many as fit in maxBytes of text (always at
// least one); the rest stay unread for the next call.
func (h *Hub) Take(name string, maxBytes int) ([]Message, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b := h.boxes[name]
	if b == nil || b.closed {
		return nil, ErrGone
	}
	n, size := 0, 0
	for n < len(b.inbox) && (n == 0 || size+len(b.inbox[n].Text) <= maxBytes) {
		size += len(b.inbox[n].Text)
		n++
	}
	out := append([]Message(nil), b.inbox[:n]...)
	b.inbox = append([]Message(nil), b.inbox[n:]...)
	read := map[string]bool{}
	for _, m := range out {
		read[m.ID] = true
	}
	for i := range h.recent {
		if read[h.recent[i].ID] {
			h.recent[i].Read = true
		}
	}
	return out, nil
}

// Recent is the metadata of the latest messages, newest first.
func (h *Hub) Recent() []Meta {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Meta, len(h.recent))
	for i, m := range h.recent {
		out[len(out)-1-i] = m
	}
	return out
}

// slug makes a name part: lower case letters, digits, '.', '_' and '-', at most 40.
func slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		case r == ' ':
			b.WriteRune('-')
		}
		if b.Len() >= 40 {
			break
		}
	}
	if b.Len() == 0 {
		return "x"
	}
	return b.String()
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
