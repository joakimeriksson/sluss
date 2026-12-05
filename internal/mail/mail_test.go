package mail

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSendAndRead(t *testing.T) {
	h := NewHub()
	a, leaveA := h.Join(Peer{Kind: "claude", Project: "My Project"})
	b, _ := h.Join(Peer{Kind: "claude-box", Project: "cooja-ng", Verified: true})
	a2, _ := h.Join(Peer{Kind: "claude", Project: "my project"})
	if a != "claude:my-project" || b != "claude-box:cooja-ng" || a2 != "claude:my-project-2" {
		t.Fatalf("names: %s %s %s", a, b, a2)
	}
	m, err := h.Send(b, a, "kan du köra testerna?", "")
	if err != nil || m.From != b || !m.Verified || m.FromKind != "claude-box" {
		t.Fatalf("send: %+v %v", m, err)
	}
	got, _ := h.Inbox(context.Background(), a, 0)
	if len(got) != 1 || got[0].Text != "kan du köra testerna?" {
		t.Fatalf("inbox: %+v", got)
	}
	if again, _ := h.Inbox(context.Background(), a, 0); len(again) != 0 {
		t.Fatal("read once")
	}
	if r := h.Recent(); len(r) != 1 || !r[0].Read || r[0].Bytes != len("kan du köra testerna?") {
		t.Fatalf("recent: %+v", r)
	}
	for _, c := range []struct {
		from, to, text string
		want           error
	}{
		{a, a, "hi", ErrSelf},
		{a, "codex:nobody", "hi", ErrNoPeer},
		{a, b, "  ", ErrEmpty},
		{a, b, strings.Repeat("x", MaxText+1), ErrLong},
		{"claude:gone", b, "hi", ErrGone},
	} {
		if _, err := h.Send(c.from, c.to, c.text, ""); !errors.Is(err, c.want) {
			t.Errorf("%s→%s: %v, want %v", c.from, c.to, err, c.want)
		}
	}
	for i := 0; i < MaxInbox; i++ {
		_, _ = h.Send(a, b, "x", "")
	}
	if _, err := h.Send(a, b, "x", ""); !errors.Is(err, ErrFull) {
		t.Fatalf("full inbox: %v", err)
	}
	leaveA()
	if _, err := h.Send(b, a, "hi", ""); !errors.Is(err, ErrNoPeer) {
		t.Fatal("a closed mailbox gets nothing")
	}
}

func TestInboxWaits(t *testing.T) {
	h := NewHub()
	a, _ := h.Join(Peer{Kind: "codex", Project: "p"})
	b, leaveB := h.Join(Peer{Kind: "claude", Project: "q"})
	go func() { time.Sleep(30 * time.Millisecond); _, _ = h.Send(b, a, "svar", "m1") }()
	start := time.Now()
	got, err := h.Inbox(context.Background(), a, 5*time.Second)
	if err != nil || len(got) != 1 || got[0].ReplyTo != "m1" || time.Since(start) > 2*time.Second {
		t.Fatalf("wait for a reply: %+v %v", got, err)
	}
	if got, _ := h.Inbox(context.Background(), a, 40*time.Millisecond); len(got) != 0 {
		t.Fatal("nothing came")
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	if _, err := h.Inbox(ctx, a, time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
	done := make(chan error)
	go func() { _, err := h.Inbox(context.Background(), b, time.Minute); done <- err }()
	time.Sleep(20 * time.Millisecond)
	if p := h.Peers(); p[0].Name != b || !p[0].Waiting || p[1].Waiting {
		t.Fatalf("waiting: %+v", p)
	}
	leaveB()
	if err := <-done; !errors.Is(err, ErrGone) {
		t.Fatalf("leaving ends a wait: %v", err)
	}
}
