package agents

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/joakimeriksson/sluss/internal/egress"
)

func TestRouterSendsEachTargetWhereItBelongs(t *testing.T) {
	fw, err := egress.New([]string{"allowed.example:443"})
	if err != nil {
		t.Fatal(err)
	}
	fw.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	dialed := 0
	fw.Dial = func(ctx context.Context, addr string) (net.Conn, error) {
		dialed++
		a, b := net.Pipe()
		go func() { _, _ = io.Copy(b, b) }()
		return a, nil
	}
	served := make(chan string, 1)
	intercepted := make(chan string, 1)
	r := Router{Firewall: fw,
		Services: map[string]func(net.Conn){ServiceTarget("anthropic"): func(c net.Conn) {
			b := make([]byte, 5)
			_, _ = io.ReadFull(c, b)
			served <- string(b)
			c.Close()
		}},
		Intercept: func(host string, port int) func(net.Conn, func(context.Context, string) (net.Conn, error)) {
			if host != "allowed.example" {
				return nil
			}
			return func(box net.Conn, dial func(context.Context, string) (net.Conn, error)) {
				up, err := dial(context.Background(), "allowed.example:443")
				if err != nil {
					intercepted <- "dial: " + err.Error()
					return
				}
				up.Close()
				intercepted <- "ok"
				box.Close()
			}
		}}
	if _, err := r.Route(MCPTarget); err == nil || !strings.Contains(err.Error(), "no MCP") {
		t.Fatalf("mcp without a service: %v", err)
	}
	c, err := r.Route(ServiceTarget("anthropic"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("hello"))
	if got := <-served; got != "hello" {
		t.Fatalf("service got %q", got)
	}
	if _, err := r.Route("other.example:443"); err == nil {
		t.Fatal("an unlisted host is refused by the firewall")
	}
	c, err = r.Route("allowed.example:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := <-intercepted; got != "ok" {
		t.Fatal(got)
	}
	if dialed != 1 {
		t.Fatalf("the interceptor reuses the firewall's first connection: %d dials", dialed)
	}
}
