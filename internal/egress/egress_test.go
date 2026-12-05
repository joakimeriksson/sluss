package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// fw builds a firewall whose DNS and dialling are fakes: it records where it dialled.
func fw(t *testing.T, allow []string, dns map[string]string) (*Firewall, *[]string, *[]Event) {
	t.Helper()
	f, err := New(allow)
	if err != nil {
		t.Fatal(err)
	}
	var dialled []string
	var events []Event
	f.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		a, ok := dns[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
	f.Dial = func(_ context.Context, addr string) (net.Conn, error) {
		dialled = append(dialled, addr)
		c, _ := net.Pipe()
		return c, nil
	}
	f.OnEvent = func(e Event) { events = append(events, e) }
	f.Own = func(a netip.Addr) bool { return a == netip.MustParseAddr("192.168.1.20") } // "this computer"
	f.Granted = NewGrants()
	return f, &dialled, &events
}

func TestParseGrant(t *testing.T) {
	for in, want := range map[string]string{
		"example.org":        "example.org:443",
		"Example.ORG:8443":   "example.org:8443",
		"10.0.0.5":           "10.0.0.5:443",
		"192.168.1.7:1883":   "192.168.1.7:1883",
		"100.101.102.103:22": "100.101.102.103:22", // Tailscale / CGNAT: grantable
		"[fd00::5]:22":       "[fd00::5]:22",
		" 10.0.0.5:22 ":      "10.0.0.5:22",
	} {
		got, err := ParseGrant(in)
		if err != nil || got != want {
			t.Errorf("ParseGrant(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"127.0.0.1", "127.0.0.1:11434", "[::1]:22", "169.254.169.254:80", "0.0.0.0:22",
		"224.0.0.1:5353", "255.255.255.255:9", "fe80::1", "localhost", "example.org:0", "example.org:99999",
		"exa mple.org", ""} {
		if got, err := ParseGrant(in); err == nil {
			t.Errorf("ParseGrant(%q) = %q, want a refusal", in, got)
		}
	}
}

func TestIPOnlyWhenGranted(t *testing.T) {
	f, dialled, _ := fw(t, []string{"api.anthropic.com"}, nil)
	if _, err := f.Connect("10.0.0.5:22"); err == nil || !strings.Contains(err.Error(), "only when granted") {
		t.Fatalf("an IP address without a grant: %v", err)
	}
	if _, err := f.Granted.Add("10.0.0.5:22"); err != nil {
		t.Fatal(err)
	}
	c, err := f.Connect("10.0.0.5:22")
	if err != nil {
		t.Fatalf("granted: %v", err)
	}
	c.Close()
	if _, err := f.Connect("10.0.0.5:23"); err == nil {
		t.Fatal("a grant is for its port only")
	}
	f.Granted.Remove("10.0.0.5:22")
	if _, err := f.Connect("10.0.0.5:22"); err == nil {
		t.Fatal("a grant taken back must refuse new connections")
	}
	if len(*dialled) != 1 || (*dialled)[0] != "10.0.0.5:22" {
		t.Fatalf("dialled %v", *dialled)
	}
}

func TestNeverThisComputer(t *testing.T) {
	f, dialled, _ := fw(t, nil, nil)
	_, _ = f.Granted.Add("192.168.1.20:8080") // this computer's address: grantable, never reachable
	// a grant that slipped past ParseGrant
	f.Granted.m[netip.MustParseAddrPort("127.0.0.1:11434").String()] = true
	for _, target := range []string{"192.168.1.20:8080", "127.0.0.1:11434", "[::ffff:127.0.0.1]:11434"} {
		if _, err := f.Connect(target); err == nil {
			t.Errorf("%s: must be refused", target)
		}
	}
	if len(*dialled) != 0 {
		t.Fatalf("dialled %v", *dialled)
	}
}

func TestGrantedNameStillPublicOnly(t *testing.T) {
	f, dialled, events := fw(t, nil, map[string]string{"pub.example.org": "93.184.215.14", "lab.example.org": "10.1.2.3"})
	if _, err := f.Connect("pub.example.org:443"); err == nil {
		t.Fatal("a name that is neither listed nor granted")
	}
	_, _ = f.Granted.Add("pub.example.org")
	_, _ = f.Granted.Add("lab.example.org")
	c, err := f.Connect("pub.example.org:443")
	if err != nil {
		t.Fatalf("granted name: %v", err)
	}
	c.Close()
	if _, err := f.Connect("lab.example.org:443"); err == nil || !strings.Contains(err.Error(), "non-public") {
		t.Fatalf("a granted name that resolves to the local network must still be refused (grant its address): %v", err)
	}
	if len(*dialled) != 1 || (*dialled)[0] != "93.184.215.14:443" {
		t.Fatalf("dialled %v", *dialled)
	}
	found := false
	for _, e := range *events {
		if e.Allowed && e.Why == "granted for this session" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the audit event must say the connection was a grant: %+v", *events)
	}
}

func TestAskThenConnect(t *testing.T) {
	f, dialled, _ := fw(t, nil, map[string]string{"pub.example.org": "93.184.215.14"})
	var asked []string
	f.Granted.Ask = func(key string) bool {
		asked = append(asked, key)
		if key == "pub.example.org:443" || key == "10.0.0.9:22" {
			_, _ = f.Granted.Add(key) // the person said yes
			return true
		}
		return false
	}
	for _, target := range []string{"pub.example.org:443", "10.0.0.9:22"} {
		c, err := f.Connect(target)
		if err != nil {
			t.Fatalf("%s after a yes: %v", target, err)
		}
		c.Close()
	}
	if _, err := f.Connect("no.example.org:443"); err == nil {
		t.Fatal("after a no")
	}
	// never asked: what could never be granted
	for _, target := range []string{"127.0.0.1:11434", "169.254.169.254:80", "192.168.1.20:22", "224.0.0.1:5353"} {
		if _, err := f.Connect(target); err == nil {
			t.Fatalf("%s must be refused", target)
		}
	}
	if strings.Join(asked, " ") != "pub.example.org:443 10.0.0.9:22 no.example.org:443" {
		t.Fatalf("asked about %v", asked)
	}
	// a yes without a grant (Ask lied) is still a refusal
	f.Granted.Ask = func(string) bool { return true }
	if _, err := f.Connect("other.example.org:443"); err == nil {
		t.Fatal("only a grant opens the way")
	}
	if len(*dialled) != 2 {
		t.Fatalf("dialled %v", *dialled)
	}
}

func TestListedHostsUnchanged(t *testing.T) {
	f, _, _ := fw(t, []string{"api.anthropic.com"}, map[string]string{"api.anthropic.com": "160.79.104.10"})
	f.Granted = nil // a sandbox without grants (no session grants)
	c, err := f.Connect("api.anthropic.com:443")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if _, err := f.Connect("160.79.104.10:443"); err == nil {
		t.Fatal("without grants an IP address is never reachable")
	}
}
