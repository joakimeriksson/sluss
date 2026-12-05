package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestParsePattern(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":                "example.com",
		"Example.COM.":               "example.com",
		"example.com:22":             "example.com:22",
		"example.com:*":              "example.com",
		"*.example.com":              "*.example.com",
		"*.Example.com:443":          "*.example.com:443",
		"*":                          "*",
		"*.":                         "*",
		"*:25":                       "*:25",
		"1.2.3.4":                    "1.2.3.4",
		"1.2.3.4:80":                 "1.2.3.4:80",
		"2001:db8::1":                "2001:db8::1",
		"[2001:db8::1]:22":           "[2001:db8::1]:22",
		"[2001:db8::1]:*":            "2001:db8::1",
		"10.0.0.0/8":                 "10.0.0.0/8",
		"10.1.2.3/8":                 "10.0.0.0/8", // masked
		"10.0.0.0/8:22":              "10.0.0.0/8:22",
		"2001:db8::/32":              "2001:db8::/32",
		"[2001:db8::/32]:443":        "[2001:db8::/32]:443",
		"::ffff:1.2.3.4":             "1.2.3.4",
		"[::ffff:1.2.3.4]:22":        "1.2.3.4:22",
		"::ffff:10.0.0.0/104":        "10.0.0.0/8",
		" a-b.example.org ":          "a-b.example.org",
		"169.254.169.254":            "169.254.169.254",
		"0.0.0.0/0":                  "0.0.0.0/0",
		"xn--bcher-kva.example:8443": "xn--bcher-kva.example:8443",
	} {
		p, err := ParsePattern(in)
		if err != nil || p.String() != want {
			t.Errorf("ParsePattern(%q) = %q, %v; want %q", in, p.String(), err, want)
		}
	}
	for _, in := range []string{"", " ", "example.com:", "example.com:0", "example.com:65536", "example.com:+22",
		"example.com:x", "ex*ample.com", "*example.com", "a.*.example.com", "example.*", "**", "*.*",
		"example..com", ".example.com", "exa mple.com", "exa_mple.com", "localhost", "*.com.:22:22",
		"10.0.0.0/33", "10.0.0/8", "1.2.3.4/x", "1.2.3", "10.0.0.256", "[1.2.3.4]:22", "[2001:db8::1]",
		"[2001:db8::1]22", "[2001:db8::1", "2001:db8::1:22:x", "fe80::1%en0", "::ffff:1.2.3.4/80",
		strings.Repeat("a", 64) + ".com"} {
		if p, err := ParsePattern(in); err == nil {
			t.Errorf("ParsePattern(%q) = %q, want an error", in, p.String())
		}
	}
}

func TestPatternMatch(t *testing.T) {
	type c struct {
		pattern, target string // target: host:port or ip:port
		want            bool
	}
	for _, tc := range []c{
		{"example.com", "example.com:443", true},
		{"example.com", "EXAMPLE.com.:22", true}, // case, trailing dot, any port
		{"example.com", "www.example.com:443", false},
		{"example.com", "badexample.com:443", false},
		{"example.com:22", "example.com:22", true},
		{"example.com:22", "example.com:443", false},
		{"example.com:*", "example.com:8080", true},
		{"*.example.com", "www.example.com:443", true},
		{"*.example.com", "a.b.example.com:1", true},
		{"*.example.com", "example.com:443", false}, // subdomains only
		{"*.example.com", "badexample.com:443", false},
		{"*.example.com:443", "www.example.com:80", false},
		{"*", "anything.example:9", true},
		{"*", "1.2.3.4:9", false}, // host names only
		{"*:25", "mail.example:25", true},
		{"*:25", "mail.example:587", false},
		{"1.2.3.4", "1.2.3.4:22", true},
		{"1.2.3.4", "1.2.3.5:22", false},
		{"1.2.3.4", "[::ffff:1.2.3.4]:22", true}, // mapped target
		{"::ffff:1.2.3.4", "1.2.3.4:22", true},   // mapped pattern
		{"1.2.3.4:22", "1.2.3.4:23", false},
		{"10.0.0.0/8", "10.200.0.1:5432", true},
		{"10.0.0.0/8", "11.0.0.1:5432", false},
		{"10.0.0.0/8", "[::ffff:10.0.0.1]:1", true},
		{"10.0.0.0/8:22", "10.0.0.1:443", false},
		{"2001:db8::/32", "[2001:db8:1::5]:443", true},
		{"[2001:db8::1]:22", "[2001:db8::1]:22", true},
		{"[2001:db8::1]:22", "[2001:db8::1]:23", false},
		{"0.0.0.0/0", "[2001:db8::1]:22", false},    // families do not mix
		{"10.0.0.0/8", "nas.lan.example:22", false}, // an address pattern never matches a name
	} {
		p, err := ParsePattern(tc.pattern)
		if err != nil {
			t.Fatal(err)
		}
		h, ps, _ := net.SplitHostPort(tc.target)
		port := 0
		for _, r := range ps {
			port = port*10 + int(r-'0')
		}
		var got bool
		if a, err := netip.ParseAddr(h); err == nil {
			got = p.MatchAddr(a, port)
			if p.MatchHost(h, port) {
				t.Errorf("%q matched the address %q as a host name", tc.pattern, h)
			}
		} else {
			got = p.MatchHost(h, port)
		}
		if got != tc.want {
			t.Errorf("%q matching %q = %v, want %v", tc.pattern, tc.target, got, tc.want)
		}
	}
}

func TestNewRules(t *testing.T) {
	r, err := NewRules("", nil)
	if err != nil || r.Policy() != DenyByDefault {
		t.Fatalf("empty policy: %v %v", r.Policy(), err)
	}
	if (*Rules)(nil).Policy() != DenyByDefault {
		t.Fatal("nil rules are deny by default")
	}
	for _, p := range []Policy{DenyByDefault, AllowByDefault, AllowAlways, DenyAlways} {
		if r, err := NewRules(p, nil); err != nil || r.Policy() != p {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, tc := range []struct {
		p     Policy
		rules []Rule
		want  []string // in the error
	}{
		{"allow-everything", nil, []string{"allow-everything"}},
		{"", []Rule{{Name: "gh", Allow: []string{"github.com", "git*hub.com"}}}, []string{`"gh"`, `"git*hub.com"`, "allow"}},
		{"", []Rule{{Name: "meta", Deny: []string{"169.254.169.254/33"}}}, []string{`"meta"`, "169.254.169.254/33", "deny"}},
		{"", []Rule{{Allow: []string{"github.com"}}}, []string{"rule 1", "no name"}},
		{"", []Rule{{Name: "a"}, {Name: "a"}}, []string{`"a"`, "twice"}},
	} {
		_, err := NewRules(tc.p, tc.rules)
		if err == nil {
			t.Errorf("%v %+v: want an error", tc.p, tc.rules)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("error %q does not mention %q", err, w)
			}
		}
	}
}

func TestAllowedBy(t *testing.T) {
	r, err := NewRules(DenyByDefault, []Rule{
		{Name: "pypi", Allow: []string{"pypi.org", "files.pythonhosted.org"}},
		{Name: "github", Allow: []string{"github.com", "*.github.com", "*.githubusercontent.com:443"}},
		{Name: "anything-on-22", Allow: []string{"*:22"}},
		{Name: "deny-only", Deny: []string{"github.com"}},
		{Name: "lan", Allow: []string{"10.0.0.0/8"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host string
		port int
		want []string
	}{
		{"github.com", 443, []string{"github"}},
		{"github.com", 22, []string{"anything-on-22", "github"}},
		{"API.GitHub.com.", 443, []string{"github"}},
		{"raw.githubusercontent.com", 80, nil},
		{"pypi.org", 8080, []string{"pypi"}},
		{"example.org", 443, nil},
		{"10.0.0.1", 443, nil},
	} {
		if got := r.AllowedBy(tc.host, tc.port); len(got) != len(tc.want) || (len(got) > 0 && !reflect.DeepEqual(got, tc.want)) {
			t.Errorf("AllowedBy(%s, %d) = %v, want %v", tc.host, tc.port, got, tc.want)
		}
	}
	if (*Rules)(nil).AllowedBy("github.com", 443) != nil {
		t.Fatal("nil rules allow nothing")
	}
}

// rfw is fw with rules, and counts DNS lookups.
func rfw(t *testing.T, allow []string, dns map[string]string, p Policy, rules ...Rule) (*Firewall, *[]string, *[]Event, *[]string) {
	t.Helper()
	f, dialled, events := fw(t, allow, nil)
	r, err := NewRules(p, rules)
	if err != nil {
		t.Fatal(err)
	}
	f.Rules = r
	var resolved []string
	f.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		resolved = append(resolved, host)
		a, ok := dns[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
	return f, dialled, events, &resolved
}

func lastWhy(events []Event) string {
	for i := len(events) - 1; i >= 0; i-- {
		if !events[i].Ended {
			return events[i].Why
		}
	}
	return ""
}

func TestRulesConnect(t *testing.T) {
	dns := map[string]string{
		"github.com":      "140.82.121.4",
		"api.github.com":  "140.82.121.6",
		"evil.github.com": "140.82.121.9",
		"pub.example.org": "93.184.215.14",
		"nas.lan.example": "10.1.2.3",
		"meta.example":    "169.254.169.254",
		"blocked.example": "203.0.114.7",
		"me.example":      "198.51.99.20",
		"v6.example":      "2a00:1450:4001::1",
	}
	rules := []Rule{
		{Name: "github", Allow: []string{"github.com", "*.github.com"}},
		{Name: "no-evil", Deny: []string{"evil.github.com", "*.bad.example"}},
		{Name: "meta", Deny: []string{"169.254.169.254", "203.0.114.0/24"}},
		{Name: "pub-ip", Allow: []string{"8.8.8.8:53"}},
		{Name: "ssh-ban", Deny: []string{"*:22", "1.1.1.1"}},
	}
	lan := Rule{Name: "lan", Allow: []string{"10.0.0.0/8"}}
	type step struct {
		target string
		ok     bool
		why    string // in the event
	}
	for _, tc := range []struct {
		name   string
		policy Policy
		allow  []string
		grants []string
		extra  []Rule
		steps  []step
	}{
		{"deny by default", DenyByDefault, []string{"pub.example.org"}, nil, nil, []step{
			{"github.com:443", true, `allowed by rule "github"`},
			{"api.github.com:8443", true, `allowed by rule "github"`}, // no port: every port
			{"evil.github.com:443", false, `denied by rule "no-evil"`},
			{"x.bad.example:443", false, `denied by rule "no-evil"`},
			{"pub.example.org:443", true, "on the allow list"},
			{"pub.example.org:22", false, `denied by rule "ssh-ban"`}, // deny beats the allow list
			{"pub.example.org:80", false, "not on the allow list, allowed by a rule or granted"},
			{"8.8.8.8:53", true, `allowed by rule "pub-ip"`},
			{"8.8.8.8:443", false, "only when granted"},
			{"1.1.1.1:443", false, `denied by rule "ssh-ban"`},
			{"[::ffff:1.1.1.1]:443", false, `denied by rule "ssh-ban"`},
		}},
		{"deny beats grants", DenyByDefault, nil, []string{"evil.github.com", "1.1.1.1:443", "203.0.114.5:443"}, nil, []step{
			{"evil.github.com:443", false, `denied by rule "no-evil"`},
			{"1.1.1.1:443", false, `denied by rule "ssh-ban"`},
			{"203.0.114.5:443", false, `denied by rule "meta"`},
		}},
		{"deny CIDR blocks a name resolving into it", AllowByDefault, []string{"meta.example", "blocked.example"}, nil, nil, []step{
			{"meta.example:80", false, `resolves to 169.254.169.254, denied by rule "meta"`},
			{"blocked.example:443", false, `denied by rule "meta"`},
			{"169.254.169.254:80", false, "never reachable"}, // never-reachable checks first
		}},
		{"deny always", DenyAlways, []string{"pub.example.org"}, []string{"github.com", "10.0.0.5:22"}, nil, []step{
			{"pub.example.org:443", false, "refused by policy deny-always"},
			{"github.com:443", false, "refused by policy deny-always"},
			{"10.0.0.5:22", false, "refused by policy deny-always"},
			{"8.8.8.8:53", false, "refused by policy deny-always"},
		}},
		{"allow by default", AllowByDefault, nil, nil, nil, []step{
			{"pub.example.org:443", true, "allowed by policy allow-by-default"},
			{"v6.example:443", true, "allowed by policy allow-by-default"},
			{"nas.lan.example:445", false, "non-public"},
			{"me.example:443", false, "an address of this computer"},
			{"9.9.9.9:443", true, "allowed by policy allow-by-default"},
			{"10.0.0.7:22", false, "only when granted"}, // "*:22" is for names only; private: grant or allow pattern
			{"10.0.0.7:5432", false, "only when granted"},
			{"192.168.1.20:80", false, "an address of this computer"},
			{"github.com:443", true, `allowed by rule "github"`},
		}},
		{"allow by default with a CIDR allow", AllowByDefault, nil, nil, []Rule{lan}, []step{
			{"nas.lan.example:445", true, "allowed by policy allow-by-default"},
			{"10.0.0.7:5432", true, `allowed by rule "lan"`},
			{"10.0.0.7:22", true, `allowed by rule "lan"`}, // "*:22" does not match an address
			{"1.1.1.1:22", false, `denied by rule "ssh-ban"`},
			{"127.0.0.1:80", false, "never reachable"},
		}},
		{"deny by default, CIDR allow, name granted", DenyByDefault, nil, []string{"nas.lan.example:445"}, []Rule{lan}, []step{
			{"nas.lan.example:445", true, "granted for this session"},
			{"nas.lan.example:446", false, "not on the allow list"}, // the CIDR does not allow the name itself
		}},
		{"allow always", AllowAlways, nil, nil, nil, []step{
			{"pub.example.org:443", true, "allowed by policy allow-always"},
			{"9.9.9.9:443", true, "allowed by policy allow-always"},
			{"10.0.0.7:5432", false, "allowed by a rule"}, // no question
			{"meta.example:80", false, `denied by rule "meta"`},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, dialled, events, _ := rfw(t, tc.allow, dns, tc.policy, append(append([]Rule{}, rules...), tc.extra...)...)
			f.Own = func(a netip.Addr) bool {
				return a == netip.MustParseAddr("192.168.1.20") || a == netip.MustParseAddr("198.51.99.20")
			}
			var asked []string
			f.Granted.Ask = func(key string) bool { asked = append(asked, key); return false }
			for _, g := range tc.grants {
				if _, err := f.Granted.Add(g); err != nil {
					t.Fatal(err)
				}
			}
			wantDials := 0
			for _, s := range tc.steps {
				c, err := f.Connect(s.target)
				if s.ok {
					wantDials++
					if err != nil {
						t.Errorf("%s: %v", s.target, err)
						continue
					}
					c.Close()
				} else if err == nil {
					t.Errorf("%s: want a refusal", s.target)
					c.Close()
				}
				if why := lastWhy(*events); !strings.Contains(why, s.why) {
					t.Errorf("%s: why %q, want %q", s.target, why, s.why)
				}
			}
			if len(*dialled) != wantDials {
				t.Errorf("dialled %v", *dialled)
			}
			if tc.policy == AllowAlways && len(asked) > 0 {
				t.Errorf("allow-always asked about %v", asked)
			}
		})
	}
}

func TestNoResolveBeforeAllowed(t *testing.T) {
	dns := map[string]string{"pub.example.org": "93.184.215.14", "secret-data.exfil.example": "93.184.215.15"}
	f, dialled, _, resolved := rfw(t, nil, dns, DenyByDefault,
		Rule{Name: "github", Allow: []string{"github.com"}}, Rule{Name: "x", Deny: []string{"*.exfil.example"}})
	var asked []string
	f.Granted.Ask = func(key string) bool { asked = append(asked, key); return false }
	for _, target := range []string{"pub.example.org:443", "secret-data.exfil.example:443", "a.example.net:443"} {
		if _, err := f.Connect(target); err == nil {
			t.Fatalf("%s must be refused", target)
		}
	}
	if len(*resolved) != 0 {
		t.Fatalf("resolved %v before they were allowed", *resolved)
	}
	if strings.Join(asked, " ") != "pub.example.org:443 a.example.net:443" { // a denied name is not asked about
		t.Fatalf("asked %v", asked)
	}
	// deny always: nothing resolved either
	f.Rules, _ = NewRules(DenyAlways, nil)
	f.allow["pub.example.org:443"] = true
	if _, err := f.Connect("pub.example.org:443"); err == nil || len(*resolved) != 0 {
		t.Fatalf("deny-always: %v, resolved %v", err, *resolved)
	}
	if len(*dialled) != 0 {
		t.Fatalf("dialled %v", *dialled)
	}
}

func TestRulesNilUnchanged(t *testing.T) {
	// With Rules nil a name resolving to this computer's public address is not checked (as before rules existed).
	f, _, _ := fw(t, []string{"me.example"}, map[string]string{"me.example": "198.51.99.20"})
	f.Own = func(a netip.Addr) bool { return a == netip.MustParseAddr("198.51.99.20") }
	c, err := f.Connect("me.example:443")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if f.Rules.Policy() != DenyByDefault {
		t.Fatal("nil rules")
	}
}
