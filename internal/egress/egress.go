// Package egress decides where a sandbox may connect, and connects for it from the host. The rules follow
// DeviceDock's firewall: host names only (an IP address is refused), only the hosts on the list (and port 443 unless
// an entry names another), and never a name that resolves to a private, loopback, link-local, carrier-grade-NAT or
// otherwise non-public address, so an allowed name can never reach this computer or the local network. The gate
// dials the address it checked, so a second DNS answer cannot change where the connection goes. The one exception is
// a session's Grants: what the person allowed for that session, which may be an IP address on the local network
// (never this computer).
//
// Firewall.Rules adds airlock-style rules on top (see rules.go): a Policy and named Rules with allow and deny patterns
// (host names, "*.domain" wildcards, IP addresses and CIDR blocks, each with an optional port; a pattern without a
// port matches every port, while an allow-list entry without a port means 443). A deny pattern beats the allow list,
// allow patterns and grants. A host name is never resolved before it is allowed (a DNS query for an arbitrary name
// can itself carry data out): for a name Connect checks, in order, the DenyAlways policy, deny patterns on the name,
// then whether it is allowed (allow list, an allow pattern, a grant, or an allow-by-default/allow-always policy, else
// the person is asked under deny-by-default), and only then resolves it and checks every address against deny
// patterns and the public-address rule, where an IP/CIDR allow pattern may let an allowed name reach a private address
// (never loopback, link-local or this computer). With Rules nil the firewall behaves exactly as without rules.
//
// It filters by host name, not by content: an allowed host can receive anything the sandbox sends. That is why the
// gate also decides what the sandbox can see (only workspaces at or below the clearance of the agent's service).
package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Event is one connection decision, for the audit log (no content).
type Event struct {
	Host    string
	Port    int
	Allowed bool
	Why     string
	Up      int64 // bytes sandbox → host, filled in when the connection ends
	Down    int64
	Ended   bool
}

type Firewall struct {
	allow   map[string]bool // "host:port"
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	Dial    func(ctx context.Context, addr string) (net.Conn, error)
	OnEvent func(Event)
	Timeout time.Duration
	// Granted holds entries added while the sandbox runs (one session's grants); nil: none.
	Granted *Grants
	// Own reports an address of this computer (never reachable, granted or not); nil: the interfaces' addresses.
	Own func(netip.Addr) bool
	// AllowPrivate lets tests connect to loopback; never set in production.
	AllowPrivate bool
	// Rules are the policy and allow/deny rules; nil: deny by default, no rules (only the allow list and grants).
	Rules *Rules
}

// Grants are allow-list entries added while a sandbox runs: for one session, by the person (the dashboard, or
// `sluss claude -allow`). Unlike the configured list an entry may be an IP address, and a granted address may be
// on the local network (private, 100.64/10), but never this computer: not loopback, not one of its own addresses, not
// link-local (a cloud's metadata service), multicast or unspecified. A granted host name follows the usual rules (it
// must resolve to public addresses); for a machine on the local network, grant its address.
type Grants struct {
	mu sync.RWMutex
	m  map[string]bool
	// Ask, if set, is called for a target that is neither listed nor granted (and could be granted): it may ask the
	// person, blocking this one connection, and returns once they answered (or gave no answer). A yes adds the grant;
	// Connect then checks the grant again. Set before the sandbox starts.
	Ask func(key string) bool
}

// ask asks for a key and reports whether it is granted afterwards.
func (g *Grants) ask(key string) bool {
	if g == nil || g.Ask == nil {
		return false
	}
	return g.Ask(key) && g.has(key)
}

func NewGrants() *Grants { return &Grants{m: map[string]bool{}} }

// ParseGrant checks an entry ("host", "host:port", "IP", "IP:port", "[IPv6]:port"; port 443 if none) and returns its
// key, the form Connect matches.
func ParseGrant(entry string) (string, error) {
	entry = strings.TrimSpace(entry)
	host, port := entry, 443
	if h, p, err := net.SplitHostPort(entry); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", errors.New("bad port")
		}
		host, port = h, n
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if !Grantable(a) {
			return "", fmt.Errorf("%s is never reachable from a sandbox (loopback, link-local, multicast or unspecified)", a)
		}
		return netip.AddrPortFrom(a.Unmap(), uint16(port)).String(), nil
	}
	h, p, err := split(net.JoinHostPort(host, strconv.Itoa(port)), 443)
	if err != nil {
		return "", err
	}
	return h + ":" + strconv.Itoa(p), nil
}

// Grantable reports whether an address may be granted at all: anything but loopback, link-local, multicast,
// unspecified and the "this network" and broadcast blocks.
func Grantable(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() {
		return false
	}
	for _, p := range neverGranted {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

var neverGranted = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("255.255.255.255/32")}

// Add grants an entry and returns its key.
func (g *Grants) Add(entry string) (string, error) {
	k, err := ParseGrant(entry)
	if err != nil {
		return "", err
	}
	g.mu.Lock()
	g.m[k] = true
	g.mu.Unlock()
	return k, nil
}

// Remove takes a grant back (connections already open stay; freezing the session cuts them).
func (g *Grants) Remove(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	ok := g.m[key]
	delete(g.m, key)
	return ok
}

func (g *Grants) List() []string {
	if g == nil {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]string, 0, len(g.m))
	for k := range g.m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (g *Grants) has(key string) bool {
	if g == nil {
		return false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.m[key]
}

// ownAddr reports whether an address belongs to one of this computer's interfaces.
func ownAddr(a netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true // cannot tell: treat as ours
	}
	for _, x := range addrs {
		if n, ok := x.(*net.IPNet); ok {
			if b, ok := netip.AddrFromSlice(n.IP); ok && b.Unmap() == a.Unmap() {
				return true
			}
		}
	}
	return false
}

// New builds a firewall from allow-list entries "host" (port 443) or "host:port".
func New(entries []string) (*Firewall, error) {
	f := &Firewall{allow: map[string]bool{}, Timeout: 10 * time.Second,
		Resolve: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}}
	for _, e := range entries {
		host, port, err := split(e, 443)
		if err != nil {
			return nil, fmt.Errorf("egress entry %q: %w", e, err)
		}
		f.allow[host+":"+strconv.Itoa(port)] = true
	}
	return f, nil
}

func split(target string, defPort int) (string, int, error) {
	host, port := target, defPort
	if h, p, err := net.SplitHostPort(target); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", 0, errors.New("bad port")
		}
		host, port = h, n
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || len(host) > 253 {
		return "", 0, errors.New("bad host")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", 0, errors.New("an IP address is not allowed, only host names")
	}
	for _, r := range host {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return "", 0, errors.New("bad host name")
		}
	}
	if !strings.Contains(host, ".") {
		return "", 0, errors.New("a single-label name is not allowed")
	}
	return host, port, nil
}

// Public reports whether an address may be reached from a sandbox.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() || a.IsMulticast() {
		return false
	}
	for _, p := range blocked {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

var blocked = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32", "64:ff9b::/96", "64:ff9b:1::/48",
		"100::/64", "2001::/23", "2001:db8::/32", "fc00::/7", "fec0::/10"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func (f *Firewall) event(e Event) {
	if f.OnEvent != nil {
		f.OnEvent(e)
	}
}

// Connect is the tunnel's accept function: check the target, resolve, refuse non-public addresses, connect.
func (f *Firewall) Connect(target string) (net.Conn, error) {
	if h, p, err := net.SplitHostPort(target); err == nil {
		if a, err := netip.ParseAddr(h); err == nil {
			return f.connectAddr(a, p)
		}
	}
	host, port, err := split(target, -1)
	if err != nil || port < 0 {
		why := "target must be host:port"
		if err != nil {
			why = err.Error()
		}
		f.event(Event{Host: target, Allowed: false, Why: why})
		return nil, errors.New("refused: " + why)
	}
	key := host + ":" + strconv.Itoa(port)
	refuse := func(why string) (net.Conn, error) {
		f.event(Event{Host: host, Port: port, Why: why})
		return nil, fmt.Errorf("refused: %s:%d is %s", host, port, why)
	}
	// Nothing about a name is resolved before it is allowed: a DNS query can itself carry data out.
	if f.Rules.Policy() == DenyAlways {
		return refuse("refused by policy " + string(DenyAlways))
	}
	if r := f.Rules.deniedHost(host, port); r != "" {
		return refuse(fmt.Sprintf("denied by rule %q", r))
	}
	okWhy := "on the allow list"
	if !f.allow[key] {
		by := f.Rules.AllowedBy(host, port)
		switch {
		case len(by) > 0:
			okWhy = fmt.Sprintf("allowed by rule %q", by[0])
		case f.Granted.has(key):
			okWhy = "granted for this session"
		case f.Rules.allowsAll():
			okWhy = "allowed by policy " + string(f.Rules.Policy())
		case f.Granted.ask(key):
			okWhy = "granted for this session"
		case f.Rules == nil:
			return refuse("not on the allow list")
		default:
			return refuse("not on the allow list, allowed by a rule or granted")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), f.Timeout)
	defer cancel()
	addrs, err := f.Resolve(ctx, host)
	if err != nil || len(addrs) == 0 {
		f.event(Event{Host: host, Port: port, Why: "does not resolve"})
		return nil, fmt.Errorf("refused: %s does not resolve", host)
	}
	if f.Rules != nil {
		if why := f.checkResolved(addrs, port); why != "" {
			f.event(Event{Host: host, Port: port, Why: why})
			return nil, fmt.Errorf("refused: %s %s", host, why)
		}
	} else {
		for _, a := range addrs {
			if !Public(a) && !f.AllowPrivate {
				f.event(Event{Host: host, Port: port, Why: "resolves to a non-public address"})
				return nil, fmt.Errorf("refused: %s resolves to a non-public address", host)
			}
		}
	}
	var last error
	for _, a := range addrs { // dial what was checked, not the name again
		c, err := f.Dial(ctx, netip.AddrPortFrom(a.Unmap(), uint16(port)).String())
		if err == nil {
			f.event(Event{Host: host, Port: port, Allowed: true, Why: okWhy})
			return &sniGuard{Conn: &counted{Conn: c, f: f, host: host, port: port}, f: f, host: host, port: port}, nil
		}
		last = err
	}
	f.event(Event{Host: host, Port: port, Why: "connect failed"})
	return nil, fmt.Errorf("connect %s: %v", host, last)
}

// checkResolved checks the addresses an allowed name resolved to, with rules: no address denied by a rule, and each
// either public (and not this computer's) or covered by an IP/CIDR allow pattern (and reachable at all). It returns
// why they are refused, or "".
func (f *Firewall) checkResolved(addrs []netip.Addr, port int) string {
	for _, a := range addrs {
		if r := f.Rules.deniedAddr(a, port); r != "" {
			return fmt.Sprintf("resolves to %s, denied by rule %q", a.Unmap(), r)
		}
	}
	if f.AllowPrivate {
		return ""
	}
	own := f.Own
	if own == nil {
		own = ownAddr
	}
	for _, a := range addrs {
		switch {
		case own(a.Unmap()):
			return "resolves to an address of this computer"
		case Public(a):
		case Grantable(a) && f.Rules.allowedAddr(a, port) != "":
		default:
			return "resolves to a non-public address"
		}
	}
	return ""
}

// connectAddr connects to an IP address: only one granted for this session (or allowed by a rule or the policy),
// never this computer.
func (f *Firewall) connectAddr(a netip.Addr, p string) (net.Conn, error) {
	a = a.Unmap()
	port, err := strconv.Atoi(p)
	if err != nil || port < 1 || port > 65535 {
		f.event(Event{Host: a.String(), Why: "bad port"})
		return nil, errors.New("refused: bad port")
	}
	ap := netip.AddrPortFrom(a, uint16(port))
	own := f.Own
	if own == nil {
		own = ownAddr
	}
	why, okWhy := "", "granted for this session"
	key := ap.String()
	switch { // what can never be granted first: no question is asked about it
	case f.Rules.Policy() == DenyAlways:
		why = "refused by policy " + string(DenyAlways)
	case !Grantable(a) && !f.AllowPrivate:
		why = "never reachable (loopback, link-local, multicast or unspecified)"
	case own(a) && !f.AllowPrivate:
		why = "an address of this computer"
	case f.Rules.deniedAddr(a, port) != "":
		why = fmt.Sprintf("denied by rule %q", f.Rules.deniedAddr(a, port))
	case f.Granted.has(key):
	case f.Rules.allowedAddr(a, port) != "":
		okWhy = fmt.Sprintf("allowed by rule %q", f.Rules.allowedAddr(a, port))
	case f.Rules.allowsAll() && Public(a):
		okWhy = "allowed by policy " + string(f.Rules.Policy())
	case f.Rules.Policy() != AllowAlways && f.Granted.ask(key):
	case f.Rules == nil:
		why = "an IP address is reachable only when granted for this session"
	default:
		why = "an IP address is reachable only when granted for this session or allowed by a rule"
	}
	if why != "" {
		f.event(Event{Host: a.String(), Port: port, Why: why})
		return nil, fmt.Errorf("refused: %s is %s", ap, why)
	}
	ctx, cancel := context.WithTimeout(context.Background(), f.Timeout)
	defer cancel()
	c, err := f.Dial(ctx, ap.String())
	if err != nil {
		f.event(Event{Host: a.String(), Port: port, Why: "connect failed"})
		return nil, fmt.Errorf("connect %s: %v", ap, err)
	}
	f.event(Event{Host: a.String(), Port: port, Allowed: true, Why: okWhy})
	return &counted{Conn: c, f: f, host: a.String(), port: port}, nil
}

// counted reports the bytes moved when the connection closes.
type counted struct {
	net.Conn
	f        *Firewall
	host     string
	port     int
	up, down atomic.Int64
	closed   atomic.Bool
}

func (c *counted) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.down.Add(int64(n))
	return n, err
}

func (c *counted) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.up.Add(int64(n))
	return n, err
}

func (c *counted) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *counted) Close() error {
	if !c.closed.Swap(true) {
		c.f.event(Event{Host: c.host, Port: c.port, Allowed: true, Ended: true, Up: c.up.Load(), Down: c.down.Load()})
	}
	return c.Conn.Close()
}
