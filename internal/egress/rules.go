package egress

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// Policy is what happens to a target that no rule, allow-list entry or grant decides.
//
//   - DenyByDefault (the default; "" means this): a target is allowed when it is on the allow list, matches an allow
//     pattern of a rule, or is granted for the session; anything else is asked about through Grants.Ask (if set), and
//     refused on a no.
//   - AllowByDefault: anything not denied by a rule is allowed. A host name must still resolve to public addresses
//     (or to addresses an IP/CIDR allow pattern covers); an IP address target is allowed when it is public; a private
//     (LAN) address still needs a grant or an IP/CIDR allow pattern, and is asked about like under DenyByDefault.
//   - AllowAlways: as AllowByDefault, but no question is ever asked: a private address that is neither granted nor
//     covered by an allow pattern is refused.
//   - DenyAlways: an emergency stop: everything is refused, even the allow list, grants and allow rules, and nothing
//     is asked.
//
// Under every policy a deny pattern beats everything else (allow list, allow patterns, grants, policy), and what is
// never reachable stays so: loopback, link-local (a cloud's metadata service), multicast, unspecified, and this
// computer's own addresses.
type Policy string

const (
	DenyByDefault  Policy = "deny-by-default"
	AllowByDefault Policy = "allow-by-default"
	AllowAlways    Policy = "allow-always"
	DenyAlways     Policy = "deny-always"
)

// Rule is a named set of patterns, e.g. {Name: "github", Allow: []string{"github.com", "*.github.com"}}. The name is
// what the audit log shows ("allowed by rule \"github\"") and what AllowedBy returns.
type Rule struct {
	Name  string
	Allow []string
	Deny  []string
}

// Pattern is one parsed rule pattern. The syntax:
//
//	example.com        that host name only
//	*.example.com      any subdomain of example.com (at any depth), not example.com itself
//	*                  any host name (not an IP address target: use 0.0.0.0/0 and ::/0 for those)
//	1.2.3.4, 2001:db8::1          that address
//	10.0.0.0/8, 2001:db8::/32     the addresses in that block
//
// each optionally followed by ":port" or ":*" (an IPv6 address or block with a port is written in brackets:
// "[2001:db8::1]:22"). Without a port a pattern matches every port, unlike an allow-list entry, where no port means
// 443. Host names match case-insensitively and ignoring a trailing dot. "*" is only allowed as the whole host or as a
// leading "*." label. An IPv4-mapped IPv6 address (::ffff:a.b.c.d) is the IPv4 address. Host-name patterns match
// host-name targets; address patterns match IP address targets and the addresses a host name resolves to.
type Pattern struct {
	host     string       // lower case, no trailing dot; "" for an address pattern or "*"
	any      bool         // "*"
	wildcard bool         // "*." + host
	prefix   netip.Prefix // an address (full-length prefix) or block; invalid for a host-name pattern
	port     int          // 0: every port
}

// ParsePattern parses a rule pattern (see Pattern).
func ParsePattern(s string) (Pattern, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Pattern{}, errors.New("empty pattern")
	}
	hostPart, portPart, hasPort := s, "", false
	switch {
	case strings.HasPrefix(s, "["):
		end := strings.Index(s, "]")
		if end < 0 {
			return Pattern{}, errors.New("missing ]")
		}
		hostPart, hasPort = s[1:end], true
		rest := s[end+1:]
		if !strings.HasPrefix(rest, ":") {
			return Pattern{}, errors.New(`a bracketed IPv6 address must be followed by ":port" or ":*"`)
		}
		portPart = rest[1:]
		if !strings.Contains(hostPart, ":") {
			return Pattern{}, errors.New("brackets are only for an IPv6 address or block")
		}
	case strings.Count(s, ":") == 1:
		i := strings.Index(s, ":")
		hostPart, portPart, hasPort = s[:i], s[i+1:], true
	}
	var p Pattern
	if hasPort {
		switch portPart {
		case "*":
		case "":
			return Pattern{}, errors.New("empty port")
		default:
			n, err := strconv.Atoi(portPart)
			if err != nil || n < 1 || n > 65535 || portPart[0] == '+' || portPart[0] == '-' {
				return Pattern{}, fmt.Errorf("bad port %q", portPart)
			}
			p.port = n
		}
	}
	if hostPart == "" {
		return Pattern{}, errors.New("empty host")
	}
	if strings.Contains(hostPart, "%") {
		return Pattern{}, errors.New("an address with a zone is not allowed")
	}
	if strings.Contains(hostPart, "/") {
		pre, err := netip.ParsePrefix(hostPart)
		if err != nil {
			return Pattern{}, fmt.Errorf("bad CIDR block %q", hostPart)
		}
		if a := pre.Addr(); a.Is4In6() {
			if pre.Bits() < 96 {
				return Pattern{}, fmt.Errorf("an IPv4-mapped block must be /96 or longer: %q", hostPart)
			}
			pre = netip.PrefixFrom(a.Unmap(), pre.Bits()-96)
		}
		p.prefix = pre.Masked()
		return p, nil
	}
	if a, err := netip.ParseAddr(hostPart); err == nil {
		a = a.Unmap()
		p.prefix = netip.PrefixFrom(a, a.BitLen())
		return p, nil
	}
	if strings.Contains(hostPart, ":") {
		return Pattern{}, fmt.Errorf("bad address %q (an IPv6 address with a port is written [addr]:port)", hostPart)
	}
	h := strings.TrimSuffix(strings.ToLower(hostPart), ".")
	switch {
	case h == "*":
		p.any = true
		return p, nil
	case strings.HasPrefix(h, "*."):
		p.wildcard, h = true, h[2:]
	}
	if strings.Contains(h, "*") {
		return Pattern{}, errors.New(`a wildcard is only allowed as "*" or a leading "*."`)
	}
	if err := checkName(h); err != nil {
		return Pattern{}, err
	}
	p.host = h
	return p, nil
}

// checkName checks a lower-case host name without a trailing dot.
func checkName(h string) error {
	if h == "" || len(h) > 253 {
		return errors.New("bad host name")
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return fmt.Errorf("bad host name %q (empty or too long label)", h)
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return fmt.Errorf("bad host name %q", h)
			}
		}
	}
	if len(labels) < 2 {
		return fmt.Errorf("a single-label name (%q) never matches: targets must be fully qualified", h)
	}
	if last := labels[len(labels)-1]; strings.Trim(last, "0123456789") == "" {
		return fmt.Errorf("%q is neither a host name nor an IP address", h)
	}
	return nil
}

func (p Pattern) portOK(port int) bool { return p.port == 0 || p.port == port }

// MatchHost reports whether the pattern matches a host-name target (only host-name patterns do).
func (p Pattern) MatchHost(host string, port int) bool {
	if p.prefix.IsValid() || !p.portOK(port) {
		return false
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if _, err := netip.ParseAddr(host); err == nil {
		return false // an address is not a host name, not even for "*"
	}
	switch {
	case p.any:
		return host != ""
	case p.wildcard:
		return strings.HasSuffix(host, "."+p.host)
	}
	return host == p.host
}

// MatchAddr reports whether the pattern matches an address (only address and CIDR patterns do).
func (p Pattern) MatchAddr(a netip.Addr, port int) bool {
	return p.prefix.IsValid() && p.portOK(port) && p.prefix.Contains(a.Unmap())
}

func (p Pattern) String() string {
	var h string
	switch {
	case p.prefix.IsValid() && p.prefix.IsSingleIP():
		h = p.prefix.Addr().String()
	case p.prefix.IsValid():
		h = p.prefix.String()
	case p.any:
		h = "*"
	case p.wildcard:
		h = "*." + p.host
	default:
		h = p.host
	}
	if p.port == 0 {
		return h
	}
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	return h + ":" + strconv.Itoa(p.port)
}

// Rules are a policy and named allow and deny rules; Firewall.Rules nil means DenyByDefault without rules. Rules
// do not change once built and are safe for concurrent use.
type Rules struct {
	policy Policy
	rules  []rule
}

type rule struct {
	name        string
	allow, deny []Pattern
}

// NewRules checks the policy ("" is DenyByDefault), the rule names (not empty, unique) and every pattern.
func NewRules(p Policy, rules []Rule) (*Rules, error) {
	switch p {
	case "":
		p = DenyByDefault
	case DenyByDefault, AllowByDefault, AllowAlways, DenyAlways:
	default:
		return nil, fmt.Errorf("unknown policy %q (want %s, %s, %s or %s)", p, DenyByDefault, AllowByDefault,
			AllowAlways, DenyAlways)
	}
	r := &Rules{policy: p}
	seen := map[string]bool{}
	for i, x := range rules {
		name := strings.TrimSpace(x.Name)
		if name == "" {
			return nil, fmt.Errorf("rule %d has no name", i+1)
		}
		if seen[name] {
			return nil, fmt.Errorf("rule %q appears twice", name)
		}
		seen[name] = true
		c := rule{name: name}
		for _, s := range x.Allow {
			pat, err := ParsePattern(s)
			if err != nil {
				return nil, fmt.Errorf("rule %q, allow pattern %q: %w", name, s, err)
			}
			c.allow = append(c.allow, pat)
		}
		for _, s := range x.Deny {
			pat, err := ParsePattern(s)
			if err != nil {
				return nil, fmt.Errorf("rule %q, deny pattern %q: %w", name, s, err)
			}
			c.deny = append(c.deny, pat)
		}
		r.rules = append(r.rules, c)
	}
	return r, nil
}

// Policy returns the policy (DenyByDefault for nil Rules).
func (r *Rules) Policy() Policy {
	if r == nil {
		return DenyByDefault
	}
	return r.policy
}

// allowsAll reports whether the policy allows what no rule decided, without asking.
func (r *Rules) allowsAll() bool {
	p := r.Policy()
	return p == AllowByDefault || p == AllowAlways
}

// AllowedBy returns the names of the rules whose allow patterns match a host-name target, sorted (nil: none). Deny
// patterns are not consulted.
func (r *Rules) AllowedBy(host string, port int) []string {
	if r == nil {
		return nil
	}
	var out []string
	for _, x := range r.rules {
		for _, p := range x.allow {
			if p.MatchHost(host, port) {
				out = append(out, x.name)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// deniedHost returns the first rule (in order) whose deny patterns match a host-name target, or "".
func (r *Rules) deniedHost(host string, port int) string {
	if r == nil {
		return ""
	}
	for _, x := range r.rules {
		for _, p := range x.deny {
			if p.MatchHost(host, port) {
				return x.name
			}
		}
	}
	return ""
}

// deniedAddr returns the first rule whose deny patterns match an address, or "".
func (r *Rules) deniedAddr(a netip.Addr, port int) string {
	if r == nil {
		return ""
	}
	for _, x := range r.rules {
		for _, p := range x.deny {
			if p.MatchAddr(a, port) {
				return x.name
			}
		}
	}
	return ""
}

// allowedAddr returns the first rule whose allow patterns match an address, or "".
func (r *Rules) allowedAddr(a netip.Addr, port int) string {
	if r == nil {
		return ""
	}
	for _, x := range r.rules {
		for _, p := range x.allow {
			if p.MatchAddr(a, port) {
				return x.name
			}
		}
	}
	return ""
}
