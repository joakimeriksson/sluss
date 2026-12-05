// Package gitrule decides which git repositories a box may read and push to, request by request.
//
// sluss ends TLS for a host these rules name (as it does to swap in secrets), so it sees each HTTP request, maps it to
// the repository it touches and to read or write, and lets it through only when a rule (or the person, asked) allows
// that. Git over SSH cannot be looked into: keep port 22 shut (no rule allows it by default).
//
// A pattern names repositories by host and leading path segments, each segment a glob (path.Match):
//
//	github.com/contiki-ng/contiki-ng   that repository
//	github.com/contiki-ng/*            every repository of contiki-ng
//	github.com                         every repository on github.com (so: only the host's non-repository pages shut)
//	gitlab.com/group/*                 everything under group (GitLab's nested groups too)
//
// "https://" and a trailing ".git" or "/" are ignored, so a clone URL can be pasted.
//
// GitHub serves one repository from several hosts; a pattern for github.com covers them all: api.github.com
// (/repos/<owner>/<repo>/…), codeload.github.com (archives), raw.githubusercontent.com (files). Release and LFS
// downloads come from objects.githubusercontent.com and release-assets.githubusercontent.com by signed links that
// name no repository; github.com hands those links out for a repository it allowed, so they are let through for GET.
//
// Write is git push (git-receive-pack) and any request that changes something (POST, PUT, PATCH, DELETE), except a
// fetch (POST …/git-upload-pack) and an LFS download batch. Write implies read.
package gitrule

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"
)

// Access is what a request does to a repository.
type Access int

const (
	Read Access = iota + 1
	Write
)

func (a Access) String() string {
	if a == Write {
		return "write"
	}
	return "read"
}

// Repo is a repository as the rules see it: its canonical host and path ("github.com", "contiki-ng/contiki-ng").
type Repo struct {
	Host string
	Path string
}

func (r Repo) String() string { return r.Host + "/" + r.Path }

// Pattern is one parsed repository pattern.
type Pattern struct {
	host string
	segs []string
}

// ParsePattern parses a repository pattern (see the package documentation).
func ParsePattern(s string) (Pattern, error) {
	t := strings.TrimSpace(s)
	t = strings.TrimPrefix(strings.TrimPrefix(t, "https://"), "http://")
	t = strings.TrimSuffix(strings.TrimSuffix(t, "/"), ".git")
	if t == "" {
		return Pattern{}, errors.New("empty pattern")
	}
	host, rest, _ := strings.Cut(t, "/")
	host = strings.ToLower(host)
	if err := checkHost(host); err != nil {
		return Pattern{}, err
	}
	p := Pattern{host: host}
	if rest != "" {
		for _, seg := range strings.Split(rest, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return Pattern{}, fmt.Errorf("bad path segment in %q", s)
			}
			if _, err := path.Match(seg, ""); err != nil {
				return Pattern{}, fmt.Errorf("bad glob %q in %q", seg, s)
			}
			p.segs = append(p.segs, seg)
		}
	}
	return p, nil
}

func checkHost(h string) error {
	if h == "" || len(h) > 253 || !strings.Contains(h, ".") {
		return fmt.Errorf("bad host %q (a full host name, e.g. github.com)", h)
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return fmt.Errorf("bad host %q", h)
		}
	}
	return nil
}

func (p Pattern) String() string {
	if len(p.segs) == 0 {
		return p.host
	}
	return p.host + "/" + strings.Join(p.segs, "/")
}

// Match reports whether the pattern covers a repository.
func (p Pattern) Match(r Repo) bool {
	if r.Host != p.host {
		return false
	}
	segs := strings.Split(r.Path, "/")
	if len(segs) < len(p.segs) {
		return false
	}
	for i, g := range p.segs {
		if ok, _ := path.Match(strings.ToLower(g), strings.ToLower(segs[i])); !ok {
			return false
		}
	}
	return true
}

// gitHubHosts serve github.com's repositories; assetHosts serve its signed download links.
var (
	gitHubHosts = []string{"github.com", "api.github.com", "codeload.github.com", "raw.githubusercontent.com"}
	assetHosts  = []string{"objects.githubusercontent.com", "release-assets.githubusercontent.com"}
)

// Classify maps a request to the repository it touches and whether it reads or writes; ok is false for a request
// that touches no repository (a login page, the API's /user).
func Classify(host, method, urlPath, rawQuery string) (repo Repo, acc Access, ok bool) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	segs := splitPath(urlPath)
	acc = access(method, segs, rawQuery)
	switch host {
	case "github.com", "codeload.github.com", "raw.githubusercontent.com":
		if len(segs) < 2 {
			return Repo{}, acc, false
		}
		return Repo{Host: "github.com", Path: segs[0] + "/" + trimGit(segs[1])}, acc, true
	case "objects.githubusercontent.com", "release-assets.githubusercontent.com":
		return Repo{}, acc, false // signed links: no repository in the path
	case "api.github.com":
		if len(segs) < 3 || segs[0] != "repos" {
			return Repo{}, acc, false
		}
		return Repo{Host: "github.com", Path: segs[1] + "/" + trimGit(segs[2])}, acc, true
	}
	// Any other git host: the path up to git's own endpoints (info/refs, git-upload-pack, …) or GitLab's "-".
	var keep []string
	for _, s := range segs {
		if s == "info" || s == "git-upload-pack" || s == "git-receive-pack" || s == "-" || s == "HEAD" || s == "objects" {
			break
		}
		keep = append(keep, s)
	}
	if len(keep) == 0 {
		return Repo{}, acc, false
	}
	keep[len(keep)-1] = trimGit(keep[len(keep)-1])
	return Repo{Host: host, Path: strings.Join(keep, "/")}, acc, true
}

func splitPath(p string) []string {
	var out []string
	for _, s := range strings.Split(p, "/") {
		if s != "" && s != "." {
			out = append(out, s)
		}
	}
	return out
}

func trimGit(s string) string {
	if t := strings.TrimSuffix(s, ".git"); t != "" {
		return t
	}
	return s
}

func access(method string, segs []string, rawQuery string) Access {
	last := ""
	if len(segs) > 0 {
		last = segs[len(segs)-1]
	}
	switch {
	case last == "git-receive-pack":
		return Write
	case last == "refs" && receivePack(rawQuery):
		return Write
	}
	switch strings.ToUpper(method) {
	case "GET", "HEAD", "OPTIONS":
		return Read
	case "POST":
		if last == "git-upload-pack" {
			return Read
		}
		// git-lfs: POST …/info/lfs/objects/batch (download or upload: the upload itself is a PUT elsewhere)
		if n := len(segs); n >= 3 && segs[n-3] == "lfs" && segs[n-2] == "objects" && last == "batch" {
			return Read
		}
	}
	return Write
}

func receivePack(rawQuery string) bool {
	q, err := url.ParseQuery(rawQuery)
	return err != nil || strings.Contains(strings.ToLower(q.Get("service")), "receive-pack") ||
		strings.Contains(strings.ToLower(rawQuery), "receive-pack")
}

// ambiguous reports a path the upstream might read as another repository than sluss does: "..", empty or "."
// segments, backslashes, or escaped characters that change its shape (%2F, %2E, %5C, %00, ;).
func ambiguous(urlPath, rawPath string) bool {
	for _, s := range strings.Split(strings.TrimPrefix(urlPath, "/"), "/") {
		if s == ".." || s == "." {
			return true
		}
	}
	if strings.Contains(urlPath, "//") || strings.ContainsAny(urlPath, "\\;\x00") {
		return true
	}
	if rawPath != "" {
		l := strings.ToLower(rawPath)
		for _, bad := range []string{"%2f", "%2e", "%5c", "%00", "%3b"} {
			if strings.Contains(l, bad) {
				return true
			}
		}
	}
	return false
}

// Rules are repository patterns for reading and for writing. The zero value watches nothing.
type Rules struct {
	read, write []Pattern
	hosts       map[string]bool
}

// New parses the patterns. Every host a pattern names is watched; github.com brings GitHub's other hosts with it.
func New(read, write []string) (*Rules, error) {
	r := &Rules{hosts: map[string]bool{}}
	for _, s := range read {
		p, err := ParsePattern(s)
		if err != nil {
			return nil, fmt.Errorf("git read %q: %w", s, err)
		}
		r.read = append(r.read, p)
		r.watch(p.host)
	}
	for _, s := range write {
		p, err := ParsePattern(s)
		if err != nil {
			return nil, fmt.Errorf("git write %q: %w", s, err)
		}
		r.write = append(r.write, p)
		r.watch(p.host)
	}
	return r, nil
}

func (r *Rules) watch(host string) {
	r.hosts[host] = true
	if host == "github.com" {
		for _, h := range append(append([]string{}, gitHubHosts...), assetHosts...) {
			r.hosts[h] = true
		}
	}
}

// Watches reports whether requests to host are checked (so its TLS must be ended by sluss).
func (r *Rules) Watches(host string) bool {
	return r != nil && r.hosts[strings.TrimSuffix(strings.ToLower(host), ".")]
}

// Hosts lists the watched hosts, sorted.
func (r *Rules) Hosts() []string {
	if r == nil {
		return nil
	}
	out := make([]string, 0, len(r.hosts))
	for h := range r.hosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// Empty reports whether no pattern is set.
func (r *Rules) Empty() bool { return r == nil || len(r.read)+len(r.write) == 0 }

// Decision is the answer for one request.
type Decision struct {
	Allowed bool
	Repo    Repo   // empty when the request touches no repository
	Access  Access // what it would do
	Why     string // for the audit log and the refusal
}

// Key is how a grant for this repository and access is written ("git-read github.com/o/r").
func (d Decision) Key() string {
	if d.Repo.Host == "" {
		return ""
	}
	return "git-" + d.Access.String() + " " + d.Repo.String()
}

// Check decides one request to a watched host. extra are patterns granted for the session, as keys ("git-read …",
// "git-write …"); a write grant covers reading too.
func (r *Rules) Check(host, method, urlPath, rawQuery string, extra ...string) Decision {
	return r.CheckRaw(host, method, urlPath, "", rawQuery, extra...)
}

// CheckRaw is Check with the request's escaped path too (url.URL.RawPath), so that a path the upstream would read
// differently is refused.
func (r *Rules) CheckRaw(host, method, urlPath, rawPath, rawQuery string, extra ...string) Decision {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if ambiguous(urlPath, rawPath) {
		return Decision{Access: Write, Why: "a path with .., // or escaped separators is refused on a git host"}
	}
	repo, acc, ok := Classify(host, method, urlPath, rawQuery)
	if !ok {
		for _, h := range assetHosts {
			if host == h && acc == Read && r.coversHost("github.com") {
				return Decision{Allowed: true, Access: Read, Why: "a GitHub download link (signed, handed out for an allowed repository)"}
			}
		}
		return Decision{Access: acc, Why: fmt.Sprintf("%s %s is not a repository: only repositories are reachable on %s", method, clip(urlPath, 80), host)}
	}
	d := Decision{Repo: repo, Access: acc}
	match := func(ps []Pattern) string {
		for _, p := range ps {
			if p.Match(repo) {
				return p.String()
			}
		}
		return ""
	}
	if p := match(r.write); p != "" {
		d.Allowed, d.Why = true, "git write "+p
		return d
	}
	if acc == Read {
		if p := match(r.read); p != "" {
			d.Allowed, d.Why = true, "git read "+p
			return d
		}
	}
	for _, k := range extra {
		kind, pat, _ := strings.Cut(k, " ")
		p, err := ParsePattern(pat)
		if err != nil || !p.Match(repo) {
			continue
		}
		if kind == "git-write" || (kind == "git-read" && acc == Read) {
			d.Allowed, d.Why = true, "granted for the session: "+k
			return d
		}
	}
	if acc == Write {
		d.Why = repo.String() + " is not in the git write list"
	} else {
		d.Why = repo.String() + " is not in the git read list"
	}
	return d
}

func (r *Rules) coversHost(host string) bool {
	for _, p := range append(append([]Pattern{}, r.read...), r.write...) {
		if p.host == host {
			return true
		}
	}
	return false
}

// ParseKey checks a grant key ("git-read github.com/o/r" or "git-write …") and returns it cleaned.
func ParseKey(k string) (string, error) {
	kind, pat, ok := strings.Cut(strings.TrimSpace(k), " ")
	if !ok || (kind != "git-read" && kind != "git-write") {
		return "", errors.New(`a repository grant is "git-read <repo>" or "git-write <repo>"`)
	}
	p, err := ParsePattern(pat)
	if err != nil {
		return "", err
	}
	if len(p.segs) == 0 {
		return "", errors.New("name a repository (or owner/*), not a whole host")
	}
	return kind + " " + p.String(), nil
}

// IsKey reports whether s looks like a repository grant key.
func IsKey(s string) bool {
	return strings.HasPrefix(s, "git-read ") || strings.HasPrefix(s, "git-write ")
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
