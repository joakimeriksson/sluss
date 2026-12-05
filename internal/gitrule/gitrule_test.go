package gitrule

import "testing"

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		host, method, path, query string
		repo                      string
		acc                       Access
		ok                        bool
	}{
		{"github.com", "GET", "/contiki-ng/contiki-ng.git/info/refs", "service=git-upload-pack", "github.com/contiki-ng/contiki-ng", Read, true},
		{"github.com", "POST", "/contiki-ng/contiki-ng.git/git-upload-pack", "", "github.com/contiki-ng/contiki-ng", Read, true},
		{"github.com", "GET", "/o/r.git/info/refs", "service=git-receive-pack", "github.com/o/r", Write, true},
		{"github.com", "POST", "/o/r.git/git-receive-pack", "", "github.com/o/r", Write, true},
		{"github.com", "GET", "/o/r/blob/main/README.md", "", "github.com/o/r", Read, true},
		{"GitHub.com.", "POST", "/o/r/issues", "", "github.com/o/r", Write, true},
		{"github.com", "GET", "/login", "", "", Read, false},
		{"api.github.com", "GET", "/repos/o/r/releases/latest", "", "github.com/o/r", Read, true},
		{"api.github.com", "POST", "/repos/o/r/pulls", "", "github.com/o/r", Write, true},
		{"api.github.com", "POST", "/graphql", "", "", Write, false},
		{"codeload.github.com", "GET", "/o/r/tar.gz/refs/heads/main", "", "github.com/o/r", Read, true},
		{"raw.githubusercontent.com", "GET", "/o/r/main/x.sh", "", "github.com/o/r", Read, true},
		{"gitlab.com", "GET", "/group/sub/proj.git/info/refs", "service=git-upload-pack", "gitlab.com/group/sub/proj", Read, true},
		{"gitlab.com", "POST", "/group/proj.git/info/lfs/objects/batch", "", "gitlab.com/group/proj", Read, true},
		{"gitlab.com", "GET", "/group/proj/-/raw/main/x", "", "gitlab.com/group/proj", Read, true},
	} {
		repo, acc, ok := Classify(c.host, c.method, c.path, c.query)
		if ok != c.ok || acc != c.acc || (ok && repo.String() != c.repo) {
			t.Errorf("%s %s%s?%s: %v %v %v, want %s %v %v", c.method, c.host, c.path, c.query, repo, acc, ok, c.repo, c.acc, c.ok)
		}
	}
}

func TestCheck(t *testing.T) {
	r, err := New([]string{"https://github.com/contiki-ng/*", "gitlab.com/group/*"}, []string{"github.com/joakimeriksson/sluss.git"})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"github.com", "api.github.com", "raw.githubusercontent.com", "objects.githubusercontent.com", "gitlab.com"} {
		if !r.Watches(h) {
			t.Errorf("%s not watched", h)
		}
	}
	if r.Watches("pypi.org") {
		t.Error("pypi.org watched")
	}
	for _, c := range []struct {
		host, method, path, query string
		extra                     []string
		allowed                   bool
	}{
		{"github.com", "POST", "/contiki-ng/contiki-ng.git/git-upload-pack", "", nil, true},
		{"github.com", "POST", "/contiki-ng/contiki-ng.git/git-receive-pack", "", nil, false}, // read only
		{"github.com", "POST", "/joakimeriksson/sluss.git/git-receive-pack", "", nil, true},
		{"github.com", "GET", "/joakimeriksson/sluss.git/info/refs", "service=git-upload-pack", nil, true}, // write implies read
		{"github.com", "GET", "/joakimeriksson/other.git/info/refs", "service=git-upload-pack", nil, false},
		{"github.com", "GET", "/evil/payload/raw/main/x", "", nil, false},
		{"raw.githubusercontent.com", "GET", "/contiki-ng/contiki-ng/develop/README.md", "", nil, true},
		{"github.com", "GET", "/login", "", nil, false},
		{"objects.githubusercontent.com", "GET", "/github-production-release-asset/123", "", nil, true},
		{"objects.githubusercontent.com", "PUT", "/x", "", nil, false},
		{"gitlab.com", "GET", "/group/sub/p.git/info/refs", "service=git-upload-pack", nil, true},
		{"gitlab.com", "GET", "/other/p.git/info/refs", "service=git-upload-pack", nil, false},
		{"github.com", "GET", "/someone/lib.git/info/refs", "service=git-upload-pack", []string{"git-read github.com/someone/lib"}, true},
		{"github.com", "POST", "/someone/lib.git/git-receive-pack", "", []string{"git-read github.com/someone/lib"}, false},
		{"github.com", "POST", "/someone/lib.git/git-receive-pack", "", []string{"git-write github.com/someone/*"}, true},
	} {
		d := r.Check(c.host, c.method, c.path, c.query, c.extra...)
		if d.Allowed != c.allowed {
			t.Errorf("%s %s%s: allowed %v (%s), want %v", c.method, c.host, c.path, d.Allowed, d.Why, c.allowed)
		}
	}
	// paths the upstream could read as another repository
	for _, c := range [][2]string{
		{"/contiki-ng/x/../../evil/repo.git/git-receive-pack", ""},
		{"/contiki-ng/x/./y", ""},
		{"/contiki-ng//evil/repo", ""},
		{"/contiki-ng/x/evil/repo", "/contiki-ng%2Fx/evil/repo"},
		{"/contiki-ng/x;/evil", ""},
	} {
		if d := r.CheckRaw("github.com", "GET", c[0], c[1], ""); d.Allowed || d.Repo.Host != "" {
			t.Errorf("%q (%q) allowed or asked about: %+v", c[0], c[1], d)
		}
	}
	if _, acc, _ := Classify("github.com", "GET", "/o/r.git/info/refs", "service=git%2Dreceive%2Dpack"); acc != Write {
		t.Error("an escaped push advertisement counted as a read")
	}
	d := r.Check("github.com", "POST", "/a/b.git/git-receive-pack", "")
	if d.Key() != "git-write github.com/a/b" {
		t.Errorf("key %q", d.Key())
	}
}

func TestParse(t *testing.T) {
	for _, bad := range []string{"", "github", "github.com/../x", "github.com/a//b", "git hub.com/x", "github.com/[/x"} {
		if _, err := ParsePattern(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for in, want := range map[string]string{"git-read  github.com/o/r.git": "git-read github.com/o/r", "git-read github.com/o/r.git": "git-read github.com/o/r",
		"git-write https://gitlab.com/g/p/": "git-write gitlab.com/g/p", "git-read github.com": "", "push github.com/o/r": ""} {
		got, err := ParseKey(in)
		if (want == "") != (err != nil) || got != want {
			t.Errorf("ParseKey(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	var zero *Rules
	if zero.Watches("github.com") || !zero.Empty() {
		t.Error("nil rules watch something")
	}
}
