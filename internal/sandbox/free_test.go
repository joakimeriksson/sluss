package sandbox

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestDockerArgsFree(t *testing.T) {
	s := spec2(true)
	locked := DockerArgs("n", s)
	s.Free = true
	free := DockerArgs("n", s)
	if !slices.Contains(locked, "--read-only") || slices.Contains(free, "--read-only") {
		t.Errorf("read-only root: locked %v, free %v", slices.Contains(locked, "--read-only"), !slices.Contains(free, "--read-only"))
	}
	caps := func(args []string) []string {
		var c []string
		for i, a := range args {
			if a == "--cap-add" {
				c = append(c, args[i+1])
			}
		}
		return c
	}
	if got := caps(locked); !slices.Equal(got, []string{"NET_ADMIN"}) {
		t.Errorf("locked caps %q", got)
	}
	got := caps(free)
	for _, c := range []string{"CHOWN", "DAC_OVERRIDE", "SETUID", "SETGID", "FOWNER"} {
		if !slices.Contains(got, c) {
			t.Errorf("free box lacks %s: %q", c, got)
		}
	}
	for _, c := range []string{"SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_RAW", "MKNOD", "ALL"} {
		if slices.Contains(got, c) {
			t.Errorf("free box has %s", c)
		}
	}
	j := strings.Join(free, " ")
	for _, must := range []string{"--network none", "--cap-drop ALL", "no-new-privileges", "--pull never"} {
		if !strings.Contains(j, must) {
			t.Errorf("free box lost %q: %s", must, j)
		}
	}
}

func TestExecArgsUser(t *testing.T) {
	_, args, err := ExecArgs(Docker, "n", Root, []string{"true"}, nil, false)
	if err != nil || !strings.Contains(strings.Join(args, " "), "--user 0:0") {
		t.Errorf("root: %q %v", args, err)
	}
	if _, _, err := ExecArgs(Docker, "n", "0", []string{"true"}, nil, false); err == nil {
		t.Error("an unknown user accepted")
	}
}

// A free VM box: writable root, the package manager's capabilities and SETPCAP (for as-root), still nothing that
// configures a network beyond init's NET_ADMIN, still the internal network.
func TestContainerArgsFree(t *testing.T) {
	s := spec2(true)
	s.Network = "sluss-internal"
	locked := ContainerArgs("n", s)
	s.Free = true
	free := ContainerArgs("n", s)
	if !slices.Contains(locked, "--read-only") || slices.Contains(free, "--read-only") {
		t.Errorf("read-only root: locked %v, free %v", slices.Contains(locked, "--read-only"), slices.Contains(free, "--read-only"))
	}
	j := strings.Join(free, " ")
	for _, must := range []string{"--cap-drop ALL", "--cap-add SETPCAP", "--cap-add SETUID", "--network sluss-internal", "--no-dns"} {
		if !strings.Contains(j, must) {
			t.Errorf("free VM box lacks %q: %s", must, j)
		}
	}
	for _, c := range []string{"SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_RAW", "MKNOD"} {
		if strings.Contains(j, "--cap-add "+c) {
			t.Errorf("free VM box has %s", c)
		}
	}
	if strings.Count(j, "--cap-add CHOWN") != 1 {
		t.Errorf("CHOWN added twice: %s", j)
	}
}

func TestSaveAsNeedsFree(t *testing.T) {
	f := &fake{respond: func([]string) ([]byte, error) { return nil, nil }}
	f.install(t)
	s := spec2(true)
	s.SaveAs = "sluss-saved/x:latest"
	if _, err := Start(context.Background(), Docker, s); err == nil {
		t.Error("SaveAs without Free accepted")
	}
}

// A free box starts from its saved image when there is one, runs commands as root, and is saved (with a report of
// what changed) when it stops; -fresh starts from the agent's image.
func TestFreeBoxSaved(t *testing.T) {
	saved := false
	pkgs := "bash\ngit\n"
	f := &fake{respond: func(a []string) ([]byte, error) {
		switch {
		case a[1] == "image" && a[2] == "inspect" && len(a) == 4: // does the saved image exist?
			if saved {
				return []byte("[]"), nil
			}
			return []byte("No such image"), errExit
		case a[1] == "image" && a[2] == "inspect" && strings.Contains(a[4], "Size"):
			return []byte("123456 4\n"), nil
		case a[1] == "image" && a[2] == "inspect":
			return []byte("3\n"), nil
		case a[1] == "logs":
			return []byte(ReadyLine + "\n"), nil
		case a[1] == "inspect":
			return []byte("true\n"), nil
		case a[1] == "exec" && slices.Contains(a, "dpkg-query"):
			return []byte(pkgs), nil
		case a[1] == "diff":
			return []byte("C /usr\nA /usr/bin/java\nA /usr/lib/jvm/x\nA /usr/lib/jvm/y\nC /etc/alternatives\n"), nil
		case a[1] == "commit":
			saved = true
		}
		return nil, nil
	}}
	f.install(t)
	s := spec2(true)
	s.Free, s.SaveAs = true, "sluss-saved/claude-free-abc:latest"
	var info StartInfo
	var rep SaveReport
	s.OnStart = func(i StartInfo) { info = i }
	s.OnSave = func(r SaveReport) { rep = r }

	b, err := Start(context.Background(), Docker, s)
	if err != nil {
		t.Fatal(err)
	}
	if info.Resumed || info.Image != spec.Image || info.User != Root {
		t.Errorf("first start: %+v", info)
	}
	if args := b.Command(context.Background(), []string{"id"}, nil, false).Args; !strings.Contains(strings.Join(args, " "), "--user 0:0") {
		t.Errorf("commands not as root: %q", args)
	}
	pkgs = "bash\ngit\nopenjdk-17-jdk\n"
	b.Stop()
	if !f.called("docker", "commit", "--pause=true", b.Name(), s.SaveAs) {
		t.Fatalf("not saved: %q", f.calls)
	}
	if !rep.Saved || rep.Changed != 5 || !slices.Equal(rep.Added, []string{"openjdk-17-jdk"}) || rep.Size != 123456 ||
		len(rep.Where) == 0 || rep.Where[0] != "/usr/lib (2)" {
		t.Errorf("report: %+v", rep)
	}

	// Next session: from the saved image.
	b2, err := Start(context.Background(), Docker, s)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Resumed || info.Image != s.SaveAs {
		t.Errorf("second start: %+v", info)
	}
	b2.Stop()

	// -fresh: from the agent's image again.
	s.Fresh = true
	if _, err := Start(context.Background(), Docker, s); err != nil {
		t.Fatal(err)
	}
	if info.Resumed || info.Image != spec.Image {
		t.Errorf("fresh start: %+v", info)
	}
}

func TestSummarizeDiff(t *testing.T) {
	n, where := summarizeDiff("A /a\nA /usr/lib/x/y\nA /usr/lib/z\nC /usr/bin\n\n")
	if n != 4 || where[0] != "/usr/lib (2)" {
		t.Errorf("%d %q", n, where)
	}
}
