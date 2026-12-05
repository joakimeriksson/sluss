package sandbox

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var spec = Spec{Image: "sluss/claude:1", Workspace: "/w", StateVolume: "state-p", CacheVolume: "cache",
	Env: map[string]string{"ZED": "z", "ALPHA": "a", "MID": "m"}}

// has reports whether args holds the flag immediately followed by its values.
func has(args []string, seq ...string) bool {
	for i := 0; i+len(seq) <= len(args); i++ {
		if slices.Equal(args[i:i+len(seq)], seq) {
			return true
		}
	}
	return false
}

func count(args []string, s string) int {
	n := 0
	for _, a := range args {
		if a == s {
			n++
		}
	}
	return n
}

// envOrder returns the -e values in order (after HOME).
func envOrder(args []string) []string {
	var out []string
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-e" && !strings.HasPrefix(args[i+1], "HOME=") {
			out = append(out, args[i+1])
		}
	}
	return out
}

// The run line must hold the sandbox's promises, and never fetch an image: a name that is not built here could be
// someone else's on a registry.
func TestDockerArgs(t *testing.T) {
	for _, transparent := range []bool{false, true} {
		s := spec
		s.Transparent = transparent
		args := DockerArgs("sluss-box-x", s)
		for _, want := range [][]string{{"run", "-d", "--rm"}, {"--pull", "never"}, {"--name", "sluss-box-x"},
			{"--label", "sluss=box"}, {"--init"}, {"--network", "none"}, {"--read-only"},
			{"--tmpfs", "/tmp:rw,nosuid,nodev,size=512m"}, {"--cap-drop", "ALL"},
			{"--security-opt", "no-new-privileges"}, {"--pids-limit", "256"}, {"--memory", "2g"}, {"--cpus", "2"},
			{"-e", "HOME=/home/node"},
			{"--mount", "type=bind,src=/w,dst=/work"},
			{"--mount", "type=volume,src=state-p,dst=/home/node"},
			{"--mount", "type=volume,src=cache,dst=/home/node/.cache"}} {
			if !has(args, want...) {
				t.Errorf("transparent=%v: missing %q in %q", transparent, want, args)
			}
		}
		if n := count(args, "--network"); n != 1 {
			t.Errorf("transparent=%v: %d --network flags: %q", transparent, n, args)
		}
		if got := envOrder(args); !slices.Equal(got, []string{"ALPHA=a", "MID=m", "ZED=z"}) {
			t.Errorf("env not sorted: %q", got)
		}
		img := slices.Index(args, "sluss/claude:1")
		if img < 0 || img < slices.Index(args, "--pull") || img < slices.Index(args, "-e") {
			t.Errorf("image must come after every flag: %q", args)
		}
		tailWant := []string{"sleep", "infinity"}
		user, notWant := User, [][]string{{"--cap-add", "NET_ADMIN"}, {"--tmpfs", "/run:rw,nosuid,nodev,size=16m"}}
		if transparent {
			tailWant = []string{TunnelPath, "init"}
			user, notWant = "0:0", nil
			for _, want := range [][]string{{"--cap-add", "NET_ADMIN"}, {"--tmpfs", "/run:rw,nosuid,nodev,size=16m"}} {
				if !has(args, want...) {
					t.Errorf("transparent: missing %q in %q", want, args)
				}
			}
			if n := count(args, "--cap-add"); n != 1 {
				t.Errorf("transparent: only NET_ADMIN may be added: %q", args)
			}
		}
		for _, nw := range notWant {
			if has(args, nw...) {
				t.Errorf("not transparent: unexpected %q", nw)
			}
		}
		if !has(args, "--user", user) || count(args, "--user") != 1 {
			t.Errorf("transparent=%v: want --user %s once: %q", transparent, user, args)
		}
		if !slices.Equal(args[img+1:], tailWant) {
			t.Errorf("transparent=%v: command %q, want %q", transparent, args[img+1:], tailWant)
		}
	}
}

func TestDockerArgsMinimal(t *testing.T) {
	args := DockerArgs("n", Spec{Image: "i", Pids: 1024, CPUs: "4", Memory: "8g"})
	if count(args, "--mount") != 0 {
		t.Errorf("no workspace or volumes, yet: %q", args)
	}
	for _, want := range [][]string{{"--pids-limit", "1024"}, {"--cpus", "4"}, {"--memory", "8g"}} {
		if !has(args, want...) {
			t.Errorf("missing %q in %q", want, args)
		}
	}
}

func TestContainerArgs(t *testing.T) {
	for _, network := range []string{"", "sluss-internal"} {
		s := spec
		s.Transparent = true
		s.Network = network
		args := ContainerArgs("sluss-box-y", s)
		for _, want := range [][]string{{"run", "-d", "--rm"}, {"--name", "sluss-box-y"}, {"--label", "sluss=box"},
			{"--init"}, {"--read-only"}, {"--tmpfs", "/tmp:size=512M,mode=1777"}, {"--tmpfs", "/run:size=16M,mode=0755"},
			{"--cap-drop", "ALL"}, {"--cap-add", "NET_ADMIN"}, {"--ulimit", "nproc=256"}, {"--memory", "2G"},
			{"--cpus", "2"}, {"--user", "0:0"}, {"--no-dns"}, {"-e", "HOME=/home/node"},
			{"--mount", "type=bind,source=/w,target=/work"},
			{"--mount", "type=volume,source=state-p,target=/home/node"},
			{"--mount", "type=volume,source=cache,target=/home/node/.cache"}} {
			if !has(args, want...) {
				t.Errorf("missing %q in %q", want, args)
			}
		}
		if network == "" && count(args, "--network") != 0 {
			t.Errorf("no network asked for: %q", args)
		}
		if network != "" && (!has(args, "--network", network) || count(args, "--network") != 1) {
			t.Errorf("want --network %s once: %q", network, args)
		}
		if count(args, "--cap-add") != 2 || !has(args, "--cap-add", "CHOWN") {
			t.Errorf("only NET_ADMIN and CHOWN (init fixes a new volume's owner, then drops both) may be added: %q", args)
		}
		for _, bad := range []string{"--pull", "--security-opt", "--pids-limit", "--privileged", "--virtualization",
			"--ssh", "--rosetta", "-p", "--publish", "--publish-socket"} {
			if slices.Contains(args, bad) {
				t.Errorf("unexpected %s: %q", bad, args)
			}
		}
		if got := envOrder(args); !slices.Equal(got, []string{"ALPHA=a", "MID=m", "ZED=z"}) {
			t.Errorf("env not sorted: %q", got)
		}
		img := slices.Index(args, "sluss/claude:1")
		if img < 0 || !slices.Equal(args[img+1:], []string{TunnelPath, "init"}) {
			t.Errorf("image then init: %q", args)
		}
	}
}

func TestExecArgs(t *testing.T) {
	env := map[string]string{"B": "2", "A": "1"}
	argv := []string{"claude", "-p", "hi"}
	for _, tty := range []bool{false, true} {
		bin, args, err := ExecArgs(Docker, "sluss-box-z", "", argv, env, tty)
		want := []string{"exec", "-i", "--user", "1000:1000", "-w", "/work", "-e", "A=1", "-e", "B=2", "sluss-box-z", "claude", "-p", "hi"}
		if tty {
			want = slices.Insert(want, 2, "-t")
		}
		if err != nil || bin != "docker" || !slices.Equal(args, want) {
			t.Errorf("docker tty=%v: %s %q %v, want %q", tty, bin, args, err, want)
		}
		bin, args, err = ExecArgs(AppleContainer, "sluss-box-z", "", argv, env, tty)
		want = []string{"exec", "-i", "--user", "1000:1000", "--workdir", "/work", "-e", "A=1", "-e", "B=2", "sluss-box-z", "claude", "-p", "hi"}
		if tty {
			want = slices.Insert(want, 2, "-t")
		}
		if err != nil || bin != "container" || !slices.Equal(args, want) {
			t.Errorf("container tty=%v: %s %q %v, want %q", tty, bin, args, err, want)
		}
	}
	if _, _, err := ExecArgs("podman", "n", "", argv, nil, false); err == nil {
		t.Error("unknown driver accepted")
	}
	if _, _, err := ExecArgs(Docker, "--privileged", "", argv, nil, false); err == nil {
		t.Error("a flag as box name accepted")
	}
	// Box.Command is ExecArgs.
	for _, b := range []*box{{driver: Docker, cli: "docker", name: "n"}, {driver: AppleContainer, cli: "container", name: "n"}} {
		cmd := b.Command(context.Background(), []string{"true"}, env, true)
		bin, args, _ := ExecArgs(b.driver, "n", "", []string{"true"}, env, true)
		if !slices.Equal(cmd.Args, append([]string{bin}, args...)) {
			t.Errorf("%s: %q", b.driver, cmd.Args)
		}
	}
}

// fake replaces runCmd: it records every command and answers with respond.
type fake struct {
	mu      sync.Mutex
	calls   [][]string
	respond func(args []string) ([]byte, error)
}

func (f *fake) install(t *testing.T) {
	old, oldT, oldP := runCmd, readyTimeout, pollEvery
	readyTimeout, pollEvery = 300*time.Millisecond, 5*time.Millisecond
	runCmd = func(_ context.Context, cli string, args ...string) ([]byte, error) {
		f.mu.Lock()
		f.calls = append(f.calls, append([]string{cli}, args...))
		f.mu.Unlock()
		return f.respond(append([]string{cli}, args...))
	}
	t.Cleanup(func() { runCmd, readyTimeout, pollEvery = old, oldT, oldP })
}

func (f *fake) called(prefix ...string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if len(c) >= len(prefix) && slices.Equal(c[:len(prefix)], prefix) {
			return true
		}
	}
	return false
}

var errExit = errors.New("exit status 1")

func TestStartRefuses(t *testing.T) {
	f := &fake{respond: func([]string) ([]byte, error) { return nil, nil }}
	f.install(t)
	ctx := context.Background()
	if _, err := Start(ctx, "podman", Spec{Image: "i", Transparent: true}); err == nil {
		t.Error("unknown driver accepted")
	}
	if _, err := Start(ctx, "", Spec{Image: "i"}); err == nil {
		t.Error("empty driver accepted")
	}
	if _, err := Start(ctx, AppleContainer, Spec{Image: "i"}); err == nil {
		t.Error("apple-container without Transparent accepted")
	}
	for _, s := range []Spec{{}, {Image: "i", Workspace: "rel"}, {Image: "i", Workspace: "/a,b"},
		{Image: "i", StateVolume: "x,dst=/etc"}, {Image: "i", CacheVolume: "/host"}} {
		if _, err := Start(ctx, Docker, s); err == nil {
			t.Errorf("accepted %+v", s)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("refused specs must run nothing: %q", f.calls)
	}
}

func TestStartAppleNeverPulls(t *testing.T) {
	f := &fake{respond: func(a []string) ([]byte, error) {
		if a[1] == "image" {
			return []byte("not found"), errExit
		}
		return nil, nil
	}}
	f.install(t)
	_, err := Start(context.Background(), AppleContainer, Spec{Image: "sluss/claude:1", Transparent: true})
	if err == nil || !strings.Contains(err.Error(), "never pulled") {
		t.Fatalf("missing image: %v", err)
	}
	if f.called("container", "run") {
		t.Error("ran with a missing image")
	}
}

func TestStartAppleReady(t *testing.T) {
	f := &fake{respond: func(a []string) ([]byte, error) {
		switch a[1] {
		case "volume":
			if a[2] == "inspect" && a[3] == "state-p" {
				return nil, nil // exists
			}
			if a[2] == "inspect" {
				return nil, errExit
			}
		case "logs":
			return []byte("starting\nsluss-tunnel init: network ready\n"), nil
		}
		return nil, nil
	}}
	f.install(t)
	b, err := Start(context.Background(), AppleContainer, spec2(true))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.Name(), "sluss-box-") || len(b.Name()) != len("sluss-box-")+12 {
		t.Errorf("name %q", b.Name())
	}
	if !f.called("container", "image", "inspect", "sluss/claude:1") || !f.called("container", "volume", "create", "cache") {
		t.Errorf("calls: %q", f.calls)
	}
	if f.called("container", "volume", "create", "state-p") {
		t.Error("recreated an existing volume")
	}
	if f.called("container", "stop") {
		t.Error("stopped a ready box")
	}
	b.Stop()
	if !f.called("container", "stop", b.Name()) || !f.called("container", "delete", "--force", b.Name()) {
		t.Errorf("stop: %q", f.calls)
	}
}

func spec2(transparent bool) Spec {
	s := spec
	s.Transparent = transparent
	return s
}

// A box whose init never says ready (or dies) is removed, never handed out.
func TestStartNotReady(t *testing.T) {
	cases := map[string]struct {
		driver  string
		respond func(a []string) ([]byte, error)
		want    string
	}{
		"docker timeout": {Docker, func(a []string) ([]byte, error) {
			if a[1] == "inspect" {
				return []byte("true\n"), nil
			}
			return []byte("iptables: something\n"), nil
		}, "within"},
		"docker exited": {Docker, func(a []string) ([]byte, error) {
			if a[1] == "inspect" {
				return []byte("false\n"), nil
			}
			return []byte("sluss-tunnel init: iptables failed\n"), nil
		}, "exited"},
		"docker gone": {Docker, func(a []string) ([]byte, error) {
			if a[1] == "inspect" || a[1] == "logs" {
				return []byte("No such container"), errExit
			}
			return nil, nil
		}, "exited"},
		"apple stopped": {AppleContainer, func(a []string) ([]byte, error) {
			if a[1] == "inspect" {
				return []byte(`[{"status":{"state":"stopped"}}]`), nil
			}
			return nil, nil
		}, "exited"},
		"apple timeout": {AppleContainer, func(a []string) ([]byte, error) {
			if a[1] == "inspect" {
				return []byte(`[{"status":{"state":"running"}}]`), nil
			}
			return nil, nil
		}, "within"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := &fake{respond: c.respond}
			f.install(t)
			b, err := Start(context.Background(), c.driver, spec2(true))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, %v; want error with %q", b, err, c.want)
			}
			stopped := f.called("docker", "rm", "-f") || f.called("container", "delete", "--force")
			if !stopped {
				t.Errorf("not removed: %q", f.calls)
			}
		})
	}
}

func TestStartDocker(t *testing.T) {
	// Without Transparent there is no init to wait for.
	f := &fake{respond: func(a []string) ([]byte, error) { return []byte("abc123\n"), nil }}
	f.install(t)
	b, err := Start(context.Background(), Docker, spec2(false))
	if err != nil {
		t.Fatal(err)
	}
	if f.called("docker", "logs") || !f.called("docker", "run", "-d") {
		t.Errorf("calls: %q", f.calls)
	}
	b.Stop()
	if !f.called("docker", "rm", "-f", b.Name()) {
		t.Errorf("stop: %q", f.calls)
	}

	// With Transparent: ready after a couple of polls.
	polls := 0
	f2 := &fake{respond: func(a []string) ([]byte, error) {
		switch a[1] {
		case "logs":
			polls++
			if polls > 2 {
				return []byte("sluss-tunnel init: network ready\n"), nil
			}
			return nil, nil
		case "inspect":
			return []byte("true\n"), nil
		}
		return nil, nil
	}}
	f2.install(t)
	if _, err := Start(context.Background(), Docker, spec2(true)); err != nil {
		t.Fatal(err)
	}
	if f2.called("docker", "rm") {
		t.Error("removed a ready box")
	}

	// docker run fails: error, and nothing left behind.
	f3 := &fake{respond: func(a []string) ([]byte, error) {
		if a[1] == "run" {
			return []byte("Unable to find image 'sluss/claude:1' locally"), errExit
		}
		return nil, nil
	}}
	f3.install(t)
	if _, err := Start(context.Background(), Docker, spec2(false)); err == nil || !strings.Contains(err.Error(), "Unable to find") {
		t.Errorf("docker run failure: %v", err)
	}
}

func TestAppleRunning(t *testing.T) {
	for in, want := range map[string]bool{
		`[{"status":{"state":"running","networks":[]}}]`: true,
		`[{"status":{"state":"stopped"}}]`:               false,
		`[{"status":"running"}]`:                         true,
		`[]`:                                             false,
		`garbage`:                                        false,
	} {
		if got := appleRunning([]byte(in)); got != want {
			t.Errorf("%s: %v", in, got)
		}
	}
}
