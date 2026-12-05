package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

const testCA = `-----BEGIN CERTIFICATE-----
MIIBszCCAVmgAwIBAgIUU2x1c3NUZXN0Q0E=
-----END CERTIFICATE-----`

type fakeSystem struct {
	cmds []string
	fail func(cmd string) bool
}

func (f *fakeSystem) run(name string, args ...string) error {
	cmd := strings.Join(append([]string{name}, args...), " ")
	f.cmds = append(f.cmds, cmd)
	if f.fail != nil && f.fail(cmd) {
		return errors.New("failed: " + cmd)
	}
	return nil
}

func testEnv(t *testing.T, inet6 string, f *fakeSystem) netEnv {
	t.Helper()
	dir := t.TempDir()
	sys := filepath.Join(dir, "net")
	for _, ifc := range []string{"eth0", "lo", "wlan0"} {
		if err := os.MkdirAll(filepath.Join(sys, ifc), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	e := netEnv{run: f.run, sysNet: sys, inet6: filepath.Join(dir, "if_inet6"), runDir: filepath.Join(dir, "run", "sluss"),
		lchown: func(string, int, int) error { t.Error("unexpected chown"); return nil }}
	if inet6 != "-" {
		if err := os.WriteFile(e.inet6, []byte(inet6), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

var v4Cmds = []string{
	"ip link set eth0 down",
	"ip link set wlan0 down",
	"ip link set lo up",
	"ip route add local 0.0.0.0/0 dev lo table local",
}

func iptables(tool, loopback string) []string {
	return []string{
		tool + " -w -t nat -A OUTPUT -p udp --dport 53 -j REDIRECT --to-ports 5353",
		tool + " -w -t nat -A OUTPUT -d " + loopback + " -j RETURN",
		tool + " -w -t nat -A OUTPUT -p tcp -j REDIRECT --to-ports 3129",
	}
}

func TestSetupNetworkIPv4Only(t *testing.T) {
	for _, inet6 := range []string{"-", ""} { // absent, or no IPv6 address anywhere
		f := &fakeSystem{}
		if err := setupNetwork(testEnv(t, inet6, f)); err != nil {
			t.Fatal(err)
		}
		want := append(append([]string{}, v4Cmds...), iptables("iptables", "127.0.0.0/8")...)
		if !reflect.DeepEqual(f.cmds, want) {
			t.Errorf("if_inet6 %q:\n got %q\nwant %q", inet6, f.cmds, want)
		}
	}
}

func TestSetupNetworkIPv6AndLegacy(t *testing.T) {
	f := &fakeSystem{fail: func(cmd string) bool { return strings.HasPrefix(cmd, "iptables -w") }}
	e := testEnv(t, "00000000000000000000000000000001 01 80 10 80       lo\n", f)
	if err := setupNetwork(e); err != nil {
		t.Fatal(err)
	}
	want := append([]string{}, v4Cmds[:4]...)
	want = append(want, "ip -6 route add local ::/0 dev lo table local")
	want = append(want, iptables("iptables", "127.0.0.0/8")[0]) // fails: fall back to legacy
	want = append(want, iptables("iptables-legacy", "127.0.0.0/8")...)
	want = append(want, iptables("ip6tables", "::1/128")...)
	if !reflect.DeepEqual(f.cmds, want) {
		t.Errorf("\n got %q\nwant %q", f.cmds, want)
	}
}

func TestSetupNetworkFailsClosed(t *testing.T) {
	steps := append(append([]string{}, v4Cmds...), iptables("iptables", "127.0.0.0/8")...)
	for _, failing := range steps {
		f := &fakeSystem{fail: func(cmd string) bool {
			return cmd == failing || strings.HasPrefix(cmd, "iptables-legacy") && strings.HasPrefix(failing, "iptables")
		}}
		e := testEnv(t, "-", f)
		e.caSet, e.caPEM = true, testCA
		if err := setupNetwork(e); err == nil {
			t.Errorf("%s failed, setup succeeded", failing)
		}
		if _, err := os.Stat(e.runDir); err == nil {
			t.Errorf("%s failed, later steps still ran", failing)
		}
	}
	// No interface list: fail.
	f := &fakeSystem{}
	e := testEnv(t, "-", f)
	e.sysNet = filepath.Join(e.sysNet, "missing")
	if err := setupNetwork(e); err == nil || len(f.cmds) != 0 {
		t.Errorf("missing /sys/class/net: %v, ran %q", err, f.cmds)
	}
	// A broken CA fails too.
	e = testEnv(t, "-", &fakeSystem{})
	e.caSet, e.caPEM = true, "not a certificate"
	if err := setupNetwork(e); err == nil {
		t.Error("bad CA accepted")
	}
}

func TestWriteCA(t *testing.T) {
	e := testEnv(t, "-", &fakeSystem{})
	e.caSet, e.caPEM = true, testCA+"\n\n"
	dir := t.TempDir()
	sysBundle := filepath.Join(dir, "system.pem")
	if err := os.WriteFile(sysBundle, []byte("SYSTEM CERTS"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.bundles = []string{filepath.Join(dir, "missing.pem"), sysBundle}
	if err := setupNetwork(e); err != nil {
		t.Fatal(err)
	}
	ca, _ := os.ReadFile(filepath.Join(e.runDir, "ca.crt"))
	bundle, _ := os.ReadFile(filepath.Join(e.runDir, "ca-bundle.crt"))
	if string(ca) != testCA+"\n" {
		t.Errorf("ca.crt = %q", ca)
	}
	if string(bundle) != "SYSTEM CERTS\n"+testCA+"\n" {
		t.Errorf("ca-bundle.crt = %q", bundle)
	}
	for path, mode := range map[string]os.FileMode{e.runDir: 0o755 | os.ModeDir,
		filepath.Join(e.runDir, "ca.crt"): 0o644, filepath.Join(e.runDir, "ca-bundle.crt"): 0o644} {
		if st, err := os.Stat(path); err != nil || st.Mode() != mode {
			t.Errorf("%s: mode %v, want %v (%v)", path, st.Mode(), mode, err)
		}
	}
	// No system bundle at all: the bundle is the CA alone.
	e.bundles = []string{filepath.Join(dir, "missing.pem")}
	if err := writeCA(e); err != nil {
		t.Fatal(err)
	}
	if bundle, _ := os.ReadFile(filepath.Join(e.runDir, "ca-bundle.crt")); string(bundle) != testCA+"\n" {
		t.Errorf("CA-only bundle = %q", bundle)
	}
}

func TestChownHomes(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home", "node")
	cache := filepath.Join(home, ".cache")
	if err := os.MkdirAll(cache, 0o755); err != nil {
		t.Fatal(err)
	}
	var chowned []string
	e := netEnv{homes: []string{home, cache}, rootUID: uint32(os.Getuid()),
		lchown: func(p string, uid, gid int) error {
			if uid != 1000 || gid != 1000 {
				t.Errorf("chown %s to %d:%d", p, uid, gid)
			}
			chowned = append(chowned, p)
			return nil
		}}
	if err := chownHomes(e); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(chowned, []string{home, cache}) {
		t.Errorf("chowned %q", chowned)
	}

	// Not owned by "root": left alone.
	chowned = nil
	e.rootUID = uint32(os.Getuid()) + 1
	if err := chownHomes(e); err != nil || len(chowned) != 0 {
		t.Errorf("foreign owner: %v, chowned %q", err, chowned)
	}

	// A symlinked home: neither it nor anything below it.
	e.rootUID = uint32(os.Getuid())
	link := filepath.Join(dir, "link")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	chowned = nil
	e.homes = []string{link, filepath.Join(link, ".cache")}
	if err := chownHomes(e); err != nil || len(chowned) != 0 {
		t.Errorf("symlink: %v, chowned %q", err, chowned)
	}

	// Missing: nothing to do.
	e.homes = []string{filepath.Join(dir, "nope"), filepath.Join(dir, "nope", ".cache")}
	if err := chownHomes(e); err != nil || len(chowned) != 0 {
		t.Errorf("missing: %v, chowned %q", err, chowned)
	}

	// EPERM (Docker without CAP_CHOWN): skipped; any other error fails closed.
	e.homes = []string{home}
	e.lchown = func(string, int, int) error { return &os.PathError{Op: "lchown", Path: home, Err: syscall.EPERM} }
	if err := chownHomes(e); err != nil {
		t.Errorf("EPERM: %v", err)
	}
	e.lchown = func(string, int, int) error { return &os.PathError{Op: "lchown", Path: home, Err: syscall.EIO} }
	if err := chownHomes(e); err == nil {
		t.Error("EIO ignored")
	}
}
