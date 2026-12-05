package main

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// netEnv is what the init steps touch, so tests can run them against a fake system.
type netEnv struct {
	run     func(name string, args ...string) error // runs a system tool (ip, iptables, ...)
	sysNet  string                                  // /sys/class/net
	inet6   string                                  // /proc/net/if_inet6
	runDir  string                                  // /run/sluss
	caPEM   string                                  // SLUSS_CA_PEM
	caSet   bool                                    // SLUSS_CA_PEM is set
	bundles []string                                // system CA bundles, first existing wins
	homes   []string                                // directories handed to the agent if root owns them
	lchown  func(path string, uid, gid int) error   // os.Lchown
	rootUID uint32                                  // 0 (tests use their own uid)
}

func systemEnv() netEnv {
	ca, caSet := os.LookupEnv("SLUSS_CA_PEM")
	return netEnv{
		run:    runTool,
		sysNet: "/sys/class/net", inet6: "/proc/net/if_inet6", runDir: "/run/sluss",
		caPEM: ca, caSet: caSet,
		bundles: []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"},
		homes:   []string{"/home/node", "/home/node/.cache"},
		lchown:  os.Lchown,
	}
}

// runTool runs a system tool found in the system directories only (never $PATH), with its output on stderr:
// stdout is not ours to write to.
func runTool(name string, args ...string) error {
	var path string
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
			path = p
			break
		}
	}
	if path == "" {
		return fmt.Errorf("%s: not found in /usr/sbin, /sbin, /usr/bin, /bin", name)
	}
	cmd := exec.Command(path, args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(out.String()))
	}
	return nil
}

// Ports the init rules redirect to; tunnel mode listens on them.
const (
	dnsPort         = "5353"
	transparentPort = "3129"
)

// setupNetwork runs init's steps before the capability drop: every interface but lo down, every destination local,
// DNS and TCP redirected to sluss-tunnel, the CA files, and the agent's home on a fresh volume. It stops at the first error; the caller must then exit without running the box.
func setupNetwork(e netEnv) error {
	// a. Every interface except lo down; lo up (local routes need it).
	ents, err := os.ReadDir(e.sysNet)
	if err != nil {
		return fmt.Errorf("list interfaces: %w", err)
	}
	for _, ent := range ents {
		if ent.Name() == "lo" {
			continue
		}
		if err := e.run("ip", "link", "set", ent.Name(), "down"); err != nil {
			return err
		}
	}
	if err := e.run("ip", "link", "set", "lo", "up"); err != nil {
		return err
	}

	// b. Every destination is local: nothing can be routed out, even if a card comes back.
	ipv6, err := hasIPv6(e.inet6)
	if err != nil {
		return err
	}
	if err := e.run("ip", "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", "local"); err != nil {
		return err
	}
	if ipv6 {
		if err := e.run("ip", "-6", "route", "add", "local", "::/0", "dev", "lo", "table", "local"); err != nil {
			return err
		}
	}

	// c. DNS to the stub, loopback untouched, every other TCP connection to the transparent proxy.
	if err := redirect(e, "iptables", "127.0.0.0/8"); err != nil {
		return err
	}
	if ipv6 {
		if err := redirect(e, "ip6tables", "::1/128"); err != nil {
			return err
		}
	}

	// d. The gate's CA, for tools that verify TLS through it.
	if e.caSet {
		if err := writeCA(e); err != nil {
			return err
		}
	}

	// The agent's home: Apple container creates a new named volume as an empty root-owned ext4, which uid 1000
	// cannot write.
	return chownHomes(e)
}

const agentUID = 1000

// chownHomes gives each of e.homes to the agent (1000:1000) when it is a real directory (not a symlink) owned by
// root: that directory only, never recursively. The agent is not running yet, so nothing can swap the path between
// the check and the chown. Without CAP_CHOWN (Docker, where the volume already belongs to the agent) the chown
// fails with EPERM and is skipped, as is a read-only file system.
func chownHomes(e netEnv) error {
	for _, dir := range e.homes {
		st, err := os.Lstat(dir)
		if errors.Is(err, os.ErrNotExist) {
			return nil // nor anything below it
		}
		if err != nil {
			return fmt.Errorf("lstat %s: %w", dir, err)
		}
		if !st.IsDir() { // a symlink or a file: leave it, and do not go below it
			return nil
		}
		if uid, ok := fileUID(st); !ok || uid != e.rootUID {
			continue
		}
		if err := e.lchown(dir, agentUID, agentUID); err != nil {
			if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EROFS) {
				continue
			}
			return fmt.Errorf("chown %s: %w", dir, err)
		}
	}
	return nil
}

// hasIPv6 reports whether the kernel has IPv6 in use: /proc/net/if_inet6 exists and lists at least one address.
// Absent means no IPv6 at all; empty means IPv6 is disabled on every interface (Docker's default for --network
// none), so no IPv6 socket can send anywhere, and the ip6 route and rules would fail on a disabled lo.
func hasIPv6(path string) (bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read %s: %w", path, err)
	}
	return len(bytes.TrimSpace(b)) > 0, nil
}

// redirect installs the nat OUTPUT rules with tool (iptables or ip6tables), or its -legacy variant when the first
// rule fails with the default one (a kernel without nf_tables, say).
func redirect(e netEnv, tool, loopback string) error {
	rules := [][]string{
		{"-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", dnsPort},
		{"-d", loopback, "-j", "RETURN"},
		{"-p", "tcp", "-j", "REDIRECT", "--to-ports", transparentPort},
	}
	args := func(rule []string) []string { return append([]string{"-w", "-t", "nat", "-A", "OUTPUT"}, rule...) }
	if err := e.run(tool, args(rules[0])...); err != nil {
		legacy := tool + "-legacy"
		if err2 := e.run(legacy, args(rules[0])...); err2 != nil {
			return fmt.Errorf("%v; %v", err, err2)
		}
		tool = legacy
	}
	for _, rule := range rules[1:] {
		if err := e.run(tool, args(rule)...); err != nil {
			return err
		}
	}
	return nil
}

// writeCA writes the CA (ca.crt) and the system bundle followed by it (ca-bundle.crt), root-owned and read-only to
// everyone else.
func writeCA(e netEnv) error {
	ca := []byte(strings.TrimSpace(e.caPEM) + "\n")
	if blk, _ := pem.Decode(ca); blk == nil || blk.Type != "CERTIFICATE" {
		return errors.New("SLUSS_CA_PEM is not a PEM certificate")
	}
	var bundle []byte
	for _, p := range e.bundles {
		b, err := os.ReadFile(p)
		if err == nil {
			bundle = b
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read %s: %w", p, err)
		}
	}
	if len(bundle) > 0 && bundle[len(bundle)-1] != '\n' {
		bundle = append(bundle, '\n')
	}
	bundle = append(bundle, ca...)

	if err := os.MkdirAll(e.runDir, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(e.runDir, 0o755); err != nil {
		return err
	}
	for name, data := range map[string][]byte{"ca.crt": ca, "ca-bundle.crt": bundle} {
		if err := writeFile(filepath.Join(e.runDir, name), data); err != nil {
			return err
		}
	}
	return nil
}

func writeFile(path string, data []byte) error {
	_ = os.Remove(path) // never write through whatever was there (a symlink, say)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o644); err != nil { // the umask may have taken bits away
		_ = f.Close()
		return err
	}
	return f.Close()
}
