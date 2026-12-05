// Package sandbox starts the boxes agents run in, and nothing else decides how. sluss chooses the image, the one
// workspace that is mounted, the state volume (the agent's settings and history), an optional shared cache volume
// and the limits; the root file system is read-only, capabilities are dropped, and every command the agent runs is
// uid 1000 in /work. Nothing from the host is mounted except the workspace: not the home folder, not the Docker
// socket, not any keys.
//
// Two drivers, both through their command-line tools so sluss links no container library:
//
//   - "docker" (Docker Desktop, Colima, Docker Engine): --network none, so the only way out is the tunnel sluss runs
//     into the box. With Spec.Transparent the main process is `sluss-tunnel init`, which starts as root with
//     NET_ADMIN only, catches all TCP and answers DNS locally, then drops to nobody.
//   - "apple-container" (github.com/apple/container, macOS 26+): every box is a small VM with a real network card,
//     so Transparent is required: init takes that card down and catches everything, exactly as with Docker.
//
// With Transparent a box is only handed out after init has reported "sluss-tunnel init: network ready"; a box whose
// network is half configured is removed, never used.
package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Drivers.
const (
	Docker         = "docker"
	AppleContainer = "apple-container"
)

const (
	// ReadyLine is what `sluss-tunnel init` prints (to stdout or stderr) once the box's network is fully set up.
	ReadyLine = "sluss-tunnel init: network ready"
	// TunnelPath is where the image has sluss-tunnel.
	TunnelPath = "/opt/sluss/sluss-tunnel"
	// User is who every command in a box runs as (the image's `node`), whatever the main process is.
	User = "1000:1000"
	// Root is who every command in a free box runs as (Spec.Free).
	Root = "0:0"
	// Label marks every box, so leftovers can be found.
	Label = "sluss=box"
)

// Spec is everything that decides what a sandbox can see.
type Spec struct {
	Image       string
	Workspace   string            // host folder, mounted read-write at /work ("" for none)
	StateVolume string            // named volume at /home/node (per project: the agent's settings and history)
	CacheVolume string            // optional named volume at /home/node/.cache (shared build caches)
	Env         map[string]string // container environment (never secrets: surrogates only)
	CPUs        string            // e.g. "2" (default 2)
	Memory      string            // e.g. "2g" (default 2g)
	Pids        int               // process limit (default 256; builds need more)
	// Transparent starts the box with `sluss-tunnel init` (root + NET_ADMIN only, then it drops to nobody): all TCP
	// is caught, DNS is answered locally. Without it (docker only) the box runs `sleep infinity` as uid 1000 and only
	// programs that honour HTTPS_PROXY get out.
	Transparent bool
	Network     string // apple-container only: the network to attach (an --internal one); "" = the driver's default
	// Mounts are parts of the workspace mounted again on top of /work, in order (parents first): read-only ones keep
	// files the host's tools run (.git/config, .claude, …) out of the agent's reach; a read-write one makes a folder a
	// mount point, so it cannot be renamed away (.git, with read-only parts inside).
	Mounts []Mount
	// Folders are more host folders in the box, each at /projects/<Name> (other repositories a project needs), with
	// their own protection mounts; a read-only one needs none.
	Folders []Folder

	// Free lets the agent run as root in the box and change it: the root file system is writable and the box has
	// the capabilities a package manager needs (apt, dpkg, npm -g). The agent is started through `sluss-tunnel
	// as-root`, which takes every other capability away for good (bounding set), above all NET_ADMIN and NET_RAW:
	// root cannot configure a network. The walls stay: in Docker --network none (no card at all); in Apple's
	// container the VM's card on the internal network, switched off by init, which root cannot switch on again;
	// the project and the volumes are the only host files; the protected files stay read-only mounts (no
	// CAP_SYS_ADMIN to unmount them); the limits. What it adds is attack surface towards the kernel the box runs on:
	// Docker's shared VM, or (Apple) the box's own VM, which is why a VM is the better place for it.
	Free bool
	// SaveAs (Free) is the image a free box is saved to when it stops, and started from the next time
	// unless Fresh: what the agent installed stays, per project and agent.
	SaveAs string
	Fresh  bool
	// OnStart and OnSave report what happened (the image used, what a free box changed); both optional.
	OnStart func(StartInfo)
	OnSave  func(SaveReport)
}

// StartInfo is how a box was started.
type StartInfo struct {
	Image   string // the image it runs
	Resumed bool   // a free box started from its saved image
	User    string // who the agent's commands run as
}

// SaveReport is what a free box changed and whether it was saved for the next session.
type SaveReport struct {
	Image    string   `json:"image"`
	Saved    bool     `json:"saved"`
	Error    string   `json:"error,omitempty"`
	Changed  int      `json:"changed"`            // files added, changed or removed outside the mounts
	Where    []string `json:"where,omitempty"`    // where most of them are: "/usr/lib (812)"
	Added    []string `json:"added,omitempty"`    // Debian packages installed during the session
	Removed  []string `json:"removed,omitempty"`  // Debian packages removed
	Size     int64    `json:"size,omitempty"`     // the saved image, bytes
	Layers   int      `json:"layers,omitempty"`   // the saved image's layers (Docker allows 127)
	Duration string   `json:"duration,omitempty"` // how long saving took
}

// freeCaps are what package managers need as root: file ownership and modes (dpkg), switching to apt's sandbox user
// (setuid/setgid), signals to their own children, low ports for dev servers. Not NET_ADMIN beyond init's, not
// SYS_ADMIN (mounts), SYS_PTRACE, SYS_MODULE, MKNOD or NET_RAW.
//
// SETPCAP is there only for `sluss-tunnel as-root`, which starts the agent: it uses it to drop every capability but
// these (NET_ADMIN, NET_RAW, SETPCAP itself) from the bounding set for good, before the agent runs.
var freeCaps = []string{"CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "SETUID", "SETGID", "KILL", "NET_BIND_SERVICE", "SETPCAP"}

// maxLayers is the most layers a saved image may have before saving stops (Docker's limit is 127): start with
// -fresh then.
const maxLayers = 120

// Folder is another host folder in the box, at /projects/<Name> (or Target).
type Folder struct {
	Host     string
	Name     string
	Target   string // where it is in the box; "" = /projects/<Name>. Only SharedTarget or InboxTarget otherwise.
	ReadOnly bool
	Mounts   []Mount // inside it, as Spec.Mounts (ignored when ReadOnly: all of it is read-only)
}

// SharedTarget is where the folder every box shares is.
const SharedTarget = "/shared"

// InboxTarget is where a box has its inbox: the files the person gives it for a while (read-only).
const InboxTarget = "/inbox"

func (f Folder) target() string {
	if f.Target != "" {
		return f.Target
	}
	return FolderTarget(f.Name)
}

// FolderTarget is where a Folder is in the box.
func FolderTarget(name string) string { return "/projects/" + name }

// bind is one bind mount.
type bind struct {
	src, dst string
	ro       bool
}

// binds are the bind mounts of a spec, in order: the workspace, its protection mounts, then every folder and its own.
func binds(s Spec) []bind {
	var out []bind
	add := func(src, dst string, ro bool, ms []Mount) {
		out = append(out, bind{src, dst, ro})
		if ro {
			return
		}
		for _, m := range ms {
			out = append(out, bind{path.Join(src, m.Rel), path.Join(dst, m.Rel), m.ReadOnly})
		}
	}
	if s.Workspace != "" {
		add(s.Workspace, "/work", false, s.Mounts)
	}
	for _, f := range s.Folders {
		add(f.Host, f.target(), f.ReadOnly, f.Mounts)
	}
	return out
}

// Mount is a path inside the workspace (relative, slash-separated) mounted again at /work/<Rel>.
type Mount struct {
	Rel      string
	ReadOnly bool
}

// Box is a running sandbox.
type Box interface {
	Name() string
	// Command returns an unstarted command that runs argv inside the sandbox, always as uid:gid 1000:1000 in /work
	// (with Transparent the box's main process is root, so this is never left to the image). tty is only for a
	// person at a terminal (the login).
	Command(ctx context.Context, argv []string, env map[string]string, tty bool) *exec.Cmd
	Stop()
}

var (
	readyTimeout = 10 * time.Second
	pollEvery    = 100 * time.Millisecond
	// runCmd runs a driver command and returns its combined output (replaced in tests).
	runCmd = func(ctx context.Context, cli string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, cli, args...).CombinedOutput()
	}
)

func defaults(s Spec) (cpus, mem string, pids int) {
	cpus, mem, pids = s.CPUs, s.Memory, s.Pids
	if cpus == "" {
		cpus = "2"
	}
	if mem == "" {
		mem = "2g"
	}
	if pids <= 0 {
		pids = 256
	}
	return
}

// DockerArgs is the docker run command line for a spec (exported for tests and for `sluss check`).
func DockerArgs(name string, s Spec) []string {
	cpus, mem, pids := defaults(s)
	// --pull never: only an image built here; a missing one must never be fetched from a registry (Docker Hub
	// would happily serve someone else's "sluss/..." image).
	args := []string{"run", "-d", "--rm", "--pull", "never", "--name", name, "--label", Label, "--init",
		"--network", "none"}
	if !s.Free {
		args = append(args, "--read-only")
	}
	args = append(args, "--tmpfs", "/tmp:rw,nosuid,nodev,size=512m")
	if s.Transparent {
		args = append(args, "--tmpfs", "/run:rw,nosuid,nodev,size=16m")
	}
	args = append(args, "--cap-drop", "ALL")
	if s.Transparent {
		args = append(args, "--cap-add", "NET_ADMIN")
	}
	if s.Free {
		for _, c := range freeCaps {
			args = append(args, "--cap-add", c)
		}
	}
	args = append(args, "--security-opt", "no-new-privileges", "--pids-limit", fmt.Sprint(pids),
		"--memory", mem, "--cpus", cpus)
	if s.Transparent {
		args = append(args, "--user", "0:0")
	} else {
		args = append(args, "--user", User)
	}
	args = append(args, "-e", "HOME=/home/node")
	for _, b := range binds(s) {
		opt := ""
		if b.ro {
			opt = ",readonly"
		}
		args = append(args, "--mount", "type=bind,src="+b.src+",dst="+b.dst+opt)
	}
	if s.StateVolume != "" {
		args = append(args, "--mount", "type=volume,src="+s.StateVolume+",dst=/home/node")
	}
	if s.CacheVolume != "" {
		args = append(args, "--mount", "type=volume,src="+s.CacheVolume+",dst=/home/node/.cache")
	}
	for _, k := range sortedKeys(s.Env) {
		args = append(args, "-e", k+"="+s.Env[k])
	}
	if s.Transparent {
		return append(args, s.Image, TunnelPath, "init")
	}
	return append(args, s.Image, "sleep", "infinity")
}

// ContainerArgs is the `container run` command line (Apple's container) for a spec. It is always transparent: the
// VM has a real network card, which only `sluss-tunnel init` takes down.
//
// Docker hardening that `container run` has no flag for (docs/command-reference.md, apple/container main, 2026-12):
//   - --pull never: `container run` pulls a missing image. Start checks with `container image inspect` first and
//     refuses, but the check and the run are two commands.
//   - --pids-limit: none. --ulimit nproc=<Pids> is used instead; it is RLIMIT_NPROC for the box's init process
//     (per uid, not enforced for root, and whether exec'd processes inherit it is not documented): best effort.
//   - --security-opt no-new-privileges (and seccomp/AppArmor profiles): none. The image strips every setuid/setgid
//     bit and file capability instead, so uid 1000 has nothing to raise itself with.
//   - --network none: none; the box joins Spec.Network (or the default network) and init takes the card down.
//   - tmpfs nosuid,nodev: --tmpfs takes only size and mode.
//
// The VM boundary itself is stronger than a shared-kernel container: each box has its own kernel.
func ContainerArgs(name string, s Spec) []string {
	cpus, mem, pids := defaults(s)
	args := []string{"run", "-d", "--rm", "--name", name, "--label", Label, "--init"}
	if !s.Free {
		args = append(args, "--read-only")
	}
	args = append(args, "--tmpfs", "/tmp:size=512M,mode=1777", "--tmpfs", "/run:size=16M,mode=0755",
		"--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "CHOWN")
	if s.Free {
		for _, c := range freeCaps {
			if c != "CHOWN" {
				args = append(args, "--cap-add", c)
			}
		}
	}
	args = append(args, "--ulimit", fmt.Sprintf("nproc=%d", pids),
		"--memory", strings.ToUpper(mem), "--cpus", cpus, "--user", "0:0", "--no-dns")
	if s.Network != "" {
		args = append(args, "--network", s.Network)
	}
	args = append(args, "-e", "HOME=/home/node")
	for _, b := range binds(s) {
		opt := ""
		if b.ro {
			opt = ",readonly"
		}
		args = append(args, "--mount", "type=bind,source="+b.src+",target="+b.dst+opt)
	}
	if s.StateVolume != "" {
		args = append(args, "--mount", "type=volume,source="+s.StateVolume+",target=/home/node")
	}
	if s.CacheVolume != "" {
		args = append(args, "--mount", "type=volume,source="+s.CacheVolume+",target=/home/node/.cache")
	}
	for _, k := range sortedKeys(s.Env) {
		args = append(args, "-e", k+"="+s.Env[k])
	}
	return append(args, s.Image, TunnelPath, "init")
}

// Start starts a sandbox with a driver ("docker" or "apple-container") and returns when it runs (with Transparent:
// when its network is ready).
func Start(ctx context.Context, driver string, s Spec) (Box, error) {
	var cli string
	switch driver {
	case Docker:
		cli = "docker"
	case AppleContainer:
		cli = "container"
		if !s.Transparent {
			return nil, errors.New("sandbox: apple-container needs Transparent (the VM has a network card only sluss-tunnel init takes down)")
		}
	default:
		return nil, fmt.Errorf("sandbox: unknown driver %q (docker or apple-container)", driver)
	}
	if err := check(s); err != nil {
		return nil, err
	}
	b := &box{driver: driver, cli: cli, name: "sluss-box-" + randomHex(6), user: User}
	if s.Free {
		b.user, b.saveAs, b.onSave = Root, s.SaveAs, s.OnSave
	}
	resumed := false
	if s.Free && s.SaveAs != "" && !s.Fresh {
		if _, err := runCmd(ctx, cli, "image", "inspect", s.SaveAs); err == nil {
			s.Image, resumed = s.SaveAs, true
		}
	}
	b.image = s.Image
	var args []string
	if driver == Docker {
		args = DockerArgs(b.name, s)
	} else {
		// Never pull: an image that is not built here could be someone else's on a registry.
		if out, err := runCmd(ctx, cli, "image", "inspect", s.Image); err != nil {
			return nil, fmt.Errorf("sandbox: image %s is not on this computer (build it with scripts/build-sandbox.sh -runtime container; it is never pulled): %v: %s",
				s.Image, err, strings.TrimSpace(string(out)))
		}
		for _, v := range []string{s.StateVolume, s.CacheVolume} {
			if v == "" {
				continue
			}
			if _, err := runCmd(ctx, cli, "volume", "inspect", v); err == nil {
				continue
			}
			if out, err := runCmd(ctx, cli, "volume", "create", v); err != nil {
				return nil, fmt.Errorf("sandbox: container volume create %s: %v: %s", v, err, strings.TrimSpace(string(out)))
			}
		}
		args = ContainerArgs(b.name, s)
	}
	if out, err := runCmd(ctx, cli, args...); err != nil {
		b.Stop() // in case it was created and then failed
		return nil, fmt.Errorf("sandbox: %s run: %v: %s", cli, err, strings.TrimSpace(string(out)))
	}
	if s.Transparent {
		if err := b.waitReady(ctx); err != nil {
			b.Stop()
			return nil, err
		}
	}
	if b.saveAs != "" {
		b.pkgs = b.packages(ctx)
	}
	b.ready = true
	if s.OnStart != nil {
		s.OnStart(StartInfo{Image: s.Image, Resumed: resumed, User: b.user})
	}
	return b, nil
}

// check refuses specs whose values would change the meaning of a mount option list.
func check(s Spec) error {
	if s.Image == "" {
		return errors.New("sandbox: no image")
	}
	if s.SaveAs != "" && (!s.Free || strings.HasPrefix(s.SaveAs, "-") || strings.ContainsAny(s.SaveAs, " \n")) {
		return fmt.Errorf("sandbox: bad image to save to %q (free boxes only)", s.SaveAs)
	}
	if s.Workspace != "" && (!path.IsAbs(s.Workspace) || strings.ContainsAny(s.Workspace, ",\n")) {
		return fmt.Errorf("sandbox: workspace %q must be an absolute path without commas", s.Workspace)
	}
	badRel := func(r string) bool {
		return r == "" || path.IsAbs(r) || path.Clean(r) != r || r == "." || r == ".." || strings.HasPrefix(r, "../") ||
			strings.ContainsAny(r, ",\n")
	}
	for _, m := range s.Mounts {
		if s.Workspace == "" || badRel(m.Rel) {
			return fmt.Errorf("sandbox: bad mount %q inside the workspace", m.Rel)
		}
	}
	names := map[string]bool{}
	for _, f := range s.Folders {
		if !path.IsAbs(f.Host) || strings.ContainsAny(f.Host, ",\n") {
			return fmt.Errorf("sandbox: folder %q must be an absolute path without commas", f.Host)
		}
		if !validName(f.Name) || names[f.Name] {
			return fmt.Errorf("sandbox: bad or repeated folder name %q", f.Name)
		}
		if f.Target != "" && f.Target != SharedTarget && f.Target != InboxTarget {
			return fmt.Errorf("sandbox: folder %s: target %q (only %s or %s)", f.Host, f.Target, SharedTarget, InboxTarget)
		}
		if f.Target == InboxTarget && !f.ReadOnly {
			return errors.New("sandbox: the inbox is read-only")
		}
		names[f.Name] = true
		for _, m := range f.Mounts {
			if badRel(m.Rel) {
				return fmt.Errorf("sandbox: bad mount %q inside %s", m.Rel, f.Host)
			}
		}
	}
	for _, v := range []string{s.StateVolume, s.CacheVolume} {
		if strings.ContainsAny(v, ",=/:\n") || strings.HasPrefix(v, "-") {
			return fmt.Errorf("sandbox: bad volume name %q", v)
		}
	}
	return nil
}

type box struct {
	driver string // Docker or AppleContainer
	cli    string // "docker" or "container"
	name   string
	user   string // who commands run as: User, or Root in a free box
	image  string // the image it was started from
	ready  bool   // it started (only a box that ran is saved)
	saveAs string // free: the image it is saved to when it stops
	onSave func(SaveReport)
	pkgs   map[string]bool // free: Debian packages when it started
}

func (b *box) Name() string { return b.name }

func (b *box) Command(ctx context.Context, argv []string, env map[string]string, tty bool) *exec.Cmd {
	bin, args, err := ExecArgs(b.driver, b.name, b.user, argv, env, tty)
	if err != nil { // cannot happen: a box only exists for a known driver
		panic(err)
	}
	return exec.CommandContext(ctx, bin, args...)
}

// ExecArgs is the program and arguments that run argv in an existing box in /work, as uid:gid 1000:1000 (User), or
// as root in a free box (Root; "" means User). It is the one definition: Box.Command uses it, and the CLI uses it to
// attach a person's terminal. tty adds -t.
func ExecArgs(driver, name, user string, argv []string, env map[string]string, tty bool) (bin string, args []string, err error) {
	switch user {
	case "":
		user = User
	case User, Root:
	default:
		return "", nil, fmt.Errorf("sandbox: commands run as %s or %s, not %q", User, Root, user)
	}
	var workdir string
	switch driver {
	case Docker:
		bin, workdir = "docker", "-w"
	case AppleContainer:
		bin, workdir = "container", "--workdir" // container exec: -w, --workdir, --cwd
	default:
		return "", nil, fmt.Errorf("sandbox: unknown driver %q (docker or apple-container)", driver)
	}
	if name == "" || strings.HasPrefix(name, "-") {
		return "", nil, fmt.Errorf("sandbox: bad box name %q", name)
	}
	args = []string{"exec", "-i"}
	if tty {
		args = append(args, "-t")
	}
	args = append(args, "--user", user, workdir, "/work")
	for _, k := range sortedKeys(env) {
		args = append(args, "-e", k+"="+env[k])
	}
	return bin, append(append(args, name), argv...), nil
}

func (b *box) Stop() {
	if b.saveAs != "" && b.ready {
		b.ready = false
		r := b.save()
		if b.onSave != nil {
			b.onSave(r)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if b.cli == "docker" {
		_, _ = runCmd(ctx, "docker", "rm", "-f", b.name)
		return
	}
	// --rm deletes it once stopped; delete --force covers a box that was created but never ran.
	_, _ = runCmd(ctx, "container", "stop", b.name)
	_, _ = runCmd(ctx, "container", "delete", "--force", b.name)
}

// packages lists the box's Debian packages (nil if it cannot: not a Debian image). The list comes from inside the
// box, so it is only shown, never acted on.
func (b *box) packages(ctx context.Context) map[string]bool {
	out, err := runCmd(ctx, b.cli, "exec", "--user", Root, b.name, "dpkg-query", "-W", "-f", "${Package}\\n")
	if err != nil {
		return nil
	}
	m := map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); l != "" && len(m) < 20000 {
			m[clipName(l)] = true
		}
	}
	return m
}

// save writes what the agent changed in a free box to its image (docker commit), for the next session, and reports
// what changed. Volumes, the project and tmpfs are not in it.
func (b *box) save() SaveReport {
	t0 := time.Now()
	r := SaveReport{Image: b.saveAs}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if after := b.packages(ctx); after != nil && b.pkgs != nil {
		for p := range after {
			if !b.pkgs[p] {
				r.Added = append(r.Added, p)
			}
		}
		for p := range b.pkgs {
			if !after[p] {
				r.Removed = append(r.Removed, p)
			}
		}
		sort.Strings(r.Added)
		sort.Strings(r.Removed)
		r.Added, r.Removed = capList(r.Added, 200), capList(r.Removed, 200)
	}
	if b.cli != "docker" {
		return b.saveVM(ctx, r, t0)
	}
	if out, err := runCmd(ctx, b.cli, "diff", b.name); err == nil {
		r.Changed, r.Where = summarizeDiff(string(out))
	}
	if r.Changed == 0 {
		r.Saved = true // nothing to save: the image it ran from is already what it had
		r.Duration = time.Since(t0).Round(time.Millisecond).String()
		return r
	}
	if out, err := runCmd(ctx, b.cli, "image", "inspect", "-f", "{{len .RootFS.Layers}}", b.image); err == nil {
		if n, _ := strconv.Atoi(strings.TrimSpace(string(out))); n >= maxLayers {
			r.Error = fmt.Sprintf("not saved: %s has %d layers (Docker allows 127); start the next session with -fresh", b.image, n)
			return r
		}
	}
	if out, err := runCmd(ctx, b.cli, "commit", "--pause=true", b.name, b.saveAs); err != nil {
		r.Error = "not saved: " + strings.TrimSpace(string(out))
		if r.Error == "not saved: " {
			r.Error += err.Error()
		}
		return r
	}
	r.Saved = true
	if out, err := runCmd(ctx, b.cli, "image", "inspect", "-f", "{{.Size}} {{len .RootFS.Layers}}", b.saveAs); err == nil {
		f := strings.Fields(string(out))
		if len(f) == 2 {
			r.Size, _ = strconv.ParseInt(f[0], 10, 64)
			r.Layers, _ = strconv.Atoi(f[1])
		}
	}
	r.Duration = time.Since(t0).Round(time.Millisecond).String()
	return r
}

// saveVM saves an Apple container box with `container commit` (it snapshots a running one). The tool has no
// `diff`, so it is always saved; what changed is told by the package lists.
func (b *box) saveVM(ctx context.Context, r SaveReport, t0 time.Time) SaveReport {
	r.Changed = -1 // not known
	if out, err := runCmd(ctx, b.cli, "commit", b.name, b.saveAs); err != nil {
		r.Error = "not saved: " + strings.TrimSpace(string(out))
		if r.Error == "not saved: " {
			r.Error += err.Error()
		}
		r.Error += " (container commit needs a recent Apple container)"
		return r
	}
	r.Saved = true
	r.Duration = time.Since(t0).Round(time.Millisecond).String()
	return r
}

// summarizeDiff counts `docker diff` lines ("A /usr/bin/x") and names the folders (two levels) with the most.
func summarizeDiff(out string) (int, []string) {
	n := 0
	per := map[string]int{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		n++
		parts := strings.SplitN(strings.TrimPrefix(f[1], "/"), "/", 3)
		key := "/" + parts[0]
		if len(parts) > 2 {
			key += "/" + parts[1]
		}
		per[clipName(key)]++
	}
	keys := make([]string, 0, len(per))
	for k := range per {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if per[keys[i]] != per[keys[j]] {
			return per[keys[i]] > per[keys[j]]
		}
		return keys[i] < keys[j]
	})
	var where []string
	for _, k := range capList(keys, 8) {
		if k == "…" {
			where = append(where, k)
			continue
		}
		where = append(where, fmt.Sprintf("%s (%d)", k, per[k]))
	}
	return n, where
}

func capList(l []string, n int) []string {
	if len(l) > n {
		return append(l[:n:n], "…")
	}
	return l
}

func clipName(s string) string {
	if len(s) > 120 {
		return s[:120] + "…"
	}
	return s
}

// waitReady polls the box's log for ReadyLine, and fails when the box has stopped, is gone, or the time is up.
func (b *box) waitReady(ctx context.Context) error {
	deadline := time.Now().Add(readyTimeout)
	var last []byte
	for {
		out, err := runCmd(ctx, b.cli, "logs", b.name)
		if err == nil {
			last = out
			if hasReadyLine(out) {
				return nil
			}
		}
		if !b.running(ctx) {
			return fmt.Errorf("sandbox: %s exited before sluss-tunnel init reported its network ready: %s", b.name, tail(last))
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("sandbox: sluss-tunnel init in %s did not report its network ready within %v: %s", b.name, readyTimeout, tail(last))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pollEvery):
		}
	}
}

func (b *box) running(ctx context.Context) bool {
	if b.cli == "docker" {
		out, err := runCmd(ctx, "docker", "inspect", "-f", "{{.State.Running}}", b.name)
		return err == nil && strings.TrimSpace(string(out)) == "true"
	}
	out, err := runCmd(ctx, "container", "inspect", b.name)
	return err == nil && appleRunning(out)
}

// appleRunning reads `container inspect` output: [{"status": {"state": "running", ...}, ...}] (older releases
// had "status": "running").
func appleRunning(out []byte) bool {
	var v []struct {
		Status json.RawMessage `json:"status"`
	}
	if json.Unmarshal(out, &v) != nil || len(v) != 1 {
		return false
	}
	var st struct {
		State string `json:"state"`
	}
	if json.Unmarshal(v[0].Status, &st) == nil && st.State != "" {
		return st.State == "running"
	}
	var s string
	return json.Unmarshal(v[0].Status, &s) == nil && s == "running"
}

func hasReadyLine(out []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if strings.Contains(sc.Text(), ReadyLine) {
			return true
		}
	}
	return false
}

func tail(out []byte) string {
	s := strings.TrimSpace(string(out))
	if len(s) > 2000 {
		s = "..." + s[len(s)-2000:]
	}
	if s == "" {
		return "(no output)"
	}
	return s
}

// validName is a folder name for /projects/<name>: letters, digits, '.', '_', '-', not starting with '.' or '-'.
func validName(n string) bool {
	if n == "" || len(n) > 64 || n[0] == '.' || n[0] == '-' {
		return false
	}
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
