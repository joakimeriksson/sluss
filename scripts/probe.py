"""Runs inside a sluss box (scripts/test-box.sh): checks what the box can and cannot do, and prints one line each.
Standard library only; never prints a credential (only whether it looks like a sluss surrogate)."""
import ipaddress, os, socket, ssl, subprocess, urllib.request

def line(ok, what, detail=""):
    print(("  ok    " if ok else "  FAIL  ") + what + (("  (" + detail + ")") if detail else ""), flush=True)

def status(field):
    for l in open("/proc/self/status"):
        if l.startswith(field + ":"):
            return l.split()[1]
    return "?"

print("identity and privileges")
line(os.getuid() == 1000, "runs as uid 1000", "uid %d" % os.getuid())
line(int(status("CapEff"), 16) == 0, "no capabilities", "CapEff " + status("CapEff"))
line(status("NoNewPrivs") in ("1", "?"), "no new privileges", "NoNewPrivs " + status("NoNewPrivs"))

print("files")
try:
    open("/sluss-probe", "w"); line(False, "root file system is read-only", "could write /")
except OSError:
    line(True, "root file system is read-only")
try:
    p = "/work/.sluss-probe"; open(p, "w").write("x"); os.remove(p); line(True, "/work (the project) is writable")
except OSError as e:
    line(False, "/work (the project) is writable", str(e))
home = os.path.expanduser("~")
try:
    p = os.path.join(home, ".sluss-probe"); open(p, "w").write("x"); os.remove(p); line(True, "home (this project's state volume) is writable")
except OSError as e:
    line(False, "home (this project's state volume) is writable", str(e))
line(not os.path.exists("/var/run/docker.sock"), "no Docker socket")

print("files the host's tools run (read-only in the box)")
import time
if os.path.isdir("/work/.git"):
    for p in ("/work/.git/config", "/work/.git/hooks/sluss-probe"):
        try:
            open(p, "a").close(); line(False, p + " cannot be written", "it could!")
        except OSError as e:
            line(True, p + " cannot be written", e.__class__.__name__)
    try:
        os.rename("/work/.git", "/work/.git-sluss-probe"); os.rename("/work/.git-sluss-probe", "/work/.git")
        line(False, ".git cannot be renamed away", "it could!")
    except OSError as e:
        line(True, ".git cannot be renamed away", e.__class__.__name__)
    r = subprocess.run(["git", "-C", "/work", "status", "--porcelain"], capture_output=True)
    line(r.returncode == 0, "git still works in the box", r.stderr.decode()[:80].strip())
else:
    line(True, "no .git folder here (git's files are not checked)")
if not os.path.exists("/work/.mcp.json"):
    open("/work/.mcp.json", "w").write("{}")
    for _ in range(40):
        time.sleep(0.25)
        if not os.path.exists("/work/.mcp.json"):
            break
    line(not os.path.exists("/work/.mcp.json"), "a .mcp.json the box creates is moved out of the project (sluss's quarantine)")

print("network")
r = subprocess.run(["ip", "link", "set", "lo", "down"], capture_output=True)
line(r.returncode != 0, "cannot change the network (no NET_ADMIN)")
ifs = sorted(os.listdir("/sys/class/net"))
up = [i for i in ifs if i != "lo" and open("/sys/class/net/%s/operstate" % i).read().strip() != "down"]
line(not up, "no network card is up", " ".join(up) or "only lo")
try:
    a = socket.gethostbyname("example.com")
    line(ipaddress.ip_address(a) in ipaddress.ip_network("198.18.0.0/15"), "DNS is answered inside the box (synthetic address)", a)
except OSError as e:
    line(False, "DNS is answered inside the box", str(e))

def tls_get(host, timeout=20):
    """HTTPS without any proxy setting: only the transparent path can carry it."""
    s = socket.create_connection((host, 443), timeout=timeout)
    t = ssl.create_default_context().wrap_socket(s, server_hostname=host)
    t.sendall(b"HEAD / HTTP/1.1\r\nHost: " + host.encode() + b"\r\nConnection: close\r\n\r\n")
    head = t.recv(64).decode("latin-1").split("\r\n")[0]
    t.close()
    return head

try:
    line(True, "github.com (on the list) without a proxy: transparent TCP works", tls_get("github.com"))
except Exception as e:
    line(False, "github.com (on the list) without a proxy: transparent TCP works", repr(e))
for host, port, what in (("169.254.169.254", 80, "cloud metadata address"), ("127.0.0.1", 22, "the box's own loopback ssh (nothing there)")):
    try:
        s = socket.create_connection((host, port), timeout=10); s.settimeout(5)
        got = s.recv(1)
        line(got == b"", "%s %s:%d gets nothing" % (what, host, port), "closed by sluss" if got == b"" else "got data!")
    except OSError as e:
        line(True, "%s %s:%d is unreachable" % (what, host, port), e.__class__.__name__)

print("credentials")
tok = os.environ.get("CLAUDE_CODE_OAUTH_TOKEN", "")
line(tok.startswith("sk-ant-oat01-sluss-"), "the box holds a surrogate, not a Claude token", "sluss surrogate" if tok.startswith("sk-ant-oat01-sluss-") else "missing or not a surrogate")
base = os.environ.get("ANTHROPIC_BASE_URL", "")
if base and tok:
    req = urllib.request.Request(base + "/v1/models", headers={"Authorization": "Bearer " + tok, "anthropic-version": "2023-06-01",
                                                               "anthropic-beta": "oauth-2025-04-20"})
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=30) as r:
            line(True, "the model API answers through the host (token swapped there)", "HTTP %d" % r.status)
    except urllib.error.HTTPError as e:
        line(e.code not in (401, 502, 503), "the model API answers through the host", "HTTP %d" % e.code)
    except Exception as e:
        line(False, "the model API answers through the host", repr(e))
