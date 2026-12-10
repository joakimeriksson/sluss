// sluss dashboard. No libraries; every value from the gate is set as text, never as HTML.
"use strict";

let csrf = null;
try { csrf = sessionStorage.getItem("sluss_csrf"); } catch (e) { /* storage unavailable: log in again */ }
const state = { view: "overview", session: null, preview: null, opened: {}, login: null, risk: {} };
const $ = (sel) => document.querySelector(sel);

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v;
    else if (k === "onclick") e.addEventListener("click", v);
    else if (v !== undefined && v !== null && v !== false) e.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat()) {
    if (k === null || k === undefined || k === false) continue;
    e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return e;
}
const short = (id) => (id || "").slice(0, 8);
// "sv-SE" only for its 24-hour, ISO-like format (2026-12-01 10:15:03); the page text is English.
const time = (t) => t ? new Date(t).toLocaleTimeString("sv-SE") : "";
const datetime = (t) => t ? new Date(t).toLocaleString("sv-SE") : "";

async function api(path, opts = {}) {
  const r = await fetch(path, { ...opts, credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(csrf ? { "X-CSRF": csrf } : {}), ...(opts.headers || {}) } });
  if (r.status === 401) { showLogin(); throw new Error("not logged in"); }
  return r.json();
}

function showLogin(msg) {
  $("#login").classList.remove("hidden");
  if (msg) $("#loginmsg").textContent = msg;
}

// resume uses a login this browser already has (another tab, or a link opened twice): true if there is one.
async function resume() {
  try {
    const r = await fetch("/dash/api/session", { credentials: "same-origin" });
    if (!r.ok) return false;
    csrf = (await r.json()).csrf;
    try { sessionStorage.setItem("sluss_csrf", csrf); } catch (e) { /* in memory only */ }
    $("#login").classList.add("hidden");
    return true;
  } catch (e) {
    return false;
  }
}

async function login() {
  const m = location.hash.match(/t=([0-9a-f]+)/);
  if (!m) {
    if (!csrf) await resume();
    return;
  }
  const v = location.hash.match(/v=([a-z]+)/); // a link from a question opens the Claude Code view
  if (v && views[v[1]]) {
    state.view = v[1];
    document.querySelectorAll("#nav button").forEach((x) => x.classList.toggle("on", x.dataset.view === v[1]));
  }
  history.replaceState(null, "", location.pathname);
  const r = await fetch("/dash/login", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: m[1] }) });
  const j = await r.json();
  if (!r.ok) {
    if (!(await resume())) showLogin(j.error); // a used link is fine while this browser is logged in
    return;
  }
  csrf = j.csrf;
  try { sessionStorage.setItem("sluss_csrf", csrf); } catch (e) { /* in memory only */ }
  $("#login").classList.add("hidden");
}

// ---------- views ----------

function stat(n, label, cls) {
  return el("div", { class: "card stat " + (cls || "") }, el("div", { class: "n" }, n), el("div", { class: "l" }, label));
}

function table(headers, rows) {
  return el("table", {}, el("thead", {}, el("tr", {}, headers.map((h) => el("th", {}, h)))), el("tbody", {}, rows));
}

async function viewOverview() {
  const [o, r] = await Promise.all([api("/dash/api/overview"), api("/dash/api/risks")]);
  const c = r.counts || {};
  return [
    el("h2", {}, "sluss"),
    el("div", { class: "grid" },
      stat(o.audit.intact ? "✓" : "✗", `audit chain: ${o.audit.entries} entries, ${o.audit.intact ? "intact" : "BROKEN"}`, o.audit.intact ? "good" : "bad"),
      stat(o.policy, "network policy"),
      stat(c.egress_refused || 0, "refused connections", c.egress_refused ? "bad" : ""),
      stat(c.egress_allowed || 0, "allowed connections"),
      stat(c.cc_refused || 0, "refused tool calls", c.cc_refused ? "warn" : ""),
      stat(c.intercepted || 0, "calls with injected secrets"),
      stat(c.service || 0, "model API calls (token on the host)")),
    el("h2", {}, "Agents"),
    table(["id", "kind", "driver", "image", "services", "secrets", "network"], (o.agents || []).map((a) => el("tr", {},
      el("td", { class: "mono" }, a.id), el("td", {}, a.kind), el("td", {}, a.driver), el("td", { class: "mono" }, a.image),
      el("td", {}, (a.services || []).join(" ") || "–"), el("td", { class: "mono" }, (a.secrets || []).join(" ") || "–"),
      el("td", { class: "mono" }, (a.transparent ? "all TCP captured · " : "proxy only · ") + (a.egress || []).join(" "))))),
    el("h2", {}, "Network rules"),
    table(["rule", "allow", "deny", "injects", "on"], (o.rules || []).map((x) => el("tr", {},
      el("td", { class: "mono" }, x.name), el("td", { class: "mono" }, (x.allow || []).join(" ") || "–"),
      el("td", { class: "mono" }, (x.deny || []).join(" ") || "–"), el("td", { class: "mono" }, (x.inject || []).join(" ") || "–"),
      el("td", {}, x.enabled ? "yes" : el("span", { class: "muted" }, "off"))))),
    el("p", { class: "muted" }, "Secrets (names only; the values live in the keychain and never reach a box): " + ((o.secrets || []).join(" ") || "none")),
  ];
}

function eventLine(e) {
  const bits = [];
  for (const k of ["model", "server", "tool", "agent", "mode", "host", "role", "item", "to", "max", "kind", "target", "cc_session", "what", "box", "pane", "cwd", "frozen", "halt"]) {
    if (e[k] !== undefined && e[k] !== "") bits.push(`${k}=${e[k]}`);
  }
  if (e.rule) bits.push(`rule=${e.rule}`);
  return bits.join(" · ");
}

function verdict(e) {
  if (e.allowed === false || e.given === false) return el("span", { class: "no" }, "refused");
  if (e.shown === false) return el("span", { class: "no" }, "withheld");
  if (e.allowed === true || e.given === true) return el("span", { class: "ok" }, "ok");
  return "";
}

async function viewRisks() {
  const r = await api("/dash/api/risks");
  const c = r.counts || {};
  return [
    el("div", { class: "grid" },
      stat(c.egress_refused || 0, "refused connections from boxes", c.egress_refused ? "bad" : ""),
      stat(c.cc_refused || 0, "refused tool calls", c.cc_refused ? "warn" : ""),
      stat(c.withheld || 0, "other refusals", c.withheld ? "warn" : "")),
    el("h2", {}, "What sluss stopped"),
    table(["time", "session", "event", "decision", "why", "details"], (r.denied || []).slice().reverse().map((e) => el("tr", { class: "tl" },
      el("td", {}, datetime(e.ts)), el("td", { class: "mono" }, short(e.session || e.cc_session)), el("td", {}, e.event), el("td", {}, verdict(e)),
      el("td", { class: "why" }, e.why || ""), el("td", { class: "muted mono" }, eventLine(e))))),
  ];
}

async function viewNetwork() {
  const r = await api("/dash/api/risks");
  return [el("h2", {}, "Connections from the boxes (through the sluss firewall)"),
    el("p", { class: "muted" }, "The boxes have no network. Everything goes through the tunnel to sluss, which decides every connection."),
    table(["time", "session", "agent", "host", "decision", "reason"], (r.egress || []).slice().reverse().map((e) => el("tr", { class: "tl" },
      el("td", {}, datetime(e.ts)), el("td", { class: "mono" }, short(e.session)), el("td", {}, e.agent), el("td", { class: "mono" }, `${e.host}:${e.port}`),
      el("td", {}, e.allowed ? el("span", { class: "ok" }, "allowed") : el("span", { class: "no" }, "refused")), el("td", { class: "muted" }, e.why || ""))))];
}

const logFilter = { event: "", session: "", denied: false };
async function viewLog() {
  const q = new URLSearchParams({ limit: "400", ...(logFilter.event ? { event: logFilter.event } : {}),
    ...(logFilter.session ? { session: logFilter.session } : {}), ...(logFilter.denied ? { denied: "1" } : {}) });
  const j = await api("/dash/api/audit?" + q);
  const events = ["", "egress", "intercept", "service", "cc_session", "cc_tool", "cc_ask", "cc_grant", "cc_package", "cc_freeze", "cc_halt",
    "cc_box", "cc_stop", "cc_kill", "cc_usage", "cc_usage_warning", "mail", "dashboard_login", "start", "stop"];
  const sel = el("select", {}, events.map((e) => el("option", { value: e, selected: e === logFilter.event }, e || "all events")));
  sel.addEventListener("change", () => { logFilter.event = sel.value; render(); });
  const sess = el("input", { type: "text", placeholder: "session-id", value: logFilter.session });
  sess.addEventListener("change", () => { logFilter.session = sess.value.trim(); render(); });
  const den = el("input", { type: "checkbox", checked: logFilter.denied });
  den.addEventListener("change", () => { logFilter.denied = den.checked; render(); });
  return [el("div", { class: "row" }, sel, sess, el("label", {}, den, " only refused / withheld"),
      el("span", { class: "muted" }, "The log never holds text, only ids, rules and host names.")),
    table(["time", "event", "session", "decision", "details"], (j.entries || []).slice().reverse().map((e) => el("tr", { class: "tl" },
      el("td", {}, datetime(e.ts)), el("td", {}, e.event), el("td", { class: "mono" }, short(e.session)),
      el("td", {}, verdict(e)), el("td", { class: "muted mono" }, eventLine(e)))))];
}

// ---------- agent sessions: boxes (sluss claude / sluss codex) and Claude Code on the host (reported by its hooks) ----------

const agentKinds = { "claude-code": "Claude Code", codex: "Codex", shell: "shell" };
function agentName(s) {
  return agentKinds[s.kind] || s.kind || "Claude Code";
}

async function ccFreeze(id, frozen) {
  const j = await api(`/dash/api/cc/${encodeURIComponent(id)}/freeze`, { method: "POST", body: JSON.stringify({ frozen }) });
  if (j.error) alert(j.error);
  render();
}

async function ccStop(id) {
  if (!confirm("Stop the container? The agent inside it will exit.")) return;
  const j = await api(`/dash/api/cc/${encodeURIComponent(id)}/stop`, { method: "POST", body: "{}" });
  if (j.error) alert(j.error);
  render();
}

// ccGrant allows (or takes back) a host, host:port, IP or IP:port for one container session only.
async function ccGrant(id, entry, remove) {
  entry = (entry || "").trim();
  if (!entry) return;
  if (!remove && /^[\d.]+(:\d+)?$|^\[/.test(entry) &&
    !confirm(`Allow ${entry} for this session? An IP address can be a machine on your local network.`)) return;
  const j = await api(`/dash/api/cc/${encodeURIComponent(id)}/grant`, { method: "POST", body: JSON.stringify({ entry, remove: !!remove }) });
  if (j.error) alert(j.error);
  render();
}

async function ccPackage(id, name, remove) {
  const j = await api(`/dash/api/cc/${encodeURIComponent(id)}/grant`, { method: "POST", body: JSON.stringify({ package: name, remove: !!remove }) });
  if (j.error) alert(j.error);
  render();
}

async function ccSavePackage(name, entries) {
  name = (name || "").trim();
  if (!name) return;
  const j = await api("/dash/api/cc/packages", { method: "POST", body: JSON.stringify({ name, entries }) });
  if (j.error) alert(j.error);
  render();
}

async function ccAnswer(id, allow) {
  const j = await api(`/dash/api/cc/asks/${encodeURIComponent(id)}/answer`, { method: "POST", body: JSON.stringify({ allow }) });
  if (j.error) alert(j.error);
  render();
}

const splitEntries = (v) => (v || "").split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);

// the questions: a container session tried to reach something it may not; the connection waits for the answer
function ccAsks(asks) {
  if (!asks.length) return null;
  return el("div", { class: "asks" },
    el("h3", {}, "Claude wants to reach something that is not allowed: the connection is waiting for your answer (one minute)"),
    asks.map((a) => el("div", { class: "ask" },
      el("span", { class: "mono big" }, a.target), " ",
      el("span", { class: "muted" }, `from ${a.cwd}${a.pane ? " (herdr " + a.pane + ")" : ""}, ${time(a.since)}`), " ",
      el("button", { class: "act", onclick: () => ccAnswer(a.id, true) }, "Allow for this session"), " ",
      el("button", { class: "act danger", onclick: () => ccAnswer(a.id, false) }, "Deny"))));
}

function ccPackagesView(pkgs) {
  const name = el("input", { type: "text", placeholder: "name (a-z, 0-9, -)", size: "16" });
  const entries = el("input", { type: "text", placeholder: "host, host:port, IP, IP:port … (space or comma)", size: "50" });
  return [el("h2", {}, "Packages"),
    el("p", { class: "muted" }, "Ready-made sets to turn on for a session: in the dashboard (open the session's row) or with sluss claude -pkg <name>. " +
      "Packages from the dashboard are saved in the gate's data folder, which no agent can read or write; packages in gate.json are changed there."),
    pkgs.length ? table(["package", "allows", "from", ""], pkgs.map((p) => el("tr", {},
      el("td", { class: "mono" }, p.name), el("td", { class: "mono" }, p.entries.join("\n")), el("td", { class: "muted" }, p.source),
      el("td", { class: "acts" }, p.source === "dashboard" ? el("button", { class: "link", onclick: () => {
        if (confirm(`Remove the package ${p.name}?`)) ccSavePackage(p.name, []);
      } }, "remove") : ""))))
      : el("p", { class: "muted" }, "No packages yet."),
    el("div", { class: "row" }, name, entries,
      el("button", { class: "act", onclick: () => ccSavePackage(name.value, splitEntries(entries.value)) }, "Save package"))];
}

// A free box: the agent is root in it and may install; what it changed is saved for the project's next session.
function ccFree(s) {
  if (!s.free) return null;
  const mb = (b) => b ? `${(b / 1e9).toFixed(2)} GB` : "";
  const r = s.save;
  const rows = [
    el("tr", {}, el("td", {}, "the agent"), el("td", {}, "root in its container: may install anything (apt, npm -g, pip); network, credentials and protected files as in every box")),
    el("tr", {}, el("td", {}, "started from"), el("td", { class: "mono" }, s.image || "–", s.resumed ? el("span", { class: "muted" }, "  (what an earlier session installed; sluss claude -fresh starts from the image again)") : el("span", { class: "muted" }, "  (the agent's image: nothing saved yet, or -fresh)"))),
  ];
  if (s.saving) rows.push(el("tr", {}, el("td", {}, "saving"), el("td", { class: "warn" }, "saving what it changed for the next session …")));
  if (r) {
    rows.push(
      el("tr", {}, el("td", {}, "saved"), el("td", {}, r.saved ? el("span", { class: "ok" }, r.changed ? `yes, to ${r.image}` : "nothing to save: it changed nothing") : el("span", { class: "no" }, r.error || "no"),
        r.duration ? el("span", { class: "muted" }, `  (${r.duration})`) : null)),
      el("tr", {}, el("td", {}, "files changed"), el("td", {}, r.changed < 0 ? "not counted (Apple container): see the packages" : String(r.changed || 0), r.where && r.where.length ? el("span", { class: "muted mono" }, "  " + r.where.join(" · ")) : null)),
      el("tr", {}, el("td", {}, "packages installed"), el("td", { class: "mono" }, (r.added || []).join(" ") || "–")),
      el("tr", {}, el("td", {}, "packages removed"), el("td", { class: "mono" }, (r.removed || []).join(" ") || "–")));
    if (r.size) rows.push(el("tr", {}, el("td", {}, "saved image"), el("td", {}, `${mb(r.size)}, ${r.layers} layers (Docker allows 127; -fresh starts over)`)));
  } else if (!s.ended) {
    rows.push(el("tr", {}, el("td", {}, "changes"), el("td", { class: "muted" }, "listed here when the session ends (packages installed, files changed); what it downloads shows in the trace below as network events")));
  }
  return el("div", {}, el("h3", {}, "Free container"), table(["", ""], rows));
}

// Files given to the box for a while: in its /inbox, read-only, removed when their time is up.
async function ccGive(id, files, dur) {
  for (const f of files) {
    const r = await fetch(`/dash/api/cc/${encodeURIComponent(id)}/give?name=${encodeURIComponent(f.name)}&for=${encodeURIComponent(dur)}`,
      { method: "POST", credentials: "same-origin", body: f, headers: { "Content-Type": "application/octet-stream", ...(csrf ? { "X-CSRF": csrf } : {}) } });
    if (r.status === 401) { showLogin(); return; }
    const j = await r.json();
    if (j.error) { alert(`${f.name}: ${j.error}`); break; }
  }
  render();
}

async function ccTake(id, name) {
  const j = await api(`/dash/api/cc/${encodeURIComponent(id)}/take`, { method: "POST", body: JSON.stringify({ name }) });
  if (j.error) alert(j.error);
  render();
}

function ccInbox(s) {
  const pick = el("input", { type: "file", multiple: "" });
  const dur = el("select", {}, [["15m", "15 minutes"], ["1h", "1 hour"], ["4h", "4 hours"], ["24h", "a day"], ["session", "until the session ends"]]
    .map(([v, t]) => el("option", v === "1h" ? { value: v, selected: "" } : { value: v }, t)));
  const given = s.given || [];
  return el("div", { class: "grants" },
    el("h3", {}, "Files given (/inbox)"),
    given.length
      ? el("ul", {}, given.map((g) => el("li", {}, el("span", { class: "mono" }, "/inbox/" + g.name), " ",
        el("span", { class: "muted" }, `${g.bytes} bytes, ${g.until && !g.until.startsWith("0001") ? "until " + new Date(g.until).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "until the session ends"} `),
        el("button", { class: "link", onclick: () => ccTake(s.id, g.name) }, "take back"))))
      : el("p", { class: "muted" }, "Nothing given. A file you give is put there on its own (not its folder; sluss give makes a clone that takes no disk, an upload here is a copy) and the agent is told where it is."),
    el("div", { class: "row" }, pick, dur, el("button", { class: "act", onclick: () => pick.files.length && ccGive(s.id, Array.from(pick.files), dur.value) }, "Give")),
    el("p", { class: "muted" }, "Or in a terminal: sluss give -for 1h ~/Downloads/plan.md. Never give secrets or personal data the agent should not have."));
}

// The repository lists: which git repositories sluss lets this box read and push to (every request is checked).
function ccGit(s) {
  const lines = s.git || [];
  return el("div", { class: "grants" },
    el("h3", {}, "Git repositories"),
    lines.length
      ? [el("ul", {}, lines.map((l) => el("li", {}, el("span", { class: l.startsWith("write") ? "pill warn" : "pill" }, l.split(" ")[0]), " ", el("span", { class: "mono" }, l.slice(l.indexOf(" ") + 1))))),
        el("p", { class: "muted" }, "Every request to these hosts is looked into: other repositories are asked about (allow lasts the session), pages that are no repository are refused, and git over ssh is refused. Add more in ~/.sluss/sluss.json: git, agents.<id>.git or projects.<folder>.git.")]
      : el("p", { class: "muted" }, "No repository lists: git hosts are decided by the network rules alone (a whole host, every repository on it). Name repositories under \"git\" in ~/.sluss/sluss.json to check each request."));
}

function ccGrants(s, pkgs) {
  const input = el("input", { type: "text", placeholder: "host, host:port, IP, IP:port, or git-read / git-write github.com/owner/repo", size: "56" });
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") ccGrant(s.id, input.value, false); });
  const granted = new Set(s.grants || []);
  const on = pkgs.filter((p) => p.entries.every((e) => granted.has(e)));
  const off = pkgs.filter((p) => !on.includes(p));
  const pick = el("select", {}, off.map((p) => el("option", { value: p.name }, `${p.name} (${p.entries.length})`)));
  const saveName = el("input", { type: "text", placeholder: "new package name", size: "16" });
  return el("div", { class: "grants" },
    el("h3", {}, "Allowed for this session, on top of the agent's list"),
    on.length ? el("p", {}, "Packages: ", on.map((p) => el("span", { class: "pill" }, p.name, " ",
      el("button", { class: "link", onclick: () => ccPackage(s.id, p.name, true) }, "turn off")))) : null,
    (s.grants || []).length ? el("ul", {}, s.grants.map((g) => el("li", {}, el("span", { class: "mono" }, g), " ",
      el("button", { class: "link", onclick: () => ccGrant(s.id, g, true) }, "remove"))))
      : el("p", { class: "muted" }, "Nothing extra. Lasts only until the session ends; everything is logged."),
    el("div", { class: "row" }, input, el("button", { class: "act", onclick: () => ccGrant(s.id, input.value, false) }, "Allow")),
    off.length ? el("div", { class: "row" }, pick, el("button", { class: "act", onclick: () => ccPackage(s.id, pick.value, false) }, "Turn on package")) : null,
    (s.grants || []).length ? el("div", { class: "row" }, saveName,
      el("button", { class: "act", onclick: () => ccSavePackage(saveName.value, s.grants) }, "Save this as a package")) : null,
    el("p", { class: "muted" }, "Never this computer (127.0.0.1, its own addresses), link-local addresses (cloud metadata) or multicast. " +
      "A host name must point to public addresses; for a machine on the local network, give its IP. Removing stops new connections; freeze cuts open ones."));
}

// ---------- what runs in a box and what it uses (sluss looks every few seconds) ----------

const svgNS = "http://www.w3.org/2000/svg";
function svg(tag, attrs, ...kids) {
  const e = document.createElementNS(svgNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  for (const k of kids) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return e;
}
const bytes = (n) => !n ? "0 B" : n >= 2 ** 30 ? `${(n / 2 ** 30).toFixed(1)} GB` : n >= 2 ** 20 ? `${Math.round(n / 2 ** 20)} MB` : n >= 1024 ? `${Math.round(n / 1024)} kB` : `${n} B`;
const pct = (c) => `${Math.round(c || 0)}%`;
const dur = (s) => s < 60 ? `${Math.round(s)} s` : s < 3600 ? `${Math.floor(s / 60)} min` : `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
const hhmm = (t) => new Date(t).toLocaleTimeString("sv-SE", { hour: "2-digit", minute: "2-digit" });

// spark: the box's CPU over the last hours, small, for the session list
function spark(hist, max) {
  const w = 90, h = 18;
  if (!hist || hist.length < 2) return el("span", { class: "muted" }, "");
  const t0 = new Date(hist[0].t).getTime(), t1 = new Date(hist[hist.length - 1].t).getTime();
  const top = Math.max(max || 0, ...hist.map((p) => p.cpu), 1);
  const pts = hist.map((p) => `${((new Date(p.t).getTime() - t0) / Math.max(t1 - t0, 1) * (w - 2) + 1).toFixed(1)},${(h - 1 - p.cpu / top * (h - 2)).toFixed(1)}`).join(" ");
  return svg("svg", { class: "spark", width: w, height: h, viewBox: `0 0 ${w} ${h}`, role: "img", "aria-label": `CPU since ${hhmm(hist[0].t)}` },
    svg("polyline", { class: "ln thin", points: pts }));
}

// chart: one measure over time (never two scales on one axis), its limit as a dashed line, a crosshair and tooltip
function chart(title, hist, key, limit, fmt) {
  const W = 640, H = 150, L = 56, R = 10, T = 10, B = 22, w = W - L - R, h = H - T - B;
  const box = el("div", { class: "chart" }, el("h4", {}, title));
  if (!hist || hist.length < 2) {
    box.append(el("p", { class: "muted" }, "Not enough yet: a point every 15 seconds."));
    return box;
  }
  const ts = hist.map((p) => new Date(p.t).getTime()), t0 = ts[0], t1 = Math.max(ts[ts.length - 1], t0 + 60e3);
  const top = Math.max(limit || 0, ...hist.map((p) => p[key])) * 1.05 || 1;
  const x = (t) => L + (t - t0) / (t1 - t0) * w, y = (v) => T + h - v / top * h;
  const g = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `${title}, ${hhmm(t0)} to ${hhmm(t1)}` });
  for (const v of [0, top / 2, limit && limit < top ? null : top / 1.05].filter((v) => v !== null)) {
    g.append(svg("line", { class: "ax", x1: L, x2: W - R, y1: y(v), y2: y(v) }), svg("text", { x: L - 6, y: y(v) + 3, "text-anchor": "end" }, fmt(v)));
  }
  if (limit) g.append(svg("line", { class: "lim", x1: L, x2: W - R, y1: y(limit), y2: y(limit) }),
    svg("text", { x: W - R, y: y(limit) - 4, "text-anchor": "end" }, "limit " + fmt(limit)));
  g.append(svg("text", { x: L, y: H - 6 }, hhmm(t0)), svg("text", { x: W - R, y: H - 6, "text-anchor": "end" }, hhmm(t1)));
  const line = hist.map((p, i) => `${i ? "L" : "M"}${x(ts[i]).toFixed(1)},${y(p[key]).toFixed(1)}`).join("");
  g.append(svg("path", { class: "ar", d: `${line}L${x(ts[ts.length - 1]).toFixed(1)},${y(0)}L${x(t0).toFixed(1)},${y(0)}Z` }), svg("path", { class: "ln", d: line }));
  const cross = svg("line", { class: "cross hidden", y1: T, y2: T + h }), dot = svg("circle", { class: "dot hidden", r: 4 });
  const hit = svg("rect", { x: L, y: T, width: w, height: h, fill: "transparent" });
  g.append(cross, dot, hit);
  const tip = el("div", { class: "tip hidden" });
  hit.addEventListener("mousemove", (e) => {
    const r = g.getBoundingClientRect(), tx = t0 + ((e.clientX - r.left) / r.width * W - L) / w * (t1 - t0);
    let i = 0;
    for (let k = 1; k < ts.length; k++) if (Math.abs(ts[k] - tx) < Math.abs(ts[i] - tx)) i = k;
    const px = x(ts[i]), py = y(hist[i][key]);
    cross.setAttribute("x1", px); cross.setAttribute("x2", px); dot.setAttribute("cx", px); dot.setAttribute("cy", py);
    cross.classList.remove("hidden"); dot.classList.remove("hidden"); tip.classList.remove("hidden");
    tip.textContent = `${hhmm(ts[i])}  ${fmt(hist[i][key])}`;
    tip.style.left = `${px / W * 100}%`; tip.style.top = `${(py / H) * r.height + 28}px`;
  });
  hit.addEventListener("mouseleave", () => { cross.classList.add("hidden"); dot.classList.add("hidden"); tip.classList.add("hidden"); });
  box.append(g, tip);
  return box;
}

async function ccKill(id, p) {
  if (!confirm(`Stop ${p.name} (pid ${p.pid}) and everything it started? It gets SIGTERM, then SIGKILL after 3 seconds.`)) return;
  const j = await api(`/dash/api/cc/${encodeURIComponent(id)}/kill`, { method: "POST", body: JSON.stringify({ pid: p.pid }) });
  if (j.error) alert(j.error);
  render();
}

const who = (uid) => uid === 0 ? "root" : uid === 1000 ? "agent" : `uid ${uid}`;

function ccUsage(s, j) {
  if (!j || !j.usage) return null;
  const u = j.usage, cores = u.cpus || 0;
  const procs = u.procs || [];
  const depth = {};
  for (const p of procs) depth[p.pid] = p.ppid in depth ? depth[p.ppid] + 1 : 0;
  const now = Date.now();
  return el("div", { class: "usage" },
    el("h3", {}, "What runs in the box and what it uses"),
    (u.warnings || []).map((w) => el("div", { class: "warnbox" }, "⚠ " + w)),
    u.error ? el("p", { class: "no" }, "The process list could not be read: " + u.error) : null,
    el("div", { class: "grid" },
      stat(pct(u.cpu), `CPU now (100% = one core${cores ? `; it may use ${cores}` : ""})`),
      stat(bytes(u.mem), `memory${u.mem_max ? " of " + bytes(u.mem_max) : ""}`, u.mem_max && u.mem >= 0.9 * u.mem_max ? "warn" : ""),
      stat(String(u.pids || 0), `processes and threads${u.pids_max ? " of at most " + u.pids_max : ""}`),
      stat(dur(u.cpu_secs || 0), "CPU time used"),
      stat(`${pct(u.peak_cpu)} · ${bytes(u.peak_mem)}`, "highest CPU · memory"),
      stat(String(u.seen || 0), "processes seen")),
    el("div", { class: "charts" },
      chart("CPU (100% = one core)", u.history, "cpu", cores * 100, pct),
      chart(u.from === "vm" ? "Memory (the whole VM)" : "Memory", u.history, "mem", u.mem_max, bytes)),
    j.running ? [el("h3", {}, `Running now (${procs.length})`),
      table(["pid", "user", "CPU", "memory", "running for", "command", ""], procs.map((p) => el("tr", { class: p.own ? "own" : "" },
        el("td", { class: "mono" }, String(p.pid)), el("td", {}, who(p.uid)), el("td", {}, pct(p.cpu_pct)), el("td", {}, bytes(p.rss)),
        el("td", {}, dur(Math.max(0, (now - new Date(p.started).getTime()) / 1000))),
        el("td", { class: "mono" }, "  ".repeat(Math.min(depth[p.pid] || 0, 8)) + (depth[p.pid] ? "└ " : ""), el("b", {}, p.name), " ", el("span", { class: "muted" }, p.cmd || ""),
          p.own ? el("span", { class: "muted" }, "  (the box's own)") : null),
        el("td", { class: "acts" }, p.own ? "" : el("button", { class: "link", onclick: () => ccKill(s.id, p) }, "stop")))))]
      : el("p", { class: "muted" }, "The box has ended: the history above is kept while sluss runs."),
    (u.events || []).length ? [el("h3", {}, "Started and ended (newest first; very short ones between two looks are not seen)"),
      table(["time", "", "pid", "user", "command", "ran · CPU · memory"], u.events.slice(-80).reverse().map((e) => el("tr", { class: "tl" },
        el("td", {}, time(e.at)), el("td", {}, el("span", { class: e.what === "ended" ? "pill" : "pill on" }, e.what)),
        el("td", { class: "mono" }, String(e.pid)), el("td", {}, who(e.uid)),
        el("td", { class: "mono" }, el("b", {}, e.name), " ", el("span", { class: "muted" }, e.cmd || "")),
        el("td", { class: "muted" }, e.what === "ended" ? `${dur(e.ran || 0)} · ${(e.cpu || 0).toFixed(1)} s · ${bytes(e.peak_rss)}` : ""))))] : null);
}

// the session list's column: CPU over the last hours, and now
function ccUsageCell(s) {
  const u = s.usage;
  if (!u) return "–";
  return [spark(u.history, (u.cpus || 0) * 100), " ", el("span", { class: "nowrap" }, `${pct(u.cpu)} · ${bytes(u.mem)}`),
    (u.warnings || []).length ? [" ", el("span", { class: "pill warn", title: u.warnings.join("\n") }, "⚠")] : null];
}

async function ccHalt(halt) {
  if (halt && !confirm("Stop all agent sessions? Every tool call is refused and every container's network is cut until you release them.")) return;
  const j = await api("/dash/api/cc/halt", { method: "POST", body: JSON.stringify({ halt }) });
  if (j.error) alert(j.error);
  render();
}

function ccStatus(s) {
  if (s.ended) return el("span", { class: "muted" }, "ended");
  if (s.frozen) return el("span", { class: "no" }, "frozen");
  return el("span", { class: "ok" }, "active");
}

// sluss-mail: who is connected, and the latest messages (who, to whom, size: never the text)
function ccMailView(m) {
  const peers = m.peers || [], recent = (m.recent || []).slice(0, 30);
  const kind = { claude: "Claude (host)", codex: "Codex (host)", "claude-box": "Claude (container)", "codex-box": "Codex (container)", "shell-box": "shell (container)", agent: "other" };
  return [
    el("h2", {}, "Messages between agents (sluss-mail)"),
    peers.length ? table(["name", "what", "project", "herdr pane", "since", "unread", ""], peers.map((p) => el("tr", {},
      el("td", { class: "mono" }, p.name), el("td", {}, kind[p.kind] || p.kind), el("td", { class: "mono" }, p.cwd || p.project),
      el("td", { class: "mono" }, p.pane || "–"), el("td", {}, time(p.since)), el("td", {}, String(p.unread)),
      el("td", { class: "muted" }, [p.verified ? "started by the gate" : "says who it is itself", p.waiting ? " · waiting for mail" : ""].join("")))))
      : el("p", { class: "muted" }, "No agent is connected. Claude Code and Codex on this computer: add sluss mail as an MCP server; in a container it is already there."),
    recent.length ? table(["time", "from", "to", "size", ""], recent.map((r) => el("tr", { class: "tl" },
      el("td", {}, time(r.at)), el("td", { class: "mono" }, r.from), el("td", { class: "mono" }, r.to),
      el("td", {}, `${r.bytes} B`), el("td", { class: "muted" }, r.read ? "read" : "unread")))) : null,
  ];
}

async function viewClaude() {
  const j = await api("/dash/api/cc");
  const sessions = j.sessions || [];
  const active = sessions.filter((s) => !s.ended);
  const pkgs = j.packages || [];
  const out = [
    ccAsks(j.asks || []),
    el("div", { class: "row" },
      el("h2", {}, "Agent sessions on this computer"),
      j.halt ? el("span", { class: "pill bad" }, "ALL STOPPED") : null,
      j.halt ? el("button", { class: "act", onclick: () => ccHalt(false) }, "Release all")
        : el("button", { class: "act danger", onclick: () => ccHalt(true) }, "Stop all …")),
    el("p", { class: "muted" }, "In a container (sluss claude, sluss codex) the agent sees only the project folder and reaches the network only " +
      "through sluss: freeze cuts the network, stop removes the container. Claude Code on the host (not in a container) shows up only if " +
      "sluss hook is in its settings: then sluss refuses tool calls in denied folders, writes to Claude Code's settings, and everything " +
      "from a frozen session. Codex on the host does not report to sluss."),
    el("div", { class: "grid" },
      stat(active.length, "active sessions"),
      stat(active.filter((s) => s.frozen).length, "frozen", active.some((s) => s.frozen) ? "warn" : ""),
      stat(sessions.reduce((n, s) => n + s.refused, 0), "refused tool calls", sessions.some((s) => s.refused) ? "warn" : ""),
      stat(sessions.reduce((n, s) => n + s.allowed, 0), "let through")),
  ];
  const opened = sessions.find((s) => s.id === state.ccOpen && s.box);
  const usage = opened ? await api(`/dash/api/cc/${encodeURIComponent(opened.id)}/usage`).catch(() => null) : null;
  const rows = [];
  for (const s of sessions) {
    const open = state.ccOpen && state.ccOpen === s.id;
    const tools = Object.entries(s.tools || {}).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([k, v]) => `${k} ${v}`).join(" · ");
    rows.push(el("tr", { class: "click", onclick: () => { state.ccOpen = open ? null : s.id; render(); } },
      el("td", { class: "mono" }, short(s.id)),
      el("td", {}, agentName(s)),
      el("td", {}, s.box ? el("span", { class: "pill" }, "container") : "host",
        s.free ? [" ", el("span", { class: "pill warn", title: "the agent is root in its container and may install" }, "free")] : null,
        s.saving ? el("span", { class: "muted" }, " saving …") : null),
      el("td", { class: "mono" }, s.pane || "–"),
      el("td", { class: "mono" }, s.cwd, (s.with || []).length ? el("span", { class: "muted" }, (s.with || []).map((w) => "\n+ " + w).join("")) : null),
      el("td", {}, datetime(s.started)),
      el("td", {}, time(s.last)),
      el("td", {}, ccStatus(s)),
      el("td", {}, ccUsageCell(s)),
      el("td", {}, s.box ? `net ${s.net_allowed || 0} / ` : `${s.allowed} / `,
        (s.box ? s.net_refused : s.refused) ? el("span", { class: "no" }, String(s.box ? s.net_refused : s.refused)) : "0"),
      el("td", { class: "muted" }, s.box ? (s.agent !== s.kind ? s.agent : "") : tools),
      el("td", { class: "acts" }, s.ended ? "" : [
        el("button", { class: "link", onclick: (e) => { e.stopPropagation(); ccFreeze(s.id, !s.frozen); } }, s.frozen ? "release" : "freeze"),
        s.box ? " · " : null,
        s.box ? el("button", { class: "link", onclick: (e) => { e.stopPropagation(); ccStop(s.id); } }, "stop") : null])));
    if (open) {
      const canGrant = s.box && !s.ended;
      rows.push(el("tr", {}, el("td", { colspan: "12" }, el("div", { class: "trace" },
        s.box ? ccUsage(s, usage) : null,
        ccFree(s),
        canGrant ? ccGrants(s, pkgs) : null,
        canGrant ? ccInbox(s) : null,
        s.box ? ccGit(s) : null,
        table(["time", "event", "tool", "target", "decision", "rule / why"], (s.recent || []).slice().reverse().map((e) => el("tr", { class: "tl" },
          el("td", {}, time(e.ts)), el("td", {}, e.hook), el("td", { class: "mono" }, e.tool || ""), el("td", { class: "mono" }, e.target || ""),
          el("td", {}, e.hook === "usage" ? el("span", { class: e.target === "stopped" ? "muted" : "warn" }, e.target === "stopped" ? "stopped" : "warning") : e.hook !== "PreToolUse" && e.hook !== "network" && e.hook !== "git" ? "" : e.refused ? el("span", { class: "no" }, "refused") : el("span", { class: "ok" }, "passed"),
            canGrant && (e.hook === "network" || e.hook === "git") && e.refused && e.target && !(s.grants || []).includes(e.target) && !/frozen|stopped/.test(e.why || "")
              ? [" ", el("button", { class: "link", onclick: () => ccGrant(s.id, e.target, false) }, "allow")] : null),
          el("td", { class: "why" }, e.refused || e.hook === "usage" ? [e.rule, e.why].filter(Boolean).join(": ") : ""))))))));
    }
  }
  out.push(rows.length ? table(["session", "agent", "where", "herdr pane", "project", "started", "last", "status", "CPU · memory", "passed / refused", "tools / config", ""], rows)
    : el("p", { class: "muted" }, "No sessions yet. Start one with sluss claude or sluss codex in a project folder."));
  out.push(...ccMailView(j.mail || {}));
  out.push(...ccPackagesView(pkgs));
  out.push(el("h2", {}, "The gate's rules for Claude Code"),
    table(["rule", "folders"], [
      el("tr", {}, el("td", {}, "denied entirely (read and write)"), el("td", { class: "mono" }, (j.deny_paths || []).join("\n"))),
      el("tr", {}, el("td", {}, "may not be written"), el("td", { class: "mono" }, [...(j.protect_paths || []), "<project>/.claude/settings*.json"].join("\n"))),
    ]));
  return out;
}

const views = { overview: viewOverview, claude: viewClaude, risks: viewRisks, network: viewNetwork, log: viewLog };
let rendering = false;
async function render() {
  if (rendering) return;
  rendering = true;
  try {
    const nodes = await views[state.view]();
    const main = $("#main");
    main.replaceChildren(...nodes);
  } catch (e) {
    if (e.message !== "not logged in") $("#main").replaceChildren(el("p", { class: "no" }, "Error: " + e.message));
  } finally {
    rendering = false;
  }
}

document.addEventListener("DOMContentLoaded", async () => {
  for (const b of document.querySelectorAll("#nav button")) {
    b.addEventListener("click", () => {
      document.querySelectorAll("#nav button").forEach((x) => x.classList.toggle("on", x === b));
      state.view = b.dataset.view;
      render();
    });
  }
  await login();
  render();
  // open questions show on the Claude Code tab whatever view is open: a connection is waiting for them
  const ccTab = document.querySelector('#nav button[data-view="claude"]');
  const ccLabel = ccTab ? ccTab.textContent : "";
  setInterval(async () => {
    if (!ccTab || state.login) return;
    try {
      const n = ((await api("/dash/api/cc")).asks || []).length;
      ccTab.textContent = n ? `${ccLabel} (${n} ${n === 1 ? "question" : "questions"})` : ccLabel;
      ccTab.classList.toggle("asking", n > 0);
      document.title = n ? `(${n}) sluss` : "sluss";
    } catch (e) { /* not logged in */ }
  }, 2000);
  setInterval(() => {
    const picked = Array.from(document.querySelectorAll("input[type=file]")).some((i) => i.files && i.files.length);
    if ($("#auto").checked && !state.login && !picked && !document.querySelector("select:focus, input:focus, .chart:hover")) render();
  }, 3000);
});
