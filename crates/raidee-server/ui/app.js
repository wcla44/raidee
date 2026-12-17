// raidee — web UI. Aucune dépendance. Règle absolue : tout ce qui vient du serveur (noms, sorties de
// missions = logs de prod, donc potentiellement écrits par un attaquant) est inséré en TEXTE via
// `el()` / textContent, jamais en HTML. La CSP interdit de toute façon les scripts en ligne.

const SVG = "http://www.w3.org/2000/svg";
const $ = (id) => document.getElementById(id);

/** Crée un élément ; les enfants chaînes deviennent des nœuds TEXTE. */
function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") n.className = v;
    // CSSOM et non attribut : la CSP (style-src 'self') bloque les attributs style
    else if (k === "style") n.style.cssText = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : String(v));
  }
  for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) n.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return n;
}
function sv(tag, attrs = {}, ...kids) {
  const n = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== undefined && v !== null) n.setAttribute(k, String(v));
  for (const k of kids.flat()) if (k) n.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return n;
}

// ── nature des cibles : couleur, icône, actions rapides suggérées par les capacités ───────────
// couleurs en hexadécimal : les attributs de présentation SVG n'acceptent pas tous var()
const KINDS = {
  node: { label: "nœud", icon: "◧", color: "#7b93ff" },
  k8s: { label: "kubernetes", icon: "⎈", color: "#a78bfa" },
  prometheus: { label: "prometheus", icon: "≋", color: "#fb923c" },
  alertmanager: { label: "alerting", icon: "!", color: "#f472b6" },
  loki: { label: "loki", icon: "≡", color: "#34d399" },
  graylog: { label: "graylog", icon: "≡", color: "#2dd4bf" },
};
const kind = (k) => KINDS[k] || { label: k || "?", icon: "•", color: "#94a3b8" };

/** Découverte : les outils annoncés par la cible → des actions rapides prêtes à lancer. */
function quickActions(t) {
  const tools = new Set((t.tools || []).map((x) => x.name));
  const a = [];
  const add = (tool, cmd, label) => tools.has(tool) && a.push({ cmd, label: label || cmd });
  add("sysinfo", "sysinfo");
  add("procs", "procs --sort cpu --limit 15", "procs (top cpu)");
  add("procs", "procs --sort mem --limit 15", "procs (top mém.)");
  add("disks", "disks");
  add("units", "units --failed", "units en échec");
  add("logs", "logs --since 1h --priority err --lines 50", "journal : erreurs 1 h");
  add("sockets", "sockets --state listen", "ports en écoute");
  add("files", "files ls /var/log", "files /var/log");
  add("k8s", "k8s get pods -A", "pods (tous)");
  add("k8s", "k8s events -A --warnings", "événements Warning");
  add("k8s", "k8s get nodes", "nœuds");
  add("k8s", "k8s top nodes", "top nœuds");
  add("k8s", "k8s get deployments -A", "déploiements");
  add("promq", "promq up", "promq up");
  add("promq", "promq 'count by (job) (up == 0)'", "cibles down");
  add("alerts", "alerts", "alertes actives");
  add("alerts", "alerts --silences", "silences");
  if (tools.has("logq")) {
    if (t.kind === "graylog") a.push({ cmd: 'logq "level:<=3" --since 1h --limit 50', label: "graylog : erreurs 1 h" });
    else a.push({ cmd: "logq '{job=~\".+\"} |~ \"(?i)error|fatal\"' --since 1h --limit 50", label: "loki : erreurs 1 h" });
  }
  a.push({ cmd: "tools", label: "tools" });
  return a;
}

// ── état ─────────────────────────────────────────────────────────────────────────────────────
const S = {
  token: sessionStorage.getItem("raidee.token") || "",
  me: null,
  raidlets: [],
  targets: [],
  sel: null, // { type: "raidlet"|"target", id }
  console: null, // cible du jack-in
  pos: new Map(), // id de nœud → {x, y}
  particles: [],
  missions: [], // horodatages des missions (débit)
  view: { x: 0, y: 0, k: 1 },
  history: JSON.parse(sessionStorage.getItem("raidee.history") || "{}"),
};

// ── API ──────────────────────────────────────────────────────────────────────────────────────
class Unauthorized extends Error {}
async function api(path, opts = {}) {
  const r = await fetch(path, { ...opts, headers: { authorization: `Bearer ${S.token}`, "content-type": "application/json", ...(opts.headers || {}) } });
  if (r.status === 401) throw new Unauthorized();
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body?.error ? `${body.error.code} : ${body.error.message}` : `HTTP ${r.status}`);
  return body;
}

// ── connexion ────────────────────────────────────────────────────────────────────────────────
function showLogin(msg) {
  $("login").hidden = false;
  $("login-error").hidden = !msg;
  $("login-error").textContent = msg || "";
  $("token").focus();
}
$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  S.token = $("token").value.trim();
  try {
    S.me = await api("/api/v1/whoami");
    sessionStorage.setItem("raidee.token", S.token);
    $("login").hidden = true;
    $("token").value = "";
    start();
  } catch (err) {
    showLogin(err instanceof Unauthorized ? "Jeton refusé." : `Serveur injoignable : ${err.message}`);
  }
});
$("logout").addEventListener("click", () => {
  sessionStorage.removeItem("raidee.token");
  location.reload();
});

// ── données ──────────────────────────────────────────────────────────────────────────────────
let refreshTimer = null;
async function refresh() {
  try {
    const [raidlets, targets] = await Promise.all([api("/api/v1/raidlets"), api("/api/v1/targets")]);
    S.raidlets = raidlets;
    S.targets = targets;
    layout();
    draw();
    stats();
    if (S.sel) inspect(S.sel);
  } catch (e) {
    if (e instanceof Unauthorized) showLogin("Session expirée.");
  }
}
function scheduleRefresh() {
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(refresh, 250);
}

function stats() {
  const up = S.raidlets.filter((r) => r.connected).length;
  $("st-raidlets").textContent = `${up}/${S.raidlets.length}`;
  $("st-targets").textContent = String(S.targets.length);
  const deg = S.raidlets.filter((r) => (r.degraded || []).length).length;
  $("st-degraded").textContent = String(deg);
  $("st-degraded").className = "stat-v " + (deg ? "warn" : "ok");
  rate();
}
function rate() {
  const now = Date.now();
  S.missions = S.missions.filter((t) => now - t < 10 * 60_000);
  $("st-rate").textContent = String(S.missions.filter((t) => now - t < 60_000).length);
  const buckets = Array.from({ length: 10 }, (_, i) => S.missions.filter((t) => now - t >= (9 - i) * 60_000 && now - t < (10 - i) * 60_000).length);
  const max = Math.max(1, ...buckets);
  $("st-spark").querySelector("polyline").setAttribute("points", buckets.map((b, i) => `${(i * 60) / 9},${17 - (b / max) * 15}`).join(" "));
}

// ── disposition : serveur au centre, raidlets en orbite, cibles en éventail ─────────────────
function layout() {
  S.pos.clear();
  S.pos.set("core", { x: 0, y: 0 });
  const rl = [...S.raidlets].sort((a, b) => a.name.localeCompare(b.name));
  const n = Math.max(rl.length, 1);
  const R = Math.max(230, 70 + n * 34);
  rl.forEach((r, i) => {
    const a = -Math.PI / 2 + (i / n) * Math.PI * 2;
    S.pos.set(`r:${r.name}`, { x: Math.cos(a) * R, y: Math.sin(a) * R, a });
    const ts = S.targets.filter((t) => t.raidlet === r.name);
    const m = ts.length;
    const spread = Math.min(Math.PI * 1.1, 0.72 * m);
    ts.forEach((t, j) => {
      const ta = a + (m === 1 ? 0 : -spread / 2 + (j / (m - 1)) * spread);
      const rr = 88 + (m >= 4 ? (j % 2) * 34 : 0);
      S.pos.set(`t:${t.target}`, { x: Math.cos(a) * R + Math.cos(ta) * rr, y: Math.sin(a) * R + Math.sin(ta) * rr });
    });
  });
  S.R = R;
}

// ── rendu SVG ────────────────────────────────────────────────────────────────────────────────
const world = $("world");
let coreSpin = null;
function draw() {
  world.replaceChildren();
  const R = S.R || 240;
  world.append(sv("circle", { class: "orbit", r: R }), sv("circle", { class: "orbit inner", r: R * 0.55 }));
  // arêtes
  for (const r of S.raidlets) {
    const p = S.pos.get(`r:${r.name}`);
    world.append(sv("line", { class: "edge" + (r.connected ? "" : " down"), x1: 0, y1: 0, x2: p.x, y2: p.y }));
    for (const t of S.targets.filter((t) => t.raidlet === r.name)) {
      const q = S.pos.get(`t:${t.target}`);
      world.append(sv("line", { class: "spoke", x1: p.x, y1: p.y, x2: q.x, y2: q.y }));
    }
  }
  // cœur : le serveur (lentille + balayage, comme le logo)
  coreSpin = sv("g", {}, sv("circle", { class: "core-dot", cx: 46, cy: 0, r: 6 }));
  world.append(
    sv(
      "g",
      { class: "node core" },
      sv("circle", { class: "core-halo", r: 120 }),
      sv("circle", { class: "core-ring", r: 36 }),
      sv("line", { class: "core-scan", x1: -17, y1: -12, x2: 17, y2: -12 }),
      sv("line", { class: "core-scan", x1: -17, y1: 0, x2: 9, y2: 0 }),
      sv("line", { class: "core-scan", x1: -17, y1: 12, x2: 0, y2: 12 }),
      coreSpin,
      sv("text", { y: 62, "text-anchor": "middle" }, "raidee-server"),
    ),
  );
  // raidlets
  for (const r of S.raidlets) {
    const p = S.pos.get(`r:${r.name}`);
    const deg = (r.degraded || []).length > 0;
    const cls = ["node", "raidlet", r.connected ? "alive" : "down", deg ? "degraded" : "", S.sel?.type === "raidlet" && S.sel.id === r.name ? "sel" : ""].join(" ");
    const g = sv(
      "g",
      { class: cls, transform: `translate(${p.x},${p.y})`, "data-id": `r:${r.name}`, tabindex: 0 },
      sv("circle", { class: "rl-halo", r: 48 }),
      sv("circle", { class: "rl-ring", r: 30 }),
      sv("circle", { class: "rl-body", r: 22 }),
      sv("circle", { r: 5, fill: r.connected ? (deg ? "#fbbf24" : "#7dd3fc") : "#4a5272" }),
      sv("text", { y: 46, "text-anchor": "middle" }, r.name),
      sv("text", { class: "sub", y: 60, "text-anchor": "middle" }, r.connected ? `${(r.targets || []).length} cible(s)` : "déconnecté"),
    );
    g.addEventListener("click", (e) => (e.stopPropagation(), select({ type: "raidlet", id: r.name })));
    hover(g, () => [r.name, `${r.status} · ${r.connected ? "connecté" : "déconnecté"}${r.version ? " · v" + r.version : ""}`, deg ? `dégradé : ${r.degraded.join(" ; ")}` : null]);
    world.append(g);
  }
  // cibles
  for (const t of S.targets) {
    const q = S.pos.get(`t:${t.target}`);
    if (!q) continue;
    const k = kind(t.kind);
    const g = sv(
      "g",
      { class: "node target" + (S.sel?.type === "target" && S.sel.id === t.target ? " sel" : ""), transform: `translate(${q.x},${q.y})`, "data-id": `t:${t.target}`, tabindex: 0 },
      sv("circle", { class: "tg-body", r: 15, stroke: k.color }),
      sv("text", { class: "tg-icon", fill: k.color, y: 0.5 }, k.icon),
      sv("text", { class: "sub", y: 30, "text-anchor": "middle" }, t.target),
    );
    g.addEventListener("click", (e) => (e.stopPropagation(), select({ type: "target", id: t.target })));
    g.addEventListener("dblclick", (e) => (e.stopPropagation(), jackIn(t.target)));
    hover(g, () => [t.target, `${k.label} · via ${t.raidlet}`, `outils : ${(t.tools || []).map((x) => x.name).join(", ") || "—"}`, "double-clic : jack-in"]);
    world.append(g);
  }
  const pl = sv("g", { id: "particles" });
  world.append(pl);
  legend();
  applyView();
}

function legend() {
  const kinds = [...new Set(S.targets.map((t) => t.kind))];
  $("legend").replaceChildren(
    ...kinds.map((k) => el("span", {}, el("i", { style: `background:${kind(k).color}` }), kind(k).label)),
    el("span", {}, el("i", { style: "background:#34d399" }), "connecté"),
    el("span", {}, el("i", { style: "background:#fbbf24" }), "dégradé"),
    el("span", {}, el("i", { style: "background:#f87171" }), "déconnecté"),
  );
}

// ── infobulle ────────────────────────────────────────────────────────────────────────────────
const tip = $("tooltip");
function hover(g, lines) {
  g.addEventListener("mousemove", (e) => {
    const [title, ...rest] = lines().filter(Boolean);
    tip.replaceChildren(el("b", {}, title), ...rest.map((l) => el("div", { class: "muted" }, l)));
    const box = $("stage").getBoundingClientRect();
    tip.style.left = `${e.clientX - box.left + 14}px`;
    tip.style.top = `${e.clientY - box.top + 14}px`;
    tip.hidden = false;
  });
  g.addEventListener("mouseleave", () => (tip.hidden = true));
}

// ── zoom et déplacement ──────────────────────────────────────────────────────────────────────
const sky = $("sky");
function applyView() {
  const { width, height } = sky.getBoundingClientRect();
  world.setAttribute("transform", `translate(${width / 2 + S.view.x},${height / 2 + S.view.y}) scale(${S.view.k})`);
}
function fit() {
  const { width, height } = sky.getBoundingClientRect();
  const need = (S.R || 240) * 2 + 420;
  S.view = { x: 40, y: -30, k: Math.max(0.35, Math.min(1.2, Math.min(width, height) / need)) };
  applyView();
}
function zoom(f, cx, cy) {
  const { width, height } = sky.getBoundingClientRect();
  const k = Math.max(0.25, Math.min(3, S.view.k * f));
  const px = (cx ?? width / 2) - width / 2;
  const py = (cy ?? height / 2) - height / 2;
  S.view.x = px - ((px - S.view.x) * k) / S.view.k;
  S.view.y = py - ((py - S.view.y) * k) / S.view.k;
  S.view.k = k;
  applyView();
}
sky.addEventListener("wheel", (e) => {
  e.preventDefault();
  const b = sky.getBoundingClientRect();
  zoom(e.deltaY < 0 ? 1.12 : 1 / 1.12, e.clientX - b.left, e.clientY - b.top);
}, { passive: false });
let drag = null;
sky.addEventListener("pointerdown", (e) => {
  if (e.target.closest(".node")) return;
  drag = { x: e.clientX, y: e.clientY, vx: S.view.x, vy: S.view.y, moved: false };
  sky.classList.add("dragging");
});
window.addEventListener("pointermove", (e) => {
  if (!drag) return;
  S.view.x = drag.vx + e.clientX - drag.x;
  S.view.y = drag.vy + e.clientY - drag.y;
  drag.moved = drag.moved || Math.abs(e.clientX - drag.x) + Math.abs(e.clientY - drag.y) > 4;
  applyView();
});
window.addEventListener("pointerup", () => {
  if (drag && !drag.moved) select(null);
  drag = null;
  sky.classList.remove("dragging");
});
$("z-in").addEventListener("click", () => zoom(1.2));
$("z-out").addEventListener("click", () => zoom(1 / 1.2));
$("z-fit").addEventListener("click", fit);
window.addEventListener("resize", applyView);

// ── particules : chaque mission fait un aller (serveur → raidlet → cible) et un retour ───────
function emitParticle(path, color, dur = 900) {
  const pts = path.map((id) => S.pos.get(id)).filter(Boolean);
  if (pts.length < 2) return;
  S.particles.push({ pts, color, t0: performance.now(), dur });
}
function flash(id) {
  const g = world.querySelector(`[data-id="${CSS.escape(id)}"]`);
  if (!g) return;
  g.classList.remove("flash");
  void g.getBBox();
  g.classList.add("flash");
}
let spin = 0;
function frame(now) {
  spin = (spin + 0.25) % 360;
  if (coreSpin) coreSpin.setAttribute("transform", `rotate(${spin})`);
  const layer = world.querySelector("#particles");
  if (layer) {
    layer.replaceChildren();
    S.particles = S.particles.filter((p) => now - p.t0 < p.dur);
    for (const p of S.particles) {
      const u = Math.min(Math.max((now - p.t0) / p.dur, 0), 0.999);
      const seg = (p.pts.length - 1) * u;
      const i = Math.min(Math.floor(seg), p.pts.length - 2);
      const f = seg - i;
      const a = p.pts[i];
      const b = p.pts[i + 1];
      for (let k = 0; k < 6; k++) {
        const fk = Math.max(0, f - k * 0.035);
        layer.append(sv("circle", { class: "particle", cx: a.x + (b.x - a.x) * fk, cy: a.y + (b.y - a.y) * fk, r: 4.5 - k * 0.6, fill: p.color, opacity: 1 - k * 0.15, filter: k === 0 ? "url(#f-glow)" : null }));
      }
    }
  }
  requestAnimationFrame(frame);
}
requestAnimationFrame(frame);

// ── flux d'événements (fetch + lecture SSE : EventSource ne sait pas porter le jeton) ────────
let streamBackoff = 1000;
async function stream() {
  const live = $("live");
  try {
    const r = await fetch("/api/v1/events", { headers: { authorization: `Bearer ${S.token}` } });
    if (r.status === 401) return showLogin("Session expirée.");
    if (!r.ok || !r.body) throw new Error(`HTTP ${r.status}`);
    live.className = "live on";
    live.querySelector("b").textContent = "en direct";
    streamBackoff = 1000;
    const reader = r.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf("\n\n")) >= 0) {
        const block = buf.slice(0, i);
        buf = buf.slice(i + 2);
        const data = block.split("\n").filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trim()).join("\n");
        if (data && data !== "ping") {
          try {
            onEvent(JSON.parse(data));
          } catch {
            /* événement illisible : ignoré */
          }
        }
      }
    }
  } catch {
    /* coupure : on retente */
  }
  live.className = "live wait";
  live.querySelector("b").textContent = "reconnexion…";
  setTimeout(stream, streamBackoff);
  streamBackoff = Math.min(streamBackoff * 2, 15000);
}

function onEvent(ev) {
  switch (ev.type) {
    case "raidlet.connected":
      feed("●", "ok", [el("code", {}, ev.raidlet), " s'est connecté"]);
      scheduleRefresh();
      break;
    case "raidlet.disconnected":
      feed("○", "err", [el("code", {}, ev.raidlet), " déconnecté"]);
      scheduleRefresh();
      break;
    case "mission.sent":
      S.missions.push(Date.now());
      rate();
      emitParticle(["core", `r:${ev.raidlet}`, `t:${ev.target}`], "#7dd3fc", 850);
      feed("▲", "ray", [el("code", {}, ev.principal), " → ", el("code", {}, ev.target), " ", ev.script]);
      break;
    case "mission.result": {
      const ok = ev.exit === 0;
      setTimeout(() => {
        emitParticle([`t:${ev.target}`, `r:${ev.raidlet}`, "core"], ok ? "#34d399" : "#fbbf24", 850);
        flash(`t:${ev.target}`);
      }, 50);
      feed(ok ? "✓" : "!", ok ? "ok" : "warn", [el("code", {}, ev.target), ` exit=${ev.exit} · ${ev.duration_ms} ms`, ev.redactions ? ` · ${ev.redactions} caviardage(s)` : ""]);
      break;
    }
    case "mission.failed":
      emitParticle([`r:${ev.raidlet}`, "core"], "#f87171", 700);
      feed("✗", "err", [el("code", {}, ev.target), ` refusée : ${ev.code}`]);
      break;
    case "proposal.created":
      feed("⟁", "warn", [el("code", {}, ev.principal), " propose une écriture sur ", el("code", {}, ev.target), ev.apply === "danger" ? " — appliquée d'office (danger)" : " — en attente de validation"]);
      if (ev.apply !== "danger") {
        $("inbox-n").classList.remove("pulse");
        void $("inbox-n").offsetWidth;
        $("inbox-n").classList.add("pulse");
      }
      loadInbox();
      break;
    case "proposal.approved":
      feed("✓", "ray", ["proposition ", el("code", {}, ev.proposal), " approuvée par ", el("code", {}, ev.by)]);
      loadInbox();
      break;
    case "proposal.rejected":
      feed("✗", "err", ["proposition ", el("code", {}, ev.proposal), " refusée par ", el("code", {}, ev.by)]);
      loadInbox();
      break;
    case "proposal.done":
    case "proposal.failed":
      feed(ev.type === "proposal.done" ? "✓" : "!", ev.type === "proposal.done" ? "ok" : "err", ["écriture ", el("code", {}, ev.proposal), " sur ", el("code", {}, ev.target), ev.type === "proposal.done" ? " appliquée" : ` en échec (exit=${ev.exit ?? "?"})`]);
      loadInbox();
      break;
    case "release.published":
      feed("↑", "ray", ["release ", el("code", {}, ev.version), ` publiée par ${ev.by}`]);
      loadUpdates();
      break;
    case "policy.set":
      feed("⚙", ev.apply === "danger" ? "err" : "ray", ["politique ", el("code", {}, ev.scope), ` → ${ev.apply || "héritée"} (par ${ev.by})`]);
      scheduleRefresh();
      break;
    case "lagged":
      scheduleRefresh();
      loadInbox();
      break;
  }
}

function feed(icon, cls, parts) {
  const li = el("li", {}, el("span", { class: `ic ${cls}` }, icon), el("span", { class: "ev" }, ...parts), el("time", {}, new Date().toLocaleTimeString("fr-FR")));
  const ol = $("feed");
  ol.prepend(li);
  while (ol.children.length > 40) ol.lastChild.remove();
}

document.querySelector(".feed .panel-h").addEventListener("click", () => document.querySelector(".feed").classList.toggle("folded"));

// ── inspecteur ───────────────────────────────────────────────────────────────────────────────
function select(sel) {
  S.sel = sel;
  draw();
  inspect(sel);
}
function inspect(sel) {
  const raw = $("inspector");
  // replaceChildren() écrirait « null » pour un enfant absent : on filtre
  const box = { replaceChildren: (...k) => raw.replaceChildren(...k.flat().filter((x) => x !== null && x !== undefined && x !== false)) };
  if (!sel) {
    box.replaceChildren(el("div", { class: "empty" }, el("div", { class: "empty-orbit" }, el("i"), el("i"), el("i")), el("p", {}, "Choisissez un raidlet ou une cible dans la constellation."), el("p", { class: "muted small" }, "Chaque raidlet annonce ses capacités ; raidee en déduit ce que vous pouvez explorer.")));
    return;
  }
  if (sel.type === "raidlet") {
    const r = S.raidlets.find((x) => x.name === sel.id);
    if (!r) return inspect(null);
    const ts = S.targets.filter((t) => t.raidlet === r.name);
    const status = r.connected ? ((r.degraded || []).length ? ["dégradé", "warn"] : ["connecté", "ok"]) : ["déconnecté", "err"];
    box.replaceChildren(
      el("div", { class: "ins-h" }, el("h2", {}, r.name), el("span", { class: `badge ${status[1]}` }, status[0])),
      el("p", { class: "muted small" }, "raidlet · démon en lecture seule près des cibles"),
      el(
        "dl",
        { class: "kv" },
        el("dt", {}, "enrôlement"), el("dd", {}, r.status),
        el("dt", {}, "groupe"), el("dd", {}, r.group || "default"),
        el("dt", {}, "écritures"), el("dd", {}, applyBadge(r.apply), el("span", { class: "muted small" }, ` (${r.apply_from || "défaut"})`)),
        el("dt", {}, "version"), el("dd", {}, r.version || "—"),
        el("dt", {}, "vu"), el("dd", {}, r.last_seen ? new Date(r.last_seen * 1000).toLocaleString("fr-FR") : "—"),
        el("dt", {}, "cibles"), el("dd", {}, String(ts.length)),
      ),
      ...(r.degraded || []).map((d) => el("div", { class: "degr" }, "! ", d)),
      el("div", { class: "sec" }, "Cibles"),
      ...ts.map(targetCard),
      ts.length ? null : el("p", { class: "muted small" }, r.connected ? "Aucune cible annoncée." : "Raidlet déconnecté : ses cibles réapparaîtront à sa reconnexion."),
    );
  } else {
    const t = S.targets.find((x) => x.target === sel.id);
    if (!t) return inspect(null);
    const k = kind(t.kind);
    box.replaceChildren(
      el("div", { class: "ins-h" }, el("span", { class: "ico", style: `color:${k.color}` }, k.icon), el("h2", {}, t.target), el("span", { class: "badge", style: `color:${k.color}` }, k.label)),
      el("p", { class: "muted small" }, "cible servie par ", el("a", { href: "#", class: "ray", onclick: (e) => (e.preventDefault(), select({ type: "raidlet", id: t.raidlet })) }, t.raidlet)),
      el("dl", { class: "kv" }, el("dt", {}, "groupe"), el("dd", {}, t.group || "default"), el("dt", {}, "écritures"), el("dd", {}, applyBadge(t.apply || "off"))),
      t.apply === "danger" ? el("div", { class: "note-danger" }, "Mode danger : un agent applique lui-même ses propositions sur cette cible, sans validation humaine.") : null,
      el("div", { class: "sec" }, "Capacités"),
      el("div", { class: "chips" }, ...(t.caps || []).map((c) => el("span", { class: "chip cap" }, c))),
      el("div", { class: "sec" }, "Outils découverts"),
      ...(t.tools || []).map((x) => el("div", { class: "tcard" }, el("span", { class: "ico", style: `background:rgba(76,111,255,.12);color:${k.color}` }, x.name.slice(0, 2)), el("div", {}, el("div", { class: "tn" }, x.name), el("div", { class: "tk" }, x.summary)), el("button", { class: "btn small", type: "button", onclick: () => jackIn(t.target, `${x.name} --help`) }, "aide"))),
      el("div", { style: "margin-top:14px" }, el("button", { class: "btn primary", type: "button", onclick: () => jackIn(t.target) }, "⌁ Jack-in")),
    );
  }
}
function targetCard(t) {
  const k = kind(t.kind);
  return el(
    "div",
    { class: "tcard" },
    el("span", { class: "ico", style: `background:rgba(255,255,255,.04);color:${k.color};border:1px solid ${k.color}` }, k.icon),
    el("div", {}, el("div", { class: "tn" }, t.target), el("div", { class: "tk" }, `${k.label} · ${(t.tools || []).map((x) => x.name).join(", ")}`)),
    el("button", { class: "btn small", type: "button", onclick: () => jackIn(t.target) }, "⌁ jack-in"),
  );
}

// ── jack-in : une console attachée à une cible ───────────────────────────────────────────────
function jackIn(target, prefill) {
  const t = S.targets.find((x) => x.target === target);
  if (!t) return;
  S.console = target;
  const k = kind(t.kind);
  $("console").hidden = false;
  $("c-target").textContent = target;
  $("c-target").style.color = k.color;
  $("c-meta").textContent = `${k.label} · via ${t.raidlet}`;
  $("c-caps").replaceChildren(...(t.caps || []).map((c) => el("span", { class: "chip cap" }, c)));
  $("c-quick").replaceChildren(...quickActions(t).map((a) => el("button", { type: "button", title: a.cmd, onclick: () => runCmd(a.cmd) }, a.label)));
  $("c-prompt").textContent = `${target}$`;
  $("c-out").replaceChildren(el("div", { class: "muted small" }, `Connecté à ${target}. Les actions ci-dessus viennent des outils que cette cible annonce. Tout est en lecture seule.`));
  $("c-input").value = prefill || "";
  $("c-input").focus();
  hist = { list: S.history[target] || [], i: -1 };
  flash(`t:${target}`);
}
$("c-close").addEventListener("click", () => {
  $("console").hidden = true;
  S.console = null;
});

let hist = { list: [], i: -1 };
const COMMON = ["tools", "cat", "grep", "awk", "sed", "sort", "uniq", "head", "tail", "wc", "cut", "jq", "ls", "find", "tr", "xargs"];
$("c-input").addEventListener("keydown", (e) => {
  const inp = e.target;
  if (e.key === "ArrowUp" && hist.list.length) {
    e.preventDefault();
    hist.i = Math.min(hist.i + 1, hist.list.length - 1);
    inp.value = hist.list[hist.list.length - 1 - hist.i];
  } else if (e.key === "ArrowDown") {
    e.preventDefault();
    hist.i = Math.max(hist.i - 1, -1);
    inp.value = hist.i < 0 ? "" : hist.list[hist.list.length - 1 - hist.i];
  } else if (e.key === "Tab") {
    e.preventDefault();
    const t = S.targets.find((x) => x.target === S.console);
    const words = [...(t?.tools || []).map((x) => x.name), ...COMMON];
    const m = /(^|\|\s*)([\w-]*)$/.exec(inp.value);
    if (m) {
      const c = words.filter((w) => w.startsWith(m[2]));
      if (c.length === 1) inp.value = inp.value.slice(0, inp.value.length - m[2].length) + c[0] + " ";
      else if (c.length > 1) $("c-out").append(el("div", { class: "muted small" }, c.join("  ")));
    }
  } else if (e.key === "l" && e.ctrlKey) {
    e.preventDefault();
    $("c-out").replaceChildren();
  }
});
$("c-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const cmd = $("c-input").value.trim();
  if (cmd) runCmd(cmd);
});

async function runCmd(cmd) {
  const target = S.console;
  if (!target) return;
  $("c-input").value = "";
  const list = (S.history[target] ||= []);
  if (list[list.length - 1] !== cmd) list.push(cmd);
  if (list.length > 100) list.shift();
  sessionStorage.setItem("raidee.history", JSON.stringify(S.history));
  hist = { list, i: -1 };
  const out = $("c-out");
  const flying = el("div", { class: "flying small" }, "mission en vol…");
  const block = el("div", { class: "run" }, el("div", { class: "run-cmd", "data-prompt": `${target}$ ` }, cmd), flying);
  out.append(block);
  out.scrollTop = out.scrollHeight;
  try {
    const r = await api("/api/v1/run", { method: "POST", body: JSON.stringify({ target, script: cmd, timeout_s: 60 }) });
    flying.remove();
    if (r.stdout) block.append(el("pre", {}, r.stdout));
    if (r.stderr) block.append(el("pre", { class: "stderr" }, r.stderr));
    block.append(
      el(
        "div",
        { class: "run-foot" },
        el("span", { class: r.exit === 0 ? "ok" : "err" }, r.exit === 0 ? "✓ exit 0" : `✗ exit ${r.exit}`),
        el("span", {}, `${r.duration_ms} ms`),
        r.truncated ? el("span", { class: "warn" }, "sortie tronquée") : null,
        r.redactions ? el("span", { class: "warn" }, `${r.redactions} caviardage(s)`) : null,
        el("span", { title: "entrée d'audit chaînée du raidlet" }, `audit ${String(r.audit_hash || "").slice(0, 12)}`),
        el("span", {}, `signé par ${r.raidlet}`),
      ),
    );
  } catch (err) {
    flying.remove();
    if (err instanceof Unauthorized) return showLogin("Session expirée.");
    block.append(el("pre", { class: "stderr" }, err.message));
  }
  out.scrollTop = out.scrollHeight;
}

// ── inbox : actions en écriture proposées, validation humaine ────────────────────────────────
S.inbox = { filter: "pending", list: [], sel: null, armed: null, armTimer: null };
const APPLY = { human: "validation humaine", danger: "⚠ danger : l'agent applique", off: "aucune écriture" };
function applyBadge(m) {
  return el("span", { class: `apply ${m || "off"}` }, APPLY[m] || m || "aucune écriture");
}
const ST = { pending: "en attente", approved: "approuvée", running: "en cours", done: "appliquée", failed: "échec", rejected: "refusée", expired: "expirée" };
function ago(t) {
  const s = Math.max(0, Math.round(Date.now() / 1000 - t));
  return s < 60 ? `il y a ${s} s` : s < 3600 ? `il y a ${Math.round(s / 60)} min` : s < 86400 ? `il y a ${Math.round(s / 3600)} h` : `il y a ${Math.round(s / 86400)} j`;
}
async function loadInbox() {
  try {
    const pending = await api("/api/v1/proposals?status=pending");
    $("inbox-n").hidden = pending.length === 0;
    $("inbox-n").textContent = String(pending.length);
    if ($("inbox").hidden) return;
    S.inbox.list = S.inbox.filter === "pending" ? pending : await api("/api/v1/proposals?limit=100");
    renderInbox();
  } catch (e) {
    if (e instanceof Unauthorized) showLogin("Session expirée.");
  }
}
function renderInbox() {
  const list = S.inbox.list;
  if (S.inbox.sel && !list.find((p) => p.id === S.inbox.sel)) S.inbox.sel = null;
  if (!S.inbox.sel && list.length) S.inbox.sel = list[0].id;
  $("inbox-list").replaceChildren(
    ...list.map((p) =>
      el(
        "li",
        { class: p.id === S.inbox.sel ? "on" : "", onclick: () => ((S.inbox.sel = p.id), disarm(), renderInbox()) },
        el("div", { class: "l1" }, el("span", { class: `st ${p.status}` }, ST[p.status] || p.status), el("b", {}, p.target), el("span", { class: "muted" }, p.id)),
        el("div", { class: "l2" }, (p.reason || "").split("\n")[0]),
        el("div", { class: "l3" }, `${p.proposed_by} · ${ago(p.created)}`),
      ),
    ),
  );
  if (!list.length) $("inbox-list").append(el("li", { class: "muted small" }, S.inbox.filter === "pending" ? "Rien en attente." : "Aucune proposition."));
  renderDetail(list.find((p) => p.id === S.inbox.sel));
}
function renderDetail(p) {
  const box = $("inbox-detail");
  if (!p) return box.replaceChildren(el("p", { class: "muted" }, "Sélectionnez une proposition."));
  const role = S.me?.role || "viewer";
  const canDecide = role === "approver" || role === "admin";
  const own = S.me?.name === p.proposed_by;
  const target = S.targets.find((t) => t.target === p.target);
  const parts = [
    el("div", { class: "ins-h" }, el("h3", {}, p.target), el("span", { class: `st ${p.status}` }, ST[p.status] || p.status), target ? applyBadge(target.apply) : null),
    el("p", { class: "muted small" }, `${p.id} · proposée par ${p.proposed_by} ${ago(p.created)} · raidlet ${p.raidlet}`, p.decided_by ? ` · décidée par ${p.decided_by}` : "", p.note ? ` · « ${p.note} »` : ""),
    el("div", { class: "sec" }, "Motif"),
    el("p", { class: "txt" }, p.reason || "—"),
    p.risk ? el("div", { class: "sec" }, "Risque") : null,
    p.risk ? el("p", { class: "txt" }, p.risk) : null,
    p.rollback ? el("div", { class: "sec" }, "Retour arrière") : null,
    p.rollback ? el("p", { class: "txt" }, p.rollback) : null,
    el("div", { class: "script-h" }, el("span", {}, "SCRIPT EXÉCUTÉ EN ROOT"), el("span", {}, `sha256 ${p.script_sha256.slice(0, 16)}…`)),
    el("pre", { class: "script" }, p.script),
  ];
  if (p.result) {
    if (p.result.error) parts.push(el("div", { class: "sec" }, "Échec"), el("pre", { class: "stderr" }, `${p.result.error.code} : ${p.result.error.message}`));
    else {
      parts.push(el("div", { class: "sec" }, `Résultat · exit=${p.result.exit} · ${p.result.duration_ms} ms`));
      if (p.result.stdout) parts.push(el("pre", { class: "c-out" }, p.result.stdout));
      if (p.result.stderr) parts.push(el("pre", { class: "c-out stderr" }, p.result.stderr));
    }
  }
  if (p.status === "pending") {
    if (!canDecide) parts.push(el("p", { class: "muted small" }, `Votre rôle (${role}) ne permet pas de décider : il faut approver ou admin.`));
    else {
      const note = el("input", { type: "text", placeholder: "note (motif du refus, remarque…)", maxlength: 2000 });
      const armed = S.inbox.armed === p.id;
      parts.push(
        el(
          "div",
          { class: "decide" },
          note,
          el("button", { class: "btn", type: "button", onclick: () => decide(p, false, note.value) }, "Refuser"),
          own
            ? el("span", { class: "muted small" }, "Vous ne pouvez pas approuver votre propre proposition.")
            : el(
                "button",
                { class: `btn danger${armed ? " armed" : ""}`, type: "button", onclick: () => (armed ? decide(p, true, note.value) : arm(p)) },
                armed ? `Confirmer : exécuter en root sur ${p.target}` : "Approuver…",
              ),
        ),
      );
    }
  }
  box.replaceChildren(...parts.filter(Boolean));
}
function arm(p) {
  S.inbox.armed = p.id;
  clearTimeout(S.inbox.armTimer);
  S.inbox.armTimer = setTimeout(() => (disarm(), renderInbox()), 6000);
  renderInbox();
}
function disarm() {
  S.inbox.armed = null;
  clearTimeout(S.inbox.armTimer);
}
async function decide(p, approve, note) {
  disarm();
  try {
    await api(`/api/v1/proposals/${encodeURIComponent(p.id)}/${approve ? "approve" : "reject"}`, { method: "POST", body: JSON.stringify({ note: note || null }) });
    await loadInbox();
    if (approve) {
      // attendre le résultat (long-poll) puis réafficher
      await api(`/api/v1/proposals/${encodeURIComponent(p.id)}?wait=300`).catch(() => null);
      await loadInbox();
    }
  } catch (e) {
    if (e instanceof Unauthorized) return showLogin("Session expirée.");
    $("inbox-detail").prepend(el("div", { class: "note-danger" }, e.message));
  }
}
function openInbox(open) {
  $("inbox").hidden = !open;
  if (open) loadInbox();
}
$("inbox-btn").addEventListener("click", () => openInbox($("inbox").hidden));
$("inbox-close").addEventListener("click", () => openInbox(false));
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("inbox").hidden) openInbox(false);
});
for (const b of document.querySelectorAll("#inbox-tabs .tab"))
  b.addEventListener("click", () => {
    S.inbox.filter = b.dataset.f;
    for (const x of document.querySelectorAll("#inbox-tabs .tab")) x.classList.toggle("on", x === b);
    S.inbox.sel = null;
    loadInbox();
  });

// ── mises à jour : la flotte face à la release publiée (ADR 0016) ─────────────────────────────
async function loadUpdates() {
  try {
    const u = await api("/api/v1/updates");
    const b = $("upd");
    if (!u.available) return void (b.hidden = true);
    const late = [u.server.outdated ? `raidee-server ${u.server.version}` : null, ...u.raidlets.filter((r) => r.outdated).map((r) => `raidlet ${r.name} ${r.version}`)].filter(Boolean);
    b.hidden = false;
    b.className = late.length ? "upd" : "upd ok";
    b.textContent = late.length ? `↑ ${u.available} · ${late.length} à mettre à jour` : `v${u.available} · à jour`;
    b.title = late.length ? `En retard sur ${u.available} :\n${late.join("\n")}\n\nraidee upgrade --check` : `Toute la flotte connectée est en ${u.available}.`;
  } catch {}
}

// ── démarrage ────────────────────────────────────────────────────────────────────────────────
let started = false;
async function start() {
  if (started) return;
  started = true;
  $("me").textContent = S.me ? `${S.me.name} · ${S.me.role}` : "";
  await refresh();
  fit();
  stream();
  loadInbox();
  loadUpdates();
  setInterval(loadUpdates, 60000);
  setInterval(refresh, 20000);
  setInterval(loadInbox, 20000);
  setInterval(rate, 5000);
}
(async () => {
  if (!S.token) return showLogin();
  try {
    S.me = await api("/api/v1/whoami");
    start();
  } catch {
    showLogin();
  }
})();
