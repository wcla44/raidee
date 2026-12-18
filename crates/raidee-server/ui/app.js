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

// ── langues : un seul dictionnaire, `t()` pour le texte, `tn()` pour mêler texte et nœuds ─────
// Les messages venus du serveur (erreurs d'API) restent tels qu'envoyés.
const I18N = {
  fr: {
    "doc.title": "raidee — voir la prod sans y toucher",
    tagline: "voir la prod sans y toucher",
    "lang.title": "Langue",
    "login.token": "Jeton d'accès",
    "login.hint": "Le jeton reste dans cet onglet (sessionStorage). Chaque action est faite en votre nom et auditée, comme avec la CLI.",
    "login.enter": "Entrer",
    "login.refused": "Jeton refusé.",
    "login.unreachable": "Serveur injoignable : {msg}",
    "session.expired": "Session expirée.",
    "stat.raidlets": "raidlets",
    "stat.targets": "cibles",
    "stat.rate": "missions / min",
    "stat.degraded": "dégradés",
    "live.title": "flux d'événements",
    "live.off": "hors ligne",
    "live.on": "en direct",
    "live.wait": "reconnexion…",
    "inbox.btn.title": "Inbox : actions en écriture proposées",
    logout: "Quitter",
    "sky.aria": "Constellation des raidlets et de leurs cibles",
    "zoom.in": "Zoom avant",
    "zoom.out": "Zoom arrière",
    "zoom.fit": "Recentrer",
    "feed.title": "Activité",
    "feed.sub": "en direct · cliquer pour replier",
    "feed.fold": "replier / déplier",
    "feed.toggle": "afficher / masquer le détail",
    "feed.script_cut": "tronqué à 200 caractères — script complet dans l'audit (`raidee audit`)",
    "feed.output": "Afficher la sortie",
    "feed.output_loading": "chargement…",
    "feed.output_truncated": "sortie tronquée par le raidlet (on garde la fin)",
    "feed.history": "historique",
    "inbox.aria": "Inbox des propositions",
    "inbox.sub": "actions en écriture proposées · exécutées en root après validation",
    close: "Fermer",
    "inbox.tab.pending": "En attente",
    "inbox.tab.all": "Historique",
    "inbox.none_pending": "Rien en attente.",
    "inbox.none": "Aucune proposition.",
    "inbox.select": "Sélectionnez une proposition.",
    "inbox.meta": "{id} · proposée par {by} {ago} · raidlet {raidlet}",
    "inbox.decided": " · décidée par {by}",
    "inbox.note": " · « {note} »",
    "inbox.reason": "Motif",
    "inbox.risk": "Risque",
    "inbox.rollback": "Retour arrière",
    "inbox.script": "SCRIPT EXÉCUTÉ EN ROOT",
    "inbox.failure": "Échec",
    "inbox.result": "Résultat · exit={exit} · {ms} ms",
    "inbox.role": "Votre rôle ({role}) ne permet pas de décider : il faut approver ou admin.",
    "inbox.note_ph": "note (motif du refus, remarque…)",
    "inbox.reject": "Refuser",
    "inbox.own": "Vous ne pouvez pas approuver votre propre proposition.",
    "inbox.confirm": "Confirmer : exécuter en root sur {target}",
    "inbox.approve": "Approuver…",
    "ins.empty1": "Choisissez un raidlet ou une cible dans la constellation.",
    "ins.empty2": "Chaque raidlet annonce ses capacités ; raidee en déduit ce que vous pouvez explorer.",
    "ins.raidlet_sub": "raidlet · démon en lecture seule près des cibles",
    "ins.enrollment": "enrôlement",
    "ins.group": "groupe",
    "ins.writes": "écritures",
    "ins.default": "défaut",
    "ins.version": "version",
    "ins.seen": "vu",
    "ins.targets": "cibles",
    "ins.sec_targets": "Cibles",
    "ins.no_targets": "Aucune cible annoncée.",
    "ins.rl_down": "Raidlet déconnecté : ses cibles réapparaîtront à sa reconnexion.",
    "ins.served_by": "cible servie par {raidlet}",
    "ins.danger": "Mode danger : un agent applique lui-même ses propositions sur cette cible, sans validation humaine.",
    "ins.caps": "Capacités",
    "ins.tools": "Outils découverts",
    "ins.help": "aide",
    "ins.jackin": "⌁ Jack-in",
    "card.jackin": "⌁ jack-in",
    "state.connected": "connecté",
    "state.degraded": "dégradé",
    "state.disconnected": "déconnecté",
    "node.targets": "{n} cible(s)",
    "tip.degraded": "dégradé : {list}",
    "tip.tools": "outils : {list}",
    "tip.dblclick": "double-clic : jack-in",
    "via": "{kind} · via {raidlet}",
    "kind.node": "nœud",
    "kind.k8s": "kubernetes",
    "kind.prometheus": "prometheus",
    "kind.alertmanager": "alerting",
    "kind.loki": "loki",
    "kind.graylog": "graylog",
    "q.procs_cpu": "procs (top cpu)",
    "q.procs_mem": "procs (top mém.)",
    "q.units_failed": "units en échec",
    "q.logs_err": "journal : erreurs 1 h",
    "q.listen": "ports en écoute",
    "q.pods": "pods (tous)",
    "q.events": "événements Warning",
    "q.nodes": "nœuds",
    "q.top_nodes": "top nœuds",
    "q.deployments": "déploiements",
    "q.down": "cibles down",
    "q.alerts": "alertes actives",
    "q.silences": "silences",
    "q.graylog_err": "graylog : erreurs 1 h",
    "q.loki_err": "loki : erreurs 1 h",
    "c.placeholder": "commande (Tab : compléter · ↑↓ : historique)",
    "c.aria": "commande",
    "c.run": "Lancer",
    "c.foot": "Lecture seule : la cible ne peut pas être modifiée. Chaque mission est signée, exécutée en sandbox, caviardée et auditée.",
    "c.connected": "Connecté à {target}. Les actions ci-dessus viennent des outils que cette cible annonce. Tout est en lecture seule.",
    "run.flying": "mission en vol…",
    "run.truncated": "sortie tronquée",
    "run.redactions": "{n} caviardage(s)",
    "run.audit_title": "entrée d'audit chaînée du raidlet",
    "run.audit": "audit {h}",
    "run.signed": "signé par {raidlet}",
    "apply.human": "validation humaine",
    "apply.danger": "⚠ danger : l'agent applique",
    "apply.off": "aucune écriture",
    "st.pending": "en attente",
    "st.approved": "approuvée",
    "st.running": "en cours",
    "st.done": "appliquée",
    "st.failed": "échec",
    "st.rejected": "refusée",
    "st.expired": "expirée",
    "ago.s": "il y a {n} s",
    "ago.min": "il y a {n} min",
    "ago.h": "il y a {n} h",
    "ago.d": "il y a {n} j",
    "upd.late": "↑ {v} · {n} à mettre à jour",
    "upd.ok": "v{v} · à jour",
    "upd.late_title": "En retard sur {v} :\n{list}\n\nraidee upgrade --check",
    "upd.ok_title": "Toute la flotte connectée est en {v}.",
    "ev.connected": "{raidlet} s'est connecté",
    "ev.disconnected": "{raidlet} déconnecté",
    "ev.sent": "{principal} → {target} {script}",
    "ev.result": "{target} exit={exit} · {ms} ms",
    "ev.redactions": " · {n} caviardage(s)",
    "ev.failed": "{target} refusée : {code}",
    "ev.proposed": "{principal} propose une écriture sur {target}",
    "ev.proposed_danger": " — appliquée d'office (danger)",
    "ev.proposed_wait": " — en attente de validation",
    "ev.approved": "proposition {proposal} approuvée par {by}",
    "ev.rejected": "proposition {proposal} refusée par {by}",
    "ev.done": "écriture {proposal} sur {target} appliquée",
    "ev.pfailed": "écriture {proposal} sur {target} en échec (exit={exit})",
    "ev.release": "release {version} publiée par {by}",
    "ev.policy": "politique {scope} → {apply} (par {by})",
    "ev.inherited": "héritée",
    "f.type": "type",
    "f.ts": "heure",
    "f.received": "reçu",
    "f.principal": "principal",
    "f.by": "par",
    "f.raidlet": "raidlet",
    "f.target": "cible",
    "f.ring": "anneau",
    "f.mission": "mission",
    "f.proposal": "proposition",
    "f.apply": "écritures",
    "f.policy": "politique",
    "f.scope": "portée",
    "f.exit": "code de sortie",
    "f.duration_ms": "durée",
    "f.redactions": "caviardages",
    "f.code": "code d'erreur",
    "f.message": "message",
    "f.error": "erreur",
    "f.reason": "motif",
    "f.version": "version",
    "f.script_sha256": "sha256 du script",
    "f.audit_hash": "empreinte d'audit",
    "f.stdout": "sortie standard",
    "f.stderr": "sortie d'erreur",
    "f.audit_seq": "n° d'audit",
    "f.script": "script",
    "groups.btn": "▦ Groupes",
    "groups.btn.title": "Groupes (environnements) et politique d'écriture",
    "groups.aria": "Groupes de raidlets",
    "groups.title": "Groupes",
    "groups.sub": "environnements · politique d'écriture appliquée à leurs raidlets, surchargeable par raidlet",
    "groups.loading": "chargement…",
    "groups.none": "Aucun groupe.",
    "grp.name": "nom du groupe",
    "grp.name_ph": "nom (A-Z a-z 0-9 . _ -)",
    "grp.desc": "description",
    "grp.desc_ph": "description (facultative)",
    "grp.policy": "politique d'écriture",
    "grp.create": "Créer",
    "grp.cancel": "Annuler",
    "grp.save": "Enregistrer",
    "grp.no_desc": "sans description",
    "grp.inherited": "héritée",
    "grp.inherited_title": "aucune politique explicite : le défaut s'applique ({m})",
    "grp.members": "{n} membre(s)",
    "grp.no_members": "Aucun raidlet.",
    "grp.declared": "déclaré",
    "grp.declared_title": "placé d'avance (inventaire ou admin) : il atterrira ici à son enrôlement",
    "grp.created_by": "créé par {by} {ago}",
    "grp.delete": "Supprimer…",
    "grp.delete_confirm": "Confirmer la suppression de {name}",
    "grp.delete_default": "le groupe default ne se supprime pas",
    "grp.delete_members": "déplacer d'abord ses membres",
    "grp.admin_only": "Lecture seule : seul un admin modifie les groupes (ou via l'inventaire : raidee inventory apply -f).",
    "pol.inherit_default": "hériter du défaut (human)",
    "pol.inherit_group": "hériter du groupe {g} ({m})",
    "pol.off": "off · aucune écriture",
    "pol.human": "human · validation humaine",
    "pol.danger": "danger · l'agent applique",
    "pol.confirm_danger": "Confirmer : écritures appliquées sans validation (danger)",
    "ins.override": "surcharge",
    "ins.from_default": "défaut",
    "ins.from_group": "groupe {g}",
    "ins.from_raidlet": "surcharge du raidlet",
    "ev.group_created": "groupe {name} créé (écritures : {apply}) par {by}",
    "ev.group_updated": "groupe {name} modifié par {by}",
    "ev.group_deleted": "groupe {name} supprimé par {by}",
    "ev.raidlet_group": "{raidlet} : groupe {from} → {group} (par {by})",
    "ev.enrolled": "{raidlet} enrôlé dans le groupe {group}",
    "ev.enrolled_pending": "{raidlet} demande à s'enrôler (groupe {group}) : à approuver",
    "ev.inventory": "inventaire appliqué : {n} changement(s) par {by}",
    "ev.inventory_prune": " · avec retrait de ce qu'il ne déclare pas",
    "f.name": "nom",
    "f.from": "depuis",
    "f.group": "groupe",
    "f.status": "statut",
    "f.description": "description",
    "f.enrolled": "enrôlé",
    "f.changes": "changements",
    "f.prune": "retrait (prune)",
    "f.pubkey": "clé publique",
    "f.inventory_sha256": "sha256 de l'inventaire",
  },
  en: {
    "doc.title": "raidee — see prod without touching it",
    tagline: "see prod without touching it",
    "lang.title": "Language",
    "login.token": "Access token",
    "login.hint": "The token stays in this tab (sessionStorage). Every action is made in your name and audited, as with the CLI.",
    "login.enter": "Sign in",
    "login.refused": "Token rejected.",
    "login.unreachable": "Server unreachable: {msg}",
    "session.expired": "Session expired.",
    "stat.raidlets": "raidlets",
    "stat.targets": "targets",
    "stat.rate": "missions / min",
    "stat.degraded": "degraded",
    "live.title": "event stream",
    "live.off": "offline",
    "live.on": "live",
    "live.wait": "reconnecting…",
    "inbox.btn.title": "Inbox: proposed write actions",
    logout: "Sign out",
    "sky.aria": "Constellation of raidlets and their targets",
    "zoom.in": "Zoom in",
    "zoom.out": "Zoom out",
    "zoom.fit": "Recenter",
    "feed.title": "Activity",
    "feed.sub": "live · click to fold",
    "feed.fold": "fold / unfold",
    "feed.toggle": "show / hide details",
    "feed.script_cut": "truncated to 200 characters — full script in the audit log (`raidee audit`)",
    "feed.output": "Show output",
    "feed.output_loading": "loading…",
    "feed.output_truncated": "output truncated by the raidlet (the end is kept)",
    "feed.history": "history",
    "inbox.aria": "Proposals inbox",
    "inbox.sub": "proposed write actions · run as root after approval",
    close: "Close",
    "inbox.tab.pending": "Pending",
    "inbox.tab.all": "History",
    "inbox.none_pending": "Nothing pending.",
    "inbox.none": "No proposals.",
    "inbox.select": "Select a proposal.",
    "inbox.meta": "{id} · proposed by {by} {ago} · raidlet {raidlet}",
    "inbox.decided": " · decided by {by}",
    "inbox.note": " · “{note}”",
    "inbox.reason": "Reason",
    "inbox.risk": "Risk",
    "inbox.rollback": "Rollback",
    "inbox.script": "SCRIPT RUN AS ROOT",
    "inbox.failure": "Failure",
    "inbox.result": "Result · exit={exit} · {ms} ms",
    "inbox.role": "Your role ({role}) cannot decide: approver or admin is required.",
    "inbox.note_ph": "note (reason for rejection, remark…)",
    "inbox.reject": "Reject",
    "inbox.own": "You cannot approve your own proposal.",
    "inbox.confirm": "Confirm: run as root on {target}",
    "inbox.approve": "Approve…",
    "ins.empty1": "Pick a raidlet or a target in the constellation.",
    "ins.empty2": "Each raidlet announces its capabilities; raidee derives what you can explore.",
    "ins.raidlet_sub": "raidlet · read-only daemon next to the targets",
    "ins.enrollment": "enrollment",
    "ins.group": "group",
    "ins.writes": "writes",
    "ins.default": "default",
    "ins.version": "version",
    "ins.seen": "seen",
    "ins.targets": "targets",
    "ins.sec_targets": "Targets",
    "ins.no_targets": "No target announced.",
    "ins.rl_down": "Raidlet disconnected: its targets will reappear when it reconnects.",
    "ins.served_by": "target served by {raidlet}",
    "ins.danger": "Danger mode: an agent applies its own proposals on this target, without human approval.",
    "ins.caps": "Capabilities",
    "ins.tools": "Discovered tools",
    "ins.help": "help",
    "ins.jackin": "⌁ Jack-in",
    "card.jackin": "⌁ jack-in",
    "state.connected": "connected",
    "state.degraded": "degraded",
    "state.disconnected": "disconnected",
    "node.targets": "{n} target(s)",
    "tip.degraded": "degraded: {list}",
    "tip.tools": "tools: {list}",
    "tip.dblclick": "double-click: jack-in",
    "via": "{kind} · via {raidlet}",
    "kind.node": "node",
    "kind.k8s": "kubernetes",
    "kind.prometheus": "prometheus",
    "kind.alertmanager": "alerting",
    "kind.loki": "loki",
    "kind.graylog": "graylog",
    "q.procs_cpu": "procs (top cpu)",
    "q.procs_mem": "procs (top mem.)",
    "q.units_failed": "failed units",
    "q.logs_err": "journal: errors 1 h",
    "q.listen": "listening ports",
    "q.pods": "pods (all)",
    "q.events": "Warning events",
    "q.nodes": "nodes",
    "q.top_nodes": "top nodes",
    "q.deployments": "deployments",
    "q.down": "down targets",
    "q.alerts": "active alerts",
    "q.silences": "silences",
    "q.graylog_err": "graylog: errors 1 h",
    "q.loki_err": "loki: errors 1 h",
    "c.placeholder": "command (Tab: complete · ↑↓: history)",
    "c.aria": "command",
    "c.run": "Run",
    "c.foot": "Read-only: the target cannot be modified. Every mission is signed, run in a sandbox, redacted and audited.",
    "c.connected": "Connected to {target}. The actions above come from the tools this target announces. Everything is read-only.",
    "run.flying": "mission in flight…",
    "run.truncated": "output truncated",
    "run.redactions": "{n} redaction(s)",
    "run.audit_title": "chained audit entry of the raidlet",
    "run.audit": "audit {h}",
    "run.signed": "signed by {raidlet}",
    "apply.human": "human approval",
    "apply.danger": "⚠ danger: the agent applies",
    "apply.off": "no writes",
    "st.pending": "pending",
    "st.approved": "approved",
    "st.running": "running",
    "st.done": "applied",
    "st.failed": "failed",
    "st.rejected": "rejected",
    "st.expired": "expired",
    "ago.s": "{n} s ago",
    "ago.min": "{n} min ago",
    "ago.h": "{n} h ago",
    "ago.d": "{n} d ago",
    "upd.late": "↑ {v} · {n} to update",
    "upd.ok": "v{v} · up to date",
    "upd.late_title": "Behind {v}:\n{list}\n\nraidee upgrade --check",
    "upd.ok_title": "The whole connected fleet runs {v}.",
    "ev.connected": "{raidlet} connected",
    "ev.disconnected": "{raidlet} disconnected",
    "ev.sent": "{principal} → {target} {script}",
    "ev.result": "{target} exit={exit} · {ms} ms",
    "ev.redactions": " · {n} redaction(s)",
    "ev.failed": "{target} refused: {code}",
    "ev.proposed": "{principal} proposes a write on {target}",
    "ev.proposed_danger": " — applied automatically (danger)",
    "ev.proposed_wait": " — awaiting approval",
    "ev.approved": "proposal {proposal} approved by {by}",
    "ev.rejected": "proposal {proposal} rejected by {by}",
    "ev.done": "write {proposal} on {target} applied",
    "ev.pfailed": "write {proposal} on {target} failed (exit={exit})",
    "ev.release": "release {version} published by {by}",
    "ev.policy": "policy {scope} → {apply} (by {by})",
    "ev.inherited": "inherited",
    "f.type": "type",
    "f.ts": "time",
    "f.received": "received",
    "f.principal": "principal",
    "f.by": "by",
    "f.raidlet": "raidlet",
    "f.target": "target",
    "f.ring": "ring",
    "f.mission": "mission",
    "f.proposal": "proposal",
    "f.apply": "writes",
    "f.policy": "policy",
    "f.scope": "scope",
    "f.exit": "exit code",
    "f.duration_ms": "duration",
    "f.redactions": "redactions",
    "f.code": "error code",
    "f.message": "message",
    "f.error": "error",
    "f.reason": "reason",
    "f.version": "version",
    "f.script_sha256": "script sha256",
    "f.audit_hash": "audit hash",
    "f.stdout": "standard output",
    "f.stderr": "error output",
    "f.audit_seq": "audit #",
    "f.script": "script",
    "groups.btn": "▦ Groups",
    "groups.btn.title": "Groups (environments) and write policy",
    "groups.aria": "Raidlet groups",
    "groups.title": "Groups",
    "groups.sub": "environments · write policy applied to their raidlets, overridable per raidlet",
    "groups.loading": "loading…",
    "groups.none": "No groups.",
    "grp.name": "group name",
    "grp.name_ph": "name (A-Z a-z 0-9 . _ -)",
    "grp.desc": "description",
    "grp.desc_ph": "description (optional)",
    "grp.policy": "write policy",
    "grp.create": "Create",
    "grp.cancel": "Cancel",
    "grp.save": "Save",
    "grp.no_desc": "no description",
    "grp.inherited": "inherited",
    "grp.inherited_title": "no explicit policy: the default applies ({m})",
    "grp.members": "{n} member(s)",
    "grp.no_members": "No raidlet.",
    "grp.declared": "declared",
    "grp.declared_title": "placed in advance (inventory or admin): it will land here when it enrolls",
    "grp.created_by": "created by {by} {ago}",
    "grp.delete": "Delete…",
    "grp.delete_confirm": "Confirm deleting {name}",
    "grp.delete_default": "the default group cannot be deleted",
    "grp.delete_members": "move its members first",
    "grp.admin_only": "Read-only: only an admin changes groups (or through the inventory: raidee inventory apply -f).",
    "pol.inherit_default": "inherit the default (human)",
    "pol.inherit_group": "inherit group {g} ({m})",
    "pol.off": "off · no writes",
    "pol.human": "human · human approval",
    "pol.danger": "danger · the agent applies",
    "pol.confirm_danger": "Confirm: writes applied without approval (danger)",
    "ins.override": "override",
    "ins.from_default": "default",
    "ins.from_group": "group {g}",
    "ins.from_raidlet": "raidlet override",
    "ev.group_created": "group {name} created (writes: {apply}) by {by}",
    "ev.group_updated": "group {name} updated by {by}",
    "ev.group_deleted": "group {name} deleted by {by}",
    "ev.raidlet_group": "{raidlet}: group {from} → {group} (by {by})",
    "ev.enrolled": "{raidlet} enrolled in group {group}",
    "ev.enrolled_pending": "{raidlet} asks to enroll (group {group}): approval needed",
    "ev.inventory": "inventory applied: {n} change(s) by {by}",
    "ev.inventory_prune": " · removing what it does not declare",
    "f.name": "name",
    "f.from": "from",
    "f.group": "group",
    "f.status": "status",
    "f.description": "description",
    "f.enrolled": "enrolled",
    "f.changes": "changes",
    "f.prune": "prune",
    "f.pubkey": "public key",
    "f.inventory_sha256": "inventory sha256",
  },
};

/** Langue : choix mémorisé, sinon celle du navigateur (français si elle commence par « fr »). */
function initialLang() {
  try {
    const saved = localStorage.getItem("raidee.lang");
    if (saved === "fr" || saved === "en") return saved;
  } catch {
    /* stockage indisponible : on retombe sur le navigateur */
  }
  return String(navigator.language || "").toLowerCase().startsWith("fr") ? "fr" : "en";
}
let LANG = initialLang();
const locale = () => (LANG === "fr" ? "fr-FR" : "en-GB");

/** Texte traduit ; `{nom}` est remplacé par `params.nom` (toujours converti en chaîne). */
const has = (key) => Object.hasOwn(I18N.fr, key);
const lookup = (key) => (Object.hasOwn(I18N[LANG], key) ? I18N[LANG][key] : has(key) ? I18N.fr[key] : key);
function t(key, params = {}) {
  const s = lookup(key);
  return s.replace(/\{(\w+)\}/g, (m, k) => (Object.hasOwn(params, k) ? String(params[k]) : m));
}
/** Comme `t()`, mais renvoie une liste d'enfants pour `el()` : un paramètre Node reste un nœud
 *  (ex. `<code>`), le reste devient du TEXTE. Aucune donnée n'est jamais interprétée en HTML. */
function tn(key, params = {}) {
  const s = lookup(key);
  const out = [];
  let last = 0;
  for (const m of s.matchAll(/\{(\w+)\}/g)) {
    if (m.index > last) out.push(s.slice(last, m.index));
    const v = params[m[1]];
    out.push(v instanceof Node ? v : v === undefined || v === null ? "" : String(v));
    last = m.index + m[0].length;
  }
  if (last < s.length) out.push(s.slice(last));
  return out;
}

/** Textes statiques de index.html : data-i18n (texte), data-i18n-title, -placeholder, -aria. */
function applyStatic() {
  document.documentElement.lang = LANG;
  document.title = t("doc.title");
  for (const n of document.querySelectorAll("[data-i18n]")) n.textContent = t(n.dataset.i18n);
  for (const n of document.querySelectorAll("[data-i18n-title]")) n.title = t(n.dataset.i18nTitle);
  for (const n of document.querySelectorAll("[data-i18n-placeholder]")) n.placeholder = t(n.dataset.i18nPlaceholder);
  for (const n of document.querySelectorAll("[data-i18n-aria]")) n.setAttribute("aria-label", t(n.dataset.i18nAria));
  for (const b of document.querySelectorAll(".lang button")) b.setAttribute("aria-pressed", String(b.dataset.lang === LANG));
}

// ── nature des cibles : couleur, icône, actions rapides suggérées par les capacités ───────────
// couleurs en hexadécimal : les attributs de présentation SVG n'acceptent pas tous var()
const KINDS = {
  node: { icon: "◧", color: "#7b93ff" },
  k8s: { icon: "⎈", color: "#a78bfa" },
  prometheus: { icon: "≋", color: "#fb923c" },
  alertmanager: { icon: "!", color: "#f472b6" },
  loki: { icon: "≡", color: "#34d399" },
  graylog: { icon: "≡", color: "#2dd4bf" },
};
const kind = (k) => (Object.hasOwn(KINDS, k) ? { ...KINDS[k], label: t(`kind.${k}`) } : { label: k || "?", icon: "•", color: "#94a3b8" });

/** Découverte : les outils annoncés par la cible → des actions rapides prêtes à lancer. */
function quickActions(tg) {
  const tools = new Set((tg.tools || []).map((x) => x.name));
  const a = [];
  const add = (tool, cmd, key) => tools.has(tool) && a.push({ cmd, label: key ? t(key) : cmd });
  add("sysinfo", "sysinfo");
  add("procs", "procs --sort cpu --limit 15", "q.procs_cpu");
  add("procs", "procs --sort mem --limit 15", "q.procs_mem");
  add("disks", "disks");
  add("units", "units --failed", "q.units_failed");
  add("logs", "logs --since 1h --priority err --lines 50", "q.logs_err");
  add("sockets", "sockets --state listen", "q.listen");
  add("files", "files ls /var/log", "files /var/log"); // pas de clé : t() rend le texte tel quel
  add("k8s", "k8s get pods -A", "q.pods");
  add("k8s", "k8s events -A --warnings", "q.events");
  add("k8s", "k8s get nodes", "q.nodes");
  add("k8s", "k8s top nodes", "q.top_nodes");
  add("k8s", "k8s get deployments -A", "q.deployments");
  add("promq", "promq up");
  add("promq", "promq 'count by (job) (up == 0)'", "q.down");
  add("alerts", "alerts", "q.alerts");
  add("alerts", "alerts --silences", "q.silences");
  if (tools.has("logq")) {
    if (tg.kind === "graylog") a.push({ cmd: 'logq "level:<=3" --since 1h --limit 50', label: t("q.graylog_err") });
    else a.push({ cmd: "logq '{job=~\".+\"} |~ \"(?i)error|fatal\"' --since 1h --limit 50", label: t("q.loki_err") });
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
  scripts: new Map(), // id de mission → script (pour le détail de mission.result / mission.failed)
  live: "off", // état du flux d'événements : off | on | wait
  updates: null, // dernière réponse de /api/v1/updates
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
    showLogin(err instanceof Unauthorized ? t("login.refused") : t("login.unreachable", { msg: err.message }));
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
    if (e instanceof Unauthorized) showLogin(t("session.expired"));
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
  S.missions = S.missions.filter((ts) => now - ts < 10 * 60_000);
  $("st-rate").textContent = String(S.missions.filter((ts) => now - ts < 60_000).length);
  const buckets = Array.from({ length: 10 }, (_, i) => S.missions.filter((ts) => now - ts >= (9 - i) * 60_000 && now - ts < (10 - i) * 60_000).length);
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
      sv("text", { class: "sub", y: 60, "text-anchor": "middle" }, r.connected ? t("node.targets", { n: (r.targets || []).length }) : t("state.disconnected")),
    );
    g.addEventListener("click", (e) => (e.stopPropagation(), select({ type: "raidlet", id: r.name })));
    hover(g, () => [r.name, `${r.status} · ${t(r.connected ? "state.connected" : "state.disconnected")}${r.version ? " · v" + r.version : ""}`, deg ? t("tip.degraded", { list: r.degraded.join(" ; ") }) : null]);
    world.append(g);
  }
  // cibles
  for (const tg of S.targets) {
    const q = S.pos.get(`t:${tg.target}`);
    if (!q) continue;
    const k = kind(tg.kind);
    const g = sv(
      "g",
      { class: "node target" + (S.sel?.type === "target" && S.sel.id === tg.target ? " sel" : ""), transform: `translate(${q.x},${q.y})`, "data-id": `t:${tg.target}`, tabindex: 0 },
      sv("circle", { class: "tg-body", r: 15, stroke: k.color }),
      sv("text", { class: "tg-icon", fill: k.color, y: 0.5 }, k.icon),
      sv("text", { class: "sub", y: 30, "text-anchor": "middle" }, tg.target),
    );
    g.addEventListener("click", (e) => (e.stopPropagation(), select({ type: "target", id: tg.target })));
    g.addEventListener("dblclick", (e) => (e.stopPropagation(), jackIn(tg.target)));
    hover(g, () => [tg.target, t("via", { kind: kind(tg.kind).label, raidlet: tg.raidlet }), t("tip.tools", { list: (tg.tools || []).map((x) => x.name).join(", ") || "—" }), t("tip.dblclick")]);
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
    el("span", {}, el("i", { style: "background:#34d399" }), t("state.connected")),
    el("span", {}, el("i", { style: "background:#fbbf24" }), t("state.degraded")),
    el("span", {}, el("i", { style: "background:#f87171" }), t("state.disconnected")),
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
function setLive(state) {
  S.live = state;
  $("live").className = `live ${state}`;
  $("live").querySelector("b").textContent = t(`live.${state}`);
}
async function stream() {
  try {
    const r = await fetch("/api/v1/events", { headers: { authorization: `Bearer ${S.token}` } });
    if (r.status === 401) return showLogin(t("session.expired"));
    if (!r.ok || !r.body) throw new Error(`HTTP ${r.status}`);
    setLive("on");
    streamBackoff = 1000;
    await loadHistory();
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
  setLive("wait");
  setTimeout(stream, streamBackoff);
  streamBackoff = Math.min(streamBackoff * 2, 15000);
}

/** Effets de bord d'un événement (constellation, compteurs, inbox), puis une ligne d'activité. */
function onEvent(ev) {
  if (!ev || typeof ev !== "object") return;
  const hk = historyKey(ev);
  if (hk && seenHistory.has(hk)) return;
  switch (ev.type) {
    case "raidlet.connected":
    case "raidlet.disconnected":
      scheduleRefresh();
      break;
    case "mission.sent":
      S.missions.push(Date.now());
      rate();
      emitParticle(["core", `r:${ev.raidlet}`, `t:${ev.target}`], "#7dd3fc", 850);
      // le script n'arrive qu'avec mission.sent : on le garde pour le détail du résultat
      if (ev.mission && typeof ev.script === "string") {
        S.scripts.set(ev.mission, ev.script);
        if (S.scripts.size > 200) S.scripts.delete(S.scripts.keys().next().value);
      }
      break;
    case "mission.result": {
      const ok = ev.exit === 0;
      setTimeout(() => {
        emitParticle([`t:${ev.target}`, `r:${ev.raidlet}`, "core"], ok ? "#34d399" : "#fbbf24", 850);
        flash(`t:${ev.target}`);
      }, 50);
      break;
    }
    case "mission.failed":
      emitParticle([`r:${ev.raidlet}`, "core"], "#f87171", 700);
      break;
    case "proposal.created":
      if (ev.apply !== "danger") {
        $("inbox-n").classList.remove("pulse");
        void $("inbox-n").offsetWidth;
        $("inbox-n").classList.add("pulse");
      }
      loadInbox();
      break;
    case "proposal.approved":
    case "proposal.rejected":
    case "proposal.done":
    case "proposal.failed":
      loadInbox();
      break;
    case "release.published":
      loadUpdates();
      break;
    case "policy.set":
    case "group.created":
    case "group.updated":
    case "group.deleted":
    case "raidlet.group":
    case "raidlet.enrolled":
    case "inventory.applied":
      scheduleRefresh();
      loadGroups();
      break;
    case "lagged":
      scheduleRefresh();
      loadInbox();
      loadGroups();
      return;
  }
  feed(ev);
}

/** Auteur d'un événement : `by` en direct, `principal` quand il est relu depuis l'audit. */
const evBy = (ev) => ev.by || ev.principal || "?";

/** Résumé d'une ligne d'activité, dans la langue courante (null : type non affiché). */
function summarize(ev) {
  const code = (v) => el("code", {}, v);
  switch (ev.type) {
    case "raidlet.connected":
      return { icon: "●", cls: "ok", parts: tn("ev.connected", { raidlet: code(ev.raidlet) }) };
    case "raidlet.disconnected":
      return { icon: "○", cls: "err", parts: tn("ev.disconnected", { raidlet: code(ev.raidlet) }) };
    case "mission.sent":
      return { icon: "▲", cls: "ray", parts: tn("ev.sent", { principal: code(ev.principal), target: code(ev.target), script: ev.script }) };
    case "mission.result": {
      const ok = ev.exit === 0;
      return { icon: ok ? "✓" : "!", cls: ok ? "ok" : "warn", parts: [...tn("ev.result", { target: code(ev.target), exit: ev.exit, ms: ev.duration_ms }), ev.redactions ? t("ev.redactions", { n: ev.redactions }) : ""] };
    }
    case "mission.failed":
      return { icon: "✗", cls: "err", parts: tn("ev.failed", { target: code(ev.target), code: ev.code }) };
    case "proposal.created":
      return { icon: "⟁", cls: "warn", parts: [...tn("ev.proposed", { principal: code(ev.principal), target: code(ev.target) }), t(ev.apply === "danger" ? "ev.proposed_danger" : "ev.proposed_wait")] };
    case "proposal.approved":
      return { icon: "✓", cls: "ray", parts: tn("ev.approved", { proposal: code(ev.proposal), by: code(ev.by) }) };
    case "proposal.rejected":
      return { icon: "✗", cls: "err", parts: tn("ev.rejected", { proposal: code(ev.proposal), by: code(ev.by) }) };
    case "proposal.done":
      return { icon: "✓", cls: "ok", parts: tn("ev.done", { proposal: code(ev.proposal), target: code(ev.target) }) };
    case "proposal.failed":
      return { icon: "!", cls: "err", parts: tn("ev.pfailed", { proposal: code(ev.proposal), target: code(ev.target), exit: ev.exit ?? "?" }) };
    case "release.published":
      return { icon: "↑", cls: "ray", parts: tn("ev.release", { version: code(ev.version), by: ev.by }) };
    case "policy.set":
      return { icon: "⚙", cls: ev.apply === "danger" ? "err" : "ray", parts: tn("ev.policy", { scope: code(ev.scope), apply: ev.apply || t("ev.inherited"), by: evBy(ev) }) };
    // groupes : l'historique (relu depuis l'audit) porte `principal` au lieu de `by`, et
    // `raidlet.group` y nomme le raidlet `name` ; `inventory.applied` y porte la LISTE des changements
    case "group.created":
      return { icon: "▦", cls: ev.apply === "danger" ? "err" : "ray", parts: tn("ev.group_created", { name: code(ev.name), apply: ev.apply || t("ev.inherited"), by: evBy(ev) }) };
    case "group.updated":
      return { icon: "▦", cls: "ray", parts: tn("ev.group_updated", { name: code(ev.name), by: evBy(ev) }) };
    case "group.deleted":
      return { icon: "▦", cls: "warn", parts: tn("ev.group_deleted", { name: code(ev.name), by: evBy(ev) }) };
    case "raidlet.group":
      return { icon: "⇄", cls: "ray", parts: tn("ev.raidlet_group", { raidlet: code(ev.raidlet || ev.name || "?"), from: code(ev.from || "?"), group: code(ev.group || "?"), by: evBy(ev) }) };
    case "raidlet.enrolled": {
      const ok = ev.status === "approved";
      return { icon: ok ? "+" : "?", cls: ok ? "ok" : "warn", parts: tn(ok ? "ev.enrolled" : "ev.enrolled_pending", { raidlet: code(ev.raidlet || "?"), group: code(ev.group || "default") }) };
    }
    case "inventory.applied": {
      const n = Array.isArray(ev.changes) ? ev.changes.length : ev.changes ?? "?";
      return { icon: "≣", cls: "ray", parts: [...tn("ev.inventory", { n, by: evBy(ev) }), ev.prune ? t("ev.inventory_prune") : ""] };
    }
    default:
      return null;
  }
}

// ── détail d'une ligne d'activité : tout l'événement, rendu générique en TEXTE ──────────────
// Ordre d'affichage des champs connus ; les autres suivent par ordre alphabétique, sous leur nom brut.
const EV_FIELDS = ["type", "ts", "principal", "by", "raidlet", "target", "ring", "mission", "proposal", "apply", "policy", "scope", "name", "from", "group", "status", "description", "enrolled", "prune", "changes", "exit", "duration_ms", "redactions", "code", "message", "error", "reason", "version", "script_sha256", "audit_seq", "audit_hash", "script"];
// champs internes au fil, jamais affichés
const EV_HIDDEN = new Set(["history"]);
function fieldValue(k, v) {
  if (k === "ts" && typeof v === "number") return new Date(v).toLocaleString(locale());
  if (k === "duration_ms" && typeof v === "number") return `${v} ms`;
  if (k === "apply" && typeof v === "string" && has(`apply.${v}`)) return `${v} · ${t(`apply.${v}`)}`;
  if (typeof v === "object") return JSON.stringify(v, null, 2);
  return String(v);
}
function eventDetail(item) {
  const data = { ...item.ev };
  // mission.result / mission.failed ne portent pas le script : on reprend celui de mission.sent
  if ((data.script === undefined || data.script === null) && data.mission && S.scripts.has(data.mission)) data.script = S.scripts.get(data.mission);
  const keys = [...EV_FIELDS.filter((k) => Object.hasOwn(data, k)), ...Object.keys(data).filter((k) => !EV_FIELDS.includes(k) && !EV_HIDDEN.has(k)).sort()];
  const dl = el("dl", { class: "kv" });
  const blocks = [];
  if (typeof data.ts !== "number") dl.append(el("dt", {}, t("f.received")), el("dd", {}, new Date(item.at).toLocaleString(locale())));
  for (const k of keys) {
    const v = data[k];
    if (v === null || v === undefined || v === "" || (Array.isArray(v) && !v.length)) continue;
    const label = has(`f.${k}`) ? t(`f.${k}`) : k;
    const text = fieldValue(k, v);
    if (k === "script" || typeof v === "object" || text.includes("\n")) {
      blocks.push(el("div", { class: "sec" }, label), el("pre", { class: "ev-pre" }, text));
      // le flux SSE (lisible par tout utilisateur authentifié) coupe le script à 200 caractères,
      // à dessein : le script complet n'est que dans l'audit, réservé aux admins
      if (k === "script" && [...text].length === 200) blocks.push(el("p", { class: "ev-note" }, t("feed.script_cut")));
    } else dl.append(el("dt", {}, label), el("dd", {}, text));
  }
  // sortie enregistrée (ADR 0019) : à la demande, lisible par un admin ou l'auteur de la mission
  if (data.type === "mission.result" && typeof data.mission === "string") {
    const box = el("div", { class: "ev-output" });
    const btn = el("button", { class: "btn small", type: "button" }, t("feed.output"));
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      btn.disabled = true;
      box.replaceChildren(el("p", { class: "muted small" }, t("feed.output_loading")));
      try {
        const o = await api(`/api/v1/missions/${encodeURIComponent(data.mission)}`);
        const parts = [];
        for (const k of ["stdout", "stderr"]) {
          if (typeof o[k] === "string" && o[k] !== "") parts.push(el("div", { class: "sec" }, t(`f.${k}`)), el("pre", { class: "ev-pre" }, o[k]));
        }
        if (o.truncated) parts.push(el("p", { class: "ev-note" }, t("feed.output_truncated")));
        box.replaceChildren(...(parts.length ? parts : [el("p", { class: "muted small" }, "∅")]));
        btn.remove();
      } catch (err) {
        if (err instanceof Unauthorized) return showLogin(t("session.expired"));
        box.replaceChildren(el("p", { class: "ev-note" }, String(err.message || err)));
        btn.disabled = false;
      }
    });
    blocks.push(btn, box);
  }
  return el("div", { class: "ev-detail" }, dl, ...blocks);
}

/** Recharge le fil depuis l'audit (ADR 0019), pour qu'il ne reparte pas de zéro à chaque ouverture. */
const seenHistory = new Set();
function historyKey(ev) {
  const id = ev.mission || ev.proposal || "";
  return id ? `${ev.type}|${id}` : "";
}
async function loadHistory() {
  let evs;
  try {
    evs = await api(`/api/v1/events/history?limit=${FEED_MAX}`);
  } catch {
    return; // pas d'historique : le direct suffit
  }
  if (!Array.isArray(evs)) return;
  $("feed").replaceChildren();
  for (const ev of evs) {
    if (!ev || typeof ev !== "object") continue;
    if (ev.type === "mission.sent" && ev.mission && typeof ev.script === "string") S.scripts.set(ev.mission, ev.script);
    const k = historyKey(ev);
    if (k) seenHistory.add(k);
    feed(ev);
  }
}

const FEED_MAX = 40;
function feed(ev) {
  if (!summarize(ev)) return;
  const li = el("li");
  li._item = { ev, at: Date.now(), open: false };
  renderFeedItem(li);
  const ol = $("feed");
  ol.prepend(li);
  // on purge les plus anciennes, en épargnant celles qu'on est en train de lire
  while (ol.children.length > FEED_MAX) {
    const victim = [...ol.children].reverse().find((x) => !x._item?.open) || ol.lastChild;
    victim.remove();
  }
}
function renderFeedItem(li) {
  const it = li._item;
  const s = summarize(it.ev);
  if (!s) return;
  const when = new Date(typeof it.ev.ts === "number" ? it.ev.ts : it.at);
  const toggle = () => toggleFeedItem(li);
  const row = el(
    "div",
    {
      class: "fe-row",
      role: "button",
      tabindex: 0,
      "aria-expanded": String(it.open),
      title: t("feed.toggle"),
      onclick: toggle,
      onkeydown: (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          toggle();
        }
      },
    },
    el("span", { class: "caret", "aria-hidden": "true" }, it.open ? "▾" : "▸"),
    el("span", { class: `ic ${s.cls}` }, s.icon),
    el("span", { class: "ev" }, ...s.parts),
    el("time", {}, when.toLocaleTimeString(locale())),
  );
  li.classList.toggle("open", it.open);
  if (it.open) li.replaceChildren(row, eventDetail(it));
  else li.replaceChildren(row);
}
function toggleFeedItem(li) {
  li._item.open = !li._item.open;
  renderFeedItem(li);
  li.querySelector(".fe-row")?.focus({ preventScroll: true });
  document.querySelector(".feed").classList.toggle("has-open", !!$("feed").querySelector("li.open"));
  if (li._item.open) li.scrollIntoView({ block: "nearest" });
}
function rerenderFeed() {
  for (const li of $("feed").children) if (li._item) renderFeedItem(li);
}

document.querySelector(".feed .panel-h").addEventListener("click", () => document.querySelector(".feed").classList.toggle("folded"));

// ── inspecteur ───────────────────────────────────────────────────────────────────────────────
function select(sel) {
  if (S.sel?.type === "raidlet") delete S.errs[`r:${S.sel.id}`];
  if (S.arm && !S.arm.key.startsWith("grp")) disarmKey();
  S.sel = sel;
  draw();
  inspect(sel);
}
function inspect(sel) {
  const raw = $("inspector");
  // replaceChildren() écrirait « null » pour un enfant absent : on filtre
  const box = { replaceChildren: (...k) => raw.replaceChildren(...k.flat().filter((x) => x !== null && x !== undefined && x !== false)) };
  if (!sel) {
    box.replaceChildren(el("div", { class: "empty" }, el("div", { class: "empty-orbit" }, el("i"), el("i"), el("i")), el("p", {}, t("ins.empty1")), el("p", { class: "muted small" }, t("ins.empty2"))));
    return;
  }
  if (sel.type === "raidlet") {
    const r = S.raidlets.find((x) => x.name === sel.id);
    if (!r) return inspect(null);
    const ts = S.targets.filter((x) => x.raidlet === r.name);
    const status = r.connected ? ((r.degraded || []).length ? [t("state.degraded"), "warn"] : [t("state.connected"), "ok"]) : [t("state.disconnected"), "err"];
    const errKey = `r:${r.name}`;
    box.replaceChildren(
      el("div", { class: "ins-h" }, el("h2", {}, r.name), el("span", { class: `badge ${status[1]}` }, status[0])),
      el("p", { class: "muted small" }, t("ins.raidlet_sub")),
      S.errs[errKey] ? el("div", { class: "note-danger" }, S.errs[errKey]) : null,
      el(
        "dl",
        { class: "kv" },
        el("dt", {}, t("ins.enrollment")), el("dd", {}, r.status),
        el("dt", {}, t("ins.group")), el("dd", {}, isAdmin() ? raidletGroupControl(r) : r.group || "default"),
        el("dt", {}, t("ins.writes")), el("dd", {}, applyBadge(r.apply), el("span", { class: "muted small" }, ` (${applyFrom(r.apply_from)})`)),
        isAdmin() ? el("dt", {}, t("ins.override")) : null, isAdmin() ? el("dd", {}, raidletPolicyControl(r)) : null,
        el("dt", {}, t("ins.version")), el("dd", {}, r.version || "—"),
        el("dt", {}, t("ins.seen")), el("dd", {}, r.last_seen ? new Date(r.last_seen * 1000).toLocaleString(locale()) : "—"),
        el("dt", {}, t("ins.targets")), el("dd", {}, String(ts.length)),
      ),
      ...(r.degraded || []).map((d) => el("div", { class: "degr" }, "! ", d)),
      el("div", { class: "sec" }, t("ins.sec_targets")),
      ...ts.map(targetCard),
      ts.length ? null : el("p", { class: "muted small" }, r.connected ? t("ins.no_targets") : t("ins.rl_down")),
    );
  } else {
    const tg = S.targets.find((x) => x.target === sel.id);
    if (!tg) return inspect(null);
    const k = kind(tg.kind);
    box.replaceChildren(
      el("div", { class: "ins-h" }, el("span", { class: "ico", style: `color:${k.color}` }, k.icon), el("h2", {}, tg.target), el("span", { class: "badge", style: `color:${k.color}` }, k.label)),
      el("p", { class: "muted small" }, ...tn("ins.served_by", { raidlet: el("a", { href: "#", class: "ray", onclick: (e) => (e.preventDefault(), select({ type: "raidlet", id: tg.raidlet })) }, tg.raidlet) })),
      el("dl", { class: "kv" }, el("dt", {}, t("ins.group")), el("dd", {}, tg.group || "default"), el("dt", {}, t("ins.writes")), el("dd", {}, applyBadge(tg.apply || "off"))),
      tg.apply === "danger" ? el("div", { class: "note-danger" }, t("ins.danger")) : null,
      el("div", { class: "sec" }, t("ins.caps")),
      el("div", { class: "chips" }, ...(tg.caps || []).map((c) => el("span", { class: "chip cap" }, c))),
      el("div", { class: "sec" }, t("ins.tools")),
      ...(tg.tools || []).map((x) => el("div", { class: "tcard" }, el("span", { class: "ico", style: `background:rgba(76,111,255,.12);color:${k.color}` }, x.name.slice(0, 2)), el("div", {}, el("div", { class: "tn" }, x.name), el("div", { class: "tk" }, x.summary)), el("button", { class: "btn small", type: "button", onclick: () => jackIn(tg.target, `${x.name} --help`) }, t("ins.help")))),
      el("div", { style: "margin-top:14px" }, el("button", { class: "btn primary", type: "button", onclick: () => jackIn(tg.target) }, t("ins.jackin"))),
    );
  }
}
function targetCard(tg) {
  const k = kind(tg.kind);
  return el(
    "div",
    { class: "tcard" },
    el("span", { class: "ico", style: `background:rgba(255,255,255,.04);color:${k.color};border:1px solid ${k.color}` }, k.icon),
    el("div", {}, el("div", { class: "tn" }, tg.target), el("div", { class: "tk" }, `${k.label} · ${(tg.tools || []).map((x) => x.name).join(", ")}`)),
    el("button", { class: "btn small", type: "button", onclick: () => jackIn(tg.target) }, t("card.jackin")),
  );
}

// ── jack-in : une console attachée à une cible ───────────────────────────────────────────────
function renderConsoleHead(tg) {
  const k = kind(tg.kind);
  $("c-target").textContent = tg.target;
  $("c-target").style.color = k.color;
  $("c-meta").textContent = t("via", { kind: k.label, raidlet: tg.raidlet });
  $("c-caps").replaceChildren(...(tg.caps || []).map((c) => el("span", { class: "chip cap" }, c)));
  $("c-quick").replaceChildren(...quickActions(tg).map((a) => el("button", { type: "button", title: a.cmd, onclick: () => runCmd(a.cmd) }, a.label)));
  $("c-prompt").textContent = `${tg.target}$`;
}
function jackIn(target, prefill) {
  const tg = S.targets.find((x) => x.target === target);
  if (!tg) return;
  S.console = target;
  $("console").hidden = false;
  renderConsoleHead(tg);
  $("c-out").replaceChildren(el("div", { class: "muted small" }, t("c.connected", { target })));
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
    const tg = S.targets.find((x) => x.target === S.console);
    const words = [...(tg?.tools || []).map((x) => x.name), ...COMMON];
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
  const flying = el("div", { class: "flying small" }, t("run.flying"));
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
        r.truncated ? el("span", { class: "warn" }, t("run.truncated")) : null,
        r.redactions ? el("span", { class: "warn" }, t("run.redactions", { n: r.redactions })) : null,
        el("span", { title: t("run.audit_title") }, t("run.audit", { h: String(r.audit_hash || "").slice(0, 12) })),
        el("span", {}, t("run.signed", { raidlet: r.raidlet })),
      ),
    );
  } catch (err) {
    flying.remove();
    if (err instanceof Unauthorized) return showLogin(t("session.expired"));
    block.append(el("pre", { class: "stderr" }, err.message));
  }
  out.scrollTop = out.scrollHeight;
}

// ── inbox : actions en écriture proposées, validation humaine ────────────────────────────────
S.inbox = { filter: "pending", list: [], sel: null, armed: null, armTimer: null };
function applyBadge(m) {
  return el("span", { class: `apply ${m || "off"}` }, has(`apply.${m}`) ? t(`apply.${m}`) : m || t("apply.off"));
}
const stLabel = (s) => (has(`st.${s}`) ? t(`st.${s}`) : s);
function ago(ts) {
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  return s < 60 ? t("ago.s", { n: s }) : s < 3600 ? t("ago.min", { n: Math.round(s / 60) }) : s < 86400 ? t("ago.h", { n: Math.round(s / 3600) }) : t("ago.d", { n: Math.round(s / 86400) });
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
    if (e instanceof Unauthorized) showLogin(t("session.expired"));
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
        el("div", { class: "l1" }, el("span", { class: `st ${p.status}` }, stLabel(p.status)), el("b", {}, p.target), el("span", { class: "muted" }, p.id)),
        el("div", { class: "l2" }, (p.reason || "").split("\n")[0]),
        el("div", { class: "l3" }, `${p.proposed_by} · ${ago(p.created)}`),
      ),
    ),
  );
  if (!list.length) $("inbox-list").append(el("li", { class: "muted small" }, S.inbox.filter === "pending" ? t("inbox.none_pending") : t("inbox.none")));
  renderDetail(list.find((p) => p.id === S.inbox.sel));
}
function renderDetail(p) {
  const box = $("inbox-detail");
  if (!p) return box.replaceChildren(el("p", { class: "muted" }, t("inbox.select")));
  const role = S.me?.role || "viewer";
  const canDecide = role === "approver" || role === "admin";
  const own = S.me?.name === p.proposed_by;
  const target = S.targets.find((x) => x.target === p.target);
  const parts = [
    el("div", { class: "ins-h" }, el("h3", {}, p.target), el("span", { class: `st ${p.status}` }, stLabel(p.status)), target ? applyBadge(target.apply) : null),
    el("p", { class: "muted small" }, t("inbox.meta", { id: p.id, by: p.proposed_by, ago: ago(p.created), raidlet: p.raidlet }), p.decided_by ? t("inbox.decided", { by: p.decided_by }) : "", p.note ? t("inbox.note", { note: p.note }) : ""),
    el("div", { class: "sec" }, t("inbox.reason")),
    el("p", { class: "txt" }, p.reason || "—"),
    p.risk ? el("div", { class: "sec" }, t("inbox.risk")) : null,
    p.risk ? el("p", { class: "txt" }, p.risk) : null,
    p.rollback ? el("div", { class: "sec" }, t("inbox.rollback")) : null,
    p.rollback ? el("p", { class: "txt" }, p.rollback) : null,
    el("div", { class: "script-h" }, el("span", {}, t("inbox.script")), el("span", {}, `sha256 ${p.script_sha256.slice(0, 16)}…`)),
    el("pre", { class: "script" }, p.script),
  ];
  if (p.result) {
    if (p.result.error) parts.push(el("div", { class: "sec" }, t("inbox.failure")), el("pre", { class: "stderr" }, `${p.result.error.code} : ${p.result.error.message}`));
    else {
      parts.push(el("div", { class: "sec" }, t("inbox.result", { exit: p.result.exit, ms: p.result.duration_ms })));
      if (p.result.stdout) parts.push(el("pre", { class: "c-out" }, p.result.stdout));
      if (p.result.stderr) parts.push(el("pre", { class: "c-out stderr" }, p.result.stderr));
    }
  }
  if (p.status === "pending") {
    if (!canDecide) parts.push(el("p", { class: "muted small" }, t("inbox.role", { role })));
    else {
      const note = el("input", { type: "text", placeholder: t("inbox.note_ph"), maxlength: 2000 });
      const armed = S.inbox.armed === p.id;
      parts.push(
        el(
          "div",
          { class: "decide" },
          note,
          el("button", { class: "btn", type: "button", onclick: () => decide(p, false, note.value) }, t("inbox.reject")),
          own
            ? el("span", { class: "muted small" }, t("inbox.own"))
            : el(
                "button",
                { class: `btn danger${armed ? " armed" : ""}`, type: "button", onclick: () => (armed ? decide(p, true, note.value) : arm(p)) },
                armed ? t("inbox.confirm", { target: p.target }) : t("inbox.approve"),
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
    if (e instanceof Unauthorized) return showLogin(t("session.expired"));
    $("inbox-detail").prepend(el("div", { class: "note-danger" }, e.message));
  }
}
function openInbox(open) {
  $("inbox").hidden = !open;
  if (open) {
    if (!$("groups").hidden) openGroups(false);
    loadInbox();
  }
}
$("inbox-btn").addEventListener("click", () => openInbox($("inbox").hidden));
$("inbox-close").addEventListener("click", () => openInbox(false));
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !$("inbox").hidden) openInbox(false);
  if (e.key === "Escape" && !$("groups").hidden) openGroups(false);
});
for (const b of document.querySelectorAll("#inbox-tabs .tab"))
  b.addEventListener("click", () => {
    S.inbox.filter = b.dataset.f;
    for (const x of document.querySelectorAll("#inbox-tabs .tab")) x.classList.toggle("on", x === b);
    S.inbox.sel = null;
    loadInbox();
  });

// ── groupes (environnements) : politique d'écriture par groupe, surchargeable par raidlet ──────
// L'interface ne décide rien : le serveur vérifie le rôle (admin) et la validité de chaque
// changement. On cache seulement les commandes à qui ne peut pas s'en servir, et on exige un
// second clic pour tout passage en `danger` (écritures appliquées sans validation humaine).
S.groups = { data: null, loadErr: null, drafts: {}, stale: false };
S.errs = {}; // erreurs d'API à afficher : "groups" (panneau) ou "r:<raidlet>" (inspecteur)
S.arm = null; // { key, value } : un passage en danger (ou une suppression) attend sa confirmation
const isAdmin = () => S.me?.role === "admin";
const MODES = ["off", "human", "danger"];
/** Politique effective d'un groupe ; inconnue (groupes pas encore chargés) : null. */
function groupEffective(name) {
  const g = S.groups.data?.groups?.find((x) => x.name === name);
  return g ? g.effective : null;
}
/** D'où vient la politique effective d'un raidlet (`apply_from` du serveur), en clair. */
function applyFrom(src) {
  if (typeof src !== "string" || src === "" || src === "défaut") return t("ins.from_default");
  if (src.startsWith("group:")) return t("ins.from_group", { g: src.slice(6) });
  if (src.startsWith("raidlet:")) return t("ins.from_raidlet");
  return src;
}

function armKey(key, value, rerender) {
  clearTimeout(S.armTimer);
  S.arm = { key, value };
  S.armTimer = setTimeout(() => {
    S.arm = null;
    rerender();
  }, 6000);
  rerender();
}
function disarmKey() {
  S.arm = null;
  clearTimeout(S.armTimer);
}
const armedFor = (key) => (S.arm?.key === key ? S.arm : null);

/** Une liste déroulante dont certains choix (passage en danger) demandent un second clic. */
function armedSelect({ key, value, options, aria, needsConfirm, onCommit, rerender }) {
  const armed = armedFor(key);
  const sel = el("select", { class: "pol-sel", "aria-label": aria }, ...options.map(([v, label]) => el("option", { value: v }, label)));
  sel.value = armed ? armed.value : value;
  sel.addEventListener("change", () => {
    const v = sel.value;
    if (v === value) {
      disarmKey();
      return rerender();
    }
    if (needsConfirm(v)) return armKey(key, v, rerender);
    disarmKey();
    onCommit(v);
  });
  const kids = [sel];
  if (armed) {
    kids.push(
      el("button", { class: "btn danger small armed", type: "button", onclick: () => (disarmKey(), onCommit(armed.value)) }, t("pol.confirm_danger")),
      el("button", { class: "btn ghost small", type: "button", onclick: () => (disarmKey(), rerender()) }, t("grp.cancel")),
    );
  }
  return el("span", { class: "pol" }, ...kids);
}
const policyOptions = (inheritLabel) => [["", inheritLabel], ...MODES.map((m) => [m, t(`pol.${m}`)])];

/** Exécute une modification ; l'erreur éventuelle est affichée à l'endroit `where`, jamais avalée. */
async function mutate(where, call) {
  try {
    await call();
    delete S.errs[where];
  } catch (e) {
    if (e instanceof Unauthorized) return showLogin(t("session.expired"));
    S.errs[where] = String(e.message || e);
  }
  await loadGroups({ force: true });
  scheduleRefresh();
}
const setPolicy = (scope, apply) => api("/api/v1/policies", { method: "PUT", body: JSON.stringify({ scope, apply: apply || null }) });

async function loadGroups({ force = false } = {}) {
  try {
    S.groups.data = await api("/api/v1/groups");
    S.groups.loadErr = null;
  } catch (e) {
    if (e instanceof Unauthorized) return showLogin(t("session.expired"));
    S.groups.loadErr = String(e.message || e);
  }
  if (!$("groups").hidden) renderGroups({ force });
  if (S.sel?.type === "raidlet") inspect(S.sel);
}

// ── inspecteur d'un raidlet : son groupe et sa surcharge (admins) ──────────────────────────
function raidletGroupControl(r) {
  const current = r.group || "default";
  const names = (S.groups.data?.groups || []).map((g) => g.name);
  if (!names.includes(current)) names.push(current);
  const override = r.apply_from === `raidlet:${r.name}`;
  const rerender = () => inspect(S.sel);
  return armedSelect({
    key: `rl-mv:${r.name}`,
    value: current,
    options: names.map((n) => [n, n]),
    aria: t("ins.group"),
    // sans surcharge, le raidlet prend la politique du groupe d'arrivée : danger (ou inconnue) → confirmer
    needsConfirm: (g) => !override && r.apply !== "danger" && (groupEffective(g) ?? "danger") === "danger",
    onCommit: (g) => mutate(`r:${r.name}`, () => api(`/api/v1/raidlets/${encodeURIComponent(r.name)}/group`, { method: "PUT", body: JSON.stringify({ group: g }) })),
    rerender,
  });
}
function raidletPolicyControl(r) {
  const group = r.group || "default";
  const override = r.apply_from === `raidlet:${r.name}`;
  const geff = groupEffective(group);
  const rerender = () => inspect(S.sel);
  return armedSelect({
    key: `rl-pol:${r.name}`,
    value: override ? r.apply : "",
    options: policyOptions(t("pol.inherit_group", { g: group, m: geff ?? "?" })),
    aria: t("ins.override"),
    // revenir à l'héritage peut aussi rendre le raidlet `danger` : on confirme sur le résultat
    needsConfirm: (v) => r.apply !== "danger" && (v === "" ? geff ?? "danger" : v) === "danger",
    onCommit: (v) => mutate(`r:${r.name}`, () => setPolicy(`raidlet:${r.name}`, v)),
    rerender,
  });
}

// ── panneau des groupes ─────────────────────────────────────────────────────────────────────
function renderGroups({ force = false } = {}) {
  // ne pas effacer une description en cours de saisie : on réaffichera en quittant le champ
  const active = document.activeElement;
  if (!force && active && active.tagName === "INPUT" && $("groups-list").contains(active)) {
    S.groups.stale = true;
    return;
  }
  S.groups.stale = false;
  const admin = isAdmin();
  $("groups-err").replaceChildren(...[S.groups.loadErr, S.errs.groups].filter(Boolean).map((m) => el("div", { class: "note-danger" }, m)));
  $("grp-create").hidden = !admin;
  renderCreateButton();
  const d = S.groups.data;
  const list = $("groups-list");
  if (!d) return list.replaceChildren(el("p", { class: "muted small" }, S.groups.loadErr ? "" : t("groups.loading")));
  const groups = Array.isArray(d.groups) ? d.groups : [];
  // replaceChildren() écrirait « null » pour un enfant absent : on filtre
  list.replaceChildren(
    ...[
      admin ? null : el("p", { class: "muted small" }, t("grp.admin_only")),
      ...groups.map((g) => groupCard(g, admin, d.default || "human")),
      groups.length ? null : el("p", { class: "muted small" }, t("groups.none")),
    ].filter(Boolean),
  );
}
function groupCard(g, admin, dflt) {
  const members = Array.isArray(g.members) ? g.members : [];
  const rerender = () => renderGroups({ force: true });
  const head = el(
    "div",
    { class: "ins-h" },
    el("h3", {}, g.name),
    applyBadge(g.effective),
    g.apply === null || g.apply === undefined ? el("span", { class: "inherited", title: t("grp.inherited_title", { m: dflt }) }, t("grp.inherited")) : null,
    el("span", { class: "muted small grp-count" }, t("grp.members", { n: members.length })),
  );
  const meta = el("p", { class: "muted small" }, g.created_by ? t("grp.created_by", { by: g.created_by, ago: typeof g.created === "number" ? ago(g.created) : "" }) : "");
  const chips = members.length
    ? el(
        "div",
        { class: "chips" },
        ...members.map((m) => {
          const known = S.raidlets.some((x) => x.name === m.name);
          return el(
            "span",
            {
              class: `chip mem${m.enrolled ? "" : " declared"}${known ? " link" : ""}`,
              title: m.enrolled ? null : t("grp.declared_title"),
              role: known ? "button" : null,
              tabindex: known ? 0 : null,
              onclick: known ? () => (openGroups(false), select({ type: "raidlet", id: m.name })) : null,
            },
            m.name,
            m.enrolled ? null : el("small", {}, ` · ${t("grp.declared")}`),
          );
        }),
      )
    : el("p", { class: "muted small" }, t("grp.no_members"));
  if (!admin) return el("div", { class: "grp-card" }, head, el("p", { class: "grp-desc" }, g.description || t("grp.no_desc")), meta, chips);

  // description éditable : le brouillon survit aux réaffichages déclenchés par le fil
  const draft = Object.hasOwn(S.groups.drafts, g.name) ? S.groups.drafts[g.name] : g.description || "";
  const desc = el("input", { type: "text", maxlength: 200, value: draft, placeholder: t("grp.desc_ph"), "aria-label": t("grp.desc") });
  desc.addEventListener("input", () => (S.groups.drafts[g.name] = desc.value));
  // réaffichage différé : seulement si le focus quitte la liste (un clic sur « Enregistrer »
  // déclenche de toute façon son propre réaffichage, et ne doit pas voir son bouton remplacé)
  desc.addEventListener("focusout", (e) => {
    if (S.groups.stale && !$("groups-list").contains(e.relatedTarget)) renderGroups({ force: true });
  });
  const save = el(
    "button",
    {
      class: "btn small",
      type: "button",
      onclick: () =>
        mutate("groups", async () => {
          await api(`/api/v1/groups/${encodeURIComponent(g.name)}`, { method: "PUT", body: JSON.stringify({ description: desc.value }) });
          delete S.groups.drafts[g.name];
        }),
    },
    t("grp.save"),
  );
  const policy = armedSelect({
    key: `grp-pol:${g.name}`,
    value: g.apply ?? "",
    options: policyOptions(t("pol.inherit_default")),
    aria: t("grp.policy"),
    needsConfirm: (v) => v === "danger" && g.effective !== "danger",
    onCommit: (v) => mutate("groups", () => setPolicy(`group:${g.name}`, v)),
    rerender,
  });
  const delKey = `grp-del:${g.name}`;
  const why = g.name === "default" ? t("grp.delete_default") : members.length ? t("grp.delete_members") : null;
  const armedDel = armedFor(delKey);
  const del = el(
    "button",
    {
      class: `btn small${armedDel ? " danger armed" : ""}`,
      type: "button",
      disabled: !!why,
      title: why,
      onclick: () => (armedDel ? (disarmKey(), mutate("groups", () => api(`/api/v1/groups/${encodeURIComponent(g.name)}`, { method: "DELETE" }))) : armKey(delKey, true, rerender)),
    },
    armedDel ? t("grp.delete_confirm", { name: g.name }) : t("grp.delete"),
  );
  return el("div", { class: "grp-card" }, head, meta, el("div", { class: "grp-row" }, desc, save), el("div", { class: "grp-row" }, policy, del), chips);
}

// formulaire de création (statique dans index.html : la saisie survit aux réaffichages)
function renderCreateButton() {
  const armed = armedFor("grp-create");
  const b = $("grp-submit");
  b.textContent = armed ? t("pol.confirm_danger") : t("grp.create");
  b.className = armed ? "btn danger small armed" : "btn primary small";
  $("grp-cancel").hidden = !armed;
  $("grp-cancel").textContent = t("grp.cancel");
}
$("grp-create").addEventListener("submit", (e) => {
  e.preventDefault();
  const name = $("grp-name").value.trim();
  const description = $("grp-desc").value.trim();
  const apply = $("grp-apply").value;
  const rerender = () => renderGroups({ force: true });
  if (apply === "danger" && !armedFor("grp-create")) return armKey("grp-create", apply, rerender);
  disarmKey();
  const body = { name, description };
  if (apply) body.apply = apply;
  mutate("groups", async () => {
    await api("/api/v1/groups", { method: "POST", body: JSON.stringify(body) });
    $("grp-name").value = "";
    $("grp-desc").value = "";
    $("grp-apply").value = "";
  });
});
// changer de politique ou de nom désarme une confirmation en attente
for (const id of ["grp-apply", "grp-name"])
  $(id).addEventListener("input", () => {
    if (armedFor("grp-create")) {
      disarmKey();
      renderCreateButton();
    }
  });
$("grp-cancel").addEventListener("click", () => (disarmKey(), renderCreateButton()));

function openGroups(open) {
  $("groups").hidden = !open;
  if (open) {
    $("inbox").hidden = true;
    renderGroups({ force: true });
    loadGroups({ force: true });
  } else if (S.arm?.key.startsWith("grp")) disarmKey();
}
$("groups-btn").addEventListener("click", () => openGroups($("groups").hidden));
$("groups-close").addEventListener("click", () => openGroups(false));

// ── mises à jour : la flotte face à la release publiée (ADR 0016) ─────────────────────────────
async function loadUpdates() {
  try {
    S.updates = await api("/api/v1/updates");
    renderUpdates();
  } catch {}
}
function renderUpdates() {
  const u = S.updates;
  const b = $("upd");
  if (!u || !u.available) return void (b.hidden = true);
  const late = [u.server.outdated ? `raidee-server ${u.server.version}` : null, ...u.raidlets.filter((r) => r.outdated).map((r) => `raidlet ${r.name} ${r.version}`)].filter(Boolean);
  b.hidden = false;
  b.className = late.length ? "upd" : "upd ok";
  b.textContent = late.length ? t("upd.late", { v: u.available, n: late.length }) : t("upd.ok", { v: u.available });
  b.title = late.length ? t("upd.late_title", { v: u.available, list: late.join("\n") }) : t("upd.ok_title", { v: u.available });
}

// ── changement de langue : on réaffiche tout ce qui est peu coûteux ──────────────────────────
function setLang(lang) {
  if (lang !== "fr" && lang !== "en") return;
  LANG = lang;
  try {
    localStorage.setItem("raidee.lang", lang);
  } catch {
    /* stockage indisponible : le choix vaut pour cette page seulement */
  }
  applyStatic();
  setLive(S.live);
  rerenderFeed();
  if (!started) return;
  draw();
  inspect(S.sel);
  renderUpdates();
  if (!$("inbox").hidden) renderInbox();
  if (!$("groups").hidden) renderGroups({ force: true });
  const tg = S.console && S.targets.find((x) => x.target === S.console);
  if (tg) renderConsoleHead(tg);
}
for (const b of document.querySelectorAll(".lang button")) b.addEventListener("click", () => setLang(b.dataset.lang));
applyStatic();
setLive(S.live);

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
  loadGroups();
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
