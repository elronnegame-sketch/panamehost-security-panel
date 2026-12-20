"use strict";
const state = { me: null, csrf: "", poolRefresh: false };
const $app = document.getElementById("app");

/* ------------------------------------------------------------ helpers */
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, "");
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k != null && k !== false) e.append(k.nodeType ? k : document.createTextNode(String(k)));
  return e;
}
const ICONS = {
  users: "M16 19v-1a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v1M9.5 10a3 3 0 1 0 0-6 3 3 0 0 0 0 6M21 19v-1a4 4 0 0 0-3-3.9M15.5 4.1a3 3 0 0 1 0 5.8",
  server: "M4 4h16v6H4zM4 14h16v6H4zM8 7h.01M8 17h.01",
  globe: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18M3 12h18M12 3c2.5 2.5 3.5 5.5 3.5 9s-1 6.5-3.5 9M12 3C9.5 5.5 8.5 8.5 8.5 12s1 6.5 3.5 9",
  shield: "M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z",
  list: "M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01",
  lock: "M6 11h12v10H6zM8 11V7a4 4 0 0 1 8 0v4",
  unlock: "M6 11h12v10H6zM8 11V7a4 4 0 0 1 7.6-1.7",
  refresh: "M20 12a8 8 0 1 1-2.3-5.7M20 4v5h-5",
  plus: "M12 5v14M5 12h14",
  logout: "M9 21H5V3h4M16 17l5-5-5-5M21 12H9",
  term: "M4 17l6-5-6-5M12 19h8",
  zap: "M13 2L3 14h9l-1 8 10-12h-9z",
  info: "M12 16v-4M12 8h.01M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18",
  check: "M20 6L9 17l-5-5",
  ban: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18M5.7 5.7l12.6 12.6",
  activity: "M22 12h-4l-3 9L9 3l-3 9H2",
  power: "M12 2v10M18.4 6.6a9 9 0 1 1-12.8 0",
  bell: "M18 8a6 6 0 1 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.7 21a2 2 0 0 1-3.4 0",
  send: "M22 2L11 13M22 2l-7 20-4-9-9-4z",
};
function icon(name) {
  const NS = "http://www.w3.org/2000/svg";
  const s = document.createElementNS(NS, "svg");
  s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("class", "ic"); s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(NS, "path"); p.setAttribute("d", ICONS[name]); s.append(p);
  return s;
}
function toast(msg, kind) {
  const t = h("div", { class: "t " + (kind || ""), role: "status" }, msg);
  document.getElementById("toast").append(t);
  setTimeout(() => t.remove(), 4500);
}
async function api(method, url, body) {
  const opt = { method, credentials: "same-origin", headers: {} };
  if (body !== undefined) { opt.body = JSON.stringify(body); opt.headers["Content-Type"] = "application/json"; }
  if (method === "POST" && state.csrf) opt.headers["X-CSRF-Token"] = state.csrf;
  const r = await fetch(url, opt);
  let j = {};
  try { j = await r.json(); } catch (_) {}
  if (r.status === 401 && state.me && url !== "/api/login") { state.me = null; boot(); throw new Error("Session expirée"); }
  if (!r.ok) throw new Error(j.error || "Erreur " + r.status);
  return j;
}
const fmtDate = (t) => t ? new Date(t * 1000).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" }) : null;
const gb = (b) => b ? (b / 1073741824).toFixed(b >= 10737418240 ? 0 : 1) + " Go" : null;
const dur = (s) => { if (!s) return null; const d = Math.floor(s / 86400), hh = Math.floor(s % 86400 / 3600); return d ? d + " j " + hh + " h" : hh + " h " + Math.floor(s % 3600 / 60) + " min"; };
const val = (v) => (v === null || v === undefined || v === "") ? h("span", { class: "dash" }, "—") : v;
const mono = (v) => h("span", { class: "mono" }, v);
const status = (kind, text) => h("span", { class: "status " + kind }, text);
const kindLabel = (t) => t === "qemu" ? "VM" : "CT";

function genPassword() {
  const a = "abcdefghjkmnpqrstuvwxyz", A = "ABCDEFGHJKMNPQRSTUVWXYZ", n = "23456789", s = "!#$%*+-=?@";
  const pick = (set) => set[crypto.getRandomValues(new Uint32Array(1))[0] % set.length];
  const p = [pick(a), pick(A), pick(n), pick(s)];
  const all = a + A + n + s;
  while (p.length < 16) p.push(pick(all));
  for (let i = p.length - 1; i > 0; i--) { const j = crypto.getRandomValues(new Uint32Array(1))[0] % (i + 1); [p[i], p[j]] = [p[j], p[i]]; }
  return p.join("");
}

/* ------------------------------------------------- building blocks */
function page(title, sub, actions) {
  return h("div", { class: "page" }, h("div", {}, h("h1", {}, title), sub ? h("p", {}, sub) : null),
    actions && actions.length ? h("div", { class: "page-actions" }, actions) : null);
}
function metrics(items) {
  return h("div", { class: "metrics" }, items.map(([v, l, ic]) => h("div", { class: "metric" },
    ic ? h("span", { class: "chip" }, icon(ic)) : null,
    h("div", {}, h("span", { class: "metric-v" }, v), h("span", { class: "metric-l" }, l)))));
}
function callout(kids, kind) {
  return h("div", { class: "callout " + (kind || "") }, icon("info"), h("div", {}, kids));
}
function table(headers, rows, emptyText) {
  if (!rows.length) return h("div", { class: "panel" }, h("div", { class: "empty" }, emptyText));
  const last = headers.length - 1;
  return h("div", { class: "panel table-wrap" }, h("table", {},
    h("thead", {}, h("tr", {}, headers.map((x, i) => h("th", { class: i === last && x === "" ? "ta-r" : null }, x)))),
    h("tbody", {}, rows.map((cells) => h("tr", {}, cells.map((c, i) => h("td", { class: i === last && headers[last] === "" ? "ta-r" : null }, val(c))))))));
}
function setting(title, desc, on, onToggle, ic) {
  const sw = h("button", { class: "switch", role: "switch", "aria-checked": on ? "true" : "false", "aria-label": title, onclick: onToggle });
  return h("div", { class: "setting" }, h("div", { class: "setting-l" }, ic ? h("span", { class: "chip" }, icon(ic)) : null,
    h("div", {}, h("div", { class: "setting-t" }, title), h("div", { class: "setting-d" }, desc))), sw);
}
function btn(label, opts) {
  opts = opts || {};
  return h(opts.href ? "a" : "button", { class: "btn " + (opts.cls || ""), onclick: opts.onclick, type: opts.type || (opts.href ? null : "button"),
    href: opts.href || null, target: opts.href ? "_blank" : null, rel: opts.href ? "noopener" : null, disabled: opts.disabled || false },
  opts.icon ? icon(opts.icon) : null, label);
}
const L = (t, el) => h("div", {}, h("label", {}, t), el);

function modal(title, sub, build) {
  const close = () => m.remove();
  const err = h("div", { class: "err" });
  const { body, submitLabel, onsubmit } = build(close, err);
  const submit = h("button", { class: "btn btn-primary", type: "submit" }, submitLabel);
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault(); err.textContent = ""; submit.disabled = true;
    try { await onsubmit(); } catch (x) { err.textContent = x.message; } finally { submit.disabled = false; }
  } },
  h("div", { class: "dialog-head" }, h("h3", {}, title), sub ? h("p", {}, sub) : null),
  h("div", { class: "dialog-body" }, body, err),
  h("div", { class: "dialog-foot" }, btn("Annuler", { onclick: close }), submit));
  const m = h("div", { class: "modal", onclick: (e) => { if (e.target === m) close(); } }, h("div", { class: "dialog", role: "dialog", "aria-modal": "true" }, form));
  document.body.append(m);
  const first = form.querySelector("input:not([disabled]),select,textarea");
  if (first) first.focus();
}

/* -------------------------------------------------------------- shell */
async function logout() {
  try { await api("POST", "/api/logout", {}); } catch (_) {}
  state.me = null; state.csrf = ""; boot();
}
function shell(nav, active, content) {
  return h("div", { class: "app" },
    h("aside", { class: "sidebar" },
      h("div", { class: "brand" }, h("span", { class: "brand-mark" }, "PH"),
        h("div", {}, h("div", { class: "brand-name" }, "PanameHost"), h("div", { class: "brand-sub" }, "Panneau de sécurité"))),
      h("nav", { class: "nav" }, nav.map((it) => typeof it === "string"
        ? h("div", { class: "nav-label" }, it)
        : h("button", { class: "nav-item" + (it[0] === active ? " active" : ""), "aria-current": it[0] === active ? "page" : null, onclick: it[3] }, icon(it[2]), h("span", {}, it[1])))),
      h("div", { class: "me" },
        h("div", { class: "me-id mono" }, state.me.userid),
        h("div", { class: "me-role" }, state.me.role === "admin" ? "Administrateur" : state.me.role_label),
        btn("Déconnexion", { cls: "btn-ghost btn-sm", icon: "logout", onclick: logout }))),
    h("main", { class: "main" }, content));
}

/* -------------------------------------------------------------- login */
function viewLogin() {
  let mode = "tech";
  const err = h("div", { class: "err" });
  const user = h("input", { id: "u", autocomplete: "username", placeholder: "prenom.nom", required: true });
  const pass = h("input", { id: "p", type: "password", autocomplete: "current-password", required: true });
  const uLabel = h("label", { for: "u" }, "Identifiant");
  const tTech = h("button", { type: "button", class: "on" }, "Modérateur");
  const tAdmin = h("button", { type: "button" }, "Administrateur");
  const submit = h("button", { class: "btn btn-primary btn-block", type: "submit" }, "Se connecter");
  const setMode = (m) => {
    mode = m;
    tTech.className = m === "tech" ? "on" : ""; tAdmin.className = m === "admin" ? "on" : "";
    user.value = m === "admin" ? "root" : ""; user.disabled = m === "admin";
    uLabel.textContent = m === "admin" ? "Compte Proxmox" : "Identifiant";
    err.textContent = "";
    (m === "admin" ? pass : user).focus();
  };
  tTech.onclick = () => setMode("tech"); tAdmin.onclick = () => setMode("admin");
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault(); submit.disabled = true; err.textContent = "";
    try { await api("POST", "/api/login", { mode, username: user.value, password: pass.value }); pass.value = ""; boot(); }
    catch (x) { err.textContent = x.message; submit.disabled = false; }
  } }, h("div", { class: "seg" }, tTech, tAdmin), uLabel, user, h("label", { for: "p" }, "Mot de passe"), pass, err, submit);
  const feat = (ic, t, d) => h("div", { class: "feat" }, h("span", { class: "chip" }, icon(ic)), h("div", {}, h("b", {}, t), d));
  $app.replaceChildren(h("div", { class: "login" },
    h("div", { class: "login-hero" },
      h("div", { class: "brand" }, h("span", { class: "brand-mark" }, "PH"),
        h("div", {}, h("div", { class: "brand-name" }, "PanameHost"), h("div", { class: "brand-sub" }, "Panneau de sécurité"))),
      h("div", {},
        h("h2", {}, "Votre infrastructure Proxmox, sous contrôle."),
        h("p", {}, "Comptes modérateurs, verrouillage des machines, pool d'IP et pare-feu XDP, réunis au même endroit."),
        h("div", { class: "feats" },
          feat("shield", "Accès cloisonnés", "Aucun shell ni compte root pour les modérateurs."),
          feat("lock", "Machines verrouillées", "La suppression est bloquée sur les VPS sensibles."),
          feat("zap", "Anti-DDoS XDP", "Filtrage des attaques avant la pile réseau du serveur."))),
      h("div", { class: "login-foot mono" }, location.host)),
    h("div", { class: "login-pane" }, h("div", { class: "login-box" },
      h("h1", {}, "Connexion"),
      h("p", {}, "Accès réservé au personnel autorisé. Toutes les actions sont journalisées."),
      form))));
  user.focus();
}

/* -------------------------------------------------------------- admin */
async function viewAdmin(tab) {
  tab = tab || "users";
  const go = (t) => () => viewAdmin(t);
  const nav = ["Gestion", ["users", "Utilisateurs", "users", go("users")], ["guests", "Machines", "server", go("guests")], ["pool", "Pool d'IP", "globe", go("pool")],
    "Sécurité", ["xdp", "Pare-feu XDP", "zap", go("xdp")], ["tg", "Alertes Telegram", "bell", go("tg")], ["ips", "Whitelist root", "shield", go("ips")], ["audit", "Journal", "list", go("audit")]];
  const content = h("div", { class: "content" }, h("div", { class: "empty" }, "Chargement…"));
  $app.replaceChildren(shell(nav, tab, content));
  const render = (...kids) => content.replaceChildren(...kids.flat().filter((k) => k != null && k !== false));
  try {
    if (tab === "users") return render(...await adminUsers());
    if (tab === "guests") return render(...await adminGuests());
    if (tab === "pool") return render(...await adminPool());
    if (tab === "xdp") return render(...await adminXdp());
    if (tab === "tg") return render(...await adminTelegram());
    if (tab === "ips") return render(...await adminWhitelist());
    if (tab === "audit") return render(...await adminAudit());
  } catch (x) { render(h("div", { class: "panel" }, h("div", { class: "empty" }, x.message))); toast(x.message, "bad"); }
}

async function adminUsers() {
  const [{ users, role_label }, st] = await Promise.all([api("GET", "/api/admin/users"), api("GET", "/api/admin/settings")]);
  const act = users.filter((u) => u.enabled).length;
  const run = (fn, ok) => async () => { try { await fn(); if (ok) toast(ok, "ok"); viewAdmin("users"); } catch (x) { if (x.message !== "Annulé") toast(x.message, "bad"); } };
  return [
    page("Utilisateurs", "Comptes modérateurs créés dans Proxmox (realm pve). Aucun accès au shell ni au compte root.",
      [btn("Nouvel utilisateur", { cls: "btn-primary", icon: "plus", onclick: createUserModal })]),
    metrics([[users.length, "comptes", "users"], [act, "actifs", "check"], [users.length - act, "désactivés", "ban"]]),
    setting("Création de VM et CT dans Proxmox",
      "Active les boutons Create VM et Create CT de l'interface Proxmox pour les modérateurs. Proxmox lie la création et la suppression au même droit : une fois activé, ils peuvent aussi supprimer les machines qui ne sont pas verrouillées.",
      st.native_create, run(async () => {
        if (!st.native_create && !confirm("Activer la création dans Proxmox ? Les modérateurs pourront aussi supprimer les machines non verrouillées.")) throw new Error("Annulé");
        await api("POST", "/api/admin/settings/native_create", { enabled: !st.native_create });
      }, st.native_create ? "Création dans Proxmox désactivée" : "Création dans Proxmox activée")),
    table(["Utilisateur", "Nom", "E-mail", "Rôle", "Statut", "Dernière connexion", ""], users.map((u) => [
      mono(u.userid), u.fullname, u.email, role_label,
      status(u.enabled ? "on" : "", u.enabled ? "Actif" : "Désactivé"), fmtDate(u.last_login),
      h("div", { class: "row-actions" },
        btn(u.enabled ? "Désactiver" : "Activer", { cls: "btn-sm", onclick: run(() => api("POST", "/api/admin/users/enable", { id: u.id, enabled: !u.enabled })) }),
        btn("Mot de passe", { cls: "btn-sm", onclick: () => passwordModal(u) }),
        btn("Supprimer", { cls: "btn-sm btn-danger", onclick: run(async () => {
          if (!confirm("Supprimer définitivement " + u.userid + " ?")) throw new Error("Annulé");
          await api("POST", "/api/admin/users/delete", { id: u.id });
        }, "Utilisateur supprimé") }))]), "Aucun utilisateur pour le moment."),
  ];
}

async function adminGuests() {
  const { guests } = await api("GET", "/api/admin/guests");
  const nLocked = guests.filter((g) => g.locked).length;
  const toggle = (g) => async () => {
    try { await api("POST", "/api/admin/guests/lock", { vmid: g.vmid, locked: !g.locked }); toast((g.locked ? "Déverrouillée : " : "Verrouillée : ") + (g.name || g.vmid), "ok"); }
    catch (x) { toast(x.message, "bad"); }
    viewAdmin("guests");
  };
  return [
    page("Machines", "Verrouillez une VM ou un CT pour empêcher sa suppression par les modérateurs. Ils gardent le démarrage, la console et la configuration.",
      [btn("Tout verrouiller", { icon: "lock", onclick: async () => {
        if (!confirm("Verrouiller toutes les VM et CT ?")) return;
        try { const r = await api("POST", "/api/admin/guests/lock_all", {}); toast(r.count + " machine(s) verrouillée(s)", "ok"); } catch (x) { toast(x.message, "bad"); }
        viewAdmin("guests");
      } })]),
    metrics([[guests.length, "machines", "server"], [nLocked, "verrouillées", "lock"], [guests.length - nLocked, "libres", "unlock"]]),
    table(["ID", "Nom", "Type", "Nœud", "Statut", "Suppression", ""], guests.map((g) => [
      mono(g.vmid), g.name, kindLabel(g.type), g.node,
      status(g.status === "running" ? "on" : "", g.status === "running" ? "En marche" : "Arrêtée"),
      g.locked ? h("span", { class: "tag accent" }, icon("lock"), "Verrouillée") : h("span", { class: "muted" }, "Autorisée"),
      btn(g.locked ? "Déverrouiller" : "Verrouiller", { cls: "btn-sm", icon: g.locked ? "unlock" : "lock", onclick: toggle(g) })]), "Aucune VM ni CT sur ce serveur."),
    callout("La protection Proxmox est aussi activée sur les machines verrouillées : pour en supprimer une vous-même, déverrouillez-la d'abord."),
  ];
}

async function adminPool() {
  const p = await api("GET", "/api/admin/ippool" + (state.poolRefresh ? "?refresh=1" : ""));
  state.poolRefresh = false;
  const entries = h("textarea", { rows: 5, spellcheck: "false", placeholder: "203.0.113.0/24\n198.51.100.10-50\n192.0.2.7" });
  const label = h("input", { placeholder: "Bloc OVH 1" });
  const gw = h("input", { placeholder: "Détectée automatiquement" });
  const submit = h("button", { class: "btn btn-primary", type: "submit" }, "Ajouter au pool");
  const form = h("form", { class: "panel", onsubmit: async (e) => {
    e.preventDefault(); submit.disabled = true;
    try {
      const r = await api("POST", "/api/admin/ippool/add", { entries: entries.value, label: label.value, gateway: gw.value });
      toast(r.added + " adresse(s) ajoutée(s)" + (r.skipped ? " · " + r.skipped + " ignorée(s) (déjà présentes ou passerelle)" : ""), "ok");
      state.poolRefresh = true; viewAdmin("pool");
    } catch (x) { toast(x.message, "bad"); submit.disabled = false; }
  } }, h("div", { class: "panel-body pool-form" },
    h("div", {}, h("label", {}, "Bloc d'adresses"), entries, h("div", { class: "hint" }, "CIDR, plage ou adresse seule, une par ligne. Réseau, broadcast et passerelle sont retirés.")),
    h("div", {}, L("Libellé", label), L("Passerelle", gw), h("div", { style: null }, h("label", {}, " "), submit))));
  return [
    page("Pool d'IP", "Collez un bloc : il est découpé automatiquement, puis chaque adresse est comparée à ce qui est configuré et actif sur Proxmox.",
      [btn("Rescanner", { icon: "refresh", onclick: () => { state.poolRefresh = true; viewAdmin("pool"); } })]),
    form,
    poolTable(p, true),
  ];
}

const XDP_STATS = [["pass", "Acceptés"], ["whitelist", "Whitelist"], ["blacklist", "Blacklist"], ["banned", "Sources bannies"],
  ["rate", "Limite paquets/s"], ["syn", "Limite SYN"], ["udp", "Limite UDP"], ["icmp", "Limite ICMP"], ["amp", "Amplification UDP"],
  ["tcpflags", "Drapeaux TCP invalides"], ["frag", "Fragments IP"], ["malformed", "Paquets malformés"], ["port_block", "Port bloqué"], ["port_limit", "Limite par port"]];
const nf = (n) => n == null ? null : Number(n).toLocaleString("fr-FR");
const left = (s) => s >= 3600 ? Math.floor(s / 3600) + " h " + Math.floor(s % 3600 / 60) + " min" : s >= 60 ? Math.floor(s / 60) + " min" : Math.max(0, Math.floor(s)) + " s";

async function adminXdp() {
  const d = await api("GET", "/api/admin/xdp");
  const e = d.errors || {};
  const reload = () => viewAdmin("xdp");
  const post = async (url, body, ok) => { try { await api("POST", url, body); if (ok) toast(ok, "ok"); reload(); } catch (x) { toast(x.message, "bad"); } };
  const head = page("Pare-feu XDP", "Protection anti-DDoS XDPGuard, appliquée sur la carte réseau avant la pile réseau du serveur : l'hôte et toutes les VM et CT sont protégés.",
    [btn("Actualiser", { icon: "refresh", onclick: reload })]);
  if (!d.status) {
    return [head, callout([h("b", {}, "XDPGuard est injoignable. "), e.status || "", h("div", { class: "hint" }, "Installez XDPGuard sur le serveur, puis relancez la mise à jour du panneau.")], "warn")];
  }
  const st = d.status, cfg = d.cfg || {}, stats = d.stats || {};
  const drops = XDP_STATS.slice(2).reduce((a, [k]) => a + (Number(stats[k]) || 0), 0);
  const mode = Number(cfg.mode != null ? cfg.mode : st.mode);
  const unsupported = (key) => e[key] ? callout([h("b", {}, "Pas encore disponible dans cette version de XDPGuard. "), h("span", { class: "muted" }, e[key])], "warn") : null;

  /* mode */
  const modeSeg = h("div", { class: "seg" }, [[0, "Désactivé"], [2, "Surveillance"], [1, "Actif"]].map(([m, t]) => h("button", { type: "button", class: mode === m ? "on" : "",
    onclick: () => { if (m === mode) return; if (m === 1 && !confirm("Passer en mode Actif ? Les paquets suspects seront réellement bloqués.")) return; post("/api/admin/xdp/cfg", { values: { mode: m } }, "Mode : " + t); } }, t)));

  /* règles par port */
  const pPort = h("input", { class: "mono", type: "number", min: 1, max: 65535, placeholder: "25565", required: true });
  const pProto = h("select", {}, h("option", { value: "tcp" }, "TCP"), h("option", { value: "udp" }, "UDP"), h("option", { value: "all" }, "TCP + UDP"));
  const pAction = h("select", {}, h("option", { value: "limit" }, "Limiter"), h("option", { value: "block" }, "Bloquer"), h("option", { value: "allow" }, "Autoriser sans limite"));
  const pPps = h("input", { type: "number", min: 1, value: 500 });
  const ppsWrap = L("Paquets/s par IP source", pPps);
  pAction.onchange = () => { ppsWrap.style.visibility = pAction.value === "limit" ? "visible" : "hidden"; };
  const portForm = h("form", { class: "panel", onsubmit: (ev) => { ev.preventDefault(); post("/api/admin/xdp/port", { port: pPort.value, proto: pProto.value, action: pAction.value, pps: pPps.value }, "Règle enregistrée"); } },
    h("div", { class: "panel-body" }, h("div", { class: "grid4" }, L("Port", pPort), L("Protocole", pProto), L("Action", pAction), ppsWrap),
      h("div", { class: "form-end" }, h("button", { class: "btn btn-primary", type: "submit" }, icon("plus"), "Ajouter la règle"))));
  const actionTag = (r) => r.action === "block" ? h("span", { class: "tag bad" }, icon("ban"), "Bloqué")
    : r.action === "limit" ? h("span", { class: "tag accent" }, "Limité · " + nf(r.pps) + " p/s par source") : h("span", { class: "tag" }, icon("check"), "Autorisé sans limite");
  const protoLabel = (p) => p === "all" ? "TCP + UDP" : String(p || "").toUpperCase();

  /* limites par source */
  const lim = [["pps", "Paquets/s"], ["syn", "SYN/s"], ["udp", "UDP/s"], ["icmp", "ICMP/s"], ["amp", "Réflexion UDP/s"], ["ban_sec", "Ban auto (secondes)"]];
  const limIn = Object.fromEntries(lim.map(([k]) => [k, h("input", { type: "number", min: 0, value: cfg[k] != null ? cfg[k] : "" })]));
  const frag = h("input", { type: "checkbox", checked: Number(cfg.drop_frag) === 1 });
  const limForm = h("form", { class: "panel", onsubmit: (ev) => {
    ev.preventDefault();
    const values = { drop_frag: frag.checked ? 1 : 0 };
    for (const [k] of lim) if (limIn[k].value !== "") values[k] = Number(limIn[k].value);
    post("/api/admin/xdp/cfg", { values }, "Limites enregistrées");
  } }, h("div", { class: "panel-body" },
    h("div", { class: "grid3" }, lim.map(([k, t]) => L(t, limIn[k]))),
    h("label", { class: "check" }, frag, "Jeter les fragments IP"),
    h("div", { class: "hint" }, "Limites par IP source (par /64 en IPv6). 0 = pas de limite."),
    h("div", { class: "form-end" }, h("button", { class: "btn btn-primary", type: "submit" }, "Enregistrer les limites"))));

  /* whitelist / blacklist */
  const listPanel = (kind, title, desc) => {
    const items = d[kind] || [];
    const input = h("input", { class: "mono", placeholder: "203.0.113.0/24", required: true });
    return h("div", { class: "panel" },
      h("div", { class: "panel-body" },
        h("h3", { class: "setting-t" }, title), h("div", { class: "setting-d" }, desc),
        e[kind] ? h("div", { class: "hint" }, e[kind]) : null,
        h("form", { class: "inline list-add", onsubmit: (ev) => { ev.preventDefault(); post("/api/admin/xdp/lpm", { op: "add", kind, cidr: input.value }, "Ajouté à la " + title.toLowerCase()); } },
          input, h("button", { class: "btn", type: "submit" }, icon("plus"), "Ajouter"))),
      items.length ? h("div", { class: "table-wrap" }, h("table", {}, h("tbody", {}, items.map((c) => h("tr", {}, h("td", {}, mono(c)),
        h("td", { class: "ta-r" }, btn("Retirer", { cls: "btn-sm btn-danger", onclick: () => post("/api/admin/xdp/lpm", { op: "del", kind, cidr: c }, "Retiré") })))))))
        : h("div", { class: "empty" }, "Liste vide."));
  };

  /* bans */
  const bIp = h("input", { class: "mono", placeholder: "198.51.100.7", required: true });
  const bSec = h("input", { type: "number", min: 1, value: 3600 });
  const bans = d.bans || [];

  return [
    head,
    metrics([[st.loaded ? "Chargé" : "Non chargé", (st.iface ? st.iface + " · " : "") + (st.attach || "XDP"), "zap"],
      [nf(stats.pass || 0), "paquets acceptés", "check"], [nf(drops), "paquets bloqués", "ban"], [bans.length, "bans actifs", "lock"]]),
    h("div", { class: "setting" }, h("div", { class: "setting-l" }, h("span", { class: "chip" }, icon("shield")),
      h("div", {}, h("div", { class: "setting-t" }, "Mode de protection"),
        h("div", { class: "setting-d" }, "Surveillance : compte les attaques sans rien bloquer, idéal pour tester les réglages. Actif : bloque réellement."))), modeSeg),

    h("h2", { class: "section" }, "Règles par port"),
    h("p", { class: "section-sub" }, "Appliquées au port de destination : bloquer un port, limiter le débit par IP source, ou exempter un port des limites."),
    unsupported("ports"),
    portForm,
    table(["Port", "Protocole", "Règle", ""], (d.ports || []).map((r) => [mono(r.port), protoLabel(r.proto), actionTag(r),
      btn("Retirer", { cls: "btn-sm btn-danger", onclick: () => post("/api/admin/xdp/port_del", { port: r.port, proto: r.proto }, "Règle retirée") })]), "Aucune règle par port."),

    h("h2", { class: "section" }, "Limites par IP source"),
    h("p", { class: "section-sub" }, "Au-delà de ces seuils, les paquets sont jetés et la source peut être bannie automatiquement."),
    limForm,

    h("h2", { class: "section" }, "Listes d'adresses"),
    h("p", { class: "section-sub" }, "La whitelist passe toujours, sans aucune limite. La blacklist est toujours bloquée."),
    h("div", { class: "two" }, listPanel("whitelist", "Whitelist", "Adresses de confiance : monitoring, partenaires, vos bureaux."),
      listPanel("blacklist", "Blacklist", "Adresses ou réseaux à bloquer en permanence.")),

    h("h2", { class: "section" }, "Bans actifs"),
    h("p", { class: "section-sub" }, "Sources bannies automatiquement ou à la main. Le ban expire tout seul."),
    h("form", { class: "panel", onsubmit: (ev) => { ev.preventDefault(); post("/api/admin/xdp/ban", { op: "ban", ip: bIp.value, sec: bSec.value }, "Adresse bannie"); } },
      h("div", { class: "panel-body" }, h("div", { class: "grid3" }, L("Adresse à bannir", bIp), L("Durée (secondes)", bSec),
        h("div", {}, h("label", {}, " "), h("button", { class: "btn btn-primary", type: "submit" }, icon("ban"), "Bannir"))))),
    table(["Adresse", "Expire dans", ""], bans.map((b) => [mono(b.ip), left(b.expires_in),
      btn("Débannir", { cls: "btn-sm", onclick: () => post("/api/admin/xdp/ban", { op: "unban", ip: b.ip.split("/")[0] }, "Ban levé") })]), "Aucun ban actif."),

    h("h2", { class: "section" }, "Compteurs"),
    h("p", { class: "section-sub" }, "Totaux depuis le chargement de XDPGuard."),
    table(["Compteur", "Paquets"], XDP_STATS.filter(([k]) => stats[k] != null).map(([k, t]) => [t, mono(nf(stats[k]))]), e.stats || "Aucun compteur."),
  ];
}

async function adminTelegram() {
  const t = await api("GET", "/api/admin/telegram");
  const reload = () => viewAdmin("tg");
  const save = async (body, ok) => { try { await api("POST", "/api/admin/telegram", body); toast(ok, "ok"); reload(); } catch (x) { toast(x.message, "bad"); } };
  const token = h("input", { class: "mono", type: "password", autocomplete: "off", placeholder: t.configured ? "Token enregistré (" + t.token_hint + ") : laisser vide pour le garder" : "123456789:AAE…" });
  const chat = h("input", { class: "mono", placeholder: "-1001234567890", value: t.chat_id || "" });
  const threshold = h("input", { type: "number", min: 1, value: t.threshold });
  const found = h("div", {});
  const detect = async () => {
    try {
      const r = await api("POST", "/api/admin/telegram/detect", { token: token.value });
      if (!r.chats.length) { found.replaceChildren(h("div", { class: "hint" }, "Aucune conversation trouvée : envoyez d'abord un message à votre bot (ou ajoutez-le au groupe), puis recommencez.")); return; }
      found.replaceChildren(h("div", { class: "hint" }, "Choisissez la conversation qui recevra les alertes :"),
        h("div", { class: "row-actions list-add" }, r.chats.map((c) => btn((c.name || c.id) + " · " + c.type, { cls: "btn-sm", onclick: () => { chat.value = c.id; toast("Chat ID rempli : " + c.id, "ok"); } }))));
    } catch (x) { toast(x.message, "bad"); }
  };
  const m = t.monitor || {};
  const status = !t.enabled ? ["Désactivée", "surveillance", "bell"]
    : m.error ? ["Erreur", m.error, "info"]
    : m.attack ? ["Attaque en cours", "depuis " + fmtDate(m.since) + " · " + nf(m.rate) + " p/s", "zap"]
    : ["Calme", nf(m.rate || 0) + " paquets rejetés/s", "check"];
  const form = h("form", { class: "panel", onsubmit: (ev) => {
    ev.preventDefault();
    const body = { chat_id: chat.value, threshold: threshold.value };
    if (token.value) body.token = token.value;
    save(body, "Réglages Telegram enregistrés");
  } }, h("div", { class: "panel-body" },
    h("div", { class: "grid2" }, L("Token du bot", token), L("Chat ID (personne, groupe ou canal)", h("div", { class: "inline" }, chat, btn("Détecter", { onclick: detect })))),
    found,
    h("div", { class: "grid3" }, L("Seuil d'alerte (paquets rejetés/s)", threshold)),
    h("div", { class: "hint" }, "Une alerte part quand le débit de paquets rejetés par XDPGuard dépasse ce seuil, puis un message de fin après 60 s de calme. Vérification toutes les 10 s."),
    h("div", { class: "form-end" }, h("div", { class: "row-actions" },
      t.configured && t.source === "panel" ? btn("Supprimer le token", { cls: "btn-danger", onclick: () => { if (confirm("Supprimer le token du bot ?")) save({ remove_token: true, enabled: false }, "Token supprimé"); } }) : null,
      btn("Envoyer un test", { icon: "send", onclick: async () => { try { await api("POST", "/api/admin/telegram/test", {}); toast("Message de test envoyé", "ok"); } catch (x) { toast(x.message, "bad"); } } }),
      h("button", { class: "btn btn-primary", type: "submit" }, "Enregistrer")))));
  return [
    page("Alertes Telegram", "Recevez un message Telegram dès qu'une attaque DDoS est détectée par le pare-feu XDP, puis quand elle se termine."),
    metrics([[status[0], status[1], status[2]], [t.configured ? "Configuré" : "Absent", t.source === "config" ? "token lu dans config.json" : t.configured ? "token " + t.token_hint : "aucun token", "send"],
      [nf(t.threshold), "seuil (p/s rejetés)", "activity"]]),
    setting("Alertes DDoS par Telegram", "Envoie un message au début et à la fin de chaque attaque, avec le débit, les principaux motifs de blocage et le mode du pare-feu.",
      t.enabled, () => save({ enabled: !t.enabled }, t.enabled ? "Alertes désactivées" : "Alertes activées"), "bell"),
    form,
    callout([h("b", {}, "Mise en place : "), "1. Créez un bot avec @BotFather sur Telegram et copiez son token. ",
      "2. Envoyez un message à votre bot (ou ajoutez-le à votre groupe). 3. Collez le token, cliquez sur Détecter, puis Enregistrer. ",
      "Le token est vérifié auprès de Telegram, stocké uniquement sur ce serveur et jamais réaffiché en entier. ",
      "Il peut aussi être mis dans /etc/panamehost/config.json (clés telegram_token et telegram_chat_id)."]),
  ];
}

async function adminWhitelist() {
  const w = await api("GET", "/api/admin/whitelist");
  const ip = h("input", { class: "mono", placeholder: "203.0.113.5 ou 10.0.0.0/24", value: w.your_ip });
  const label = h("input", { placeholder: "Bureau" });
  const form = h("form", { class: "panel", onsubmit: async (e) => {
    e.preventDefault();
    try { await api("POST", "/api/admin/whitelist/add", { ip: ip.value, label: label.value }); toast("Adresse ajoutée", "ok"); viewAdmin("ips"); }
    catch (x) { toast(x.message, "bad"); }
  } }, h("div", { class: "panel-body grid3" }, L("Adresse ou réseau", ip), L("Libellé", label), h("div", {}, h("label", {}, " "), h("button", { class: "btn btn-primary", type: "submit" }, "Ajouter"))));
  return [
    page("Whitelist root", "Limite les adresses autorisées à ouvrir ce panneau avec le compte root. Les modérateurs ne sont pas concernés."),
    setting("Whitelist active", "Refuse la connexion root depuis toute adresse absente de la liste. Votre adresse actuelle : " + w.your_ip + ".", w.enabled, async () => {
      try { await api("POST", "/api/admin/whitelist/toggle", { enabled: !w.enabled }); toast(w.enabled ? "Whitelist désactivée" : "Whitelist activée", "ok"); viewAdmin("ips"); }
      catch (x) { toast(x.message, "bad"); }
    }),
    form,
    table(["Adresse / réseau", "Libellé", "Ajoutée le", ""], w.ips.map((r) => [mono(r.cidr), r.label, fmtDate(r.created_at),
      btn("Retirer", { cls: "btn-sm btn-danger", onclick: async () => { try { await api("POST", "/api/admin/whitelist/delete", { id: r.id }); viewAdmin("ips"); } catch (x) { toast(x.message, "bad"); } } })]),
    "Aucune adresse enregistrée. Vous pouvez en ajouter même quand la whitelist est désactivée."),
  ];
}

async function adminAudit() {
  const { audit } = await api("GET", "/api/admin/audit");
  return [
    page("Journal", "Les 200 dernières actions effectuées sur le panneau."),
    table(["Date", "Compte", "Action", "Cible", "Adresse", "Détail"], audit.map((a) => [fmtDate(a.ts), mono(a.actor), h("code", { class: "act" }, a.action), a.target, mono(a.ip), a.detail]), "Journal vide."),
  ];
}

/* ------------------------------------------------------------ pool d'IP */
function poolTable(p, admin) {
  let filter = "all";
  const ips = p.ips;
  const nUsed = ips.filter((r) => r.used_by).length;
  const selected = new Set();
  const wrap = h("div", {});
  const usedBy = (u) => u && u.vmid ? kindLabel(u.type) + " " + u.vmid + (u.name ? " · " + u.name : "") : null;
  const render = () => {
    const list = ips.filter((r) => filter === "all" || (filter === "free" ? !r.used_by : r.used_by));
    const fb = (k, t) => h("button", { type: "button", class: filter === k ? "on" : "", onclick: () => { filter = k; render(); } }, t);
    const del = admin ? btn("Retirer du pool (" + selected.size + ")", { cls: "btn-sm btn-danger", disabled: !selected.size, onclick: async () => {
      if (!confirm("Retirer " + selected.size + " adresse(s) du pool ?")) return;
      try { await api("POST", "/api/admin/ippool/delete", { ids: [...selected] }); toast("Adresses retirées du pool", "ok"); viewAdmin("pool"); } catch (x) { toast(x.message, "bad"); }
    } }) : null;
    const headers = (admin ? [""] : []).concat(["Adresse", "Masque", "Passerelle", "Libellé", "Statut", "Utilisée par", "Détectée via"]);
    const rows = list.map((r) => (admin ? [h("input", { type: "checkbox", "aria-label": "Sélectionner " + r.ip, checked: selected.has(r.id),
      onchange: (e) => { e.target.checked ? selected.add(r.id) : selected.delete(r.id); render(); } })] : []).concat([
      mono(r.ip), mono("/" + r.prefix), r.gateway ? mono(r.gateway) : null, r.label,
      status(r.used_by ? "bad" : "on", r.used_by ? "Utilisée" : "Libre"), usedBy(r.used_by), r.used_by ? r.used_by.source : null]));
    wrap.replaceChildren(...[
      metrics([[ips.length, "adresses dans le pool", "globe"], [ips.length - nUsed, "libres", "check"], [nUsed, "utilisées", "activity"]]),
      h("div", { class: "toolbar" }, h("div", { class: "seg" }, fb("all", "Toutes"), fb("free", "Libres"), fb("used", "Utilisées")),
        h("div", { class: "toolbar-r" }, p.scanned_at ? "Scan du " + fmtDate(p.scanned_at) : null, del)),
      table(headers, rows, ips.length ? "Aucune adresse dans ce filtre." : "Le pool est vide." + (admin ? " Collez un bloc ci-dessus." : "")),
      admin && p.outside && p.outside.length ? [h("h2", { class: "section" }, "Adresses utilisées hors pool"),
        table(["Adresse", "Utilisée par", "Détectée via"], p.outside.map((r) => [mono(r.ip), usedBy(r), r.source]), "")] : null,
    ].flat().filter((k) => k != null && k !== false));
  };
  render();
  return wrap;
}

/* --------------------------------------------------------- modals admin */
function createUserModal() {
  const f = { username: h("input", { placeholder: "prenom.nom", required: true, autocomplete: "off" }),
    fullname: h("input", { placeholder: "Prénom Nom", required: true }),
    email: h("input", { type: "email", placeholder: "Optionnel" }),
    password: h("input", { class: "mono", type: "text", autocomplete: "off", required: true }) };
  f.password.value = genPassword();
  modal("Nouvel utilisateur", "Compte créé dans Proxmox (realm pve), sans accès au shell ni au compte root.", (close) => ({
    submitLabel: "Créer",
    body: [h("div", { class: "grid2" }, L("Identifiant", f.username), L("Nom complet", f.fullname)), L("E-mail", f.email),
      h("label", {}, "Mot de passe initial"), h("div", { class: "inline" }, f.password, btn("Générer", { onclick: () => { f.password.value = genPassword(); } })),
      h("label", {}, "Rôle"), h("div", { class: "fixed" }, icon("lock"), "Modérateur", h("span", { class: "dash" }, "· non modifiable"))],
    onsubmit: async () => {
      await api("POST", "/api/admin/users/create", Object.fromEntries(Object.entries(f).map(([k, v]) => [k, v.value])));
      toast("Utilisateur créé. Transmettez-lui son mot de passe.", "ok"); close(); viewAdmin("users");
    },
  }));
}

function passwordModal(u) {
  const pw = h("input", { class: "mono", type: "text", autocomplete: "off", required: true }); pw.value = genPassword();
  modal("Nouveau mot de passe", u.userid, (close) => ({
    submitLabel: "Enregistrer",
    body: [h("label", {}, "Mot de passe"), h("div", { class: "inline" }, pw, btn("Générer", { onclick: () => { pw.value = genPassword(); } })),
      h("div", { class: "hint" }, "Ses sessions ouvertes seront fermées.")],
    onsubmit: async () => { await api("POST", "/api/admin/users/password", { id: u.id, password: pw.value }); toast("Mot de passe modifié", "ok"); close(); },
  }));
}

/* ---------------------------------------------------------- modérateur */
async function viewTech(tab) {
  tab = tab || "vms";
  const nav = [["vms", "Machines", "server", () => viewTech("vms")], ["pool", "Pool d'IP", "globe", () => viewTech("pool")]];
  const content = h("div", { class: "content" }, h("div", { class: "empty" }, "Chargement…"));
  $app.replaceChildren(shell(nav, tab, content));
  try {
    if (tab === "pool") {
      const p = await api("GET", "/api/ippool");
      return content.replaceChildren(page("Pool d'IP", "Adresses du pool et leur utilisation. Choisissez une adresse libre à la création d'un conteneur."), poolTable(p, false));
    }
    const { vms } = await api("GET", "/api/vms");
    const run = vms.filter((v) => v.status === "running").length;
    const act = (v, action, label) => async () => {
      try { await api("POST", "/api/vms/action", { node: v.node, type: v.type, vmid: v.vmid, action }); toast(label + " : " + (v.name || v.vmid), "ok"); setTimeout(() => viewTech("vms"), 1500); }
      catch (x) { toast(x.message, "bad"); }
    };
    const consoleUrl = (v) => "https://" + location.hostname + ":8006/?console=" + (v.type === "qemu" ? "kvm" : "lxc") + "&novnc=1&vmid=" + v.vmid + "&node=" + encodeURIComponent(v.node);
    content.replaceChildren(
      page("Machines", "VPS des clients. Les machines verrouillées par l'administrateur ne peuvent pas être supprimées.",
        [btn("Nouvelle VM", { cls: "btn-primary", icon: "plus", onclick: createVmModal }), btn("Nouveau CT", { icon: "plus", onclick: createCtModal })]),
      metrics([[vms.length, "machines", "server"], [run, "en marche", "activity"], [vms.length - run, "arrêtées", "power"]]),
      table(["ID", "Nom", "Type", "Nœud", "Statut", "vCPU", "RAM", "Disque", "Uptime", ""], vms.map((v) => [
        mono(v.vmid),
        h("span", { class: "name-cell" }, v.name || "—", v.locked ? h("span", { class: "tag", title: "Verrouillée par l'administrateur : suppression impossible" }, icon("lock"), "Verrouillée") : null),
        kindLabel(v.type), v.node,
        status(v.status === "running" ? "on" : "", v.status === "running" ? "En marche" : "Arrêtée"),
        v.maxcpu, gb(v.maxmem), gb(v.maxdisk), dur(v.uptime),
        h("div", { class: "row-actions" }, v.status === "running"
          ? [btn("Console", { cls: "btn-sm", icon: "term", href: consoleUrl(v) }),
             btn("Redémarrer", { cls: "btn-sm", onclick: act(v, "reboot", "Redémarrage") }),
             btn("Arrêter", { cls: "btn-sm", onclick: act(v, "shutdown", "Arrêt") }),
             btn("Forcer", { cls: "btn-sm btn-danger", onclick: () => { if (confirm("Couper brutalement " + (v.name || v.vmid) + " ?")) act(v, "stop", "Arrêt forcé")(); } })]
          : btn("Démarrer", { cls: "btn-sm", onclick: act(v, "start", "Démarrage") }))]), "Aucune machine visible."));
  } catch (x) { content.replaceChildren(h("div", { class: "panel" }, h("div", { class: "empty" }, x.message))); toast(x.message, "bad"); }
}

function bindNode(f, fields) {
  f.node.onchange = async () => {
    try {
      const m = await api("GET", "/api/meta?node=" + encodeURIComponent(f.node.value));
      for (const [k, key, empty] of fields) f[k].replaceChildren(...(empty ? [h("option", { value: "" }, empty)] : []), ...m[key].map((o) => h("option", { value: o }, o)));
    } catch (x) { toast(x.message, "bad"); }
  };
}
const sel = (opts, empty) => h("select", {}, empty ? h("option", { value: "" }, empty) : null, opts.map((o) => h("option", { value: o }, o)));
const num = (min, max, value, step) => h("input", { type: "number", min, max, value, step: step || 1 });

async function createVmModal() {
  let meta;
  try { meta = await api("GET", "/api/meta"); } catch (x) { return toast(x.message, "bad"); }
  const NO_ISO = "Aucun, installer plus tard";
  const f = { node: sel(meta.nodes), name: h("input", { placeholder: "client-vps-01", required: true }),
    cores: num(1, meta.limits.cores, 2), memory: num(512, meta.limits.memory_mb, 2048, 512), disk: num(1, meta.limits.disk_gb, 32),
    storage: sel(meta.storages), bridge: sel(meta.bridges), iso: sel(meta.isos, NO_ISO),
    ostype: h("select", {}, h("option", { value: "l26" }, "Linux"), h("option", { value: "win10" }, "Windows"), h("option", { value: "other" }, "Autre")) };
  f.node.value = meta.node;
  bindNode(f, [["storage", "storages"], ["bridge", "bridges"], ["iso", "isos", NO_ISO]]);
  modal("Nouvelle VM", "Créée via le portail.", (close) => ({
    submitLabel: "Créer la VM",
    body: [h("div", { class: "grid2" }, L("Nœud", f.node), L("Nom", f.name)),
      h("div", { class: "grid3" }, L("vCPU", f.cores), L("RAM (Mo)", f.memory), L("Disque (Go)", f.disk)),
      h("div", { class: "grid3" }, L("Stockage", f.storage), L("Réseau", f.bridge), L("Système", f.ostype)),
      L("ISO d'installation", f.iso)],
    onsubmit: async () => {
      const r = await api("POST", "/api/vms/create", Object.fromEntries(Object.entries(f).map(([k, v]) => [k, v.value])));
      toast("VM " + r.vmid + " créée", "ok"); close(); setTimeout(() => viewTech("vms"), 1500);
    },
  }));
}

async function createCtModal() {
  let meta;
  try { meta = await api("GET", "/api/meta"); } catch (x) { return toast(x.message, "bad"); }
  let pool = { ips: [] };
  try { pool = await api("GET", "/api/ippool"); } catch (_) { /* pool indisponible : DHCP seulement */ }
  const free = pool.ips.filter((r) => !r.used_by);
  const f = { node: sel(meta.nodes), hostname: h("input", { placeholder: "client-ct-01", required: true }),
    template: sel(meta.templates), storage: sel(meta.ct_storages), bridge: sel(meta.bridges),
    ip_id: h("select", {}, h("option", { value: "" }, "DHCP"), free.map((r) => h("option", { value: r.id }, r.ip + "/" + r.prefix + (r.label ? " · " + r.label : "")))),
    cores: num(1, meta.limits.cores, 1), memory: num(128, meta.limits.memory_mb, 1024, 128), disk: num(1, meta.limits.disk_gb, 8),
    password: h("input", { class: "mono", type: "text", autocomplete: "off", required: true }) };
  f.password.value = genPassword();
  f.node.value = meta.node;
  bindNode(f, [["template", "templates"], ["storage", "ct_storages"], ["bridge", "bridges"]]);
  modal("Nouveau conteneur", "Conteneur non privilégié, créé via le portail.", (close) => ({
    submitLabel: "Créer le conteneur",
    body: [h("div", { class: "grid2" }, L("Nœud", f.node), L("Nom d'hôte", f.hostname)),
      L("Modèle", f.template),
      h("div", { class: "grid3" }, L("vCPU", f.cores), L("RAM (Mo)", f.memory), L("Disque (Go)", f.disk)),
      h("div", { class: "grid3" }, L("Stockage", f.storage), L("Réseau", f.bridge), L("Adresse IP", f.ip_id)),
      h("div", { class: "hint" }, free.length + " adresse(s) libre(s) dans le pool."),
      h("label", {}, "Mot de passe root du conteneur"), h("div", { class: "inline" }, f.password, btn("Générer", { onclick: () => { f.password.value = genPassword(); } }))],
    onsubmit: async () => {
      const r = await api("POST", "/api/ct/create", Object.fromEntries(Object.entries(f).map(([k, v]) => [k, v.value])));
      toast("CT " + r.vmid + " créé" + (r.ip ? " avec l'adresse " + r.ip : ""), "ok"); close(); setTimeout(() => viewTech("vms"), 1500);
    },
  }));
}

/* -------------------------------------------------------------- boot */
async function boot() {
  try {
    const me = await api("GET", "/api/me");
    if (!me.auth) { state.me = null; return viewLogin(); }
    state.me = me; state.csrf = me.csrf;
    me.role === "admin" ? viewAdmin() : viewTech();
  } catch (x) {
    $app.replaceChildren(h("div", { class: "login-solo" }, h("div", { class: "login-box" }, h("h1", {}, "Service indisponible"), h("p", {}, x.message))));
  }
}
boot();
