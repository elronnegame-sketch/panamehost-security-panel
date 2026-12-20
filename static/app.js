"use strict";
const state = { me: null, csrf: "" };
const $app = document.getElementById("app");

function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, "");
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k != null) e.append(k.nodeType ? k : document.createTextNode(String(k)));
  return e;
}
function toast(msg, kind) {
  const t = h("div", { class: "t " + (kind || "") }, msg);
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
const fmtDate = (t) => t ? new Date(t * 1000).toLocaleString("fr-FR") : "—";
const gb = (b) => b ? (b / 1073741824).toFixed(b >= 10737418240 ? 0 : 1) + " Go" : "—";
const dur = (s) => { if (!s) return "—"; const d = Math.floor(s / 86400), hh = Math.floor(s % 86400 / 3600); return d ? d + " j " + hh + " h" : hh + " h " + Math.floor(s % 3600 / 60) + " min"; };

function genPassword() {
  const a = "abcdefghjkmnpqrstuvwxyz", A = "ABCDEFGHJKMNPQRSTUVWXYZ", n = "23456789", s = "!#$%*+-=?@";
  const pick = (set) => set[crypto.getRandomValues(new Uint32Array(1))[0] % set.length];
  let p = [pick(a), pick(A), pick(n), pick(s)];
  const all = a + A + n + s;
  while (p.length < 16) p.push(pick(all));
  for (let i = p.length - 1; i > 0; i--) { const j = crypto.getRandomValues(new Uint32Array(1))[0] % (i + 1); [p[i], p[j]] = [p[j], p[i]]; }
  return p.join("");
}

function modal(title, sub, content, onClose) {
  const close = () => { m.remove(); onClose && onClose(); };
  const m = h("div", { class: "modal", onclick: (e) => { if (e.target === m) close(); } },
    h("div", { class: "card" }, h("h3", {}, title), h("p", { class: "note" }, sub), content(close)));
  document.body.append(m);
  return close;
}

/* ------------------------------------------------------------- login */
function viewLogin() {
  let mode = "tech";
  const err = h("div", { class: "err" });
  const user = h("input", { id: "u", autocomplete: "username", placeholder: "prenom.nom", required: true });
  const pass = h("input", { id: "p", type: "password", autocomplete: "current-password", required: true });
  const uLabel = h("label", { for: "u" }, "Identifiant");
  const tabTech = h("button", { type: "button", class: "on" }, "Technicien");
  const tabAdmin = h("button", { type: "button" }, "Administrateur");
  const btn = h("button", { class: "btn pri full", type: "submit" }, "Se connecter");
  function setMode(m) {
    mode = m;
    tabTech.className = m === "tech" ? "on" : ""; tabAdmin.className = m === "admin" ? "on" : "";
    user.value = m === "admin" ? "root" : ""; user.disabled = m === "admin";
    uLabel.textContent = m === "admin" ? "Compte Proxmox" : "Identifiant";
    err.textContent = "";
  }
  tabTech.onclick = () => setMode("tech"); tabAdmin.onclick = () => setMode("admin");
  const form = h("form", { onsubmit: async (e) => {
    e.preventDefault(); btn.disabled = true; err.textContent = "";
    try {
      await api("POST", "/api/login", { mode, username: user.value, password: pass.value });
      pass.value = ""; boot();
    } catch (x) { err.textContent = x.message; btn.disabled = false; }
  } }, h("div", { class: "tabs" }, tabTech, tabAdmin), uLabel, user, h("label", { for: "p" }, "Mot de passe"), pass, err, btn);
  $app.replaceChildren(h("div", { class: "login" }, h("div", { class: "card" },
    h("div", { class: "brand" }, h("div", { class: "logo" }, "P"), h("div", {}, "PanameHost", h("small", {}, "Panneau de sécurité"))),
    h("h1", {}, "Connexion"), h("p", {}, "Accès réservé au personnel autorisé. Toutes les actions sont journalisées."), form)));
}

function shell(content, extraNav) {
  return h("div", { class: "wrap" },
    h("div", { class: "top" },
      h("div", { class: "brand" }, h("div", { class: "logo" }, "P"), h("div", {}, "Panneau de sécurité", h("small", {}, "PanameHost"))),
      h("div", { class: "who" }, extraNav, h("span", {}, state.me.userid), h("span", { class: "badge" }, state.me.role === "admin" ? "Administrateur" : state.me.role_label),
        h("button", { class: "btn sm", onclick: async () => { await api("POST", "/api/logout", {}); state.me = null; state.csrf = ""; boot(); } }, "Déconnexion"))),
    content);
}

/* ------------------------------------------------------------- admin */
async function viewAdmin(tab) {
  tab = tab || "users";
  const nav = h("div", { class: "nav" },
    h("button", { class: "btn sm" + (tab === "users" ? " pri" : ""), onclick: () => viewAdmin("users") }, "Utilisateurs"),
    h("button", { class: "btn sm" + (tab === "guests" ? " pri" : ""), onclick: () => viewAdmin("guests") }, "VM / CT"),
    h("button", { class: "btn sm" + (tab === "ips" ? " pri" : ""), onclick: () => viewAdmin("ips") }, "Whitelist IP"),
    h("button", { class: "btn sm" + (tab === "audit" ? " pri" : ""), onclick: () => viewAdmin("audit") }, "Journal"));
  const body = h("div", {});
  $app.replaceChildren(shell(body, nav));
  try {
    if (tab === "guests") {
      const { guests } = await api("GET", "/api/admin/guests");
      const nLocked = guests.filter((g) => g.locked).length;
      const toggle = async (g) => {
        try { await api("POST", "/api/admin/guests/lock", { vmid: g.vmid, locked: !g.locked }); toast((g.locked ? "Déverrouillée : " : "Verrouillée : ") + (g.name || g.vmid), "ok"); viewAdmin("guests"); }
        catch (x) { toast(x.message, "bad"); }
      };
      body.append(
        h("div", { class: "stats" },
          h("div", { class: "card stat" }, h("b", {}, guests.length), h("span", {}, "VM / CT")),
          h("div", { class: "card stat" }, h("b", {}, nLocked), h("span", {}, "Verrouillées")),
          h("div", { class: "card stat" }, h("b", {}, guests.length - nLocked), h("span", {}, "Libres"))),
        h("div", { class: "note" }, "Une VM ou un CT verrouillé ne peut plus être supprimé par les modérateurs. Ils peuvent toujours le démarrer, l'arrêter, s'y connecter et le configurer. La protection Proxmox est aussi activée : pour le supprimer vous-même, déverrouillez-le d'abord."),
        h("div", { class: "bar" }, h("h2", {}, "Verrou des VM / CT"),
          h("button", { class: "btn pri", onclick: async () => {
            if (!confirm("Verrouiller toutes les VM et CT ?")) return;
            try { const r = await api("POST", "/api/admin/guests/lock_all", {}); toast(r.count + " verrouillée(s)", "ok"); viewAdmin("guests"); }
            catch (x) { toast(x.message, "bad"); viewAdmin("guests"); } } }, "🔒 Tout verrouiller")),
        h("div", { class: "card table-wrap" }, guests.length ? h("table", {}, h("thead", {}, h("tr", {}, ["ID", "Nom", "Type", "Nœud", "Statut", "Verrou", ""].map((x) => h("th", {}, x)))),
          h("tbody", {}, guests.map((g) => h("tr", {}, h("td", {}, g.vmid), h("td", {}, g.name || "—"), h("td", {}, g.type === "qemu" ? "VM" : "CT"), h("td", {}, g.node),
            h("td", {}, h("span", { class: "badge " + (g.status === "running" ? "ok" : "off") }, g.status === "running" ? "En marche" : "Arrêtée")),
            h("td", {}, h("span", { class: "badge " + (g.locked ? "ok" : "wait") }, g.locked ? "🔒 Verrouillée" : "Libre")),
            h("td", {}, h("button", { class: "btn sm " + (g.locked ? "bad" : "pri"), onclick: () => toggle(g) }, g.locked ? "Déverrouiller" : "Verrouiller"))))))
          : h("div", { class: "empty" }, "Aucune VM ni CT.")));
      return;
    }
    if (tab === "ips") {
      const w = await api("GET", "/api/admin/whitelist");
      const ip = h("input", { placeholder: "203.0.113.5 ou 10.0.0.0/24", value: w.your_ip });
      const label = h("input", { placeholder: "Libellé (ex. Bureau)" });
      const add = async (e) => {
        e.preventDefault();
        try { await api("POST", "/api/admin/whitelist/add", { ip: ip.value, label: label.value }); toast("IP ajoutée", "ok"); viewAdmin("ips"); }
        catch (x) { toast(x.message, "bad"); }
      };
      body.append(
        h("div", { class: "bar" }, h("h2", {}, "Whitelist IP du compte root"),
          h("button", { class: "btn " + (w.enabled ? "bad" : "pri"), onclick: async () => {
            try { await api("POST", "/api/admin/whitelist/toggle", { enabled: !w.enabled }); toast(w.enabled ? "Whitelist désactivée" : "Whitelist activée", "ok"); viewAdmin("ips"); }
            catch (x) { toast(x.message, "bad"); } } }, w.enabled ? "Désactiver" : "Activer")),
        h("div", { class: "note" }, "Statut : ", h("span", { class: "badge " + (w.enabled ? "ok" : "wait") }, w.enabled ? "Activée" : "Désactivée"),
          " — Quand elle est activée, seules ces IP peuvent ouvrir le panneau avec le compte root. Vous pouvez ajouter des IP même désactivée. Votre IP actuelle : " + w.your_ip),
        h("div", { class: "card" }, h("form", { class: "grid2", onsubmit: add }, h("div", {}, h("label", {}, "Adresse IP / réseau"), ip), h("div", {}, h("label", {}, "Libellé"), label),
          h("div", {}, h("button", { class: "btn pri", type: "submit" }, "Ajouter")))),
        h("div", { class: "bar" }, h("h2", {}, "IP autorisées")),
        h("div", { class: "card table-wrap" }, w.ips.length ? h("table", {}, h("thead", {}, h("tr", {}, ["IP / réseau", "Libellé", "Ajoutée", ""].map((x) => h("th", {}, x)))),
          h("tbody", {}, w.ips.map((r) => h("tr", {}, h("td", {}, r.cidr), h("td", {}, r.label || "—"), h("td", {}, fmtDate(r.created_at)),
            h("td", {}, h("button", { class: "btn sm bad", onclick: async () => { try { await api("POST", "/api/admin/whitelist/delete", { id: r.id }); viewAdmin("ips"); } catch (x) { toast(x.message, "bad"); } } }, "Retirer"))))))
          : h("div", { class: "empty" }, "Aucune IP enregistrée.")));
      return;
    }
    if (tab === "audit") {
      const { audit } = await api("GET", "/api/admin/audit");
      body.append(h("div", { class: "bar" }, h("h2", {}, "Journal d'audit")),
        h("div", { class: "card table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Date", "Acteur", "Action", "Cible", "IP", "Détail"].map((x) => h("th", {}, x)))),
          h("tbody", {}, audit.map((a) => h("tr", {}, h("td", {}, fmtDate(a.ts)), h("td", {}, a.actor), h("td", {}, a.action), h("td", {}, a.target), h("td", {}, a.ip), h("td", {}, a.detail)))))));
      return;
    }
    const { users, role_label } = await api("GET", "/api/admin/users");
    const act = users.filter((u) => u.enabled).length;
    const st = await api("GET", "/api/admin/settings");
    body.append(
      h("div", { class: "note" },
        h("b", {}, "Création de VM / CT dans Proxmox (boutons natifs) : "),
        h("span", { class: "badge " + (st.native_create ? "ok" : "wait") }, st.native_create ? "Activée" : "Désactivée"),
        " — Activée, les modérateurs peuvent créer eux-mêmes des VM et CT depuis l'interface Proxmox (toujours sans shell sur le PVE). Attention : Proxmox lie création et suppression au même droit, ils pourront donc aussi supprimer. Désactivée, ils créent via ce portail et ne peuvent rien supprimer. ",
        h("button", { class: "btn sm " + (st.native_create ? "bad" : "pri"), onclick: async () => {
          if (!st.native_create && !confirm("Activer la création native ? Les modérateurs pourront aussi supprimer des VM et CT dans Proxmox.")) return;
          try { await api("POST", "/api/admin/settings/native_create", { enabled: !st.native_create }); toast(st.native_create ? "Création native désactivée" : "Création native activée", "ok"); viewAdmin(); }
          catch (x) { toast(x.message, "bad"); } } }, st.native_create ? "Désactiver" : "Activer")),
      h("div", { class: "stats" },
        h("div", { class: "card stat" }, h("b", {}, users.length), h("span", {}, "Techniciens")),
        h("div", { class: "card stat" }, h("b", {}, act), h("span", {}, "Comptes actifs")),
        h("div", { class: "card stat" }, h("b", {}, role_label), h("span", {}, "Rôle unique (verrouillé)"))),
      h("div", { class: "bar" }, h("h2", {}, "Techniciens"), h("button", { class: "btn pri", onclick: () => createUserModal() }, "+ Créer un utilisateur")),
      h("div", { class: "card table-wrap" }, users.length ? h("table", {},
        h("thead", {}, h("tr", {}, ["Utilisateur", "Nom", "E-mail", "Rôle", "Statut", "Dernière connexion", ""].map((x) => h("th", {}, x)))),
        h("tbody", {}, users.map((u) => h("tr", {},
          h("td", {}, u.userid), h("td", {}, u.fullname), h("td", {}, u.email || "—"),
          h("td", {}, h("span", { class: "badge" }, role_label)),
          h("td", {}, h("span", { class: "badge " + (u.enabled ? "ok" : "off") }, u.enabled ? "Actif" : "Désactivé")),
          h("td", {}, fmtDate(u.last_login)),
          h("td", {}, h("div", { class: "row-actions" },
            h("button", { class: "btn sm", onclick: async () => { try { await api("POST", "/api/admin/users/enable", { id: u.id, enabled: !u.enabled }); viewAdmin(); } catch (x) { toast(x.message, "bad"); } } }, u.enabled ? "Désactiver" : "Activer"),
            h("button", { class: "btn sm", onclick: () => passwordModal(u) }, "Mot de passe"),
            h("button", { class: "btn sm bad", onclick: async () => { if (!confirm("Supprimer définitivement " + u.userid + " ?")) return; try { await api("POST", "/api/admin/users/delete", { id: u.id }); toast("Utilisateur supprimé", "ok"); viewAdmin(); } catch (x) { toast(x.message, "bad"); } } }, "Supprimer")))))))
        : h("div", { class: "empty" }, "Aucun technicien pour le moment.")));
  } catch (x) { toast(x.message, "bad"); }
}

function createUserModal() {
  const f = { username: h("input", { placeholder: "prenom.nom", required: true, autocomplete: "off" }),
    fullname: h("input", { placeholder: "Prénom Nom", required: true }),
    email: h("input", { type: "email", placeholder: "optionnel" }),
    password: h("input", { type: "text", autocomplete: "off", required: true }) };
  f.password.value = genPassword();
  const err = h("div", { class: "err" });
  modal("Nouveau technicien", "Le compte est créé dans Proxmox (realm PVE) : aucun accès shell, aucun accès root.", (close) =>
    h("form", { onsubmit: async (e) => {
      e.preventDefault(); err.textContent = "";
      try {
        const body = Object.fromEntries(Object.entries(f).map(([k, v]) => [k, v.value]));
        await api("POST", "/api/admin/users/create", body);
        toast("Utilisateur créé. Transmettez-lui son mot de passe.", "ok"); close(); viewAdmin();
      } catch (x) { err.textContent = x.message; }
    } },
      h("div", { class: "grid2" }, h("div", {}, h("label", {}, "Identifiant"), f.username), h("div", {}, h("label", {}, "Nom complet"), f.fullname)),
      h("label", {}, "E-mail"), f.email,
      h("label", {}, "Mot de passe initial"),
      h("div", { class: "pw" }, f.password, h("button", { type: "button", class: "btn", onclick: () => { f.password.value = genPassword(); } }, "Générer")),
      h("label", {}, "Rôle"), h("div", { class: "fixed" }, "🔒 " + "Modérateur — non modifiable"),
      err, h("div", { class: "actions" }, h("button", { type: "button", class: "btn", onclick: close }, "Annuler"), h("button", { class: "btn pri", type: "submit" }, "Créer"))));
}

function passwordModal(u) {
  const pw = h("input", { type: "text", autocomplete: "off", required: true }); pw.value = genPassword();
  const err = h("div", { class: "err" });
  modal("Nouveau mot de passe", u.userid, (close) => h("form", { onsubmit: async (e) => {
    e.preventDefault();
    try { await api("POST", "/api/admin/users/password", { id: u.id, password: pw.value }); toast("Mot de passe modifié", "ok"); close(); }
    catch (x) { err.textContent = x.message; }
  } }, h("label", {}, "Mot de passe"), h("div", { class: "pw" }, pw, h("button", { type: "button", class: "btn", onclick: () => { pw.value = genPassword(); } }, "Générer")),
    err, h("div", { class: "actions" }, h("button", { type: "button", class: "btn", onclick: close }, "Annuler"), h("button", { class: "btn pri", type: "submit" }, "Valider"))));
}

/* -------------------------------------------------------- technicien */
async function viewTech() {
  const body = h("div", {});
  $app.replaceChildren(shell(body));
  try {
    const { vms } = await api("GET", "/api/vms");
    const run = vms.filter((v) => v.status === "running").length;
    const doAct = async (v, action, label) => {
      try { await api("POST", "/api/vms/action", { node: v.node, type: v.type, vmid: v.vmid, action }); toast(label + " envoyé(e) : " + (v.name || v.vmid), "ok"); setTimeout(viewTech, 1500); }
      catch (x) { toast(x.message, "bad"); }
    };
    body.append(
      h("div", { class: "stats" },
        h("div", { class: "card stat" }, h("b", {}, vms.length), h("span", {}, "Machines")),
        h("div", { class: "card stat" }, h("b", {}, run), h("span", {}, "En marche")),
        h("div", { class: "card stat" }, h("b", {}, vms.length - run), h("span", {}, "Arrêtées"))),
      h("div", { class: "note" }, "Vous pouvez installer et gérer les VPS des clients. La suppression est réservée à l'administrateur."),
      h("div", { class: "bar" }, h("h2", {}, "VPS clients"), h("div", { class: "row-actions" }, h("button", { class: "btn pri", onclick: createVmModal }, "+ Nouvelle VM"), h("button", { class: "btn pri", onclick: createCtModal }, "+ Nouveau CT"))),
      h("div", { class: "card table-wrap" }, vms.length ? h("table", {},
        h("thead", {}, h("tr", {}, ["ID", "Nom", "Type", "Nœud", "Statut", "vCPU", "RAM", "Disque", "Uptime", ""].map((x) => h("th", {}, x)))),
        h("tbody", {}, vms.map((v) => h("tr", {},
          h("td", {}, v.vmid), h("td", {}, v.name || "—"), h("td", {}, v.type === "qemu" ? "VM" : "CT"), h("td", {}, v.node),
          h("td", {}, h("span", { class: "badge " + (v.status === "running" ? "ok" : "off") }, v.status === "running" ? "En marche" : "Arrêtée"),
            v.locked ? h("span", { class: "badge", title: "Verrouillée par l'administrateur : suppression impossible" }, " 🔒") : null),
          h("td", {}, v.maxcpu), h("td", {}, gb(v.maxmem)), h("td", {}, gb(v.maxdisk)), h("td", {}, dur(v.uptime)),
          h("td", {}, h("div", { class: "row-actions" }, v.status === "running"
            ? [h("button", { class: "btn sm", onclick: () => doAct(v, "shutdown", "Arrêt") }, "Arrêter"),
               h("button", { class: "btn sm", onclick: () => doAct(v, "reboot", "Redémarrage") }, "Redémarrer"),
               h("button", { class: "btn sm bad", onclick: () => { if (confirm("Coupure brutale de " + (v.name || v.vmid) + " ?")) doAct(v, "stop", "Arrêt forcé"); } }, "Forcer"),
               h("a", { class: "btn sm", target: "_blank", rel: "noopener", href: "https://" + location.hostname + ":8006/?console=" + (v.type === "qemu" ? "kvm" : "lxc") + "&novnc=1&vmid=" + v.vmid + "&node=" + encodeURIComponent(v.node) }, "Console")]
            : h("button", { class: "btn sm", onclick: () => doAct(v, "start", "Démarrage") }, "Démarrer")))))))
        : h("div", { class: "empty" }, "Aucune machine visible.")));
  } catch (x) { toast(x.message, "bad"); }
}

async function createVmModal() {
  let meta;
  try { meta = await api("GET", "/api/meta"); } catch (x) { return toast(x.message, "bad"); }
  const sel = (opts, empty) => h("select", {}, empty ? h("option", { value: "" }, empty) : null, opts.map((o) => h("option", { value: o }, o)));
  const f = { node: sel(meta.nodes), name: h("input", { placeholder: "client-vps-01", required: true }),
    cores: h("input", { type: "number", min: 1, max: meta.limits.cores, value: 2 }),
    memory: h("input", { type: "number", min: 512, max: meta.limits.memory_mb, step: 512, value: 2048 }),
    disk: h("input", { type: "number", min: 1, max: meta.limits.disk_gb, value: 32 }),
    storage: sel(meta.storages), bridge: sel(meta.bridges), iso: sel(meta.isos, "Aucun (installer plus tard)"),
    ostype: h("select", {}, h("option", { value: "l26" }, "Linux"), h("option", { value: "win10" }, "Windows"), h("option", { value: "other" }, "Autre")) };
  f.node.value = meta.node;
  f.node.onchange = async () => {
    const m = await api("GET", "/api/meta?node=" + encodeURIComponent(f.node.value));
    for (const [k, list, empty] of [["storage", m.storages], ["bridge", m.bridges], ["iso", m.isos, "Aucun (installer plus tard)"]]) {
      f[k].replaceChildren(...(empty ? [h("option", { value: "" }, empty)] : []), ...list.map((o) => h("option", { value: o }, o)));
    }
  };
  const err = h("div", { class: "err" });
  const L = (t, el) => h("div", {}, h("label", {}, t), el);
  modal("Nouvelle VM", "Créée via le portail. Vous pourrez la gérer mais pas la supprimer.", (close) => h("form", { onsubmit: async (e) => {
    e.preventDefault(); err.textContent = "";
    try {
      const body = Object.fromEntries(Object.entries(f).map(([k, v]) => [k, v.value]));
      const r = await api("POST", "/api/vms/create", body);
      toast("VM " + r.vmid + " créée", "ok"); close(); setTimeout(viewTech, 1500);
    } catch (x) { err.textContent = x.message; }
  } },
    L("Nœud", f.node), L("Nom", f.name),
    h("div", { class: "grid2" }, L("vCPU", f.cores), L("RAM (Mo)", f.memory), L("Disque (Go)", f.disk), L("Stockage", f.storage), L("Réseau", f.bridge), L("Système", f.ostype)),
    L("ISO d'installation", f.iso), err,
    h("div", { class: "actions" }, h("button", { type: "button", class: "btn", onclick: close }, "Annuler"), h("button", { class: "btn pri", type: "submit" }, "Créer"))));
}

async function createCtModal() {
  let meta;
  try { meta = await api("GET", "/api/meta"); } catch (x) { return toast(x.message, "bad"); }
  const sel = (opts) => h("select", {}, opts.map((o) => h("option", { value: o }, o)));
  const f = { node: sel(meta.nodes), hostname: h("input", { placeholder: "client-ct-01", required: true }),
    template: sel(meta.templates), storage: sel(meta.ct_storages), bridge: sel(meta.bridges),
    cores: h("input", { type: "number", min: 1, max: meta.limits.cores, value: 1 }),
    memory: h("input", { type: "number", min: 128, max: meta.limits.memory_mb, step: 128, value: 1024 }),
    disk: h("input", { type: "number", min: 1, max: meta.limits.disk_gb, value: 8 }),
    password: h("input", { type: "text", autocomplete: "off", required: true }) };
  f.password.value = genPassword();
  f.node.value = meta.node;
  f.node.onchange = async () => {
    const m = await api("GET", "/api/meta?node=" + encodeURIComponent(f.node.value));
    for (const [k, list] of [["template", m.templates], ["storage", m.ct_storages], ["bridge", m.bridges]]) {
      f[k].replaceChildren(...list.map((o) => h("option", { value: o }, o)));
    }
  };
  const err = h("div", { class: "err" });
  const L = (t, el) => h("div", {}, h("label", {}, t), el);
  modal("Nouveau conteneur (CT)", "Créé via le portail (non privilégié). Vous pourrez le gérer mais pas le supprimer.", (close) => h("form", { onsubmit: async (e) => {
    e.preventDefault(); err.textContent = "";
    try {
      const body = Object.fromEntries(Object.entries(f).map(([k, v]) => [k, v.value]));
      const r = await api("POST", "/api/ct/create", body);
      toast("CT " + r.vmid + " créé", "ok"); close(); setTimeout(viewTech, 1500);
    } catch (x) { err.textContent = x.message; }
  } },
    L("Nœud", f.node), L("Nom d'hôte", f.hostname), L("Modèle (template)", f.template),
    h("div", { class: "grid2" }, L("vCPU", f.cores), L("RAM (Mo)", f.memory), L("Disque (Go)", f.disk), L("Stockage", f.storage)),
    L("Réseau", f.bridge),
    h("label", {}, "Mot de passe root du CT"),
    h("div", { class: "pw" }, f.password, h("button", { type: "button", class: "btn", onclick: () => { f.password.value = genPassword(); } }, "Générer")),
    err,
    h("div", { class: "actions" }, h("button", { type: "button", class: "btn", onclick: close }, "Annuler"), h("button", { class: "btn pri", type: "submit" }, "Créer"))));
}

/* -------------------------------------------------------------- boot */
async function boot() {
  try {
    const me = await api("GET", "/api/me");
    if (!me.auth) { state.me = null; return viewLogin(); }
    state.me = me; state.csrf = me.csrf;
    me.role === "admin" ? viewAdmin() : viewTech();
  } catch (x) { $app.replaceChildren(h("div", { class: "login" }, h("div", { class: "card" }, "Service indisponible : " + x.message))); }
}
boot();
