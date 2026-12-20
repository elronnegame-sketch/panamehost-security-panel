#!/usr/bin/env python3
"""Panneau de sécurité PanameHost - portail de gestion des techniciens Proxmox.

Aucune dépendance externe (bibliothèque standard Python uniquement).
Les techniciens sont des utilisateurs du realm PVE (aucun compte Linux, donc
aucun shell, aucun su, aucun rm -rf). Le rôle est fixe et non modifiable ici.
"""
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import sqlite3
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib import error as urlerr
from urllib import parse as uparse
from urllib import request as urlreq

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.environ.get("PANAMEHOST_CONFIG", "/etc/panamehost/config.json")

DEFAULT_CFG = {
    "listen": "0.0.0.0",
    "port": 8009,
    "pve_url": "https://127.0.0.1:8006",
    "pve_ca": "/etc/panamehost/pve-root-ca.pem",
    "db_path": "/var/lib/panamehost/panamehost.db",
    "tls_cert": "/etc/panamehost/tls/cert.pem",
    "tls_key": "/etc/panamehost/tls/key.pem",
    "svc_token_id": "",
    "svc_token_secret": "",
    "limits": {"cores": 16, "memory_mb": 32768, "disk_gb": 500},
}

# Rôle FIXE donné à tous les techniciens. Volontairement SANS VM.Allocate
# (= impossible de supprimer une VM), SANS Sys.Modify / Permissions.Modify /
# User.Modify / Sys.PowerMgmt (= aucune action sur l'hôte PVE).
ROLE_ID = "PanameModerateur"
ROLE_LABEL = "Modérateur"
ROLE_PRIVS = (
    "VM.Audit VM.Console VM.PowerMgmt VM.Snapshot "
    "VM.Config.CPU VM.Config.Memory VM.Config.Disk VM.Config.Network "
    "VM.Config.Options VM.Config.CDROM "
    "Datastore.Audit Sys.Audit Pool.Audit"
)

# Droits ajoutés quand la « création native » est activée (boutons Create VM / Create CT de Proxmox).
# VM.Allocate est le droit unique de création ET de suppression côté Proxmox : l'activer permet aussi de
# supprimer. Dans tous les cas : aucun Sys.Console / Sys.Modify => pas de shell sur le PVE.
ROLE_PRIVS_CREATE = " VM.Allocate VM.Config.HWType Datastore.AllocateSpace Datastore.AllocateTemplate SDN.Use"

USERNAME_RE =re.compile(r"^[a-z][a-z0-9._-]{2,31}$")
RESERVED = {"root", "admin", "administrator", "panamehost-svc", "pveadmin"}
NODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
IDENT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
TPL_RE = re.compile(r"^[A-Za-z0-9_.-]+:vztmpl/[A-Za-z0-9_.+-]+$")
ISO_RE = re.compile(r"^[A-Za-z0-9_.-]+:iso/[A-Za-z0-9_. +()-]+$")
VMNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}\.[^@\s]{2,}$")

IDLE_TTL = 30 * 60
ABS_TTL = 90 * 60

log = logging.getLogger("panamehost")
CFG = dict(DEFAULT_CFG)
CTX = None  # contexte TLS vers Proxmox
SESSIONS = {}
SLOCK = threading.Lock()
FAILS = {}
FLOCK = threading.Lock()


class ApiError(Exception):
    def __init__(self, status, msg):
        super().__init__(msg)
        self.status = status
        self.msg = msg


# ----------------------------------------------------------------- Proxmox
def make_pve_ctx():
    ca = CFG.get("pve_ca")
    if ca and os.path.exists(ca):
        c = ssl.create_default_context(cafile=ca)
        c.check_hostname = False  # connexion loopback, certificat épinglé sur la CA PVE
        return c
    log.warning("CA Proxmox introuvable, connexion loopback sans vérification")
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return c


def pve(method, path, data=None, ticket=None, csrf=None, token=False, timeout=25):
    url = CFG["pve_url"] + "/api2/json" + path
    headers = {"Accept": "application/json"}
    body = None
    if data is not None:
        body = uparse.urlencode(data).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if token:
        headers["Authorization"] = "PVEAPIToken=%s=%s" % (CFG["svc_token_id"], CFG["svc_token_secret"])
    elif ticket:
        headers["Cookie"] = "PVEAuthCookie=" + uparse.quote(ticket, safe="")
        if method != "GET":
            headers["CSRFPreventionToken"] = csrf or ""
    req = urlreq.Request(url, data=body, method=method, headers=headers)
    try:
        with urlreq.urlopen(req, timeout=timeout, context=CTX) as r:
            return json.loads(r.read().decode()).get("data")
    except urlerr.HTTPError as e:
        msg = e.reason or "Erreur Proxmox"
        try:
            j = json.loads(e.read().decode())
            if j.get("errors"):
                msg = "; ".join("%s: %s" % kv for kv in j["errors"].items())
            elif j.get("message"):
                msg = j["message"]
        except Exception:
            pass
        status = e.code if e.code in (400, 401, 403, 404, 500) else 502
        log.warning("PVE %s %s -> %s %s", method, path.split("?")[0], e.code, str(msg).strip()[:200])
        if token and status in (401, 403):
            # erreur du compte de service : ce n'est PAS une session expirée de l'utilisateur
            status = 502
            msg = "Compte de service du portail refusé par Proxmox (%s) : %s" % (e.code, str(msg).strip())
        raise ApiError(status, str(msg).strip())
    except (urlerr.URLError, OSError, ValueError):
        raise ApiError(502, "Proxmox injoignable")


def uid_q(userid):
    return uparse.quote(userid, safe="@")


# ---------------------------------------------------------------------- DB
def db():
    c = sqlite3.connect(CFG["db_path"], timeout=10)
    c.row_factory = sqlite3.Row
    return c


def init_db():
    c = db()
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            userid TEXT UNIQUE NOT NULL,
            fullname TEXT NOT NULL DEFAULT '',
            email TEXT NOT NULL DEFAULT '',
            role TEXT NOT NULL DEFAULT 'PanameModerateur',
            enabled INTEGER NOT NULL DEFAULT 1,
            created_by TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            last_login INTEGER
        );
        CREATE TABLE IF NOT EXISTS audit(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
            target TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL DEFAULT '',
            detail TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS ip_whitelist(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cidr TEXT NOT NULL UNIQUE, label TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL, created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS ip_pool(
            id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL UNIQUE,
            prefix INTEGER NOT NULL, gateway TEXT NOT NULL DEFAULT '', label TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL, created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS locks(
            vmid INTEGER PRIMARY KEY, name TEXT NOT NULL DEFAULT '',
            locked_by TEXT NOT NULL, locked_at INTEGER NOT NULL
        );
        """
    )
    c.commit()
    c.close()
    try:
        os.chmod(CFG["db_path"], 0o600)
    except OSError:
        pass


def audit(actor, action, target="", ip="", detail=""):
    try:
        c = db()
        c.execute(
            "INSERT INTO audit(ts,actor,action,target,ip,detail) VALUES(?,?,?,?,?,?)",
            (int(time.time()), actor, action, target, ip, detail[:300]),
        )
        c.commit()
        c.close()
    except Exception:
        log.exception("audit")


# ------------------------------------------------------- whitelist d'IP
# Concerne UNIQUEMENT le compte root (connexion au panneau d'administration).
# Désactivée par défaut ; on peut y ajouter des IP même quand elle est désactivée.
def wl_rows():
    conn = db()
    rows = [dict(r) for r in conn.execute("SELECT * FROM ip_whitelist ORDER BY id")]
    conn.close()
    return rows


def native_create_enabled():
    conn = db()
    r = conn.execute("SELECT value FROM settings WHERE key='native_create'").fetchone()
    conn.close()
    return not r or r["value"] == "1"  # activée par défaut


def role_privs():
    return ROLE_PRIVS + (ROLE_PRIVS_CREATE if native_create_enabled() else "")


def wl_enabled():
    conn = db()
    r = conn.execute("SELECT value FROM settings WHERE key='wl_enabled'").fetchone()
    conn.close()
    return bool(r and r["value"] == "1")


def wl_set_enabled(on):
    conn = db()
    conn.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('wl_enabled',?)", ("1" if on else "0",))
    conn.commit()
    conn.close()


def ip_in(cidrs, ip):
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
    except ValueError:
        return False
    return any(a in ipaddress.ip_network(n, strict=False) for n in cidrs)


def ip_allowed(ip):
    """Vrai si la whitelist est désactivée, ou si l'IP y figure."""
    return not wl_enabled() or ip_in([r["cidr"] for r in wl_rows()], ip)


# --------------------------------------------------------------- sécurité
def locked(key):
    with FLOCK:
        e = FAILS.get(key)
        if not e:
            return False
        if e[1] and e[1] <= time.time():
            del FAILS[key]
            return False
        return e[1] > time.time()


def add_fail(key):
    with FLOCK:
        c = FAILS.get(key, (0, 0))[0] + 1
        FAILS[key] = (c, time.time() + 180 if c >= 5 else 0)


def clear_fail(key):
    with FLOCK:
        FAILS.pop(key, None)


def check_password(pw):
    if not isinstance(pw, str) or not (12 <= len(pw) <= 64):
        raise ApiError(400, "Mot de passe : 12 à 64 caractères")
    if not (re.search(r"[a-z]", pw) and re.search(r"[A-Z]", pw) and re.search(r"\d", pw)):
        raise ApiError(400, "Mot de passe : minuscule, majuscule et chiffre requis")


def new_session(**kw):
    sid = secrets.token_urlsafe(32)
    now = time.time()
    s = dict(kw, csrf=secrets.token_urlsafe(24), created=now, seen=now)
    with SLOCK:
        for k in [k for k, v in SESSIONS.items() if now - v["seen"] > IDLE_TTL or now - v["created"] > ABS_TTL]:
            del SESSIONS[k]
        SESSIONS[sid] = s
    return sid, s


def get_session(sid):
    if not sid:
        return None
    now = time.time()
    with SLOCK:
        s = SESSIONS.get(sid)
        if not s:
            return None
        if now - s["seen"] > IDLE_TTL or now - s["created"] > ABS_TTL:
            del SESSIONS[sid]
            return None
        s["seen"] = now
        return s


def kill_user_sessions(userid):
    with SLOCK:
        for k in [k for k, v in SESSIONS.items() if v["userid"] == userid]:
            del SESSIONS[k]


# --------------------------------------------------------------- handlers
class Ctx:
    def __init__(self, ip, body, query, sess, sid):
        self.ip, self.body, self.query, self.sess, self.sid = ip, body, query, sess, sid


def need(body, key):
    v = body.get(key)
    if not isinstance(v, str) or not v.strip():
        raise ApiError(400, "Champ manquant : " + key)
    return v.strip()


def h_login(c):
    mode = c.body.get("mode")
    password = c.body.get("password")
    if not isinstance(password, str) or not password or len(password) > 200:
        raise ApiError(400, "Identifiants requis")
    if mode == "admin":
        userid, role = "root@pam", "admin"
        user = str(c.body.get("username", "root")).strip().lower()
        if not ip_allowed(c.ip):
            audit("root@pam", "login_ip_refusee", ip=c.ip)
            raise ApiError(403, "Adresse IP non autorisée pour le compte root")
        if user not in ("root", "root@pam"):
            time.sleep(0.6)
            raise ApiError(401, "Identifiants invalides")
    elif mode == "tech":
        username = str(c.body.get("username", "")).strip().lower()
        if not USERNAME_RE.match(username):
            time.sleep(0.6)
            raise ApiError(401, "Identifiants invalides")
        conn = db()
        row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        conn.close()
        userid, role = (row["userid"] if row else username + "@pve"), "tech"
        if not row or not row["enabled"]:
            add_fail("ip:" + c.ip)
            time.sleep(0.6)
            raise ApiError(401, "Identifiants invalides")
    else:
        raise ApiError(400, "Mode inconnu")

    kip, ku = "ip:" + c.ip, "u:" + userid
    if locked(kip) or locked(ku):
        raise ApiError(429, "Trop de tentatives, réessayez dans 3 minutes")
    try:
        d = pve("POST", "/access/ticket", {"username": userid, "password": password})
    except ApiError as e:
        if e.status == 502 and "injoignable" in e.msg:
            raise
        add_fail(kip)
        add_fail(ku)
        audit(userid, "login_echec", ip=c.ip)
        time.sleep(0.6)
        raise ApiError(401, "Identifiants invalides")
    if not d or d.get("NeedTFA") or not d.get("ticket"):
        raise ApiError(401, "Authentification à deux facteurs non prise en charge par ce portail")
    clear_fail(kip)
    clear_fail(ku)
    sid, s = new_session(userid=userid, role=role, ticket=d["ticket"], pve_csrf=d["CSRFPreventionToken"], ip=c.ip)
    if role == "admin":
        try:  # le rôle est ré-imposé à chaque connexion admin : aucune dérive possible
            roles = pve("GET", "/access/roles", ticket=s["ticket"])
            if any(r.get("roleid") == ROLE_ID for r in roles or []):
                pve("PUT", "/access/roles/" + ROLE_ID, {"privs": role_privs()}, s["ticket"], s["pve_csrf"])
            else:
                pve("POST", "/access/roles", {"roleid": ROLE_ID, "privs": role_privs()}, s["ticket"], s["pve_csrf"])
        except ApiError as e:
            log.warning("ensure role: %s", e.msg)
        try:
            ensure_lock_role(s)
        except ApiError as e:
            log.warning("ensure lock role: %s", e.msg)
    else:
        conn = db()
        conn.execute("UPDATE users SET last_login=? WHERE userid=?", (int(time.time()), userid))
        conn.commit()
        conn.close()
    audit(userid, "login", ip=c.ip)
    return 200, {"ok": True}, sid


def h_logout(c):
    with SLOCK:
        SESSIONS.pop(c.sid, None)
    return 200, {"ok": True}, "CLEAR"


def h_me(c):
    if not c.sess:
        return 200, {"auth": False}
    s = c.sess
    out = {"auth": True, "userid": s["userid"], "role": s["role"], "csrf": s["csrf"], "role_label": ROLE_LABEL}
    if s["role"] == "tech":
        conn = db()
        r = conn.execute("SELECT fullname FROM users WHERE userid=?", (s["userid"],)).fetchone()
        conn.close()
        out["fullname"] = r["fullname"] if r else ""
    return 200, out


def h_users(c):
    conn = db()
    rows = [dict(r) for r in conn.execute("SELECT * FROM users ORDER BY created_at DESC")]
    conn.close()
    return 200, {"users": rows, "role_label": ROLE_LABEL}


def h_user_create(c):
    b, s = c.body, c.sess
    username = need(b, "username").lower()
    fullname = need(b, "fullname")[:80]
    email = str(b.get("email", "")).strip()
    password = b.get("password")
    if not USERNAME_RE.match(username) or username in RESERVED:
        raise ApiError(400, "Nom d'utilisateur invalide (3-32 car. : a-z, 0-9, . _ -)")
    if email and not EMAIL_RE.match(email):
        raise ApiError(400, "E-mail invalide")
    check_password(password)
    userid = username + "@pve"
    conn = db()
    if conn.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
        conn.close()
        raise ApiError(409, "Cet utilisateur existe déjà")
    try:
        pve("POST", "/access/users", {"userid": userid, "password": password, "comment": fullname,
                                       "email": email, "enable": 1}, s["ticket"], s["pve_csrf"])
        try:
            pve("PUT", "/access/acl", {"path": "/", "roles": ROLE_ID, "users": userid, "propagate": 1},
                s["ticket"], s["pve_csrf"])
            # le nouveau modérateur hérite immédiatement des verrous existants
            locks = locked_ids()
            if locks:
                ensure_lock_role(s)
                for vmid in sorted(locks):
                    pve("PUT", "/access/acl", {"path": "/vms/%d" % vmid, "roles": LOCK_ROLE, "users": userid,
                                               "propagate": 1}, s["ticket"], s["pve_csrf"])
        except ApiError:
            try:
                pve("DELETE", "/access/users/" + uid_q(userid), None, s["ticket"], s["pve_csrf"])
            except ApiError:
                pass
            raise
        conn.execute("INSERT INTO users(username,userid,fullname,email,role,enabled,created_by,created_at) "
                     "VALUES(?,?,?,?,?,1,?,?)", (username, userid, fullname, email, ROLE_ID, s["userid"], int(time.time())))
        conn.commit()
    finally:
        conn.close()
    audit(s["userid"], "user_create", userid, c.ip)
    return 200, {"ok": True}


def get_user(uid):
    try:
        uid = int(uid)
    except (TypeError, ValueError):
        raise ApiError(400, "Identifiant invalide")
    conn = db()
    r = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    conn.close()
    if not r:
        raise ApiError(404, "Utilisateur introuvable")
    return r


def h_user_enable(c):
    r = get_user(c.body.get("id"))
    en = 1 if c.body.get("enabled") else 0
    pve("PUT", "/access/users/" + uid_q(r["userid"]), {"enable": en}, c.sess["ticket"], c.sess["pve_csrf"])
    conn = db()
    conn.execute("UPDATE users SET enabled=? WHERE id=?", (en, r["id"]))
    conn.commit()
    conn.close()
    if not en:
        kill_user_sessions(r["userid"])
    audit(c.sess["userid"], "user_enable" if en else "user_disable", r["userid"], c.ip)
    return 200, {"ok": True}


def h_user_password(c):
    r = get_user(c.body.get("id"))
    check_password(c.body.get("password"))
    pve("PUT", "/access/password", {"userid": r["userid"], "password": c.body["password"]},
        c.sess["ticket"], c.sess["pve_csrf"])
    kill_user_sessions(r["userid"])
    audit(c.sess["userid"], "user_password", r["userid"], c.ip)
    return 200, {"ok": True}


def h_user_delete(c):
    r = get_user(c.body.get("id"))
    try:
        pve("DELETE", "/access/users/" + uid_q(r["userid"]), None, c.sess["ticket"], c.sess["pve_csrf"])
    except ApiError as e:
        if e.status != 404 and "does not exist" not in e.msg:
            raise
    conn = db()
    conn.execute("DELETE FROM users WHERE id=?", (r["id"],))
    conn.commit()
    conn.close()
    kill_user_sessions(r["userid"])
    audit(c.sess["userid"], "user_delete", r["userid"], c.ip)
    return 200, {"ok": True}


def h_settings(c):
    return 200, {"native_create": native_create_enabled()}


def h_native_create(c):
    on = bool(c.body.get("enabled"))
    s = c.sess
    # applique tout de suite au rôle Proxmox (le rôle reste identique pour tous les techniciens)
    privs = ROLE_PRIVS + (ROLE_PRIVS_CREATE if on else "")
    pve("PUT", "/access/roles/" + ROLE_ID, {"privs": privs}, s["ticket"], s["pve_csrf"])
    conn = db()
    conn.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('native_create',?)", ("1" if on else "0",))
    conn.commit()
    conn.close()
    audit(s["userid"], "native_create_on" if on else "native_create_off", ROLE_ID, c.ip)
    return 200, {"ok": True}


def h_wl_list(c):
    return 200, {"enabled": wl_enabled(), "ips": wl_rows(), "your_ip": c.ip}


def h_wl_toggle(c):
    on = bool(c.body.get("enabled"))
    if on:
        cidrs = [r["cidr"] for r in wl_rows()]
        if not cidrs:
            raise ApiError(400, "Ajoutez au moins une IP avant d'activer la whitelist")
        if not ip_in(cidrs, c.ip):
            raise ApiError(400, "Votre IP actuelle (%s) n'est pas dans la liste : elle serait bloquée" % c.ip)
    wl_set_enabled(on)
    audit(c.sess["userid"], "whitelist_on" if on else "whitelist_off", ip=c.ip)
    return 200, {"ok": True}


def h_wl_add(c):
    try:
        net = ipaddress.ip_network(need(c.body, "ip"), strict=False)
    except ValueError:
        raise ApiError(400, "Adresse IP ou CIDR invalide (ex. 203.0.113.5 ou 10.0.0.0/24)")
    if net.prefixlen == 0:
        raise ApiError(400, "Un réseau 0.0.0.0/0 n'a pas de sens : laissez la liste vide")
    cidr = str(net)
    label = str(c.body.get("label", "")).strip()[:60]
    conn = db()
    try:
        conn.execute("INSERT INTO ip_whitelist(cidr,label,created_by,created_at) VALUES(?,?,?,?)",
                     (cidr, label, c.sess["userid"], int(time.time())))
        conn.commit()
    except sqlite3.IntegrityError:
        raise ApiError(409, "Déjà dans la liste")
    finally:
        conn.close()
    audit(c.sess["userid"], "ip_add", cidr, c.ip)
    return 200, {"ok": True}


def h_wl_delete(c):
    try:
        wid = int(c.body.get("id"))
    except (TypeError, ValueError):
        raise ApiError(400, "Identifiant invalide")
    conn = db()
    row = conn.execute("SELECT * FROM ip_whitelist WHERE id=?", (wid,)).fetchone()
    if not row:
        conn.close()
        raise ApiError(404, "Entrée introuvable")
    if wl_enabled():  # whitelist active : ne pas se couper l'accès
        rest = [r["cidr"] for r in conn.execute("SELECT cidr FROM ip_whitelist WHERE id<>?", (wid,))]
        if not rest or not ip_in(rest, c.ip):
            conn.close()
            raise ApiError(400, "Désactivez d'abord la whitelist : votre IP (%s) serait bloquée" % c.ip)
    conn.execute("DELETE FROM ip_whitelist WHERE id=?", (wid,))
    conn.commit()
    conn.close()
    audit(c.sess["userid"], "ip_del", row["cidr"], c.ip)
    return 200, {"ok": True}


def h_audit(c):
    conn = db()
    rows = [dict(r) for r in conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 200")]
    conn.close()
    return 200, {"audit": rows}


def h_vms(c):
    s = c.sess
    res = pve("GET", "/cluster/resources?type=vm", ticket=s["ticket"]) or []
    locks = locked_ids()
    out = []
    for r in res:
        if r.get("template"):
            continue
        out.append({k: r.get(k) for k in ("vmid", "name", "node", "type", "status", "cpu", "maxcpu",
                                          "mem", "maxmem", "maxdisk", "uptime")})
        out[-1]["locked"] = r.get("vmid") in locks
    out.sort(key=lambda x: x["vmid"] or 0)
    return 200, {"vms": out}


# ------------------------------------------------------ verrou VM / CT
# Verrouiller = pour chaque modérateur, ACL sur /vms/<id> avec le rôle PanameVerrou (sans VM.Allocate).
# Dans Proxmox, une ACL utilisateur sur un chemin plus précis REMPLACE celle héritée de « / » :
# le modérateur garde la gestion (démarrer, console, config) mais perd la suppression sur cette VM.
# La « protection » Proxmox est aussi activée (bloque la suppression, même par root, jusqu'au déverrouillage).
LOCK_ROLE = "PanameVerrou"


def ensure_lock_role(s):
    roles = pve("GET", "/access/roles", ticket=s["ticket"]) or []
    if any(r.get("roleid") == LOCK_ROLE for r in roles):
        pve("PUT", "/access/roles/" + LOCK_ROLE, {"privs": ROLE_PRIVS}, s["ticket"], s["pve_csrf"])
    else:
        pve("POST", "/access/roles", {"roleid": LOCK_ROLE, "privs": ROLE_PRIVS}, s["ticket"], s["pve_csrf"])


def locked_ids():
    conn = db()
    r = {x["vmid"] for x in conn.execute("SELECT vmid FROM locks")}
    conn.close()
    return r


def tech_userids():
    conn = db()
    r = [x["userid"] for x in conn.execute("SELECT userid FROM users")]
    conn.close()
    return r


def all_guests(s):
    return [g for g in (pve("GET", "/cluster/resources?type=vm", ticket=s["ticket"]) or [])
            if g.get("type") in ("qemu", "lxc") and isinstance(g.get("vmid"), int) and NODE_RE.match(str(g.get("node", "")))]


def apply_lock(s, g, on):
    vmid = g["vmid"]
    users = tech_userids()
    if users:
        data = {"path": "/vms/%d" % vmid, "roles": LOCK_ROLE, "users": ",".join(users), "propagate": 1}
        if not on:
            data["delete"] = 1
        pve("PUT", "/access/acl", data, s["ticket"], s["pve_csrf"])
    pve("PUT", "/nodes/%s/%s/%d/config" % (g["node"], g["type"], vmid), {"protection": 1 if on else 0},
        s["ticket"], s["pve_csrf"])
    conn = db()
    if on:
        conn.execute("INSERT OR REPLACE INTO locks(vmid,name,locked_by,locked_at) VALUES(?,?,?,?)",
                     (vmid, str(g.get("name", ""))[:80], s["userid"], int(time.time())))
    else:
        conn.execute("DELETE FROM locks WHERE vmid=?", (vmid,))
    conn.commit()
    conn.close()


def h_guests(c):
    guests = all_guests(c.sess)
    locks = locked_ids()
    present = {g["vmid"] for g in guests}
    stale = locks - present
    if stale:  # VM supprimée par root : on nettoie le verrou pour ne pas bloquer la réutilisation de l'ID
        users = tech_userids()
        conn = db()
        for vmid in stale:
            if users:
                try:
                    pve("PUT", "/access/acl", {"path": "/vms/%d" % vmid, "roles": LOCK_ROLE, "users": ",".join(users),
                                               "delete": 1}, c.sess["ticket"], c.sess["pve_csrf"])
                except ApiError as e:
                    log.warning("nettoyage verrou %d: %s", vmid, e.msg)
            conn.execute("DELETE FROM locks WHERE vmid=?", (vmid,))
        conn.commit()
        conn.close()
    out = [{"vmid": g["vmid"], "name": g.get("name", ""), "node": g["node"], "type": g["type"],
            "status": g.get("status", ""), "locked": g["vmid"] in locks} for g in guests if not g.get("template")]
    out.sort(key=lambda x: x["vmid"])
    return 200, {"guests": out}


def h_lock(c):
    try:
        vmid = int(c.body.get("vmid"))
    except (TypeError, ValueError):
        raise ApiError(400, "VMID invalide")
    on = bool(c.body.get("locked"))
    g = next((x for x in all_guests(c.sess) if x["vmid"] == vmid), None)
    if not g:
        raise ApiError(404, "VM / CT introuvable")
    ensure_lock_role(c.sess)
    apply_lock(c.sess, g, on)
    audit(c.sess["userid"], "lock" if on else "unlock", "%s/%d" % (g["type"], vmid), c.ip, str(g.get("name", "")))
    return 200, {"ok": True}


def h_lock_all(c):
    ensure_lock_role(c.sess)
    locks = locked_ids()
    n, errors = 0, []
    for g in all_guests(c.sess):
        if g.get("template") or g["vmid"] in locks:
            continue
        try:
            apply_lock(c.sess, g, True)
            n += 1
        except ApiError as e:
            errors.append("%d: %s" % (g["vmid"], e.msg))
    audit(c.sess["userid"], "lock_all", str(n), c.ip, "; ".join(errors)[:300])
    if errors:
        raise ApiError(500, "%d verrouillée(s), erreurs : %s" % (n, "; ".join(errors)[:300]))
    return 200, {"ok": True, "count": n}


def h_vm_action(c):
    b = c.body
    node, typ, action = str(b.get("node", "")), str(b.get("type", "")), str(b.get("action", ""))
    if not NODE_RE.match(node) or typ not in ("qemu", "lxc") or action not in ("start", "shutdown", "reboot", "stop"):
        raise ApiError(400, "Action invalide")
    try:
        vmid = int(b.get("vmid"))
    except (TypeError, ValueError):
        raise ApiError(400, "VMID invalide")
    pve("POST", "/nodes/%s/%s/%d/status/%s" % (node, typ, vmid, action), {}, c.sess["ticket"], c.sess["pve_csrf"])
    audit(c.sess["userid"], "vm_" + action, "%s/%d" % (typ, vmid), c.ip)
    return 200, {"ok": True}


def h_meta(c):
    nodes = pve("GET", "/nodes", token=True) or []
    names = sorted(n["node"] for n in nodes if n.get("status") == "online")
    node = (c.query.get("node") or [""])[0] or (names[0] if names else "")
    out = {"nodes": names, "node": node, "storages": [], "isos": [], "bridges": [], "limits": CFG["limits"],
           "ct_storages": [], "templates": []}
    if node:
        if not NODE_RE.match(node) or node not in names:
            raise ApiError(400, "Nœud invalide")
        sts = pve("GET", "/nodes/%s/storage" % node, token=True) or []
        for st in sts:
            cont = st.get("content", "")
            if not st.get("active"):
                continue
            if "images" in cont:
                out["storages"].append(st["storage"])
            if "rootdir" in cont:
                out["ct_storages"].append(st["storage"])
            if "vztmpl" in cont and IDENT_RE.match(st["storage"]):
                for it in pve("GET", "/nodes/%s/storage/%s/content?content=vztmpl" % (node, st["storage"]), token=True) or []:
                    if TPL_RE.match(it.get("volid", "")):
                        out["templates"].append(it["volid"])
            if "iso" in cont and IDENT_RE.match(st["storage"]):
                for it in pve("GET", "/nodes/%s/storage/%s/content?content=iso" % (node, st["storage"]), token=True) or []:
                    if ISO_RE.match(it.get("volid", "")):
                        out["isos"].append(it["volid"])
        nets = pve("GET", "/nodes/%s/network" % node, token=True) or []
        out["bridges"] = sorted(n["iface"] for n in nets if n.get("type") in ("bridge", "OVSBridge"))
    return 200, out


def h_vm_create(c):
    b, lim = c.body, CFG["limits"]
    node = str(b.get("node", ""))
    name = str(b.get("name", ""))
    storage, bridge = str(b.get("storage", "")), str(b.get("bridge", ""))
    iso = str(b.get("iso", "") or "")
    ostype = str(b.get("ostype", "l26"))
    try:
        cores, mem, disk = int(b.get("cores")), int(b.get("memory")), int(b.get("disk"))
    except (TypeError, ValueError):
        raise ApiError(400, "Valeurs numériques invalides")
    if not NODE_RE.match(node) or not VMNAME_RE.match(name):
        raise ApiError(400, "Nœud ou nom invalide (lettres, chiffres, tirets)")
    if not IDENT_RE.match(storage) or not IDENT_RE.match(bridge) or ostype not in ("l26", "win10", "other"):
        raise ApiError(400, "Paramètres invalides")
    if iso and not ISO_RE.match(iso):
        raise ApiError(400, "ISO invalide")
    if not (1 <= cores <= lim["cores"] and 512 <= mem <= lim["memory_mb"] and 1 <= disk <= lim["disk_gb"]):
        raise ApiError(400, "Ressources hors limites (max %d vCPU, %d Mo, %d Go)" % (lim["cores"], lim["memory_mb"], lim["disk_gb"]))
    for attempt in range(2):
        vmid = int(pve("GET", "/cluster/nextid", token=True))
        params = {"vmid": vmid, "name": name, "cores": cores, "memory": mem, "ostype": ostype,
                  "scsihw": "virtio-scsi-pci", "scsi0": "%s:%d" % (storage, disk),
                  "net0": "virtio,bridge=" + bridge, "agent": 1, "tags": "panamehost",
                  "boot": "order=scsi0;ide2" if iso else "order=scsi0"}
        if iso:
            params["ide2"] = iso + ",media=cdrom"
        try:
            pve("POST", "/nodes/%s/qemu" % node, params, token=True, timeout=60)
            break
        except ApiError as e:
            if attempt == 0 and "already exists" in e.msg:
                continue
            raise
    audit(c.sess["userid"], "vm_create", "qemu/%d" % vmid, c.ip, name)
    return 200, {"ok": True, "vmid": vmid}


def h_ct_create(c):
    b, lim = c.body, CFG["limits"]
    node, host = str(b.get("node", "")), str(b.get("hostname", ""))
    tpl, storage, bridge = str(b.get("template", "")), str(b.get("storage", "")), str(b.get("bridge", ""))
    try:
        cores, mem, disk = int(b.get("cores")), int(b.get("memory")), int(b.get("disk"))
    except (TypeError, ValueError):
        raise ApiError(400, "Valeurs numériques invalides")
    if not NODE_RE.match(node) or not VMNAME_RE.match(host):
        raise ApiError(400, "Nœud ou nom invalide (lettres, chiffres, tirets)")
    if not TPL_RE.match(tpl) or not IDENT_RE.match(storage) or not IDENT_RE.match(bridge):
        raise ApiError(400, "Paramètres invalides")
    if not (1 <= cores <= lim["cores"] and 128 <= mem <= lim["memory_mb"] and 1 <= disk <= lim["disk_gb"]):
        raise ApiError(400, "Ressources hors limites (max %d vCPU, %d Mo, %d Go)" % (lim["cores"], lim["memory_mb"], lim["disk_gb"]))
    password = b.get("password")
    check_password(password)
    ip_id = b.get("ip_id")
    with CT_LOCK:  # évite que deux modérateurs prennent la même IP du pool en même temps
        net0 = "name=eth0,bridge=%s,ip=dhcp" % bridge
        chosen = ""
        if ip_id not in (None, "", "dhcp"):
            try:
                ip_id = int(ip_id)
            except (TypeError, ValueError):
                raise ApiError(400, "IP invalide")
            conn = db()
            row = conn.execute("SELECT * FROM ip_pool WHERE id=?", (ip_id,)).fetchone()
            conn.close()
            if not row:
                raise ApiError(404, "IP absente du pool")
            if row["ip"] in scan_used(force=True):
                raise ApiError(409, "L'IP %s est déjà utilisée, choisissez-en une autre" % row["ip"])
            v6 = ipaddress.ip_address(row["ip"]).version == 6
            chosen = row["ip"]
            net0 = "name=eth0,bridge=%s,%s=%s/%d" % (bridge, "ip6" if v6 else "ip", row["ip"], row["prefix"])
            if row["gateway"]:
                net0 += ",%s=%s" % ("gw6" if v6 else "gw", row["gateway"])
        for attempt in range(2):
            vmid = int(pve("GET", "/cluster/nextid", token=True))
            params = {"vmid": vmid, "hostname": host, "ostemplate": tpl, "rootfs": "%s:%d" % (storage, disk),
                      "cores": cores, "memory": mem, "swap": 512, "password": password, "unprivileged": 1,
                      "net0": net0, "tags": "panamehost"}
            try:
                pve("POST", "/nodes/%s/lxc" % node, params, token=True, timeout=60)
                break
            except ApiError as e:
                if attempt == 0 and "already exists" in e.msg:
                    continue
                raise
        SCAN["at"] = 0  # le prochain affichage du pool re-scanne
    audit(c.sess["userid"], "ct_create", "lxc/%d" % vmid, c.ip, (host + " " + chosen).strip())
    return 200, {"ok": True, "vmid": vmid, "ip": chosen}


# ------------------------------------------------------------ pool d'IP
# On colle un bloc (CIDR, plage, IP seules) : il est découpé tout seul en IP, sans adresse réseau,
# broadcast ni passerelle. La passerelle est trouvée seule depuis le réseau des nœuds Proxmox.
# Le scan regarde : config des VM/CT, IP réelles (CT allumés, VM avec agent), IP de l'hôte, cache ARP.
SCAN_TTL = 60
SCAN = {"at": 0, "used": {}}
SCAN_LOCK = threading.Lock()
CT_LOCK = threading.Lock()
POOL_MAX_ADD = 4096


def _ip_ok(s):
    try:
        a = ipaddress.ip_address(str(s).split("/")[0].split("%")[0].strip())
    except ValueError:
        return None
    if a.is_loopback or a.is_link_local or a.is_unspecified or a.is_multicast:
        return None
    return str(a)


def _kv(s):
    out = {}
    for part in str(s).split(","):
        k, _, v = part.partition("=")
        out[k.strip()] = v.strip()
    return out


def ip_key(s):
    a = ipaddress.ip_address(s)
    return (a.version, int(a))


def node_networks():
    """Réseaux des nœuds : [(ip_interface, passerelle ou None)] — sert à trouver la passerelle seule."""
    out = []
    for n in pve("GET", "/nodes", token=True) or []:
        node = str(n.get("node", ""))
        if n.get("status") != "online" or not NODE_RE.match(node):
            continue
        for itf in pve("GET", "/nodes/%s/network" % node, token=True) or []:
            for cidr_k, gw_k in (("cidr", "gateway"), ("cidr6", "gateway6")):
                if itf.get(cidr_k):
                    try:
                        out.append((ipaddress.ip_interface(itf[cidr_k]), itf.get(gw_k) or None))
                    except ValueError:
                        pass
    return out


def scan_used(force=False):
    with SCAN_LOCK:
        if not force and time.time() - SCAN["at"] < SCAN_TTL:
            return SCAN["used"]
        used = {}

        def mark(ip, g, source):
            ip = _ip_ok(ip)
            if ip and ip not in used:
                used[ip] = {"vmid": g.get("vmid") if g else None, "name": (g or {}).get("name", ""),
                            "type": (g or {}).get("type", ""), "source": source}

        for net, _gw in node_networks():
            mark(str(net.ip), None, "hôte Proxmox")
        for g in pve("GET", "/cluster/resources?type=vm", token=True) or []:
            node, typ, vmid = str(g.get("node", "")), g.get("type"), g.get("vmid")
            if typ not in ("qemu", "lxc") or not isinstance(vmid, int) or not NODE_RE.match(node):
                continue
            base = "/nodes/%s/%s/%d" % (node, typ, vmid)
            try:
                cfg = pve("GET", base + "/config", token=True) or {}
            except ApiError:
                cfg = {}
            for k, v in cfg.items():
                if (typ == "lxc" and re.match(r"^net\d+$", k)) or (typ == "qemu" and re.match(r"^ipconfig\d+$", k)):
                    kv = _kv(v)
                    for key in ("ip", "ip6"):
                        if kv.get(key) and kv[key] not in ("dhcp", "manual", "auto"):
                            mark(kv[key], g, "config")
            if g.get("status") != "running":
                continue
            try:
                if typ == "lxc":
                    for itf in pve("GET", base + "/interfaces", token=True, timeout=8) or []:
                        if itf.get("name") != "lo":
                            for key in ("inet", "inet6"):
                                if itf.get(key):
                                    mark(itf[key], g, "en direct")
                elif str(cfg.get("agent", "0")).split(",")[0] in ("1", "enabled=1"):
                    res = pve("GET", base + "/agent/network-get-interfaces", token=True, timeout=8) or {}
                    for itf in res.get("result", []) or []:
                        if itf.get("name") != "lo":
                            for a in itf.get("ip-addresses", []) or []:
                                mark(a.get("ip-address", ""), g, "agent invité")
            except ApiError:
                pass
        try:
            with open("/proc/net/arp") as f:
                for line in f.read().splitlines()[1:]:
                    p = line.split()
                    if len(p) >= 4 and p[2] != "0x0" and p[3] != "00:00:00:00:00:00":
                        mark(p[0], None, "vue sur le réseau (ARP)")
        except OSError:
            pass
        SCAN["at"], SCAN["used"] = time.time(), used
        return used


def expand_entry(e):
    """Une ligne -> (liste d'IP, réseau du bloc ou None). Accepte CIDR, plage a-b, plage courte a-50, IP seule."""
    e = e.strip()
    if not e:
        return [], None
    try:
        if "/" in e:
            net = ipaddress.ip_network(e, strict=False)
            if net.num_addresses > POOL_MAX_ADD + 2:
                raise ApiError(400, "Bloc %s trop grand (max %d IP par ajout)" % (e, POOL_MAX_ADD))
            hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
            return [str(a) for a in hosts], net
        if "-" in e:
            a_s, _, b_s = e.partition("-")
            a = ipaddress.ip_address(a_s.strip())
            b_s = b_s.strip()
            if a.version == 4 and b_s.isdigit():
                b_s = ".".join(str(a).split(".")[:3] + [b_s])
            b = ipaddress.ip_address(b_s)
            if a.version != b.version or int(b) < int(a):
                raise ApiError(400, "Plage invalide : " + e)
            if int(b) - int(a) + 1 > POOL_MAX_ADD:
                raise ApiError(400, "Plage %s trop grande (max %d IP par ajout)" % (e, POOL_MAX_ADD))
            return [str(ipaddress.ip_address(i)) for i in range(int(a), int(b) + 1)], None
        return [str(ipaddress.ip_address(e))], None
    except ValueError:
        raise ApiError(400, "Entrée invalide : " + e)


def h_pool_add(c):
    text = str(c.body.get("entries", ""))
    if not text.strip() or len(text) > 20000:
        raise ApiError(400, "Collez un bloc d'IP (ex. 203.0.113.0/24)")
    label = str(c.body.get("label", "")).strip()[:60]
    force_gw = str(c.body.get("gateway", "")).strip()
    if force_gw and not _ip_ok(force_gw):
        raise ApiError(400, "Passerelle invalide")
    try:
        nets = node_networks()
    except ApiError:
        nets = []
    items = []  # (ip, prefix, gateway)
    for line in text.replace(";", "\n").replace(",", "\n").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        ips, block = expand_entry(line)
        for ip in ips:
            a = ipaddress.ip_address(ip)
            prefix, gw = (block.prefixlen if block else None), (force_gw or None)
            for itf, ngw in nets:  # IP dans un réseau du Proxmox -> masque et passerelle de ce réseau
                if itf.version == a.version and a in itf.network:
                    prefix = prefix or itf.network.prefixlen
                    gw = gw or ngw
                    break
            if not gw and block and block.num_addresses > 2:
                for itf, ngw in nets:  # passerelle du Proxmox située dans le bloc collé
                    if ngw and ipaddress.ip_address(ngw).version == a.version and ipaddress.ip_address(ngw) in block:
                        gw = ngw
                        break
            prefix = prefix or (32 if a.version == 4 else 128)
            items.append((ip, prefix, gw or ""))
    if len(items) > POOL_MAX_ADD:
        raise ApiError(400, "Trop d'IP d'un coup (max %d)" % POOL_MAX_ADD)
    gws = {i[2] for i in items if i[2]}
    conn = db()
    added = 0
    for ip, prefix, gw in items:
        if ip in gws:  # on n'ajoute jamais la passerelle elle-même
            continue
        cur = conn.execute("INSERT OR IGNORE INTO ip_pool(ip,prefix,gateway,label,created_by,created_at) VALUES(?,?,?,?,?,?)",
                           (ip, prefix, gw, label, c.sess["userid"], int(time.time())))
        added += cur.rowcount
    conn.commit()
    conn.close()
    SCAN["at"] = 0
    audit(c.sess["userid"], "pool_add", "%d IP" % added, c.ip, text[:200])
    return 200, {"ok": True, "added": added, "skipped": len(items) - added}


def h_pool_delete(c):
    ids = c.body.get("ids")
    if not isinstance(ids, list) or not ids or len(ids) > POOL_MAX_ADD:
        raise ApiError(400, "Sélection invalide")
    try:
        ids = [int(i) for i in ids]
    except (TypeError, ValueError):
        raise ApiError(400, "Sélection invalide")
    conn = db()
    n = 0
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        n += conn.execute("DELETE FROM ip_pool WHERE id IN (%s)" % ",".join("?" * len(chunk)), chunk).rowcount
    conn.commit()
    conn.close()
    audit(c.sess["userid"], "pool_delete", "%d IP" % n, c.ip)
    return 200, {"ok": True, "deleted": n}


def h_pool(c):
    force = (c.query.get("refresh") or [""])[0] == "1" and time.time() - SCAN["at"] > 10
    used = scan_used(force)
    conn = db()
    rows = [dict(r) for r in conn.execute("SELECT id,ip,prefix,gateway,label FROM ip_pool")]
    conn.close()
    in_pool = set()
    for r in rows:
        in_pool.add(r["ip"])
        r["used_by"] = used.get(r["ip"])
    rows.sort(key=lambda r: ip_key(r["ip"]))
    out = {"ips": rows, "scanned_at": int(SCAN["at"])}
    if c.sess["role"] == "admin":
        outside = [dict(ip=ip, **u) for ip, u in used.items() if ip not in in_pool and u["vmid"]]
        outside.sort(key=lambda r: ip_key(r["ip"]))
        out["outside"] = outside
    return 200, out


# ------------------------------------------------------- pare-feu XDP
# Le panneau parle à XDPGuard via le pont root panamehost-xdpbridge (socket Unix, liste fermée
# d'opérations validées). Contrat des commandes : CONTRAT-XDP.md.
XDP_SOCK = "/run/panamehost/xdp.sock"
XDP_CFG = ("mode", "pps", "syn", "udp", "icmp", "amp", "ban_sec", "drop_frag")


def xdp(op, **args):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(30)
    buf = b""
    try:
        s.connect(CFG.get("xdp_socket", XDP_SOCK))
        s.sendall((json.dumps({"op": op, "args": args}) + "\n").encode())
        while not buf.endswith(b"\n") and len(buf) < 8000000:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    except OSError:
        raise ApiError(502, "Pont XDP injoignable : le service panamehost-xdpbridge est-il démarré ?")
    finally:
        s.close()
    try:
        r = json.loads(buf.decode())
    except ValueError:
        raise ApiError(502, "Réponse invalide du pont XDP")
    if not r.get("ok"):
        raise ApiError(400, str(r.get("error", "Erreur XDP"))[:300])
    return r.get("data")


def h_xdp(c):
    out, errors = {}, {}
    for key, op, args in (("status", "status", {}), ("cfg", "cfg_show", {}), ("stats", "stats", {}),
                          ("ports", "port_list", {}), ("whitelist", "lpm_list", {"kind": "whitelist"}),
                          ("blacklist", "lpm_list", {"kind": "blacklist"}), ("bans", "bans", {})):
        try:
            out[key] = xdp(op, **args)
        except ApiError as e:
            out[key] = None
            errors[key] = e.msg
            if key == "status" and e.status == 502:  # pont absent : inutile d'insister
                break
    out["errors"] = errors
    return 200, out


def h_xdp_cfg(c):
    values = c.body.get("values")
    if not isinstance(values, dict) or not values:
        raise ApiError(400, "Aucune valeur")
    for name, value in values.items():
        if name not in XDP_CFG:
            raise ApiError(400, "Paramètre inconnu : %s" % name)
        xdp("cfg_set", name=name, value=value)
    audit(c.sess["userid"], "xdp_cfg", ",".join(sorted(values)), c.ip, json.dumps(values)[:300])
    return 200, {"ok": True}


def h_xdp_port(c):
    b = c.body
    xdp("port_set", port=b.get("port"), proto=b.get("proto"), action=b.get("action"), pps=b.get("pps"))
    audit(c.sess["userid"], "xdp_port_set", "%s/%s" % (b.get("port"), b.get("proto")), c.ip,
          "%s %s" % (b.get("action"), b.get("pps") or ""))
    return 200, {"ok": True}


def h_xdp_port_del(c):
    xdp("port_del", port=c.body.get("port"), proto=c.body.get("proto"))
    audit(c.sess["userid"], "xdp_port_del", "%s/%s" % (c.body.get("port"), c.body.get("proto")), c.ip)
    return 200, {"ok": True}


def h_xdp_lpm(c):
    op = c.body.get("op")
    if op not in ("add", "del"):
        raise ApiError(400, "Opération invalide")
    xdp("lpm_" + op, kind=c.body.get("kind"), cidr=c.body.get("cidr"))
    audit(c.sess["userid"], "xdp_%s_%s" % (c.body.get("kind"), op), str(c.body.get("cidr"))[:60], c.ip)
    return 200, {"ok": True}


def h_xdp_ban(c):
    op = c.body.get("op")
    if op == "ban":
        xdp("ban", ip=c.body.get("ip"), sec=c.body.get("sec", 3600))
    elif op == "unban":
        xdp("unban", ip=c.body.get("ip"))
    else:
        raise ApiError(400, "Opération invalide")
    audit(c.sess["userid"], "xdp_" + op, str(c.body.get("ip"))[:60], c.ip)
    return 200, {"ok": True}


# ------------------------------------------------- alertes Telegram DDoS
# Le token du bot vient, dans l'ordre : du panneau (base), de config.json (« telegram_token »,
# « telegram_chat_id »), ou de la variable d'environnement PANAMEHOST_TELEGRAM_TOKEN.
# Un fil de surveillance lit les compteurs XDPGuard toutes les 10 s : si le débit de paquets
# bloqués dépasse le seuil, il envoie une alerte, puis un message de fin quand l'attaque cesse.
TOKEN_RE = re.compile(r"^\d{5,12}:[A-Za-z0-9_-]{30,64}$")
DROP_KEYS = ("blacklist", "banned", "rate", "syn", "udp", "icmp", "amp", "tcpflags", "frag", "malformed", "port_block", "port_limit")
DROP_LABELS = {"blacklist": "blacklist", "banned": "sources bannies", "rate": "limite paquets/s", "syn": "SYN flood",
               "udp": "UDP flood", "icmp": "ICMP flood", "amp": "amplification UDP", "tcpflags": "drapeaux TCP invalides",
               "frag": "fragments IP", "malformed": "paquets malformés", "port_block": "port bloqué", "port_limit": "limite par port"}
MON_INTERVAL = 10
MON_END_AFTER = 60
MON = {"attack": False, "since": 0, "peak": 0, "last_high": 0, "prev": None, "prev_t": 0, "rate": 0, "error": ""}


def get_setting(key, default=""):
    conn = db()
    r = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    conn.close()
    return r["value"] if r else default


def set_setting(key, value):
    conn = db()
    if value is None:
        conn.execute("DELETE FROM settings WHERE key=?", (key,))
    else:
        conn.execute("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)", (key, str(value)))
    conn.commit()
    conn.close()


def tg_conf():
    token, src = get_setting("tg_token"), "panel"
    if not token:
        token, src = str(CFG.get("telegram_token") or os.environ.get("PANAMEHOST_TELEGRAM_TOKEN", "")).strip(), "config"
    chat = get_setting("tg_chat") or str(CFG.get("telegram_chat_id") or "").strip()
    if not TOKEN_RE.match(token):
        token, src = "", ""
    return token, chat, src


def tg_api(token, method, data=None, timeout=15):
    """Appel HTTPS à l'API Bot Telegram. Le token n'apparaît jamais dans les erreurs ni les logs."""
    req = urlreq.Request("https://api.telegram.org/bot%s/%s" % (token, method),
                         data=uparse.urlencode(data).encode() if data else None, method="POST" if data else "GET")
    try:
        with urlreq.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
            j = json.loads(r.read().decode())
    except urlerr.HTTPError as e:
        try:
            j = json.loads(e.read().decode())
        except ValueError:
            raise ApiError(502, "Telegram a refusé la requête (HTTP %d)" % e.code)
    except (urlerr.URLError, OSError, ValueError):
        raise ApiError(502, "Telegram injoignable depuis le serveur")
    if not j.get("ok"):
        raise ApiError(400, "Telegram : %s" % str(j.get("description", "erreur"))[:200])
    return j.get("result")


def tg_send(text):
    token, chat, _ = tg_conf()
    if not token or not chat:
        return False
    tg_api(token, "sendMessage", {"chat_id": chat, "text": text, "parse_mode": "HTML", "disable_web_page_preview": "true"})
    return True


def _fmt(n):
    return "{:,.0f}".format(n).replace(",", " ")


def _dur(s):
    s = int(s)
    return "%d h %02d min" % (s // 3600, s % 3600 // 60) if s >= 3600 else "%d min %02d s" % (s // 60, s % 60) if s >= 60 else "%d s" % s


def monitor_tick():
    if get_setting("tg_enabled", "0") != "1":
        MON["prev"] = None
        return
    token, chat, _ = tg_conf()
    if not token or not chat:
        return
    s = xdp("stats") or {}
    now = time.time()
    prev, pt = MON["prev"], MON["prev_t"]
    MON["prev"], MON["prev_t"] = s, now
    if not prev:
        return
    dt = max(now - pt, 1.0)
    deltas = {k: max(0, int(s.get(k) or 0) - int(prev.get(k) or 0)) / dt for k in DROP_KEYS}
    rate = sum(deltas.values())
    MON["rate"] = rate
    try:
        threshold = max(1, int(get_setting("tg_threshold", "5000") or 5000))
    except ValueError:
        threshold = 5000
    host = html_escape(socket.gethostname())
    if rate >= threshold:
        MON["last_high"] = now
        if not MON["attack"]:
            MON.update(attack=True, since=now, peak=rate)
            top = sorted(((v, k) for k, v in deltas.items() if v > 0), reverse=True)[:3]
            causes = "\n".join("• %s : %s p/s" % (DROP_LABELS[k], _fmt(v)) for v, k in top)
            try:
                mode = int((xdp("cfg_show") or {}).get("mode", 1))
            except (ApiError, ValueError, TypeError):
                mode = 1
            state = "XDPGuard bloque l'attaque." if mode == 1 else "⚠️ Mode Surveillance : rien n'est bloqué, passez en mode Actif dans le panneau."
            tg_send("🚨 <b>Attaque DDoS détectée</b> sur <b>%s</b>\n\nPaquets rejetés : <b>%s p/s</b>\n%s\n\n%s" % (host, _fmt(rate), causes, state))
            audit("surveillance", "ddos_debut", host, "", "%s p/s" % _fmt(rate))
        else:
            MON["peak"] = max(MON["peak"], rate)
    elif MON["attack"] and now - MON["last_high"] >= MON_END_AFTER:
        MON["attack"] = False
        tg_send("✅ <b>Attaque terminée</b> sur <b>%s</b>\n\nDurée : %s\nPic : %s p/s rejetés" % (host, _dur(MON["last_high"] - MON["since"]), _fmt(MON["peak"])))
        audit("surveillance", "ddos_fin", host, "", "pic %s p/s" % _fmt(MON["peak"]))


def html_escape(s):
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def monitor_loop():
    while True:
        time.sleep(MON_INTERVAL)
        try:
            monitor_tick()
            MON["error"] = ""
        except ApiError as e:
            MON["error"] = e.msg
        except Exception:
            log.exception("surveillance DDoS")


def h_tg(c):
    token, chat, src = tg_conf()
    return 200, {"enabled": get_setting("tg_enabled", "0") == "1", "configured": bool(token), "source": src,
                 "token_hint": (token[:4] + "…" + token[-4:]) if token else "", "chat_id": chat,
                 "threshold": int(get_setting("tg_threshold", "5000") or 5000),
                 "monitor": {"attack": MON["attack"], "since": int(MON["since"]), "rate": int(MON["rate"]),
                             "peak": int(MON["peak"]), "error": MON["error"]}}


def h_tg_save(c):
    b = c.body
    changed = []
    if b.get("remove_token"):
        set_setting("tg_token", None)
        changed.append("token supprimé")
    token = str(b.get("token") or "").strip()
    if token:
        if not TOKEN_RE.match(token):
            raise ApiError(400, "Format de token invalide (attendu : 123456789:ABC…)")
        me = tg_api(token, "getMe")  # vérifie le token avant de l'enregistrer
        set_setting("tg_token", token)
        changed.append("token (@%s)" % me.get("username", "?"))
    if "chat_id" in b:
        chat = str(b.get("chat_id") or "").strip()
        if chat and not re.match(r"^-?\d{1,20}$|^@[A-Za-z0-9_]{5,64}$", chat):
            raise ApiError(400, "Chat ID invalide")
        set_setting("tg_chat", chat or None)
        changed.append("chat")
    if "threshold" in b:
        try:
            thr = int(b.get("threshold"))
        except (TypeError, ValueError):
            raise ApiError(400, "Seuil invalide")
        if not 1 <= thr <= 1000000000:
            raise ApiError(400, "Seuil hors limites")
        set_setting("tg_threshold", thr)
        changed.append("seuil")
    if "enabled" in b:
        on = bool(b.get("enabled"))
        if on and not all(tg_conf()[:2]):
            raise ApiError(400, "Renseignez d'abord le token du bot et le chat ID")
        set_setting("tg_enabled", "1" if on else "0")
        MON["prev"] = None
        changed.append("alertes " + ("activées" if on else "désactivées"))
    audit(c.sess["userid"], "telegram", ", ".join(changed)[:200], c.ip)
    return 200, {"ok": True}


def h_tg_detect(c):
    token = str(c.body.get("token") or "").strip() or tg_conf()[0]
    if not TOKEN_RE.match(token):
        raise ApiError(400, "Renseignez d'abord un token valide")
    chats = {}
    for u in tg_api(token, "getUpdates", {"limit": 100, "timeout": 0}) or []:
        m = u.get("message") or u.get("channel_post") or u.get("my_chat_member") or {}
        ch = m.get("chat") or {}
        if "id" in ch:
            name = ch.get("title") or " ".join(x for x in (ch.get("first_name"), ch.get("last_name")) if x) or ch.get("username") or ""
            chats[ch["id"]] = {"id": str(ch["id"]), "name": name[:80], "type": ch.get("type", "")}
    return 200, {"chats": list(chats.values())}


def h_tg_test(c):
    if not tg_send("🛡️ <b>Panneau de sécurité PanameHost</b>\nTest des alertes DDoS depuis <b>%s</b> : ça fonctionne." % html_escape(socket.gethostname())):
        raise ApiError(400, "Renseignez d'abord le token du bot et le chat ID")
    audit(c.sess["userid"], "telegram_test", "", c.ip)
    return 200, {"ok": True}


# (méthode, chemin) -> (fonction, niveau d'accès)
ROUTES = {
    ("POST", "/api/login"): (h_login, None),
    ("POST", "/api/logout"): (h_logout, "any"),
    ("GET", "/api/me"): (h_me, None),
    ("GET", "/api/admin/users"): (h_users, "admin"),
    ("POST", "/api/admin/users/create"): (h_user_create, "admin"),
    ("POST", "/api/admin/users/enable"): (h_user_enable, "admin"),
    ("POST", "/api/admin/users/password"): (h_user_password, "admin"),
    ("POST", "/api/admin/users/delete"): (h_user_delete, "admin"),
    ("GET", "/api/admin/audit"): (h_audit, "admin"),
    ("GET", "/api/admin/telegram"): (h_tg, "admin"),
    ("POST", "/api/admin/telegram"): (h_tg_save, "admin"),
    ("POST", "/api/admin/telegram/detect"): (h_tg_detect, "admin"),
    ("POST", "/api/admin/telegram/test"): (h_tg_test, "admin"),
    ("GET", "/api/admin/xdp"): (h_xdp, "admin"),
    ("POST", "/api/admin/xdp/cfg"): (h_xdp_cfg, "admin"),
    ("POST", "/api/admin/xdp/port"): (h_xdp_port, "admin"),
    ("POST", "/api/admin/xdp/port_del"): (h_xdp_port_del, "admin"),
    ("POST", "/api/admin/xdp/lpm"): (h_xdp_lpm, "admin"),
    ("POST", "/api/admin/xdp/ban"): (h_xdp_ban, "admin"),
    ("GET", "/api/admin/guests"): (h_guests, "admin"),
    ("POST", "/api/admin/guests/lock"): (h_lock, "admin"),
    ("POST", "/api/admin/guests/lock_all"): (h_lock_all, "admin"),
    ("GET", "/api/admin/settings"): (h_settings, "admin"),
    ("POST", "/api/admin/settings/native_create"): (h_native_create, "admin"),
    ("GET", "/api/admin/whitelist"): (h_wl_list, "admin"),
    ("POST", "/api/admin/whitelist/toggle"): (h_wl_toggle, "admin"),
    ("POST", "/api/admin/whitelist/add"): (h_wl_add, "admin"),
    ("POST", "/api/admin/whitelist/delete"): (h_wl_delete, "admin"),
    ("GET", "/api/vms"): (h_vms, "tech"),
    ("POST", "/api/vms/action"): (h_vm_action, "tech"),
    ("GET", "/api/meta"): (h_meta, "tech"),
    ("POST", "/api/vms/create"): (h_vm_create, "tech"),
    ("POST", "/api/ct/create"): (h_ct_create, "tech"),
    ("GET", "/api/ippool"): (h_pool, "tech"),
    ("GET", "/api/admin/ippool"): (h_pool, "admin"),
    ("POST", "/api/admin/ippool/add"): (h_pool_add, "admin"),
    ("POST", "/api/admin/ippool/delete"): (h_pool_delete, "admin"),
}
# NB : aucune route de suppression de VM, aucune route de changement de rôle.

STATIC = {"/": ("app.html", "text/html; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8"),
          "/app.js": ("app.js", "application/javascript; charset=utf-8")}
STATIC_CACHE = {}


class Handler(BaseHTTPRequestHandler):
    server_version = "PanameHost"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, fmt, *a):
        log.info("%s %s", self.client_address[0], fmt % a)

    def send_all(self, status, payload, ctype, cookie=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' https://fonts.googleapis.com; "
                         "font-src 'self' https://fonts.gstatic.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if self.server.tls:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(payload)

    def sid(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "ph_sid":
                return v
        return None

    def cookie(self, value, maxage):
        flags = "; Secure" if self.server.tls else ""
        return "ph_sid=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d%s" % (value, maxage, flags)

    def handle_any(self, method):
        path, _, qs = self.path.partition("?")
        if method == "GET" and path in STATIC:
            name, ctype = STATIC[path]
            if name not in STATIC_CACHE:
                with open(os.path.join(BASE_DIR, "static", name), "rb") as f:
                    STATIC_CACHE[name] = f.read()
            return self.send_all(200, STATIC_CACHE[name], ctype)
        route = ROUTES.get((method, path))
        if not route:
            return self.send_all(404, b'{"error":"Introuvable"}', "application/json")
        fn, level = route
        try:
            ip = self.client_address[0]
            body = {}
            if method == "POST":
                origin = self.headers.get("Origin")
                if origin and uparse.urlparse(origin).netloc != self.headers.get("Host"):
                    raise ApiError(403, "Origine refusée")
                n = int(self.headers.get("Content-Length") or 0)
                if n > 65536:
                    raise ApiError(413, "Requête trop grande")
                if n:
                    try:
                        body = json.loads(self.rfile.read(n).decode())
                    except ValueError:
                        raise ApiError(400, "JSON invalide")
                    if not isinstance(body, dict):
                        raise ApiError(400, "JSON invalide")
            sid = self.sid()
            sess = get_session(sid)
            if sess and (sess["ip"] != ip or (sess["role"] == "admin" and not ip_allowed(ip))):
                with SLOCK:  # session liée à l'IP ; session root soumise à la whitelist courante
                    SESSIONS.pop(sid, None)
                sess = None
            if level:
                if not sess:
                    raise ApiError(401, "Session expirée")
                if level != "any" and sess["role"] != level:
                    raise ApiError(403, "Accès refusé")
                if method == "POST" and not hmac.compare_digest(self.headers.get("X-CSRF-Token", ""), sess["csrf"]):
                    raise ApiError(403, "Jeton CSRF invalide")
            res = fn(Ctx(ip, body, uparse.parse_qs(qs), sess, sid))
            cookie = None
            if len(res) == 3:
                cookie = self.cookie(res[2], ABS_TTL) if res[2] != "CLEAR" else self.cookie("", 0)
            self.send_all(res[0], json.dumps(res[1]).encode(), "application/json", cookie)
        except ApiError as e:
            if e.status == 401 and level:
                pass
            self.send_all(e.status, json.dumps({"error": e.msg}).encode(), "application/json")
        except Exception:
            log.exception("erreur interne")
            self.send_all(500, b'{"error":"Erreur interne"}', "application/json")

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    tls = False


def main():
    global CTX
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    try:
        with open(CONFIG_PATH) as f:
            CFG.update(json.load(f))
    except FileNotFoundError:
        log.warning("Config absente (%s), valeurs par défaut", CONFIG_PATH)
    CTX = make_pve_ctx()
    os.umask(0o077)
    init_db()
    threading.Thread(target=monitor_loop, name="ddos-monitor", daemon=True).start()
    srv =Server((CFG["listen"], int(CFG["port"])), Handler)
    if CFG.get("tls_cert") and os.path.exists(CFG["tls_cert"]):
        sc = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sc.minimum_version = ssl.TLSVersion.TLSv1_2
        sc.load_cert_chain(CFG["tls_cert"], CFG["tls_key"])
        srv.socket = sc.wrap_socket(srv.socket, server_side=True)
        srv.tls = True
    else:
        log.warning("TLS désactivé (développement uniquement)")
    log.info("Panneau de sécurité PanameHost sur %s:%s (%s)", CFG["listen"], CFG["port"], "https" if srv.tls else "http")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
