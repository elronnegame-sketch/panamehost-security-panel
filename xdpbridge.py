#!/usr/bin/env python3
"""Pont root PanameHost <-> XDPGuard.

Le panneau tourne sous un utilisateur sans privilèges (et sudo est réservé à root) : il ne peut
pas piloter XDPGuard lui-même. Ce petit service root écoute sur un socket Unix accessible
uniquement au groupe « panamehost », accepte une liste FERMÉE d'opérations, valide chaque
argument, puis lance la commande `xdpguard` correspondante (liste d'arguments, jamais de shell).

Protocole : une ligne JSON {"op": "...", "args": {...}} -> une ligne JSON {"ok": bool, "data"|"error"}.
Contrat des commandes xdpguard : voir CONTRAT-XDP.md.
"""
import grp
import ipaddress
import json
import os
import pwd
import shutil
import socket
import socketserver
import struct
import subprocess
import sys

SOCK_DIR = "/run/panamehost"
SOCK = SOCK_DIR + "/xdp.sock"
GROUP = "panamehost"
CFG_NAMES = {"mode": (0, 2), "pps": (0, 100000000), "syn": (0, 100000000), "udp": (0, 100000000),
             "icmp": (0, 100000000), "amp": (0, 100000000), "ban_sec": (0, 31536000), "drop_frag": (0, 1)}


class Bad(Exception):
    pass


def xdpguard_bin():
    for p in (os.environ.get("XDPGUARD_BIN"), "/usr/local/sbin/xdpguard", "/usr/sbin/xdpguard", shutil.which("xdpguard")):
        if p and os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    raise Bad("XDPGuard n'est pas installé sur ce serveur")


def run(*args, want_json=False):
    try:
        r = subprocess.run([xdpguard_bin()] + [str(a) for a in args], capture_output=True, text=True, timeout=20)
    except subprocess.TimeoutExpired:
        raise Bad("XDPGuard ne répond pas (délai dépassé)")
    if r.returncode != 0:
        msg = (r.stderr or r.stdout).strip().splitlines()
        raise Bad(msg[-1][:300] if msg else "xdpguard a échoué (code %d)" % r.returncode)
    if want_json:
        try:
            return json.loads(r.stdout or "null")
        except ValueError:
            raise Bad("Réponse JSON invalide de xdpguard (commande « %s » pas encore prise en charge ?)" % args[0])
    return True


def _int(v, lo, hi, name):
    try:
        v = int(v)
    except (TypeError, ValueError):
        raise Bad("%s invalide" % name)
    if not lo <= v <= hi:
        raise Bad("%s hors limites (%d-%d)" % (name, lo, hi))
    return v


def _choice(v, allowed, name):
    if v not in allowed:
        raise Bad("%s invalide" % name)
    return v


def _cidr(v):
    try:
        return str(ipaddress.ip_network(str(v).strip(), strict=False))
    except ValueError:
        raise Bad("Adresse ou réseau invalide")


def _ip(v):
    try:
        return str(ipaddress.ip_address(str(v).strip().split("/")[0]))
    except ValueError:
        raise Bad("Adresse IP invalide")


def handle(op, a):
    if op == "status":
        return run("status", "--json", want_json=True)
    if op == "cfg_show":
        return run("cfg-show", "--json", want_json=True)
    if op == "cfg_set":
        name = _choice(a.get("name"), CFG_NAMES, "Paramètre")
        lo, hi = CFG_NAMES[name]
        return run("cfg-set", name, _int(a.get("value"), lo, hi, name))
    if op == "stats":
        return run("stats", "--json", want_json=True)
    if op == "port_list":
        return run("port-list", "--json", want_json=True)
    if op == "port_set":
        port = _int(a.get("port"), 1, 65535, "Port")
        proto = _choice(a.get("proto"), ("tcp", "udp", "all"), "Protocole")
        action = _choice(a.get("action"), ("allow", "block", "limit"), "Action")
        args = ["port-set", port, proto, action]
        if action == "limit":
            args.append(_int(a.get("pps"), 1, 100000000, "Limite paquets/s"))
        return run(*args)
    if op == "port_del":
        return run("port-del", _int(a.get("port"), 1, 65535, "Port"), _choice(a.get("proto"), ("tcp", "udp", "all"), "Protocole"))
    if op == "lpm_list":
        return run("lpm-list", _choice(a.get("kind"), ("whitelist", "blacklist"), "Liste"), "--json", want_json=True)
    if op in ("lpm_add", "lpm_del"):
        return run("lpm-add" if op == "lpm_add" else "lpm-del", _choice(a.get("kind"), ("whitelist", "blacklist"), "Liste"), _cidr(a.get("cidr")))
    if op == "bans":
        return run("bans", "--json", want_json=True)
    if op == "ban":
        return run("ban", _ip(a.get("ip")), _int(a.get("sec", 3600), 1, 31536000, "Durée"))
    if op == "unban":
        return run("unban", _ip(a.get("ip")))
    raise Bad("Opération inconnue")


class Handler(socketserver.StreamRequestHandler):
    timeout = 30

    def handle(self):
        # défense en profondeur : seuls root et l'utilisateur du panneau peuvent parler au pont
        try:
            creds = self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _pid, uid, _gid = struct.unpack("3i", creds)
            if uid not in (0, pwd.getpwnam(GROUP).pw_uid):
                return
        except (OSError, KeyError):
            return
        line = self.rfile.readline(8192)
        try:
            req = json.loads(line.decode() or "{}")
            if not isinstance(req, dict) or not isinstance(req.get("args", {}), dict):
                raise Bad("Requête invalide")
            out = {"ok": True, "data": handle(str(req.get("op", "")), req.get("args", {}))}
        except Bad as e:
            out = {"ok": False, "error": str(e)}
        except ValueError:
            out = {"ok": False, "error": "Requête invalide"}
        except Exception as e:  # ne jamais tuer le pont
            out = {"ok": False, "error": "Erreur interne du pont XDP"}
            print("erreur: %r" % e, file=sys.stderr)
        self.wfile.write((json.dumps(out) + "\n").encode())


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main():
    os.makedirs(SOCK_DIR, mode=0o750, exist_ok=True)
    gid = grp.getgrnam(GROUP).gr_gid
    os.chown(SOCK_DIR, 0, gid)
    os.chmod(SOCK_DIR, 0o750)
    if os.path.exists(SOCK):
        os.unlink(SOCK)
    old = os.umask(0o117)
    srv = Server(SOCK, Handler)
    os.umask(old)
    os.chown(SOCK, 0, gid)
    os.chmod(SOCK, 0o660)
    print("pont XDP prêt sur %s" % SOCK, flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
