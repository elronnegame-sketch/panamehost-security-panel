#!/usr/bin/env bash
# Mise à jour du Panneau de sécurité PanameHost (code uniquement).
# Ne touche ni à la base, ni à la configuration, ni aux utilisateurs, ni à la whitelist.
#   curl -fsSL https://raw.githubusercontent.com/elronnegame-sketch/panamehost-security-panel/main/update.sh | bash
set -euo pipefail

REPO="${PANAMEHOST_REPO:-elronnegame-sketch/panamehost-security-panel}"
BRANCH="${PANAMEHOST_BRANCH:-main}"
APP=/opt/panamehost

[ "$(id -u)" -eq 0 ] || { echo "Lancez ce script en root." >&2; exit 1; }
if [ ! -f "$APP/server.py" ] || [ ! -f /etc/panamehost/config.json ]; then
  echo ">> Panneau pas encore installé sur ce serveur : installation complète automatique."
  curl -fsSL "https://raw.githubusercontent.com/$REPO/$BRANCH/install.sh" -o /tmp/panamehost-install.sh
  exec bash /tmp/panamehost-install.sh "$@"
fi

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
echo ">> Téléchargement de $REPO@$BRANCH"
curl -fsSL "https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH" | tar -xz -C "$TMP" --strip-components=1
[ -f "$TMP/server.py" ] && [ -d "$TMP/static" ] || { echo "Archive invalide, mise à jour annulée." >&2; exit 1; }
python3 -I -c "import ast,sys;ast.parse(open('$TMP/server.py',encoding='utf-8').read())" || { echo "server.py invalide, mise à jour annulée." >&2; exit 1; }

install -m 644 "$TMP/server.py" "$APP/server.py"
install -m 644 "$TMP"/static/* "$APP/static/"
install -m 755 -o root -g root "$TMP/update.sh" /usr/local/sbin/panamehost-update
install -m 755 -o root -g root "$TMP/xdpbridge.py" "$APP/xdpbridge.py"

# Pont root vers XDPGuard (créé s'il n'existe pas encore)
if [ ! -f /etc/systemd/system/panamehost-xdpbridge.service ]; then
  cat > /etc/systemd/system/panamehost-xdpbridge.service <<EOF
[Unit]
Description=Pont PanameHost vers XDPGuard
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 -I $APP/xdpbridge.py
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable panamehost-xdpbridge
fi
systemctl restart panamehost-xdpbridge
install -m 755 -o root -g root "$TMP/reset-whitelist.sh" /usr/local/sbin/panamehost-reset-whitelist

# Pool d'IP : lecture des IP via l'agent invité des VM (PVE 9 : VM.GuestAgent.Audit, PVE 8 : VM.Monitor)
pveum role modify PanameService --privs "VM.GuestAgent.Audit" --append 1 >/dev/null 2>&1 \
  || pveum role modify PanameService --privs "VM.Monitor" --append 1 >/dev/null 2>&1 || true

# Ré-applique le rôle des modérateurs (création native activée sauf si désactivée dans le panel)
BASE="VM.Audit VM.Console VM.PowerMgmt VM.Snapshot VM.Config.CPU VM.Config.Memory VM.Config.Disk VM.Config.Network VM.Config.Options VM.Config.CDROM Datastore.Audit Sys.Audit Pool.Audit"
CREATE="VM.Allocate VM.Config.HWType Datastore.AllocateSpace Datastore.AllocateTemplate SDN.Use"
NATIVE="$(python3 -I -c "
import sqlite3
try:
    r = sqlite3.connect('/var/lib/panamehost/panamehost.db').execute(\"SELECT value FROM settings WHERE key='native_create'\").fetchone()
    print('0' if r and r[0] == '0' else '1')
except Exception:
    print('1')
")"
if [ "$NATIVE" = "1" ]; then PRIVS="$BASE $CREATE"; else PRIVS="$BASE"; fi
pveum role modify PanameModerateur --privs "$PRIVS" && echo ">> Rôle des modérateurs mis à jour (création native : $([ "$NATIVE" = 1 ] && echo activée || echo désactivée))"

systemctl restart panamehost
sleep 1
if systemctl is-active --quiet panamehost; then
  echo "Mise à jour terminée, portail redémarré."
else
  echo "Le service n'a pas redémarré : journalctl -u panamehost -n 30" >&2; exit 1
fi
