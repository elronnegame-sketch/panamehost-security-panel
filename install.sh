#!/usr/bin/env bash
# Installation du Panneau de sécurité PanameHost sur un hôte Proxmox VE.
#
# Commande rapide (en root sur le PVE) :
#   curl -fsSL https://raw.githubusercontent.com/elronnegame-sketch/panamehost-security-panel/main/install.sh | bash
#
# Options : --no-harden   ne pas durcir le shell/su/sudo/ssh
#           --port N      port d'écoute (défaut 8009)
set -euo pipefail

REPO="${PANAMEHOST_REPO:-elronnegame-sketch/panamehost-security-panel}"
BRANCH="${PANAMEHOST_BRANCH:-main}"
PORT=8009
HARDEN=1
while [ $# -gt 0 ]; do
  case "$1" in
    --no-harden) HARDEN=0 ;;
    --port) PORT="$2"; shift ;;
    *) echo "Option inconnue : $1" >&2; exit 1 ;;
  esac
  shift
done

[ "$(id -u)" -eq 0 ] || { echo "Lancez ce script en root." >&2; exit 1; }
command -v pveum >/dev/null || { echo "Proxmox VE introuvable (pveum manquant)." >&2; exit 1; }
command -v python3 >/dev/null || apt-get install -y python3
command -v openssl >/dev/null || apt-get install -y openssl

APP=/opt/panamehost; ETC=/etc/panamehost; VAR=/var/lib/panamehost
SVC_USER=panamehost-svc@pve; SVC_ROLE=PanameService; TOKEN_NAME=portal

# --- 1. Récupération des sources (checkout local ou téléchargement GitHub)
SRC="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"
if [ ! -f "$SRC/server.py" ]; then
  TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
  echo ">> Téléchargement de $REPO@$BRANCH"
  curl -fsSL "https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH" | tar -xz -C "$TMP" --strip-components=1
  SRC="$TMP"
fi

# --- 2. Utilisateur système dédié, sans shell
id panamehost >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin panamehost
install -d -m 755 -o root -g root "$APP" "$APP/static"
install -m 644 "$SRC/server.py" "$APP/server.py"
install -m 644 "$SRC"/static/* "$APP/static/"
install -m 755 -o root -g root "$SRC/xdpbridge.py" "$APP/xdpbridge.py"
install -m 755 -o root -g root "$SRC/reset-whitelist.sh" /usr/local/sbin/panamehost-reset-whitelist
install -m 755 -o root -g root "$SRC/update.sh" /usr/local/sbin/panamehost-update
install -d -m 750 -o root -g panamehost "$ETC" "$ETC/tls"
install -d -m 700 -o panamehost -g panamehost "$VAR"

# --- 3. Certificat TLS auto-signé + CA Proxmox
IP="$(hostname -I | awk '{print $1}')"; HN="$(hostname -f 2>/dev/null || hostname)"
if [ ! -f "$ETC/tls/cert.pem" ]; then
  openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=$HN" \
    -addext "subjectAltName=IP:$IP,DNS:$HN" -keyout "$ETC/tls/key.pem" -out "$ETC/tls/cert.pem" 2>/dev/null
fi
chown root:panamehost "$ETC/tls/"*.pem; chmod 640 "$ETC/tls/"*.pem
cp /etc/pve/pve-root-ca.pem "$ETC/pve-root-ca.pem"; chown root:panamehost "$ETC/pve-root-ca.pem"; chmod 640 "$ETC/pve-root-ca.pem"

# --- 4. Rôles Proxmox + compte de service (sert uniquement à CRÉER des VM)
MOD_PRIVS="VM.Audit VM.Console VM.PowerMgmt VM.Snapshot VM.Config.CPU VM.Config.Memory VM.Config.Disk VM.Config.Network VM.Config.Options VM.Config.CDROM Datastore.Audit Sys.Audit Pool.Audit VM.Allocate VM.Config.HWType Datastore.AllocateSpace Datastore.AllocateTemplate SDN.Use"
# (le portail peut retirer les 5 derniers droits via l'interrupteur « Création native »)
SVC_PRIVS="VM.Allocate VM.Audit VM.Config.CPU VM.Config.Memory VM.Config.Disk VM.Config.Network VM.Config.Options VM.Config.CDROM VM.Config.HWType Datastore.Allocate Datastore.AllocateSpace Datastore.Audit Sys.Audit SDN.Use"
pveum role add PanameModerateur --privs "$MOD_PRIVS" 2>/dev/null || pveum role modify PanameModerateur --privs "$MOD_PRIVS"
pveum role add "$SVC_ROLE" --privs "$SVC_PRIVS" 2>/dev/null || pveum role modify "$SVC_ROLE" --privs "$SVC_PRIVS"
# Pool d'IP : lecture des IP via l'agent invité (PVE 9 : VM.GuestAgent.Audit, PVE 8 : VM.Monitor)
pveum role modify "$SVC_ROLE" --privs "VM.GuestAgent.Audit" --append 1 >/dev/null 2>&1 \
  || pveum role modify "$SVC_ROLE" --privs "VM.Monitor" --append 1 >/dev/null 2>&1 || true
pveum user list --output-format json | grep -q "\"$SVC_USER\"" || pveum user add "$SVC_USER" --comment "Service PanameHost (pas de connexion)"
pveum acl modify / --users "$SVC_USER" --roles "$SVC_ROLE"
pveum user token remove "$SVC_USER" "$TOKEN_NAME" 2>/dev/null || true
TOKEN_JSON="$(pveum user token add "$SVC_USER" "$TOKEN_NAME" --privsep 0 --output-format json)"

# --- 5. Configuration
TOKEN_JSON="$TOKEN_JSON" PORT="$PORT" ETC="$ETC" VAR="$VAR" python3 - <<'PY'
import json, os
t = json.loads(os.environ["TOKEN_JSON"])
cfg = {"listen": "0.0.0.0", "port": int(os.environ["PORT"]),
       "pve_url": "https://127.0.0.1:8006", "pve_ca": os.environ["ETC"] + "/pve-root-ca.pem",
       "db_path": os.environ["VAR"] + "/panamehost.db",
       "tls_cert": os.environ["ETC"] + "/tls/cert.pem", "tls_key": os.environ["ETC"] + "/tls/key.pem",
       "svc_token_id": t["full-tokenid"], "svc_token_secret": t["value"],
       "limits": {"cores": 16, "memory_mb": 32768, "disk_gb": 500}}
p = os.environ["ETC"] + "/config.json"
with open(p, "w") as f: json.dump(cfg, f, indent=2)
PY
chown root:panamehost "$ETC/config.json"; chmod 640 "$ETC/config.json"

# --- 6. Service systemd durci
cat > /etc/systemd/system/panamehost.service <<EOF
[Unit]
Description=Panneau de securite PanameHost
After=network-online.target pveproxy.service
Wants=network-online.target

[Service]
User=panamehost
Group=panamehost
ExecStart=/usr/bin/python3 -I $APP/server.py
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ReadWritePaths=$VAR
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
LockPersonality=true
CapabilityBoundingSet=
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
EOF
# Pont root vers XDPGuard (socket Unix réservé au groupe panamehost, opérations validées)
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
systemctl enable --now panamehost-xdpbridge
systemctl restart panamehost-xdpbridge
systemctl enable --now panamehost
systemctl restart panamehost

# --- 7. Durcissement du système (shell, su, sudo, ssh)
if [ "$HARDEN" -eq 1 ]; then
  echo ">> Durcissement du système"
  # a) comptes Linux non-root avec shell de connexion -> nologin (liste sauvegardée)
  : > "$ETC/shells-backup.txt"
  while IFS=: read -r u _ uid _ _ _ sh; do
    if [ "$uid" -ge 1000 ] && [ "$u" != "nobody" ]; then
      case "$sh" in */nologin|*/false) ;; *)
        echo "$u:$sh" >> "$ETC/shells-backup.txt"
        usermod -s /usr/sbin/nologin "$u"; passwd -l "$u" >/dev/null
        echo "   shell retiré : $u";;
      esac
    fi
  done < /etc/passwd
  # b) su / sudo réservés à un groupe vide : seul root peut les utiliser
  getent group suroot >/dev/null || groupadd suroot
  for bin in su sudo; do
    p="$(command -v $bin || true)"
    if [ -n "$p" ]; then
      p="$(readlink -f "$p")"; mode=$([ "$bin" = su ] && echo 4750 || echo 4750)
      dpkg-statoverride --remove "$p" >/dev/null 2>&1 || true
      dpkg-statoverride --update --add root suroot "$mode" "$p"
      echo "   $bin restreint (root uniquement)"
    fi
  done
  if [ -f /etc/pam.d/su ] && ! grep -q 'group=suroot' /etc/pam.d/su; then
    sed -i '0,/^auth.*pam_rootok.so/s//&\nauth required pam_wheel.so use_uid group=suroot/' /etc/pam.d/su
  fi
  # c) SSH : root uniquement, pas de rebond ni d'environnement utilisateur
  if [ -d /etc/ssh/sshd_config.d ]; then
    F=/etc/ssh/sshd_config.d/99-panamehost.conf
    cat > "$F" <<'EOF'
AllowUsers root
MaxAuthTries 3
LoginGraceTime 30
PermitEmptyPasswords no
PermitUserEnvironment no
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
EOF
    if sshd -t 2>/dev/null; then systemctl reload ssh 2>/dev/null || systemctl reload sshd; else rm -f "$F"; echo "   sshd -t a échoué, durcissement SSH annulé"; fi
  fi
fi

# --- 8. Pare-feu PVE si actif : ouvrir le port du portail
command -v pve-firewall >/dev/null && pve-firewall status 2>/dev/null | grep -q enabled && \
  echo "!! Pare-feu PVE actif : autorisez le port TCP $PORT dans Datacenter > Firewall."

echo
echo "Installation terminée."
echo "Panneau de sécurité PanameHost : https://$IP:$PORT"
echo "Connexion administrateur : compte root Proxmox (root@pam)."
