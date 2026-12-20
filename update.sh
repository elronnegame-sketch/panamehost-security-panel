#!/usr/bin/env bash
# Mise à jour du Panneau de sécurité PanameHost (code uniquement).
# Ne touche ni à la base, ni à la configuration, ni aux utilisateurs, ni à la whitelist.
#   curl -fsSL https://raw.githubusercontent.com/elronnegame-sketch/panamehost-security-panel/main/update.sh | bash
set -euo pipefail

REPO="${PANAMEHOST_REPO:-elronnegame-sketch/panamehost-security-panel}"
BRANCH="${PANAMEHOST_BRANCH:-main}"
APP=/opt/panamehost

[ "$(id -u)" -eq 0 ] || { echo "Lancez ce script en root." >&2; exit 1; }
[ -d "$APP" ] || { echo "Portail non installé : lancez d'abord install.sh." >&2; exit 1; }

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
echo ">> Téléchargement de $REPO@$BRANCH"
curl -fsSL "https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH" | tar -xz -C "$TMP" --strip-components=1
[ -f "$TMP/server.py" ] && [ -d "$TMP/static" ] || { echo "Archive invalide, mise à jour annulée." >&2; exit 1; }
python3 -I -c "import ast,sys;ast.parse(open('$TMP/server.py',encoding='utf-8').read())" || { echo "server.py invalide, mise à jour annulée." >&2; exit 1; }

install -m 644 "$TMP/server.py" "$APP/server.py"
install -m 644 "$TMP"/static/* "$APP/static/"
install -m 755 -o root -g root "$TMP/update.sh" /usr/local/sbin/panamehost-update
install -m 755 -o root -g root "$TMP/reset-whitelist.sh" /usr/local/sbin/panamehost-reset-whitelist

systemctl restart panamehost
sleep 1
if systemctl is-active --quiet panamehost; then
  echo "Mise à jour terminée, portail redémarré."
else
  echo "Le service n'a pas redémarré : journalctl -u panamehost -n 30" >&2; exit 1
fi
