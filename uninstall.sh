#!/usr/bin/env bash
# Désinstalle le portail. --purge supprime aussi le compte de service, les rôles
# et la base. Les techniciens créés dans Proxmox ne sont PAS supprimés.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Lancez en root." >&2; exit 1; }
systemctl disable --now panamehost panamehost-xdpbridge 2>/dev/null || true
rm -f /etc/systemd/system/panamehost.service /etc/systemd/system/panamehost-xdpbridge.service \
      /usr/local/sbin/panamehost-update /usr/local/sbin/panamehost-reset-whitelist
systemctl daemon-reload
rm -rf /opt/panamehost
if [ "${1:-}" = "--purge" ]; then
  pveum user token remove panamehost-svc@pve portal 2>/dev/null || true
  pveum user delete panamehost-svc@pve 2>/dev/null || true
  pveum role delete PanameService 2>/dev/null || true
  rm -rf /etc/panamehost /var/lib/panamehost
  userdel panamehost 2>/dev/null || true
fi
echo "Désinstallé."
