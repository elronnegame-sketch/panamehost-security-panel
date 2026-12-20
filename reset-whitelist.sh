#!/usr/bin/env bash
# Secours (console/SSH en root) : désactive la whitelist d'IP si vous vous êtes bloqué.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Lancez en root." >&2; exit 1; }
python3 - <<'PY'
import sqlite3
c = sqlite3.connect("/var/lib/panamehost/panamehost.db")
c.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('wl_enabled','0')")
c.commit()
PY
echo "Whitelist désactivée."
