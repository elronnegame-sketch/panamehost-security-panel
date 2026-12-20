# Contrat XDPGuard ↔ Panneau de sécurité PanameHost

Le panneau pilote XDPGuard **uniquement** via la commande `xdpguard`, lancée en root par le pont
`panamehost-xdpbridge` (socket `/run/panamehost/xdp.sock`). XDPGuard doit fournir les commandes
ci-dessous.

## Règles générales

- Binaire : `/usr/local/sbin/xdpguard` (ou dans le `PATH`).
- Code de sortie `0` = succès. Sinon code ≠ 0 et **un message d'erreur lisible sur la dernière ligne de stderr** (il est affiché tel quel dans le panneau).
- Avec `--json`, **seul** le JSON est écrit sur stdout (rien d'autre, pas de couleurs).
- Toute modification (`cfg-set`, `port-set`, `port-del`, `lpm-add`, `lpm-del`) est **appliquée tout de suite** dans les maps BPF **et persistée** dans `/etc/xdpguard/`, pour survivre à un `xdpguard start` ou à un redémarrage.
- Si XDPGuard n'est pas chargé : les commandes de lecture renvoient quand même du JSON valide quand c'est possible (`status` avec `"loaded": false`), et les écritures mettent au moins à jour la config persistée.

## Commandes de lecture (toutes avec `--json`)

| Commande | Sortie JSON attendue |
|---|---|
| `xdpguard status --json` | `{"loaded": true, "iface": "eno1", "attach": "native", "mode": 1}` |
| `xdpguard cfg-show --json` | `{"mode": 1, "pps": 20000, "syn": 200, "udp": 5000, "icmp": 50, "amp": 100, "ban_sec": 600, "drop_frag": 0}` |
| `xdpguard stats --json` | `{"pass": 0, "whitelist": 0, "blacklist": 0, "banned": 0, "rate": 0, "syn": 0, "udp": 0, "icmp": 0, "amp": 0, "tcpflags": 0, "frag": 0, "malformed": 0, "port_block": 0, "port_limit": 0}` (totaux en paquets) |
| `xdpguard port-list --json` | `[{"port": 25565, "proto": "tcp", "action": "limit", "pps": 500}, {"port": 22, "proto": "tcp", "action": "block", "pps": 0}]` |
| `xdpguard lpm-list <whitelist\|blacklist> --json` | `["203.0.113.0/24", "2001:db8::/32"]` |
| `xdpguard bans --json` | `[{"ip": "198.51.100.7", "expires_in": 412}]` (secondes restantes, bans expirés exclus) |

`mode` : `0` = désactivé, `1` = actif (bloque), `2` = surveillance (compte sans bloquer).

## Commandes d'écriture

| Commande | Effet |
|---|---|
| `xdpguard cfg-set <nom> <entier>` | `nom` ∈ `mode pps syn udp icmp amp ban_sec drop_frag` |
| `xdpguard port-set <port> <tcp\|udp\|all> <allow\|block\|limit> [pps]` | crée ou remplace la règle (idempotent). `pps` obligatoire pour `limit`. `all` = TCP + UDP. |
| `xdpguard port-del <port> <tcp\|udp\|all>` | supprime la règle (pas d'erreur si absente) |
| `xdpguard lpm-add <whitelist\|blacklist> <cidr>` / `lpm-del …` | ajoute / retire un réseau |
| `xdpguard ban <ip> [secondes]` / `xdpguard unban <ip>` | ban manuel / levée de ban |

## Sens des règles par port (port de **destination**)

| Action | Effet dans le programme XDP |
|---|---|
| `block` | tout paquet vers ce port/protocole est jeté (compteur `port_block`). |
| `limit` | limite de paquets/s **par IP source** vers ce port ; au-delà : jeté (compteur `port_limit`) et ban auto si `ban_sec` > 0. |
| `allow` | le port est exempté des limites par source (`pps`, `syn`, `udp`) ; whitelist, blacklist et bans s'appliquent toujours. |

Suggestion d'implémentation : map `BPF_MAP_TYPE_HASH` `ports`, clé `{__u16 port (ordre hôte); __u8 proto (6/17); __u8 pad}`, valeur `{__u8 action; __u8 pad[3]; __u32 pps}` ; compteur par (source, port) dans une LRU dédiée pour `limit`. Persistance : `/etc/xdpguard/ports.conf`, une règle par ligne : `25565 tcp limit 500`.
