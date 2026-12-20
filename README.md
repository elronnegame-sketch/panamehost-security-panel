# Panneau de sécurité PanameHost

Portail web sécurisé (HTTPS, port **8009**) à installer directement sur l'hôte **Proxmox VE** pour créer des techniciens avec un rôle « Modérateur » : ils gèrent et installent les VPS des clients, mais ne peuvent ni supprimer de VM, ni accéder au PVE en root, ni ouvrir de shell.

## Installation automatique (1 commande)

Connecté en **root** sur le PVE (SSH ou console) :

```bash
curl -fsSL https://raw.githubusercontent.com/elronnegame-sketch/panamehost-security-panel/main/install.sh | bash
```

Le script fait tout seul : utilisateur système dédié, certificat HTTPS, rôles et compte de service Proxmox, service systemd, durcissement du système. À la fin il affiche l'adresse :

```
https://IP_DU_PVE:8009
```

Connexion administrateur : onglet **Administrateur**, mot de passe root Proxmox (`root@pam`).

Options :

```bash
# sans durcissement du système (shell / su / sudo / ssh)
curl -fsSL https://raw.githubusercontent.com/elronnegame-sketch/panamehost-security-panel/main/install.sh | bash -s -- --no-harden

# autre port
curl -fsSL https://raw.githubusercontent.com/elronnegame-sketch/panamehost-security-panel/main/install.sh | bash -s -- --port 9000
```

## Mise à jour (1 commande)

```bash
curl -fsSL https://raw.githubusercontent.com/elronnegame-sketch/panamehost-security-panel/main/update.sh | bash
```

Une fois installé, la commande courte `panamehost-update` fait la même chose. Elle ne touche ni aux utilisateurs, ni à la base, ni à la whitelist, ni à la configuration : elle remplace seulement le code et redémarre le service.

## Commandes utiles (en root sur le PVE)

| Action | Commande |
|---|---|
| Statut du portail | `systemctl status panamehost` |
| Logs en direct | `journalctl -u panamehost -f` |
| Redémarrer | `systemctl restart panamehost` |
| Mise à jour | `panamehost-update` (données et réglages conservés) |
| Whitelist IP bloquée | `panamehost-reset-whitelist` |
| Désinstaller | `bash <(curl -fsSL https://raw.githubusercontent.com/elronnegame-sketch/panamehost-security-panel/main/uninstall.sh)` |
| Désinstaller + tout purger | même commande avec `--purge` à la fin |

Si le pare-feu Proxmox est actif, autorisez le port TCP 8009 (Datacenter > Firewall).

## Fonctionnalités

**Administrateur (root)**
- Connexion avec les identifiants root Proxmox, vérifiés par l'API Proxmox, jamais stockés.
- Création de techniciens avec mot de passe de votre choix (ou généré), activation / désactivation, changement de mot de passe, suppression.
- Whitelist d'IP pour le compte root : interrupteur activer/désactiver, ajout d'IP possible même désactivée, refuse de s'activer si votre IP n'y figure pas.
- **Verrou des VM / CT** (onglet *VM / CT*) : verrouiller / déverrouiller chaque VM ou CT, ou tout verrouiller d'un clic. Verrouillée, une VM ne peut plus être supprimée par les modérateurs (ils gardent démarrer, arrêter, console, config) et la protection Proxmox est activée. Les nouveaux modérateurs héritent automatiquement des verrous existants.
- **Pool d'IP** (onglet *Pool d'IP*) : collez le bloc entier (`203.0.113.0/24`, `198.51.100.10-50`, ou des IP une par ligne), il se découpe tout seul. Adresse réseau, broadcast et passerelle sont retirées ; masque et passerelle sont détectés depuis le réseau du Proxmox. Le portail scanne qui utilise quoi : config des VM/CT, IP réelles des CT allumés et des VM avec agent invité, IP de l'hôte, cache ARP. Filtres Toutes / Libres / Utilisées, et liste des IP utilisées hors pool. Les modérateurs voient le pool et choisissent une IP libre à la création d'un CT.
- **Pare-feu XDP** (onglet *Pare-feu XDP*) : pilote [XDPGuard](https://github.com/elronnegame-sketch/xdpguard) installé sur le même serveur. Mode (désactivé / surveillance / actif), **règles par port** (bloquer, limiter par IP source, exempter), limites par IP source (paquets/s, SYN, UDP, ICMP, réflexion UDP, ban auto, fragments), whitelist / blacklist, bans actifs et compteurs. Le panneau passe par le service root `panamehost-xdpbridge` (socket Unix réservé au groupe `panamehost`, opérations validées) ; contrat d'interface : [CONTRAT-XDP.md](CONTRAT-XDP.md). Installez XDPGuard **avant** ou **après** le panneau : l'onglet s'active dès que `xdpguard` est présent.
- **Alertes Telegram** (onglet *Alertes Telegram*) : un message Telegram au début de chaque attaque DDoS détectée par XDPGuard (débit rejeté, principaux motifs : SYN flood, UDP flood, amplification…, mode du pare-feu), puis à la fin (durée, pic). Seuil réglable (paquets rejetés/s), vérification toutes les 10 s. Le token du bot se colle dans le panneau (vérifié auprès de Telegram, jamais réaffiché en entier) **ou** est lu automatiquement s'il est présent dans `/etc/panamehost/config.json` (`"telegram_token"`, `"telegram_chat_id"`). Bouton *Détecter* pour trouver le chat ID, bouton *Envoyer un test*.
- Journal d'audit de toutes les actions.

**Techniciens (rôle unique « Modérateur »)**
- Voir les VPS, démarrer, arrêter, redémarrer, console, créer de nouvelles **VM** et de nouveaux **conteneurs (CT)** depuis le portail.
- Interrupteur **« Création native »** (onglet Utilisateurs) : activé, les boutons *Create VM* / *Create CT* de l'interface Proxmox fonctionnent pour les modérateurs, mais Proxmox lie création et suppression au même droit (`VM.Allocate`) : ils peuvent alors aussi supprimer. **Activé par défaut.** Désactivé, la création passe par le portail et la suppression est impossible. Dans tous les cas : jamais de shell sur le PVE.
- Impossible dans tous les cas : ouvrir le shell du PVE, toucher à l'hôte, aux utilisateurs, aux permissions. Supprimer une VM n'est impossible que si la création native est désactivée.
- (Création native désactivée) : supprimer une VM, changer un rôle, toucher à l'hôte, aux utilisateurs ou aux permissions.

## Sécurité

- Les techniciens sont des comptes du realm `@pve` : **aucun compte Linux**, donc pas de shell, pas de `su`, pas de `rm -rf`.
- Rôle **fixe** `PanameModerateur`, sans `VM.Allocate` (pas de suppression), sans `Sys.Modify`, `Permissions.Modify`, `User.Modify`. Aucune route de changement de rôle ; il est ré-imposé à chaque connexion admin.
- Proxmox lie création et suppression de VM au même droit : le portail crée donc les VM via un compte de service interne. Il n'existe aucune route de suppression de VM.
- Durcissement du système (par défaut) : comptes Linux non-root → `nologin` (sauvegarde dans `/etc/panamehost/shells-backup.txt`), `su` et `sudo` réservés à root, SSH limité à root sans forwarding avec 3 essais max.
- Service systemd isolé sous utilisateur dédié, cookies `HttpOnly` / `Secure` / `SameSite=Strict`, protection CSRF, sessions liées à l'IP, verrouillage 3 minutes après 5 échecs de connexion, mots de passe de 12 caractères minimum, TLS 1.2+.
- Base SQLite : registre des techniciens, journal d'audit, réglages.

## Limites

- Le 2FA n'est pas pris en charge à la connexion du portail.
- Un technicien peut ouvrir l'interface Proxmox (port 8006) avec son rôle limité ; filtrez ce port par pare-feu si besoin.
