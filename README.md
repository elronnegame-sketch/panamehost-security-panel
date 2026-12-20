# Panneau de sécurité PanameHost

Portail web (port **8009**, HTTPS) à installer directement sur l'hôte Proxmox VE pour créer des techniciens « Modérateur ».

## Installation rapide (root sur le PVE)

```bash
curl -fsSL https://raw.githubusercontent.com/OWNER/REPO/main/install.sh | PANAMEHOST_REPO=OWNER/REPO bash
```

Puis ouvrir `https://IP_DU_PVE:8009` et se connecter avec **root@pam** (onglet Administrateur).

## Fonctionnement

- **Admin** : se connecte avec les identifiants root Proxmox (vérifiés par l'API Proxmox, jamais stockés). Crée / désactive / supprime des techniciens, change leur mot de passe, consulte le journal.
- **Techniciens** : comptes du realm `@pve` uniquement. Aucun compte Linux : pas de shell, pas de `su`, pas de `rm -rf`.
- **Rôle unique et verrouillé** `PanameModerateur` : voir, démarrer/arrêter/redémarrer, console, snapshots, reconfigurer. Pas de `VM.Allocate` (suppression impossible), pas de `Sys.Modify`, `Permissions.Modify`, `User.Modify`. Aucune route de changement de rôle n'existe ; il est ré-imposé à chaque connexion admin.
- **Création de VM** : Proxmox lie création et suppression au même droit (`VM.Allocate`). Le portail crée donc les VM via un compte de service interne ; les techniciens n'ont jamais ce droit. Il n'existe aucune route de suppression de VM.
- **Base SQLite** (`/var/lib/panamehost`) : registre des techniciens + journal d'audit, synchronisés avec Proxmox.

## Whitelist d'IP (compte root uniquement)

Onglet **Whitelist IP** : interrupteur activer/désactiver. Désactivée par défaut ; on peut ajouter des IP (ou réseaux CIDR) à tout moment, même désactivée. Activée, seules ces IP peuvent ouvrir le panneau avec root ; elle refuse de s'activer si votre IP n'y figure pas. Les sessions sont liées à l'IP. Les sous-comptes ne sont pas concernés.
Secours si vous êtes bloqué : `panamehost-reset-whitelist` (en root sur le PVE).

## Durcissement (par défaut, `--no-harden` pour l'ignorer)

- comptes Linux non-root (uid ≥ 1000) : shell → `nologin` (liste dans `/etc/panamehost/shells-backup.txt`)
- `su` et `sudo` réservés à root (groupe `suroot` vide + `pam_wheel`)
- SSH : `AllowUsers root`, pas de forwarding, 3 essais max (validé par `sshd -t`)
- service systemd isolé, utilisateur dédié sans shell, cookies `HttpOnly/Secure/SameSite=Strict`, CSRF, verrouillage après 5 échecs, mots de passe 12+ caractères

## Limites

2FA non prise en charge à la connexion. Un technicien peut ouvrir l'interface PVE (8006) avec son rôle limité ; filtrez ce port par pare-feu si besoin.

Désinstallation : `bash uninstall.sh [--purge]`
