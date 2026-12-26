# IDSLite

Détection d'intrusion légère pour homelab : un seul binaire Go, environ 20 Mo de
RAM. IDSLite reprend l'essentiel de CrowdSec (lecture des logs, règles, blocage
dans Caddy) et de PiGuard (surveillance de l'hôte), sans reprendre leur code.

```
Proxmox ─┐
OMV ─────┼─ syslog ─┐
GL.iNet ─┘          ▼
              VM Debian : IDSLite ──► ntfy, Telegram, Discord, webhook
              Caddy, SSH, Docker ┘        │
                    ▲                     │
                    └── blocage (option) ─┘
```

## Ce qui est détecté

| Règle | Déclenchement par défaut | Internet | Réseau local | Blocage |
|---|---|---|---|---|
| `ssh-bruteforce` | 6 échecs en 5 min (OpenSSH, Dropbear) | warning | critical | 4 h |
| `proxmox-bruteforce` | 5 échecs en 5 min | warning | critical | 4 h |
| `samba-bruteforce` | 10 échecs en 5 min | warning | critical | 4 h |
| `http-bruteforce` | 10 POST refusés (401, 403) en 5 min | warning | warning | 4 h |
| `http-probing` | 15 pages inexistantes différentes en 1 min | info | warning | 4 h |
| `http-sensitive-files` | 3 fichiers comme `/.env` ou `/.git` en 5 min | info | warning | 4 h |
| `http-exploit` | 1 requête (Log4Shell, `../../`, injection SQL...) | info | critical | 24 h |
| `http-scanner` | 1 requête d'un outil comme sqlmap ou nikto | info | warning | 24 h |
| `sudo-failure` | 1 échec | warning | warning | |
| `login-after-bruteforce` | connexion réussie dans l'heure qui suit une force brute | critical | critical | |
| `new-login-ip` | connexion depuis une adresse jamais vue | warning | info | |

Une attaque venant du réseau local est plus grave : elle indique sans doute une
machine compromise. Les scans venant d'Internet sont permanents : ils sont
enregistrés et comptés dans le résumé quotidien, mais pas notifiés.

Sur la machine où il tourne, IDSLite signale aussi :

- un nouveau port TCP en écoute, avec le programme qui l'ouvre ;
- un fichier système ajouté, modifié ou supprimé (comptes, SSH, sudo, cron, systemd...) ;
- un nouveau conteneur, en critique s'il a accès à l'hôte (privilégié, socket Docker, `/etc`...) ;
- un appareil inconnu sur le réseau ;
- un disque ou une mémoire presque pleins, une règle de pare-feu disparue ;
- une machine qui n'envoie plus ses logs.

Au premier lancement, l'état existant est appris sans alerte : installer IDSLite
sur une machine saine. Les appareils du réseau sont appris pendant 3 jours.

## Installation sur la VM Debian

Compiler, avec Docker si Go n'est pas installé :

```sh
docker run --rm -v "$PWD":/src -w /src -e CGO_ENABLED=0 golang:1.27 \
  go build -buildvcs=false -trimpath -ldflags='-s -w' -o bin/idslite ./cmd/idslite
```

Installer, depuis le dossier du dépôt :

```sh
sudo install -m 755 bin/idslite /usr/local/bin/idslite
sudo install -d -m 700 /etc/idslite
sudo install -m 600 deploy/config.yaml /etc/idslite/config.yaml
sudo nano /etc/idslite/config.yaml     # adresses et canal de notification
sudo idslite check-config
sudo idslite test-notify
sudo install -m 644 deploy/idslite.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now idslite
```

### Caddy

Le journal d'accès n'est pas activé par défaut. Dans chaque site du Caddyfile
(Caddy 2.7 ou plus récent) :

```
log {
	output file /var/log/caddy/access.log
}
```

Si Caddy est dans Docker, monter `/var/log/caddy` depuis l'hôte. Vérifier ensuite
que `client_ip` contient bien l'adresse des visiteurs, et pas celle d'un réseau
Docker (`172.x`) : sinon toutes les attaques sembleront venir du réseau local.

### Proxmox

```sh
apt install rsyslog
echo '*.info @ADRESSE_VM_DEBIAN:5514' > /etc/rsyslog.d/90-idslite.conf
systemctl restart rsyslog
```

### OMV

Activer l'envoi des logs vers un serveur distant dans l'interface d'OMV : adresse
de la VM Debian, port 5514, UDP. Pour Samba, ajouter aux options supplémentaires
du service SMB/CIFS :

```
logging = syslog@3
log level = 1 auth_audit:3
```

### GL.iNet

Dans LuCI (réglages avancés), *System > System > Logging* : *External system log
server* = adresse de la VM Debian, port 5514, UDP. IDSLite y lit les connexions
SSH au routeur et les baux DHCP, qui révèlent tous les appareils du réseau.

`sudo idslite status` montre les lignes reçues de chaque machine.

## Blocage

Désactivé par défaut. Observer une ou deux semaines, puis mettre
`blocking.enabled: true` et ajouter dans chaque site du Caddyfile :

```
forward_auth 127.0.0.1:9911 {
	uri /check
	header_up X-Idslite-Ip {client_ip}
}
```

- **Caddy dépend alors d'IDSLite** : si IDSLite est arrêté, les sites répondent
  une erreur 502. systemd le relance au bout de 5 secondes.
- Seul le trafic qui passe par Caddy est bloqué, pas SSH ni les autres ports.
- Le réseau local, Tailscale et les adresses de `trusted` ne sont jamais bloqués.
- Si Caddy est dans Docker, mettre `blocking.listen: 172.17.0.1:9911` et utiliser
  cette adresse dans le Caddyfile.

## Commandes

```
idslite status            état, sources et compteurs
idslite alerts [n]        dernières alertes
idslite bans              adresses bloquées
idslite ban IP [durée]    bloquer
idslite unban IP          débloquer
```

## Limites

- **Pas d'analyse du trafic réseau** : seuls les logs et l'état de la machine sont lus.
- **Un shell ouvert dans un conteneur n'est pas vu**, ni un ransomware sur OMV :
  garder des sauvegardes hors ligne ou des snapshots.
- **IDSLite tourne sur la machine qu'il protège** : un intrus root peut l'arrêter,
  mais pas effacer les notifications déjà envoyées. Le résumé quotidien qui manque
  est un signal.
- **syslog n'est pas chiffré ni authentifié** : une machine du réseau local peut
  imiter une adresse autorisée. Ne pas exposer le port 5514 sur Internet.
- **Non repris de CrowdSec** : la liste communautaire d'adresses, réservée à ses
  utilisateurs. `blocking.lists` accepte des listes publiques à la place.
- **Non repris de PiGuard** : mises à jour automatiques, sauvegardes, commandes
  Telegram, température, connectivité et lecture de ClamAV ou rkhunter.

## Développement

```sh
go vet ./... && go test -race ./...
```
