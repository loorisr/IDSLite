# IDSLite

Détection d'intrusion légère pour homelab : un seul binaire Go, environ 20 Mo de
RAM. IDSLite reprend l'essentiel de CrowdSec (lecture des logs, règles, blocage
dans Caddy) et de PiGuard (surveillance de l'hôte), sans reprendre leur code.

```
Proxmox ─┐
OMV ─────┼─ syslog ─┐
GL.iNet ─┘          ▼
              VM Debian : IDSLite ──► Pushover, ntfy, Telegram, Discord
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

```sh
git clone https://github.com/loorisr/IDSLite.git && cd IDSLite
cp deploy/config.yaml config.yaml && chmod 600 config.yaml
nano config.yaml                                  # adresses et canal de notification
docker compose up -d --build
docker exec idslite /idslite test-notify
docker exec idslite /idslite status
```

`--build` compile l'image sur place. La CI publie aussi
`ghcr.io/loorisr/idslite` (amd64 et arm64) à chaque mise à jour de `main`. Tant
que le dépôt est privé, l'image l'est aussi : faire d'abord `docker login ghcr.io`.

Le conteneur voit l'hôte en lecture seule, avec trois capacités et 100 Mo de RAM
au plus. Il a quand même accès au socket Docker, qui donne les droits root sur la
machine : ne pas modifier l'image sans savoir ce qu'on y met.

<details>
<summary>Sans Docker, avec systemd</summary>

```sh
docker cp idslite:/idslite .     # ou : CGO_ENABLED=0 go build ./cmd/idslite
sudo install -m 755 idslite /usr/local/bin/idslite
sudo install -d -m 700 /etc/idslite
sudo install -m 600 deploy/config.yaml /etc/idslite/config.yaml
sudo install -m 644 deploy/idslite.service /etc/systemd/system/
sudo systemctl enable --now idslite
```

</details>

### Caddy

Le journal d'accès n'est pas activé par défaut. Dans chaque site du Caddyfile
(Caddy 2.7 ou plus récent) :

```
log {
	output file /var/log/caddy/access.log
}
```

Si Caddy est dans Docker, monter ce dossier depuis l'hôte :
`/var/log/caddy:/var/log/caddy`. Vérifier ensuite que `client_ip` contient bien
l'adresse des visiteurs, et pas celle d'un réseau Docker (`172.x`) : sinon toutes
les attaques sembleront venir du réseau local.

## Les autres machines : pas d'agent

Proxmox, OMV et le routeur envoient leurs logs par syslog, une fonction qu'ils ont
déjà. IDSLite les analyse sur la VM Debian. Mettre leurs trois adresses dans
`sources.syslog.allow_from`.

**Proxmox et OMV**, en root sur chacun :

```sh
apt install rsyslog
echo '*.info @ADRESSE_VM_DEBIAN:5514' > /etc/rsyslog.d/10-idslite.conf
systemctl restart rsyslog
```

**OMV**, pour voir les connexions Samba, dans les options supplémentaires du
service SMB/CIFS :

```
logging = syslog@3
log level = 1 auth_audit:3
```

**GL.iNet**, dans LuCI (réglages avancés), *System > System > Logging* : *External
system log server* = adresse de la VM Debian, port 5514, UDP.

| | Par syslog |
|---|---|
| Proxmox | force brute sur l'interface web et SSH, sudo |
| OMV | force brute Samba et SSH, ransomware, suppression massive |
| GL.iNet | force brute SSH, tous les appareils qui rejoignent le réseau (DHCP) |

Les ports, fichiers système et conteneurs ne sont surveillés que là où IDSLite
tourne. Pour les avoir aussi sur Proxmox ou OMV, y installer une deuxième instance
avec systemd : elle enverra ses propres notifications.

## Ransomware

Les fichiers du NAS sont en général chiffrés depuis un PC infecté, à travers
Samba. OMV sait journaliser ces opérations :

1. Dans OMV, modifier chaque partage SMB/CIFS et activer l'**audit** des
   opérations sur les fichiers. Les logs partent par syslog, comme les autres.
2. Déposer un **fichier piège** dans chaque partage, par exemple
   `!ne-pas-toucher.docx`, et mettre son nom dans `watch.canaries`. Le `!` le
   place en tête de liste, là où un ransomware commence souvent.

| Règle | Déclenchement | Sévérité |
|---|---|---|
| `ransomware-canary` | un fichier piège renommé ou supprimé | critical |
| `ransomware-rename` | 10 fichiers changent d'extension en 1 min | critical |
| `samba-mass-delete` | 100 fichiers supprimés en 1 min | warning |

L'alerte donne l'adresse du PC et l'utilisateur. **IDSLite prévient mais n'arrête
pas l'attaque** : couper le réseau du PC. Un ransomware qui chiffre sans renommer
échappe à l'audit Samba.

Un chemin complet dans `watch.canaries`, comme `/srv/docker/!piege.docx`, est
surveillé sur la VM Debian elle-même toutes les 15 secondes, contenu compris.

La vraie protection reste une sauvegarde que le NAS ne peut pas effacer :
snapshots, ou copie hors ligne.

## Blocage

```
visiteur ──► Caddy ──(adresse IP)──► IDSLite : bloquée ?
               │ ◄── 200 non, 403 oui ──┘
               ▼
           application
```

Avant de transmettre chaque requête, Caddy demande à IDSLite si l'adresse du
visiteur est bloquée. Elle l'est si une règle l'a bannie (4 ou 24 h) ou si elle
figure dans une liste publique. Le visiteur bloqué reçoit une erreur 403 et
l'application n'est jamais contactée.

Désactivé par défaut. Observer une ou deux semaines, puis mettre
`blocking.enabled: true` et ajouter dans chaque site du Caddyfile :

```
forward_auth unix//run/idslite-check/check.sock {
	uri /check
	header_up X-Idslite-Ip {client_ip}
}
```

Si Caddy est dans Docker, partager le volume dans son `compose.yaml` :

```yaml
services:
  caddy:
    volumes:
      - idslite-check:/run/idslite-check:ro
volumes:
  idslite-check:
    external: true
```

- **Caddy dépend alors d'IDSLite** : si IDSLite est arrêté, les sites répondent
  une erreur 502.
- Seul le trafic qui passe par Caddy est bloqué, pas SSH ni les autres ports.
- Le réseau local, Tailscale et les adresses de `trusted` ne sont jamais bloqués.

### Listes d'adresses

La configuration d'exemple en utilise quatre, environ 31 000 plages :

| Liste | Contenu |
|---|---|
| FireHOL level 1 | réseaux criminels ou non attribués, inclut Spamhaus DROP |
| FireHOL level 2 | attaques des dernières 48 h, inclut blocklist.de et GreenSnow |
| IPsum niveau 3 | adresses présentes dans au moins 3 listes |
| Spamhaus DROPv6 | réseaux criminels en IPv6 |

**CrowdSec avec un compte gratuit** : la liste communautaire complète est réservée
au moteur CrowdSec. Mais le compte donne accès à 3 autres listes par une adresse
web. Dans la console : *Blocklist > Integrations > Raw IP List*, s'abonner aux
listes, puis ajouter à `blocking.lists` :

```yaml
- https://UTILISATEUR:MOTDEPASSE@admin.api.crowdsec.net/v1/integrations/ID/content
```

Le téléchargement est limité à une fois par 24 h, ce qu'IDSLite respecte.

## État de santé

- `docker ps` affiche `healthy` ou `unhealthy`. `docker exec idslite /idslite health`
  donne la raison : log absent, Docker ou journald injoignable, notification refusée...
- `heartbeat.url` appelle un service externe (healthchecks.io, Uptime Kuma) tant
  que tout va bien. Lui seul peut prévenir si la VM entière s'arrête : il ne doit
  donc pas tourner sur la même machine.

## Commandes

Précédées de `docker exec idslite /` :

```
idslite status            état, sources et compteurs
idslite health            tout fonctionne-t-il ?
idslite alerts [n]        dernières alertes
idslite bans              adresses bloquées
idslite ban IP [durée]    bloquer
idslite unban IP          débloquer
```

## Limites

- **Pas d'analyse du trafic réseau** : seuls les logs et l'état de la machine sont lus.
- **Un shell ouvert dans un conteneur n'est pas vu.**
- **IDSLite tourne sur la machine qu'il protège** : un intrus root peut l'arrêter,
  mais pas effacer les notifications déjà envoyées. `heartbeat` signale l'arrêt.
- **syslog n'est pas chiffré ni authentifié** : une machine du réseau local peut
  imiter une adresse autorisée. Ne pas exposer le port 5514 sur Internet.
- **Non repris de CrowdSec** : la liste communautaire complète, voir plus haut.
- **Non repris de PiGuard** : mises à jour automatiques, sauvegardes, commandes
  Telegram, température, connectivité et lecture de ClamAV ou rkhunter.

## Développement

```sh
go vet ./... && go test -race ./...
```
