# IDSLite

Lightweight intrusion detection for homelabs: a single Go binary using about
20 MB of RAM. IDSLite covers the essentials of CrowdSec (log analysis, rules,
blocking in Caddy) and PiGuard (host monitoring), without reusing their code.

```
Proxmox ─┐
OMV ─────┼─ syslog ─┐
GL.iNet ─┘          ▼
Pi, VMs ─── agent ► Debian VM: IDSLite ──► Pushover, ntfy, Telegram, Discord
              Caddy, SSH, Authelia, Docker ┘  │
                    ▲                         │
                    └──── blocking (opt-in) ──┘
```

Alert text, command output and the web interface are currently in French.

- [What it detects](#what-it-detects)
- [Installation](#installation)
- [Application logins](#application-logins)
- [Keywords](#keywords)
- [Monitoring other machines](#monitoring-other-machines)
- [Ransomware](#ransomware)
- [Blocking](#blocking)
- [Web interface](#web-interface)
- [Health](#health)
- [Commands](#commands)
- [Limitations](#limitations)

## What it detects

| Rule | Default trigger | From the Internet | From the LAN | Ban |
|---|---|---|---|---|
| `ssh-bruteforce` | 6 failures in 5 min (OpenSSH, Dropbear) | warning | critical | 4 h |
| `proxmox-bruteforce` | 5 failures in 5 min | warning | critical | 4 h |
| `samba-bruteforce` | 10 failures in 5 min | warning | critical | 4 h |
| `http-bruteforce` | 10 rejected POSTs (401, 403, 429) in 5 min | warning | warning | 4 h |
| `http-probing` | 15 different failing pages (400, 403, 404) in 1 min | info | warning | 4 h |
| `http-sensitive-files` | 3 files such as `/.env` or `/.git` in 5 min | info | warning | 4 h |
| `http-exploit` | 1 request (Log4Shell, `../../`, SQL injection...) | info | critical | 24 h |
| `http-scanner` | 1 request from a tool such as sqlmap or nikto | info | warning | 24 h |
| `app-bruteforce` | 5 failures in 5 min in an [application](#application-logins) such as Authelia | warning | warning | 4 h, for [some applications](#other-applications) |
| `second-factor` | 3 rejected second factors in 10 min: the password is known | critical | warning | 4 h |
| `web-bruteforce` | 5 failures in 5 min on the IDSLite [web interface](#web-interface) | | warning | |
| `keyword` | one of your [keywords](#keywords) in a log | your choice | your choice | |
| `sudo-failure` | 1 failure | warning | warning | |
| `login-after-bruteforce` | successful login within an hour of a brute force | critical | critical | |
| `new-login-ip` | login from an address never seen before | warning | info | |
| `ransomware-canary` | a canary file is renamed or deleted | critical | critical | |
| `ransomware-rename` | 10 files change extension in 1 min | critical | critical | |
| `samba-mass-delete` | 100 files deleted in 1 min | warning | warning | |

An attack coming from the LAN is more serious, because it probably means that a
machine is compromised. Over IPv6, the machines of the LAN have public addresses: add
your home's prefix to `trusted`, whose addresses count as the LAN. Scans from the
Internet never stop: they are recorded and counted in the daily summary, but not
notified.

Bans only apply once [blocking](#blocking) is enabled. Every rule of this table except
`keyword` can be tuned or disabled in the configuration, for example:

```yaml
rules:
  ssh-bruteforce: { threshold: 3, window: 10m, ban: 24h, severity: critical }
  samba-bruteforce: { enabled: false }
```

On the machine it runs on, IDSLite also reports:

- a new listening TCP or UDP port, with the program that opened it;
- a system file added, changed or removed (accounts, SSH, sudo, cron, systemd...),
  with [what changed](#what-changed-in-a-file);
- a new container, as critical if it can reach the host (privileged, Docker
  socket, `/etc`...);
- a container that crashes, runs out of memory or becomes unhealthy: recorded in the
  history and counted in the daily summary, but not notified by default;
- an unknown device on the network;
- a nearly full disk or memory, or a missing firewall rule;
- a machine that stopped sending its logs, or an agent that went silent.

Turn these off under `watch` in the configuration. To be notified of crashes too, set
`notify.min_severity: info`; this also notifies Internet scans.

The existing state is learned silently on first start, so install IDSLite on a
clean machine. Network devices are learned for 3 days.

A UDP port is reported once it has stayed open for about a minute, because a mere DNS
request also opens one for an instant. In the range the kernel uses for clients
(32768 to 60999), where the number is often random, each program is reported only once,
except for the ports published by Docker. `watch.ports.ignore` applies to TCP and UDP.

### What changed in a file

For some files, the alert says what changed and not only which file:

```
modifié : /home/loris/.ssh/authorized_keys
  ajouté : clé SSH ed25519 SHA256:mtdLAXuK... (loris@laptop)
modifié : /etc/group
  ajouté : loris dans le groupe docker
```

This covers accounts, passwords (never their value), groups, SSH keys, `sudoers`,
`sshd_config` and `ld.so.preload`. These names, including the text of `sudoers` and
`sshd_config` rules, go through your notification service. For any other file, such as
cron jobs, services and `watch.files.extra`, only the path is sent, because the content
may hold a password.

## Installation

On the Debian VM:

```sh
git clone https://github.com/loorisr/IDSLite.git && cd IDSLite
cp deploy/config.yaml config.yaml && chmod 600 config.yaml
nano config.yaml                                  # addresses and notification channel
docker compose up -d
docker exec idslite /idslite test-notify
docker exec idslite /idslite status
```

The image `ghcr.io/loorisr/idslite` (amd64 and arm64) is published on every push
to `main`. While the repository is private, so is the image: either run
`docker login ghcr.io` first with a token that has the `read:packages` scope, or
build it locally with `docker compose up -d --build`.

To update: `git pull && docker compose pull && docker compose up -d`.

The container sees the host read-only, with three capabilities and at most 100 MB
of RAM. It still has access to the Docker socket, which is equivalent to root on
the host.

<details>
<summary>Without Docker, using systemd</summary>

```sh
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' ./cmd/idslite
# or extract it from the image: docker cp idslite:/idslite .
sudo install -m 755 idslite /usr/local/bin/idslite
sudo install -d -m 700 /etc/idslite
sudo install -m 600 deploy/config.yaml /etc/idslite/config.yaml
sudo install -m 644 deploy/idslite.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now idslite
```

</details>

### Caddy

Access logs are off by default. In each site of the Caddyfile (Caddy 2.7 or
later):

```
log {
	output file /var/log/caddy/access.log
}
```

If Caddy runs in Docker, mount that folder from the host:
`/var/log/caddy:/var/log/caddy`. Then check that `client_ip` holds the visitors'
real addresses and not a Docker network address (`172.x`). Otherwise every attack
will look as if it came from the LAN.

## Application logins

IDSLite reads the logs of the containers you choose, finds failed logins and the
visitor's address, then alerts and blocks that address in Caddy. Several
applications answer a failed login with a normal status code, so Caddy's log alone
does not show it.

```yaml
sources:
  containers:
    - { name: authelia }
    - { name: "immich*" }           # * matches any text
    - { name: git, app: gitea }     # if the name does not tell the application
  files:
    - { path: /srv/nextcloud/data/nextcloud.log, format: nextcloud }
```

A container that starts or restarts later is picked up within 10 seconds. If no
container has the expected name for 2 minutes, `idslite health` reports it. It also
reports a container whose log Docker cannot read (`none` logging driver), except when
the entry is `"*"`.

### Authelia

Nothing to change in Authelia: failures of the password, TOTP and other second
factors are logged by default, in both `text` and `json` formats.

- **Protect the login page itself**: put the `forward_auth` block of
  [Blocking](#blocking) in Authelia's own site in the Caddyfile, and above
  Authelia's `forward_auth` in the others.
- Authelia only logs successful logins with `log.level: debug`. IDSLite then also
  reports logins from a new address, and a login that follows a brute force.
- If you set `log.file_path`, use `files` with `format: authelia`, or set
  `log.keep_stdout: true`.

### Other applications

The application must see the visitor's address, not Caddy's:

| `app` | Setting needed in the application | Blocks |
|---|---|---|
| `adguardhome` | Caddy's address in `dns.trusted_proxies` | yes |
| `audiobookshelf` | none | alert only |
| `authelia` | none | yes |
| `gitea`, `forgejo` (Forgejo untested) | `REVERSE_PROXY_TRUSTED_PROXIES` | alert only |
| `grafana` | none | yes |
| `homeassistant` | `use_x_forwarded_for` and `trusted_proxies` | yes |
| `immich` | `IMMICH_TRUSTED_PROXIES` | yes |
| `jellyfin` | *Known proxies*, in the network settings | alert only |
| `navidrome` | none | yes |
| `nextcloud` | `trusted_proxies`; read its file, not its container | yes |
| `paperless` | none | alert only |
| `radicale` | none | yes |
| `uptimekuma` | *Trust proxy*, in the reverse proxy settings | alert only |
| `vaultwarden` | `IP_HEADER=X-Forwarded-For` | yes |

If every alert shows a `172.x` address, this setting is missing.

By default, Caddy replaces the `X-Forwarded-For` header sent by visitors. If you set
`trusted_proxies` in Caddy, for example behind Cloudflare, it no longer does, and a
visitor could make you block someone else. In that case, add
`trusted_proxies_strict` next to it, and this to each site, Authelia included:

```
reverse_proxy authelia:9091 {
	header_up X-Forwarded-For {client_ip}
}
```

**Alert only**: these applications copy line breaks from the user name into their
log. An attacker can therefore write fake lines there and accuse someone else's
address. Add `ban: true` to the entry to block anyway.

For any other application, give the regular expression of a failed login, with a
group named `ip` and optionally `user`. It also starts as alert only. Anchor it with
`^` and `$` so that text chosen by a visitor cannot imitate it:

```yaml
- { name: my-app, login_failure: '^Failed login for (?P<user>\S+) from (?P<ip>\S+)$', ban: true }
```

## Keywords

Get an alert when a word of your choice appears in the log of a container, in journald
or in a file:

```yaml
sources:
  containers:
    - name: borgmatic
      keywords:
        - backup failed
        - { regex: 'exit code [1-9]\d*', severity: critical }
    - name: "*"                       # every container
      keywords: [panic, out of memory, { text: database is locked, cooldown: 1h }]
      ignore: [0 errors]              # lines with this text trigger no keyword

  journal: true
  journal_keywords:                   # name: the program, as journalctl shows it
    - { name: kernel, keywords: [I/O error, segfault] }
    - { name: "smartd*", keywords: [{ text: FAILED, severity: critical }] }

  files:
    - { path: /var/log/backup.log, keywords: [backup failed] }    # no format needed
    - { path: /var/log/caddy/access.log, format: caddy, keywords: [/private/] }
```

- Upper and lower case are treated the same. A plain text can be anywhere in the
  line; use `regex` for anything more precise.
- `severity` is `warning` by default. `critical` alerts also go out during quiet
  hours and are not rate limited.
- After an alert, the same keyword in the same container, program or file stays quiet
  for `cooldown`, 10 minutes by default. The next alert says how many lines were skipped.
- When several entries match a container or a program, all their keywords and `ignore`
  texts apply to it. Login detection keeps working: add `keywords` to the same entry.
- Short-lived containers such as backup jobs are read too.
- A name with `*` in `journal_keywords` makes IDSLite read the whole journal instead of a
  few programs, which uses more CPU on a busy machine.
- IDSLite never reads its own log, which repeats its alerts.
- Keywords never block an address: visitors can choose part of what an application
  logs, for example the page they ask for.

## Monitoring other machines

### Proxmox, OMV and the router: no agent

They already know how to send their logs over syslog, and IDSLite analyses them on
the Debian VM. List their addresses in `sources.syslog.allow_from`.

**Proxmox and OMV**, as root on each:

```sh
apt install rsyslog
echo '*.info @DEBIAN_VM_ADDRESS:5514' > /etc/rsyslog.d/10-idslite.conf
systemctl restart rsyslog
```

**OMV**, to see Samba logins, in the extra options of the SMB/CIFS service:

```
logging = syslog@3
log level = 1 auth_audit:3
```

**GL.iNet**, in LuCI (advanced settings), *System > System > Logging*: set
*External system log server* to the address of the Debian VM, port 5514, UDP.

| Machine | Detected over syslog |
|---|---|
| Proxmox | brute force on the web interface and SSH, sudo failures |
| OMV | brute force on Samba and SSH, ransomware, mass deletion |
| GL.iNet | brute force on SSH, every device that joins the network (DHCP) |

### Raspberry Pi and other Linux hosts: an agent

Ports, system files and containers are only monitored where IDSLite runs. To cover
them on a Raspberry Pi 4, another VM, or Proxmox and OMV themselves, install IDSLite
there as an agent. It is the same program. It analyses its own logs and sends only its
alerts and its state to the Debian VM, which notifies, blocks in Caddy and shows
everything in one place.

1. On the Debian VM, add this to `config.yaml`, then `docker compose restart`:

   ```yaml
   agents: { listen: ":9913" }
   ```

2. Still on the Debian VM, authorise the machine. The command prints its key once:

   ```sh
   docker exec idslite /idslite agent-add pi4
   ```

3. On the other machine, follow the [installation](#installation) steps with the
   agent configuration, and paste the printed block into it:

   ```sh
   cp deploy/config-agent.yaml config.yaml && chmod 600 config.yaml
   ```

4. Back on the Debian VM, `idslite agents` shows the machine and its problems.

How it behaves:

- **If the Debian VM does not answer**, the agent keeps its alerts (up to 500) and
  sends them later. After 20 seconds it sends critical alerts itself, through its own
  `notify` section, and it warns you after 5 minutes. A critical alert it could not send,
  without a channel or without Internet, is notified by the VM when it comes back.
- **If the agent goes silent** for 5 minutes, the Debian VM warns you.
- **The Debian VM cannot run anything on an agent.** Its replies are always empty.
- The connection is encrypted. Each machine has its own key, and the agent checks that
  it is talking to the right server. Only the LAN, Tailscale and `trusted` can connect.
- A compromised agent can send false alerts and have Internet addresses blocked,
  within 500 alerts per hour. `idslite agent-remove NAME` revokes its key.
- Rules are tuned on each machine, in its own `config.yaml`.

Notes:

- Do not also send that machine's logs over syslog: SSH alerts would arrive twice. If
  you set up syslog on Proxmox or OMV first, remove
  `/etc/rsyslog.d/10-idslite.conf` there, and the machine from `allow_from`.
- On OMV, the agent then analyses the Samba audit: put `watch.canaries` in its own
  configuration.
- If the Debian VM has a firewall, open TCP port 9913 to the LAN.
- The published image needs a 64-bit system: `dpkg --print-architecture` must print
  `arm64` or `amd64`. On 32-bit Raspberry Pi OS (`armhf`), build it locally.
- Raspberry Pi OS often disables memory limits, in which case Docker ignores the
  100 MB cap. To enable them, append `cgroup_enable=memory cgroup_memory=1` to the
  line in `/boot/firmware/cmdline.txt` and reboot.

## Ransomware

Files on a NAS are usually encrypted from an infected PC, through Samba. OMV can
log these operations:

1. In OMV, edit each SMB/CIFS share and enable the **audit** of file operations.
   These logs go out over syslog like the others.
2. Put a **canary file** in each share, for example `!do-not-touch.docx`, and add
   its name to `watch.canaries`. The `!` sorts it first, where ransomware often
   starts.

The alert gives the address of the PC and the user. **IDSLite warns you but does
not stop the attack**: disconnect the PC from the network. Ransomware that encrypts
files without renaming them is not visible in the Samba audit.

A full path in `watch.canaries`, such as `/srv/docker/!canary.docx`, is watched on
the local machine every 15 seconds, including its content.

The real protection is still a backup that the NAS cannot erase: snapshots or an
offline copy.

## Blocking

```
visitor ──► Caddy ──(IP address)──► IDSLite: blocked?
              │ ◄── 200 no, 403 yes ──┘
              ▼
          application
```

Before forwarding a request, Caddy asks IDSLite whether the visitor's address is
blocked. It is if a rule banned it (4 or 24 h) or if it is on a public list. A
blocked visitor gets a 403 error and the application is never contacted.

Blocking is off by default. Observe for a week or two, then set
`blocking.enabled: true` and add this to each site of the Caddyfile:

```
forward_auth unix//run/idslite-check/check.sock {
	uri /check
	header_up X-Idslite-Ip {client_ip}
}
```

If Caddy runs in Docker, share the volume in its `compose.yaml`:

```yaml
services:
  caddy:
    volumes:
      - idslite-check:/run/idslite-check:ro
volumes:
  idslite-check:
    external: true
```

If Caddy runs directly on the host while IDSLite is in Docker, set
`blocking.listen: 127.0.0.1:9911` and use that address in `forward_auth`.

- **Caddy then depends on IDSLite**: if IDSLite is down, your sites return a 502
  error.
- Only traffic that goes through Caddy is blocked, not SSH or other ports.
- The LAN, Tailscale and the addresses in `trusted` are never blocked.

### Address lists

The example configuration uses four lists, about 31,000 ranges:

| List | Content |
|---|---|
| FireHOL level 1 | criminal or unassigned networks, includes Spamhaus DROP |
| FireHOL level 2 | attacks from the last 48 h, includes blocklist.de and GreenSnow |
| IPsum level 3 | addresses found on at least 3 lists |
| Spamhaus DROPv6 | criminal IPv6 networks |

**CrowdSec with a free account**: the full community blocklist is reserved for the
CrowdSec engine, but the account gives access to 3 other lists through a URL. In
their console, open *Blocklist > Integrations > Raw IP List*, subscribe to the
lists, then add this to `blocking.lists`:

```yaml
- https://USER:PASSWORD@admin.api.crowdsec.net/v1/integrations/ID/content
```

Downloads are limited to one per 24 h, which IDSLite respects.

## Web interface

An optional web interface, built into the same program, has four screens:

- **État**: current problems, counts for the last 24 h, latest warnings, agents, and
  when each log source was last heard;
- **Alertes**: the history, filtered by period, severity, machine, rule, address
  or text;
- **Adresses bloquées**: blocked addresses, why and until when, with a button to
  unblock them;
- **Tendances**: alerts per hour or day, most active addresses, most triggered
  rules.

Unblocking an address is the only action it offers: it cannot change the
configuration or run commands. It is off by default. To enable it, in
`config.yaml`:

```yaml
web:
  enabled: true
  listen: unix:/run/idslite-check/web.sock
  password: "at least 12 characters"
```

Caddy serves it over HTTPS. Add a site to the Caddyfile:

```
ids.example.com {
	@outside not remote_ip private_ranges 100.64.0.0/10
	abort @outside
	log {
		output file /var/log/caddy/access.log
	}
	reverse_proxy unix//run/idslite-check/web.sock
}
```

If Caddy runs in Docker, it needs the `idslite-check` volume described under
[Blocking](#blocking), even if blocking stays off. If it runs directly on the host
while IDSLite is in Docker, set `web.listen: 127.0.0.1:9912` and use that address
in `reverse_proxy`.

Without Caddy, for example on a Raspberry Pi, keep `web.listen: 127.0.0.1:9912`,
open a tunnel with `ssh -L 9912:127.0.0.1:9912 USER@PI_ADDRESS`, then go to
`http://localhost:9912`.

- **It is not reachable from the Internet.** IDSLite only listens locally and
  refuses any visitor that is not on the LAN, on Tailscale or in `trusted`, even if
  the Caddyfile lets them through. This relies on Caddy seeing the visitors' real
  addresses, see [Caddy](#caddy).
- If your devices reach Caddy over IPv6 with a public address, you get a 403 error:
  add your home's IPv6 prefix to `trusted`.
- After 10 wrong passwords in a minute, logins are refused for a minute. A session
  lasts 7 days and ends when IDSLite restarts.

### Single sign-on (OIDC)

The web interface can sign you in through an OpenID Connect provider such as
Authelia, in addition to the password or instead of it:

```yaml
web:
  enabled: true
  listen: unix:/run/idslite-check/web.sock
  password_login: false # OIDC only
  oidc:
    name: Authelia # shown on the button
    issuer: https://auth.example.com
    client_id: idslite
    client_secret: "the secret, not its hash"
    redirect_url: https://ids.example.com/oidc/callback
    allowed_users: [alice] # preferred_username
    allowed_groups: [admins]
```

At least one of `allowed_users` and `allowed_groups` is required; matching either
one is enough. `password` can stay in place while `password_login` is `false`, so
that you can switch it back on if the provider is down. While it is on, the
password bypasses any second factor required by the provider.

Matching client for Authelia:

```yaml
- client_id: idslite
  client_name: IDSLite
  client_secret: '$pbkdf2-sha512$...' # authelia crypto hash generate pbkdf2 --variant sha512
  authorization_policy: two_factor
  require_pkce: true
  pkce_challenge_method: S256
  redirect_uris:
    - https://ids.example.com/oidc/callback
  scopes: [openid, profile, groups]
  token_endpoint_auth_method: client_secret_basic
```

Signing out of IDSLite does not sign you out of the provider. Access removed at the
provider takes effect when the IDSLite session ends.

## Health

- `docker ps` shows `healthy` or `unhealthy`. `docker exec idslite /idslite health`
  gives the reason: missing log file, Docker or journald unreachable, notification
  rejected...
- If a notification service or your Internet connection is down, messages wait in memory
  (up to 200 per channel) and leave when it comes back, with their original date.
  Restarting IDSLite empties this queue, but the alerts stay in the history.
- Problems of an [agent](#raspberry-pi-and-other-linux-hosts-an-agent) do not make the
  main machine unhealthy. They appear in `idslite agents`, in the web interface and in
  the daily summary.
- `heartbeat.url` calls an external service (healthchecks.io, Uptime Kuma) as long
  as everything works. That service warns you if the whole VM stops, so it must run on
  another machine. A Raspberry Pi is a good place for it.
- An agent also warns you when the VM stops, but not during quiet hours, and only if
  its own `notify` section has a channel.

## Commands

With Docker, prefix them with `docker exec`, for example
`docker exec idslite /idslite status`.

| Command | Purpose |
|---|---|
| `idslite status` | state, sources and counters |
| `idslite health` | exits with 0 if everything works |
| `idslite alerts [n]` | latest alerts (20 by default) |
| `idslite bans` | blocked addresses |
| `idslite ban IP [duration]` | block an address (24 h by default) |
| `idslite unban IP` | unblock an address |
| `idslite agents` | machines that report here |
| `idslite agent-add NAME` | authorise a machine and print its key |
| `idslite agent-remove NAME` | revoke a machine |
| `idslite check-config` | validate the configuration |
| `idslite test-notify` | send a test notification |
| `idslite version` | installed version |

## Limitations

- **No network traffic analysis**: only logs and the state of the machine are read.
- **A shell opened inside a container is not seen.**
- **IDSLite runs on the machine it protects**: an intruder with root access can stop
  it, but cannot take back notifications already sent. `heartbeat` reveals that it
  stopped.
- **Syslog is neither encrypted nor authenticated**: a machine on the LAN can spoof
  an allowed address. Do not expose port 5514 to the Internet.
- **Not covered from CrowdSec**: the full community blocklist, see above.
- **Not covered from PiGuard**: automatic updates, backups, Telegram commands,
  temperature, connectivity checks, and reading ClamAV or rkhunter logs.

## Development

```sh
go vet ./... && go test -race ./...
```

CI runs these tests on every branch and publishes the image from `main` and `v*`
tags.
