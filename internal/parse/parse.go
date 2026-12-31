// Package parse transforme les lignes de log en événements.
//
// Les noms d'utilisateur sont choisis par l'attaquant et peuvent contenir
// « from 8.8.8.8 port 22 ». Les expressions sont donc ancrées et gourmandes :
// c'est toujours la dernière adresse, écrite par le démon, qui est retenue.
package parse

import (
	"encoding/json"
	"net/netip"
	"path"
	"regexp"
	"strings"

	"github.com/loorisr/idslite/internal/event"
)

var (
	sshFailed   = regexp.MustCompile(`^Failed (\S+) for (?:invalid user )?(.*) from (\S+) port (\d+)(?: ssh2)?$`)
	sshInvalid  = regexp.MustCompile(`^Invalid user (.*) from (\S+)(?: port (\d+))?$`)
	sshClosed   = regexp.MustCompile(`^(?:Connection (?:closed|reset) by|Disconnected from) authenticating user (.*) (\S+) port (\d+) \[preauth\]$`)
	sshAccepted = regexp.MustCompile(`^Accepted \S+ for (.*) from (\S+) port \d+(?: ssh2)?(?:: .*)?$`)

	dropbearBad = regexp.MustCompile(`^Bad (?:PAM )?password attempt for '(.*)' from (\S+)$`)
	// Pour un compte inexistant, l'adresse n'apparaît qu'à la fin de la connexion.
	dropbearUnknown = regexp.MustCompile(`^(?:Login attempt for nonexistent user(?: '.*')? from |Exit before auth from <)([^\s>]+)(?:>: .* - user 'is invalid')?$`)
	dropbearOK      = regexp.MustCompile(`^(?:Password|PAM password|Pubkey) auth succeeded for '(.*)' (?:with .* )?from (\S+)$`)

	pveFailed = regexp.MustCompile(`^authentication failure; rhost=(\S+) user=(.*?)(?: msg=.*)?$`)

	sambaAuth = regexp.MustCompile(`^Auth: \[.*?\] user \[.*?\]\\\[(.*)\] at \[.*\] with \[.*\] status \[(\w+)\] workstation \[.*\] remote host \[ipv[46]:([^\]]+)\]`)

	sudoFailed = regexp.MustCompile(`^\s*(\S+) : (?:\d+ incorrect password attempts?|user NOT in sudoers|command not allowed) ; `)

	dhcpAck = regexp.MustCompile(`^(?:\d+ )?DHCPACK\(\S+\) (\S+) ([0-9A-Fa-f:]{17})(?: (\S+))?`)

	isoTime = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\S+ `)
	bsdTime = regexp.MustCompile(`^[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d `)
	tagExpr = regexp.MustCompile(`^([^\s:\[]+)(?:\[\d+\])?:(?: |$)`)
)

// JournalTags liste les programmes compris par Message.
var JournalTags = []string{"sshd", "sshd-session", "dropbear", "pvedaemon", "pveproxy", "proxmox-backup-api", "proxmox-backup-proxy", "smbd", "smbd_audit", "sudo", "dnsmasq-dhcp"}

// Addr accepte les formes ip, ip:port, [ip]:port et ::ffff:ip.
func Addr(s string) (netip.Addr, bool) {
	if ip, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return ip.Unmap().WithZone(""), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().WithZone(""), true
	}
	return netip.Addr{}, false
}

// hostPort sépare toujours le port : Dropbear et Samba écrivent « ::1:4242 »,
// qui est aussi une adresse IPv6 valide.
func hostPort(s string) (netip.Addr, bool) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return netip.Addr{}, false
	}
	return Addr(s[:i])
}

// Syslog découpe une ligne RFC 3164, RFC 5424 ou de fichier rsyslog. host est
// vide si la ligne n'en contient pas (cas d'OpenWrt).
func Syslog(line string) (host, tag, msg string, ok bool) {
	line = strings.TrimRight(line, "\r\n\x00")
	if strings.HasPrefix(line, "<") {
		i := strings.IndexByte(line, '>')
		if i < 2 || i > 4 {
			return "", "", "", false
		}
		line = line[i+1:]
		if strings.HasPrefix(line, "1 ") {
			return rfc5424(line[2:])
		}
	}
	loc := isoTime.FindStringIndex(line)
	if loc == nil {
		loc = bsdTime.FindStringIndex(line)
	}
	if loc != nil {
		line = line[loc[1]:]
	}
	m := tagExpr.FindStringSubmatch(line)
	if m == nil {
		h, rest, found := strings.Cut(line, " ")
		if !found {
			return "", "", "", false
		}
		if m = tagExpr.FindStringSubmatch(rest); m == nil {
			return "", "", "", false
		}
		host, line = h, rest
	}
	return host, path.Base(m[1]), line[len(m[0]):], true
}

func rfc5424(s string) (host, tag, msg string, ok bool) {
	f := strings.SplitN(s, " ", 6) // date hôte programme pid msgid données+message
	if len(f) < 6 {
		return "", "", "", false
	}
	rest := f[5]
	if strings.HasPrefix(rest, "-") {
		rest = rest[1:]
	} else {
		inQuote := false
		end := 0
		for i := 0; i < len(rest); i++ {
			switch c := rest[i]; {
			case c == '\\' && inQuote:
				i++
			case c == '"':
				inQuote = !inQuote
			case c == ']' && !inQuote && (i+1 == len(rest) || rest[i+1] != '['):
				end = i + 1
			}
			if end > 0 {
				break
			}
		}
		if end == 0 {
			return "", "", "", false
		}
		rest = rest[end:]
	}
	if f[1] != "-" {
		host = f[1]
	}
	return host, path.Base(f[2]), strings.TrimPrefix(strings.TrimPrefix(rest, " "), "\ufeff"), true
}

// Message interprète le message d'un programme connu.
func Message(host, tag, msg string) (event.Event, bool) {
	ev := event.Event{Host: host}
	var addr, port string
	hasPort := false
	switch tag {
	case "sshd", "sshd-session":
		ev.Service = "ssh"
		if m := sshFailed.FindStringSubmatch(msg); m != nil {
			if m[1] == "publickey" { // un client légitime propose souvent plusieurs clés
				return ev, false
			}
			ev.Kind, ev.User, addr, port = event.AuthFail, m[2], m[3], m[4]
		} else if m := sshInvalid.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.User, addr, port, ev.Implied = event.AuthFail, m[1], m[2], m[3], true
		} else if m := sshClosed.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.User, addr, port, ev.Implied = event.AuthFail, m[1], m[2], m[3], true
		} else if m := sshAccepted.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.User, addr = event.AuthOK, m[1], m[2]
		}
	case "dropbear":
		ev.Service, hasPort = "ssh", true
		if m := dropbearBad.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.User, addr = event.AuthFail, m[1], m[2]
		} else if m := dropbearUnknown.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.User, addr, ev.Implied = event.AuthFail, "(inexistant)", m[1], strings.HasPrefix(msg, "Exit")
		} else if m := dropbearOK.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.User, addr = event.AuthOK, m[1], m[2]
		}
	case "pvedaemon", "pveproxy", "proxmox-backup-api", "proxmox-backup-proxy":
		ev.Service = "proxmox"
		if m := pveFailed.FindStringSubmatch(msg); m != nil {
			ev.Kind, addr, ev.User = event.AuthFail, m[1], m[2]
		}
	case "smbd":
		ev.Service, hasPort = "samba", true
		msg = strings.TrimSpace(msg)
		// Le nom d'utilisateur est répété après l'adresse : plusieurs « remote
		// host » signifient que l'un d'eux est forgé.
		if strings.Count(msg, "remote host [") != 1 {
			return ev, false
		}
		if m := sambaAuth.FindStringSubmatch(msg); m != nil {
			ev.User, addr = m[1], m[3]
			ev.Kind = event.AuthFail
			if m[2] == "NT_STATUS_OK" {
				ev.Kind = event.AuthOK
				if ev.User == "" || strings.EqualFold(ev.User, "ANONYMOUS LOGON") {
					return ev, false
				}
			}
		}
	case "smbd_audit":
		return sambaAudit(ev, msg)
	case "sudo":
		if m := sudoFailed.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.Service, ev.User = event.AuthFail, "sudo", event.Clean(m[1], 64)
			return ev, true
		}
		return ev, false
	case "dnsmasq-dhcp":
		if m := dhcpAck.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.Service, addr = event.Device, "dhcp", m[1]
			ev.MAC, ev.Name = strings.ToLower(m[2]), event.Clean(m[3], 64)
		}
	}
	if ev.Kind == 0 {
		return ev, false
	}
	get := Addr
	if hasPort {
		get = hostPort
	}
	ip, ok := get(addr)
	if !ok {
		return ev, false
	}
	ev.IP, ev.User = ip, event.Clean(ev.User, 64)
	if hasPort {
		ev.Session = addr
	} else if port != "" {
		ev.Session = addr + ":" + port
	}
	return ev, true
}

// sambaAudit lit le module full_audit tel qu'OMV le configure :
// utilisateur|adresse|machine|racine|partage|opération|ok|chemin[|nouveau chemin]
func sambaAudit(ev event.Event, msg string) (event.Event, bool) {
	f := strings.Split(strings.TrimSpace(msg), "|")
	if len(f) < 8 || f[6] != "ok" {
		return ev, false
	}
	ip, ok := Addr(f[1])
	if !ok {
		return ev, false
	}
	name := func(p string) string {
		return f[4] + "/" + strings.TrimPrefix(strings.TrimPrefix(p, f[3]), "/")
	}
	ev.Kind, ev.Service, ev.IP, ev.User = event.FileOp, "samba", ip, event.Clean(f[0], 64)
	switch f[5] {
	case "renameat", "rename":
		if len(f) != 9 {
			return ev, false
		}
		ev.Path, ev.NewPath = name(f[7]), name(f[8])
		if strings.Contains(ev.NewPath, "/.recycle/") { // corbeille d'OMV : c'est une suppression
			ev.NewPath = ""
		}
	case "unlinkat", "unlink":
		ev.Path = name(f[7])
	default:
		return ev, false
	}
	return ev, true
}

// Caddy lit une ligne du journal d'accès JSON.
func Caddy(host string, line []byte) (event.Event, bool) {
	var l struct {
		Status  int `json:"status"`
		Request *struct {
			ClientIP string              `json:"client_ip"`
			RemoteIP string              `json:"remote_ip"`
			Method   string              `json:"method"`
			Host     string              `json:"host"`
			URI      string              `json:"uri"`
			Headers  map[string][]string `json:"headers"`
		} `json:"request"`
	}
	if json.Unmarshal(line, &l) != nil || l.Request == nil {
		return event.Event{}, false
	}
	r := l.Request
	addr := r.ClientIP
	if addr == "" { // Caddy antérieur à 2.7
		addr = r.RemoteIP
	}
	ip, ok := Addr(addr)
	if !ok {
		return event.Event{}, false
	}
	ev := event.Event{Kind: event.HTTP, Service: "http", Host: host, IP: ip,
		Method: r.Method, Vhost: event.Clean(r.Host, 100), URI: r.URI, Status: l.Status}
	if ua := r.Headers["User-Agent"]; len(ua) > 0 {
		ev.UserAgent = ua[0]
	}
	return ev, true
}
