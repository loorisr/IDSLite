// Package event définit les types échangés entre les sources, le moteur et les notifications.
package event

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

type Kind int

const (
	AuthFail Kind = iota + 1
	AuthOK
	HTTP
	Device
	FileOp
)

// Event est une ligne de log normalisée.
type Event struct {
	Kind    Kind
	Host    string // machine d'origine
	Service string // ssh, proxmox, samba, sudo, http, dhcp
	IP      netip.Addr
	User    string

	App          bool // vient du log d'une application
	SecondFactor bool // le mot de passe était bon, pas le second facteur
	NoBan        bool // adresse falsifiable : alerter sans bloquer

	// Session identifie la connexion, si elle est connue. Implied marque une ligne
	// qui accompagne souvent un échec déjà écrit pour la même connexion : elle ne
	// compte que si elle est seule.
	Session string
	Implied bool

	Method, Vhost, URI, UserAgent string
	Status                        int

	MAC, Name string

	Path, NewPath string // partage/chemin ; NewPath vide pour une suppression
}

type Severity int

const (
	Info Severity = iota
	Warning
	Critical
)

var severityNames = [...]string{"info", "warning", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return severityNames[s]
}

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func (s *Severity) UnmarshalText(b []byte) error {
	for i, n := range severityNames {
		if strings.EqualFold(n, string(b)) {
			*s = Severity(i)
			return nil
		}
	}
	return fmt.Errorf("sévérité inconnue %q (info, warning ou critical)", b)
}

// Alert est ce qui est enregistré et, selon sa sévérité, notifié.
type Alert struct {
	Time     time.Time     `json:"time"`
	Severity Severity      `json:"severity"`
	Rule     string        `json:"rule"`
	Host     string        `json:"host,omitempty"`
	IP       string        `json:"ip,omitempty"`
	Title    string        `json:"title"`
	Detail   string        `json:"detail,omitempty"`
	Banned   bool          `json:"banned,omitempty"`
	Ban      time.Duration `json:"-"` // durée de blocage demandée par la règle
}

// Source est une origine de logs.
type Source struct {
	Name  string    `json:"name"`
	Host  string    `json:"host,omitempty"`
	Lines int       `json:"lines"` // depuis le dernier résumé quotidien
	Last  time.Time `json:"last,omitzero"`
}

// Clean retire les caractères de contrôle et borne la longueur : les logs
// contiennent du texte choisi par l'attaquant.
func Clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + "…"
	}
	return s
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// IsLocal indique une adresse interne (LAN, loopback, Tailscale/CGNAT).
func IsLocal(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || cgnat.Contains(ip)
}

// Key regroupe une IP avec celles que le même attaquant contrôle : /32 en IPv4,
// /64 en IPv6.
func Key(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap().WithZone("")
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	p, _ := ip.Prefix(bits)
	return p
}
