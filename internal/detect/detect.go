// Package detect applique des règles à fenêtre glissante aux événements.
package detect

import (
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/loorisr/idslite/internal/event"
)

const (
	maxKeys     = 10000 // suivi borné : un attaquant ne doit pas pouvoir remplir la RAM
	maxLogins   = 5000
	cooldown    = time.Hour
	valueLength = 120
)

// Rule déclenche une alerte quand Threshold valeurs arrivent dans Window pour
// une même source.
type Rule struct {
	Name      string
	Enabled   bool
	Threshold int
	Window    time.Duration
	Ban       time.Duration
	Severity  event.Severity // source sur Internet
	Local     event.Severity // source interne : une machine du LAN qui attaque est probablement compromise
	Distinct  bool           // ne compter que les valeurs différentes

	title string
	match func(*event.Event) (string, bool)
}

func authFail(service string) func(*event.Event) (string, bool) {
	return func(e *event.Event) (string, bool) {
		return e.User, e.Kind == event.AuthFail && e.Service == service
	}
}

// Noms des règles qui ne passent pas par une fenêtre glissante.
const (
	LoginAfterBruteforce = "login-after-bruteforce"
	NewLoginIP           = "new-login-ip"
)

// DefaultRules renvoie les règles intégrées. canaries contient les noms des
// fichiers pièges.
func DefaultRules(canaries []string) []Rule {
	const (
		info, warn, crit = event.Info, event.Warning, event.Critical
		m, h             = time.Minute, time.Hour
	)
	return []Rule{
		{Name: "ssh-bruteforce", Threshold: 6, Window: 5 * m, Ban: 4 * h, Severity: warn, Local: crit,
			title: "Force brute SSH", match: authFail("ssh")},
		{Name: "proxmox-bruteforce", Threshold: 5, Window: 5 * m, Ban: 4 * h, Severity: warn, Local: crit,
			title: "Force brute sur l'interface Proxmox", match: authFail("proxmox")},
		{Name: "samba-bruteforce", Threshold: 10, Window: 5 * m, Ban: 4 * h, Severity: warn, Local: crit,
			title: "Force brute Samba", match: authFail("samba")},
		{Name: "app-bruteforce", Threshold: 5, Window: 5 * m, Ban: 4 * h, Severity: warn, Local: warn,
			title: "Force brute sur une application", match: matchApp},
		{Name: "second-factor", Threshold: 3, Window: 10 * m, Ban: 4 * h, Severity: crit, Local: warn,
			title: "Mot de passe connu, second facteur refusé", match: matchSecondFactor},
		{Name: "web-bruteforce", Threshold: 5, Window: 5 * m, Severity: warn, Local: warn,
			title: "Force brute sur l'interface IDSLite", match: authFail("web")},
		{Name: "sudo-failure", Threshold: 1, Window: m, Severity: warn, Local: warn,
			title: "Échec sudo", match: authFail("sudo")},
		{Name: "http-bruteforce", Threshold: 10, Window: 5 * m, Ban: 4 * h, Severity: warn, Local: warn,
			title: "Force brute sur une page de connexion", match: matchHTTPLogin},
		{Name: "http-probing", Threshold: 15, Window: m, Ban: 4 * h, Severity: info, Local: warn, Distinct: true,
			title: "Exploration de pages inexistantes", match: matchProbing},
		{Name: "http-sensitive-files", Threshold: 3, Window: 5 * m, Ban: 4 * h, Severity: info, Local: warn, Distinct: true,
			title: "Recherche de fichiers sensibles", match: matchSensitive},
		{Name: "http-exploit", Threshold: 1, Window: m, Ban: 24 * h, Severity: info, Local: crit,
			title: "Tentative d'exploitation web", match: matchExploit},
		{Name: "http-scanner", Threshold: 1, Window: m, Ban: 24 * h, Severity: info, Local: warn,
			title: "Outil de scan web", match: matchScanner},
		{Name: "ransomware-canary", Threshold: 1, Window: m, Severity: crit, Local: crit,
			title: "RANSOMWARE POSSIBLE : fichier piège touché", match: matchCanary(canaries)},
		{Name: "ransomware-rename", Threshold: 10, Window: m, Severity: crit, Local: crit, Distinct: true,
			title: "RANSOMWARE POSSIBLE : extensions changées en série", match: matchExtension},
		{Name: "samba-mass-delete", Threshold: 100, Window: m, Severity: warn, Local: warn, Distinct: true,
			title: "Suppression massive de fichiers", match: matchDelete},
		{Name: LoginAfterBruteforce, Severity: crit, Local: crit, title: "Connexion RÉUSSIE après une force brute"},
		{Name: NewLoginIP, Severity: warn, Local: info, title: "Connexion depuis une nouvelle adresse"},
	}
}

func matchApp(e *event.Event) (string, bool) {
	return account(e), e.App && e.Kind == event.AuthFail && !e.SecondFactor
}

func matchSecondFactor(e *event.Event) (string, bool) {
	return account(e), e.App && e.Kind == event.AuthFail && e.SecondFactor
}

func account(e *event.Event) string {
	if e.User == "" {
		return e.Service
	}
	return e.Service + " (" + e.User + ")"
}

func matchCanary(names []string) func(*event.Event) (string, bool) {
	return func(e *event.Event) (string, bool) {
		return e.Path, e.Kind == event.FileOp && (slices.Contains(names, path.Base(e.Path)) || e.NewPath != "" && slices.Contains(names, path.Base(e.NewPath)))
	}
}

// temporary couvre les renommages normaux : enregistrement par Office,
// téléchargements, synchronisation, copies de sauvegarde, rotation.
var temporary = regexp.MustCompile(`(?i)^\.(?:te?mp|part(?:ial)?~?|crdownload|download|bak|old|orig|sw[op]|lock|filepart|\d+|gz)$`)

// matchExtension retient a.docx -> a.docx.xyz et a.docx -> 9f3c.xyz.
func matchExtension(e *event.Event) (string, bool) {
	if e.Kind != event.FileOp || e.NewPath == "" {
		return "", false
	}
	from, to, name := path.Ext(e.Path), path.Ext(e.NewPath), path.Base(e.Path)
	if from == "" || to == "" || strings.EqualFold(from, to) || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "~") ||
		temporary.MatchString(from) || temporary.MatchString(to) {
		return "", false
	}
	return e.Path + " -> " + to, true
}

func matchDelete(e *event.Event) (string, bool) {
	return e.Path, e.Kind == event.FileOp && e.NewPath == ""
}

// matchHTTPLogin se limite à POST : navigateurs, WebDAV et applications mobiles
// reçoivent normalement un premier 401 en GET ou PROPFIND. Le code 429 vient des
// applications qui limitent elles-mêmes les essais.
func matchHTTPLogin(e *event.Event) (string, bool) {
	return e.Vhost + pathOf(e.URI), e.Kind == event.HTTP && e.Method == "POST" && (e.Status == 401 || e.Status == 403 || e.Status == 429)
}

func matchProbing(e *event.Event) (string, bool) {
	if e.Kind != event.HTTP || (e.Status != 404 && e.Status != 403 && e.Status != 400) {
		return "", false
	}
	p := pathOf(e.URI)
	return p, !assets.MatchString(p)
}

var (
	assets    = regexp.MustCompile(`(?i)\.(?:css|js|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|mp4|webm|m3u8|ts|vtt)$`)
	sensitive = regexp.MustCompile(`(?i)(?:/\.(?:env|git|svn|hg|aws|ssh|docker|kube|htpasswd|htaccess|vscode|DS_Store|npmrc|bash_history)(?:[./]|$)|/wp-config|/phpinfo|/server-status$|/id_(?:rsa|ed25519)|/(?:backup|dump|database|db)\.(?:sql|zip|tar|gz|tgz|bak)|/(?:config|settings|credentials|secrets)\.(?:php|json|ya?ml|ini|bak)(?:\.\w+)?$|/actuator/(?:env|heapdump))`)
	// adminPages existent peut-être vraiment ici : y travailler n'est pas une attaque.
	adminPages = regexp.MustCompile(`(?i)(?:/wp-(?:login|admin)|/xmlrpc\.php|/(?:phpmyadmin|pma|adminer))`)
	exploit    = regexp.MustCompile(`(?i)(?:\$\{(?:jndi|\$\{|lower:|env:)|(?:\.\.[/\\]){2,}|/etc/(?:passwd|shadow)|/cgi-bin/.*(?:/bin/(?:ba)?sh|cmd=(?:[\w.-]*[^\w.&-]|(?:id|ls|ps|cat|env|whoami|uname|ifconfig|reboot)(?:&|$)))|/phpunit/.*eval-stdin\.php|union(?:\s|\+|/\*.*?\*/)+(?:all\s+)?select\b|(?:;|\||&&|\x60|\$\()\s*(?:wget|curl|nc|bash|sh)\s|php://(?:input|filter)|/boaform/admin/formLogin|allow_url_include|\bcmd\.exe\b|/hnap1|/shell\?cd)`)
	scanners   = regexp.MustCompile(`(?i)\b(?:sqlmap|nikto|nuclei|masscan|zgrab|gobuster|dirbuster|dirsearch|feroxbuster|ffuf|wfuzz|wpscan|nmap|hydra|acunetix|nessus|openvas|l9explore|l9tcpid)\b`)
)

func matchSensitive(e *event.Event) (string, bool) {
	if e.Kind != event.HTTP {
		return "", false
	}
	p := pathOf(e.URI)
	if e.Status >= 400 && adminPages.MatchString(p) {
		return p, true
	}
	// L'interface d'un NAS QNAP lit le config.json de chacune de ses applications.
	return p, sensitive.MatchString(p) && !strings.HasPrefix(p, "/cgi-bin/qpkg/")
}

func matchExploit(e *event.Event) (string, bool) {
	if e.Kind != event.HTTP {
		return "", false
	}
	uri := decode(e.URI)
	at := exploit.FindStringIndex(uri)
	if at == nil {
		return e.URI, exploit.MatchString(e.UserAgent)
	}
	if at[1] <= valueLength {
		return e.URI, true
	}
	// Montrer l'attaque, pas le remplissage qui la précède.
	return event.Clean(uri, 30) + " " + strings.ToValidUTF8(uri[max(0, at[0]-10):], ""), true
}

func matchScanner(e *event.Event) (string, bool) {
	return e.UserAgent, e.Kind == event.HTTP && scanners.MatchString(e.UserAgent)
}

func pathOf(uri string) string {
	p, _, _ := strings.Cut(uri, "?") // la requête peut contenir des jetons : ne pas la recopier
	return unescape(p)
}

// decode retire deux niveaux d'encodage (%252e%252e%252f).
func decode(s string) string {
	for range 2 {
		s = unescape(strings.ReplaceAll(s, "+", " "))
	}
	return s
}

// unescape décode les %xx et laisse les séquences invalides telles quelles. Avec
// net/url, une seule d'entre elles, même hors sujet, empêcherait de lire le reste.
func unescape(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if c, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(c))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

type trackKey struct{ rule, source string }

type hit struct {
	at      time.Time
	value   string
	session string
	implied bool
}

type track struct {
	hits   []hit
	mute   time.Time // pas de nouvelle alerte avant cette date
	recent time.Time // une connexion réussie avant cette date suit une attaque
	until  time.Time // oubli possible après cette date
}

// Engine conserve l'état des règles. Il est sûr en accès concurrent.
type Engine struct {
	mu     sync.Mutex
	rules  []Rule
	login  map[string]Rule // règles hors fenêtre
	tracks map[trackKey]*track
	known  map[string]bool // connexions déjà vues : service|hôte|adresse
	dirty  bool

	// Skip écarte un événement HTTP d'une adresse déjà bloquée, dont les
	// refus sont eux aussi journalisés par Caddy.
	Skip func(netip.Addr) bool
	// Local indique les adresses de la maison. L'IPv6 du LAN est publique : seule
	// la configuration permet de la reconnaître.
	Local func(netip.Addr) bool
	now   func() time.Time
}

func New(rules []Rule, knownLogins []string) *Engine {
	e := &Engine{login: map[string]Rule{}, tracks: map[trackKey]*track{}, known: map[string]bool{}, now: time.Now}
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if r.match == nil {
			e.login[r.Name] = r
		} else {
			e.rules = append(e.rules, r)
		}
	}
	for _, k := range knownLogins {
		e.known[k] = true
	}
	return e
}

// KnownLogins renvoie l'état à sauvegarder, et false s'il n'a pas changé.
func (e *Engine) KnownLogins() ([]string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.dirty {
		return nil, false
	}
	e.dirty = false
	out := make([]string, 0, len(e.known))
	for k := range e.known {
		out = append(out, k)
	}
	slices.Sort(out)
	return out, true
}

// Process évalue un événement et renvoie les alertes déclenchées.
func (e *Engine) Process(ev event.Event) []event.Alert {
	if ev.Kind == event.HTTP && e.Skip != nil && e.Skip(ev.IP) {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	source := ev.Host + "/" + ev.User // sudo n'a pas d'adresse
	if ev.IP.IsValid() {
		source = event.Key(ev.IP).String()
	}
	if ev.Kind == event.AuthOK {
		return e.success(ev, source, now)
	}
	var out []event.Alert
	for i := range e.rules {
		r := &e.rules[i]
		v, ok := r.match(&ev)
		if !ok {
			continue
		}
		if values := e.hit(r, source, &ev, event.Clean(v, valueLength), now); values != nil {
			out = append(out, r.alert(&ev, now, describe(r, values), e.local(ev.IP)))
		}
	}
	return out
}

func (r *Rule) alert(ev *event.Event, now time.Time, detail string, local bool) event.Alert {
	a := event.Alert{Time: now, Rule: r.Name, Severity: r.Severity, Host: ev.Host, Title: r.title, Detail: detail, Ban: r.Ban}
	if ev.Kind == event.FileOp {
		a.Detail += "\nUtilisateur Samba : " + ev.User
	}
	if ev.App && docker.Contains(ev.IP) {
		a.Detail += "\nAdresse interne à Docker : l'application ne voit pas celle du visiteur, voir le README."
	}
	if ev.NoBan && a.Ban > 0 {
		a.Ban = 0
		if !local {
			a.Detail += "\nPas de blocage automatique : l'adresse peut être falsifiée dans ce log, voir le README."
		}
	}
	if ev.IP.IsValid() {
		a.IP = ev.IP.String()
		if local {
			a.Severity = r.Local
		}
	}
	return a
}

// docker est la plage où Docker crée ses réseaux par défaut.
var docker = netip.MustParsePrefix("172.16.0.0/12")

func describe(r *Rule, values []string) string {
	seen := slices.Clone(values)
	slices.Sort(seen)
	seen = slices.Compact(seen)
	seen = slices.DeleteFunc(seen, func(s string) bool { return s == "" })
	more := ""
	if len(seen) > 5 {
		more = fmt.Sprintf(" (+%d)", len(seen)-5)
		seen = seen[:5]
	}
	list := strings.Join(seen, ", ") + more
	if r.Threshold == 1 {
		return list
	}
	return fmt.Sprintf("%d fois en moins de %s : %s", len(values), shortDuration(r.Window), list)
}

func shortDuration(d time.Duration) string {
	s := d.String()
	s = strings.TrimSuffix(s, "0s")
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func (e *Engine) local(ip netip.Addr) bool {
	return event.IsLocal(ip) || e.Local != nil && e.Local(ip)
}

// hit enregistre une valeur et renvoie celles de la fenêtre si le seuil est
// atteint.
func (e *Engine) hit(r *Rule, source string, ev *event.Event, value string, now time.Time) []string {
	k := trackKey{r.Name, source}
	t := e.tracks[k]
	if t == nil {
		if len(e.tracks) >= maxKeys {
			e.evict(now)
		}
		t = &track{}
		e.tracks[k] = t
	}
	if now.Before(t.mute) {
		return nil
	}
	same := func(h hit) bool { return ev.Session != "" && h.session == ev.Session }
	if ev.Implied && slices.ContainsFunc(t.hits, same) {
		return nil
	}
	t.hits = slices.DeleteFunc(t.hits, func(h hit) bool {
		return now.Sub(h.at) > r.Window || (r.Distinct && h.value == value) || (h.implied && same(h))
	})
	t.hits = append(t.hits, hit{now, value, ev.Session, ev.Implied})
	if t.until = now.Add(r.Window); t.until.Before(t.recent) {
		t.until = t.recent
	}
	if len(t.hits) < r.Threshold {
		return nil
	}
	values := make([]string, len(t.hits))
	for i, h := range t.hits {
		values[i] = h.value
	}
	t.hits, t.mute = nil, now.Add(cooldown)
	t.recent, t.until = t.mute, t.mute
	// Un blocage plus court doit pouvoir être renouvelé dès qu'il expire.
	if r.Ban > 0 && r.Ban < cooldown && !ev.NoBan && !e.local(ev.IP) {
		t.mute = now.Add(r.Ban)
	}
	return values
}

// evict libère au moins un dixième des entrées : les périmées, sinon
// n'importe lesquelles.
func (e *Engine) evict(now time.Time) {
	for k, t := range e.tracks {
		if now.After(t.until) {
			delete(e.tracks, k)
		}
	}
	for k := range e.tracks {
		if len(e.tracks) <= maxKeys*9/10 {
			return
		}
		delete(e.tracks, k)
	}
}

func (e *Engine) success(ev event.Event, source string, now time.Time) []event.Alert {
	var out []event.Alert
	detail := fmt.Sprintf("%s, utilisateur %s", ev.Service, ev.User)
	if r, ok := e.login[LoginAfterBruteforce]; ok {
		rule := ev.Service + "-bruteforce"
		if ev.App {
			rule = "app-bruteforce"
		}
		if t := e.tracks[trackKey{rule, source}]; t != nil && now.Before(t.recent) {
			out = append(out, r.alert(&ev, now, detail, e.local(ev.IP)))
		}
	}
	k := ev.Service + "|" + ev.Host + "|" + source
	if r, ok := e.login[NewLoginIP]; ok && !e.known[k] {
		if len(e.known) >= maxLogins {
			for old := range e.known {
				delete(e.known, old)
				break
			}
		}
		e.known[k], e.dirty = true, true
		out = append(out, r.alert(&ev, now, detail, e.local(ev.IP)))
	}
	return out
}
