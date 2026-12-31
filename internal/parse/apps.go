package parse

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/loorisr/idslite/internal/event"
)

// App reconnaît les connexions dans le log d'une application.
type App struct {
	Name string
	// NoBan : l'application recopie les retours à la ligne du nom d'utilisateur.
	// Un attaquant peut donc écrire de fausses lignes et désigner l'adresse d'un
	// autre : ces logs servent à alerter, pas à bloquer.
	NoBan bool
	parse func(line string) (ev event.Event, addr string, ok bool)
}

// Les expressions sont ancrées au début de la ligne. Sans cela, un texte choisi
// par l'attaquant (adresse demandée, navigateur) pourrait imiter un échec.
var apps = map[string]App{
	"adguardhome": {parse: failure(`^\S+ \S+ \[error\] webapi: http error host=\S+ method=POST url=/control/login status=403 ip=(?P<ip>\S+) err="invalid username or password"$`)},
	"audiobookshelf": {NoBan: true,
		parse: failure(`^\[[^\]]+\] ERROR: \[\w*Auth\] Failed login attempt for username "(?P<user>.*)" from ip (?P<ip>\S+) \([^()]*\)$`)},
	"authelia":      {parse: authelia},
	"forgejo":       {NoBan: true, parse: gitea},
	"gitea":         {NoBan: true, parse: gitea},
	"grafana":       {parse: failure(`^logger=context userId=\d+ orgId=\d+ uname=(?P<user>"(?:[^"\\]|\\.)*"|\S*) t=\S+ level=\w+ msg="Request Completed" method=POST path=\S*/login status=401 remote_addr=(?P<ip>\S+) `)},
	"homeassistant": {parse: failure(`^\S+ \S+ WARNING \(\w+\) \[homeassistant\.components\.http\.ban\] Login attempt or request with invalid authentication from \S+ \((?P<ip>[^\s()]+)\)\. Requested URL: `)},
	"immich":        {parse: failure(`^\[Nest\] \d+\s+- .{10,40}? WARN \[[^\]\s]*AuthService[^\]\s]*\] Failed login attempt for user (?P<user>\S+) from ip address (?P<ip>\S+)$`)},
	"jellyfin": {NoBan: true,
		parse: failure(`^\[[^\]]+\] \[\w+\] \[\d+\] Jellyfin\.Server\.Implementations\.Users\.UserManager: Authentication request for (?P<user>.*) has been denied \(IP: (?P<ip>\S+)\)\.$`)},
	"navidrome": {parse: navidrome},
	"nextcloud": {parse: nextcloud},
	"paperless": {NoBan: true,
		parse: failure("^\\[[^\\]]+\\] \\[INFO\\] \\[paperless\\.auth\\] Login failed for user `(?P<user>.*)` from (?:private )?IP `(?P<ip>[^`]+)`\\.$")},
	// L'utilisateur et l'en-tête sont écrits par repr() : pas de retour à la ligne possible.
	"radicale": {parse: radicale},
	"uptimekuma": {NoBan: true,
		parse: failure(`^\S+ \[AUTH\] WARN: (?:Incorrect username or password|(?P<second>Invalid token) provided) for user (?P<user>.*)\. IP=(?P<ip>\S+)$`)},
	"vaultwarden": {parse: failure(`^\[[^\]]+\]\[vaultwarden::[\w:]+\]\[ERROR\] (?:Username or password is incorrect\. Try again\. IP: (?P<ip>\S+)\. Username: (?P<user>.*)\.|Invalid admin token\. IP: (?P<ip>\S+)|(?P<second>Invalid TOTP code)! Server time: .* IP: (?P<ip>\S+))$`)},
}

// AppNames liste les applications connues.
func AppNames() []string {
	var out []string
	for n := range apps {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

var punctuation = strings.NewReplacer("-", "", "_", "", " ", "", ".", "")

// FindApp cherche une application par son nom, ou par le nom d'un conteneur
// comme « immich_server » ou « home-assistant ».
func FindApp(name string) (App, bool) {
	n := punctuation.Replace(strings.ToLower(name))
	for _, k := range AppNames() {
		if strings.Contains(n, k) {
			a := apps[k]
			a.Name = k
			return a, true
		}
	}
	return App{}, false
}

// CustomApp utilise l'expression de l'utilisateur : groupe « ip » obligatoire,
// « user » facultatif.
func CustomApp(name, expr string) (App, error) {
	re, err := regexp.Compile(expr)
	if err != nil {
		return App{}, err
	}
	if re.SubexpIndex("ip") < 0 {
		return App{}, fmt.Errorf("il faut un groupe (?P<ip>...)")
	}
	return App{Name: name, NoBan: true, parse: failure(expr)}, nil
}

// Parse renvoie l'événement contenu dans la ligne, s'il y en a un.
func (a App) Parse(host, line string) (event.Event, bool) {
	if a.parse == nil {
		return event.Event{}, false
	}
	ev, addr, ok := a.parse(line)
	if !ok {
		return event.Event{}, false
	}
	ip, ok := Addr(addr)
	if !ok {
		return event.Event{}, false
	}
	ev.Host, ev.Service, ev.App, ev.IP, ev.User, ev.NoBan = host, a.Name, true, ip, event.Clean(ev.User, 64), a.NoBan
	return ev, true
}

// failure construit la lecture d'un échec de connexion. Le groupe « second »
// indique un échec du second facteur.
func failure(expr string) func(string) (event.Event, string, bool) {
	re := regexp.MustCompile(expr)
	return func(line string) (event.Event, string, bool) {
		m := re.FindStringSubmatch(line)
		if m == nil {
			return event.Event{}, "", false
		}
		ev, addr := event.Event{Kind: event.AuthFail}, ""
		for i, n := range re.SubexpNames() {
			if m[i] == "" {
				continue
			}
			switch n {
			case "ip":
				addr = m[i]
			case "user":
				ev.User = m[i]
			case "second":
				ev.SecondFactor = true
			}
		}
		return ev, addr, true
	}
}

var (
	autheliaText = regexp.MustCompile(`^time="[^"]*" level=\w+ msg="((?:[^"\\]|\\.)*)"(?: error="(?:[^"\\]|\\.)*"| error=\S+)? method=\S+ path=\S+ remote_ip="?([0-9A-Fa-f.:]+)"?(?: |$)`)
	autheliaMsg  = regexp.MustCompile(`^(Unsuccessful|Successful) (\w+) authentication attempt (?:made )?by user '(.*?)'(?: and they are banned until .*)?$`)
)

// authelia lit les formats text et json. Les connexions réussies n'y figurent
// qu'avec log.level: debug.
func authelia(line string) (ev event.Event, addr string, ok bool) {
	var l struct {
		Msg string `json:"msg"`
		IP  string `json:"remote_ip"`
	}
	if strings.HasPrefix(line, "{") {
		if json.Unmarshal([]byte(line), &l) != nil {
			return ev, "", false
		}
	} else if m := autheliaText.FindStringSubmatch(line); m != nil {
		l.Msg, l.IP = m[1], m[2]
	}
	m := autheliaMsg.FindStringSubmatch(l.Msg)
	if m == nil {
		return ev, "", false
	}
	ev.Kind, ev.User = event.AuthFail, m[3]
	if ev.SecondFactor = m[2] != "1FA" && m[2] != "Passkey"; m[1] == "Successful" {
		ev.Kind = event.AuthOK
	}
	return ev, l.IP, true
}

var (
	giteaFail = regexp.MustCompile(`^\S+ \S+ \S*auth\.go:\d+:SignInPost\(\) \[W\] (?:\[\w+\] )?Failed authentication attempt for (.*)$`)
	giteaFrom = regexp.MustCompile(` from (\S+:\d+): `)
)

// gitea répète le nom d'utilisateur après l'adresse. Chaque fausse adresse qu'il
// contient apparaît donc des deux côtés de la vraie, qui est au milieu.
func gitea(line string) (ev event.Event, addr string, ok bool) {
	m := giteaFail.FindStringSubmatch(line)
	if m == nil {
		return ev, "", false
	}
	all := giteaFrom.FindAllStringSubmatchIndex(m[1], -1)
	if len(all)%2 == 0 {
		return ev, "", false
	}
	mid := all[len(all)/2]
	ev.Kind, ev.User = event.AuthFail, m[1][:mid[0]]
	return ev, m[1][mid[2]:mid[3]], true
}

var (
	navidromeFail = regexp.MustCompile(`^time="[^"]*" level=warning msg="Unsuccessful login" request="((?:[^"\\]|\\.)*)" requestId=\S+ username=(.*)$`)
	navidromeIP   = regexp.MustCompile(`(?i)X-Forwarded-For:\[([^\]]*)\]`)
)

// navidrome n'écrit l'adresse que dans la copie des en-têtes de la requête. Si
// elle y figure plusieurs fois, l'une d'elles est forgée.
func navidrome(line string) (ev event.Event, addr string, ok bool) {
	m := navidromeFail.FindStringSubmatch(line)
	if m == nil {
		return ev, "", false
	}
	ips := navidromeIP.FindAllStringSubmatch(m[1], -1)
	if len(ips) != 1 {
		return ev, "", false
	}
	list := strings.Split(ips[0][1], ",") // Caddy ajoute la vraie adresse à la fin
	ev.Kind, ev.User = event.AuthFail, strings.Trim(m[2], `"`)
	return ev, strings.TrimSpace(list[len(list)-1]), true
}

var radicaleFail = regexp.MustCompile(`^\[[^\]]+\] \[[^\]]+\] \[WARNING\] Failed login attempt from '?([0-9A-Fa-f.:]+)'?(?: \(forwarded for ['"]([^'"]*)['"]\))?: (?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)") \(`)

// radicale répond aux agendas par des 401 normaux avant chaque connexion : seul
// son log distingue un mauvais mot de passe.
func radicale(line string) (ev event.Event, addr string, ok bool) {
	m := radicaleFail.FindStringSubmatch(line)
	if m == nil {
		return ev, "", false
	}
	addr = m[1]
	if m[2] != "" { // Caddy ajoute la vraie adresse à la fin
		list := strings.Split(m[2], ",")
		addr = strings.TrimSpace(list[len(list)-1])
	}
	ev.Kind, ev.User = event.AuthFail, m[3]+m[4]
	return ev, addr, true
}

func nextcloud(line string) (ev event.Event, addr string, ok bool) {
	var l struct {
		Remote  string `json:"remoteAddr"`
		Message string `json:"message"`
	}
	if json.Unmarshal([]byte(line), &l) != nil {
		return ev, "", false
	}
	user, found := strings.CutPrefix(l.Message, "Login failed: ")
	if !found {
		return ev, "", false
	}
	if i := strings.LastIndex(user, " (Remote IP: "); i >= 0 {
		user = user[:i]
	}
	ev.Kind, ev.User = event.AuthFail, user
	return ev, l.Remote, true
}
