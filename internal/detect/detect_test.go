package detect

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/loorisr/idslite/internal/event"
)

type clock struct{ t time.Time }

func newEngine() (*Engine, *clock) {
	rules := DefaultRules([]string{"!piege.docx"})
	for i := range rules {
		rules[i].Enabled = true
	}
	e, c := New(rules, nil), &clock{time.Unix(1e9, 0)}
	e.now = func() time.Time { return c.t }
	return e, c
}

func fail(ip string) event.Event {
	return event.Event{Kind: event.AuthFail, Service: "ssh", Host: "vm", User: "root", IP: netip.MustParseAddr(ip)}
}

func get(ip, uri string, status int) event.Event {
	return event.Event{Kind: event.HTTP, Service: "http", Host: "vm", Method: "GET", URI: uri, Status: status, IP: netip.MustParseAddr(ip)}
}

func names(as []event.Alert) (out []string) {
	for _, a := range as {
		out = append(out, a.Rule)
	}
	return
}

func TestBruteforce(t *testing.T) {
	e, c := newEngine()
	for i := range 5 {
		if a := e.Process(fail("203.0.113.1")); a != nil {
			t.Fatalf("alerte au bout de %d échecs", i+1)
		}
	}
	a := e.Process(fail("203.0.113.1"))
	if len(a) != 1 || a[0].Rule != "ssh-bruteforce" || a[0].Severity != event.Warning || a[0].Ban != 4*time.Hour {
		t.Fatalf("%+v", a)
	}
	for range 50 {
		if a := e.Process(fail("203.0.113.1")); a != nil {
			t.Fatal("alerte répétée pendant l'attaque")
		}
	}
	// Une connexion réussie juste après est critique.
	ok := fail("203.0.113.1")
	ok.Kind = event.AuthOK
	if got := e.Process(ok); len(got) != 2 || got[0].Rule != LoginAfterBruteforce || got[0].Severity != event.Critical {
		t.Fatalf("%v", names(got))
	}
	// L'attaque qui dure est rappelée au bout d'une heure.
	c.t = c.t.Add(61 * time.Minute)
	n := 0
	for range 6 {
		n += len(e.Process(fail("203.0.113.1")))
	}
	if n != 1 {
		t.Errorf("%d alertes après une heure", n)
	}
}

// Une tentative SSH écrit souvent deux lignes, avant ou après l'échec lui-même.
func TestOneFailurePerAttempt(t *testing.T) {
	line := func(port int, implied bool) event.Event {
		ev := fail("203.0.113.1")
		ev.Session, ev.Implied = fmt.Sprint("203.0.113.1:", port), implied
		return ev
	}
	for name, attempt := range map[string][]bool{"utilisateur inconnu": {true, false}, "utilisateur connu": {false, true}, "sans mot de passe": {true}} {
		e, _ := newEngine()
		for i := range 6 {
			n := 0
			for _, implied := range attempt {
				n += len(e.Process(line(i, implied)))
			}
			if (n == 1) != (i == 5) {
				t.Errorf("%s : %d alertes après %d tentatives", name, n, i+1)
			}
		}
	}
	e, _ := newEngine() // plusieurs mots de passe dans la même connexion
	n := len(e.Process(line(1, true)))
	for range 5 {
		n += len(e.Process(line(1, false)))
	}
	if n != 0 || len(e.Process(line(1, false))) != 1 {
		t.Error("chaque mot de passe refusé doit compter une fois")
	}
}

// Un blocage plus court que le délai entre deux alertes est renouvelé dès qu'il
// expire, et une connexion réussie ensuite reste critique pendant une heure.
func TestShortBan(t *testing.T) {
	attack := func(ip string) (at []int, e *Engine, c *clock) {
		e, c = newEngine()
		for i := range e.rules {
			e.rules[i].Ban = 10 * time.Minute
		}
		for m := range 31 {
			for range 6 {
				if e.Process(fail(ip)) != nil {
					at = append(at, m)
				}
			}
			c.t = c.t.Add(time.Minute)
		}
		return at, e, c
	}
	at, e, c := attack("203.0.113.1")
	if fmt.Sprint(at) != "[0 10 20 30]" {
		t.Errorf("alertes aux minutes %v", at)
	}
	if at, _, _ := attack("192.168.8.20"); fmt.Sprint(at) != "[0]" { // jamais bloquée : ne pas répéter
		t.Errorf("LAN : alertes aux minutes %v", at)
	}
	c.t = c.t.Add(40 * time.Minute)
	ok := fail("203.0.113.1")
	ok.Kind = event.AuthOK
	if a := e.Process(ok); len(a) != 2 || a[0].Rule != LoginAfterBruteforce {
		t.Errorf("%v", names(a))
	}
}

func TestExploitExcerpt(t *testing.T) {
	e, _ := newEngine()
	a := e.Process(get("203.0.113.5", "/?a="+strings.Repeat("a", 5000)+"&f=../../etc/passwd", 200))
	if len(a) != 1 || !strings.Contains(a[0].Detail, "../../etc/passwd") || len(a[0].Detail) > 200 {
		t.Errorf("%+v", a)
	}
}

func BenchmarkLongURI(b *testing.B) {
	ev := get("203.0.113.5", "/?a="+strings.Repeat("%41b", 60000), 200)
	b.SetBytes(int64(len(ev.URI)))
	for b.Loop() {
		matchExploit(&ev)
	}
}

func TestSlowFailuresAreIgnored(t *testing.T) {
	e, c := newEngine()
	for range 100 {
		if a := e.Process(fail("203.0.113.1")); a != nil {
			t.Fatal("alerte alors que les échecs sont espacés")
		}
		c.t = c.t.Add(70 * time.Second)
	}
}

func TestLocalAttackerIsCritical(t *testing.T) {
	e, _ := newEngine()
	var a []event.Alert
	for range 6 {
		a = append(a, e.Process(fail("192.168.8.20"))...)
	}
	if len(a) != 1 || a[0].Severity != event.Critical {
		t.Errorf("%+v", a)
	}
}

// L'IPv6 du LAN est publique : sans cela, une machine compromise passerait pour
// un scan venu d'Internet, qui n'est pas notifié.
func TestHomeIPv6IsLocal(t *testing.T) {
	home := netip.MustParsePrefix("2001:db8:1:2::/64")
	for ip, want := range map[string]event.Severity{"2001:db8:1:2::9": event.Critical, "2001:db8:1:3::9": event.Info, "192.168.8.20": event.Critical} {
		e, _ := newEngine()
		e.Local = home.Contains
		if a := e.Process(get(ip, "/cgi-bin/x/bin/sh", 404)); len(a) != 1 || a[0].Severity != want {
			t.Errorf("%s : %+v", ip, a)
		}
	}
}

func TestIPv6AttackerRotatesAddress(t *testing.T) {
	e, _ := newEngine()
	n := 0
	for i := range 6 {
		n += len(e.Process(fail(fmt.Sprintf("2001:db8:1:2::%x", i+1))))
	}
	if n != 1 {
		t.Errorf("%d alertes pour un même /64", n)
	}
}

func TestNewLoginOnce(t *testing.T) {
	e, _ := newEngine()
	ok := fail("192.168.8.20")
	ok.Kind = event.AuthOK
	if a := e.Process(ok); len(a) != 1 || a[0].Severity != event.Info {
		t.Fatalf("%+v", a)
	}
	if a := e.Process(ok); a != nil {
		t.Fatalf("%+v", a)
	}
	known, changed := e.KnownLogins()
	if !changed || len(known) != 1 {
		t.Fatal(known, changed)
	}
	if a := New(DefaultRules([]string{"!piege.docx"}), known).Process(ok); a != nil {
		t.Error("connexion oubliée après redémarrage")
	}
}

func TestHTTP(t *testing.T) {
	ip := "203.0.113.5"
	tests := []struct {
		name string
		evs  []event.Event
		want string
	}{
		{"même page 404 répétée", repeat(50, func(int) event.Event { return get(ip, "/absent", 404) }), "[]"},
		{"interface d'un NAS QNAP", []event.Event{get(ip, "/cgi-bin/qid/qlicenseRequest.cgi?sid=qmp&cmd=get_installed_license_list&_dc=17", 200),
			get(ip, "/cgi-bin/qpkg/A/config.json", 200), get(ip, "/cgi-bin/qpkg/B/config.json", 200), get(ip, "/cgi-bin/qpkg/C/config.json", 200)}, "[]"},
		{"commande dans cgi-bin", []event.Event{get(ip, "/cgi-bin/luci?cmd=cat+/etc/hosts", 404)}, "[http-exploit]"},
		{"commande courte dans cgi-bin", []event.Event{get(ip, "/cgi-bin/t.cgi?cmd=id&x=1", 404)}, "[http-exploit]"},
		{"essais refusés par l'application", repeat(10, func(int) event.Event { ev := get(ip, "/api/login", 429); ev.Method = "POST"; return ev }), "[http-bruteforce]"},
		{"images manquantes", repeat(50, func(i int) event.Event { return get(ip, fmt.Sprintf("/i/%d.PNG", i), 404) }), "[]"},
		{"exploration", repeat(20, func(i int) event.Event { return get(ip, fmt.Sprintf("/p%d", i), 404) }), "[http-probing]"},
		{"fichiers sensibles", []event.Event{get(ip, "/.env", 404), get(ip, "/.git/config", 404), get(ip, "/wp-login.php", 404)}, "[http-sensitive-files]"},
		{"un seul fichier sensible", repeat(9, func(int) event.Event { return get(ip, "/.env", 404) }), "[]"},
		{"401 WebDAV normal", repeat(50, func(int) event.Event { e := get(ip, "/dav", 401); e.Method = "PROPFIND"; return e }), "[]"},
		{"connexion web", repeat(12, func(int) event.Event { e := get(ip, "/login", 401); e.Method = "POST"; return e }), "[http-bruteforce]"},
		{"traversée encodée deux fois", []event.Event{get(ip, "/a?f=%252e%252e%252f%252e%252e%252fetc%252fhosts", 200)}, "[http-exploit]"},
		{"log4shell dans l'agent", []event.Event{func() event.Event { e := get(ip, "/", 200); e.UserAgent = "${jndi:ldap://x}"; return e }()}, "[http-exploit]"},
		{"injection SQL", []event.Event{get(ip, "/?id=1+UNION+ALL+SELECT+1", 200)}, "[http-exploit]"},
		{"encodage invalide ailleurs dans l'adresse", []event.Event{get(ip, "/?f=%2e%2e%2f%2e%2e%2fetc%2fhosts&z=%zz&y=%", 200)}, "[http-exploit]"},
		{"attaque après un long remplissage", []event.Event{get(ip, "/?a="+strings.Repeat("a", 20000)+"%2&f=..%2f..%2fetc/hosts", 200)}, "[http-exploit]"},
		{"fichier sensible, encodage invalide", []event.Event{get(ip, "/%2eenv", 404), get(ip, "/%zz/%2egit/config", 404), get(ip, "/wp%2dconfig.php", 200)}, "[http-sensitive-files]"},
		{"pages d'administration absentes", []event.Event{get(ip, "/wp-login.php", 404), get(ip, "/phpmyadmin/", 403), get(ip, "/xmlrpc.php", 404)}, "[http-sensitive-files]"},
		{"scanner", []event.Event{func() event.Event { e := get(ip, "/", 200); e.UserAgent = "Mozilla/5.0 zgrab/0.x"; return e }()}, "[http-scanner]"},
		// Trafic légitime courant.
		{"recherche en anglais", []event.Event{get(ip, "/search?q=credit+union+selection&x=how+to+select+a+union", 200)}, "[]"},
		{"nextcloud", []event.Event{get(ip, "/remote.php/dav/files/loris/a..b/config.json.txt", 207), get(ip, "/ocs/v2.php/apps/x?format=json", 200), get(ip, "/index.php/apps/files/?dir=/&fileid=3", 200)}, "[]"},
		{"administration de WordPress", []event.Event{get(ip, "/wp-login.php", 200), get(ip, "/wp-login.php", 302), get(ip, "/wp-admin/", 200), get(ip, "/wp-admin/edit.php", 200), get(ip, "/wp-admin/post.php?post=1", 200), get(ip, "/phpmyadmin/index.php", 200)}, "[]"},
		{"pourcentage dans une recherche", []event.Event{get(ip, "/search?q=100%&r=50%+off", 200)}, "[]"},
		{"let's encrypt", []event.Event{get(ip, "/.well-known/acme-challenge/x", 404), get(ip, "/.well-known/carddav", 301), get(ip, "/.well-known/caldav", 301)}, "[]"},
		{"home assistant", []event.Event{get(ip, "/api/websocket", 101), get(ip, "/api/config/config_entries", 200), get(ip, "/static/translations/config/fr.json", 200)}, "[]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, _ := newEngine()
			var got []event.Alert
			for _, ev := range tt.evs {
				got = append(got, e.Process(ev)...)
			}
			if fmt.Sprint(names(got)) != tt.want {
				t.Errorf("%+v, attendu %s", got, tt.want)
			}
		})
	}
}

func TestRansomware(t *testing.T) {
	file := func(from, to string) event.Event {
		return event.Event{Kind: event.FileOp, Service: "samba", Host: "omv", User: "loris", IP: netip.MustParseAddr("192.168.8.20"), Path: from, NewPath: to}
	}
	each := func(n int, from, to string) []event.Event {
		return repeat(n, func(i int) event.Event {
			e := file(fmt.Sprintf(from, i), "")
			if to != "" {
				e.NewPath = fmt.Sprintf(to, i)
			}
			return e
		})
	}
	tests := []struct {
		name string
		evs  []event.Event
		want string
	}{
		{"extension ajoutée", each(12, "docs/%d.docx", "docs/%d.docx.lockbit"), "[ransomware-rename]"},
		{"nom entièrement remplacé", each(12, "docs/%d.docx", "docs/a9f%d.basta"), "[ransomware-rename]"},
		{"copie chiffrée puis suppression", each(120, "docs/%d.docx", ""), "[samba-mass-delete]"},
		{"piège renommé", []event.Event{file("docs/!piege.docx", "docs/!piege.docx.x")}, "[ransomware-canary]"},
		{"piège supprimé", []event.Event{file("docs/!piege.docx", "")}, "[ransomware-canary]"},
		// Usages normaux.
		{"tri de photos", each(200, "photos/IMG_%d.JPG", "photos/2026/vacances-%d.jpg"), "[]"},
		{"Office", append(each(50, "docs/%d.docx", "docs/%d.tmp"), each(50, "docs/%d.tmp", "docs/%d.docx")...), "[]"},
		{"téléchargements", each(50, "dl/%d.iso.part", "dl/%d.iso"), "[]"},
		{"synchronisation", each(50, "s/.syncthing.%d.pdf.tmp", "s/%d.pdf"), "[]"},
		{"petit dossier supprimé", each(60, "vieux/%d.txt", ""), "[]"},
		{"quelques conversions", each(5, "m/%d.md", "m/%d.txt"), "[]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, _ := newEngine()
			var got []event.Alert
			for _, ev := range tt.evs {
				got = append(got, e.Process(ev)...)
			}
			if fmt.Sprint(names(got)) != tt.want {
				t.Errorf("%+v, attendu %s", got, tt.want)
			}
		})
	}
}

func repeat(n int, fn func(int) event.Event) (out []event.Event) {
	for i := range n {
		out = append(out, fn(i))
	}
	return
}

func TestTrackingIsBounded(t *testing.T) {
	e, _ := newEngine()
	for i := range 3 * maxKeys {
		e.Process(fail(netip.AddrFrom4([4]byte{11, byte(i >> 16), byte(i >> 8), byte(i)}).String()))
	}
	if len(e.tracks) > maxKeys {
		t.Errorf("%d entrées", len(e.tracks))
	}
}

func TestApps(t *testing.T) {
	e, _ := newEngine()
	send := func(n int, ip string, ev event.Event) (out []event.Alert) {
		ev.Host, ev.IP, ev.App = "vm", netip.MustParseAddr(ip), true
		for range n {
			out = append(out, e.Process(ev)...)
		}
		return out
	}
	fail := event.Event{Kind: event.AuthFail, Service: "authelia", User: "loris"}
	if a := send(5, "203.0.113.50", fail); len(a) != 1 || a[0].Rule != "app-bruteforce" || a[0].Ban != 4*time.Hour || a[0].IP != "203.0.113.50" || !strings.Contains(a[0].Detail, "authelia (loris)") {
		t.Errorf("%+v", a)
	}
	if a := send(1, "203.0.113.50", event.Event{Kind: event.AuthOK, Service: "authelia", User: "loris"}); len(a) != 2 || a[0].Rule != LoginAfterBruteforce {
		t.Errorf("%+v", a)
	}
	second := fail
	second.SecondFactor = true
	if a := send(3, "203.0.113.51", second); len(a) != 1 || a[0].Rule != "second-factor" || a[0].Severity != event.Critical {
		t.Errorf("%+v", a)
	}
	forged := fail
	forged.NoBan = true
	if a := send(5, "203.0.113.52", forged); len(a) != 1 || a[0].Ban != 0 || !strings.Contains(a[0].Detail, "Pas de blocage") {
		t.Errorf("%+v", a)
	}
	if a := send(5, "172.18.0.1", fail); len(a) != 1 || !strings.Contains(a[0].Detail, "Docker") {
		t.Errorf("%+v", a)
	}
}
