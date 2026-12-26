package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/loorisr/idslite/internal/ban"
	"github.com/loorisr/idslite/internal/event"
)

const password = "un-mot-de-passe-long"

type client struct {
	t *testing.T
	h http.Handler
	c *http.Cookie
}

// do envoie une requête comme Caddy ; header contient des paires nom, valeur.
func (c *client) do(method, path string, form url.Values, header ...string) *httptest.ResponseRecorder {
	c.t.Helper()
	r := httptest.NewRequest(method, "https://ids.lan"+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("X-Forwarded-For", "192.168.8.20")
	r.Header.Set("X-Forwarded-Proto", "https")
	for i := 0; i < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	if c.c != nil {
		r.AddCookie(c.c)
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	return w
}

func (c *client) login() {
	c.t.Helper()
	w := c.do("POST", "/login", url.Values{"password": {password}})
	if w.Code != http.StatusSeeOther || len(w.Result().Cookies()) != 1 {
		c.t.Fatalf("connexion : %d", w.Code)
	}
	c.c = w.Result().Cookies()[0]
}

func newClient(t *testing.T, alerts ...event.Alert) (*client, *Server, *ban.List) {
	list := ban.New([]netip.Prefix{netip.MustParsePrefix("198.51.100.7/32")}, nil)
	s := &Server{Password: password, Allowed: list.Protected, Bans: list.All, Blocked: list.Blocked,
		Login: func(netip.Addr, bool) {},
		State: func() State { return State{Host: "vm"} },
		Each: func(fn func(event.Alert)) error {
			for _, a := range alerts {
				fn(a)
			}
			return nil
		},
		Unban: func(ip netip.Addr) (string, error) {
			if !list.Remove(ip) {
				return "", errors.New("adresse non bloquée")
			}
			return "débloquée", nil
		}}
	return &client{t: t, h: s.Handler()}, s, list
}

func TestAccess(t *testing.T) {
	c, _, _ := newClient(t)
	for _, p := range []string{"/api/state", "/api/alerts", "/api/bans"} {
		if w := c.do("GET", p, nil); w.Code != http.StatusUnauthorized {
			t.Errorf("%s sans connexion : %d", p, w.Code)
		}
	}
	if w := c.do("POST", "/api/unban", url.Values{"ip": {"203.0.113.7"}}); w.Code != http.StatusUnauthorized {
		t.Errorf("déblocage sans connexion : %d", w.Code)
	}
	if w := c.do("GET", "/", nil); w.Header().Get("Location") != "/login" {
		t.Errorf("accueil sans connexion : %d", w.Code)
	}
	for _, p := range []string{"", "x", password + "x", strings.ToUpper(password)} {
		if w := c.do("POST", "/login", url.Values{"password": {p}}); w.Code != http.StatusUnauthorized || len(w.Result().Cookies()) != 0 {
			t.Errorf("mot de passe %q : %d", p, w.Code)
		}
	}
	c.login()
	if !c.c.HttpOnly || !c.c.Secure || c.c.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie mal protégé : %+v", c.c)
	}
	for _, p := range []string{"/", "/api/state", "/api/alerts", "/api/bans"} {
		if w := c.do("GET", p, nil); w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
			t.Errorf("%s : %d", p, w.Code)
		}
	}
	c.do("POST", "/logout", nil)
	if w := c.do("GET", "/api/state", nil); w.Code != http.StatusUnauthorized {
		t.Error("session encore valable après la déconnexion")
	}
}

func TestInternetRefused(t *testing.T) {
	c, _, _ := newClient(t)
	c.login()
	for from, want := range map[string]int{
		"192.168.8.20":                  200,
		"100.101.102.103":               200, // Tailscale
		"fd00::5":                       200,
		"198.51.100.7":                  200, // trusted
		"203.0.113.9":                   403,
		"2001:db8::1":                   403,
		"::ffff:203.0.113.9":            403,
		"192.168.8.20, 203.0.113.9":     403, // en-tête falsifié, Caddy ajoute la vraie adresse
		"203.0.113.9, 192.168.8.20":     403, // proxy de confiance sur le LAN
		"n'importe quoi":                403,
		"192.168.8.20,":                 403,
		"192.168.8.20, 192.168.8.21":    200,
		"192.168.8.20,203.0.113.9, ::1": 403,
	} {
		if w := c.do("GET", "/api/state", nil, "X-Forwarded-For", from); w.Code != want {
			t.Errorf("%s : %d au lieu de %d", from, w.Code, want)
		}
	}
}

func TestCrossSite(t *testing.T) {
	c, _, list := newClient(t)
	c.login()
	ip := netip.MustParseAddr("203.0.113.7")
	list.Add(ip, time.Hour, "test")
	form := url.Values{"ip": {ip.String()}}
	for _, h := range [][]string{{"Sec-Fetch-Site", "cross-site"}, {"Origin", "https://mechant.example"}} {
		if w := c.do("POST", "/api/unban", form, h...); w.Code != http.StatusForbidden || !list.Blocked(ip) {
			t.Errorf("%v accepté : %d", h, w.Code)
		}
	}
	if w := c.do("POST", "/api/unban", form, "Origin", "https://ids.lan"); w.Code != http.StatusOK || list.Blocked(ip) {
		t.Errorf("déblocage légitime refusé : %d", w.Code)
	}
	if w := c.do("POST", "/api/unban", form); w.Code != http.StatusNotFound {
		t.Errorf("second déblocage : %d", w.Code)
	}
}

func TestLoginLimit(t *testing.T) {
	c, s, _ := newClient(t)
	var mu sync.Mutex
	tries := 0
	s.Login = func(ip netip.Addr, ok bool) {
		mu.Lock()
		defer mu.Unlock()
		if tries++; ok || ip.String() != "192.168.8.20" {
			t.Errorf("tentative : %v %v", ip, ok)
		}
	}
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() { c.do("POST", "/login", url.Values{"password": {"faux"}}) })
	}
	wg.Wait()
	if tries != maxFailures {
		t.Errorf("%d mots de passe essayés en une minute", tries)
	}
	if w := c.do("POST", "/login", url.Values{"password": {password}}); w.Code != http.StatusTooManyRequests {
		t.Errorf("limite sans effet : %d", w.Code)
	}
	s.failures = []time.Time{time.Now().Add(-2 * time.Minute)}
	s.Login = func(netip.Addr, bool) {}
	c.login()
}

func TestAlerts(t *testing.T) {
	now := time.Now()
	c, _, list := newClient(t,
		event.Alert{Time: now.AddDate(0, 0, -200), Rule: "vieille", Title: "Vieille", Severity: event.Critical},
		event.Alert{Time: now.AddDate(0, 0, -3), Rule: "http-exploit", Title: "Exploit", IP: "203.0.113.7", Host: "vm"},
		event.Alert{Time: now.Add(-3 * time.Minute), Rule: "ssh-bruteforce", Title: "Force brute", IP: "192.168.8.2", Host: "pve", Severity: event.Warning},
		event.Alert{Time: now.Add(-2 * time.Minute), Rule: "ssh-bruteforce", Title: "Force brute", IP: "192.168.8.20", Host: "vm", Severity: event.Critical},
		event.Alert{Time: now.Add(-time.Minute), Rule: "new-container", Title: "Nouveau", Detail: "Socket DOCKER <b>", Host: "vm", Severity: event.Warning})
	c.login()
	list.Add(netip.MustParseAddr("203.0.113.7"), time.Hour, "test")
	get := func(q string) (r result) {
		t.Helper()
		w := c.do("GET", "/api/alerts?"+q, nil)
		if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
			t.Fatalf("%s : %d %v", q, w.Code, err)
		}
		return
	}
	for q, want := range map[string]string{
		"":                             "4 [1 2 1]",
		"days=1":                       "3 [0 2 1]",
		"min=warning":                  "3 [1 2 1]",
		"min=critical":                 "1 [1 2 1]",
		"host=vm":                      "3 [1 1 1]",
		"rule=ssh-bruteforce":          "2 [0 1 1]",
		"q=192.168.8.2":                "1 [0 1 0]", // et pas 192.168.8.20
		"q=192.168.8.0/24":             "2 [0 1 1]",
		"q=192.168":                    "2 [0 1 1]",
		"q=docker":                     "1 [0 1 0]",
		"q=docker&host=pve":            "0 [0 0 0]",
		"days=90&q=vieille":            "0 [0 0 0]",
		"days=-5&limit=abc":            "4 [1 2 1]",
		"days=999999999&limit=9999999": "4 [1 2 1]",
	} {
		r := get(q)
		if got := fmt.Sprint(r.Total, r.Counts); got != want {
			t.Errorf("%q : %s au lieu de %s", q, got, want)
		}
		sum := 0
		for _, b := range r.Buckets {
			sum += b.N[0] + b.N[1] + b.N[2]
		}
		if sum != r.Total {
			t.Errorf("%q : le graphique compte %d alertes sur %d", q, sum, r.Total)
		}
	}
	r := get("limit=2")
	if len(r.Alerts) != 2 || r.Alerts[0].Rule != "new-container" || r.Total != 4 {
		t.Errorf("dernières alertes : %+v", r.Alerts)
	}
	if fmt.Sprint(r.Hosts, r.RuleNames) != "[pve vm] [http-exploit new-container ssh-bruteforce]" {
		t.Error(r.Hosts, r.RuleNames)
	}
	for _, i := range r.IPs {
		if i.Local != strings.HasPrefix(i.Name, "192.") || i.Blocked != (i.Name == "203.0.113.7") {
			t.Errorf("%+v", i)
		}
	}
	if w := c.do("GET", "/api/alerts?min=haute", nil); w.Code != http.StatusBadRequest {
		t.Errorf("gravité inconnue : %d", w.Code)
	}
}

// TestPeriods vérifie les jours de changement d'heure.
func TestPeriods(t *testing.T) {
	paris, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Skip(err)
	}
	for _, now := range []time.Time{time.Date(2026, 3, 30, 0, 30, 0, 0, paris), time.Date(2026, 10, 26, 23, 59, 59, 0, paris)} {
		_, starts := periods(now, 7)
		if len(starts) != 7 {
			t.Fatal(len(starts))
		}
		for i, s := range starts {
			if s.Hour() != 0 || s.Day() != now.AddDate(0, 0, i-6).Day() {
				t.Errorf("%v : jour %d = %v", now, i, s)
			}
		}
		since, hours := periods(now, 1)
		if len(hours) != 25 || since.Before(hours[0]) || !since.Before(hours[1]) || now.Before(hours[24]) || !now.Before(hours[24].Add(time.Hour)) {
			t.Errorf("%v : %v … %v", now, hours[0], hours[24])
		}
	}
}
