package ban

import (
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestNeverBlocksProtected(t *testing.T) {
	l := New([]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, nil)
	// Les listes publiques comme FireHOL contiennent les réseaux privés.
	rs, err := parseList(strings.NewReader("10.0.0.0/8\n192.168.0.0/16\n203.0.113.0/24\n"))
	if err != nil {
		t.Fatal(err)
	}
	m := merge(rs)
	l.public.Store(&m)
	for _, a := range []string{"192.168.1.1", "10.1.1.1", "127.0.0.1", "100.100.1.1", "fd00::1", "fe80::1", "203.0.113.9"} {
		if l.Add(ip(a), time.Hour, "x") || l.Blocked(ip(a)) {
			t.Errorf("%s bloquée", a)
		}
	}
}

func TestBanLifecycle(t *testing.T) {
	l := New(nil, nil)
	l.Add(ip("198.51.100.1"), time.Hour, "x")
	l.Add(ip("198.51.100.2"), -time.Hour, "expiré")
	l.Add(ip("2001:db8:1:2::1"), time.Hour, "x")
	for a, want := range map[string]bool{"198.51.100.1": true, "198.51.100.2": false, "198.51.100.3": false, "2001:db8:1:2:ffff::9": true, "2001:db8:1:3::1": false} {
		if got := l.Blocked(ip(a)); got != want {
			t.Errorf("%s : %v", a, got)
		}
	}
	if !l.Changed() || l.Changed() {
		t.Error("Changed doit être vrai une seule fois")
	}
	if again := New(nil, l.All()); !again.Blocked(ip("198.51.100.1")) {
		t.Error("blocage perdu au redémarrage")
	}
	if !l.Remove(ip("198.51.100.1")) || l.Blocked(ip("198.51.100.1")) {
		t.Error("déblocage sans effet")
	}
}

func TestPublicList(t *testing.T) {
	rs, err := parseList(strings.NewReader("# titre\n; note\n198.51.100.0/24 ; SBL1\n198.51.100.128/25\n1.2.3.4\n0.0.0.0/0\ntexte\n2001:db8::/32\n"))
	if err != nil {
		t.Fatal(err)
	}
	m := merge(rs)
	l := New(nil, nil)
	l.public.Store(&m)
	if l.PublicSize() != 3 {
		t.Errorf("%v", m)
	}
	for a, want := range map[string]bool{"198.51.100.0": true, "198.51.100.255": true, "198.51.101.0": false, "198.51.99.255": false, "1.2.3.4": true, "1.2.3.5": false, "2001:db8:5::1": true, "2001:db9::": false, "9.9.9.9": false} {
		if got := l.Blocked(ip(a)); got != want {
			t.Errorf("%s : %v", a, got)
		}
	}
	if _, err := parseList(strings.NewReader("<html>erreur</html>")); err == nil {
		t.Error("page HTML acceptée comme liste")
	}
}

func TestHandler(t *testing.T) {
	l := New(nil, nil)
	l.Add(ip("198.51.100.1"), time.Hour, "x")
	for header, want := range map[string]int{"198.51.100.1": 403, "::ffff:198.51.100.1": 403, "198.51.100.2": 200, "": 200, "x": 200} {
		r := httptest.NewRequest("GET", "/check", nil)
		r.Header.Set(Header, header)
		r.Header.Set("X-Forwarded-For", "198.51.100.1")
		w := httptest.NewRecorder()
		l.Handler().ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%q : %d", header, w.Code)
		}
	}
}
