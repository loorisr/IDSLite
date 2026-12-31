package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/loorisr/idslite/internal/event"
)

type memory struct {
	mu sync.Mutex
	m  map[string][]byte
}

func newMemory() *memory { return &memory{m: map[string][]byte{}} }

func (s *memory) Load(name string, v any) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[name] != nil && json.Unmarshal(s.m[name], v) == nil
}

func (s *memory) Save(name string, v any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[name], _ = json.Marshal(v)
}

type central struct {
	*Server
	addr string
	got  chan string
	srv  *http.Server
}

func (c *central) serve(t *testing.T) {
	var l net.Listener
	var err error
	for range 50 { // le port peut mettre un instant à se libérer
		if l, err = net.Listen("tcp", c.addr); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	c.addr = l.Addr().String()
	c.srv = &http.Server{Handler: c.Handler()}
	go c.srv.Serve(c.Listener(l))
	t.Cleanup(func() { c.srv.Close() })
}

func newCentral(t *testing.T, st State) *central {
	c := &central{addr: "127.0.0.1:0", got: make(chan string, 2000)}
	c.Server = &Server{Host: "vm", Allowed: event.IsLocal, State: st,
		Receive: func(a event.Alert, notify bool) {
			c.got <- fmt.Sprintf("%s|%s|%s|%s|ban=%s|notify=%t", a.Host, a.Rule, a.IP, a.Detail, a.Ban, notify)
		},
		Raise: func(a event.Alert) { c.got <- "raise|" + a.Host + "|" + a.Title }}
	if err := c.Open(); err != nil {
		t.Fatal(err)
	}
	return c
}

func expect(t *testing.T, ch chan string, want string) {
	t.Helper()
	select {
	case s := <-ch:
		if !strings.Contains(s, want) {
			t.Errorf("reçu %q, attendu %q", s, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("rien reçu, attendu %q", want)
	}
}

func none(t *testing.T, ch chan string) {
	t.Helper()
	select {
	case s := <-ch:
		t.Errorf("inattendu : %q", s)
	case <-time.After(100 * time.Millisecond):
	}
}

func newClient(to string, k Key, st State) (*Client, chan string, func() error) {
	local := make(chan string, 100)
	var mu sync.Mutex
	var health error
	c := &Client{To: to, Key: k, State: st, Snapshot: func() Report { return Report{Host: "raspberrypi", Problems: []string{"journal : absent"}} },
		Fallback: func(_ context.Context, a event.Alert) bool { local <- a.Rule; return true },
		Health:   func(err error) { mu.Lock(); defer mu.Unlock(); health = err },
		every:    50 * time.Millisecond, retry: 20 * time.Millisecond, grace: 60 * time.Millisecond, outage: 500 * time.Millisecond}
	c.Start()
	return c, local, func() error { mu.Lock(); defer mu.Unlock(); return health }
}

// TestOutage suit un agent avant, pendant et après une panne de la machine
// centrale, avec redémarrage des deux côtés.
func TestOutage(t *testing.T) {
	st, agentState := newMemory(), newMemory()
	s := newCentral(t, st)
	s.serve(t)
	k, err := s.Add("pi4")
	if err != nil {
		t.Fatal(err)
	}
	if k, err = ParseKey(k.String()); err != nil {
		t.Fatal(err)
	}
	c, local, health := newClient(s.addr, k, agentState)
	ctx, cancel := context.WithCancel(t.Context())
	go c.Run(ctx)
	c.Alert(event.Alert{Time: time.Now(), Severity: event.Critical, Rule: "ssh-bruteforce", Host: "raspberrypi", IP: "203.0.113.7", Detail: "a\nb\x1b[1m", Ban: time.Hour})
	expect(t, s.got, "pi4 (raspberrypi)|ssh-bruteforce|203.0.113.7|a\nb[1m|ban=1h0m0s|notify=true")
	if m := s.Machines(); len(m) != 1 || m[0].Seen.IsZero() || m[0].Problems[0] != "journal : absent" {
		t.Errorf("%+v", m)
	}

	// Attendre l'accusé de réception : s'il se perdait, l'agent renverrait
	// l'alerte, ce qui est voulu mais n'est pas testé ici.
	for range 500 {
		c.mu.Lock()
		n := len(c.outbox)
		c.mu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.srv.Close() // panne
	c.Alert(event.Alert{Time: time.Now(), Severity: event.Critical, Rule: "critique"})
	c.Alert(event.Alert{Time: time.Now(), Severity: event.Warning, Rule: "simple"})
	expect(t, local, "critique")
	expect(t, local, "central-unreachable")
	none(t, local) // une seule fois
	if health() == nil {
		t.Error("la panne devrait être signalée")
	}
	cancel()

	c, local, health = newClient(s.addr, k, agentState) // redémarrage des deux machines
	go c.Run(t.Context())
	s = &central{addr: s.addr, got: s.got, Server: newCentral(t, st).Server}
	s.Receive = func(a event.Alert, notify bool) { s.got <- fmt.Sprintf("%s notify=%t", a.Rule, notify) }
	s.serve(t)
	expect(t, s.got, "critique notify=false")
	expect(t, s.got, "simple notify=true")
	none(t, s.got)
	none(t, local)
	if err := health(); err != nil {
		t.Error(err)
	}

	s.Remove("pi4")
	expect(t, local, "central-unreachable")
	if err := health(); err == nil || !strings.Contains(err.Error(), "clé refusée") {
		t.Error(err)
	}
}

// Un agent qui n'a pas pu prévenir lui-même, faute de canal ou d'Internet, laisse
// la machine centrale le faire à son retour.
func TestFailedFallback(t *testing.T) {
	st := newMemory()
	s := newCentral(t, st)
	s.serve(t)
	k, err := s.Add("pi4")
	if err != nil {
		t.Fatal(err)
	}
	s.srv.Close()
	c, _, _ := newClient(s.addr, k, newMemory())
	tried := make(chan string, 100)
	c.Fallback = func(_ context.Context, a event.Alert) bool { tried <- a.Rule; return a.Rule == "partie" }
	go c.Run(t.Context())
	c.Alert(event.Alert{Time: time.Now(), Severity: event.Critical, Rule: "partie"})
	c.Alert(event.Alert{Time: time.Now(), Severity: event.Critical, Rule: "perdue"})
	for _, want := range []string{"partie", "perdue", "perdue"} { // seule l'alerte en échec est réessayée
		expect(t, tried, want)
	}
	s = &central{addr: s.addr, got: s.got, Server: newCentral(t, st).Server}
	s.Receive = func(a event.Alert, notify bool) { s.got <- fmt.Sprintf("%s notify=%t", a.Rule, notify) }
	s.serve(t)
	expect(t, s.got, "partie notify=false")
	expect(t, s.got, "perdue notify=true")
}

func TestAccess(t *testing.T) {
	s := newCentral(t, newMemory())
	s.serve(t)
	k, err := s.Add("pi4")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"pi4", "VM", "", "a b", "../x", strings.Repeat("a", 33)} {
		if _, err := s.Add(n); err == nil {
			t.Errorf("nom accepté : %q", n)
		}
	}
	send := func(k Key) error {
		c, _, _ := newClient(s.addr, k, newMemory())
		_, err := c.send(t.Context())
		return err
	}
	if err := send(k); err != nil {
		t.Error(err)
	}
	wrong := k
	wrong.secret[0]++
	if err := send(wrong); err == nil || !strings.Contains(err.Error(), "401") {
		t.Error("mauvais secret : ", err)
	}
	fake := k // une autre machine se fait passer pour la machine centrale
	fake.server[0]++
	if err := send(fake); err == nil || !strings.Contains(err.Error(), "attendue") {
		t.Error("mauvaise machine centrale : ", err)
	}
	if _, err := ParseKey("court"); err == nil {
		t.Error("clé tronquée acceptée")
	}
	s.mu.Lock()
	saved, _ := json.Marshal(s.saved)
	s.mu.Unlock()
	if strings.Contains(string(saved), k.bearer()) {
		t.Error("le secret de l'agent est conservé en clair")
	}
	s.Server.Allowed = func(netip.Addr) bool { return false }
	s.srv.Close()
	s.serve(t)
	if err := send(k); err == nil || strings.Contains(err.Error(), "401") {
		t.Error("connexion depuis Internet acceptée : ", err)
	}
}

// Une machine piratée ne doit ni noyer la machine centrale ni fausser l'historique.
func TestHostileAgent(t *testing.T) {
	s := newCentral(t, newMemory())
	now := time.Now()
	s.now = func() time.Time { return now }
	if _, err := s.Add("pi4"); err != nil {
		t.Fatal(err)
	}
	var last event.Alert
	n := 0
	s.Receive = func(a event.Alert, _ bool) { last = a; n++ }
	s.report("pi4", Report{Host: "vm", Problems: make([]string, 500), Sources: make([]event.Source, 500), Alerts: []Alert{{ID: "1", For: 9999 * time.Hour,
		Alert: event.Alert{Time: now.Add(99 * time.Hour), Severity: 9, Host: "vm", IP: "pas une adresse", Title: strings.Repeat("t\n", 500), Detail: strings.Repeat("x\n", 5000), Banned: true}}}})
	if last.Host != "pi4 (vm)" || !last.Time.Equal(now) || last.Severity != event.Critical || last.IP != "" || last.Banned || last.Ban != maxBan ||
		len(last.Title) > 130 || len(last.Detail) > 100 {
		t.Errorf("%+v", last)
	}
	if m := s.Machines()[0]; len(m.Problems) != 20 || len(m.Sources) != maxSources {
		t.Error("état non borné")
	}
	s.report("pi4", Report{Alerts: []Alert{{ID: "1"}}})
	if n != 1 {
		t.Error("alerte reçue deux fois")
	}
	for i := range 2 * maxPerHour {
		s.report("pi4", Report{Alerts: []Alert{{ID: fmt.Sprint("x", i)}}})
	}
	if n != maxPerHour {
		t.Error("alertes acceptées : ", n)
	}
	expect(t, s.got, "Trop d'alertes")
	none(t, s.got)
	now = now.Add(61 * time.Minute)
	s.report("pi4", Report{Alerts: []Alert{{ID: "suite"}}})
	if n != maxPerHour+1 {
		t.Error("l'agent devrait être de nouveau écouté")
	}
}

func TestSilence(t *testing.T) {
	st := newMemory()
	s := newCentral(t, st)
	now := time.Now()
	s.now = func() time.Time { return now }
	s.Add("pi4")
	s.Add("jamais-vu")
	s.report("pi4", Report{})
	now = now.Add(4 * time.Minute)
	s.Check()
	none(t, s.got)
	now = now.Add(2 * time.Minute)
	s.Check()
	s.Check()
	expect(t, s.got, "raise|pi4|Machine muette")
	none(t, s.got)

	s = newCentral(t, st) // toujours muette après un redémarrage : ne pas le répéter
	s.now = func() time.Time { return now }
	now = now.Add(time.Hour)
	s.Check()
	none(t, s.got)
	s.report("pi4", Report{})
	expect(t, s.got, "raise|pi4|Machine de retour")
}
