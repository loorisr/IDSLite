package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/loorisr/idslite/internal/event"
)

const (
	maxAgents  = 32
	maxPerHour = 500 // alertes acceptées par agent
	maxBan     = 30 * 24 * time.Hour
	rememberID = 1000
)

var validName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$`)

// Server reçoit les rapports des agents.
type Server struct {
	Host    string                           // nom de la machine centrale
	Allowed func(netip.Addr) bool            // réseau local ou adresse de confiance
	Receive func(a event.Alert, notify bool) // alerte d'un agent
	Raise   func(event.Alert)                // alerte au sujet d'un agent
	State   State                            //
	now     func() time.Time                 // remplacé par les tests

	cert    tls.Certificate
	print   [32]byte
	started time.Time

	mu    sync.Mutex
	saved struct {
		Key    []byte             `json:"key"` // graine de la clé Ed25519
		Agents map[string]*member `json:"agents"`
	}
}

// member est un agent autorisé.
type member struct {
	Hash   string    `json:"hash"` // SHA-256 du secret, jamais le secret
	Added  time.Time `json:"added"`
	Seen   time.Time `json:"seen,omitzero"`
	Silent bool      `json:"silent,omitempty"`

	last    Report
	ids     []string // dernières alertes reçues
	hour    time.Time
	count   int
	flooded bool
}

// Machine décrit un agent pour l'affichage.
type Machine struct {
	Name     string         `json:"name"`
	Added    time.Time      `json:"added"`
	Seen     time.Time      `json:"seen,omitzero"`
	Started  time.Time      `json:"started,omitzero"`
	Silent   bool           `json:"silent"`
	Problems []string       `json:"problems"`
	Sources  []event.Source `json:"-"`
}

// Open charge les agents autorisés, et crée la clé de la machine centrale au
// premier démarrage.
func (s *Server) Open() error {
	if s.now == nil {
		s.now = time.Now
	}
	s.started = s.now()
	s.State.Load("agents", &s.saved)
	if s.saved.Agents == nil {
		s.saved.Agents = map[string]*member{}
	}
	if len(s.saved.Key) != ed25519.SeedSize {
		if len(s.saved.Agents) > 0 {
			return errors.New("agents.json : clé illisible, restaurer ce fichier ou le supprimer et ajouter de nouveau les agents")
		}
		s.saved.Key = make([]byte, ed25519.SeedSize)
		rand.Read(s.saved.Key)
		s.State.Save("agents", s.saved)
	}
	var err error
	s.cert, s.print, err = identity(ed25519.NewKeyFromSeed(s.saved.Key))
	return err
}

// Listener chiffre l et ferme les connexions venues d'Internet avant tout échange.
func (s *Server) Listener(l net.Listener) net.Listener {
	return tls.NewListener(&localOnly{Listener: l, allowed: s.Allowed}, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{s.cert}})
}

type localOnly struct {
	net.Listener
	allowed func(netip.Addr) bool
	logged  time.Time
}

func (l *localOnly) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil && l.allowed(ap.Addr().Unmap().WithZone("")) {
			return c, nil
		}
		if time.Since(l.logged) > time.Minute {
			l.logged = time.Now()
			slog.Warn("agent refusé : adresse ni locale ni dans trusted", "addr", c.RemoteAddr())
		}
		c.Close()
	}
}

func hash(secret []byte) string {
	h := sha256.Sum256(secret)
	return hex.EncodeToString(h[:])
}

// Add autorise un agent et renvoie sa clé, qui n'est pas conservée.
func (s *Server) Add(name string) (Key, error) {
	k := Key{server: s.print}
	if !validName.MatchString(name) {
		return k, errors.New("nom invalide : 32 caractères au plus, lettres, chiffres, point, tiret")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saved.Agents[name] != nil || strings.EqualFold(name, s.Host) {
		return k, fmt.Errorf("%s existe déjà", name)
	}
	if len(s.saved.Agents) >= maxAgents {
		return k, fmt.Errorf("%d agents au maximum", maxAgents)
	}
	rand.Read(k.secret[:])
	s.saved.Agents[name] = &member{Hash: hash(k.secret[:]), Added: s.now()}
	s.State.Save("agents", s.saved)
	return k, nil
}

func (s *Server) Remove(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.saved.Agents[name]
	if ok {
		delete(s.saved.Agents, name)
		s.State.Save("agents", s.saved)
	}
	return ok
}

// Machines renvoie les agents par ordre alphabétique.
func (s *Server) Machines() []Machine {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Machine{}
	for n, m := range s.saved.Agents {
		out = append(out, Machine{Name: n, Added: m.Added, Seen: m.Seen, Started: m.last.Started, Silent: m.Silent,
			Problems: append([]string{}, m.last.Problems...), Sources: m.last.Sources})
	}
	slices.SortFunc(out, func(a, b Machine) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Handler ne répond qu'à POST /report, et ne renvoie jamais de contenu utile.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /report", func(w http.ResponseWriter, r *http.Request) {
		name := s.authenticate(r)
		if name == "" {
			http.Error(w, "clé refusée", http.StatusUnauthorized)
			return
		}
		var rep Report
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxReport)).Decode(&rep); err != nil || len(rep.Alerts) > maxBatch {
			http.Error(w, "rapport invalide", http.StatusBadRequest)
			return
		}
		s.report(name, rep)
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func (s *Server) authenticate(r *http.Request) string {
	v, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil || len(b) != 32 {
		return ""
	}
	h := hash(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	for n, m := range s.saved.Agents {
		if m.Hash == h {
			return n
		}
	}
	return ""
}

// report enregistre l'état d'un agent et transmet ses alertes. Une machine
// piratée peut envoyer n'importe quoi : tout est nettoyé et borné.
func (s *Server) report(name string, r Report) {
	now := s.now()
	origin := name
	if h := event.Clean(r.Host, 64); h != "" && !strings.EqualFold(h, name) {
		origin = name + " (" + h + ")"
	}
	r.Problems = r.Problems[:min(len(r.Problems), 20)]
	for i := range r.Problems {
		r.Problems[i] = event.Clean(r.Problems[i], 300)
	}
	r.Sources = r.Sources[:min(len(r.Sources), maxSources)]
	for i := range r.Sources {
		o := &r.Sources[i]
		o.Name, o.Host, o.Lines = event.Clean(o.Name, 200), event.Clean(o.Host, 64), max(o.Lines, 0)
	}
	alerts := r.Alerts
	r.Alerts = nil

	s.mu.Lock()
	m := s.saved.Agents[name]
	if m == nil { // retiré entre-temps
		s.mu.Unlock()
		return
	}
	back := m.Silent
	first := m.Seen.IsZero()
	quiet := now.Sub(m.Seen)
	m.Seen, m.Silent, m.last = now, false, r
	if now.Sub(m.hour) > time.Hour {
		m.hour, m.count, m.flooded = now, 0, false
	}
	var accepted []Alert
	flood := false
	for _, a := range alerts {
		if a.ID = event.Clean(a.ID, 64); slices.Contains(m.ids, a.ID) {
			continue
		}
		if m.count++; m.count > maxPerHour {
			flood = flood || !m.flooded
			m.flooded = true
			continue
		}
		if m.ids = append(m.ids, a.ID); len(m.ids) > rememberID {
			m.ids = slices.Delete(m.ids, 0, len(m.ids)-rememberID)
		}
		accepted = append(accepted, a)
	}
	if back || first {
		s.State.Save("agents", s.saved)
	}
	s.mu.Unlock()

	if first {
		slog.Info("agent connecté", "name", name)
	}
	if back {
		s.Raise(event.Alert{Time: now, Severity: event.Info, Rule: "silent-agent", Host: name, Title: "Machine de retour",
			Detail: "Nouvelles reçues après " + quiet.Round(time.Minute).String() + " de silence."})
	}
	for _, a := range accepted {
		s.Receive(sanitize(a, origin, now), !a.Notified)
	}
	if flood {
		s.Raise(event.Alert{Time: now, Severity: event.Critical, Rule: "agent-flood", Host: name, Title: "Trop d'alertes d'un agent",
			Detail: fmt.Sprintf("Plus de %d alertes en une heure. Les suivantes sont ignorées jusqu'à la fin de l'heure, mais restent sur la machine (idslite alerts).", maxPerHour)})
	}
}

func sanitize(a Alert, origin string, now time.Time) event.Alert {
	out := event.Alert{Time: a.Time, Severity: min(max(a.Severity, event.Info), event.Critical), Rule: event.Clean(a.Rule, 40), Host: origin,
		Title: event.Clean(a.Title, 120), Ban: min(max(a.For, 0), maxBan)}
	if ip, err := netip.ParseAddr(a.IP); err == nil {
		out.IP = ip.Unmap().WithZone("").String()
	}
	// Une horloge fausse rendrait l'alerte invisible dans l'historique.
	if a.Time.After(now.Add(5*time.Minute)) || a.Time.Before(now.Add(-30*24*time.Hour)) {
		out.Time = now
	}
	lines := strings.Split(a.Detail, "\n")
	lines = lines[:min(len(lines), 20)]
	for i := range lines {
		lines[i] = event.Clean(lines[i], 500)
	}
	out.Detail = strings.Join(lines, "\n")
	return out
}

// Check signale les agents qui ne donnent plus de nouvelles.
func (s *Server) Check() {
	now := s.now()
	var alerts []event.Alert
	s.mu.Lock()
	for n, m := range s.saved.Agents {
		if m.Silent || m.Seen.IsZero() || now.Sub(m.Seen) < silentAfter || now.Sub(s.started) < silentAfter {
			continue
		}
		m.Silent = true
		alerts = append(alerts, event.Alert{Time: now, Severity: event.Warning, Rule: "silent-agent", Host: n, Title: "Machine muette",
			Detail: "Aucune nouvelle depuis le " + m.Seen.Format("02/01 15:04") + " : machine arrêtée, réseau coupé ou IDSLite arrêté."})
	}
	if len(alerts) > 0 {
		s.State.Save("agents", s.saved)
	}
	s.mu.Unlock()
	for _, a := range alerts {
		s.Raise(a)
	}
}

// Save conserve la date des dernières nouvelles, pour les agents qui
// s'arrêteraient en même temps que cette machine.
func (s *Server) Save() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.State.Save("agents", s.saved)
}
