// Package web sert l'interface : consulter les alertes et débloquer une adresse.
// Elle ne peut ni modifier la configuration ni lancer de commande.
package web

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"html/template"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/loorisr/idslite/internal/agent"
	"github.com/loorisr/idslite/internal/ban"
	"github.com/loorisr/idslite/internal/event"
)

const (
	cookie      = "idslite"
	sessionTime = 7 * 24 * time.Hour
	maxSessions = 20
	maxFailures = 10 // mots de passe refusés par minute, toutes adresses confondues
)

//go:embed assets
var assets embed.FS

var loginTemplate = template.Must(template.ParseFS(assets, "assets/login.html"))

// State est l'état du démon.
type State struct {
	Host         string          `json:"host"`
	Started      time.Time       `json:"started"`
	Blocking     bool            `json:"blocking"`
	Banned       int             `json:"banned"`
	PublicRanges int             `json:"public_ranges"`
	Problems     []string        `json:"problems"`
	Sources      []event.Source  `json:"sources"`
	Machines     []agent.Machine `json:"machines"`
}

// Server relie l'interface au démon.
type Server struct {
	Password string                           // vide : connexion par mot de passe désactivée
	OIDC     *OIDC                            // nil : pas de connexion OIDC
	Allowed  func(netip.Addr) bool            // réseau local ou adresse de confiance
	Login    func(ip netip.Addr, ok bool)     // chaque tentative de connexion
	State    func() State                     //
	Each     func(func(event.Alert)) error    // parcourt l'historique
	Bans     func() []ban.Ban                 //
	Blocked  func(netip.Addr) bool            //
	Unban    func(netip.Addr) (string, error) // renvoie le message à afficher

	oidc     *oidcLogin
	mu       sync.Mutex
	sessions map[string]time.Time
	failures []time.Time
}

// Handler renvoie l'interface complète, contrôle d'accès compris.
func (s *Server) Handler() http.Handler {
	s.sessions = map[string]time.Time{}
	mux := http.NewServeMux()
	for path, kind := range map[string]string{"app.js": "text/javascript", "style.css": "text/css", "icon.svg": "image/svg+xml"} {
		mux.HandleFunc("GET /"+path, func(w http.ResponseWriter, _ *http.Request) { asset(w, path, kind) })
	}
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if !s.authenticated(r) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		asset(w, "index.html", "text/html")
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { s.loginPage(w, http.StatusOK, "") })
	if s.Password != "" {
		mux.HandleFunc("POST /login", s.login)
	}
	if s.OIDC != nil {
		s.oidc = newOIDCLogin(s.OIDC)
		mux.HandleFunc("GET /oidc/login", s.oidcBegin)
		mux.HandleFunc("GET /oidc/callback", s.oidcCallback)
	}
	mux.HandleFunc("POST /logout", s.logout)
	private := func(pattern string, fn http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if !s.authenticated(r) {
				http.Error(w, "session expirée", http.StatusUnauthorized)
				return
			}
			fn(w, r)
		})
	}
	private("GET /api/state", func(w http.ResponseWriter, _ *http.Request) { reply(w, s.State()) })
	private("GET /api/alerts", s.alerts)
	private("GET /api/bans", s.bans)
	private("POST /api/unban", s.unban)
	// Un autre site ouvert dans le même navigateur ne peut rien déclencher ici.
	return s.guard(http.NewCrossOriginProtection().Handler(mux))
}

// guard refuse les visiteurs d'Internet, même si le Caddyfile les laisse passer.
func (s *Server) guard(next http.Handler) http.Handler {
	var once sync.Once
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		for _, ip := range visitors(r) {
			if !s.Allowed(ip) {
				once.Do(func() {
					slog.Warn("interface web demandée depuis Internet et refusée : restreindre l'accès dans le Caddyfile", "ip", ip)
				})
				http.Error(w, "Accès réservé au réseau local et aux adresses de trusted.", http.StatusForbidden)
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		next.ServeHTTP(w, r)
	})
}

// visitors renvoie toutes les adresses traversées par la requête. La
// configuration n'autorise qu'une écoute locale : X-Forwarded-For vient donc de
// Caddy, qui y met l'adresse réelle en dernier. Sans cet en-tête, la connexion
// vient de cette machine. Une adresse illisible donne une adresse invalide.
func visitors(r *http.Request) []netip.Addr {
	var out []netip.Addr
	for _, v := range r.Header.Values("X-Forwarded-For") {
		for p := range strings.SplitSeq(v, ",") {
			ip, _ := netip.ParseAddr(strings.TrimSpace(p))
			out = append(out, ip.Unmap().WithZone(""))
		}
	}
	if len(out) == 0 {
		return []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1})}
	}
	return out
}

func visitor(r *http.Request) netip.Addr {
	v := visitors(r)
	return v[len(v)-1]
}

func asset(w http.ResponseWriter, name, kind string) {
	b, err := assets.ReadFile("assets/" + name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", kind+"; charset=utf-8")
	w.Write(b)
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Debug("interface web", "err", err)
	}
}

func (s *Server) loginPage(w http.ResponseWriter, status int, message string) {
	data := struct {
		Message, OIDC string
		Password      bool
	}{Message: message, Password: s.Password != ""}
	if s.OIDC != nil {
		data.OIDC = s.OIDC.Name
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := loginTemplate.Execute(w, data); err != nil {
		slog.Debug("interface web", "err", err)
	}
}

// attempt compte la tentative avant de vérifier le mot de passe : des requêtes
// simultanées ne peuvent pas dépasser la limite.
func (s *Server) attempt() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.failures) > 0 && time.Since(s.failures[0]) > time.Minute {
		s.failures = s.failures[1:]
	}
	if len(s.failures) >= maxFailures {
		return false
	}
	s.failures = append(s.failures, time.Now())
	return true
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	given := r.PostFormValue("password")
	if !s.attempt() {
		s.loginPage(w, http.StatusTooManyRequests, "Trop d'essais. Réessayer dans une minute.")
		return
	}
	a, b := sha256.Sum256([]byte(given)), sha256.Sum256([]byte(s.Password))
	ok := s.Password != "" && subtle.ConstantTimeCompare(a[:], b[:]) == 1
	s.Login(visitor(r), ok)
	if !ok {
		s.loginPage(w, http.StatusUnauthorized, "Mot de passe incorrect.")
		return
	}
	s.mu.Lock()
	s.failures = nil
	s.mu.Unlock()
	s.newSession(w, r)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// newSession ouvre une session pour un visiteur déjà vérifié.
func (s *Server) newSession(w http.ResponseWriter, r *http.Request) {
	token := rand.Text()
	s.mu.Lock()
	s.sessions[token] = time.Now().Add(sessionTime)
	for len(s.sessions) > maxSessions {
		oldest := token
		for t, until := range s.sessions {
			if until.Before(s.sessions[oldest]) {
				oldest = t
			}
		}
		delete(s.sessions, oldest)
	}
	s.mu.Unlock()
	s.setCookie(w, r, token, int(sessionTime.Seconds()))
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookie); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	s.setCookie(w, r, "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) setCookie(w http.ResponseWriter, r *http.Request, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: value, Path: "/", MaxAge: age, HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: r.Header.Get("X-Forwarded-Proto") == "https"}) // en HTTP : tunnel SSH vers localhost
}

func (s *Server) authenticated(r *http.Request) bool {
	c, err := r.Cookie(cookie)
	if err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.sessions[c.Value]
	if ok && time.Now().After(until) {
		delete(s.sessions, c.Value)
		return false
	}
	return ok
}

func (s *Server) bans(w http.ResponseWriter, _ *http.Request) {
	type item struct {
		Prefix netip.Prefix `json:"prefix"`
		IP     netip.Addr   `json:"ip"`
		Until  time.Time    `json:"until"`
		Reason string       `json:"reason"`
	}
	out := []item{}
	for _, b := range s.Bans() {
		out = append(out, item{b.Prefix, b.Prefix.Addr(), b.Until, b.Reason})
	}
	reply(w, out)
}

func (s *Server) unban(w http.ResponseWriter, r *http.Request) {
	ip, err := netip.ParseAddr(r.PostFormValue("ip"))
	if err != nil {
		http.Error(w, "adresse invalide", http.StatusBadRequest)
		return
	}
	msg, err := s.Unban(ip.Unmap())
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	slog.Info("adresse débloquée depuis l'interface web", "ip", ip, "par", visitor(r))
	reply(w, map[string]string{"message": msg})
}
