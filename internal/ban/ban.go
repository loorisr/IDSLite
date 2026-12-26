// Package ban tient la liste des adresses bloquées et répond à Caddy.
package ban

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/loorisr/idslite/internal/event"
)

const (
	maxBans      = 50000
	maxListSize  = 20 << 20
	maxListItems = 500000
	// Header est posé par Caddy avec {client_ip}. X-Forwarded-For n'est pas
	// utilisé : un visiteur pourrait le falsifier selon la configuration.
	Header = "X-Idslite-Ip"
)

type Ban struct {
	Prefix netip.Prefix `json:"prefix"`
	Until  time.Time    `json:"until"`
	Reason string       `json:"reason"`
}

type ipRange struct{ from, to netip.Addr }

type List struct {
	mu      sync.RWMutex
	bans    map[netip.Prefix]Ban
	trusted []netip.Prefix
	dirty   bool
	public  atomic.Pointer[[]ipRange] // listes publiques, triées et fusionnées
}

func New(trusted []netip.Prefix, saved []Ban) *List {
	l := &List{bans: map[netip.Prefix]Ban{}, trusted: trusted}
	for _, b := range saved {
		if b.Prefix.IsValid() && time.Now().Before(b.Until) {
			l.bans[b.Prefix] = b
		}
	}
	return l
}

// Protected indique une adresse jamais bloquée : interne ou de confiance.
func (l *List) Protected(ip netip.Addr) bool {
	return event.IsLocal(ip) || slices.ContainsFunc(l.trusted, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// Add bloque une adresse et renvoie false si elle est protégée.
func (l *List) Add(ip netip.Addr, d time.Duration, reason string) bool {
	if !ip.IsValid() || l.Protected(ip) {
		return false
	}
	k, until := event.Key(ip), time.Now().Add(d)
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.bans) >= maxBans {
		l.purge()
		if len(l.bans) >= maxBans {
			return false
		}
	}
	if until.After(l.bans[k].Until) {
		l.bans[k] = Ban{k, until, reason}
		l.dirty = true
	}
	return true
}

func (l *List) Remove(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := event.Key(ip)
	_, ok := l.bans[k]
	delete(l.bans, k)
	l.dirty = l.dirty || ok
	return ok
}

func (l *List) purge() {
	for k, b := range l.bans {
		if time.Now().After(b.Until) {
			delete(l.bans, k)
			l.dirty = true
		}
	}
}

// All renvoie les blocages actifs, du plus proche au plus lointain de son terme.
func (l *List) All() []Ban {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.purge()
	out := make([]Ban, 0, len(l.bans))
	for _, b := range l.bans {
		out = append(out, b)
	}
	slices.SortFunc(out, func(a, b Ban) int { return a.Until.Compare(b.Until) })
	return out
}

// Changed renvoie true une seule fois après chaque modification.
func (l *List) Changed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	d := l.dirty
	l.dirty = false
	return d
}

// Blocked indique si l'adresse doit être refusée.
func (l *List) Blocked(ip netip.Addr) bool {
	if l.Protected(ip) {
		return false
	}
	l.mu.RLock()
	b, ok := l.bans[event.Key(ip)]
	l.mu.RUnlock()
	if ok && time.Now().Before(b.Until) {
		return true
	}
	p := l.public.Load()
	if p == nil {
		return false
	}
	i, found := slices.BinarySearchFunc(*p, ip, func(r ipRange, ip netip.Addr) int { return r.from.Compare(ip) })
	if found {
		return true
	}
	return i > 0 && (*p)[i-1].to.Compare(ip) >= 0
}

// PublicSize renvoie le nombre de plages issues des listes publiques.
func (l *List) PublicSize() int {
	if p := l.public.Load(); p != nil {
		return len(*p)
	}
	return 0
}

// Handler répond à la directive forward_auth de Caddy.
func (l *List) Handler() http.Handler {
	var once sync.Once
	mux := http.NewServeMux()
	mux.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) {
		ip, err := netip.ParseAddr(r.Header.Get(Header))
		if err != nil {
			once.Do(func() {
				slog.Error("en-tête "+Header+" absent ou invalide : le blocage est inactif, vérifier le Caddyfile", "from", r.RemoteAddr)
			})
			return
		}
		if l.Blocked(ip.Unmap().WithZone("")) {
			http.Error(w, "Forbidden", http.StatusForbidden)
		}
	})
	return mux
}

const (
	refreshEvery = 24 * time.Hour // minimum imposé par CrowdSec aux comptes gratuits
	retryEvery   = time.Hour
)

// Refresh garde les listes à jour dans dir. Le cache évite de les retélécharger
// à chaque redémarrage et reste utilisé si une source est en panne.
func (l *List) Refresh(ctx context.Context, dir string, urls []string, health func(error)) {
	client := &http.Client{Timeout: time.Minute}
	tried := map[string]time.Time{}
	for {
		var all []ipRange
		var missing []string
		for _, u := range urls {
			file := cacheFile(dir, u)
			fi, err := os.Stat(file)
			if (err != nil || time.Since(fi.ModTime()) >= refreshEvery) && time.Since(tried[u]) >= retryEvery {
				tried[u] = time.Now()
				if err := download(ctx, client, u, file); err != nil {
					if ctx.Err() != nil {
						return
					}
					slog.Error("liste publique indisponible", "url", label(u), "err", err)
				}
			}
			r, err := readList(file)
			if err != nil {
				missing = append(missing, label(u))
				continue
			}
			all = append(all, r...)
		}
		merged := merge(all)
		if p := l.public.Swap(&merged); p == nil || len(*p) != len(merged) {
			slog.Info("listes publiques chargées", "plages", len(merged))
		}
		if len(missing) > 0 {
			health(fmt.Errorf("jamais téléchargées : %s", strings.Join(missing, ", ")))
		} else {
			health(nil)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(retryEvery):
		}
	}
}

func cacheFile(dir, u string) string {
	sum := sha256.Sum256([]byte(u))
	return filepath.Join(dir, fmt.Sprintf("list-%x.txt", sum[:8]))
}

// label identifie une liste sans révéler les identifiants de son adresse.
func label(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "(adresse invalide)"
	}
	return u.Host + u.Path
}

func download(ctx context.Context, c *http.Client, u, file string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return errors.New("adresse invalide")
	}
	req.Header.Set("User-Agent", "idslite")
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("réponse %s", resp.Status)
	}
	f, err := os.OpenFile(file+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, io.LimitReader(resp.Body, maxListSize))
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	// Ne remplacer une bonne version que par une autre.
	if _, err := readList(file + ".tmp"); err != nil {
		return err
	}
	return os.Rename(file+".tmp", file)
}

func readList(file string) ([]ipRange, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseList(f)
}

// parseList lit une adresse ou un préfixe par ligne, commentaires # et ; admis.
func parseList(r io.Reader) ([]ipRange, error) {
	var out []ipRange
	sc := bufio.NewScanner(io.LimitReader(r, maxListSize))
	for sc.Scan() && len(out) < maxListItems {
		f := strings.FieldsFunc(sc.Text(), func(r rune) bool { return r == ' ' || r == '\t' || r == '#' || r == ';' || r == ',' })
		if len(f) == 0 || strings.HasPrefix(sc.Text(), "#") || strings.HasPrefix(sc.Text(), ";") {
			continue
		}
		p, err := netip.ParsePrefix(f[0])
		if err != nil {
			ip, err := netip.ParseAddr(f[0])
			if err != nil {
				continue
			}
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		if p.Bits() < 8 { // une plage aussi large est une erreur de la liste
			continue
		}
		out = append(out, ipRange{p.Masked().Addr(), lastAddr(p)})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("aucune adresse reconnue")
	}
	return out, nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func merge(rs []ipRange) []ipRange {
	slices.SortFunc(rs, func(a, b ipRange) int { return a.from.Compare(b.from) })
	var out []ipRange
	for _, r := range rs {
		if n := len(out); n > 0 && r.from.Compare(out[n-1].to) <= 0 && r.from.BitLen() == out[n-1].to.BitLen() {
			if r.to.Compare(out[n-1].to) > 0 {
				out[n-1].to = r.to
			}
			continue
		}
		out = append(out, r)
	}
	return slices.Clip(out)
}
