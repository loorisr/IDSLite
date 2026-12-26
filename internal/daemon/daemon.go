// Package daemon assemble les sources, le moteur, les surveillances et les notifications.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/loorisr/idslite/internal/ban"
	"github.com/loorisr/idslite/internal/config"
	"github.com/loorisr/idslite/internal/detect"
	"github.com/loorisr/idslite/internal/event"
	"github.com/loorisr/idslite/internal/notify"
	"github.com/loorisr/idslite/internal/parse"
	"github.com/loorisr/idslite/internal/source"
	"github.com/loorisr/idslite/internal/store"
	"github.com/loorisr/idslite/internal/watch"
)

const maxSenders = 64

type sourceStat struct {
	lines int // depuis le dernier résumé
	last  time.Time
}

type Daemon struct {
	cfg      *config.Config
	host     string
	started  time.Time
	store    *store.Store
	engine   *detect.Engine
	bans     *ban.List
	notifier *notify.Notifier
	devices  *watch.Devices

	mu      sync.Mutex
	stats   map[string]*sourceStat
	senders map[string]time.Time // machines qui envoient du syslog
	silent  map[string]bool
}

// Run démarre tout et rend la main à l'annulation de ctx.
func Run(ctx context.Context, cfg *config.Config) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	st, err := store.Open(cfg.StateDir)
	if err != nil {
		return err
	}
	host, err := os.Hostname()
	if err != nil {
		return err
	}
	d := &Daemon{cfg: cfg, host: host, started: time.Now(), store: st, notifier: cfg.Notifier(),
		stats: map[string]*sourceStat{}, senders: map[string]time.Time{}, silent: map[string]bool{}}
	var logins []string
	st.Load("logins", &logins)
	d.engine = detect.New(cfg.DetectRules(), logins)
	var bans []ban.Ban
	st.Load("bans", &bans)
	d.bans = ban.New(config.Prefixes(cfg.Trusted), bans)
	st.Load("senders", &d.senders)

	// Ouvrir toutes les écoutes avant de démarrer : un port occupé doit être
	// une erreur visible, pas une protection absente.
	var wg sync.WaitGroup
	run := func(fn func()) { wg.Add(1); go func() { defer wg.Done(); fn() }() }
	if addr := cfg.Sources.Syslog.Listen; addr != "" {
		conn, err := net.ListenPacket("udp", addr)
		if err != nil {
			return fmt.Errorf("syslog : %w", err)
		}
		run(func() { source.Syslog(ctx, conn, config.Prefixes(cfg.Sources.Syslog.AllowFrom), d.syslog) })
		if cfg.Sources.Syslog.SilenceAfter > 0 {
			run(func() { watch.Every(ctx, 10*time.Minute, d.checkSilence) })
		}
	}
	if cfg.Blocking.Enabled {
		d.engine.Skip = d.bans.Blocked
		l, err := net.Listen("tcp", cfg.Blocking.Listen)
		if err != nil {
			return fmt.Errorf("blocage : %w", err)
		}
		run(func() { serve(ctx, l, d.bans.Handler()) })
		if len(cfg.Blocking.Lists) > 0 {
			run(func() { d.bans.Refresh(ctx, cfg.Blocking.Lists) })
		}
	}
	os.Remove(cfg.Socket) // reste d'un arrêt brutal
	admin, err := net.Listen("unix", cfg.Socket)
	if err != nil {
		return err
	}
	if err := os.Chmod(cfg.Socket, 0o600); err != nil {
		return err
	}
	run(func() { serve(ctx, admin, d.admin()) })

	if len(d.notifier.Targets) == 0 {
		slog.Warn("aucun canal de notification : les alertes ne seront que journalisées")
	}
	d.notifier.Start(ctx)
	d.startSources(ctx, run)
	d.startWatchers(ctx, run)
	if cfg.Summary != nil {
		run(func() { d.summaries(ctx, *cfg.Summary) })
	}
	run(func() { watch.Every(ctx, 30*time.Second, d.persist) })

	slog.Info("IDSLite démarré", "blocage", cfg.Blocking.Enabled, "règles", len(cfg.DetectRules()))
	<-ctx.Done()
	wg.Wait()
	d.persist()
	d.store.Save("senders", d.senders)
	return nil
}

func serve(ctx context.Context, l net.Listener, h http.Handler) {
	s := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	go func() { <-ctx.Done(); s.Close() }()
	if err := s.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		slog.Error("serveur arrêté", "addr", l.Addr(), "err", err)
	}
}

func (d *Daemon) startSources(ctx context.Context, run func(func())) {
	if d.cfg.Sources.Journal {
		d.register("journal")
		run(func() {
			source.Journal(ctx, parse.JournalTags, func(host, tag, msg string) {
				d.count("journal")
				d.message(d.host, tag, msg)
			})
		})
	}
	for _, f := range d.cfg.Sources.Files {
		d.register(f.Path)
		run(func() {
			source.Tail(ctx, f.Path, time.Second, func(line []byte) {
				d.count(f.Path)
				if f.Format == "caddy" {
					if ev, ok := parse.Caddy(d.host, line); ok {
						d.event(ev)
					}
				} else if host, tag, msg, ok := parse.Syslog(string(line)); ok {
					if host == "" {
						host = d.host
					}
					d.message(host, tag, msg)
				}
			})
		})
	}
}

func (d *Daemon) startWatchers(ctx context.Context, run func(func())) {
	w := &d.cfg.Watch
	if w.Ports.Enabled {
		p := &watch.Ports{Proc: "/proc", Ignore: w.Ports.Ignore, State: d.store, Raise: d.raise}
		run(func() { watch.Every(ctx, 20*time.Second, p.Scan) })
	}
	if w.Files.Enabled {
		f := &watch.Files{Patterns: append(slices.Clone(watch.DefaultFiles), w.Files.Extra...), State: d.store, Raise: d.raise}
		run(func() { watch.Every(ctx, time.Minute, f.Scan) })
	}
	if w.Docker.Enabled {
		k := &watch.Docker{Socket: w.Docker.Socket, State: d.store, Raise: d.raise}
		run(func() { k.Run(ctx) })
	}
	if w.Devices.Enabled {
		d.devices = &watch.Devices{Learning: w.Devices.Learning, State: d.store, Raise: d.raise}
		run(func() { watch.Every(ctx, 2*time.Minute, func() { d.devices.ScanARP("/proc/net/arp") }) })
	}
	if w.System.Enabled {
		s := &watch.System{Disks: w.System.Disks, DiskMax: w.System.DiskMax, MemMax: w.System.MemoryMax, Raise: d.raise}
		run(func() { watch.Every(ctx, 5*time.Minute, s.Scan) })
	}
	if len(d.cfg.Firewall) > 0 {
		f := &watch.Firewall{Checks: d.cfg.Firewall, Raise: d.raise}
		run(func() { watch.Every(ctx, 5*time.Minute, f.Scan) })
	}
}

func (d *Daemon) message(host, tag, msg string) {
	if ev, ok := parse.Message(host, tag, msg); ok {
		d.event(ev)
	}
}

func (d *Daemon) event(ev event.Event) {
	if ev.Kind == event.Device {
		if d.devices != nil {
			d.devices.Observe(ev.MAC, ev.IP, ev.Name)
		}
		return
	}
	for _, a := range d.engine.Process(ev) {
		d.raise(a)
	}
}

func (d *Daemon) syslog(from netip.Addr, line string) {
	d.count("syslog " + from.String())
	d.mu.Lock()
	k := from.String()
	if _, ok := d.senders[k]; ok || len(d.senders) < maxSenders {
		d.senders[k] = time.Now()
	}
	d.mu.Unlock()
	if host, tag, msg, ok := parse.Syslog(line); ok {
		if host == "" {
			host = from.String()
		}
		d.message(event.Clean(host, 64), tag, msg)
	}
}

// raise bloque si nécessaire, enregistre puis notifie.
func (d *Daemon) raise(a event.Alert) {
	if a.Host == "" {
		a.Host = d.host
	}
	if d.cfg.Blocking.Enabled && a.Ban > 0 {
		if ip, err := netip.ParseAddr(a.IP); err == nil {
			a.Banned = d.bans.Add(ip, a.Ban, a.Rule)
		}
	}
	slog.Warn("alerte", "severity", a.Severity, "rule", a.Rule, "host", a.Host, "ip", a.IP, "title", a.Title, "detail", a.Detail, "banned", a.Banned)
	d.store.Append(a)
	d.notifier.Alert(a)
}

func (d *Daemon) register(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stats[name] = &sourceStat{}
}

func (d *Daemon) count(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.stats[name]
	if s == nil {
		if len(d.stats) >= 2*maxSenders {
			return
		}
		s = &sourceStat{}
		d.stats[name] = s
	}
	s.lines++
	s.last = time.Now()
}

func (d *Daemon) checkSilence() {
	var alerts []event.Alert
	limit := d.cfg.Sources.Syslog.SilenceAfter
	d.mu.Lock()
	for ip, last := range d.senders {
		quiet := time.Since(last) > limit
		if quiet && !d.silent[ip] {
			alerts = append(alerts, event.Alert{Time: time.Now(), Severity: event.Warning, Rule: "silent-source", Title: "Machine muette",
				Detail: fmt.Sprintf("%s n'envoie plus de logs depuis le %s", ip, last.Format("02/01 15:04"))})
		}
		d.silent[ip] = quiet
	}
	senders := make(map[string]time.Time, len(d.senders))
	for k, v := range d.senders {
		senders[k] = v
	}
	d.mu.Unlock()
	d.store.Save("senders", senders)
	for _, a := range alerts {
		d.raise(a)
	}
}

func (d *Daemon) persist() {
	if l, ok := d.engine.KnownLogins(); ok {
		d.store.Save("logins", l)
	}
	if d.bans.Changed() {
		d.store.Save("bans", d.bans.All())
	}
}

func (d *Daemon) summaries(ctx context.Context, at time.Duration) {
	for {
		now := time.Now()
		next := time.Date(now.Year(), now.Month(), now.Day(), int(at.Hours()), int(at.Minutes())%60, 0, 0, now.Location())
		if !next.After(now) {
			next = time.Date(now.Year(), now.Month(), now.Day()+1, int(at.Hours()), int(at.Minutes())%60, 0, 0, now.Location())
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
			d.notifier.Text("📋 IDSLite : résumé des dernières 24 h ["+d.host+"]", d.summary())
			d.mu.Lock()
			for _, s := range d.stats {
				s.lines = 0
			}
			d.mu.Unlock()
		}
	}
}

func (d *Daemon) summary() string {
	var b strings.Builder
	since, total := time.Now().Add(-24*time.Hour), 0
	counts := map[string]int{}
	err := d.store.Each(func(a event.Alert) {
		if a.Time.After(since) {
			counts[a.Rule]++
			total++
		}
	})
	if err != nil {
		fmt.Fprintf(&b, "Historique illisible : %v\n", err)
	}
	fmt.Fprintf(&b, "Alertes sur 24 h : %d\n", total)
	for _, r := range sortedKeys(counts) {
		fmt.Fprintf(&b, "  %s : %d\n", r, counts[r])
	}
	if d.cfg.Blocking.Enabled {
		fmt.Fprintf(&b, "Adresses bloquées : %d", len(d.bans.All()))
		if n := d.bans.PublicSize(); n > 0 {
			fmt.Fprintf(&b, " (+ %d plages des listes publiques)", n)
		}
		b.WriteByte('\n')
	}
	b.WriteString("Sources :\n")
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, n := range sortedKeys(d.stats) {
		if s := d.stats[n]; s.lines == 0 {
			fmt.Fprintf(&b, "  ⚠ %s : aucune ligne reçue\n", n)
		} else {
			fmt.Fprintf(&b, "  %s : %d lignes, dernière à %s\n", n, s.lines, s.last.Format("15:04"))
		}
	}
	return b.String()
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// admin répond à la ligne de commande sur le socket Unix, réservé à root.
func (d *Daemon) admin() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "Actif depuis le %s, blocage %s\n%s", d.started.Format("02/01/2006 15:04"),
			map[bool]string{true: "activé", false: "désactivé"}[d.cfg.Blocking.Enabled], d.summary())
	})
	mux.HandleFunc("GET /bans", func(w http.ResponseWriter, _ *http.Request) {
		bans := d.bans.All()
		if len(bans) == 0 {
			io.WriteString(w, "Aucune adresse bloquée.\n")
		}
		for _, b := range bans {
			fmt.Fprintf(w, "%-24s jusqu'au %s  %s\n", b.Prefix, b.Until.Format("02/01 15:04"), b.Reason)
		}
	})
	withIP := func(fn func(w http.ResponseWriter, r *http.Request, ip netip.Addr)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			ip, err := netip.ParseAddr(r.FormValue("ip"))
			if err != nil {
				http.Error(w, "adresse invalide", http.StatusBadRequest)
				return
			}
			fn(w, r, ip.Unmap())
		}
	}
	mux.HandleFunc("POST /ban", withIP(func(w http.ResponseWriter, r *http.Request, ip netip.Addr) {
		dur, err := time.ParseDuration(r.FormValue("for"))
		switch {
		case err != nil || dur <= 0:
			http.Error(w, "durée invalide (exemple : 24h)", http.StatusBadRequest)
		case !d.cfg.Blocking.Enabled:
			http.Error(w, "le blocage est désactivé dans la configuration", http.StatusConflict)
		case !d.bans.Add(ip, dur, "manuel"):
			http.Error(w, "adresse protégée : interne ou présente dans trusted", http.StatusConflict)
		default:
			fmt.Fprintf(w, "%s bloquée pour %s\n", event.Key(ip), dur)
		}
	}))
	mux.HandleFunc("POST /unban", withIP(func(w http.ResponseWriter, _ *http.Request, ip netip.Addr) {
		if !d.bans.Remove(ip) {
			http.Error(w, "adresse non bloquée par IDSLite", http.StatusNotFound)
			return
		}
		fmt.Fprintf(w, "%s débloquée\n", event.Key(ip))
	}))
	return mux
}
