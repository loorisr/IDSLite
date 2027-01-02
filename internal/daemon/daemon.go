// Package daemon assemble les sources, le moteur, les surveillances et les notifications.
package daemon

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/loorisr/idslite/internal/agent"
	"github.com/loorisr/idslite/internal/ban"
	"github.com/loorisr/idslite/internal/config"
	"github.com/loorisr/idslite/internal/detect"
	"github.com/loorisr/idslite/internal/docker"
	"github.com/loorisr/idslite/internal/event"
	"github.com/loorisr/idslite/internal/notify"
	"github.com/loorisr/idslite/internal/parse"
	"github.com/loorisr/idslite/internal/source"
	"github.com/loorisr/idslite/internal/store"
	"github.com/loorisr/idslite/internal/watch"
	"github.com/loorisr/idslite/internal/web"
)

const maxSenders = 64

type sourceStat struct {
	lines int // depuis le dernier résumé
	last  time.Time
	host  string // nom annoncé par la machine, en syslog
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
	agents   *agent.Server // machine centrale
	forward  *agent.Client // agent

	mu      sync.Mutex
	stats   map[string]*sourceStat
	senders map[string]time.Time // machines qui envoient du syslog
	silent  map[string]bool
	health  map[string]error // composant -> problème, nil si tout va bien
}

// setHealth renvoie la fonction par laquelle un composant signale son état.
func (d *Daemon) setHealth(name string) func(error) {
	return func(err error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.health[name] = err
	}
}

func (d *Daemon) problems() (out []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, n := range sortedKeys(d.health) {
		if err := d.health[n]; err != nil {
			out = append(out, n+" : "+err.Error())
		}
	}
	return
}

// heartbeat prévient un service externe tant que tout va bien. C'est lui qui
// donne l'alerte si IDSLite ou la machine s'arrête.
func (d *Daemon) heartbeat(ctx context.Context, c *http.Client) {
	err := errors.New("en pause : " + strings.Join(d.problems(), ", "))
	if len(d.problems()) == 0 {
		var req *http.Request
		if req, err = http.NewRequestWithContext(ctx, http.MethodGet, d.cfg.Heartbeat.URL, nil); err == nil {
			var resp *http.Response
			if resp, err = c.Do(req); err == nil {
				resp.Body.Close()
				if resp.StatusCode/100 != 2 {
					err = errors.New(resp.Status)
				}
			}
		}
	}
	var ue *url.Error
	if errors.As(err, &ue) { // l'adresse contient un jeton
		err = ue.Err
	}
	if err != nil && ctx.Err() == nil {
		slog.Error("signal de vie non envoyé", "err", err)
	}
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
		stats: map[string]*sourceStat{}, senders: map[string]time.Time{}, silent: map[string]bool{}, health: map[string]error{}}
	d.notifier.Health = d.setHealth("notifications")
	var logins []string
	st.Load("logins", &logins)
	d.engine = detect.New(cfg.DetectRules(), logins)
	var bans []ban.Ban
	st.Load("bans", &bans)
	d.bans = ban.New(config.Prefixes(cfg.Trusted), bans)
	d.engine.Local = d.bans.Protected
	st.Load("senders", &d.senders)
	forgetSenders(d.senders, config.Prefixes(cfg.Sources.Syslog.AllowFrom))

	if cfg.Agents.Listen != "" {
		d.agents = &agent.Server{Host: host, Allowed: d.bans.Protected, Receive: d.record, Raise: d.raise, State: st}
		if err := d.agents.Open(); err != nil {
			return err
		}
	}
	if cfg.Forward.To != "" {
		d.forward = &agent.Client{To: cfg.Forward.To, Key: cfg.ForwardKey, State: st, Health: d.setHealth(link),
			Snapshot: d.report, Fallback: d.fallback}
		d.forward.Start()
	}

	// Ouvrir toutes les écoutes avant de démarrer : un port occupé doit être
	// une erreur visible, pas une protection absente.
	var wg sync.WaitGroup
	run := wg.Go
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
		l, err := listen(cfg.Blocking.Listen)
		if err != nil {
			return fmt.Errorf("blocage : %w", err)
		}
		run(func() { serve(ctx, l, d.bans.Handler()) })
		if len(cfg.Blocking.Lists) > 0 {
			run(func() { d.bans.Refresh(ctx, cfg.StateDir, cfg.Blocking.Lists, d.setHealth("listes publiques")) })
		}
	}
	if cfg.Web.Enabled {
		l, err := listen(cfg.Web.Listen)
		if err != nil {
			return fmt.Errorf("interface web : %w", err)
		}
		run(func() { serve(ctx, l, d.web().Handler()) })
	}
	if addr := cfg.Agents.Listen; addr != "" {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("agents : %w", err)
		}
		run(func() { serve(ctx, d.agents.Listener(l), d.agents.Handler()) })
		run(func() { watch.Every(ctx, time.Minute, d.agents.Check) })
		run(func() { watch.Every(ctx, 10*time.Minute, d.agents.Save) })
	}
	admin, err := listenUnix(cfg.Socket, 0o600)
	if err != nil {
		return err
	}
	run(func() { serve(ctx, admin, d.admin()) })

	if len(d.notifier.Targets) == 0 && d.forward == nil {
		slog.Warn("aucun canal de notification : les alertes ne seront que journalisées")
	}
	d.notifier.Start(ctx)
	if d.forward != nil {
		run(func() { d.forward.Run(ctx) })
	}
	d.startSources(ctx, run)
	d.startWatchers(ctx, run)
	if cfg.Summary != nil {
		run(func() { d.summaries(ctx, *cfg.Summary) })
	}
	if cfg.Heartbeat.URL != "" {
		client := &http.Client{Timeout: 15 * time.Second}
		run(func() {
			select { // laisser les sources démarrer
			case <-ctx.Done():
			case <-time.After(10 * time.Second):
				watch.Every(ctx, cfg.Heartbeat.Interval, func() { d.heartbeat(ctx, client) })
			}
		})
	}
	run(func() { watch.Every(ctx, 30*time.Second, d.persist) })

	slog.Info("IDSLite démarré", "blocage", cfg.Blocking.Enabled, "règles", len(cfg.DetectRules()))
	<-ctx.Done()
	wg.Wait()
	d.persist()
	d.store.Save("senders", d.senders)
	if d.agents != nil {
		d.agents.Save()
	}
	return nil
}

// listen accepte une adresse TCP ou « unix:/chemin », pratique pour partager le
// contrôle avec un conteneur Caddy sans passer par le réseau.
func listen(addr string) (net.Listener, error) {
	if p, ok := strings.CutPrefix(addr, "unix:"); ok {
		return listenUnix(p, 0o666) // le contrôle ne dit que oui ou non, l'interface demande un mot de passe
	}
	return net.Listen("tcp", addr)
}

func listenUnix(path string, mode os.FileMode) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	os.Remove(path) // reste d'un arrêt brutal
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	return l, os.Chmod(path, mode)
}

func serve(ctx context.Context, l net.Listener, h http.Handler) {
	s := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	go func() { <-ctx.Done(); s.Close() }()
	if err := s.Serve(l); !errors.Is(err, http.ErrServerClosed) {
		slog.Error("serveur arrêté", "addr", l.Addr(), "err", err)
	}
}

func (d *Daemon) startSources(ctx context.Context, run func(func())) {
	keywords, self := &watch.Keywords{Raise: d.raise}, docker.SelfID()
	if d.cfg.Sources.Journal {
		d.register("journal")
		run(func() {
			source.Journal(ctx, d.cfg.HostRoot, d.cfg.JournalTags(), self, d.setHealth("journal"), func(tag, msg string) {
				d.journalLine(keywords, tag, msg)
			})
		})
	}
	for i := range d.cfg.Sources.Files {
		f := &d.cfg.Sources.Files[i]
		d.register(f.Path)
		run(func() {
			source.Tail(ctx, d.cfg.HostRoot+f.Path, time.Second, d.setHealth(f.Path), func(line []byte) {
				d.fileLine(keywords, f, self, line)
			})
		})
	}
	if len(d.cfg.Sources.Containers) == 0 {
		return
	}
	var wanted []source.Container
	for _, c := range d.cfg.Sources.Containers {
		wanted = append(wanted, source.Container{Pattern: c.Name, Health: d.setHealth("conteneur " + c.Name)})
	}
	client := docker.New(d.cfg.Watch.Docker.Socket)
	run(func() {
		source.Containers(ctx, client, self, 10*time.Second, wanted, func(name, line string, entries []int) {
			d.containerLine(keywords, name, line, entries)
		})
	})
}

func (d *Daemon) journalLine(k *watch.Keywords, tag, msg string) {
	d.count("journal")
	d.message(d.host, tag, msg)
	var words []watch.Keyword
	var ignore []*regexp.Regexp
	for i := range d.cfg.Sources.JournalKeywords {
		if p := &d.cfg.Sources.JournalKeywords[i]; p.Match(tag) {
			words, ignore = append(words, p.Words...), append(ignore, p.IgnoreExprs...)
		}
	}
	k.Scan("journald, "+tag, msg, words, ignore)
}

func (d *Daemon) fileLine(k *watch.Keywords, f *config.File, self string, raw []byte) {
	d.count(f.Path)
	if f.Format == "caddy" {
		if ev, ok := parse.Caddy(d.host, raw); ok {
			d.event(ev)
		}
		if len(f.Words) == 0 { // ce log est souvent volumineux : ne pas copier la ligne pour rien
			return
		}
	}
	line := strings.TrimRight(string(raw), "\r\n")
	host, tag, msg, isSyslog := parse.Syslog(line)
	if app, ok := parse.FindApp(f.Format); ok {
		if ev, ok := app.Parse(d.host, line); ok {
			d.event(ev)
		}
	} else if f.Format == "syslog" && isSyslog {
		d.message(cmp.Or(host, d.host), tag, msg)
	}
	// rsyslog recopie peut-être ici le log d'IDSLite, qui répète ses alertes.
	if isSyslog && (tag == "idslite" || len(self) > 12 && tag == self[:12]) {
		return
	}
	k.Scan(f.Path, line, f.Words, f.IgnoreExprs)
}

// containerLine applique à une ligne la première application reconnue et les
// mots-clés de toutes les entrées qui désignent ce conteneur.
func (d *Daemon) containerLine(k *watch.Keywords, name, line string, entries []int) {
	d.count("conteneur " + name)
	var words []watch.Keyword
	var ignore []*regexp.Regexp
	parsed := false
	for _, i := range entries {
		c := &d.cfg.Sources.Containers[i]
		words, ignore = append(words, c.Words...), append(ignore, c.IgnoreExprs...)
		if c.Parser.Name == "" || parsed {
			continue
		}
		parsed = true
		if ev, ok := c.Parser.Parse(d.host, line); ok {
			d.event(ev)
		}
	}
	k.Scan(name, line, words, ignore)
}

func (d *Daemon) startWatchers(ctx context.Context, run func(func())) {
	w := &d.cfg.Watch
	if w.Ports.Enabled {
		p := &watch.Ports{Proc: d.cfg.HostRoot + "/proc", Ignore: w.Ports.Ignore, State: d.store, Raise: d.raise}
		run(func() { watch.Every(ctx, 20*time.Second, p.Scan) })
	}
	if w.Files.Enabled {
		f := &watch.Files{Patterns: append(slices.Clone(watch.DefaultFiles), w.Files.Extra...), Root: d.cfg.HostRoot, State: d.store, Raise: d.raise}
		run(func() { watch.Every(ctx, time.Minute, f.Scan) })
	}
	if c := d.cfg.LocalCanaries(); len(c) > 0 {
		f := &watch.Files{Patterns: c, Root: d.cfg.HostRoot, State: d.store, Raise: d.raise, Canaries: true}
		run(func() { watch.Every(ctx, 15*time.Second, f.Scan) })
	}
	if w.Docker.Enabled {
		k := &watch.Docker{Client: docker.New(w.Docker.Socket), State: d.store, Raise: d.raise, Health: d.setHealth("docker")}
		run(func() { k.Run(ctx) })
	}
	if w.Devices.Enabled {
		d.devices = &watch.Devices{Learning: w.Devices.Learning, State: d.store, Raise: d.raise}
		run(func() { watch.Every(ctx, 2*time.Minute, func() { d.devices.ScanARP("/proc/net/arp") }) })
	}
	if w.System.Enabled {
		s := &watch.System{Disks: w.System.Disks, Root: d.cfg.HostRoot, DiskMax: w.System.DiskMax, MemMax: w.System.MemoryMax, Raise: d.raise}
		run(func() { watch.Every(ctx, 5*time.Minute, s.Scan) })
	}
	if len(d.cfg.Firewall) > 0 {
		f := &watch.Firewall{Checks: d.cfg.Firewall, Root: d.cfg.HostRoot, Raise: d.raise}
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
		host = event.Clean(host, 64)
		d.mu.Lock()
		if s := d.stats["syslog "+k]; s != nil {
			s.host = host
		}
		d.mu.Unlock()
		d.message(host, tag, msg)
	}
}

// raise traite une alerte de cette machine. Un agent la transmet : c'est la
// machine centrale qui notifie.
func (d *Daemon) raise(a event.Alert) {
	if a.Host == "" {
		a.Host = d.host
	}
	d.record(a, d.forward == nil)
	if d.forward != nil {
		d.forward.Alert(a)
	}
}

// record bloque si nécessaire, enregistre puis notifie.
func (d *Daemon) record(a event.Alert, notify bool) {
	if d.cfg.Blocking.Enabled && a.Ban > 0 {
		if ip, err := netip.ParseAddr(a.IP); err == nil {
			a.Banned = d.bans.Add(ip, a.Ban, a.Rule)
		}
	}
	slog.Warn("alerte", "severity", a.Severity, "rule", a.Rule, "host", a.Host, "ip", a.IP, "title", a.Title, "detail", a.Detail, "banned", a.Banned)
	d.store.Append(a)
	if notify {
		d.notifier.Alert(a)
	}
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

// forgetSenders oublie les machines retirées de allow_from, par exemple
// remplacées par un agent : elles seraient signalées muettes.
func forgetSenders(senders map[string]time.Time, allowed []netip.Prefix) {
	for s := range senders {
		ip, err := netip.ParseAddr(s)
		if err != nil || !slices.ContainsFunc(allowed, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			delete(senders, s)
		}
	}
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
	for _, p := range d.problems() {
		fmt.Fprintf(&b, "⚠ %s\n", p)
	}
	if d.agents != nil {
		d.machines(&b)
	}
	b.WriteString("Sources :\n")
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, n := range sortedKeys(d.stats) {
		if s := d.stats[n]; s.lines == 0 && d.mayBeQuiet(n) {
			fmt.Fprintf(&b, "  %s : aucune ligne\n", n)
		} else if s.lines == 0 {
			fmt.Fprintf(&b, "  ⚠ %s : aucune ligne reçue\n", n)
		} else {
			fmt.Fprintf(&b, "  %s : %d lignes, dernière à %s\n", n, s.lines, s.last.Format("15:04"))
		}
	}
	return b.String()
}

// mayBeQuiet : le log d'une application peut rester vide toute une journée.
func (d *Daemon) mayBeQuiet(source string) bool {
	return strings.HasPrefix(source, "conteneur ") || slices.ContainsFunc(d.cfg.Sources.Files, func(f config.File) bool {
		return f.Path == source && f.Format != "caddy" && f.Format != "syslog"
	})
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// unban débloque une adresse et explique si elle reste refusée.
func (d *Daemon) unban(ip netip.Addr) (string, error) {
	if !d.bans.Remove(ip) {
		return "", errors.New("adresse non bloquée par IDSLite")
	}
	msg := event.Key(ip).String() + " débloquée"
	if d.bans.Blocked(ip) {
		msg += ", mais toujours refusée : elle figure dans une liste publique. L'ajouter à trusted pour l'autoriser."
	}
	return msg, nil
}

func (d *Daemon) web() *web.Server {
	password := ""
	if d.cfg.Web.PasswordLogin {
		password = d.cfg.Web.Password
	}
	return &web.Server{
		Password: password,
		OIDC:     d.cfg.Web.OIDC,
		Allowed:  d.bans.Protected,
		Each:     d.store.Each,
		Bans:     d.bans.All,
		Blocked:  func(ip netip.Addr) bool { return d.cfg.Blocking.Enabled && d.bans.Blocked(ip) },
		Unban:    d.unban,
		State:    d.state,
		Login: func(ip netip.Addr, ok bool) { // mêmes règles que pour SSH : force brute, nouvelle adresse
			kind := event.AuthFail
			if ok {
				kind = event.AuthOK
			}
			d.event(event.Event{Kind: kind, Host: d.host, Service: "web", IP: ip, User: "idslite"})
		},
	}
}

func (d *Daemon) state() web.State {
	s := web.State{Host: d.host, Started: d.started, Blocking: d.cfg.Blocking.Enabled, Banned: len(d.bans.All()),
		PublicRanges: d.bans.PublicSize(), Problems: append([]string{}, d.problems()...), Sources: d.sources(), Machines: []agent.Machine{}}
	if d.agents != nil {
		s.Machines = d.agents.Machines()
		for _, m := range s.Machines {
			for _, o := range m.Sources {
				if o.Host == "" {
					o.Host = m.Name
				}
				s.Sources = append(s.Sources, o)
			}
		}
	}
	return s
}

func (d *Daemon) sources() []event.Source {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := []event.Source{}
	for _, n := range sortedKeys(d.stats) {
		s := d.stats[n]
		out = append(out, event.Source{Name: n, Host: s.host, Lines: s.lines, Last: s.last})
	}
	return out
}

// admin répond à la ligne de commande sur le socket Unix, réservé à root.
func (d *Daemon) admin() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		if p := d.problems(); len(p) > 0 {
			http.Error(w, strings.Join(p, "\n"), http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, "OK\n")
	})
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
		msg, err := d.unban(ip)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		fmt.Fprintln(w, msg)
	}))
	if d.agents != nil {
		d.agentCommands(mux)
	}
	return mux
}
