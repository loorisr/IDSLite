// Package config lit et valide la configuration YAML.
package config

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/loorisr/idslite/internal/agent"
	"github.com/loorisr/idslite/internal/detect"
	"github.com/loorisr/idslite/internal/event"
	"github.com/loorisr/idslite/internal/notify"
	"github.com/loorisr/idslite/internal/parse"
	"github.com/loorisr/idslite/internal/watch"
	"github.com/loorisr/idslite/internal/web"
)

type Config struct {
	StateDir string `yaml:"state_dir"`
	Socket   string `yaml:"socket"`

	// HostRoot est la racine de l'hôte vue depuis le conteneur. L'image la fixe
	// par IDSLITE_HOST_ROOT ; les chemins de ce fichier restent ceux de l'hôte.
	HostRoot string `yaml:"-"`

	Heartbeat struct {
		URL      string        `yaml:"url"`
		Interval time.Duration `yaml:"interval"`
	} `yaml:"heartbeat"`

	Sources struct {
		Journal         bool        `yaml:"journal"`
		JournalKeywords []Program   `yaml:"journal_keywords"`
		Files           []File      `yaml:"files"`
		Containers      []Container `yaml:"containers"`
		Syslog          struct {
			Listen       string        `yaml:"listen"`
			AllowFrom    []Prefix      `yaml:"allow_from"`
			SilenceAfter time.Duration `yaml:"silence_after"`
		} `yaml:"syslog"`
	} `yaml:"sources"`

	// Une machine est soit centrale (agents), soit agent (forward), soit seule.
	Agents struct {
		Listen string `yaml:"listen"`
	} `yaml:"agents"`
	Forward struct {
		To  string `yaml:"to"`
		Key string `yaml:"key"`
	} `yaml:"forward"`

	Trusted  []Prefix        `yaml:"trusted"`
	Rules    map[string]Rule `yaml:"rules"`
	Blocking struct {
		Enabled bool     `yaml:"enabled"`
		Listen  string   `yaml:"listen"`
		Lists   []string `yaml:"lists"`
	} `yaml:"blocking"`

	Web struct {
		Enabled       bool      `yaml:"enabled"`
		Listen        string    `yaml:"listen"`
		Password      string    `yaml:"password"`
		PasswordLogin bool      `yaml:"password_login"`
		OIDC          *web.OIDC `yaml:"oidc"`
	} `yaml:"web"`

	Watch struct {
		Ports struct {
			Enabled bool     `yaml:"enabled"`
			Ignore  []uint16 `yaml:"ignore"`
		} `yaml:"ports"`
		Files struct {
			Enabled bool     `yaml:"enabled"`
			Extra   []string `yaml:"extra"`
		} `yaml:"files"`
		Canaries []string `yaml:"canaries"`
		Docker   struct {
			Enabled bool   `yaml:"enabled"`
			Socket  string `yaml:"socket"`
		} `yaml:"docker"`
		Devices struct {
			Enabled  bool          `yaml:"enabled"`
			Learning time.Duration `yaml:"learning"`
		} `yaml:"devices"`
		System struct {
			Enabled   bool     `yaml:"enabled"`
			Disks     []string `yaml:"disks"`
			DiskMax   int      `yaml:"disk_max"`
			MemoryMax int      `yaml:"memory_max"`
		} `yaml:"system"`
		Firewall []struct {
			Table  string `yaml:"table"`
			Chain  string `yaml:"chain"`
			Expect string `yaml:"expect"`
		} `yaml:"firewall"`
	} `yaml:"watch"`

	Notify struct {
		MinSeverity  event.Severity `yaml:"min_severity"`
		MaxPerHour   int            `yaml:"max_per_hour"`
		QuietHours   string         `yaml:"quiet_hours"`
		DailySummary string         `yaml:"daily_summary"`
		Ntfy         struct {
			Server string `yaml:"server"`
			Topic  string `yaml:"topic"`
			Token  string `yaml:"token"`
		} `yaml:"ntfy"`
		Pushover struct {
			Token string `yaml:"token"`
			User  string `yaml:"user"`
		} `yaml:"pushover"`
		Telegram struct {
			Token  string `yaml:"token"`
			ChatID string `yaml:"chat_id"`
		} `yaml:"telegram"`
		Discord struct {
			Webhook string `yaml:"webhook"`
		} `yaml:"discord"`
		Webhook struct {
			URL string `yaml:"url"`
		} `yaml:"webhook"`
	} `yaml:"notify"`

	// Valeurs dérivées, remplies par Load.
	QuietStart, QuietEnd time.Duration         `yaml:"-"`
	Summary              *time.Duration        `yaml:"-"`
	Firewall             []watch.FirewallCheck `yaml:"-"`
	ForwardKey           agent.Key             `yaml:"-"`
}

type File struct {
	Path   string `yaml:"path"`
	Format string `yaml:"format"` // facultatif si l'entrée ne sert qu'aux mots-clés
	Search `yaml:",inline"`
}

// Program désigne un ou plusieurs programmes dans journald.
type Program struct {
	Name   string `yaml:"name"` // * et ? admis
	Search `yaml:",inline"`
}

// Search décrit les mots-clés à chercher dans un log.
type Search struct {
	Keywords []Keyword `yaml:"keywords"`
	Ignore   []string  `yaml:"ignore"` // une ligne avec un de ces textes ne déclenche aucun mot-clé

	Words       []watch.Keyword  `yaml:"-"`
	IgnoreExprs []*regexp.Regexp `yaml:"-"`
}

func (s *Search) empty() bool { return s.Keywords == nil && s.Ignore == nil }

func (s *Search) compile(name string) error {
	for i := range s.Keywords {
		w, err := s.Keywords[i].compile()
		if err != nil {
			return fmt.Errorf("%s : %w", name, err)
		}
		s.Words = append(s.Words, w)
	}
	for _, t := range s.Ignore {
		if t == "" {
			return fmt.Errorf("%s : texte vide dans ignore", name)
		}
		s.IgnoreExprs = append(s.IgnoreExprs, regexp.MustCompile("(?i)"+regexp.QuoteMeta(t)))
	}
	return nil
}

// Container désigne un ou plusieurs conteneurs dont lire les logs.
type Container struct {
	Name         string `yaml:"name"`          // * et ? admis
	App          string `yaml:"app"`           // déduit du nom s'il est absent
	LoginFailure string `yaml:"login_failure"` // expression régulière, à la place de app
	Ban          *bool  `yaml:"ban"`
	Search       `yaml:",inline"`

	Parser parse.App `yaml:"-"` // sans nom si l'entrée ne sert qu'aux mots-clés
}

// Keyword est un simple texte, ou un texte ou une expression avec des réglages.
type Keyword struct {
	Text     string         `yaml:"text"`
	Regex    string         `yaml:"regex"`
	Severity event.Severity `yaml:"severity"`
	Cooldown time.Duration  `yaml:"cooldown"`
}

func (k *Keyword) UnmarshalYAML(n *yaml.Node) error {
	k.Severity, k.Cooldown = event.Warning, 10*time.Minute
	if n.Kind == yaml.ScalarNode {
		return n.Decode(&k.Text)
	}
	for i := 0; i < len(n.Content); i += 2 { // Decode ne refuse pas les clés inconnues
		if key := n.Content[i].Value; n.Kind == yaml.MappingNode && !slices.Contains([]string{"text", "regex", "severity", "cooldown"}, key) {
			return fmt.Errorf("line %d: field %s not found in keywords", n.Content[i].Line, key)
		}
	}
	type plain Keyword
	return n.Decode((*plain)(k))
}

// compile ignore la casse.
func (k *Keyword) compile() (watch.Keyword, error) {
	w := watch.Keyword{Label: k.Text + k.Regex, Severity: k.Severity, Cooldown: k.Cooldown}
	if (k.Text == "") == (k.Regex == "") {
		return w, errors.New("keywords : il faut text ou regex, non vide")
	}
	expr := k.Regex
	if k.Text != "" {
		expr = regexp.QuoteMeta(k.Text)
	}
	var err error
	if w.Expr, err = regexp.Compile("(?i)" + expr); err != nil {
		return w, fmt.Errorf("keywords : %w", err)
	}
	if w.Expr.MatchString("") {
		return w, fmt.Errorf("keywords : %q correspond à toutes les lignes", w.Label)
	}
	if k.Cooldown < 0 {
		return w, fmt.Errorf("keywords : cooldown négatif pour %q", w.Label)
	}
	return w, nil
}

func (c *Container) resolve() error {
	if _, err := path.Match(c.Name, ""); c.Name == "" || err != nil {
		return fmt.Errorf("name manquant ou invalide (%q)", c.Name)
	}
	if err := c.compile(c.Name); err != nil {
		return err
	}
	var ok bool
	switch {
	case c.App != "" && c.LoginFailure != "":
		return fmt.Errorf("%s : choisir entre app et login_failure", c.Name)
	case c.LoginFailure != "":
		var err error
		if c.Parser, err = parse.CustomApp(cmp.Or(strings.Trim(c.Name, "*?"), "application"), c.LoginFailure); err != nil {
			return fmt.Errorf("%s : login_failure : %w", c.Name, err)
		}
	case c.App != "":
		if c.Parser, ok = parse.FindApp(c.App); !ok {
			return fmt.Errorf("%s : application inconnue %q (%s)", c.Name, c.App, strings.Join(parse.AppNames(), ", "))
		}
	default:
		if c.Parser, ok = parse.FindApp(c.Name); !ok && c.empty() {
			return fmt.Errorf("%s : application non reconnue, préciser app (%s), login_failure ou keywords", c.Name, strings.Join(parse.AppNames(), ", "))
		}
	}
	if c.Ban != nil {
		c.Parser.NoBan = !*c.Ban
	}
	return nil
}

// Rule modifie une règle intégrée ; les champs absents gardent leur valeur.
type Rule struct {
	Enabled   *bool           `yaml:"enabled"`
	Threshold *int            `yaml:"threshold"`
	Window    *time.Duration  `yaml:"window"`
	Ban       *time.Duration  `yaml:"ban"`
	Severity  *event.Severity `yaml:"severity"`
}

// Prefix accepte une adresse seule ou un réseau CIDR.
type Prefix struct{ netip.Prefix }

func (p *Prefix) UnmarshalText(b []byte) error {
	s := string(b)
	if ip, err := netip.ParseAddr(s); err == nil {
		p.Prefix = netip.PrefixFrom(ip, ip.BitLen())
		return nil
	}
	v, err := netip.ParsePrefix(s)
	if err != nil {
		return fmt.Errorf("adresse ou réseau invalide : %q", s)
	}
	p.Prefix = v.Masked()
	return nil
}

func Prefixes(ps []Prefix) []netip.Prefix {
	out := make([]netip.Prefix, len(ps))
	for i, p := range ps {
		out[i] = p.Prefix
	}
	return out
}

func defaults() *Config {
	c := &Config{StateDir: "/var/lib/idslite", Socket: "/run/idslite/idslite.sock", HostRoot: os.Getenv("IDSLITE_HOST_ROOT")}
	c.Heartbeat.Interval = 5 * time.Minute
	c.Sources.Syslog.SilenceAfter = 24 * time.Hour
	c.Blocking.Listen = "127.0.0.1:9911"
	c.Web.Listen = "127.0.0.1:9912"
	c.Web.PasswordLogin = true
	c.Watch.Docker.Socket = "/var/run/docker.sock"
	c.Watch.Devices.Learning = 72 * time.Hour
	c.Watch.System.Disks = []string{"/"}
	c.Watch.System.DiskMax, c.Watch.System.MemoryMax = 90, 95
	c.Notify.MinSeverity = event.Warning
	c.Notify.MaxPerHour = 20
	return c
}

func Load(file string) (*Config, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	c, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s : %w", file, err)
	}
	return c, nil
}

func Parse(b []byte) (*Config, error) {
	c := defaults()
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true) // une faute de frappe ne doit pas désactiver une protection en silence
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return c, c.validate()
}

func (c *Config) validate() error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	for i := range c.Sources.Files {
		f := &c.Sources.Files[i]
		known := f.Format == "caddy" || f.Format == "syslog" || slices.Contains(parse.AppNames(), f.Format)
		if f.Path == "" || !known && (f.Format != "" || f.empty()) {
			fail("sources.files : il faut un path et un format caddy, syslog ou une application, ou des keywords (%q, %q)", f.Path, f.Format)
		}
		if err := f.compile(f.Path); err != nil {
			fail("sources.files : %w", err)
		}
	}
	for i := range c.Sources.JournalKeywords {
		p := &c.Sources.JournalKeywords[i]
		if _, err := path.Match(p.Name, ""); p.Name == "" || err != nil || p.empty() {
			fail("sources.journal_keywords : il faut un name valide et des keywords (%q)", p.Name)
		}
		if err := p.compile(p.Name); err != nil {
			fail("sources.journal_keywords : %w", err)
		}
	}
	if len(c.Sources.JournalKeywords) > 0 && !c.Sources.Journal {
		fail("sources.journal_keywords demande journal: true")
	}
	for i := range c.Sources.Containers {
		if err := c.Sources.Containers[i].resolve(); err != nil {
			fail("sources.containers : %w", err)
		}
	}
	if f := c.Forward; f.To != "" || f.Key != "" {
		var err error
		if c.ForwardKey, err = agent.ParseKey(f.Key); err != nil {
			fail("forward.key : %w", err)
		}
		if host, port, err := net.SplitHostPort(f.To); err != nil || host == "" || port == "" {
			fail("forward.to : adresse:port de la machine centrale attendue (%q)", f.To)
		}
		if c.Agents.Listen != "" {
			fail("agents et forward s'excluent : une machine est centrale ou agent")
		}
		if c.Notify.DailySummary != "" {
			fail("notify.daily_summary : à retirer, le résumé est envoyé par la machine centrale")
		}
	}
	if c.Sources.Syslog.Listen != "" && len(c.Sources.Syslog.AllowFrom) == 0 {
		fail("sources.syslog.allow_from est obligatoire : syslog n'est pas authentifié")
	}

	if c.Web.Enabled {
		if c.Web.PasswordLogin && len(c.Web.Password) < 12 {
			fail("web.password doit avoir au moins 12 caractères")
		}
		if !c.Web.PasswordLogin && c.Web.OIDC == nil {
			fail("web : aucune connexion possible, password_login: false demande oidc")
		}
		if c.Web.OIDC != nil {
			if err := c.Web.OIDC.Validate(); err != nil {
				fail("web.oidc : %w", err)
			}
		}
		if ap, err := netip.ParseAddrPort(c.Web.Listen); !strings.HasPrefix(c.Web.Listen, "unix:/") && (err != nil || !ap.Addr().IsLoopback()) {
			fail("web.listen : 127.0.0.1:port ou unix:/chemin attendu, l'accès depuis le réseau passe par Caddy")
		}
		if c.Web.Listen == c.Blocking.Listen {
			fail("web.listen et blocking.listen doivent être différents")
		}
	}

	names := []string{}
	for _, r := range detect.DefaultRules(nil) {
		names = append(names, r.Name)
	}
	for n, r := range c.Rules {
		if !slices.Contains(names, n) {
			fail("règle inconnue %q (règles : %s)", n, strings.Join(names, ", "))
		}
		if r.Threshold != nil && *r.Threshold < 1 {
			fail("rules.%s.threshold doit être au moins 1", n)
		}
		if r.Window != nil && *r.Window <= 0 {
			fail("rules.%s.window doit être positif", n)
		}
	}

	for _, p := range c.Watch.Files.Extra {
		if !strings.HasPrefix(p, "/") {
			fail("watch.files.extra : chemin absolu attendu (%q)", p)
		}
	}
	for _, u := range append(slices.Clone(c.Blocking.Lists), c.Heartbeat.URL) {
		if p, err := url.Parse(u); u != "" && (err != nil || p.Host == "" || p.Scheme != "https" && p.Scheme != "http") {
			fail("blocking.lists et heartbeat.url : adresse http(s) attendue")
		}
	}
	if c.Heartbeat.Interval < 10*time.Second {
		fail("heartbeat.interval doit être d'au moins 10s")
	}
	for _, f := range c.Watch.Firewall {
		re, err := regexp.Compile("(?m)" + f.Expect)
		if err != nil || f.Chain == "" || f.Expect == "" {
			fail("watch.firewall : chain et expect (expression régulière valide) sont obligatoires")
			continue
		}
		if f.Table == "" {
			f.Table = "filter"
		}
		c.Firewall = append(c.Firewall, watch.FirewallCheck{Table: f.Table, Chain: f.Chain, Expect: re})
	}

	if q := c.Notify.QuietHours; q != "" {
		a, b, _ := strings.Cut(q, "-")
		var err1, err2 error
		c.QuietStart, err1 = clock(a)
		c.QuietEnd, err2 = clock(b)
		if err1 != nil || err2 != nil {
			fail("notify.quiet_hours : format attendu \"23:00-07:00\" (%q)", q)
		}
	}
	if s := c.Notify.DailySummary; s != "" {
		d, err := clock(s)
		if err != nil {
			fail("notify.daily_summary : format attendu \"08:00\" (%q)", s)
		}
		c.Summary = &d
	}
	n := &c.Notify
	if (n.Telegram.Token == "") != (n.Telegram.ChatID == "") {
		fail("notify.telegram : token et chat_id vont ensemble")
	}
	if (n.Pushover.Token == "") != (n.Pushover.User == "") {
		fail("notify.pushover : token et user vont ensemble")
	}
	if n.Ntfy.Topic == "" && (n.Ntfy.Server != "" || n.Ntfy.Token != "") {
		fail("notify.ntfy : topic manquant")
	}
	return errors.Join(errs...)
}

func clock(s string) (time.Duration, error) {
	t, err := time.Parse("15:04", strings.TrimSpace(s))
	return time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute, err
}

// JournalTags liste les programmes à lire dans journald, ou nil pour les lire tous.
func (c *Config) JournalTags() []string {
	tags := slices.Clone(parse.JournalTags)
	for _, p := range c.Sources.JournalKeywords {
		if strings.ContainsAny(p.Name, `*?[\`) {
			return nil
		}
		tags = append(tags, p.Name)
	}
	return tags
}

// Match indique si le programme est désigné. Contrairement à path.Match, *
// couvre aussi « postfix/smtpd ».
func (p *Program) Match(name string) bool {
	ok, _ := path.Match(strings.ReplaceAll(p.Name, "/", "\x00"), strings.ReplaceAll(name, "/", "\x00"))
	return ok
}

// LocalCanaries renvoie les pièges désignés par un chemin complet, surveillés
// sur cette machine. Les autres ne sont cherchés que dans l'audit Samba.
func (c *Config) LocalCanaries() []string {
	return slices.DeleteFunc(slices.Clone(c.Watch.Canaries), func(p string) bool { return !strings.HasPrefix(p, "/") })
}

func (c *Config) canaryNames() []string {
	var out []string
	for _, p := range c.Watch.Canaries {
		out = append(out, path.Base(p))
	}
	return out
}

// DetectRules renvoie les règles intégrées avec les réglages de l'utilisateur.
func (c *Config) DetectRules() []detect.Rule {
	rules := detect.DefaultRules(c.canaryNames())
	for i := range rules {
		r, o := &rules[i], c.Rules[rules[i].Name]
		r.Enabled = o.Enabled == nil || *o.Enabled
		if o.Threshold != nil {
			r.Threshold = *o.Threshold
		}
		if o.Window != nil {
			r.Window = *o.Window
		}
		if o.Ban != nil {
			r.Ban = *o.Ban
		}
		if o.Severity != nil {
			r.Severity, r.Local = *o.Severity, *o.Severity
		}
	}
	return rules
}

// Notifier construit l'envoi des alertes.
func (c *Config) Notifier() *notify.Notifier {
	n := &notify.Notifier{Min: c.Notify.MinSeverity, MaxPerHour: c.Notify.MaxPerHour, QuietStart: c.QuietStart, QuietEnd: c.QuietEnd}
	if t := c.Notify.Ntfy; t.Topic != "" {
		if t.Server == "" {
			t.Server = "https://ntfy.sh"
		}
		n.Targets = append(n.Targets, notify.Ntfy(t.Server, t.Topic, t.Token))
	}
	if t := c.Notify.Pushover; t.Token != "" {
		n.Targets = append(n.Targets, notify.Pushover(t.Token, t.User))
	}
	if t := c.Notify.Telegram; t.Token != "" {
		n.Targets = append(n.Targets, notify.Telegram(t.Token, t.ChatID))
	}
	if u := c.Notify.Discord.Webhook; u != "" {
		n.Targets = append(n.Targets, notify.Discord(u))
	}
	if u := c.Notify.Webhook.URL; u != "" {
		n.Targets = append(n.Targets, notify.Webhook(u))
	}
	return n
}
