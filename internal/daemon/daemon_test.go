package daemon

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/loorisr/idslite/internal/ban"
	"github.com/loorisr/idslite/internal/config"
	"github.com/loorisr/idslite/internal/detect"
	"github.com/loorisr/idslite/internal/event"
	"github.com/loorisr/idslite/internal/store"
	"github.com/loorisr/idslite/internal/watch"
)

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// TestEndToEnd suit une attaque du log de Caddy jusqu'au blocage, à la
// notification et au redémarrage.
func TestEndToEnd(t *testing.T) {
	dir, check, syslogAddr, ui := t.TempDir(), freePort(t), freePort(t), freePort(t)
	messages := make(chan string, 10)
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		messages <- string(b)
	}))
	defer hook.Close()
	cfg, err := config.Parse([]byte(fmt.Sprintf(`
state_dir: %[1]s/state
socket: %[1]s/s
sources:
  files: [{path: %[1]s/access.log, format: caddy}]
  syslog: {listen: "%[2]s", allow_from: [127.0.0.1]}
blocking: {enabled: true, listen: "%[3]s"}
web: {enabled: true, listen: "%[5]s", password: "un-mot-de-passe-long"}
notify: {min_severity: info, webhook: {url: "%[4]s"}}
`, dir, syslogAddr, check, hook.URL, ui)))
	if err != nil {
		t.Fatal(err)
	}
	start := func() (stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- Run(ctx, cfg) }()
		return func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}
	status := func(ip string) int {
		for range 50 {
			req, _ := http.NewRequest("GET", "http://"+check+"/check", nil)
			req.Header.Set(ban.Header, ip)
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
				return resp.StatusCode
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("serveur de contrôle injoignable")
		return 0
	}
	expect := func(parts ...string) {
		t.Helper()
		select {
		case m := <-messages:
			for _, p := range parts {
				if !strings.Contains(m, p) {
					t.Errorf("%s ne contient pas %q", m, p)
				}
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("pas de notification %q", parts)
		}
	}

	health := func() int {
		c := http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", dir+"/s")
		}}}
		resp, err := c.Get("http://x/health")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	stop := start()
	if status("203.0.113.7") != 200 {
		t.Fatal("bloquée avant l'attaque")
	}
	if health() != 503 {
		t.Error("le journal de Caddy est absent : la santé devrait être mauvaise")
	}
	line := `{"request":{"client_ip":"203.0.113.7","method":"GET","uri":"/cgi-bin/x/bin/sh"},"status":404}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "access.log"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	expect("exploitation web", "203.0.113.7 (bloquée)")
	if health() != 200 {
		t.Error("santé mauvaise alors que tout fonctionne")
	}
	if status("203.0.113.7") != 403 || status("203.0.113.8") != 200 {
		t.Error("blocage incorrect")
	}

	conn, err := net.Dial("udp", syslogAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for range 5 {
		fmt.Fprint(conn, "<30>Dec 26 13:00:00 pve pvedaemon[9]: authentication failure; rhost=::ffff:192.168.8.5 user=root@pam msg=x")
	}
	expect("Proxmox [pve]", "critical", `192.168.8.5\n`)

	// Interface web : force brute signalée, puis déblocage après connexion.
	browser := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	browser.Jar, _ = cookiejar.New(nil)
	post := func(path, key, value string) int {
		resp, err := browser.PostForm("http://"+ui+path, url.Values{key: {value}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	for range 5 {
		post("/login", "password", "faux")
	}
	expect("interface IDSLite", "127.0.0.1")
	if c := post("/api/unban", "ip", "203.0.113.7"); c != 401 {
		t.Errorf("déblocage sans mot de passe : %d", c)
	}
	if c := post("/login", "password", "un-mot-de-passe-long"); c != 303 {
		t.Fatalf("connexion : %d", c)
	}
	expect("RÉUSSIE après une force brute")
	expect("nouvelle adresse")
	if c := post("/api/unban", "ip", "203.0.113.7"); c != 200 || status("203.0.113.7") != 200 {
		t.Errorf("déblocage : %d", c)
	}
	line = strings.ReplaceAll(line, "203.0.113.7", "203.0.113.70")
	f, err := os.OpenFile(filepath.Join(dir, "access.log"), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(line)
	f.Close()
	expect("203.0.113.70 (bloquée)")
	stop()

	defer start()()
	if status("203.0.113.70") != 403 || status("203.0.113.7") != 200 {
		t.Error("blocages mal rétablis au redémarrage")
	}
}

func TestForgetSenders(t *testing.T) {
	now := time.Now()
	s := map[string]time.Time{"192.168.8.1": now, "192.168.8.11": now, "10.0.0.7": now}
	forgetSenders(s, []netip.Prefix{netip.MustParsePrefix("192.168.8.1/32"), netip.MustParsePrefix("10.0.0.0/24")})
	if _, removed := s["192.168.8.11"]; removed || len(s) != 2 {
		t.Error(s)
	}
}

// TestKeywordSources cherche des mots-clés dans un fichier et dans journald.
func TestKeywordSources(t *testing.T) {
	cfg, err := config.Parse([]byte(`
sources:
  journal: true
  journal_keywords:
    - { name: kernel, keywords: [I/O error] }
    - { name: "*", keywords: [segfault], ignore: [essai] }
  files:
    - { path: /var/log/borg.log, keywords: [backup failed] }
    - { path: /var/log/access.log, format: caddy, keywords: [/secret] }
    - { path: /var/log/syslog, format: syslog, keywords: [panic] }
`))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d := &Daemon{cfg: cfg, host: "vm", store: st, notifier: cfg.Notifier(), stats: map[string]*sourceStat{}, engine: detect.New(cfg.DetectRules(), nil)}
	var got []string
	k := &watch.Keywords{Raise: func(a event.Alert) { got = append(got, a.Detail) }}
	expect := func(want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%q, attendu %q", got, want)
		}
		got = nil
	}
	d.journalLine(k, "kernel", "sda: I/O error, segfault")
	expect("journald, kernel : « I/O error »\nsda: I/O error, segfault", "journald, kernel : « segfault »\nsda: I/O error, segfault")
	d.journalLine(k, "borg", "I/O error")
	d.journalLine(k, "php", "segfault d'essai")
	expect()
	const self = "0123456789abcdef"
	files := cfg.Sources.Files
	d.fileLine(k, &files[0], self, []byte("Backup FAILED\r"))
	expect("/var/log/borg.log : « backup failed »\nBackup FAILED")
	d.fileLine(k, &files[1], self, []byte(`{"request":{"client_ip":"192.168.8.9","uri":"/secret"},"status":200}`))
	expect("/var/log/access.log : « /secret »\n" + `{"request":{"client_ip":"192.168.8.9","uri":"/secret"},"status":200}`)
	d.fileLine(k, &files[2], self, []byte("Dec 26 13:00:00 vm idslite[9]: WARN alerte panic"))
	d.fileLine(k, &files[2], self, []byte("Dec 26 13:00:00 vm 0123456789ab[9]: WARN alerte panic"))
	expect() // le log d'IDSLite, recopié par rsyslog
	d.fileLine(k, &files[2], self, []byte("Dec 26 13:00:00 vm app[9]: panic"))
	expect("/var/log/syslog : « panic »\nDec 26 13:00:00 vm app[9]: panic")

	// Un fichier lu pour ses mots-clés n'est pas un log de connexions.
	for range 20 {
		line := []byte("Dec 26 13:00:00 vm sshd[9]: Failed password for root from 203.0.113.9 port 1 ssh2")
		d.fileLine(k, &files[0], self, line)
	}
	if list, _ := st.Alerts(10); len(list) != 0 {
		t.Errorf("%+v", list)
	}
}
