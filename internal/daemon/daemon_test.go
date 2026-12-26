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
	"strings"
	"testing"
	"time"

	"github.com/loorisr/idslite/internal/ban"
	"github.com/loorisr/idslite/internal/config"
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
