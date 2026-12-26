package daemon

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/loorisr/idslite/internal/config"
)

// TestAgent relie deux démons : une attaque vue par l'agent est notifiée et
// bloquée par la machine centrale, et par elle seule.
func TestAgent(t *testing.T) {
	dir, port := t.TempDir(), freePort(t)
	messages := make(chan string, 10)
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		messages <- r.URL.Path + " " + string(b)
	}))
	defer hook.Close()
	start := func(yaml string) {
		cfg, err := config.Parse([]byte(yaml))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- Run(ctx, cfg) }()
		t.Cleanup(func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
	}
	command := func(name, method, path string) string {
		c := http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, name+".sock"))
		}}}
		for range 100 {
			req, _ := http.NewRequest(method, "http://x"+path, nil)
			if resp, err := c.Do(req); err == nil {
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				return string(b)
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("démon injoignable")
		return ""
	}
	start(fmt.Sprintf(`
state_dir: %[1]s/central
socket: %[1]s/central.sock
agents: {listen: "%[2]s"}
blocking: {enabled: true, listen: "unix:%[1]s/check"}
notify: {min_severity: info, webhook: {url: "%[3]s/central"}}
`, dir, port, hook.URL))
	block := command("central", "POST", "/agent-add?name=pi4")
	if again := command("central", "POST", "/agent-add?name=pi4"); !strings.Contains(again, "existe déjà") {
		t.Error(again)
	}
	if !regexp.MustCompile(`(?m)^forward:\n  to: "` + port + `"\n  key: "[\w-]{86}"$`).MatchString(block) {
		t.Fatal(block)
	}
	logFile := filepath.Join(dir, "authelia.log")
	if err := os.WriteFile(logFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	start(fmt.Sprintf(`
state_dir: %[1]s/agent
socket: %[1]s/agent.sock
sources: {files: [{path: %[2]s, format: authelia}]}
notify: {min_severity: info, webhook: {url: "%[3]s/agent"}}
%[4]s`, dir, logFile, hook.URL, block))
	command("agent", "GET", "/health")
	time.Sleep(1200 * time.Millisecond) // la lecture d'un fichier commence à sa fin
	f, err := os.OpenFile(logFile, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		fmt.Fprintln(f, `time="2026-12-26T15:55:17Z" level=error msg="Unsuccessful 1FA authentication attempt by user 'loris'" method=POST path=/api/firstfactor remote_ip=203.0.113.50`)
	}
	f.Close()
	select {
	case m := <-messages:
		for _, want := range []string{"/central ", "[pi4", "203.0.113.50 (bloquée)", "authelia (loris)"} {
			if !strings.Contains(m, want) {
				t.Errorf("%s ne contient pas %q", m, want)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("alerte non transmise")
	}
	if s := command("central", "GET", "/bans"); !strings.Contains(s, "203.0.113.50/32") {
		t.Error(s)
	}
	if s := command("central", "GET", "/status"); !strings.Contains(s, "pi4 : dernières nouvelles") || !strings.Contains(s, "app-bruteforce : 1") {
		t.Error(s)
	}
	if s := command("agent", "GET", "/health"); s != "OK\n" {
		t.Error(s)
	}
	if len(messages) > 0 {
		t.Error("alerte notifiée deux fois : ", <-messages)
	}
}
