package watch

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/loorisr/idslite/internal/docker"
	"github.com/loorisr/idslite/internal/event"
	"github.com/loorisr/idslite/internal/store"
)

type recorder struct{ ch chan event.Alert }

func newRecorder() *recorder            { return &recorder{make(chan event.Alert, 100)} }
func (r *recorder) raise(a event.Alert) { r.ch <- a }
func (r *recorder) expect(t *testing.T, rule, contains string) {
	t.Helper()
	select {
	case a := <-r.ch:
		if a.Rule != rule || !strings.Contains(a.Detail, contains) {
			t.Fatalf("%+v, attendu %s / %s", a, rule, contains)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("pas d'alerte %s / %s", rule, contains)
	}
}
func (r *recorder) none(t *testing.T) {
	t.Helper()
	select {
	case a := <-r.ch:
		t.Fatalf("alerte inattendue : %+v", a)
	default:
	}
}

func open(t *testing.T, dir string) *store.Store {
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestFiles(t *testing.T) {
	dir, state, r := t.TempDir(), t.TempDir(), newRecorder()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	put := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(a, "1")
	w := &Files{Patterns: []string{dir + "/*"}, State: open(t, state), Raise: r.raise}
	w.Scan()
	w.Scan()
	r.none(t)
	put(a, "2")
	w.Scan()
	r.expect(t, "file-change", "modifié : "+a)
	os.Chmod(a, 0o644)
	w.Scan()
	r.expect(t, "file-change", "droits modifiés : "+a)
	put(b, "x")
	w.Scan()
	r.expect(t, "file-change", "ajouté : "+b)

	// Une modification faite pendant l'arrêt du démon est vue au redémarrage.
	put(a, "3")
	os.Remove(b)
	other := t.TempDir()
	put(filepath.Join(other, "c"), "x")
	w = &Files{Patterns: []string{dir + "/*", other + "/*"}, State: open(t, state), Raise: r.raise}
	w.Scan()
	r.expect(t, "file-change", "modifié : "+a+"\nsupprimé : "+b)
	w.Scan()
	r.none(t) // le motif ajouté à la configuration est appris en silence
}

func TestCanariesInContainer(t *testing.T) {
	root, r := t.TempDir(), newRecorder()
	os.MkdirAll(root+"/srv/nas", 0o700)
	os.WriteFile(root+"/srv/nas/!piege.docx", []byte("x"), 0o600)
	w := &Files{Patterns: []string{"/srv/nas/!piege.docx"}, Root: root, State: open(t, t.TempDir()), Raise: r.raise, Canaries: true}
	w.Scan()
	r.none(t)
	os.Rename(root+"/srv/nas/!piege.docx", root+"/srv/nas/!piege.docx.enc")
	w.Scan()
	r.expect(t, "ransomware-canary", "supprimé : /srv/nas/!piege.docx")
}

func TestPortsRealListener(t *testing.T) {
	r := newRecorder()
	w := &Ports{Proc: "/proc", State: open(t, t.TempDir()), Raise: r.raise}
	w.Scan()
	r.none(t)
	lo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lo.Close()
	w.Scan()
	r.none(t)
	l, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	w.Scan()
	r.expect(t, "new-port", l.Addr().String()+" ouvert par watch.test")
	l.Close()
	w.Scan()
	w.Scan()
	r.none(t)
}

func TestParseHexAddr(t *testing.T) {
	for in, want := range map[string]string{
		"0100007F:1F90":                         "127.0.0.1:8080",
		"00000000000000000000000001000000:0016": "[::1]:22",
		"0000000000000000FFFF00000101A8C0:01BB": "192.168.1.1:443",
		"00000000000000000000000000000000:0050": "0.0.0.0:80",
	} {
		if got, ok := parseHexAddr(in); !ok || got.String() != want {
			t.Errorf("%s -> %s", in, got)
		}
	}
	for _, bad := range []string{"", "x:y", "01:0016", "0100007F"} {
		if _, ok := parseHexAddr(bad); ok {
			t.Errorf("%q accepté", bad)
		}
	}
}

func TestDevices(t *testing.T) {
	r, st := newRecorder(), open(t, t.TempDir())
	arp := filepath.Join(t.TempDir(), "arp")
	os.WriteFile(arp, []byte(`IP address       HW type     Flags       HW address            Mask     Device
192.168.8.1      0x1         0x2         94:83:c4:00:00:01     *        eth0
192.168.8.9      0x1         0x0         00:00:00:00:00:00     *        eth0
172.18.0.2       0x1         0x2         02:42:ac:12:00:02     *        br-abc
`), 0o600)
	d := &Devices{Learning: time.Hour, State: st, Raise: r.raise}
	d.ScanARP(arp)
	r.none(t)
	if len(d.st.MACs) != 1 {
		t.Errorf("%v", d.st.MACs)
	}
	d.st.Since = time.Now().Add(-2 * time.Hour)
	d.ScanARP(arp)
	r.none(t)
	d.Observe("4a:00:00:00:00:02", netip.MustParseAddr("192.168.8.50"), "tel")
	r.expect(t, "new-device", "tel 192.168.8.50 (4a:00:00:00:00:02)\nAdresse MAC aléatoire")
}

func TestFirewallAndLevels(t *testing.T) {
	r, out := newRecorder(), "-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n"
	w := &Firewall{Checks: []FirewallCheck{{"filter", "INPUT", regexp.MustCompile("(?m)^-P INPUT DROP$")}}, Raise: r.raise,
		rules: func(string, string) (string, error) { return out, nil }}
	w.Scan()
	r.none(t)
	out = "-P INPUT ACCEPT\n"
	w.Scan()
	r.expect(t, "firewall", "filter/INPUT")
	w.Scan()
	r.none(t)

	s := &System{Raise: r.raise}
	for _, pct := range []int{89, 90, 95, 88, 91} { // une seule alerte malgré l'oscillation
		s.level("Disque", pct, 90)
	}
	r.expect(t, "resource", "90 %")
	r.none(t)
	s.level("Disque", 50, 90)
	s.level("Disque", 92, 90)
	r.expect(t, "resource", "92 %")
}

func TestDocker(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	inspect := map[string]string{
		"old": `{"Name":"/web","Config":{"Image":"nginx:1"},"HostConfig":{},"Mounts":[]}`,
		"upd": `{"Name":"/web","Config":{"Image":"nginx:2@sha256:ab"},"HostConfig":{},"Mounts":[]}`,
		"new": `{"Name":"/app","Config":{"Image":"reg:5000/app"},"HostConfig":{},"Mounts":[{"Source":"/srv/data"}]}`,
		"bad": `{"Name":"/evil","Config":{"Image":"x"},"HostConfig":{"Privileged":true,"PidMode":"host","CapAdd":["CAP_SYS_ADMIN"]},"Mounts":[{"Source":"/var/run/docker.sock"}]}`,
	}
	events := make(chan string)
	mux := http.NewServeMux()
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `[{"Id":"old"}]`) })
	mux.HandleFunc("/containers/{id}/json", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, inspect[r.PathValue("id")]) })
	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		for {
			select {
			case e := <-events:
				fmt.Fprintln(w, e)
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			}
		}
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	defer srv.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := newRecorder()
	go (&Docker{Client: docker.New(sock), State: open(t, t.TempDir()), Raise: r.raise, Health: func(error) {}}).Run(ctx)
	start := func(id string) { events <- `{"Action":"start","Actor":{"ID":"` + id + `","Attributes":{}}}` }
	start("upd") // mise à jour d'image : silencieuse
	start("new")
	r.expect(t, "new-container", "app (image reg:5000/app)")
	start("new")
	start("bad")
	r.expect(t, "risky-container", "PID de l'hôte, accès à /var/run/docker.sock, capacité SYS_ADMIN, privilégié")
	events <- `{"Action":"die","Actor":{"Attributes":{"name":"app","exitCode":"143"}}}`
	events <- `{"Action":"die","Actor":{"Attributes":{"name":"app","exitCode":"1"}}}`
	r.expect(t, "container-trouble", "app : arrêté avec le code 1")
	r.none(t)
}
