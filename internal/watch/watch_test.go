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

// Chaque emplacement par défaut doit être vu, y compris dans les sous-dossiers.
func TestDefaultFiles(t *testing.T) {
	root, r := t.TempDir(), newRecorder()
	w := &Files{Patterns: DefaultFiles, Root: root, State: open(t, t.TempDir()), Raise: r.raise}
	w.Scan()
	for _, p := range []string{"/etc/cron.d/x", "/etc/cron.weekly/x", "/etc/cron.monthly/x", "/etc/anacrontab", "/etc/systemd/system/x.service",
		"/etc/systemd/system/ssh.service.d/override.conf", "/etc/systemd/system/multi-user.target.wants/x.service",
		"/home/loris/.config/systemd/user/x.service", "/home/loris/.config/systemd/user/default.target.wants/x.service",
		"/root/.bashrc", "/root/.ssh/authorized_keys2", "/home/loris/.ssh/authorized_keys2", "/etc/init.d/x", "/etc/udev/rules.d/x.rules"} {
		os.MkdirAll(filepath.Dir(root+p), 0o755)
		os.WriteFile(root+p, []byte("x"), 0o644)
		w.Scan()
		r.expect(t, "file-change", "ajouté : "+p)
	}
	r.none(t)
}

func TestFileDetails(t *testing.T) {
	root, state, r := t.TempDir(), t.TempDir(), newRecorder()
	for _, d := range []string{"/etc/sudoers.d", "/etc/ssh", "/home/loris/.ssh"} {
		os.MkdirAll(root+d, 0o755)
	}
	put := func(p, s string) { os.WriteFile(root+p, []byte(s), 0o600) }
	// Clé et empreinte produites par ssh-keygen.
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO6xCTq8HYyKCGCQZHQfd5zLTd8wd2wSUGMhWQaTdNVK"
	const print = "ed25519 SHA256:mtdLAXuKwOfYukQeSPcsPN0o8CZkBzKZirGQSIL1u8A"
	const passwd, shadow, group = "root:x:0:0::/root:/bin/bash\nloris:x:1000:1000::/home/loris:/bin/bash\n", "root:*:1:::::: \nloris:$y$secret:1::::::\n", "docker:x:990:\nsudo:x:27:loris\n"
	put("/etc/passwd", passwd)
	put("/etc/shadow", shadow)
	put("/etc/group", group)
	put("/etc/ssh/sshd_config", "# PermitRootLogin yes\nPort 22\n")
	put("/home/loris/.ssh/authorized_keys", "")
	start := func() *Files {
		return &Files{Patterns: DefaultFiles, Root: root, State: open(t, state), Raise: r.raise}
	}
	w := start()
	w.Scan()
	r.none(t)
	step := func(p, content, want string) {
		t.Helper()
		put(p, content)
		w.Scan()
		select {
		case a := <-r.ch:
			if a.Detail != want {
				t.Errorf("%q, attendu %q", a.Detail, want)
			}
		default:
			t.Errorf("pas d'alerte pour %s", p)
		}
	}
	step("/etc/passwd", passwd+"evil:x:0:0::/:/bin/sh\n", "modifié : /etc/passwd\n  ajouté : compte evil (UID 0 : tous les droits de root)")
	step("/etc/passwd", passwd, "modifié : /etc/passwd\n  supprimé : compte evil (UID 0 : tous les droits de root)")
	step("/etc/shadow", strings.Replace(shadow, "secret:1", "autre:2", 1), "modifié : /etc/shadow\n  modifié : mot de passe de loris")
	step("/etc/shadow", "root::1::::::\nloris:!$y$secret:1::::::\n", "modifié : /etc/shadow\n  ajouté : compte root utilisable sans mot de passe\n  supprimé : mot de passe de loris")
	step("/etc/group", "docker:x:990:loris\nsudo:x:27:loris\n", "modifié : /etc/group\n  ajouté : loris dans le groupe docker")
	step("/etc/ssh/sshd_config", "PermitRootLogin yes\nPort 22\n", "modifié : /etc/ssh/sshd_config\n  ajouté : option « PermitRootLogin yes »")
	step("/etc/ssh/sshd_config", "PermitRootLogin yes\nPort 22\n# note\n", "modifié : /etc/ssh/sshd_config")
	step("/etc/sudoers.d/x", "# commentaire\nloris  ALL=(ALL) NOPASSWD: ALL\n", "ajouté : /etc/sudoers.d/x\n  ajouté : règle « loris ALL=(ALL) NOPASSWD: ALL »")

	// Clé ajoutée pendant l'arrêt du démon, puis options modifiées.
	w = start()
	step("/home/loris/.ssh/authorized_keys", key+" pc de loris\n", "modifié : /home/loris/.ssh/authorized_keys\n  ajouté : clé SSH "+print+" (pc de loris)")
	step("/home/loris/.ssh/authorized_keys", `command="/bin/sh -c 'x y'" `+key+" pc de loris\n", "modifié : /home/loris/.ssh/authorized_keys\n  modifié : clé SSH "+print+" (pc de loris)")

	// Une alerte reste courte, et l'état ne garde aucun mot de passe.
	var many strings.Builder
	for i := range 50 {
		fmt.Fprintf(&many, "u%02d:x:%d:0::/:/bin/sh\n", i, 2000+i)
	}
	put("/etc/passwd", passwd+many.String())
	w.Scan()
	a := <-r.ch
	if n := strings.Count(a.Detail, "\n"); n != maxDetails || !strings.Contains(a.Detail, "compte u06") || !strings.HasSuffix(a.Detail, "et 43 autres") {
		t.Errorf("%d lignes : %s", n, a.Detail)
	}
	saved, _ := os.ReadFile(state + "/files.json")
	if !strings.Contains(string(saved), "compte loris") || strings.Contains(string(saved), "secret") {
		t.Error("état : ", string(saved))
	}
}

// Une mise à jour d'IDSLite apprend le contenu des fichiers sans rien signaler,
// et ne prétend pas savoir ce qui a changé avant.
func TestDetailsAfterUpgrade(t *testing.T) {
	root, state, r := t.TempDir(), t.TempDir(), newRecorder()
	os.MkdirAll(root+"/etc", 0o755)
	put := func(s string) { os.WriteFile(root+"/etc/passwd", []byte(s), 0o600) }
	put("a:x:1:1::/:/bin/sh\n")
	start := func() *Files {
		w := &Files{Patterns: []string{"/etc/passwd"}, Root: root, State: open(t, state), Raise: r.raise}
		w.Scan()
		return w
	}
	forget := func(w *Files) {
		sig := w.st.Files["/etc/passwd"]
		sig.Items = nil
		w.st.Files["/etc/passwd"] = sig
		w.State.Save("files", w.st)
	}
	forget(start())
	start()
	r.none(t)
	put("a:x:1:1::/:/bin/sh\nb:x:2:2::/:/bin/sh\n")
	forget2 := start()
	if a := <-r.ch; !strings.Contains(a.Detail, "ajouté : compte b") {
		t.Error(a.Detail)
	}
	forget(forget2)
	put("a:x:1:1::/:/bin/sh\n")
	start()
	if a := <-r.ch; a.Detail != "modifié : /etc/passwd" {
		t.Error(a.Detail)
	}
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

func TestUDPRealListener(t *testing.T) {
	r := newRecorder()
	w := &Ports{Proc: "/proc", State: open(t, t.TempDir()), Raise: r.raise}
	w.Scan()
	lo, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lo.Close()
	l, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for range udpScans {
		r.none(t)
		w.Scan()
	}
	r.expect(t, "new-port", l.LocalAddr().String()+"/udp ouvert par watch.test")
	w.Scan()
	r.none(t)
}

// fakeProc imite /proc : chaque port UDP est « adresse port programme ».
func fakeProc(t *testing.T, dir string, udp ...string) {
	t.Helper()
	os.RemoveAll(dir)
	os.MkdirAll(dir+"/net", 0o755)
	os.WriteFile(dir+"/net/tcp", []byte("  sl  local_address\n"), 0o644)
	table := "  sl  local_address rem_address   st\n"
	for i, u := range udp {
		var addr, prog string
		var port int
		if _, err := fmt.Sscan(u, &addr, &port, &prog); err != nil {
			t.Fatal(err)
		}
		state := "07"
		if strings.HasSuffix(u, "connecté") {
			state = "01"
		}
		table += fmt.Sprintf("%d: %s:%04X 00000000:0000 %s 0:0 0:0 0 0 0 %d 2\n", i, addr, port, state, 100+i)
		if prog == "?" {
			continue
		}
		pid := fmt.Sprintf("%s/%d", dir, 10+i)
		os.MkdirAll(pid+"/fd", 0o755)
		os.WriteFile(pid+"/comm", []byte(prog+"\n"), 0o644)
		os.Symlink(fmt.Sprintf("socket:[%d]", 100+i), pid+"/fd/3")
	}
	os.WriteFile(dir+"/net/udp", []byte(table), 0o644)
}

func TestUDPPorts(t *testing.T) {
	const all, lan, lo = "00000000", "0508A8C0", "0100007F"
	proc, state, r := t.TempDir()+"/proc", t.TempDir(), newRecorder()
	start := func() *Ports {
		return &Ports{Proc: proc, Ignore: []uint16{1900}, State: open(t, state), Raise: r.raise}
	}
	w := start()
	scan := func(n int, udp ...string) {
		t.Helper()
		fakeProc(t, proc, udp...)
		for range n {
			w.Scan()
		}
	}
	base := []string{all + " 5353 avahi-daemon", all + " 41000 avahi-daemon"}
	with := func(more ...string) []string { return append(append([]string{}, base...), more...) }
	scan(5, base...)
	r.none(t)
	// Ni les clients, ni le loopback, ni un port ignoré.
	for i := range 6 {
		scan(1, with(fmt.Sprint(all, " ", 2000+i, " unbound"), fmt.Sprint(all, " ", 50000+i, " curl"), all+" 443 firefox connecté", lo+" 53 resolved", all+" 1900 upnpd")...)
	}
	r.none(t)
	scan(udpScans-1, with(all+" 4444 nc")...)
	r.none(t)
	scan(5, with(all+" 4444 nc")...)
	r.expect(t, "new-port", "0.0.0.0:4444/udp ouvert par nc")
	scan(5, with(lan+" 4444 nc", all+" 4444 nc", all+" 5353 ?")...) // autre adresse, programme illisible
	r.none(t)
	scan(3, with(all+" 5353 adb")...) // un second programme sur un port partagé
	r.expect(t, "new-port", "0.0.0.0:5353/udp ouvert par adb")
	r.none(t)

	// Plage dynamique : une alerte par programme, sauf pour les ports publiés par Docker.
	scan(3, with(all+" 51820 boringtun")...)
	r.expect(t, "new-port", "0.0.0.0:51820/udp ouvert par boringtun")
	scan(3, all+" 5353 avahi-daemon", all+" 42000 avahi-daemon", all+" 52000 boringtun")
	r.none(t)
	for _, port := range []string{"40001", "40002"} {
		scan(3, with(all+" "+port+" docker-proxy")...)
		r.expect(t, "new-port", ":"+port+"/udp ouvert par docker-proxy")
	}
	w = start() // rien n'est oublié au redémarrage
	scan(3, with(all+" 4444 nc", all+" 53000 boringtun", all+" 40001 docker-proxy")...)
	r.none(t)
}

// Les ports UDP d'une installation existante sont appris en silence.
func TestUDPAfterUpgrade(t *testing.T) {
	proc, r, st := t.TempDir()+"/proc", newRecorder(), open(t, t.TempDir())
	st.Save("ports", map[string][]string{"0.0.0.0:22": {"sshd"}})
	fakeProc(t, proc, "00000000 123 chronyd")
	w := &Ports{Proc: proc, State: st, Raise: r.raise}
	for range 5 {
		w.Scan()
	}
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
