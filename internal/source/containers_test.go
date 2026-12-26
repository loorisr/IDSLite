package source

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/loorisr/idslite/internal/docker"
)

func frame(stream byte, s string) []byte {
	h := make([]byte, 8, 8+len(s))
	h[0] = stream
	binary.BigEndian.PutUint32(h[4:], uint32(len(s)))
	return append(h, s...)
}

func TestContainers(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	stamp := func(d time.Duration, s string) string {
		return time.Now().Add(d).UTC().Format(time.RFC3339Nano) + " " + s
	}
	var mu sync.Mutex
	list, reads, sinces := `[{"Id":"a","Names":["/x/lien","/authelia"],"State":"running"},{"Id":"t","Names":["/tty-1"],"State":"running"},{"Id":"n","Names":["/autre"],"State":"running"},{"Id":"moi","Names":["/tty-idslite"],"State":"running"}]`, 0, []string{}
	mux := http.NewServeMux()
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprint(w, list)
	})
	mux.HandleFunc("/containers/{id}/json", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"Config":{"Tty":%t}}`, r.PathValue("id") == "t")
	})
	mux.HandleFunc("/containers/{id}/logs", func(w http.ResponseWriter, r *http.Request) {
		switch r.PathValue("id") {
		case "t":
			fmt.Fprint(w, stamp(time.Millisecond, "\x1b[32mcouleur\x1b[0m\r\n"))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case "a":
			mu.Lock()
			reads++
			n := reads
			sinces = append(sinces, r.FormValue("since"))
			mu.Unlock()
			if n == 1 {
				http.Error(w, "configured logging driver does not support reading", http.StatusInternalServerError)
				return
			}
			w.Write(frame(1, stamp(-time.Hour, "ancienne\n")))
			line := stamp(time.Duration(n)*time.Millisecond, fmt.Sprintf("ligne %d", n))
			w.Write(frame(1, line[:20])) // une ligne peut être coupée en deux
			w.Write(frame(1, line[20:]+"\n"))
			w.Write(frame(2, stamp(time.Millisecond, strings.Repeat("x", 300<<10)+"\n"))) // trop longue : ignorée
			w.(http.Flusher).Flush()
			if n > 2 {
				<-r.Context().Done()
			} // sinon la lecture se termine, comme à un redémarrage
		default:
			t.Error("conteneur non demandé")
		}
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	defer srv.Close()

	lines, health := make(chan string, 20), [3][]string{}
	note := func(i int) func(error) {
		return func(err error) {
			mu.Lock()
			defer mu.Unlock()
			if s := fmt.Sprint(err); len(health[i]) == 0 || health[i][len(health[i])-1] != s {
				health[i] = append(health[i], s)
			}
		}
	}
	line := func(name, s string, entries []int) { lines <- fmt.Sprint(name, "|", s, entries) }
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Containers(ctx, docker.New(sock), "moi", 20*time.Millisecond, []Container{{"authelia", note(0)}, {"tty-*", note(1)}, {"absent", note(2)}, {"*th*", func(error) {}}}, line)
	}()
	got := map[string]int{}
	for range 3 {
		select {
		case s := <-lines:
			got[s]++
		case <-time.After(5 * time.Second):
			t.Fatal("ligne manquante, reçu : ", got)
		}
	}
	time.Sleep(400 * time.Millisecond)
	cancel()
	<-done
	if len(lines) > 0 || got["authelia|ligne 2[0 3]"] != 1 || got["authelia|ligne 3[0 3]"] != 1 || got["tty-1|couleur[1]"] != 1 {
		t.Error(got, len(lines))
	}
	if sinces[1] == sinces[2] {
		t.Error("la reprise ne part pas de la dernière ligne lue")
	}
	if h := strings.Join(health[0], " > "); !strings.Contains(h, "does not support reading") || !strings.HasSuffix(h, "> <nil>") {
		t.Error("santé : ", h)
	}
	if h := strings.Join(health[2], " > "); h != "<nil> > aucun conteneur de ce nom" {
		t.Error("santé : ", h)
	}
}

// Un conteneur qui démarre et s'arrête entre deux vérifications est lu quand
// même, à chaque fois.
func TestShortLived(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	starts, run := make(chan string), 0
	var mu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("/containers/json", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `[{"Id":"b","Names":["/backup"],"State":"exited"},{"Id":"o","Names":["/old"],"State":"exited"}]`)
	})
	mux.HandleFunc("/containers/{id}/json", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"Config":{}}`) })
	mux.HandleFunc("/containers/{id}/logs", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		run++
		w.Write(frame(1, fmt.Sprintf("%s %s échec %d\n", time.Now().UTC().Format(time.RFC3339Nano), r.PathValue("id"), run)))
	})
	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		for {
			select {
			case id := <-starts:
				fmt.Fprintf(w, `{"Action":"start","Actor":{"ID":%q}}`+"\n", id)
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			}
		}
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	defer srv.Close()
	lines := make(chan string, 10)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		Containers(ctx, docker.New(sock), "", time.Hour, []Container{{"*", func(error) {}}}, func(name, s string, _ []int) { lines <- name + "|" + s })
	}()
	for i := range 2 {
		starts <- "b"
		select {
		case s := <-lines:
			if want := fmt.Sprintf("backup|b échec %d", i+1); s != want {
				t.Errorf("%q, attendu %q", s, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("logs non lus")
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	if len(lines) > 0 {
		t.Error("ligne en trop : ", <-lines)
	}
}
