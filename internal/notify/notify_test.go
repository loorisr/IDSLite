package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/loorisr/idslite/internal/event"
)

func setup(t *testing.T, n *Notifier, status ...int) chan string {
	got := make(chan string, 100)
	i := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if i < len(status) {
			w.WriteHeader(status[i])
			i++
			return
		}
		got <- string(b)
	}))
	t.Cleanup(srv.Close)
	n.Targets = []Target{Webhook(srv.URL)}
	n.backoff = time.Millisecond
	n.Start(t.Context())
	return got
}

func next(t *testing.T, ch chan string) string {
	t.Helper()
	select {
	case s := <-ch:
		return s
	case <-time.After(3 * time.Second):
		t.Fatal("rien reçu")
		return ""
	}
}

func TestLimits(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.Local)
	n := &Notifier{Min: event.Warning, MaxPerHour: 2, now: func() time.Time { return now }}
	got := setup(t, n, 500) // le premier envoi échoue puis est retenté
	a := event.Alert{Severity: event.Info, Title: "info"}
	n.Alert(a)
	a.Severity = event.Warning
	for _, title := range []string{"w1", "w2", "w3", "w4"} {
		a.Title = title
		n.Alert(a)
	}
	n.Alert(event.Alert{Severity: event.Critical, Title: "crit"})
	for _, want := range []string{"w1", "w2", "crit"} {
		s := next(t, got)
		if !strings.Contains(s, want) || (want == "crit") != strings.Contains(s, "+2 alertes") {
			t.Errorf("%s, attendu %s", s, want)
		}
	}
	now = now.Add(2 * time.Hour)
	a.Title = "w5"
	n.Alert(a)
	if s := next(t, got); !strings.Contains(s, "w5") {
		t.Error(s)
	}
}

func TestPushover(t *testing.T) {
	var got []map[string]any
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		got = append(got, m)
		w.WriteHeader(status)
	}))
	defer srv.Close()
	var health error
	n := &Notifier{Targets: []Target{pushover(srv.URL, "app", "moi")}, backoff: time.Millisecond, Health: func(err error) { health = err }}
	n.init()
	for i, sev := range []event.Severity{event.Info, event.Warning, event.Critical} {
		n.deliver(t.Context(), message{"titre", strings.Repeat("é", 3000), sev})
		m := got[i]
		if m["token"] != "app" || m["user"] != "moi" || m["priority"] != float64(i-1) || len([]rune(m["message"].(string))) != 1024 {
			t.Errorf("%v", m)
		}
	}
	if health != nil {
		t.Error(health)
	}
	// Un mauvais jeton n'est pas réessayé et apparaît dans l'état de santé.
	status, got = 400, nil
	n.deliver(t.Context(), message{"titre", "", event.Info})
	if len(got) != 1 || health == nil || got[0]["message"] != "titre" {
		t.Errorf("%d essais, santé %v", len(got), health)
	}
}

func TestQuietHours(t *testing.T) {
	night := &Notifier{QuietStart: 23 * time.Hour, QuietEnd: 7 * time.Hour}
	noon := &Notifier{QuietStart: 12 * time.Hour, QuietEnd: 14 * time.Hour}
	off := &Notifier{}
	for h, want := range map[int][3]bool{0: {true, false, false}, 6: {true, false, false}, 7: {}, 13: {false, true, false}, 14: {}, 23: {true, false, false}} {
		at := time.Date(2026, 1, 1, h, 0, 0, 0, time.Local)
		if got := [3]bool{night.quiet(at), noon.quiet(at), off.quiet(at)}; got != want {
			t.Errorf("%d h : %v", h, got)
		}
	}
}

func TestTokenIsNotLeaked(t *testing.T) {
	n := &Notifier{Targets: []Target{telegram("http://127.0.0.1:1", "SECRET", "1")}}
	if err := n.Test(context.Background()); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("%v", err)
	}
}
