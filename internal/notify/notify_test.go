package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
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
		n.deliver(t.Context(), n.channels[0], message{"titre", strings.Repeat("é", 3000), sev, time.Now()})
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
	n.deliver(t.Context(), n.channels[0], message{"titre", "", event.Info, time.Now()})
	if len(got) != 1 || health == nil || got[0]["message"] != "titre" {
		t.Errorf("%d essais, santé %v", len(got), health)
	}
}

// Une panne plus longue que les premiers essais ne perd rien, ne bloque pas les
// autres canaux, et s'efface de l'état de santé dès le retour.
func TestOutage(t *testing.T) {
	var up atomic.Bool
	got, other, health := make(chan string, 500), make(chan string, 500), make(chan error, 500)
	serve := func(ch chan string, ok func() bool) Target {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			if !ok() {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			ch <- string(b)
		}))
		t.Cleanup(srv.Close)
		return Webhook(srv.URL)
	}
	n := &Notifier{MaxPerHour: 1000, Health: func(err error) { health <- err }, backoff: time.Millisecond,
		Targets: []Target{serve(got, up.Load), serve(other, func() bool { return true })}}
	n.Start(t.Context())
	n.Alert(event.Alert{Severity: event.Critical, Title: "première"})
	next(t, other)
	for err := range health { // signalée au quatrième échec
		if err != nil {
			break
		}
	}
	n.Alert(event.Alert{Severity: event.Critical, Title: "canari"})
	for i := range maxQueue + 20 {
		n.Alert(event.Alert{Severity: event.Info, Title: fmt.Sprint("info ", i)})
	}
	if n.Send(t.Context(), event.Alert{Title: "directe"}) != true {
		t.Error("un canal sur deux fonctionne : l'alerte est partie")
	}
	up.Store(true)
	var all strings.Builder
	for range maxQueue {
		all.WriteString(next(t, got))
	}
	for _, want := range []string{"première", "canari", fmt.Sprintf("info %d", maxQueue+19)} { // la file pleine sacrifie les moins graves
		if !strings.Contains(all.String(), want) {
			t.Errorf("%q perdu", want)
		}
	}
	for len(health) > 1 {
		<-health
	}
	if err := <-health; err != nil {
		t.Error("santé après le retour : ", err)
	}
}

// Un message que le service refuse toujours ne retient pas les suivants.
func TestPoisonedMessage(t *testing.T) {
	got := make(chan string, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "poison") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		got <- string(b)
	}))
	defer srv.Close()
	n := &Notifier{Targets: []Target{Webhook(srv.URL)}, backoff: time.Millisecond}
	n.Start(t.Context())
	n.Alert(event.Alert{Severity: event.Critical, Title: "poison"})
	for _, title := range []string{"a", "b"} {
		n.Alert(event.Alert{Severity: event.Critical, Title: title})
	}
	if a, b := next(t, got), next(t, got); !strings.Contains(a, " a") || !strings.Contains(b, " b") {
		t.Error(a, b)
	}
}

func TestLateMessage(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.Local)
	n := &Notifier{now: func() time.Time { return now }}
	got := setup(t, n)
	n.deliver(t.Context(), n.channels[0], message{"titre", "corps", event.Info, now.Add(-time.Hour)})
	if s := next(t, got); !strings.Contains(s, "Message du 01/01 11:00") || !strings.Contains(s, "corps") {
		t.Error(s)
	}
}

func TestSendWithoutChannel(t *testing.T) {
	n := &Notifier{}
	n.Start(t.Context())
	if n.Send(t.Context(), event.Alert{Severity: event.Critical}) {
		t.Error("sans canal, rien n'est envoyé")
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
