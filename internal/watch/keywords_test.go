package watch

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/loorisr/idslite/internal/event"
)

func TestKeywords(t *testing.T) {
	r := newRecorder()
	k := &Keywords{Raise: r.raise}
	word := func(expr string, sev event.Severity, cooldown time.Duration) Keyword {
		return Keyword{expr, regexp.MustCompile("(?i)" + expr), sev, cooldown}
	}
	words := []Keyword{word("panic", event.Critical, 50*time.Millisecond), word(`code [1-9]\d*`, event.Warning, time.Hour), word("panic", event.Info, 0)}
	ignore := []*regexp.Regexp{regexp.MustCompile("(?i)kernel panic test")}

	k.Scan("app", "rien à signaler, code 0", words, ignore)
	k.Scan("app", "KERNEL PANIC TEST", words, ignore)
	r.none(t)
	k.Scan("app", "Go PANIC: nil", words, ignore)
	r.expect(t, "keyword", "app : « panic »\nGo PANIC: nil") // une seule alerte, le premier « panic » l'emporte
	k.Scan("app", "panic 2", words, ignore)
	k.Scan("app", "panic 3", words, ignore)
	r.none(t)
	k.Scan("autre", "panic", words, ignore) // chaque conteneur a son propre délai
	r.expect(t, "keyword", "autre : ")
	time.Sleep(60 * time.Millisecond)
	k.Scan("app", "panic 4", words, ignore)
	r.expect(t, "keyword", "panic 4\n(+2 fois depuis l'alerte précédente)")
	k.Scan("app", strings.Repeat("é", 5000)+" exit code 12 "+strings.Repeat("b", 5000), words, ignore)
	r.expect(t, "keyword", "exit code 12 b")
	r.none(t)
}

func TestExcerpt(t *testing.T) {
	for _, at := range []int{0, 1, 79, 81, 500, 999} {
		s := excerpt(strings.Repeat("é", 500), at)
		if len(s) > excerptLength+10 || !strings.HasPrefix(strings.TrimPrefix(s, "…"), "é") {
			t.Errorf("%d : %q", at, s)
		}
	}
}

func BenchmarkKeywords(b *testing.B) {
	k := &Keywords{Raise: func(event.Alert) {}}
	var words []Keyword
	for _, s := range []string{"panic", "out of memory", "no space left", "backup failed", "database is locked"} {
		words = append(words, Keyword{s, regexp.MustCompile("(?i)" + s), event.Warning, time.Hour})
	}
	line := `{"level":"info","ts":"2026-12-26T16:01:17Z","logger":"http.log.access","msg":"handled request","request":{"remote_ip":"203.0.113.50","method":"GET","uri":"/api/v1/items?page=2"},"status":200,"duration":0.0123}`
	b.SetBytes(int64(len(line)))
	for b.Loop() {
		k.Scan("app", line, words, nil)
	}
}
