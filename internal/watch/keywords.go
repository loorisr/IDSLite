package watch

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/loorisr/idslite/internal/event"
)

// Keyword est un texte ou une expression à chercher dans les logs.
type Keyword struct {
	Label    string
	Expr     *regexp.Regexp
	Severity event.Severity
	Cooldown time.Duration
}

// Keywords cherche les mots-clés de l'utilisateur dans les logs des conteneurs, de
// journald et des fichiers.
// Une ligne peut contenir du texte choisi par un visiteur : elle sert à alerter,
// jamais à bloquer.
type Keywords struct {
	Raise Raise

	mu    sync.Mutex
	state map[[2]string]*keywordState // source, mot-clé
}

type keywordState struct {
	until   time.Time // pas de nouvelle alerte avant
	skipped int
}

const (
	excerptLength    = 280
	maxKeywordStates = 5000
)

// Scan signale les mots-clés présents dans la ligne. Si un mot-clé figure deux
// fois dans la liste, le premier l'emporte.
func (k *Keywords) Scan(source, line string, words []Keyword, ignore []*regexp.Regexp) {
	var found []string
next:
	for _, w := range words {
		at := w.Expr.FindStringIndex(line)
		if at == nil {
			continue
		}
		for _, l := range found {
			if l == w.Label {
				continue next
			}
		}
		if found == nil { // ne chercher les exceptions que si nécessaire
			for _, e := range ignore {
				if e.MatchString(line) {
					return
				}
			}
		}
		found = append(found, w.Label)
		if skipped, ok := k.allow(source, w, time.Now()); ok {
			detail := source + " : « " + w.Label + " »\n" + excerpt(line, at[0])
			if skipped > 0 {
				detail += fmt.Sprintf("\n(+%d fois depuis l'alerte précédente)", skipped)
			}
			k.Raise(alert(w.Severity, "keyword", "Mot-clé dans un log", detail))
		}
	}
}

func (k *Keywords) allow(source string, w Keyword, now time.Time) (skipped int, ok bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	id := [2]string{source, w.Label}
	s := k.state[id]
	if s == nil {
		if len(k.state) >= maxKeywordStates || k.state == nil { // conteneurs au nom aléatoire
			k.state = map[[2]string]*keywordState{}
		}
		s = &keywordState{}
		k.state[id] = s
	}
	if now.Before(s.until) {
		s.skipped++
		return 0, false
	}
	skipped = s.skipped
	s.until, s.skipped = now.Add(w.Cooldown), 0
	return skipped, true
}

// excerpt garde la partie de la ligne où se trouve le mot-clé.
func excerpt(line string, at int) string {
	if len(line) <= excerptLength {
		return strings.TrimSpace(line)
	}
	from := max(0, min(at-80, len(line)-excerptLength))
	out := strings.ToValidUTF8(line[from:from+excerptLength], "")
	if from > 0 {
		out = "…" + out
	}
	if from+excerptLength < len(line) {
		out += "…"
	}
	return out
}
