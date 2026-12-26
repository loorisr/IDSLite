// Package watch surveille l'état de l'hôte : ports, fichiers, conteneurs,
// appareils du réseau, pare-feu et ressources.
//
// Chaque surveillance apprend l'état courant en silence au premier lancement,
// puis signale les écarts.
package watch

import (
	"context"
	"strings"
	"time"

	"github.com/loorisr/idslite/internal/event"
)

// Raise transmet une alerte au démon.
type Raise func(event.Alert)

// State est la persistance utilisée par les surveillances.
type State interface {
	Load(name string, v any) bool
	Save(name string, v any)
}

func alert(sev event.Severity, rule, title, detail string) event.Alert {
	lines := strings.Split(detail, "\n")
	for i := range lines {
		lines[i] = event.Clean(lines[i], 300)
	}
	return event.Alert{Time: time.Now(), Severity: sev, Rule: rule, Title: title, Detail: strings.Join(lines, "\n")}
}

// Every exécute fn tout de suite puis à chaque intervalle.
func Every(ctx context.Context, d time.Duration, fn func()) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		fn()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
