package source

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"sync"
	"time"

	"github.com/loorisr/idslite/internal/docker"
)

// Container désigne les conteneurs dont lire les logs.
type Container struct {
	Pattern string // nom, * et ? admis
	Health  func(error)
}

// follower est la lecture des logs d'un conteneur.
type follower struct {
	active bool
	since  time.Time // date de la dernière ligne lue
	err    error
}

// Containers suit les logs des conteneurs voulus, y compris ceux qui démarrent
// ou redémarrent plus tard. line reçoit chaque ligne une fois, avec les entrées
// de wanted qui désignent ce conteneur. Un conteneur absent n'est signalé
// qu'après 12 vérifications, le temps d'une mise à jour. self est le conteneur
// d'IDSLite : lire ses propres alertes tournerait en boucle.
func Containers(ctx context.Context, c *docker.Client, self string, every time.Duration, wanted []Container, line func(name, line string, entries []int)) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	defer wg.Wait()
	begin := time.Now()
	followers := map[string]*follower{}
	missing := make([]int, len(wanted))

	// Un conteneur peut s'arrêter avant la vérification suivante, par exemple
	// une sauvegarde qui échoue tout de suite : réagir à son démarrage.
	started, wake := map[string]bool{}, make(chan struct{}, 1)
	wg.Go(func() {
		for ctx.Err() == nil {
			c.Starts(ctx, func(id string) {
				mu.Lock()
				started[id] = true
				mu.Unlock()
				select {
				case wake <- struct{}{}:
				default:
				}
			})
			select { // la vérification régulière signale déjà une panne de Docker
			case <-ctx.Done():
			case <-time.After(every):
			}
		}
	})

	tick := time.NewTicker(every)
	defer tick.Stop()
	regular := true // faux pour une vérification due à un démarrage
	for {
		mu.Lock()
		fresh := started
		started = map[string]bool{}
		mu.Unlock()
		list, err := c.List(ctx, true)
		if ctx.Err() != nil {
			return
		}
		errs := make([]error, len(wanted))
		found := make([]bool, len(wanted))
		present := map[string]bool{}
		mu.Lock()
		for _, ct := range list {
			name := ct.Name()
			var entries []int
			for i := range wanted {
				if ok, _ := path.Match(wanted[i].Pattern, name); ok && ct.ID != self {
					entries = append(entries, i)
					found[i] = true
				}
			}
			if entries == nil {
				continue
			}
			present[ct.ID] = true
			if !ct.Running && !fresh[ct.ID] { // arrêt volontaire ou panne : watch.docker s'en charge
				continue
			}
			f := followers[ct.ID]
			if f == nil {
				f = &follower{since: begin}
				followers[ct.ID] = f
			}
			if f.err != nil {
				for _, i := range entries {
					// Avec « * », un conteneur sans logs lisibles est journalisé
					// mais ne rend pas IDSLite défaillant en permanence.
					if wanted[i].Pattern != "*" {
						errs[i] = errors.Join(errs[i], fmt.Errorf("%s : %w", name, f.err))
					}
				}
			}
			if f.active {
				if fresh[ct.ID] { // la lecture précédente se termine : réessayer
					started[ct.ID] = true
				}
				continue
			}
			f.active = true
			since := f.since
			wg.Go(func() {
				last, err := c.Logs(ctx, ct.ID, since, func() {
					mu.Lock()
					f.err = nil
					mu.Unlock()
				}, func(l string) { line(name, l, entries) })
				mu.Lock()
				defer mu.Unlock()
				if err != nil && ctx.Err() == nil && f.err == nil {
					slog.Error("logs du conteneur illisibles", "name", name, "err", err)
				}
				f.active, f.since, f.err = false, last, err
			})
		}
		for id, f := range followers {
			if err == nil && !present[id] && !f.active { // conteneur supprimé
				delete(followers, id)
			}
		}
		mu.Unlock()
		for i, w := range wanted {
			if found[i] {
				missing[i] = 0
			} else if regular {
				missing[i]++
			}
			switch {
			case err != nil:
				w.Health(err)
			case missing[i] > 12:
				w.Health(errors.New("aucun conteneur de ce nom"))
			default:
				w.Health(errs[i])
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			regular = true
		case <-wake:
			regular = false
		}
	}
}
