package source

import (
	"context"
	"errors"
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
	Line    func(container, line string)
}

// follower est la lecture des logs d'un conteneur.
type follower struct {
	active bool
	since  time.Time // date de la dernière ligne lue
	err    error
}

// Containers suit les logs des conteneurs voulus, y compris ceux qui démarrent
// ou redémarrent plus tard. Un conteneur suit la première entrée qui lui
// correspond. Un conteneur absent n'est signalé qu'après 12 vérifications, le
// temps d'une mise à jour.
func Containers(ctx context.Context, c *docker.Client, every time.Duration, wanted []Container) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	defer wg.Wait()
	started := time.Now()
	followers := map[string]*follower{}
	missing := make([]int, len(wanted))
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		list, err := c.List(ctx, true)
		if ctx.Err() != nil {
			return
		}
		errs := make([]error, len(wanted))
		found := make([]bool, len(wanted))
		present := map[string]bool{}
		mu.Lock()
		for _, ct := range list {
			name, i := ct.Name(), 0
			for ; i < len(wanted); i++ {
				if ok, _ := path.Match(wanted[i].Pattern, name); ok {
					break
				}
			}
			if i == len(wanted) {
				continue
			}
			found[i], present[ct.ID] = true, true
			if !ct.Running { // arrêt volontaire ou panne : watch.docker s'en charge
				continue
			}
			f := followers[ct.ID]
			if f == nil {
				f = &follower{since: started}
				followers[ct.ID] = f
			}
			if f.err != nil {
				errs[i] = errors.Join(errs[i], f.err)
			}
			if f.active {
				continue
			}
			f.active = true
			since := f.since
			wg.Go(func() {
				last, err := c.Logs(ctx, ct.ID, since, func() {
					mu.Lock()
					f.err = nil
					mu.Unlock()
				}, func(line string) { wanted[i].Line(name, line) })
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
			if missing[i]++; found[i] {
				missing[i] = 0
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
		}
	}
}
