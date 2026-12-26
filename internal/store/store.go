// Package store conserve l'état et l'historique des alertes dans de simples fichiers.
package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/loorisr/idslite/internal/event"
)

const maxAlertLog = 5 << 20

type Store struct {
	dir string
	mu  sync.Mutex
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir}, nil
}

// Load remplit v et renvoie false si aucun état exploitable n'existe.
func (s *Store) Load(name string, v any) bool {
	b, err := os.ReadFile(filepath.Join(s.dir, name+".json"))
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if err == nil {
		err = json.Unmarshal(b, v)
	}
	if err != nil {
		slog.Error("état illisible, apprentissage repris à zéro", "name", name, "err", err)
		return false
	}
	return true
}

// Save écrit de façon atomique.
func (s *Store) Save(name string, v any) {
	if err := s.save(name, v); err != nil {
		slog.Error("sauvegarde impossible", "name", name, "err", err)
	}
}

func (s *Store) save(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	path := filepath.Join(s.dir, name+".json")
	if err := os.WriteFile(path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}

// Append ajoute une alerte à l'historique, limité à deux fichiers de 5 Mo.
func (s *Store) Append(a event.Alert) {
	b, err := json.Marshal(a)
	if err == nil {
		err = s.append(append(b, '\n'))
	}
	if err != nil {
		slog.Error("historique des alertes", "err", err)
	}
}

func (s *Store) append(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := filepath.Join(s.dir, "alerts.jsonl")
	if st, err := os.Stat(path); err == nil && st.Size() > maxAlertLog {
		if err := os.Rename(path, path+".1"); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Close())
}

// ByTime trie des alertes : celles d'un agent coupé du réseau arrivent en retard.
func ByTime(list []event.Alert) {
	slices.SortStableFunc(list, func(a, b event.Alert) int { return a.Time.Compare(b.Time) })
}

// Alerts renvoie les n dernières alertes, de la plus ancienne à la plus récente.
func (s *Store) Alerts(n int) ([]event.Alert, error) {
	var out []event.Alert
	err := s.Each(func(a event.Alert) {
		if out = append(out, a); len(out) > 2*n {
			ByTime(out)
			out = append(out[:0], out[len(out)-n:]...)
		}
	})
	ByTime(out)
	return out[max(0, len(out)-n):], err
}

// Each parcourt tout l'historique sans le charger en mémoire.
func (s *Store) Each(fn func(event.Alert)) error {
	for _, name := range []string{"alerts.jsonl.1", "alerts.jsonl"} {
		f, err := os.Open(filepath.Join(s.dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			var a event.Alert
			if json.Unmarshal(sc.Bytes(), &a) == nil {
				fn(a)
			}
		}
		f.Close()
		if err := sc.Err(); err != nil {
			return err
		}
	}
	return nil
}
