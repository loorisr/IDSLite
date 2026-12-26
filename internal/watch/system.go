package watch

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/loorisr/idslite/internal/event"
	"github.com/loorisr/idslite/internal/hostexec"
)

// System signale un disque ou une mémoire presque pleins.
type System struct {
	Disks           []string
	Root            string // racine de l'hôte vue depuis un conteneur, ou ""
	DiskMax, MemMax int    // pourcentages
	Raise           Raise
	raised          map[string]bool
}

func (s *System) Scan() {
	for _, d := range s.Disks {
		var st syscall.Statfs_t
		if err := syscall.Statfs(s.Root+d, &st); err != nil {
			slog.Error("espace disque", "path", d, "err", err)
			continue
		}
		if total := st.Blocks - st.Bfree + st.Bavail; total > 0 {
			s.level("Disque "+d, int((st.Blocks-st.Bfree)*100/total), s.DiskMax)
		}
	}
	if pct, err := memoryUsed("/proc/meminfo"); err != nil {
		slog.Error("mémoire", "err", err)
	} else {
		s.level("Mémoire", pct, s.MemMax)
	}
}

// level alerte au franchissement du seuil et se réarme 5 points plus bas.
func (s *System) level(what string, pct, limit int) {
	if s.raised == nil {
		s.raised = map[string]bool{}
	}
	switch {
	case pct >= limit && !s.raised[what]:
		s.raised[what] = true
		s.Raise(alert(event.Warning, "resource", what+" presque plein", fmt.Sprintf("%d %% utilisés (seuil %d %%)", pct, limit)))
	case pct < limit-5:
		s.raised[what] = false
	}
}

func memoryUsed(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	var total, avail int
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fmt.Sscanf(sc.Text(), "MemTotal: %d", &total)
		fmt.Sscanf(sc.Text(), "MemAvailable: %d", &avail)
	}
	if total == 0 {
		return 0, fmt.Errorf("format inattendu de %s", path)
	}
	return (total - avail) * 100 / total, nil
}

// FirewallCheck vérifie qu'une chaîne iptables contient toujours une règle.
type FirewallCheck struct {
	Table, Chain string
	Expect       *regexp.Regexp
}

type Firewall struct {
	Checks []FirewallCheck
	Root   string
	Raise  Raise
	rules  func(table, chain string) (string, error)
	bad    map[int]bool
}

func (w *Firewall) Scan() {
	if w.bad == nil {
		w.bad = map[int]bool{}
	}
	if w.rules == nil {
		w.rules = w.iptables
	}
	for i, c := range w.Checks {
		out, err := w.rules(c.Table, c.Chain)
		ok := err == nil && c.Expect.MatchString(out)
		if !ok && !w.bad[i] {
			detail := fmt.Sprintf("%s/%s ne contient plus « %s »", c.Table, c.Chain, strings.TrimPrefix(c.Expect.String(), "(?m)"))
			if err != nil {
				detail = fmt.Sprintf("%s/%s illisible : %v", c.Table, c.Chain, err)
			}
			w.Raise(alert(event.Critical, "firewall", "Pare-feu modifié", detail))
		}
		w.bad[i] = !ok
	}
}

func (w *Firewall) iptables(table, chain string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := hostexec.Command(ctx, w.Root, "iptables", "-w", "5", "-t", table, "-S", chain).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%w : %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
