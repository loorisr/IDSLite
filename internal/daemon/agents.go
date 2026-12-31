package daemon

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/loorisr/idslite/internal/agent"
	"github.com/loorisr/idslite/internal/event"
)

const link = "machine centrale" // liaison d'un agent, dans les problèmes signalés

// report décrit cette machine à la machine centrale.
func (d *Daemon) report() agent.Report {
	// Un rapport qui arrive prouve que la liaison fonctionne.
	problems := slices.DeleteFunc(d.problems(), func(p string) bool { return strings.HasPrefix(p, link+" : ") })
	return agent.Report{Host: d.host, Started: d.started, Problems: problems, Sources: d.sources()}
}

// fallback prévient directement quand la machine centrale ne répond pas, et
// renvoie false si rien n'est parti.
func (d *Daemon) fallback(ctx context.Context, a event.Alert) bool {
	if a.Host == "" { // alerte au sujet de la liaison, pas encore enregistrée
		a.Host = d.host
		d.record(a, true)
		return true
	}
	return d.notifier.Send(ctx, a)
}

// machines résume l'état des agents.
func (d *Daemon) machines(w io.Writer) {
	fmt.Fprintln(w, "Agents :")
	list := d.agents.Machines()
	if len(list) == 0 {
		fmt.Fprintln(w, "  aucun, voir « idslite agent-add »")
	}
	for _, m := range list {
		switch {
		case m.Seen.IsZero():
			fmt.Fprintf(w, "  ⚠ %s : jamais connecté\n", m.Name)
		case m.Silent:
			fmt.Fprintf(w, "  ⚠ %s : muet depuis le %s\n", m.Name, m.Seen.Format("02/01 15:04"))
		default:
			fmt.Fprintf(w, "  %s : dernières nouvelles à %s\n", m.Name, m.Seen.Format("15:04"))
		}
		for _, p := range m.Problems {
			fmt.Fprintf(w, "    ⚠ %s\n", p)
		}
	}
}

// agentCommands ajoute les commandes de gestion des agents au socket de root.
func (d *Daemon) agentCommands(mux *http.ServeMux) {
	mux.HandleFunc("GET /agents", func(w http.ResponseWriter, _ *http.Request) { d.machines(w) })
	mux.HandleFunc("POST /agent-add", func(w http.ResponseWriter, r *http.Request) {
		name := r.FormValue("name")
		k, err := d.agents.Add(name)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		fmt.Fprintf(w, "# À mettre dans le config.yaml de %s. Cette clé ne sera plus affichée.\nforward:\n  to: %q\n  key: %q\n", name, d.reachable(), k)
	})
	mux.HandleFunc("POST /agent-remove", func(w http.ResponseWriter, r *http.Request) {
		if !d.agents.Remove(r.FormValue("name")) {
			http.Error(w, "agent inconnu", http.StatusNotFound)
			return
		}
		io.WriteString(w, "Agent retiré, sa clé est désormais refusée.\n")
	})
}

// reachable devine l'adresse à laquelle les agents joindront cette machine.
func (d *Daemon) reachable() string {
	host, port, _ := net.SplitHostPort(d.cfg.Agents.Listen)
	if host = strings.Trim(host, "[]"); host != "" && host != "0.0.0.0" && host != "::" {
		return d.cfg.Agents.Listen
	}
	host = "ADRESSE-DE-CETTE-MACHINE"
	if c, err := net.Dial("udp", "192.0.2.1:9"); err == nil { // n'envoie rien : choisit seulement l'interface
		host, _, _ = net.SplitHostPort(c.LocalAddr().String())
		c.Close()
	}
	return net.JoinHostPort(host, port)
}
