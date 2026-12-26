package web

import (
	"cmp"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/loorisr/idslite/internal/event"
	"github.com/loorisr/idslite/internal/store"
)

const (
	pageSize  = 100
	maxAlerts = 1000
	topSize   = 10
)

type bucket struct {
	Start time.Time `json:"start"`
	N     [3]int    `json:"n"` // info, warning, critical
}

type tally struct {
	Name    string    `json:"name"`
	Title   string    `json:"title,omitempty"`
	N       int       `json:"n"`
	Last    time.Time `json:"last"`
	Blocked bool      `json:"blocked,omitempty"`
	Local   bool      `json:"local,omitempty"`
}

type result struct {
	Total   int           `json:"total"`
	Counts  [3]int        `json:"counts"` // par gravité, sans tenir compte du filtre de gravité
	Buckets []bucket      `json:"buckets"`
	Rules   []tally       `json:"rules"`
	IPs     []tally       `json:"ips"`
	Alerts  []event.Alert `json:"alerts"` // de la plus récente à la plus ancienne
	Oldest  time.Time     `json:"oldest,omitzero"`

	// Choix proposés par les filtres, sur toute la période.
	Hosts     []string `json:"hosts"`
	RuleNames []string `json:"rule_names"`
}

// periods découpe la période en heures pour un jour, en jours au-delà.
func periods(now time.Time, days int) (since time.Time, starts []time.Time) {
	y, m, d := now.Date()
	if days <= 1 {
		since = now.Add(-24 * time.Hour)
		first := since.Add(-time.Duration(since.Minute())*time.Minute - time.Duration(since.Second())*time.Second - time.Duration(since.Nanosecond()))
		for i := range 25 {
			starts = append(starts, first.Add(time.Duration(i)*time.Hour))
		}
		return since, starts
	}
	for i := range days {
		starts = append(starts, time.Date(y, m, d-days+1+i, 0, 0, 0, 0, now.Location()))
	}
	return starts[0], starts
}

// matcher cherche une adresse ou un réseau exact, sinon un texte.
func matcher(q string) func(*event.Alert) bool {
	q = strings.TrimSpace(q)
	p, err := netip.ParsePrefix(q)
	if ip, err2 := netip.ParseAddr(q); err2 == nil {
		ip = ip.Unmap().WithZone("")
		p, err = netip.PrefixFrom(ip, ip.BitLen()), nil
	}
	if err == nil {
		return func(a *event.Alert) bool {
			ip, err := netip.ParseAddr(a.IP)
			return err == nil && p.Contains(ip.Unmap().WithZone(""))
		}
	}
	q = strings.ToLower(q)
	return func(a *event.Alert) bool {
		return q == "" || strings.Contains(strings.ToLower(a.Title+"\n"+a.Detail+"\n"+a.IP+"\n"+a.Rule+"\n"+a.Host), q)
	}
}

func (s *Server) alerts(w http.ResponseWriter, r *http.Request) {
	number := func(name string, def, max int) int {
		if n, err := strconv.Atoi(r.FormValue(name)); err == nil && n > 0 {
			return min(n, max)
		}
		return def
	}
	var severity event.Severity
	if v := r.FormValue("min"); v != "" {
		if err := severity.UnmarshalText([]byte(v)); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	host, rule, match, limit := r.FormValue("host"), r.FormValue("rule"), matcher(r.FormValue("q")), number("limit", pageSize, maxAlerts)
	since, starts := periods(time.Now(), number("days", 7, 90))

	res := result{Buckets: make([]bucket, len(starts)), Alerts: []event.Alert{}}
	for i, t := range starts {
		res.Buckets[i].Start = t
	}
	hosts, names := map[string]bool{}, map[string]bool{}
	rules, ips := map[string]*tally{}, map[string]*tally{}
	count := func(m map[string]*tally, name string, a *event.Alert) {
		t := m[name]
		if t == nil {
			t = &tally{Name: name}
			m[name] = t
		}
		t.N++
		t.Title = a.Title
		if a.Time.After(t.Last) {
			t.Last = a.Time
		}
	}
	err := s.Each(func(a event.Alert) {
		if res.Oldest.IsZero() {
			res.Oldest = a.Time
		}
		if a.Time.Before(since) || a.Severity < event.Info || a.Severity > event.Critical {
			return
		}
		hosts[a.Host], names[a.Rule] = true, true
		if (host != "" && a.Host != host) || (rule != "" && a.Rule != rule) || !match(&a) {
			return
		}
		res.Counts[a.Severity]++
		if a.Severity < severity {
			return
		}
		res.Total++
		i, found := slices.BinarySearchFunc(starts, a.Time, time.Time.Compare)
		if !found {
			i--
		}
		res.Buckets[max(i, 0)].N[a.Severity]++
		count(rules, a.Rule, &a)
		if a.IP != "" {
			count(ips, a.IP, &a)
		}
		// Ne garder que les dernières : l'historique peut être long.
		if res.Alerts = append(res.Alerts, a); len(res.Alerts) > 2*limit {
			store.ByTime(res.Alerts)
			res.Alerts = append(res.Alerts[:0], res.Alerts[len(res.Alerts)-limit:]...)
		}
	})
	if err != nil {
		slog.Error("interface web : historique illisible", "err", err)
		http.Error(w, "historique illisible", http.StatusInternalServerError)
		return
	}
	store.ByTime(res.Alerts)
	res.Alerts = res.Alerts[max(0, len(res.Alerts)-limit):]
	slices.Reverse(res.Alerts)
	res.Hosts, res.RuleNames = keys(hosts), keys(names)
	res.Rules, res.IPs = top(rules), top(ips)
	for i := range res.IPs {
		if ip, err := netip.ParseAddr(res.IPs[i].Name); err == nil {
			res.IPs[i].Local, res.IPs[i].Blocked = event.IsLocal(ip), s.Blocked(ip)
		}
	}
	reply(w, res)
}

func keys(m map[string]bool) []string {
	out := []string{}
	for k := range m {
		if k != "" {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func top(m map[string]*tally) []tally {
	out := []tally{}
	for _, t := range m {
		out = append(out, *t)
	}
	slices.SortFunc(out, func(a, b tally) int { return cmp.Or(b.N-a.N, strings.Compare(a.Name, b.Name)) })
	return out[:min(len(out), topSize)]
}
