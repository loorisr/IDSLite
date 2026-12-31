package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/loorisr/idslite/internal/event"
)

const maxOutbox = 500

// Client transmet les alertes à la machine centrale.
type Client struct {
	To       string // adresse:port
	Key      Key
	Snapshot func() Report // état de cette machine, sans les alertes
	// Fallback prévient sans passer par la machine centrale et renvoie false si
	// rien n'est parti.
	Fallback func(context.Context, event.Alert) bool
	State    State
	Health   func(error)

	every, retry, grace, outage time.Duration // réduits par les tests

	mu     sync.Mutex
	outbox []Alert
	wake   chan struct{}
	http   *http.Client
}

// Start recharge les alertes non transmises. À appeler avant Alert.
func (c *Client) Start() {
	c.State.Load("outbox", &c.outbox)
	c.wake = make(chan struct{}, 1)
	c.http = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		DialContext:     (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSClientConfig: c.Key.clientTLS(),
		IdleConnTimeout: 2 * reportEvery,
	}}
	def := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	def(&c.every, reportEvery)
	def(&c.retry, 10*time.Second)
	def(&c.grace, 20*time.Second)
	def(&c.outage, silentAfter)
}

// Alert met une alerte en file. Elle y reste, même après un redémarrage, jusqu'à
// ce que la machine centrale confirme sa réception.
func (c *Client) Alert(a event.Alert) {
	c.mu.Lock()
	c.outbox = append(c.outbox, Alert{ID: rand.Text(), For: a.Ban, Alert: a})
	if n := len(c.outbox) - maxOutbox; n > 0 {
		slog.Error("file vers la machine centrale pleine, anciennes alertes gardées ici seulement", "nombre", n)
		c.outbox = slices.Delete(c.outbox, 0, n)
	}
	c.save()
	c.mu.Unlock()
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *Client) save() { c.State.Save("outbox", c.outbox) }

func (c *Client) Run(ctx context.Context) {
	var down time.Time // début de la panne
	warned := false
	for {
		more, err := c.send(ctx)
		if ctx.Err() != nil {
			return
		}
		c.Health(err)
		if err == nil {
			if !down.IsZero() {
				slog.Info("machine centrale de nouveau joignable")
			}
			down, warned = time.Time{}, false
			if more {
				continue
			}
			select {
			case <-ctx.Done():
				return
			case <-c.wake:
			case <-time.After(c.every):
			}
			continue
		}
		if down.IsZero() {
			down = time.Now()
			slog.Error("machine centrale injoignable, nouvel essai régulier", "err", err)
		}
		if time.Since(down) >= c.grace {
			c.fallback(ctx)
		}
		if !warned && time.Since(down) >= c.outage {
			warned = true
			c.Fallback(ctx, event.Alert{Time: time.Now(), Severity: event.Warning, Rule: "central-unreachable", Title: "Machine centrale injoignable",
				Detail: fmt.Sprintf("%s ne répond pas : %v\nD'ici son retour, cette machine envoie elle-même ses alertes critiques.", c.To, err)})
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(c.retry):
		}
	}
}

// fallback notifie directement les alertes critiques en attente. Une alerte qui
// n'a pas pu partir, faute de canal ou de réseau, reste à notifier : au prochain
// essai, ou par la machine centrale à son retour.
func (c *Client) fallback(ctx context.Context) {
	c.mu.Lock()
	var urgent []Alert
	for _, a := range c.outbox {
		if a.Severity == event.Critical && !a.Notified {
			urgent = append(urgent, a)
		}
	}
	c.mu.Unlock()
	for _, a := range urgent {
		if !c.Fallback(ctx, a.Alert) {
			return
		}
		c.mu.Lock()
		if i := slices.IndexFunc(c.outbox, func(o Alert) bool { return o.ID == a.ID }); i >= 0 {
			c.outbox[i].Notified = true
			c.save()
		}
		c.mu.Unlock()
	}
}

// send envoie l'état et les plus anciennes alertes ; more indique qu'il en reste.
func (c *Client) send(ctx context.Context) (more bool, err error) {
	r := c.Snapshot()
	c.mu.Lock()
	r.Alerts = slices.Clone(c.outbox[:min(len(c.outbox), maxBatch)])
	c.mu.Unlock()
	b, err := json.Marshal(r)
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+c.To+"/report", bytes.NewReader(b))
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Key.bearer())
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		if errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) {
			err = errors.New("connexion fermée : l'adresse de cette machine n'est peut-être ni locale ni dans trusted sur la machine centrale")
		}
		return false, err
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return false, fmt.Errorf("%s %s", resp.Status, strings.TrimSpace(event.Clean(string(msg), 200)))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(r.Alerts) > 0 {
		c.outbox = slices.DeleteFunc(c.outbox, func(a Alert) bool {
			return slices.ContainsFunc(r.Alerts, func(s Alert) bool { return s.ID == a.ID })
		})
		c.save()
	}
	return len(c.outbox) > 0, nil
}
