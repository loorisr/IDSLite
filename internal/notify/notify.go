// Package notify envoie les alertes vers ntfy, Pushover, Telegram, Discord ou un webhook.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/loorisr/idslite/internal/event"
)

// Target est un canal de notification.
type Target struct {
	Name string
	send func(ctx context.Context, c *http.Client, title, body string, sev event.Severity) error
}

func post(ctx context.Context, c *http.Client, u string, body []byte, header map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return errors.New("adresse invalide")
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		// L'adresse contient le jeton pour Telegram et Discord : ne pas la journaliser.
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
	if resp.StatusCode/100 != 2 {
		return statusError{resp.StatusCode, string(msg)}
	}
	return nil
}

type statusError struct {
	code int
	msg  string
}

func (e statusError) Error() string { return fmt.Sprintf("réponse %d : %s", e.code, e.msg) }

// permanent : un mauvais jeton ne deviendra pas valide en réessayant.
func permanent(err error) bool {
	var s statusError
	return errors.As(err, &s) && s.code/100 == 4 && s.code != http.StatusTooManyRequests
}

// limit respecte la taille maximale de chaque service, qui refuserait sinon
// tout le message.
func limit(s string, max int) string {
	if r := []rune(s); len(r) > max {
		return string(r[:max-1]) + "…"
	}
	return s
}

func postJSON(ctx context.Context, c *http.Client, u string, v any, header map[string]string) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	h := map[string]string{"Content-Type": "application/json"}
	for k, val := range header {
		h[k] = val
	}
	return post(ctx, c, u, b, h)
}

func Ntfy(server, topic, token string) Target {
	return Target{"ntfy", func(ctx context.Context, c *http.Client, title, body string, sev event.Severity) error {
		h := map[string]string{}
		if token != "" {
			h["Authorization"] = "Bearer " + token
		}
		if body == "" {
			body = title
		}
		return postJSON(ctx, c, server, map[string]any{"topic": topic, "title": title, "message": limit(body, 1300), "priority": 3 + int(sev)}, h)
	}}
}

func Telegram(token, chat string) Target { return telegram("https://api.telegram.org", token, chat) }

func telegram(base, token, chat string) Target {
	return Target{"telegram", func(ctx context.Context, c *http.Client, title, body string, _ event.Severity) error {
		return postJSON(ctx, c, base+"/bot"+token+"/sendMessage",
			map[string]any{"chat_id": chat, "text": limit(title+"\n"+body, 4000), "link_preview_options": map[string]bool{"is_disabled": true}}, nil)
	}}
}

// Pushover envoie les alertes critiques en priorité haute, qui sonne même
// pendant les heures calmes du téléphone.
func Pushover(token, user string) Target {
	return pushover("https://api.pushover.net/1/messages.json", token, user)
}

func pushover(api, token, user string) Target {
	return Target{"pushover", func(ctx context.Context, c *http.Client, title, body string, sev event.Severity) error {
		if body == "" {
			body = title
		}
		return postJSON(ctx, c, api, map[string]any{"token": token, "user": user,
			"title": limit(title, 250), "message": limit(body, 1024), "priority": int(sev) - 1}, nil)
	}}
}

func Discord(webhook string) Target {
	return Target{"discord", func(ctx context.Context, c *http.Client, title, body string, _ event.Severity) error {
		return postJSON(ctx, c, webhook, map[string]any{"content": limit(title, 200) + "\n```\n" + limit(body, 1700) + "\n```", "allowed_mentions": map[string]any{"parse": []string{}}}, nil)
	}}
}

func Webhook(u string) Target {
	return Target{"webhook", func(ctx context.Context, c *http.Client, title, body string, sev event.Severity) error {
		return postJSON(ctx, c, u, map[string]any{"title": title, "message": body, "severity": sev}, nil)
	}}
}

var icons = [...]string{"🔵", "🟠", "🔴"}

// Format met en forme une alerte pour l'affichage.
func Format(a event.Alert) (title, body string) {
	title = icons[a.Severity] + " " + a.Title
	if a.Host != "" {
		title += " [" + a.Host + "]"
	}
	if a.IP != "" {
		body = "Source : " + a.IP
		if a.Banned {
			body += " (bloquée)"
		}
		body += "\n"
	}
	return title, body + a.Detail
}

// Notifier filtre, limite et envoie en arrière-plan.
type Notifier struct {
	Targets    []Target
	Min        event.Severity
	QuietStart time.Duration // heure locale depuis minuit ; égal à QuietEnd si désactivé
	QuietEnd   time.Duration
	MaxPerHour int // les alertes critiques ne sont pas limitées
	Health     func(error)

	client  http.Client
	queue   chan message
	mu      sync.Mutex
	sent    []time.Time
	skipped int
	now     func() time.Time
	backoff time.Duration
}

type message struct {
	title, body string
	sev         event.Severity
}

func (n *Notifier) init() {
	n.client.Timeout = 15 * time.Second
	n.queue = make(chan message, 200)
	if n.now == nil {
		n.now = time.Now
	}
	if n.Health == nil {
		n.Health = func(error) {}
	}
	if n.backoff == 0 {
		n.backoff = 10 * time.Second
	}
}

// Start lance l'envoi. Il doit être appelé avant Alert.
func (n *Notifier) Start(ctx context.Context) {
	n.init()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case m := <-n.queue:
				n.deliver(ctx, m)
			}
		}
	}()
}

func (n *Notifier) quiet(t time.Time) bool {
	d := time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute
	if n.QuietStart <= n.QuietEnd {
		return d >= n.QuietStart && d < n.QuietEnd
	}
	return d >= n.QuietStart || d < n.QuietEnd
}

func (n *Notifier) Alert(a event.Alert) {
	if a.Severity < n.Min {
		return
	}
	title, body := Format(a)
	n.mu.Lock()
	if a.Severity < event.Critical {
		now := n.now()
		for len(n.sent) > 0 && now.Sub(n.sent[0]) > time.Hour {
			n.sent = n.sent[1:]
		}
		if n.quiet(now) || len(n.sent) >= n.MaxPerHour {
			n.skipped++
			n.mu.Unlock()
			return
		}
		n.sent = append(n.sent, now)
	}
	if n.skipped > 0 {
		body += fmt.Sprintf("\n(+%d alertes non envoyées, voir « idslite alerts »)", n.skipped)
		n.skipped = 0
	}
	n.mu.Unlock()
	n.enqueue(message{title, body, a.Severity})
}

// Text envoie un message sans filtrage (résumé quotidien).
func (n *Notifier) Text(title, body string) { n.enqueue(message{title, body, event.Info}) }

func (n *Notifier) enqueue(m message) {
	select {
	case n.queue <- m:
	default:
		slog.Error("file de notifications pleine, message perdu", "title", m.title)
	}
}

func (n *Notifier) deliver(ctx context.Context, m message) {
	var wg sync.WaitGroup
	errs := make([]error, len(n.Targets))
	for i, t := range n.Targets {
		wg.Go(func() {
			for try := range 4 {
				err := t.send(ctx, &n.client, m.title, m.body, m.sev)
				errs[i] = nil
				if err == nil {
					return
				}
				errs[i] = fmt.Errorf("%s : %w", t.Name, err)
				slog.Error("notification échouée", "canal", t.Name, "essai", try+1, "err", err)
				if permanent(err) {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(n.backoff << try):
				}
			}
		})
	}
	wg.Wait()
	n.Health(errors.Join(errs...))
}

// Test envoie un message à chaque canal et renvoie les erreurs.
func (n *Notifier) Test(ctx context.Context) error {
	n.init()
	var errs []error
	for _, t := range n.Targets {
		if err := t.send(ctx, &n.client, "🔵 IDSLite", "Notification de test : ce canal fonctionne.", event.Info); err != nil {
			errs = append(errs, fmt.Errorf("%s : %w", t.Name, err))
		}
	}
	return errors.Join(errs...)
}
