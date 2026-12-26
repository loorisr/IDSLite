package watch

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/loorisr/idslite/internal/event"
)

// Docker suit les événements du démon et signale les conteneurs inconnus ou
// dotés de privilèges dangereux.
type Docker struct {
	Socket string
	State  State
	Raise  Raise
	Health func(error)

	client *http.Client
	known  map[string]bool // nom|image|risques
	learn  bool
	down   map[string]time.Time
}

func (d *Docker) Run(ctx context.Context) {
	d.client = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", d.Socket)
		},
	}}
	d.down = map[string]time.Time{}
	d.learn = !d.State.Load("containers", &d.known)
	if d.known == nil {
		d.known = map[string]bool{}
	}
	failing := false
	for ctx.Err() == nil {
		connected, err := d.follow(ctx)
		if ctx.Err() != nil {
			return
		}
		if connected {
			failing = false
		}
		d.Health(fmt.Errorf("connexion perdue : %v", err))
		if !failing {
			slog.Error("connexion à Docker perdue, nouvel essai toutes les 10 s", "err", err)
			failing = true
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
	}
}

func (d *Docker) get(ctx context.Context, endpoint string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		resp.Body.Close()
		return nil, fmt.Errorf("docker %s : %s %s", endpoint, resp.Status, b)
	}
	return resp.Body, nil
}

// follow s'abonne aux événements avant de lister les conteneurs, pour qu'aucun
// démarrage n'échappe entre les deux.
func (d *Docker) follow(ctx context.Context) (connected bool, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	filter := url.QueryEscape(`{"type":["container"],"event":["start","die","oom","health_status"]}`)
	events, err := d.get(ctx, "/events?filters="+filter)
	if err != nil {
		return false, err
	}
	defer events.Close()

	body, err := d.get(ctx, "/containers/json")
	if err != nil {
		return false, err
	}
	var list []struct {
		ID string `json:"Id"`
	}
	err = json.NewDecoder(body).Decode(&list)
	body.Close()
	if err != nil {
		return false, err
	}
	for _, c := range list {
		d.inspect(ctx, c.ID)
	}
	if d.learn {
		slog.Info("conteneurs : apprentissage initial", "nombre", len(d.known))
		d.learn = false
		d.State.Save("containers", d.known)
	}

	d.Health(nil)
	dec := json.NewDecoder(events)
	for {
		var ev struct {
			Action string
			Actor  struct {
				ID         string
				Attributes map[string]string
			}
		}
		if err := dec.Decode(&ev); err != nil {
			return true, err
		}
		name, code := ev.Actor.Attributes["name"], ev.Actor.Attributes["exitCode"]
		switch {
		case ev.Action == "start":
			d.inspect(ctx, ev.Actor.ID)
		case ev.Action == "oom":
			d.trouble(name, "tué par manque de mémoire")
		case ev.Action == "health_status: unhealthy":
			d.trouble(name, "en mauvaise santé (healthcheck)")
		case ev.Action == "die" && !slices.Contains([]string{"0", "130", "137", "143"}, code): // arrêts normaux
			d.trouble(name, "arrêté avec le code "+code)
		}
	}
}

// trouble signale au plus une panne par heure et par conteneur.
func (d *Docker) trouble(name, what string) {
	if time.Since(d.down[name]) < time.Hour {
		return
	}
	if len(d.down) > 1000 {
		clear(d.down)
	}
	d.down[name] = time.Now()
	d.raise(event.Info, "container-trouble", "Conteneur en panne", name+" : "+what)
}

func (d *Docker) raise(sev event.Severity, rule, title, detail string) {
	d.Raise(alert(sev, rule, title, detail))
}

type container struct {
	Name       string
	Config     struct{ Image string }
	HostConfig struct {
		Privileged           bool
		NetworkMode, PidMode string
		CapAdd               []string
	}
	Mounts []struct{ Source string }
}

var (
	dangerousCaps   = []string{"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "SYS_RAWIO", "BPF"}
	dangerousMounts = []string{"/", "/etc", "/root", "/boot", "/proc", "/sys", "/dev", "/var/lib/docker", "/var/run", "/run"}
)

// risks liste ce qui permet à un conteneur de prendre le contrôle de l'hôte.
func (c *container) risks() []string {
	var out []string
	if c.HostConfig.Privileged {
		out = append(out, "privilégié")
	}
	if c.HostConfig.PidMode == "host" {
		out = append(out, "PID de l'hôte")
	}
	for _, k := range c.HostConfig.CapAdd {
		if k = strings.TrimPrefix(strings.ToUpper(k), "CAP_"); slices.Contains(dangerousCaps, k) {
			out = append(out, "capacité "+k)
		}
	}
	for _, m := range c.Mounts {
		if slices.Contains(dangerousMounts, m.Source) || path.Base(m.Source) == "docker.sock" {
			out = append(out, "accès à "+m.Source)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (d *Docker) inspect(ctx context.Context, id string) {
	body, err := d.get(ctx, "/containers/"+url.PathEscape(id)+"/json")
	if err != nil {
		slog.Warn("conteneur déjà disparu ou illisible", "id", id, "err", err)
		return
	}
	defer body.Close()
	var c container
	if err := json.NewDecoder(body).Decode(&c); err != nil {
		slog.Error("réponse de Docker illisible", "err", err)
		return
	}
	name, image, risks := strings.TrimPrefix(c.Name, "/"), repository(c.Config.Image), strings.Join(c.risks(), ", ")
	key := name + "|" + image + "|" + risks
	if d.known[key] {
		return
	}
	if len(d.known) > 5000 { // conteneurs jetables aux noms aléatoires
		clear(d.known)
	}
	d.known[key] = true
	if d.learn {
		if risks != "" {
			slog.Warn("conteneur existant avec accès dangereux", "name", name, "risques", risks)
		}
		return
	}
	d.State.Save("containers", d.known)
	detail := name + " (image " + c.Config.Image + ")"
	if risks != "" {
		d.raise(event.Critical, "risky-container", "Nouveau conteneur avec accès à l'hôte", detail+"\n"+risks)
		return
	}
	d.raise(event.Warning, "new-container", "Nouveau conteneur", detail)
}

// repository retire l'étiquette et l'empreinte : une mise à jour d'image n'est
// pas un nouveau conteneur.
func repository(image string) string {
	image, _, _ = strings.Cut(image, "@")
	if i := strings.LastIndexByte(image, ':'); i > strings.LastIndexByte(image, '/') {
		image = image[:i]
	}
	return image
}
