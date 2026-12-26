// Package docker interroge l'API de Docker sur son socket.
package docker

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

type Client struct{ http *http.Client }

func New(socket string) *Client {
	return &Client{&http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}}
}

// Get lit une ressource ; l'appelant ferme le corps.
func (c *Client) Get(ctx context.Context, endpoint string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		resp.Body.Close()
		return nil, fmt.Errorf("docker : %s %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return resp.Body, nil
}

// Container est un conteneur, en marche ou arrêté.
type Container struct {
	ID      string `json:"Id"`
	Names   []string
	State   string
	Running bool `json:"-"`
}

// Name renvoie le nom sans la barre oblique de l'API.
func (c *Container) Name() string {
	for _, n := range c.Names {
		if n = strings.TrimPrefix(n, "/"); !strings.Contains(n, "/") { // les autres sont des liens
			return n
		}
	}
	return ""
}

func (c *Client) List(ctx context.Context, all bool) ([]Container, error) {
	endpoint := "/containers/json"
	if all {
		endpoint += "?all=1"
	}
	body, err := c.Get(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	var out []Container
	if err := json.NewDecoder(body).Decode(&out); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Running = out[i].State == "running" || out[i].State == ""
	}
	return out, nil
}

// Starts appelle fn à chaque démarrage de conteneur, jusqu'à la perte de la
// connexion.
func (c *Client) Starts(ctx context.Context, fn func(id string)) error {
	body, err := c.Get(ctx, "/events?filters="+url.QueryEscape(`{"type":["container"],"event":["start"]}`))
	if err != nil {
		return err
	}
	defer body.Close()
	dec := json.NewDecoder(body)
	for {
		var ev struct{ Actor struct{ ID string } }
		if err := dec.Decode(&ev); err != nil {
			return err
		}
		fn(ev.Actor.ID)
	}
}

var ownMount = regexp.MustCompile(`(?m)/containers/([0-9a-f]{64})/\S+ /etc/host(?:name|s) `)

// SelfID renvoie l'identifiant du conteneur où tourne IDSLite, ou "". Docker y
// monte /etc/hostname depuis le dossier du conteneur.
func SelfID() string {
	b, _ := os.ReadFile("/proc/self/mountinfo")
	return selfID(b)
}

func selfID(mountinfo []byte) string {
	if m := ownMount.FindSubmatch(mountinfo); m != nil {
		return string(m[1])
	}
	return ""
}

const maxLine = 256 << 10

var ansi = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// Logs suit les logs d'un conteneur à partir de since, jusqu'à son arrêt. Elle
// renvoie la date de la dernière ligne lue, pour reprendre sans trou ni doublon.
// opened est appelée quand Docker accepte la lecture.
func (c *Client) Logs(ctx context.Context, id string, since time.Time, opened func(), fn func(line string)) (time.Time, error) {
	last := since
	body, err := c.Get(ctx, "/containers/"+url.PathEscape(id)+"/json")
	if err != nil {
		return last, err
	}
	var info struct{ Config struct{ Tty bool } }
	err = json.NewDecoder(body).Decode(&info)
	body.Close()
	if err != nil {
		return last, err
	}
	q := url.Values{"follow": {"1"}, "stdout": {"1"}, "stderr": {"1"}, "timestamps": {"1"},
		"since": {fmt.Sprintf("%d.%09d", since.Unix(), since.Nanosecond())}}
	body, err = c.Get(ctx, "/containers/"+url.PathEscape(id)+"/logs?"+q.Encode())
	if err != nil {
		return last, err
	}
	defer body.Close()
	opened()
	var r io.Reader = body
	if !info.Config.Tty {
		r = &demux{r: body}
	}
	br := bufio.NewReaderSize(r, 16<<10)
	var line []byte
	skip := false
	for {
		part, err := br.ReadSlice('\n')
		if !skip {
			line = append(line, part...)
		}
		if len(line) > maxLine { // ligne trop longue : l'ignorer jusqu'à sa fin
			line, skip = line[:0], true
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if len(line) > 0 && !skip {
			date, text, _ := strings.Cut(strings.TrimRight(string(line), "\r\n"), " ")
			if t, err := time.Parse(time.RFC3339Nano, date); err == nil && t.After(since) {
				if t.After(last) {
					last = t
				}
				fn(ansi.ReplaceAllString(text, ""))
			}
		}
		line, skip = line[:0], false
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = nil
			}
			return last, err
		}
	}
}

// demux retire les en-têtes qui distinguent stdout de stderr quand le conteneur
// n'a pas de terminal.
type demux struct {
	r    io.Reader
	left uint32
}

func (d *demux) Read(p []byte) (int, error) {
	for d.left == 0 {
		var h [8]byte
		if _, err := io.ReadFull(d.r, h[:]); err != nil {
			return 0, err
		}
		if h[0] > 3 || h[1]|h[2]|h[3] != 0 {
			return 0, errors.New("docker : format de log inattendu")
		}
		d.left = binary.BigEndian.Uint32(h[4:])
	}
	if uint64(len(p)) > uint64(d.left) {
		p = p[:d.left]
	}
	n, err := d.r.Read(p)
	d.left -= uint32(n)
	return n, err
}
