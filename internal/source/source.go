// Package source lit les logs : fichiers, journald et syslog réseau.
package source

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/loorisr/idslite/internal/hostexec"
)

const maxLine = 256 << 10

// Tail suit un fichier et gère sa rotation. La lecture commence à la fin si le
// fichier existe déjà, au début s'il apparaît plus tard.
func Tail(ctx context.Context, path string, interval time.Duration, health func(error), fn func([]byte)) {
	t := &tailer{path: path, fn: fn}
	defer t.close()
	t.open(true)
	if t.f == nil {
		slog.Warn("fichier de log absent, en attente", "path", path)
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		t.poll()
		if t.f == nil {
			health(errors.New("fichier absent ou illisible"))
		} else {
			health(nil)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

type tailer struct {
	path    string
	fn      func([]byte)
	f       *os.File
	pos     int64
	pending []byte
	skip    bool // ligne trop longue : ignorer jusqu'au prochain retour à la ligne
	buf     [32 << 10]byte
}

func (t *tailer) open(atEnd bool) {
	f, err := os.Open(t.path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.Error("lecture du log impossible", "path", t.path, "err", err)
		}
		return
	}
	t.f, t.pos, t.pending, t.skip = f, 0, t.pending[:0], false
	if atEnd {
		t.pos, _ = f.Seek(0, io.SeekEnd)
	}
}

func (t *tailer) close() {
	if t.f != nil {
		t.f.Close()
		t.f = nil
	}
}

func (t *tailer) poll() {
	if t.f == nil {
		if t.open(false); t.f == nil {
			return
		}
	}
	t.drain()
	cur, err := t.f.Stat()
	if err != nil {
		t.close()
		return
	}
	onDisk, err := os.Stat(t.path)
	switch {
	case err != nil: // rotation en cours : le nouveau fichier n'existe pas encore
	case !os.SameFile(cur, onDisk):
		t.drain()
		t.close()
		if t.open(false); t.f != nil {
			t.drain()
		}
	case onDisk.Size() < t.pos: // tronqué sur place
		t.f.Seek(0, io.SeekStart)
		t.pos, t.pending, t.skip = 0, t.pending[:0], false
		t.drain()
	}
}

func (t *tailer) drain() {
	for {
		n, err := t.f.Read(t.buf[:])
		t.pos += int64(n)
		data := t.buf[:n]
		for len(data) > 0 {
			i := bytes.IndexByte(data, '\n')
			if i < 0 {
				if !t.skip {
					t.pending = append(t.pending, data...)
				}
				if len(t.pending) > maxLine {
					t.pending, t.skip = t.pending[:0], true
				}
				break
			}
			if t.skip || len(t.pending)+i > maxLine {
				t.skip = false
			} else if len(t.pending) > 0 {
				t.fn(append(t.pending, data[:i]...))
			} else if i > 0 {
				t.fn(data[:i])
			}
			t.pending = t.pending[:0]
			data = data[i+1:]
		}
		if err != nil || n == 0 {
			return
		}
	}
}

// Journal suit journald pour les programmes donnés, ou tous si tags est vide,
// avec le journalctl de l'hôte : root est la racine de l'hôte vue depuis un
// conteneur, ou "". container est le conteneur d'IDSLite, ou "".
func Journal(ctx context.Context, root string, tags []string, container string, health func(error), fn func(tag, msg string)) {
	own := self{container: container}
	if root == "" { // dans un conteneur, les numéros de processus ne sont pas ceux de l'hôte
		own.pid = strconv.Itoa(os.Getpid())
	}
	args := []string{"--follow", "--lines=0", "--output=json", "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_PID,CONTAINER_ID_FULL"}
	for _, t := range tags {
		args = append(args, "--identifier="+t)
	}
	for ctx.Err() == nil {
		if err := journalOnce(ctx, root, args, own, health, fn); ctx.Err() == nil {
			health(fmt.Errorf("journalctl arrêté : %v", err))
			slog.Error("journalctl arrêté, nouvel essai dans 10 s", "err", err)
			sleep(ctx, 10*time.Second)
		}
	}
}

func journalOnce(ctx context.Context, root string, args []string, own self, health func(error), fn func(tag, msg string)) error {
	cmd := hostexec.Command(ctx, root, "journalctl", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	// Une erreur de lancement arrive tout de suite : attendre avant de conclure.
	healthy := time.AfterFunc(3*time.Second, func() { health(nil) })
	defer healthy.Stop()
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 0, 16<<10), maxLine)
	for sc.Scan() {
		if tag, msg, ok := journalEntry(sc.Bytes(), own); ok {
			fn(tag, msg)
		}
	}
	if err := sc.Err(); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return err
	}
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("%w : %s", err, bytes.TrimSpace(stderr.Bytes()))
	}
	return errors.New("fin inattendue")
}

// self reconnaît les lignes écrites par IDSLite : une alerte sur un mot-clé répète
// ce mot, et tournerait en boucle. journald garantit ces deux champs.
type self struct{ pid, container string }

func journalEntry(b []byte, own self) (tag, msg string, ok bool) {
	var e struct {
		Tag       string          `json:"SYSLOG_IDENTIFIER"`
		Msg       json.RawMessage `json:"MESSAGE"`
		PID       string          `json:"_PID"`
		Container string          `json:"CONTAINER_ID_FULL"`
	}
	if json.Unmarshal(b, &e) != nil || e.PID != "" && e.PID == own.pid || e.Container != "" && e.Container == own.container {
		return "", "", false
	}
	if json.Unmarshal(e.Msg, &msg) != nil {
		// journald encode en tableau d'octets les messages non UTF-8.
		var raw []uint16
		if json.Unmarshal(e.Msg, &raw) != nil {
			return "", "", false
		}
		bs := make([]byte, len(raw))
		for i, c := range raw {
			bs[i] = byte(c)
		}
		msg = string(bs)
	}
	return e.Tag, msg, true
}

// Syslog reçoit les logs des autres machines en UDP. Le protocole n'est pas
// authentifié : seules les adresses de allow sont acceptées.
func Syslog(ctx context.Context, conn net.PacketConn, allow []netip.Prefix, fn func(from netip.Addr, line string)) {
	go func() {
		<-ctx.Done()
		conn.Close()
	}()
	refused := map[netip.Addr]bool{}
	buf := make([]byte, 16<<10)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			slog.Error("réception syslog", "err", err)
			sleep(ctx, time.Second)
			continue
		}
		ua, ok := addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		from := ua.AddrPort().Addr().Unmap().WithZone("")
		if !contains(allow, from) {
			if !refused[from] && len(refused) < 100 {
				refused[from] = true
				slog.Warn("syslog refusé : expéditeur absent de syslog.allow_from", "ip", from)
			}
			continue
		}
		fn(from, string(buf[:n]))
	}
}

func contains(ps []netip.Prefix, ip netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
