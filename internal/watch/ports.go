package watch

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/loorisr/idslite/internal/event"
)

const unknownProcess = "?"

// Ports signale les nouveaux ports TCP en écoute hors loopback.
type Ports struct {
	Proc   string // /proc
	Ignore []uint16
	State  State
	Raise  Raise

	known map[string][]string // adresse:port -> programmes déjà vus
}

func (p *Ports) Scan() {
	open, err := p.listening()
	if err != nil {
		slog.Error("lecture des ports", "err", err)
		return
	}
	learn := false
	if p.known == nil {
		learn = !p.State.Load("ports", &p.known)
		if learn {
			p.known = map[string][]string{}
			slog.Info("ports : apprentissage initial", "nombre", len(open))
		}
	}
	changed := learn
	for addr, prog := range open {
		seen, ok := p.known[addr.String()]
		if ok && (prog == unknownProcess || slices.Contains(seen, prog)) {
			continue
		}
		// Un programme d'abord inconnu puis identifié n'est pas un changement.
		quiet := learn || (ok && slices.Equal(seen, []string{unknownProcess}))
		p.known[addr.String()] = append(seen, prog)
		changed = true
		if !quiet {
			p.Raise(alert(event.Warning, "new-port", "Nouveau port en écoute", fmt.Sprintf("%s ouvert par %s", addr, prog)))
		}
	}
	if changed {
		p.State.Save("ports", p.known)
	}
}

func (p *Ports) listening() (map[netip.AddrPort]string, error) {
	inodes := map[string]netip.AddrPort{}
	for _, name := range []string{"tcp", "tcp6"} {
		f, err := os.Open(filepath.Join(p.Proc, "net", name))
		if err != nil {
			if name == "tcp6" && os.IsNotExist(err) { // IPv6 désactivé
				continue
			}
			return nil, err
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			c := strings.Fields(sc.Text())
			if len(c) < 10 || c[3] != "0A" { // 0A : LISTEN
				continue
			}
			ap, ok := parseHexAddr(c[1])
			if !ok || ap.Addr().IsLoopback() || slices.Contains(p.Ignore, ap.Port()) {
				continue
			}
			inodes[c[9]] = ap
		}
		f.Close()
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	out := make(map[netip.AddrPort]string, len(inodes))
	progs := p.programs(inodes)
	for inode, ap := range inodes {
		prog := progs[inode]
		if prog == "" {
			prog = unknownProcess
		}
		if cur, ok := out[ap]; !ok || cur == unknownProcess || prog < cur && prog != unknownProcess {
			out[ap] = prog
		}
	}
	return out, nil
}

// programs retrouve le programme propriétaire de chaque socket.
func (p *Ports) programs(inodes map[string]netip.AddrPort) map[string]string {
	out := map[string]string{}
	pids, _ := os.ReadDir(p.Proc)
	for _, d := range pids {
		if _, err := strconv.Atoi(d.Name()); err != nil {
			continue
		}
		dir := filepath.Join(p.Proc, d.Name(), "fd")
		fds, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(dir, fd.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(link[len("socket:["):], "]")
			if _, ok := inodes[inode]; !ok || out[inode] != "" {
				continue
			}
			if b, err := os.ReadFile(filepath.Join(p.Proc, d.Name(), "comm")); err == nil {
				out[inode] = event.Clean(strings.TrimSpace(string(b)), 32)
			}
		}
	}
	return out
}

// parseHexAddr lit le format de /proc/net/tcp : mots de 32 bits petit-boutistes.
func parseHexAddr(s string) (netip.AddrPort, bool) {
	h, port, ok := strings.Cut(s, ":")
	b, err := hex.DecodeString(h)
	n, err2 := strconv.ParseUint(port, 16, 16)
	if !ok || err != nil || err2 != nil || (len(b) != 4 && len(b) != 16) {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	a, _ := netip.AddrFromSlice(b)
	if a == netip.IPv6Unspecified() { // [::]:80 et 0.0.0.0:80 désignent le même service
		a = netip.IPv4Unspecified()
	}
	return netip.AddrPortFrom(a.Unmap(), uint16(n)), true
}
