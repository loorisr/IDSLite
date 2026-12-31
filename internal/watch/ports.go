package watch

import (
	"bufio"
	"cmp"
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

const (
	unknownProcess = "?"
	dockerProxy    = "docker-proxy" // ouvre les ports publiés par les conteneurs
	udpScans       = 3              // vérifications avant de signaler un port UDP
	dynamicPort    = "dynamique"
)

// Ports signale les nouveaux ports TCP et UDP en écoute hors loopback.
type Ports struct {
	Proc   string // /proc
	Ignore []uint16
	State  State
	Raise  Raise

	known    map[string][]string // TCP : adresse:port -> programmes déjà vus
	knownUDP map[string][]string // UDP : port -> programmes déjà vus
	streak   map[listener]int    // UDP : vérifications consécutives où il est ouvert
}

// listener est un port ouvert par un programme.
type listener struct {
	udp  bool
	addr netip.AddrPort
	prog string
}

func (p *Ports) Scan() {
	open, err := p.listening()
	if err != nil {
		slog.Error("lecture des ports", "err", err)
		return
	}
	p.scanTCP(open)
	p.scanUDP(open)
}

func (p *Ports) scanTCP(all []listener) {
	// Un même port peut être ouvert par plusieurs processus : n'en garder qu'un.
	open := map[netip.AddrPort]string{}
	for _, l := range all {
		if l.udp {
			continue
		}
		if cur, ok := open[l.addr]; !ok || cur == unknownProcess || l.prog < cur && l.prog != unknownProcess {
			open[l.addr] = l.prog
		}
	}
	learn := load(p.State, "ports", &p.known)
	changed := learn
	for addr, prog := range open {
		fresh, quiet := observe(p.known, addr.String(), prog)
		changed = changed || fresh
		if fresh && !quiet && !learn {
			p.raise(addr.String(), prog)
		}
	}
	if changed {
		p.State.Save("ports", p.known)
	}
}

// scanUDP distingue un service d'un client, ce que le noyau ne fait pas : une
// requête DNS ouvre elle aussi un port, pour un instant et au hasard. Un port UDP
// n'est donc signalé que s'il reste ouvert.
func (p *Ports) scanUDP(all []listener) {
	learn := load(p.State, "ports-udp", &p.knownUDP)
	changed := learn
	low, high := dynamicRange(p.Proc)
	streak := map[listener]int{}
	for _, l := range all {
		if !l.udp || streak[l] > 0 {
			continue
		}
		streak[l] = p.streak[l] + 1
		if !learn && streak[l] < udpScans {
			continue
		}
		// Le port d'un client, tiré au hasard, change à chaque démarrage : c'est le
		// programme qui compte. Celui d'un conteneur est toujours choisi.
		key := strconv.Itoa(int(l.addr.Port()))
		if port := int(l.addr.Port()); port >= low && port <= high && p.knownUDP[key] == nil && l.prog != unknownProcess && l.prog != dockerProxy {
			key = dynamicPort
		}
		fresh, quiet := observe(p.knownUDP, key, l.prog)
		changed = changed || fresh
		if fresh && !quiet && !learn {
			p.raise(l.addr.String()+"/udp", l.prog)
		}
	}
	p.streak = streak
	if changed {
		p.State.Save("ports-udp", p.knownUDP)
	}
}

func (p *Ports) raise(addr, prog string) {
	p.Raise(alert(event.Warning, "new-port", "Nouveau port en écoute", addr+" ouvert par "+prog))
}

// load lit l'état au premier appel et renvoie true s'il reste à apprendre.
func load(st State, name string, known *map[string][]string) (learn bool) {
	if *known != nil {
		return false
	}
	learn = !st.Load(name, known)
	if *known == nil {
		*known = map[string][]string{}
	}
	if learn {
		slog.Info("ports : apprentissage initial", "état", name)
	}
	return learn
}

// observe retient qu'un programme a ouvert un port. fresh indique une nouveauté,
// quiet qu'un programme d'abord inconnu vient seulement d'être identifié.
func observe(known map[string][]string, key, prog string) (fresh, quiet bool) {
	seen, ok := known[key]
	if ok && (prog == unknownProcess || slices.Contains(seen, prog)) {
		return false, true
	}
	known[key] = append(seen, prog)
	return true, ok && slices.Equal(seen, []string{unknownProcess})
}

// dynamicRange lit la plage où le noyau prend les ports des clients.
func dynamicRange(proc string) (low, high int) {
	b, err := os.ReadFile(filepath.Join(proc, "sys/net/ipv4/ip_local_port_range"))
	if err == nil {
		_, err = fmt.Sscan(string(b), &low, &high)
	}
	if err != nil {
		return 32768, 60999
	}
	return low, high
}

func (p *Ports) listening() ([]listener, error) {
	type socket struct {
		inode string
		udp   bool
		addr  netip.AddrPort
	}
	var open []socket
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		f, err := os.Open(filepath.Join(p.Proc, "net", name))
		if err != nil {
			if strings.HasSuffix(name, "6") && os.IsNotExist(err) { // IPv6 désactivé
				continue
			}
			return nil, err
		}
		udp := strings.HasPrefix(name, "udp")
		state := "0A" // LISTEN
		if udp {
			state = "07" // sans correspondant : un client UDP connecté est en 01
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			c := strings.Fields(sc.Text())
			if len(c) < 10 || c[3] != state {
				continue
			}
			ap, ok := parseHexAddr(c[1])
			if !ok || ap.Port() == 0 || ap.Addr().IsLoopback() || slices.Contains(p.Ignore, ap.Port()) {
				continue
			}
			open = append(open, socket{c[9], udp, ap})
		}
		f.Close()
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	inodes := map[string]bool{}
	for _, s := range open {
		inodes[s.inode] = true
	}
	progs := p.programs(inodes)
	out := make([]listener, len(open))
	for i, s := range open {
		out[i] = listener{s.udp, s.addr, cmp.Or(progs[s.inode], unknownProcess)}
	}
	return out, nil
}

// programs retrouve le programme propriétaire de chaque socket.
func (p *Ports) programs(inodes map[string]bool) map[string]string {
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
			if !inodes[inode] || out[inode] != "" {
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
