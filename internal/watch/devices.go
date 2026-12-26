package watch

import (
	"bufio"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/loorisr/idslite/internal/event"
)

type devicesState struct {
	Since time.Time         `json:"since"`
	MACs  map[string]string `json:"macs"` // MAC -> dernier nom ou adresse connu
}

// Devices signale les appareils inconnus, vus dans la table ARP de la machine
// ou dans les baux DHCP que le routeur envoie par syslog.
type Devices struct {
	Learning time.Duration
	State    State
	Raise    Raise

	mu sync.Mutex
	st *devicesState
}

func (d *Devices) Observe(mac string, ip netip.Addr, name string) {
	if mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.st == nil {
		d.st = &devicesState{}
		if !d.State.Load("devices", d.st) || d.st.MACs == nil {
			d.st = &devicesState{Since: time.Now(), MACs: map[string]string{}}
			slog.Info("appareils : apprentissage", "durée", d.Learning)
		}
	}
	if _, ok := d.st.MACs[mac]; ok || len(d.st.MACs) >= 5000 {
		return
	}
	label := strings.TrimSpace(name + " " + ip.String())
	d.st.MACs[mac] = label
	d.State.Save("devices", d.st)
	if time.Since(d.st.Since) < d.Learning {
		return
	}
	note := ""
	if len(mac) > 1 && strings.ContainsRune("26ae", rune(mac[1])) {
		note = "\nAdresse MAC aléatoire : sans doute un téléphone ou un ordinateur récent."
	}
	d.Raise(alert(event.Warning, "new-device", "Appareil inconnu sur le réseau", fmt.Sprintf("%s (%s)%s", label, mac, note)))
}

// ScanARP lit la table ARP, sans les réseaux internes de Docker.
func (d *Devices) ScanARP(path string) {
	f, err := os.Open(path)
	if err != nil {
		slog.Error("table ARP", "err", err)
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		c := strings.Fields(sc.Text()) // IP, type, drapeaux, MAC, masque, interface
		if len(c) != 6 || c[2] == "0x0" {
			continue
		}
		if dev := c[5]; strings.HasPrefix(dev, "docker") || strings.HasPrefix(dev, "br-") || strings.HasPrefix(dev, "veth") {
			continue
		}
		if ip, err := netip.ParseAddr(c[0]); err == nil {
			d.Observe(strings.ToLower(c[3]), ip, "")
		}
	}
}
