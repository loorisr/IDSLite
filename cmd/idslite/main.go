// IDSLite : détection d'intrusion légère pour homelab.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // l'image Docker n'a pas de base de fuseaux

	"github.com/loorisr/idslite/internal/config"
	"github.com/loorisr/idslite/internal/daemon"
	"github.com/loorisr/idslite/internal/notify"
	"github.com/loorisr/idslite/internal/store"
)

const usage = `Usage : idslite [-config fichier] <commande>

  run               lancer la surveillance
  check-config      vérifier la configuration
  test-notify       envoyer une notification de test
  health            code de sortie 0 si tout fonctionne (pour Docker)
  status            état, sources et compteurs
  alerts [n]        les n dernières alertes (20 par défaut)
  bans              adresses bloquées
  ban IP [durée]    bloquer une adresse (24h par défaut)
  unban IP          débloquer une adresse
  agents            machines qui envoient leurs alertes ici
  agent-add NOM     autoriser une machine et afficher sa clé
  agent-remove NOM  retirer une machine
  version
`

// version est fixée à la compilation.
var version = "dev"

func main() {
	path := flag.String("config", "/etc/idslite/config.yaml", "fichier de configuration")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()
	if err := command(*path, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "idslite :", err)
		os.Exit(1)
	}
}

func command(path string, args []string) error {
	if len(args) == 0 {
		flag.Usage()
		os.Exit(2)
	}
	if args[0] == "version" {
		fmt.Println(version)
		return nil
	}
	cfg, err := config.Load(path)
	if err != nil {
		return err
	}
	arg := func(i int, def string) string {
		if len(args) > i {
			return args[i]
		}
		return def
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch args[0] {
	case "run":
		if os.Getenv("GOMEMLIMIT") == "" {
			debug.SetMemoryLimit(50 << 20)
		}
		return daemon.Run(ctx, cfg)
	case "check-config":
		if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 && (len(cfg.Notifier().Targets) > 0 || cfg.Web.Password != "" || cfg.Web.OIDC != nil || cfg.Forward.Key != "") {
			fmt.Println("Attention : ce fichier contient des secrets, le protéger avec chmod 600.")
		}
		if cfg.Forward.To != "" && len(cfg.Notifier().Targets) == 0 {
			fmt.Println("Attention : sans canal dans notify, les alertes critiques attendront si la machine centrale est arrêtée.")
		}
		fmt.Println("Configuration valide.")
		return nil
	case "test-notify":
		n := cfg.Notifier()
		if len(n.Targets) == 0 {
			return fmt.Errorf("aucun canal configuré dans notify")
		}
		if err := n.Test(ctx); err != nil {
			return err
		}
		fmt.Println("Notification envoyée.")
		return nil
	case "alerts":
		n := 20
		if _, err := fmt.Sscan(arg(1, "20"), &n); err != nil || n < 1 {
			return fmt.Errorf("nombre invalide : %q", args[1])
		}
		return alerts(cfg.StateDir, n)
	case "health":
		return admin(ctx, cfg.Socket, http.MethodGet, "/health", nil)
	case "status":
		return admin(ctx, cfg.Socket, http.MethodGet, "/status", nil)
	case "bans":
		return admin(ctx, cfg.Socket, http.MethodGet, "/bans", nil)
	case "ban":
		return admin(ctx, cfg.Socket, http.MethodPost, "/ban", url.Values{"ip": {arg(1, "")}, "for": {arg(2, "24h")}})
	case "unban":
		return admin(ctx, cfg.Socket, http.MethodPost, "/unban", url.Values{"ip": {arg(1, "")}})
	case "agents", "agent-add", "agent-remove":
		if cfg.Agents.Listen == "" {
			return fmt.Errorf("agents.listen n'est pas configuré : cette commande est pour la machine centrale")
		}
		if args[0] == "agents" {
			return admin(ctx, cfg.Socket, http.MethodGet, "/agents", nil)
		}
		return admin(ctx, cfg.Socket, http.MethodPost, "/"+args[0], url.Values{"name": {arg(1, "")}})
	}
	return fmt.Errorf("commande inconnue %q", args[0])
}

func alerts(dir string, n int) error {
	st, err := store.Open(dir)
	if err != nil {
		return err
	}
	list, err := st.Alerts(n)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Println("Aucune alerte.")
	}
	for _, a := range list {
		title, body := notify.Format(a)
		fmt.Printf("%s  %s (%s)\n", a.Time.Format("02/01 15:04:05"), title, a.Rule)
		if body != "" {
			fmt.Println("   ", body)
		}
	}
	return nil
}

func admin(ctx context.Context, socket, method, path string, q url.Values) error {
	c := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}
	req, err := http.NewRequestWithContext(ctx, method, "http://idslite"+path+"?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("démon injoignable (est-il lancé, et êtes-vous root ?) : %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return errors.New(strings.TrimSpace(string(b)))
	}
	os.Stdout.Write(b)
	return nil
}
