// Package hostexec lance les outils de l'hôte, y compris depuis un conteneur.
package hostexec

import (
	"context"
	"os/exec"
	"syscall"
)

var paths = map[string]string{"journalctl": "/usr/bin/journalctl", "iptables": "/usr/sbin/iptables"}

// Command exécute name dans root, la racine de l'hôte montée dans le
// conteneur (capacité SYS_CHROOT). Avec root vide, c'est un lancement normal.
func Command(ctx context.Context, root, name string, args ...string) *exec.Cmd {
	if root == "" {
		return exec.CommandContext(ctx, name, args...)
	}
	cmd := exec.CommandContext(ctx, paths[name], args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Chroot: root}
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}
	return cmd
}
