package watch

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/loorisr/idslite/internal/event"
)

const maxHashSize = 16 << 20

// DefaultFiles sont les fichiers qu'un intrus modifie pour s'installer.
var DefaultFiles = []string{
	"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/sudoers.d/*",
	"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*", "/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys",
	"/etc/crontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*", "/var/spool/cron/crontabs/*",
	"/etc/systemd/system/*", "/etc/ld.so.preload", "/etc/pam.d/*", "/etc/profile.d/*", "/etc/rc.local",
	"/etc/docker/daemon.json",
}

type fileSig struct {
	Hash string `json:"h"`
	Mode uint32 `json:"m"`
	UID  uint32 `json:"u"`
	GID  uint32 `json:"g"`

	stamp [4]int64 // inode, taille, mtime, ctime : évite de relire un fichier inchangé
}

func (a fileSig) same(b fileSig) bool {
	return a.Hash == b.Hash && a.Mode == b.Mode && a.UID == b.UID && a.GID == b.GID
}

type filesState struct {
	Patterns []string           `json:"patterns"`
	Files    map[string]fileSig `json:"files"`
}

// Files signale les fichiers ajoutés, modifiés ou supprimés.
type Files struct {
	Patterns []string
	Root     string // racine de l'hôte vue depuis un conteneur, ou ""
	State    State
	Raise    Raise
	Canaries bool // fichiers pièges plutôt que fichiers système

	st *filesState
}

func (w *Files) Scan() {
	name, rule, title := "files", "file-change", "Fichier système modifié"
	if w.Canaries {
		name, rule, title = "canaries", "ransomware-canary", "RANSOMWARE POSSIBLE : fichier piège touché"
	}
	first := w.st == nil
	if first {
		w.st = &filesState{}
		w.State.Load(name, w.st)
		if w.st.Files == nil {
			w.st.Files = map[string]fileSig{}
		}
	}
	cur := map[string]fileSig{}
	learned := map[string]bool{} // fichiers d'un motif ajouté à la configuration
	failed := map[string]bool{}
	for _, pat := range w.Patterns {
		paths, err := filepath.Glob(w.Root + pat)
		if err != nil {
			slog.Error("motif invalide", "pattern", pat, "err", err)
			continue
		}
		for _, full := range paths {
			p := strings.TrimPrefix(full, w.Root)
			if _, done := cur[p]; done {
				continue
			}
			sig, ok, err := signature(full, w.st.Files[p])
			if err != nil {
				failed[p] = true
				if first {
					slog.Error("fichier non surveillé", "path", p, "err", err)
				}
				continue
			}
			if ok {
				cur[p] = sig
				if !slices.Contains(w.st.Patterns, pat) {
					learned[p] = true
				}
			}
		}
	}
	var changes []string
	dirty := !slices.Equal(w.st.Patterns, w.Patterns)
	for p, sig := range cur {
		old, ok := w.st.Files[p]
		switch {
		case !ok:
			dirty = true
			if !learned[p] {
				changes = append(changes, "ajouté : "+p)
			}
		case !old.same(sig):
			dirty = true
			what := "modifié : "
			if old.Hash == sig.Hash {
				what = "droits modifiés : "
			}
			changes = append(changes, what+p)
		}
	}
	for p := range w.st.Files {
		if _, ok := cur[p]; !ok && !failed[p] {
			dirty = true
			if watched(w.Patterns, p) {
				changes = append(changes, "supprimé : "+p)
			}
		} else if failed[p] {
			cur[p] = w.st.Files[p]
		}
	}
	w.st.Files, w.st.Patterns = cur, w.Patterns
	if dirty {
		w.State.Save(name, w.st)
	}
	if len(changes) > 0 {
		slices.Sort(changes)
		n := len(changes)
		if n > 10 {
			changes = append(changes[:10], fmt.Sprintf("et %d autres", n-10))
		}
		w.Raise(alert(event.Critical, rule, title, strings.Join(changes, "\n")))
	}
}

func watched(patterns []string, p string) bool {
	return slices.ContainsFunc(patterns, func(pat string) bool { ok, _ := filepath.Match(pat, p); return ok })
}

// signature renvoie ok=false pour ce qui n'est ni un fichier ni un lien.
func signature(path string, old fileSig) (sig fileSig, ok bool, err error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			err = nil
		}
		return sig, false, err
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	sig = fileSig{Mode: uint32(fi.Mode())}
	if st != nil {
		sig.UID, sig.GID = st.Uid, st.Gid
		sig.stamp = [4]int64{int64(st.Ino), st.Size, st.Mtim.Nano(), st.Ctim.Nano()}
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		target, err := os.Readlink(path)
		sig.Hash = "-> " + target
		return sig, err == nil, err
	case !fi.Mode().IsRegular():
		return sig, false, nil
	case st != nil && sig.stamp == old.stamp && old.Hash != "":
		sig.Hash = old.Hash
		return sig, true, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return sig, false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHashSize)); err != nil {
		return sig, false, err
	}
	sig.Hash = hex.EncodeToString(h.Sum(nil))
	return sig, true, nil
}
