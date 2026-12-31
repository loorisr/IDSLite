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

// DefaultFiles sont les fichiers qu'un intrus modifie pour s'installer. Les
// fichiers personnels se limitent à ceux de root : les autres changent trop
// souvent pour une alerte critique.
var DefaultFiles = []string{
	"/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers", "/etc/sudoers.d/*",
	"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*", "/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys",
	"/root/.ssh/authorized_keys2", "/home/*/.ssh/authorized_keys2",
	"/etc/crontab", "/etc/anacrontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*", "/etc/cron.monthly/*",
	"/var/spool/cron/crontabs/*",
	// Le second niveau contient les compléments (ssh.service.d) et les activations (multi-user.target.wants).
	"/etc/systemd/system/*", "/etc/systemd/system/*/*", "/etc/systemd/user/*", "/etc/systemd/user/*/*",
	"/root/.config/systemd/user/*", "/root/.config/systemd/user/*/*", "/home/*/.config/systemd/user/*", "/home/*/.config/systemd/user/*/*",
	"/etc/init.d/*", "/etc/rc.local", "/etc/udev/rules.d/*",
	"/etc/ld.so.preload", "/etc/pam.d/*", "/etc/profile", "/etc/profile.d/*", "/etc/bash.bashrc",
	"/root/.bashrc", "/root/.bash_profile", "/root/.bash_login", "/root/.profile",
	"/etc/docker/daemon.json",
}

type fileSig struct {
	Hash string `json:"h"`
	Mode uint32 `json:"m"`
	UID  uint32 `json:"u"`
	GID  uint32 `json:"g"`
	// Items décrit le contenu des fichiers connus de reader.
	Items map[string]string `json:"i,omitzero"`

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
			var read func(string) map[string]string
			if !w.Canaries {
				read = reader(p)
			}
			sig, ok, err := signature(full, w.st.Files[p], read)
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
	details := map[string][]string{}
	dirty := !slices.Equal(w.st.Patterns, w.Patterns)
	for p, sig := range cur {
		old, ok := w.st.Files[p]
		switch {
		case !ok:
			dirty = true
			if !learned[p] {
				c := "ajouté : " + p
				changes = append(changes, c)
				details[c] = compare(nil, sig.Items)
			}
		case !old.same(sig):
			dirty = true
			c := "modifié : " + p
			if old.Hash == sig.Hash {
				c = "droits modifiés : " + p
			} else if old.Items != nil && sig.Items != nil { // sinon, l'ancien contenu n'est pas connu
				details[c] = compare(old.Items, sig.Items)
			}
			changes = append(changes, c)
		case old.Items == nil && sig.Items != nil: // appris par une version antérieure
			dirty = true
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
		w.Raise(alert(event.Critical, rule, title, strings.Join(report(changes, details), "\n")))
	}
}

// report limite l'alerte à 10 fichiers et à maxDetails lignes de détail.
func report(changes []string, details map[string][]string) []string {
	slices.Sort(changes)
	var out []string
	room := maxDetails
	for i, c := range changes {
		if i == 10 {
			return append(out, fmt.Sprintf("et %d autres", len(changes)-i))
		}
		out = append(out, c)
		d := details[c]
		if len(d) > room {
			if room > 0 {
				out = append(append(out, d[:room-1]...), fmt.Sprintf("  et %d autres", len(d)-room+1))
			}
			room = 0
			continue
		}
		out, room = append(out, d...), room-len(d)
	}
	return out
}

func watched(patterns []string, p string) bool {
	return slices.ContainsFunc(patterns, func(pat string) bool { ok, _ := filepath.Match(pat, p); return ok })
}

// signature renvoie ok=false pour ce qui n'est ni un fichier ni un lien. read,
// s'il existe, décrit le contenu.
func signature(path string, old fileSig, read func(string) map[string]string) (sig fileSig, ok bool, err error) {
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
		sig.Hash, sig.Items = old.Hash, old.Items
		return sig, true, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return sig, false, err
	}
	defer f.Close()
	h := sha256.New()
	var content strings.Builder
	var to io.Writer = h
	if read != nil && fi.Size() <= maxDetailSize {
		to = io.MultiWriter(h, &content)
	} else {
		read = nil
	}
	if _, err := io.Copy(to, io.LimitReader(f, maxHashSize)); err != nil {
		return sig, false, err
	}
	sig.Hash = hex.EncodeToString(h.Sum(nil))
	if read != nil {
		sig.Items = read(content.String())
	}
	return sig, true, nil
}
