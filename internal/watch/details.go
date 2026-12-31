package watch

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/loorisr/idslite/internal/event"
)

const (
	maxDetailSize = 1 << 20 // octets : au-delà, seul le nom du fichier est signalé
	maxDetails    = 8       // lignes par alerte
)

// reader renvoie de quoi décrire le contenu d'un fichier, ou nil. Une
// description associe un nom lisible (« compte loris ») à l'empreinte de ce
// qu'il désigne : comparer deux descriptions dit ce qui a changé.
//
// Les noms partent dans les notifications. Seuls figurent donc ici les fichiers
// sans secret : ni les tâches cron ni les services, dont les commandes peuvent
// contenir un mot de passe, ni les fichiers ajoutés par l'utilisateur.
func reader(p string) func(content string) map[string]string {
	dir, base := path.Split(p)
	switch {
	case p == "/etc/passwd":
		return accounts
	case p == "/etc/shadow":
		return passwords
	case p == "/etc/group":
		return groups
	case strings.HasPrefix(base, "authorized_keys") && strings.HasSuffix(dir, "/.ssh/"):
		return sshKeys
	case p == "/etc/sudoers" || dir == "/etc/sudoers.d/":
		return lines("règle ", regexp.MustCompile(`^#(?:include|includedir|\d+)\s`))
	case p == "/etc/ssh/sshd_config" || dir == "/etc/ssh/sshd_config.d/":
		return lines("option ", nil)
	case p == "/etc/ld.so.preload":
		return lines("bibliothèque ", nil)
	}
	return nil
}

func digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:8])
}

func accounts(content string) map[string]string {
	out := map[string]string{}
	for l := range strings.Lines(content) {
		l = strings.TrimSpace(l)
		f := strings.Split(l, ":")
		if len(f) < 7 {
			continue
		}
		name := "compte " + f[0]
		if uid, err := strconv.ParseUint(f[2], 10, 32); err == nil && uid == 0 && f[0] != "root" {
			name += " (UID 0 : tous les droits de root)"
		}
		out[name] = digest(l)
	}
	return out
}

// passwords ignore les comptes sans connexion par mot de passe, et les dates.
func passwords(content string) map[string]string {
	out := map[string]string{}
	for l := range strings.Lines(content) {
		f := strings.Split(strings.TrimSpace(l), ":")
		switch {
		case len(f) < 2 || strings.HasPrefix(f[1], "!") || strings.HasPrefix(f[1], "*"):
		case f[1] == "":
			out["compte "+f[0]+" utilisable sans mot de passe"] = ""
		default:
			out["mot de passe de "+f[0]] = digest(f[1])
		}
	}
	return out
}

func groups(content string) map[string]string {
	out := map[string]string{}
	for l := range strings.Lines(content) {
		f := strings.Split(strings.TrimSpace(l), ":")
		if len(f) < 4 {
			continue
		}
		out["groupe "+f[0]] = f[2]
		for u := range strings.SplitSeq(f[3], ",") {
			if u != "" {
				out[u+" dans le groupe "+f[0]] = ""
			}
		}
	}
	return out
}

var sshKey = regexp.MustCompile(`(?:^|\s)((?:ssh|ecdsa|sk-ssh|sk-ecdsa)-\S+)\s+([A-Za-z0-9+/]+=*)(?:\s+(.*))?$`)

// sshKeys donne la même empreinte que « ssh-keygen -lf ».
func sshKeys(content string) map[string]string {
	out := map[string]string{}
	for l := range strings.Lines(content) {
		l = strings.TrimSpace(l)
		m := sshKey.FindStringSubmatch(l)
		if m == nil || strings.HasPrefix(l, "#") {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(m[2])
		if err != nil {
			continue
		}
		sum := sha256.Sum256(blob)
		name := "clé SSH " + strings.TrimPrefix(m[1], "ssh-") + " SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
		if m[3] != "" {
			name += " (" + event.Clean(m[3], 60) + ")"
		}
		out[name] = digest(l) // les options peuvent changer : from=, command=
	}
	return out
}

// lines décrit un fichier par ses lignes, sans les commentaires. except désigne
// celles qui commencent par # sans en être.
func lines(prefix string, except *regexp.Regexp) func(string) map[string]string {
	return func(content string) map[string]string {
		out := map[string]string{}
		for l := range strings.Lines(content) {
			l = strings.Join(strings.Fields(l), " ")
			if l == "" || strings.HasPrefix(l, "#") && (except == nil || !except.MatchString(l)) {
				continue
			}
			out[prefix+"« "+event.Clean(l, 150)+" »"] = digest(l)
		}
		return out
	}
}

// compare décrit le passage de old à cur, les ajouts d'abord.
func compare(old, cur map[string]string) []string {
	var added, changed, removed []string
	for k, v := range cur {
		if o, ok := old[k]; !ok {
			added = append(added, "  ajouté : "+k)
		} else if o != v {
			changed = append(changed, "  modifié : "+k)
		}
	}
	for k := range old {
		if _, ok := cur[k]; !ok {
			removed = append(removed, "  supprimé : "+k)
		}
	}
	slices.Sort(added)
	slices.Sort(changed)
	slices.Sort(removed)
	return slices.Concat(added, changed, removed)
}
