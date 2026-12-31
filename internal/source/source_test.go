package source

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	var got []string
	tl := &tailer{path: path, fn: func(b []byte) { got = append(got, string(b)) }}
	write := func(s string) {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(s)
		f.Close()
	}
	expect := func(step string, want ...string) {
		t.Helper()
		tl.poll()
		if !slices.Equal(got, want) {
			t.Fatalf("%s : %q, attendu %q", step, got, want)
		}
		got = nil
	}
	write("ancien\n")
	tl.open(true)
	expect("les lignes existantes sont ignorées")
	write("a\nb\npart")
	expect("ligne incomplète gardée", "a", "b")
	write("iel\n")
	expect("ligne complétée", "partiel")

	write("avant rotation\n")
	os.Rename(path, path+".1")
	expect("fin de l'ancien fichier", "avant rotation")
	write("après\n")
	expect("nouveau fichier lu depuis le début", "après")

	os.Truncate(path, 0)
	write("x\n")
	expect("fichier tronqué", "x")

	write(strings.Repeat("z", maxLine+100) + "\nsuite\n")
	expect("ligne trop longue ignorée", "suite")
	tl.close()
}

func TestJournalEntry(t *testing.T) {
	tag, msg, ok := journalEntry([]byte(`{"SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Invalid user a"}`), self{})
	if !ok || tag != "sshd" || msg != "Invalid user a" {
		t.Error(tag, msg, ok)
	}
	if _, msg, ok = journalEntry([]byte(`{"SYSLOG_IDENTIFIER":"sshd","MESSAGE":[72,105,255]}`), self{}); !ok || msg != "Hi\xff" {
		t.Errorf("message binaire : %q %v", msg, ok)
	}
}

// Lire ses propres alertes tournerait en boucle.
func TestJournalSkipsItself(t *testing.T) {
	for in, want := range map[string]bool{
		`{"SYSLOG_IDENTIFIER":"idslite","MESSAGE":"alerte","_PID":"42"}`:                             false,
		`{"SYSLOG_IDENTIFIER":"0123456789ab","MESSAGE":"alerte","_PID":"7","CONTAINER_ID_FULL":"c"}`: false,
		`{"SYSLOG_IDENTIFIER":"idslite","MESSAGE":"imitation","_PID":"43"}`:                          true,
		`{"SYSLOG_IDENTIFIER":"kernel","MESSAGE":"I/O error"}`:                                       true,
	} {
		if _, _, ok := journalEntry([]byte(in), self{pid: "42", container: "c"}); ok != want {
			t.Errorf("%s : %v", in, ok)
		}
	}
	if _, _, ok := journalEntry([]byte(`{"SYSLOG_IDENTIFIER":"kernel","MESSAGE":"a"}`), self{}); !ok {
		t.Error("une ligne sans processus ni conteneur doit être lue")
	}
}
