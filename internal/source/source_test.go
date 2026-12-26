package source

import (
	"fmt"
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
	host, tag, msg, ok := journalEntry([]byte(`{"_HOSTNAME":"vm","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Invalid user a"}`))
	if !ok || fmt.Sprint(host, tag, msg) != "vm sshd Invalid user a" && msg != "Invalid user a" {
		t.Error(host, tag, msg, ok)
	}
	if _, _, msg, ok = journalEntry([]byte(`{"SYSLOG_IDENTIFIER":"sshd","MESSAGE":[72,105,255]}`)); !ok || msg != "Hi\xff" {
		t.Errorf("message binaire : %q %v", msg, ok)
	}
}
