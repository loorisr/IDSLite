package docker

import (
	"strings"
	"testing"
)

func TestSelfID(t *testing.T) {
	own, other := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	for in, want := range map[string]string{
		"1 2 0:1 / / rw - ext4 /dev/vda rw\n" +
			"5 2 0:1 / /host/var/lib/docker/containers/" + other + "/mounts/shm rw - tmpfs shm rw\n" +
			"6 2 0:1 /var/lib/docker/containers/" + own + "/resolv.conf /etc/resolv.conf rw - ext4 /dev/vda rw\n" +
			"7 2 0:1 /var/lib/docker/containers/" + own + "/hostname /etc/hostname rw - ext4 /dev/vda rw\n": own,
		"7 2 0:1 /containers/" + own + "/hosts /etc/hosts rw - ext4 /dev/vdb rw\n":                                           own,
		"5 2 0:1 /x /host/var/lib/docker/containers/" + other + "/hostname rw - ext4 /dev/vda rw\n1 2 0:1 / / rw - ext4 x\n": "",
	} {
		if got := selfID([]byte(in)); got != want {
			t.Errorf("%q, attendu %q", got, want)
		}
	}
}
