package parse

import (
	"testing"

	"github.com/loorisr/idslite/internal/event"
)

// Sauf mention contraire, ces messages proviennent de vrais démons (OpenSSH
// 9.6, Dropbear 2022.83, Samba 4.19).
func TestMessage(t *testing.T) {
	const auth = `  Auth: [SMB2,(null)] user [WORKGROUP]\[`
	tests := []struct {
		name, tag, msg string
		kind           event.Kind
		user, ip       string
	}{
		{"ssh échec", "sshd", "Failed password for root from 127.0.0.1 port 54926 ssh2", event.AuthFail, "root", "127.0.0.1"},
		{"ssh nouveau nom de processus", "sshd-session", "Failed password for root from 192.0.2.7 port 1 ssh2", event.AuthFail, "root", "192.0.2.7"},
		{"ssh injection échec", "sshd", "Failed password for invalid user evil from 8.8.8.8 port 22 ssh2 from 127.0.0.1 port 54934 ssh2", event.AuthFail, "evil from 8.8.8.8 port 22 ssh2", "127.0.0.1"},
		{"ssh injection utilisateur", "sshd", "Invalid user evil from 8.8.8.8 port 22 ssh2 from 127.0.0.1 port 54934", event.AuthFail, "evil from 8.8.8.8 port 22 ssh2", "127.0.0.1"},
		{"ssh utilisateur vide", "sshd", "Invalid user  from 192.0.2.7 port 9", event.AuthFail, "", "192.0.2.7"},
		{"ssh fermé", "sshd", "Connection closed by authenticating user root 127.0.0.1 port 54944 [preauth]", event.AuthFail, "root", "127.0.0.1"},
		{"ssh clé acceptée", "sshd", "Accepted publickey for root from 127.0.0.1 port 54954 ssh2: ED25519 SHA256:x7Mja8ykhJzSOxOBAEgY5IcrBlpuIMZYzMTBpnX60/Q", event.AuthOK, "root", "127.0.0.1"},
		{"ssh IPv6", "sshd", "Failed password for root from 2001:db8::1 port 22 ssh2", event.AuthFail, "root", "2001:db8::1"},
		{"ssh clé refusée ignorée", "sshd", "Failed publickey for root from 192.0.2.7 port 9 ssh2", 0, "", ""},
		{"ssh sans rapport", "sshd", "Server listening on 127.0.0.1 port 2222.", 0, "", ""},
		{"dropbear échec", "dropbear", "Bad password attempt for 'root' from 127.0.0.1:58064", event.AuthFail, "root", "127.0.0.1"},
		{"dropbear inexistant", "dropbear", "Exit before auth from <127.0.0.1:58072>: Max auth tries reached - user 'is invalid'", event.AuthFail, "(inexistant)", "127.0.0.1"},
		{"dropbear compte connu, déjà compté", "dropbear", "Exit before auth from <127.0.0.1:58064>: (user 'root', 10 fails): Max auth tries reached - user 'root'", 0, "", ""},
		{"dropbear IPv6", "dropbear", "Bad password attempt for 'root' from fe80::1:58064", event.AuthFail, "root", "fe80::1"},
		// D'après le code source de Proxmox.
		{"proxmox", "pvedaemon", "authentication failure; rhost=::ffff:192.168.1.5 user=root@pam msg=Authentication failure", event.AuthFail, "root@pam", "192.168.1.5"},
		{"samba échec", "smbd", auth + `root] at [Sat, 26 Dec 2026 13:03:18.262317 UTC] with [NTLMv2] status [NT_STATUS_WRONG_PASSWORD] workstation [VM] remote host [ipv4:127.0.0.1:45320] mapped to [WORKGROUP]\[root]. local host [ipv4:127.0.0.1:4455] `, event.AuthFail, "root", "127.0.0.1"},
		{"samba succès", "smbd", auth + `root] at [Sat, 26 Dec 2026 13:03:18.305283 UTC] with [NTLMv2] status [NT_STATUS_OK] workstation [VM] remote host [ipv4:127.0.0.1:45340] became [VM]\[root] [S-1-5-21-2087942139-2362406129-122101551-1000]. local host [ipv4:127.0.0.1:4455]`, event.AuthOK, "root", "127.0.0.1"},
		{"samba adresse forgée", "smbd", auth + `x] at [a] with [b] status [NT_STATUS_NO_SUCH_USER] workstation [y] remote host [ipv4:8.8.8.8:1] at [t] with [NTLMv2] status [NT_STATUS_NO_SUCH_USER] workstation [VM] remote host [ipv4:127.0.0.1:2] mapped to [W]\[x]`, 0, "", ""},
		{"sudo", "sudo", "    loris : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/loris ; USER=root ; COMMAND=/bin/ls", event.AuthFail, "loris", ""},
		{"sudo normal", "sudo", "    loris : TTY=pts/0 ; PWD=/home/loris ; USER=root ; COMMAND=/bin/ls", 0, "", ""},
		{"dhcp", "dnsmasq-dhcp", "DHCPACK(br-lan) 192.168.8.123 AA:bb:cc:dd:ee:ff tel", event.Device, "", "192.168.8.123"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, ok := Message("h", tt.tag, tt.msg)
			if ok != (tt.kind != 0) {
				t.Fatalf("ok = %v, %+v", ok, ev)
			}
			if !ok {
				return
			}
			ip := ""
			if ev.IP.IsValid() {
				ip = ev.IP.String()
			}
			if ev.Kind != tt.kind || ev.User != tt.user || ip != tt.ip {
				t.Errorf("kind=%v user=%q ip=%s", ev.Kind, ev.User, ip)
			}
		})
	}
}

// Lignes d'OpenSSH 10.0 (Debian 13) et Dropbear : les deux lignes d'un même essai
// portent la même session.
func TestSession(t *testing.T) {
	for _, tt := range []struct {
		tag, msg, session string
		implied           bool
	}{
		{"sshd-session", "Invalid user bob from 127.0.0.1 port 38638", "127.0.0.1:38638", true},
		{"sshd-session", "Failed password for invalid user bob from 127.0.0.1 port 38638 ssh2", "127.0.0.1:38638", false},
		{"sshd-session", "Connection closed by authenticating user root 127.0.0.1 port 38638 [preauth]", "127.0.0.1:38638", true},
		{"sshd", "Invalid user bob from 127.0.0.1", "", true},
		{"dropbear", "Login attempt for nonexistent user from 127.0.0.1:58072", "127.0.0.1:58072", false},
		{"dropbear", "Exit before auth from <127.0.0.1:58072>: Max auth tries reached - user 'is invalid'", "127.0.0.1:58072", true},
	} {
		if ev, ok := Message("h", tt.tag, tt.msg); !ok || ev.Session != tt.session || ev.Implied != tt.implied {
			t.Errorf("%s : %+v", tt.msg, ev)
		}
	}
}

// Lignes produites par Samba 4.19 avec les options d'audit d'OMV.
func TestSambaAudit(t *testing.T) {
	const p = "loris|192.168.8.20|pc|/srv/nas/docs|docs|"
	tests := []struct{ in, from, to string }{
		{p + "renameat|ok|/srv/nas/docs/a/rapport.docx|/srv/nas/docs/a/rapport.docx.lockbit", "docs/a/rapport.docx", "docs/a/rapport.docx.lockbit"},
		{p + "unlinkat|ok|/srv/nas/docs/a/rapport.docx", "docs/a/rapport.docx", ""},
		{p + "renameat|ok|/srv/nas/docs/c.txt|/srv/nas/docs/.recycle/loris/c.txt", "docs/c.txt", ""},
		{p + "mkdirat|ok|/srv/nas/docs/x", "", ""},
		{p + "connect|fail (Permission denied)|docs", "", ""},
		{"x|y", "", ""},
	}
	for _, tt := range tests {
		ev, ok := Message("omv", "smbd_audit", tt.in)
		if ok != (tt.from != "") {
			t.Errorf("%s : ok = %v", tt.in, ok)
		} else if ok && (ev.Kind != event.FileOp || ev.Path != tt.from || ev.NewPath != tt.to || ev.User != "loris" || ev.IP.String() != "192.168.8.20") {
			t.Errorf("%s : %+v", tt.in, ev)
		}
	}
}

func TestSyslog(t *testing.T) {
	tests := []struct{ in, host, tag, msg string }{
		{"<38>Dec 26 13:03:16 pve sshd[12]: Failed x", "pve", "sshd", "Failed x"},
		{"<38>Dec  6 13:03:16 dropbear[12]: Bad password", "", "dropbear", "Bad password"}, // OpenWrt sans nom d'hôte
		{"<30>Dec 26 13:03:16 GL-MT3000 dnsmasq-dhcp[1]: DHCPACK(br-lan) x", "GL-MT3000", "dnsmasq-dhcp", "DHCPACK(br-lan) x"},
		{"<38>1 2026-12-26T13:03:16.1+01:00 omv smbd 12 - - Auth: y", "omv", "smbd", "Auth: y"},
		{`<38>1 2026-12-26T13:03:16Z omv smbd 12 ID [a b="x]\"y"][c d="e"] Auth: y`, "omv", "smbd", "Auth: y"},
		{"2026-12-26T13:03:16.123456+01:00 vm sshd-session[9]: Invalid user", "vm", "sshd-session", "Invalid user"},
		{"<38>Dec 26 13:03:16 vm postfix/smtpd[9]: hello", "vm", "smtpd", "hello"},
	}
	for _, tt := range tests {
		host, tag, msg, ok := Syslog(tt.in)
		if !ok || host != tt.host || tag != tt.tag || msg != tt.msg {
			t.Errorf("%q -> %q %q %q %v", tt.in, host, tag, msg, ok)
		}
	}
	for _, bad := range []string{"", "<", "<38>", "<38>1 ", "<38>1 a b c d [", "x", "Dec 26 13:03:16 "} {
		if _, _, _, ok := Syslog(bad); ok {
			t.Errorf("%q accepté", bad)
		}
	}
}

func TestCaddy(t *testing.T) {
	ev, ok := Caddy("vm", []byte(`{"level":"info","ts":1,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"172.68.0.1","client_ip":"203.0.113.9","method":"GET","host":"a.tld","uri":"/x?y=1","headers":{"User-Agent":["curl/8"]}},"status":404}`))
	if !ok || ev.IP.String() != "203.0.113.9" || ev.Status != 404 || ev.URI != "/x?y=1" || ev.UserAgent != "curl/8" {
		t.Errorf("%+v %v", ev, ok)
	}
	if _, ok := Caddy("vm", []byte(`{"level":"info","msg":"serving initial configuration"}`)); ok {
		t.Error("ligne sans requête acceptée")
	}
}

func FuzzParse(f *testing.F) {
	f.Add("<38>1 2026-12-26T13:03:16Z omv smbd 12 ID [a b=\"x\"] Auth: y")
	f.Add("<189>Dec 26 13:03:16 omv smbd_audit: a|1.2.3.4|m|/p|s|renameat|ok|/p/a.b|/p/c.d")
	f.Add("Dec 26 13:03:16 vm sshd[1]: Failed password for a from 1.2.3.4 port 1 ssh2")
	f.Fuzz(func(t *testing.T, s string) {
		if h, tag, msg, ok := Syslog(s); ok {
			Message(h, tag, msg)
		}
		Caddy("h", []byte(s))
	})
}
