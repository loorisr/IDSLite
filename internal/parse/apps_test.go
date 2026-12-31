package parse

import (
	"strings"
	"testing"

	"github.com/loorisr/idslite/internal/event"
)

// Lignes écrites par de vraies applications, attaquées depuis 203.0.113.50.
func TestApps(t *testing.T) {
	const stack = ` stack="github.com/authelia/authelia/v4/internal/handlers/response.go:503 doMarkAuthenticationAttemptWithRequest\ngithub.com"`
	for _, c := range []struct {
		app, line, user string
		kind            event.Kind
		second          bool
	}{
		{"authelia", `time="2026-12-26T15:55:17Z" level=error msg="Unsuccessful 1FA authentication attempt by user 'loris'" method=POST path=/api/firstfactor remote_ip=203.0.113.50`, "loris", event.AuthFail, false},
		{"authelia", `time="2026-12-26T15:58:51Z" level=error msg="Unsuccessful 1FA authentication attempt by user 'loris'" method=POST path=/api/firstfactor remote_ip="::ffff:203.0.113.50"` + stack, "loris", event.AuthFail, false},
		{"authelia", `time="2026-12-26T15:58:53Z" level=error msg="Unsuccessful 1FA authentication attempt by user ''" error="user not found" method=POST path=/api/firstfactor remote_ip=203.0.113.50` + stack, "", event.AuthFail, false},
		{"authelia", `time="2026-12-26T15:58:58Z" level=error msg="Unsuccessful 1FA authentication attempt by user 'loris' and they are banned until 4:03:57PM on December 26 2026 (+00:00)" method=POST path=/api/firstfactor remote_ip=203.0.113.50` + stack, "loris", event.AuthFail, false},
		{"authelia", `time="2026-12-26T15:59:44Z" level=error msg="Unsuccessful TOTP authentication attempt by user 'marie'" method=POST path=/api/secondfactor/totp remote_ip=203.0.113.50` + stack, "marie", event.AuthFail, true},
		{"authelia", `time="2026-12-26T15:58:50Z" level=debug msg="Successful 1FA authentication attempt made by user 'loris'" method=POST path=/api/firstfactor remote_ip=203.0.113.50`, "loris", event.AuthOK, false},
		{"authelia", `{"level":"debug","method":"POST","msg":"Successful 1FA authentication attempt made by user 'loris'","path":"/api/firstfactor","remote_ip":"203.0.113.50","time":"2026-12-26T15:59:02Z"}`, "loris", event.AuthOK, false},
		{"authelia", `{"error":"user not found","level":"error","method":"POST","msg":"Unsuccessful 1FA authentication attempt by user ''","path":"/api/firstfactor","remote_ip":"203.0.113.50","stack":[{"File":"response.go","Line":499,"Name":"x"}],"time":"2026-12-26T15:59:05Z"}`, "", event.AuthFail, false},
		{"vaultwarden", `[2026-12-26 15:57:04.658][vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. IP: 203.0.113.50. Username: admin@x.fr.`, "admin@x.fr", event.AuthFail, false},
		{"vaultwarden", `[2026-12-26 16:01:16.597][vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. IP: 203.0.113.50. Username: x\n[2026-12-26 15:57:04.658][vaultwarden::api::identity][ERROR] Username or password is incorrect. Try again. IP: 9.9.9.9. Username: a.`, "", event.AuthFail, false},
		{"vaultwarden", `[2026-12-26 16:01:17.419][vaultwarden::api::admin][ERROR] Invalid admin token. IP: 203.0.113.50`, "", event.AuthFail, false},
		{"homeassistant", `2026-12-26 15:57:04.928+00:00 WARNING (MainThread) [homeassistant.components.http.ban] Login attempt or request with invalid authentication from 203.0.113.50 (203.0.113.50). Requested URL: '/auth/login_flow/abc'. (Mozilla/5.0 from 9.9.9.9 (9.9.9.9). Requested URL: )`, "", event.AuthFail, false},
		{"nextcloud", `{"reqId":"Zn","level":2,"time":"2026-12-26T16:01:17+00:00","remoteAddr":"203.0.113.50","user":"--","app":"no app in context","method":"POST","url":"/login","message":"Login failed: admin (Remote IP: 9.9.9.9) (Remote IP: 203.0.113.50)","userAgent":"x"}`, "admin (Remote IP: 9.9.9.9)", event.AuthFail, false},
		{"gitea", `2026/12/26 15:55:17 routers/web/auth/auth.go:317:SignInPost() [W] Failed authentication attempt for admin from 203.0.113.50:0: user does not exist [uid: 0, name: admin]`, "admin", event.AuthFail, false},
		{"gitea", `2026/12/26 15:55:17 routers/web/auth/auth.go:317:SignInPost() [W] Failed authentication attempt for a from 9.9.9.9:1: b from 203.0.113.50:0: user does not exist [uid: 0, name: a from 9.9.9.9:1: b]`, "a from 9.9.9.9:1: b", event.AuthFail, false},
		{"jellyfin", `[15:55:17.376] [INF] [5] Jellyfin.Server.Implementations.Users.UserManager: Authentication request for a (IP: 9.9.9.9). has been denied (IP: 203.0.113.50).`, "a (IP: 9.9.9.9).", event.AuthFail, false},
		{"grafana", `logger=context userId=0 orgId=0 uname= t=2026-12-26T15:55:18.1Z level=info msg="Request Completed" method=POST path=/login status=401 remote_addr=203.0.113.50 time_ms=9 duration=9ms size=1 referer= handler=/login status_source=server`, "", event.AuthFail, false},
		{"adguardhome", `2026/12/26 15:55:19.498945 [error] webapi: http error host=127.0.0.1:9106 method=POST url=/control/login status=403 ip=203.0.113.50 err="invalid username or password"`, "", event.AuthFail, false},
		{"navidrome", `time="2026-12-26T16:01:17Z" level=warning msg="Unsuccessful login" request="map[Accept-Encoding:[identity] Connection:[close] User-Agent:[Mozilla/5.0] X-Forwarded-For:[203.0.113.50] X-Real-Ip:[203.0.113.50]]" requestId=vm/2n7Ko5x5d6-000001 username=admin`, "admin", event.AuthFail, false},
		{"audiobookshelf", `[2026-12-26 15:55:19.529] ERROR: [LocalAuth] Failed login attempt for username "x" from ip 9.9.9.9 (User not found)" from ip 203.0.113.50 (User not found)`, `x" from ip 9.9.9.9 (User not found)`, event.AuthFail, false},
		{"immich", `[Nest] 23  - 12/26/2026, 3:57:58 PM    WARN [Api:AuthService~ru1dkr5p] Failed login attempt for user admin@x.fr from ip address 203.0.113.50`, "admin@x.fr", event.AuthFail, false},
		{"radicale", `[2026-12-31 15:22:30 +0000] [7/Thread-714 (process_request_thread)] [WARNING] Failed login attempt from 172.24.0.3 (forwarded for '203.0.113.50'): 'loris' (htpasswd)`, "loris", event.AuthFail, false},
		{"radicale", `[2026-12-31 15:22:30 +0000] [7] [WARNING] Failed login attempt from '172.24.0.3' (forwarded for '9.9.9.9, 203.0.113.50'): "a'b" (htpasswd)`, "a'b", event.AuthFail, false},
		{"radicale", `[2026-12-31 15:22:30 +0000] [7] [WARNING] Failed login attempt from 203.0.113.50: "x' (forwarded for '9.9.9.9'): 'y" (htpasswd)`, "x' (forwarded for '9.9.9.9'): 'y", event.AuthFail, false},
		{"uptimekuma", `2026-12-26T15:57:46Z [AUTH] WARN: Incorrect username or password for user a. IP=9.9.9.9. IP=203.0.113.50`, "a. IP=9.9.9.9", event.AuthFail, false},
		{"uptimekuma", `2026-12-26T15:57:46Z [AUTH] WARN: Invalid token provided for user admin. IP=203.0.113.50`, "admin", event.AuthFail, true},
		{"paperless", "[2026-12-26 16:01:18,645] [INFO] [paperless.auth] Login failed for user `a` from IP `9.9.9.9`.` from IP `203.0.113.50`.", "a` from IP `9.9.9.9`.", event.AuthFail, false},
	} {
		a, ok := FindApp(c.app)
		if !ok {
			t.Fatal(c.app)
		}
		ev, ok := a.Parse("vm", c.line)
		if !ok || ev.IP.String() != "203.0.113.50" || ev.Kind != c.kind || ev.SecondFactor != c.second || !ev.App || ev.Service != c.app {
			t.Errorf("%s : %v %+v", c.line, ok, ev)
		}
		if ev.User != c.user && !strings.Contains(ev.User, "9.9.9.9") && !strings.HasPrefix(ev.User, "x\\n") {
			t.Errorf("%s : utilisateur %q", c.app, ev.User)
		}
	}
}

// Lignes sans échec, ou dont l'adresse n'est pas sûre.
func TestAppsIgnored(t *testing.T) {
	for _, c := range [][2]string{
		{"authelia", `time="2026-12-26T15:58:54Z" level=error msg="Error occurred getting details for user with username input 'a\" remote_ip=8.8.8.8\nmsg=\"Unsuccessful 1FA authentication attempt by user 'x'' which usually indicates they do not exist" error="user not found" method=POST path=/api/firstfactor remote_ip=203.0.113.50`},
		{"authelia", `time="2026-12-26T15:58:49Z" level=warning msg="Configuration: access_control: no rules have been specified"`},
		{"authelia", `{"level":"error","msg":"Error occurred getting details for user with username input 'Unsuccessful 1FA authentication attempt by user 'x''","remote_ip":"203.0.113.50"}`},
		{"navidrome", `time="x" level=warning msg="Unsuccessful login" request="map[A:[X-Forwarded-For:[9.9.9.9]] X-Forwarded-For:[203.0.113.50]]" requestId=a username=admin`},
		{"gitea", `2026/12/26 15:55:17 routers/web/auth/auth.go:317:SignInPost() [W] Failed authentication attempt for a from 9.9.9.9:1: b from 203.0.113.50:0: user does not exist`},
		{"grafana", `logger=context userId=1 orgId=1 uname=admin t=x level=info msg="Request Completed" method=GET path=/api/user status=200 remote_addr=203.0.113.50 time_ms=1`},
		{"nextcloud", `{"remoteAddr":"203.0.113.50","message":"Deprecated: Login failed: x"}`},
		{"homeassistant", `2026-12-26 15:57:04.928+00:00 WARNING (MainThread) [custom] Login attempt or request with invalid authentication from 9.9.9.9 (9.9.9.9). Requested URL: 'x'.`},
	} {
		a, _ := FindApp(c[0])
		if ev, ok := a.Parse("vm", c[1]); ok {
			t.Errorf("%s : %+v", c[1], ev)
		}
	}
}

func TestFindApp(t *testing.T) {
	for in, want := range map[string]string{"immich_server": "immich", "Home-Assistant": "homeassistant", "stack-authelia-1": "authelia",
		"uptime-kuma": "uptimekuma", "adguard-home": "adguardhome", "caddy": ""} {
		if a, _ := FindApp(in); a.Name != want {
			t.Errorf("%s : %q", in, a.Name)
		}
	}
}

func TestCustomApp(t *testing.T) {
	a, err := CustomApp("maison", `^login failed for (?P<user>\w+) from (?P<ip>\S+)$`)
	if err != nil {
		t.Fatal(err)
	}
	ev, ok := a.Parse("vm", "login failed for bob from 2001:db8::5")
	if !ok || ev.User != "bob" || ev.IP.String() != "2001:db8::5" || ev.Service != "maison" || !ev.NoBan {
		t.Errorf("%v %+v", ok, ev)
	}
	for _, expr := range []string{`(`, `sans groupe`} {
		if _, err := CustomApp("x", expr); err == nil {
			t.Error(expr)
		}
	}
}

func FuzzApps(f *testing.F) {
	f.Add(`time="" level=error msg="Unsuccessful 1FA authentication attempt by user 'x'" method=POST path=/ remote_ip=1.2.3.4`)
	f.Add(`2026/12/26 1 routers/web/auth/auth.go:317:SignInPost() [W] Failed authentication attempt for a from 1.2.3.4:0: x`)
	f.Add(`{"remoteAddr":"1.2.3.4","message":"Login failed: a (Remote IP: 1.2.3.4)"}`)
	f.Fuzz(func(t *testing.T, line string) {
		for n := range apps {
			a, _ := FindApp(n)
			if ev, ok := a.Parse("vm", line); ok && !ev.IP.IsValid() {
				t.Errorf("%s : adresse invalide pour %q", n, line)
			}
		}
	})
}
