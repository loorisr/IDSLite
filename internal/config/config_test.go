package config

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/loorisr/idslite/internal/event"
)

func TestExampleIsValid(t *testing.T) {
	for _, f := range []string{"config.yaml", "config-agent.yaml"} {
		if _, err := Load("../../deploy/" + f); err != nil {
			t.Error(err)
		}
	}
}

func TestRuleOverride(t *testing.T) {
	c, err := Parse([]byte("rules:\n  ssh-bruteforce: {threshold: 3, ban: 1h, severity: critical}\n  http-probing: {enabled: false}\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range c.DetectRules() {
		switch r.Name {
		case "ssh-bruteforce":
			if r.Threshold != 3 || r.Ban != time.Hour || r.Window != 5*time.Minute || r.Severity != event.Critical || !r.Enabled {
				t.Errorf("%+v", r)
			}
		case "http-probing":
			if r.Enabled {
				t.Error("http-probing devrait être désactivée")
			}
		}
	}
}

func TestCanaries(t *testing.T) {
	c, err := Parse([]byte("watch: {canaries: ['!nas.docx', '/srv/docker/!local.docx']}"))
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(c.LocalCanaries(), c.canaryNames()); got != "[/srv/docker/!local.docx] [!nas.docx !local.docx]" {
		t.Error(got)
	}
}

func TestInvalid(t *testing.T) {
	for in, want := range map[string]string{
		"blockin: {}":                                                                  "blockin",
		"rules: {ssh-brutforce: {}}":                                                   "règle inconnue",
		"rules: {ssh-bruteforce: {threshold: 0}}":                                      "threshold",
		"sources: {syslog: {listen: ':5514'}}":                                         "allow_from",
		"sources: {files: [{path: /x, format: nginx}]}":                                "format",
		"sources: {files: [{path: /x}]}":                                               "format",
		"sources: {files: [{path: /x, format: nginx, keywords: [a]}]}":                 "format",
		"sources: {files: [{path: /x, keywords: ['']}]}":                               "text ou regex",
		"sources: {files: [{path: /x, keyword: [a]}]}":                                 "keyword",
		"sources: {journal: true, journal_keywords: [{name: kernel}]}":                 "journal_keywords",
		"sources: {journal: true, journal_keywords: [{keywords: [a]}]}":                "journal_keywords",
		"sources: {journal_keywords: [{name: kernel, keywords: [a]}]}":                 "journal: true",
		"trusted: [1.2.3]":                                                             "adresse ou réseau",
		"notify: {quiet_hours: '23h'}":                                                 "quiet_hours",
		"notify: {daily_summary: '25:00'}":                                             "daily_summary",
		"notify: {pushover: {user: a}}":                                                "pushover",
		"heartbeat: {url: kuma.lan}":                                                   "heartbeat",
		"notify: {telegram: {token: a}}":                                               "telegram",
		"notify: {min_severity: haute}":                                                "sévérité",
		"web: {enabled: true}":                                                         "web.password",
		"web: {enabled: true, password_login: false, password: assez-long-pour-aller}": "aucune connexion",
		"web: {enabled: true, password_login: false, oidc: {issuer: 'https://a', client_id: b, client_secret: c, redirect_url: 'https://d/oidc/callback'}}":         "allowed_users",
		"web: {enabled: true, password_login: false, oidc: {issuer: 'https://a', client_id: b, client_secret: c, redirect_url: 'https://d/x', allowed_users: [e]}}": "redirect_url",
		"web: {enabled: true, oidc: {issuer: 'https://a', client_id: b, client_secret: c, redirect_url: 'https://d/oidc/callback', allowed_users: [e]}}":            "web.password",
		"web: {enabled: true, password: court}":                                             "12 caractères",
		"web: {enabled: true, password: assez-long-pour-aller, listen: ':9912'}":            "web.listen",
		"web: {enabled: true, password: assez-long-pour-aller, listen: '192.168.8.5:9912'}": "web.listen",
		"web: {enabled: true, password: assez-long-pour-aller, listen: '127.0.0.1:9911'}":   "différents",
		"watch: {firewall: [{chain: INPUT, expect: '('}]}":                                  "firewall",
	} {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s : %v", in, err)
		}
	}
}

func TestContainers(t *testing.T) {
	c, err := Parse([]byte(`
sources:
  containers:
    - { name: "*authelia*" }
    - { name: git, app: gitea }
    - { name: git2, app: gitea, ban: true }
    - { name: maison, login_failure: 'refus (?P<ip>\S+)' }
  files: [{path: /x, format: nextcloud}]
`))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range c.Sources.Containers {
		got = append(got, fmt.Sprint(x.Parser.Name, " ", x.Parser.NoBan))
	}
	if s := strings.Join(got, ", "); s != "authelia false, gitea true, gitea false, maison true" {
		t.Error(s)
	}
	for in, want := range map[string]string{
		"{app: gitea}":              "name",
		"{name: '['}":               "name",
		"{name: web}":               "non reconnue",
		"{name: x, app: portainer}": "inconnue",
		"{name: x, login_failure: 'sans adresse'}":          "groupe",
		"{name: x, app: gitea, login_failure: x}":           "choisir",
		"{name: x, keywords: ['']}":                         "text ou regex",
		"{name: x, keywords: [{text: a, regex: b}]}":        "text ou regex",
		"{name: x, keywords: [{regex: '('}]}":               "parsing",
		"{name: x, keywords: [{regex: 'a*'}]}":              "toutes les lignes",
		"{name: x, keywords: [{txt: a}]}":                   "txt",
		"{name: x, keywords: [{text: a, severity: haute}]}": "sévérité",
		"{name: x, keywords: [a], ignore: ['']}":            "ignore",
	} {
		if _, err := Parse([]byte("sources: {containers: [" + in + "]}")); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s : %v", in, err)
		}
	}
}

func TestForward(t *testing.T) {
	key := strings.Repeat("A", 86)
	if _, err := Parse([]byte("forward: {to: '192.168.8.5:9913', key: " + key + "}")); err != nil {
		t.Error(err)
	}
	for in, want := range map[string]string{
		"forward: {to: '192.168.8.5:9913'}":                                        "forward.key",
		"forward: {to: 192.168.8.5, key: " + key + "}":                             "forward.to",
		"forward: {to: 'a:1', key: " + key + "}\nagents: {listen: ':9913'}":        "s'excluent",
		"forward: {to: 'a:1', key: " + key + "}\nnotify: {daily_summary: '08:00'}": "daily_summary",
	} {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s : %v", in, err)
		}
	}
}

func TestKeywords(t *testing.T) {
	c, err := Parse([]byte(`
sources:
  containers:
    - { name: vaultwarden, keywords: [404, "a.b"] }
    - { name: "*", keywords: [{ regex: 'code [1-9]', severity: critical, cooldown: 1h }], ignore: [healthcheck] }
    - { name: bavard, ignore: [panic] }
`))
	if err != nil {
		t.Fatal(err)
	}
	a, b := c.Sources.Containers[0], c.Sources.Containers[1]
	if a.Parser.Name != "vaultwarden" || a.Words[0].Label != "404" || a.Words[0].Severity != event.Warning || a.Words[0].Cooldown != 10*time.Minute ||
		a.Words[1].Expr.MatchString("axb") || !a.Words[1].Expr.MatchString("xA.Bx") {
		t.Errorf("%+v", a)
	}
	if b.Parser.Name != "" || b.Words[0].Severity != event.Critical || b.Words[0].Cooldown != time.Hour || !b.Words[0].Expr.MatchString("Exit CODE 3") {
		t.Errorf("%+v", b)
	}
}

func TestJournalKeywords(t *testing.T) {
	parse := func(names ...string) *Config {
		in := "sources:\n  journal: true\n  journal_keywords:\n"
		for _, n := range names {
			in += "    - { name: '" + n + "', keywords: [I/O error] }\n"
		}
		c, err := Parse([]byte(in))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := parse("kernel", "postfix/smtpd")
	if tags := c.JournalTags(); !slices.Contains(tags, "sshd") || !slices.Contains(tags, "kernel") || !slices.Contains(tags, "postfix/smtpd") {
		t.Error(tags)
	}
	if tags := parse("kernel", "borg*").JournalTags(); tags != nil {
		t.Error("un motif demande tout le journal : ", tags)
	}
	p := parse("*").Sources.JournalKeywords[0]
	if !p.Match("kernel") || !p.Match("postfix/smtpd") || c.Sources.JournalKeywords[0].Match("kernel2") {
		t.Error("Match")
	}
}
