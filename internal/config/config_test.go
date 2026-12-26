package config

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/loorisr/idslite/internal/event"
)

func TestExampleIsValid(t *testing.T) {
	for _, f := range []string{"config.yaml", "config-host.yaml"} {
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
		"blockin: {}":                                                            "blockin",
		"rules: {ssh-brutforce: {}}":                                             "règle inconnue",
		"rules: {ssh-bruteforce: {threshold: 0}}":                                "threshold",
		"sources: {syslog: {listen: ':5514'}}":                                   "allow_from",
		"sources: {files: [{path: /x, format: nginx}]}":                          "format",
		"trusted: [1.2.3]":                                                       "adresse ou réseau",
		"notify: {quiet_hours: '23h'}":                                           "quiet_hours",
		"notify: {daily_summary: '25:00'}":                                       "daily_summary",
		"notify: {pushover: {user: a}}":                                          "pushover",
		"heartbeat: {url: kuma.lan}":                                             "heartbeat",
		"notify: {telegram: {token: a}}":                                         "telegram",
		"notify: {min_severity: haute}":                                          "sévérité",
		"web: {enabled: true}":                                                   "web.password",
		"web: {enabled: true, password: court}":                                  "12 caractères",
		"web: {enabled: true, password: assez-long-pour-aller, listen: ':9912'}": "web.listen",
		"web: {enabled: true, password: assez-long-pour-aller, listen: '192.168.8.5:9912'}": "web.listen",
		"web: {enabled: true, password: assez-long-pour-aller, listen: '127.0.0.1:9911'}":   "différents",
		"watch: {firewall: [{chain: INPUT, expect: '('}]}":                                  "firewall",
	} {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s : %v", in, err)
		}
	}
}
