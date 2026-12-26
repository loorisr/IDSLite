package config

import (
	"strings"
	"testing"
	"time"

	"github.com/loorisr/idslite/internal/event"
)

func TestExampleIsValid(t *testing.T) {
	if _, err := Load("../../deploy/config.yaml"); err != nil {
		t.Fatal(err)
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

func TestInvalid(t *testing.T) {
	for in, want := range map[string]string{
		"blockin: {}":                                      "blockin",
		"rules: {ssh-brutforce: {}}":                       "règle inconnue",
		"rules: {ssh-bruteforce: {threshold: 0}}":          "threshold",
		"sources: {syslog: {listen: ':5514'}}":             "allow_from",
		"sources: {files: [{path: /x, format: nginx}]}":    "format",
		"trusted: [1.2.3]":                                 "adresse ou réseau",
		"notify: {quiet_hours: '23h'}":                     "quiet_hours",
		"notify: {daily_summary: '25:00'}":                 "daily_summary",
		"notify: {telegram: {token: a}}":                   "telegram",
		"notify: {min_severity: haute}":                    "sévérité",
		"watch: {firewall: [{chain: INPUT, expect: '('}]}": "firewall",
	} {
		if _, err := Parse([]byte(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s : %v", in, err)
		}
	}
}
