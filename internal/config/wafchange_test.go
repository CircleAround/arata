package config

import (
	"slices"
	"strings"
	"testing"
)

func TestDefenseEvasionWAF(t *testing.T) {
	// 既定は無い: 書かない監査は、見る操作も残す操作も増えない
	if w := DefaultChecks().DefenseEvasion.WAF; w.Enabled() || len(w.EventNames()) != 0 || w.validate() != nil {
		t.Fatalf("default: %+v", w)
	}
	if got := (DefenseEvasionWAF{Weakened: "high"}).EventNames(); !slices.Contains(got, "CreateWebACL") || slices.Contains(got, "AssociateWebACL") || slices.Contains(got, "DeleteWebACL") || slices.Contains(got, "UpdateIPSet") {
		t.Fatalf("weakened: %v", got)
	}
	for _, v := range WAFChangeSeverities {
		if err := (DefenseEvasionWAF{Detached: v, Weakened: v, Changed: v, IPSets: v}).validate(); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
	for name, w := range map[string]DefenseEvasionWAF{"detached": {Detached: "critical"}, "weakened": {Weakened: "HIGH"}, "changed": {Changed: "info"}, "ip_sets": {IPSets: "x"}} {
		if err := w.validate(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	c := DefaultChecks()
	c.DefenseEvasion.WAF.Detached = "critical"
	if err := c.validate(); err == nil || !strings.Contains(err.Error(), "defense_evasion: waf: detached") {
		t.Errorf("validate: %v", err)
	}
}

func TestWAFGlobalUnread(t *testing.T) {
	on := Checks{DefenseEvasion: DefenseEvasion{WAF: DefenseEvasionWAF{Detached: "high"}}}
	lookup := func(regions ...string) []Source { return []Source{{Kind: KindCloudTrailLookup, Regions: regions}} }
	for name, tt := range map[string]struct {
		c    Config
		want bool
	}{
		"書かない":          {Config{Sources: lookup("ap-northeast-1")}, false},
		"us-east-1 が無い": {Config{Checks: on, Sources: lookup("ap-northeast-1")}, true},
		"us-east-1 がある": {Config{Checks: on, Sources: lookup("ap-northeast-1", "us-east-1")}, false},
	} {
		if got := tt.c.WAFGlobalUnread(); got != tt.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
