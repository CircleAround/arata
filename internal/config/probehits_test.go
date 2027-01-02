package config

import (
	"slices"
	"strings"
	"testing"
)

func TestProbeHitsValidate(t *testing.T) {
	probe := []string{"/.env", "/.git/"}
	ok := ProbeHits{Statuses: []int{200, 206, 304}, Severity: "high", Paths: []string{"/.env", "/.git/config"}}
	if err := ok.validate(probe); err != nil {
		t.Fatal(err)
	}
	if err := (*ProbeHits)(nil).validate(probe); err != nil || DefaultChecks().ProbePaths.Hits != nil {
		t.Fatal("unset by default")
	}
	for name, tt := range map[string]struct {
		h    ProbeHits
		want string
	}{
		"ステータスが無い":    {ProbeHits{Severity: "high"}, "statuses is required"},
		"302 は当たりでない": {ProbeHits{Statuses: []int{302}, Severity: "high"}, "302"},
		"199":         {ProbeHits{Statuses: []int{199}, Severity: "high"}, "199"},
		"同じステータス":     {ProbeHits{Statuses: []int{200, 200}, Severity: "high"}, "listed twice"},
		"重大度が無い":      {ProbeHits{Statuses: []int{200}}, "severity is required"},
		"知らない重大度":     {ProbeHits{Statuses: []int{200}, Severity: "critical"}, "critical"},
		"数えないパス":      {ProbeHits{Statuses: []int{200}, Severity: "low", Paths: []string{"/admin"}}, "never counted"},
		"同じパス":        {ProbeHits{Statuses: []int{200}, Severity: "low", Paths: []string{"/.env", "/.env"}}, "listed twice"},
	} {
		if err := tt.h.validate(probe); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	c := DefaultChecks()
	c.ProbePaths.Hits = &ProbeHits{}
	if err := c.validate(); err == nil || !strings.Contains(err.Error(), "probe_paths: hits") {
		t.Errorf("validate: %v", err)
	}
}

func TestProbeHitPrefix(t *testing.T) {
	p := ProbePaths{Paths: []string{"/.env", "/.git/"}, ExcludePaths: []string{"/.env.example"}, Hits: &ProbeHits{}}
	if !slices.Equal(p.HitPaths(), p.Paths) {
		t.Fatal("all paths when hits.paths is unset")
	}
	p.Hits.Paths = []string{"/.env", "/.env.prod"}
	for path, want := range map[string]string{"/.env": "/.env", "/.env.production": "/.env.prod", "/.env.example": "", "/.git/config": "", "/x": "", "": ""} {
		if got := p.HitPrefix(path); got != want {
			t.Errorf("%q: %q, want %q", path, got, want)
		}
	}
}
