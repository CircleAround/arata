package checks

import (
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ipranges"
)

// cloudTable はクラウドの事業者の範囲の架空の一覧 (ADR 0095)。
//   - 192.0.2.0/25: aws ap-northeast-1
//   - 198.51.100.0/24: azure (リージョンなし)
func cloudTable(t *testing.T) *ipranges.Table {
	t.Helper()
	sha := strings.Repeat("a", 64)
	tb, err := ipranges.Parse(strings.NewReader(ipranges.Header + "\n" +
		"#source\taws\tsyncToken=1\t2026-10-01\tip-ranges.json\t" + sha + "\n" +
		"#source\tazure\tchangeNumber=1\t2026-10-01\tServiceTags_Public_20261001.json\t" + sha + "\n" +
		"aws\tap-northeast-1\t192.0.2.0/25\n" +
		"azure\t\t198.51.100.0/24\n"))
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

// rate_limited_ip: クラウドの範囲に当たる IP だけ data に cloud {provider, region} を足し、見出しに添える。重大度・理由・Fingerprint は変えない。
func TestRateLimitedIPCloud(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	m.put("2026-10-21", "alb", cwlogs.MetricRateLimited, "192.0.2.7", 30)
	m.put("2026-10-21", "alb", cwlogs.MetricRateLimited, "198.51.100.9", 30)
	m.put("2026-10-21", "alb", cwlogs.MetricRateLimited, "192.0.2.200", 30)
	base := RateLimitedIP{Config: config.DefaultChecks().RateLimitedIP}
	without := evaluate(t, base, st, appAllowlist(t))
	with := base
	with.Ranges = cloudTable(t)
	obs := evaluate(t, with, st, appAllowlist(t))
	if keysOf(obs) != "192.0.2.200,192.0.2.7,198.51.100.9" {
		t.Fatalf("obs: %v", obs)
	}
	if got := obs["192.0.2.7"].Data["cloud"]; !equalCloud(got, "aws", "ap-northeast-1") {
		t.Fatalf("cloud: %#v", got)
	}
	if !strings.Contains(obs["192.0.2.7"].Summary, "(クラウド: aws ap-northeast-1)") {
		t.Fatalf("summary: %s", obs["192.0.2.7"].Summary)
	}
	if got := obs["198.51.100.9"].Data["cloud"]; !equalCloud(got, "azure", "") || !strings.Contains(obs["198.51.100.9"].Summary, "(クラウド: azure)") {
		t.Fatalf("azure: %#v %s", got, obs["198.51.100.9"].Summary)
	}
	// 当たらない IP には cloud を書かない
	if _, ok := obs["192.0.2.200"].Data["cloud"]; ok || strings.Contains(obs["192.0.2.200"].Summary, "クラウド") {
		t.Fatalf("not cloud: %+v", obs["192.0.2.200"])
	}
	for ip, o := range obs {
		w := without[ip]
		if o.Severity != w.Severity || o.Fingerprint != w.Fingerprint || o.Data["reasons"] != nil != (w.Data["reasons"] != nil) {
			t.Fatalf("%s: cloud must not change severity, reasons or fingerprint: %+v / %+v", ip, o, w)
		}
	}
	// 一覧が無ければ今までどおり
	for _, o := range without {
		if _, ok := o.Data["cloud"]; ok {
			t.Fatalf("without ranges: %+v", o)
		}
	}
}

func TestLoginBruteforceCloud(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	m.history("nginx", cwlogs.MetricSignInFailures, "203.0.113.50", 1)
	m.put("2026-10-21", "nginx", cwlogs.MetricSignInFailures, "192.0.2.8", 80)
	m.put("2026-10-21", "nginx", cwlogs.MetricSignInFailures, "192.0.2.200", 80)
	c := LoginBruteforce{Config: config.DefaultChecks().LoginBruteforce, Ranges: cloudTable(t)}
	obs := evaluate(t, c, st, appAllowlist(t))
	if keysOf(obs) != "192.0.2.200,192.0.2.8" {
		t.Fatalf("obs: %v", obs)
	}
	if got := obs["192.0.2.8"].Data["cloud"]; !equalCloud(got, "aws", "ap-northeast-1") || !strings.Contains(obs["192.0.2.8"].Summary, "(クラウド: aws ap-northeast-1)") {
		t.Fatalf("cloud: %#v %s", got, obs["192.0.2.8"].Summary)
	}
	if obs["192.0.2.8"].Severity != Medium {
		t.Fatalf("severity: %v", obs["192.0.2.8"].Severity)
	}
	if _, ok := obs["192.0.2.200"].Data["cloud"]; ok {
		t.Fatalf("not cloud: %+v", obs["192.0.2.200"])
	}
}

func TestRegistrySetCloudRanges(t *testing.T) {
	r := NewRegistry()
	tb := cloudTable(t)
	r.SetCloudRanges(tb)
	if c, _ := r.Get("rate_limited_ip"); c.(RateLimitedIP).Ranges != tb {
		t.Fatal("rate_limited_ip")
	}
	if c, _ := r.Get("login_bruteforce"); c.(LoginBruteforce).Ranges != tb {
		t.Fatal("login_bruteforce")
	}
}

func equalCloud(v any, provider, region string) bool {
	m, ok := v.(map[string]any)
	return ok && m["provider"] == provider && m["region"] == region && len(m) == 2
}
