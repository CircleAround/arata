package checks

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// signup_burst の送り元の束と登録の方法の偏り (ADR 0106 の 4 節)。値はすべて架空。窓は appWindow (評価する日は 10-20 と 10-21)。

func putPrefix(m metricSeed, date, source, prefix string, max, ips float64, at time.Time, byIP, via map[string]float64) {
	m.put(date, source, cwlogs.MetricSignupPrefixWindowMax, prefix, max)
	m.put(date, source, cwlogs.MetricSignupPrefixWindowIPs, prefix, ips)
	m.put(date, source, cwlogs.MetricSignupPrefixWindowAt, prefix, float64(at.Unix()))
	var n float64
	for ip, v := range byIP {
		m.put(date, source, cwlogs.MetricSignupPrefixIPs, prefix+"|"+ip, v)
		n += v
	}
	m.put(date, source, cwlogs.MetricSignupPrefixCount, prefix, n)
	for k, v := range via {
		m.put(date, source, cwlogs.MetricSignupPrefixVia, prefix+"|"+k, v)
	}
}

func prefixAllowlist(t *testing.T) *allowlist.List {
	t.Helper()
	al, err := allowlist.Parse([]byte("source_ips:\n  - cidr: 203.0.113.0/24\n    note: 本社\n  - cidr: 2001:db8:2::9/128\n    note: 試験の機械\n" +
		"shared_sources:\n  - cidr: 192.0.2.0/24\n    note: 試験の会場\n    approved_by: alice\n    approved_at: 2026-10-01\n"))
	if err != nil {
		t.Fatal(err)
	}
	return al
}

func TestSignupBurstPrefix(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	at := func(h, min int) time.Time { return time.Date(2026, 10, 21, h, min, 0, 0, time.UTC) }
	day := "2026-10-21"
	// 方法の偏り: app の 02 時は平常 0 (読んだ日 14 日)、下限 10 を超える
	for d := 7; d <= 20; d++ {
		m.put(fmt.Sprintf("2026-10-%02d", d), "app", cwlogs.MetricSignupHours, "", 24)
		m.put(fmt.Sprintf("2026-10-%02d", d), "app", cwlogs.MetricSignupViaHour, "form|02", 4)
	}
	m.put(day, "app", cwlogs.MetricSignupHours, "", 9)
	m.put(day, "app", cwlogs.MetricSignupViaHour, "app|02", 12)
	m.put(day, "app", cwlogs.MetricSignupViaHour, "form|02", 12) // 平常 4 × 3 = 12 と同じ (超えない)
	// 方法が重なる束: high。同じ束の送り元の finding を指す
	putPrefix(m, day, "app", "198.51.100.0/24", 6, 3, at(2, 10), map[string]float64{"198.51.100.7": 3, "198.51.100.8": 2, "198.51.100.9": 2}, map[string]float64{"form": 5, "app": 2})
	putSignup(m, day, "app", "198.51.100.7", 3, 3, at(2, 10))
	// 罠が重なる束: high
	putPrefix(m, day, "app", "2001:db8:1::/48", 6, 2, at(3, 0), map[string]float64{"2001:db8:1::5": 3, "2001:db8:1::6": 3}, nil)
	m.put(day, "web", cwlogs.MetricTrapIPHits, "2001:db8:1::5|record|fake_admin|path", 1)
	// 束だけ: medium
	putPrefix(m, day, "nginx", "2001:db8:4::/48", 6, 2, at(4, 0), map[string]float64{"2001:db8:4::1": 3, "2001:db8:4::2": 3}, nil)
	// 下限未満・送り元 1 つの窓・人の多い送信元 (下限 15)・source_ips (束ごと、送り元を引くと下限未満) は出さない
	putPrefix(m, day, "nginx", "2001:db8:5::/48", 5, 2, at(4, 0), map[string]float64{"2001:db8:5::1": 3, "2001:db8:5::2": 2}, nil)
	putPrefix(m, day, "nginx", "2001:db8:3::/48", 9, 1, at(4, 0), map[string]float64{"2001:db8:3::1": 9, "2001:db8:3::2": 1}, nil)
	putPrefix(m, day, "nginx", "192.0.2.0/24", 14, 4, at(4, 0), map[string]float64{"192.0.2.1": 7, "192.0.2.2": 7}, nil)
	putPrefix(m, day, "nginx", "203.0.113.0/24", 30, 4, at(4, 0), map[string]float64{"203.0.113.1": 15, "203.0.113.2": 15}, nil)
	putPrefix(m, day, "nginx", "2001:db8:2::/48", 6, 2, at(4, 0), map[string]float64{"2001:db8:2::1": 3, "2001:db8:2::9": 3}, nil)
	putPrefix(m, day, "other", "2001:db8:6::/48", 9, 2, at(4, 0), map[string]float64{"2001:db8:6::1": 5, "2001:db8:6::2": 4}, nil) // 数えないソース

	cfg := signupConfig("nginx")
	cfg.Sources = []string{"app"}
	obs := evaluate(t, SignupBurst{Config: cfg, Trap: config.TrapHit{Sources: []string{"web"}}}, st, prefixAllowlist(t))
	want := "198.51.100.7|2026-10-21,prefix|198.51.100.0/24|2026-10-21,prefix|2001:db8:1::/48|2026-10-21,prefix|2001:db8:4::/48|2026-10-21,via=app|2026-10-21"
	if keysOf(obs) != want {
		t.Fatalf("obs: %v", keysOf(obs))
	}
	v := obs["via=app|2026-10-21"]
	if v.Severity != Medium || fmt.Sprint(v.Data["hours"]) != "[02]" || v.Data["via"] != "app" {
		t.Fatalf("%+v", v.Data)
	}
	p := obs["prefix|198.51.100.0/24|2026-10-21"]
	if p.Severity != High || fmt.Sprint(p.Data["with"]) != "[via]" || p.Data["max_count"] != 6.0 || p.Data["min_count"] != 6.0 || p.Data["window_ips"] != 3.0 ||
		p.Data["window_start"] != "2026-10-21T02:10:00Z" || fmt.Sprint(p.Data["related_ips"]) != "[198.51.100.7]" || fmt.Sprint(p.Data["related"]) != "[signup_burst]" ||
		fmt.Sprint(p.Data["ips"]) != "map[198.51.100.7:3 198.51.100.8:2 198.51.100.9:2]" || fmt.Sprint(p.Data["via"]) != "map[app:2 form:5]" {
		t.Fatalf("%+v", p.Data)
	}
	tr := obs["prefix|2001:db8:1::/48|2026-10-21"]
	if tr.Severity != High || fmt.Sprint(tr.Data["with"]) != "[trap]" || fmt.Sprint(tr.Data["related"]) != "[trap_hit]" || !strings.Contains(tr.Summary, "罠") {
		t.Fatalf("%+v", tr.Data)
	}
	if o := obs["prefix|2001:db8:4::/48|2026-10-21"]; o.Severity != Medium || o.Data["with"] != nil {
		t.Fatalf("束だけは medium: %+v", o.Data)
	}
	// 証拠: 重なった印 (with) と窓の段 (ADR 0106 の 6 節)。方法の偏りは時
	if e := EvidenceOf(p); fmt.Sprint(e.Sets["with"]) != "[via]" || e.Levels["window_steps"] != 1 {
		t.Fatalf("%s", e.String())
	}
	if e := EvidenceOf(v); fmt.Sprint(e.Sets["hours"]) != "[02]" {
		t.Fatalf("%s", e.String())
	}
}

// 読んだ日が via_min_baseline_days に満たない間は、方法の偏りを判定しない。
func TestSignupBurstViaWarmup(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	for d := 18; d <= 21; d++ {
		m.put(fmt.Sprintf("2026-10-%02d", d), "app", cwlogs.MetricSignupHours, "", 24)
	}
	m.put("2026-10-21", "app", cwlogs.MetricSignupViaHour, "app|02", 100)
	cfg := signupConfig()
	cfg.Sources = []string{"app"}
	if obs := evaluate(t, SignupBurst{Config: cfg}, st, prefixAllowlist(t)); len(obs) != 0 {
		t.Fatalf("%v", keysOf(obs))
	}
}

// 束と方法の日の値の key はログ由来 (ADR 0041)。任意の key と値で判定する。
// 守る規則:
//   - Key は `prefix|<正規の束>|<日>` か `via=<方法>|<日>` か `<送り元>|<日>` で、日は窓の日
//   - 束の finding は窓の送り元が 2 つ以上で、窓の最大が下限以上。data の送り元はどれも束の中
//   - 方法の finding の時は 00〜23 の 2 桁だけ
func FuzzSignupBurstPrefix(f *testing.F) {
	f.Add("198.51.100.0/24", "198.51.100.0/24|198.51.100.7", "198.51.100.0/24|form", "form|02", 6.0, 3.0)
	f.Add("198.51.100.7/24", "198.51.100.0/24|203.0.113.1", "x|y|z", "form|2", 1e308, math.NaN())
	f.Add("2001:db8::/48", "2001:db8::/48|2001:db8::1", "2001:db8::/48|", "|02", math.Inf(1), 2.0)
	f.Fuzz(func(t *testing.T, prefix, ipKey, viaKey, viaHour string, v, w float64) {
		m := func(key string, val float64) record.Metric {
			return record.Metric{Date: "2026-10-21", Source: "app", Key: key, Value: val}
		}
		days := []record.Metric{}
		for d := 7; d <= 20; d++ {
			days = append(days, record.Metric{Date: fmt.Sprintf("2026-10-%02d", d), Source: "app", Value: 24})
		}
		q := suspensionQuery{metrics: map[string][]record.Metric{
			cwlogs.MetricSignupPrefixWindowMax: {m(prefix, v)},
			cwlogs.MetricSignupPrefixWindowIPs: {m(prefix, w)},
			cwlogs.MetricSignupPrefixIPs:       {m(ipKey, v)},
			cwlogs.MetricSignupPrefixVia:       {m(viaKey, w)},
			cwlogs.MetricSignupViaHour:         {m(viaHour, v)},
			cwlogs.MetricSignupHours:           days,
		}}
		cfg := signupConfig()
		cfg.Sources = []string{"app"}
		obs, err := SignupBurst{Config: cfg}.Evaluate(context.Background(), q, appWindow, prefixAllowlist(t))
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			rest, date, ok := cutLast(o.Key, "|")
			if !ok || date != "2026-10-21" && date != "2026-10-20" {
				t.Fatalf("Key %q", o.Key)
			}
			switch {
			case strings.HasPrefix(rest, "prefix|"):
				p, err := netip.ParsePrefix(strings.TrimPrefix(rest, "prefix|"))
				if err != nil || p.String() != strings.TrimPrefix(rest, "prefix|") {
					t.Fatalf("Key %q", o.Key)
				}
				if o.Data["window_ips"].(float64) < 2 || o.Data["max_count"].(float64) < o.Data["min_count"].(float64) {
					t.Fatalf("%+v", o.Data)
				}
				for ip := range o.Data["ips"].(map[string]float64) {
					if a, err := netip.ParseAddr(ip); err != nil || !p.Contains(a) {
						t.Fatalf("束の外 %q", ip)
					}
				}
			case strings.HasPrefix(rest, signupViaKeyPrefix):
				for _, h := range evStrings(o.Data["hours"]) {
					if !validHour(h) {
						t.Fatalf("時 %q", h)
					}
				}
			default:
				t.Fatalf("Key %q", o.Key)
			}
		}
	})
}

func cutLast(s, sep string) (before, after string, ok bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}
