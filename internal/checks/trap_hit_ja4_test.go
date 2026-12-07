package checks

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/record"
)

// trap_hit の JA4 の related (ADR 0106 の 1 節)。罠の入口の要求の JA4 を、アプリの当たりの時刻の前後で送り元に引き当てる。値はすべて架空。

func putTrapJA4(m metricSeed, source, ip string, at time.Time, fp string, n float64) {
	m.put(at.Format(record.DateLayout), source, cwlogs.MetricWAFSignupTrapJA4, ip+"|"+strconv.FormatInt(at.Truncate(time.Minute).Unix(), 10)+"|"+fp, n)
}

func trapJA4Check() TrapHit {
	return TrapHit{Config: config.TrapHit{Sources: []string{"web"}, WAFPaths: []string{"/fake-admin"}},
		WAF: config.SignupWAF{Sources: []string{"waf"}, CreationPaths: []string{"/users"}}}
}

func TestTrapHitJA4Related(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	// 別の束の 3 つの送り元が罠に当たった。.7 と 192.0.2.9 は同じ JA4、203.0.113... は source_ips なので数えない
	putTrap(m, "2026-10-21", "web", "198.51.100.7", map[string]float64{"lock|fake_admin|path": 1}, nil, trapAt(21, 1, 0), trapAt(21, 1, 5))
	putTrap(m, "2026-10-21", "web", "192.0.2.9", map[string]float64{"record|fake_admin|path": 1}, nil, trapAt(21, 3, 0), trapAt(21, 3, 0))
	putTrap(m, "2026-10-21", "web", "2001:db8:9::1", map[string]float64{"record|fake_admin|path": 1}, nil, trapAt(21, 4, 0), trapAt(21, 4, 0))
	putTrapJA4(m, "waf", "198.51.100.7", trapAt(21, 1, 1), ja4Rare, 2)
	putTrapJA4(m, "waf", "192.0.2.9", trapAt(21, 2, 59), ja4Rare, 1) // 当たりの 1 分前 (前後 1 分の中)
	putTrapJA4(m, "waf", "2001:db8:9::1", trapAt(21, 4, 0), ja4Common, 1)
	// 時刻の外の JA4・数えない WAF のソースの JA4 は引き当てない
	putTrapJA4(m, "waf", "2001:db8:9::1", trapAt(21, 9, 0), ja4Rare, 1)
	putTrapJA4(m, "waf", "2001:db8:9::1", trapAt(21, 3, 58), ja4Rare, 1) // 当たりの 2 分前
	putTrapJA4(m, "other", "2001:db8:9::1", trapAt(21, 4, 0), ja4Rare, 1)
	obs := evaluate(t, trapJA4Check(), st, appAllowlist(t))
	a, b, c := obs["ip|198.51.100.7|2026-10-21"], obs["ip|192.0.2.9|2026-10-21"], obs["ip|2001:db8:9::1|2026-10-21"]
	if fmt.Sprint(a.Data["ja4"]) != "["+ja4Rare+"]" || fmt.Sprint(a.Data["same_ja4_ips"]) != "[192.0.2.9]" || fmt.Sprint(a.Data["related"]) != "[trap_hit]" ||
		fmt.Sprint(b.Data["same_ja4_ips"]) != "[198.51.100.7]" {
		t.Fatalf("%+v\n%+v", a.Data, b.Data)
	}
	if fmt.Sprint(c.Data["ja4"]) != "["+ja4Common+"]" || c.Data["same_ja4_ips"] != nil || c.Data["related"] != nil {
		t.Fatalf("%+v", c.Data)
	}
	// 重大度と Key は JA4 で変わらない
	if a.Severity != High || b.Severity != Medium {
		t.Fatalf("%s %s", a.Severity, b.Severity)
	}
}

func TestTrapHitOptionalNeeds(t *testing.T) {
	if k := (TrapHit{Config: config.TrapHit{Sources: []string{"web"}}}).OptionalNeeds(); len(k) != 0 {
		t.Fatalf("%v", k)
	}
	noPaths := trapJA4Check()
	noPaths.Config.WAFPaths = nil // 罠の入口のパスが無ければ JA4 を読まない
	if k := noPaths.OptionalNeeds(); len(k) != 0 {
		t.Fatalf("%v", k)
	}
	if k := trapJA4Check().OptionalNeeds(); len(k) != 1 || k[0] != record.KindWAFSignup {
		t.Fatalf("%v", k)
	}
}

// 罠の当たりと罠の入口の JA4 の日の値の key と値はログ由来 (ADR 0041)。任意の key と値で判定する。
// 守る規則:
//   - Key は `ip|<送り元>|<日>`。ja4 は JA4 の形だけ。same_ja4_ips は自分を含まず、どれも報告した別の finding の送り元
//   - JA4 は重大度を変えない (JA4 の値を消しても重大度は同じ)
func FuzzTrapHitJA4(f *testing.F) {
	f.Add("198.51.100.7", "192.0.2.9", "198.51.100.7|1792544460|"+ja4Rare, "192.0.2.9|1792544460|"+ja4Rare, 1.0)
	f.Add("x", "", "|||", "a|b|c", math.NaN())
	f.Add("2001:db8::1", "2001:db8::1", "2001:db8::1|0|"+ja4Rare, "2001:db8::1|x|"+ja4Common, math.Inf(1))
	f.Fuzz(func(t *testing.T, ip1, ip2, k1, k2 string, v float64) {
		day := "2026-10-21"
		first, last := float64(trapAt(21, 1, 0).Unix()), float64(trapAt(21, 2, 0).Unix())
		hits := func(ip string) []record.Metric {
			return []record.Metric{{Date: day, Source: "web", Key: ip + "|record|fake_admin|path", Value: 1}}
		}
		metrics := map[string][]record.Metric{
			cwlogs.MetricTrapIPHits:  append(hits(ip1), hits(ip2)...),
			cwlogs.MetricTrapIPFirst: {{Date: day, Source: "web", Key: ip1, Value: first}, {Date: day, Source: "web", Key: ip2, Value: first}},
			cwlogs.MetricTrapIPLast:  {{Date: day, Source: "web", Key: ip1, Value: last}, {Date: day, Source: "web", Key: ip2, Value: last}},
		}
		plain, err := trapJA4Check().Evaluate(context.Background(), suspensionQuery{metrics: metrics}, appWindow, appAllowlist(t))
		if err != nil {
			t.Fatal(err)
		}
		metrics[cwlogs.MetricWAFSignupTrapJA4] = []record.Metric{{Date: day, Source: "waf", Key: k1, Value: v}, {Date: day, Source: "waf", Key: k2, Value: v}}
		obs, err := trapJA4Check().Evaluate(context.Background(), suspensionQuery{metrics: metrics}, appWindow, appAllowlist(t))
		if err != nil {
			t.Fatal(err)
		}
		if len(obs) != len(plain) {
			t.Fatalf("%d vs %d", len(obs), len(plain))
		}
		keys := map[string]bool{}
		for _, o := range obs {
			keys[o.Key] = true
		}
		for i, o := range obs {
			if o.Key != plain[i].Key || o.Severity != plain[i].Severity {
				t.Fatalf("JA4 changed %s %s → %s %s", plain[i].Key, plain[i].Severity, o.Key, o.Severity)
			}
			for _, fp := range evStrings(o.Data["ja4"]) {
				if !ja4.Valid(fp) {
					t.Fatalf("ja4 %q", fp)
				}
			}
			own := o.Data["ip"].(string)
			for _, s := range evStrings(o.Data["same_ja4_ips"]) {
				if s == own || !keys["ip|"+s+"|"+day] {
					t.Fatalf("same_ja4_ips %q of %s", s, own)
				}
			}
		}
	})
}
