package checks

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/record"
)

// signup_burst の同じ JA4 の作成の POST の束ね (ADR 0106 の 4 節)。値はすべて架空。窓は appWindow (評価する日は 10-20 と 10-21)。

const (
	ja4Rare   = "t13d1516h2_aaaaaaaaaaaa_cccccccccccc" // 平常の作成の POST で珍しい
	ja4Common = "t13d1516h2_aaaaaaaaaaaa_dddddddddddd" // ふつうのブラウザ (平常の割合が大きい)
)

func putJA4(m metricSeed, date, source, fp string, max, ips float64, at time.Time, byIP map[string]float64) {
	m.put(date, source, cwlogs.MetricWAFSignupJA4WindowMax, fp, max)
	m.put(date, source, cwlogs.MetricWAFSignupJA4WindowIPs, fp, ips)
	m.put(date, source, cwlogs.MetricWAFSignupJA4WindowAt, fp, float64(at.Unix()))
	var n float64
	for ip, v := range byIP {
		m.put(date, source, cwlogs.MetricWAFSignupJA4IPs, fp+"|"+ip, v)
		n += v
	}
	m.put(date, source, cwlogs.MetricWAFSignupJA4Count, fp, n)
}

// seedWAFPosts は 10-07〜10-20 の作成の POST の平常 (ふつうのブラウザが 1 日 100 件、珍しい JA4 は 1 日 1 件) を作る。
func seedWAFPosts(m metricSeed, from int) {
	for d := from; d <= 20; d++ {
		date := fmt.Sprintf("2026-10-%02d", d)
		m.put(date, "waf", cwlogs.MetricWAFSignupHours, "", 24)
		m.put(date, "waf", cwlogs.MetricWAFSignupPostsTotal, "", 101)
		m.put(date, "waf", cwlogs.MetricWAFSignupPosts, ja4Common, 100)
		m.put(date, "waf", cwlogs.MetricWAFSignupPosts, ja4Rare, 1)
	}
}

func ja4Signup() SignupBurst {
	c := signupConfig("nginx")
	return SignupBurst{Config: c, WAF: config.SignupWAF{Sources: []string{"waf"}, CreationPaths: []string{"/users"}}}
}

func TestSignupBurstJA4(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	seedWAFPosts(m, 7)
	at := func(h, min int) time.Time { return time.Date(2026, 10, 21, h, min, 0, 0, time.UTC) }
	day := "2026-10-21"
	// 珍しい JA4 で 3 つの送り元から 10 分に 6 件: medium。送り元の 1 つは束の finding の中
	putJA4(m, day, "waf", ja4Rare, 6, 3, at(2, 0), map[string]float64{"198.51.100.7": 2, "198.51.100.8": 2, "192.0.2.9": 2})
	putPrefix(m, day, "nginx", "198.51.100.0/24", 6, 2, at(2, 0), map[string]float64{"198.51.100.7": 3, "198.51.100.8": 3}, nil)
	// ふつうのブラウザの JA4 は束ねない (平常の割合 99%)
	putJA4(m, day, "waf", ja4Common, 50, 20, at(3, 0), map[string]float64{"198.51.100.31": 25, "198.51.100.30": 25})
	// 送り元が足りない・数が足りない・数えないソース・source_ips を引くと足りない
	putJA4(m, day, "waf", "t13d1516h2_aaaaaaaaaaaa_eeeeeeeeeeee", 9, 2, at(4, 0), map[string]float64{"198.51.100.40": 5, "198.51.100.41": 4})
	putJA4(m, day, "waf", "t13d1516h2_aaaaaaaaaaaa_ffffffffffff", 4, 3, at(4, 0), map[string]float64{"198.51.100.50": 2, "198.51.100.51": 1, "198.51.100.52": 1})
	putJA4(m, day, "other", "t13d1516h2_aaaaaaaaaaaa_111111111111", 9, 3, at(4, 0), map[string]float64{"198.51.100.60": 3, "198.51.100.61": 3, "198.51.100.62": 3})
	putJA4(m, day, "waf", "t13d1516h2_aaaaaaaaaaaa_222222222222", 6, 3, at(4, 0), map[string]float64{"203.0.113.70": 2, "198.51.100.71": 2, "198.51.100.72": 2})

	obs := evaluate(t, ja4Signup(), st, prefixAllowlist(t))
	want := "ja4=" + ja4Rare + "|2026-10-21,prefix|198.51.100.0/24|2026-10-21"
	if keysOf(obs) != want {
		t.Fatalf("obs: %v", keysOf(obs))
	}
	o := obs["ja4="+ja4Rare+"|2026-10-21"]
	if o.Severity != Medium || o.Data["ja4"] != ja4Rare || o.Data["max_count"] != 6.0 || o.Data["window_ips"] != 3.0 || o.Data["min_count"] != 5.0 ||
		o.Data["window_start"] != "2026-10-21T02:00:00Z" || fmt.Sprint(o.Data["ips"]) != "map[192.0.2.9:2 198.51.100.7:2 198.51.100.8:2]" {
		t.Fatalf("%+v", o.Data)
	}
	if s, _ := o.Data["baseline_share"].(float64); s < 0.0098 || s > 0.0100 {
		t.Fatalf("share %v", o.Data["baseline_share"])
	}
	// 束は同じ JA4 の束ねと重なったので high。with に ja4
	p := obs["prefix|198.51.100.0/24|2026-10-21"]
	if p.Severity != High || fmt.Sprint(p.Data["with"]) != "[ja4]" || fmt.Sprint(p.Data["related_ja4"]) != "["+ja4Rare+"]" || !strings.Contains(p.Summary, "同じ指紋") {
		t.Fatalf("%+v %s", p.Data, p.Summary)
	}
	if e := EvidenceOf(o); e.Levels["window_steps"] != 1 {
		t.Fatalf("%s", e.String())
	}
}

// 平常の日 (signup_waf を読んだ日) が ja4_min_baseline_days に満たない間は、JA4 で束ねない。
func TestSignupBurstJA4Warmup(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	seedWAFPosts(m, 17)
	putJA4(m, "2026-10-21", "waf", ja4Rare, 9, 3, time.Date(2026, 10, 21, 2, 0, 0, 0, time.UTC),
		map[string]float64{"198.51.100.7": 3, "198.51.100.8": 3, "192.0.2.9": 3})
	if obs := evaluate(t, ja4Signup(), st, prefixAllowlist(t)); len(obs) != 0 {
		t.Fatalf("%v", keysOf(obs))
	}
}

func TestSignupBurstOptionalNeeds(t *testing.T) {
	if k := (SignupBurst{Config: signupConfig("nginx")}).OptionalNeeds(); len(k) != 0 {
		t.Fatalf("%v", k)
	}
	if k := ja4Signup().OptionalNeeds(); len(k) != 1 || k[0] != record.KindWAFSignup {
		t.Fatalf("%v", k)
	}
}

// JA4 の日の値の key と値はログ由来 (ADR 0041)。任意の key と値で判定する。
// 守る規則:
//   - JA4 の finding の Key は `ja4=<JA4 の形>|<日>` で日は窓の日。重大度は medium
//   - data の送り元はどれも IP の形で 2 つ以上、窓の最大は ja4_min_count 以上、平常の割合は ja4_common_share 未満
func FuzzSignupBurstJA4(f *testing.F) {
	f.Add(ja4Rare, ja4Rare+"|198.51.100.7", ja4Rare+"|198.51.100.8", ja4Rare, 6.0, 3.0, 1.0)
	f.Add("x|y", ja4Rare+"|bad", ja4Rare+"|", "", 1e308, math.NaN(), -1.0)
	f.Add(ja4Common, ja4Common+"|2001:db8::1", ja4Common+"|2001:db8::01", ja4Common, math.Inf(1), 3.0, 100.0)
	f.Fuzz(func(t *testing.T, fp, ipKey1, ipKey2, postKey string, v, ips, post float64) {
		m := func(key string, val float64) record.Metric {
			return record.Metric{Date: "2026-10-21", Source: "waf", Key: key, Value: val}
		}
		var hours, totals, posts []record.Metric
		for d := 7; d <= 20; d++ {
			date := fmt.Sprintf("2026-10-%02d", d)
			hours = append(hours, record.Metric{Date: date, Source: "waf", Value: 24})
			totals = append(totals, record.Metric{Date: date, Source: "waf", Value: 100})
			posts = append(posts, record.Metric{Date: date, Source: "waf", Key: postKey, Value: post})
		}
		q := suspensionQuery{metrics: map[string][]record.Metric{
			cwlogs.MetricWAFSignupHours:        hours,
			cwlogs.MetricWAFSignupPostsTotal:   totals,
			cwlogs.MetricWAFSignupPosts:        posts,
			cwlogs.MetricWAFSignupJA4WindowMax: {m(fp, v)},
			cwlogs.MetricWAFSignupJA4WindowIPs: {m(fp, ips)},
			cwlogs.MetricWAFSignupJA4IPs:       {m(ipKey1, v), m(ipKey2, v)},
		}}
		c := ja4Signup()
		obs, err := c.Evaluate(context.Background(), q, appWindow, prefixAllowlist(t))
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			if !strings.HasPrefix(o.Key, signupJA4KeyPrefix) {
				continue
			}
			rest, date, ok := cutLast(strings.TrimPrefix(o.Key, signupJA4KeyPrefix), "|")
			if !ok || !ja4.Valid(rest) || date != "2026-10-21" && date != "2026-10-20" || o.Severity != Medium {
				t.Fatalf("%q %s", o.Key, o.Severity)
			}
			byIP := o.Data["ips"].(map[string]float64)
			if len(byIP) < 2 || o.Data["max_count"].(float64) < c.Config.JA4MinCount || !(o.Data["baseline_share"].(float64) < c.Config.JA4CommonShare) {
				t.Fatalf("%+v", o.Data)
			}
			for ip := range byIP {
				if a, err := netip.ParseAddr(ip); err != nil || a.String() != ip {
					t.Fatalf("ip %q", ip)
				}
			}
		}
	})
}
