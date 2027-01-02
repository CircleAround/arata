package checks

import (
	"context"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

func hitCheck() ProbePaths {
	c := config.DefaultChecks().ProbePaths
	c.Paths = []string{"/.env", "/.git/"}
	c.Hits = &config.ProbeHits{Statuses: []int{200, 206}, Severity: "high"}
	return ProbePaths{Config: c}
}

// hitPut は日の値を 1 つ置く。key は定義の印を除いた鍵。
func hitPut(t *testing.T, st *store.Dir, c ProbePaths, date, source, metric, key string, v float64) {
	t.Helper()
	k := key
	if metric != cwlogs.MetricLinesTotal {
		k = cwlogs.ProbeHitDef(c.Config)
		if key != "" {
			k += "|" + key
		}
	}
	if err := st.UpsertMetric(context.Background(), record.Metric{Date: date, Source: source, From: record.KindHTTPAccess, Metric: metric, Key: k, Value: v}); err != nil {
		t.Fatal(err)
	}
}

func hitEval(t *testing.T, c ProbePaths, st *store.Dir, from, to time.Time) (map[string]Observation, []string) {
	t.Helper()
	obs, notes, err := c.evaluateHits(context.Background(), st, collect.Window{From: from, To: to})
	if err != nil {
		t.Fatal(err)
	}
	return obsByKey(obs), notes
}

var hitDay = time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)

// 当たりは 1 件でも知らせる。ソースと接頭辞ごとに 1 件。断っただけの探索では知らせない。書かなければ何も出ない。
func TestProbeHits(t *testing.T) {
	c, st := hitCheck(), newStore(t)
	const d = "2026-10-21"
	for _, src := range []string{"app", "web"} {
		hitPut(t, st, c, d, src, cwlogs.MetricLinesTotal, "", 100)
		hitPut(t, st, c, d, src, cwlogs.MetricProbeHitRead, "", cwlogs.ProbeHitWhole)
		hitPut(t, st, c, d, src, cwlogs.MetricProbeHitDenied, "/.git/", 40)
	}
	hitPut(t, st, c, d, "web", cwlogs.MetricProbeHitStatus, "200|/.env", 1)
	hitPut(t, st, c, d, "web", cwlogs.MetricProbeHitStatus, "206|/.env", 2)
	hitPut(t, st, c, d, "web", cwlogs.MetricProbeHitPath, "/.env", 2)
	hitPut(t, st, c, d, "web", cwlogs.MetricProbeHitPath, "/.env.local", 1)
	hitPut(t, st, c, d, "web", cwlogs.MetricProbeHitPaths, "/.env", 2)
	hitPut(t, st, c, d, "web", cwlogs.MetricProbeHitDenied, "/.env", 7)
	obs, notes := hitEval(t, c, st, hitDay, hitDay.Add(24*time.Hour))
	o := obs["hit|web|/.env|"+d]
	if len(obs) != 1 || len(notes) != 0 || o.Severity != High || o.Data["count"] != 3.0 || o.Data["denied_count"] != 7.0 || !reflect.DeepEqual(o.Data["hit_paths"], []string{"/.env", "/.env.local"}) || o.Data["maybe_catch_all"] != nil || o.Data["lower_bound"] != nil {
		t.Fatalf("%+v %v", obs, notes)
	}
	if !strings.Contains(o.Summary, "/.env へ 200・206 が 3 件") {
		t.Fatal(o.Summary)
	}
	// 次の日の窓 (hourly) でも前の日を評価する。2 日後の窓では見ない
	if next, notes := hitEval(t, c, st, hitDay.Add(24*time.Hour), hitDay.Add(25*time.Hour)); !reflect.DeepEqual(next, obs) || len(notes) != 0 {
		t.Fatalf("next day: %+v %v", next, notes)
	}
	if later, _ := hitEval(t, c, st, hitDay.Add(48*time.Hour), hitDay.Add(49*time.Hour)); len(later) != 0 {
		t.Fatalf("later: %+v", later)
	}
	off := c
	off.Config.Hits = nil
	if obs, notes := hitEval(t, off, st, hitDay, hitDay.Add(24*time.Hour)); len(obs)+len(notes) != 0 {
		t.Fatalf("unset: %+v %v", obs, notes)
	}
}

// 断った物が無く、違うパスが多く当たれば、どのパスにも成功を返すアプリかもしれないと書く (重大度は変えない)。
func TestProbeHitsCatchAll(t *testing.T) {
	c, st := hitCheck(), newStore(t)
	hitPut(t, st, c, "2026-10-21", "web", cwlogs.MetricProbeHitRead, "", cwlogs.ProbeHitWhole)
	hitPut(t, st, c, "2026-10-21", "web", cwlogs.MetricProbeHitStatus, "200|/.git/", 300)
	hitPut(t, st, c, "2026-10-21", "web", cwlogs.MetricProbeHitPath, "/.git/config", 300)
	hitPut(t, st, c, "2026-10-21", "web", cwlogs.MetricProbeHitPaths, "/.git/", 30)
	obs, _ := hitEval(t, c, st, hitDay, hitDay.Add(time.Hour))
	if o := obs["hit|web|/.git/|2026-10-21"]; o.Severity != High || o.Data["maybe_catch_all"] != true || !strings.Contains(o.Summary, "全部で 30 種類") {
		t.Fatalf("%+v", obs)
	}
	// 1 件でも断っていれば書かない。設定に無い接頭辞の値からは指摘を作らない
	hitPut(t, st, c, "2026-10-21", "web", cwlogs.MetricProbeHitDenied, "/.git/", 1)
	hitPut(t, st, c, "2026-10-21", "web", cwlogs.MetricProbeHitStatus, "200|/unknown", 3)
	obs, _ = hitEval(t, c, st, hitDay, hitDay.Add(time.Hour))
	if o := obs["hit|web|/.git/|2026-10-21"]; len(obs) != 1 || o.Data["denied_count"] != 1.0 || o.Data["maybe_catch_all"] != nil {
		t.Fatalf("%+v", obs)
	}
}

// 読めていない日は 0 件と言わない: 切れた日、今の設定で数えていない日。
func TestProbeHitsUnknown(t *testing.T) {
	c, st := hitCheck(), newStore(t)
	hitPut(t, st, c, "2026-10-21", "cut", cwlogs.MetricLinesTotal, "", 100)
	hitPut(t, st, c, "2026-10-21", "cut", cwlogs.MetricProbeHitRead, "", cwlogs.ProbeHitCut)
	hitPut(t, st, c, "2026-10-21", "cut", cwlogs.MetricProbeHitStatus, "200|/.env", 1)
	old := c
	old.Config.Hits = &config.ProbeHits{Statuses: []int{200}, Severity: "high"}
	hitPut(t, st, c, "2026-10-21", "old", cwlogs.MetricLinesTotal, "", 100)
	hitPut(t, st, old, "2026-10-21", "old", cwlogs.MetricProbeHitRead, "", cwlogs.ProbeHitWhole)
	hitPut(t, st, old, "2026-10-21", "old", cwlogs.MetricProbeHitStatus, "200|/.env", 5)
	obs, notes := hitEval(t, c, st, hitDay, hitDay.Add(24*time.Hour))
	if len(obs) != 1 || obs["hit|cut|/.env|2026-10-21"].Data["lower_bound"] != true || !strings.Contains(obs["hit|cut|/.env|2026-10-21"].Summary, "少なくとも") {
		t.Fatalf("%+v", obs)
	}
	if len(notes) != 2 || !strings.Contains(notes[0], "cut の 2026-10-21 は行数の上限") || !strings.Contains(notes[1], "old の 2026-10-21 は、今の hits の設定で") {
		t.Fatalf("%v", notes)
	}
	// 次の日の窓だけの回では、当たりはもう一度評価するが、前の日の注記は繰り返さない
	if next, notes := hitEval(t, c, st, hitDay.Add(25*time.Hour), hitDay.Add(26*time.Hour)); !reflect.DeepEqual(next, obs) || len(notes) != 0 {
		t.Fatalf("next day: %+v %v", next, notes)
	}
}

// 片付けた後: 同じパスの件数が増えただけでは出直さず、新しいパスが当たれば同じ日でも出直す。
func TestProbeHitsAfterResolve(t *testing.T) {
	c := hitCheck()
	ev := func(count float64, paths ...string) Evidence {
		h := &probeHitDay{count: count, kinds: float64(len(paths)), statuses: map[string]float64{"200": count}, paths: map[string]float64{}}
		for _, p := range paths {
			h.paths[p] = 1
		}
		return EvidenceOf(c.hitObservation("web", "2026-10-21", "/.env", h, false))
	}
	base := ev(1, "/.env")
	more, fresh := ev(9, "/.env"), ev(10, "/.env", "/.env.bak")
	if !more.CoveredBy(&base) || fresh.CoveredBy(&base) {
		t.Fatalf("%+v\n%+v\n%+v", base, more, fresh)
	}
}

// FuzzProbeHits の性質: Key は設定の接頭辞と窓の日 (と前の日) だけ。重大度は設定の値だけ。数は有限の 1 以上。data は JSON に書ける。今の定義の印の無い値は使わない。
func FuzzProbeHits(f *testing.F) {
	f.Add("200|/.env", "/.env", 3.0, 1.0, true)
	f.Add("200|/x", "/.env|a", math.Inf(1), 2.0, true)
	f.Add("|", "", -1.0, 0.0, false)
	f.Fuzz(func(t *testing.T, status, path string, v, read float64, own bool) {
		c := hitCheck()
		def := cwlogs.ProbeHitDef(c.Config) + "|"
		if !own {
			def = "0123456789ab|"
		}
		q := &memMetrics{}
		for _, m := range []record.Metric{{Metric: cwlogs.MetricProbeHitStatus, Key: def + status, Value: v}, {Metric: cwlogs.MetricProbeHitPath, Key: def + path, Value: v},
			{Metric: cwlogs.MetricProbeHitPaths, Key: def + path, Value: v}, {Metric: cwlogs.MetricProbeHitDenied, Key: def + path, Value: v}, {Metric: cwlogs.MetricProbeHitRead, Key: strings.TrimSuffix(def, "|"), Value: read}} {
			m.Date, m.Source, m.From = "2026-10-21", "web", record.KindHTTPAccess
			q.ms = append(q.ms, m)
		}
		obs, _, err := c.evaluateHits(context.Background(), q, collect.Window{From: hitDay, To: hitDay.Add(time.Hour)})
		if err != nil || !own && len(obs) > 0 {
			t.Fatalf("%v %+v", err, obs)
		}
		for _, o := range obs {
			if o.Key != "hit|web|/.env|2026-10-21" && o.Key != "hit|web|/.git/|2026-10-21" || o.Severity != High {
				t.Fatalf("%+v", o)
			}
			n := o.Data["count"].(float64)
			if !(n > 0) || math.IsInf(n, 0) {
				t.Fatalf("count %v", n)
			}
			if _, err := json.Marshal(o.Data); err != nil {
				t.Fatal(err)
			}
		}
	})
}
