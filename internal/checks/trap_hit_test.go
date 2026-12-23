package checks

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
)

// trap_hit (ADR 0106 の 1 節)。値はすべて架空。窓は appWindow (評価する日は 10-20 と 10-21)。

func putTrap(m metricSeed, date, source, ip string, hits map[string]float64, ids map[string]time.Time, first, last time.Time) {
	for k, v := range hits {
		m.put(date, source, cwlogs.MetricTrapIPHits, ip+"|"+k, v)
	}
	for id, at := range ids {
		m.put(date, source, cwlogs.MetricTrapIPIDs, ip+"|"+id, float64(at.Unix()))
	}
	m.put(date, source, cwlogs.MetricTrapIPFirst, ip, float64(first.Unix()))
	m.put(date, source, cwlogs.MetricTrapIPLast, ip, float64(last.Unix()))
}

func trapAt(d, h, min int) time.Time { return time.Date(2026, 10, d, h, min, 0, 0, time.UTC) }

func TestTrapHit(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	// lock があれば high。同じ送り元の別の罠・別の利用者の当たりは同じ finding
	putTrap(m, "2026-10-21", "web", "198.51.100.7", map[string]float64{"lock|fake_admin|path": 2, "record|hidden_field|form": 1},
		map[string]time.Time{"42": trapAt(21, 1, 0), "43": trapAt(21, 2, 0)}, trapAt(21, 1, 0), trapAt(21, 2, 0))
	m.put("2026-10-21", "web", cwlogs.MetricTrapIPReasons, "198.51.100.7|mode", 1)
	// record だけなら medium。知らない結果 (other) も record と同じ medium
	putTrap(m, "2026-10-21", "web", "198.51.100.8", map[string]float64{"record|hidden_field|form": 3}, nil, trapAt(21, 3, 0), trapAt(21, 3, 30))
	putTrap(m, "2026-10-21", "web", "192.0.2.50", map[string]float64{"other|hidden_field|form": 1}, nil, trapAt(21, 4, 0), trapAt(21, 4, 0))
	putTrap(m, "2026-10-20", "web", "198.51.100.7", map[string]float64{"record|hidden_field|form": 1}, nil, trapAt(20, 5, 0), trapAt(20, 5, 0)) // 別の日は別の finding
	putTrap(m, "2026-10-21", "web", "203.0.113.5", map[string]float64{"lock|fake_admin|path": 9}, nil, trapAt(21, 4, 0), trapAt(21, 4, 0))      // source_ips は数えない
	putTrap(m, "2026-10-18", "web", "198.51.100.9", map[string]float64{"lock|fake_admin|path": 1}, nil, trapAt(18, 4, 0), trapAt(18, 4, 0))     // 窓の外 (hourly は窓の前の日 10-19 まで見る。ADR 0147)
	putTrap(m, "2026-10-21", "other", "198.51.100.10", map[string]float64{"lock|fake_admin|path": 1}, nil, trapAt(21, 4, 0), trapAt(21, 4, 0))  // sources に無いソース

	obs := evaluate(t, TrapHit{Config: config.TrapHit{Sources: []string{"web"}}}, st, appAllowlist(t))
	if keysOf(obs) != "ip|192.0.2.50|2026-10-21,ip|198.51.100.7|2026-10-20,ip|198.51.100.7|2026-10-21,ip|198.51.100.8|2026-10-21" {
		t.Fatalf("obs: %v", keysOf(obs))
	}
	o := obs["ip|198.51.100.7|2026-10-21"]
	if o.Severity != High || o.Data["ip"] != "198.51.100.7" || o.Data["date"] != "2026-10-21" || o.Data["lock"] != 2.0 || o.Data["record"] != 1.0 ||
		o.Data["first_at"] != "2026-10-21T01:00:00Z" || o.Data["last_at"] != "2026-10-21T02:00:00Z" {
		t.Fatalf("%+v", o.Data)
	}
	// 証拠の集合 (ADR 0106 の 6 節。0103 の実装で表に写す)
	if fmt.Sprint(o.Data["names"]) != "[fake_admin hidden_field]" || fmt.Sprint(o.Data["kinds"]) != "[form path]" || fmt.Sprint(o.Data["results"]) != "[lock record]" ||
		fmt.Sprint(o.Data["ids"]) != "[42 43]" || fmt.Sprint(o.Data["reasons"]) != "map[mode:1]" || fmt.Sprint(o.Data["by_name"]) != "map[fake_admin:2 hidden_field:1]" {
		t.Fatalf("証拠 %+v", o.Data)
	}
	if !strings.Contains(o.Summary, "198.51.100.7") || !strings.Contains(o.Summary, "lock 2") {
		t.Fatalf("summary: %s", o.Summary)
	}
	if strings.Contains(o.Fingerprint, "2") {
		t.Fatalf("件数を fingerprint に入れない: %q", o.Fingerprint)
	}
	if obs["ip|198.51.100.8|2026-10-21"].Severity != Medium || obs["ip|192.0.2.50|2026-10-21"].Severity != Medium || obs["ip|198.51.100.7|2026-10-20"].Severity != Medium {
		t.Fatalf("record・other は medium: %v", obs)
	}
	// 同じ /24 の 2 つの送り元は、互いを related で指す (Key は送り元のまま)
	o8 := obs["ip|198.51.100.8|2026-10-21"]
	if fmt.Sprint(o.Data["related"]) != "[trap_hit]" || fmt.Sprint(o.Data["same_prefix_ips"]) != "[198.51.100.8]" || o.Data["prefix"] != "198.51.100.0/24" ||
		fmt.Sprint(o8.Data["same_prefix_ips"]) != "[198.51.100.7]" {
		t.Fatalf("束: %+v / %+v", o.Data, o8.Data)
	}
	if _, ok := obs["ip|192.0.2.50|2026-10-21"].Data["related"]; ok {
		t.Fatal("ひとりの送り元に related")
	}
}

// 片付けの表の「上がる余地あり」(medium) の確かめ (triage_escalation_test.go の組)。
func init() {
	escalationCases[trapHitName] = map[Severity]func(t *testing.T) (string, Observation, Observation){
		Medium: func(t *testing.T) (string, Observation, Observation) {
			before, after := trapEscalation(t)
			return before.Key, before, after
		},
	}
}

func trapEscalation(t *testing.T) (before, after Observation) {
	st := newStore(t)
	m := metricSeed{st, t}
	putTrap(m, "2026-10-21", "web", "198.51.100.7", map[string]float64{"record|hidden_field|form": 1}, nil, trapAt(21, 1, 0), trapAt(21, 1, 0))
	c := TrapHit{Config: config.TrapHit{Sources: []string{"web"}}}
	before = evaluate(t, c, st, appAllowlist(t))["ip|198.51.100.7|2026-10-21"]
	m.put("2026-10-21", "web", cwlogs.MetricTrapIPHits, "198.51.100.7|lock|fake_admin|path", 1)
	after = evaluate(t, c, st, appAllowlist(t))["ip|198.51.100.7|2026-10-21"]
	return before, after
}

// 重大度は、その日の当たりの最も重いもの。record の後に lock が来れば同じ Key のまま high に上がる (0103 の「重大度が上がった」で届く)。
func TestTrapHitEscalates(t *testing.T) {
	before, after := trapEscalation(t)
	if before.Severity != Medium || after.Severity != High || before.Key != after.Key {
		t.Fatalf("%+v → %+v", before, after)
	}
}

// names を書けば、その名前の当たりだけを数える。shared_sources (人の多い送信元) でも数える。
func TestTrapHitNamesAndShared(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	putTrap(m, "2026-10-21", "web", "198.51.100.20", map[string]float64{"record|hidden_field|form": 1}, nil, trapAt(21, 1, 0), trapAt(21, 1, 0))
	putTrap(m, "2026-10-21", "web", "198.51.100.30", map[string]float64{"lock|old_trap|path": 1}, nil, trapAt(21, 1, 0), trapAt(21, 1, 0))
	obs := evaluate(t, TrapHit{Config: config.TrapHit{Sources: []string{"web"}, Names: []string{"hidden_field"}}}, st, sharedAllowlist(t))
	if keysOf(obs) != "ip|198.51.100.20|2026-10-21" {
		t.Fatalf("obs: %v", keysOf(obs))
	}
	if o := obs["ip|198.51.100.20|2026-10-21"]; o.Data["shared"] != true {
		t.Fatalf("shared の印: %+v", o.Data)
	}
}

func TestTrapHitDisabled(t *testing.T) {
	if r := (TrapHit{}).Disabled(); !strings.Contains(r, "trap_hit.sources") {
		t.Fatalf("sources が空なら読まない: %q", r)
	}
	if r := (TrapHit{Config: config.TrapHit{Sources: []string{"web"}}}).Disabled(); r != "" {
		t.Fatalf("%q", r)
	}
}

// lock に凍結の行が無い当たり (ADR 0106 の 2 節) は data の lock_without_suspension に出る。重大度は変えない (lock は high のまま)。
func TestTrapHitLockWithoutSuspension(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	putTrap(m, "2026-10-21", "web", "198.51.100.7", map[string]float64{"lock|fake_admin|path": 3}, nil, trapAt(21, 1, 0), trapAt(21, 2, 0))
	m.put("2026-10-21", "web", cwlogs.MetricTrapIPNoSuspension, "198.51.100.7", 2)
	putTrap(m, "2026-10-21", "web", "198.51.100.8", map[string]float64{"lock|fake_admin|path": 1}, nil, trapAt(21, 3, 0), trapAt(21, 3, 0))
	m.put("2026-10-21", "other", cwlogs.MetricTrapIPNoSuspension, "198.51.100.8", 5) // sources に無いソース
	obs := evaluate(t, TrapHit{Config: config.TrapHit{Sources: []string{"web"}}}, st, appAllowlist(t))
	o := obs["ip|198.51.100.7|2026-10-21"]
	if o.Severity != High || o.Data["lock_without_suspension"] != 2.0 || !strings.Contains(o.Summary, "凍結の行が無い lock 2") {
		t.Fatalf("%v %+v %s", o.Severity, o.Data, o.Summary)
	}
	if _, ok := obs["ip|198.51.100.8|2026-10-21"].Data["lock_without_suspension"]; ok {
		t.Fatal("無いときに出した")
	}
	// 決定: 証拠 (ADR 0103) には入れない。数であり、アプリの側の問題 (doctor が warn) で、送り元の新しい振る舞いではない
	without := o
	without.Data = map[string]any{}
	for k, v := range o.Data {
		if k != "lock_without_suspension" {
			without.Data[k] = v
		}
	}
	if a, b := EvidenceOf(o), EvidenceOf(without); !reflect.DeepEqual(a.Sets, b.Sets) || !reflect.DeepEqual(a.Levels, b.Levels) {
		t.Fatalf("証拠に入った: %s / %s", a.String(), b.String())
	}
}
