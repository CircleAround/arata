package checks

import (
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/hosting"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 正規の一括の作業の critical を high に下げる判定 (benign_writes。ADR 0186)。値はすべて架空。

func benignCheck(t testing.TB) UserMultiSource {
	t.Helper()
	l, err := hosting.Parse("ASN,Entity\n64509,Example Org 09\n", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	u := originCheck(t)
	u.Hosting, u.Config.HighHosting, u.Config.Sources = l, true, []string{"app"}
	u.Config.BenignWrites = []config.BenignWrite{{Name: "schedule_create", Methods: []string{"POST"}, Path: "/schedules"}}
	return u
}

func benignWritesVals() map[string]float64 {
	at := func(h int) float64 { return float64(originAt(0).Add(time.Duration(h) * time.Hour).Unix()) }
	return map[string]float64{cwlogs.MultiWritesTotal: 12, cwlogs.MultiWritesEndpoint + "schedule_create": 12, cwlogs.MultiWritesUnknown: 0, cwlogs.MultiWritesIncomplete: 0,
		cwlogs.MultiWritesWindow: 3, cwlogs.MultiWritesFrom: at(0), cwlogs.MultiWritesThrough: at(9), cwlogs.MultiWritesUntil: at(26)}
}

// benignObs は、ips の窓・印 marks・書き込み writes の利用者の観測。
func benignObs(t testing.TB, u UserMultiSource, ips []string, marks map[string]float64, writes map[string]float64, more ...record.Metric) Observation {
	t.Helper()
	q := originMemory(u, []originWin{{originAt(2), ips}}, false, false, time.Time{})
	put := func(metric, key string, v float64) {
		q.metrics = append(q.metrics, record.Metric{Date: originDay, Source: "app", Metric: metric, Key: key, Value: v})
	}
	for k, v := range marks {
		put(cwlogs.MetricMultiMarks, "user:1|"+k, v)
	}
	for k, v := range writes {
		put(cwlogs.MetricMultiWrites, "user:1|"+k, v)
	}
	q.metrics = append(q.metrics, more...)
	obs, err := u.Evaluate(t.Context(), q, appWindow, nil)
	if err != nil || len(obs) != 1 {
		t.Fatalf("%+v (%v)", obs, err)
	}
	return obs[0]
}

func TestBenignLowers(t *testing.T) {
	eight, n := orgIPs(0, 1, 2, 3, 4, 5, 6, 7), map[string]float64{"N": 1}
	o := benignObs(t, benignCheck(t), eight, n, benignWritesVals())
	b, _ := o.Data["benign_writes"].(map[string]any)
	if o.Severity != High || b["lowered"] != true || b["writes"] != 12.0 || b["kept"] != nil || fmt.Sprint(b["endpoints"]) != "map[schedule_create:12]" || b["through"] != "2026-10-21T09:00:00Z" ||
		o.Data["reasons"] != nil || fmt.Sprint(o.Data["corroboration"]) != "[orgs]" || fmt.Sprint(o.Data["signals"]) != "[N]" {
		t.Fatalf("%s %+v", o.Severity, o.Data)
	}
	if !strings.Contains(o.Summary, "critical から high に下げた") || !strings.Contains(o.Summary, "schedule_create 12 件") || !strings.Contains(o.Summary, "09:00Z まで読んだ") {
		t.Fatal(o.Summary)
	}
	// 書かない設定では、材料があっても判定も data も変わらない
	u := benignCheck(t)
	u.Config.BenignWrites = nil
	a, c := benignObs(t, u, eight, n, benignWritesVals()), benignObs(t, u, eight, n, nil)
	if a.Severity != Critical || a.Data["benign_writes"] != nil || a.Summary != c.Summary || fmt.Sprint(a.Data) != fmt.Sprint(c.Data) || a.Fingerprint != c.Fingerprint {
		t.Fatalf("%+v\n%+v", a, c)
	}
}

// 条件が 1 つでも外れるか、材料が 1 つでも欠けたら critical のまま。
func TestBenignKeepsCritical(t *testing.T) {
	eight := orgIPs(0, 1, 2, 3, 4, 5, 6, 7)
	for _, c := range []struct {
		name string
		ips  []string
		mark string
		edit func(map[string]float64)
		set  func(*UserMultiSource)
		more []record.Metric
		kept string // 空なら、下げる判定そのものをしない
	}{
		{name: "印 R", mark: "R"},
		{name: "印 D", mark: "D"},
		{name: "state", mark: "state"},
		{name: "new_id", mark: "new_id"},
		{name: "メールの変更", mark: "email_change"},
		{name: "3 か国", ips: append(orgIPs(0, 1, 2, 3, 4, 5, 12, 13), "10.6.0.1")},
		{name: "クラウド", ips: append(orgIPs(1, 2, 3, 4, 5, 6, 7), "192.168.0.1")},
		{name: "Tor", ips: append(orgIPs(0, 1, 2, 3, 4, 5, 6), "10.11.9.1")},
		{name: "ホスティング", ips: orgIPs(0, 1, 2, 3, 4, 5, 6, 9)},
		{name: "ほかの口へ 1 件", edit: func(m map[string]float64) { m[cwlogs.MultiWritesTotal]++ }, kept: "other_writes"},
		{name: "通ったか分からない", edit: func(m map[string]float64) { m[cwlogs.MultiWritesUnknown] = 1 }, kept: "unknown_status"},
		{name: "読めていない部品", edit: func(m map[string]float64) { m[cwlogs.MultiWritesIncomplete] = 1 }, kept: "incomplete"},
		{name: "窓の中に無い", edit: func(m map[string]float64) { m[cwlogs.MultiWritesWindow] = 0 }, kept: "no_write_in_window"},
		{name: "読むだけ", edit: func(m map[string]float64) {
			m[cwlogs.MultiWritesWindow], m[cwlogs.MultiWritesTotal] = 0, 0
			delete(m, cwlogs.MultiWritesEndpoint+"schedule_create")
		}, kept: "no_write_in_window"},
		{name: "日の値が無い", edit: func(m map[string]float64) { clear(m) }, kept: "no_data"},
		{name: "合計だけ無い", edit: func(m map[string]float64) { delete(m, cwlogs.MultiWritesTotal) }, kept: "no_data"},
		{name: "会社の表が無い IP", ips: append(eight[:8:8], "10.17.0.1"), kept: "origin_incomplete"},
		{name: "行が切れた日", more: []record.Metric{{Date: originDay, Source: "app", Metric: cwlogs.MetricActivityTruncated, Value: 1}}, kept: "origin_incomplete"},
		{name: "範囲の表が古い", set: func(u *UserMultiSource) { u.Ranges = originRanges(t, "2026-08-01") }, kept: "origin_incomplete"},
		{name: "ホスティングの一覧が読めない", set: func(u *UserMultiSource) { u.Hosting = nil }, kept: "origin_incomplete"},
		{name: "ホスティングを見ない", set: func(u *UserMultiSource) { u.Config.HighHosting = false }, kept: "origin_incomplete"},
	} {
		u, marks, vals := benignCheck(t), map[string]float64{"N": 1}, benignWritesVals()
		if c.ips == nil {
			c.ips = eight
		}
		if c.mark != "" {
			marks[c.mark] = 1
		}
		if c.edit != nil {
			c.edit(vals)
		}
		if c.set != nil {
			c.set(&u)
		}
		o := benignObs(t, u, c.ips, marks, vals, c.more...)
		b, _ := o.Data["benign_writes"].(map[string]any)
		kept := ""
		if b != nil {
			kept = strings.Join(b["kept"].([]string), ",")
		}
		if o.Severity != Critical || kept != c.kept || strings.Contains(o.Summary, "下げた") {
			t.Errorf("%s: %s %q %v", c.name, o.Severity, kept, o.Data["corroboration"])
		}
	}
}

// 下げた後のほかの口への書き込みは、未対応でも片付けた後でも critical として 1 度だけ知らせ、逆向きでは知らせず critical を残す。
func TestBenignDiff(t *testing.T) {
	eight, n := orgIPs(0, 1, 2, 3, 4, 5, 6, 7), map[string]float64{"N": 1}
	low := benignObs(t, benignCheck(t), eight, n, benignWritesVals())
	vals := maps.Clone(benignWritesVals())
	vals[cwlogs.MultiWritesTotal]++
	crit := benignObs(t, benignCheck(t), eight, n, vals)
	for status, want := range map[string]Class{store.FindingOpen: ClassChanged, store.FindingAcked: ClassChanged, store.FindingSnoozed: ClassChanged, store.FindingResolved: ClassNew} {
		st := newStore(t)
		growStep(t, st, now, low)
		if status != store.FindingOpen {
			f := openFinding(t, st, userMultiSourceName)
			if err := st.SetFindingStatus(t.Context(), f.ID, status, now.Add(48*time.Hour), now, store.Action{}); err != nil {
				t.Fatal(err)
			}
		}
		r := growStep(t, st, now.Add(time.Hour), crit)
		b, _ := r.Finding.Data["benign_writes"].(map[string]any)
		if r.Class != want || r.Finding.Severity != "critical" || r.Finding.Status != store.FindingOpen || b["lowered"] != false || strings.Contains(r.Finding.Summary, "に下げた") {
			t.Errorf("%s: %s %+v", status, r.Class, r.Finding)
		}
		for i, o := range []Observation{crit, low} { // 2 度目と、逆向き
			r := growStep(t, st, now.Add(time.Duration(2+i)*time.Hour), o)
			if r.Class != ClassStillOpen || r.Finding.Severity != "critical" || fmt.Sprint(r.Finding.Data["reasons"]) != "[takeover_mark]" {
				t.Errorf("%s: %s %+v", status, r.Class, r.Finding)
			}
		}
	}
}
