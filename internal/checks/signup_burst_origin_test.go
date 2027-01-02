package checks

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/iporgs"
)

// signup_burst.total_surge.countries (登録の国外の割合。ADR 0179)。値はすべて架空。表は followOrgs (192.0.2.0/24 が US、198.51.100.0/24 が JP)。

func surgeOriginCheck(t testing.TB, window string) SignupBurst {
	c := totalCheck(window)
	c.Config.TotalSurge.Countries, c.Config.TotalOriginSources, c.Orgs = []string{"JP"}, []string{"app"}, followOrgs(t)
	return c
}

// ids は、at から 1 分ごとの n 件の登録。
func (m *totalMem) ids(at time.Time, n int, ip string) {
	for i := range n {
		x := at.Add(time.Duration(i) * time.Minute)
		m.put(cwlogs.MetricSignupIDs, x.Format("2006-01-02"), fmt.Sprintf("user:%d|%s", len(m.metrics[cwlogs.MetricSignupIDs]), ip), float64(x.Unix()))
	}
}

func signupAt(day, hh, mm int) time.Time {
	return totalDay.AddDate(0, 0, day-21).Add(time.Duration(hh*60+mm) * time.Minute)
}

func TestSignupTotalOrigin(t *testing.T) {
	m := newTotalMem()
	m.history(28, flat(1))
	m.part(21, 0, 0, 60, 1)
	m.part(21, 1, 0, 60, 50)
	m.ids(signupAt(21, 1, 0), 30, "192.0.2.9") // 窓の始まりちょうどを含む
	m.ids(signupAt(21, 1, 5), 10, "198.51.100.9")
	m.ids(signupAt(21, 1, 9), 6, "10.64.0.9")  // 国を引けない。残りの 4 件は記録が無い
	m.ids(signupAt(21, 0, 59), 1, "192.0.2.9") // 窓の前
	m.ids(signupAt(21, 2, 0), 9, "192.0.2.9")  // 窓の終わりちょうどは含まない
	m.put(cwlogs.MetricSignupIDs, "2026-10-21", "user:9|not-an-ip", float64(signupAt(21, 1, 1).Unix()))
	m.put(cwlogs.MetricSignupIDs, "2026-10-20", "user:9|192.0.2.9", float64(signupAt(21, 1, 1).Unix())) // 日と時刻が合わない
	obs, notes := totalEval(t, surgeOriginCheck(t, "1h"), m, 2)
	o := obs[totalKey]
	if want := (&totalOrigin{Foreign: 30, Domestic: 10, Unknown: 10, Share: 0.75}); !reflect.DeepEqual(o.Data["origin"], want) || notes != "" {
		t.Fatalf("%+v\n%s", o.Data["origin"], notes)
	}
	if !strings.Contains(o.Summary, "国外からの登録は 30 件 (国の分かった 40 件の 75%)、分からない 10 件") || o.Data["attribution"] != iporgs.Attribution || fmt.Sprint(o.Data["countries"]) != "[JP]" {
		t.Errorf("%s %v", o.Summary, o.Data)
	}
	if s := fmt.Sprint(o.Data) + o.Summary; strings.Contains(s, "192.0.2") || strings.Contains(s, "US") {
		t.Errorf("送り元か国の名前が出た: %s", s)
	}
	// 判定・Key・重大度・証拠は、書かない時と同じ。書かない時は何も足さない
	plain, _ := totalEval(t, totalCheck("1h"), m, 2)
	p := plain[totalKey]
	if p.Key != o.Key || p.Severity != o.Severity || p.Fingerprint != o.Fingerprint || EvidenceOf(p).String() != EvidenceOf(o).String() {
		t.Errorf("判定が変わった: %+v %+v", p, o)
	}
	if s := fmt.Sprint(p.Data) + p.Summary; strings.Contains(s, "origin") || strings.Contains(s, "国外") || p.Data["countries"] != nil || p.Data["attribution"] != nil {
		t.Errorf("書かないのに出た: %s", s)
	}
}

// 正時をまたぐ窓・日をまたぐ窓は、両方の日の登録を数える。
func TestSignupTotalOriginAcrossMidnight(t *testing.T) {
	m := newTotalMem()
	m.history(29, func(d, h int) float64 {
		if d == 20 && h == 23 {
			return 20
		}
		return 1
	})
	m.part(21, 0, 0, 60, 20)
	m.ids(signupAt(20, 23, 10), 20, "192.0.2.9")
	m.ids(signupAt(21, 0, 10), 20, "198.51.100.9")
	key := "total=app|2026-10-20"
	obs, _ := totalEval(t, surgeOriginCheck(t, "2h"), m, 1)
	if want := (&totalOrigin{Foreign: 20, Domestic: 20, Share: 0.5}); !reflect.DeepEqual(obs[key].Data["origin"], want) || strings.Contains(obs[key].Summary, "分からない") {
		t.Fatalf("%+v %s", obs[key].Data["origin"], obs[key].Summary)
	}
	// 次の日だけが上限で切れても、その窓は分からない
	m.put(cwlogs.MetricSignupIDsDropped, "2026-10-21", "", 3)
	if obs, _ = totalEval(t, surgeOriginCheck(t, "2h"), m, 1); obs[key].Data["origin"] != nil || obs[key].Data["origin_unknown"] != originCutDay {
		t.Fatalf("%v", obs[key].Data)
	}
}

// 分からない時は、数を出さずに理由を書く。指摘そのものは出す。
func TestSignupTotalOriginUnknown(t *testing.T) {
	for _, x := range []struct {
		name, reason, note string
		seed               func(m *totalMem)
		change             func(c *SignupBurst)
	}{
		{"残していないソース", originNoIDs, "作った ID と送り元を残していない", nil, func(c *SignupBurst) { c.Config.TotalOriginSources = nil }},
		{"表が無い", originNoTable, "ip_orgs) が読めない", nil, func(c *SignupBurst) { c.Orgs = nil }},
		{"切れた日", originCutDay, "", func(m *totalMem) { m.put(cwlogs.MetricSignupIDsDropped, "2026-10-21", "", 1) }, nil},
		{"記録が無い", originNoRecords, "", func(m *totalMem) { delete(m.metrics, cwlogs.MetricSignupIDs) }, nil},
		{"国を引けない", originNoCountry, "", func(m *totalMem) {
			delete(m.metrics, cwlogs.MetricSignupIDs)
			m.ids(signupAt(21, 1, 0), 40, "10.64.0.9")
		}, nil},
	} {
		t.Run(x.name, func(t *testing.T) {
			m := newTotalMem()
			m.history(28, flat(1))
			m.part(21, 0, 0, 60, 1)
			m.part(21, 1, 0, 60, 40)
			m.ids(signupAt(21, 1, 0), 40, "192.0.2.9")
			if x.seed != nil {
				x.seed(m)
			}
			c := surgeOriginCheck(t, "1h")
			if x.change != nil {
				x.change(&c)
			}
			obs, notes := totalEval(t, c, m, 2)
			d := obs[totalKey].Data
			if d["origin"] != nil || d["attribution"] != nil || d["origin_unknown"] != x.reason || !strings.Contains(obs[totalKey].Summary, "国外の割合は分からない ("+originReasons[x.reason]+")") {
				t.Errorf("%v %s", d, obs[totalKey].Summary)
			}
			if x.note == "" && notes != "" || !strings.Contains(notes, x.note) {
				t.Errorf("注記 %q", notes)
			}
		})
	}
}

// 表が古ければ注記する。ほかのソースの記録は混ぜない。
func TestSignupTotalOriginStaleAndSource(t *testing.T) {
	m := newTotalMem()
	c := surgeOriginCheck(t, "1h")
	to := signupAt(21, 0, 0).AddDate(0, 0, 60)
	_, notes, err := c.EvaluateWithNotes(t.Context(), m, collect.Window{From: to.Add(-time.Hour), To: to}, nil)
	if err != nil || !strings.Contains(strings.Join(notes, "\n"), "2026-10 の版で 80 日たっている") {
		t.Errorf("%v %v", notes, err)
	}
	m.history(28, flat(1))
	m.part(21, 1, 0, 60, 40)
	m.ids(signupAt(21, 1, 0), 40, "192.0.2.9")
	for i := range m.metrics[cwlogs.MetricSignupIDs] {
		m.metrics[cwlogs.MetricSignupIDs][i].Source = "other"
	}
	if obs, _ := totalEval(t, c, m, 2); obs[totalKey].Data["origin_unknown"] != originNoRecords {
		t.Errorf("%v", obs[totalKey].Data)
	}
}
