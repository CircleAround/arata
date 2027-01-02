package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/iporgs"
	"github.com/CircleAround/arata/internal/record"
)

// user_watch (ADR 0144)。値はすべて架空。窓は appWindow (評価する日は 10-20 と 10-21)。

const (
	watchAdmin = "admin:1001"
	watchStaff = "staff:1002"
	watchDay   = "2026-10-21"
)

func watchCheck() UserWatch {
	writes := 5
	return UserWatch{Activity: func(id string) bool { return id == "web" || id == "api" }, Config: config.UserWatch{
		Users:    []config.UserWatchUser{{User: watchAdmin, MaxRequests: 100}, {User: watchStaff, MaxRequests: 10, MaxWrites: &writes}},
		Severity: "medium", Countries: []string{"JP"}, ForeignSeverity: "high"}}
}

// watch は 10-21 の時の値 (key は <利用者>|<時>|<requests・writes・国>)。その時を読んだ印も付ける。
func (m metricSeed) watch(source, key string, v float64) {
	m.t.Helper()
	p := strings.Split(key, "|")
	metric := cwlogs.MetricUserWatchCountry
	if p[2] == "requests" || p[2] == "writes" {
		metric = cwlogs.MetricUserWatchHour
	}
	m.put(watchDay, source, metric, key, v)
	m.put(watchDay, source, cwlogs.MetricUserWatchHoursRead, p[1], 0)
}

func runWatch(t *testing.T, m metricSeed, c UserWatch) (map[string]Observation, string) {
	t.Helper()
	obs, notes, err := c.EvaluateWithNotes(context.Background(), m.st, appWindow, appAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Observation{}
	for _, o := range obs {
		if _, dup := got[o.Key]; dup {
			t.Fatalf("同じ Key が 2 つ: %s", o.Key)
		}
		got[o.Key] = o
	}
	return got, strings.Join(notes, "\n")
}

// 国外は 1 件から foreign_severity。国を引けない送り元は国外にせず、数を data と注記に全体の数と並べて出す。
func TestUserWatchForeign(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.watch("web", watchAdmin+"|03|requests", 1)
	m.watch("web", watchAdmin+"|03|US", 1)
	m.watch("web", watchAdmin+"|03|JP", 2)
	m.watch("web", watchAdmin+"|03|unknown", 4)
	m.watch("web", watchAdmin+"|05|FR", 1)
	m.watch("web", watchAdmin+"|06|JP", 3) // 国内だけの時
	m.watch("web", watchStaff+"|03|requests", 1)
	m.watch("web", watchStaff+"|03|unknown", 9) // 引けないだけでは鳴らない
	m.watch("web", "admin:9999|03|US", 1)       // 見張っていない利用者
	m.watch("old", watchStaff+"|03|US", 1)      // A を流していないソース
	got, notes := runWatch(t, m, watchCheck())
	key := watchAdmin + "|" + watchDay + "|foreign"
	wantTrial(t, got[key], nil) // 国外は数の線が無い
	if keysOf(got) != key {
		t.Fatalf("%v", keysOf(got))
	}
	o := got[key]
	if o.Severity != High || fmt.Sprint(o.Data["hours"]) != "[03 05]" || fmt.Sprint(o.Data["foreign_countries"]) != "[FR US]" || o.Data["user"] != watchAdmin || o.Data["date"] != watchDay {
		t.Fatalf("%s %+v", o.Severity, o.Data)
	}
	h := o.Data["by_hour"].(map[string]watchHour)["03"]
	if h.Requests != 1 || h.Sources != 7 || h.UnknownSources != 4 || h.Countries["US"] != 1 || h.Countries["JP"] != 2 || len(h.Countries) != 2 || h.Writes != nil || h.LowerBound {
		t.Fatalf("%+v", h)
	}
	if e := EvidenceOf(o); fmt.Sprint(e.Sets["hours"], e.Sets["countries"]) != "[03 05] [FR US]" {
		t.Fatalf("%s", e.String())
	}
	if !strings.Contains(notes, "国を引けない送り元 13 / 送り元の全体 20") || !strings.Contains(notes, "退会・削除") || !strings.Contains(notes, "1 時間") || strings.Contains(notes, "切れ") {
		t.Fatalf("%s", notes)
	}
	// countries に書いた国は国外にしない。重大度は設定どおり
	c := watchCheck()
	c.Config.Countries, c.Config.ForeignSeverity = []string{"JP", "US"}, "medium"
	got, _ = runWatch(t, m, c)
	if o := got[key]; len(got) != 1 || o.Severity != Medium || fmt.Sprint(o.Data["hours"]) != "[05]" {
		t.Fatalf("%v", got)
	}
}

// 要求の数は max_requests を超えた時 (同じ数では鳴らない)。書き込みは max_writes を書いた利用者だけ。重大度は severity のまま。
func TestUserWatchThresholds(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.watch("web", watchAdmin+"|01|requests", 100)
	m.watch("web", watchAdmin+"|01|writes", 90) // max_writes を書いていない: 記録だけ
	m.watch("web", watchAdmin+"|02|requests", 60)
	m.watch("api", watchAdmin+"|02|requests", 41) // ソースをまたいで足す
	m.watch("web", watchAdmin+"|02|writes", 7)
	m.watch("web", watchStaff+"|01|requests", 10)
	m.watch("web", watchStaff+"|01|writes", 5)
	m.watch("web", watchStaff+"|04|requests", 8)
	m.watch("web", watchStaff+"|04|writes", 6)
	req, wr := watchAdmin+"|"+watchDay+"|requests", watchStaff+"|"+watchDay+"|writes"
	for _, sev := range []Severity{Medium, High} {
		c := watchCheck()
		c.Config.Severity = string(sev)
		got, _ := runWatch(t, m, c)
		if len(got) != 2 || got[req].Severity != sev || got[wr].Severity != sev {
			t.Fatalf("%s: %v", sev, got)
		}
		if o := got[req]; fmt.Sprint(o.Data["hours"]) != "[02]" || o.Data["max_requests"] != 100 {
			t.Fatalf("%+v", o.Data)
		}
		wantTrial(t, got[req], map[string]float64{"count": 101, "line": 100})
		wantTrial(t, got[wr], map[string]float64{"count": 6, "line": 5})
		if h := got[req].Data["by_hour"].(map[string]watchHour)["02"]; h.Requests != 101 || h.Writes == nil || *h.Writes != 7 {
			t.Fatalf("書き込みの件数も data に残す: %+v", h)
		}
		if o := got[wr]; fmt.Sprint(o.Data["hours"]) != "[04]" || o.Data["max_writes"] != 5 {
			t.Fatalf("%+v", o.Data)
		}
	}
	// max_writes: 0 は 1 件でも知らせる
	c, zero := watchCheck(), 0
	c.Config.Users[0].MaxWrites = &zero
	most, _ := runWatch(t, m, c)
	wantTrial(t, most[watchAdmin+"|"+watchDay+"|writes"], map[string]float64{"count": 90, "line": 0}) // 最も多い時
	if got, _ := runWatch(t, m, c); fmt.Sprint(got[watchAdmin+"|"+watchDay+"|writes"].Data["hours"]) != "[01 02]" {
		t.Fatalf("%v", got)
	}
}

// A が切れた時の数は下限: 超えていれば知らせ、超えていなければ「分からない」と注記する。
func TestUserWatchTruncated(t *testing.T) {
	m := metricSeed{newStore(t), t}
	m.watch("web", watchAdmin+"|02|requests", 101)
	m.watch("web", watchAdmin+"|03|requests", 5)
	m.put(watchDay, "web", cwlogs.MetricUserWatchHoursRead, "02", 1)
	m.put(watchDay, "web", cwlogs.MetricUserWatchHoursRead, "03", 1)
	got, notes := runWatch(t, m, watchCheck())
	o, ok := got[watchAdmin+"|"+watchDay+"|requests"]
	if !ok || len(got) != 1 || !o.Data["by_hour"].(map[string]watchHour)["02"].LowerBound {
		t.Fatalf("%v", got)
	}
	if !strings.Contains(notes, watchDay+" の 02・03 時") || !strings.Contains(notes, "分からない") {
		t.Fatalf("%s", notes)
	}
}

// 国の表が無い・読めない・古いことを注記する。記録がまだ無ければ何も言わない。
func TestUserWatchNotes(t *testing.T) {
	m := metricSeed{newStore(t), t}
	if got, notes := runWatch(t, m, watchCheck()); len(got) != 0 || notes != "" {
		t.Fatalf("記録が無い: %v %q", got, notes)
	}
	m.watch("web", watchAdmin+"|02|requests", 1)
	c := watchCheck()
	if _, notes := runWatch(t, m, c); !strings.Contains(notes, "ip_orgs) が無い") {
		t.Fatalf("%s", notes)
	}
	c.OrgsUnreadable = true
	if _, notes := runWatch(t, m, c); !strings.Contains(notes, "ip_orgs) が読めない") {
		t.Fatalf("%s", notes)
	}
	table := func(month string) *iporgs.Table {
		src := func(d string) string {
			return "#source\t" + d + "\t" + month + "\t" + d + "-" + month + ".csv.gz\t" + strings.Repeat("c", 64) + "\n"
		}
		tb, err := iporgs.Parse(strings.NewReader(iporgs.Header + "\n# " + iporgs.Attribution + "\n" + src(iporgs.DatasetASN) + src(iporgs.DatasetCountry) +
			"#names\n64500\tExample Org\n#ipv4\n10.0.0.0\t64500\tJP\n#ipv6\n2001:db8::\t64500\tJP\n"))
		if err != nil {
			t.Fatal(err)
		}
		return tb
	}
	c.Orgs, c.OrgsUnreadable = table("2026-10"), false
	if _, notes := runWatch(t, m, c); strings.Contains(notes, "ip_orgs") {
		t.Fatalf("%s", notes)
	}
	c.Orgs = table("2026-08")
	if _, notes := runWatch(t, m, c); !strings.Contains(notes, "2026-08 の版") {
		t.Fatalf("%s", notes)
	}
}

func TestUserWatchDisabled(t *testing.T) {
	if r := (UserWatch{}).Disabled(); !strings.Contains(r, "user_watch.users") {
		t.Fatalf("%q", r)
	}
	if r := watchCheck().Disabled(); r != "" {
		t.Fatalf("%q", r)
	}
}

// ストアの時の値の key と値は信用しない (ADR 0041)。任意の key と値で判定する。
// 守る規則:
//   - Key は `<設定に書いた利用者>|<窓の日>|<requests・writes・foreign>`。重大度は foreign なら foreign_severity、ほかは severity
//   - requests・writes は閾値を超えた時だけ。writes は max_writes を書いた利用者だけ。foreign は countries に無い 2 文字の国がある時だけで、国を引けない数だけでは出さない
//   - data の時は 00〜23、国は 2 文字の英大文字だけ (ほかの値は「分からない」に数え、文字列を写さない)。国ごとの数と分からない数の和が全体の数。data は JSON に書ける
func FuzzUserWatch(f *testing.F) {
	f.Add(watchAdmin+"|02|requests", watchAdmin+"|02|US", "02", 101.0, 1.0, 0.0)
	f.Add(watchStaff+"|02|writes", watchStaff+"|02|unknown", "02", 6.0, 3.0, 1.0)
	f.Add(watchAdmin+"|24|requests", watchAdmin+"|02|198.51.100.7", "2", math.Inf(1), math.NaN(), -1.0)
	f.Add("admin:1|001|02|requests", watchAdmin+"|02|<b>", "02|x", 1e308, 1e308, 1e308)
	f.Add(watchAdmin+"|02|writes", watchAdmin+"|02|JP", "02", 1e308, 0.5, 0.0)
	c := watchCheck()
	limits := map[string]config.UserWatchUser{watchAdmin: c.Config.Users[0], watchStaff: c.Config.Users[1]}
	f.Fuzz(func(t *testing.T, hourKey, countryKey, readKey string, v, n, cut float64) {
		row := func(key string, v float64) []record.Metric {
			return []record.Metric{{Date: watchDay, Source: "web", Key: key, Value: v}, {Date: watchDay, Source: "api", Key: key, Value: v}, {Date: "2026-10-01", Source: "web", Key: key, Value: v}}
		}
		q := suspensionQuery{metrics: map[string][]record.Metric{cwlogs.MetricUserWatchHour: row(hourKey, v), cwlogs.MetricUserWatchCountry: row(countryKey, n),
			cwlogs.MetricUserWatchHoursRead: append(row(readKey, cut), row("02", 0)...)}}
		obs, notes, err := c.EvaluateWithNotes(context.Background(), q, appWindow, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range notes {
			if !strings.HasPrefix(s, "user_watch: ") || strings.ContainsAny(s, "\n<") {
				t.Fatalf("注記 %q", s)
			}
		}
		for _, o := range obs {
			p := strings.Split(o.Key, "|")
			u, ok := limits[p[0]]
			if len(p) != 3 || !ok || p[1] != watchDay {
				t.Fatalf("Key %q", o.Key)
			}
			if want := map[string]Severity{"requests": Medium, "writes": Medium, "foreign": High}[p[2]]; want == "" || o.Severity != want {
				t.Fatalf("%q %s", o.Key, o.Severity)
			}
			hs, by := evStrings(o.Data["hours"]), o.Data["by_hour"].(map[string]watchHour)
			if len(hs) == 0 || len(hs) != len(by) || !slices.IsSorted(hs) {
				t.Fatalf("時 %v %v", hs, by)
			}
			for _, hh := range hs {
				h, ok := by[hh]
				if !ok || !validHour(hh) {
					t.Fatalf("時 %q", hh)
				}
				foreign, sum := false, h.UnknownSources
				for cc, n := range h.Countries {
					if !cwlogs.ValidCountry(cc) || !(n > 0) {
						t.Fatalf("国 %q %v", cc, n)
					}
					foreign, sum = foreign || cc != "JP", sum+n
				}
				if sum != h.Sources {
					t.Fatalf("送り元 %+v", h)
				}
				switch p[2] {
				case "requests":
					ok = h.Requests > float64(u.MaxRequests)
				case "writes":
					ok = u.MaxWrites != nil && h.Writes != nil && *h.Writes > float64(*u.MaxWrites)
				case "foreign":
					ok = foreign
				}
				if !ok {
					t.Fatalf("%s %+v", o.Key, h)
				}
			}
			if _, err := json.Marshal(o.Data); err != nil {
				t.Fatal(err)
			}
		}
	})
}
