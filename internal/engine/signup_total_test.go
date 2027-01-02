package engine

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/record"
)

// signup_burst.total_surge (ADR 0176): クエリ A の部品の行だけで、登録の全体の急な増えを知らせる (収集 → 日の値 → 判定)。
// クエリの本数も文も、書かないときと同じ。値はすべて架空。実 AWS には接続しない。

const signupTotalOn = "\n    total_surge: { window: 1h, factor: 3, min_count: 20 }"

// signupTotalEvents は、日と正時をまたぐ 2 つの増え。送り元は 1 件ずつ変わり、行の順は要求ごとに入れ替わる。
func signupTotalEvents() []cwlogstest.Event {
	l, n := &newAccountLog{}, 0
	wave := func(at time.Time, count int, every time.Duration) {
		for i := range count {
			n++
			l.ip = fmt.Sprintf("10.%d.0.1", n)
			l.signup(at.Add(time.Duration(i)*every), 1000+n)
		}
	}
	wave(surgeTime(20, 23, 20), 25, time.Minute)
	wave(surgeTime(21, 5, 5), 30, time.Minute)
	wave(surgeTime(21, 9, 0), 19, time.Minute) // 下限に足りない
	return l.ev
}

func signupTotalRun(t *testing.T, parts, total, profile string, from, to time.Time, step time.Duration) (string, []string, []string) {
	t.Helper()
	src := strings.Replace(activitySource, "      signup:\n", followupAuth, 1)
	if parts != "" {
		src = strings.Replace(src, "    kind: cloudwatch-logs\n", "    kind: cloudwatch-logs\n    parts: "+parts+"\n", 1)
	}
	if strings.Contains(total, "user_id_enumeration") {
		src += "    path_ids: { segments: ['[0-9]{1,20}'], max_segments: 8 }\n"
	}
	h := newHarnessWith(t, src, "  s1h: { window: 1h, checks: [signup_burst] }\n  s24h: { window: 24h, checks: [signup_burst] }\n"+
		"checks:\n  login_signup_stop: { signup_sources: [web] }\n  signup_burst:\n    sources: [web]"+total+"\n")
	if strings.Contains(total, "ip_orgs") {
		writeOrgs(t, h, "2026-10")
	}
	h.logs.On("stats", (&cwlogstest.Sim{Events: signupTotalEvents()}).Response(nil))
	h.now = from
	e := h.open(t)
	length := 60
	if parts != "" {
		length = 15
	}
	for d := -8; d < 20; d++ { // 平常は 1 時間に 4 件
		for m := 0; m < 24*60; m += length {
			if err := e.Store().UpsertMetric(t.Context(), record.Metric{Date: surgeTime(d, 0, 0).Format("2006-01-02"), Source: "web", From: record.KindHTTPSignup, Metric: cwlogs.MetricSignupOKPart,
				Key: fmt.Sprintf("*|%02d:%02d|%d", m/60, m%60, length), Value: float64(length) / 15}); err != nil {
				t.Fatal(err)
			}
		}
	}
	told, last := map[string]string{}, map[string]string{}
	var notes []string
	for at := from; !at.After(to); at = at.Add(step) {
		h.now = at
		r, err := e.Run(context.Background(), profile)
		if err != nil {
			t.Fatal(err)
		}
		notes = r.Report.Coverage.Notes
		fs := r.Report.Findings
		for class, list := range map[string]any{"new": fs.New, "changed": fs.Changed, "recurred": fs.Recurred, "": fs.StillOpen} {
			l := reflect.ValueOf(list)
			for i := range l.Len() {
				f := l.Index(i)
				key, data := f.FieldByName("Key").String(), f.FieldByName("Data").Interface().(map[string]any)
				if !strings.HasPrefix(key, "total=") {
					continue
				}
				if class != "" {
					told[key] += " " + class + ":" + f.FieldByName("Severity").String()
				}
				last[key] = fmt.Sprintf(" %v %v %v件 送り元%v", data["hours"], data["window_start"], data["count"], data["sources_max"])
				if data["countries"] != nil {
					last[key] += fmt.Sprintf(" %v %v", data["origin"], data["origin_unknown"])
				}
			}
		}
	}
	var out []string
	for k, v := range told {
		out = append(out, k+v+last[k])
	}
	sort.Strings(out)
	return strings.Join(out, "\n"), h.logs.Queries(), notes
}

// 回し方を変えても、同じ読みの単位なら同じ指摘が 1 度ずつ出る。15 分の部品では、正時をまたぐ窓も数える。
func TestSignupTotalSameForAnySchedule(t *testing.T) {
	hour := "total=web|2026-10-20 new:medium [23] 2026-10-20T23:00:00Z 25件 送り元25\ntotal=web|2026-10-21 new:medium [05] 2026-10-21T05:00:00Z 30件 送り元30"
	quarter := "total=web|2026-10-20 new:medium [22 23] 2026-10-20T22:45:00Z 25件 送り元25\ntotal=web|2026-10-21 new:medium [04 05] 2026-10-21T05:00:00Z 30件 送り元30"
	for _, x := range []struct {
		name, parts, profile string
		from, to             time.Time
		step                 time.Duration
		want                 string
	}{
		{"1 時間ごと", "", "s1h", surgeTime(20, 20, 30), surgeTime(21, 14, 30), time.Hour, hour},
		{"6 時間ごと", "", "s1h", surgeTime(20, 20, 30), surgeTime(21, 20, 30), 6 * time.Hour, hour},
		{"日次", "", "s24h", surgeTime(20, 20, 30), surgeTime(22, 20, 30), 24 * time.Hour, hour},
		{"遅れて 1 度", "", "s24h", surgeTime(20, 20, 30), surgeTime(21, 18, 30), 22 * time.Hour, hour},
		{"15 分の部品を 15 分ごと", "15m", "s1h", surgeTime(20, 21, 0), surgeTime(21, 12, 15), 15 * time.Minute, quarter},
		{"15 分の部品を 1 時間ごと", "15m", "s1h", surgeTime(20, 21, 0), surgeTime(21, 13, 0), time.Hour, quarter},
	} {
		t.Run(x.name, func(t *testing.T) {
			if got, _, notes := signupTotalRun(t, x.parts, signupTotalOn, x.profile, x.from, x.to, x.step); got != x.want {
				t.Errorf("got\n%s\nwant\n%s\n注記 %v", got, x.want, notes)
			}
		})
	}
}

// 書かなければ指摘も注記も出ない。書いても、クエリの本数と文は変わらない。
func TestSignupTotalKeepsQueries(t *testing.T) {
	from, to := surgeTime(21, 0, 30), surgeTime(21, 7, 30)
	off, q1, notes := signupTotalRun(t, "", "", "s1h", from, to, time.Hour)
	on, q2, _ := signupTotalRun(t, "", signupTotalOn, "s1h", from, to, time.Hour)
	if off != "" || strings.Contains(strings.Join(notes, ""), "急な増え") || on == "" || !slices.Equal(q1, q2) {
		t.Errorf("off %q %v\non %q\nクエリは同じ %v", off, notes, on, slices.Equal(q1, q2))
	}
}

// 国外の割合 (ADR 0179): ほかのチェックのために残した登録の送り元から出す。回し方を変えても同じ数で、クエリは 1 文字も変わらない。
// 残していない監査では「分からない」と出す。表の国は、送り元の 1〜4・7 が JP、5 が US、6 が FR で、8 からは分からない。
func TestSignupTotalOriginEndToEnd(t *testing.T) {
	const ids = "\n  user_id_enumeration: { sources: [web], hourly: { min_distinct: 40, new_user_min_distinct: 15, new_user_within: 7d } }"
	on := strings.Replace(signupTotalOn, " }", ", countries: [JP] }", 1)
	const orgs = "\nip_orgs: ip-orgs.tsv"
	from, to := surgeTime(20, 20, 30), surgeTime(21, 14, 30)
	origin := "{2 5 18 0.286}"
	for _, x := range []struct {
		name, parts, profile string
		step                 time.Duration
		hour                 string
	}{{"1 時間ごと", "", "s1h", time.Hour, "[23]"}, {"6 時間ごと", "", "s1h", 6 * time.Hour, "[23]"}, {"日次", "", "s24h", 18 * time.Hour, "[23]"}, {"15 分の部品", "15m", "s1h", time.Hour, "[22 23]"}} {
		t.Run(x.name, func(t *testing.T) {
			got, _, notes := signupTotalRun(t, x.parts, on+ids+orgs, x.profile, from, to, x.step)
			if !strings.Contains(got, "total=web|2026-10-20 new:medium "+x.hour) || !strings.Contains(got, "&"+origin) && !strings.Contains(got, "foreign_share:0.286") || !strings.Contains(got, "<nil> no_country") {
				t.Errorf("%s\n%v", got, notes)
			}
		})
	}
	_, q1, _ := signupTotalRun(t, "", signupTotalOn+ids, "s1h", from, to, time.Hour)
	_, q2, _ := signupTotalRun(t, "", on+ids+orgs, "s1h", from, to, time.Hour)
	if !slices.Equal(q1, q2) {
		t.Error("クエリが変わった")
	}
	got, _, notes := signupTotalRun(t, "", on+orgs, "s1h", from, to, time.Hour)
	if strings.Count(got, "<nil> no_signup_ids") != 2 || !strings.Contains(strings.Join(notes, "\n"), "作った ID と送り元を残していない") {
		t.Errorf("%s\n%v", got, notes)
	}
}

// doctor: 国外の割合だけが使う国の表は、期限でなく古さを知らせる (ADR 0179)。
func TestDoctorSignupTotalOrgs(t *testing.T) {
	h := newHarnessWith(t, strings.Replace(activitySource, "      signup:\n", followupAuth, 1), "  s1h: { window: 1h, checks: [signup_burst] }\nchecks:\n  login_signup_stop: { signup_sources: [web] }\n"+
		"  signup_burst:\n    sources: [web]"+strings.Replace(signupTotalOn, " }", ", countries: [JP] }", 1)+"\nip_orgs: ip-orgs.tsv\n")
	for month, want := range map[string]string{"2026-10": DoctorOK + " DB-IP Lite 2026-10", "2026-08": DoctorWarn + " DB-IP Lite 2026-08 は 81 日たっている。signup_burst が"} {
		writeOrgs(t, h, month)
		var got []string
		for _, r := range Doctor(t.Context(), h.cfg, h.deps, time.Hour).Rows {
			if r.Item == "ip_orgs" {
				got = append(got, r.Status+" "+r.Detail)
			}
		}
		if len(got) != 1 || !strings.HasPrefix(got[0], want) {
			t.Errorf("%s: %v", month, got)
		}
	}
}
