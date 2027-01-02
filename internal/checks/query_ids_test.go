package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// user_id_enumeration の query の番号の判定 (query_ids。ADR 0169)。値はすべて架空。

const (
	qIP  = "198.51.100.9"
	qKey = "hourly|waf|" + qIP + "|" + idDay + "|message_new"
)

func queryIDConfig(line float64) config.Checks {
	c := config.DefaultChecks()
	c.SignupWAF = config.SignupWAF{Sources: []string{"waf"}, CreationPaths: []string{"/users"}}
	c.UserIDEnumeration.QueryEndpoints = []config.QueryIDEndpoint{{Name: "message_new", Param: "recipient_id", MinDistinct: line,
		Entries: []config.Endpoint{{Method: "GET", Path: "/messages/new"}}}}
	return c
}

type querySeed struct {
	st *store.Dir
	t  *testing.T
}

func (s querySeed) put(date, metric, key string, v float64) {
	s.t.Helper()
	if err := s.st.UpsertMetric(context.Background(), record.Metric{Date: date, Source: "waf", From: record.KindWAFSignup, Metric: metric, Key: key, Value: v}); err != nil {
		s.t.Fatal(err)
	}
}

// read は date の 24 時間を読んだ印を置く。
func (s querySeed) read(date string, mark float64) {
	for h := range 24 {
		s.put(date, cwlogs.MetricQueryIDsPartRead, fmt.Sprintf("%02d:00|60|message_new", h), mark)
	}
	s.put(date, cwlogs.MetricQueryIDRequests, "message_new|all", 10)
	s.put(date, cwlogs.MetricQueryIDRequests, "message_new|malformed", 1)
}

func (s querySeed) part(date, hm, ip string, ids, stopped float64, first, last int) {
	start, err := time.Parse("2006-01-02 15:04", date+" "+hm)
	if err != nil {
		s.t.Fatal(err)
	}
	for f, v := range map[string]float64{"n": ids, "rq": ids * 2, "bad": 1, "stop": stopped, "first": float64(start.Add(time.Duration(first) * time.Minute).Unix()),
		"last": float64(start.Add(time.Duration(last)*time.Minute + 59*time.Second).Unix())} {
		s.put(date, cwlogs.MetricQueryIDsPart, ip+"|"+hm+"|60|"+f+"|message_new", v)
	}
}

func evalQueryIDs(t *testing.T, c config.Checks, st *store.Dir, al *allowlist.List) (map[string]Observation, string) {
	t.Helper()
	ch, _ := NewRegistryFor(c).Get(userIDEnumerationName)
	obs, notes, err := ch.(UserIDEnumeration).EvaluateWithNotes(t.Context(), st, appWindow, al)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Observation{}
	for _, o := range obs {
		out[o.Key] = o
	}
	return out, strings.Join(notes, "\n")
}

func TestQueryIDsJudge(t *testing.T) {
	type p struct {
		hm          string
		ids, stop   float64
		first, last int
	}
	for _, x := range []struct {
		name  string
		parts []p
		want  bool
	}{
		{"1 つの部品で届く", []p{{"03:00", 20, 0, 0, 50}}, true},
		{"届かない", []p{{"03:00", 19, 0, 0, 50}}, false},
		{"止めた分は線に足さない", []p{{"03:00", 19, 500, 0, 50}}, false},
		{"止めた分だけ", []p{{"03:00", 0, 500, 0, 50}}, false},
		{"上限だけで届く (正時をまたぐ)", []p{{"03:00", 12, 0, 40, 59}, {"04:00", 12, 0, 0, 10}}, true},
		{"60 分離れた部品は足さない", []p{{"03:00", 12, 0, 0, 5}, {"04:00", 12, 0, 30, 40}}, false},
		// 分の単位なので、広い側 (窓に入る側) に倒す: 03:05:59 と 04:05:00 は 60 分未満
		{"分の端は窓に入る側に倒す", []p{{"03:00", 12, 0, 0, 5}, {"04:00", 12, 0, 5, 40}}, true},
	} {
		t.Run(x.name, func(t *testing.T) {
			s := querySeed{newStore(t), t}
			s.read(idPrev, 0)
			s.read(idDay, 0)
			for _, v := range x.parts {
				s.part(idDay, v.hm, qIP, v.ids, v.stop, v.first, v.last)
			}
			obs, notes := evalQueryIDs(t, queryIDConfig(20), s.st, nil)
			o, ok := obs[qKey]
			if ok != x.want || len(obs) > 1 || ok && o.Severity != Medium {
				t.Fatalf("%+v", obs)
			}
			if notes != "" {
				t.Fatalf("全部読んだ日に注記: %s", notes)
			}
		})
	}
}

func TestQueryIDsData(t *testing.T) {
	s := querySeed{newStore(t), t}
	s.read(idDay, 0)
	s.part(idDay, "03:00", qIP, 25, 3, 40, 59)
	s.part(idDay, "04:00", qIP, 10, 0, 0, 20)
	obs, _ := evalQueryIDs(t, queryIDConfig(20), s.st, nil)
	o := obs[qKey]
	wantTrial(t, o, map[string]float64{"ids_min": 25, "ids_max": 35, "line": 20})
	b, err := json.Marshal(o.Data)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"by_part":[{"hour":"2026-10-21T03:00:00Z","minutes":60,"ids":25,"requests":50,"malformed":1,"stopped":3,"first_time":"2026-10-21T03:40:00Z","last_time":"2026-10-21T03:59:00Z"},` +
		`{"hour":"2026-10-21T04:00:00Z","minutes":60,"ids":10,"requests":20,"malformed":1,"stopped":0,"first_time":"2026-10-21T04:00:00Z","last_time":"2026-10-21T04:20:00Z"}],` +
		`"date":"2026-10-21","endpoint":"message_new","hours":["2026-10-21T03:00:00Z","2026-10-21T04:00:00Z"],"ip":"198.51.100.9","param":"recipient_id","reasons":["above_hourly_line"],"source":"waf","subject":"ip",` +
		`"window":{"approx":true,"first_time":"2026-10-21T03:40:00Z","ids_max":35,"ids_min":25,"last_time":"2026-10-21T04:20:00Z","min_distinct":20,"parts":2,"requests":70}}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
	if !strings.Contains(o.Summary, "25〜35 の異なる番号") {
		t.Fatal(o.Summary)
	}
}

func TestQueryIDsAllowlist(t *testing.T) {
	s := querySeed{newStore(t), t}
	s.read(idDay, 0)
	s.part(idDay, "03:00", qIP, 25, 0, 0, 50)
	al, err := allowlist.Parse([]byte("source_ips:\n  - { cidr: 198.51.100.0/24, note: office }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if obs, _ := evalQueryIDs(t, queryIDConfig(20), s.st, al); len(obs) != 0 {
		t.Fatalf("source_ips の送り元を出した: %+v", obs)
	}
}

// 分からない部品は 0 件と言わない。
func TestQueryIDsNotes(t *testing.T) {
	for _, x := range []struct {
		name string
		seed func(querySeed)
		want string
	}{
		{"まだ読んでいない", func(querySeed) {}, "まだ読んでいない"},
		{"書く前に読んだ部品", func(s querySeed) {
			s.read(idDay, cwlogs.QueryIDsUndefined)
			s.part(idDay, "03:00", qIP, 25, 0, 0, 50) // 前の名前で数えた値は読まない
		}, "今の口と名前で読んでいない"},
		{"上限で切れた", func(s querySeed) { s.read(idDay, cwlogs.QueryIDsCut) }, "行の上限"},
		{"欠けた時 (窓は前の日の途中から。前の日の 24 時間と、間の 4 時間)", func(s querySeed) {
			s.put(idDay, cwlogs.MetricQueryIDsPartRead, "00:00|60|message_new", 0)
			s.put(idDay, cwlogs.MetricQueryIDsPartRead, "05:00|60|message_new", 0)
		}, "読んでいない部品が 1680 分"},
		{"落とした送り元", func(s querySeed) {
			s.read(idDay, 0)
			s.put(idDay, cwlogs.MetricQueryIDsPartCut, "03:00|60|message_new", 15)
		}, "store_top"},
		{"1 つも無い", func(s querySeed) {
			s.read(idDay, 0)
			s.put(idDay, cwlogs.MetricQueryIDRequests, "message_new|all", 0)
			s.put(idDay, cwlogs.MetricQueryIDRequests, "message_new|malformed", 0)
		}, "0 件とはみなさない"},
		{"形の違う値ばかり", func(s querySeed) {
			s.read(idDay, 0)
			s.put(idDay, cwlogs.MetricQueryIDRequests, "message_new|malformed", 10)
		}, "番号の形"},
	} {
		s := querySeed{newStore(t), t}
		x.seed(s)
		obs, notes := evalQueryIDs(t, queryIDConfig(20), s.st, nil)
		if len(obs) != 0 || !strings.Contains(notes, x.want) {
			t.Errorf("%s: %v %q", x.name, obs, notes)
		}
	}
}

// 前の日の終わりの部品は、次の日の run も評価し、窓は始まりの日に数える (ADR 0147)。
func TestQueryIDsMidnight(t *testing.T) {
	s := querySeed{newStore(t), t}
	s.read(idPrev, 0)
	s.read(idDay, 0)
	s.part(idPrev, "23:00", qIP, 12, 0, 30, 59)
	s.part(idDay, "00:00", qIP, 12, 0, 0, 20)
	ch, _ := NewRegistryFor(queryIDConfig(20)).Get(userIDEnumerationName)
	at := time.Date(2026, 10, 21, 1, 30, 0, 0, time.UTC)
	obs, err := ch.Evaluate(t.Context(), s.st, collect.Window{From: at.Add(-time.Hour), To: at}, nil)
	if err != nil || len(obs) != 1 || obs[0].Key != "hourly|waf|"+qIP+"|"+idPrev+"|message_new" {
		t.Fatalf("%v %+v", err, obs)
	}
}

// 要る記録: query_ids だけなら WAF のログだけ。アプリの判定と両方なら、WAF は取れなくてもアプリの判定を止めない。
func TestQueryIDsNeeds(t *testing.T) {
	c := queryIDConfig(20)
	get := func() UserIDEnumeration {
		ch, _ := NewRegistryFor(c).Get(userIDEnumerationName)
		return ch.(UserIDEnumeration)
	}
	if u := get(); fmt.Sprint(u.Needs()) != fmt.Sprint([]record.Kind{record.KindWAFSignup}) || u.OptionalNeeds() != nil || u.Disabled() != "" || u.Cadence() != Daily {
		t.Fatalf("%v %v %q", u.Needs(), u.OptionalNeeds(), u.Disabled())
	}
	c.UserIDEnumeration.Sources = []string{"app"}
	if u := get(); fmt.Sprint(u.Needs()) != fmt.Sprint([]record.Kind{record.KindHTTPUser}) || fmt.Sprint(u.OptionalNeeds()) != fmt.Sprint([]record.Kind{record.KindWAFSignup}) {
		t.Fatalf("%v %v", u.Needs(), u.OptionalNeeds())
	}
}

// FuzzQueryIDsEvaluate はストアの値 (信用しない) を判定に渡す。守る規則:
//   - Key は hourly|<ソース>|<IP>|<日>|<口> で、口は設定に書いた物だけ
//   - 重大度は medium だけ。下限は上限以下、上限は線以上
//   - 今の設定で読んだ印の無い部品の値では、何も報告しない
//   - data は JSON に書ける
func FuzzQueryIDsEvaluate(f *testing.F) {
	f.Add(qIP+"|03:00|60|n|message_new", 30.0, "03:00|60|message_new", 0.0, qIP+"|03:00|60|first|message_new", 1.0)
	f.Add("2001:db8::1|03:15|15|n|message_new", 1e300, "03:15|15|message_new", 1.0, "|||||", -1.0)
	f.Add("user:42|03:00|60|n|message_new", 30.0, "03:00|60|other", 2.0, qIP+"|03:00|60|n|other", 99.0)
	f.Fuzz(func(t *testing.T, key string, v float64, readKey string, mark float64, key2 string, v2 float64) {
		if v != v || v2 != v2 || mark != mark {
			return // ストアは NaN を受け取らない
		}
		m := func(metric, k string, x float64) record.Metric {
			return record.Metric{Date: idDay, Source: "waf", From: record.KindWAFSignup, Metric: metric, Key: k, Value: x}
		}
		c := queryIDConfig(20)
		marks := queryIDMarks([]record.Metric{m(cwlogs.MetricQueryIDsPartRead, readKey, mark)}, "message_new")
		parts := loadQueryIDParts([]record.Metric{m(cwlogs.MetricQueryIDsPart, key, v), m(cwlogs.MetricQueryIDsPart, key2, v2)}, "message_new", marks)
		if mark != 0 && mark != 1 && int(mark) != 0 && int(mark) != 1 && len(parts) != 0 {
			t.Fatalf("読んだ印の無い部品を読んだ: %v", parts)
		}
		u := UserIDEnumeration{userProbeBase{All: c}}
		for k, ps := range parts {
			var list []cwlogs.UserIDPart
			for _, p := range ps {
				list = append(list, p.UserIDPart)
			}
			for _, w := range cwlogs.UserIDWindows(list) {
				if w.Upper < 20 {
					continue
				}
				k.day = idDay
				o := u.observeQueryIDs(c.UserIDEnumeration.QueryEndpoints[0], k, []cwlogs.UserIDWin{w}, ps, 0, nil)
				f := strings.Split(o.Key, "|")
				if len(f) != 5 || f[0] != "hourly" || f[1] != "waf" || f[3] != idDay || f[4] != "message_new" || o.Severity != Medium {
					t.Fatalf("%+v", o)
				}
				if _, err := netip.ParseAddr(f[2]); err != nil {
					t.Fatalf("送り元でない Key: %q", o.Key)
				}
				win := o.Data["window"].(map[string]any)
				if win["ids_min"].(float64) > win["ids_max"].(float64) {
					t.Fatalf("%v", win)
				}
				if _, err := json.Marshal(o.Data); err != nil {
					t.Fatal(err)
				}
			}
		}
	})
}
