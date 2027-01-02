package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// user_id_enumeration の毎時の判定 (hourly。ADR 0164)。値はすべて架空 (利用者は user:42、型は /orders/:id)。実 AWS には接続しない (cwlogstest.Sim)。

const (
	idDay  = "2026-10-21"
	idPrev = "2026-10-20"
	idTpl  = "/orders/:id"
	idKey  = "hourly|app|user:42|" + idDay + "|" + idTpl
)

func idHourConfig(min float64) config.Checks {
	c := probeConfig()
	c.UserIDEnumeration.Hourly = config.UserIDHourly{MinDistinct: min}
	return c
}

// idSeed は時の部品で作った日の値を置く。
type idSeed struct{ metricSeed }

func (s idSeed) from(kind record.Kind, date, metric, key string, v float64) {
	s.t.Helper()
	if err := s.st.UpsertMetric(context.Background(), record.Metric{Date: date, Source: "app", From: kind, Metric: metric, Key: key, Value: v}); err != nil {
		s.t.Fatal(err)
	}
}

func (s idSeed) put(date, metric, key string, v float64) {
	s.t.Helper()
	s.from(record.KindHTTPUserIDs, date, metric, key, v)
}

// day は 24 時間を全部読んだ日の値 (利用者 → 日の異なる ID の数)。型は idTpl。
func (s idSeed) day(date string, ids map[string]float64) {
	s.put(date, cwlogs.MetricUserProbeDays, cwlogs.UserProbeIDsHourly, 24)
	s.put(date, cwlogs.MetricUserProbeDays, cwlogs.UserProbeIDsHourlyFull, 1)
	for h := 0; h < 24; h++ {
		s.put(date, cwlogs.MetricUserIDsPartRead, fmt.Sprintf("%02d:00|60", h), 0)
	}
	mx := 0.0
	for u, v := range ids {
		s.put(date, cwlogs.MetricUserIDs, u+"|"+idTpl, v)
		mx = max(mx, v)
	}
	s.put(date, cwlogs.MetricUserIDsDist, idTpl+"|max", mx)
}

// history は 10-06〜10-19 のふだんの日 (いちばん多い利用者が 1 日 10 件)。
func (s idSeed) history() {
	for d := 6; d <= 19; d++ {
		s.day(fmt.Sprintf("2026-10-%02d", d), map[string]float64{"user:40": 10})
	}
}

// part は (利用者, idTpl) の部品の値。first・last は部品の始まりからの分。
func (s idSeed) part(date, hm, user string, minutes int, ids, ok, denied float64, first, last int) {
	start, err := time.Parse("2006-01-02 15:04", date+" "+hm)
	if err != nil {
		s.t.Fatal(err)
	}
	for f, v := range map[string]float64{"n": ids, "ok": ok, "dn": denied, "rq": ids, "first": float64(start.Add(time.Duration(first) * time.Minute).Unix()),
		"last": float64(start.Add(time.Duration(last) * time.Minute).Unix())} {
		s.put(date, cwlogs.MetricUserIDsPart, fmt.Sprintf("%s|%s|%d|%s|%s", user, hm, minutes, f, idTpl), v)
	}
	s.put(date, cwlogs.MetricUserIDsPartRead, fmt.Sprintf("%s|%d", hm, minutes), 0)
}

func hourlyOnly(obs map[string]Observation) map[string]Observation {
	out := map[string]Observation{}
	for k, o := range obs {
		if strings.HasPrefix(k, "hourly|") {
			out[k] = o
		}
	}
	return out
}

func TestUserIDHourSeverity(t *testing.T) {
	type p struct {
		hm             string
		ids, ok, dn    float64
		first, last, m int
	}
	for _, x := range []struct {
		name    string
		parts   []p
		want    Severity // 空なら報告しない
		reasons string
	}{
		{"1 つの部品で線に届き、拒否に成功が混ざる", []p{{"03:00", 40, 2, 38, 0, 50, 60}}, High, "above_hourly_line,success_amid_denied"},
		{"拒否だけ", []p{{"03:00", 40, 0, 40, 0, 50, 60}}, Medium, "above_hourly_line"},
		{"成功だけ", []p{{"03:00", 40, 40, 0, 0, 50, 60}}, Medium, "above_hourly_line,success_only"},
		{"拒否が high_min_denied に届かない", []p{{"03:00", 40, 31, 9, 0, 50, 60}}, Medium, "above_hourly_line,success_only"},
		{"線に届かない", []p{{"03:00", 39, 1, 38, 0, 59, 60}}, "", ""},
		{"上限だけで届く (正時をまたぐ)", []p{{"03:00", 25, 1, 24, 40, 59, 60}, {"04:00", 25, 0, 25, 0, 20, 60}}, Medium, "above_hourly_line,success_only"},
		{"隣の部品でも 60 分離れていれば足さない", []p{{"03:00", 25, 1, 24, 0, 5, 60}, {"04:00", 25, 0, 25, 30, 50, 60}}, "", ""},
		// 重さを下げる条件 (上限だけ) があっても、印が重なれば high のまま
		{"上限だけで届く窓があっても、下限で届く部品に拒否と成功が混ざれば high", []p{{"03:00", 25, 0, 25, 40, 59, 60}, {"04:00", 45, 1, 44, 0, 50, 60}}, High, "above_hourly_line,success_amid_denied"},
		{"成功が隣の部品に在っても high", []p{{"03:00", 45, 0, 45, 10, 59, 60}, {"04:00", 3, 3, 0, 0, 5, 60}}, High, "above_hourly_line,success_amid_denied"},
		{"15 分の部品", []p{{"03:00", 20, 0, 20, 0, 14, 15}, {"03:15", 20, 0, 20, 0, 14, 15}}, Medium, "above_hourly_line"},
	} {
		t.Run(x.name, func(t *testing.T) {
			s := idSeed{metricSeed{newStore(t), t}}
			for _, v := range x.parts {
				s.part(idDay, v.hm, "user:42", v.m, v.ids, v.ok, v.dn, v.first, v.last)
			}
			obs, _ := evalProbe(t, userIDEnumerationName, idHourConfig(40), s.st)
			if x.want == "" {
				if len(obs) != 0 {
					t.Fatalf("%+v", obs)
				}
				return
			}
			o, ok := obs[idKey]
			if !ok || len(obs) != 1 || o.Severity != x.want || strings.Join(o.Data["reasons"].([]string), ",") != x.reasons {
				t.Fatalf("%+v", obs)
			}
		})
	}
}

func TestUserIDHourData(t *testing.T) {
	s := idSeed{metricSeed{newStore(t), t}}
	s.part(idDay, "03:00", "user:42", 60, 45, 0, 45, 40, 59)
	s.part(idDay, "04:00", "user:42", 60, 25, 2, 23, 0, 20)
	s.part(idDay, "06:00", "user:42", 60, 5, 5, 0, 0, 20) // 線に届く窓に掛からない部品は data に載せない
	obs, _ := evalProbe(t, userIDEnumerationName, idHourConfig(40), s.st)
	o := obs[idKey]
	wantTrial(t, o, map[string]float64{"ids_min": 45, "ids_max": 70, "line": 40, "ids_denied_min": 45, "high_min_denied": 10})
	b, err := json.Marshal(o.Data)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"by_part":[{"hour":"2026-10-21T03:00:00Z","minutes":60,"ids":45,"ids_ok":0,"ids_denied":45,"requests":45,"first_time":"2026-10-21T03:40:00Z","last_time":"2026-10-21T03:59:00Z"},` +
		`{"hour":"2026-10-21T04:00:00Z","minutes":60,"ids":25,"ids_ok":2,"ids_denied":23,"requests":25,"first_time":"2026-10-21T04:00:00Z","last_time":"2026-10-21T04:20:00Z"}],` +
		`"date":"2026-10-21","high_min_denied":10,"hours":["2026-10-21T03:00:00Z","2026-10-21T04:00:00Z"],"reasons":["above_hourly_line","success_amid_denied"],"source":"app","template":"/orders/:id",` +
		`"user":{"id":"42","kind":"user"},"window":{"approx":true,"first_time":"2026-10-21T03:40:00Z","ids_denied_max":68,"ids_denied_min":45,"ids_max":70,"ids_min":45,"ids_ok_min":2,"last_time":"2026-10-21T04:20:00Z","min_distinct":40,"parts":2}}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
	if !strings.Contains(o.Summary, "45〜70 の異なる ID") {
		t.Fatal(o.Summary)
	}
}

// 前の日の終わりの部品は、次の日の run も評価する。日をまたぐ窓は始まりの日に数える (ADR 0147)。
func TestUserIDHourMidnight(t *testing.T) {
	s := idSeed{metricSeed{newStore(t), t}}
	s.part(idPrev, "23:00", "user:42", 60, 30, 0, 30, 30, 59)
	s.part(idDay, "00:00", "user:42", 60, 30, 0, 30, 0, 20)
	ch, _ := probeRegistry(idHourConfig(40)).Get(userIDEnumerationName)
	at := time.Date(2026, 10, 21, 1, 30, 0, 0, time.UTC) // 窓は 21 日の 00:30 から
	obs, err := ch.Evaluate(t.Context(), s.st, collect.Window{From: at.Add(-time.Hour), To: at}, &allowlist.List{})
	if err != nil || len(obs) != 1 || obs[0].Key != "hourly|app|user:42|"+idPrev+"|"+idTpl {
		t.Fatalf("%v %+v", err, obs)
	}
}

func TestUserIDHourExcludeTemplates(t *testing.T) {
	s := idSeed{metricSeed{newStore(t), t}}
	s.history()
	s.part(idDay, "03:00", "user:42", 60, 400, 2, 380, 0, 50)
	s.put(idDay, cwlogs.MetricUserIDs, "user:42|"+idTpl, 400)
	s.day(idPrev, nil)
	c := idHourConfig(40)
	c.UserIDEnumeration.ExcludeTemplates = []string{"/orders/*"}
	if obs, _ := evalProbe(t, userIDEnumerationName, c, s.st); len(obs) != 0 {
		t.Fatalf("外した型を報告した: %+v", obs)
	}
}

// 毎時の重大度が日の重大度以上のときだけ、日の判定からその型を外す (ADR 0164 の 4 節)。
func TestUserIDHourAndDaily(t *testing.T) {
	seed := func(t *testing.T, ids, ok, denied float64) idSeed {
		s := idSeed{metricSeed{newStore(t), t}}
		s.history()
		s.day(idPrev, nil)
		for m, v := range map[string]float64{cwlogs.MetricUserIDs: ids, cwlogs.MetricUserIDsOK: ok, cwlogs.MetricUserIDsDenied: denied} {
			s.put(idDay, m, "user:42|"+idTpl, v)
		}
		return s
	}
	t.Run("毎時 medium・日 high なら high が残る", func(t *testing.T) {
		s := seed(t, 80, 3, 77)
		s.part(idDay, "03:00", "user:42", 60, 40, 0, 40, 0, 50) // 拒否だけ
		obs, _ := evalProbe(t, userIDEnumerationName, idHourConfig(40), s.st)
		if keysOf(obs) != idKey+",user:42" || obs[idKey].Severity != Medium || obs["user:42"].Severity != High {
			t.Fatalf("%+v", obs)
		}
	})
	t.Run("同じ重さなら日の判定からは出さない", func(t *testing.T) {
		s := seed(t, 80, 3, 77)
		s.part(idDay, "03:00", "user:42", 60, 40, 3, 37, 0, 50)
		if obs, _ := evalProbe(t, userIDEnumerationName, idHourConfig(40), s.st); keysOf(obs) != idKey || obs[idKey].Severity != High {
			t.Fatalf("%+v", obs)
		}
	})
	t.Run("ほかの型が残れば、日の判定も出す", func(t *testing.T) {
		s := seed(t, 80, 3, 77)
		s.part(idDay, "03:00", "user:42", 60, 40, 3, 37, 0, 50)
		s.put(idDay, cwlogs.MetricUserIDs, "user:42|/invoices/:id", 60)
		obs, _ := evalProbe(t, userIDEnumerationName, idHourConfig(40), s.st)
		if keysOf(obs) != idKey+",user:42" {
			t.Fatalf("%+v", obs)
		}
		tpls := obs["user:42"].Data["templates"].([]map[string]any)
		if len(tpls) != 1 || tpls[0]["template"] != "/invoices/:id" || tpls[0]["approx"] != true {
			t.Fatalf("%+v", tpls)
		}
	})
	t.Run("ほかの検査の related は、毎時で出した日も数える", func(t *testing.T) {
		s := seed(t, 80, 3, 77)
		s.part(idDay, "03:00", "user:42", 60, 40, 3, 37, 0, 50)
		userCollected(s.metricSeed, 14)
		s.from(record.KindHTTPUser, idDay, cwlogs.MetricUserDenied, "user:42", 77)
		obs, _ := evalProbe(t, userDeniedName, idHourConfig(40), s.st)
		if fmt.Sprint(obs["user:42"].Data["related"]) != "["+userIDEnumerationName+"]" {
			t.Fatalf("%+v", obs)
		}
	})
}

// idRun は観測を Diff に渡し、知らせる分類 (new・changed・recurred) の Key と finding を返す。
func idRun(t *testing.T, st *store.Dir, c config.Checks, at time.Time, id func() string) (notified []string, all map[string]Result) {
	t.Helper()
	ch, _ := probeRegistry(c).Get(userIDEnumerationName)
	w := collect.Window{From: at.Add(-time.Hour), To: at}
	obs, err := ch.Evaluate(t.Context(), st, w, &allowlist.List{})
	if err != nil {
		t.Fatal(err)
	}
	return idDiff(t, st, ch, obs, w, at, id)
}

// 毎時の判定が後から上がっても、日の判定の同じ型が出たり消えたりして二度知らせない。
func TestUserIDHourNotifiesOnce(t *testing.T) {
	s := idSeed{metricSeed{newStore(t), t}}
	s.history()
	s.day(idPrev, nil)
	c, id := idHourConfig(40), seqID()
	daily := func(ids, ok, dn float64) {
		for m, v := range map[string]float64{cwlogs.MetricUserIDs: ids, cwlogs.MetricUserIDsOK: ok, cwlogs.MetricUserIDsDenied: dn} {
			s.put(idDay, m, "user:42|"+idTpl, v)
		}
	}
	at := func(h int) time.Time { return time.Date(2026, 10, 21, h, 5, 0, 0, time.UTC) }
	step := func(name string, h int, want string) map[string]Result {
		t.Helper()
		got, all := idRun(t, s.st, c, at(h), id)
		if strings.Join(got, ",") != want {
			t.Fatalf("%s: 知らせた %v, want %q", name, got, want)
		}
		return all
	}
	// 04:05 まで: 1 時間に 20 ずつで日の和が 60 → 日の判定 medium
	s.part(idDay, "01:00", "user:42", 60, 20, 0, 20, 0, 5)
	s.part(idDay, "03:00", "user:42", 60, 20, 0, 20, 0, 5)
	daily(60, 0, 60)
	step("日の判定", 5, "user:42")
	step("同じ値", 6, "")
	// 06 時に一気に 45 (拒否だけ) → 毎時 medium を 1 回だけ知らせ、日の判定は黙って消える
	s.part(idDay, "06:00", "user:42", 60, 45, 0, 45, 0, 50)
	daily(105, 0, 105)
	step("毎時 medium", 7, idKey)
	// 成功が混ざって日が high (毎時は medium のまま) → 日の判定を high として 1 回
	daily(106, 1, 105)
	step("日が high", 8, "user:42")
	// 毎時も high (08 時) → 毎時の重大度の変化だけを知らせ、日の判定は黙って消える
	s.part(idDay, "08:00", "user:42", 60, 45, 1, 44, 0, 50)
	daily(151, 2, 149)
	step("毎時 high", 9, idKey)
	// 日の数が増えても、もう知らせない
	daily(190, 2, 188)
	all := step("同じ", 10, "")
	if _, ok := all["user:42"]; ok {
		t.Fatalf("毎時と同じ重さの日の判定が残っている: %+v", all)
	}
	// 次の日に値が増えなければ、何も知らせない
	got, _ := idRun(t, s.st, c, time.Date(2026, 10, 22, 2, 5, 0, 0, time.UTC), id)
	if len(got) != 0 {
		t.Fatalf("次の日: %v", got)
	}
}

// 時の途中で判定し、後から数が増えても、data の部品ごとの数は古いまま残らない (#387 の形)。分類と重大度は変えず、知らせは増えない。
func TestUserIDHourDataIsRebuilt(t *testing.T) {
	s := idSeed{metricSeed{newStore(t), t}}
	s.history()
	s.day(idPrev, nil)
	c, id := idHourConfig(40), seqID()
	s.part(idDay, "03:00", "user:42", 60, 45, 2, 43, 10, 59)
	s.put(idDay, cwlogs.MetricUserIDs, "user:43|"+idTpl, 60)
	if got, _ := idRun(t, s.st, c, time.Date(2026, 10, 21, 4, 5, 0, 0, time.UTC), id); strings.Join(got, ",") != idKey+",user:43" {
		t.Fatalf("%v", got)
	}
	s.part(idDay, "03:00", "user:42", 60, 50, 3, 47, 10, 59) // 遅れて届いた行で増えた
	s.part(idDay, "04:00", "user:42", 60, 70, 1, 69, 0, 50)
	s.put(idDay, cwlogs.MetricUserIDs, "user:43|"+idTpl, 90)
	got, all := idRun(t, s.st, c, time.Date(2026, 10, 21, 5, 5, 0, 0, time.UTC), id)
	if len(got) != 0 || all[idKey].Class != ClassStillOpen || all["user:43"].Class != ClassStillOpen {
		t.Fatalf("二度知らせた: %v %+v", got, all)
	}
	fs, err := s.st.Findings(t.Context(), userIDEnumerationName, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		b, _ := json.Marshal(f.Data)
		switch f.Key {
		case idKey:
			if !strings.Contains(string(b), `"ids":50`) || !strings.Contains(string(b), `"ids":70`) || strings.Contains(string(b), `"ids":45`) || !strings.Contains(f.Summary, "70〜120") || f.Severity != string(High) {
				t.Errorf("古い数が残っている: %s %s", f.Summary, b)
			}
		case "user:43":
			if !strings.Contains(string(b), `"ids":90`) || !strings.Contains(f.Summary, "90") {
				t.Errorf("日の判定に古い数が残っている: %s %s", f.Summary, b)
			}
		}
	}
}

// 途中で軽い観測になっても、重い finding の data を軽い内容で置き換えない。
func TestUserIDHourKeepsHeavierData(t *testing.T) {
	g := replaceSameDay("day")
	f := store.Finding{Severity: "high", Fingerprint: "a", Data: map[string]any{"day": idDay}}
	for _, x := range []struct {
		o    Observation
		want bool
	}{
		{Observation{Severity: Medium, Fingerprint: "b", Data: map[string]any{"day": idDay}}, false},
		{Observation{Severity: High, Fingerprint: "a", Data: map[string]any{"day": idDay}}, true},
		{Observation{Severity: High, Fingerprint: "a", Data: map[string]any{"day": idPrev}}, false},
		{Observation{Severity: High, Fingerprint: "b", Data: map[string]any{"day": idPrev}}, true},
	} {
		if _, got := g(f, x.o); got != x.want {
			t.Errorf("%+v: %v", x.o, got)
		}
	}
}

func TestUserIDHourNewUsers(t *testing.T) {
	signup := func(s idSeed, date, user string, at time.Time) {
		s.from(record.KindHTTPSignup, date, cwlogs.MetricSignupIDs, user+"|203.0.113.7", float64(at.Unix()))
	}
	setup := func(t *testing.T) (idSeed, config.Checks) {
		s := idSeed{metricSeed{newStore(t), t}}
		for d := 13; d <= 21; d++ {
			s.from(record.KindHTTPSignup, fmt.Sprintf("2026-10-%02d", d), cwlogs.MetricSignupIDsDays, "", 1)
		}
		s.part(idDay, "03:00", "user:42", 60, 20, 1, 19, 0, 50)
		c := idHourConfig(40)
		c.UserIDEnumeration.Hourly.NewUserMinDistinct, c.UserIDEnumeration.Hourly.NewUserWithin = 15, "7d"
		return s, c
	}
	unsure := func(notes []string) bool {
		return slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, "見分けられない") })
	}
	t.Run("登録して間もない利用者は低い線", func(t *testing.T) {
		s, c := setup(t)
		signup(s, "2026-10-18", "user:42", time.Date(2026, 10, 18, 5, 0, 0, 0, time.UTC))
		obs, notes := evalProbe(t, userIDEnumerationName, c, s.st)
		o := obs[idKey]
		if o.Severity != High || !containsStr(o.Data["reasons"].([]string), reasonNewUserLine) || o.Data["window"].(map[string]any)["min_distinct"] != 15.0 || unsure(notes) {
			t.Fatalf("%+v %v", obs, notes)
		}
		// 線を書かなければ、登録の記録があっても当てない
		if obs, _ := evalProbe(t, userIDEnumerationName, idHourConfig(40), s.st); len(obs) != 0 {
			t.Fatalf("%+v", obs)
		}
	})
	t.Run("前からの利用者はふつうの線", func(t *testing.T) {
		s, c := setup(t)
		signup(s, "2026-10-14", "user:42", time.Date(2026, 10, 14, 2, 0, 0, 0, time.UTC)) // 7 日と 1 時間前
		if obs, notes := evalProbe(t, userIDEnumerationName, c, s.st); len(obs) != 0 || unsure(notes) {
			t.Fatalf("%+v %v", obs, notes)
		}
	})
	t.Run("登録の記録の無い日は分からない", func(t *testing.T) {
		s, c := setup(t)
		s.st = newStore(t)
		s.part(idDay, "03:00", "user:42", 60, 20, 1, 19, 0, 50)
		s.part(idDay, "03:00", "user:43", 60, 45, 1, 44, 0, 50)
		obs, notes := evalProbe(t, userIDEnumerationName, c, s.st)
		if keysOf(obs) != strings.Replace(idKey, "42", "43", 1) || !unsure(notes) {
			t.Fatalf("%+v %v", obs, notes)
		}
	})
	t.Run("上限で切れた日は分からない", func(t *testing.T) {
		s, c := setup(t)
		s.from(record.KindHTTPSignup, "2026-10-17", cwlogs.MetricSignupIDsDays, "", 2)
		if obs, notes := evalProbe(t, userIDEnumerationName, c, s.st); len(obs) != 0 || !unsure(notes) || !strings.Contains(strings.Join(notes, "\n"), "切れた日が 1") {
			t.Fatalf("%+v %v", obs, notes)
		}
	})
}

// 読んでいない・切れた・落とした部品は「分からない」と注記に出し、残った行で線を超えたものは報告する (受け入れ (f))。
func TestUserIDHourUnknownParts(t *testing.T) {
	has := func(notes []string, want string) bool {
		return slices.ContainsFunc(notes, func(n string) bool { return strings.Contains(n, want) })
	}
	t.Run("まだ読んでいない", func(t *testing.T) {
		if obs, notes := evalProbe(t, userIDEnumerationName, idHourConfig(40), newStore(t)); len(obs) != 0 || !has(notes, "まだ読んでいない") {
			t.Fatalf("%v %v", obs, notes)
		}
	})
	t.Run("切れた・抜けた・上位から落ちた部品", func(t *testing.T) {
		s := idSeed{metricSeed{newStore(t), t}}
		s.day(idPrev, map[string]float64{"user:40": 10})
		s.part(idDay, "00:00", "user:42", 60, 50, 1, 49, 0, 50)
		s.part(idDay, "03:00", "user:42", 60, 1, 1, 0, 0, 50) // 01・02 時が抜けている
		if _, notes := evalProbe(t, userIDEnumerationName, idHourConfig(40), s.st); !has(notes, "読んでいない部品が 120 分") || has(notes, "上限 (") || has(notes, "store_top") {
			t.Fatalf("%v", notes)
		}
		s.put(idDay, cwlogs.MetricUserIDsPartRead, "00:00|60", 1)
		s.put(idDay, cwlogs.MetricUserIDsPartCut, "00:00|60", 20)
		obs, notes := evalProbe(t, userIDEnumerationName, idHourConfig(40), s.st)
		if keysOf(obs) != idKey || !has(notes, "切れた部品が 1") || !has(notes, "store_top") {
			t.Fatalf("%v %v", keysOf(obs), notes)
		}
		// 落とした値が小さく、線に届きえないなら注記しない
		s.put(idDay, cwlogs.MetricUserIDsPartCut, "00:00|60", 5)
		if _, notes := evalProbe(t, userIDEnumerationName, idHourConfig(40), s.st); has(notes, "store_top") {
			t.Fatalf("%v", notes)
		}
	})
	t.Run("全部読んだのに行が無い日", func(t *testing.T) {
		s := idSeed{metricSeed{newStore(t), t}}
		s.put(idPrev, cwlogs.MetricUserProbeDays, cwlogs.UserProbeIDsHourly, 24)
		s.put(idPrev, cwlogs.MetricUserIDsPartRead, "23:00|60", 0)
		if _, notes := evalProbe(t, userIDEnumerationName, idHourConfig(40), s.st); !has(notes, "0 件とはみなさない") {
			t.Fatalf("%v", notes)
		}
	})
}

// 切り替えた日の平常帯: 前の作り方の値 (日次の U2) は混ぜず、貯まるまで日の判定を止めて残りの日数を注記する。毎時の判定は続ける。
func TestUserIDHourSwitch(t *testing.T) {
	s := idSeed{metricSeed{newStore(t), t}}
	userCollected(s.metricSeed, 14)
	s.history1("user:40", 10)
	s.from(record.KindHTTPUser, idPrev, cwlogs.MetricUserIDs, "user:44|"+idTpl, 500) // 切り替えの前の日の、日次の U2 の値
	s.put(idDay, cwlogs.MetricUserProbeDays, cwlogs.UserProbeIDsHourly, 9)
	s.put(idDay, cwlogs.MetricUserIDs, "user:43|"+idTpl, 500)
	s.part(idDay, "03:00", "user:42", 60, 45, 2, 43, 0, 50)
	obs, notes := evalProbe(t, userIDEnumerationName, idHourConfig(40), s.st)
	if keysOf(obs) != idKey {
		t.Fatalf("貯まる前に日の判定をした: %v", keysOf(obs))
	}
	if n := strings.Join(notes, "\n"); !strings.Contains(n, "数えた日 0 / 7。あと 7 日") || !strings.Contains(n, "窓 (7d) の判定はあと 13 日") {
		t.Fatalf("%v", notes)
	}
	// hourly を書いていない設定は、部品で作った値を読まない
	obs, _ = evalProbe(t, userIDEnumerationName, probeConfig(), s.st)
	if keysOf(obs) != "user:44" {
		t.Fatalf("%v", keysOf(obs))
	}
}

// history1 は日次の U2 で作ったふだんの日の値。
func (s idSeed) history1(user string, v float64) {
	for d := 6; d <= 19; d++ {
		day := fmt.Sprintf("2026-10-%02d", d)
		s.from(record.KindHTTPUser, day, cwlogs.MetricUserIDs, user+"|"+idTpl, v)
		s.from(record.KindHTTPUser, day, cwlogs.MetricUserIDsDist, idTpl+"|max", v)
	}
}

// 窓の判定は、窓の前の平常帯が貯まるまで待つ (切り替えの直後に帯が 0 になって鳴らない)。
func TestUserIDHourWindowWaits(t *testing.T) {
	run := func(from int) (string, []string) {
		s := idSeed{metricSeed{newStore(t), t}}
		for d := from; d <= 20; d++ {
			ids := map[string]float64{"user:40": 10}
			if d >= 15 {
				ids["user:44"] = 30 // 1 日では min_distinct に届かない、7 日で 210
			}
			s.day(fmt.Sprintf("2026-10-%02d", d), ids)
		}
		s.put(idDay, cwlogs.MetricUserIDs, "user:44|"+idTpl, 30)
		obs, notes := evalProbe(t, userIDEnumerationName, idHourConfig(40), s.st)
		return keysOf(obs), notes
	}
	if got, notes := run(11); got != "" || !strings.Contains(strings.Join(notes, "\n"), "窓 (7d) の判定は平常帯の蓄積待ち (あと 4 日)") {
		t.Fatalf("10 日分: %q %v", got, notes)
	}
	if got, notes := run(6); got != "user:44" || strings.Contains(strings.Join(notes, "\n"), "蓄積待ち") {
		t.Fatalf("15 日分: %q %v", got, notes)
	}
}

// hourly を書くと、ゆっくりした試しに鈍くなる (ADR 0164 の引き受けるコスト)。鳴らなくなる形を例の数で固定する。
// ふつうの利用者 (user:40) が同じ 20 件を 10 の時に開き直す: 日次の U2 なら 20、部品の和なら 200。アプリの帯は 40 → 400。
func TestUserIDHourDullsSlowProbes(t *testing.T) {
	for _, x := range []struct {
		name            string
		ids, ok, denied float64 // 15 時間の和
		daily, hourly   string
	}{
		{"1 時間 10 件を 15 時間 (成功だけ) は、どちらの判定でも鳴らなくなる", 150, 150, 0, "user:44", ""},
		{"拒否と成功が混ざっていても、1 時間 10 件を 15 時間なら鳴らなくなる", 150, 5, 145, "user:44", ""},
		{"1 時間に線 (40) を超えれば、毎時の判定で鳴る", 600, 5, 595, "user:44", "hourly"},
	} {
		t.Run(x.name, func(t *testing.T) {
			old := idSeed{metricSeed{newStore(t), t}}
			userCollected(old.metricSeed, 14)
			old.history1("user:40", 20)
			old.from(record.KindHTTPUser, idDay, cwlogs.MetricUserIDs, "user:44|"+idTpl, x.ids)
			if obs, _ := evalProbe(t, userIDEnumerationName, probeConfig(), old.st); keysOf(obs) != x.daily {
				t.Fatalf("日次の U2: %q", keysOf(obs))
			}
			s := idSeed{metricSeed{newStore(t), t}}
			for d := 6; d <= 20; d++ {
				s.day(fmt.Sprintf("2026-10-%02d", d), map[string]float64{"user:40": 200})
			}
			s.put(idDay, cwlogs.MetricUserIDs, "user:44|"+idTpl, min(x.ids, 400))
			for h := 0; h < 15; h++ {
				s.part(idDay, fmt.Sprintf("%02d:00", h), "user:44", 60, x.ids/15, x.ok/15, x.denied/15, 0, 59)
			}
			obs, _ := evalProbe(t, userIDEnumerationName, idHourConfig(40), s.st)
			if got := keysOf(obs); (got == "") != (x.hourly == "") || !strings.HasPrefix(got, x.hourly) {
				t.Fatalf("部品の U2: %q", got)
			}
		})
	}
}

// 周期は hourly を書いても daily のまま (default-daily だけの設定から黙って消えない。毎時に回すには、毎時のプロファイルにも書く)。
func TestUserIDHourCadenceAndNeeds(t *testing.T) {
	for _, x := range []struct {
		c    config.Checks
		need record.Kind
	}{{probeConfig(), record.KindHTTPUser}, {idHourConfig(40), record.KindHTTPUserIDs}} {
		r := probeRegistry(x.c)
		ch, _ := r.Get(userIDEnumerationName)
		if ch.Cadence() != Daily || !containsStr(r.Defaults()["daily"], userIDEnumerationName) || !slices.Equal(ch.Needs(), []record.Kind{x.need}) || ch.Mode() != ModeEvent {
			t.Errorf("%s: %v", ch.Cadence(), ch.Needs())
		}
	}
}

// 日の判定も前の日を評価する: 23 時の部品は次の日の回が読むので、毎時のプロファイルだけでも、前の日の日の値が決まった後に判定する (ADR 0147)。
func TestUserIDHourDailyJudgesPreviousDay(t *testing.T) {
	s := idSeed{metricSeed{newStore(t), t}}
	s.history()
	s.day(idPrev, map[string]float64{"user:40": 10, "user:44": 60})
	got, _ := idRun(t, s.st, idHourConfig(40), time.Date(2026, 10, 21, 1, 30, 0, 0, time.UTC), seqID())
	if strings.Join(got, ",") != "user:44" {
		t.Fatalf("%v", got)
	}
}

// --- 同じログを日次の U2 と部品の U2 で判定する ---

func idSource(t *testing.T, length string) config.Source {
	t.Helper()
	src := config.Source{ID: "app", Kind: config.KindCloudWatchLogs, LogGroup: "prod-app", Format: config.FormatRequestLines, Yields: config.YieldsHTTPAccess, Parts: length,
		ExpectedMatchRate: 0.1, ExpectedCompleteRate: 0.1, Collect: "", PathIDs: &config.PathIDs{Segments: []string{`[0-9]{1,20}`}, MaxSegments: 8},
		Request: &config.Request{ID: `(?:^| -- : )\[(?P<request_id>[A-Za-z0-9_@-]{1,255})\] `, MaxDuration: time.Minute, Lines: []config.RequestLine{
			{Name: "started", Regex: `Started (?P<method>[A-Z]+) "(?P<path>[^"?]*)[^"]*" for (?P<ip>\S+) at `}, {Name: "completed", Regex: `Completed (?P<status>\d{3}) `}},
			UserID: &config.RequestUserID{From: config.UserIDFromAppLine, Regex: ` -- : \[[A-Za-z0-9_@-]{1,255}\] actor kind=(?P<user_kind>[a-z_]{1,32}) id=(?P<user_id>[A-Za-z0-9_-]{1,64})$`}}}
	if err := src.CompilePathIDs(); err != nil {
		t.Fatal(err)
	}
	return src
}

// idLog はアプリのログを作る。
type idLog struct {
	n  int
	ev []cwlogstest.Event
}

func (l *idLog) add(at time.Time, user string, id, status int) {
	l.n++
	rid := fmt.Sprintf("r%06d", l.n)
	for i, body := range []string{fmt.Sprintf(`Started GET "/orders/%d" for 192.0.2.10 at x`, id), "actor kind=user id=" + user, fmt.Sprintf("Completed %d OK in 5ms", status)} {
		l.ev = append(l.ev, cwlogstest.Event{Time: at.Add(time.Duration(i) * time.Millisecond), Fields: map[string]string{"@message": "I, [x] INFO -- : [" + rid + "] " + body}})
	}
}

type idSink struct {
	t  *testing.T
	st *store.Dir
}

func (s idSink) Emit(ctx context.Context, r record.Record) error {
	m, ok := r.(record.Metric)
	if !ok {
		s.t.Fatalf("%T", r)
	}
	return s.st.UpsertMetric(ctx, m)
}

// idCollectJudge はログを ends の時刻ごとに収集して判定し、最後の回までの観測 (最後の値) と、知らせた Key を返す。
func idCollectJudge(t *testing.T, st *store.Dir, src config.Source, c config.Checks, ev []cwlogstest.Event, ends ...time.Time) (map[string]Observation, []string) {
	t.Helper()
	ch, _ := probeRegistry(c).Get(userIDEnumerationName)
	needs := map[record.Kind]bool{}
	for _, k := range ch.Needs() {
		needs[k] = true
	}
	f := &cwlogstest.Fake{}
	f.On("stats", (&cwlogstest.Sim{Events: ev}).Response(nil))
	col, err := cwlogs.New(src, c, f)
	if err != nil {
		t.Fatal(err)
	}
	col.Sleep = func(context.Context, time.Duration) error { return nil }
	col.Parts = st
	col.Select(needs)
	id, obs, notified := seqID(), map[string]Observation{}, []string(nil)
	for _, end := range ends {
		col.Now = func() time.Time { return end }
		w := collect.Window{From: end.Add(-24 * time.Hour), To: end}
		if err := col.Collect(t.Context(), w, idSink{t, st}); err != nil {
			t.Fatal(err)
		}
		os, err := ch.Evaluate(t.Context(), st, w, &allowlist.List{})
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range os {
			obs[o.Key] = o
		}
		n, _ := idDiff(t, st, ch, os, w, end, id)
		notified = append(notified, n...)
	}
	return obs, notified
}

// idDiff は観測を差分判定に渡し、知らせる分類の finding を報告済みにする。
func idDiff(t *testing.T, st *store.Dir, ch Check, obs []Observation, w collect.Window, at time.Time, id func() string) (notified []string, all map[string]Result) {
	t.Helper()
	res, err := Diff(t.Context(), st, DiffParams{Check: ch.Name(), Mode: ch.Mode(), Window: w, Now: at, NewID: id}, obs)
	if err != nil {
		t.Fatal(err)
	}
	all = map[string]Result{}
	for _, r := range res {
		all[r.Finding.Key] = r
		if r.Class == ClassNew || r.Class == ClassChanged || r.Class == ClassRecurred {
			notified = append(notified, r.Finding.Key)
			f := r.Finding
			f.ReportedAt = at
			if err := st.UpsertFinding(t.Context(), f); err != nil {
				t.Fatal(err)
			}
		}
	}
	return notified, all
}

// 平常帯が同じなら、日次の U2 で出る (利用者, 型, 日) は、部品の U2 でも同じ重さ以上で出る (受け入れ: 毎時だけが落とす物が無い)。
// 平常帯が膨らむ場合だけが例外で、TestUserIDHourDullsSlowProbes に固定してある。
func TestUserIDHourMissesNothingDailySees(t *testing.T) {
	at := func(h, m, s int) time.Time { return time.Date(2026, 10, 21, h, m, s, 0, time.UTC) }
	for _, x := range []struct {
		name  string
		build func(l *idLog)
		want  Severity
	}{
		{"1 時間に集中した総当たり (拒否に成功が混ざる)", func(l *idLog) {
			for i := 0; i < 80; i++ {
				status := 403
				if i%20 == 7 {
					status = 200
				}
				l.add(at(3, 0, i*30), "42", 5001+i, status)
			}
		}, High},
		{"正時をまたぐ総当たり", func(l *idLog) {
			for i := 0; i < 60; i++ {
				l.add(at(2, 35, i*50), "42", 5001+i, 403)
			}
		}, Medium},
		{"ゆっくりした試し (1 時間 8 件を 8 時間。拒否と成功が混ざる)", func(l *idLog) {
			for i := 0; i < 64; i++ {
				status := 403
				if i%8 == 0 {
					status = 200
				}
				l.add(at(i/8, (i%8)*7, 0), "42", 5001+i, status)
			}
		}, High},
		{"速い時は拒否だけ、別の時に成功 (毎時 medium・日 high)", func(l *idLog) {
			for i := 0; i < 60; i++ {
				l.add(at(2, 0, i*30), "42", 5001+i, 403)
			}
			l.add(at(6, 0, 0), "42", 5900, 200)
		}, High},
		{"ふつうの閲覧", func(l *idLog) {
			for i := 0; i < 20; i++ {
				l.add(at(i/3, i%3*10, 0), "42", 5001+i, 200)
			}
		}, ""},
	} {
		for _, length := range []string{"", "15m"} {
			t.Run(x.name+"/"+length, func(t *testing.T) {
				l := &idLog{}
				x.build(l)
				l.add(at(0, 1, 0), "43", 1, 200)
				end := at(9, 5, 0)
				daySt := idSeed{metricSeed{newStore(t), t}}
				userCollected(daySt.metricSeed, 14)
				userProbeRan(daySt.metricSeed, idPrev)
				daySt.history1("user:40", 10)
				daily, _ := idCollectJudge(t, daySt.st, idSource(t, length), probeConfig(), l.ev, end)
				if x.want == "" && len(daily) != 0 || x.want != "" && daily["user:42"].Severity != x.want {
					t.Fatalf("日次: %+v", daily)
				}
				var ends []time.Time
				for h := 1; h <= 9; h++ {
					ends = append(ends, at(h, 5, 0))
				}
				var once map[string]Observation
				for _, runs := range [][]time.Time{{end}, ends} {
					s := idSeed{metricSeed{newStore(t), t}}
					s.history()
					got, notified := idCollectJudge(t, s.st, idSource(t, length), idHourConfig(40), l.ev, runs...)
					var sev Severity
					for _, o := range got {
						if o.Severity.Rank() > sev.Rank() {
							sev = o.Severity
						}
					}
					if sev != x.want {
						t.Fatalf("%d 回: 部品の U2 の重大度 %q, 日次 %q\n%+v", len(runs), sev, x.want, got)
					}
					// 間隔で毎時の観測は変わらない (受け入れ (b))
					if once == nil {
						once = hourlyOnly(got)
					} else if a, b := idJSON(t, once), idJSON(t, hourlyOnly(got)); a != b {
						t.Fatalf("間隔で変わった:\n1 回  %s\n毎時 %s", a, b)
					}
					// 同じ Key を、同じ重大度で二度知らせない (受け入れ (c))
					count := map[string]int{}
					for _, k := range notified {
						count[k]++
					}
					for k, n := range count {
						if n > 2 || n == 2 && got[k].Severity != High { // 2 回目は medium → high の上昇だけ
							t.Fatalf("%s を %d 回知らせた (%v)", k, n, notified)
						}
					}
					fs, err := s.st.Findings(t.Context(), userIDEnumerationName, nil)
					if err != nil {
						t.Fatal(err)
					}
					// 番号 (対象の ID) は finding に出ない
					if out := idJSON(t, got) + fmt.Sprintf("%+v", fs); strings.Contains(out, "5001") || strings.Contains(out, "5900") || strings.Contains(out, "/orders/5") {
						t.Fatalf("対象の ID が出た: %s", out)
					}
				}
			})
		}
	}
}

// 隣の部品でも、実際の要求が 60 分以上離れていれば窓を分ける。data の時刻は実際の要求の時刻 (結果の行の時刻は日時の文字列で返る)。
func TestUserIDHourUsesRequestTimes(t *testing.T) {
	at := func(h, m, s int) time.Time { return time.Date(2026, 10, 21, h, m, s, 0, time.UTC) }
	burst := func(l *idLog, from time.Time, n, id int) {
		for i := 0; i < n; i++ {
			l.add(from.Add(time.Duration(i)*5*time.Second), "42", id+i, 403)
		}
	}
	run := func(t *testing.T, l *idLog) map[string]Observation {
		s := idSeed{metricSeed{newStore(t), t}}
		got, _ := idCollectJudge(t, s.st, idSource(t, ""), idHourConfig(40), l.ev, at(12, 5, 0))
		return got
	}
	t.Run("60 分以上離れていれば足さない", func(t *testing.T) {
		l := &idLog{}
		burst(l, at(10, 0, 0), 25, 5001) // 10:02:00 まで
		burst(l, at(11, 50, 0), 25, 6001)
		if got := run(t, l); len(got) != 0 {
			t.Fatalf("離れた 2 つの部品を足した: %s", idJSON(t, got))
		}
	})
	t.Run("60 分の中なら足し、時刻は実際の要求", func(t *testing.T) {
		l := &idLog{}
		burst(l, at(10, 50, 0), 25, 5001)
		burst(l, at(11, 20, 0), 25, 6001)
		o, ok := run(t, l)[idKey]
		if !ok || o.Severity != Medium {
			t.Fatalf("%+v", o)
		}
		w, ps := o.Data["window"].(map[string]any), o.Data["by_part"].([]idHourPart)
		if w["first_time"] != "2026-10-21T10:50:00Z" || w["last_time"] != "2026-10-21T11:22:00Z" || w["ids_max"] != 50.0 || len(ps) != 2 ||
			ps[0].Last != "2026-10-21T10:52:00Z" || ps[1].First != "2026-10-21T11:20:00Z" {
			t.Fatalf("%s", idJSON(t, map[string]Observation{idKey: o}))
		}
	})
}

func idJSON(t *testing.T, m map[string]Observation) string {
	t.Helper()
	var b strings.Builder
	for _, k := range slices.Sorted(maps.Keys(m)) {
		d, err := json.Marshal(m[k].Data)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s %s %s %s\n", k, m[k].Severity, m[k].Summary, d)
	}
	return b.String()
}

// fuzzMetrics は日の値だけを返す偽のストア (日は idDay、ソースは app)。
type fuzzMetrics struct {
	store.Query
	m map[string][]record.Metric
}

func (q fuzzMetrics) Metrics(_ context.Context, f store.MetricFilter) ([]record.Metric, error) {
	var out []record.Metric
	for _, m := range q.m[f.Metric] {
		m.Date, m.Source, m.From, m.Metric = idDay, "app", record.KindHTTPUserIDs, f.Metric
		out = append(out, m)
	}
	return out, nil
}

// ストアの値 (信用しない) からの判定。決まり: パニックしない。Key は 5 つの部分で、利用者と型の形に合う。data は JSON に書け、下限 ≤ 上限、
// high は拒否の下限と成功の条件を必ず満たす。
func FuzzUserIDHours(f *testing.F) {
	f.Add("user:42|03:00|60|n|/orders/:id", 45.0, "user:42|03:00|60|dn|/orders/:id", 40.0, "user:42|03:00|60|ok|/orders/:id", 2.0, "03:00|60", 0.0)
	f.Add("user:42|25:00|60|n|/orders/:id", 1e300, "user:4|2|03:00|n|x", -1.0, "", 0.0, "99", 1e9)
	f.Fuzz(func(t *testing.T, k1 string, v1 float64, k2 string, v2 float64, k3 string, v3 float64, read string, rv float64) {
		q := fuzzMetrics{m: map[string][]record.Metric{cwlogs.MetricUserIDsPart: {{Key: k1, Value: v1}, {Key: k2, Value: v2}, {Key: k3, Value: v3}}, cwlogs.MetricUserIDsPartRead: {{Key: read, Value: rv}},
			cwlogs.MetricUserIDsPartCut: {{Key: read, Value: rv}}}}
		ch, _ := probeRegistry(idHourConfig(40)).Get(userIDEnumerationName)
		obs, _, err := ch.(Noter).EvaluateWithNotes(t.Context(), q, appWindow, &allowlist.List{})
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			p := strings.SplitN(o.Key, "|", 5)
			if len(p) != 5 || p[0] != "hourly" || !validUserKey(p[2]) || !strings.HasPrefix(p[4], "/") {
				t.Fatalf("%q", o.Key)
			}
			if _, err := json.Marshal(o.Data); err != nil {
				t.Fatal(err)
			}
			w := o.Data["window"].(map[string]any)
			if w["ids_min"].(float64) > w["ids_max"].(float64) || w["ids_max"].(float64) < 40 {
				t.Fatalf("%+v", w)
			}
			if o.Severity == High && (w["ids_min"].(float64) < 40 || w["ids_denied_min"].(float64) < 10 || w["ids_ok_min"].(float64) < 1) {
				t.Fatalf("%+v", w)
			}
		}
	})
}
