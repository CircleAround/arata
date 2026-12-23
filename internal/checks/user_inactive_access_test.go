package checks

import (
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
)

// user_inactive_access の S (ADR 0098 の 2 節)。値はすべて架空。窓は appWindow (評価する日は 10-20 と 10-21)。

func inactiveConfig(sources ...string) config.UserInactiveAccess {
	return config.UserInactiveAccess{Sources: sources, States: []string{"withdrawn", "locked"}, IgnoreStates: []string{"unconfirmed"}}
}

func putInactive(m metricSeed, date, source, user, state, ip string, n, passed float64, first time.Time) {
	k := user + "|" + state
	m.put(date, source, cwlogs.MetricInactiveRequests, k, n)
	m.put(date, source, cwlogs.MetricInactivePassed, k, passed)
	m.put(date, source, cwlogs.MetricInactiveFirst, k+"|"+ip, float64(first.Unix()))
}

func TestUserInactiveAccess(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	at := func(d, h int) time.Time { return time.Date(2026, 10, d, h, 0, 0, 0, time.UTC) }
	putInactive(m, "2026-10-21", "app", "user:50", "withdrawn", "198.51.100.7", 3, 2, at(21, 2))   // 通った要求がある: critical
	putInactive(m, "2026-10-21", "app", "user:51", "locked", "198.51.100.9", 2, 0, at(21, 3))      // すべて拒まれた: medium
	putInactive(m, "2026-10-20", "app", "user:51", "locked", "198.51.100.9", 1, 0, at(20, 3))      // 別の日は別の finding
	putInactive(m, "2026-10-21", "app", "user:52", "withdrawn", "", 1, 1, at(21, 4))               // 送り元の読めない要求
	putInactive(m, "2026-10-21", "other", "user:60", "withdrawn", "198.51.100.1", 9, 9, at(21, 4)) // sources に無いソース
	putInactive(m, "2026-10-18", "app", "user:61", "withdrawn", "198.51.100.1", 9, 9, at(18, 4))   // 窓の外 (hourly は窓の前の日 10-19 まで見る。ADR 0147)
	// 同じ利用者に 2 つのソース・2 つの state: 1 つの finding にまとめる
	putInactive(m, "2026-10-21", "app2", "user:50", "locked", "198.51.100.6", 1, 0, at(21, 1))
	// state ごとの数: states にも ignore_states にも無い値は、値ごと・日ごとに medium
	for _, s := range []struct {
		date, state string
		n           float64
	}{{"2026-10-21", "withdrawn", 4}, {"2026-10-21", "unconfirmed", 30}, {"2026-10-21", "frozen", 2}, {"2026-10-20", "frozen", 1}, {"2026-10-21", "paused", 1}} {
		m.put(s.date, "app", cwlogs.MetricInactiveStates, s.state, s.n)
	}
	m.put("2026-10-21", "app2", cwlogs.MetricInactiveStates, "frozen", 3)
	m.put("2026-10-21", "app", cwlogs.MetricInactiveStates, "", 50)         // state の無い要求の数 (空の key) は unknown_state にしない
	m.put("2026-10-21", "other", cwlogs.MetricInactiveStates, "dormant", 3) // sources に無いソース

	obs := evaluate(t, UserInactiveAccess{Config: inactiveConfig("app", "app2")}, st, appAllowlist(t))
	if got := keysOf(obs); got != "unknown_state=frozen|2026-10-20,unknown_state=frozen|2026-10-21,unknown_state=paused|2026-10-21,user:50|2026-10-21,user:51|2026-10-20,user:51|2026-10-21,user:52|2026-10-21" {
		t.Fatalf("obs: %s", got)
	}
	o := obs["user:50|2026-10-21"]
	if o.Severity != Critical || o.Data["user"] != "user:50" || o.Data["date"] != "2026-10-21" || o.Data["requests"] != 4.0 || o.Data["passed"] != 2.0 ||
		o.Data["rejected"] != 2.0 || strings.Join(o.Data["states"].([]string), ",") != "locked,withdrawn" || o.Data["first_at"] != "2026-10-21T01:00:00Z" ||
		o.Data["first_ip"] != "198.51.100.6" || strings.Join(o.Data["signals"].([]string), ",") != "S" {
		t.Fatalf("%+v", o)
	}
	if !strings.Contains(o.Summary, "user:50") || !strings.Contains(o.Summary, "通った要求 2") {
		t.Fatalf("summary: %s", o.Summary)
	}
	if o := obs["user:51|2026-10-21"]; o.Severity != Medium || o.Data["passed"] != 0.0 || !strings.Contains(o.Summary, "すべて拒まれた") {
		t.Fatalf("%+v", o)
	}
	if o := obs["user:52|2026-10-21"]; o.Data["first_ip"] != nil {
		t.Fatalf("読めない送り元を書いた: %+v", o.Data)
	}
	u := obs["unknown_state=frozen|2026-10-21"]
	if u.Severity != Medium || u.Data["state"] != "frozen" || u.Data["requests"] != 5.0 || !strings.Contains(u.Summary, "ignore_states") {
		t.Fatalf("%+v", u)
	}
	// 数が増えても changed にしない (fingerprint に数を入れない)。critical と medium は別の fingerprint
	if strings.Contains(o.Fingerprint, "2") || obs["user:51|2026-10-21"].Fingerprint == o.Fingerprint {
		t.Fatalf("fingerprint: %q", o.Fingerprint)
	}
}

func TestUserInactiveAccessDisabled(t *testing.T) {
	if r := (UserInactiveAccess{}).Disabled(); !strings.Contains(r, "sources") {
		t.Fatalf("sources が空なら読まない: %q", r)
	}
	if r := (UserInactiveAccess{Config: inactiveConfig("app")}).Disabled(); r != "" {
		t.Fatal(r)
	}
	c := UserInactiveAccess{}
	if c.Name() != "user_inactive_access" || c.Cadence() != Hourly || len(c.Needs()) != 1 || c.Needs()[0] != "http_user_activity" {
		t.Fatalf("%v %v %v", c.Name(), c.Cadence(), c.Needs())
	}
}

// signup の行で数える形 (sources) の値も読み、作った ID と経路を data に添える。
func TestSignupBurstLines(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	at := time.Date(2026, 10, 21, 4, 0, 0, 0, time.UTC)
	putSignup(m, "2026-10-21", "app", "198.51.100.7", 3, 3, at)
	m.put("2026-10-21", "app", cwlogs.MetricSignupWindowIDs, "198.51.100.7|user:61", float64(at.Add(time.Minute).Unix()))
	m.put("2026-10-21", "app", cwlogs.MetricSignupWindowIDs, "198.51.100.7|user:60", float64(at.Unix()))
	m.put("2026-10-21", "app", cwlogs.MetricSignupWindowVia, "198.51.100.7|form", 2)
	m.put("2026-10-21", "app", cwlogs.MetricSignupWindowVia, "198.51.100.7|", 1)
	c := config.DefaultChecks().SignupBurst
	c.Sources = []string{"app"}
	if r := (SignupBurst{Config: c}).Disabled(); r != "" {
		t.Fatalf("sources だけでも読む: %q", r)
	}
	obs := evaluate(t, SignupBurst{Config: c}, st, appAllowlist(t))
	o, ok := obs["198.51.100.7|2026-10-21"]
	if !ok || strings.Join(o.Data["created_ids"].([]string), ",") != "user:60,user:61" || o.Data["via"].(map[string]float64)["form"] != 2 || o.Data["via"].(map[string]float64)["none"] != 1 {
		t.Fatalf("%v", obs)
	}
	if strings.Contains(o.Fingerprint, "user:6") {
		t.Fatalf("作った ID を fingerprint に入れない: %q", o.Fingerprint)
	}
}

// D (休眠。ADR 0098 の 2 節・4 節): D だけの利用者は報告せず、coverage.notes に数と、分からない間の残りの日数を出す。
func TestUserInactiveAccessNotes(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	since := func(d string) float64 {
		v, _ := time.Parse("2006-01-02", d)
		return float64(v.Unix())
	}
	// app: 始まりの日から 90 日たっていない (10-21 の時点で残り 30 日)。app2: 分かる。other: sources に無い
	m.put("2026-10-21", "app", cwlogs.MetricLastSeenSince, "", since("2026-08-22"))
	m.put("2026-10-21", "app", cwlogs.MetricInactiveDormantUnknown, "", 40)
	m.put("2026-10-20", "app2", cwlogs.MetricLastSeenSince, "", since("2026-01-01"))
	m.put("2026-10-21", "app2", cwlogs.MetricLastSeenSince, "", since("2026-01-01"))
	m.put("2026-10-20", "app2", cwlogs.MetricInactiveSignals, "D", 5)
	m.put("2026-10-21", "app2", cwlogs.MetricInactiveSignals, "D", 7)
	m.put("2026-10-21", "app2", cwlogs.MetricActivityTruncated, "", 2)
	m.put("2026-10-21", "other", cwlogs.MetricInactiveSignals, "D", 100)
	cfg := inactiveConfig("app", "app2")
	cfg.DormantDays = 90
	obs, notes, err := UserInactiveAccess{Config: cfg}.EvaluateWithNotes(t.Context(), st, appWindow, appAllowlist(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 0 {
		t.Fatalf("D だけは報告しない: %v", obs)
	}
	got := strings.Join(notes, "\n")
	for _, want := range []string{
		"app の D (休眠) は 2026-11-20 まで分からない (user_last_seen の始まりの日 2026-08-22 から dormant_days 90 日。あと 30 日)",
		"app の D の分からない利用者: 40 人",
		"app2 の報告しない印の組 (窓の中の日の和): D 12 人",
		"app2 の 2026-10-21 は A が行の上限に当たった時が 2 つあり、D は誤りうる",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("notes に %q が無い:\n%s", want, got)
		}
	}
	if strings.Contains(got, "other") || strings.Count(got, "app2 の D (休眠)") != 0 {
		t.Fatalf("notes:\n%s", got)
	}
}

// passed_exempt (ADR 0105): 除外の入口に当たって通った要求は passed に数えない。除外の分しか通っていない組は、すべて拒まれたのと同じ medium。
func TestUserInactiveAccessPassedExempt(t *testing.T) {
	st := newStore(t)
	m := metricSeed{st, t}
	at := time.Date(2026, 10, 21, 2, 0, 0, 0, time.UTC)
	exempt := func(date, source, user, state string, v float64) {
		m.put(date, source, cwlogs.MetricInactivePassedExempt, user+"|"+state, v)
	}
	putInactive(m, "2026-10-21", "app", "user:70", "locked", "198.51.100.7", 5, 3, at) // 除外の外で 1 件通った: critical
	exempt("2026-10-21", "app", "user:70", "locked", 2)
	putInactive(m, "2026-10-21", "app", "user:72", "locked", "198.51.100.7", 4, 2, at) // 除外の入口だけが通った: medium
	exempt("2026-10-21", "app", "user:72", "locked", 2)
	putInactive(m, "2026-10-21", "app", "user:74", "locked", "198.51.100.7", 2, 2, at) // 2 つのソースで、除外の分を足すと通った数と同じ: medium
	exempt("2026-10-21", "app", "user:74", "locked", 2)
	putInactive(m, "2026-10-21", "app2", "user:74", "locked", "198.51.100.7", 1, 1, at)
	exempt("2026-10-21", "app2", "user:74", "locked", 1)
	putInactive(m, "2026-10-21", "app", "user:75", "locked", "198.51.100.7", 1, 1, at) // 壊れた値 (除外が通った数を超える) は通った数で止める
	exempt("2026-10-21", "app", "user:75", "locked", 9)
	putInactive(m, "2026-10-21", "app", "user:76", "withdrawn", "198.51.100.7", 1, 1, at) // states から外した状態の除外の値は読まない
	exempt("2026-10-21", "app", "user:76", "paused", 1)

	obs := evaluate(t, UserInactiveAccess{Config: inactiveConfig("app", "app2")}, st, appAllowlist(t))
	o := obs["user:70|2026-10-21"]
	if o.Severity != Critical || o.Data["passed"] != 1.0 || o.Data["passed_exempt"] != 2.0 || o.Data["rejected"] != 2.0 || o.Data["requests"] != 5.0 ||
		!strings.Contains(o.Summary, "通った要求 1") || !strings.Contains(o.Summary, "除外の入口 2") {
		t.Fatalf("%+v", o)
	}
	for _, u := range []string{"user:72", "user:74", "user:75"} {
		o := obs[u+"|2026-10-21"]
		if o.Severity != Medium || o.Data["passed"] != 0.0 || o.Data["passed_exempt"] != o.Data["requests"].(float64)-o.Data["rejected"].(float64) ||
			!strings.Contains(o.Summary, "除外の入口") {
			t.Fatalf("%s: %+v", u, o)
		}
		// fingerprint は、すべて拒まれた medium と同じ (除外の数は入れない)
		if o.Fingerprint != fingerprint(Medium, nil, "locked") {
			t.Fatalf("%s: fingerprint %q", u, o.Fingerprint)
		}
	}
	if o := obs["user:76|2026-10-21"]; o.Severity != Critical || o.Data["passed_exempt"] != nil {
		t.Fatalf("%+v", o)
	}
}
