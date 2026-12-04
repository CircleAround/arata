package cwlogs

import (
	"fmt"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// ADR 0098 の 1 節: actor の state=・auth の via の 9 つ・signup の行と、緩い形の数。値はすべて架空。実 AWS には接続しない (cwlogstest.Sim)。

const (
	actorStateRegex = ` -- : \[[A-Za-z0-9_@-]{1,255}\] actor kind=(?P<user_kind>[a-z_]{1,32}) id=(?P<user_id>[A-Za-z0-9_-]{1,64})(?: state=(?P<user_state>[a-z_]{1,32}))?(?: by=(?P<by_kind>[a-z_]{1,32}):(?P<by_id>[A-Za-z0-9_-]{1,64}))?$`
	authViaRegex    = ` -- : \[[A-Za-z0-9_@-]{1,255}\] auth result=(?P<auth_result>success|failure|impersonate) kind=(?P<auth_kind>[a-z_]{1,32}) id=(?P<auth_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<auth_via>[a-z_]{1,32}))?(?: by=(?P<auth_by_kind>[a-z_]{1,32}):(?P<auth_by_id>[A-Za-z0-9_-]{1,64}))?(?: reason=(?P<auth_reason>[a-z_]{1,64}))?$`
	signupRegex     = ` -- : \[[A-Za-z0-9_@-]{1,255}\] signup result=(?P<signup_result>success) kind=(?P<signup_kind>[a-z_]{1,32}) id=(?P<signup_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<signup_via>[a-z_]{1,32}))?(?: by=(?P<signup_by_kind>[a-z_]{1,32}):(?P<signup_by_id>[A-Za-z0-9_-]{1,64}))?$`
	// 緩い設定 (値の形を絞らない)。arata の側の規則が効くことを確かめるのに使う
	looseState   = `\] actor kind=(?P<user_kind>\S*) id=(?P<user_id>[^\s]*?)(?: state=(?P<user_state>\S*?))?(?: by=(?P<by_kind>[^:\s]*):(?P<by_id>\S*))?$`
	looseAuthVia = `\] auth result=(?P<auth_result>\S*) kind=(?P<auth_kind>\S*) id=(?P<auth_id>\S*?)(?: via=(?P<auth_via>\S*))?$`
	looseSignup  = `\] signup result=(?P<signup_result>\S*) kind=(?P<signup_kind>\S*) id=(?P<signup_id>\S*?)(?: via=(?P<signup_via>\S*))?(?: by=(?P<signup_by_kind>[^:\s]*):(?P<signup_by_id>\S*))?$`
)

func TestUserStateQueries(t *testing.T) {
	src := probeSource(t)
	src.Request.UserID.Regex = actorStateRegex
	src.Request.Auth = &config.RequestAuth{Regex: authViaRegex}
	src.Request.Signup = &config.RequestSignup{Regex: signupRegex}
	col, err := New(src, probeChecks("web"), &cwlogstest.Fake{})
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]string{}
	for _, q := range col.queries() {
		(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil) // 同じ一時フィールドを 2 度定義していない
		byName[q.Name] = q.Query
	}
	for _, q := range col.userQueries() {
		(&cwlogstest.Sim{}).Rows(q.Query, now, now, nil)
		byName[q.Name] = q.Query
	}
	lines := byName[httpLines]
	for _, want := range []string{
		// 値の形 (via は値の一覧ではなく形で受ける。7 つ・9 つへの寄せは Go の側)
		`| parse rl_user_state /^(?<rl_v_user_state>[a-z_]{1,32})$/`,
		`| parse rl_auth_via /^(?<rl_v_auth_via>[a-z_]{1,32})$/`,
		`| parse rl_signup_result /^(?<rl_v_signup_result>success)$/`,
		`| parse rl_signup_id /^(?<rl_v_signup_id>[A-Za-z0-9_-]{1,64})$/`,
		// signup の行の印と、作った種類と ID の組
		"(?<rl_ks>", "count(rl_ks) as rl_signup_lines", "count(rl_v_signup) as rl_signups", "latest(rl_v_signup_result) as signup_result",
		// 緩い形の数 (解釈率のクエリだけ)
		"parse @message /(?<rl_lu>actor kind=)/", "parse @message /(?<rl_la>auth result=)/", "parse @message /(?<rl_ls>signup result=)/",
		"sum(rl_user_loose) as rl_kind_user_loose", "sum(rl_signup_lines) as rl_kind_signup",
		// state は actor の組の 3 つ目 (形に合わなければ組にならない。state= の無い行は "-")
		`| parse rl_user /^(?<user_kind>[a-z_]{1,32}) (?<user_id>[A-Za-z0-9_-]{1,64}) (?<rl_user_st>[a-z_]{1,32}|-)$/`,
	} {
		if !strings.Contains(lines, want) {
			t.Errorf("解釈率のクエリに %q が無い:\n%s", want, lines)
		}
	}
	// state の付いた要求は、利用者ごとの数 (0071 の U1・U2、0094 の U3) に入れない (by と同じ扱い)
	for _, name := range []string{UserProbeSummary, UserProbeIDs} {
		if !strings.Contains(byName[name], "| filter not ispresent(user_state)") || !strings.Contains(byName[name], "| filter not ispresent(by_id)") {
			t.Errorf("%s が state の付いた要求を外していない:\n%s", name, byName[name])
		}
		if strings.Contains(byName[name], "rl_lu") {
			t.Errorf("%s に緩い形の数がある (解釈率のクエリだけ):\n%s", name, byName[name])
		}
	}
	if !strings.Contains(IPUsersQuery(col.prof), "| filter not ispresent(user_state)") {
		t.Errorf("U3 が state の付いた要求を外していない")
	}
	// state を書かない設定の U1 は今のまま (state の filter を入れない)
	plain, _ := New(probeSource(t), probeChecks("web"), &cwlogstest.Fake{})
	if q := UserSummaryQuery(plain.prof, plain.checks, false); strings.Contains(q, "user_state") {
		t.Errorf("state を書かない設定に state の filter:\n%s", q)
	}
}

func TestUserStateCollect(t *testing.T) {
	var ev []cwlogstest.Event
	n := 0
	add := func(count int, method, uri string, status int, extra ...string) {
		for i := 0; i < count; i++ {
			n++
			ev = append(ev, userReq(day21(1, n/60, n%60), rid(n), method, uri, "198.51.100.7", status, extra...)...)
		}
	}
	add(10, "GET", "/items", 200, "actor kind=user id=42")
	add(3, "GET", "/items", 200, "actor kind=user id=50 state=withdrawn")
	add(2, "GET", "/items", 401, "actor kind=user id=51 state=locked")
	add(1, "GET", "/items", 200, "actor kind=user id=52 state=active")    // 無いのと同じ
	add(1, "GET", "/items", 200, "actor kind=user id=53 state=Withdrawn") // 形に合わない state は actor ごと捨てる (ふつうの利用者に数えない)
	add(1, "GET", "/items", 200, "actor kind=user id=54 state=unconfirmed by=staff:5")
	// via の 9 つ。形に合うが 9 つに無い値は other に寄せて auth_via_unknown にも数える。形に合わない値は手段なし
	for _, via := range []string{"password", "password", "remember", "otp", "oauth", "app", "reset", "signup", "confirm", "other", "sso_x", "SSO"} {
		add(1, "POST", "/session", 302, "auth result=success kind=user id=42 via="+via)
	}
	// 登録の行
	add(3, "POST", "/users", 201, "signup result=success kind=user id=60 via=form")
	add(1, "POST", "/staff/users", 201, "signup result=success kind=user id=61 via=staff by=staff:5")
	add(1, "POST", "/users", 201, "signup result=success kind=user id=62")
	add(1, "POST", "/users", 201, "signup result=success kind=user id=a@b via=form") // 形に合わない ID
	add(1, "POST", "/users", 201, "signup result=failure kind=user id=63 via=form")  // 失敗の行は今の形に無い (捨てる)
	add(2, "GET", "/items", 200, "actor kind=User id=70")                            // 形に合わない種類 (捨てる)
	add(2, "GET", "/items", 200, "actor kind=user  id=71")                           // 設定の正規表現に当たらない (緩い形だけが数える)
	src := userSource(looseState, looseAuthVia)
	src.Request.Signup = &config.RequestSignup{Regex: looseSignup}
	sink, col, _, err := collectRequests(t, src, checksCfg(), ev, userWindow)
	if err != nil {
		t.Fatal(err)
	}
	rs := col.FormatStats().Requests
	u, a, s := rs.Users, rs.Auth, rs.Signups
	if u.Requests != 17 || u.Invalid != 3 || fmt.Sprint(u.States) != "map[locked:2 unconfirmed:1 withdrawn:3]" || u.By != 1 {
		t.Fatalf("users: %+v", u)
	}
	if a.Success != 12 || a.ViaUnknown != 1 || fmt.Sprint(a.Via) != "map[:1 app:1 confirm:1 oauth:1 other:2 otp:1 password:2 remember:1 reset:1 signup:1]" {
		t.Fatalf("auth: %+v", a)
	}
	if s == nil || s.Success != 5 || s.By != 1 || s.Invalid != 2 || fmt.Sprint(s.Via) != "map[:1 form:3 staff:1]" {
		t.Fatalf("signups: %+v", s)
	}
	m := sink.metrics()
	for k, want := range map[string]float64{
		"2026-10-21|user_requests_state|withdrawn": 3, "2026-10-21|user_requests_state|locked": 2, "2026-10-21|user_requests_state|unconfirmed": 1,
		"2026-10-21|auth_success|reset": 1, "2026-10-21|auth_success|signup": 1, "2026-10-21|auth_success|confirm": 1, "2026-10-21|auth_success|other": 2,
		"2026-10-21|auth_via_unknown|":   1,
		"2026-10-21|signup_success|form": 3, "2026-10-21|signup_success|staff": 1, "2026-10-21|signup_success|": 1,
		"2026-10-21|signup_by|": 1, "2026-10-21|signup_invalid|": 2,
	} {
		if got, ok := m[k]; !ok || got != want {
			t.Errorf("%s = %v (%v), want %v", k, got, ok, want)
		}
	}
	for _, r := range sink.recs {
		if mt := r.(record.Metric); strings.HasPrefix(mt.Metric, "signup_") && mt.From != record.KindHTTPUser {
			t.Errorf("%s の From が %s", mt.Metric, mt.From)
		}
	}
	// doctor の「行の種類」: 設定に当たった数と、緩い形の数を並べる
	sum, err := col.RequestSummary(t.Context(), userWindow.From, userWindow.To)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, k := range sum.Kinds {
		if k.Loose >= 0 {
			kinds = append(kinds, fmt.Sprintf("%s=%d/%d", k.Name, k.Lines, k.Loose))
		}
	}
	if got := strings.Join(kinds, " "); got != "user_id=20/22 auth=12/12 signup=7/7" {
		t.Fatalf("行の種類 (当たった/緩い形): %s", got)
	}
}

// state の付いた要求は、利用者ごとの数 (U1) に入れない。数は user_requests_state に残る。
func TestUserStateExcludedFromProbes(t *testing.T) {
	var ev []cwlogstest.Event
	for i := 0; i < 6; i++ {
		ev = append(ev, userReq(day21(2, 0, i), rid(i), "GET", "/admin", "198.51.100.7", 403, "actor kind=user id=42")...)
		ev = append(ev, userReq(day21(2, 1, i), rid(100+i), "GET", "/admin", "198.51.100.7", 403, "actor kind=user id=50 state=withdrawn")...)
	}
	src := probeSource(t)
	src.Request.UserID.Regex = actorStateRegex
	sink, _, err := collectProbe(t, src, probeChecks("web"), ev, userWindow, map[record.Kind]bool{record.KindHTTPUser: true})
	if err != nil {
		t.Fatal(err)
	}
	m := userMetrics(sink)
	if m["2026-10-21|user_denied|user:42"] != 6 {
		t.Fatalf("ふつうの利用者の拒否: %s", dump(m))
	}
	if _, ok := m["2026-10-21|user_denied|user:50"]; ok {
		t.Fatalf("state の付いた要求を U1 に数えた: %s", dump(m))
	}
}
