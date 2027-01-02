package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/report"
	"github.com/CircleAround/arata/internal/store"
)

// login_followup (ADR 0163): クエリ A の部品の行だけで、怪しいログインと後の重い操作を結ぶ (収集 → 日の値・いつもの送り元の表 → 判定)。
// クエリの本数も文も、このチェックを書かないときと同じ。値はすべて架空。実 AWS には接続しない。
// 会社と国の表は writeOrgs (10.<n>.0.0/16 が会社 n。5 は US、ほかは JP)。

const followupChecks = `  login_followup:
    sources: [web]
    marks: [foreign, new_source]
    countries: [JP]
    heavy: [email_change]
ip_orgs: ip-orgs.tsv
`

const followupAuth = `      auth:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] auth result=(?P<auth_result>success|failure) kind=(?P<auth_kind>[a-z_]{1,32}) id=(?P<auth_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<auth_via>[a-z_]{1,32}))?$'
      signup:
`

func at(hh, mm, ss int) string {
	return fmt.Sprint(time.Date(2026, 10, 21, hh, mm, ss, 0, time.UTC).UnixMilli())
}

// followupRows は、user:70 が 02:10:05 に国の外 (10.5.0.9) からログインし、03:05:30 にメールアドレスを変えた行。user:71 は国内 (10.1.0.9) で同じ事をする。
func followupRows() []map[string]string {
	email := cwlogs.AfterCol("email_change")
	login := func(hour string, t, ip, id string) map[string]string {
		return cwlogstest.Rows("t", hour, "a_t", t, "a_t2", t, "ip", ip, "a_n", "1", "a_akind", "user", "a_aid", id, "a_avia", "password")
	}
	write := func(hour string, t, ip, id string) map[string]string {
		return cwlogstest.Rows("t", hour, "a_t", t, "a_t2", t, "ip", ip, "a_n", "1", "a_n_ok", "1", "user_kind", "user", "user_id", id, email, "1")
	}
	return []map[string]string{
		login("2026-10-21 02:00:00.000", at(2, 10, 5), "10.5.0.9", "70"),
		write("2026-10-21 03:00:00.000", at(3, 5, 30), "10.5.0.9", "70"),
		login("2026-10-21 02:00:00.000", at(2, 20, 0), "10.1.0.9", "71"),
		write("2026-10-21 02:00:00.000", at(2, 25, 0), "10.1.0.9", "71"),
	}
}

func followupHarness(t *testing.T, checks string, parts string, extra ...map[string]string) *harness {
	t.Helper()
	src := strings.Replace(activitySource, "      signup:\n", followupAuth, 1)
	if parts != "" {
		src = strings.Replace(src, "    kind: cloudwatch-logs\n", "    kind: cloudwatch-logs\n    parts: "+parts+"\n", 1)
	}
	profiles := strings.ReplaceAll(activityProfiles, "user_inactive_access]", "user_inactive_access, login_followup]")
	profiles = strings.Replace(profiles, "    ignore_states: [unconfirmed]\n", "    ignore_states: [unconfirmed]\n    after_reset: { email_change: [email] }\n", 1)
	profiles = withEndpoints(profiles, "  email: [{ methods: [PATCH], paths: [/account/email] }]\n")
	h := newHarnessWith(t, src, profiles+checks)
	if checks != "" {
		writeOrgs(t, h, "2026-10")
	}
	h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "2", "rl_user_lines", "1", "rl_kind_user", "1000")))
	h.logs.On("as a_n,", cwlogstest.Response{Rows: append(followupRows(), extra...)})
	return h
}

func followupFindings(r *RunResult) map[string]string {
	got := map[string]string{}
	for k, class := range classes(r.Report) {
		if rest, ok := strings.CutPrefix(k, "login_followup/"); ok {
			got[rest] = class
		}
	}
	for _, f := range r.Report.Findings.New {
		if f.Check == "login_followup" {
			got[f.Key] = "new:" + f.Severity
		}
	}
	return got
}

// userSourceRows は元のストアの、いつもの送り元の表の行 (<利用者>|<会社>|<first_seen>|<止めか>)。
func userSourceRows(t *testing.T, h *harness) []string {
	t.Helper()
	rows, err := h.sql(t).Query(`SELECT user, org, first_seen, clean_from FROM user_sources ORDER BY user, org, device`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var user, org string
		var first, clean int64
		if err := rows.Scan(&user, &org, &first, &clean); err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%s|%s|%d|%v", user, org, first, clean == store.UserSourceHeld))
	}
	return out
}

func TestLoginFollowupEndToEnd(t *testing.T) {
	run := func(checks string) (map[string]string, []string, *RunResult, *harness) {
		h := followupHarness(t, checks, "")
		r, err := h.open(t).Run(context.Background(), "sdaily")
		if err != nil {
			t.Fatal(err)
		}
		return followupFindings(r), h.logs.Queries(), r, h
	}
	without, before, r, _ := run("")
	skipped := false
	for _, s := range r.Report.Coverage.ChecksSkipped {
		skipped = skipped || s.Check == "login_followup" && strings.Contains(s.Reason, "sources is empty")
	}
	if len(without) != 0 || !skipped {
		t.Fatalf("設定に無いのに出た・skip の理由が無い: %v %+v", without, r.Report.Coverage.ChecksSkipped)
	}
	got, after, r, h := run(followupChecks)
	// user:70 は国の外 + 重い操作で high。user:71 は国内の初めての会社だが、表が始まったばかりなので「初めて」と言えない (出さない)
	if fmt.Sprint(got) != "map[user:70|2026-10-21:new:high]" {
		t.Fatalf("%v\n%+v", got, r.Report.Coverage)
	}
	for _, f := range r.Report.Findings.New {
		if f.Check == "login_followup" && (f.Data["login_at"] != "2026-10-21T02:10:05Z" || fmt.Sprint(f.Data["marks"]) != "[foreign]" || fmt.Sprint(f.Data["actions"]) != "[email_change]" || f.Data["source_org"] != "as64505") {
			t.Fatalf("data: %v", f.Data)
		}
	}
	// クエリの本数も文も、書かないときと同じ
	if strings.Join(after, "\n---\n") != strings.Join(before, "\n---\n") {
		t.Fatalf("クエリが変わった: %d → %d", len(before), len(after))
	}
	// 表: 指摘にした user:70 の会社は止め。user:71 の会社は、ログイン中の要求の時から覚えている
	rows := strings.Join(userSourceRows(t, h), " ")
	if !strings.Contains(rows, "user:70|as64505|0|true") || !strings.Contains(rows, fmt.Sprintf("user:71|as64501|%d|false", time.Date(2026, 10, 21, 2, 20, 0, 0, time.UTC).Unix())) {
		t.Fatalf("表: %s", rows)
	}
}

// --dry-run は、元のストアのいつもの送り元の表を変えない (判定は出す)。
func TestLoginFollowupDryRun(t *testing.T) {
	h := followupHarness(t, followupChecks, "")
	// 03:30 の本番の回: 02 時の部品 (ログイン) は読んだが、user:70 の操作 (03:05) はまだ読んでいない。表には、ログイン中の要求の行だけがある
	h.now = time.Date(2026, 10, 21, 3, 30, 0, 0, time.UTC)
	h.scheduled(t, "hourly")
	before := userSourceRows(t, h)
	if len(before) == 0 || strings.Contains(strings.Join(before, " "), "true") {
		t.Fatalf("比べになっていない (止めた行がある・行が無い): %v", before)
	}
	// 09:00 の試しの実行: 操作まで読んで指摘にする (写しの表では user:70 の会社を止める)。元の表は変わらない
	h.now = time.Date(2026, 10, 21, 9, 0, 0, 0, time.UTC)
	r := h.dryRun(t, "sdaily", 24*time.Hour)
	if got := followupFindings(r); fmt.Sprint(got) != "map[user:70|2026-10-21:new:high]" {
		t.Fatalf("%v", got)
	}
	if after := userSourceRows(t, h); strings.Join(after, " ") != strings.Join(before, " ") {
		t.Fatalf("試しの実行が、元の表を変えた:\n%v\n%v", before, after)
	}
}

// 重大度の下限で観測を捨てる回でも、表は進める (知らせるかと、覚えるかは別)。捨てた観測は deferred_items に載る。
func TestLoginFollowupLearnsBelowMinSeverity(t *testing.T) {
	h := followupHarness(t, followupChecks, "")
	p := h.cfg.Profiles["hourly"]
	p.MinSeverity = "critical"
	h.cfg.Profiles["hourly"] = p
	h.now = time.Date(2026, 10, 21, 4, 30, 0, 0, time.UTC)
	r, err := h.open(t).Run(context.Background(), "hourly")
	if err != nil {
		t.Fatal(err)
	}
	if got := followupFindings(r); len(got) != 0 {
		t.Fatalf("下限より下なのに出た: %v", got)
	}
	found := false
	for _, d := range r.Report.DeferredItems {
		found = found || d.Check == "login_followup" && d.Key == "user:70|2026-10-21" && d.Severity == "high"
	}
	if rows := strings.Join(userSourceRows(t, h), " "); !found || !strings.Contains(rows, "user:70|as64505|0|true") {
		t.Fatalf("deferred_items: %+v\n表: %s", r.Report.DeferredItems, rows)
	}
}

// 回し方を変えても、答えは同じ (Issue の受け入れの条件 b・c)。1 日を 1 回で読む回・毎時の回・同じ時を 2 度・部品が 15 分のソース。
// 指摘は 1 度だけ新規になり、後の回では未対応のまま (二度知らせない)。表の行も同じ。
func TestLoginFollowupAnyCadence(t *testing.T) {
	ctx := context.Background()
	type outcome struct {
		news []string
		rows string
	}
	// 同じ時に同じ送り元から 2 回ログインした利用者 (行は 1 つ。最初 04:01、最後 04:59) が、最後のログインの 31 分後 (05:30) にメールを変える。
	// 最初のログインの窓 (05:01 まで) には入らず、最後のログインの窓で数える (ADR 0163 の 3 節)
	twice := []map[string]string{
		cwlogstest.Rows("t", "2026-10-21 04:00:00.000", "a_t", at(4, 1, 0), "a_t2", at(4, 59, 0), "ip", "10.5.0.9", "a_n", "2", "a_akind", "user", "a_aid", "72", "a_avia", "password"),
		cwlogstest.Rows("t", "2026-10-21 05:00:00.000", "a_t", at(5, 30, 0), "a_t2", at(5, 30, 0), "ip", "10.5.0.9", "a_n", "1", "a_n_ok", "1", "user_kind", "user", "user_id", "72", cwlogs.AfterCol("email_change"), "1"),
	}
	play := func(parts string, steps ...string) outcome {
		t.Helper()
		h := followupHarness(t, followupChecks, parts, twice...)
		e := h.open(t)
		var out outcome
		for _, step := range steps {
			profile, clock, _ := strings.Cut(step, "@")
			at, err := time.Parse("15:04", clock)
			if err != nil {
				t.Fatal(err)
			}
			h.now = time.Date(2026, 10, 21, at.Hour(), at.Minute(), 0, 0, time.UTC)
			r, err := e.Run(ctx, profile)
			if err != nil {
				t.Fatalf("%s: %v", step, err)
			}
			for k, class := range followupFindings(r) {
				if strings.HasPrefix(class, "new") {
					out.news = append(out.news, k+"="+class)
				}
			}
		}
		sort.Strings(out.news)
		out.rows = strings.Join(userSourceRows(t, h), " ")
		return out
	}
	want := play("", "sdaily@09:00")
	if fmt.Sprint(want.news) != "[user:70|2026-10-21=new:high user:72|2026-10-21=new:high]" {
		t.Fatalf("1 回で読む回: %+v", want)
	}
	for name, got := range map[string]outcome{
		"毎時":               play("", "hourly@02:30", "hourly@03:30", "hourly@04:30", "hourly@05:30", "sdaily@09:00"),
		"同じ時を 2 度":         play("", "hourly@03:30", "hourly@03:30", "hourly@04:30", "hourly@04:30", "sdaily@09:00", "sdaily@09:00"),
		"数時間をまとめて":         play("", "hourly@06:30", "sdaily@09:00"),
		"部品が 15 分":         play("15m", "sdaily@09:00"),
		"部品が 15 分で 15 分ごと": play("15m", "hourly@02:20", "hourly@02:35", "hourly@03:05", "hourly@03:20", "hourly@03:35", "hourly@04:20", "hourly@05:05", "hourly@05:50", "sdaily@09:00"),
	} {
		if fmt.Sprint(got.news) != fmt.Sprint(want.news) || got.rows != want.rows {
			t.Errorf("%s: %+v\nwant %+v", name, got, want)
		}
	}
}

// 部品が 15 分のソースで、時の途中に判定した後に操作が増えた時 (Issue #387 の形)。
// login_followup の data は時ごとの数を持たず、操作ごとの数 (counts の min・max) を持つ。指摘が開いている間に数だけが増えても、
// 重大度・印・操作の名前 (証拠) は変わらないので、出直さない。
func TestLoginFollowupMidHourJudgement(t *testing.T) {
	ctx := context.Background()
	h := followupHarness(t, followupChecks, "15m")
	email := cwlogs.AfterCol("email_change")
	row := func(quarter string, t string, extra ...string) map[string]string {
		return cwlogstest.Rows(append([]string{"t", quarter, "a_t", t, "a_t2", t, "ip", "10.5.0.9", "a_n", "1"}, extra...)...)
	}
	h.logs.On("as a_n,", cwlogstest.Response{Rows: []map[string]string{
		row("2026-10-21 02:00:00.000", at(2, 10, 5), "a_akind", "user", "a_aid", "70", "a_avia", "password"),
		row("2026-10-21 02:15:00.000", at(2, 20, 0), "a_n_ok", "1", "user_kind", "user", "user_id", "70", email, "1"),
		row("2026-10-21 02:30:00.000", at(2, 40, 0), "a_n_ok", "1", "user_kind", "user", "user_id", "70", email, "1"),
	}})
	e := h.open(t)
	counts := func(clock time.Time, profile string) (string, string) {
		t.Helper()
		h.now = clock
		r, err := e.Run(ctx, profile)
		if err != nil {
			t.Fatal(err)
		}
		for class, fs := range map[string][]report.Finding{"new": r.Report.Findings.New, "changed": r.Report.Findings.Changed, "still_open": r.Report.Findings.StillOpen, "already_reported": r.Report.AlreadyReported} {
			for _, f := range fs {
				if f.Check == "login_followup" {
					return class, fmt.Sprint(f.Data["counts"], f.Data["unknown"])
				}
			}
		}
		return "", ""
	}
	// 02:37: 02:00 と 02:15 の部品まで読んだ。操作は 1 回。後の窓はまだ読み終えていない
	const partial = "map[email_change:map[max:1 min:1]] map[follow_unread:true marks:[new_source]]"
	if class, got := counts(time.Date(2026, 10, 21, 2, 37, 0, 0, time.UTC), "hourly"); class != "new" || got != partial {
		t.Fatalf("途中の判定: %s %s", class, got)
	}
	// 02:52: 02:30 の部品で操作が 2 回に増えた。重大度・印・操作の名前は同じなので出直さない (二度知らせない)。
	// 今の作り (Issue #387): 開いている指摘の data は、最初に知らせた時のまま残る。数 (1 回) も follow_unread も、途中の値のまま。
	// 直すのは #387。直した時は、ここの期待を「数が 2 回・follow_unread なし」に変える
	for _, step := range []struct {
		at      time.Time
		profile string
	}{{time.Date(2026, 10, 21, 2, 52, 0, 0, time.UTC), "hourly"}, {time.Date(2026, 10, 21, 9, 0, 0, 0, time.UTC), "sdaily"}} {
		if class, got := counts(step.at, step.profile); class != "already_reported" || got != partial {
			t.Fatalf("%s の回: %s %s (Issue #387 を直したなら、期待を変える)", step.profile, class, got)
		}
	}
}

// login_waf_risk と同じ出来事を 2 件にしない (ADR 0163 の 1 節)。抑えるのは、その回のプロファイルで login_waf_risk が走る時だけ。
// 設定に書いてあっても、プロファイルに無ければ login_followup が出す (どちらも出ない事にしない)。
func TestLoginFollowupAndLoginWAFRisk(t *testing.T) {
	run := func(profile string, trial ...string) map[string]string {
		src := strings.Replace(activitySource, "      signup:\n", followupAuth, 1) + wafSources
		profiles := strings.Replace(activityProfiles, "checks: [root_usage, signup_burst, user_inactive_access]", "checks: [root_usage, signup_burst, user_inactive_access, login_followup]", 1)
		profiles = strings.Replace(profiles, "checks: [default-daily, signup_burst, user_inactive_access]", "checks: [default-daily, signup_burst, user_inactive_access, login_followup, login_waf_risk]", 1)
		profiles = strings.Replace(profiles, "    ignore_states: [unconfirmed]\n", "    ignore_states: [unconfirmed]\n    after_reset: { email_change: [email] }\n", 1)
		profiles = withEndpoints(profiles, "  email: [{ methods: [PATCH], paths: [/account/email] }]\n  signup: [{ methods: [POST], paths: [/users] }]\n  login: [{ methods: [POST], paths: [/login] }]\n")
		h := newHarnessWith(t, src, profiles+`  signup_waf:
    sources: [waf]
    endpoints: [signup]
  login_waf_risk:
    endpoints: [login]
    labels: ["awswaf:managed:aws:atp:signal:credential_compromised"]
    account_update_severity: medium
  login_followup:
    sources: [web]
    marks: [foreign, leaked]
    countries: [JP]
    heavy: [email_change]
ip_orgs: ip-orgs.tsv
`)
		writeOrgs(t, h, "2026-10")
		h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "2", "rl_user_lines", "1", "rl_kind_user", "1000")))
		h.logs.On("as a_n,", cwlogstest.Response{Rows: followupRows()[:2]})
		h.logs.On("(?<sw_create>", cwlogstest.Response{Rows: []map[string]string{
			cwlogstest.Rows("t", "2026-10-21 02:10:00.000", "ip", "10.5.0.9", "action", "ALLOW", "method", "POST", "cp", "0", "tp", "0", "lp", "1", "n", "1", "rl_ac3b06c0309f", "1"),
		}})
		p := h.cfg.Profiles[profile]
		p.Trial = trial
		h.cfg.Profiles[profile] = p
		r, err := h.open(t).Run(context.Background(), profile)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, f := range r.Report.Findings.New {
			if f.Key == "user:70|2026-10-21" {
				got[f.Check] = f.Severity + fmt.Sprint(f.Data["marks"])
			}
		}
		return got
	}
	if got := run("sdaily"); fmt.Sprint(got) != "map[login_waf_risk:high<nil>]" {
		t.Errorf("両方が走る回: %v", got)
	}
	if got := run("hourly"); fmt.Sprint(got) != "map[login_followup:high[foreign leaked]]" {
		t.Errorf("login_followup だけの回: %v", got)
	}
	// login_waf_risk が試し (記録も知らせもしない。ADR 0168) なら、login_followup が出す (どちらも出ない事にしない)
	if got := run("sdaily", "login_waf_risk"); fmt.Sprint(got) != "map[login_followup:high[foreign leaked]]" {
		t.Errorf("login_waf_risk が試しの回: %v", got)
	}
}

// 前の活動の記録が無い人 (#406): 登録の日を覚えて、「ずっと来ていない人」と「登録したばかりの人」を、判定で読む日の外でも見分ける。
func TestLoginFollowupDormantUnrecorded(t *testing.T) {
	day0 := time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC)
	var ev []cwlogstest.Event
	add := func(at time.Time, lines ...string) {
		for i, body := range lines {
			ev = append(ev, cwlogstest.Event{Time: at.Add(time.Duration(i) * time.Millisecond), Fields: map[string]string{"@message": fmt.Sprintf("I, [x] INFO -- : [q%s] %s", at.Format("0102150405"), body)}})
		}
	}
	signup := func(day, id int) {
		add(day0.AddDate(0, 0, day).Add(3*time.Hour+time.Duration(id)*time.Second), `Started POST "/users" for 10.1.0.9 at x`, fmt.Sprintf("signup result=success kind=user id=%d via=form", id), "Completed 201 Created")
	}
	use := func(day, id int) { // 国の外からログインし、メールアドレスを変える
		at := day0.AddDate(0, 0, day).Add(4*time.Hour + time.Duration(id)*time.Second)
		add(at, `Started POST "/login" for 10.5.0.9 at x`, fmt.Sprintf("auth result=success kind=user id=%d via=password", id), "Completed 200 OK")
		add(at.Add(5*time.Minute), `Started PATCH "/account/email" for 10.5.0.9 at x`, fmt.Sprintf("actor kind=user id=%d", id), "Completed 200 OK")
	}
	signup(0, 60)
	signup(0, 61)
	use(0, 99) // 登録の日を残し始めた日の、記録の無い人
	use(20, 61)
	use(20, 50)
	signup(35, 62)
	use(35, 60)
	use(35, 62)
	use(35, 51)
	h := followupHarness(t, strings.Replace(followupChecks, "[foreign, new_source]", "[foreign, dormant]", 1), "")
	h.logs.On("as a_n,", (&cwlogstest.Sim{Events: ev}).Response(nil))
	// この版より前から、活動の記録だけはある
	h.now = day0
	e := h.open(t)
	if _, _, err := e.st.TouchUsers(t.Context(), "web", "2026-01-01", []string{"user:1"}, ""); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, d := range []int{0, 20, 35} {
		h.now = day0.AddDate(0, 0, d+1).Add(time.Hour)
		r, err := e.Run(t.Context(), "sdaily")
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range r.Report.Findings.New {
			if f.Check == "login_followup" {
				got[fmt.Sprintf("%d:%v", d, f.Data["user"])] = fmt.Sprintf("%v %v %v", f.Data["marks"], f.Data["unknown"], f.Data["dormant_unrecorded"])
			}
		}
	}
	for k, want := range map[string]string{
		"0:user:99":  "[foreign dormant] <nil> true",  // 登録の日を残し始めたばかり: 付けるが、新しい人かもしれないと出す
		"20:user:61": "[foreign] <nil> <nil>",         // 20 日前に登録だけした人: 付けない
		"20:user:50": "[foreign dormant] <nil> true",  // 何の記録も無い人
		"35:user:60": "[foreign dormant] <nil> <nil>", // 登録だけして 35 日たった、作り置きのアカウント
		"35:user:62": "[foreign] <nil> <nil>",         // その日に登録した人
		"35:user:51": "[foreign dormant] <nil> <nil>", // 登録の日を 30 日残した後は、ふつうの印
	} {
		if got[k] != want {
			t.Errorf("%s: %q, want %q", k, got[k], want)
		}
	}
	if len(got) != 6 {
		t.Errorf("%v", got)
	}
}

// 印だけの組 (ADR 0171): 操作の前に 1 件、操作が始まればもう 1 件。まとめて読む回は、操作の方だけ。操作の無いログインは、どの回し方でも同じ 1 件。
func TestLoginFollowupAloneAnyCadence(t *testing.T) {
	only := cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", at(2, 30, 0), "a_t2", at(2, 30, 0), "ip", "10.5.0.9", "a_n", "1", "a_akind", "user", "a_aid", "73", "a_avia", "password")
	use := cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", at(2, 30, 1), "a_t2", at(2, 30, 1), "ip", "10.5.0.9", "a_n", "1", "a_n_ok", "1", "user_kind", "user", "user_id", "73")
	// user:70 の、ログインの直後の閲覧 (前の活動の日は、利用の行から決まる)
	view := cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", at(2, 10, 6), "a_t2", at(2, 10, 6), "ip", "10.5.0.9", "a_n", "1", "a_n_ok", "1", "user_kind", "user", "user_id", "70")
	checks := strings.Replace(followupChecks, "[foreign, new_source]", "[foreign, dormant]\n    alone: [{ marks: [dormant, foreign], severity: high }]", 1)
	// user:71 は国内で、記録の無い人の重い操作 (操作との組の medium。組は 1 つ欠ける)
	const early, acted, domestic, quiet = "user:70|2026-10-21|alone=high", "user:70|2026-10-21=high", "user:71|2026-10-21=medium", "user:73|2026-10-21|alone=high"
	for _, x := range []struct {
		name, parts, want string
		steps             []string
	}{
		{"1 日に 1 回", "", fmt.Sprint([]string{acted, domestic, quiet}), []string{"sdaily@09:00"}},
		{"毎時", "", fmt.Sprint([]string{acted, early, domestic, quiet}), []string{"hourly@03:02", "hourly@04:02", "hourly@05:02", "sdaily@09:00"}},
		{"15 分ごと", "15m", fmt.Sprint([]string{acted, early, domestic, quiet}), []string{"hourly@02:20", "hourly@02:35", "hourly@02:50", "hourly@03:05", "hourly@03:20", "hourly@04:20", "sdaily@09:00"}},
	} {
		rows := []map[string]string{view, only, use}
		h := followupHarness(t, checks, x.parts, rows...)
		e := h.open(t)
		if _, _, err := e.st.TouchUsers(t.Context(), "web", "2026-01-01", []string{"user:1"}, ""); err != nil {
			t.Fatal(err)
		}
		var news []string
		for _, step := range x.steps {
			profile, clock, _ := strings.Cut(step, "@")
			c, err := time.Parse("15:04", clock)
			if err != nil {
				t.Fatal(err)
			}
			h.now = time.Date(2026, 10, 21, c.Hour(), c.Minute(), 0, 0, time.UTC)
			r, err := e.Run(t.Context(), profile)
			if err != nil {
				t.Fatal(err)
			}
			for k, class := range followupFindings(r) {
				if sev, ok := strings.CutPrefix(class, "new:"); ok {
					news = append(news, k+"="+sev)
				} else if class != "still_open" {
					t.Errorf("%s %s: %s が %s", x.name, step, k, class)
				}
			}
		}
		sort.Strings(news)
		if fmt.Sprint(news) != x.want {
			t.Errorf("%s: %v\nwant %s", x.name, news, x.want)
		}
	}
}

// 再設定の起点 (ADR 0172): 朝のログインの high が開いている日の夜に、再設定 → 操作。もう 1 件が、どの回し方でも 1 度だけ出る。
// user_inactive_access は、contention を書いた設定では取り合いの無い再設定を出さないので、こちらが出す。書かない設定では、再設定の後の after_reset の操作だけで high を出すので、こちらは出さない。
func TestLoginFollowupResetAnyCadence(t *testing.T) {
	email := cwlogs.AfterCol("email_change")
	ip := func(id string) string { // 送り元は利用者ごとに別 (国の外)。78 と 79 だけが同じ
		if id == "79" {
			id = "78"
		}
		return "10.5." + id + ".9"
	}
	row := func(h, m int, ip string, kv ...string) map[string]string {
		return cwlogstest.Rows(append([]string{"t", fmt.Sprintf("2026-10-21 %02d:00:00.000", h), "a_t", at(h, m, 0), "a_t2", at(h, m, 0), "ip", ip, "a_n", "1"}, kv...)...)
	}
	start := func(h, m int, id, via string) map[string]string {
		return row(h, m, ip(id), "a_akind", "user", "a_aid", id, "a_avia", via)
	}
	change := func(h, m int, id string) map[string]string {
		return row(h, m, ip(id), "a_n_ok", "1", "user_kind", "user", "user_id", id, email, "1")
	}
	rows := []map[string]string{
		start(1, 5, "74", "password"), change(1, 10, "74"), start(6, 5, "74", "reset"), change(6, 10, "74"), // 夜は再設定 → 操作
		start(1, 6, "75", "password"), change(1, 12, "75"), start(6, 5, "75", "reset"), start(6, 6, "75", "password"), change(6, 10, "75"), // 夜は再設定 → ログイン → 操作
		start(6, 20, "76", "reset"), start(6, 21, "76", "password"), change(6, 25, "76"), // 再設定 → ログイン → 操作だけ: ログインの 1 件
		start(6, 30, "77", "reset"), // 操作が無い
		// 1 つの送り元が 2 人を再設定した: user_inactive_access が同じ日に high を出すので、こちらは出さない
		start(6, 40, "78", "reset"), change(6, 42, "78"), start(6, 41, "79", "reset"), change(6, 43, "79"),
	}
	const day = "|2026-10-21"
	const contention = "    contention: { ipv4_prefix: 16, ipv6_prefix: 48, surge_baseline_days: 7, surge_min_baseline_days: 5, surge_factor: 3, surge_min: 5 }\n"
	want := fmt.Sprint([]string{"user:70" + day, "user:74" + day, "user:74" + day + "|reset", "user:75" + day, "user:75" + day + "|reset", "user:76" + day})
	for _, x := range []struct {
		name, parts, contention string
		steps                   []string
	}{
		{"contention を書かない", "", "", []string{"hourly@02:02", "hourly@08:02", "sdaily@09:00"}},
		{"1 日に 1 回", "", contention, []string{"sdaily@09:00"}},
		{"毎時", "", contention, []string{"hourly@02:02", "hourly@03:02", "hourly@04:02", "hourly@05:02", "hourly@06:02", "hourly@07:02", "hourly@08:02", "sdaily@09:00"}},
		{"15 分ごと", "15m", contention, []string{"hourly@01:20", "hourly@01:35", "hourly@02:20", "hourly@03:20", "hourly@06:20", "hourly@06:35", "hourly@06:50", "hourly@07:20", "sdaily@09:00"}},
	} {
		h := followupHarness(t, x.contention+strings.Replace(followupChecks, "    marks:", "    reset: true\n    marks:", 1), x.parts, rows...)
		e := h.open(t)
		var news, others []string
		for _, step := range x.steps {
			profile, clock, _ := strings.Cut(step, "@")
			c, err := time.Parse("15:04", clock)
			if err != nil {
				t.Fatal(err)
			}
			h.now = time.Date(2026, 10, 21, c.Hour(), c.Minute(), 0, 0, time.UTC)
			r, err := e.Run(t.Context(), profile)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range r.Report.Findings.New {
				if f.Check == "user_inactive_access" {
					others = append(others, f.Key)
				}
			}
			for k, class := range followupFindings(r) {
				if class == "new:high" {
					news = append(news, k)
				} else if class != "still_open" {
					t.Errorf("%s %s: %s が %s", x.name, step, k, class)
				}
			}
		}
		sort.Strings(news)
		sort.Strings(others)
		want, wantOthers := want, fmt.Sprint([]string{"user:78" + day, "user:79" + day})
		if x.contention == "" {
			want = fmt.Sprint([]string{"user:70" + day, "user:74" + day, "user:75" + day, "user:76" + day})
			wantOthers = fmt.Sprint([]string{"user:74" + day, "user:75" + day, "user:76" + day, "user:78" + day, "user:79" + day})
		}
		if fmt.Sprint(others) != wantOthers {
			t.Errorf("%s: user_inactive_access: %v", x.name, others)
		}
		if fmt.Sprint(news) != want {
			t.Errorf("%s: %v\nwant %s", x.name, news, want)
		}
	}
}

// 試しの検査の行 (deferred_items) に、付いた印の名前と、当たった組が出る (#416)。印の語彙だけで、送り元などは出ない。印を持たない検査の行は変わらない。
func TestLoginFollowupTrialShowsMarks(t *testing.T) {
	only := cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", at(2, 30, 0), "a_t2", at(2, 30, 0), "ip", "10.5.0.9", "a_n", "1", "a_akind", "user", "a_aid", "73", "a_avia", "password")
	use := cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", at(2, 30, 1), "a_t2", at(2, 30, 1), "ip", "10.5.0.9", "a_n", "1", "a_n_ok", "1", "user_kind", "user", "user_id", "73")
	h := followupHarness(t, strings.Replace(followupChecks, "[foreign, new_source]", "[foreign, dormant]\n    alone: [{ marks: [dormant, foreign], severity: high }]", 1), "", only, use)
	p := h.cfg.Profiles["sdaily"]
	p.Trial = []string{"login_followup", "signup_burst"}
	h.cfg.Profiles["sdaily"] = p
	h.now = time.Date(2026, 10, 21, 9, 0, 0, 0, time.UTC)
	e := h.open(t)
	if _, _, err := e.st.TouchUsers(t.Context(), "web", "2026-01-01", []string{"user:1"}, ""); err != nil {
		t.Fatal(err)
	}
	r, err := e.Run(context.Background(), "sdaily")
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]string{}
	for _, d := range r.Report.DeferredItems {
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		rows[d.Key] = string(b)
	}
	if got := rows["user:73|2026-10-21|alone"]; !strings.HasSuffix(got, `"trial":true,"marks":["foreign","dormant"],"alone":["foreign+dormant"]}`) {
		t.Errorf("印だけの指摘: %s", got)
	}
	if got := rows["user:70|2026-10-21"]; !strings.HasSuffix(got, `"trial":true,"marks":["foreign","dormant"]}`) {
		t.Errorf("操作との組: %s", got)
	}
	if t.Failed() {
		t.Logf("%v", rows)
	}
}
