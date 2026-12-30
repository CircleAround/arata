package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/report"
)

// user_inactive_access の S と、signup の行で数える signup_burst (ADR 0098 の 2 節・3 節・5 節)。値はすべて架空。実 AWS には接続しない。
// web (request_lines) は時の単位で読まないソース。daily が形式の集計と A を、hourly は A だけを読む。

const activitySource = requestLinesSource + `      user_id:
        from: app_line
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] actor kind=(?P<user_kind>[a-z_]{1,32}) id=(?P<user_id>[A-Za-z0-9_-]{1,64})(?: state=(?P<user_state>[a-z_]{1,32}))?$'
      signup:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] signup result=(?P<signup_result>success) kind=(?P<signup_kind>[a-z_]{1,32}) id=(?P<signup_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<signup_via>[a-z_]{1,32}))?$'
`

const activityProfiles = `  hourly:
    window: 1h
    min_severity: high
    checks: [root_usage, signup_burst, user_inactive_access]
  sdaily:
    window: 24h
    checks: [default-daily, signup_burst, user_inactive_access]
checks:
  signup_burst:
    sources: [web]
  user_inactive_access:
    sources: [web]
    states: [withdrawn, locked]
    ignore_states: [unconfirmed]
`

func activityQueryCount(h *harness) int {
	n := 0
	for _, q := range h.logs.Queries() {
		if strings.Contains(q, "as a_n,") {
			n++
		}
	}
	return n
}

// ms は 10-21 の hh:mm の、エポックからのミリ秒 (A の a_t)。
func ms(hh, mm int) string {
	return fmt.Sprint(time.Date(2026, 10, 21, hh, mm, 0, 0, time.UTC).UnixMilli())
}

func TestUserInactiveAccessAcrossProfiles(t *testing.T) {
	h := newHarnessWith(t, activitySource, activityProfiles)
	ctx := context.Background()
	h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "1000")))
	// A は時ごとに流れ、その時の行だけが残る。02:10 に通った要求 (critical)、03:00 に拒まれた要求 (medium)、04:00 から 3 人の登録、08:20 に通った要求
	h.logs.On("as a_n,", cwlogstest.Response{Rows: []map[string]string{
		cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "ip", "198.51.100.7", "a_n", "2", "a_n_ok", "1", "user_kind", "user", "user_id", "50", "user_state", "withdrawn"),
		cwlogstest.Rows("t", "2026-10-21 03:00:00.000", "ip", "198.51.100.9", "a_n", "1", "a_n_ok", "0", "user_kind", "user", "user_id", "51", "user_state", "locked"),
		cwlogstest.Rows("t", "2026-10-21 05:00:00.000", "ip", "192.0.2.10", "a_n", "3", "user_kind", "user", "user_id", "42"),
		cwlogstest.Rows("t", "2026-10-21 04:00:00.000", "a_t", ms(4, 0), "ip", "203.0.113.7", "a_n", "1", "a_skind", "user", "a_sid", "60", "signup_via", "form"),
		cwlogstest.Rows("t", "2026-10-21 04:00:00.000", "a_t", ms(4, 1), "ip", "203.0.113.7", "a_n", "1", "a_skind", "user", "a_sid", "61", "signup_via", "form"),
		cwlogstest.Rows("t", "2026-10-21 04:00:00.000", "a_t", ms(4, 2), "ip", "203.0.113.7", "a_n", "1", "a_skind", "user", "a_sid", "62", "signup_via", "form"),
		cwlogstest.Rows("t", "2026-10-21 08:00:00.000", "ip", "198.51.100.8", "a_n", "1", "a_n_ok", "1", "user_kind", "user", "user_id", "52", "user_state", "withdrawn"),
	}})
	e := h.open(t)

	r, err := e.Run(ctx, "sdaily")
	if err != nil {
		t.Fatal(err)
	}
	if n := activityQueryCount(h); n != 32 {
		t.Fatalf("daily A queries = %d, want 32 (10-20 00:00〜10-21 07:00)", n)
	}
	got := classes(r.Report)
	if got["user_inactive_access/user:50|2026-10-21"] != "new" || got["user_inactive_access/user:51|2026-10-21"] != "new" ||
		got["signup_burst/203.0.113.7|2026-10-21"] != "new" || got["user_inactive_access/user:52|2026-10-21"] != "" {
		t.Fatalf("daily findings: %v", got)
	}
	for _, f := range r.Report.Findings.New {
		if f.Check == "user_inactive_access" && f.Key == "user:50|2026-10-21" && f.Severity != "critical" {
			t.Fatalf("severity: %+v", f)
		}
	}
	// D (休眠): user_last_seen は A を読んだ時に始まる。始まりの日から dormant_days (既定 90) が過ぎるまで分からない
	if notes := strings.Join(r.Report.Coverage.Notes, "\n"); !strings.Contains(notes, "web の D (休眠) は 2027-01-19 まで分からない") ||
		!strings.Contains(notes, "web の D の分からない利用者: 1 人") {
		t.Fatalf("notes:\n%s", notes)
	}
	if prev, since, err := e.st.TouchUsers(ctx, "web", "2026-10-22", []string{"user:42", "user:50"}, ""); err != nil || since != "2026-10-21" ||
		prev["user:42"] != "2026-10-21" || prev["user:50"] != "" {
		t.Fatalf("user_last_seen: %v %s %v (state の付いた利用者は活動に数えない)", prev, since, err)
	}
	covered, _, err := e.latestPositions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pos := covered["web"]

	// hourly (90 分後): A の 08:00 と 09:00 だけを流す。web の位置は動かさない。medium は hourly では記録しない
	h.now = h.now.Add(90 * time.Minute)
	before, beforeA := len(h.logs.Started), activityQueryCount(h)
	r, err = e.Run(ctx, "hourly")
	if err != nil {
		t.Fatal(err)
	}
	if n := activityQueryCount(h) - beforeA; n != 2 || len(h.logs.Started)-before != 2 {
		t.Fatalf("hourly queries: A %d, all %d", n, len(h.logs.Started)-before)
	}
	if got := classes(r.Report); got["user_inactive_access/user:52|2026-10-21"] != "new" {
		t.Fatalf("hourly findings: %v", got)
	}
	covered, _, err = e.latestPositions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !covered["web"].Equal(pos) {
		t.Fatalf("hourly moved the position of web: %v -> %v", pos, covered["web"])
	}
}

// 取得の回 (collect --incremental): 日の頭から読み直すソースは A だけを読み、位置を動かさない。
func TestUserInactiveAccessIncremental(t *testing.T) {
	h := newHarnessWith(t, activitySource, strings.Replace(activityProfiles, "checks: [root_usage, signup_burst, user_inactive_access]", "checks: [root_usage, user_inactive_access]", 1))
	h.logs.On("as lines_total", userRows(userRow("1000")))
	h.logs.On("as a_n,", cwlogstest.Response{})
	e := h.open(t)
	cr, err := e.CollectIncremental(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if n := activityQueryCount(h); n != 32 || len(h.logs.Started) != 32 || len(cr.Formats) != 0 {
		t.Fatalf("incremental queries: A %d, all %d, formats %d", n, len(h.logs.Started), len(cr.Formats))
	}
	covered, _, err := e.latestPositions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := covered["web"]; ok {
		t.Fatalf("incremental set the position of web: %v", covered["web"])
	}
}

// doctor: A を queries の行で確かめ、費用を activity_cost の行に出す。
func TestDoctorUserActivity(t *testing.T) {
	h := newHarnessWith(t, activitySource, activityProfiles)
	h.logs.LogGroups = []string{"prod-app"}
	h.logs.On("ispresent", cwlogstest.Response{Rows: []map[string]string{cwlogstest.Rows("@message", "x", "arata_matched", "1")}})
	res := Doctor(context.Background(), h.cfg, h.deps, time.Hour)
	rows := map[string]DoctorRow{}
	for _, r := range res.Rows {
		rows[r.Source+"/"+r.Item] = r
	}
	if r := rows["web/queries"]; !strings.Contains(r.Detail, "user_activity") {
		t.Fatalf("web queries: %+v", r)
	}
	r := rows["web/activity_cost"]
	for _, want := range []string{"user_activity", "hourly", "sdaily", "1 時間ずつ", "1 日 24 本", "1 日分", "max_scan_gb が未設定"} {
		if !strings.Contains(r.Detail, want) {
			t.Errorf("activity_cost lacks %q: %+v", want, r)
		}
	}
}

// doctor: parts: 15m のソースは、部品の長さと 1 日の本数を activity_cost の行に出す (ADR 0101 の 4 節)。
func TestDoctorUserActivityQuarterParts(t *testing.T) {
	h := newHarnessWith(t, activitySource, activityProfiles)
	for i := range h.cfg.Sources {
		if h.cfg.Sources[i].ID == "web" {
			h.cfg.Sources[i].Parts = "15m"
		}
	}
	h.logs.LogGroups = []string{"prod-app"}
	h.logs.On("ispresent", cwlogstest.Response{Rows: []map[string]string{cwlogstest.Rows("@message", "x", "arata_matched", "1")}})
	res := Doctor(context.Background(), h.cfg, h.deps, time.Hour)
	for _, r := range res.Rows {
		if r.Source == "web" && r.Item == "activity_cost" {
			for _, want := range []string{"15 分ずつ", "1 日 96 本", "1 日分"} {
				if !strings.Contains(r.Detail, want) {
					t.Errorf("activity_cost lacks %q: %+v", want, r)
				}
			}
			return
		}
	}
	t.Fatal("activity_cost の行が無い")
}

// R+X (ADR 0098 の 2 節。3 段目の後半): 同じ送り元が 1 時間に 2 つの id を再設定し、その 1 人が 10 分後に使った。
// 収集が R と再設定の多い送り元を日の値に出し、チェックが X を足して high にする。registry は怪しい IP の一覧の設定を user_inactive_access に渡す。
func TestUserInactiveAccessResetSignals(t *testing.T) {
	src := strings.Replace(activitySource, "      signup:\n", `      auth:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] auth result=(?P<auth_result>success|failure) kind=(?P<auth_kind>[a-z_]{1,32}) id=(?P<auth_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<auth_via>[a-z_]{1,32}))?$'
      signup:
`, 1)
	profiles := activityProfiles + "    suspect_ip_reasons: [sign_in_failure]\nip_list:\n  reasons:\n    sign_in_failure: {}\n"
	h := newHarnessWith(t, src, profiles)
	ctx := context.Background()
	h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "1000")))
	h.logs.On("as a_n,", cwlogstest.Response{Rows: []map[string]string{
		cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", ms(2, 10), "a_t2", ms(2, 10), "ip", "192.0.2.220", "a_n", "1", "a_akind", "user", "a_aid", "70", "a_avia", "reset"),
		cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", ms(2, 15), "a_t2", ms(2, 15), "ip", "192.0.2.220", "a_n", "1", "a_akind", "user", "a_aid", "71", "a_avia", "reset"),
		cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", ms(2, 20), "a_t2", ms(2, 25), "ip", "192.0.2.221", "a_n", "4", "user_kind", "user", "user_id", "70"),
	}})
	e := h.open(t)
	c, ok := e.registry("sdaily").Get("user_inactive_access")
	if ui, _ := c.(checks.UserInactiveAccess); !ok || ui.IPList == nil {
		t.Fatalf("registry が ip_list を渡していない: %+v", c)
	}
	r, err := e.Run(ctx, "sdaily")
	if err != nil {
		t.Fatal(err)
	}
	got := classes(r.Report)
	if got["user_inactive_access/user:70|2026-10-21"] != "new" || got["user_inactive_access/user:71|2026-10-21"] != "" {
		t.Fatalf("findings: %v", got)
	}
	for _, f := range r.Report.Findings.New {
		if f.Key == "user:70|2026-10-21" && (f.Severity != "high" || fmt.Sprint(f.Data["signals"]) != "[R X]" || fmt.Sprint(f.Data["x_reasons"]) != "map[192.0.2.220:[reset_many]]") {
			t.Fatalf("%+v", f)
		}
	}
}

// passed_exempt (ADR 0105): daily と hourly のどちらで評価しても、除外の入口だけが通った組は critical にならない (同じ日の値を読む)。
func TestUserInactiveAccessPassedExemptAcrossProfiles(t *testing.T) {
	profiles := withEndpoints(activityProfiles, "  app_version: [{ methods: [GET], paths: [/api/app/version] }]\n") + "    passed_exempt:\n      - { use: app_version, states: [locked] }\n"
	h := newHarnessWith(t, activitySource, profiles)
	ctx := context.Background()
	h.logs.On("as lines_total", userRows(userRow("1000")))
	// 02:00 の 70 は除外の入口だけが通った。08:00 の 71 も除外だけ、72 は除外の外でも 1 件通った
	h.logs.On("as a_n,", cwlogstest.Response{Rows: []map[string]string{
		cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "ip", "198.51.100.7", "a_n", "2", "a_n_ok", "2", "a_n_ex", "2", "user_kind", "user", "user_id", "70", "user_state", "locked"),
		cwlogstest.Rows("t", "2026-10-21 08:00:00.000", "ip", "198.51.100.7", "a_n", "3", "a_n_ok", "3", "a_n_ex", "3", "user_kind", "user", "user_id", "71", "user_state", "locked"),
		cwlogstest.Rows("t", "2026-10-21 08:00:00.000", "ip", "198.51.100.8", "a_n", "2", "a_n_ok", "2", "a_n_ex", "1", "user_kind", "user", "user_id", "72", "user_state", "locked"),
	}})
	e := h.open(t)
	sev := func(r *RunResult) map[string]string {
		out := map[string]string{}
		for _, f := range r.Report.Findings.New {
			if f.Check == "user_inactive_access" {
				out[f.Key] = f.Severity
			}
		}
		return out
	}
	r, err := e.Run(ctx, "sdaily")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range h.logs.Queries() {
		if strings.Contains(q, "as a_n,") && !strings.Contains(q, "count(a_ex) as a_n_ex") {
			t.Fatalf("A に除外の数が無い:\n%s", q)
		}
	}
	if got := sev(r); got["user:70|2026-10-21"] != "medium" || got["user:71|2026-10-21"] != "" {
		t.Fatalf("daily: %v", got)
	}
	h.now = h.now.Add(90 * time.Minute)
	r, err = e.Run(ctx, "hourly")
	if err != nil {
		t.Fatal(err)
	}
	// hourly は high 以上だけを記録する。除外だけの 71 は medium なので出ず、72 は critical
	if got := sev(r); got["user:72|2026-10-21"] != "critical" || got["user:71|2026-10-21"] != "" || got["user:70|2026-10-21"] != "" {
		t.Fatalf("hourly: %v", got)
	}
	// 続けて回す daily も同じ日の値から、71 を medium、72 を critical にする (hourly と同じ判定)
	r, err = e.Run(ctx, "sdaily")
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]string{}
	for _, fs := range [][]report.Finding{r.Report.Findings.New, r.Report.Findings.Changed, r.Report.Findings.Recurred, r.Report.Findings.StillOpen, r.Report.AlreadyReported} {
		for _, f := range fs {
			if f.Check == "user_inactive_access" {
				all[f.Key] = f.Severity
			}
		}
	}
	if all["user:71|2026-10-21"] != "medium" || all["user:72|2026-10-21"] != "critical" || all["user:70|2026-10-21"] != "medium" {
		t.Fatalf("next daily: %v", all)
	}
}

// 再設定を取り合いで見る見方 (ADR 0150): 別の場所からの変更は hourly でも high。1 件ずつ出さない再設定は、日次の coverage に件数と一覧を出し、hourly には出さない。
// 書かない設定では、どちらも出ない。値はすべて架空。
func TestUserInactiveAccessContention(t *testing.T) {
	src := strings.Replace(activitySource, "      signup:\n", `      auth:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] auth result=(?P<auth_result>success|failure) kind=(?P<auth_kind>[a-z_]{1,32}) id=(?P<auth_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<auth_via>[a-z_]{1,32}))?$'
      signup:
`, 1)
	const after = "    after_reset:\n      email_change: [email_change]\n"
	const afterEndpoints = "  email_change: [{ methods: [PATCH], paths: [/account/email] }]\n"
	const contention = "    contention: { ipv4_prefix: 16, ipv6_prefix: 48, surge_baseline_days: 7, surge_min_baseline_days: 5, surge_factor: 3, surge_min: 5 }\n"
	for _, on := range []bool{true, false} {
		for _, profile := range []string{"hourly", "sdaily"} {
			t.Run(fmt.Sprintf("%s/%v", profile, on), func(t *testing.T) {
				checksYAML := withEndpoints(activityProfiles, afterEndpoints) + after
				if on {
					checksYAML += contention
				}
				h := newHarnessWith(t, src, checksYAML)
				h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "1000")))
				h.logs.On("as a_n,", cwlogstest.Response{Rows: []map[string]string{
					cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", ms(2, 10), "a_t2", ms(2, 10), "ip", "192.0.2.220", "a_n", "1", "a_akind", "user", "a_aid", "70", "a_avia", "reset"),
					cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", ms(2, 20), "a_t2", ms(2, 25), "ip", "198.51.100.9", "a_n", "1", "user_kind", "user", "user_id", "70", "a_n_ok", "1", "a_n_w", "1", "a_n_email_change", "1"),
					cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", ms(2, 15), "a_t2", ms(2, 15), "ip", "192.0.2.221", "a_n", "1", "a_akind", "user", "a_aid", "71", "a_avia", "reset"),
				}})
				r, err := h.open(t).Run(context.Background(), profile)
				if err != nil {
					t.Fatal(err)
				}
				got := classes(r.Report)
				// どちらの見方でも high (今までの見方では、再設定の後の別のまとまりからの変更が強い印)
				if got["user_inactive_access/user:70|2026-10-21"] != "new" || got["user_inactive_access/user:71|2026-10-21"] != "" {
					t.Fatalf("findings: %v", got)
				}
				for _, f := range r.Report.Findings.New {
					if f.Key == "user:70|2026-10-21" && (f.Severity != "high" || (f.Data["contention"] != nil) != on) {
						t.Fatalf("%+v", f)
					}
				}
				notes := strings.Join(r.Report.Coverage.Notes, "\n")
				if want := on && profile == "sdaily"; (len(r.Report.Coverage.Resets) > 0) != want || strings.Contains(notes, "件数だけは") != want {
					t.Fatalf("coverage.resets %+v\n%s", r.Report.Coverage.Resets, notes)
				}
				for _, c := range r.Report.Coverage.Resets {
					if c.Date == "2026-10-21" && (c.Users != 2 || c.Reported != 1 || c.Counted != 1 || c.List[0].User != "user:71" || c.UnknownHours != 0) {
						t.Fatalf("%+v", c)
					}
				}
				if strings.Contains(notes, "user:71") {
					t.Fatal("注記に利用者の ID")
				}
			})
		}
	}
}

// 再設定の入口が password_change にも書いてある設定 (ADR 0150): 再設定の要求そのものは変更に数えず、取り合いだけ・2 回目の再設定だけなら件数の側。
// 本当の変更が重なれば high。値はすべて架空。
func TestUserInactiveAccessContentionResetIsNotAChange(t *testing.T) {
	src := strings.Replace(activitySource, "      signup:\n", `      auth:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] auth result=(?P<auth_result>success|failure) kind=(?P<auth_kind>[a-z_]{1,32}) id=(?P<auth_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<auth_via>[a-z_]{1,32}))?$'
      signup:
`, 1)
	profiles := withEndpoints(activityProfiles, "  password_change: [{ methods: [PUT], paths: [/password/reset, /settings/password] }]\n") + "    after_reset:\n      password_change: [password_change]\n" +
		"    contention: { ipv4_prefix: 16, ipv6_prefix: 48, surge_baseline_days: 7, surge_min_baseline_days: 5, surge_factor: 3, surge_min: 5 }\n"
	row := func(m int, ip string, kv ...string) map[string]string {
		return cwlogstest.Rows(append([]string{"t", "2026-10-21 02:00:00.000", "a_t", ms(2, m), "a_t2", ms(2, m), "ip", ip, "a_n", "1"}, kv...)...)
	}
	change := []string{"user_kind", "user", "user_id", "70", "a_n_ok", "1", "a_n_w", "1", "a_n_password_change", "1"}
	reset := append([]string{"a_akind", "user", "a_aid", "70", "a_avia", "reset"}, change...)
	first := row(10, "192.0.2.220", reset...)
	fail, second := row(20, "198.51.100.9", "a_fid", "user 70", "a_n_f", "1"), row(20, "198.51.100.9", reset...)
	real := row(30, "192.0.2.220", change...)
	for _, c := range []struct {
		name string
		rows []map[string]string
		high bool
	}{
		{"再設定と、別の場所からの失敗だけ", []map[string]string{first, fail}, false},
		{"別の場所からの 2 回目の再設定だけ", []map[string]string{first, second}, false},
		{"失敗に本当の変更が重なる", []map[string]string{first, fail, real}, true},
		{"2 回目の再設定に本当の変更が重なる", []map[string]string{first, second, real}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarnessWith(t, src, profiles)
			h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "1000")))
			h.logs.On("as a_n,", cwlogstest.Response{Rows: c.rows})
			r, err := h.open(t).Run(context.Background(), "sdaily")
			if err != nil {
				t.Fatal(err)
			}
			sev := ""
			for _, f := range r.Report.Findings.New {
				if f.Key == "user:70|2026-10-21" {
					sev = f.Severity
				}
			}
			if want := map[bool]string{true: "high", false: ""}[c.high]; sev != want {
				t.Fatalf("%q, want %q", sev, want)
			}
			for _, n := range r.Report.Coverage.Resets {
				if n.Date == "2026-10-21" && (n.Users != 1 || (n.Counted == 1) == c.high) {
					t.Fatalf("%+v", n)
				}
			}
		})
	}
}
