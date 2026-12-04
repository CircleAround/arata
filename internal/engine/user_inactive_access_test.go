package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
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
	for _, want := range []string{"user_activity", "hourly", "sdaily", "1 時間ずつ", "1 日分", "max_scan_gb が未設定"} {
		if !strings.Contains(r.Detail, want) {
			t.Errorf("activity_cost lacks %q: %+v", want, r)
		}
	}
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
