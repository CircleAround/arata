package engine

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/report"
	"github.com/CircleAround/arata/internal/store"
	"github.com/CircleAround/arata/internal/store/storetest"
)

// 利用者の ID と IP の組の期限 (ADR 0131) の、収集 → 保存 → 判定の通し。値はすべて架空。実 AWS には接続しない。

const userIPProfiles = `  sdaily:
    window: 24h
    checks: [default-daily, signup_burst, user_inactive_access, user_multi_source, trap_hit]
checks:
  signup_burst:
    sources: [web]
  user_multi_source:
    sources: [web]
  trap_hit:
    sources: [web]
  user_inactive_access:
    sources: [web]
    states: [withdrawn, locked]
    ignore_states: [unconfirmed]
    suspect_ip_reasons: [sign_in_failure]
ip_list:
  reasons:
    sign_in_failure: {}
`

// userIPHarness は、R+X (再設定の多い送り元)・S・多数の送り元・連続した登録・罠の当たりのある日。
func userIPHarness(t *testing.T) *harness {
	t.Helper()
	src := strings.Replace(activitySource, "      signup:\n", `      auth:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] auth result=(?P<auth_result>success|failure) kind=(?P<auth_kind>[a-z_]{1,32}) id=(?P<auth_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<auth_via>[a-z_]{1,32}))?$'
      trap:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] trap result=(?P<trap_result>[a-z_]{1,32}) name=(?P<trap_name>[a-z0-9_-]{1,64}) kind=(?P<trap_kind>[a-z_]{1,32}) id=(?P<trap_id>[A-Za-z0-9_-]{1,64})(?: reason=(?P<trap_reason>[a-z_]{1,64}))?$'
      signup:
`, 1)
	h := newHarnessWith(t, src, userIPProfiles)
	h.logs.On("as lines_total", userRows(userRow("1000", "rl_kind_2", "1", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "1000")))
	rows := []map[string]string{
		cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", ms(2, 10), "a_t2", ms(2, 10), "ip", "192.0.2.220", "a_n", "1", "a_akind", "user", "a_aid", "7000", "a_avia", "reset"),
		cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", ms(2, 15), "a_t2", ms(2, 15), "ip", "192.0.2.220", "a_n", "1", "a_akind", "user", "a_aid", "7001", "a_avia", "reset"),
		cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", ms(2, 20), "a_t2", ms(2, 25), "ip", "192.0.2.221", "a_n", "4", "user_kind", "user", "user_id", "7000"),
		cwlogstest.Rows("t", "2026-10-21 02:00:00.000", "a_t", ms(2, 30), "a_t2", ms(2, 30), "ip", "198.51.100.7", "a_n", "2", "a_n_ok", "1", "user_kind", "user", "user_id", "5000", "user_state", "withdrawn"),
		cwlogstest.Rows("t", "2026-10-21 04:00:00.000", "a_t", ms(4, 0), "ip", "203.0.113.7", "a_n", "1", "a_skind", "user", "a_sid", "6000", "signup_via", "form"),
		cwlogstest.Rows("t", "2026-10-21 04:00:00.000", "a_t", ms(4, 1), "ip", "203.0.113.7", "a_n", "1", "a_skind", "user", "a_sid", "6001", "signup_via", "form"),
		cwlogstest.Rows("t", "2026-10-21 04:00:00.000", "a_t", ms(4, 2), "ip", "203.0.113.7", "a_n", "1", "a_skind", "user", "a_sid", "6002", "signup_via", "form"),
		cwlogstest.Rows("t", "2026-10-21 05:00:00.000", "a_t", ms(5, 0), "a_t2", ms(5, 0), "ip", "203.0.113.9", "a_n", "1",
			"trap_result", "lock", "trap_name", "invitation_code", "trap_kind", "user", "trap_id", "8000", "trap_reason", "invitation_code"),
	}
	h.logs.On("as a_n,", cwlogstest.Response{Rows: append(rows, multiHits("9000", 6, "", "10.1.0.1", "10.2.0.1", "10.3.0.1", "10.4.0.1", "10.5.0.1")...)})
	return h
}

func (h *harness) sql(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(h.cfg.Store.Dir, "audit.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func rawFiles(t *testing.T, h *harness) []byte {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(h.cfg.Store.Dir, "raw", "*", "*.jsonl"))
	if err != nil || len(files) == 0 {
		t.Fatalf("raw のファイルが無い: %v", err)
	}
	var out []byte
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b...)
	}
	return out
}

// appChecks はアプリ層の指摘の「チェック/Key → 重大度と data」(判定の比較に使う)。
func appChecks(rep *report.Report) map[string]string {
	out := map[string]string{}
	for _, l := range [][]report.Finding{rep.Findings.New, rep.Findings.Changed, rep.Findings.Recurred, rep.Findings.StillOpen, rep.AlreadyReported} {
		for _, f := range l {
			switch f.Check {
			case "user_inactive_access", "user_multi_source", "signup_burst", "trap_hit":
				out[f.Check+"/"+f.Key] = fmt.Sprint(f.Severity, f.Data)
			}
		}
	}
	return out
}

func sameChecks(t *testing.T, label string, got, want map[string]string) {
	t.Helper()
	var diff []string
	for k, v := range want {
		if got[k] != v {
			diff = append(diff, fmt.Sprintf("%s:\n got %s\nwant %s", k, got[k], v))
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			diff = append(diff, "余分: "+k)
		}
	}
	sort.Strings(diff)
	if len(diff) > 0 {
		t.Fatalf("%s: 判定が変わった:\n%s", label, strings.Join(diff, "\n"))
	}
}

func hasCode(codes []string, c string) bool {
	for _, x := range codes {
		if x == c {
			return true
		}
	}
	return false
}

// 組は SQLite の user_ip_metrics だけに入り、metrics と raw には、利用者の ID と IP が同じ行に出ない。
func TestUserIPsStayOutOfMetricsAndRaw(t *testing.T) {
	h := userIPHarness(t)
	e := h.open(t)
	r, err := e.Run(context.Background(), "sdaily")
	if err != nil {
		t.Fatal(err)
	}
	got := appChecks(r.Report)
	for _, k := range []string{"user_inactive_access/user:7000|2026-10-21", "user_inactive_access/user:5000|2026-10-21", "user_multi_source/user:9000|2026-10-21",
		"signup_burst/203.0.113.7|2026-10-21", "trap_hit/ip|203.0.113.9|2026-10-21"} {
		if got[k] == "" {
			t.Errorf("シナリオの指摘が無い: %s (%v)", k, got)
		}
	}
	if hasCode(h.logCodes(t), CodeUserIPUnavailable) {
		t.Fatal("記録のある日に USER_IP_UNAVAILABLE を出した")
	}
	e.Close()
	ids := []string{"7000", "7001", "5000", "6000", "6001", "6002", "8000", "9000"}
	ips := []string{"192.0.2.22", "198.51.100.7", "203.0.113.7", "203.0.113.9", "10.1.0.", "10.2.0.", "10.3.0.", "10.4.0.", "10.5.0."}
	paired := func(line string) bool {
		id, ip := false, false
		for _, s := range ids {
			id = id || strings.Contains(line, s)
		}
		for _, s := range ips {
			ip = ip || strings.Contains(line, s)
		}
		return id && ip
	}
	tables, err := storetest.Dump(h.cfg.Store.Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, tb := range []string{"metrics", "metrics_hourly"} {
		for _, l := range tables[tb] {
			if paired(l) {
				t.Errorf("%s に組がある: %s", tb, l)
			}
		}
	}
	for _, l := range strings.Split(string(rawFiles(t, h)), "\n") {
		if paired(l) {
			t.Errorf("raw に組がある: %s", l)
		}
	}
	names := strings.Join(tables["user_ip_metrics"], "\n")
	for _, n := range []string{cwlogs.MetricMultiIPs, cwlogs.MetricMultiIPRequests, cwlogs.MetricMultiIPPassed, cwlogs.MetricInactiveFirst, cwlogs.MetricSignalIPs, cwlogs.MetricSignupWindowIDs, cwlogs.MetricTrapIPIDs, record.MetricUserIPRecorded} {
		if !strings.Contains(names, "metric="+n+"|") {
			t.Errorf("user_ip_metrics に %s が無い", n)
		}
	}
}

// 期限: 今日 − user_ip_days の日は残り、次の日の run で、SQLite のファイルからも消える。組でない日の値は残る。
func TestUserIPsExpireOnRun(t *testing.T) {
	h := userIPHarness(t)
	ctx := context.Background()
	e := h.open(t)
	if _, err := e.Run(ctx, "sdaily"); err != nil {
		t.Fatal(err)
	}
	e.Close()
	h.logs.On("as a_n,", cwlogstest.Response{})
	count := func(day string) (pairs, plain int) {
		db := h.sql(t)
		defer db.Close()
		if err := db.QueryRow(`SELECT COUNT(*) FROM user_ip_metrics WHERE date = ?`, day).Scan(&pairs); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow(`SELECT COUNT(*) FROM metrics WHERE date = ? AND metric = ?`, day, cwlogs.MetricMultiWide).Scan(&plain); err != nil {
			t.Fatal(err)
		}
		return pairs, plain
	}
	start := h.now
	for _, c := range []struct {
		days int
		kept bool
	}{{config.DefaultUserIPDays, true}, {config.DefaultUserIPDays + 1, false}} {
		h.now = start.AddDate(0, 0, c.days)
		e := h.open(t)
		if _, err := e.Run(ctx, "sdaily"); err != nil {
			t.Fatal(err)
		}
		e.Close()
		pairs, plain := count("2026-10-21")
		if (pairs > 0) != c.kept || plain != 1 {
			t.Fatalf("%d 日後: 組 %d 行 (残るはず %v)、組でない値 %d 行", c.days, pairs, c.kept, plain)
		}
	}
}

// 期限より前の日の組は書かない (長い追いつきで古い日を読んだとき)。
func TestUserIPsBeforeTheLimitAreNotWritten(t *testing.T) {
	h := userIPHarness(t)
	e := h.open(t)
	ctx := context.Background()
	if err := e.prepareUserIPs(ctx, h.now); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"2026-10-05", "2026-10-06"} {
		if err := e.ingest(ctx, "web", record.Metric{Date: d, Source: "web", From: record.KindHTTPUserActivity, Metric: cwlogs.MetricTrapIPIDs, Key: "198.51.100.7|1", Value: 1}, ""); err != nil {
			t.Fatal(err)
		}
	}
	ms, err := e.st.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricTrapIPIDs})
	if err != nil || len(ms) != 1 || ms[0].Date != "2026-10-06" {
		t.Fatalf("%v %v", ms, err)
	}
}

// clearFindings は指摘の表を空にする。既にある指摘が「継続中」になると、差分判定は前回の重大度と data をそのまま返すので、
// 空にしないと、判定が軽くなっても同じに見える。
func clearFindings(t *testing.T, st store.Store) {
	t.Helper()
	var dir *store.Dir
	switch s := st.(type) {
	case *store.Dir:
		dir = s
	case *store.S3:
		dir = s.Dir
	default:
		t.Fatalf("%T", st)
	}
	if err := storetest.ClearFindings(dir.Path()); err != nil {
		t.Fatal(err)
	}
}

// toOldStore は、h のストアを前の版 (schema 15) の形に戻す: 組は metrics と raw にあり、組の表と印が無い。
func toOldStore(t *testing.T, h *harness) {
	t.Helper()
	db := h.sql(t)
	defer db.Close()
	rows, err := db.Query(`SELECT date, source, "from", metric, key, value FROM user_ip_metrics WHERE metric <> ?`, record.MetricUserIPRecorded)
	if err != nil {
		t.Fatal(err)
	}
	var ms []record.Metric
	for rows.Next() {
		var m record.Metric
		if err := rows.Scan(&m.Date, &m.Source, &m.From, &m.Metric, &m.Key, &m.Value); err != nil {
			t.Fatal(err)
		}
		ms = append(ms, m)
	}
	rows.Close()
	if len(ms) == 0 {
		t.Fatal("組が無い")
	}
	for _, m := range ms {
		line, err := record.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(filepath.Join(h.cfg.Store.Dir, "raw", m.Source, "2026-10-21.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(append(line, '\n')); err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	for _, q := range []string{`INSERT INTO metrics(date, source, "from", metric, key, value) SELECT date, source, "from", metric, key, value FROM user_ip_metrics WHERE metric <> '` + record.MetricUserIPRecorded + `'`,
		`DROP TABLE user_ip_metrics`, `UPDATE schema_version SET version = 15`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

// 前の版のストアを新しい版で評価しても (run・run より先の rebuild のどちらでも)、判定は同じで、材料の無い日の警告も出ない。
func TestUserIPMigrationKeepsFindings(t *testing.T) {
	for _, rebuild := range []bool{false, true} {
		t.Run(fmt.Sprintf("rebuild=%v", rebuild), func(t *testing.T) {
			h := userIPHarness(t)
			ctx := context.Background()
			e := h.open(t)
			r, err := e.Run(ctx, "sdaily")
			if err != nil {
				t.Fatal(err)
			}
			want := appChecks(r.Report)
			e.Close()
			toOldStore(t, h)
			h.stderr.Reset()
			if rebuild {
				if _, err := Rebuild(ctx, h.cfg, h.deps, store.RebuildOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			e = h.open(t)
			clearFindings(t, e.st)
			r, err = e.EvaluateWith(ctx, "sdaily", nil)
			if err != nil {
				t.Fatal(err)
			}
			sameChecks(t, "移行の後", appChecks(r.Report), want)
			if hasCode(h.logCodes(t), CodeUserIPUnavailable) {
				t.Fatal("移した日に USER_IP_UNAVAILABLE を出した")
			}
		})
	}
}

// --from-scratch の後は組が無い。「0 件」と取り違えず、code 付きの WARN と、チェックごとの注記を出す。組の無い日の指摘は、組に依らないものは重大度が同じ。
func TestUserIPsMissingAfterFromScratch(t *testing.T) {
	h := userIPHarness(t)
	ctx := context.Background()
	e := h.open(t)
	r, err := e.Run(ctx, "sdaily")
	if err != nil {
		t.Fatal(err)
	}
	before := map[string]string{}
	for _, f := range r.Report.Findings.New {
		before[f.Check+"/"+f.Key] = f.Severity
	}
	e.Close()
	if _, err := Rebuild(ctx, h.cfg, h.deps, store.RebuildOptions{FromScratch: true}); err != nil {
		t.Fatal(err)
	}
	h.stderr.Reset()
	e = h.open(t)
	if r, err = e.EvaluateWith(ctx, "sdaily", nil); err != nil {
		t.Fatal(err)
	}
	line := h.logLine(t, CodeUserIPUnavailable)
	if line["level"] != "WARN" || fmt.Sprint(line["checks"]) != "[signup_burst trap_hit user_inactive_access user_multi_source]" {
		t.Fatalf("%v", line)
	}
	notes := strings.Join(r.Report.Coverage.Notes, "\n")
	for _, w := range []string{"user_inactive_access: web の 2026-10-20, 2026-10-21 は、利用者の ID と IP の組の記録が無い", "X (怪しい送り元) が分からず", "user_multi_source: web の 2026-10-21", "signup_burst: web の", "trap_hit: web の"} {
		if !strings.Contains(notes, w) {
			t.Errorf("notes に %q が無い:\n%s", w, notes)
		}
	}
	after := map[string]string{}
	for _, f := range r.Report.Findings.New {
		after[f.Check+"/"+f.Key] = f.Severity
	}
	for _, k := range []string{"user_inactive_access/user:5000|2026-10-21", "user_multi_source/user:9000|2026-10-21", "signup_burst/203.0.113.7|2026-10-21", "trap_hit/ip|203.0.113.9|2026-10-21"} {
		if before[k] == "" || after[k] != before[k] {
			t.Errorf("%s: 組が無いと重大度が %q から %q に変わった", k, before[k], after[k])
		}
	}
}

// 組が 0 件の日 (利用者の行が無かった日) には、警告も注記も出さない。
func TestUserIPsZeroIsNotMissing(t *testing.T) {
	h := userIPHarness(t)
	h.logs.On("as a_n,", cwlogstest.Response{})
	r, err := h.open(t).Run(context.Background(), "sdaily")
	if err != nil {
		t.Fatal(err)
	}
	if hasCode(h.logCodes(t), CodeUserIPUnavailable) || strings.Contains(strings.Join(r.Report.Coverage.Notes, "\n"), "組の記録が無い") {
		t.Fatalf("0 件の日に警告した: %v", r.Report.Coverage.Notes)
	}
}

// 時の部品の掃除: 追いつきで読む部品 (max_catchup とその前の 3 日) と、組を含まないクエリの部品は消さない。設定から外したソースの古い部品は消す。
func TestUserIPPartsSweep(t *testing.T) {
	h := userIPHarness(t)
	p := h.cfg.Profiles["sdaily"]
	p.MaxCatchup = 20 * 24 * time.Hour
	h.cfg.Profiles["sdaily"] = p
	e := h.open(t)
	ctx := context.Background()
	day := func(n int) time.Time { return cwlogs.DayStart(h.now).AddDate(0, 0, -n) }
	for _, src := range []string{"web", "removed"} {
		for _, n := range []int{23, 24} {
			for _, q := range []string{cwlogs.ActivityPartsQuery, cwlogs.SignupPartsQuery} {
				if err := e.st.PutParts(ctx, src, q, day(n), []map[string]string{{"n": "1"}}, 0); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if err := e.prepareUserIPs(ctx, h.now); err != nil {
		t.Fatal(err)
	}
	for _, src := range []string{"web", "removed"} {
		for _, c := range []struct {
			n     int
			query string
			kept  int
		}{{23, cwlogs.ActivityPartsQuery, 1}, {24, cwlogs.ActivityPartsQuery, 0}, {23, cwlogs.SignupPartsQuery, 1}, {24, cwlogs.SignupPartsQuery, 1}} {
			_, hours, err := e.st.Parts(ctx, src, c.query, day(c.n), day(c.n-1))
			if err != nil || hours != c.kept {
				t.Errorf("%s %s %d 日前: %d (want %d) %v", src, c.query, c.n, hours, c.kept, err)
			}
		}
	}
}

// 既定より延ばしたときは、doctor に実際の日数と理由を出す。延ばしていなければ出さない。
func TestDoctorUserIPDays(t *testing.T) {
	h := userIPHarness(t)
	find := func() *DoctorRow {
		for _, r := range Doctor(context.Background(), h.cfg, h.deps, time.Hour).Rows {
			if r.Item == "retention" {
				return &r
			}
		}
		return nil
	}
	if r := find(); r != nil {
		t.Fatalf("%+v", r)
	}
	h.cfg.Retention.UserIPDaysRaw, h.cfg.Retention.UserIPExtended = "30d", "profile monthly: window 30d"
	if r := find(); r == nil || r.Status != DoctorWarn || !strings.Contains(r.Detail, "30d 残す (profile monthly: window 30d)") {
		t.Fatalf("%+v", r)
	}
}

// 期限で消した組は、run の後の SQLite のファイルにも残らない。
func TestExpiredUserIPsLeaveNoBytes(t *testing.T) {
	h := userIPHarness(t)
	ctx := context.Background()
	e := h.open(t)
	old := record.Metric{Date: "2026-10-05", Source: "removed", From: record.KindHTTPUserActivity, Metric: cwlogs.MetricMultiIPs, Key: "user:expired-marker|198.51.100.7", Value: 1}
	if err := e.st.UpsertMetric(ctx, old); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Run(ctx, "sdaily"); err != nil {
		t.Fatal(err)
	}
	e.Close()
	files, _ := filepath.Glob(filepath.Join(h.cfg.Store.Dir, "audit.sqlite*"))
	for _, f := range files {
		if b, _ := os.ReadFile(f); bytes.Contains(b, []byte("expired-marker")) {
			t.Fatalf("%s に残っている", filepath.Base(f))
		}
	}
}

// 前の版のストアを上げた後に期限を延ばしたとき (ADR 0131 の 4 節・5 節)。組の残っていない日は「0 件」でなく「分からない」
// (USER_IP_UNAVAILABLE) になる。期限を延ばさなければ、rebuild を挟んでも判定は同じで、警告も出ない。dir:// と s3:// で同じ。
func TestUserIPDaysExtendedAfterMigration(t *testing.T) {
	for _, s3 := range []bool{false, true} {
		for _, rebuild := range []bool{false, true} {
			for _, extend := range []bool{false, true} {
				t.Run(fmt.Sprintf("s3=%v rebuild=%v 延ばす=%v", s3, rebuild, extend), func(t *testing.T) {
					h := userIPHarness(t)
					ctx := context.Background()
					e := h.open(t)
					if _, err := e.Run(ctx, "sdaily"); err != nil {
						t.Fatal(err)
					}
					e.Close()
					toOldStore(t, h)
					if s3 {
						dirToS3(t, h)
					}
					evaluate := func() *report.Report {
						t.Helper()
						e, err := Open(h.cfg, h.deps)
						if err != nil {
							t.Fatal(err)
						}
						defer e.Close()
						clearFindings(t, e.st)
						r, err := e.EvaluateWith(ctx, "sdaily", nil)
						if err != nil {
							t.Fatal(err)
						}
						if err := e.Commit(ctx); err != nil {
							t.Fatal(err)
						}
						return r.Report
					}
					want := appChecks(evaluate()) // 上げた後の最初の評価
					start, days := h.now, h.cfg.Retention.UserIPDays
					if extend {
						// 2026-10-21 が期限で消える日まで進める
						h.now = start.AddDate(0, 0, config.DefaultUserIPDays+1)
						evaluate()
					}
					if rebuild {
						if _, err := Rebuild(ctx, h.cfg, h.deps, store.RebuildOptions{}); err != nil {
							t.Fatal(err)
						}
					}
					h.stderr.Reset()
					if !extend {
						sameChecks(t, "延ばさない", appChecks(evaluate()), want)
						if hasCode(h.logCodes(t), CodeUserIPUnavailable) {
							t.Fatal("延ばしていないのに USER_IP_UNAVAILABLE を出した")
						}
						return
					}
					h.cfg.Retention.UserIPDays = days + 30*24*time.Hour
					h.now = start // 2026-10-21 を窓に入れる (長い window の代わり)
					rep := evaluate()
					if !hasCode(h.logCodes(t), CodeUserIPUnavailable) || !strings.Contains(strings.Join(rep.Coverage.Notes, "\n"), "user_inactive_access: web の 2026-10-20, 2026-10-21 は、利用者の ID と IP の組の記録が無い") {
						t.Fatalf("組の無い日を「分からない」にしなかった: %v", rep.Coverage.Notes)
					}
				})
			}
		}
	}
}

// dirToS3 は h の dir:// のストアの中身を偽の S3 に置き、設定をそちらへ向ける。
func dirToS3(t *testing.T, h *harness) *storetest.FakeS3 {
	t.Helper()
	dir := h.cfg.Store.Dir
	db := h.sql(t)
	if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	f := useS3(t, h)
	b, err := os.ReadFile(filepath.Join(dir, "audit.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	f.Put("acme/audit.sqlite.gz", buf.Bytes())
	files, err := filepath.Glob(filepath.Join(dir, "raw", "*", "*.jsonl"))
	if err != nil || len(files) == 0 {
		t.Fatal("raw が無い", err)
	}
	for _, p := range files {
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		f.Put("acme/"+filepath.ToSlash(rel), b)
	}
	return f
}

// 消すコマンド (ADR 0131 の 7 節) の通し: 数えるだけなら何も変えず、消した後の判定は消す前と同じで、戻すと元に戻る。
func TestPurgeUserIPsKeepsFindings(t *testing.T) {
	for _, s3 := range []bool{false, true} {
		t.Run(fmt.Sprintf("s3=%v", s3), func(t *testing.T) {
			h := userIPHarness(t)
			ctx := context.Background()
			e := h.open(t)
			r, err := e.Run(ctx, "sdaily")
			if err != nil {
				t.Fatal(err)
			}
			want := appChecks(r.Report)
			e.Close()
			toOldStore(t, h)
			dir := h.cfg.Store.Dir
			if s3 {
				dirToS3(t, h).Versioning = "Enabled"
			}
			h.stderr.Reset()
			p, err := PurgeUserIPs(ctx, h.cfg, h.deps, false)
			if err != nil {
				t.Fatal(err)
			}
			if p.Applied || p.Metrics.Rows() == 0 || p.Raw.Rows() == 0 || p.Compare == nil || !p.Compare.Same() || h.stderr.Len() != 0 {
				t.Fatalf("%+v %+v\n%s", p.UserIPPurge, p.Compare, h.stderr)
			}
			same := map[string]int{}
			for _, c := range p.Compare.Checks {
				same[c.Check] = c.Same
			}
			for _, c := range []string{"user_inactive_access", "user_multi_source", "signup_burst", "trap_hit"} {
				if same[c] == 0 {
					t.Errorf("%s の指摘を比べていない: %v", c, same)
				}
			}
			if p, err = PurgeUserIPs(ctx, h.cfg, h.deps, true); err != nil || !p.Applied {
				t.Fatalf("%+v %v", p, err)
			}
			evaluate := func(label string) {
				t.Helper()
				h.stderr.Reset()
				e, err := Open(h.cfg, h.deps)
				if err != nil {
					t.Fatal(err)
				}
				defer e.Close()
				clearFindings(t, e.st)
				r, err := e.EvaluateWith(ctx, "sdaily", nil)
				if err != nil {
					t.Fatal(err)
				}
				sameChecks(t, label, appChecks(r.Report), want)
				if hasCode(h.logCodes(t), CodeUserIPUnavailable) {
					t.Fatalf("%s: USER_IP_UNAVAILABLE を出した", label)
				}
			}
			evaluate("消した後")
			if _, err := Rebuild(ctx, h.cfg, h.deps, store.RebuildOptions{}); err != nil {
				t.Fatal(err)
			}
			evaluate("消して rebuild した後")
			if s3 {
				if _, err := RestoreUserIPs(ctx, h.cfg, h.deps, "x", false); err == nil || !hasCode(h.logCodes(t), CodeUserIPPurgeFailed) {
					t.Fatalf("s3:// のストアで --restore を断らなかった: %v", err)
				}
				return
			}
			if r, err := RestoreUserIPs(ctx, h.cfg, h.deps, p.Backup.Path, true); err != nil || !r.Applied {
				t.Fatalf("%+v %v", r, err)
			}
			if n := strings.Count(string(rawFiles(t, h)), cwlogs.MetricTrapIPIDs+`"`); n == 0 {
				t.Fatalf("%s に組が戻っていない", dir)
			}
			evaluate("戻した後")
		})
	}
}

// 比較は、片方の組が欠けた違いを見つける (違えば消さないことは store のテストが確かめる)。
func TestCompareStoresFindsDifference(t *testing.T) {
	h := userIPHarness(t)
	ctx := context.Background()
	e := h.open(t)
	if _, err := e.Run(ctx, "sdaily"); err != nil {
		t.Fatal(err)
	}
	e.Close()
	db := h.sql(t)
	if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	b, err := os.ReadFile(filepath.Join(h.cfg.Store.Dir, "audit.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	h.deps.fill(h.cfg)
	clone := func(query string) string { // 比較は複製を書き換えるので、毎回作る
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.sqlite")
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec(query); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	for _, c := range []struct {
		label, query string
		checks       []string // 違うはずのチェック
		coverage     bool
	}{
		{"同じ", `SELECT 1`, nil, true},
		{"1 つの値が欠けた", `DELETE FROM user_ip_metrics WHERE metric = '` + cwlogs.MetricMultiIPs + `'`, []string{"user_multi_source"}, true},
		{"組が全部無い", `DELETE FROM user_ip_metrics`, nil, false},
	} {
		got, err := compareStores(ctx, h.cfg, h.deps, h.now, clone(`SELECT 1`), clone(c.query))
		if err != nil {
			t.Fatal(err)
		}
		var differ []string
		for _, k := range got.Checks {
			if k.Different > 0 {
				differ = append(differ, k.Check)
			}
		}
		if got.CoverageSame != c.coverage || c.coverage && fmt.Sprint(differ) != fmt.Sprint(c.checks) || got.Same() != (c.coverage && c.checks == nil) {
			t.Errorf("%s: 違うチェック %v、coverage が同じ %v", c.label, differ, got.CoverageSame)
		}
	}
}

// 控えの期日と audit.sqlite.bak の期限: run が知らせる・消す。試しの実行は消さない。doctor も知らせる。
func TestUserIPFilesSweep(t *testing.T) {
	h := userIPHarness(t)
	ctx := context.Background()
	e := h.open(t)
	if _, err := e.Run(ctx, "sdaily"); err != nil {
		t.Fatal(err)
	}
	e.Close()
	toOldStore(t, h)
	p, err := PurgeUserIPs(ctx, h.cfg, h.deps, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Rebuild(ctx, h.cfg, h.deps, store.RebuildOptions{}); err != nil {
		t.Fatal(err)
	}
	bak := filepath.Join(h.cfg.Store.Dir, "audit.sqlite.bak")
	exists := func() bool { _, err := os.Stat(bak); return err == nil }
	doctor := func() *DoctorRow {
		return doctorRow(Doctor(ctx, h.cfg, h.deps, time.Hour), "user_ip_backup")
	}
	start := h.now
	evaluate := func() {
		t.Helper()
		h.stderr.Reset()
		e := h.open(t)
		defer e.Close()
		if _, err := e.EvaluateWith(ctx, "sdaily", nil); err != nil {
			t.Fatal(err)
		}
	}
	h.now = start.AddDate(0, 0, config.DefaultUserIPDays)
	evaluate()
	if codes := h.logCodes(t); !exists() || hasCode(codes, CodeUserIPBackupOverdue) || hasCode(codes, CodeRebuildBackupExpired) {
		t.Fatalf("期限の前に消した・知らせた: %v", codes)
	}
	if r := doctor(); r == nil || r.Status != DoctorOK || !strings.Contains(r.Detail, p.Backup.Path) || !strings.Contains(r.Detail, p.Backup.DeleteAfter) {
		t.Fatalf("%+v", r)
	}
	h.now = start.AddDate(0, 0, config.DefaultUserIPDays+1)
	h.stderr.Reset()
	dry, err := OpenDryRun(ctx, h.cfg, h.deps)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dry.RunWithOptions(ctx, "sdaily", RunOptions{DryRun: true}); err != nil {
		t.Fatal(err)
	}
	dry.Close()
	if !exists() {
		t.Fatal("試しの実行が audit.sqlite.bak を消した")
	}
	evaluate()
	if l := h.logLine(t, CodeRebuildBackupExpired); exists() || l["level"] != "INFO" || l["path"] != bak {
		t.Fatalf("%v", l)
	}
	if l := h.logLine(t, CodeUserIPBackupOverdue); l["level"] != "WARN" || l["path"] != p.Backup.Path || l["delete_after"] != p.Backup.DeleteAfter {
		t.Fatalf("%v", l)
	}
	h.stderr.Reset()
	if r := doctor(); r == nil || r.Status != DoctorWarn || r.Code != CodeUserIPBackupOverdue || !strings.Contains(r.Detail, p.Backup.DeleteAfter) || !hasCode(h.logCodes(t), CodeUserIPBackupOverdue) {
		t.Fatalf("%+v", r)
	}
	if _, err := os.Stat(p.Backup.Path); err != nil {
		t.Fatal("控えは arata が消さない", err)
	}
}
