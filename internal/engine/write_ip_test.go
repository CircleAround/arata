package engine

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
	"github.com/CircleAround/arata/internal/collect/cwmetrics"
	"github.com/CircleAround/arata/internal/config"
)

// 数える単位 subjects の ip (ADR 0154): 利用者を読まない request_lines のソースで、番号の無い書き込みを送り元で数える
// (収集 → 日の値 → 判定)。yields: http_user_activity のソースに流れる問い合わせは 1 本だけ。値はすべて架空。実 AWS には接続しない。

const writeIPProfiles = `  hourly:
    window: 1h
    checks: [write_repeat, long_activity]
  sdaily:
    window: 24h
    checks: [write_repeat, long_activity]
endpoints:
  hook: [{ methods: [POST], paths: [/webhooks/pay] }]
checks:
  write_repeat:
    sources: [web]
    subjects: [ip]
    endpoints: [{ use: hook, exclude: true }]
  long_activity:
    sources: [web]
    subjects: [ip]
    endpoints: [{ use: hook, exclude: true }]
`

// writeIPHarness は、利用者を読まないソース web の設定。yields は "" か yields の行。
func writeIPHarness(t *testing.T, yields, profiles string) *harness {
	t.Helper()
	h := newHarnessWith(t, strings.Replace(requestLinesSource, "    request:\n", yields+"    request:\n", 1), profiles)
	al := "source_ips:\n  - { cidr: 198.51.100.64/32, note: office }\n  - { cidr: \"2001:db8:9::/48\", note: office }\n"
	if err := os.WriteFile(h.cfg.Allowlist, []byte(al), 0o600); err != nil {
		t.Fatal(err)
	}
	var rows []map[string]string
	row := func(hour int, ip, n, writes, key, paths string) {
		r := cwlogstest.Rows("t", fmt.Sprintf("2026-10-21 %02d:00:00.000", hour), "ip", ip, "a_n", n, "a_n_w", writes)
		if key != "" {
			r["a_wk"], r["a_nd"], r["a_n4"] = key, paths, "0"
		}
		rows = append(rows, r)
	}
	row(2, "198.51.100.60", "350", "0", "POST /login", "1")          // 1 つの送り元が同じ口に 350 回 (どれも通っていない)
	row(2, "2001:db8:1:2::a", "200", "0", "POST /login", "1")        // IPv6 は /64 でまとめる (2 つのアドレスで 200 回と 150 回)
	row(2, "2001:db8:1:2:ffff::b", "150", "0", "POST /login", "1")   //
	row(2, "198.51.100.62", "900", "900", "POST /webhooks/pay", "1") // 外のサービスからの通知の受け口 (外した)
	row(2, "198.51.100.64", "800", "0", "POST /login", "1")          // 既知の送信元 (allowlist の source_ips) は数えない
	row(2, "2001:db8:9:1::5", "700", "0", "POST /login", "1")        // 既知の送信元の IPv6 (/64 にまとめる前に、収集の側で外す)
	row(2, "198.51.100.65", "99", "0", "POST /login", "1")           // 線に届かない
	for hh := 0; hh < 6; hh++ {
		row(hh, "198.51.100.66", "25", "25", "POST /carts", "1")        // 通った書き込みが 6 時間続く
		row(hh, "198.51.100.62", "40", "40", "POST /webhooks/pay", "1") // 外した口は、続いても数えない
		if hh < 5 {
			row(hh, "198.51.100.67", "30", "30", "POST /carts", "1") // 5 時間で止まる
		}
	}
	h.logs.On("as a_n,", cwlogstest.Response{Rows: rows})
	return h
}

func TestWriteIPEndToEnd(t *testing.T) {
	for _, yields := range []string{"    yields: http_user_activity\n", ""} {
		h := writeIPHarness(t, yields, writeIPProfiles)
		r, err := h.open(t).Run(context.Background(), "sdaily")
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range r.Report.Findings.New {
			if f.Check != "write_repeat" && f.Check != "long_activity" {
				continue
			}
			got = append(got, f.Check+" "+f.Key+" "+f.Severity)
			if f.Data["subject"] != "ip" || f.Data["user"] != nil {
				t.Fatalf("単位が data で分からない・利用者の項目がある: %v", f.Data)
			}
			if s := fmt.Sprint(f.Summary, f.Data); strings.Contains(s, "198.51.100.64") || strings.Contains(s, "198.51.100.62") {
				t.Fatalf("既知の送信元か、外した口の送り元が出た: %s", s)
			}
		}
		sort.Strings(got)
		want := []string{
			"long_activity web|ip:198.51.100.66|2026-10-21T00 high",
			"write_repeat one_subject|web|ip:198.51.100.60|2026-10-21|POST /login high",
			"write_repeat one_subject|web|ip:2001:db8:1:2::/64|2026-10-21|POST /login high",
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("yields %q:\n got %v\nwant %v\n%+v", yields, got, want, r.Report.Coverage)
		}
		for _, q := range h.logs.Queries() {
			if strings.Contains(q, "user_id") || strings.Contains(q, "user_kind") {
				t.Fatalf("利用者を読まないソースの文に、利用者の項目がある:\n%s", q)
			}
		}
	}
}

// yields: http_user_activity のソースに流れるのは、番号の無い書き込みを数える 1 本だけ (毎時の実行で、クエリの数が 1)。
// 最初の実行だけは、その日のまだ読んでいない時を 1 時間に 1 本ずつ読む (クエリ A の時の部品と同じ続きからの読み方)。
func TestWriteIPOneQueryPerRun(t *testing.T) {
	count := func(yields string) (first, firstWrites, next, nextWrites int) {
		h := writeIPHarness(t, yields, writeIPProfiles)
		tally := func() (int, int) {
			writes := 0
			for _, q := range h.logs.Queries() {
				if strings.Contains(q, "as a_n,") {
					writes++
				}
			}
			return len(h.logs.Queries()), writes
		}
		e := h.open(t)
		if _, err := e.Run(context.Background(), "hourly"); err != nil {
			t.Fatal(err)
		}
		first, firstWrites = tally()
		h.now = h.now.Add(time.Hour)
		if _, err := e.Run(context.Background(), "hourly"); err != nil {
			t.Fatal(err)
		}
		all, allWrites := tally()
		return first, firstWrites, all - first, allWrites - firstWrites
	}
	first, firstWrites, next, nextWrites := count("    yields: http_user_activity\n")
	if first == 0 || first != firstWrites {
		t.Fatalf("最初の実行: クエリ %d 本のうち、番号の無い書き込みの問い合わせは %d 本 (全部のはず)", first, firstWrites)
	}
	if next != 1 || nextWrites != 1 {
		t.Fatalf("毎時の実行のクエリの数: %d (番号の無い書き込みの問い合わせ %d)。1 本だけのはず", next, nextWrites)
	}
	// yields を書かないソースも、http_access を読む検査がプロファイルに無ければ、流れるのは同じ 1 本
	if _, _, next, nextWrites := count(""); next != 1 || nextWrites != 1 {
		t.Fatalf("yields を書かないソース: クエリ %d 本 (番号の無い書き込みの問い合わせ %d)", next, nextWrites)
	}
}

// このソースを足しても、ソースを自動で拾う検査 (量の急落。sources: all) は、Insights のクエリを足さない。
// 量は CloudWatch の IncomingLogEvents で見る (日の行の数を残さないソースなので。ADR 0136・0154)。
func TestWriteIPSourceAndVolumeDrop(t *testing.T) {
	queries := func(profiles string) (int, *harness) {
		h := writeIPHarness(t, "    yields: http_user_activity\n", profiles)
		if _, err := h.open(t).Run(context.Background(), "sdaily"); err != nil {
			t.Fatal(err)
		}
		for _, q := range h.logs.Queries() {
			if !strings.Contains(q, "as a_n,") {
				t.Fatalf("番号の無い書き込みの問い合わせでない文が流れた:\n%s", q)
			}
		}
		return len(h.logs.Queries()), h
	}
	before, _ := queries(writeIPProfiles)
	with := strings.Replace(writeIPProfiles, "checks: [write_repeat, long_activity]\nendpoints:", "checks: [write_repeat, long_activity, source_volume_drop]\nendpoints:", 1) + "  source_volume_drop: { sources: all }\n"
	after, h := queries(with)
	if before == 0 || after != before {
		t.Fatalf("量の急落を足したら、クエリの数が変わった: %d → %d", before, after)
	}
	got := VolumeUnjudgedSources(h.cfg, checks.NewRegistry())
	if len(got) != 1 || got[0].Source != "web" || !strings.Contains(got[0].Reason, "http_user_activity") {
		t.Fatalf("yields: http_user_activity のソースは、IncomingLogEvents で量を見る: %+v", got)
	}
}

// 量の急落 (ADR 0154): yields: http_user_activity のソースは、単独なら IncomingLogEvents で見る。同じロググループを format: text の
// ソースでも書いた設定では、指標を読むのも finding も 1 つだけ (設定の順で最初のソース)。
func TestWriteIPVolumeSameGroup(t *testing.T) {
	const text = "  - { id: applog, kind: cloudwatch-logs, log_group: prod-app, format: text }\n"
	var notes string
	run := func(sources string) (calls int, findings []string, h *harness) {
		points := map[string]float64{"2026-10-20": 0}
		for d := time.Date(2026, 9, 22, 0, 0, 0, 0, time.UTC); d.Before(time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)); d = d.AddDate(0, 0, 1) {
			points[d.Format("2006-01-02")] = 5000
		}
		f := &fakeCW{points: map[string]map[string]float64{"prod-app": points}}
		h = newHarnessWith(t, sources, writeIPProfiles+"  source_volume_drop: { sources: all }\n")
		h.deps.CloudWatch = func(context.Context, *config.Config, config.Source, string) (cwmetrics.API, error) { return f, nil }
		h.logs.Groups = map[string]cwlogstest.Group{"prod-app": {Created: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}}
		r, err := h.open(t).Run(context.Background(), "daily")
		if err != nil {
			t.Fatal(err)
		}
		for _, fd := range r.Report.Findings.New {
			if fd.Check == "source_volume_drop" {
				findings = append(findings, fd.Key)
			}
		}
		if len(r.Report.Coverage.SourcesUnjudged) != 0 {
			t.Fatalf("読めたのに、判定できないソースが出た: %+v", r.Report.Coverage.SourcesUnjudged)
		}
		notes = strings.Join(r.Report.Coverage.Notes, "\n")
		return f.calls, findings, h
	}
	web := strings.Replace(requestLinesSource, "    request:\n", "    yields: http_user_activity\n    request:\n", 1)
	one, alone, _ := run(web)
	if one == 0 || fmt.Sprint(alone) != "[web]" {
		t.Fatalf("単独: 指標の読み %d 回、finding %v", one, alone)
	}
	for _, tc := range []struct{ sources, first, second string }{{text + web, "applog", "web"}, {web + text, "web", "applog"}} {
		calls, both, h := run(tc.sources)
		if calls != one || fmt.Sprint(both) != "["+tc.first+"]" {
			t.Fatalf("2 つで書いた設定: 指標の読み %d 回 (単独は %d 回)、finding %v (%s の 1 件のはず)", calls, one, both, tc.first)
		}
		// 見ない側は「比べていない」ではなく、どのソースで見るかを注記する
		if !strings.Contains(notes, "ソース "+tc.second+" は "+tc.first+" と同じロググループ") || strings.Contains(notes, "ソース "+tc.second+" は窓の中に読み終えた日が無く") {
			t.Fatalf("見ない側の注記: %s", notes)
		}
		same := VolumeSameGroupSources(h.cfg, checks.NewRegistry())
		if len(same) != 1 || same[0].Source != tc.second || same[0].SameAs != tc.first {
			t.Fatalf("同じロググループなので見ないソース: %+v", same)
		}
	}
	// ロググループが違えば、別々に見る
	other := strings.Replace(text, "prod-app", "prod-other", 1)
	h := newHarnessWith(t, other+web, writeIPProfiles+"  source_volume_drop: { sources: all }\n")
	if got := VolumeUnjudgedSources(h.cfg, checks.NewRegistry()); len(got) != 2 || len(VolumeSameGroupSources(h.cfg, checks.NewRegistry())) != 0 {
		t.Fatalf("別のロググループ: %+v", got)
	}
}

// doctor: yields: http_user_activity のソースでも、行の形 (解釈率・要求へのまとめ) を確かめる。run は解釈率を測らないので、
// 形が変わったことは doctor で見る (ADR 0154 の限界)。write_ip の費用の行に、読むプロファイルが出る。
func TestDoctorWriteIP(t *testing.T) {
	h := writeIPHarness(t, "    yields: http_user_activity\n", writeIPProfiles)
	h.logs.LogGroups = []string{"prod-app"}
	h.logs.On("ispresent", cwlogstest.Response{Rows: []map[string]string{cwlogstest.Rows("@message", "x", "arata_matched", "1")}})
	res := Doctor(context.Background(), h.cfg, h.deps, time.Hour)
	items := map[string]string{}
	for _, r := range res.Rows {
		if r.Source == "web" {
			items[r.Item] = r.Detail
		}
	}
	for _, item := range []string{"queries", "match_rate", "requests", "write_ip_cost"} {
		if _, ok := items[item]; !ok {
			t.Errorf("doctor の %s の行が無い: %v", item, items)
		}
	}
	for _, want := range []string{"write_ip", "hourly", "sdaily", "1 日分"} {
		if !strings.Contains(items["write_ip_cost"], want) {
			t.Errorf("write_ip_cost lacks %q: %s", want, items["write_ip_cost"])
		}
	}
	if !strings.Contains(items["queries"], "write_ip") {
		t.Errorf("queries の行に write_ip の構文の検査が無い: %s", items["queries"])
	}
}
