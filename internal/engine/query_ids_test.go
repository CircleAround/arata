package engine

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/checks"
	"github.com/CircleAround/arata/internal/collect/cwlogs/cwlogstest"
)

// user_id_enumeration.query_ids (ADR 0169): WAF のログの query の番号を送り元ごとに数える (収集 → 日の値 → 判定 → 報告)。値はすべて架空。

const queryIDSources = "  - { id: waf, kind: cloudwatch-logs, log_group: aws-waf-logs-prod, format: wafv2 }\n"

const queryIDChecks = `endpoints:
  signup: [{ methods: [POST], paths: [/users] }]
  message_new: [{ methods: [GET], paths: [/messages/new] }]
checks:
  signup_waf: { sources: [waf], endpoints: [signup] }
  user_id_enumeration: { query_ids: [{ use: message_new, param: recipient_id, min_distinct: 20 }] }
`

func TestQueryIDsEndToEnd(t *testing.T) {
	const mark = "CANARY7f3a" // 目印の番号。ストアのどのファイルにも、報告にも、ログにも出ない
	get := func(at time.Time, ip, id, action string) cwlogstest.Event {
		return cwlogstest.Event{Time: at, Fields: map[string]string{"action": action, "httpRequest.clientIp": ip, "httpRequest.uri": "/messages/new", "httpRequest.httpMethod": "GET",
			"httpRequest.args": "recipient_id=" + id, "@message": "{}"}}
	}
	var ev []cwlogstest.Event
	for i := range 30 {
		at := time.Date(2026, 10, 21, 5, i, 0, 0, time.UTC)
		ev = append(ev, get(at, "198.51.100.9", fmt.Sprintf("%s-%d", mark, i), "ALLOW"), get(at, "198.51.100.8", fmt.Sprintf("%s-%d", mark, i), "BLOCK"), get(at, "198.51.100.7", mark+"-1", "ALLOW"))
	}
	h := newHarnessWith(t, queryIDSources, "  qhourly: { window: 1h, checks: [user_id_enumeration] }\n  qdaily: { window: 24h, checks: [user_id_enumeration] }\n"+queryIDChecks)
	h.logs.On("sw_create", (&cwlogstest.Sim{Events: ev}).Response(func(f map[string]string) bool { return f["sw_q_message_new"] != "" }))
	e := h.open(t)
	h.now = time.Date(2026, 10, 21, 6, 30, 0, 0, time.UTC)
	r, err := e.Run(context.Background(), "qhourly")
	if err != nil {
		t.Fatal(err)
	}
	if n := r.Report.Findings.New; len(n) != 1 || n[0].Key != "hourly|waf|198.51.100.9|2026-10-21|message_new" || n[0].Severity != "medium" {
		t.Fatalf("%+v\n%+v", n, r.Report.Coverage)
	}
	started := len(h.logs.Started)
	if started != 6 { // 00〜05 時の部品を 1 回ずつ。ほかの問い合わせは流さない
		t.Fatalf("問い合わせ %d 本", started)
	}
	js, err := r.Report.JSON()
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{"report.json": string(js), "report.md": r.Report.Markdown(), "ログ": h.stderr.String()} {
		if strings.Contains(s, mark) {
			t.Errorf("%s に値が出た", name)
		}
	}
	// 後の回で知らせ直さない。読んだ時も読み直さない
	h.now = h.now.Add(time.Hour)
	if r, err = e.Run(context.Background(), "qhourly"); err != nil {
		t.Fatal(err)
	}
	if f := r.Report.Findings; len(f.New)+len(f.Changed)+len(f.Recurred) != 0 || len(h.logs.Started) != started+1 {
		t.Fatalf("%+v %d", f, len(h.logs.Started))
	}
	files := 0
	if err := filepath.WalkDir(h.cfg.Store.Dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		files++
		if bytes.Contains(b, []byte(mark)) {
			t.Errorf("%s に値が残った", p)
		}
		return err
	}); err != nil || files == 0 {
		t.Fatalf("%v (%d ファイル)", err, files)
	}
}

func TestQueryIDNotices(t *testing.T) {
	const hourly = "  qhourly: { window: 1h, checks: [user_id_enumeration%s] }\n"
	with := func(profile, params string) (string, string) {
		h := newHarnessWith(t, userProbeSource(t, false)+queryIDSources, profile+params)
		reg := checks.NewRegistryFor(h.cfg.Checks)
		return UserIDHourNotice(h.cfg, reg), strings.Join(QueryIDNotices(h.cfg, reg), "\n")
	}
	// 既に signup_waf を読む検査が動いている: 読む量の知らせは無い
	traps := strings.Replace(queryIDChecks, "checks:\n", "checks:\n  signup_waf_risk: { labels: ['awswaf:managed:aws:acfp:risk_score:high'] }\n", 1)
	if a, b := with(fmt.Sprintf(hourly, ""), queryIDChecks); a != "" || !strings.Contains(b, "WAF のログ 1 日分") {
		t.Errorf("query_ids だけが読む: %q %q", a, b)
	}
	if a, b := with(fmt.Sprintf(hourly, ", signup_burst"), strings.Replace(traps, "  signup_waf:", "  trap_hit: { waf_paths: [/fake-admin] }\n  signup_waf:", 1)); a != "" {
		t.Errorf("%q %q", a, b)
	}
	if a, _ := with("", queryIDChecks); !strings.Contains(a, "query_ids") || strings.Contains(a, "sources も書いている") {
		t.Errorf("日次だけ: %q", a)
	}
	app := strings.Replace(queryIDChecks, "user_id_enumeration: { ", "user_id_enumeration: { sources: [web], ", 1)
	if a, _ := with("", app); !strings.Contains(a, "sources も書いている") {
		t.Errorf("日次だけ・アプリも: %q", a)
	}
	if _, b := with(fmt.Sprintf(hourly, ""), app); !strings.Contains(b, "日の頭から読み直す") {
		t.Errorf("毎時の回が日次の集計を読む: %q", b)
	}
}
