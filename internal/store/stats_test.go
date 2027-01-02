package store

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/record"
)

func TestStats(t *testing.T) {
	ctx := context.Background()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	put := func(date, metric, key string) {
		t.Helper()
		if err := s.UpsertMetric(ctx, record.Metric{Date: date, Source: "prod-app", From: record.KindHTTPUserActivity, Metric: metric, Key: key, Value: 1}); err != nil {
			t.Fatal(err)
		}
	}
	// 1 行ずつ確定すると遅いので、まとめて書く
	if _, err := s.db.ExecContext(ctx, `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000)
		INSERT INTO metrics(date, source, "from", metric, key, value) SELECT '2026-10-02', 'prod-app', 'http_user_activity', 'big', '203.0.113.7|/api/v1/items/' || i, 1 FROM n`); err != nil {
		t.Fatal(err)
	}
	put("2026-10-01", "small", "x")
	put("2026-10-03", "small", "y")
	put("2026-10-03", "user 1001 <b>", "z") // 決まった形でない名前
	if err := s.PutPart(ctx, "prod-app", "user_activity", time.Date(2026, 10, 2, 3, 0, 0, 0, time.UTC), time.Hour, []map[string]string{{"uid": "1001"}}, 3); err != nil {
		t.Fatal(err)
	}

	got, err := s.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n, err := s.DatabaseBytes(ctx)
	if err != nil || n <= 0 || got.DatabaseBytes != n {
		t.Fatalf("大きさ: %d, %d, %v", n, got.DatabaseBytes, err)
	}
	var sum int64
	byName := map[string]TableStats{}
	for i, x := range got.Tables {
		sum += x.Bytes
		byName[x.Name] = x
		if i > 0 && x.Bytes > got.Tables[i-1].Bytes {
			t.Errorf("大きい順でない: %+v", got.Tables)
		}
	}
	if sum <= 0 || sum > got.DatabaseBytes {
		t.Errorf("表の大きさの和 %d が、ファイルの大きさ %d と合わない", sum, got.DatabaseBytes)
	}
	m := byName["metrics"]
	if got.Tables[0].Name != "metrics" || m.Rows != 2003 || len(m.Names) != 3 {
		t.Fatalf("metrics: %+v", m)
	}
	if b := m.Names[0]; b.Name != "big" || b.Rows != 2000 || b.Oldest != "2026-10-02" || b.Bytes < m.Bytes*9/10 || b.Bytes > m.Bytes {
		t.Errorf("big: %+v (表 %d)", b, m.Bytes)
	}
	for _, x := range m.Names {
		if x.Name == "small" && (x.Rows != 2 || x.Oldest != "2026-10-01") {
			t.Errorf("small: %+v", x)
		}
	}
	if p := byName["metric_parts"]; p.Rows != 1 || len(p.Names) != 1 || p.Names[0].Name != "user_activity" {
		t.Errorf("metric_parts: %+v", p)
	}
	// 行の中身・ソースの名前・決まった形でない名前を出さない
	if out := fmt.Sprintf("%+v", got); strings.Contains(out, "1001") || strings.Contains(out, "203.0.113.7") || strings.Contains(out, "prod-app") || !strings.Contains(out, statsOther) {
		t.Errorf("中身が出た: %s", out)
	}
}

// 空のストアでも数えられ、この版が作らない表は名前も出さない。
func TestStatsUnknownTable(t *testing.T) {
	ctx := context.Background()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.db.Exec(`CREATE TABLE "user 1001; --" (a TEXT); INSERT INTO "user 1001; --" VALUES ('x')`); err != nil {
		t.Fatal(err)
	}
	got, err := s.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	known, err := schemaTables()
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Tables) != len(known) {
		t.Errorf("表の数 %d, want %d", len(got.Tables), len(known))
	}
	if strings.Contains(fmt.Sprintf("%+v", got), "1001") {
		t.Errorf("知らない表の名前が出た: %+v", got)
	}
}
