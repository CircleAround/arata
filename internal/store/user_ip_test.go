package store

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/record"
)

// 利用者の ID と IP の組 (ADR 0131)。

func pairMetric(date, source, name, key string, v float64) record.Metric {
	return record.Metric{Date: date, Source: source, From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v}
}

// oldMetric は schema 15 までの版の書き方 (metrics と raw に組を書く) を再現する。
func oldMetric(t *testing.T, st *Dir, m record.Metric) {
	t.Helper()
	if _, err := st.db.Exec(`INSERT OR REPLACE INTO metrics(date, source, "from", metric, key, value) VALUES (?,?,?,?,?,?)`, m.Date, m.Source, string(m.From), m.Metric, m.Key, m.Value); err != nil {
		t.Fatal(err)
	}
	line, err := record.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(st.dir, "raw", m.Source)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, m.Date+".jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		t.Fatal(err)
	}
}

// toSchema15 は組の表の無い、前の版のストアに戻す。
func toSchema15(t *testing.T, st *Dir) {
	t.Helper()
	for _, q := range []string{`DROP TABLE user_ip_metrics`, `UPDATE schema_version SET version=15`, `DELETE FROM meta WHERE key = '` + metaUserIPLegacyTo + `'`} {
		if _, err := st.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

func pairs(t *testing.T, st *Dir, name string) map[string]float64 {
	t.Helper()
	ms, err := st.Metrics(context.Background(), MetricFilter{Metric: name})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, m := range ms {
		out[m.Date+"|"+m.Source+"|"+m.Key] = m.Value
	}
	return out
}

func wantPairs(t *testing.T, st *Dir, name string, want map[string]float64) {
	t.Helper()
	if got := pairs(t, st, name); !reflect.DeepEqual(got, want) {
		t.Fatalf("%s:\n got %v\nwant %v", name, got, want)
	}
}

func count(t *testing.T, st *Dir, q string, args ...any) int {
	t.Helper()
	var n int
	if err := st.db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func prepare(t *testing.T, st *Dir, from string) {
	t.Helper()
	if err := st.PrepareUserIPs(context.Background(), UserIPKeep{From: from}); err != nil {
		t.Fatal(err)
	}
}

// 組の値は metrics に入らず、名前を指定したときだけ読める。原本には書けない。
func TestUserIPMetricsStoredApart(t *testing.T) {
	st, _ := open(t)
	ctx := context.Background()
	for _, name := range append(record.UserIPMetrics(), record.MetricUserIPRecorded) {
		m := pairMetric("2026-10-21", "app", name, "user:42|198.51.100.7", 1)
		if err := st.UpsertMetric(ctx, m); err != nil {
			t.Fatal(err)
		}
		m.Value = 2 // 同じ key は置き換える
		if err := st.UpsertMetric(ctx, m); err != nil {
			t.Fatal(err)
		}
		wantPairs(t, st, name, map[string]float64{"2026-10-21|app|user:42|198.51.100.7": 2})
		if err := st.AppendRaw(ctx, "app", m); !errors.Is(err, ErrUserIPRaw) {
			t.Fatalf("%s: raw に書けた: %v", name, err)
		}
	}
	if n := count(t, st, `SELECT COUNT(*) FROM metrics`); n != 0 {
		t.Fatalf("metrics に %d 行", n)
	}
	oldMetric(t, st, pairMetric("2026-10-21", "app", "trap_ip_ids", "198.51.100.7|42", 1))
	ms, err := st.Metrics(ctx, MetricFilter{})
	if err != nil || len(ms) != 0 {
		t.Fatalf("名前の無い読み方で組が返った: %v %v", ms, err)
	}
}

// 期限の境目: その日は残り、前の日は全部のソースから消える。消した値はファイルにも残らない (secure_delete)。
func TestPrepareUserIPsExpires(t *testing.T) {
	st, dir := open(t)
	ctx := context.Background()
	const gone = "user:expired-marker|198.51.100.7"
	for _, m := range []record.Metric{
		pairMetric("2026-10-05", "app", "multi_source_ips", gone, 1), pairMetric("2026-10-05", "removed", "multi_source_ips", gone, 1),
		pairMetric("2026-10-06", "app", "multi_source_ips", "user:42|198.51.100.7", 1),
	} {
		if err := st.UpsertMetric(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.UpsertMetric(ctx, pairMetric("2026-10-05", "app", "multi_source_wide", "user:42", 5)); err != nil {
		t.Fatal(err)
	}
	prepare(t, st, "2026-10-06")
	wantPairs(t, st, "multi_source_ips", map[string]float64{"2026-10-06|app|user:42|198.51.100.7": 1})
	wantPairs(t, st, "multi_source_wide", map[string]float64{"2026-10-05|app|user:42": 5}) // 組でない値は消さない
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "audit.sqlite*"))
	for _, f := range files {
		if b, _ := os.ReadFile(f); bytes.Contains(b, []byte("expired-marker")) {
			t.Fatalf("%s に消した組が残っている", filepath.Base(f))
		}
	}
}

// 時の部品: 指定したクエリの、期限より前の日だけを、全部のソースから消す。ほかのクエリの部品には触れない。
func TestPrepareUserIPsParts(t *testing.T) {
	st, _ := open(t)
	ctx := context.Background()
	for _, src := range []string{"app", "removed"} {
		for _, q := range []string{"user_activity", "signup_paths"} {
			for _, d := range []int{5, 6} {
				if err := st.PutParts(ctx, src, q, time.Date(2026, 10, d, 3, 0, 0, 0, time.UTC), []map[string]string{{"n": "1"}}, 0); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if err := st.PrepareUserIPs(ctx, UserIPKeep{From: "2026-10-10", PartsQuery: "user_activity", PartsFrom: "2026-10-06"}); err != nil {
		t.Fatal(err)
	}
	if n := count(t, st, `SELECT COUNT(*) FROM metric_parts WHERE query = 'user_activity'`); n != 2 {
		t.Fatalf("user_activity の部品 %d 個", n)
	}
	if n := count(t, st, `SELECT COUNT(*) FROM metric_parts WHERE query = 'user_activity' AND date < '2026-10-06'`); n != 0 {
		t.Fatalf("期限より前の部品が %d 個残った", n)
	}
	if n := count(t, st, `SELECT COUNT(*) FROM metric_parts WHERE query = 'signup_paths'`); n != 4 {
		t.Fatalf("ほかのクエリの部品が減った: %d", n)
	}
}

// 移行: 期限内だけを写し、metrics は変えない。組が 0 件だった日にも印を付ける。更新した値は、何度呼んでも古い値に戻らない。
func TestUserIPMigration(t *testing.T) {
	st, dir := open(t)
	ctx := context.Background()
	toSchema15(t, st)
	key := "user:42|198.51.100.7"
	for _, d := range []string{"2026-10-05", "2026-10-06", "2026-10-20"} {
		oldMetric(t, st, pairMetric(d, "app", "multi_source_ips", key, 1))
	}
	oldMetric(t, st, pairMetric("2026-10-19", "app", "activity_hours", "", 24)) // 組が 0 件の日
	before := count(t, st, `SELECT COUNT(*) FROM metrics`)
	st.Close()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if v := count(t, st, `SELECT version FROM schema_version`); v != schemaVersion || v < 16 {
		t.Fatalf("schema %d", v)
	}
	prepare(t, st, "2026-10-06")
	wantPairs(t, st, "multi_source_ips", map[string]float64{"2026-10-06|app|" + key: 1, "2026-10-20|app|" + key: 1})
	wantPairs(t, st, record.MetricUserIPRecorded, map[string]float64{"2026-10-06|app|": 1, "2026-10-19|app|": 1, "2026-10-20|app|": 1})

	// 同じ日を新しい版が更新した後の run
	if err := st.UpsertMetric(ctx, pairMetric("2026-10-20", "app", "multi_source_ips", key, 9)); err != nil {
		t.Fatal(err)
	}
	prepare(t, st, "2026-10-07")
	prepare(t, st, "2026-10-07")
	wantPairs(t, st, "multi_source_ips", map[string]float64{"2026-10-20|app|" + key: 9})
	if n := count(t, st, `SELECT COUNT(*) FROM metrics`); n != before {
		t.Fatalf("metrics の行が %d から %d に変わった", before, n)
	}
}

// 古い版に戻して書いた日: 新しい版の印が無い日は拾える。印のある日に古い版が足した値は拾えない (ADR 0131 に書いた限界)。
// 組が 0 件だった日には印が付かず、「分からない」に倒れる。
func TestUserIPAfterDowngrade(t *testing.T) {
	st, _ := open(t)
	ctx := context.Background()
	for _, m := range []record.Metric{pairMetric("2026-10-19", "app", "trap_ip_ids", "198.51.100.7|1", 1), pairMetric("2026-10-19", "app", record.MetricUserIPRecorded, "", 1)} {
		if err := st.UpsertMetric(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	oldMetric(t, st, pairMetric("2026-10-19", "app", "trap_ip_ids", "198.51.100.7|2", 1)) // 同じ日に古い版が足した
	oldMetric(t, st, pairMetric("2026-10-20", "app", "trap_ip_ids", "198.51.100.7|3", 1))
	oldMetric(t, st, pairMetric("2026-10-21", "app", "trap_ip_hours", "", 24))
	prepare(t, st, "2026-10-06")
	wantPairs(t, st, "trap_ip_ids", map[string]float64{"2026-10-19|app|198.51.100.7|1": 1, "2026-10-20|app|198.51.100.7|3": 1})
	wantPairs(t, st, record.MetricUserIPRecorded, map[string]float64{"2026-10-19|app|": 1, "2026-10-20|app|": 1})
}

// rebuild: 版を上げた直後 (まだ run していない) でも期限内の組を失わず、期限を過ぎた組と raw の組は戻さない。
func TestRebuildKeepsUserIPs(t *testing.T) {
	for _, upgraded := range []bool{false, true} {
		t.Run("run の後="+strconv.FormatBool(upgraded), func(t *testing.T) {
			st, dir := open(t)
			toSchema15(t, st)
			for _, d := range []string{"2026-10-05", "2026-10-06"} {
				oldMetric(t, st, pairMetric(d, "app", "signup_ids", "user:42|198.51.100.7", 1))
				oldMetric(t, st, pairMetric(d, "app", "activity_hours", "", 24))
			}
			st.Close()
			want := map[string]float64{"2026-10-06|app|user:42|198.51.100.7": 1}
			if upgraded {
				st, err := Open(dir)
				if err != nil {
					t.Fatal(err)
				}
				prepare(t, st, "2026-10-06")
				if err := st.UpsertMetric(context.Background(), pairMetric("2026-10-06", "app", "signup_ids", "user:42|198.51.100.7", 7)); err != nil {
					t.Fatal(err)
				}
				st.Close()
				want["2026-10-06|app|user:42|198.51.100.7"] = 7
			}
			for i := range 2 { // 2 度続けても同じ
				if _, err := Rebuild(context.Background(), dir, RebuildOptions{UserIPKeepFrom: "2026-10-06"}); err != nil {
					t.Fatal(i, err)
				}
				st, err := Open(dir)
				if err != nil {
					t.Fatal(err)
				}
				wantPairs(t, st, "signup_ids", want)
				wantPairs(t, st, record.MetricUserIPRecorded, map[string]float64{"2026-10-06|app|": 1})
				if n := count(t, st, `SELECT COUNT(*) FROM metrics WHERE metric IN `+userIPNames); n != 0 {
					t.Fatalf("raw の組が metrics に %d 行戻った", n)
				}
				if n := count(t, st, `SELECT COUNT(*) FROM metrics`); n != 2 {
					t.Fatalf("組でない日の値が %d 行", n)
				}
				st.Close()
			}
			// --from-scratch は組を空から始める。組が無い日に「記録した」印を付けない
			if _, err := Rebuild(context.Background(), dir, RebuildOptions{FromScratch: true, UserIPKeepFrom: "2026-10-06"}); err != nil {
				t.Fatal(err)
			}
			st, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			prepare(t, st, "2026-10-06")
			wantPairs(t, st, "signup_ids", map[string]float64{})
			wantPairs(t, st, record.MetricUserIPRecorded, map[string]float64{})
		})
	}
}

// 前の版のストアを上げて rebuild した後に期限を延ばしても、組の無い日に「記録した」印を付けない (「0 件」でなく「分からない」。ADR 0131 の 5 節)。
func TestUserIPKeepExtendedAfterRebuild(t *testing.T) {
	for _, scratch := range []bool{false, true} {
		t.Run("from-scratch="+strconv.FormatBool(scratch), func(t *testing.T) {
			st, dir := open(t)
			toSchema15(t, st)
			for _, d := range []string{"2026-10-05", "2026-10-06"} {
				oldMetric(t, st, pairMetric(d, "app", "signup_ids", "user:42|198.51.100.7", 1))
				oldMetric(t, st, pairMetric(d, "app", "activity_hours", "", 24))
			}
			oldMetric(t, st, pairMetric("2026-10-07", "app", "activity_hours", "", 24)) // 組が 0 件の日
			st.Close()
			if _, err := Rebuild(context.Background(), dir, RebuildOptions{UserIPKeepFrom: "2026-10-06", FromScratch: scratch}); err != nil {
				t.Fatal(err)
			}
			st, err := Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			marks, ids := map[string]float64{"2026-10-06|app|": 1, "2026-10-07|app|": 1}, map[string]float64{"2026-10-06|app|user:42|198.51.100.7": 1}
			if scratch {
				marks, ids = map[string]float64{}, map[string]float64{}
			}
			prepare(t, st, "2026-10-06")
			wantPairs(t, st, record.MetricUserIPRecorded, marks)
			prepare(t, st, "2026-10-01") // 期限を延ばした
			wantPairs(t, st, record.MetricUserIPRecorded, marks)
			wantPairs(t, st, "signup_ids", ids)
		})
	}
}

// 版を上げた日の組には、前の版と新しい版の両方の分がある。期限で消した後に期限を延ばしても、metrics に残る前の版の分だけを戻して
// 「記録した」ことにしない (ADR 0131 の 4 節)。消していない日は、今までどおり写る。rebuild を挟んでも同じ。
func TestUserIPKeepExtendedAfterExpiry(t *testing.T) {
	ctx := context.Background()
	for _, when := range []string{"", "期限切れの前", "期限切れの後", "期限切れの代わり"} {
		t.Run("rebuild="+when, func(t *testing.T) {
			st, dir := open(t)
			toSchema15(t, st)
			for _, d := range []string{"2026-10-05", "2026-10-06", "2026-10-07"} {
				oldMetric(t, st, pairMetric(d, "app", "signup_ids", "user:1|198.51.100.7", 1))
				oldMetric(t, st, pairMetric(d, "app", "activity_hours", "", 24))
			}
			st.Close()
			reopen := func() {
				t.Helper()
				var err error
				if st, err = Open(dir); err != nil {
					t.Fatal(err)
				}
			}
			rebuild := func(from string) {
				t.Helper()
				st.Close()
				if _, err := Rebuild(ctx, dir, RebuildOptions{UserIPKeepFrom: from}); err != nil {
					t.Fatal(err)
				}
				reopen()
			}
			reopen()
			defer func() { st.Close() }()
			prepare(t, st, "2026-10-01")
			// 上げた日に、新しい版が足した
			if err := st.UpsertMetric(ctx, pairMetric("2026-10-06", "app", "signup_ids", "user:2|198.51.100.7", 1)); err != nil {
				t.Fatal(err)
			}
			if when == "期限切れの前" {
				rebuild("2026-10-01")
			}
			if when == "期限切れの代わり" {
				rebuild("2026-10-07")
			} else {
				prepare(t, st, "2026-10-07")
			}
			if when == "期限切れの後" {
				rebuild("2026-10-07")
			}
			ids, marks := map[string]float64{"2026-10-07|app|user:1|198.51.100.7": 1}, map[string]float64{"2026-10-07|app|": 1}
			wantPairs(t, st, "signup_ids", ids)
			wantPairs(t, st, record.MetricUserIPRecorded, marks)
			for range 2 { // 期限を延ばした。何度 run しても同じ
				prepare(t, st, "2026-10-01")
				wantPairs(t, st, "signup_ids", ids)
				wantPairs(t, st, record.MetricUserIPRecorded, marks)
			}
			rebuild("2026-10-01")
			wantPairs(t, st, "signup_ids", ids)
			wantPairs(t, st, record.MetricUserIPRecorded, marks)
			if n := count(t, st, `SELECT COUNT(*) FROM meta WHERE key = 'user_ip_legacy_to'`); n != 0 {
				t.Fatal("rebuild の後に移行の目印が残った")
			}
			if n := count(t, st, `SELECT COUNT(*) FROM meta WHERE key = 'user_ip_expired_before' AND value = '2026-10-07'`); n != 1 {
				t.Fatal("消した期限の日が meta に無い・戻った")
			}
		})
	}
}

// 期限で消していない日は、期限を延ばした後でも写る (古い版に戻して書いた日など)。
func TestUserIPAdoptsDaysThatNeverExpired(t *testing.T) {
	st, _ := open(t)
	prepare(t, st, "2026-10-07")
	oldMetric(t, st, pairMetric("2026-10-06", "app", "signup_ids", "user:1|198.51.100.7", 1))
	oldMetric(t, st, pairMetric("2026-10-07", "app", "signup_ids", "user:1|198.51.100.7", 1))
	prepare(t, st, "2026-10-01")
	wantPairs(t, st, "signup_ids", map[string]float64{"2026-10-07|app|user:1|198.51.100.7": 1})
	wantPairs(t, st, record.MetricUserIPRecorded, map[string]float64{"2026-10-07|app|": 1})
}
