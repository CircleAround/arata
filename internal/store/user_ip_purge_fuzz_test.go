package store

import (
	"bytes"
	"context"
	"testing"

	"github.com/CircleAround/arata/internal/record"
)

// FuzzFilterUserIPs は、原本から組の行を除く関数の規則を確かめる (ADR 0041・0131)。
//
//   - rebuild と同じ読み方で組と読める行は、1 つも残らない
//   - 組でないと読める行は、1 バイトも変えず、同じ順で残る
//   - 除いた数と残した行の数の和は、元の行の数に等しい
//   - 2 度かけても同じ
func FuzzFilterUserIPs(f *testing.F) {
	pair, err := record.Marshal(pairMetric("2026-10-05", "app", "signup_ids", "user:42|198.51.100.7", 1))
	if err != nil {
		f.Fatal(err)
	}
	plain, err := record.Marshal(pairMetric("2026-10-05", "app", "activity_hours", "signup_ids", 1))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(append(append(append([]byte(nil), pair...), '\n'), plain...))
	f.Add(append(append([]byte(nil), pair[:len(pair)-20]...), '\n'))
	f.Add(bytes.Replace(pair, []byte("signup_ids"), []byte(`signup\u005fids`), 1))
	f.Add(bytes.Replace(pair, []byte(`"metric":"signup_ids"`), []byte(`"METRIC" : "signup_ids"`), 1))
	f.Add([]byte("\n\r\n{\"kind\":\"later\",\"data\":{\"metric\":\"signup_ids\"}}\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		removed := 0
		run := func(b []byte) []byte {
			var out bytes.Buffer
			if err := filterUserIPs(context.Background(), bytes.NewReader(b), &out, func(metric, _ string) {
				removed++
				if !record.IsUserIPMetric(metric) {
					t.Fatalf("組でない名前で数えた: %q", metric)
				}
			}); err != nil {
				t.Fatal(err)
			}
			return out.Bytes()
		}
		split := func(b []byte) [][]byte {
			l := bytes.SplitAfter(b, []byte("\n"))
			if n := len(l); n > 0 && len(l[n-1]) == 0 {
				l = l[:n-1]
			}
			return l
		}
		out := run(in)
		kept, i := split(out), 0
		if len(kept)+removed != len(split(in)) {
			t.Fatalf("行の数が合わない: 元 %d、残り %d、除いた %d", len(split(in)), len(kept), removed)
		}
		for _, l := range split(in) {
			rec, err := record.Unmarshal(bytes.TrimSpace(l))
			m, isMetric := rec.(record.Metric)
			isPair := err == nil && isMetric && record.IsUserIPMetric(m.Metric)
			match := i < len(kept) && bytes.Equal(kept[i], l)
			switch {
			case isPair && match:
				// 同じ中身の行は、どれも組と読めるので残らないはず
				t.Fatalf("組の行が残った: %q", l)
			case err == nil && !isPair && !match:
				t.Fatalf("組でない行が消えた・変わった: %q", l)
			}
			if match {
				i++
			}
		}
		if i != len(kept) {
			t.Fatal("元に無い行がある・順が変わった")
		}
		if removed = 0; !bytes.Equal(run(out), out) || removed != 0 {
			t.Fatal("2 度目で変わった")
		}
	})
}
