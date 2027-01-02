package cwlogs

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/store"
)

// payment_probe の direct (番号の無い書き込み。ADR 0165 の 6 節) の材料。値はすべて架空。

func directCfg() config.PaymentProbe {
	return config.PaymentProbe{Sources: []string{"web"}, Window: "10m", Direct: []config.PaymentDirect{{Use: config.Names{"hook"}}},
		DirectMatches: []config.PaymentMatch{{Name: "hook", At: []config.WriteRepeatOverride{{Path: "/callback", Methods: []string{"POST"}}}}},
		DirectRows:    []config.PaymentDirectRow{{Name: "hook", Severity: "medium"}}}
}

// directRow は A の部品の行。user が空なら番号の無い行。at・at2 は RFC3339 の時刻の部分 (空なら列なし)。
func directRow(user, ip, ep, at, at2, n string, more ...string) map[string]string {
	r := map[string]string{"t": "2026-10-21 " + at[:2] + ":00:00.000", "a_t": "2026-10-21 " + at, activityHits: n, "ip": ip, activityWriteKey: ep}
	if at2 != "" {
		r["a_t2"] = "2026-10-21 " + at2
	}
	if user != "" {
		r["user_kind"], r["user_id"] = "user", user
	}
	for i := 0; i+1 < len(more); i += 2 {
		r[more[i]] = more[i+1]
	}
	return r
}

func directSpans(five, six []map[string]string) []store.PartSpan {
	stamp := func() map[string]string { return map[string]string{activityWriteRead: "1", activityIPRead: "1"} }
	return []store.PartSpan{{Start: day21(5, 0, 0), Length: time.Hour, Rows: append([]map[string]string{stamp()}, five...)},
		{Start: day21(6, 0, 0), Length: time.Hour, Rows: append([]map[string]string{stamp()}, six...)}}
}

func directText(in *directInput) string {
	var out []string
	for k, parts := range in.cells {
		for p, c := range parts {
			out = append(out, fmt.Sprintf("%s %s %s %.0f/%.0f/%.0f", k.name, k.subject, p.key(), c.counts[0], c.counts[1], c.counts[2]))
		}
	}
	for why, days := range in.skipped {
		for _, n := range days {
			out = append(out, fmt.Sprintf("%s=%.0f", why, n))
		}
	}
	sort.Strings(out)
	return strings.Join(out, "; ")
}

func TestReadDirect(t *testing.T) {
	const hook = "POST /callback"
	rows := []map[string]string{
		directRow("", "203.0.113.1", hook, "06:10:00.000", "06:20:00.000", "6", "a_n_ok", "1", "a_n_pr", "2", activityWrite4xx, "1", activityWrite5xx, "1"), // 1 件はステータス不明
		directRow("42", "203.0.113.2", hook, "06:10:00.000", "06:10:00.000", "1", "a_n_ok", "1"),                                                            // 番号あり
		directRow("", "203.0.113.3", "POST /other", "06:10:00.000", "06:10:00.000", "1", "a_n_ok", "1"),                                                     // 書いていない口
		directRow("", "203.0.113.4", hook, "06:10:00.000", "06:10:00.000", "1", "a_n_ok", "1"),                                                              // source_ips
		directRow("", "2001:db8:1:2::5", hook, "06:10:00.000", "06:10:00.000", "1", activityWrite4xx, "1"),                                                  // IPv6 は /64
	}
	counted := func(ip netip.Addr, _ time.Time) bool { return ip.String() != "203.0.113.4" }
	in := readDirect(directCfg(), counted, day21(0, 0, 0), day21(7, 0, 0), directSpans(nil, rows))
	if got, want := directText(in), "hook 2001:db8:1:2::/64 06:00|60 0/1/0; hook 203.0.113.1 06:00|60 3/1/1; unknown=1"; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if len(in.read) != 2 {
		t.Errorf("読んだ部品: %v", in.read)
	}
	// 番号の無い書き込みを読んだ印の無い旧い部品は、読んでいない
	old := directSpans(nil, rows)
	delete(old[1].Rows[0], activityIPRead)
	if in := readDirect(directCfg(), counted, day21(0, 0, 0), day21(7, 0, 0), old); directText(in) != "" || len(in.read) != 1 {
		t.Errorf("旧い部品を読んだ: %s %v", directText(in), in.read)
	}
}

// 部品の境で「番号なし」に見えた番号ありの要求は、同じ送り元・同じ口・同じ結果・番号あり・境の前後 1 秒の全部がそろう時だけ引く。
func TestReadDirectBoundary(t *testing.T) {
	const hook, ip = "POST /callback", "203.0.113.1"
	type rows = []map[string]string
	ok := []string{"a_n_ok", "1"}
	before := func(user, ip, ep, at string, more ...string) rows {
		return rows{directRow(user, ip, ep, at, at, "1", more...)}
	}
	after := func(ip, at string, more ...string) rows { return rows{directRow("", ip, hook, at, at, "1", more...)} }
	const kept = "hook 203.0.113.1 06:00|60 1/0/0"
	for _, x := range []struct {
		name      string
		five, six rows
		want      string
	}{
		{"全部そろう", before("42", ip, hook, "05:59:59.999", ok...), after(ip, "06:00:00.000", ok...), "boundary=1"},
		{"境の前のちょうど 1 秒", before("42", ip, hook, "05:59:59.000", ok...), after(ip, "06:00:00.999", ok...), "boundary=1"},
		{"前の行が 1 秒より前", before("42", ip, hook, "05:59:58.999", ok...), after(ip, "06:00:00.000", ok...), kept},
		{"後の行が 1 秒より後", before("42", ip, hook, "05:59:59.999", ok...), after(ip, "06:00:01.000", ok...), kept},
		{"送り元が違う", before("42", "203.0.113.2", hook, "05:59:59.999", ok...), after(ip, "06:00:00.000", ok...), kept},
		{"口が違う", before("42", ip, "POST /other", "05:59:59.999", ok...), after(ip, "06:00:00.000", ok...), kept},
		{"結果が違う", before("42", ip, hook, "05:59:59.999", activityWrite4xx, "1"), after(ip, "06:00:00.000", ok...), kept},
		{"前の行も番号が無い", before("", ip, hook, "05:59:59.999", ok...), after(ip, "06:00:00.000", ok...), "hook 203.0.113.1 05:00|60 1/0/0; " + kept},
		{"前の行が無い", nil, after(ip, "06:00:00.000", ok...), kept},
		{"最後の時刻が分からない", rows{directRow("42", ip, hook, "05:59:59.999", "", "3", "a_n_ok", "3")}, after(ip, "06:00:00.000", ok...), kept},
		{"番号ありの数を上限に引く", before("42", ip, hook, "05:59:59.999", ok...), rows{directRow("", ip, hook, "06:00:00.000", "06:00:00.500", "3", "a_n_ok", "3")},
			"boundary=1; hook 203.0.113.1 06:00|60 2/0/0"},
		{"境の 1 秒に在ると言えるのは最初の 1 件だけ", rows{directRow("42", ip, hook, "05:59:59.100", "05:59:59.900", "3", "a_n_ok", "3")},
			rows{directRow("", ip, hook, "06:00:00.000", "06:30:00.000", "3", "a_n_ok", "3")}, "boundary=1; hook 203.0.113.1 06:00|60 2/0/0"},
		{"2 人が同時に走っていた", append(before("42", ip, hook, "05:59:59.999", ok...), before("43", ip, hook, "05:59:59.998", ok...)...),
			rows{directRow("", ip, hook, "06:00:00.000", "06:00:00.100", "2", "a_n_ok", "2")}, "boundary=2"},
	} {
		if got := directText(readDirect(directCfg(), nil, day21(0, 0, 0), day21(7, 0, 0), directSpans(x.five, x.six))); got != x.want {
			t.Errorf("%s:\ngot  %s\nwant %s", x.name, got, x.want)
		}
	}
	// 隣でない部品 (間に読んでいない穴) とは突き合わせない
	gap := directSpans(before("42", ip, hook, "05:59:59.999", ok...), nil)
	gap[1] = store.PartSpan{Start: day21(7, 0, 0), Length: time.Hour, Rows: append(rows{gap[0].Rows[0]}, directRow("", ip, hook, "07:00:00.000", "07:00:00.000", "1", ok...))}
	if got := directText(readDirect(directCfg(), nil, day21(0, 0, 0), day21(8, 0, 0), gap)); got != "hook 203.0.113.1 07:00|60 1/0/0" {
		t.Errorf("穴: %s", got)
	}
}

// 部品の行をどう壊しても、パニックせず、数えた数と除いた数の和は行の件数を超えず、番号のある行は 1 件も数えない。
func FuzzDirectRows(f *testing.F) {
	f.Add("05:59:59.999", "06:00:00.000", "06:00:00.500", "3", "2", "1", "", "42", "203.0.113.1")
	f.Add("05:59:59.000", "06:00:00.999", "", "1", "", "", "9", "", "2001:db8::1")
	f.Add("x", "06:00:00", "05:00:00", "1e99", "-1", "NaN", "Inf", "4|2", "::ffff:203.0.113.1")
	f.Fuzz(func(t *testing.T, at0, at, at2, n, ok, s4, s5, user, ip string) {
		col := func(at, at2, user string) map[string]string {
			r := directRow(user, ip, "POST /callback", "06:00:00.000", "", n, "a_n_ok", ok, activityWrite4xx, s4, activityWrite5xx, s5)
			r["a_t"], r["a_t2"] = "2026-10-21 "+at, "2026-10-21 "+at2
			return r
		}
		prev := col(at0, at0, user)
		prev["t"] = "2026-10-21 05:00:00.000"
		in := readDirect(directCfg(), nil, day21(6, 0, 0), day21(7, 0, 0), directSpans([]map[string]string{prev}, []map[string]string{col(at, at2, ""), col(at, at2, user)}))
		total, rows := 0.0, 1.0
		if user == "" {
			rows = 2
		}
		lo, hi := day21(6, 0, 0).UnixMilli(), day21(7, 0, 0).UnixMilli()
		for k, parts := range in.cells {
			if k.name != "hook" || !ValidWriteIPSubject(k.subject) {
				t.Fatalf("組 %+v", k)
			}
			for _, c := range parts {
				if c.counts.sum() < 1 || c.first < lo || c.last >= hi || c.first > c.last || (c.pass > 0) != (c.counts[0] >= 1) || c.pass > 0 && (c.pass < c.first || c.pass > c.last) {
					t.Fatalf("%+v", c)
				}
				total += c.counts.sum()
			}
		}
		for _, days := range in.skipped {
			for _, v := range days {
				total += v
			}
		}
		if total > rows*maxRequestCount || total > 0 && total > rows*num(n) {
			t.Fatalf("数え過ぎ: %v (行の件数 %s)", total, n)
		}
	})
}
