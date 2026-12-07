package cwlogs

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// 再設定の流れの段 (申し込み・リンク・更新) の数 (ADR 0107 の 3 節・7 節。クエリ C)。
//
// 決定 (ADR 0107 の追記。B を広げず C を足した):
//   - C は (1 分, 送り元) ごとの、段ごとの要求の数を返す。段は設定のメソッドとパスの glob で決める (passed_exempt と同じ印の作り。ADR 0105)。
//     1 つの要求が 2 つの段の入口に当たれば、両方に数える (config は同じ入口を 2 つの段に書かせないが、glob は重なりうる)。ステータスは見ない (更新の失敗も数える)
//   - B (signup_paths) と同じく、時の単位で続きから読み、時ごとの結果を metric_parts に (source, reset_flow, hour) で置く
//   - 日の値は分ごとの数 (reset_flow_steps)。再設定と結ぶのはチェックの側 (再設定の時刻と送り元は A の材料で、ソースも違いうる。
//     送り元のまとまり (/24・/64・中継の事業者) の判定は ip_ranges を使い、評価のたびに引く)
//   - 段の要求は actor の行が無いので、利用者で結ばず、送り元と時刻で結ぶ
//   - 送り元は netip で読める IP だけを key にする (Insights の結果は信用しない入力。ADR 0037)
const (
	// ResetFlowPartsQuery は C の名前 (部分の行のクエリの名前)。
	ResetFlowPartsQuery = "reset_flow"
	// resetFlowStoreTop は日ごとに残す (段, 送り元, 分) の数 (早い順)。
	resetFlowStoreTop = 5000
)

// 再設定の流れの日の値 (From は http_user_activity)。
const (
	MetricResetFlowSteps   = "reset_flow_steps"   // key = <段>|<送り元>|<分の UNIX 秒>。その分のその送り元の、その段の要求の数
	MetricResetFlowHours   = "reset_flow_hours"   // key なし。その日のうち、C を読み終えた時の数 (0〜24)
	MetricResetFlowDropped = "reset_flow_dropped" // key なし。resetFlowStoreTop を超えて残さなかった (段, 送り元, 分) の数
)

// resetFlowCol は段ごとの数の列。
func resetFlowCol(step string) string { return "rf_n_" + step }

// resetFlowMark は段 s の i 番目の入口のパスの印。
func resetFlowMark(s, i int) string { return "rf" + strconv.Itoa(s) + "_" + strconv.Itoa(i) }

// ResetFlowQuery は C。送り元・パス・メソッドを取り出さない形式なら誤り (config check が先に止める)。
//
// 段ごとに、1 段目でパスの印を付け (入口ごとに 1 つ)、「メソッドと印の並び」の 1 つの文字列を、段の入口の和の 1 つの parse で読む (passed_exempt と同じ形)。
// 印の並びは入口ごとに 1 文字 ("/" は当たった、"-" は当たらない)。入口は段ごとに config.MaxResetEndpoints (10) までなので、concat の引数は上限に収まる。
func ResetFlowQuery(p Profile, f config.ResetFlow) (MergedQuery, error) {
	for _, fld := range []string{"ip", "path", "method"} {
		if !p.Has(fld) {
			return MergedQuery{}, fmt.Errorf("reset_flow: the source does not extract %s", fld)
		}
	}
	steps := f.Steps()
	var marks []mark
	for s, eps := range steps {
		for i, e := range eps {
			glob := e.Path
			marks = append(marks, mark{resetFlowMark(s, i), func(name string) string { return flagRegex(name, p.StripPrefix, glob) }})
		}
	}
	var b strings.Builder
	b.WriteString(p.head("1m", "t", "", marks, false, false, false, noPaths))
	var caps, aggs []string
	for s, eps := range steps {
		if len(eps) == 0 {
			continue
		}
		var flags, alts []string
		for i, e := range eps {
			flags = append(flags, `coalesce(`+resetFlowMark(s, i)+`, "-")`)
			alts = append(alts, regexLiteral(e.Method)+" "+strings.Repeat(".", i)+`\/`+strings.Repeat(".", len(eps)-1-i))
		}
		flag := flags[0]
		if len(flags) > 1 {
			flag = "concat(" + strings.Join(flags, ", ") + ")"
		}
		name, capture := config.FlowSteps[s], "rf_"+config.FlowSteps[s]
		b.WriteString("\n| fields concat(coalesce(method, \"\"), \" \", " + flag + ") as rf_s" + strconv.Itoa(s))
		b.WriteString("\n| parse rf_s" + strconv.Itoa(s) + " /^(?<" + capture + ">(?:" + strings.Join(alts, "|") + "))$/")
		caps = append(caps, capture)
		aggs = append(aggs, "count("+capture+") as "+resetFlowCol(name))
	}
	if len(caps) == 0 {
		return MergedQuery{}, errors.New("reset_flow: no steps")
	}
	if len(caps) > 1 {
		b.WriteString("\n| fields coalesce(" + strings.Join(caps, ", ") + ") as rf_any\n| filter ispresent(rf_any)")
	} else {
		b.WriteString("\n| filter ispresent(" + caps[0] + ")")
	}
	b.WriteString("\n| stats " + strings.Join(aggs, ", ") + " by " + p.binBy("1m", "t") + ", ip")
	b.WriteString("\n| limit " + fmt.Sprint(MaxRows))
	return MergedQuery{Name: ResetFlowPartsQuery, Query: b.String(), Metrics: []string{MetricResetFlowSteps}, Bin: p.binName("t")}, nil
}

// resetFlowCovered はこのソースで、再設定の流れの段を数える設定か。
// 決定 (ADR 0107 の追記): アプリの監査の行 (request_lines の request の行。yields: http_user) も数える。フォームの _method=put で送る更新は、
// 入口の nginx の行では POST に見えて同じパスの申し込みと見分けられないが、アプリの request の行には PUT と出る。数え方は同じ (1 段目で request_id ごとにまとめる)
func (c *Collector) resetFlowCovered() bool {
	ok := c.prof.Yields == record.KindHTTPAccess || c.prof.Yields == record.KindHTTPUser && c.prof.RequestLines()
	return ok && c.checks.UserInactiveAccess.Flow.Covers(c.src.ID)
}

// resetFlowSelected は C を流すか (プロファイルが http_user_activity を求めたときだけ。collect・init は流さない)。
func (c *Collector) resetFlowSelected() bool {
	return c.selected[record.KindHTTPUserActivity] && c.resetFlowCovered()
}

// ResetFlowTruncated は直近の Collect で、C が行数の上限に当たった時があったか。
func (c *Collector) ResetFlowTruncated() bool { return c.resetFlowTruncated }

// collectResetFlow は C の読んでいない時を 1 時間ずつ読んで部分の行に残し、読んだ日 (とその前の日) の日の値を作り直す。
func (c *Collector) collectResetFlow(ctx context.Context, w collect.Window, sink collect.RecordSink) error {
	c.resetFlowTruncated = false
	if c.Parts == nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: errors.New("reset_flow: no store for the hourly parts")}
	}
	q, err := ResetFlowQuery(c.prof, c.checks.UserInactiveAccess.Flow)
	if err != nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: err}
	}
	first, to, err := c.readPartHours(ctx, w, q, &c.resetFlowTruncated, nil)
	if err != nil || first.IsZero() {
		return err
	}
	from := DayStart(first).AddDate(0, 0, -1)
	rows, _, err := c.Parts.Parts(ctx, c.src.ID, ResetFlowPartsQuery, from, to)
	if err != nil {
		return err
	}
	byDay := resetFlowDays(rows)
	emit := func(day, name, key string, v float64) error {
		return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v})
	}
	st := &collect.ResetFlowStats{Steps: map[string]int64{}}
	for _, s := range config.FlowSteps {
		st.Steps[s] = 0
	}
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		_, hours, err := c.Parts.Parts(ctx, c.src.ID, ResetFlowPartsQuery, d, d.AddDate(0, 0, 1))
		if err != nil {
			return err
		}
		if hours == 0 {
			continue // 読んでいない日は値を出さない (0 と取り違えない)
		}
		day := d.Format(record.DateLayout)
		if err := emit(day, MetricResetFlowHours, "", float64(hours)); err != nil {
			return err
		}
		hits := byDay[day]
		st.Days, st.Hours = st.Days+1, st.Hours+hours
		for _, h := range hits {
			st.Steps[h.step] += int64(h.n)
		}
		if len(hits) > resetFlowStoreTop {
			st.Dropped += int64(len(hits) - resetFlowStoreTop)
			if err := emit(day, MetricResetFlowDropped, "", float64(len(hits)-resetFlowStoreTop)); err != nil {
				return err
			}
			hits = hits[:resetFlowStoreTop]
		}
		for _, h := range hits {
			if err := emit(day, MetricResetFlowSteps, h.step+"|"+ipString(h.ip)+"|"+strconv.FormatInt(h.t.Unix(), 10), h.n); err != nil {
				return err
			}
		}
	}
	// coverage (数だけ。解釈率を測ったソースだけ。測っていない run では coverage の行そのものが無い)
	if c.stats != nil && st.Days > 0 {
		c.stats.ResetFlow = st
	}
	return nil
}

// ResetFlowHit は C の 1 行の、段 1 つの数 (分, 送り元, 段, 数)。
type ResetFlowHit struct {
	t    time.Time
	ip   netip.Addr
	step string
	n    float64
}

// readResetFlowRow は C の結果の 1 行を、段ごとの数に読む。時刻と送り元の読めない行、数が 1 未満の段は出さない。
// 数は上限で丸める。IPv4 に写した IPv6 は IPv4 にする。ゾーン付きの送り元は読まない。
func readResetFlowRow(r map[string]string) []ResetFlowHit {
	t, ok := parseTime(r["t"])
	if !ok {
		return nil
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(r["ip"]))
	if err != nil || ip.Zone() != "" {
		return nil
	}
	var out []ResetFlowHit
	for _, s := range config.FlowSteps {
		n := math.Min(math.Floor(num(r[resetFlowCol(s)])), maxRequestCount)
		if n >= 1 {
			out = append(out, ResetFlowHit{t: t.UTC().Truncate(time.Minute), ip: ip.Unmap(), step: s, n: n})
		}
	}
	return out
}

// resetFlowDays は C の行から、日 → (段, 送り元, 分) ごとの数 (分・段・送り元の順) を作る。同じ (段, 送り元, 分) は足す。
func resetFlowDays(rows []map[string]string) map[string][]ResetFlowHit {
	type k struct {
		t    time.Time
		ip   netip.Addr
		step string
	}
	sum := map[k]float64{}
	for _, r := range rows {
		for _, h := range readResetFlowRow(r) {
			key := k{h.t, h.ip, h.step}
			sum[key] = math.Min(sum[key]+h.n, maxRequestCount)
		}
	}
	out := map[string][]ResetFlowHit{}
	for key, n := range sum {
		day := key.t.Format(record.DateLayout)
		out[day] = append(out[day], ResetFlowHit{t: key.t, ip: key.ip, step: key.step, n: n})
	}
	for _, hs := range out {
		sort.Slice(hs, func(i, j int) bool {
			if !hs[i].t.Equal(hs[j].t) {
				return hs[i].t.Before(hs[j].t)
			}
			if hs[i].step != hs[j].step {
				return hs[i].step < hs[j].step
			}
			return hs[i].ip.Less(hs[j].ip)
		})
	}
	return out
}
