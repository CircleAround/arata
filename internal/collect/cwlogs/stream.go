package cwlogs

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/codes"
)

// stream_prefix の外のストリームに出た、形式に合う行を数える (ADR 0097)。
//
// 決定:
//   - Logs Insights の課金は読んだ量で、`filter @logStream like` は読む量を減らさない (索引を使うのは `=` と `IN` だけ)。
//     そこで stream_prefix のあるソースは、解釈率のクエリ (queries の先頭) だけ filter をやめ、接頭辞に当たる行に印 (StreamField。
//     parse の名前付き捕獲) を付けて集計の軸に足す。クエリの本数も読む量も変えない。ほかのクエリと doctor のクエリは filter のまま
//   - 結果の行は Go で「中」(印が接頭辞) と「外」(印が無い) に分け、今までの処理には中の行だけを、印の列を除いて渡す
//     (中の行は filter で絞った今のクエリの結果と同じ。シミュレーターの等価テストで固定)。外の行は、形式に合った行の数を日ごとに数えるだけに使う
//   - 同じロググループのほかのソースの stream_prefix に当たるストリームは外に数えない (`filter ispresent(印) or @logStream not like`)。
//     接頭辞の無いソースが同じロググループにあれば (全部を読む)、印を付けない
//   - 日ごとに、外で形式に合った行が OutsideMinLines 行以上で、中で形式に合った行の OutsideMinRate 以上なら、WARN (STREAM_PREFIX_OUTSIDE) を出す
//   - stream_prefix の無いソースのクエリは 1 バイトも変えない (ゴールデンで固定)

// StreamField は解釈率のクエリで、stream_prefix に当たるストリームの行に付ける印の列。
const StreamField = "arata_stream"

// streamPartSuffix は印を付けた解釈率のクエリの名前 (部分の行の名前) に付ける接尾辞。
// 決定: 時の単位で読むソースで、前の版が残した部分の行 (印が無い) を外の行と取り違えないよう、名前を分ける。
// その日の部分の行が無くなるので、版を上げた日に 1 度だけ、日の頭から読み直す (ADR 0065 の決まり)。
const streamPartSuffix = "_stream"

// 外の行を知らせる下限 (日ごと)。
const (
	OutsideMinLines = 10
	OutsideMinRate  = 0.01
)

// SetStreamSiblings は同じロググループを読むほかのソースの stream_prefix を渡す (空の文字列は「接頭辞なし = 全部を読む」)。
// engine が config から渡す。queries より前に呼ぶ。
func (c *Collector) SetStreamSiblings(prefixes []string) {
	c.prof.siblings = append([]string(nil), prefixes...)
}

// coveredAll は、接頭辞の無いソースが同じロググループを読んでいるか (外は無い)。
func (p Profile) coveredAll() bool {
	for _, s := range p.siblings {
		if s == "" {
			return true
		}
	}
	return false
}

// marked は解釈率のクエリのためのプロファイル。stream_prefix が無い (または外が無い) なら p のまま。
func (p Profile) marked() Profile {
	if p.streamPrefix == "" || p.coveredAll() {
		return p
	}
	q := p
	q.Prelude = p.unfiltered + "\n| parse @logStream /^(?<" + StreamField + ">" + regexLiteral(p.streamPrefix) + ")/"
	var others []string
	seen := map[string]bool{p.streamPrefix: true}
	for _, s := range p.siblings {
		if !seen[s] {
			seen[s] = true
			others = append(others, regexLiteral(s))
		}
	}
	if len(others) > 0 {
		q.Prelude += "\n| filter ispresent(" + StreamField + ") or @logStream not like /^(" + strings.Join(others, "|") + ")/"
	}
	q.streamAxis = true
	return q
}

// streamGroup は集計の軸に足す印の列 (marked のプロファイルだけ)。
func (p Profile) streamGroup() string {
	if p.streamAxis {
		return ", " + StreamField
	}
	return ""
}

// splitStream は解釈率のクエリの結果の行を、中 (印が prefix。印の列を除いた写し) と外 (印が無い) に分ける。
// 印が prefix と違う行 (起きないはず) はどちらにも入れない。rows は書き換えない。
func splitStream(rows []map[string]string, prefix string) (in, out []map[string]string) {
	for _, r := range rows {
		v, ok := r[StreamField]
		switch {
		case !ok || v == "":
			out = append(out, r)
		case v == prefix && prefix != "":
			cp := make(map[string]string, len(r)-1)
			for k, x := range r {
				if k != StreamField {
					cp[k] = x
				}
			}
			in = append(in, cp)
		}
	}
	return in, out
}

// outsideDays は、外で形式に合った行が下限を超えた日 (昇順)。
func outsideDays(in, out dayCounts) []string {
	var days []string
	for day, m := range out {
		n := m[MetricLinesMatched]
		if n >= OutsideMinLines && n >= OutsideMinRate*in[day][MetricLinesMatched] {
			days = append(days, day)
		}
	}
	sort.Strings(days)
	return days
}

// separateOutside は、印を付けたクエリの結果なら中の行だけを返し、外の数を stats に書いて、下限を超えた日を WARN にする。
// 印を付けていないクエリ (stream_prefix なし) なら rows のまま。
func (c *Collector) separateOutside(rows []map[string]string) []map[string]string {
	if !c.prof.marked().streamAxis {
		return rows
	}
	in, out := splitStream(rows, c.prof.streamPrefix)
	inDays, outDays := linesByDay(in), linesByDay(out)
	c.stats.OutsideMatched = 0
	for _, m := range outDays {
		c.stats.OutsideMatched += int64(m[MetricLinesMatched])
	}
	c.stats.OutsideDays = outsideDays(inDays, outDays)
	for _, day := range c.stats.OutsideDays {
		c.Logger.Warn("log lines matching the format are in streams outside stream_prefix; they are not collected", "code", codes.StreamPrefixOutside,
			"source", c.src.ID, "log_group", c.src.LogGroup, "stream_prefix", c.prof.streamPrefix, "day", day,
			"outside_matched", int64(outDays[day][MetricLinesMatched]), "inside_matched", int64(inDays[day][MetricLinesMatched]))
	}
	return in
}

// countHeldOutside は、崩れが続く間に新しい時だけを読んだ回 (probeHeld) の外の数を、その日の頭からの部分の行で数える (Insights は読まない)。
func (c *Collector) countHeldOutside(ctx context.Context, name string, from, to time.Time) error {
	if !c.prof.marked().streamAxis {
		return nil
	}
	rows, _, err := c.Parts.Parts(ctx, c.src.ID, name, DayStart(from), to)
	if err != nil {
		return err
	}
	c.separateOutside(rows)
	return nil
}

// streamHead は doctor のクエリで、ストリームの名前の接頭辞 (streamDepth 段目の `/` まで。1 段は最大 128 文字) を入れる列。
const streamHead = "arata_stream_head"

// streamDepth は doctor が接頭辞を取る段の数: 自分とほかのソースの stream_prefix の `/` の数 (末尾の `/` を除く) + 1 の最大。
// 決定: 段が浅いと、`app/web/` を読むソースで `app/web-x/…` も `app/api/…` も `app/` になり、stream_prefix の一部として外を見落とす
// (実データの doctor で起きた)。この深さなら、stream_prefix に当たる名前の接頭辞は必ず stream_prefix で始まる
// (名前が途中で終わる・1 段が 128 文字を超えるときだけ判別できない)。
func (p Profile) streamDepth() int {
	d := 1
	for _, c := range append([]string{p.streamPrefix}, p.siblings...) {
		if n := strings.Count(strings.TrimSuffix(c, "/"), "/") + 1; n > d {
			d = n
		}
	}
	return d
}

// StreamsQuery は doctor が流す、ストリームの接頭辞 (streamDepth 段) ごとの行数と形式に合う行数のクエリ (ADR 0097)。
// stream_prefix の無いソースと、行を解釈しない形式 (text) では作らない。filter を付けないので、ロググループ全体の行を数える。
func StreamsQuery(p Profile) (string, bool) {
	if p.streamPrefix == "" || p.MatchField == "" {
		return "", false
	}
	seg := `[^\/]{0,128}`
	if d := p.streamDepth(); d > 1 {
		seg += `(?:\/[^\/]{0,128}){0,` + strconv.Itoa(d-1) + `}`
	}
	return p.unfiltered + "\n| parse @logStream /^(?<" + streamHead + ">" + seg + `\/?)/` +
		"\n| stats count(*) as " + MetricLinesTotal + ", count(" + p.MatchField + ") as " + MetricLinesMatched + " by " + streamHead +
		"\n| sort " + MetricLinesMatched + " desc\n| limit 100", true
}

// StreamHead は doctor が知らせる、接頭辞の外のストリームの接頭辞 1 つと、そこで形式に合った行の数。
type StreamHead struct {
	Head    string
	Matched int64
}

// noHead は名前の取れなかった行の組の表示。
const noHead = "(名前なし)"

// OutsideStreams は StreamsQuery の結果から、形式に合う行のある接頭辞を、行の多い順に 2 つに分けて返す。
// out は自分とほかのソースの stream_prefix のどれにも当たらず、どれの一部でもないもの (外)。
// unknown は、どれにも当たらないが、どれかの stream_prefix の一部 (`app` と `app/web/`) のもの (名前が途中で終わる・1 段が長すぎる。判別できない)。
// 名前はログを送る側が決める値なので、制御文字を書き換え (strconv.Quote の形)、140 文字で切る。
func OutsideStreams(p Profile, rows []map[string]string) (out, unknown []StreamHead) {
	if p.streamPrefix == "" || p.coveredAll() {
		return nil, nil
	}
	covers := append([]string{p.streamPrefix}, p.siblings...)
	for _, r := range rows {
		n := int64(num(r[MetricLinesMatched]))
		if n <= 0 {
			continue
		}
		head := r[streamHead]
		covered, partial := false, false
		for _, c := range covers {
			if head != "" && strings.HasPrefix(head, c) {
				covered = true
			}
			if head != "" && strings.HasPrefix(c, head) {
				partial = true
			}
		}
		if covered {
			continue
		}
		s := StreamHead{Head: displayHead(head), Matched: n}
		if partial {
			unknown = append(unknown, s)
		} else {
			out = append(out, s)
		}
	}
	return sortHeads(out), sortHeads(unknown)
}

// displayHead は接頭辞の表示 (制御文字を書き換え、140 文字で切る。名前が無ければ noHead)。
func displayHead(head string) string {
	if head == "" {
		return noHead
	}
	name := strconv.Quote(head)
	name = name[1 : len(name)-1]
	if rs := []rune(name); len(rs) > 140 {
		name = string(rs[:140])
	}
	return name
}

func sortHeads(l []StreamHead) []StreamHead {
	sort.SliceStable(l, func(i, j int) bool {
		if l[i].Matched != l[j].Matched {
			return l[i].Matched > l[j].Matched
		}
		return l[i].Head < l[j].Head
	})
	return l
}
