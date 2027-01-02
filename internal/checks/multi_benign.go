package checks

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect/cwlogs"
)

// 正規の一括の作業の critical を high に下げる判定 (checks.user_multi_source.benign_writes。ADR 0186)。
//
// 決定 (ADR 0186): 全部に当たる時だけ下げる。1 つでも外れるか、材料が 1 つでも欠けたら critical のまま。
//  1. 印が N だけ (R・D・state・new_id が無い)
//  2. 重なりが会社の数 (orgs) だけで、会社・国・クラウド・Tor・ホスティングの材料がすべての窓でそろっている
//  3. 口を見ずに数えた通った書き込みの合計と、書いた口の合計が同じ
//  4. 届いた 60 分の窓の中に、書いた口への書き込みが 1 件以上 (読むだけの時と見分ける。後から起きる変化を high → critical の向きだけにするため、窓の中だけを見る)
//  5. 読めていない部品も、通ったか分からない書き込みも無い

// 下げなかった訳 (data の benign_writes.kept)。
const (
	benignNoData      = "no_data"
	benignOrigin      = "origin_incomplete"
	benignIncomplete  = "incomplete"
	benignUnknown     = "unknown_status"
	benignOtherWrites = "other_writes"
	benignNoWrite     = "no_write_in_window"
)

// benignVerdict は下げる判定の結果。nil なら判定していない (設定が無いか、印と重なりが当たらない)。
type benignVerdict struct {
	vals map[string]float64
	kept []string // 下げなかった訳 (空なら下げる)
}

func (v *benignVerdict) lowered() bool { return v != nil && len(v.kept) == 0 }

// benign は、critical の利用者 v を high に下げてよいか。m は印から決めたこと。
func (c UserMultiSource) benign(v *multiUser, m multiMark, origin *originVerdict) *benignVerdict {
	if len(c.Config.BenignWrites) == 0 || !slices.Equal(m.signals, []string{"N"}) || !slices.Equal(m.reasons, []string{"takeover_mark"}) || !slices.Equal(m.overlaps, []string{"orgs"}) {
		return nil
	}
	out := &benignVerdict{vals: v.writes}
	keep := func(why string, bad bool) {
		if bad {
			out.kept = append(out.kept, why)
		}
	}
	keep(benignOrigin, origin == nil || !origin.complete || !c.Config.HighHosting)
	for _, k := range []string{cwlogs.MultiWritesTotal, cwlogs.MultiWritesUnknown, cwlogs.MultiWritesIncomplete, cwlogs.MultiWritesWindow,
		cwlogs.MultiWritesFrom, cwlogs.MultiWritesThrough, cwlogs.MultiWritesUntil} {
		if _, ok := v.writes[k]; !ok {
			keep(benignNoData, true)
			return out
		}
	}
	var named float64
	for _, n := range out.endpoints() {
		named += n
	}
	keep(benignIncomplete, v.writes[cwlogs.MultiWritesIncomplete] != 0)
	keep(benignUnknown, v.writes[cwlogs.MultiWritesUnknown] != 0)
	keep(benignOtherWrites, v.writes[cwlogs.MultiWritesTotal] != named)
	keep(benignNoWrite, !(v.writes[cwlogs.MultiWritesWindow] >= 1))
	return out
}

// endpoints は書いた口の名前ごとの通った数。
func (v *benignVerdict) endpoints() map[string]float64 {
	out := map[string]float64{}
	for k, n := range v.vals {
		if name, ok := strings.CutPrefix(k, cwlogs.MultiWritesEndpoint); ok {
			out[name] = n
		}
	}
	return out
}

func (v *benignVerdict) data() map[string]any {
	out := map[string]any{"lowered": v.lowered(), "endpoints": v.endpoints()}
	if len(v.kept) > 0 {
		out["kept"] = v.kept
	}
	if slices.Contains(v.kept, benignNoData) {
		return out
	}
	out["writes"], out["writes_in_window"] = v.vals[cwlogs.MultiWritesTotal], v.vals[cwlogs.MultiWritesWindow]
	for _, k := range []string{cwlogs.MultiWritesFrom, cwlogs.MultiWritesThrough, cwlogs.MultiWritesUntil} {
		out[k] = rfc3339(v.vals[k])
	}
	return out
}

// text は見出しに足す文 (下げた時だけ)。口の名前は設定に書いた物だけ。
func (v *benignVerdict) text() string {
	eps := v.endpoints()
	var list []string
	for _, name := range sortedMapKeys(eps) {
		list = append(list, fmt.Sprintf("%s %.0f 件", name, eps[name]))
	}
	return fmt.Sprintf("。critical から high に下げた: 印は N、重なりは会社の数だけで、通った書き込みは benign_writes の口だけ (%s。%s まで読んだ)",
		strings.Join(list, "・"), time.Unix(int64(v.vals[cwlogs.MultiWritesThrough]), 0).UTC().Format("2006-01-02 15:04Z"))
}
