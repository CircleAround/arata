package checks

import (
	"context"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// UserIPNeed は、チェックが読む利用者の ID と IP の組 (ADR 0131) の範囲。
type UserIPNeed struct {
	// From は組を出した記録の種類 (記録の印は種類ごとに付く)。
	From record.Kind
	// Read は、その日に組の元の行があった (読んだ) ことを示す、組でない日の値。この値があるのに印の無い日を「組が無い」とみなす。
	Read string
	// Covers は見るソース (nil なら全部)。
	Covers func(source string) bool
	// First と Last は日の範囲 (YYYY-MM-DD。両端を含む)。
	First, Last string
	// Effect は、組が無いときの判定への影響 (coverage.notes に書く文)。
	Effect string
}

// UserIPReader は組を読むチェックが満たす。
//
// 決定 (ADR 0131): 組は期限で消えるので、無い日を「0 件」と取り違えない。engine が無い日を coverage.notes と WARN (USER_IP_UNAVAILABLE) に出す。
type UserIPReader interface {
	UserIPNeeds(w collect.Window) []UserIPNeed
}

// MissingUserIPs は、組の無い日のあった need と、ソースごとの日 (日の順) を返す。
type MissingUserIPs struct {
	Need UserIPNeed
	Days map[string][]string
}

// FindMissingUserIPs は c の読む組のうち、記録の無いものを返す (組を読まないチェックなら空)。
func FindMissingUserIPs(ctx context.Context, q store.Query, c Check, w collect.Window) ([]MissingUserIPs, error) {
	r, ok := c.(UserIPReader)
	if !ok {
		return nil, nil
	}
	var out []MissingUserIPs
	for _, n := range r.UserIPNeeds(w) {
		days, err := missingUserIPs(ctx, q, n)
		if err != nil {
			return nil, err
		}
		if len(days) > 0 {
			out = append(out, MissingUserIPs{Need: n, Days: days})
		}
	}
	return out, nil
}

// missingUserIPs は、読んだ (n.Read がある) のに組の記録の印が無い日を、ソースごとに返す。
func missingUserIPs(ctx context.Context, q store.Query, n UserIPNeed) (map[string][]string, error) {
	marks, err := q.Metrics(ctx, store.MetricFilter{Metric: record.MetricUserIPRecorded, From: n.First, To: n.Last})
	if err != nil {
		return nil, err
	}
	recorded := map[string]bool{}
	for _, m := range marks {
		if m.From == n.From {
			recorded[m.Date+"|"+m.Source] = true
		}
	}
	read, err := q.Metrics(ctx, store.MetricFilter{Metric: n.Read, From: n.First, To: n.Last}) // 日の順
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, m := range read {
		k := m.Date + "|" + m.Source
		if recorded[k] || n.Covers != nil && !n.Covers(m.Source) {
			continue
		}
		recorded[k] = true // 同じ日は 1 度だけ
		out[m.Source] = append(out[m.Source], m.Date)
	}
	return out, nil
}

func windowNeed(w collect.Window, from record.Kind, read string, covers func(string) bool, effect string) []UserIPNeed {
	dates := windowDates(w)
	if len(dates) == 0 {
		return nil
	}
	return []UserIPNeed{{From: from, Read: read, Covers: covers, First: dates[0], Last: dates[len(dates)-1], Effect: effect}}
}

// UserIPNeeds は読む組 (再設定と利用の送り元・変更のまとまり・最初の送り元と、signup_burst の作った ID)。
func (c UserInactiveAccess) UserIPNeeds(w collect.Window) []UserIPNeed {
	return append(windowNeed(w, record.KindHTTPUserActivity, cwlogs.MetricActivityHours, c.Config.Covers,
		"X (怪しい送り元) が分からず、重い指摘が軽くなる・出ないことがある"),
		windowNeed(w, record.KindHTTPSignup, cwlogs.MetricSignupHours, c.Signup.CountsLines,
			"連続した登録で作られた利用者の X が分からず、重い指摘が軽くなる・出ないことがある")...)
}

// UserIPNeeds は読む組 (窓の送り元)。
func (c UserMultiSource) UserIPNeeds(w collect.Window) []UserIPNeed {
	return windowNeed(w, record.KindHTTPUserActivity, cwlogs.MetricMultiWide, c.Config.Covers,
		"送り元の一覧 (sources) と止める案が空になる (広い送り元の数は残るので、high は軽くならない。印が N だけの利用者は、国外・クラウドなどの重なりが分からず high に留まることがある)")
}

// UserIPNeeds は読む組 (止める案の related)。
func (c ClientMismatch) UserIPNeeds(w collect.Window) []UserIPNeed {
	return windowNeed(w, record.KindHTTPUserActivity, cwlogs.MetricMultiWide, nil,
		"user_multi_source との関連 (related) が分からない (重大度は変わらない)")
}

// UserIPNeeds は読む組 (作った ID と最初の利用)。
func (c SignupBurst) UserIPNeeds(w collect.Window) []UserIPNeed {
	effect := "作った ID (created_ids) と最初の利用・関連する利用者が空になる (重大度は変わらない)"
	if c.Config.TotalSurge != nil && len(c.Config.TotalSurge.Countries) > 0 {
		effect += "。登録の全体の急な増えの、国外の割合も分からない"
	}
	return windowNeed(w, record.KindHTTPSignup, cwlogs.MetricSignupHours, c.Config.CountsLines, effect)
}

// UserIPNeeds は読む組 (罠に当たった利用者)。
func (c TrapHit) UserIPNeeds(w collect.Window) []UserIPNeed {
	return windowNeed(w, record.KindHTTPUserActivity, cwlogs.MetricTrapIPHours, c.Config.Covers,
		"当たった利用者の ID (ids) が空になる (重大度は変わらない)")
}
