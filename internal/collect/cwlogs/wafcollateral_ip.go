package cwlogs

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/record"
)

// 止めた送り元にログイン中の人がいたか (waf_collateral の session.signed_in。ADR 0158) の材料。
//
// 決定:
//   - クエリの文も本数も変えない。WAF の側は 2'・3' の部品の行から、アプリの側は A の部品の行から作る
//   - WAF の側は、session の行に数えた送り元だけを、期限のある表 (record.IsUserIPMetric) に残す。利用者の ID とは結ばない。
//     解けなかった送り元は、次の時を読み終えて数が決まった時だけ出す (読み終える前に出すと、後で解いた送り元の値が残る)
//   - 1 日に残すのは stoppedIPsTop 組まで。残さなかった分は、チェックが時の数との差から「分からない」とみなす (数を別に持たない)
//   - アプリの側は、送り元ごとの利用者の数 (ip_user_days) を置き換えた後に、読み終えた時の印だけを出す。1 時間の全部の部品がある時だけ
//   - 突き合わせはチェックの側 (2 つのソースは別々に読み進む)
const (
	// MetricWAFCollateralStoppedIP は key = <行>|<時>|<送り元>。BLOCK で止めた要求の数。
	MetricWAFCollateralStoppedIP = "waf_collateral_session_stopped_ip"
	// MetricWAFCollateralUnsolvedIP は key = <行>|<時>|<送り元>。CAPTCHA・Challenge を解けなかった (action, 終了ルール) の組の数 (時の数の足し方と同じ)。
	MetricWAFCollateralUnsolvedIP = "waf_collateral_session_unsolved_ip"
	// MetricWAFCollateralUsersRead は key = <時 00〜23>。ip_user_days に入れ終えた時の印。値は、A が行の上限で切れた時が 1、ほかは 0。
	MetricWAFCollateralUsersRead = "waf_collateral_users_read"

	stoppedIPsTop = 2000
)

// addStoppedIPs は、session の行に数えた送り元ごとの値を out に足す (signed_in を書いたときだけ)。out には読み終えた時の印が入っていること。
func (c *Collector) addStoppedIPs(a *collAgg, out dayCounts) {
	if !c.checks.WAFCollateral.Session.SignedIn.Enabled() {
		return
	}
	for day, cells := range a.cells {
		vals := map[string]float64{}
		for k, cell := range cells {
			p := strings.Split(k, "|") // <metric>|<行>|<action>|<終了ルール>|<時>
			if len(p) != 5 || p[0] != MetricWAFCollateralSession {
				continue
			}
			add := func(metric, raw string, n float64) {
				if ip, ok := ipUsersKey(raw); ok && n > 0 {
					key := metric + "\x00" + p[1] + "|" + p[4] + "|" + ip
					vals[key] = math.Min(vals[key]+n, maxRequestCount)
				}
			}
			for ip, n := range cell.byIP {
				add(MetricWAFCollateralStoppedIP, ip, n)
			}
			if !challengeSettled(out[day], p[4]) {
				continue
			}
			for ip := range cell.unsolved {
				add(MetricWAFCollateralUnsolvedIP, ip, 1)
			}
		}
		keys := sortedFloatKeys(vals)
		sort.SliceStable(keys, func(i, j int) bool { return vals[keys[i]] > vals[keys[j]] })
		for _, k := range keys[:min(len(keys), stoppedIPsTop)] {
			out.add(day, k, vals[k])
		}
	}
}

// challengeSettled は、時 hour の CAPTCHA・Challenge の数が決まったか (次の時を読み終えた。23 時は、その時を読み終えた。チェックの ready と同じ)。
func challengeSettled(day map[string]float64, hour string) bool {
	var h int
	if _, err := fmt.Sscanf(hour, "%02d", &h); err != nil {
		return false
	}
	_, ok := day[MetricWAFCollateralHoursRead+"\x00"+fmt.Sprintf("%02d", min(h+1, 23))]
	return ok
}

// emitCollateralUsersRead は日 d の、ip_user_days に入れ終えた時の印を出す (putIPUsers の後に呼ぶ)。
func (c *Collector) emitCollateralUsersRead(ctx context.Context, d time.Time, emit func(day, name, key string, v float64) error) error {
	if c.IPUsers == nil || !c.checks.WAFCollateral.Session.SignedIn.Covers(c.src.ID) {
		return nil
	}
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, ActivityPartsQuery, d, d.AddDate(0, 0, 1))
	if err != nil {
		return err
	}
	read, cut := map[int]time.Duration{}, map[int]bool{}
	for _, p := range spans {
		h := p.Start.UTC().Hour()
		read[h] += p.Length
		for _, r := range p.Rows {
			cut[h] = cut[h] || r[activityTrunc] == "1"
		}
	}
	for h := 0; h < 24; h++ {
		if read[h] < time.Hour {
			continue
		}
		v := 0.0
		if cut[h] {
			v = 1
		}
		if err := emit(d.Format(record.DateLayout), MetricWAFCollateralUsersRead, fmt.Sprintf("%02d", h), v); err != nil {
			return err
		}
	}
	return nil
}
