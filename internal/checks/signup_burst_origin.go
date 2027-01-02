package checks

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 登録の全体の急な増えに添える、国外からの登録の数 (signup_burst.total_surge.countries。ADR 0179)。
// 材料は、ほかのチェックのために残してある signup_ids (作った ID・送り元・時刻) と、組織と国の表 (ip_orgs)。
//
// 決定:
//   - 判定には使わない (線・Key・重大度・証拠は同じ)。データに残すのは数だけで、IP も国の名前も出さない
//   - 国を引けない登録と、記録の無い登録 (窓の数との差) は `unknown`。割合は、国の分かった登録の中だけで出す
//   - signup_ids を残していないソース・上限で切れた日・記録の無い窓・表が無い時は、数を出さずに理由を出す

// 国外の数が分からない理由。
const (
	originNoIDs     = "no_signup_ids" // このソースは作った ID と送り元を残していない
	originCutDay    = "day_truncated" // 1 日の上限で切れた日にかかる
	originNoRecords = "no_records"    // この窓の記録が無い (残し始める前・期限を過ぎた)
	originNoTable   = "no_ip_orgs"    // 表が読めない
	originNoCountry = "no_country"    // 国の分かった登録が 1 つも無い
)

var originReasons = map[string]string{
	originNoIDs:     "このソースは作った ID と送り元を残していない",
	originCutDay:    "1 日に残す数の上限で切れた日にかかる",
	originNoRecords: "この時間の登録の送り元の記録が無い",
	originNoTable:   "組織と国の表 (ip_orgs) が読めない",
	originNoCountry: "どの送り元も国を引けない",
}

// totalOrigin は 1 つの窓の登録の、国外・国内・分からない数。
type totalOrigin struct {
	Foreign  float64 `json:"foreign"`
	Domestic float64 `json:"domestic"`
	Unknown  float64 `json:"unknown"`
	// Share は、国の分かった登録のうち国外の割合 (0〜1)。
	Share float64 `json:"foreign_share"`
}

// signupOrigins は 1 つのソースの、国を引いた登録の時刻。
type signupOrigins struct {
	reason string // 空でなければ、どの窓も分からない
	at     map[string][]signupCountry
	cut    map[string]bool
}

type signupCountry struct {
	at      time.Time
	country string
}

// loadOrigins は、ソースごとの登録の送り元の国 (日 [from, to])。countries を書いていなければ nil。
func (c SignupBurst) loadOrigins(ctx context.Context, q store.Query, from, to string) (map[string]*signupOrigins, error) {
	if len(c.Config.TotalSurge.Countries) == 0 {
		return nil, nil
	}
	out := map[string]*signupOrigins{}
	for _, src := range c.Config.TotalSources {
		o := &signupOrigins{at: map[string][]signupCountry{}, cut: map[string]bool{}}
		switch {
		case !slices.Contains(c.Config.TotalOriginSources, src):
			o.reason = originNoIDs
		case c.Orgs == nil:
			o.reason = originNoTable
		}
		out[src] = o
	}
	dropped, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricSignupIDsDropped, From: from, To: to})
	if err != nil {
		return nil, err
	}
	for _, m := range dropped {
		if o := out[m.Source]; o != nil {
			o.cut[m.Date] = true
		}
	}
	ms, err := q.Metrics(ctx, store.MetricFilter{Metric: cwlogs.MetricSignupIDs, From: from, To: to})
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		o := out[m.Source]
		if o == nil || o.reason != "" {
			continue
		}
		s, ok := parseSignupID(m)
		if !ok {
			continue
		}
		ip, err := netip.ParseAddr(s.ip)
		if err != nil {
			continue
		}
		_, country := c.Orgs.Lookup(ip)
		o.at[s.date] = append(o.at[s.date], signupCountry{s.at, country})
	}
	return out, nil
}

// window は、窓 [at, at+w) の count 件の内訳。分からなければ理由。
func (o *signupOrigins) window(at time.Time, w time.Duration, count float64, home []string) (*totalOrigin, string) {
	if o.reason != "" {
		return nil, o.reason
	}
	end, found, out := at.Add(w), 0, totalOrigin{}
	for d := dayOf(at); d.Before(end); d = d.AddDate(0, 0, 1) {
		day := d.Format(record.DateLayout)
		if o.cut[day] {
			return nil, originCutDay
		}
		for _, s := range o.at[day] {
			if s.at.Before(at) || !s.at.Before(end) {
				continue
			}
			found++
			switch {
			case s.country == "":
			case slices.Contains(home, s.country):
				out.Domestic++
			default:
				out.Foreign++
			}
		}
	}
	known := out.Foreign + out.Domestic
	switch {
	case found == 0:
		return nil, originNoRecords
	case known == 0:
		return nil, originNoCountry
	}
	out.Unknown = math.Max(count, float64(found)) - known
	out.Share = math.Round(out.Foreign/known*1000) / 1000
	return &out, ""
}

// originText は要約に足す文 (countries を書いていなければ空)。
func originText(h totalHour) string {
	switch {
	case h.Origin != nil:
		s := fmt.Sprintf("。国外からの登録は %.0f 件 (国の分かった %.0f 件の %.0f%%)", h.Origin.Foreign, h.Origin.Foreign+h.Origin.Domestic, h.Origin.Share*100)
		if h.Origin.Unknown > 0 {
			s += fmt.Sprintf("、分からない %.0f 件", h.Origin.Unknown)
		}
		return s
	case h.OriginUnknown != "":
		return "。国外の割合は分からない (" + originReasons[h.OriginUnknown] + ")"
	}
	return ""
}

// originNotes は、指摘の有無に関わらず、国外の割合を出せない事と、表の古さの注記。
func (c SignupBurst) originNotes(w collect.Window) []string {
	if c.Config.TotalSurge == nil || len(c.Config.TotalSurge.Countries) == 0 {
		return nil
	}
	var out []string
	note := func(f string, a ...any) { out = append(out, signupBurstName+": "+fmt.Sprintf(f, a...)) }
	for _, src := range c.Config.TotalSources {
		if !slices.Contains(c.Config.TotalOriginSources, src) {
			note("%s: 登録の全体の急な増えの、国外の割合は分からない (作った ID と送り元を残していない。signup の行で数え、signup_waf_risk.labels か user_id_enumeration.hourly.new_user_min_distinct を書いたソースだけで出す)", src)
		}
	}
	if c.Orgs == nil {
		note("%sので、登録の全体の急な増えの、国外の割合は分からない (arata help ai ip_orgs)", originReasons[originNoTable])
	} else if age := OriginAgeDays(c.Orgs.Month(), w.To); age > OriginWarnDays {
		note("組織と国の表 (ip_orgs) は %s の版で %d 日たっている。登録の国外の割合を誤りうるので、新しい版を取り込む (arata help ai ip_orgs)", c.Orgs.Month().Format("2006-01"), age)
	}
	return out
}
