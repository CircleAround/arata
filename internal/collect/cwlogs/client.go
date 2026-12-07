package cwlogs

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/record"
)

// client_mix (TLS の指紋 (JA4) と User-Agent の名乗りの組ごとの数。ADR 0100 の 1 節)。wafv2 のソースの 5 本目のクエリ。
//
//	<wafHead> | filter action = "ALLOW" and ispresent(ja4Fingerprint) [and <trusted_cidrs の外>]
//	| parse @message /"name":"User-Agent","value":"(?<ua>…)/        (名前の大文字・小文字は問わない。512 文字まで)
//	| parse ua /^(?<cm_<系統>>(?:<claim>))/ | parse ua /^(?<sm_<系統>>(?:<shape>))$/    (系統ごと。shape は kind: app だけ)
//	[| parse @message /"labels":\[[^\]]*"name":"(?<x_waf_label>(?:<ラベル>|…))"/]          (exclude_waf_labels があるときだけ)
//	[| parse @message /"terminatingRuleId":"(?<x_waf_rule>(?:<規則>|…))"/]                      (exclude_waf_rules があるときだけ)
//	| fields ispresent(ua) as has_ua, ispresent(cm_<系統>) as c_<系統>, ispresent(sm_<系統>) as s_<系統>, … [, ispresent(x_waf_label) as x_label, ispresent(x_waf_rule) as x_rule]
//	| stats count(*) as n, count_distinct(ip) as ips by bin(1h) as t, ja4Fingerprint as ja4, has_ua, c_<系統>, s_<系統>, … [, x_label, x_rule]
//
// 決定 (ADR 0100 の 1 節の実装):
//   - UA の原文は Insights の外に出さない (stats の by に ua を置かない)。waf.go の「User-Agent は引かない」は、このクエリについて
//     「UA の原文を結果に出さない」と読む
//   - 系統の列の名前は系統の名前から作る (位置ではなく)。系統を並べ替えても、部分の行の列を別の系統と取り違えない
//   - 系統の正規表現は (?:…) で包み、`/` を `\/` に直して入れる。config が `"`・`\/`・`\Q`・名前付きの捕捉を拒み、包んだ形で RE2 に読めることを確かめる
//     (クエリの /.../ から抜け出せない。FuzzClientRegexLiteral)
//   - 時の単位で、クエリごとに続きから読む (ADR 0098 の 5 節の readPartHours)。行の上限に当たった時は少なめに数え、日の値 client_mix_truncated に残す
//     (ADR の「時を半分ずつ 15 分まで分けて引き直す」は、実データで上限に当たるかを見てから足す)
//   - allowlist の source_ips はクエリの中で外さない (収集は allowlist を知らない。allowlist の変更で日の値の形が変わらないように)。
//     ADR の 4 節の「数えない」は判定の側で守れないので、追記に書く。trusted_cidrs (集計条件) は外す (今の wafv2 の集計と同じ)
//   - JA4 は形 (ja4.Valid) を確かめてから key に置く。合わない値は client_mix_invalid に数えるだけ (ADR 0037)
//
// 決定 (WAF が検証済みのボットとして通した要求を B から外す。ADR 0100 の追記):
//   - exclude_waf_labels (ラベルの完全な名前) と exclude_waf_rules (terminatingRuleId) に当たる要求に印 (x_label・x_rule) を付け、stats の軸にする。
//     外すのは B の候補 (kind: browser の名乗りで ALPN が 00・h1) だけ。外した要求は client_mix・client_mix_hour に入れず、client_mix_excluded に数える。
//     A (アプリの名乗り) と、B の候補でない要求は印を見ない (今までどおり数える)
//   - ラベルは Insights の平坦化 (labels.0.name、labels.1.name、…) では位置が決まらないので、@message の labels の配列を正規表現で見る。
//     ラベルの名前は ] を含まない (Label.Name は英数字・_・-・:) ので、[^\]]* は配列の外に出ない。要求の側 (ヘッダー・URI) の値は JSON の文字列で、
//     " が \" になるので、"labels": や "terminatingRuleId": に当たらない (偽りの UA で外させない。TestClientExcludeParseOnLogs)
//   - 名前の後ろの " まで当てる (完全一致。bot:verified で bot:verified_x を外さない)
//   - WAF のログは空白の無い JSON として読む (User-Agent の parse と同じ前提)
//   - 外す物が無ければクエリは今までの形のまま (ADR 0014)
const (
	ClientPartsQuery = "client_mix"

	MetricClientMix          = "client_mix"           // key = <系統>|<JA4>|<形 (ok・ng・-)>。その日の件数
	MetricClientMixIPs       = "client_mix_ips"       // key は同じ。その日の時の異なり IP の最大 (概数)
	MetricClientMixHour      = "client_mix_hour"      // key = <系統>|<JA4>|<形>|<時 (00〜23)>。印の候補 (ADR 0100 の 3 節の A・B) の組の時ごとの件数
	MetricClientMixUnclaimed = "client_mix_unclaimed" // key = <JA4>。どの系統も名乗らない要求の数 (上位 200)
	MetricClientMixNoUA      = "client_mix_no_ua"     // key なし。UA の無い要求の数
	MetricClientMixInvalid   = "client_mix_invalid"   // key なし。JA4 の形でない値の要求の数
	MetricClientMixHours     = "client_mix_hours"     // key なし。その日のうち、部品を読んだ時の数 (0〜24。15 分の部品が 1 つでもあれば 1)
	MetricClientMixTruncated = "client_mix_truncated" // key なし。行の上限に当たった時の数
	MetricClientMixExcluded  = "client_mix_excluded"  // key = <系統>|<JA4>。exclude_waf_labels・exclude_waf_rules で B の候補から外した要求の数

	clientTrunc        = "c_trunc" // 部分の行の書き添え (その時が行の上限に当たった)
	clientExLabel      = "x_waf_label"
	clientExRule       = "x_waf_rule"
	clientUnclaimedTop = 200
	// clientUAMax は UA の読む長さ。本物のアプリの UA は短い。長い UA は頭の 512 文字で当てる (形は合わない側に倒れる)
	clientUAMax = 512
)

// ClientMixQuery は client_mix。系統が無ければ誤り (流さない)。
func ClientMixQuery(p Profile, c config.Checks) (MergedQuery, error) {
	fams := c.ClientMismatch.Families
	if len(fams) == 0 {
		return MergedQuery{}, errors.New("client_mismatch: families is empty")
	}
	var b strings.Builder
	b.WriteString(wafHead(p))
	b.WriteString("\n| filter action = \"ALLOW\" and ispresent(ja4Fingerprint)")
	if t := trustedFilter(c.WAFReview.TrustedCIDRs); t != "" {
		b.WriteString(" and " + t)
	}
	fmt.Fprintf(&b, "\n| parse @message /\"name\":\"[Uu][Ss][Ee][Rr]-[Aa][Gg][Ee][Nn][Tt]\",\"value\":\"(?<ua>[^\"]{0,%d})/", clientUAMax)
	flags := []string{"ispresent(ua) as has_ua"}
	by := []string{"has_ua"}
	for _, f := range fams {
		b.WriteString("\n" + clientParse("cm_"+f.Name, f.Claim, false))
		flags = append(flags, "ispresent(cm_"+f.Name+") as c_"+f.Name)
		by = append(by, "c_"+f.Name)
		if f.Kind == config.FamilyApp {
			b.WriteString("\n" + clientParse("sm_"+f.Name, f.Shape, true))
			flags = append(flags, "ispresent(sm_"+f.Name+") as s_"+f.Name)
			by = append(by, "s_"+f.Name)
		}
	}
	if c.ClientMismatch.ExcludesWAF() {
		for _, x := range clientExcludeParses(c.ClientMismatch) {
			b.WriteString("\n" + x.parse)
			flags = append(flags, "ispresent("+x.field+") as "+x.flag)
			by = append(by, x.flag)
		}
	}
	b.WriteString("\n| fields " + strings.Join(flags, ", "))
	b.WriteString("\n| stats count(*) as n, count_distinct(ip) as ips by bin(" + p.partAxis() + ") as t, ja4Fingerprint as ja4, " + strings.Join(by, ", "))
	b.WriteString("\n| limit " + fmt.Sprint(MaxRows))
	q := b.String()
	if len(q) > ListedQueryLen {
		return MergedQuery{}, fmt.Errorf("client_mismatch: the query is %d characters (up to %d); shorten families", len(q), ListedQueryLen)
	}
	return MergedQuery{Name: ClientPartsQuery, Query: q, Metrics: []string{MetricClientMix}}, nil
}

// clientExclude は外す印の parse の 1 行と、その項目・印の列の名前。
type clientExclude struct{ parse, field, flag string }

// clientExcludeParses は exclude_waf_labels・exclude_waf_rules の parse の行 (書いた物だけ)。名前は config.ValidateClientExcludes を通ったもの。
func clientExcludeParses(c config.ClientMismatch) []clientExclude {
	alt := func(names []string) string {
		q := make([]string, len(names))
		for i, n := range names {
			q[i] = regexLiteral(n)
		}
		return "(?:" + strings.Join(q, "|") + ")"
	}
	var out []clientExclude
	if len(c.ExcludeWAFLabels) > 0 {
		out = append(out, clientExclude{`| parse @message /"labels":\[[^\]]*"name":"(?<` + clientExLabel + `>` + alt(c.ExcludeWAFLabels) + `)"/`, clientExLabel, "x_label"})
	}
	if len(c.ExcludeWAFRules) > 0 {
		out = append(out, clientExclude{`| parse @message /"terminatingRuleId":"(?<` + clientExRule + `>` + alt(c.ExcludeWAFRules) + `)"/`, clientExRule, "x_rule"})
	}
	return out
}

// ClientShareQuery は、通した要求の数と、そのうち JA4 のある要求の数 (doctor。ADR 0100 の 7 節)。
func ClientShareQuery(p Profile) string {
	return wafHead(p) + "\n| filter action = \"ALLOW\"\n| stats count(*) as total, count(ja4Fingerprint) as with_ja4"
}

// clientParse は UA に系統の正規表現 re (config.ValidateClientRegex を通ったもの) を当てる parse の 1 行。whole なら UA の全体に当てる。
func clientParse(field, re string, whole bool) string {
	end := ""
	if whole {
		end = "$"
	}
	return "| parse ua /^(?<" + field + ">(?:" + strings.ReplaceAll(re, "/", `\/`) + "))" + end + "/"
}

// clientCovered はこのソースで client_mix を流す設定か。
func (c *Collector) clientCovered() bool {
	return c.prof.Yields == record.KindWAFAction && c.checks.ClientMismatch.Covers(c.src.ID) && len(c.checks.ClientMismatch.Families) > 0
}

// ClientCovered はこのソースで client_mix を流す設定か (doctor の費用の見積もり)。
func (c *Collector) ClientCovered() bool { return c.clientCovered() }

// clientSelected は client_mix を流すか (プロファイルが waf_client を求めたときだけ。collect・init は流さない)。
func (c *Collector) clientSelected() bool {
	return c.selected[record.KindWAFClient] && c.clientCovered()
}

// ClientTruncated は直近の Collect で、client_mix が行数の上限に当たった時があったか。
func (c *Collector) ClientTruncated() bool { return c.clientTruncated }

// collectClient は client_mix の読んでいない時を 1 時間ずつ読んで部分の行に残し、読んだ日の日の値を作り直す。
func (c *Collector) collectClient(ctx context.Context, w collect.Window, sink collect.RecordSink) error {
	c.clientTruncated = false
	if c.Parts == nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: errors.New("client_mix: no store for the hourly parts")}
	}
	q, err := ClientMixQuery(c.prof, c.checks)
	if err != nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: err}
	}
	first, to, err := c.readPartHours(ctx, w, q, &c.clientTruncated, annotateClient)
	if err != nil || first.IsZero() {
		return err
	}
	// 止める案の IP (ADR 0100 の 5 節)。読んだ日の、判定に届く組だけを引く
	if err := c.lookupClientIPs(ctx, DayStart(first), to); err != nil {
		return err
	}
	return c.emitClient(ctx, DayStart(first), to, sink)
}

func annotateClient(_ context.Context, _ time.Time, rows []map[string]string, truncated bool) error {
	if truncated {
		for _, r := range rows {
			r[clientTrunc] = "1"
		}
	}
	return nil
}

// clientRow は client_mix の結果の 1 行を読んだもの。
type clientRow struct {
	hour    time.Time
	ja4     string // 形を確かめた JA4 (invalid なら空)
	invalid bool   // JA4 の形でない
	hasUA   bool
	family  string // 名乗った系統 (先に書いた系統。無ければ空)
	shape   string // ok・ng (kind: app)、- (kind: browser)。系統が無ければ空
	// excluded は kind: browser の名乗りで、exclude_waf_labels か exclude_waf_rules に当たった (B の候補なら外す)。A では立てない
	excluded bool
	n, ips   float64
	trunc    bool
}

// readClientRow は client_mix の結果の 1 行を読む。時刻・件数の読めない行は ok = false。
func readClientRow(r map[string]string, fams []config.ClientFamily) (clientRow, bool) {
	t, ok := parseTime(r["t"])
	n := math.Min(math.Floor(num(r["n"])), maxRequestCount)
	if !ok || !(n >= 1) {
		return clientRow{}, false
	}
	out := clientRow{hour: t.UTC().Truncate(time.Hour), n: n, ips: math.Min(math.Floor(num(r["ips"])), n), trunc: r[clientTrunc] == "1"}
	if !ja4.Valid(r["ja4"]) {
		out.invalid = true
		return out, true
	}
	out.ja4 = r["ja4"]
	out.hasUA = flagOn(r["has_ua"])
	if !out.hasUA {
		return out, true
	}
	for _, f := range fams {
		if !flagOn(r["c_"+f.Name]) {
			continue
		}
		out.family, out.shape = f.Name, "-"
		out.excluded = f.Kind == config.FamilyBrowser && (flagOn(r["x_label"]) || flagOn(r["x_rule"]))
		if f.Kind == config.FamilyApp {
			out.shape = "ng"
			if flagOn(r["s_"+f.Name]) {
				out.shape = "ok"
			}
		}
		break
	}
	return out, true
}

// flagOn は ispresent の値 (1・true) か。
func flagOn(s string) bool { return s == "1" || s == "true" }

// clientMarked は (系統, JA4, 形) の組が印の候補か (ADR 0100 の 3 節。A: 形が合わないか JA4 が一覧に無い、B: ALPN が 00 か h1)。
// allowlist (client_fingerprints) は判定の側で外す。
func clientMarked(f config.ClientFamily, fp, shape string) bool {
	if f.Kind == config.FamilyApp {
		return shape != "ok" || !f.HasJA4(fp)
	}
	p, ok := ja4.Parse(fp)
	return ok && p.ToolALPN()
}

// emitClient は [from, to) の部分の行から、部分の行のある日の値を作る。
func (c *Collector) emitClient(ctx context.Context, from, to time.Time, sink collect.RecordSink) error {
	cm := c.checks.ClientMismatch
	emit := func(day, name, key string, v float64) error {
		return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindWAFClient, Metric: name, Key: key, Value: v})
	}
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		rows, hours, err := c.Parts.Parts(ctx, c.src.ID, ClientPartsQuery, d, d.AddDate(0, 0, 1))
		if err != nil {
			return err
		}
		if hours == 0 {
			continue // 読んでいない日は値を出さない (0 と取り違えない)
		}
		day := d.Format(record.DateLayout)
		mix, ipsMax, hourly, unclaimed, excluded := map[string]float64{}, map[string]float64{}, map[string]float64{}, map[string]float64{}, map[string]float64{}
		var noUA, invalid float64
		truncHours := map[time.Time]bool{}
		for _, raw := range rows {
			r, ok := readClientRow(raw, cm.Families)
			if !ok {
				continue
			}
			if r.trunc {
				truncHours[r.hour] = true
			}
			switch {
			case r.invalid:
				invalid += r.n
			case !r.hasUA:
				noUA += r.n
			case r.family == "":
				unclaimed[r.ja4] += r.n
			default:
				k := r.family + "|" + r.ja4 + "|" + r.shape
				f, _ := cm.Family(r.family)
				marked := clientMarked(f, r.ja4, r.shape)
				if marked && r.excluded {
					excluded[r.family+"|"+r.ja4] += r.n // B から外す (ADR 0100 の追記)
					continue
				}
				mix[k] += r.n
				ipsMax[k] = math.Max(ipsMax[k], r.ips)
				if marked {
					hourly[k+"|"+r.hour.Format("15")] += r.n
				}
			}
		}
		for _, m := range []struct {
			name string
			v    float64
		}{{MetricClientMixHours, float64(hours)}, {MetricClientMixNoUA, noUA}, {MetricClientMixInvalid, invalid}} {
			if err := emit(day, m.name, "", m.v); err != nil {
				return err
			}
		}
		if len(truncHours) > 0 {
			if err := emit(day, MetricClientMixTruncated, "", float64(len(truncHours))); err != nil {
				return err
			}
		}
		for _, k := range sortedKeys(mix) {
			if err := emit(day, MetricClientMix, k, mix[k]); err != nil {
				return err
			}
			if err := emit(day, MetricClientMixIPs, k, ipsMax[k]); err != nil {
				return err
			}
		}
		for _, k := range sortedKeys(excluded) {
			if err := emit(day, MetricClientMixExcluded, k, excluded[k]); err != nil {
				return err
			}
		}
		for _, k := range sortedKeys(hourly) {
			if err := emit(day, MetricClientMixHour, k, hourly[k]); err != nil {
				return err
			}
		}
		if err := c.emitClientIPs(ctx, d, func(name, key string, v float64) error { return emit(day, name, key, v) }); err != nil {
			return err
		}
		top := sortedKeys(unclaimed)
		sort.SliceStable(top, func(i, j int) bool { return unclaimed[top[i]] > unclaimed[top[j]] })
		if len(top) > clientUnclaimedTop {
			top = top[:clientUnclaimedTop]
		}
		for _, k := range top {
			if err := emit(day, MetricClientMixUnclaimed, k, unclaimed[k]); err != nil {
				return err
			}
		}
	}
	return nil
}
