package cwlogs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// WAF のマネージドのルールグループ (ATP・ACFP など) のラベルの件数 (ADR 0106 の 3 節の 1 段目。checks.waf_managed_labels)。
//
//	<waf_lines の前処理>
//	| fields strcontains(@message, '"name":"<ラベル>"') as lf_<h>, …, strcontains(@message, '"name":"awswaf:managed:aws:atp:') as lf_ns_atp
//	| stats count(*) as lines_total, count(…) as lines_matched, sum(lf_<h>) as wl_<h>, …, sum(lf_ns_atp) as wn_atp by bin(1d) as day, acl, rule, action, …
//
// 決定 (ADR 0106 の 3 節の実装):
//   - wafv2 の 1 本目のクエリ (waf_lines) に列を足す。行の軸は変えない。読む量も本数も増えない (このクエリは今も全行を読む)
//   - ラベルは Insights の平坦化 (labels.0.name、…) では位置が決まらないので、@message の文字列に名前の項目 '"name":"<ラベル>"' があるかで数える。
//     名前の後ろの " まで当てる (完全一致)。要求の側の値 (ヘッダー・URI) は JSON の文字列の中で " が \" になるので当たらない (偽りのヘッダーで増やせない)。
//     WAF のログは空白の無い JSON として読む (client.go の除外のラベルと同じ前提)。@message の原文は結果に出さない (当たったかだけを数える)
//   - 列の名前はラベルの名前の SHA-256 の頭 12 桁から作る (位置でも並べた順でもなく)。ラベルを足す・並べ替えても、時の部品の行の列を別のラベルと取り違えない。
//     足したラベルは、その日の足す前の時の部品に列が無いので、その日は少なめに数える
//   - 名前空間 (ATP・ACFP) の分母: 設定にその名前空間のラベルがあれば、その名前空間のどれかのラベルが付いた要求を数える列を足す。
//     ACFP は作成のパスの印 (signal:creation_page) を書いていれば、その列を分母にする (登録のページの GET を混ぜない。列を足さない)
//   - 日の値: waf_label (key = <WebACL>|<ラベル>|<action>)、waf_label_ns (key = <WebACL>|<名前空間>。分母)。0 は書かない。
//     waf_label_hour (key = <WebACL>|<ラベル>|<時 00〜23>) と waf_label_action_hour (key = <WebACL>|<ラベル>|<action>|<時>。waf_collateral の材料。ADR 0142 の 3 節) は
//     時の単位で読むソース (collect: hourly) だけ (日の頭から読むソースは時の軸が無い)
//   - waf_label_rule_hour (key = <WebACL>|<ラベル>|<action>|<終了ルール>|<時>。waf_collateral の labels[].exclude_rules の材料。ADR 0142 の追記) も
//     時の単位で読むソースだけ。action は waf_collateral が数える BLOCK・CAPTCHA・CHALLENGE だけ (行を増やしすぎない)。
//     設定の exclude_rules に限らず、どの終了ルールも残す (後から exclude_rules を書いても、その前の日を除いて数え直せる。exclude_rules は判定だけ)。
//     終了ルールはログ由来の値なので、形が合わなければ OTHER にまとめる (key の区切りを入れない)
//   - coverage (FormatStats.WAFLabels): 読んだ日の数・どれかのラベルが付いた日の数・WebACL と名前空間ごとの missing_credential の数と分母
//   - クエリの長さが上限 (ListedQueryLen) を超えれば、LongQueries が知らせ (config check・doctor が ng)、run はそのソースを誤りにする (断られるクエリを送らない)
const (
	MetricWAFLabel     = "waf_label"      // key = <WebACL>|<ラベル>|<action>
	MetricWAFLabelHour = "waf_label_hour" // key = <WebACL>|<ラベル>|<時 00〜23> (collect: hourly のソースだけ)
	MetricWAFLabelNS   = "waf_label_ns"   // key = <WebACL>|<名前空間>。missing_credential の割合の分母
)

// labelRuleActions は waf_label_rule_hour を残す action (waf_collateral が数える物)。
var labelRuleActions = []string{"BLOCK", "CAPTCHA", "CHALLENGE"}

// WAFLabelColumn はラベルの数の列の名前 (stats の結果)。
func WAFLabelColumn(label string) string {
	h := sha256.Sum256([]byte(label))
	return "wl_" + hex.EncodeToString(h[:6])
}

// labelField は stats の前の印の名前 (列の名前と分ける)。
func labelField(col string) string { return "lf_" + strings.TrimPrefix(col, "wl_") }

func nsColumn(ns string) string { return "wn_" + ns }

// wafLabels はこのソースで数えるラベルの設定 (数えないなら ok = false)。
func (c *Collector) wafLabels() (config.WAFManagedLabels, bool) {
	w := c.checks.WAFManagedLabels
	return w, c.prof.Yields == record.KindWAFAction && w.Enabled(c.src.ID)
}

// withWAFLabels は waf_lines の文 q (最初の stats が lines_total を数える形) に、ラベルの列を足す。
// ラベルの名前は config.ValidWAFManagedLabel を通ったもの (' も \ も含まない)。
func withWAFLabels(q string, w config.WAFManagedLabels) string {
	labels := append([]string(nil), w.Labels...)
	sort.Strings(labels)
	var fields, sums []string
	for _, l := range labels {
		col := WAFLabelColumn(l)
		fields = append(fields, `strcontains(@message, '"name":"`+l+`"') as `+labelField(col))
		sums = append(sums, "sum("+labelField(col)+") as "+col)
	}
	for _, ns := range w.Namespaces() {
		if w.Denominator(ns) == "" {
			f := "lf_ns_" + ns
			fields = append(fields, `strcontains(@message, '"name":"`+config.WAFManagedNamespacePrefix(ns)+`') as `+f)
			sums = append(sums, "sum("+f+") as "+nsColumn(ns))
		}
	}
	i := strings.Index(q, "\n| stats ")
	if i < 0 {
		return q
	}
	j := strings.Index(q[i:], " by ")
	if j < 0 {
		return q
	}
	j += i
	return q[:i] + "\n| fields " + strings.Join(fields, ", ") + q[i:j] + ", " + strings.Join(sums, ", ") + q[j:]
}

// wafLinesLong は、列 (ラベル・waf_rule_expect の印) を足した waf_lines が長さの上限を超えたときの説明 (超えなければ "")。
func (c *Collector) wafLinesLong() string {
	_, labels := c.wafLabels()
	expect := len(c.expectMarks()) > 0
	if !labels && !expect {
		return ""
	}
	qs := c.formatQueries()
	if len(qs) == 0 || len(qs[0].Query) <= ListedQueryLen {
		return ""
	}
	with, fix := "checks.waf_managed_labels", "count fewer or shorter labels"
	if expect {
		with, fix = "checks.waf_rule_expect", "write fewer or shorter conditions"
		if labels {
			with, fix = "checks.waf_managed_labels and checks.waf_rule_expect", "count fewer or shorter labels, or write fewer or shorter conditions"
		}
	}
	return fmt.Sprintf("source %s: the Logs Insights query %s with %s is %d characters (at most %d): %s", c.src.ID, qs[0].Name, with, len(qs[0].Query), ListedQueryLen, fix)
}

// emitWAFLabels は waf_lines の行 (解釈率を通った行) から、ラベルの日の値・時の値と coverage を作る。
func (c *Collector) emitWAFLabels(ctx context.Context, rows []map[string]string, sink collect.RecordSink) error {
	w, ok := c.wafLabels()
	if !ok {
		return nil
	}
	day, hour, hourAction, hourRule, ns := dayCounts{}, dayCounts{}, dayCounts{}, dayCounts{}, dayCounts{}
	days, withAny := map[string]bool{}, map[string]bool{}
	hourly := c.hourly()
	var read []map[string]string
	for _, r := range rows {
		d, ok := parseDay(r["day"])
		if !ok {
			continue
		}
		read = append(read, r)
		days[d] = true
		acl := r["acl"]
		h, hasHour := "", false
		if hourly {
			h, hasHour = parseHour(r["day"])
		}
		for _, l := range w.Labels {
			n := num(r[WAFLabelColumn(l)])
			if n <= 0 {
				continue
			}
			withAny[d] = true
			day.add(d, acl+"|"+l+"|"+r["action"], n)
			if hasHour {
				hour.add(d, acl+"|"+l+"|"+h, n)
				hourAction.add(d, acl+"|"+l+"|"+r["action"]+"|"+h, n)
				if slices.Contains(labelRuleActions, r["action"]) {
					hourRule.add(d, acl+"|"+l+"|"+r["action"]+"|"+collateralRule(r["rule"])+"|"+h, n)
				}
			}
		}
		for _, x := range w.Namespaces() {
			den := num(r[nsColumn(x)])
			if l := w.Denominator(x); l != "" {
				den = num(r[WAFLabelColumn(l)])
			}
			if den > 0 {
				ns.add(d, acl+"|"+x, den)
			}
		}
	}
	st := &collect.WAFLabelStats{Days: len(days), DaysWithAny: len(withAny)}
	_, st.Shares = WAFLabelTotals(read, w)
	c.stats.WAFLabels = st
	for _, out := range []struct {
		name string
		m    dayCounts
	}{{MetricWAFLabel, day}, {MetricWAFLabelHour, hour}, {MetricWAFLabelActionHour, hourAction}, {MetricWAFLabelRuleHour, hourRule}, {MetricWAFLabelNS, ns}} {
		for _, d := range sortedDays(out.m) {
			for _, k := range sortedNames(out.m[d]) {
				if err := sink.Emit(ctx, c.metric(d, out.name, k, out.m[d][k])); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// WAFLabelsQuery は doctor が直近 24h のラベルの数を数えるクエリ (費用の実測の 1 本の代わりに流す。読む量は同じ。ADR 0106 の 3 節)。
func WAFLabelsQuery(p Profile, w config.WAFManagedLabels) string {
	return withWAFLabels(wafHead(p)+"\n| stats count(*) as "+MetricLinesTotal+" by acl", w)
}

// WAFLabelTotals は、waf_lines か WAFLabelsQuery の行の、どれかのラベルの数の和 (hits) と、WebACL と名前空間ごとの
// missing_credential の数と分母 (その名前空間の missing_credential を書いたときだけ。WebACL・名前空間の順)。
func WAFLabelTotals(rows []map[string]string, w config.WAFManagedLabels) (hits float64, shares []collect.WAFLabelShare) {
	share := map[[2]string]*collect.WAFLabelShare{}
	for _, r := range rows {
		for _, l := range w.Labels {
			hits += num(r[WAFLabelColumn(l)])
		}
		for _, x := range w.Namespaces() {
			miss := w.MissingLabel(x)
			if miss == "" {
				continue
			}
			den := num(r[nsColumn(x)])
			if l := w.Denominator(x); l != "" {
				den = num(r[WAFLabelColumn(l)])
			}
			k := [2]string{r["acl"], x}
			s := share[k]
			if s == nil {
				s = &collect.WAFLabelShare{ACL: r["acl"], Namespace: x}
				share[k] = s
			}
			s.Missing += num(r[WAFLabelColumn(miss)])
			s.Total += den
		}
	}
	for _, s := range share {
		if s.Missing > 0 || s.Total > 0 {
			shares = append(shares, *s)
		}
	}
	sort.Slice(shares, func(i, j int) bool {
		a, b := shares[i], shares[j]
		if a.ACL != b.ACL {
			return a.ACL < b.ACL
		}
		return a.Namespace < b.Namespace
	})
	return hits, shares
}

// parseHour は Insights の時の軸の値 (bin(1h)) の UTC の時 (00〜23)。
func parseHour(s string) (string, bool) {
	for _, layout := range []string{"2006-01-02 15:04:05.000", "2006-01-02 15:04:05", time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format("15"), true
		}
	}
	if t, ok := epochMillis(s); ok {
		return t.UTC().Format("15"), true
	}
	return "", false
}
