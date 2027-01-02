package cwlogs

import (
	"context"
	"encoding/json"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// WAF の巻き添えの時の値 (ADR 0142 の 3 節。チェック waf_collateral の材料)。
//
//	session を書いたときだけ、2' (waf_blocks) と 3' (waf_challenges) の stats の前に印の列を 1 つ足す:
//	| parse @message /"name":"[Cc][Oo][Oo][Kk][Ii][Ee]","value":"(?:[^"]*[ ;])?(?<wc_ck><Cookie の名前>)=/      (cookie_name)
//	| parse @message /"name":"(?<wc_ck>[Cc][Oo][Oo][Kk][Ii][Ee])","value":"/                                  (cookie_header)
//	[| fields concat(coalesce(wc_ck, ""), " ", coalesce(httpRequest.country, "")) as wc_cx | parse wc_cx /^[^ ]+ (?<wc_cc>JP|…)$/]  (countries)
//	| fields ispresent(<wc_ck か wc_cc>) as wc_sess        → stats の軸に wc_sess
//
// 決定 (ADR 0142 の 3・4 節の実装):
//   - クエリの本数と範囲は変えない。入口とラベルは今の部品の行から Go で作る (クエリの文は変えない)。session を書かなければ文は 1 バイトも変えない
//   - Cookie の値も、ほかの Cookie も結果に出さない。捕捉するのはヘッダーの名前か、設定に書いた Cookie の名前だけで、stats の軸は印 (wc_sess) だけ。
//     要求の側の値は JSON の文字列の中で " が \" になるので、ほかのヘッダーの値で "name":"cookie" に当てられない (client_mix の UA・ラベルと同じ前提。
//     WAF のログは空白の無い JSON として読む)。Cookie の名前と国は設定の検証で形を限り、正規表現の特別な文字は . だけ (\. にする。FuzzWAFCollateralMark)
//   - 国は軸に入れず、Cookie の印と国の当たりを 1 つの印にまとめる (行の増えを抑える)
//   - 時の値は collect: hourly の wafv2 のソースだけ (時の軸が要る)。key に送り元の値を入れない (件数だけ。ADR 0131)
//   - 入口は、部品の行の (method, 正規化したパス) を設定の入口に当てる。正規化で :id にした区間は、数字の区間として当てる (glob の :id と * に当たる)。
//     正規化の前の数字の区間に "1*" のような glob を書いた入口は、:id にした区間に当たらない (書き方の案内は playbook)
//   - CAPTCHA・Challenge の「解けなかった送り元」は、出した送り元のうち、同じ日・同じ WebACL・同じ method とパス・同じ種類のトークンが、
//     出した時の次の時の終わりまでに受理されなかった送り元 (waf_challenge_solved_ips と同じ結び方を時で区切ったもの)。
//     次の時を読み終えるまでは値が減りうる。判定は次の時を読み終えてから (チェックの側。読み終えた時の印 waf_collateral_hours_read)
//   - session の「解けなかった送り元」は、さらに、出した時か次の時に、同じ WebACL・同じ種類のトークンが別のパスで受理された送り元を除く
//     (画像に出た Challenge はその画像では解けないが、画面で解いていれば困っていない)。除いた数は _solved_elsewhere_ips に残す (ADR 0157)
//   - session は exclude_paths のパスを数えない (BLOCK も CAPTCHA・Challenge も)。除いた数は _excluded・_excluded_ips に残す (ADR 0157)。
//     入口 (endpoints) と、WAF のログから作るほかの値には効かない
//   - BLOCK は正規の送信元 (trusted_cidrs) も数える (正規の送信元を止めたのは巻き添え)。CAPTCHA・Challenge は 3' が正規の送信元を除いて読むので数えない
const (
	MetricWAFCollateralEndpoint            = "waf_collateral_endpoint"                     // key = <入口の名前>|<action>|<終了ルール>|<時 00〜23>。要求の数
	MetricWAFCollateralEndpointIPs         = "waf_collateral_endpoint_ips"                 // 同じ key の送り元の数
	MetricWAFCollateralEndpointUnsolved    = "waf_collateral_endpoint_unsolved_ips"        // 同じ key (CAPTCHA・CHALLENGE だけ) の、次の時の終わりまでに解けなかった送り元の数
	MetricWAFCollateralEndpointSolvedLater = "waf_collateral_endpoint_solved_later_ips"    // 同じ key の、その後 (同じ日) に解いた送り元の数
	MetricWAFCollateralSession             = "waf_collateral_session"                      // key = <行の名前>|<action>|<終了ルール>|<時>。要求の数
	MetricWAFCollateralSessionIPs          = "waf_collateral_session_ips"                  // 同じ key の送り元の数
	MetricWAFCollateralSessionUnsolved     = "waf_collateral_session_unsolved_ips"         // 入口と同じ
	MetricWAFCollateralSessionSolvedLater  = "waf_collateral_session_solved_later_ips"     // 入口と同じ
	MetricWAFCollateralSessionElsewhere    = "waf_collateral_session_solved_elsewhere_ips" // 同じ key (CAPTCHA・CHALLENGE だけ) の、同じパスでは解けず、別のパスで解いたので解けなかったに数えない送り元の数
	MetricWAFCollateralSessionExcluded     = "waf_collateral_session_excluded"             // 同じ key の、exclude_paths で除いた要求の数
	MetricWAFCollateralSessionExcludedIPs  = "waf_collateral_session_excluded_ips"         // 同じ key の、除いた送り元の数 (CAPTCHA・CHALLENGE は、そのうち解けなかった送り元だけ)
	MetricWAFCollateralSessionHourIPs      = "waf_collateral_session_hour_ips"             // key = <行の名前>|<時>。止めた送り元と解けなかった送り元を合わせた異なりの数 (min_ips)
	MetricWAFCollateralSessionBlockIPs     = "waf_collateral_session_block_ips"            // key = <行の名前>|<時>。止めた送り元の異なりの数 (次の時を待つ間の min_ips)
	MetricWAFCollateralHoursRead           = "waf_collateral_hours_read"                   // key = <時>。2' と 3' を読み終えた時の印。値は行数の上限で切れた分 (0 なら切れていない)
	MetricWAFLabelActionHour               = "waf_label_action_hour"                       // key = <WebACL>|<ラベル>|<action>|<時> (waf_managed_labels の collect: hourly のソースだけ)
	MetricWAFLabelRuleHour                 = "waf_label_rule_hour"                         // key = <WebACL>|<ラベル>|<action>|<終了ルール>|<時> (同じソースの BLOCK・CAPTCHA・CHALLENGE だけ。exclude_rules の材料)
)

// session の印の列の名前 (部品の行の列。保存する。値は 1 か 0)。
const (
	wcMark    = "wc_sess"
	wcCookie  = "wc_ck"
	wcConcat  = "wc_cx"
	wcCountry = "wc_cc"
	// chSessIssued は 3' の部品のまとめた行で、印のある要求に出した組 (chIssued と同じ key と件数・IP の集合)。
	chSessIssued = "sess_issued"
)

// cookieHeaderName は Cookie のヘッダーの名前の正規表現 (HTTP/2 は小文字。大文字・小文字を問わない)。
const cookieHeaderName = "[Cc][Oo][Oo][Kk][Ii][Ee]"

// sessionMark は、session の印の列を作るクエリの行 (stats の前に差す) と、stats の軸に足す文字列。session を書かなければどちらも "" (文を変えない)。
// Cookie の名前と国は config の検証を通ったもの (英数字・_・.・- と 2 文字の大文字)。. は \. にする。
func sessionMark(s config.WAFCollateralSession) (lines, axis string) {
	if !s.Enabled() {
		return "", ""
	}
	var b strings.Builder
	switch s.Match {
	case config.WAFCollateralCookieName:
		b.WriteString("\n| parse @message /\"name\":\"" + cookieHeaderName + "\",\"value\":\"(?:[^\"]*[ ;])?(?<" + wcCookie + ">" + strings.ReplaceAll(s.Cookie, ".", `\.`) + ")=/")
	default:
		b.WriteString("\n| parse @message /\"name\":\"(?<" + wcCookie + ">" + cookieHeaderName + ")\",\"value\":\"/")
	}
	flag := wcCookie
	if len(s.Countries) > 0 {
		b.WriteString("\n| fields concat(coalesce(" + wcCookie + ", \"\"), \" \", coalesce(httpRequest.country, \"\")) as " + wcConcat)
		b.WriteString("\n| parse " + wcConcat + " /^[^ ]+ (?<" + wcCountry + ">" + strings.Join(s.Countries, "|") + ")$/")
		flag = wcCountry
	}
	b.WriteString("\n| fields ispresent(" + flag + ") as " + wcMark)
	return b.String(), ", " + wcMark
}

// collateralOn は、このソースで巻き添えの時の値 (入口・session) を作るか。
func (c *Collector) collateralOn() bool {
	w := c.checks.WAFCollateral
	return c.prof.Yields == record.KindWAFAction && c.hourly() && (len(w.Endpoints) > 0 || w.Session.Enabled())
}

// collateralRuleName は、key に置く終了ルールの形 (ログ由来の値。合わなければ OTHER にまとめ、key の区切りを入れない)。
var collateralRuleName = regexp.MustCompile(`^[0-9A-Za-z_-]{1,128}(?:/[0-9A-Za-z_-]{1,128})?$`)

func collateralRule(s string) string {
	if collateralRuleName.MatchString(s) {
		return s
	}
	return wafActionOther
}

// wafActionOther は、形の違う終了ルールをまとめる名前。
const wafActionOther = "OTHER"

// collCell は (種類, 名前, action, 終了ルール, 日, 時) の 1 つ。
type collCell struct {
	n                       float64
	challenge               bool // CAPTCHA・CHALLENGE (解けなかった送り元を数える)
	ips, unsolved, solvedLt map[string]bool
	elsewhere, exclIPs      map[string]bool    // session だけ: 別のパスで解いた送り元・exclude_paths で除いた送り元
	excl                    float64            // session だけ: exclude_paths で除いた要求の数
	byIP                    map[string]float64 // session の BLOCK だけ: 送り元 → 止めた要求の数 (ADR 0158)
}

// collAgg は巻き添えの時の値の集計。
type collAgg struct {
	cells map[string]map[string]*collCell                  // 日 → <metric の頭>|<名前>|<action>|<ルール>|<時> → 数
	hour  map[string]map[string]map[string]map[string]bool // 日 → <行>|<時> → block・all → 送り元の集合
	sol   map[string]map[string]map[string]int             // 日 → <WebACL>|<種類>|<method>|<パス> → 送り元 → 最初に受理された時
	any   map[string]map[string]map[string]uint32          // 日 → <WebACL>|<種類> → 送り元 → 受理された時 (パスを問わない。時 h は 1<<h)
}

func newCollAgg() *collAgg {
	return &collAgg{cells: map[string]map[string]*collCell{}, hour: map[string]map[string]map[string]map[string]bool{}, sol: map[string]map[string]map[string]int{}, any: map[string]map[string]map[string]uint32{}}
}

// solve は、key (<WebACL>|<種類>|<method>|<パス>) のトークンが時 h に ips で受理されたことを覚える。
func (a *collAgg) solve(day, key string, h int, ips ...string) {
	if p := strings.SplitN(key, "|", 3); len(p) == 3 {
		if a.any[day] == nil {
			a.any[day] = map[string]map[string]uint32{}
		}
		k := p[0] + "|" + p[1]
		if a.any[day][k] == nil {
			a.any[day][k] = map[string]uint32{}
		}
		for _, ip := range ips {
			a.any[day][k][ip] |= 1 << h
		}
	}
	if a.sol[day] == nil {
		a.sol[day] = map[string]map[string]int{}
	}
	m := a.sol[day][key]
	if m == nil {
		m = map[string]int{}
		a.sol[day][key] = m
	}
	for _, ip := range ips {
		if t, ok := m[ip]; !ok || h < t {
			m[ip] = h
		}
	}
}

// solvedAnywhere は、送り元 ip が、時 h か次の時に、同じ WebACL・同じ種類のトークンをどこかのパスで受理されたか。
// 決定 (ADR 0157): 同じパスの結び方と違い、その日のもっと前の受理は数えない (1 つの回線を分け合う別の人の、古い受理で消さない)。
func (a *collAgg) solvedAnywhere(ev collEvent, ip string) bool {
	return a.any[ev.day][ev.acl+"|"+ev.kind][ip]&(3<<ev.h) != 0
}

// cell は (key, 時) の集計の置き場。
func (a *collAgg) cell(ev collEvent, target, rule string) *collCell {
	if a.cells[ev.day] == nil {
		a.cells[ev.day] = map[string]*collCell{}
	}
	k := target + "|" + strings.ToUpper(ev.kind) + "|" + rule + "|" + ev.hour
	cell := a.cells[ev.day][k]
	if cell == nil {
		cell = &collCell{challenge: ev.kind != "block", ips: map[string]bool{}, unsolved: map[string]bool{}, solvedLt: map[string]bool{},
			elsewhere: map[string]bool{}, exclIPs: map[string]bool{}, byIP: map[string]float64{}}
		a.cells[ev.day][k] = cell
	}
	return cell
}

// sets は session の行 line の時の送り元の集合 (無ければ空で作る)。
func (a *collAgg) sets(ev collEvent, line string) map[string]map[string]bool {
	if a.hour[ev.day] == nil {
		a.hour[ev.day] = map[string]map[string]map[string]bool{}
	}
	k := line + "|" + ev.hour
	if a.hour[ev.day][k] == nil {
		a.hour[ev.day][k] = map[string]map[string]bool{"block": {}, "all": {}}
	}
	return a.hour[ev.day][k]
}

// collateralExcluded は、glob で当てる形のパスが session.exclude_paths のどれかに当たるか (ADR 0157)。
func (c *Collector) collateralExcluded(path string) bool {
	return slices.ContainsFunc(c.checks.WAFCollateral.Session.ExcludePaths, func(g string) bool { return MatchGlob("", g, path) })
}

// collEvent は、止めた・出した組 1 つ (部品の行かまとめた行から)。
type collEvent struct {
	day, hour    string
	h            int
	acl, kind    string // kind は block・challenge・captcha
	rule, method string
	path         string // 正規化したパス
	ips          []string
	n            float64
	session      bool
	// sessionOnly は、3' のまとめた行の印のある組 (sess_issued)。同じ組は出した組 (issued) にも入っているので、入口には数えない
	sessionOnly bool
}

// addCollateral は ev を、当たる入口と session の行に足す。
func (c *Collector) addCollateral(a *collAgg, ev collEvent) {
	w := c.checks.WAFCollateral
	rule := collateralRule(ev.rule)
	glob := denormalizeIDs(ev.path)
	var unsolved, later []string // 同じメソッドとパスで見た、解けなかった送り元
	if ev.kind != "block" {
		solved := a.sol[ev.day][ev.acl+"|"+ev.kind+"|"+ev.method+"|"+ev.path]
		for _, ip := range ev.ips {
			t, ok := solved[ip]
			switch {
			case !ok:
				unsolved = append(unsolved, ip)
			case t > ev.h+1:
				unsolved, later = append(unsolved, ip), append(later, ip)
			}
		}
	}
	for _, e := range w.Endpoints {
		if !ev.sessionOnly && slices.Contains(e.Endpoint().MethodList(), ev.method) && MatchGlob("", e.Path, glob) {
			a.cell(ev, MetricWAFCollateralEndpoint+"|"+e.Name, rule).add(ev, unsolved, later)
		}
	}
	if !ev.session || !w.Session.Enabled() {
		return
	}
	// session は、別のパスで解いた送り元を「解けなかった」から除く (ADR 0157)
	var still, stillLater, elsewhere []string
	for _, ip := range unsolved {
		switch {
		case a.solvedAnywhere(ev, ip):
			elsewhere = append(elsewhere, ip)
		default:
			still = append(still, ip)
			if slices.Contains(later, ip) {
				stillLater = append(stillLater, ip)
			}
		}
	}
	stopped := still // 止めた送り元か、解けなかった送り元
	if ev.kind == "block" {
		stopped = ev.ips
	}
	excluded := c.collateralExcluded(glob)
	for _, l := range w.Session.Lines {
		if !l.Watches(ev.rule) {
			continue
		}
		// 除いた時も、集計の置き場は 0 で作る (除く前に貯めた値を 0 で上書きする)
		cell, sets := a.cell(ev, MetricWAFCollateralSession+"|"+l.Name, rule), a.sets(ev, l.Name)
		if excluded {
			cell.excl += ev.n
			addAll(cell.exclIPs, stopped)
			continue
		}
		cell.add(ev, still, stillLater)
		addAll(cell.elsewhere, elsewhere)
		for _, ip := range ev.ips {
			if ev.kind == "block" { // BLOCK の行の送り元は 1 つ
				cell.byIP[ip] += ev.n
			}
		}
		addAll(sets["all"], stopped)
		if ev.kind == "block" {
			addAll(sets["block"], stopped)
		}
	}
}

func (cell *collCell) add(ev collEvent, unsolved, later []string) {
	cell.n += ev.n
	addAll(cell.ips, ev.ips)
	addAll(cell.unsolved, unsolved)
	addAll(cell.solvedLt, later)
}

func addAll(set map[string]bool, ips []string) {
	for _, ip := range ips {
		set[ip] = true
	}
}

// denormalizeIDs は、正規化で :id にした区間を数字の区間に戻す (glob の :id・* に当てるため)。
func denormalizeIDs(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if s == ":id" {
			segs[i] = "0"
		}
	}
	return strings.Join(segs, "/")
}

// hourOf は部品の行の時の軸の、日と時 (00〜23) と時の数。
func hourOf(s string) (day, hour string, h int, ok bool) {
	t, ok := parseTime(s)
	if !ok {
		return "", "", 0, false
	}
	t = t.UTC()
	return t.Format(record.DateLayout), t.Format("15"), t.Hour(), true
}

// emitWAFCollateral は、2' と 3' の部品の行 (from の日の頭から) から、巻き添えの時の値と読み終えた時の印を出す。
func (c *Collector) emitWAFCollateral(ctx context.Context, qs []MergedQuery, blockRows, chRows []map[string]string, from, to time.Time, sink collect.RecordSink) error {
	if !c.collateralOn() {
		return nil
	}
	a := newCollAgg()
	// 解いた送り元を先に集める (出した時より後の時に解いたものも結ぶ)
	for _, r := range chRows {
		day, _, h, ok := hourOf(r["day"])
		if !ok {
			continue
		}
		if r[chForm] != "" {
			if r[chForm] == chSolved {
				if p := strings.SplitN(r[chKey], "|", 4); len(p) == 4 {
					a.solve(day, r[chKey], h, compactIPs(r)...)
				}
			}
			continue
		}
		if tokenRow(r) {
			for k := range solvedKinds(r) {
				a.solve(day, r["acl"]+"|"+k+"|"+r["method"]+"|"+c.normalize(r["path"]), h, r["ip"])
			}
		}
	}
	for _, r := range blockRows {
		day, hour, h, ok := hourOf(r["day"])
		if !ok || r["action"] != "BLOCK" {
			continue
		}
		rule := r["rule"]
		if inner, _ := blockInner(r); inner != "" {
			rule += "/" + inner
		}
		c.addCollateral(a, collEvent{day: day, hour: hour, h: h, acl: r["acl"], kind: "block", rule: rule, method: r["method"], path: c.normalize(r["path"]),
			ips: []string{r["ip"]}, n: math.Min(num(r[wafActions]), maxRequestCount), session: flagOn(r[wcMark])})
	}
	for _, r := range chRows {
		day, hour, h, ok := hourOf(r["day"])
		if !ok {
			continue
		}
		switch r[chForm] {
		case chIssued, chSessIssued:
			// <WebACL>|<種類>|<ルール>|<method>|<パス> (パスは | を含みうるので、頭の 4 つで分ける)
			p := strings.SplitN(r[chKey], "|", 5)
			if len(p) != 5 {
				continue
			}
			c.addCollateral(a, collEvent{day: day, hour: hour, h: h, acl: p[0], kind: p[1], rule: p[2], method: p[3], path: p[4],
				ips: compactIPs(r), n: math.Min(num(r[wafActions]), maxRequestCount), session: r[chForm] == chSessIssued, sessionOnly: r[chForm] == chSessIssued})
		case "":
			action := r["action"]
			if action != "CHALLENGE" && action != "CAPTCHA" {
				continue
			}
			rule := r["rule"]
			if inner, _ := blockInner(r); inner != "" {
				rule += "/" + inner
			}
			c.addCollateral(a, collEvent{day: day, hour: hour, h: h, acl: r["acl"], kind: strings.ToLower(action), rule: rule, method: r["method"], path: c.normalize(r["path"]),
				ips: []string{r["ip"]}, n: math.Min(num(r[wafActions]), maxRequestCount), session: flagOn(r[wcMark])})
		}
	}
	return c.emitCollateral(ctx, a, qs, from, to, sink)
}

// compactIPs はまとめた行の IP の集合 (読めなければ空)。
func compactIPs(r map[string]string) []string {
	var ips []string
	if s := r[chIPs]; s != "" && json.Unmarshal([]byte(s), &ips) != nil {
		return nil
	}
	return ips
}

func (c *Collector) emitCollateral(ctx context.Context, a *collAgg, qs []MergedQuery, from, to time.Time, sink collect.RecordSink) error {
	out := dayCounts{}
	for day, cells := range a.cells {
		for k, cell := range cells {
			i := strings.Index(k, "|")
			metric, rest := k[:i], k[i+1:]
			out.add(day, metric+"\x00"+rest, cell.n)
			out.add(day, metric+"_ips\x00"+rest, float64(len(cell.ips)))
			if cell.challenge {
				out.add(day, metric+"_unsolved_ips\x00"+rest, float64(len(cell.unsolved)))
				out.add(day, metric+"_solved_later_ips\x00"+rest, float64(len(cell.solvedLt)))
			}
			if metric == MetricWAFCollateralSession {
				if cell.challenge {
					out.add(day, MetricWAFCollateralSessionElsewhere+"\x00"+rest, float64(len(cell.elsewhere)))
				}
				out.add(day, MetricWAFCollateralSessionExcluded+"\x00"+rest, cell.excl)
				out.add(day, MetricWAFCollateralSessionExcludedIPs+"\x00"+rest, float64(len(cell.exclIPs)))
			}
		}
	}
	for day, hours := range a.hour {
		for k, sets := range hours {
			out.add(day, MetricWAFCollateralSessionBlockIPs+"\x00"+k, float64(len(sets["block"])))
			out.add(day, MetricWAFCollateralSessionHourIPs+"\x00"+k, float64(len(sets["all"])))
		}
	}
	// 読み終えた時の印: 2' と 3' の両方の部品がある時 (値は切れた分の大きい方)
	read := map[time.Time]float64{}
	seen := map[time.Time]int{}
	for _, q := range []MergedQuery{qs[1], qs[2]} {
		spans, err := c.Parts.PartSpans(ctx, c.src.ID, q.Name, DayStart(from), to)
		if err != nil {
			return err
		}
		for _, s := range spans {
			if s.Length != time.Hour {
				continue
			}
			at := s.Start.UTC()
			seen[at]++
			read[at] = math.Max(read[at], partTruncatedMinutes(s.Rows, s.Length))
		}
	}
	for at, n := range seen {
		if n == 2 {
			out.add(at.Format(record.DateLayout), MetricWAFCollateralHoursRead+"\x00"+at.Format("15"), read[at])
		}
	}
	c.addStoppedIPs(a, out)
	for _, day := range sortedDays(out) {
		keys := sortedNames(out[day])
		sort.Strings(keys)
		for _, k := range keys {
			i := strings.IndexByte(k, 0)
			if err := sink.Emit(ctx, c.metric(day, k[:i], k[i+1:], out[day][k])); err != nil {
				return err
			}
		}
	}
	return nil
}

// doctor が直近 24h の Cookie のヘッダーを数える列 (ADR 0142 の 4 節。費用の実測の 1 本に足す。読む量は同じ)。
const (
	CookieHeadersColumn = "wd_headers" // Cookie のヘッダーのある行の数
	CookieNamesColumn   = "wd_names"   // Cookie のヘッダーに session.cookie の名前がある行の数 (match: cookie_name のときだけ)
)

// WithCookieColumns は doctor の 24h のクエリ q (最初の stats が lines_total を数える形) に、Cookie のヘッダーの数の列を足す。
// 値は数えるだけで、Cookie の値も名前の一覧も結果に出さない。
func WithCookieColumns(q string, s config.WAFCollateralSession) string {
	i := strings.Index(q, "\n| stats ")
	if i < 0 || !s.Enabled() {
		return q
	}
	j := strings.Index(q[i:], " by ")
	if j < 0 {
		return q
	}
	j += i
	pre := "\n| parse @message /\"name\":\"(?<wd_h>" + cookieHeaderName + ")\",\"value\":\"/"
	fields := []string{"ispresent(wd_h) as wd_hf"}
	sums := []string{"sum(wd_hf) as " + CookieHeadersColumn}
	if s.Match == config.WAFCollateralCookieName {
		pre += "\n| parse @message /\"name\":\"" + cookieHeaderName + "\",\"value\":\"(?:[^\"]*[ ;])?(?<wd_n>" + strings.ReplaceAll(s.Cookie, ".", `\.`) + ")=/"
		fields = append(fields, "ispresent(wd_n) as wd_nf")
		sums = append(sums, "sum(wd_nf) as "+CookieNamesColumn)
	}
	return q[:i] + pre + "\n| fields " + strings.Join(fields, ", ") + q[i:j] + ", " + strings.Join(sums, ", ") + q[j:]
}

// CookieTotals は WithCookieColumns を足したクエリの行の、Cookie のヘッダーのある行と、名前の当たった行の数の和。
func CookieTotals(rows []map[string]string) (headers, names float64) {
	for _, r := range rows {
		headers += math.Min(num(r[CookieHeadersColumn]), maxRequestCount)
		names += math.Min(num(r[CookieNamesColumn]), maxRequestCount)
	}
	return headers, names
}
