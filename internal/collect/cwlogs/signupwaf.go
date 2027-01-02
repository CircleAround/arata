package cwlogs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/ja4"
	"github.com/CircleAround/arata/internal/record"
)

// signup_waf (WAF のログとの突き合わせ。ADR 0106 の 3 節の 3 段目・4 節・1 節)。wafv2 のソースに足す 1 本のクエリ。
//
//	<wafHead>
//	| parse path /(?i)^(?<sw_create>(?:<作成のパス>|…))([?#].*)?$/
//	[| parse path /(?i)^(?<sw_trap>(?:<罠の入口のパス>|…))([?#].*)?$/]                      (trap_hit.waf_paths があるときだけ)
//	| filter (method = "POST" and ispresent(sw_create)) or ispresent(sw_trap)
//	| fields ispresent(sw_create) as cp, ispresent(sw_trap) as tp [, strcontains(@message, '"name":"<危険のラベル>"') as rf_<h>, …]
//	| stats count(*) as n [, sum(rf_<h>) as rl_<h>, …] by bin(1m) as t, ip, ja4Fingerprint as ja4, action, method, cp, tp
//	| limit 10000
//
// 決定 (ADR 0106 の 3 節・4 節・1 節の実装):
//   - クエリの形は段 6 の最初の PR で決め切る (作成の POST・罠の入口・危険のラベルの印を全部入れる)。読むのは signup_burst の JA4 (この PR)、
//     signup_waf_risk (危険のラベルと登録の成功の突き合わせ)・trap_hit の JA4 の related (後の PR)。後の PR は部分の行から日の値を足すだけで、クエリを変えない
//   - 作成のパス・罠の入口のパスは glob の全体一致で、大小文字を問わない。書き方はほかのクエリの paths と同じ (`*`・`**`・`:id`。問い合わせとフラグメントは見ない)。
//     前方一致にしない (/users を書いて /users/password の POST を作成に数えない。ADR 0106 の追記)。パスは config.ValidWAFPath を通ったもの。
//     wafv2 の strip_path_prefix は付けない (ACFP と同じく、WAF が見た URI のまま比べる)
//   - 作成は POST だけ。罠の入口はメソッドを問わない (罠は GET でも踏まれる。開発リードの判断)。メソッドは stats の軸に置き、作成の POST は cp かつ POST で数える
//   - 終わりの action は問わない (止めた作成の POST も、同じ道具の試みとして数える)
//   - 危険のラベルは waf_managed_labels と同じく @message の名前の項目で数える (完全一致。列の名前は名前のハッシュ)
//   - 時の単位で、クエリごとに続きから読む (readPartHours)。読む量は WAF のログ 1 日分 (client_mix と同じ増え方)。行の上限に当たった時は少なめに数え、
//     日の値 signup_waf_truncated に残す (並べ替えはしない。上限に当たるのは作成の POST が 1 時間に 1 万の組を超えるときだけ)
//   - JA4 は形 (ja4.Valid) を確かめてから key に置く。JA4 の無い・形の合わない作成の POST は合計 (signup_waf_posts_total) にだけ数える
const (
	WAFSignupPartsQuery = "signup_waf"

	MetricWAFSignupHours        = "signup_waf_hours"          // key なし。その日のうち、部品を読んだ時の数
	MetricWAFSignupTruncated    = "signup_waf_truncated"      // key なし。行の上限に当たった時の数
	MetricWAFSignupPostsTotal   = "signup_waf_posts_total"    // key なし。その日の作成の POST の数 (JA4 の割合の分母)
	MetricWAFSignupPosts        = "signup_waf_posts"          // key = <JA4>。その日の作成の POST の数 (多い順に 200)
	MetricWAFSignupJA4WindowMax = "signup_waf_ja4_window_max" // key = <JA4>。その日に始まる窓の中の作成の POST の数の最大
	MetricWAFSignupJA4WindowAt  = "signup_waf_ja4_window_at"  // key = <JA4>。最大になった窓の始まり (Unix 秒)
	MetricWAFSignupJA4WindowIPs = "signup_waf_ja4_window_ips" // key = <JA4>。最大になった窓の異なる送り元の数
	MetricWAFSignupJA4Count     = "signup_waf_ja4_count"      // key = <JA4>。その日の作成の POST の数 (束ねる JA4 だけ)
	MetricWAFSignupJA4IPs       = "signup_waf_ja4_ips"        // key = <JA4>|<送り元>。その日の送り元ごとの数 (上位 20)

	wafSignupTrunc   = "sw_trunc"
	signupWAFIPsTop  = 20
	signupWAFPostTop = 200
)

// signupWAFColumn は危険のラベルの数の列の名前 (名前の SHA-256 の頭 12 桁。位置でなく名前から)。
func signupWAFColumn(label string) string {
	h := sha256.Sum256([]byte(label))
	return "rl_" + hex.EncodeToString(h[:6])
}

// signupWAFField は stats の前の印の名前。
func signupWAFField(col string) string { return "rf_" + strings.TrimPrefix(col, "rl_") }

// wafPathAlternation は glob の並びを、全体一致の選択にする (ほかのクエリの paths と同じ globParts と末尾の "/"。問い合わせとフラグメントは見ない)。
func wafPathAlternation(paths []string) string {
	q := make([]string, len(paths))
	for i, p := range paths {
		q[i] = strings.Join(globParts(p), "") + globTrailing(p)
	}
	return "(?:" + strings.Join(q, "|") + ")"
}

// SignupWAFQuery は signup_waf。作成のパスが無ければ誤り (流さない)。
func SignupWAFQuery(p Profile, c config.Checks) (MergedQuery, error) {
	if len(c.SignupWAF.CreationPaths) == 0 {
		return MergedQuery{}, errors.New("signup_waf: endpoints is empty")
	}
	q := signupWAFQueryText(p, c)
	if len(q) > ListedQueryLen {
		return MergedQuery{}, fmt.Errorf("signup_waf: the query is %d characters (up to %d); write fewer or shorter paths and labels", len(q), ListedQueryLen)
	}
	out := MergedQuery{Name: WAFSignupPartsQuery, Query: q, Metrics: []string{MetricWAFSignupPosts}}
	ids, proxy := c.UserIDEnumeration.CountsQueryIDs(), followupProxy(c)
	if ids || proxy {
		out.fold = func(start time.Time, rows []map[string]string, truncated bool) []map[string]string {
			if ids {
				rows = foldQueryIDs(c, start, rows, truncated)
			}
			if proxy {
				rows = append(rows, followupProxyStamp(c, start))
			}
			return rows
		}
	}
	return out, nil
}

// signupWAFQueryText は signup_waf の文 (長さは確かめない)。login_waf_risk を書いたときは、その列も足す (ADR 0140。loginwaf.go)。
func signupWAFQueryText(p Profile, c config.Checks) string {
	paths := c.SignupWAF.CreationPaths
	device, added := followupDevice(c), followupAdded(c)
	login := loginWAFQueryParts(c.LoginWAFRisk, device)
	// user_watch.waf_actions の列は login_waf_risk の後ろに足す (書かなければ何も足さない。ADR 0146。userwatchwaf.go)
	watch := watchWAFQueryParts(c.UserWatch, len(login.parse) > 0)
	login.parse = append(login.parse, watch.parse...)
	login.filter = append(login.filter, watch.filter...)
	login.fields = append(login.fields, watch.fields...)
	login.group = append(login.group, watch.group...)
	// user_id_enumeration.query_ids の列 (書かなければ何も足さない。ADR 0169。queryids.go)
	queryIDs := c.UserIDEnumeration.CountsQueryIDs()
	kept := login.filter // 今までも残していた行の条件
	// login_followup.proxy_labels の列 (書かなければ何も足さない。ADR 0177。loginfollowup.go)
	proxy := proxyWAFParts(c)
	login.parse = append(login.parse, proxy.parse...)
	login.filter = append(slices.Clip(login.filter), proxy.filter...)
	login.fields = append(login.fields, proxy.fields...)
	login.group = append(login.group, proxy.group...)
	ids := queryIDParts(c.UserIDEnumeration.QueryEndpoints, len(login.parse) > 0)
	login.parse = append(login.parse, ids.parse...)
	login.filter = append(slices.Clip(login.filter), ids.filter...)
	login.fields = append(login.fields, ids.fields...)
	login.group = append(login.group, ids.group...)
	group := append([]string{"bin(1m) as t, ip, ja4Fingerprint as ja4, action, method, cp, tp"}, login.group...)
	var b strings.Builder
	b.WriteString(wafHead(p))
	b.WriteString("\n| parse path /(?i)^(?<sw_create>" + wafPathAlternation(paths) + ")" + endpointSuffix + "/")
	trap := len(c.TrapHit.WAFPaths) > 0
	flags := []string{"ispresent(sw_create) as cp"}
	if trap {
		b.WriteString("\n| parse path /(?i)^(?<sw_trap>" + wafPathAlternation(c.TrapHit.WAFPaths) + ")" + endpointSuffix + "/")
	}
	for _, l := range login.parse {
		b.WriteString("\n" + l)
	}
	conds := login.filter
	if trap {
		conds = append([]string{"ispresent(sw_trap)"}, conds...)
		flags = append(flags, "ispresent(sw_trap) as tp")
	} else {
		flags = append(flags, "0 as tp")
	}
	if len(conds) > 0 {
		b.WriteString("\n| filter (method = \"POST\" and ispresent(sw_create)) or " + strings.Join(conds, " or "))
	} else {
		b.WriteString("\n| filter method = \"POST\" and ispresent(sw_create)")
	}
	flags = append(flags, login.fields...)
	labels := append([]string(nil), c.SignupWAFRisk.Labels...)
	if c.LoginWAFRisk.Enabled() {
		labels = append(labels, c.LoginWAFRisk.Labels...)
	}
	slices.Sort(labels)
	labels = slices.Compact(labels) // 両方に書いたラベルは 1 つの列にする
	sums := []string{"count(*) as n"}
	for _, l := range labels {
		col := signupWAFColumn(l)
		flags = append(flags, `strcontains(@message, '"name":"`+l+`"') as `+signupWAFField(col))
		sums = append(sums, "sum("+signupWAFField(col)+") as "+col)
	}
	if added || queryIDs {
		// 今までも残していた行を先に残す (行の上限で落ちるのを、足したログインの行と query の番号の行だけにする。loginfollowup.go・queryids.go)
		captures := []string{"sw_create"}
		if queryIDs {
			// 作成のパスへの GET も query の番号で残りうるので、POST だけを今までの行とみなす
			captures[0] = queryIDPost
			b.WriteString("\n| parse sw_mp /(?i)^POST (?<" + queryIDPost + ">" + uncaptureGroups(wafPathAlternation(paths)) + `)(?:[?#].*)?$/`)
		}
		if trap {
			captures = append(captures, "sw_trap")
		}
		for _, cond := range kept {
			if name, ok := strings.CutPrefix(cond, "ispresent("); ok && strings.HasSuffix(name, ")") && name != "sw_login)" {
				captures = append(captures, strings.TrimSuffix(name, ")"))
			}
		}
		var old string
		if added {
			var parse string
			parse, old = followupWAFOld(c.LoginWAFRisk.Labels, captures)
			b.WriteString("\n" + parse)
		} else {
			if c.LoginWAFRisk.Enabled() {
				captures = append(captures, "sw_login") // new_device も proxy_label も書かない文では、残るログインの POST は印のラベルの付いたものだけ
			}
			old = coalesceAll(captures)
		}
		flags = append(flags, old+" as "+followupOld)
		sums = append(sums, "count("+followupOld+") as "+followupOldCount)
		if added && queryIDs {
			add := "sw_login"
			if len(proxy.group) > 0 { // 再設定の行も足す文
				add = "sw_add"
				flags = append(flags, "coalesce(sw_login, "+followupReset+") as "+add)
			}
			sums = append(sums, "count("+add+") as "+queryIDLoginCount)
		}
	}
	if followupProxy(c) {
		sums = append(sums, "count("+followupProxied+") as "+followupProxyCount)
	}
	b.WriteString("\n| fields " + strings.Join(flags, ", "))
	b.WriteString("\n| stats " + strings.Join(sums, ", ") + " by " + strings.Join(group, ", "))
	switch {
	case added && queryIDs:
		b.WriteString("\n| sort " + followupOldCount + " desc, " + queryIDLoginCount + " desc")
	case added || queryIDs:
		b.WriteString("\n| sort " + followupOldCount + " desc")
	}
	b.WriteString("\n| limit " + fmt.Sprint(MaxRows))
	return b.String()
}

// signupWAFCovered はこのソースで signup_waf を流す設定か。
func (c *Collector) signupWAFCovered() bool {
	return c.prof.Yields == record.KindWAFAction && c.checks.SignupWAF.Enabled(c.src.ID)
}

// SignupWAFCovered はこのソースで signup_waf を流す設定か (doctor の費用の見積もり)。
func (c *Collector) SignupWAFCovered() bool { return c.signupWAFCovered() }

// signupWAFSelected は signup_waf を流すか (プロファイルが waf_signup を求めたときだけ。collect・init は流さない)。
func (c *Collector) signupWAFSelected() bool {
	return c.selected[record.KindWAFSignup] && c.signupWAFCovered()
}

// collectSignupWAF は signup_waf の読んでいない時を読んで部分の行に残し、読んだ日 (とその前の日) の日の値を作り直す。
func (c *Collector) collectSignupWAF(ctx context.Context, w collect.Window, sink collect.RecordSink) error {
	if c.Parts == nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: errors.New("signup_waf: no store for the hourly parts")}
	}
	q, err := SignupWAFQuery(c.prof, c.checks)
	if err != nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: err}
	}
	var truncated bool
	annotate := annotateSignupWAF(followupAdded(c.checks))
	if c.checks.UserIDEnumeration.CountsQueryIDs() {
		annotate = nil // 切れた印は foldQueryIDs が、どの行が落ちたかを見て付ける
	}
	first, to, err := c.readPartHours(ctx, w, q, &truncated, annotate)
	if err != nil || first.IsZero() {
		return err
	}
	// 日をまたぐ窓は始まりの日に数えるので、前の日も作り直す (signup_burst と同じ)
	from := DayStart(first).AddDate(0, 0, -1)
	if err := c.emitSignupWAF(ctx, from, to, sink); err != nil {
		return err
	}
	return c.emitQueryIDs(ctx, from, to, sink)
}

// annotateSignupWAF は、行の上限に当たった部品の行に、切れた印を付ける関数を返す。added は、ログイン・再設定の行を足した文 (login_followup の new_device・proxy_label) を流す設定か。
//
// その文は、今までも残していた行を先に並べてある (sort so desc)。足したログインの行が 1 つでも残っていれば、今までの行は全部残っている。
// 落ちたのは足した行だけなので、今までの読み手には「切れた」と伝えず、足した行を読む印だけを「分からない」にする (ADR 0163 の 2 節・0177)。
//
// 決定: 足した行かは、列 so の値でなく「1 以上でない」で決める。Logs Insights は、数が 0 の count(列) を結果の行に返さない (列そのものが無い)。
// 列の有無で文を見分けると、足した行を「この文の行でない」と読み違えるので、どの文を流したかは設定から渡す。書かない設定は今までどおり
func annotateSignupWAF(added bool) func(context.Context, time.Time, []map[string]string, bool) error {
	return func(_ context.Context, _ time.Time, rows []map[string]string, truncated bool) error {
		if !truncated {
			return nil
		}
		name := wafSignupTrunc
		if added && slices.ContainsFunc(rows, func(r map[string]string) bool { return !(num(r[followupOldCount]) >= 1) }) {
			name = wafLoginCut
		}
		for _, r := range rows {
			r[name] = "1"
			if added {
				r[wafLoginCut] = "1" // 今までの行も落ちた時は、足した行は全部落ちている
			}
		}
		return nil
	}
}

// signupWAFRow は signup_waf の結果の 1 行を読んだもの。
type signupWAFRow struct {
	t        time.Time // 分
	ip       string    // 正規の形 (読めなければ空)
	ja4      string    // 形を確かめた JA4 (無い・合わなければ空)
	creation bool      // 作成のパスへの POST
	trap     bool      // 罠の入口のパス
	n        float64
	trunc    bool
}

func readSignupWAFRow(r map[string]string) (signupWAFRow, bool) {
	t, ok := parseTime(r["t"])
	n := math.Min(math.Floor(num(r["n"])), maxRequestCount)
	if !ok || !(n >= 1) {
		return signupWAFRow{}, false
	}
	row := signupWAFRow{t: t.UTC().Truncate(time.Minute), n: n, trunc: r[wafSignupTrunc] == "1",
		creation: flagOn(r["cp"]) && strings.EqualFold(r["method"], "POST"), trap: flagOn(r["tp"])}
	if a, err := netip.ParseAddr(r["ip"]); err == nil && a.Zone() == "" {
		row.ip = a.Unmap().String()
	}
	if ja4.Valid(r["ja4"]) {
		row.ja4 = r["ja4"]
	}
	return row, true
}

// windowHit は窓で数える 1 つの行 (分・送り元・数)。
type windowHit struct {
	t  time.Time
	ip string
	n  float64
}

// windowMax は、日ごとの、その日に始まる窓の中の数の最大と、その窓の始まり・異なる送り元の数。
type windowMax struct {
	max float64
	at  time.Time
	ips int
}

// maxWindows は hits (同じ束ね方の行) を window の滑る窓で数え、窓の始まりの日 → 最大を返す。
// 最大が同じ窓は、送り元の多い方、それも同じなら早い方 (signup_burst の束と同じ)。同じ分から始まる窓は 1 度だけ数える。
func maxWindows(hits []windowHit, window time.Duration) map[string]windowMax {
	sort.Slice(hits, func(i, j int) bool {
		if !hits[i].t.Equal(hits[j].t) {
			return hits[i].t.Before(hits[j].t)
		}
		return hits[i].ip < hits[j].ip
	})
	out := map[string]windowMax{}
	for i, h := range hits {
		if i > 0 && hits[i-1].t.Equal(h.t) {
			continue
		}
		var sum float64
		ips := map[string]bool{}
		for j := i; j < len(hits) && hits[j].t.Before(h.t.Add(window)); j++ {
			sum = math.Min(sum+hits[j].n, maxRequestCount)
			ips[hits[j].ip] = true
		}
		day := h.t.Format(record.DateLayout)
		v := out[day]
		if sum > v.max || sum == v.max && len(ips) > v.ips {
			out[day] = windowMax{max: sum, at: h.t, ips: len(ips)}
		}
	}
	return out
}

// signupWAFJA4Day は JA4 1 つの、ある日の作成の POST の窓の値。
type signupWAFJA4Day struct {
	windowMax
	count float64
	byIP  map[string]float64
}

// signupWAFDay はある日の作成の POST の値。
type signupWAFDay struct {
	total float64
	posts map[string]float64 // JA4 → 数
	ja4   map[string]signupWAFJA4Day
	trunc map[time.Time]bool // 行の上限に当たった時
}

// signupWAFDays は signup_waf の行から、日 → その日の作成の POST の値を作る (ADR 0106 の 4 節)。
// 決定: JA4 の束ねは、その日に 2 つ以上の送り元から作成の POST のあった JA4 だけ (1 つの送り元の集中は signup_burst の送り元の判定が受け持つ)。
func signupWAFDays(rows []map[string]string, window time.Duration) map[string]*signupWAFDay {
	days := map[string]*signupWAFDay{}
	day := func(d string) *signupWAFDay {
		if days[d] == nil {
			days[d] = &signupWAFDay{posts: map[string]float64{}, ja4: map[string]signupWAFJA4Day{}, trunc: map[time.Time]bool{}}
		}
		return days[d]
	}
	byJA4 := map[string][]windowHit{}
	ipsOf := map[string]map[string]map[string]float64{} // 日 → JA4 → 送り元 → 数
	for _, raw := range rows {
		r, ok := readSignupWAFRow(raw)
		if !ok {
			continue
		}
		d := r.t.Format(record.DateLayout)
		v := day(d)
		if r.trunc {
			v.trunc[r.t.Truncate(time.Hour)] = true
		}
		if !r.creation {
			continue
		}
		v.total = math.Min(v.total+r.n, maxRequestCount)
		if r.ja4 == "" {
			continue
		}
		addFloatKey(v.posts, r.ja4, r.n)
		if r.ip == "" {
			continue
		}
		byJA4[r.ja4] = append(byJA4[r.ja4], windowHit{r.t, r.ip, r.n})
		if ipsOf[d] == nil {
			ipsOf[d] = map[string]map[string]float64{}
		}
		if ipsOf[d][r.ja4] == nil {
			ipsOf[d][r.ja4] = map[string]float64{}
		}
		addFloatKey(ipsOf[d][r.ja4], r.ip, r.n)
	}
	for fp, hits := range byJA4 {
		for d, w := range maxWindows(hits, window) {
			byIP := ipsOf[d][fp]
			if len(byIP) < 2 || !(w.max >= 1) {
				continue
			}
			var count float64
			for _, n := range byIP {
				count = math.Min(count+n, maxRequestCount)
			}
			day(d).ja4[fp] = signupWAFJA4Day{windowMax: w, count: count, byIP: byIP}
		}
	}
	return days
}

// emitSignupWAF は [from, to) の部分の行から、部分の行のある日の値を作る。
func (c *Collector) emitSignupWAF(ctx context.Context, from, to time.Time, sink collect.RecordSink) error {
	window := c.checks.SignupBurst.WindowDuration()
	rows, _, err := c.Parts.Parts(ctx, c.src.ID, WAFSignupPartsQuery, from, to.Add(window))
	if err != nil {
		return err
	}
	all := signupWAFDays(rows, window)
	risk := signupWAFRiskMinutes(rows, riskLabelColumns(c.checks.SignupWAFRisk.Labels))
	trap := signupWAFTrapJA4(rows)
	var logins map[string]map[string]*riskMinute
	var wafWrites, pathUsers map[string]map[string]float64
	if l := c.checks.LoginWAFRisk; l.Enabled() {
		logins, wafWrites, pathUsers = loginWAFDays(rows, riskLabelColumns(l.Labels))
	}
	watch := watchWAFDays(rows, c.checks.UserWatch)
	var devices map[string]map[string]float64
	if followupDevice(c.checks) {
		devices = followupWAFDays(rows)
	}
	emit := func(day, name, key string, v float64) error {
		return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindWAFSignup, Metric: name, Key: key, Value: v})
	}
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		_, hours, err := c.Parts.Parts(ctx, c.src.ID, WAFSignupPartsQuery, d, d.AddDate(0, 0, 1))
		if err != nil {
			return err
		}
		if hours == 0 {
			continue // 読んでいない日は値を出さない (0 と取り違えない)
		}
		day := d.Format(record.DateLayout)
		v := all[day]
		if v == nil {
			v = &signupWAFDay{}
		}
		if err := emit(day, MetricWAFSignupHours, "", float64(hours)); err != nil {
			return err
		}
		if len(v.trunc) > 0 {
			if err := emit(day, MetricWAFSignupTruncated, "", float64(len(v.trunc))); err != nil {
				return err
			}
		}
		if v.total > 0 {
			if err := emit(day, MetricWAFSignupPostsTotal, "", v.total); err != nil {
				return err
			}
		}
		for _, k := range topKeysByValue(v.posts, signupWAFPostTop) {
			if err := emit(day, MetricWAFSignupPosts, k, v.posts[k]); err != nil {
				return err
			}
		}
		if err := c.emitSignupWAFRisk(ctx, day, risk[day], sink); err != nil {
			return err
		}
		if err := c.emitLoginWAF(day, logins[day], wafWrites[day], pathUsers[day], emit); err != nil {
			return err
		}
		if err := c.emitWatchWAF(ctx, d, watch[day], emit); err != nil {
			return err
		}
		if err := c.emitFollowupWAF(ctx, d, devices[day], emit); err != nil {
			return err
		}
		if err := c.emitSignupWAFTrap(ctx, day, trap[day], sink); err != nil {
			return err
		}
		maxes := map[string]float64{}
		for k, w := range v.ja4 {
			if w.max >= signupStoreMin {
				maxes[k] = w.max
			}
		}
		for _, k := range topKeysByValue(maxes, signupStoreTop) {
			w := v.ja4[k]
			for _, x := range []struct {
				name string
				v    float64
			}{{MetricWAFSignupJA4WindowMax, w.max}, {MetricWAFSignupJA4WindowAt, float64(w.at.Unix())}, {MetricWAFSignupJA4WindowIPs, float64(w.ips)}, {MetricWAFSignupJA4Count, w.count}} {
				if err := emit(day, x.name, k, x.v); err != nil {
					return err
				}
			}
			for _, ip := range topKeysByValue(w.byIP, signupWAFIPsTop) {
				if err := emit(day, MetricWAFSignupJA4IPs, k+"|"+ip, w.byIP[ip]); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// topKeysByValue は値の多い順 (同じなら名前の順) の key を n まで。
func topKeysByValue(m map[string]float64, n int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if a, b := m[keys[i]], m[keys[j]]; a != b {
			return a > b
		}
		return keys[i] < keys[j]
	})
	if len(keys) > n {
		keys = keys[:n]
	}
	return keys
}
