package cwlogs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/iporgs"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// login_followup の材料 (ADR 0163 の 2 節・3 節)。
//
// 決定:
//   - Logs Insights のクエリの本数も、クエリ A の文も変えない。アプリの側は A の部品の行から Go で作る。WAF の側 (端末の形) は signup_waf の行から作る
//   - 時刻は秒 (行の最初と最後の要求の時刻 a_t・a_t2)。login_waf_risk の login_ids・login_writes は分で、同じ分の中の順を決められないので、別の名前で出す
//     (login_ids は変えない。login_waf_risk の答えを変えない)
//   - 操作・失敗は、読み込んだ部品の中にログインの成功のある利用者の分だけを残す (行を増やさない)
//   - 軽い操作の数は、口の行の件数から 4xx・5xx を引いた数 (write_repeat が集める列だけで作る)
//   - ログイン中の要求は、日の値にせず、(利用者, 回線の会社) にまとめて表 user_sources に直接当てる (min / max。同じ部品を何度読んでも同じ行)。
//     会社と国の表 (ip_orgs) を読めない回は当てない (チェックも、その回は「分からない」にする)
//   - 読んだ部品の始まりと長さを日の値に残す (チェックが、ログインの後の窓を読み終えたか・行の上限で切れたかを、部品の単位で決める)
const (
	MetricFollowupLogins        = "followup_logins"         // key = <kind>:<id>|<送り元>|<最初の秒>。ログインの成功。値はその行の最後の秒 (UNIX 秒)
	MetricFollowupLoginsDropped = "followup_logins_dropped" // key なし。max_logins_per_day を超えて残さなかった数
	// 再設定の成功 (login_followup.reset を書いた時だけ。ADR 0172)。形は followup_logins と同じ。ログインとは別に数え、上限でログインを押し出さない
	MetricFollowupResets        = "followup_resets"
	MetricFollowupResetsDropped = "followup_resets_dropped"
	// MetricFollowupResetSelf は key = <kind>:<id>|<操作の名前>|<最初の秒>|<最後の秒>。再設定の要求そのものが操作の口に当たった数 (再設定の後の操作から引く)
	MetricFollowupResetSelf = "followup_reset_self"
	MetricFollowupHeavy     = "followup_heavy" // key = <kind>:<id>|<after_reset の種類>|<最初の秒>|<最後の秒>。通った書き込みの数
	MetricFollowupLight     = "followup_light" // key = <kind>:<id>|<軽い操作の名前>|<最初の秒>|<最後の秒>。4xx・5xx でない書き込みの数
	MetricFollowupFails     = "followup_fails" // key = <kind>:<id>|<最初の秒>|<最後の秒>。その利用者を相手にしたログインの失敗の数
	MetricFollowupPrev      = "followup_prev"  // key = <kind>:<id>。ログインした利用者の、その日より前の最後の活動の日 (UNIX 秒。記録なしは 0、分からなければ -1)
	// 前の活動の記録が無い利用者を休眠と読むための、その日の 2 つの始まり (UNIX 秒。key なし)。登録の行を読むソースに dormant を書いた時だけ出す
	MetricFollowupRecordSince = "followup_record_since" // user_last_seen の始まりの日
	MetricFollowupSignupSince = "followup_signup_since" // 登録の日を全部残し始めた日 (user_signups)

	MetricFollowupHours     = "followup_hours"     // key なし。その日のうち、材料 (A の部品) を読んだ時の数
	MetricFollowupParts     = "followup_parts"     // key = <部品の始まりの UNIX 秒>。値は部品の長さ (分)
	MetricFollowupTruncated = "followup_truncated" // key = <部品の始まりの UNIX 秒>。行の上限で切れた部品 (値 1)

	MetricWAFFollowupJA4     = "followup_waf_ja4"     // key = <送り元>|<分の頭の UNIX 秒>|<端末の形>。WAF が通したログインの POST の数
	MetricWAFFollowupDropped = "followup_waf_dropped" // key なし。followupWAFTop を超えて残さなかった組の数
	MetricWAFFollowupParts   = "followup_waf_parts"   // key = <部品の始まりの UNIX 秒>。値は部品の長さ (分)
	MetricWAFFollowupCut     = "followup_waf_cut"     // key = <部品の始まりの UNIX 秒>。行の上限で、ログインの POST の行が落ちた部品 (値 1)

	// 踏み台の回線の印 (login_followup.proxy_labels。ADR 0177)。値は、印の付いた、WAF が通した要求の数
	MetricWAFFollowupProxy        = "followup_waf_proxy"         // key = <送り元>|<分の頭の UNIX 秒>|<起点>。起点は FollowupProxyLogin・FollowupProxyReset
	MetricWAFFollowupProxyRead    = "followup_waf_proxy_read"    // key = <部品の始まりの UNIX 秒>。値は部品の長さ (分)。今の設定の印を読んだ部品だけ
	MetricWAFFollowupProxyDropped = "followup_waf_proxy_dropped" // key なし。followupWAFTop を超えて残さなかった組の数

	FollowupProxyLogin = "login"
	FollowupProxyReset = "reset"

	// signup_waf に足す列 (proxyWAFParts) と、読んだ物の要約の印
	followupReset      = "sw_reset"
	followupResetCol   = "rp"
	followupProxied    = "sw_px"
	followupProxyCount = "px"
	followupProxyDef   = "px_def"

	// followupWAFTop は 1 日に残す、ログインの POST の (送り元, 分, 端末の形) の数。
	followupWAFTop = 50000
	// followupOld・followupOldCount は、signup_waf の「今までも残していた行」の印と、その数の列 (new_device を書いた時だけ。ADR 0163 の 2 節)。
	followupOld      = "sw_old"
	followupOldCount = "so"
	followupLabeled  = "sw_lb"
	// wafLoginCut は、ログインの POST の行が行の上限で落ちた部品の行の印。
	wafLoginCut = "sw_lcut"
)

// UserSourceStore はいつもの送り元の表の置き場所 (store.Store.TouchUserSources。ADR 0163 の 2 節)。
type UserSourceStore interface {
	TouchUserSources(ctx context.Context, source string, seen []store.UserSourceSeen, o store.UserSourceOptions) error
}

// DeviceKey は、形を確かめた JA4 から作る端末の形の鍵 (SHA-256 の頭 16 桁。表と日の値には JA4 そのものを置かない)。
func DeviceKey(ja4 string) string {
	h := sha256.Sum256([]byte(ja4))
	return hex.EncodeToString(h[:8])
}

// followupCovered はこのソースの A の行から login_followup の材料を作るか。
func (c *Collector) followupCovered() bool {
	return c.checks.LoginFollowup.Covers(c.src.ID) && c.checks.ActivitySource(c.src.ID) && c.activityCovered() && activityAuth(c.prof)
}

func (c *Collector) activityFollowup() bool {
	return c.selected[record.KindHTTPUserActivity] && c.followupCovered()
}

// rowSeconds は行の最初と最後の要求の時刻 (UNIX 秒)。秒の読めない行は分。
func rowSeconds(r activityRow) (first, last int64) {
	if r.first.IsZero() || r.last.Before(r.first) {
		return r.t.Unix(), r.tLast.Unix()
	}
	return r.first.Unix(), r.last.Unix()
}

type followupLogin struct {
	key         string
	first, last int64
}

// emitFollowup は [from, to) の A の部品から、login_followup の日の値を出し、ログイン中の要求を表に当てる。
// raw は口の軸を足し戻す前の行。
//
// 決定: 足し戻す前の行を読む。write_repeat を書いたソースでは行が口ごとに分かれ、操作の最初と最後の時刻が、その口の要求だけの幅になる
// (足し戻した行の幅は、その利用者・その送り元の、部品の中の全部の要求の幅。窓に入ったかを決められない行が増える)。
func (c *Collector) emitFollowup(ctx context.Context, from, to time.Time, raw []store.PartSpan, sink collect.RecordSink) error {
	cfg := c.checks.LoginFollowup
	first := DayStart(from)
	in := func(p store.PartSpan) bool { return !p.Start.Before(first) && p.Start.Before(to) }
	type dayKey = string
	logins, resets := map[dayKey]map[string]followupLogin{}, map[dayKey]map[string]followupLogin{}
	counts := map[string]map[dayKey]map[string]float64{MetricFollowupResetSelf: {}, MetricFollowupHeavy: {}, MetricFollowupLight: {}, MetricFollowupFails: {}}
	add := func(name, day, key string, n float64) {
		m := counts[name]
		if m[day] == nil {
			m[day] = map[string]float64{}
		}
		m[day][key] = math.Min(m[day][key]+n, maxRequestCount)
	}
	prev := map[dayKey]map[string]string{}
	since := map[dayKey][2]string{} // user_last_seen と登録の日の始まり
	hours := map[dayKey]map[time.Time]bool{}
	parts := map[dayKey]map[string]float64{}
	cut := map[dayKey]map[string]float64{}
	seen := map[[2]string]*store.UserSourceSeen{}
	loggedIn := map[string]bool{}
	var rows []activityRow
	for _, p := range raw {
		if !in(p) {
			continue
		}
		day, start := p.Start.UTC().Format(record.DateLayout), strconv.FormatInt(p.Start.Unix(), 10)
		if hours[day] == nil {
			hours[day], parts[day], cut[day] = map[time.Time]bool{}, map[string]float64{}, map[string]float64{}
		}
		hours[day][p.Start.UTC().Truncate(time.Hour)] = true
		parts[day][start] = p.Length.Minutes()
		for _, rr := range p.Rows {
			if rr[activityTrunc] == "1" {
				cut[day][start] = 1
			}
			r, ok := readActivityRow(rr)
			if !ok {
				continue
			}
			rows = append(rows, r)
			if r.auth != "" && (r.authVia != "reset" || cfg.Reset) && r.ip.IsValid() {
				loggedIn[r.auth] = true
			}
		}
	}
	for _, r := range rows {
		day := r.t.Format(record.DateLayout)
		f, l := rowSeconds(r)
		if r.auth != "" && (r.authVia != "reset" || cfg.Reset) && r.ip.IsValid() {
			starts := logins
			if r.authVia == "reset" {
				starts = resets
			}
			if starts[day] == nil {
				starts[day] = map[string]followupLogin{}
			}
			k := fmt.Sprintf("%s|%s|%d", r.auth, r.ip.String(), f)
			if p, ok := starts[day][k]; !ok || l > p.last {
				starts[day][k] = followupLogin{k, f, l}
			}
		}
		if r.fail != "" && loggedIn[r.fail] {
			add(MetricFollowupFails, day, fmt.Sprintf("%s|%d|%d", r.fail, f, l), r.n)
		}
		if r.user == "" {
			continue
		}
		if loggedIn[r.user] {
			for kind, n := range r.after {
				if containsStr(cfg.Heavy, kind) {
					add(MetricFollowupHeavy, day, fmt.Sprintf("%s|%s|%d|%d", r.user, kind, f, l), n)
					if cfg.Reset && r.authVia == "reset" {
						add(MetricFollowupResetSelf, day, fmt.Sprintf("%s|%s|%d|%d", r.user, kind, f, l), n)
					}
				}
			}
			if r.seen {
				if s := since[day]; s[0] == "" && r.since != "" && r.regSince != "" {
					since[day] = [2]string{r.since, r.regSince}
				}
				if prev[day] == nil {
					prev[day] = map[string]string{}
				}
				// 部分の行は時の順。その日の最初の行に書き添えた前の日を使う。書き添えの無い行 (user_last_seen の無い収集) は「分からない」
				if _, ok := prev[day][r.user]; !ok {
					p := r.prev
					if r.since == "" {
						p = "?"
					}
					// 記録が無ければ、登録の日を前の活動の日と読む。登録の日を書き添える前に読んだ部品では、登録したばかりかが分からない
					if p == "" && c.keepsSignups() {
						if p = r.reg; r.regSince == "" {
							p = "?"
						}
					}
					prev[day][r.user] = p
				}
			}
		}
		if r.seen && r.ip.IsValid() && c.SourceOrgs != nil {
			if org := c.SourceOrgs.SourceKey(r.ip); org != "" {
				k := [2]string{r.user, org}
				if s := seen[k]; s == nil {
					seen[k] = &store.UserSourceSeen{User: r.user, Org: org, First: f, Last: l}
				} else {
					s.First, s.Last = min(s.First, f), max(s.Last, l)
				}
			}
		}
	}
	if len(cfg.Light) > 0 {
		for _, p := range raw {
			if !in(p) {
				continue
			}
			for _, rr := range p.Rows {
				w, ok := readWriteRow(rr)
				if !ok || !loggedIn[w.user] {
					continue
				}
				o, ok := cfg.LightOf(w.endpoint)
				if !ok {
					continue
				}
				r, _ := readActivityRow(rr)
				if n := w.n - w.s4 - w.s5; n >= 1 {
					f, l := rowSeconds(r)
					day, key := r.t.Format(record.DateLayout), fmt.Sprintf("%s|%s|%d|%d", w.user, o.Name, f, l)
					add(MetricFollowupLight, day, key, n)
					if cfg.Reset && r.authVia == "reset" {
						add(MetricFollowupResetSelf, day, key, n)
					}
				}
			}
		}
	}
	emit := func(day, name, key string, v float64) error {
		return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v})
	}
	for d := first; d.Before(to); d = d.AddDate(0, 0, 1) {
		day := d.Format(record.DateLayout)
		if len(hours[day]) == 0 {
			continue // 読んでいない日は値を出さない (0 と取り違えない)
		}
		if err := emit(day, MetricFollowupHours, "", float64(len(hours[day]))); err != nil {
			return err
		}
		for _, x := range []struct {
			name string
			m    map[string]float64
		}{{MetricFollowupParts, parts[day]}, {MetricFollowupTruncated, cut[day]}} {
			for _, k := range sortedFloatKeys(x.m) {
				if err := emit(day, x.name, k, x.m[k]); err != nil {
					return err
				}
			}
		}
		kept := map[string]bool{}
		for _, x := range []struct {
			name, dropped string
			starts        map[string]followupLogin
		}{{MetricFollowupLogins, MetricFollowupLoginsDropped, logins[day]}, {MetricFollowupResets, MetricFollowupResetsDropped, resets[day]}} {
			ls := make([]followupLogin, 0, len(x.starts))
			for _, l := range x.starts {
				ls = append(ls, l)
			}
			sort.Slice(ls, func(i, j int) bool {
				if ls[i].first != ls[j].first {
					return ls[i].first < ls[j].first
				}
				return ls[i].key < ls[j].key
			})
			if n := len(ls) - cfg.MaxLoginsPerDay; n > 0 {
				if err := emit(day, x.dropped, "", float64(n)); err != nil {
					return err
				}
				ls = ls[:cfg.MaxLoginsPerDay]
			}
			for _, l := range ls {
				if err := emit(day, x.name, l.key, float64(l.last)); err != nil {
					return err
				}
				kept[userOfKey(l.key)] = true
			}
		}
		for _, name := range []string{MetricFollowupHeavy, MetricFollowupLight, MetricFollowupFails, MetricFollowupResetSelf} {
			m := counts[name][day]
			for _, k := range sortedFloatKeys(m) {
				if err := emit(day, name, k, m[k]); err != nil {
					return err
				}
			}
		}
		for i, name := range []string{MetricFollowupRecordSince, MetricFollowupSignupSince} {
			if t, err := time.Parse(record.DateLayout, since[day][i]); err == nil {
				if err := emit(day, name, "", float64(t.Unix())); err != nil {
					return err
				}
			}
		}
		for _, u := range sortedKeys(prev[day]) {
			if !kept[u] {
				continue
			}
			v := float64(-1)
			switch p := prev[day][u]; {
			case p == "":
				v = 0
			case p != "?":
				if t, err := time.Parse(record.DateLayout, p); err == nil {
					v = float64(t.Unix())
				}
			}
			if err := emit(day, MetricFollowupPrev, u, v); err != nil {
				return err
			}
		}
	}
	if c.Sources == nil || len(seen) == 0 {
		return nil
	}
	list := make([]store.UserSourceSeen, 0, len(seen))
	for _, s := range seen {
		list = append(list, *s)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].User != list[j].User {
			return list[i].User < list[j].User
		}
		return list[i].Org < list[j].Org
	})
	return c.Sources.TouchUserSources(ctx, c.src.ID, list, c.SourceOptions)
}

// userOfKey は key の頭の <kind>:<id>。
func userOfKey(k string) string {
	for i := 0; i < len(k); i++ {
		if k[i] == '|' {
			return k[:i]
		}
	}
	return k
}

// followupWAFParts は、端末の形を読む設定 (marks の new_device) で signup_waf に足す部品。書かない設定では何も足さない (文は 1 文字も変わらない)。
//
// 決定 (ADR 0163 の 2 節): ログインの POST を、印のラベルの有無によらず残す。今までも残していた行 (登録・罠・印の付いたログイン・WAF で数える入口・見張る操作) には
// 印 sw_old を付け、その数の多い順に並べてから行の上限を当てる。上限で落ちるのは、必ず足したログインの行になる。
func followupWAFOld(labels []string, captures []string) (parse string, old string) {
	ls := append([]string(nil), labels...)
	sort.Strings(ls)
	parse = `| parse @message /"name":"(?<` + followupLabeled + `>(?:` + joinAlt(ls) + `))"/`
	return parse, coalesceAll(append(append([]string(nil), captures...), followupLabeled))
}

// coalesceAll は、どれかの列の値 (1 つの関数の引数の上限を超えるときは重ねる)。
func coalesceAll(all []string) string {
	if len(all) == 1 {
		return all[0]
	}
	var groups []string
	for len(all) > 0 {
		n := min(len(all), 10) // 1 つの関数の引数を 10 個までにする (Insights の上限)
		groups = append(groups, "coalesce("+joinComma(all[:n])+")")
		all = all[n:]
	}
	for len(groups) > 1 {
		n := min(len(groups), 10)
		groups = append([]string{"coalesce(" + joinComma(groups[:n]) + ")"}, groups[n:]...)
	}
	return groups[0]
}

func joinAlt(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += "|"
		}
		out += v
	}
	return out
}

func joinComma(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += ", "
		}
		out += v
	}
	return out
}

// followupDevice は signup_waf で端末の形を読む設定か (login_waf_risk のログインのパスを借りる)。
func followupDevice(c config.Checks) bool {
	return c.LoginFollowup.Device() && c.LoginWAFRisk.Enabled()
}

// followupProxy は signup_waf で踏み台の回線の印を読む設定か (ADR 0177)。
func followupProxy(c config.Checks) bool {
	return c.LoginFollowup.Proxy() && c.LoginWAFRisk.Enabled()
}

// followupAdded は、signup_waf の文が、今までは残さなかったログイン・再設定の行を足す設定か。足した行は、行の上限で先に落ちる。
func followupAdded(c config.Checks) bool { return followupDevice(c) || followupProxy(c) }

// proxyWAFParts は、踏み台の回線の印の部品。足すのは、印の付いたログインと再設定の要求だけ。書かない設定では空 (文は 1 文字も変わらない)。
//
// 決定 (ADR 0177): 再設定の口は、ほかの入口の正規表現と同じ字面にならないように括弧を 1 つ足す (名前だけが違う同じ parse を 2 度書くと、Insights は文を断る)。
func proxyWAFParts(c config.Checks) loginWAFParts {
	var out loginWAFParts
	if !followupProxy(c) {
		return out
	}
	var exact, prefix []string
	for _, l := range c.LoginFollowup.ProxyLabels {
		if strings.HasSuffix(l, ":") {
			prefix = append(prefix, l)
		} else {
			exact = append(exact, l)
		}
	}
	sort.Strings(exact)
	sort.Strings(prefix)
	var alts []string
	if len(exact) > 0 {
		alts = append(alts, "(?:"+joinAlt(exact)+`)"`)
	}
	out.parse = append(out.parse, `| parse @message /"name":"(?<`+followupProxied+`>`+joinAlt(append(alts, prefix...))+`)/`)
	entry := "ispresent(sw_login)"
	if es := c.LoginFollowup.ResetEntries; len(es) > 0 {
		bodies := make([]string, len(es))
		for i, e := range es {
			bodies[i] = entryBody(e, "")
		}
		out.parse = append(out.parse, "| parse sw_mp /(?i)^(?<"+followupReset+">(?:"+joinAlt(bodies)+`))(?:[?#].*)?$/`)
		out.fields = append(out.fields, "ispresent("+followupReset+") as "+followupResetCol)
		out.group = append(out.group, followupResetCol)
		entry = "(" + entry + " or ispresent(" + followupReset + "))"
	}
	out.filter = append(out.filter, "(ispresent("+followupProxied+") and "+entry+")")
	return out
}

// followupProxyDefOf は、印として読む物 (ラベルとログイン・再設定の口) の要約。違う部品は「分からない」(読み直さない)。
func followupProxyDefOf(c config.Checks) string {
	labels := append([]string(nil), c.LoginFollowup.ProxyLabels...)
	sort.Strings(labels)
	paths := append([]string(nil), c.LoginWAFRisk.LoginPaths...)
	sort.Strings(paths)
	resets := make([]string, 0, len(c.LoginFollowup.ResetEntries))
	for _, e := range c.LoginFollowup.ResetEntries {
		resets = append(resets, entryBody(e, ""))
	}
	sort.Strings(resets)
	return defOf([]string{joinComma(labels), joinComma(paths), joinComma(resets)})
}

// followupProxyStamp は、読んだ部品に残す、印の要約の行 (数の列 n を持たないので、ほかの読み手は読み飛ばす)。
func followupProxyStamp(c config.Checks, start time.Time) map[string]string {
	return map[string]string{"t": start.UTC().Format(partTimeLayout), followupProxyDef: followupProxyDefOf(c)}
}

// followupProxyOf は、行 r がログイン・再設定の、印の付いた要求を持つか (起点の名前の並び)。
func followupProxyOf(r map[string]string) []string {
	if !(num(r[followupProxyCount]) >= 1) {
		return nil
	}
	var out []string
	if flagOn(r[loginPostColumn]) {
		out = append(out, FollowupProxyLogin)
	}
	if flagOn(r[followupResetCol]) {
		out = append(out, FollowupProxyReset)
	}
	return out
}

// followupProxyRows は部品 1 つの行から、key (<送り元>|<分>|<起点>) → WAF が通した、印の付いた要求の数を作って out に足す。
// 今の設定の印を読んでいない部品なら、足さずに false。
func followupProxyRows(rows []map[string]string, def string, out map[string]float64) bool {
	if !slices.ContainsFunc(rows, func(r map[string]string) bool { return r[followupProxyDef] == def }) {
		return false
	}
	for _, raw := range rows {
		r, ok := readSignupWAFRow(raw)
		if !ok || r.ip == "" || raw["action"] != wafAllow {
			continue
		}
		for _, origin := range followupProxyOf(raw) {
			addFloatKey(out, riskMinuteKey(r.ip, r.t)+"|"+origin, math.Min(math.Floor(num(raw[followupProxyCount])), r.n))
		}
	}
	return true
}

// followupWAFDays は signup_waf の行から、日 → key (<送り元>|<分>|<端末の形>) → WAF が通したログインの POST の数を作る。
func followupWAFDays(rows []map[string]string) map[string]map[string]float64 {
	out := map[string]map[string]float64{}
	for _, raw := range rows {
		r, ok := readSignupWAFRow(raw)
		if !ok || r.ip == "" || r.ja4 == "" || !flagOn(raw[loginPostColumn]) || raw["action"] != wafAllow {
			continue
		}
		day := r.t.Format(record.DateLayout)
		if out[day] == nil {
			out[day] = map[string]float64{}
		}
		addFloatKey(out[day], riskMinuteKey(r.ip, r.t)+"|"+DeviceKey(r.ja4), r.n)
	}
	return out
}

// emitFollowupWAF は日 d の、端末の形と、読んだ部品の日の値を出す (login_followup が WAF の要る印を見る設定のときだけ)。
func (c *Collector) emitFollowupWAF(ctx context.Context, d time.Time, ja4 map[string]float64, emit func(day, name, key string, v float64) error) error {
	if !c.checks.LoginFollowup.NeedsWAF() || !c.checks.LoginWAFRisk.Enabled() {
		return nil
	}
	day := d.Format(record.DateLayout)
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, WAFSignupPartsQuery, d, d.AddDate(0, 0, 1))
	if err != nil {
		return err
	}
	proxied, def := map[string]float64{}, ""
	if followupProxy(c.checks) {
		def = followupProxyDefOf(c.checks)
	}
	for _, p := range spans {
		start := strconv.FormatInt(p.Start.Unix(), 10)
		if err := emit(day, MetricWAFFollowupParts, start, p.Length.Minutes()); err != nil {
			return err
		}
		if def != "" && followupProxyRows(p.Rows, def, proxied) {
			if err := emit(day, MetricWAFFollowupProxyRead, start, p.Length.Minutes()); err != nil {
				return err
			}
		}
		for _, r := range p.Rows {
			if r[wafLoginCut] == "1" {
				if err := emit(day, MetricWAFFollowupCut, start, 1); err != nil {
					return err
				}
				break
			}
		}
	}
	put := func(values map[string]float64, name, dropped string) error {
		keys := sortedFloatKeys(values)
		// 早い分から残す (ログインの成功も早い順に残すので、同じ側が残る)
		sort.SliceStable(keys, func(i, j int) bool { return minuteOfKey(keys[i]) < minuteOfKey(keys[j]) })
		if n := len(keys) - followupWAFTop; n > 0 {
			if err := emit(day, dropped, "", float64(n)); err != nil {
				return err
			}
			keys = keys[:followupWAFTop]
		}
		for _, k := range keys {
			if err := emit(day, name, k, values[k]); err != nil {
				return err
			}
		}
		return nil
	}
	if followupDevice(c.checks) {
		if err := put(ja4, MetricWAFFollowupJA4, MetricWAFFollowupDropped); err != nil {
			return err
		}
	}
	return put(proxied, MetricWAFFollowupProxy, MetricWAFFollowupProxyDropped)
}

// minuteOfKey は key (<送り元>|<分>|…) の分。読めなければ 0。
func minuteOfKey(k string) int64 {
	start := -1
	for i := 0; i < len(k); i++ {
		if k[i] != '|' {
			continue
		}
		if start < 0 {
			start = i + 1
			continue
		}
		v, _ := strconv.ParseInt(k[start:i], 10, 64)
		return v
	}
	return 0
}

// sourceOrgs は engine が渡す会社と国の表の型 (テストで差し替えないので、型をそのまま持つ)。
type sourceOrgs = *iporgs.Table
