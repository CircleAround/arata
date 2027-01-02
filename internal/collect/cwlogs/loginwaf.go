package cwlogs

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// login_waf_risk の材料 (ADR 0140 の 2 節)。
//
// 決定:
//   - Logs Insights のクエリの本数と読む範囲を増やさない。WAF の側は signup_waf のクエリに列を足し、アプリの側はクエリ A の部品の行から Go で作る (A の文は変えない)
//   - WAF の入口はメソッドとパスを 1 つの文字列 sw_mp にし、種類ごとに 1 つの parse で当てる (行ごとにメソッドが違うため)。メソッドは WAF で見えるもの (1.2 節)
//   - ログインの POST は、印のラベルの付いた行だけを残す (登録の行を行の上限で押し出さない)。そのため ambiguous の材料は、印の付いた POST の数だけ
//   - パスの利用者の ID は IP と組になるので、別の日の値 login_waf_path_users に分け、期限のある user_ip_metrics に置く (ADR 0131)。
//     重大度の材料 (login_waf_writes) は ID を持たないので、期限で消えても重大度は変わらない
//   - 結ぶのはチェックで行う (ソースは別々に読み進むので、収集の時に結ぶと片方だけ読んだ時を作り直せない。ADR 0106)
const (
	MetricLoginWAFPosts        = "login_waf_posts"         // key = <送り元>|<分の頭の UNIX 秒>。印のラベルの付いたログインの POST の数 (下限)
	MetricLoginWAFLabels       = "login_waf_labels"        // key = <送り元>|<分>|<ラベル>。ラベルごとの数
	MetricLoginWAFPostsDropped = "login_waf_posts_dropped" // key なし。loginWAFPostTop を超えて残さなかった組の数
	MetricLoginWAFWrites       = "login_waf_writes"        // key = <送り元>|<分>|<waf_paths の種類>|<action>。要求の数
	MetricLoginWAFPathUsers    = "login_waf_path_users"    // key = <送り元>|<分>|<waf_paths の種類>|<パスの利用者の ID>。通った要求の数 (user_in_path のときだけ)

	MetricLoginIDs        = "login_ids"         // key = <kind>:<id>|<送り元>|<最初の分の UNIX 秒>。ログインの成功。値はその行の最後の分 (UNIX 秒)
	MetricLoginIDsDropped = "login_ids_dropped" // key なし。max_logins_per_day を超えて残さなかった数
	MetricLoginWrites     = "login_writes"      // key = <kind>:<id>|<送り元>|<after_reset の種類>|<最初の分>|<最後の分>。通った書き込みの数 (送り元が読めなければ "-")
	MetricLoginHours      = "login_hours"       // key なし。その日のうち、ログインの材料 (A の部品) を読んだ時の数

	// loginWAFPostTop は 1 日に残す、印の付いたログインの POST の (送り元, 分) の数。
	loginWAFPostTop = 5000

	loginPostColumn = "lp"
	loginPathUser   = "wi"
)

// loginWAFColumns は waf_paths の種類 → signup_waf の印の列。
var loginWAFColumns = map[string]string{"account_update": "wu", "account_change": "wc", "withdraw": "wd", "email_confirm": "we"}

var wafActionPattern = regexp.MustCompile(`^[A-Z]{1,32}$`)

// loginWAFParts は signup_waf に足す部品。
type loginWAFParts struct {
	parse, filter, fields, group []string
}

// entryBody は入口 e の「<メソッド> <パス>」の正規表現 (前後の ^ と末尾は含まない)。capture があれば、パスの :id をその名前で捕獲する。
func entryBody(e config.Endpoint, capture string) string {
	parts := globParts(e.Path)
	if capture != "" {
		for i, s := range strings.Split(e.Path, "/")[1:] {
			if s == ":id" {
				parts[i] = `\/(?<` + capture + `>` + idSegment + `)`
			}
		}
	}
	ext := ""
	if e.AnyExtension {
		ext = extensionRegex
	}
	return methodRegex(e) + " " + uncaptureGroups(strings.Join(parts, "")) + ext + globTrailing(e.Path)
}

// loginWAFQueryParts は login_waf_risk の列。動かない設定では空 (クエリは 1 文字も変わらない)。
//
// all は、ログインの POST を印のラベルの有無によらず残すか (login_followup の new_device。ADR 0163 の 2 節)。false なら文は 1 文字も変わらない。
func loginWAFQueryParts(l config.LoginWAFRisk, all bool) loginWAFParts {
	var out loginWAFParts
	if !l.Enabled() {
		return out
	}
	const suffix = `(?:[?#].*)?$/`
	out.parse = append(out.parse, `| fields concat(method, " ", path) as sw_mp`,
		`| parse sw_mp /(?i)^(?<sw_login>POST `+uncaptureGroups(wafPathAlternation(l.LoginPaths))+")"+suffix)
	labels := append([]string(nil), l.Labels...)
	sort.Strings(labels)
	if all {
		out.filter = append(out.filter, "ispresent(sw_login)")
	} else {
		out.filter = append(out.filter, `(ispresent(sw_login) and @message like /"name":"(?:`+strings.Join(labels, "|")+`)"/)`)
	}
	out.fields = append(out.fields, "ispresent(sw_login) as "+loginPostColumn)
	out.group = append(out.group, loginPostColumn)
	var users []string
	for _, kind := range config.LoginWAFKinds {
		var alts []string
		for _, e := range l.WAFPaths.Entries(kind) {
			alts = append(alts, entryBody(e.Endpoint, ""))
			if e.UserInPath {
				name := "sw_u" + strconv.Itoa(len(users))
				users = append(users, name)
				out.parse = append(out.parse, "| parse sw_mp /(?i)^"+entryBody(e.Endpoint, name)+suffix)
			}
		}
		if len(alts) == 0 {
			continue
		}
		out.parse = append(out.parse, "| parse sw_mp /(?i)^(?<sw_"+kind+">"+strings.Join(alts, "|")+")"+suffix)
		out.filter = append(out.filter, "ispresent(sw_"+kind+")")
		out.fields = append(out.fields, "ispresent(sw_"+kind+") as "+loginWAFColumns[kind])
		out.group = append(out.group, loginWAFColumns[kind])
	}
	if len(users) > 0 {
		expr := users[0]
		if len(users) > 1 {
			// 1 つの関数の引数を 10 個までにする (Insights の上限)。種類ごとに 10 個までなので 2 段で足りる
			var groups []string
			for len(users) > 0 {
				n := min(len(users), 10)
				groups = append(groups, `coalesce(`+strings.Join(users[:n], ", ")+`)`)
				users = users[n:]
			}
			expr = groups[0]
			if len(groups) > 1 {
				expr = "coalesce(" + strings.Join(groups, ", ") + ")"
			}
		}
		out.fields = append(out.fields, expr+" as "+loginPathUser)
		out.group = append(out.group, loginPathUser)
	}
	return out
}

// signupWAFLong は signup_waf の文が上限を超えるときの説明 (config check・doctor が出す)。
func (c *Collector) signupWAFLong() string {
	if !c.signupWAFCovered() {
		return ""
	}
	if n := len(signupWAFQueryText(c.prof, c.checks)); n > ListedQueryLen {
		return fmt.Sprintf("source %s: the Logs Insights query %s is %d characters (at most %d): write fewer or shorter paths and labels in signup_waf, signup_waf_risk, trap_hit.waf_paths, login_waf_risk, login_followup (proxy_labels, reset_endpoints), user_watch.waf_actions or user_id_enumeration.query_ids",
			c.src.ID, WAFSignupPartsQuery, n, ListedQueryLen)
	}
	return ""
}

// loginWAFDays は signup_waf の行から、日 → key → 印の付いたログインの POST・書き込み・パスの利用者の ID を作る。labels は列 → ラベルの名前。
func loginWAFDays(rows []map[string]string, labels map[string]string) (posts map[string]map[string]*riskMinute, writes, users map[string]map[string]float64) {
	posts, writes, users = map[string]map[string]*riskMinute{}, map[string]map[string]float64{}, map[string]map[string]float64{}
	add := func(m map[string]map[string]float64, day, key string, n float64) {
		if m[day] == nil {
			m[day] = map[string]float64{}
		}
		m[day][key] = math.Min(m[day][key]+n, maxRequestCount)
	}
	for _, raw := range rows {
		r, ok := readSignupWAFRow(raw)
		if !ok || r.ip == "" {
			continue
		}
		day, key := r.t.Format(record.DateLayout), riskMinuteKey(r.ip, r.t)
		if flagOn(raw[loginPostColumn]) {
			var risky float64
			found := map[string]float64{}
			for col, name := range labels {
				if v := math.Min(math.Floor(num(raw[col])), r.n); v >= 1 {
					found[name] = v
					risky = math.Max(risky, v)
				}
			}
			if risky >= 1 {
				if posts[day] == nil {
					posts[day] = map[string]*riskMinute{}
				}
				m := posts[day][key]
				if m == nil {
					m = &riskMinute{labels: map[string]float64{}}
					posts[day][key] = m
				}
				m.risky = math.Min(m.risky+risky, maxRequestCount)
				for name, v := range found {
					addFloatKey(m.labels, name, v)
				}
			}
		}
		action := raw["action"]
		if !wafActionPattern.MatchString(action) {
			action = otherKey
		}
		for _, kind := range config.LoginWAFKinds {
			if !flagOn(raw[loginWAFColumns[kind]]) {
				continue
			}
			add(writes, day, key+"|"+kind+"|"+action, r.n)
			if id := raw[loginPathUser]; action == wafAllow && ValidUserID(id) {
				add(users, day, key+"|"+kind+"|"+id, r.n)
			}
		}
	}
	return posts, writes, users
}

// wafAllow は WAF が通した要求の action。
const wafAllow = "ALLOW"

// emitLoginWAF は日 day のログインの POST と書き込みの日の値を出す。
func (c *Collector) emitLoginWAF(day string, posts map[string]*riskMinute, writes, users map[string]float64, emit func(day, name, key string, v float64) error) error {
	keys := sortedKeys(posts)
	sort.SliceStable(keys, func(i, j int) bool { return posts[keys[i]].risky > posts[keys[j]].risky })
	if n := len(keys) - loginWAFPostTop; n > 0 {
		if err := emit(day, MetricLoginWAFPostsDropped, "", float64(n)); err != nil {
			return err
		}
		keys = keys[:loginWAFPostTop]
	}
	for _, k := range keys {
		if err := emit(day, MetricLoginWAFPosts, k, posts[k].risky); err != nil {
			return err
		}
		for _, l := range sortedFloatKeys(posts[k].labels) {
			if err := emit(day, MetricLoginWAFLabels, k+"|"+l, posts[k].labels[l]); err != nil {
				return err
			}
		}
	}
	for _, x := range []struct {
		name string
		m    map[string]float64
	}{{MetricLoginWAFWrites, writes}, {MetricLoginWAFPathUsers, users}} {
		for _, k := range sortedFloatKeys(x.m) {
			if err := emit(day, x.name, k, x.m[k]); err != nil {
				return err
			}
		}
	}
	return nil
}

// loginCovered はこのソースの A の行から、ログインの成功を読めるか。
func (c *Collector) loginCovered() bool {
	return c.checks.LoginWAFRisk.Enabled() && c.checks.ActivitySource(c.src.ID) && c.activityCovered() && activityAuth(c.prof)
}

func (c *Collector) activityLogin() bool {
	return c.selected[record.KindHTTPUserActivity] && c.loginCovered()
}

// loginSeen は A の行のログインの成功 1 つ (最初と最後の分)。
type loginSeen struct {
	user, ip string
	from, to time.Time
}

func (l loginSeen) key() string {
	return l.user + "|" + l.ip + "|" + strconv.FormatInt(l.from.Unix(), 10)
}

// loginInput は日ごとのログインの成功と書き込み。
type loginInput struct {
	logins map[string]map[string]loginSeen
	writes map[string]map[string]float64
}

func newLoginInput() *loginInput {
	return &loginInput{logins: map[string]map[string]loginSeen{}, writes: map[string]map[string]float64{}}
}

// add は A の行 1 つを数える。
// 決定: 再設定 (via=reset) の auth の行は、ログインの入口への POST ではないので数えない。状態の付いた利用者の書き込みも数える (見落とさない向き)。
func (in *loginInput) add(r activityRow) {
	day := r.t.Format(record.DateLayout)
	if r.auth != "" && r.authVia != "reset" && r.ip.IsValid() {
		if in.logins[day] == nil {
			in.logins[day] = map[string]loginSeen{}
		}
		l := loginSeen{user: r.auth, ip: r.ip.String(), from: r.t, to: r.tLast}
		if p, ok := in.logins[day][l.key()]; ok && p.to.After(l.to) {
			l = p
		}
		in.logins[day][l.key()] = l
	}
	if r.user == "" || len(r.after) == 0 {
		return
	}
	ip := "-"
	if r.ip.IsValid() {
		ip = r.ip.String()
	}
	if in.writes[day] == nil {
		in.writes[day] = map[string]float64{}
	}
	for k, v := range r.after {
		key := fmt.Sprintf("%s|%s|%s|%d|%d", r.user, ip, k, r.t.Unix(), r.tLast.Unix())
		in.writes[day][key] = math.Min(in.writes[day][key]+v, maxRequestCount)
	}
}

// emitLogins は [from, to) の、部分の行のある日の login_ids と login_writes を出す。
func (c *Collector) emitLogins(ctx context.Context, from, to time.Time, in *loginInput, sink collect.RecordSink) error {
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		_, hours, err := c.Parts.Parts(ctx, c.src.ID, ActivityPartsQuery, d, d.AddDate(0, 0, 1))
		if err != nil {
			return err
		}
		if hours == 0 {
			continue // 読んでいない日は値を出さない (0 と取り違えない)
		}
		day := d.Format(record.DateLayout)
		emit := func(name, key string, v float64) error {
			return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v})
		}
		if err := emit(MetricLoginHours, "", float64(hours)); err != nil {
			return err
		}
		m := in.logins[day]
		keys := sortedKeys(m)
		sort.SliceStable(keys, func(i, j int) bool { return m[keys[i]].from.Before(m[keys[j]].from) })
		if n := len(keys) - c.checks.LoginWAFRisk.MaxLoginsPerDay; n > 0 {
			if err := emit(MetricLoginIDsDropped, "", float64(n)); err != nil {
				return err
			}
			keys = keys[:c.checks.LoginWAFRisk.MaxLoginsPerDay]
		}
		for _, k := range keys {
			if err := emit(MetricLoginIDs, k, float64(m[k].to.Unix())); err != nil {
				return err
			}
		}
		for _, k := range sortedFloatKeys(in.writes[day]) {
			if err := emit(MetricLoginWrites, k, in.writes[day][k]); err != nil {
				return err
			}
		}
	}
	return nil
}
