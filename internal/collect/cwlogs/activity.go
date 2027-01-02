package cwlogs

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// クエリ A (user_activity。ADR 0098 の 5 節)。有効でない利用者 (state) の要求 (2 節の印 S)、ふつうの利用者の活動 (4 節の user_last_seen と印 D)、
// signup の行 (3 節の sources) を、時の単位で続きから読む。
//
//	A: <1 段目 (request_id のまとめ。bin(1h) を t に、最初の行の時刻を rl_first (ミリ秒) に。signup の組も 1 段目で取る)>
//	   | filter not ispresent(by_id) | filter not ispresent(<signup の by>)
//	   | parse rl_signup (作った種類と ID) | fields coalesce(user_id, 作った ID) | filter ispresent(...)
//	   | fields coalesce(user_state, 作った ID) as a_m (印のある要求) | fields concat(method, " ", status) | parse (通った印)
//	   | stats count(*), count(a_m) as a_mark, min(rl_first) as a_t, count(通った 2xx), count(通った 3xx)
//	     by t, ip, 利用者 (user_kind・user_id)、state、作った種類と ID、経路
//	   | sort a_mark desc | limit 10000
//
// 決定 (ADR 0098 の実装の 2 段目):
//   - 通った = 2xx、または GET・HEAD 以外の 3xx (ADR 0087 の 7 節の裏返し)。メソッドとステータスを 1 つの文字列にして 1 つの parse で決める。
//     ステータスの無い要求は通っていない側に数える (見落とす向き。数は requests_complete に出る)
//   - state の付いた要求も、作った ID も、ログ由来の値なので、key に置く前に Go の規則 (ValidUserKind・ValidUserID・ValidUserState) で確かめ直す
//   - 利用者ごとの日の値は states にある状態だけを残す (ignore_states と、どちらにも無い状態は状態ごとの数だけ)。
//     日ごとに、通った数・数の多い順に inactiveStoreTop まで (超えた数は inactive_dropped)
//   - 登録は (日, 作った種類と ID) で 1 回に数え (同じ ID の行が 2 つの要求に出ても 1 件)、最初の時刻と送り元を使う。by の付いた登録は数えない
//
// 決定 (3 段目の前半。user_last_seen と D):
//   - 軸を (1 分, …) から (時, 送り元, 利用者, …) に変え、state の付いていない利用者の要求も行にする (user_last_seen に要る)。
//     1 分は、2 段目の min(rl_first) (エポックのミリ秒) から Go で取る。2 段目では earliest / latest は使えず、min / max は数でない値で null になる
//     (cwlogstest.Sim の注記。2026-11-28 に確かめた事実) ので、時刻は 1 段目の min(@timestamp) を数のまま渡す
//   - 行の上限に当たったとき落ちるのは並べ替えの下の側。印のある要求 (state・登録) の数 a_mark の多い順にして、ふつうの利用者の行から落とす。
//     落ちた利用者の last_date は進まない (休眠と誤る向き)。切れた時のある日は activity_truncated_hours に残す
//   - 時を読んだら、部分の行に置く前に、その時のふつうの利用者 (state なし。by の要求は 1 段目の後で外してある) で user_last_seen を進め、
//     その日より前の最後の活動の日 (a_prev) と表の始まりの日 (a_since) を行に書き添える。日の値を何度作り直しても、D は書き添えた値から決まる
const (
	// ActivityPartsQuery は A の名前 (部分の行のクエリの名前)。
	ActivityPartsQuery = "user_activity"
	// activityHits は A の件数の列。
	activityHits = "a_n"
	// inactiveStoreTop は日ごとに残す、states にある利用者の数。signupIDsTop は残した送り元ごとに残す、作った ID の数。
	inactiveStoreTop = 500
	signupIDsTop     = 20
)

// user_inactive_access の日の値 (From は http_user_activity)。
const (
	MetricInactiveRequests = "inactive_requests" // key = <kind>:<id>|<state>。states にある状態の要求の数
	MetricInactivePassed   = "inactive_passed"   // key = <kind>:<id>|<state>。そのうち通った数
	// MetricInactivePassedExempt は key = <kind>:<id>|<state>。通った数のうち、除外の入口 (passed_exempt) に当たった数 (ADR 0105。1 以上のときだけ)
	MetricInactivePassedExempt = "inactive_passed_exempt"
	// MetricInactivePassedRelogin は key = <kind>:<id>|<state>。通った数のうち、除外の分を引いた残りで、外部の ID の連携で入り直した後の数 (relogin。ADR 0123。1 以上のときだけ)
	MetricInactivePassedRelogin = "inactive_passed_relogin"
	MetricInactiveFirst         = "inactive_first"          // key = <kind>:<id>|<state>|<送り元>。その日の最初の要求の時刻 (UNIX 秒) と送り元
	MetricInactiveStates        = "inactive_state_requests" // key = state。state ごとの要求の数 (ignore_states と、どちらにも無い状態を含む)
	MetricInactiveDropped       = "inactive_dropped"        // key なし。inactiveStoreTop を超えて残さなかった利用者の数
	MetricActivityHours         = "activity_hours"          // key なし。その日のうち、A の部品を読んだ時の数 (0〜24。15 分の部品が 1 つでもあれば 1)
	// D (休眠。ADR 0098 の 2 節・4 節)
	MetricInactiveSignals        = "inactive_signals"         // key = 印の組 (今は D)。その日に、その組だけを持った利用者の数 (報告しない組の数。組み合わせを見直す材料)
	MetricInactiveDormantUnknown = "inactive_dormant_unknown" // key なし。D が分からなかった利用者の数 (始まりの日から dormant_days が過ぎていない、前の日が分からない)
	MetricLastSeenSince          = "user_last_seen_since"     // key なし。user_last_seen の始まりの日 (UNIX 秒)
	MetricActivityTruncated      = "activity_truncated_hours" // key なし。A が行の上限に当たった時の数 (その日の D は少なめ・誤りうる)
	// R・N と、X をチェックの側で決める候補 (ADR 0098 の 2 節。3 段目の後半)
	MetricSignalUsers = "inactive_signal_users" // key = <kind>:<id>|<組>。R のある利用者と N+D の利用者。値は印の時刻 (UNIX 秒。R は再設定、N は戻った最初の要求)
	MetricSignalIPs   = "inactive_signal_ips"   // key = <kind>:<id>|<reset か use>|<送り元>。候補の再設定と利用の送り元 (X の材料)。値は時刻 (UNIX 秒)
	// MetricSignalIPWide は key = <kind>:<id>|<reset か use>|<送り元>。その送り元の時の、その利用者の広い送り元 (/16・/32) の数 (X の multi_source の材料。ADR 0099 の 6 節)。
	// user_multi_source も同じソースを読むときだけ、3 以上のときだけ出す
	MetricSignalIPWide  = "inactive_signal_ip_wide"
	MetricSignalPrev    = "inactive_signal_prev"    // key = <kind>:<id>。D の候補の前回の活動の日 (UNIX 秒。記録なしは 0)
	MetricSignalDropped = "inactive_signal_dropped" // key なし。inactiveStoreTop を超えて残さなかった候補の数
	MetricResetIPs      = "inactive_reset_ips"      // key = 送り元。reset_window の中で 2 つ以上の id を再設定した送り元と、その最大の id の数 (X の材料)
	// MetricSignalAfter は key = <kind>:<id>|<writes か after_reset の種類>。R の候補の、再設定の後 reset_window の中の通った書き込みの数と、入口の種類ごとの数 (ADR 0107 の 4 節)。
	// after_reset を書いたときだけ、書いた種類と writes を (0 も) 出す。行の最初と最後の分で窓と重ねた概数
	MetricSignalAfter = "inactive_signal_after"
	// MetricSignalAfterGroup は key = <kind>:<id>|<アカウントの変更の種類>|<送り元のまとまり>。R の候補の、再設定の後 reset_window の中の
	// アカウントの変更 (email_change・password_change・link_change・account_update。after_reset に書いた種類だけ) の、送り元のまとまりごとの通った要求の数 (1 以上のときだけ。ADR 0115)。
	// まとまりは IPv4 の /24、IPv6 の /64、中継の出口は "relay:<事業者>" (ipranges.SourceGroup)。日の値は長く残るので IP は書かない
	MetricSignalAfterGroup = "inactive_signal_after_group"
)

// 時を読んだときに部分の行に書き添える列 (ADR 0098 の 4 節)。
const (
	activityPrev  = "a_prev"  // その日より前の最後の活動の日 (YYYY-MM-DD)。記録なしは ""、分からなければ "?"
	activitySince = "a_since" // user_last_seen の始まりの日
	// 利用者の登録の日 (残っていなければ "") と、登録の日を全部残し始めた日 (login_followup の dormant を、登録の行を読むソースに書いた時だけ)
	activitySignup      = "a_reg"
	activitySignupSince = "a_regs"
	activityTrunc       = "a_trunc" // その時が行の上限に当たった ("1")
)

// signup の行で数える形の日の値 (From は http_signup。窓の値は signup.go と同じ名前)。
const (
	MetricSignupWindowIDs = "signup_window_ids" // key = <送り元>|<kind>:<id>。残した送り元の、その日に作った ID と時刻 (UNIX 秒。最大 signupIDsTop)
	MetricSignupWindowVia = "signup_window_via" // key = <送り元>|<経路>。残した送り元の、その日の経路ごとの数 (経路が無ければ空)
	// MetricSignupWindowUse は key = <送り元>|<kind>:<id>|<利用の送り元>。残した ID の、同じ日の登録の後の最初の利用の送り元と時刻 (UNIX 秒。利用が無ければ出さない)。
	// 決定 (3 段目の後半): 同じ日の A の行だけで見る (日をまたいで追わない)
	MetricSignupWindowUse = "signup_window_use"
	// MetricSignupIDs は key = <kind>:<id>|<送り元>。その日に作った ID の最初の登録の時刻 (UNIX 秒)。束の送り元に限らず全部 (signup_waf_risk の材料。ADR 0106 の追記)。
	// 決定: signup_waf_risk.labels か user_id_enumeration.hourly.new_user_min_distinct (ADR 0164) を書いたときだけ出す (opt-in)。1 日 signupIDsDayTop まで (早い順)。超えた数は signup_ids_dropped
	MetricSignupIDs        = "signup_ids"
	MetricSignupIDsDropped = "signup_ids_dropped" // key なし
	// MetricSignupIDsDays は key なし。その日の signup_ids を書いた印 (1 = 全部、2 = 上限で切れた)。新しい利用者の線 (ADR 0164) を書いたときだけ出す。
	// 登録の 0 件と、貯めていない日を分けるため
	MetricSignupIDsDays = "signup_ids_days"
)

// signupIDsDayTop は signup_ids に 1 日に残す ID の数。
const signupIDsDayTop = 5000

// 通った印 (a_ok は 2xx、a_pr は GET・HEAD 以外の 3xx)。
const passedPattern = `^(?:(?:GET|HEAD) 3\d\d|\S+ (?<a_pr>3\d\d)|\S+ (?<a_ok>2\d\d))$` // #nosec G101 -- 名前に pass を含むだけの、ステータスの形を見る正規表現で、秘密の値ではない

// writesPattern は通った書き込みの印 (a_w。ADR 0107 の 7 節)。
const writesPattern = `^(?:POST|PUT|PATCH|DELETE) (?<a_w>[23]\d\d)$`

// 弾いたパス (request.rejected_paths。ADR 0122) を書いたときの、通った印と書き込みの印。a_ms の末尾に、弾いたパスに当たった要求だけ "/" が付く。
// 決定: 外すのは 3xx だけ。2xx は当たっても通ったまま (本物を隠さない)。
const (
	passedRejectPattern = `^(?:(?:GET|HEAD) 3\d\d|\S+ (?<a_pr>3\d\d)|\S+ (?<a_ok>2\d\d)\/?)$` // #nosec G101 -- 名前に pass を含むだけの、ステータスの形を見る正規表現で、秘密の値ではない
	writesRejectPattern = `^(?:POST|PUT|PATCH|DELETE) (?<a_w>3\d\d|2\d\d\/?)$`
)

// rejectedRegex は、弾いたパスのどれかに全体が当たれば a_rj に先頭の "/" を捕獲する正規表現 (passed_exempt と同じ glob)。
func rejectedRegex(prefix string, globs []string) string {
	bodies := make([]string, len(globs))
	for i, g := range globs {
		bodies[i] = uncaptureGroups(flagBody(prefix, g))
	}
	body := bodies[0]
	if len(bodies) > 1 {
		body = "(?:" + strings.Join(bodies, "|") + ")"
	}
	return `^(?<a_rj>\/)` + body
}

// ActivityQuery は A。state も signup の行も読まない設定、送り元を取り出さない設定では誤り。
// state を読む設定では、ふつうの利用者の要求も行にする (user_last_seen)。signup の行だけを読む設定では、登録の要求だけを行にする。
// exempt は user_inactive_access.passed_exempt (ADR 0105。state を読む設定でだけ使う)。空なら A は規則の無いときと 1 文字も変わらない。
//
// 決定 (ADR 0105): 除外は Insights の中で数える (入口ごとの件数を持ち帰って Go で分けない)。
//   - 1 段目で、規則ごとにパスの印 ix<i> を付ける (endpoint_abuse と同じ glob の印。全体一致で、問い合わせと # の後は見ない)
//   - 2 段目で「通った印 (a_ok・a_pr) の数字、メソッド、state、印の並び」を 1 つの文字列にし、規則の和の 1 つの parse で a_ex を決める。
//     1 つの要求は、いくつの規則に当たっても 1 回だけ数える (count(a_ex) as a_n_ex)。通っていない要求は除外に数えない
//   - パスを集計の軸に足すと、ふつうの利用者の行までパスの数だけ増え、行の上限に当たる。除外の数だけを列にする
func ActivityQuery(p Profile, exempt []config.PassedExempt) (MergedQuery, error) {
	return ActivityQueryWith(p, exempt, config.AfterReset{})
}

// ActivityQueryWith は after_reset (ADR 0107 の 4 節・7 節。state を読む設定でだけ使う) の列も足した A。after が空なら ActivityQuery と同じ。
//
// 決定 (ADR 0107 の 7 節):
//   - 書き込み (a_n_w) は、通った (2xx、GET・HEAD 以外の 3xx) POST・PUT・PATCH・DELETE の要求の数。メソッドを並べて書く (Insights の parse が否定の先読みを受けるかを確かめていない)
//   - 入口の種類ごとの数 (a_n_<種類>) は、passed_exempt と同じ「1 段目でパスの印、2 段目で通った数字・メソッド・印の並びの 1 つの parse」で数える。通った要求だけ
//   - 最後の時刻は列にしない。行 (時, 送り元, 利用者) の最初と最後の分 (a_t・a_t2) で窓と重ねる (見落とさない向き。approx)
//
// 決定 (ADR 0122): ソースに request.rejected_paths があれば、当たった 3xx を通った印 (a_pr) と書き込みの印 (a_w) から外す。
//   - 通った印を使う列 (a_n_pr・a_n_ex・a_n_w・a_n_<種類>) のすべてに効く。書かなければ A は 1 文字も変わらない
//   - 長さの上限に近い設定にも入るよう、書いたときだけ、意味の同じ短い形にする: パスの印の中のグループに名前を付けず、同じパスの印は 1 つの列を共有する
//   - 弾いたパスは 2 段目で、1 段目が作った path の列を読む (1 段目に印の列を足すより短い)
func ActivityQueryWith(p Profile, exempt []config.PassedExempt, after config.AfterReset) (MergedQuery, error) {
	return activityQueryWatch(p, exempt, after, nil, false, false, false, false)
}

// activityQueryWatch は、見張る利用者の ID (user_watch。ADR 0144 の 2 節) を印 (a_m) に足した A。watch が空なら ActivityQueryWith と同じ文。
//
// contention は再設定を取り合いで見る設定か (ADR 0150)。false なら文は 1 文字も変わらない。true なら、ログインの失敗の相手 (a_fid) の列を足し、
// 長さの上限に収めるため、意味の同じ短い形にする:
//   - 後ろで使わない 1 段目の集計と値の突き合わせを落とす (dropUnused)
//   - 問い合わせと # の後ろを落としたパスを先に 1 度だけ作り、入口の印はそれに当てる (Profile.compact)
//   - 「通った数字とメソッド」の列を種類の間で共有し、途中の列の名前を短くする
//
// byWrite は書き込みの口の軸と列 (write_repeat。ADR 0151。writerepeat.go) を足すか。false なら文は 1 文字も変わらない。state を読む設定でだけ使う。
//
// relogin は、通った要求の最初の時刻の列 (a_tp) を足すか (ADR 0160)。false なら文は 1 文字も変わらない。state と auth を読む設定でだけ使う。
func activityQueryWatch(p Profile, exempt []config.PassedExempt, after config.AfterReset, watch []string, contention, byWrite, anon, relogin bool) (MergedQuery, error) {
	r := p.req
	if r == nil || r.userPrelude == "" {
		return MergedQuery{}, errors.New("user_activity: the source does not read request.user_id")
	}
	state, signup, trap := r.hasUserField("user_state"), len(r.signupFields) > 0, len(r.trapFields) > 0
	if !state && !signup && !trap {
		return MergedQuery{}, errors.New("user_activity: the source reads none of user_state, request.signup and request.trap")
	}
	need := []string{"ip"}
	if state {
		need = append(need, "method", "status")
	}
	for _, f := range need {
		if !p.Has(f) {
			return MergedQuery{}, fmt.Errorf("user_activity: the source does not extract %s", f)
		}
	}
	signupBy := signup && containsStr(r.signupFields, "signup_by_id")
	auth := activityAuth(p)
	contention = contention && auth // 再設定と失敗の相手を読まないソースでは、今までの文のまま
	p.compact = contention
	var extra []string
	if signup {
		extra = append(extra, "latest("+rlValid+"signup) as "+rlPrefix+"signup")
		if signupBy {
			extra = append(extra, "latest("+rlValid+"signup_by) as "+rlPrefix+"signup_by")
		}
	}
	if !state {
		exempt, after = nil, config.AfterReset{}
	}
	// 番号の無い書き込みも残す形 (ADR 0154) は、口の軸と列を write_repeat と共有する
	anon = anon && state && p.Has("path")
	byWrite = (byWrite || anon) && state && p.Has("path")
	var rejected []string
	if state {
		rejected = r.rejected
	}
	// 短い形 (rejected_paths を書いたときと、取り合いの見方): 印を共有し、短い名前にする
	short := len(rejected) > 0 || contention
	flag := flagRegex
	if short {
		flag = flagRegexShort
	}
	var marks0 []mark
	for i, e := range exempt {
		glob := e.Path
		marks0 = append(marks0, mark{exemptMark(i), func(name string) string { return flag(name, p.StripPrefix, glob) }})
	}
	for _, kind := range after.Kinds() {
		for i, e := range after.Endpoints(kind) {
			marks0 = append(marks0, mark{afterMark(kind, i), func(name string) string { return endpointFlag(name, p.StripPrefix, e, short) }})
		}
	}
	col := func(name string) string { return name } // 印の名前 → 2 段目で読む列
	if short {
		// 共有した印の列は ix0, ix1, … の短い名前にする (名前は 1 つの印につき 4 度出る。結果の行には出ない。ADR 0123)
		uniq, of := shareMarks(marks0)
		names := map[string]string{}
		marks0 = nil
		for i, m := range uniq {
			names[m.name] = exemptMark(i)
			marks0 = append(marks0, mark{exemptMark(i), m.re})
		}
		col = func(name string) string { return names[of[name]] }
	}
	var b strings.Builder
	b.WriteString(p.head(p.partAxis(), "t", "", marks0, false, true, true, noPaths, extra...))
	if r.hasUserField("by_id") {
		b.WriteString("\n| filter not ispresent(by_id)")
	}
	if signupBy {
		b.WriteString("\n| filter not ispresent(" + rlPrefix + "signup_by)")
	}
	group := []string{"t", "ip"}
	var present, marks []string
	if state {
		group, present, marks = append(group, "user_kind", "user_id", "user_state"), append(present, "user_id"), append(marks, "user_state")
	}
	if auth {
		// 成功の auth の相手と手段 (R・N の材料)。値の形はクエリの中でも絞る。by の付いた auth (代わりの操作) は数えない
		if r.hasAuthField("auth_by_id") {
			b.WriteString("\n| filter not ispresent(auth_by_id)")
		}
		via, viaPat := "", ""
		if r.hasAuthField("auth_via") {
			via, viaPat = `coalesce(auth_via, ""), " ", `, "(?<a_avia>"+authViaPattern+")?"
		}
		b.WriteString("\n| fields concat(coalesce(auth_result, \"\"), \" \", " + via + "coalesce(auth_kind, \"\"), \" \", coalesce(auth_id, \"\")) as a_au")
		pat := "^success " + viaPat
		if viaPat != "" {
			pat += " "
		}
		b.WriteString("\n| parse a_au /" + pat + "(?<a_akind>" + userKindPattern + ") (?<a_aid>" + userIDPattern + ")$/")
		group, present = append(group, "a_akind", "a_aid"), append(present, "a_aid")
		if viaPat != "" {
			group = append(group, "a_avia")
		}
		if contention {
			// 失敗の相手は、成功の列と別の列にする (列を混ぜると、設定を戻した後や古い版が成功と読む)。none (利用者を引けなかった) は行にしない
			fvia := ""
			if viaPat != "" {
				fvia = "[a-z_]* "
			}
			b.WriteString("\n| parse a_au /^failure " + fvia + "(?<a_fid>\\S+ " + notNonePattern + ")$/")
			group, present = append(group, "a_fid"), append(present, "a_fid")
		}
	}
	if signup {
		b.WriteString("\n| parse " + rlPrefix + "signup /^(?<a_skind>" + userKindPattern + ") (?<a_sid>" + userIDPattern + ")$/")
		group, present, marks = append(group, "a_skind", "a_sid"), append(present, "a_sid"), append(marks, "a_sid")
		if containsStr(r.signupFields, "signup_via") {
			group = append(group, "signup_via")
		}
	}
	if trap {
		// 罠の当たり (ADR 0106 の 1 節)。当たった要求だけ行が割れる (ふつうの要求ではどれも null)。印に数え、行の上限で落ちない側に置く
		group = append(group, "trap_result", "trap_name", "trap_kind", "trap_id", "trap_reason")
		present, marks = append(present, "trap_name"), append(marks, "trap_name")
	}
	// 罠の lock と凍結の行の突き合わせ (ADR 0106 の 2 節の lock_without_suspension)。凍結の行は罠の当たった要求では 1 つなので、行はほぼ割れない。
	// 読んだ部品の印は annotateActivity が書き添える (凍結の行の数の列は、0 件なら結果の行に無い)
	trapSusp := trap && len(r.suspFields) > 0
	if trapSusp {
		group = append(group, "susp_action", "susp_by_kind")
	}
	if auth {
		marks = append(marks, "a_aid") // 成功の auth の行も、ふつうの利用者の行より先に残す (R・N の材料)
	}
	if m := watchMark(watch); state && m != "" {
		b.WriteString(m)
		marks = append(marks, "a_uw") // 見張る利用者の行も先に残す (ADR 0144)
	}
	keep := present[0]
	if len(present) > 1 {
		b.WriteString("\n| fields coalesce(" + strings.Join(present, ", ") + ") as a_any")
		keep = "a_any"
	}
	keep = "ispresent(" + keep + ")"
	if anon {
		keep += anonWriteCond // 番号の無い書き込みも残す (送り元の単位。今までの読み手には stripAnonSpans で渡さない)
	}
	b.WriteString("\n| filter " + keep)
	mark := marks[0]
	if len(marks) > 1 {
		b.WriteString("\n| fields coalesce(" + strings.Join(marks, ", ") + ") as a_m")
		mark = "a_m"
	}
	aggs := []string{"count(*) as " + activityHits, "count(" + mark + ") as a_mark", "min(" + rlFirst + ") as a_t"}
	if auth || trap {
		aggs = append(aggs, "max("+rlFirst+") as a_t2")
	}
	if contention {
		aggs = append(aggs, "count(a_fid) as a_n_f")
	}
	if trapSusp {
		aggs = append(aggs, "sum("+rlSuspLines+") as "+activitySuspLines)
	}
	if state {
		okRegex, writes, rejectMark := passedPattern, writesPattern, ""
		if len(rejected) > 0 {
			b.WriteString("\n| parse path /" + rejectedRegex(p.StripPrefix, rejected) + "/")
			okRegex, writes, rejectMark = passedRejectPattern, writesRejectPattern, `, coalesce(a_rj, "")`
		}
		b.WriteString("\n| fields concat(method, \" \", status" + rejectMark + ") as a_ms\n| parse a_ms /" + okRegex + "/")
		aggs = append(aggs, "count(a_ok) as a_n_ok", "count(a_pr) as a_n_pr")
		if relogin && auth {
			// 通った要求 (a_ok か a_pr のある行) の最初の時刻。0 を掛けたステータスを足し、通らなかった要求を null にして min から外す
			// (2027-01-01 に本物の Insights で確かめた。通った要求の無い組では列が無い。ADR 0160)
			aggs = append(aggs, "min("+rlFirst+"+0*coalesce(a_ok,a_pr)) as "+activityFirstPassed)
		}
		if len(exempt) > 0 {
			b.WriteString(exemptLines(exempt, col))
			aggs = append(aggs, "count(a_ex) as "+activityExempt)
		}
		if !after.IsZero() {
			b.WriteString("\n| parse a_ms /" + writes + "/")
			aggs = append(aggs, "count(a_w) as "+activityWrites)
			passed := statusMethodExpr + `, " "`
			if contention {
				b.WriteString("\n| fields concat(" + passed + ") as a_pm")
				passed = "a_pm"
			}
			for i, kind := range after.Kinds() {
				b.WriteString(afterLines(kind, after.Endpoints(kind), col, passed, contention, i))
				capt := afterCapture(kind)
				if contention {
					capt = "a_c" + strconv.Itoa(i)
				}
				aggs = append(aggs, "count("+capt+") as "+AfterCol(kind))
			}
		}
		if byWrite {
			// 口の軸と列は最後に足す (今の列と軸の並びを変えない)。書き込みでない要求では口が無く、行は割れない
			lines, cols, axis := writeKeyLines()
			b.WriteString(lines)
			aggs, group = append(aggs, cols...), append(group, axis)
		}
	}
	b.WriteString("\n| stats " + strings.Join(aggs, ", ") + " by " + strings.Join(group, ", "))
	order := "a_mark"
	if contention {
		// 印のある行 → 失敗の行 → ふつうの行の順に残す (失敗が多くても、再設定の成功の行を押し出さない)
		b.WriteString("\n| fields coalesce(a_mark, 0) * 1000000 + coalesce(a_n_f, 0) as a_rk")
		order = "a_rk"
	}
	b.WriteString("\n| sort " + order + " desc\n| limit " + fmt.Sprint(MaxRows))
	text := b.String()
	if contention {
		text = dropUnused(text)
	}
	out := MergedQuery{Name: ActivityPartsQuery, Query: text, Metrics: []string{MetricInactiveRequests, MetricSignupWindowMax}, Bin: p.binName("t")}
	if byWrite {
		// 口の列を読んだ部品の印 (口の無い時と、口を読んでいない旧い部品を分ける)
		out.Stamp = map[string]string{activityWriteRead: "1"}
	}
	if anon {
		// 番号の無い書き込みも読んだ部品の印 (印の無い旧い部品は、送り元の単位では「読んでいない時」)
		if out.Stamp == nil {
			out.Stamp = map[string]string{}
		}
		out.Stamp[activityIPRead] = "1"
	}
	if contention {
		// 行の無い部品も「この見方で読んだ」と言えるように、部品ごとの印の行を残す。relogin が見る連携の印も添える (無いと「読んでいない」になる)
		if out.Stamp == nil {
			out.Stamp = map[string]string{}
		}
		out.Stamp[activityContentionRead] = contentionReadMark(after)
		if len(after.LinkChange) > 0 {
			out.Stamp[activityLinkRead] = linkReadMark(after.LinkChange)
		}
	}
	return out, nil
}

// activitySuspLines は A の、凍結の行の数の列 (罠と凍結の両方の行を読むソースだけ。ADR 0106 の 2 節)。
const activitySuspLines = "a_susp_lines"

// activitySuspRead は、凍結の行を読んだ A の部品の、罠の当たりの行に書き添える印 ("1"。annotateActivity)。
// 決定 (2026-12-10): Insights は 0 件の数 (count・sum) を "0" でなく列なしで返すので、列の有無では「凍結の行を読んでいない旧い部品」と「凍結の行が 0」を見分けられない。
const activitySuspRead = "a_susp_read"

// activityExempt は A の、除外の入口 (passed_exempt) に当たって通った要求の数の列 (ADR 0105)。
const activityExempt = "a_n_ex"

// activityFirstPassed は A の、通った要求の最初の時刻の列 (relogin を書いたときだけ。通った要求の無い行には無い。ADR 0160)。
const activityFirstPassed = "a_tp"

// activityWrites は A の、通った書き込みの要求の数の列 (ADR 0107 の 4 節)。
const activityWrites = "a_n_w"

// AfterCol は A の、after_reset の種類 kind の入口への通った要求の数の列。
func AfterCol(kind string) string { return "a_n_" + kind }

// afterCapture は種類 kind の 2 段目の印。
func afterCapture(kind string) string { return "a_r_" + kind }

// afterMark は種類 kind の i 番目の入口のパスの印。
func afterMark(kind string, i int) string { return "ar_" + kind + "_" + fmt.Sprint(i) }

// notNonePattern は none でない ID (値の形は 1 段目の parse が確かめている)。
const notNonePattern = `(?:\S{1,3}|\S{5,}|[^n]\S{3}|n[^o]\S\S|no[^n]\S|non[^e])`

// statusMethodExpr は「通った数字か -」とメソッド (種類の印の頭)。取り合いの見方では 1 つの列にして種類の間で共有する。
const statusMethodExpr = `coalesce(a_ok, a_pr, "-"), " ", coalesce(method, "")`

// maxFlatFlags は、取り合いの見方 (短い形) で、入れ子にせずに a_pm と並べる印の数 (concat の引数は 10 個まで。1 つは a_pm)。
const maxFlatFlags = 9

// afterLines は、2 段目で種類 kind の入口に当たって通った要求に印を付ける行 (exemptLines と同じ形。state は見ない)。
// 入口は config.MaxResetEndpoints (10) までなので、内側の concat の引数は上限に収まる。
func afterLines(kind string, eps []config.Endpoint, col func(string) string, passed string, short bool, n int) string {
	raw, capt := "a_rs_"+kind, afterCapture(kind)
	if short {
		raw, capt = "a_s"+strconv.Itoa(n), "a_c"+strconv.Itoa(n)
	}
	var flags, alts []string
	for i, e := range eps {
		flags = append(flags, `coalesce(`+col(afterMark(kind, i))+`, "-")`)
		alts = append(alts, methodRegex(e)+" "+strings.Repeat(".", i)+`\/`+strings.Repeat(".", len(eps)-1-i))
	}
	flag := strings.Join(flags, ", ")
	if len(flags) > 1 && (!short || len(flags) > maxFlatFlags) {
		flag = "concat(" + flag + ")"
	}
	return "\n| fields concat(" + passed + ", " + flag + ") as " + raw +
		"\n| parse " + raw + " /^(?<" + capt + ">\\d\\d\\d) (?:" + strings.Join(alts, "|") + ")$/"
}

// exemptMark は passed_exempt の i 番目の規則のパスの印。
func exemptMark(i int) string { return "ix" + fmt.Sprint(i) }

// exemptLines は、col(印の名前) の列を読み、2 段目で除外に当たって通った要求に a_ex を付ける行 (ADR 0105)。
// a_xs は「<通った数字か -> <メソッド> <state> <印の並び>」。印の並びは規則ごとに 1 文字 ("/" は当たった、"-" は当たらない)。
// 規則 i は「メソッドと state が合い、i 文字目が /」。値の形 (メソッドは大文字、state は [a-z_]) は config が確かめている。
// 規則は config.MaxPassedExempt (10) まで。concat の引数は Insights の上限 (10 個) に収まる。
func exemptLines(exempt []config.PassedExempt, col func(string) string) string {
	var flags []string
	for i := range exempt {
		flags = append(flags, `coalesce(`+col(exemptMark(i))+`, "-")`)
	}
	flag := flags[0]
	if len(flags) > 1 {
		flag = "concat(" + strings.Join(flags, ", ") + ")"
	}
	var alts []string
	for i, e := range exempt {
		alts = append(alts, e.Method+" (?:"+strings.Join(e.States, "|")+") "+strings.Repeat(".", i)+`\/`+strings.Repeat(".", len(exempt)-1-i))
	}
	return "\n| fields " + flag + " as a_xf" +
		"\n| fields concat(coalesce(a_ok, a_pr, \"-\"), \" \", coalesce(method, \"\"), \" \", coalesce(user_state, \"\"), \" \", a_xf) as a_xs" +
		"\n| parse a_xs /^(?<a_ex>\\d\\d\\d) (?:" + strings.Join(alts, "|") + ")$/"
}

// activityQuery はこのソースの A (user_inactive_access のソースでだけ passed_exempt を使う)。
func (c *Collector) activityQuery() (MergedQuery, error) {
	var exempt []config.PassedExempt
	if c.inactiveCovered() {
		exempt = c.checks.UserInactiveAccess.PassedExempt
	}
	var after config.AfterReset
	if c.inactiveCovered() {
		after = c.checks.UserInactiveAccess.AfterReset
	}
	var watch []string
	if c.watchCovered() {
		watch = c.checks.UserWatch.IDs()
	}
	return activityQueryWatch(c.prof, exempt, after, watch, c.contention(), c.writeCovered(), c.anonCovered(),
		c.inactiveCovered() && c.checks.UserInactiveAccess.Relogin.Enabled())
}

// inactiveCovered はこのソースで、有効でない利用者の要求 (S) を数えるか。
func (c *Collector) inactiveCovered() bool {
	return c.prof.req != nil && c.prof.req.hasUserField("user_state") && c.checks.UserInactiveAccess.Covers(c.src.ID)
}

// signupLinesCovered はこのソースで、signup の行で登録を数えるか。
func (c *Collector) signupLinesCovered() bool {
	return c.prof.req != nil && len(c.prof.req.signupFields) > 0 && c.checks.SignupBurst.CountsLines(c.src.ID)
}

// trapCovered はこのソースで、罠の当たりを A で数えるか (ADR 0106 の 1 節)。
func (c *Collector) trapCovered() bool {
	return c.prof.req != nil && len(c.prof.req.trapFields) > 0 && c.checks.TrapHit.Covers(c.src.ID)
}

// activityTrap は、この収集で罠の当たりの日の値を出すか。
func (c *Collector) activityTrap() bool {
	return c.selected[record.KindHTTPUserActivity] && c.trapCovered()
}

// activityKinds は A から出す種類のうち、この収集で選ばれたもの (collect・init は選ばないので流さない)。
func (c *Collector) activityKinds() (inactive, signup bool) {
	return c.selected[record.KindHTTPUserActivity] && c.inactiveCovered(), c.selected[record.KindHTTPSignup] && c.signupLinesCovered()
}

// activityCovered はこのソースで A を流す設定か (doctor・config check の構文と長さの検査、クエリの本数)。
func (c *Collector) activityCovered() bool {
	return c.inactiveCovered() || c.signupLinesCovered() || c.multiCovered() || c.trapCovered()
}

func (c *Collector) activitySelected() bool {
	inactive, signup := c.activityKinds()
	return inactive || signup || c.activityMulti() || c.activityTrap() || c.activityLogin() || c.activityWatch() || c.activityWrite() || c.activityLong() || c.activityAnon() || c.activityFollowup() || c.activityPayment() || c.activitySurge() || c.activityNewAccount()
}

// collectActivity は A の読んでいない時を 1 時間ずつ読んで部分の行に残し、読んだ日 (とその前の日) の日の値を作り直す。
func (c *Collector) collectActivity(ctx context.Context, w collect.Window, sink collect.RecordSink) error {
	c.activityTruncated = false
	if c.Parts == nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: errors.New("user_activity: no store for the hourly parts")}
	}
	q, err := c.activityQuery()
	if err != nil {
		return &collect.Error{Code: collect.CodeCollectFailed, Source: c.src.ID, Err: err}
	}
	first, to, err := c.readPartHours(ctx, w, withIngestLag(q), &c.activityTruncated, c.annotateActivity)
	if err != nil || first.IsZero() {
		return err
	}
	from := DayStart(first).AddDate(0, 0, -1)
	if err := c.emitActivity(ctx, from, to, sink); err != nil {
		return err
	}
	// 部品ごとの要求の数 (ADR 0162 の 2 節)
	if err := c.emitActivityParts(ctx, from, to, sink); err != nil {
		return err
	}
	// 部品ごとのログイン・登録の成功の数 (ADR 0148)
	if err := c.emitActivityOKParts(ctx, from, to, sink); err != nil {
		return err
	}
	return c.markUserIPs(ctx, from, to, sink)
}

// markUserIPs は、部分の行のある日ごとに、利用者の ID と IP の組を記録し終えた印を出す (ADR 0131)。
// 組が 0 件の日にも出すので、チェックは「0 件」と「期限などで無い」を見分けられる。組を出した後に書く (途中で失敗した日には付けない)。
func (c *Collector) markUserIPs(ctx context.Context, from, to time.Time, sink collect.RecordSink) error {
	inactive, signup := c.activityKinds()
	var kinds []record.Kind
	if inactive || c.activityMulti() || c.activityTrap() || c.activityLogin() || c.activityWatch() && c.watchIPsCovered() || c.activityAnon() {
		kinds = append(kinds, record.KindHTTPUserActivity)
	}
	if signup {
		kinds = append(kinds, record.KindHTTPSignup)
	}
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		_, hours, err := c.Parts.Parts(ctx, c.src.ID, ActivityPartsQuery, d, d.AddDate(0, 0, 1))
		if err != nil {
			return err
		}
		if hours == 0 {
			continue
		}
		for _, k := range kinds {
			if err := sink.Emit(ctx, record.Metric{Date: d.Format(record.DateLayout), Source: c.src.ID, From: k, Metric: record.MetricUserIPRecorded, Value: 1}); err != nil {
				return err
			}
		}
	}
	return nil
}

// ActivityTruncated は直近の Collect で、A が行数の上限に当たった時があったか。
func (c *Collector) ActivityTruncated() bool { return c.activityTruncated }

// activityRow は A の結果の 1 行を読んだもの。
type activityRow struct {
	t     time.Time // 最初の要求の分 (a_t が読めなければ時)
	ip    netip.Addr
	user  string // <kind>:<id> (種類と ID が形に合ったときだけ)
	state string // state (形に合ったときだけ。無ければふつうの活動)
	seen  bool   // ふつうの活動 (state の無い利用者の要求。user_last_seen と D に数える)
	prev  string // 書き添えた前の日 (seen のときだけ。"" は記録なし、"?" は分からない)
	since string // 書き添えた始まりの日 (読めなければ "")
	// 書き添えた登録の日 (残っていなければ "") と、登録の日を全部残し始めた日 (書き添えていなければ "")
	reg, regSince string
	trunc         bool   // その時が行の上限に当たった
	signup        string // 作った <kind>:<id>
	via           string
	tLast         time.Time // 最後の要求の分 (a_t2。無ければ t)
	auth          string    // 成功の auth の相手 <kind>:<id> (形に合い、none でないときだけ)
	authVia       string    // その手段 (形に合ったときだけ)
	fail          string    // ログインの失敗の相手 <kind>:<id> (形に合い、none でないときだけ。取り合いの見方だけ。ADR 0150)
	// 秒の単位の最初と最後 (a_t・a_t2。読めなければゼロ)
	first, last time.Time
	n, passed   float64
	exempt      float64            // passed のうち、除外の入口 (passed_exempt) に当たった数 (state の付いた行だけ。ADR 0105)
	trap        *Trap              // 罠の当たり (形に合ったときだけ。ADR 0106 の 1 節)
	writes      float64            // 通った書き込みの数 (after_reset を書いたときだけ。ADR 0107)
	after       map[string]float64 // after_reset の種類 → 通った要求の数 (1 以上のものだけ)
	// lockNoSusp は罠の lock なのに、同じ要求に system の lock の凍結の行が無い (ADR 0106 の 2 節)。
	// 凍結の行を読んだ部品の行 (activitySuspRead) だけで決め、凍結の行が形に合わないときは数えない
	lockNoSusp bool
	// passedFrom は通った要求の最初の分 (a_tp)。読めない・行の最初と最後の間に無いときは t (前から通っていたとみなす。ADR 0160)
	passedFrom time.Time
	timed      bool // 最初と最後の分 (a_t・a_t2) がどちらも読めた (ADR 0123)
	noLink     bool // 連携の変更 (after_reset.link_change) の通った要求が無いと言える (ADR 0123)
}

// readActivityRow は A の結果の 1 行を読む。時刻・数の読めない行は ok = false。形に合わない値は空にする。
func readActivityRow(r map[string]string) (activityRow, bool) {
	t, ok := parseTime(r["t"])
	n := math.Min(math.Floor(num(r[activityHits])), maxRequestCount)
	if !ok || !(n >= 1) {
		return activityRow{}, false
	}
	// 分は最初の要求の時刻 (a_t) から。同じ時の中にあるときだけ使う。a_t の無い行は t の分 (v0.40.0 の形は t が分。今の形の t は時の頭)
	hour := t.UTC().Truncate(time.Hour)
	out := activityRow{t: t.UTC().Truncate(time.Minute), n: n, trunc: r[activityTrunc] == "1", noLink: noLinkChange(r)}
	first := false
	if at, ok := parseTime(r["a_t"]); ok && !at.Before(hour) && at.Before(hour.Add(time.Hour)) {
		out.t, first = at.UTC().Truncate(time.Minute), true
		out.first, out.last = at.UTC().Truncate(time.Second), at.UTC().Truncate(time.Second)
	}
	out.tLast = out.t
	if at, ok := parseTime(r["a_t2"]); ok && !at.Before(hour) && at.Before(hour.Add(time.Hour)) && !at.UTC().Truncate(time.Minute).Before(out.t) {
		out.tLast, out.timed = at.UTC().Truncate(time.Minute), first
		if l := at.UTC().Truncate(time.Second); first && l.After(out.last) {
			out.last = l
		}
	}
	out.passedFrom = out.t
	if at, ok := parseTime(r[activityFirstPassed]); ok && out.timed {
		if m := at.UTC().Truncate(time.Minute); m.After(out.t) && !m.After(out.tLast) {
			out.passedFrom = m
		}
	}
	if k, id, ok := strings.Cut(r["a_fid"], " "); ok && ValidUserKind(k) && ValidUserID(id) && id != "none" {
		out.fail = k + ":" + id
	}
	if k, id := r["a_akind"], r["a_aid"]; ValidUserKind(k) && ValidUserID(id) && id != "none" {
		out.auth = k + ":" + id
		if v := r["a_avia"]; validAuthVia(v) {
			out.authVia = v
		}
	}
	// 決定 (版をまたぐ互換): v0.40.0 の部分の行は利用者の列が a_kind・a_id・a_state (state の付いた要求だけ)。読み直さずに、今の列と同じに読む
	if _, ok := r["user_id"]; !ok {
		if id, ok := r["a_id"]; ok {
			r = map[string]string{"user_kind": r["a_kind"], "user_id": id, "user_state": r["a_state"], "a_n_ok": r["a_n_ok"], "a_n_pr": r["a_n_pr"],
				"a_skind": r["a_skind"], "a_sid": r["a_sid"], "signup_via": r["signup_via"], "ip": r["ip"]}
			if r["user_state"] == "" {
				r["user_state"] = "-" // 旧い形の利用者の行は必ず state 付き。state の読めない行をふつうの活動にしない
			}
		}
	}
	if ip, err := netip.ParseAddr(strings.TrimSpace(r["ip"])); err == nil && ip.Zone() == "" {
		out.ip = ip.Unmap()
	}
	if k, id := r["user_kind"], r["user_id"]; ValidUserKind(k) && ValidUserID(id) {
		switch s, has := r["user_state"]; {
		case !has || s == "":
			out.user, out.seen = k+":"+id, true
			out.prev = annotatedDate(r[activityPrev], true)
			out.since = annotatedDate(r[activitySince], false)
			out.reg, out.regSince = annotatedDate(r[activitySignup], false), annotatedDate(r[activitySignupSince], false)
		case ValidUserState(s):
			out.user, out.state = k+":"+id, s
		}
		// 通った数 (S の critical と、user_multi_source の送り元ごとの通った数。ADR 0099)
		if p := math.Floor(num(r["a_n_ok"])) + math.Floor(num(r["a_n_pr"])); out.user != "" && p >= 1 {
			out.passed = math.Min(p, n)
		}
		// 除外の数は、通った数を超えない (部分の行もログ由来の値として読む)
		if e := math.Floor(num(r[activityExempt])); out.state != "" && e >= 1 {
			out.exempt = math.Min(e, out.passed)
		}
		// 書き込みと入口の種類ごとの数も、通った数を超えない (ADR 0107)
		if w := math.Floor(num(r[activityWrites])); w >= 1 {
			out.writes = math.Min(w, out.passed)
		}
		for _, k := range config.AfterResetKinds {
			if v := math.Floor(num(r[AfterCol(k)])); v >= 1 && out.passed >= 1 {
				if out.after == nil {
					out.after = map[string]float64{}
				}
				out.after[k] = math.Min(v, out.passed)
			}
		}
	}
	if tr, ok := ParseTrap(strings.Join([]string{r["trap_result"], r["trap_name"], r["trap_kind"], r["trap_id"], r["trap_reason"]}, " ")); ok {
		out.trap = &tr
		if tr.Result == TrapLock {
			out.lockNoSusp = lockWithoutSuspension(r)
		}
	}
	if k, id := r["a_skind"], r["a_sid"]; ValidUserKind(k) && ValidUserID(id) {
		out.signup = k + ":" + id
		if v := r["signup_via"]; validSignupVia(v) {
			out.via = v
		}
	}
	return out, true
}

// lockWithoutSuspension は、罠の lock の行 r に system の lock の凍結の行が無いか。
// 凍結の行の数の列は、0 件なら無い。読んだ印 (activitySuspRead) のある行だけ、列なしを 0 件と読む。印も列も無い旧い部品の行は false (分からない)。
func lockWithoutSuspension(r map[string]string) bool {
	lines, has := r[activitySuspLines]
	v := 0.0
	if has || r[activitySuspRead] != "1" {
		var err error
		if v, err = strconv.ParseFloat(strings.TrimSpace(lines), 64); err != nil || !(v >= 0) {
			return false
		}
	}
	sp, ok := ParseSuspension(strings.Join([]string{r["susp_action"], "none", r["susp_by_kind"], "none"}, " "))
	switch {
	case ok && sp.systemLock():
		return false
	case v < 1:
		return true // 凍結の行が無い
	}
	return ok // 形に合わない凍結の行は数えない (捨てた行として数える)
}

// annotatedDate は書き添えた日を読む。日付の形でなければ、prev なら "?" (分からない)、since なら "" (無い)。
// prev の "" は「記録なし」。書き添えの無い行 (user_last_seen の無い収集) は since も無いので、D は「分からない」になる。
// 日は 2000 年以降のものだけ (部分の行はストアの値で、ありえない日を 0 や負の時刻として出さない)。
func annotatedDate(v string, prev bool) string {
	if t, err := time.Parse(record.DateLayout, v); err == nil && t.Year() >= 2000 {
		return v
	}
	if prev && v != "" {
		return "?"
	}
	return ""
}

// dormant は印 D (休眠。ADR 0098 の 2 節・4 節) を決める。day にふつうの活動をした利用者の、その日より前の最後の活動の日 prev と、
// user_last_seen の始まりの日 since から。known = false は「分からない」(印にしない)。
//   - 前の日がある: その日が day − days より前なら休眠
//   - 記録が無い: 始まりの日が day − days 以前なら休眠 (その間に活動が無かった)。始まりから days が過ぎていなければ分からない
//   - 前の日が分からない ("?")、始まりの日が無い: 分からない
func dormant(day, prev, since string, days int) (d, known bool) {
	t, err := time.Parse(record.DateLayout, day)
	if err != nil || since == "" {
		return false, false
	}
	if _, err := time.Parse(record.DateLayout, since); err != nil {
		return false, false
	}
	cutoff := t.AddDate(0, 0, -days).Format(record.DateLayout)
	switch {
	case prev == "":
		if since <= cutoff {
			return true, true
		}
		return false, false
	case prev == "?":
		return false, false
	}
	if _, err := time.Parse(record.DateLayout, prev); err != nil {
		return false, false
	}
	return prev < cutoff, true
}

// readsTrapSuspension は A が、罠の当たった要求の凍結の行も読むか (ActivityQueryWith の trapSusp と同じ条件)。
func (c *Collector) readsTrapSuspension() bool {
	r := c.prof.req
	return r != nil && len(r.trapFields) > 0 && len(r.suspFields) > 0
}

// annotateActivity は、読んだ時 h の A の行に、user_last_seen を進めた結果を書き添える (部分の行に置く前。ADR 0098 の 4 節)。
// user_inactive_access のソースで、ストアがあるときだけ。行の上限に当たった時の印・凍結の行を読んだ印・連携の変更の入口の印は、ストアが無くても書き添える。
func (c *Collector) annotateActivity(ctx context.Context, h time.Time, rows []map[string]string, truncated bool) error {
	if c.writeCovered() || c.anonCovered() {
		normalizeWriteRows(rows) // 口は、部品に置く前に形を整え、形で決まる区間を伏せる (ADR 0151)
	}
	if truncated {
		for _, r := range rows {
			r[activityTrunc] = "1"
		}
	}
	if c.readsTrapSuspension() {
		for _, r := range rows {
			if r["trap_result"] != "" {
				r[activitySuspRead] = "1"
			}
		}
	}
	if links := c.checks.UserInactiveAccess.AfterReset.LinkChange; len(links) > 0 && c.inactiveCovered() {
		mark := linkReadMark(links)
		for _, r := range rows {
			r[activityLinkRead] = mark
		}
	}
	if err := c.annotateSignups(ctx, h, rows); err != nil {
		return err
	}
	if c.LastSeen == nil || !c.inactiveCovered() {
		return nil
	}
	var users []string
	seen := map[string]bool{}
	for _, r := range rows {
		if a, ok := readActivityRow(r); ok && a.seen && !seen[a.user] {
			seen[a.user] = true
			users = append(users, a.user)
		}
	}
	if len(users) == 0 {
		return nil
	}
	sort.Strings(users)
	day := DayStart(h)
	keep := ""
	if c.LastSeenRetentionDays > 0 {
		keep = day.AddDate(0, 0, -c.LastSeenRetentionDays).Format(record.DateLayout)
	}
	prev, since, err := c.LastSeen.TouchUsers(ctx, c.src.ID, day.Format(record.DateLayout), users, keep)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if a, ok := readActivityRow(r); ok && a.seen {
			p, ok := prev[a.user]
			if !ok {
				p = "?"
			}
			r[activityPrev], r[activitySince] = p, since
		}
	}
	return nil
}

// signupKeepDays は、登録の日を dormant_days より長く残す日数 (読み残した前の日を後で読む分の余り)。
const signupKeepDays = 7

// keepsSignups は、登録の日を残すか (login_followup の dormant を書いたソースで、登録の行を読む時だけ)。
func (c *Collector) keepsSignups() bool {
	return c.Signups != nil && c.followupCovered() && c.checks.LoginFollowup.Has(config.MarkDormant) && c.signupLinesCovered()
}

// annotateSignups は、読んだ時 h の A の行の登録を残し、ふつうの利用者の行に登録の日を書き添える。登録の無い時も呼ぶ (残し始めた日を置く)。
func (c *Collector) annotateSignups(ctx context.Context, h time.Time, rows []map[string]string) error {
	if !c.keepsSignups() {
		return nil
	}
	created, users := map[string]bool{}, map[string]bool{}
	for _, r := range rows {
		a, ok := readActivityRow(r)
		if ok && a.signup != "" {
			created[a.signup] = true
		}
		if ok && a.seen {
			users[a.user] = true
		}
	}
	day := DayStart(h)
	keep := day.AddDate(0, 0, -c.checks.LoginFollowup.DormantDays-signupKeepDays).Format(record.DateLayout)
	dates, since, err := c.Signups.TouchSignups(ctx, c.src.ID, day.Format(record.DateLayout), sortedKeys(created), sortedKeys(users), keep)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if a, ok := readActivityRow(r); ok && a.seen {
			r[activitySignup], r[activitySignupSince] = dates[a.user], since
		}
	}
	return nil
}

// inactiveDay は 1 人の利用者・1 つの state の、ある日の値。
type inactiveDay struct {
	n, passed float64
	exempt    float64 // passed のうち除外の入口に当たった数 (ADR 0105)
	relogin   float64 // passed のうち、除外の外で、入り直しの後の数 (ADR 0123)
	first     time.Time
	ip        string
}

// signupSeen は作った ID 1 つの、ある日の最初の登録。
type signupSeen struct {
	t   time.Time
	ip  netip.Addr
	via string
}

// emitActivity は [from, to) の A の部分の行から、部分の行のある日の値を作る。
func (c *Collector) emitActivity(ctx context.Context, from, to time.Time, sink collect.RecordSink) error {
	inactive, signup := c.activityKinds()
	multi := c.activityMulti()
	// N の「その前の reset_window の中の auth の成功」を、最初の日の頭の前まで見る。
	// user_multi_source は、前の時 (wide_2h) と new_within の中の登録 (new_id) を見る (ADR 0099)
	look := time.Duration(0)
	if inactive {
		look = c.checks.UserInactiveAccess.ResetWindowDuration()
	}
	if multi {
		look = max(look, time.Hour, c.checks.UserMultiSource.NewWithinDuration())
	}
	// relogin は auth と連携の変更をもっと前まで遡る (ADR 0123)。ほかの印が読む範囲 (lookFrom 以後) は変えない
	lookFrom := from.Add(-look).Truncate(time.Hour)
	var rl time.Duration
	if inactive {
		rl = reloginLook(c.checks.UserInactiveAccess)
	}
	rawFrom := from.Add(-max(look, rl)).UTC().Truncate(time.Hour)
	raw, err := c.Parts.PartSpans(ctx, c.src.ID, ActivityPartsQuery, rawFrom, to.UTC())
	if err != nil {
		return err
	}
	// 口ごとに割れた行は、今までの読み手に渡す前に足し戻す (ADR 0151)。口を読むのは emitWriteRepeat だけ
	// 番号の無い書き込みの行 (ADR 0154) は送り元の単位だけが読む。今までの読み手に渡す行からは外す
	if c.activityAnon() {
		if err := c.emitWriteIP(ctx, from, to, raw, sink); err != nil {
			return err
		}
	}
	if c.activityPayment() && len(c.checks.PaymentProbe.Direct) > 0 {
		if err := c.emitPaymentDirect(ctx, from, to, raw, sink); err != nil {
			return err
		}
	}
	if err := c.emitWatchlist(ctx, from, to, raw, sink); err != nil {
		return err
	}
	raw = stripAnonSpans(raw)
	spans := mergeWriteSpans(raw)
	if c.activityWrite() {
		if err := c.emitWriteRepeat(ctx, from, to, raw, sink); err != nil {
			return err
		}
	}
	if c.activityLong() {
		if err := c.emitLongActivity(ctx, from, to, spans, raw, sink); err != nil {
			return err
		}
	}
	if c.activityPayment() {
		if err := c.emitPaymentProbe(ctx, from, to, raw, sink); err != nil {
			return err
		}
	}
	if c.activitySurge() {
		if err := c.emitActionSurge(ctx, from, to, rawFrom, raw, sink); err != nil {
			return err
		}
	}
	if c.activityNewAccount() {
		if err := c.emitNewAccount(ctx, from, to, raw, sink); err != nil {
			return err
		}
	}
	if c.activityFollowup() {
		if err := c.emitFollowup(ctx, from, to, raw, sink); err != nil {
			return err
		}
	}
	var relogin *reloginInput
	if rl > 0 {
		u := c.checks.UserInactiveAccess
		relogin = newReloginInput(u.Relogin, u.AfterReset.LinkChange, spans, from)
	}
	var rows []map[string]string
	for _, p := range spans {
		if !p.Start.Before(lookFrom) {
			rows = append(rows, p.Rows...)
		}
	}
	in := newSignalInput()
	users := map[string]map[string]*inactiveDay{} // 日 → <kind>:<id>|<state> → 値
	states := map[string]map[string]float64{}     // 日 → state → 数
	signups := map[string]map[string]signupSeen{} // 日 → 作った <kind>:<id> → 最初の登録
	act := map[string]*activityDay{}              // 日 → ふつうの活動
	traps := map[string]map[string]*trapIP{}      // 日 → 送り元 → 罠の当たり
	trap := c.activityTrap()
	login, logins := c.activityLogin(), newLoginInput()
	watch, watched := c.activityWatch(), c.newWatchInput()
	ms := newMultiInput()
	if multi {
		in.multi = ms
	}
	for _, raw := range rows {
		r, ok := readActivityRow(raw)
		if !ok {
			// 番号の無い行だけが切れた印を持っていた時 (stripAnonSpans の残した行) も、切れた時として残す
			if t, tok := parseTime(raw["t"]); tok && raw[activityAnonCut] == "1" && !t.Before(from) {
				day := t.UTC().Format(record.DateLayout)
				if act[day] == nil {
					act[day] = &activityDay{users: map[string]string{}, truncated: map[time.Time]bool{}}
				}
				act[day].truncated[t.UTC().Truncate(time.Hour)] = true
			}
			continue
		}
		if multi {
			ms.add(r)
		}
		if r.t.Before(from) {
			in.addAuth(r)
			if multi {
				in.addCreated(r)
			}
			continue
		}
		in.add(r)
		if login {
			logins.add(r)
		}
		if watch {
			watched.add(r)
		}
		day := r.t.Format(record.DateLayout)
		if trap && r.trap != nil {
			addTrapIP(traps, day, r)
		}
		if r.seen || r.trunc {
			a := act[day]
			if a == nil {
				a = &activityDay{users: map[string]string{}, truncated: map[time.Time]bool{}}
				act[day] = a
			}
			if r.trunc {
				a.truncated[r.t.Truncate(time.Hour)] = true
			}
			if r.seen {
				// 部分の行は時の順。その日の最初の時に書き添えた前の日を使う (同じ日のほかの時も同じ値になる)
				if _, ok := a.users[r.user]; !ok && len(a.users) < maxActivityUsers {
					a.users[r.user] = r.prev
				}
				if a.since == "" {
					a.since = r.since
				}
			}
		}
		if r.state != "" {
			if states[day] == nil {
				states[day], users[day] = map[string]float64{}, map[string]*inactiveDay{}
			}
			addFloatKey(states[day], r.state, r.n)
			k := r.user + "|" + r.state
			v := users[day][k]
			if v == nil {
				v = &inactiveDay{}
				users[day][k] = v
			}
			v.n, v.passed = math.Min(v.n+r.n, maxRequestCount), math.Min(v.passed+r.passed, maxRequestCount)
			v.exempt = math.Min(v.exempt+r.exempt, v.passed)
			v.relogin = math.Min(v.relogin+relogin.passed(r), v.passed-v.exempt)
			if v.first.IsZero() || r.t.Before(v.first) || r.t.Equal(v.first) && ipString(r.ip) < v.ip {
				v.first, v.ip = r.t, ipString(r.ip)
			}
		}
		if r.signup != "" {
			if signups[day] == nil {
				signups[day] = map[string]signupSeen{}
			}
			if s, ok := signups[day][r.signup]; !ok || r.t.Before(s.t) {
				signups[day][r.signup] = signupSeen{t: r.t, ip: r.ip, via: r.via}
			}
		}
	}
	if inactive {
		if err := c.emitInactive(ctx, from, to, users, states, act, in, sink); err != nil {
			return err
		}
	}
	if inactive && c.contention() {
		if err := c.emitContention(ctx, from, to, sink); err != nil {
			return err
		}
	}
	if login {
		if err := c.emitLogins(ctx, from, to, logins, sink); err != nil {
			return err
		}
	}
	if watch {
		if err := c.emitWatch(ctx, from, to, spans, watched, sink); err != nil {
			return err
		}
	}
	if trap {
		if err := c.emitTraps(ctx, from, to, traps, sink); err != nil {
			return err
		}
	}
	if multi {
		emit := func(day, name, key string, v float64) error {
			return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v})
		}
		if err := c.emitMulti(ctx, from, to, ms, act, in, inactive, emit); err != nil {
			return err
		}
	}
	if !signup {
		return nil
	}
	if c.checks.CountsSignupIDs(c.src.ID) {
		if err := c.emitSignupIDs(ctx, from, to, signups, sink); err != nil {
			return err
		}
	}
	// 登録は (1 分, 送り元, 1) の行にして、パスで数える形と同じ窓の数え方を使う
	var hits []map[string]string
	ids := map[string]map[string][]string{} // 日 → 送り元 → 作った ID
	for day, m := range signups {
		for id, s := range m {
			if !s.ip.IsValid() {
				continue
			}
			ip := s.ip.String()
			hits = append(hits, map[string]string{"t": s.t.Format("2006-01-02 15:04:05.000"), "ip": ip, signupHits: "1", "via": s.via})
			if ids[day] == nil {
				ids[day] = map[string][]string{}
			}
			ids[day][ip] = append(ids[day][ip], id)
		}
	}
	extra := func(day, ip string) []record.Metric {
		list := ids[day][ip]
		sort.Slice(list, func(i, j int) bool {
			a, b := signups[day][list[i]], signups[day][list[j]]
			if !a.t.Equal(b.t) {
				return a.t.Before(b.t)
			}
			return list[i] < list[j]
		})
		var out []record.Metric
		via := map[string]float64{}
		for i, id := range list {
			s := signups[day][id]
			via[s.via]++
			if i < signupIDsTop {
				out = append(out, record.Metric{Metric: MetricSignupWindowIDs, Key: ip + "|" + id, Value: float64(s.t.Unix())})
				if at, use, ok := in.useAfter(id, s.t, DayStart(s.t).AddDate(0, 0, 1)); ok {
					out = append(out, record.Metric{Metric: MetricSignupWindowUse, Key: ip + "|" + id + "|" + use.String(), Value: float64(at.Unix())})
				}
			}
		}
		for _, v := range sortedKeys(via) {
			out = append(out, record.Metric{Metric: MetricSignupWindowVia, Key: ip + "|" + v, Value: via[v]})
		}
		return out
	}
	return c.emitSignupDays(ctx, from, to, c.checks.SignupBurst.WindowDuration(), hits, ActivityPartsQuery, extra, sink)
}

// emitSignupIDs は [from, to) の、部分の行のある日の作った ID を全部出す (signup_waf_risk の材料)。
func (c *Collector) emitSignupIDs(ctx context.Context, from, to time.Time, signups map[string]map[string]signupSeen, sink collect.RecordSink) error {
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		_, hours, err := c.Parts.Parts(ctx, c.src.ID, ActivityPartsQuery, d, d.AddDate(0, 0, 1))
		if err != nil {
			return err
		}
		if hours == 0 {
			continue
		}
		day := d.Format(record.DateLayout)
		var list []string
		for id, s := range signups[day] {
			if s.ip.IsValid() {
				list = append(list, id)
			}
		}
		sort.Slice(list, func(i, j int) bool {
			a, b := signups[day][list[i]], signups[day][list[j]]
			if !a.t.Equal(b.t) {
				return a.t.Before(b.t)
			}
			return list[i] < list[j]
		})
		emit := func(name, key string, v float64) error {
			return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPSignup, Metric: name, Key: key, Value: v})
		}
		kept := 1.0
		if len(list) > signupIDsDayTop {
			kept = 2
			if err := emit(MetricSignupIDsDropped, "", float64(len(list)-signupIDsDayTop)); err != nil {
				return err
			}
			list = list[:signupIDsDayTop]
		}
		if c.checks.UserIDEnumeration.Hourly.ReadsSignups() {
			if err := emit(MetricSignupIDsDays, "", kept); err != nil {
				return err
			}
		}
		for _, id := range list {
			s := signups[day][id]
			if err := emit(MetricSignupIDs, id+"|"+s.ip.String(), float64(s.t.Unix())); err != nil {
				return err
			}
		}
	}
	return nil
}

// emitInactive は S の日の値を、部分の行のある日だけ出す。
func (c *Collector) emitInactive(ctx context.Context, from, to time.Time, users map[string]map[string]*inactiveDay, states map[string]map[string]float64,
	act map[string]*activityDay, in *signalInput, sink collect.RecordSink) error {
	emit := func(day, name, key string, v float64) error {
		return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPUserActivity, Metric: name, Key: key, Value: v})
	}
	cfg := c.checks.UserInactiveAccess
	for d := DayStart(from); d.Before(to); d = d.AddDate(0, 0, 1) {
		_, hours, err := c.Parts.Parts(ctx, c.src.ID, ActivityPartsQuery, d, d.AddDate(0, 0, 1))
		if err != nil {
			return err
		}
		if hours == 0 {
			continue // 読んでいない日は値を出さない (0 と取り違えない)
		}
		day := d.Format(record.DateLayout)
		if err := emit(day, MetricActivityHours, "", float64(hours)); err != nil {
			return err
		}
		for _, s := range sortedKeys(states[day]) {
			if err := emit(day, MetricInactiveStates, s, states[day][s]); err != nil {
				return err
			}
		}
		if err := c.emitSignals(day, act[day], in, emit); err != nil {
			return err
		}
		var keys []string
		for k := range users[day] {
			if _, st, _ := strings.Cut(k, "|"); cfg.StateClass(st) == config.StateWatched {
				keys = append(keys, k)
			}
		}
		sort.Slice(keys, func(i, j int) bool {
			a, b := users[day][keys[i]], users[day][keys[j]]
			// 除外と入り直しの後の外で通った数の多い順 (medium に下がる利用者が、残す数の上限で critical の利用者を押し出さない。ADR 0105・0123)
			if pa, pb := a.passed-a.exempt-a.relogin, b.passed-b.exempt-b.relogin; pa != pb {
				return pa > pb
			}
			if a.passed != b.passed {
				return a.passed > b.passed
			}
			if a.n != b.n {
				return a.n > b.n
			}
			return keys[i] < keys[j]
		})
		if len(keys) > inactiveStoreTop {
			if err := emit(day, MetricInactiveDropped, "", float64(len(keys)-inactiveStoreTop)); err != nil {
				return err
			}
			keys = keys[:inactiveStoreTop]
		}
		for _, k := range keys {
			v := users[day][k]
			for _, m := range []struct {
				name, key string
				v         float64
			}{{MetricInactiveRequests, k, v.n}, {MetricInactivePassed, k, v.passed}, {MetricInactiveFirst, k + "|" + v.ip, float64(v.first.Unix())}} {
				if err := emit(day, m.name, m.key, m.v); err != nil {
					return err
				}
			}
			if v.exempt > 0 {
				if err := emit(day, MetricInactivePassedExempt, k, v.exempt); err != nil {
					return err
				}
			}
			if v.relogin > 0 {
				if err := emit(day, MetricInactivePassedRelogin, k, v.relogin); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// maxActivityUsers は日ごとに D を数える利用者の数の上限 (A の行は時ごとに MaxRows まで。24 時間分の異なりで足りる)。
const maxActivityUsers = 24 * MaxRows

// activityDay は、ある日のふつうの活動 (D の材料)。
type activityDay struct {
	users     map[string]string // <kind>:<id> → その日より前の最後の活動の日
	since     string
	truncated map[time.Time]bool // 行の上限に当たった時
}

// addFloatKey は key ごとの数に足す。key は maxUserKeys 個までで、超えた分は other にまとめる (ログ由来の値で key を増やさない)。
func addFloatKey(m map[string]float64, key string, v float64) {
	if _, ok := m[key]; !ok && len(m) >= maxUserKeys {
		key = otherKey
	}
	m[key] = math.Min(m[key]+v, maxRequestCount)
}

func ipString(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	return ip.String()
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// activityAuth は A に成功の auth の列 (R・N の材料。ADR 0098 の 2 節) を足すか。state を読み (利用者の行がある)、auth の相手 (auth_kind・auth_id) を読む設定のとき。
// auth_via が無ければ R は決まらない (再設定が見分けられない) が、N の「auth の成功」は数える。
func activityAuth(p Profile) bool {
	r := p.req
	return r != nil && r.hasUserField("user_state") && r.hasAuthField("auth_kind") && r.hasAuthField("auth_id")
}
