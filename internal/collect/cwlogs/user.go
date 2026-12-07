package cwlogs

import (
	"context"
	"fmt"
	"strings"

	"github.com/CircleAround/arata/internal/codes"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// ユーザー ID と auth の行 (ADR 0051 の 4 節・0052): request_lines のソースが、アプリの足した 2 種類の行
// (`actor kind=… id=… [by=…]` と `auth result=… …`) を読み、リクエスト単位の項目にする。
//
// クエリの形 (解釈率のクエリの 1 段目の前後に足す。ほかの集計のクエリは変えない):
//
//	| parse @message /(?<rl_ku><request.user_id.regex>)$/       … rl_user_kind, rl_user_id, rl_by_kind, rl_by_id と、行の印 rl_ku (行末の $ は括弧の外)
//	| parse rl_user_kind /^(?<rl_v_user_kind>[a-z_]{1,32})$/    … 値の形と突き合わせる。合わない値は rl_v_… にならない
//	| parse rl_user_id /^(?<rl_v_user_id>[A-Za-z0-9_-]{1,64})$/
//	| parse @message /(?<rl_ka><request.auth.regex>)$/          … rl_auth_result … と、行の印 rl_ka
//	| parse rl_auth_result /^(?<rl_v_auth_result>success|failure|impersonate)$/
//	…
//	| stats …, count(rl_ku) as rl_user_lines, count(rl_v_user_id) as rl_users, latest(rl_v_user_kind) as user_kind, latest(rl_v_user_id) as user_id, … by rl_request_id
//	| stats … by day, …, user_kind, rl_users, rl_user_lines, rl_bys, auth_result, auth_via, auth_reason, rl_auth_lines
//
// 決定 (ADR 0052):
//   - 値の形は arata が規則で絞る。設定の正規表現がどう書かれていても、形に合わない値 (メールアドレス・長すぎる値など) は
//     クエリの中で捨て、1 段目より後ろには形に合った値 (rl_v_…) だけを渡す。結果を読む Go の側でも同じ規則でもう一度確かめる。
//     捨てた値は数だけ残す (user_id_invalid / auth_invalid)。値そのものは結果にもログにも出さない
//   - 1 つの request_id に行が複数あれば、最後の行の値を使う (ステータスと同じ)。actor の種類と ID (by も) は同じ行の組の最後 (userProfile)
//   - 割合のために専用のクエリは足さない。解釈率のクエリの 2 段目の軸に足す (Insights の費用は本数に比例する。ADR 0031)
//   - ユーザー ID の付いたリクエストが 0 件の run では、http_user を出さなかったものとして扱う (Unavailable。engine が http_user の要るチェックを skip する)
//   - ユーザー ID を key に置く集計は、ここでは作らない (段 1 のチェックが足す)。1 段目の結果には user_id などの列を出してあり、2 段目の軸に使える
const (
	rlUserFlag  = "rl_ku"         // actor の行の印
	rlAuthFlag  = "rl_ka"         // auth の行の印
	rlValid     = "rl_v_"         // 形に合った値の一時フィールドの接頭辞
	rlUserLines = "rl_user_lines" // 1 つの request_id の actor の行の数
	rlUsers     = "rl_users"      // そのうち ID が形に合った行の数
	rlBys       = "rl_bys"        // by の ID が形に合った行の数
	rlAuthLines = "rl_auth_lines" // 1 つの request_id の auth の行の数
	rlKindUser  = "rl_kind_user"  // actor の行の数の和 (doctor の「行の種類」)
	rlKindAuth  = "rl_kind_auth"
	// signup の行 (ADR 0098 の 1 節)
	rlSignupFlag  = "rl_ks"           // signup の行の印
	rlSignupLines = "rl_signup_lines" // 1 つの request_id の signup の行の数
	rlSignups     = "rl_signups"      // そのうち作った種類と ID が形に合った行の数
	rlSignupBys   = "rl_signup_bys"   // by の種類と ID が形に合った行の数
	rlKindSignup  = "rl_kind_signup"
	// 罠の当たりの行 (ADR 0106 の 1 節)
	rlTrapFlag  = "rl_kt"         // 罠の行の印
	rlTrapLines = "rl_trap_lines" // 1 つの request_id の罠の行の数
	rlTraps     = "rl_traps"      // そのうち 5 つの値が形に合った行の数
	rlTrap      = "rl_trap"       // 形に合った最後の組 (`<result> <name> <kind> <id> <reason か ->`)
	rlTrapRaw   = rlPrefix + "tp" // 行の中で組にした一時フィールド
	rlKindTrap  = "rl_kind_trap"
	// 凍結の行 (ADR 0106 の 2 節)
	rlSuspFlag  = "rl_kp"         // 凍結の行の印
	rlSuspLines = "rl_susp_lines" // 1 つの request_id の凍結の行の数
	rlSusps     = "rl_susps"      // そのうち 4 つの値が形に合った行の数
	rlSusp      = "rl_susp"       // 形に合った最後の組 (`<action> <対象の ID> <by の種類> <by の ID>`)
	rlSuspRaw   = rlPrefix + "sx" // 行の中で組にした一時フィールド
	rlKindSusp  = "rl_kind_susp"
	rlSuspTS    = "rl_susp_ts" // 1 段目: 要求の最初の時刻 (解釈率のクエリだけ)
	rlSuspT0    = "rl_susp_t0" // 2 段目: その最も早いもの
	rlSuspT1    = "rl_susp_t1" // 2 段目: その最も遅いもの
	// 緩い形の数 (ADR 0098 の 1 節の「取り違えの備え」)。解釈率のクエリだけが数える
	rlUserState = "rl_user_st" // actor の組の 3 つ目 (state。無ければ "-")
)

// looseLine は、設定の正規表現とは別に、アプリが足す行の決まった書き出しを含む行の数 (緩い形) の印と列。
// 決定: 緩い形は利用者の入力 (Parameters の行など) にも当たるので、数を出すだけで判定には使わない (doctor が設定に当たった数と並べる)。
type looseLine struct{ flag, text, lines, total string }

var (
	looseUserLine   = looseLine{"rl_lu", "actor kind=", "rl_user_loose", "rl_kind_user_loose"}
	looseAuthLine   = looseLine{"rl_la", "auth result=", "rl_auth_loose", "rl_kind_auth_loose"}
	looseSignupLine = looseLine{"rl_ls", "signup result=", "rl_signup_loose", "rl_kind_signup_loose"}
	looseTrapLine   = looseLine{"rl_lt", "trap result=", "rl_trap_loose", "rl_kind_trap_loose"}
	looseSuspLine   = looseLine{"rl_lp", "suspension action=", "rl_susp_loose", "rl_kind_susp_loose"}
)

// request_lines のソースが出す日次の metric (From は http_user)。
const (
	MetricUserRequests    = "user_requests"    // 形に合ったユーザー ID の付いたリクエストの数 (key = 種類)
	MetricUserRequestsBy  = "user_requests_by" // そのうち by (代わりにログインした操作) の付いた数 (key なし)
	MetricUserIDInvalid   = "user_id_invalid"  // actor の行はあるが、値が形に合わず捨てたリクエストの数 (key なし)
	MetricAuthSuccess     = "auth_success"     // auth が success のリクエストの数 (key = 手段。無ければ空)
	MetricAuthFailures    = "auth_failures"    // auth が failure のリクエストの数 (key = 理由。無ければ空)
	MetricAuthImpersonate = "auth_impersonate" // auth が impersonate のリクエストの数 (key なし)
	MetricAuthInvalid     = "auth_invalid"     // auth の行はあるが、結果の値が形に合わず捨てたリクエストの数 (key なし)
	// ADR 0098 の 1 節
	MetricUserRequestsState = "user_requests_state" // state の付いたリクエストの数 (key = state)
	MetricAuthViaUnknown    = "auth_via_unknown"    // 手段が形に合うが 9 つに無く、other に寄せた成功の数 (key なし)
	MetricSignupSuccess     = "signup_success"      // 登録の成功の数 (key = 経路。無ければ空)
	MetricSignupBy          = "signup_by"           // そのうち by (担当が作った) の付いた数 (key なし)
	MetricSignupInvalid     = "signup_invalid"      // signup の行はあるが、値が形に合わず捨てたリクエストの数 (key なし)
	// ADR 0106 の 1 節 (罠の当たり)
	MetricTrapHits    = "trap_hits"    // 罠の当たりの数 (key = <result>|<name>。result は lock・record・skip・other、名前は MaxTrapNames 個まで)
	MetricTrapSkip    = "trap_skip"    // そのうち skip の数 (key = <name>|<reason>。理由が無ければ空)
	MetricTrapInvalid = "trap_invalid" // 罠の行はあるが、値が形に合わず捨てたリクエストの数 (key なし)
	MetricTrapUnknown = "trap_unknown" // result か kind が形に合うが知らない値で、other に寄せた数 (key なし)
	// ADR 0106 の 2 節 (凍結の行)
	MetricSuspensionEvents  = "suspension_events"  // 凍結・解除の数 (key = <action>|<by の種類>。action は lock・release・other、種類は admin・api_key・system・other)
	MetricSuspensionInvalid = "suspension_invalid" // 凍結の行はあるが、値が形に合わず捨てたリクエストの数 (key なし)
	MetricSuspensionUnknown = "suspension_unknown" // action か by の種類が形に合うが知らない値で、other に寄せた数 (key なし)
	// 段 3 の後半 (ADR 0106 の 2 節。案 C: 解釈率のクエリの軸から作る)
	MetricSuspensionEventsHour  = "suspension_events_hour"      // key = <action>|<by の種類>|<時 00〜23> (時は凍結の行のある要求の最初の時刻)
	MetricSuspensionByOperator  = "suspension_by_operator"      // key = <by の種類>:<by の ID>。凍結 (lock) の数。操作者は日ごとに maxSuspOperators まで (超えた分は <種類>:other)
	MetricSuspensionByOperatorH = "suspension_by_operator_hour" // key = <by の種類>:<by の ID>|<時>。同じ数の時ごとの内訳 (API の鍵ごとの平常帯の材料)
	MetricSuspensionOpenDropped = "suspension_open_dropped"     // key なし。保持の期間を過ぎて表から消した、解除されていない凍結の数 (0 は書かない)
	// MetricTrapLockNoSuspension は罠の lock なのに、同じ要求に system の lock の凍結の行が無い数 (key なし。罠と凍結の両方の行を読むソースだけ。
	// アプリの側の凍結の失敗か、行の出し忘れ。doctor が warn にする)
	MetricTrapLockNoSuspension = "trap_lock_without_suspension"
)

// 値の形 (ADR 0052 の 4 節の表)。クエリの中の突き合わせ (Insights の正規表現) と Go の判定 (Valid*) は同じものを受ける (FuzzUserValues)。
const (
	userKindPattern   = `[a-z_]{1,32}`
	userIDPattern     = `[A-Za-z0-9_-]{1,64}`
	authResultPattern = `success|failure|impersonate`
	authReasonPattern = `[a-z_]{1,64}`
	// 決定 (ADR 0098 の 1 節): via と state は値の一覧ではなく形で受ける。一覧で受けると、アプリが新しい値を出した日に、その要求が黙って見えなくなる。
	// via の 9 つへの寄せ (ほかは other。数を auth_via_unknown) は Go の側 (authViaKey)
	authViaPattern      = `[a-z_]{1,32}`
	userStatePattern    = `[a-z_]{1,32}`
	signupResultPattern = `success`
	signupViaPattern    = `[a-z_]{1,32}`
	// 罠の行 (ADR 0106 の 1 節)。result・kind・reason は形で受け、知っている値への寄せは Go の側 (trapResultKey・trapKindKey)
	trapResultPattern = `[a-z_]{1,32}`
	trapNamePattern   = `[a-z0-9_-]{1,64}`
	trapKindPattern   = `[a-z_]{1,32}`
	trapReasonPattern = `[a-z_]{1,64}`
	// 凍結の行 (ADR 0106 の 2 節)。action と by の種類は形で受け、知っている値への寄せは Go の側 (ParseSuspension)
	suspActionPattern = `[a-z_]{1,32}`
	// userStateKeyPattern は state として数える値 (形に合い、active でないもの)。state=active は無いのと同じに読む。
	// Insights の正規表現に「でない」が無いので、active と 6 文字目までのどこかで違う並びを書き並べる (ValidUserState と同じものを受ける。FuzzUserValues)
	userStateKeyPattern = `[a-z_]{1,5}|[a-z_]{7,32}|[b-z_][a-z_]{5}|a[abd-z_][a-z_]{4}|ac[a-su-z_][a-z_]{3}|act[a-hj-z_][a-z_]{2}|acti[a-uw-z_][a-z_]|activ[a-df-z_]`
	stateActive         = "active"
)

const (
	authSuccess     = "success"
	authFailure     = "failure"
	authImpersonate = "impersonate"
	// maxUserKeys は種類・状態・手段・経路・理由ごとの数の key の上限。超えた分は otherKey にまとめる (ログ由来の値で key を増やし続けられないように)。
	maxUserKeys = 32
	otherKey    = "other"
)

// valuePatterns は名前付きキャプチャごとの値の形。
// auth_id の `none` (利用者を引けなかった) は ID の形に合うので、列にはそのまま出る。auth_id を軸に使う集計 (段 1 のチェック) は、`none` を ID なしとして除く。
var valuePatterns = map[string]string{
	"user_kind": userKindPattern, "user_id": userIDPattern, "by_kind": userKindPattern, "by_id": userIDPattern,
	"auth_result": authResultPattern, "auth_kind": userKindPattern, "auth_id": userIDPattern, "auth_via": authViaPattern,
	"auth_by_kind": userKindPattern, "auth_by_id": userIDPattern, "auth_reason": authReasonPattern,
	"user_state": userStatePattern, "signup_result": signupResultPattern, "signup_kind": userKindPattern, "signup_id": userIDPattern,
	"signup_via": signupViaPattern, "signup_by_kind": userKindPattern, "signup_by_id": userIDPattern,
	"trap_result": trapResultPattern, "trap_name": trapNamePattern, "trap_kind": trapKindPattern, "trap_id": userIDPattern, "trap_reason": trapReasonPattern,
	"susp_action": suspActionPattern, "susp_id": userIDPattern, "susp_by_kind": userKindPattern, "susp_by_id": userIDPattern,
}

// authVias は数えるときの手段の key (ADR 0098 の 1 節と、その追補の signup・confirm)。形に合うがほかの値は other に寄せる。
var authVias = map[string]bool{"password": true, "remember": true, "otp": true, "oauth": true, "app": true, "reset": true, "signup": true, "confirm": true, otherKey: true}

func lowerWord(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && c != '_' {
			return false
		}
	}
	return true
}

// ValidUserKind は利用者の種類の形 (小文字と _ の 32 文字まで) か。
func ValidUserKind(s string) bool { return lowerWord(s, 32) }

// ValidUserID はユーザー ID の形 (英数字・_・- の 64 文字まで) か。メールアドレスなど、ほかの文字を含む値は ID として扱わない。
func ValidUserID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func validAuthResult(s string) bool {
	return s == authSuccess || s == authFailure || s == authImpersonate
}
func validAuthVia(s string) bool    { return lowerWord(s, 32) }
func validAuthReason(s string) bool { return lowerWord(s, 64) }

// authViaKey は形に合った手段を、数えるときの key にする (9 つに無ければ other。known = false)。
func authViaKey(s string) (key string, known bool) {
	if authVias[s] {
		return s, true
	}
	return otherKey, false
}

// ValidUserState は state として数える値か (小文字と _ の 32 文字までで、active でない)。active は state が無いのと同じ。
func ValidUserState(s string) bool { return lowerWord(s, 32) && s != stateActive }

func validUserStateShape(s string) bool { return lowerWord(s, 32) }
func validSignupResult(s string) bool   { return s == authSuccess }
func validSignupVia(s string) bool      { return lowerWord(s, 32) }

// 罠の結果と種類のうち、数えるときにそのまま key にする値 (ADR 0106 の 1 節)。ほかの形に合う値は other に寄せる。
const (
	TrapLock   = "lock"
	TrapRecord = "record"
	TrapSkip   = "skip"
)

var (
	trapResults = map[string]bool{TrapLock: true, TrapRecord: true, TrapSkip: true}
	trapKinds   = map[string]bool{"form": true, "path": true, "api": true, "id": true}
)

// Trap は罠の当たりの行 1 つを読んだもの (形に合った値だけ。Result と Kind は知っている値か other)。
type Trap struct {
	Result, Name, Kind, ID, Reason string // ID は "none" (利用者なし) のことがある。Reason は無ければ空
	Unknown                        bool   // Result か Kind を other に寄せた
}

// ParseTrap は組 `<result> <name> <kind> <id> <reason か ->` を読む。形に合わなければ ok = false。
// クエリの中の突き合わせと同じ形を受ける (FuzzTrapTuple)。
func ParseTrap(s string) (Trap, bool) {
	f := strings.Split(s, " ")
	if len(f) != 5 || !lowerWord(f[0], 32) || !config.ValidTrapName(f[1]) || !lowerWord(f[2], 32) || !ValidUserID(f[3]) || f[4] != "-" && !lowerWord(f[4], 64) {
		return Trap{}, false
	}
	t := Trap{Result: f[0], Name: f[1], Kind: f[2], ID: f[3]}
	if f[4] != "-" {
		t.Reason = f[4]
	}
	if !trapResults[t.Result] {
		t.Result, t.Unknown = otherKey, true
	}
	if !trapKinds[t.Kind] {
		t.Kind, t.Unknown = otherKey, true
	}
	return t, true
}

// trapTuplePattern は組の形 (クエリの中で組にするとき)。
const trapTuplePattern = trapResultPattern + " " + trapNamePattern + " " + trapKindPattern + " " + userIDPattern + " (?:" + trapReasonPattern + "|-)"

// 凍結の action と by の種類のうち、数えるときにそのまま key にする値 (ADR 0106 の 2 節)。ほかの形に合う値は other に寄せる。
const (
	SuspLock    = "lock"
	SuspRelease = "release"
	SuspSystem  = "system"
)

var (
	suspActions = map[string]bool{SuspLock: true, SuspRelease: true}
	suspByKinds = map[string]bool{"admin": true, "api_key": true, SuspSystem: true}
)

// Suspension は凍結の行 1 つを読んだもの (形に合った値だけ。Action と ByKind は知っている値か other)。
type Suspension struct {
	Action, ID, ByKind, ByID string
	Unknown                  bool // Action か ByKind を other に寄せた
}

// ParseSuspension は組 `<action> <対象の ID> <by の種類> <by の ID>` を読む。形に合わなければ ok = false。
// クエリの中の突き合わせと同じ形を受ける (FuzzSuspensionTuple)。
func ParseSuspension(s string) (Suspension, bool) {
	f := strings.Split(s, " ")
	if len(f) != 4 || !lowerWord(f[0], 32) || !ValidUserID(f[1]) || !ValidUserKind(f[2]) || !ValidUserID(f[3]) {
		return Suspension{}, false
	}
	sp := Suspension{Action: f[0], ID: f[1], ByKind: f[2], ByID: f[3]}
	if !suspActions[sp.Action] {
		sp.Action, sp.Unknown = otherKey, true
	}
	if !suspByKinds[sp.ByKind] {
		sp.ByKind, sp.Unknown = otherKey, true
	}
	return sp, true
}

// systemLock は罠による凍結 (system の lock) か。
func (s *Suspension) systemLock() bool {
	return s != nil && s.Action == SuspLock && s.ByKind == SuspSystem
}

// suspTuplePattern は凍結の組の形 (クエリの中で組にするとき)。
const suspTuplePattern = suspActionPattern + " " + userIDPattern + " " + userKindPattern + " " + userIDPattern

// userProfile は request.user_id / request.auth から、行の parse と値の突き合わせを作る (どちらも無ければ何もしない)。
func userProfile(st *requestStage, r *config.Request) error {
	ug, err := r.UserGroups()
	if err != nil {
		return err
	}
	ag, err := r.AuthGroups()
	if err != nil {
		return err
	}
	sg, err := r.SignupGroups()
	if err != nil {
		return err
	}
	var parts []string
	add := func(flag, expr string, groups []string) {
		// 行の印のために全体を名前付きのキャプチャで包む。行末の $ は括弧の外に置く (config が「$ で終わる」ことを確かめている。
		// 実データで確かめた形 `(?<名前>…)$` に合わせる。意味は同じ)
		parts = append(parts, "parse @message /(?<"+flag+">"+escapeSlashes(prefixCaptures(strings.TrimSuffix(expr, "$"), rlPrefix))+")$/")
		for _, g := range groups {
			parts = append(parts, "parse "+rlPrefix+g+" /^(?<"+rlValid+g+">"+valuePatterns[g]+")$/")
		}
	}
	if len(ug) > 0 {
		st.userFrom, st.userFields = r.UserID.From, ug
		add(rlUserFlag, r.UserID.Regex, ug)
		// 決定 (開発リードの指摘): 種類と ID は同じ行の組として取る。1 つの要求に actor の行が複数あると、項目ごとの latest は
		// 別々の行の値になりうる (最後の行の ID が形に合わなければ、種類は最後の行・ID は前の行で、別人の key になる)。
		// そこで行の中で、形に合った種類と ID を 1 つの項目 (`<種類> <ID>`) にし、その項目を latest で取って 1 段目の後で分ける。
		// どちらかが形に合わない行は組にならない (前の形に合った行の組が使われる)。by の種類と ID も同じ
		for _, pr := range st.pairs() {
			parts = append(parts, pr.fields()...)
		}
	}
	if len(ag) > 0 {
		st.authFields = ag
		add(rlAuthFlag, r.Auth.Regex, ag)
	}
	// signup の行 (ADR 0098 の 1 節)。作った種類と ID (by も) は actor と同じく、同じ行の組として取る
	if len(sg) > 0 {
		st.signupFields = sg
		add(rlSignupFlag, r.Signup.Regex, sg)
		for _, pr := range st.signupPairs() {
			parts = append(parts, pr.fields()...)
		}
	}
	// 罠の行 (ADR 0106 の 1 節)。5 つの値を同じ行の組として取る (どれかが形に合わなければ組にならない。理由の無い行は "-")
	tg, err := r.TrapGroups()
	if err != nil {
		return err
	}
	if len(tg) > 0 {
		st.trapFields = tg
		add(rlTrapFlag, r.Trap.Regex, tg)
		reason := `"-"`
		if containsStr(tg, "trap_reason") {
			reason = `coalesce(` + rlValid + `trap_reason, ` + rlPrefix + `trap_reason, "-")`
		}
		expr := `coalesce(` + rlValid + `trap_result, ""), " ", coalesce(` + rlValid + `trap_name, ""), " ", coalesce(` + rlValid + `trap_kind, ""), " ", coalesce(` + rlValid + `trap_id, ""), " ", ` + reason
		parts = append(parts, "fields concat("+expr+") as "+rlTrapRaw, "parse "+rlTrapRaw+" /^(?<"+rlValid+"trap>"+trapTuplePattern+")$/")
	}
	// 凍結の行 (ADR 0106 の 2 節)。4 つの値を同じ行の組として取る (どれかが形に合わなければ組にならない)
	pg, err := r.SuspensionGroups()
	if err != nil {
		return err
	}
	if len(pg) > 0 {
		// 決定 (A の長さ): 値ごとの突き合わせ (parse 4 本) を置かず、取り出した値をつないだ組に形を 1 度だけ当てる。4 つの値はどれも必須で、
		// どの値の形も空白を含まないので、組の形への全体一致は値ごとの全体一致と同じものを受ける (FuzzSuspensionTuple)
		st.suspFields = pg
		add(rlSuspFlag, r.Suspension.Regex, nil)
		expr := `coalesce(` + rlPrefix + `susp_action, ""), " ", coalesce(` + rlPrefix + `susp_id, ""), " ", coalesce(` + rlPrefix + `susp_by_kind, ""), " ", coalesce(` + rlPrefix + `susp_by_id, "")`
		parts = append(parts, "fields concat("+expr+") as "+rlSuspRaw, "parse "+rlSuspRaw+" /^(?<"+rlValid+"susp>"+suspTuplePattern+")$/")
	}
	st.userPrelude = strings.Join(parts, "\n| ")
	return nil
}

// loosePrelude は緩い形の印の parse (解釈率のクエリだけに置く)。
func (st *requestStage) loosePrelude() []string {
	var out []string
	for _, l := range st.looseLines() {
		out = append(out, "parse @message /(?<"+l.flag+">"+l.text+")/")
	}
	return out
}

// looseLines は、このソースが読むアプリの行の緩い形。
func (st *requestStage) looseLines() []looseLine {
	var out []looseLine
	if len(st.userFields) > 0 {
		out = append(out, looseUserLine)
	}
	if len(st.authFields) > 0 {
		out = append(out, looseAuthLine)
	}
	if len(st.signupFields) > 0 {
		out = append(out, looseSignupLine)
	}
	if len(st.trapFields) > 0 {
		out = append(out, looseTrapLine)
	}
	if len(st.suspFields) > 0 {
		out = append(out, looseSuspLine)
	}
	return out
}

// actorPair は同じ行の組として取る種類と ID の項目 (raw は行の中で組にした一時フィールド、pair は形に合った組、out は 1 段目の列)。
// state が空でなければ、組の 3 つ目に state を入れる (ADR 0098 の 1 節。state= の無い行は "-"、形に合わない state の行は組にならない)。
type actorPair struct{ kind, id, state, raw, pair, out string }

// fields は行の中で組を作る fields と parse。
func (pr actorPair) fields() []string {
	expr := `coalesce(` + rlValid + pr.kind + `, ""), " ", coalesce(` + rlValid + pr.id + `, "")`
	pattern := userKindPattern + " " + userIDPattern
	if pr.state != "" {
		// 形に合った state、無ければ取り出した値 (形に合わないので組にならない)、それも無ければ "-"
		expr += `, " ", coalesce(` + rlValid + pr.state + `, ` + rlPrefix + pr.state + `, "-")`
		pattern += " (?:" + userStatePattern + "|-)"
	}
	return []string{"fields concat(" + expr + ") as " + pr.raw, "parse " + pr.raw + " /^(?<" + pr.pair + ">" + pattern + ")$/"}
}

// pairs は組にする項目 (user_kind と user_id (と state)、by_kind と by_id。state と by は書いたときだけ)。
func (st *requestStage) pairs() []actorPair {
	user := actorPair{kind: "user_kind", id: "user_id", raw: rlPrefix + "up", pair: rlValid + "user", out: rlPrefix + "user"}
	if st.hasUserField("user_state") {
		user.state = "user_state"
	}
	out := []actorPair{user}
	if st.hasUserField("by_id") {
		out = append(out, actorPair{kind: "by_kind", id: "by_id", raw: rlPrefix + "bp", pair: rlValid + "by", out: rlPrefix + "by"})
	}
	return out
}

// signupPairs は signup の行の組 (signup_kind と signup_id、signup_by_kind と signup_by_id。by は書いたときだけ)。
func (st *requestStage) signupPairs() []actorPair {
	out := []actorPair{{kind: "signup_kind", id: "signup_id", raw: rlPrefix + "sp", pair: rlValid + "signup", out: rlPrefix + "signup"}}
	if containsStr(st.signupFields, "signup_by_id") {
		out = append(out, actorPair{kind: "signup_by_kind", id: "signup_by_id", raw: rlPrefix + "sbp", pair: rlValid + "signup_by", out: rlPrefix + "signup_by"})
	}
	return out
}

// userSplit は 1 段目の後に、組の列を種類と ID の列に分ける parse (user_kind・user_id・by_kind・by_id)。
func (st *requestStage) userSplit() []string {
	var out []string
	if len(st.trapFields) > 0 {
		out = append(out, "parse "+rlTrap+" /^(?<trap_result>"+trapResultPattern+") (?<trap_name>"+trapNamePattern+") (?<trap_kind>"+trapKindPattern+") (?<trap_id>"+userIDPattern+") (?<trap_reason>"+trapReasonPattern+"|-)$/")
	}
	if len(st.suspFields) > 0 {
		out = append(out, "parse "+rlSusp+" /^(?<susp_action>"+suspActionPattern+") (?<susp_id>"+userIDPattern+") (?<susp_by_kind>"+userKindPattern+") (?<susp_by_id>"+userIDPattern+")$/")
	}
	if len(st.userFields) == 0 {
		return out
	}
	for _, pr := range st.pairs() {
		if pr.state == "" {
			out = append(out, "parse "+pr.out+" /^(?<"+pr.kind+">"+userKindPattern+") (?<"+pr.id+">"+userIDPattern+")$/")
			continue
		}
		// state は active でないものだけを列にする (active と "-" は state なし)
		out = append(out, "parse "+pr.out+" /^(?<"+pr.kind+">"+userKindPattern+") (?<"+pr.id+">"+userIDPattern+") (?<"+rlUserState+">"+userStatePattern+"|-)$/",
			"parse "+rlUserState+" /^(?<"+pr.state+">"+userStateKeyPattern+")$/")
	}
	return out
}

func (st *requestStage) hasUserField(name string) bool { return containsStr(st.userFields, name) }
func (st *requestStage) hasAuthField(name string) bool { return containsStr(st.authFields, name) }

// userAggs は 1 段目に足す集計 (行の数と、形に合った最後の値)。lines (解釈率のクエリ) なら緩い形の行の数も。
func (st *requestStage) userAggs(lines bool) []string {
	var aggs []string
	if len(st.userFields) > 0 {
		// 数えるのは、種類と ID の両方が形に合った行 (組になった行)
		aggs = append(aggs, "count("+rlUserFlag+") as "+rlUserLines, "count("+rlValid+"user) as "+rlUsers)
		if st.hasUserField("by_id") {
			aggs = append(aggs, "count("+rlValid+"by) as "+rlBys)
		}
		for _, pr := range st.pairs() {
			aggs = append(aggs, "latest("+pr.pair+") as "+pr.out)
		}
	}
	if len(st.authFields) > 0 {
		aggs = append(aggs, "count("+rlAuthFlag+") as "+rlAuthLines)
		for _, g := range st.authFields {
			aggs = append(aggs, "latest("+rlValid+g+") as "+g)
		}
	}
	if len(st.signupFields) > 0 {
		aggs = append(aggs, "count("+rlSignupFlag+") as "+rlSignupLines, "count("+rlValid+"signup) as "+rlSignups, "latest("+rlValid+"signup_result) as signup_result")
		if containsStr(st.signupFields, "signup_via") {
			aggs = append(aggs, "latest("+rlValid+"signup_via) as signup_via")
		}
		if containsStr(st.signupFields, "signup_by_id") {
			aggs = append(aggs, "count("+rlValid+"signup_by) as "+rlSignupBys)
		}
	}
	if len(st.trapFields) > 0 {
		aggs = append(aggs, "count("+rlTrapFlag+") as "+rlTrapLines, "count("+rlValid+"trap) as "+rlTraps, "latest("+rlValid+"trap) as "+rlTrap)
	}
	if len(st.suspFields) > 0 {
		aggs = append(aggs, "count("+rlSuspFlag+") as "+rlSuspLines, "count("+rlValid+"susp) as "+rlSusps, "latest("+rlValid+"susp) as "+rlSusp)
		if lines {
			// 凍結の時刻 (時の値と表 suspension_open の材料)。A は持たない (A の長さ。案 C)
			aggs = append(aggs, "min(@timestamp) as "+rlSuspTS)
		}
	}
	if lines {
		for _, l := range st.looseLines() {
			aggs = append(aggs, "count("+l.flag+") as "+l.lines)
		}
	}
	return aggs
}

// userLines は解釈率のクエリの 2 段目に足す集計 (行の種類ごとの数) と軸。
func (st *requestStage) userLines() (aggs, group []string) {
	if len(st.userFields) > 0 {
		aggs = append(aggs, "sum("+rlUserLines+") as "+rlKindUser)
		group = append(group, "user_kind", rlUsers, rlUserLines)
		if st.hasUserField("user_state") {
			group = append(group, "user_state")
		}
		if st.hasUserField("by_id") {
			group = append(group, rlBys)
		}
	}
	if len(st.authFields) > 0 {
		aggs = append(aggs, "sum("+rlAuthLines+") as "+rlKindAuth)
		group = append(group, "auth_result")
		for _, g := range []string{"auth_via", "auth_reason"} {
			if st.hasAuthField(g) {
				group = append(group, g)
			}
		}
		group = append(group, rlAuthLines)
	}
	if len(st.signupFields) > 0 {
		aggs = append(aggs, "sum("+rlSignupLines+") as "+rlKindSignup)
		group = append(group, "signup_result", rlSignups, rlSignupLines)
		if containsStr(st.signupFields, "signup_via") {
			group = append(group, "signup_via")
		}
		if containsStr(st.signupFields, "signup_by_id") {
			group = append(group, rlSignupBys)
		}
	}
	if len(st.trapFields) > 0 {
		// 罠の当たりは日の値に数えるだけなので、ID は軸にしない (行を増やさない。送り元ごとの当たりは A が数える)
		aggs = append(aggs, "sum("+rlTrapLines+") as "+rlKindTrap)
		group = append(group, "trap_result", "trap_name", "trap_kind", "trap_reason", rlTraps, rlTrapLines)
	}
	if len(st.suspFields) > 0 {
		// 凍結の数は日の値に数えるだけなので、対象と操作者の ID は軸にしない (行を増やさない。操作者ごとの数は A が数える)。
		// 罠の軸と同じ行にあるので、罠の lock と凍結の行の有無を突き合わせられる (lock_without_suspension)
		aggs = append(aggs, "sum("+rlSuspLines+") as "+rlKindSusp, "min("+rlSuspTS+") as "+rlSuspT0, "max("+rlSuspTS+") as "+rlSuspT1)
		// 決定 (ADR 0106 の 2 節の追記。案 C): 対象と操作者の ID も軸にする。凍結の無い要求ではどれも null で、行が割れるのは凍結の要求だけ (ほぼ 1 件 1 行)。
		// 行の上限では lines_total の小さい凍結の行から落ちる (解釈率は守られ、凍結の数は下限になる。truncated に出る)
		group = append(group, "susp_action", "susp_by_kind", "susp_id", "susp_by_id", rlSusps, rlSuspLines)
	}
	for _, l := range st.looseLines() {
		aggs = append(aggs, "sum("+l.lines+") as "+l.total)
	}
	return aggs, group
}

// newStats はこのソースのリクエスト単位の集計の入れ物 (ユーザー ID・auth を読む設定なら、その分も数える)。st が nil でもよい。
func (st *requestStage) newStats(expected float64) collect.RequestStats {
	rs := collect.RequestStats{Expected: expected}
	if st == nil {
		return rs
	}
	if len(st.userFields) > 0 {
		rs.Users = &collect.UserStats{From: st.userFrom, Kinds: map[string]int64{}}
	}
	if len(st.authFields) > 0 {
		rs.Auth = &collect.AuthStats{Via: map[string]int64{}, Reasons: map[string]int64{}}
	}
	if len(st.signupFields) > 0 {
		rs.Signups = &collect.SignupStats{Via: map[string]int64{}}
	}
	if len(st.trapFields) > 0 {
		rs.Traps = &collect.TrapStats{ByResult: map[string]int64{}, Hits: map[string]int64{}, Skips: map[string]int64{}}
	}
	if len(st.suspFields) > 0 {
		rs.Suspensions = &collect.SuspensionStats{Events: map[string]int64{}, Hours: map[string]int64{}, Operators: map[string]int64{}, OperatorHours: map[string]int64{},
			Targets: map[string]*collect.SuspensionTarget{}}
		if len(st.trapFields) > 0 {
			rs.Suspensions.LockWithoutSuspension = new(int64)
		}
	}
	if rs.Users != nil && st.hasUserField("user_state") {
		rs.Users.States = map[string]int64{}
	}
	return rs
}

// readUserRow は解釈率のクエリの結果の 1 行のうち、ユーザー ID と auth の列を読む。
//
// 決定 (ADR 0052): クエリの中で形と突き合わせた値を、ここでもう一度確かめる (Insights の結果はログ由来の値)。
// 形に合わない値は項目にせず、行があったことだけを「捨てた」として残す。種類の無い ID・ID の無い種類は ID つきにしない。
// 手段は成功のとき、理由は失敗のときだけ読む (形に合わなければ、手段・理由なしの成功・失敗)。
func readUserRow(r map[string]string, rr *requestRow) {
	if kind := r["user_kind"]; num(r[rlUsers]) > 0 && ValidUserKind(kind) {
		rr.User, rr.UserKind = true, kind
		rr.By = num(r[rlBys]) > 0
		if s := r["user_state"]; ValidUserState(s) {
			rr.UserState = s
		}
	} else if num(r[rlUserLines]) > 0 {
		rr.UserInvalid = true
	}
	switch res := r["auth_result"]; {
	case validAuthResult(res):
		rr.Auth = res
		if via := r["auth_via"]; res == authSuccess && validAuthVia(via) {
			rr.AuthVia, rr.AuthViaKnown = authViaKey(via)
		}
		if reason := r["auth_reason"]; res == authFailure && validAuthReason(reason) {
			rr.AuthReason = reason
		}
	case num(r[rlAuthLines]) > 0:
		rr.AuthInvalid = true
	}
	// signup の行 (ADR 0098 の 1 節): 作った種類と ID が形に合い、結果が success のものだけを登録に数える
	if num(r[rlSignups]) > 0 && validSignupResult(r["signup_result"]) {
		rr.Signup = true
		if via := r["signup_via"]; validSignupVia(via) {
			rr.SignupVia = via
		}
		rr.SignupBy = num(r[rlSignupBys]) > 0
	} else if num(r[rlSignupLines]) > 0 {
		rr.SignupInvalid = true
	}
	// 罠の行 (ADR 0106 の 1 節): 解釈率のクエリは ID を軸にしない (none を置いて同じ規則で読む)
	if tr, ok := ParseTrap(strings.Join([]string{r["trap_result"], r["trap_name"], r["trap_kind"], "none", r["trap_reason"]}, " ")); ok && num(r[rlTraps]) > 0 {
		rr.Trap = &tr
	} else if num(r[rlTrapLines]) > 0 {
		rr.TrapInvalid = true
	}
	// 凍結の行 (ADR 0106 の 2 節)。段 3 の前半の版の部品の行は対象と操作者の ID の列を持たない (none を置いて数だけを読む)
	id, byID := r["susp_id"], r["susp_by_id"]
	_, hasID := r["susp_id"]
	if !hasID {
		id, byID, rr.SuspLegacy = "none", "none", true
	}
	if sp, ok := ParseSuspension(strings.Join([]string{r["susp_action"], id, r["susp_by_kind"], byID}, " ")); ok && num(r[rlSusps]) > 0 {
		rr.Susp = &sp
		if t, ok := parseTime(r[rlSuspT0]); ok {
			rr.SuspT0 = t
			rr.SuspT1 = t
			if t1, ok := parseTime(r[rlSuspT1]); ok && !t1.Before(t) {
				rr.SuspT1 = t1
			}
		}
	} else if num(r[rlSuspLines]) > 0 {
		rr.SuspInvalid = true
	}
	rr.LockNoSusp = rr.Trap != nil && rr.Trap.Result == TrapLock && !rr.SuspInvalid && !rr.Susp.systemLock()
}

// addKey は key ごとの数に n を足す。key の数が上限に達していれば otherKey にまとめる。
func addKey(m map[string]int64, key string, n int64) {
	if _, ok := m[key]; !ok && len(m) >= maxUserKeys {
		key = otherKey
	}
	m[key] += n
}

// addUserRow は rr を、ユーザー ID と auth の集計に足す (hits は rr の数えるリクエストの数)。
func addUserRow(st *collect.RequestStats, rr requestRow, hits int64) {
	if hits <= 0 {
		return
	}
	if u := st.Users; u != nil {
		switch {
		case rr.User:
			u.Requests += hits
			addKey(u.Kinds, rr.UserKind, hits)
			if rr.By {
				u.By += hits
			}
			if rr.UserState != "" && u.States != nil {
				addKey(u.States, rr.UserState, hits)
			}
		case rr.UserInvalid:
			u.Invalid += hits
		}
	}
	if a := st.Auth; a != nil {
		switch {
		case rr.Auth == authSuccess:
			a.Success += hits
			addKey(a.Via, rr.AuthVia, hits)
			if rr.AuthVia != "" && !rr.AuthViaKnown {
				a.ViaUnknown += hits
			}
		case rr.Auth == authFailure:
			a.Failure += hits
			addKey(a.Reasons, rr.AuthReason, hits)
		case rr.Auth == authImpersonate:
			a.Impersonate += hits
		case rr.AuthInvalid:
			a.Invalid += hits
		}
	}
	if s := st.Signups; s != nil {
		switch {
		case rr.Signup:
			s.Success += hits
			addKey(s.Via, rr.SignupVia, hits)
			if rr.SignupBy {
				s.By += hits
			}
		case rr.SignupInvalid:
			s.Invalid += hits
		}
	}
	if t := st.Traps; t != nil {
		switch {
		case rr.Trap != nil:
			addTrap(t, *rr.Trap, hits)
		case rr.TrapInvalid:
			t.Invalid += hits
		}
	}
	if s := st.Suspensions; s != nil {
		switch {
		case rr.Susp != nil:
			s.Total += hits
			s.Events[rr.Susp.Action+"|"+rr.Susp.ByKind] += hits
			if rr.Susp.Unknown {
				s.Unknown += hits
			}
		case rr.SuspInvalid:
			s.Invalid += hits
		}
		if rr.LockNoSusp && s.LockWithoutSuspension != nil {
			*s.LockWithoutSuspension += hits
		}
		addSuspension(s, rr, hits)
	}
}

// maxSuspOperators は日ごとの操作者の key の上限 (超えた操作者は <種類>:other。ログ由来の値で key を増やし続けない)。
const maxSuspOperators = 100

// addSuspension は凍結の行 1 つ (hits 件) を、時ごと・操作者ごとの数と表の材料に足す (ADR 0106 の 2 節。案 C)。
// 時刻の読めない行と、ID の列の無い行 (段 3 の前半の版の部品) は数 (Total・Events) だけ。
func addSuspension(s *collect.SuspensionStats, rr requestRow, hits int64) {
	sp := rr.Susp
	if sp == nil || rr.SuspT0.IsZero() {
		return
	}
	hour := rr.SuspT0.UTC().Format("15")
	s.Hours[sp.Action+"|"+sp.ByKind+"|"+hour] += hits
	if rr.SuspLegacy {
		return
	}
	if sp.Action == SuspLock {
		op := sp.ByKind + ":" + sp.ByID
		if _, seen := s.Operators[op]; !seen && len(s.Operators) >= maxSuspOperators {
			op = sp.ByKind + ":" + otherKey
		}
		s.Operators[op] += hits
		s.OperatorHours[op+"|"+hour] += hits
	}
	if sp.Action == otherKey {
		return // 知らない action は表の材料にしない
	}
	tg := s.Targets[sp.ID]
	if tg == nil {
		tg = &collect.SuspensionTarget{}
		s.Targets[sp.ID] = tg
	}
	switch sp.Action {
	case SuspLock:
		if tg.LockFirst.IsZero() || rr.SuspT0.Before(tg.LockFirst) {
			tg.LockFirst, tg.ByKind = rr.SuspT0, sp.ByKind
		}
		if rr.SuspT1.After(tg.LockLast) {
			tg.LockLast = rr.SuspT1
		}
	case SuspRelease:
		if rr.SuspT1.After(tg.ReleaseLast) {
			tg.ReleaseLast = rr.SuspT1
		}
	}
}

// addTrap は罠の当たり 1 つ (hits 件) を数える。名前は MaxTrapNames 個までで、超えた名前は other にまとめる。
func addTrap(t *collect.TrapStats, tr Trap, hits int64) {
	t.Total += hits
	addKey(t.ByResult, tr.Result, hits)
	if tr.Unknown {
		t.Unknown += hits
	}
	name := tr.Name
	if !trapNameSeen(t, name) && trapNameCount(t) >= config.MaxTrapNames {
		name = otherKey
	}
	t.Hits[tr.Result+"|"+name] += hits
	if tr.Result == TrapSkip {
		t.Skips[name+"|"+tr.Reason] += hits
	}
}

func trapNameSeen(t *collect.TrapStats, name string) bool {
	for k := range t.Hits {
		if _, n, _ := strings.Cut(k, "|"); n == name {
			return true
		}
	}
	return false
}

func trapNameCount(t *collect.TrapStats) int {
	names := map[string]bool{}
	for k := range t.Hits {
		if _, n, _ := strings.Cut(k, "|"); n != otherKey {
			names[n] = true
		}
	}
	return len(names)
}

// userConfigured はユーザー ID を取り出す設定のあるソースか (http_user を出す)。
func (c *Collector) userConfigured() bool { return c.prof.req != nil && c.prof.req.userFrom != "" }

var _ collect.AvailabilityReporter = (*Collector)(nil)

// Unavailable は、ユーザー ID を取り出す設定はあるが、直近の Collect で ID の付いたリクエストが 0 件だったときに http_user を返す。
//
// 決定 (ADR 0051 の 2 節・4 節): 「取れなくなった」を「何も起きていない」と取り違えない。engine は http_user を必要とするチェックを skip し、
// coverage.checks_skipped に理由を出す。http_access の集計 (段 0) はそのまま動く。
func (c *Collector) Unavailable() map[record.Kind]string {
	if !c.userConfigured() {
		return nil
	}
	if c.stats != nil && c.stats.Requests != nil && c.stats.Requests.Users != nil && c.stats.Requests.Users.Requests > 0 {
		return nil
	}
	return map[record.Kind]string{record.KindHTTPUser: fmt.Sprintf(
		"ユーザー ID の付いたリクエストがこの run に 0 件 (request.user_id.from: %s)。ユーザー ID の要るチェックは見ていない", c.prof.req.userFrom)}
}

// warnUsers は、ユーザー ID が 0 件・捨てた値があることを WARN に出す。
func (c *Collector) warnUsers() {
	rs := c.stats.Requests
	if rs == nil {
		return
	}
	if u := rs.Users; u != nil {
		if u.Requests == 0 && rs.Starts > 0 {
			c.Logger.Warn("no requests with a user id; checks that need http_user are skipped in this run", "code", codes.UserIDMissing, "source", c.src.ID, "log_group", c.src.LogGroup,
				"from", u.From, "requests", rs.Starts)
		}
		if u.Invalid > 0 {
			c.Logger.Warn("user ids that do not fit the allowed form were dropped (letters, digits, _ and -, up to 64)", "code", codes.UserIDInvalid, "source", c.src.ID, "requests", u.Invalid)
		}
	}
	if a := rs.Auth; a != nil && a.Invalid > 0 {
		c.Logger.Warn("auth results that do not fit the allowed form were dropped", "code", codes.UserIDInvalid, "source", c.src.ID, "requests", a.Invalid)
	}
	if s := rs.Signups; s != nil && s.Invalid > 0 {
		c.Logger.Warn("signup lines that do not fit the allowed form were dropped", "code", codes.UserIDInvalid, "source", c.src.ID, "requests", s.Invalid)
	}
	if t := rs.Traps; t != nil && t.Invalid > 0 {
		c.Logger.Warn("trap lines that do not fit the allowed form were dropped", "code", codes.UserIDInvalid, "source", c.src.ID, "requests", t.Invalid)
	}
	if s := rs.Suspensions; s != nil && s.Invalid > 0 {
		c.Logger.Warn("suspension lines that do not fit the allowed form were dropped", "code", codes.UserIDInvalid, "source", c.src.ID, "requests", s.Invalid)
	}
}

// emitUsers は 1 日分のユーザー ID と auth の集計を日次の metric にする (From は http_user)。
func (c *Collector) emitUsers(ctx context.Context, day string, st *collect.RequestStats, sink collect.RecordSink) error {
	emit := func(name, key string, v int64) error {
		return sink.Emit(ctx, record.Metric{Date: day, Source: c.src.ID, From: record.KindHTTPUser, Metric: name, Key: key, Value: float64(v)})
	}
	keyed := func(name string, m map[string]int64) error {
		for _, k := range sortedDays(m) {
			if err := emit(name, k, m[k]); err != nil {
				return err
			}
		}
		return nil
	}
	if u := st.Users; u != nil {
		if err := keyed(MetricUserRequests, u.Kinds); err != nil {
			return err
		}
		if err := emit(MetricUserRequestsBy, "", u.By); err != nil {
			return err
		}
		if err := emit(MetricUserIDInvalid, "", u.Invalid); err != nil {
			return err
		}
		if u.States != nil {
			if err := keyed(MetricUserRequestsState, u.States); err != nil {
				return err
			}
		}
	}
	if a := st.Auth; a != nil {
		if err := keyed(MetricAuthSuccess, a.Via); err != nil {
			return err
		}
		if err := keyed(MetricAuthFailures, a.Reasons); err != nil {
			return err
		}
		if err := emit(MetricAuthImpersonate, "", a.Impersonate); err != nil {
			return err
		}
		if err := emit(MetricAuthInvalid, "", a.Invalid); err != nil {
			return err
		}
		if err := emit(MetricAuthViaUnknown, "", a.ViaUnknown); err != nil {
			return err
		}
	}
	if s := st.Signups; s != nil {
		if err := keyed(MetricSignupSuccess, s.Via); err != nil {
			return err
		}
		if err := emit(MetricSignupBy, "", s.By); err != nil {
			return err
		}
		if err := emit(MetricSignupInvalid, "", s.Invalid); err != nil {
			return err
		}
	}
	if t := st.Traps; t != nil {
		if err := keyed(MetricTrapHits, t.Hits); err != nil {
			return err
		}
		if err := keyed(MetricTrapSkip, t.Skips); err != nil {
			return err
		}
		if err := emit(MetricTrapInvalid, "", t.Invalid); err != nil {
			return err
		}
		if err := emit(MetricTrapUnknown, "", t.Unknown); err != nil {
			return err
		}
	}
	if s := st.Suspensions; s != nil {
		if err := keyed(MetricSuspensionEvents, s.Events); err != nil {
			return err
		}
		if err := emit(MetricSuspensionInvalid, "", s.Invalid); err != nil {
			return err
		}
		if err := emit(MetricSuspensionUnknown, "", s.Unknown); err != nil {
			return err
		}
		if s.LockWithoutSuspension != nil {
			if err := emit(MetricTrapLockNoSuspension, "", *s.LockWithoutSuspension); err != nil {
				return err
			}
		}
		for name, m := range map[string]map[string]int64{MetricSuspensionEventsHour: s.Hours, MetricSuspensionByOperator: s.Operators, MetricSuspensionByOperatorH: s.OperatorHours} {
			if err := keyed(name, m); err != nil {
				return err
			}
		}
		if err := c.applySuspensions(ctx, day, s, sink); err != nil {
			return err
		}
	}
	return nil
}
