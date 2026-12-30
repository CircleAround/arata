package config

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// UserInactiveAccess は user_inactive_access (有効でない利用者の身元で来た要求。ADR 0098 の 2 節) の設定。
//
// 決定 (ADR 0098 の実装の 2 段目):
//   - 2 段目で見るのは印 S (state が states にある actor の付いた要求) だけ。3 段目の前半で D (休眠。dormant_days と user_last_seen) を足す。
//     3 段目の後半で R・N・X の設定 (reset_window・return_gap・suspect_ip_reasons・cloud_ranges) を足した
//   - 暗黙の既定を持たない (ADR 0014)。sources も states も既定は空で、雛形 (config init) が states: [withdrawn, suspended, deleted] を書き出す。
//     sources を書いたら states は必須 (空だと、どの状態も unknown_state になる)
//   - sources・states・ignore_states は収集の条件 (日の値の形を決める。CollectionParams)。overrides では変えられない
type UserInactiveAccess struct {
	// Sources はクエリ A (user_activity) を流す request_lines のソース (request.user_id に user_state を書いたもの)。空なら流さない。
	Sources []string `yaml:"sources" unset:"読まない" desc:"有効でない利用者の要求を数えるソースの id (request_lines で request.user_id に user_state を書いたもの)。空なら読まない。集計条件"`
	// States は有効でない状態 (通った要求は critical、すべて拒まれたら medium)。
	States []string `yaml:"states" unset:"sources を書いたら誤り (必須)" template:"withdrawn|suspended|deleted" pattern:"@stateValue" desc:"有効でない状態 (アプリが state= に出す値)。通った要求は critical、すべて拒まれたら medium。案の値。アプリの値に合わせる。集計条件"`
	// IgnoreStates は数えるだけの状態 (アプリが通す作りの状態。例 unconfirmed)。
	IgnoreStates []string `yaml:"ignore_states" unset:"states に無い状態はすべて unknown_state になる" pattern:"@stateValue" desc:"数えるだけの状態 (アプリが通す作りの状態。例 [unconfirmed])。states にもここにも無い値は unknown_state (medium)。集計条件"`
	// DormantDays は印 D (休眠) の日数。前回の活動の日がこれより前か、記録が無い利用者 (ADR 0098 の 2 節・4 節)。
	// 決定: D の判定は収集の側で行い、日の値 (inactive_signals) の形を決めるので、収集の条件 (overrides では変えられない)。
	DormantDays int `yaml:"dormant_days" default:"90" minimum:"1" maximum:"@MaxDormantDays" desc:"休眠 (印 D) の日数。前回の活動の日がこれより前か、記録が無い利用者。D だけでは報告せず、数を coverage に出す。user_last_seen の始まりから、この日数が過ぎるまでは分からない。集計条件"`
	// ResetWindow は印 R (再設定の後の利用) と N (認証の行なしの復帰) の窓 (分の単位で 5m〜24h)。収集の条件。
	ResetWindow string `yaml:"reset_window" default:"1h" pattern:"@duration" desc:"再設定の後の利用 (印 R) と、認証の行なしの復帰 (印 N) の窓 (5m〜24h)。R と強い印 1 つか弱い印 2 つで high・弱い印 1 つで medium、N と D と強い X で high (ADR 0107)。集計条件"`
	// ReturnGap は印 N の「間を空けて」(日の単位で 1d〜dormant_days)。収集の条件。
	// 決定 (3 段目の後半): 前の活動は user_last_seen の日でしか分からないので、日の単位にする。前の活動の日 ≦ その日 − 1 日 − return_gap のとき (間が return_gap 以上と言える)。
	ReturnGap string `yaml:"return_gap" default:"24h" pattern:"@duration" desc:"印 N の「間を空けて」(日の単位。1d〜dormant_days)。前の活動の日がその日 − 1 日 − この日数より前で、戻った最初の要求の前の reset_window に auth の成功が無い。集計条件"`
	// SuspectIPReasons は印 X に使う怪しい IP の一覧 (ADR 0069) の理由 (ip_list.reasons に書いたもの)。空なら使わない。判定だけ。
	// 決定 (3 段目の後半): ADR 0098 の 7 節の案の suspect_ip_list.reasons を 1 段の項目にした (パラメータの表と overrides が葉の項目を 1 つずつ扱うため)。
	SuspectIPReasons []string `yaml:"suspect_ip_reasons" jsonschema:"enum=@ipListReasons" unset:"怪しい IP の一覧を印 X に使わない" template:"waf_block|probe|sign_in_failure" desc:"怪しい送り元 (印 X) に使う、怪しい IP の一覧 (ip_list) の理由。ip_list.reasons に書いたものだけ。空なら使わない"`
	// CloudRanges は印 X にクラウドの事業者の範囲 (ADR 0095。ip_ranges) を使うか。ip_ranges が無ければ使わない。判定だけ。
	CloudRanges bool `yaml:"cloud_ranges" unset:"クラウドの範囲を印 X に使わない" template:"true" desc:"怪しい送り元 (印 X) にクラウドの事業者の範囲 (ip_ranges) を使う。ip_ranges が無ければ使わない (coverage に出す)"`
	// RelayRanges は、中継の出口 (ADR 0104。ip_ranges の icloud_relay) を、印 X の ip_list・cloud の理由にしないか。判定だけ。
	// 決定 (ADR 0104 の 4 節): 中継の出口は多数の正規の利用者が共有するので、一覧に当たっても「怪しい送り元」の根拠にならない。
	// 外した理由は data の relay に残す (X を強い印・弱い印に分ける ADR が使えるように)。既定を持たない (雛形が true を書く)
	RelayRanges bool `yaml:"relay_ranges" unset:"中継の出口も、ほかの IP と同じに扱う" template:"true" desc:"中継の出口 (ip_ranges の icloud_relay) を、怪しい送り元 (印 X) の ip_list・cloud の理由にしない (共有の出口。外した理由は data の relay に残す)。中継の一覧が無ければ何もしない"`
	// StrongIPReasons は、怪しい IP の一覧の理由のうち強い X にするもの (ADR 0107 の 2 節。suspect_ip_reasons の部分集合)。判定だけ。
	// 決定: 中継・共有の送り元は、この理由でも弱い X にする。ここに無い理由 (雛形では sign_in_failure) は弱い X。既定を持たない (雛形が [waf_block, probe] を書く)
	StrongIPReasons []string `yaml:"strong_ip_reasons" jsonschema:"enum=@ipListReasons" unset:"一覧の理由はすべて弱い X にする" template:"waf_block|probe" desc:"suspect_ip_reasons のうち強い X にする理由 (攻撃の一覧の送り元。中継・共有の送り元なら弱い)。ほかの理由は弱い X。R と強い印 1 つ、または弱い印 2 つで high、弱い印 1 つは medium (ADR 0107)"`
	// Anonymous は、匿名のネットワークの出口 (ip_ranges の tor_exit) を強い X にするか (ADR 0107 の 2 節)。false なら弱い X。判定だけ。既定を持たない (雛形が true を書く)
	Anonymous bool `yaml:"anonymous" unset:"匿名のネットワークの出口は弱い X にする" template:"true" desc:"匿名のネットワークの出口 (ip_ranges の tor_exit) を強い X にする。false なら弱い X。一覧が無ければ使わない (coverage に出す)"`
	// PassedExempt は、その状態の利用者がその入口に来て通っても passed に数えない規則 (ADR 0105)。既定は空 (ADR 0014)。収集の条件。
	// 凍結 (suspended など) の利用者にも、アプリが壊れないよう少数の入口 (サインアウト、版の確認など) を通す作りのため。
	PassedExempt []PassedExempt `yaml:"-" unset:"どの入口も除外しない" maxItems:"@MaxPassedExempt" desc:"その状態の利用者にもアプリが通す入口 (サインアウト・版の確認など)。当たって通った要求は passed に数えない (例 [{ states: [suspended], method: GET, path: /api/app/version }])。path は glob (全体一致、問い合わせは見ない)。method は必須。10 まで。空なら除外しない。集計条件 (ADR 0105)"`
	// ExemptUse は passed_exempt の行 (ADR 0153)。読み込みが PassedExempt に開く。
	ExemptUse []ExemptRow `yaml:"passed_exempt" unset:"どの入口も除外しない" maxItems:"@MaxPassedExempt" desc:"その状態の利用者にもアプリが通す口 (サインアウト・版の確認など。例 [{ use: sign_out, states: [suspended] }])。当たって通った要求は passed に数えない。states は必須。any_extension の口と、メソッドを書かない口は使えない (広げると見逃す)。集計条件"`
	// Flow は再設定の流れ (申し込み・リンク・更新) の入口 (ADR 0107 の 3 節・7 節)。書かなければ本人の形・no_link・update_repeat を見ない。収集の条件。
	Flow ResetFlow `yaml:"flow" unset:"再設定の流れを見ない (本人の形・no_link・update_repeat を決めない)" desc:"再設定の流れの入口 (sources と、request・link・update の段ごとの [{ method, path }]、window、link_window、max_update_attempts)。書けば本人の形 (同じ送り元のまとまりから申し込み → リンク → 更新が窓の中に順に) で弱い X を 1 段下げ、no_link・update_repeat を強い印にする。画面と API の両方の経路を書く。update の行は after_reset と同じく methods と any_extension も書ける。link_window (申し込みとリンクを遡る窓。書かなければ window と同じ) は再設定トークンの有効時間に合わせる。書かなければ見ない。集計条件 (ADR 0107・0113・0124)"`
	// AfterReset は再設定の後に数える書き込みの入口の種類 (ADR 0107 の 4 節・7 節)。書いた種類だけ数える。収集の条件。
	AfterReset AfterReset `yaml:"after_reset" unset:"再設定の後の書き込みを数えない" desc:"再設定の後 reset_window の中に数える書き込みの入口 (outbound・email_change・password_change・link_change・account_update・payout_change・account_close ごとの [{ method, path }])。account_update は名前・メール・パスワードなどを 1 つの入口で更新するアプリ用で、項目を問わない (アカウントの変更として扱う)。通った要求は印 sensitive_after (強い。本人の形の再設定なら弱い、ただし別のまとまりからのアカウントの変更は強いまま。ADR 0115)。件数と種類だけを data に出す。書いた種類だけ数える。PUT と PATCH の両方を受ける入口は methods: [PUT, PATCH]、/account.json も同じ処理に届くアプリ (Rails など) は any_extension: true を行に足す (例 { methods: [PUT, PATCH], path: /account, any_extension: true })。集計条件 (ADR 0107・0124)"`
	// Relogin は、ロック中に外部の ID の連携で入り直した後の通った要求を critical から下げる条件 (ADR 0123)。書かなければ下げない。収集の条件。
	Relogin Relogin `yaml:"relogin" unset:"入り直しの後も下げない (critical のまま)" desc:"自動でロックされた本人が、ロック中に外部の ID の連携で入り直した後の通った要求を、critical から medium に下げる条件 (例 { states: [locked], via: [oauth], window: 1h })。同じ利用者・同じ IP の auth の成功の後 window の中だけ。via は oauth だけ。前の 24h に after_reset.link_change の要求があれば下げないので、link_change も書く。空なら下げない。集計条件 (ADR 0123)"`
	// Contention は、再設定 (印 R) を「アカウントの取り合い」と「別の場所からのアカウントの変更」で見る見方 (ADR 0150)。書かなければ今までの印の強弱で見る。収集の条件。
	Contention ResetContention `yaml:"contention" unset:"再設定を印の強弱で見る (今までの見方)" desc:"再設定の成功の後 24 時間を、アカウントの取り合い (別の場所からの、同じ利用者のログインの失敗か別の再設定) と、別の場所からのアカウントの変更で見る (例 { ipv4_prefix: 16, ipv6_prefix: 48, surge_baseline_days: 7, surge_min_baseline_days: 5, surge_factor: 3, surge_min: 5 })。取り合いと変更か退会、または別の場所からの変更で high、取り合いと送信だけで medium。ほかの再設定は 1 件ずつ出さず、日次の coverage に件数と一覧を出す。after_reset にアカウントの変更の入口が 1 つは要る。書かなければ今までの見方。集計条件 (ADR 0150)"`
}

// MaxResetEndpoints は flow の段ごとの入口の数の上限 (クエリ C の長さと concat の引数の上限のため)。
const MaxResetEndpoints = 10

// MaxAfterResetEndpoints は after_reset の入口の数の上限 (種類をまたいだ合計。クエリ A は passed_exempt の印も持ち、長さの上限に近いため)。
// 決定 (ADR 0124): 行で数える。パスの印の列と concat の引数は行で決まり、メソッドを足しても数文字しか伸びない。
// 決定 (ADR 0124 の追記、2026-12-23): 8 から 10 に上げた。:id の正規表現を短くして (cwlogs の idSegment)、同じ長さに入口が多く収まるようになったため。
// 全体の長さは今までどおり LongQueries (config check・doctor) が止める。種類ごとの concat の引数 (Insights の上限 10) も 10 で収まる
// 決定 (ADR 0150): 合計を 16 に上げた。種類ごとの concat の引数は 10 までなので、種類ごとの上限は MaxResetEndpoints (10) のまま別に確かめる
const MaxAfterResetEndpoints = 16

// ResetFlow は再設定の流れの入口 (ADR 0107 の 7 節)。
//
// 決定 (ADR 0107 の 7 節):
//   - 3 つの段 (request・link・update) はどれも 1 つ以上 (どれかが無いと本人の形を決められない)。同じ入口を 2 つの段に書けない
//   - 書かなければ (ゼロ値) 本人の形・no_link・update_repeat は「分からない」で印にしない。暗黙の既定を持たない (ADR 0014)
//   - API の経路も段に書く (画面と API の両方)。書き方は playbook
type ResetFlow struct {
	// Sources は段の数を数える cloudwatch-logs のソース (http_access を出すか、request_lines で yields: http_user のアプリの行。
	// 送り元・パス・メソッド・ステータスを取り出すもの)。
	Sources []string `yaml:"sources,omitempty" unset:"flow のほかの項目を書いたら誤り (必須)" desc:"段の数を数えるソースの id (ip・path・method・status を取り出すもの)"`
	// Request は再設定の申し込み、Link はメールのリンクを開く、Update は新しいパスワードの送信の入口。
	Request    []Endpoint `yaml:"-" unset:"flow のほかの項目を書いたら誤り (必須)" maxItems:"@MaxResetEndpoints" desc:"再設定の申し込みの入口。画面と API の両方を書く。methods と any_extension は書けない"`
	RequestUse []UseRow   `yaml:"request,omitempty" unset:"flow のほかの項目を書いたら誤り (必須)" maxItems:"@MaxSimpleRows" desc:"再設定の申し込みの口 (口か束の名前)。画面と API の両方を書く。any_extension の口は使えない"`
	Link       []Endpoint `yaml:"-" unset:"flow のほかの項目を書いたら誤り (必須)" maxItems:"@MaxResetEndpoints" desc:"メールのリンクを開く入口。methods と any_extension は書けない"`
	LinkUse    []UseRow   `yaml:"link,omitempty" unset:"flow のほかの項目を書いたら誤り (必須)" maxItems:"@MaxSimpleRows" desc:"メールのリンクを開く口。any_extension の口は使えない"`
	Update     []Endpoint `yaml:"-" unset:"flow のほかの項目を書いたら誤り (必須)" maxItems:"@MaxResetEndpoints" desc:"新しいパスワードを送る入口"`
	UpdateUse  []UseRow   `yaml:"update,omitempty" unset:"flow のほかの項目を書いたら誤り (必須)" maxItems:"@MaxSimpleRows" desc:"新しいパスワードを送る口"`
	// Window は再設定の成功の前に、更新 (update) を数える窓 (分の単位で 1m〜1h。雛形の案は 15m)。update_repeat はこの窓で数える。
	Window string `yaml:"window,omitempty" unset:"flow のほかの項目を書いたら誤り (必須)" pattern:"@duration" desc:"再設定の成功の前に update を数える窓 (分の単位で 1m〜1h。例 15m)"`
	// LinkWindow は再設定の成功の前に、申し込み (request) とリンク (link) を遡って探す窓 (ADR 0113。分の単位で window〜24h)。
	// 書かなければ window と同じ (ADR 0113 の 2 節。今の動きのまま)。アプリの再設定トークンの有効時間に合わせる (それより前のリンクは同じトークンではあり得ない)
	LinkWindow string `yaml:"link_window,omitempty" unset:"window と同じ" pattern:"@duration" desc:"再設定の成功の前に request と link を遡って探す窓 (分の単位で window〜24h)。再設定トークンの有効時間に合わせる (ADR 0113)"`
	// LinkElsewhereWindow は、再設定と同じまとまりにリンクが無いとき、別のまとまりの申し込み → リンクの対を、再設定の前に探す窓 (ADR 0134。分の単位で 1m〜15m、
	// link_window 以下)。見つかれば no_link (強い) の代わりに link_elsewhere (弱い)。書かなければ見ない (no_link のまま)
	LinkElsewhereWindow string `yaml:"link_elsewhere_window,omitempty" unset:"見ない (no_link のまま)" pattern:"@duration" desc:"同じまとまりにリンクが無いとき、別のまとまりの申し込みとリンクの対を探す窓 (分の単位で 1m〜15m、link_window 以下)。見つかれば no_link の代わりに弱い link_elsewhere (ADR 0134)"`
	// MaxUpdateAttempts は、窓の中の update がこの数以上なら update_repeat (本人の入力の誤りは数回)。
	MaxUpdateAttempts int `yaml:"max_update_attempts,omitempty" unset:"flow のほかの項目を書いたら誤り (必須)" minimum:"1" maximum:"@maxFlowUpdateAttempts" desc:"窓の中の update がこの数以上なら update_repeat (強い印)"`
}

// IsZero は flow を書いていないか。
func (f ResetFlow) IsZero() bool {
	return len(f.Sources) == 0 && len(f.Request) == 0 && len(f.Link) == 0 && len(f.Update) == 0 && f.Window == "" && f.LinkWindow == "" && f.LinkElsewhereWindow == "" && f.MaxUpdateAttempts == 0
}

// Enabled は flow を書いたか (検証済みなら、書いたときは sources がある)。
func (f ResetFlow) Enabled() bool { return len(f.Sources) > 0 }

// Covers はソース id で段を数えるか。
func (f ResetFlow) Covers(id string) bool { return containsString(f.Sources, id) }

// WindowDuration は window の期間 (検証済みの前提。解釈できなければ 0)。
func (f ResetFlow) WindowDuration() time.Duration {
	d, _ := ParseDuration(f.Window)
	return d
}

// LinkWindowDuration は link_window の期間。書かなければ window と同じ (検証済みの前提。解釈できなければ 0)。
func (f ResetFlow) LinkWindowDuration() time.Duration {
	if f.LinkWindow == "" {
		return f.WindowDuration()
	}
	d, _ := ParseDuration(f.LinkWindow)
	return d
}

// LinkWindowString は link_window の書いた値。書かなければ window (data に使った窓を残すため)。
func (f ResetFlow) LinkWindowString() string {
	if f.LinkWindow == "" {
		return f.Window
	}
	return f.LinkWindow
}

// LinkElsewhereWindowDuration は link_elsewhere_window の期間。書かなければ 0 (見ない。検証済みの前提)。
func (f ResetFlow) LinkElsewhereWindowDuration() time.Duration {
	if f.LinkElsewhereWindow == "" {
		return 0
	}
	d, _ := ParseDuration(f.LinkElsewhereWindow)
	return d
}

// MaxFlowLinkElsewhereWindow は flow.link_elsewhere_window の上限 (ADR 0134)。
// 決定: 窓が長いほど、無関係な他人の申し込み → リンクの対が重なり、本物の no_link が弱い印に下がる (見落とす向き)。
// 本人の送り元の切り替わりはリンクの前後の数分で起きるので、それを覆い、他人の対と重なる見込みを抑える 15m を上限にする
const MaxFlowLinkElsewhereWindow = 15 * time.Minute

// MaxFlowWindow は flow.window の上限。
const MaxFlowWindow = time.Hour

// MaxFlowLinkWindow は flow.link_window の上限 (ADR 0113 の 3 節)。
// 決定: 再設定トークンの有効時間より前のリンクは、同じトークンのリンクではあり得ないので、窓をトークンの有効時間より長くしても意味が無い。
// 広く使われる仕組みの有効時間 (数十分〜数時間) を覆い、評価が読む C の日の値 (評価の日とその前の日) で足りる 24h を上限にする
const MaxFlowLinkWindow = 24 * time.Hour

// FlowSteps は段の名前 (クエリの step の値。この順)。
var FlowSteps = []string{"request", "link", "update"}

// Steps は段の名前と入口 (FlowSteps の順)。
func (f ResetFlow) Steps() [][]Endpoint { return [][]Endpoint{f.Request, f.Link, f.Update} }

func (f ResetFlow) validate() error {
	if f.IsZero() {
		return nil
	}
	if len(f.Sources) == 0 {
		return fmt.Errorf("flow: sources is required (the sources whose requests show the reset steps)")
	}
	var seen []endpointIn
	for i, eps := range f.Steps() {
		name := FlowSteps[i]
		var err error
		if seen, err = validateEndpoints("flow: "+name, eps, seen, name, name == "update"); err != nil {
			return err
		}
	}
	if w, err := ParseDuration(f.Window); err != nil || w < time.Minute || w > MaxFlowWindow || w%time.Minute != 0 {
		return fmt.Errorf("flow: window %q must be whole minutes between 1m and 1h (e.g. 15m)", f.Window)
	}
	if f.LinkWindow != "" {
		lw, err := ParseDuration(f.LinkWindow)
		if err != nil || lw%time.Minute != 0 || lw > MaxFlowLinkWindow {
			return fmt.Errorf("flow: link_window %q must be whole minutes up to 24h (e.g. 1h; match the app's reset token lifetime)", f.LinkWindow)
		}
		if lw < f.WindowDuration() {
			return fmt.Errorf("flow: link_window %q must not be shorter than window %q (leave it out to use window)", f.LinkWindow, f.Window)
		}
	}
	if f.LinkElsewhereWindow != "" {
		ew, err := ParseDuration(f.LinkElsewhereWindow)
		if err != nil || ew < time.Minute || ew%time.Minute != 0 || ew > MaxFlowLinkElsewhereWindow {
			return fmt.Errorf("flow: link_elsewhere_window %q must be whole minutes between 1m and 15m (e.g. 5m)", f.LinkElsewhereWindow)
		}
		if ew > f.LinkWindowDuration() {
			return fmt.Errorf("flow: link_elsewhere_window %q must not be longer than link_window %q", f.LinkElsewhereWindow, f.LinkWindowString())
		}
	}
	if f.MaxUpdateAttempts < 1 || f.MaxUpdateAttempts > maxFlowUpdateAttempts {
		return fmt.Errorf("flow: max_update_attempts must be 1 to %d (got %d)", maxFlowUpdateAttempts, f.MaxUpdateAttempts)
	}
	return nil
}

// AfterReset は再設定の後に数える書き込みの入口 (ADR 0107 の 4 節・7 節)。書いた種類だけ数える。
type AfterReset struct {
	// Outbound は他人に届く書き込み (メッセージの送信など)。
	Outbound    []Endpoint `yaml:"-" unset:"この種類を数えない" maxItems:"@MaxResetEndpoints" desc:"他人に届く書き込み (メッセージの送信など) の入口"`
	OutboundUse []UseRow   `yaml:"outbound,omitempty" unset:"この種類を数えない" maxItems:"@MaxSimpleRows" desc:"他人に届く書き込み (メッセージの送信など) の口"`
	// EmailChange・PasswordChange はメールアドレス・パスワードの変更、LinkChange は連携の付け外し。
	EmailChange       []Endpoint `yaml:"-" unset:"この種類を数えない" maxItems:"@MaxResetEndpoints" desc:"メールアドレスの変更の入口"`
	EmailChangeUse    []UseRow   `yaml:"email_change,omitempty" unset:"この種類を数えない" maxItems:"@MaxSimpleRows" desc:"メールアドレスの変更の口"`
	PasswordChange    []Endpoint `yaml:"-" unset:"この種類を数えない" maxItems:"@MaxResetEndpoints" desc:"パスワードの変更の入口"`
	PasswordChangeUse []UseRow   `yaml:"password_change,omitempty" unset:"この種類を数えない" maxItems:"@MaxSimpleRows" desc:"パスワードの変更の口"`
	LinkChange        []Endpoint `yaml:"-" unset:"この種類を数えない" maxItems:"@MaxResetEndpoints" desc:"外部の ID の連携の付け外しの入口"`
	LinkChangeUse     []UseRow   `yaml:"link_change,omitempty" unset:"この種類を数えない" maxItems:"@MaxSimpleRows" desc:"外部の ID の連携の付け外しの口"`
	// AccountUpdate は項目を問わないアカウントの情報の更新 (名前・メール・パスワードなどを 1 つの入口で更新するアプリ用)。
	// 決定 (ADR 0107 の追記): アクセスのログには更新した項目が無く、そうした入口を email_change に書くと、メールを変えていない更新も
	// 「メールの変更」と出る。項目を問わない種類として分け、扱いはほかのアカウントの変更と同じにする。
	AccountUpdate    []Endpoint `yaml:"-" unset:"この種類を数えない" maxItems:"@MaxResetEndpoints" desc:"名前・メール・パスワードなどを 1 つの入口で更新するアプリの、アカウントの更新の入口 (項目を問わない)"`
	AccountUpdateUse []UseRow   `yaml:"account_update,omitempty" unset:"この種類を数えない" maxItems:"@MaxSimpleRows" desc:"名前・メール・パスワードなどを 1 つの口で更新するアプリの、アカウントの情報の更新の口 (項目を問わない)"`
	// PayoutChange はお金の受け取り先の変更 (アカウントの変更の 1 つ)、AccountClose は退会の手続き (変更とは別)。ADR 0150。
	PayoutChange    []Endpoint `yaml:"-" unset:"この種類を数えない" maxItems:"@MaxResetEndpoints" desc:"お金の受け取り先 (振込先の口座など) の変更の入口。アカウントの変更として扱う (ADR 0150)"`
	PayoutChangeUse []UseRow   `yaml:"payout_change,omitempty" unset:"この種類を数えない" maxItems:"@MaxSimpleRows" desc:"お金の受け取り先 (振込先の口座など) の変更の口。アカウントの変更として扱う"`
	AccountClose    []Endpoint `yaml:"-" unset:"この種類を数えない" maxItems:"@MaxResetEndpoints" desc:"退会 (アカウントを閉じる手続き) の入口。アカウントの変更とは別に扱う (ADR 0150)"`
	AccountCloseUse []UseRow   `yaml:"account_close,omitempty" unset:"この種類を数えない" maxItems:"@MaxSimpleRows" desc:"退会 (アカウントを閉じる手続き) の口。アカウントの変更とは別に扱う (ADR 0150)"`
}

// AfterResetKinds は after_reset の種類の名前 (data の kinds の key。この順)。
// 種類を足すときは最後に足す (書かない設定のクエリと日の値を変えないため)。
var AfterResetKinds = []string{"outbound", "email_change", "password_change", "link_change", "account_update", "payout_change", "account_close"}

func (a AfterReset) all() [][]Endpoint {
	return [][]Endpoint{a.Outbound, a.EmailChange, a.PasswordChange, a.LinkChange, a.AccountUpdate, a.PayoutChange, a.AccountClose}
}

// AccountChangeKinds は after_reset の種類のうち、アカウントの変更 (乗っ取った後にアカウントを奪い切る書き込み)。
// 本人の形の再設定でも、再設定と別の送り元のまとまりから来たら強い印のまま残す (ADR 0115)。
var AccountChangeKinds = []string{"email_change", "password_change", "link_change", "account_update", "payout_change"}

// AccountChangeKinds は書いた種類のうち、アカウントの変更 (AfterResetKinds の順)。
func (a AfterReset) AccountChangeKinds() []string {
	var out []string
	for _, k := range a.Kinds() {
		if slices.Contains(AccountChangeKinds, k) {
			out = append(out, k)
		}
	}
	return out
}

// IsZero は after_reset を書いていないか。
func (a AfterReset) IsZero() bool { return len(a.Kinds()) == 0 }

// Kinds は書いた種類 (AfterResetKinds の順)。
func (a AfterReset) Kinds() []string {
	var out []string
	for i, eps := range a.all() {
		if len(eps) > 0 {
			out = append(out, AfterResetKinds[i])
		}
	}
	return out
}

// Endpoints は種類 kind の入口 (知らない種類は nil)。
func (a AfterReset) Endpoints(kind string) []Endpoint {
	for i, k := range AfterResetKinds {
		if k == kind {
			return a.all()[i]
		}
	}
	return nil
}

func (a AfterReset) validate() error {
	n := 0
	for _, eps := range a.all() {
		n += len(eps)
	}
	if n > MaxAfterResetEndpoints {
		return fmt.Errorf("after_reset: at most %d entries in all (got %d; query A must stay within the Logs Insights length)", MaxAfterResetEndpoints, n)
	}
	var seen []endpointIn
	for i, eps := range a.all() {
		if len(eps) > MaxResetEndpoints {
			return fmt.Errorf("after_reset: %s: at most %d entries (got %d)", AfterResetKinds[i], MaxResetEndpoints, len(eps))
		}
		var err error
		if seen, err = validateEndpoints("after_reset: "+AfterResetKinds[i], eps, seen, AfterResetKinds[i], true); err != nil {
			return err
		}
	}
	return nil
}

// PassedExempt は passed_exempt の規則 1 つ (ADR 0105)。
//
// 決定 (ADR 0105):
//   - path は正規表現でなく glob (endpoint_abuse.paths と同じ書き方。`*` は 1 区間、`**` は 0 区間以上、`:id` は数字か UUID の区間)。
//     照合は Logs Insights の中で行うので、Insights と Go で同じ意味になる正規表現に arata が変える。全体一致で、問い合わせ (?…) と # の後は見ない
//   - method は必須で 1 つ (省略で全メソッドにしない。GET の版の確認を除いたつもりで、同じパスへの POST まで除かないため)
//   - states は必須で、states の部分集合 (ignore_states とどちらにも無い状態は、もともと passed を数えない)
type PassedExempt struct {
	States []string `yaml:"states" jsonschema:"required" pattern:"@stateValue" desc:"この入口を通してよい状態。user_inactive_access.states に書いたもの"`
	Method string   `yaml:"method" jsonschema:"required" pattern:"@httpMethod" desc:"HTTP メソッド 1 つ (大文字。例 GET)"`
	Path   string   `yaml:"path" jsonschema:"required" pattern:"@exemptPath" desc:"入口のパスの glob (全体一致。* は 1 区間、** は 0 区間以上、:id は数字か UUID の区間)。クエリは見ない"`
}

// MaxPassedExempt は passed_exempt の規則の数の上限 (クエリ A の長さと、Insights の concat の引数の上限 10 個のため)。
const MaxPassedExempt = 10

var (
	exemptMethod = regexp.MustCompile(`^[A-Z]{1,16}$`)
	// exemptPath は path に書ける文字 (glob の * と :id を含む)。空白・引用符・? と # (問い合わせとフラグメントは照合で見ない)・正規表現の記号は書けない。
	exemptPath = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$`)
)

func (e PassedExempt) validate(u UserInactiveAccess) error {
	if len(e.States) == 0 {
		return fmt.Errorf("states is required (the states whose users the app still serves at this entry)")
	}
	for _, s := range e.States {
		if !containsString(u.States, s) {
			return fmt.Errorf("states: %q is not in states (%v)", s, u.States)
		}
	}
	if e.Method == "" {
		return fmt.Errorf("method is required (write one rule per method)")
	}
	if !exemptMethod.MatchString(e.Method) {
		return fmt.Errorf("method %q must be an upper-case HTTP method (e.g. GET)", e.Method)
	}
	return validateGlobPath(e.Path)
}

// validateGlobPath は入口の path が glob (endpoint_abuse.paths と同じ書き方) かを確かめる。
func validateGlobPath(p string) error {
	switch {
	case strings.HasPrefix(p, "^") || strings.HasSuffix(p, "$"):
		return fmt.Errorf("path %q must be a glob like endpoint_abuse.paths, not a regular expression (it always matches the whole path; drop ^ and $)", p)
	case p == "" || p[0] != '/':
		return fmt.Errorf("path %q must start with /", p)
	case strings.ContainsAny(p, "?#"):
		return fmt.Errorf("path %q must not contain a query (?…) or #: they are ignored when matching", p)
	case !exemptPath.MatchString(p):
		return fmt.Errorf("path %q must be a glob like endpoint_abuse.paths (* is one segment, ** is zero or more, :id is digits or a UUID), not a regular expression", p)
	}
	return nil
}

// StrongIPReason は怪しい IP の一覧の理由 r が強い X の理由か (ADR 0107)。
func (u UserInactiveAccess) StrongIPReason(r string) bool {
	return containsString(u.StrongIPReasons, r)
}

// ResetWindowDuration は reset_window の期間 (検証済みの前提。解釈できなければ 0)。
func (u UserInactiveAccess) ResetWindowDuration() time.Duration {
	d, _ := ParseDuration(u.ResetWindow)
	return d
}

// ReturnGapDays は return_gap の日数 (検証済みの前提。解釈できなければ 0)。
func (u UserInactiveAccess) ReturnGapDays() int {
	d, _ := ParseDuration(u.ReturnGap)
	return int(d / (24 * time.Hour))
}

// MaxResetWindow は reset_window の上限。
const MaxResetWindow = 24 * time.Hour

// MaxDormantDays は dormant_days の上限 (日)。
const MaxDormantDays = 365

// StateClass は state の値の扱い。
type StateClass int

const (
	// StateUnknown は states にも ignore_states にも無い値 (値ごと・日ごとに 1 つの medium)。
	StateUnknown StateClass = iota
	// StateWatched は states にある値。
	StateWatched
	// StateIgnored は ignore_states にある値。
	StateIgnored
)

// Covers はソース id で A を流すか。
func (u UserInactiveAccess) Covers(id string) bool { return containsString(u.Sources, id) }

// StateClass は state の値の扱いを返す。
func (u UserInactiveAccess) StateClass(state string) StateClass {
	switch {
	case containsString(u.States, state):
		return StateWatched
	case containsString(u.IgnoreStates, state):
		return StateIgnored
	}
	return StateUnknown
}

// stateValue は states・ignore_states に書ける値 (arata が state として数える値と同じ形。active は state なし)。
var stateValue = regexp.MustCompile(`^[a-z_]{1,32}$`)

func (u UserInactiveAccess) validate() error {
	seen := map[string]string{}
	for _, l := range []struct {
		name   string
		values []string
	}{{"states", u.States}, {"ignore_states", u.IgnoreStates}} {
		for _, v := range l.values {
			if !stateValue.MatchString(v) || v == "active" {
				return fmt.Errorf("%s: %q must be lowercase letters and _ (at most 32), and not \"active\" (state=active is read as no state)", l.name, v)
			}
			if prev, ok := seen[v]; ok {
				if prev == l.name {
					return fmt.Errorf("%s: %q is listed twice", l.name, v)
				}
				return fmt.Errorf("%q is in both states and ignore_states", v)
			}
			seen[v] = l.name
		}
	}
	if u.DormantDays < 1 || u.DormantDays > MaxDormantDays {
		return fmt.Errorf("dormant_days must be 1 to %d (got %d)", MaxDormantDays, u.DormantDays)
	}
	if w, err := ParseDuration(u.ResetWindow); err != nil || w < 5*time.Minute || w > MaxResetWindow || w%time.Minute != 0 {
		return fmt.Errorf("reset_window %q must be whole minutes between 5m and 24h (e.g. 1h)", u.ResetWindow)
	}
	if g, err := ParseDuration(u.ReturnGap); err != nil || g < 24*time.Hour || g%(24*time.Hour) != 0 || int(g/(24*time.Hour)) > u.DormantDays {
		return fmt.Errorf("return_gap %q must be whole days between 1d and dormant_days (%d) (the last activity is known by the day)", u.ReturnGap, u.DormantDays)
	}
	if len(u.PassedExempt) > MaxPassedExempt {
		return fmt.Errorf("passed_exempt: at most %d rules (got %d)", MaxPassedExempt, len(u.PassedExempt))
	}
	rules := map[string]bool{}
	for i, e := range u.PassedExempt {
		if err := e.validate(u); err != nil {
			return fmt.Errorf("passed_exempt[%d]: %w", i, err)
		}
		k := strings.Join(e.States, ",") + " " + e.Method + " " + e.Path
		if rules[k] {
			return fmt.Errorf("passed_exempt[%d]: the same rule is listed twice", i)
		}
		rules[k] = true
	}
	if err := u.Flow.validate(); err != nil {
		return err
	}
	if err := u.AfterReset.validate(); err != nil {
		return err
	}
	if err := u.Relogin.validate(u); err != nil {
		return err
	}
	if err := u.Contention.validate(u); err != nil {
		return err
	}
	if len(u.Sources) > 0 && len(u.States) == 0 {
		return fmt.Errorf("states is required with sources: the states your app writes for users who must not be served (e.g. [withdrawn, suspended, deleted])")
	}
	return nil
}

// validateSuspectIPReasons は user_inactive_access.suspect_ip_reasons が ip_list.reasons に書いた理由かを確かめる (書いていない理由では一覧に載らない)。
func (c *Config) validateSuspectIPReasons() error {
	var written []string
	if c.IPList != nil {
		written = c.IPList.written()
	}
	for _, r := range c.Checks.UserInactiveAccess.SuspectIPReasons {
		if !containsString(written, r) {
			return fmt.Errorf("config: checks.user_inactive_access.suspect_ip_reasons: %q is not a reason written in ip_list.reasons (%v)", r, written)
		}
	}
	// strong_ip_reasons は suspect_ip_reasons の部分集合 (ADR 0107。X に使わない理由を強くしても何も起きない)
	for _, r := range c.Checks.UserInactiveAccess.StrongIPReasons {
		if !containsString(c.Checks.UserInactiveAccess.SuspectIPReasons, r) {
			return fmt.Errorf("config: checks.user_inactive_access.strong_ip_reasons: %q is not in suspect_ip_reasons (%v)", r, c.Checks.UserInactiveAccess.SuspectIPReasons)
		}
	}
	return nil
}

// validateUserLastSeen は retention.user_last_seen が日の単位で、dormant_days より短くないかを確かめる (ADR 0098 の 4 節)。
// 短いと、休眠の利用者の行が判定の前に消え、ふつうの利用者まで「記録なし」(休眠) になる。
func (c *Config) validateUserLastSeen() error {
	r := c.Retention
	if r.UserLastSeen%(24*time.Hour) != 0 {
		return fmt.Errorf("config: retention.user_last_seen must be whole days (got %q)", r.UserLastSeenRaw)
	}
	if d := c.Checks.UserInactiveAccess.DormantDays; r.UserLastSeen < time.Duration(d)*24*time.Hour {
		return fmt.Errorf("config: retention.user_last_seen (%s) must not be shorter than checks.user_inactive_access.dormant_days (%d) (the last-seen days are needed to tell dormant users; ADR 0098)", r.UserLastSeenRaw, d)
	}
	return nil
}

// validateIPUserDays は retention.ip_user_days を確かめる (ADR 0099 の 7 節)。止める案の根拠は評価する日の前の BlockHintDays 日なので、
// その日を足した長さより短くできない。
func (c *Config) validateIPUserDays() error {
	r := c.Retention
	if r.IPUserDays%(24*time.Hour) != 0 {
		return fmt.Errorf("config: retention.ip_user_days must be whole days (got %q)", r.IPUserDaysRaw)
	}
	if r.IPUserDays < time.Duration(BlockHintDays+1)*24*time.Hour {
		return fmt.Errorf("config: retention.ip_user_days (%s) must be at least %dd (block_hint reads the %d days before the evaluated day; ADR 0099)", r.IPUserDaysRaw, BlockHintDays+1, BlockHintDays)
	}
	return nil
}

// validateInactiveSources は user_inactive_access.sources・user_multi_source.sources・trap_hit.sources・signup_burst.sources が、A を流せる request_lines のソースかを確かめる。
func (c *Config) validateInactiveSources() error {
	byID := map[string]Source{}
	for _, s := range c.Sources {
		byID[s.ID] = s
	}
	check := func(name string, ids []string, ok func(Source) error) error {
		seen := map[string]bool{}
		for _, id := range ids {
			if seen[id] {
				return fmt.Errorf("%s: sources: %q is listed twice", name, id)
			}
			seen[id] = true
			s, found := byID[id]
			if !found {
				return fmt.Errorf("%s: sources: source %q is not defined", name, id)
			}
			if s.Kind != KindCloudWatchLogs || s.Format != FormatRequestLines || s.UserIDFrom() == UserIDFromNone {
				return fmt.Errorf("%s: sources: source %q must be a cloudwatch-logs request_lines source with request.user_id", name, id)
			}
			if err := ok(s); err != nil {
				return fmt.Errorf("%s: sources: source %q %w", name, id, err)
			}
		}
		return nil
	}
	err := check("user_inactive_access", c.Checks.UserInactiveAccess.Sources, func(s Source) error {
		if g, _ := s.Request.UserGroups(); !containsString(g, "user_state") {
			return fmt.Errorf("does not capture user_state in request.user_id.regex (add (?: state=(?P<user_state>[a-z_]{1,32}))?)")
		}
		// 通った要求 (2xx、GET・HEAD 以外の 3xx) を見分けるのに、メソッドとステータスが要る
		for _, f := range []string{"method", "status"} {
			if !s.extractsField(f) {
				return fmt.Errorf("does not extract %s (a request passed when it got 2xx, or 3xx for a method other than GET and HEAD)", f)
			}
		}
		return c.Checks.UserInactiveAccess.rejectedConflict(s.Request.RejectedPaths)
	})
	if err != nil {
		return err
	}
	if err := c.validateReloginSources(); err != nil {
		return err
	}
	if err := c.validateContentionSources(); err != nil {
		return err
	}
	// flow は段の要求の行 (ログインの前の要求も) を送り元・パス・メソッド・ステータスで数える (ADR 0107 の 7 節。signup_burst.path_sources と同じ)
	seenFlow := map[string]bool{}
	for _, id := range c.Checks.UserInactiveAccess.Flow.Sources {
		if seenFlow[id] {
			return fmt.Errorf("user_inactive_access: flow: sources: %q is listed twice", id)
		}
		seenFlow[id] = true
		s, found := byID[id]
		if !found {
			return fmt.Errorf("user_inactive_access: flow: sources: source %q is not defined", id)
		}
		// 決定 (ADR 0107 の追記): アプリの監査の行 (request_lines の request の行。yields: http_user) も受ける。フォームの _method=put で送る更新は、
		// nginx の行では POST に見えて同じパスの申し込みと見分けられないが、アプリの行には PUT と出る
		if s.Kind != KindCloudWatchLogs || (s.Yields != YieldsHTTPAccess && !(s.Format == FormatRequestLines && s.Yields == YieldsHTTPUser)) {
			return fmt.Errorf("user_inactive_access: flow: sources: source %q must be a cloudwatch-logs source that yields http_access, or a request_lines source (yields: http_user)", id)
		}
		for _, f := range signupFields {
			if !s.providesField(f) {
				return fmt.Errorf("user_inactive_access: flow: sources: source %q does not extract %s (the reset steps are counted by ip, path, method and status)", id, f)
			}
		}
	}
	// user_multi_source は A の利用者の行 (state を読む設定でだけ、ふつうの利用者も行になる) と送り元を使う (ADR 0099 の 1 節)
	err = check("user_multi_source", c.Checks.UserMultiSource.Sources, func(s Source) error {
		if g, _ := s.Request.UserGroups(); !containsString(g, "user_state") {
			return fmt.Errorf("does not capture user_state in request.user_id.regex (query A has user rows only then; add (?: state=(?P<user_state>[a-z_]{1,32}))?)")
		}
		for _, f := range []string{"ip", "method", "status"} {
			if !s.extractsField(f) {
				return fmt.Errorf("does not extract %s", f)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// trap_hit は罠の行と、同じ要求の送り元を A で読む (ADR 0106 の 1 節)
	err = check("trap_hit", c.Checks.TrapHit.Sources, func(s Source) error {
		if s.Request.Trap == nil {
			return fmt.Errorf("has no request.trap (trap_hit.sources reads the trap lines)")
		}
		if !s.extractsField("ip") {
			return fmt.Errorf("does not extract ip")
		}
		return nil
	})
	if err != nil {
		return err
	}
	// account_suspension は凍結の行を解釈率のクエリで読む (ADR 0106 の 2 節)
	err = check("account_suspension", c.Checks.AccountSuspension.Sources, func(s Source) error {
		if s.Request.Suspension == nil {
			return fmt.Errorf("has no request.suspension (account_suspension.sources reads the suspension lines)")
		}
		return nil
	})
	if err != nil {
		return err
	}
	sb := c.Checks.SignupBurst
	return check("signup_burst", sb.Sources, func(s Source) error {
		if s.Request.Signup == nil {
			return fmt.Errorf("has no request.signup (signup_burst.sources counts the signup lines; use path_sources to count by path and status)")
		}
		if sb.CountsPaths(s.ID) {
			return fmt.Errorf("is in both sources and path_sources (the same sign-ups would be counted twice)")
		}
		if !s.extractsField("ip") {
			return fmt.Errorf("does not extract ip")
		}
		return nil
	})
}
