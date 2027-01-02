package config

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// LoginFollowup は login_followup (怪しいログインの後に続く重い操作。ADR 0163) の設定。
//
// 決定 (ADR 0163):
//   - sources が空なら数えない・判定しない。印は marks に書いた物だけを見る (ADR 0014)
//   - クエリ A の文は変えない。材料の無い印・操作を書いたら設定の誤りにする (書いたのに黙って動かない、を作らない):
//     heavy は user_inactive_access.after_reset の種類、light は write_repeat.sources のソース、dormant は user_inactive_access のソース、
//     after_failures は取り合いの見方 (contention) を書いた user_inactive_access のソース、leaked・new_device は login_waf_risk と signup_waf
//   - 印の線のうち、実データで確かめていない物 (min_failures・failure_window・light の min_count と known_source) は既定を持たない
//   - sources・heavy・light・max_logins_per_day は日の値の形を決める集計条件。marks の new_device は signup_waf の文を変える (書かなければ 1 文字も変わらない)
type LoginFollowup struct {
	Sources   []string `yaml:"sources" unset:"数えない (チェックは skip)" desc:"ログインの成功と、その後の操作を読むソースの id。クエリ A を流すソース (user_inactive_access・user_multi_source・trap_hit の sources) で、request.user_id の user_state と request.auth の auth_kind・auth_id を取り出すもの。空なら数えない。集計条件"`
	Marks     []string `yaml:"marks" unset:"sources を書いたら誤り (必須)" jsonschema:"enum=@LoginFollowupMarks" desc:"ログインに付ける印。書いた物だけを見る。強: foreign (ふだんの国の外)。中: new_source (初めての回線の会社)・dormant (長く動きの無かった利用者)・after_failures (直前の失敗の続き)・leaked (漏れたパスワードの印)・shared_login (同じ IP から 10 分に 3 人以上のログイン)。弱: new_device (いつもの会社だが初めての端末の形)・hosting (クラウド・匿名の出口)・proxy_label (踏み台の回線の印。proxy_labels)。new_device は signup_waf の文を変え、ログインの POST を全部残す (行が増える。今ある行を先に残す並べ替えも足す)"`
	Countries []string `yaml:"countries" unset:"marks に foreign を書いたら誤り (必須)" pattern:"@userWatchCountry" maxItems:"@MaxUserWatchCountries" desc:"ふだんの国 (2 文字の大文字。例 [JP])。ログインの送り元の国がこれ以外で、その利用者のいつもの送り元でなければ foreign。国は ip_orgs の表で引く"`
	// FollowWindow はログインの後の操作を見る窓。KnownAfter は、最初に見てから「いつもの」と数えるまでの時間。
	FollowWindow   string `yaml:"follow_window" default:"60m" pattern:"@duration" desc:"ログインの後の操作を見る窓 (分の単位で 1m〜24h)"`
	KnownAfter     string `yaml:"known_after" default:"24h" pattern:"@duration" desc:"送り元 (回線の会社と端末の形) を、最初に見てから「いつもの」と数えるまでの時間 (時の単位で、follow_window 以上)。乗っ取ったセッションがそのまま使われても、すぐには「いつもの」にしない"`
	MinHistoryDays int    `yaml:"min_history_days" default:"7" minimum:"1" maximum:"@MaxLoginFollowupHistoryDays" desc:"いつもの送り元の表の始まりからこの日数の間は、new_source・new_device を「分からない」とし、印に数えない (残りの日数を coverage.notes に出す)"`
	DormantDays    int    `yaml:"dormant_days" default:"30" minimum:"1" maximum:"@MaxDormantDays" desc:"前の活動の日からこの日数以上あいた利用者のログインに dormant を付ける。活動の記録が無い利用者は、登録の行 (request.signup) を読むソース (signup_burst.sources) でだけ、記録の始まりから数える。retention.user_last_seen より長くできない"`
	MinFailures    int    `yaml:"min_failures" unset:"marks に after_failures を書いたら誤り (必須)" minimum:"1" desc:"ログインの前の failure_window の中の、同じ利用者のログインの失敗がこの数以上なら after_failures"`
	FailureWindow  string `yaml:"failure_window" unset:"marks に after_failures を書いたら誤り (必須)" pattern:"@duration" desc:"after_failures が失敗を数える、ログインの前の時間 (分の単位で 1m〜24h)"`
	// Heavy は重い操作 (after_reset の種類)。Light は軽い操作 (読み込みが light の行から開く)。
	Heavy []string             `yaml:"heavy" unset:"重い操作を見ない" jsonschema:"enum=@AfterResetKinds" desc:"重い操作 (user_inactive_access.after_reset に書いた種類。例 [email_change, password_change, link_change, payout_change])。ログインの後の窓に 1 件でもあれば数える。集計条件"`
	Light []LoginFollowupLight `yaml:"-"`
	// Use は軽い操作の行 (ADR 0153)。読み込みが Light に開く。
	Use []FollowupRow `yaml:"light" unset:"軽い操作を見ない" maxItems:"@MaxSimpleRows" desc:"軽い操作の行 (例 [{ use: order_cancel, min_count: 20, known_source: skip }])。口は endpoints: の名前で、write_repeat が集める口 (メソッドと形を整えたパス) に当てる。1 つの要求は上から最初に当たった 1 行だけ。集計条件"`
	// Reset は、パスワードの再設定の成功も起点にするか (ADR 0172)。
	Reset bool `yaml:"reset" unset:"再設定の成功を起点にしない" desc:"true なら、パスワードの再設定の成功 (auth の via=reset) も起点にし、ログインとは別の指摘で出す。数える印は foreign・new_source・shared_login・hosting だけ (忘れた本人は、失敗の後に再設定し、久しぶりの人ほど忘れている)"`
	// ProxyLabels は、踏み台の回線の印 (ADR 0177)。ResetUse は、その印を見る再設定の口の行。読み込みが ResetEntries に開く。
	ProxyLabels  []string   `yaml:"proxy_labels" unset:"marks に proxy_label を書いたら誤り (必須)" pattern:"@wafManagedLabelPattern" maxItems:"@MaxFollowupProxyLabels" desc:"踏み台の回線 (住宅の回線を使う中継など) だと WAF のルールグループが付けるラベルの完全な名前 (awswaf: から)。既定は完全一致で、: で終わる行だけは、その名前で始まるラベルの全部に当てる (業者や回線の種類ごとに末尾の違うラベル)。広すぎる名前空間 (グループの名前までを書いていない行。aws のグループは、その下のもう 1 段まで) と、login_waf_risk.labels に当たる行は誤り。signup_waf の文が変わる"`
	ResetUse     []UseRow   `yaml:"reset_endpoints" unset:"再設定では proxy_label を見ない" maxItems:"@MaxSimpleRows" desc:"proxy_label を見る再設定の口 (endpoints: の名前。例 [password_reset])。再設定のメールを申し込む口ではなく、新しいパスワードを送って入る口を書く。パスで当て、WAF のログの POST・PUT・PATCH のどれでも結ぶ (フォームの _method で、WAF には POST に見えるアプリがある)。reset: true と marks の proxy_label が要る"`
	ResetEntries []Endpoint `yaml:"-"`
	// Alone は、操作が無くても知らせる印の組 (ADR 0171)。
	Alone             []FollowupAlone `yaml:"alone" unset:"操作が続いた時だけ知らせる" maxItems:"@MaxFollowupAlone" desc:"操作が無くても知らせる、印の組の行 (例 [{ marks: [leaked, dormant], severity: medium }])。組の印が全部付いたログインだけを、操作との組とは別の指摘で出す。印が 1 つだけの行は書けない"`
	MaxLoginsPerDay   int             `yaml:"max_logins_per_day" default:"5000" minimum:"1" maximum:"@MaxLoginsPerDayLimit" desc:"1 日に残すログインの成功 (利用者と送り元と時刻) の数の上限。超えた数は日の値に残り、coverage.notes に出る。集計条件"`
	MaxSourcesPerUser int             `yaml:"max_sources_per_user" default:"@DefaultLoginFollowupSourcesPerUser" minimum:"4" maximum:"@MaxLoginFollowupSourcesPerUser" desc:"いつもの送り元の表に、利用者ごとに残す行 (会社と端末の形) の数の上限。超えたら最後に見たのが古い行から消す。消した利用者の、表に無い送り元は「初めて」と言わず「分からない」にする"`
}

// FollowupAlone は login_followup.alone の行。
type FollowupAlone struct {
	Marks       []string `yaml:"marks" json:"marks" jsonschema:"required,enum=@LoginFollowupMarks" desc:"全部付いたら知らせる印 (2 つ以上。login_followup.marks に書いた物だけ)"`
	MinFailures int      `yaml:"min_failures,omitempty" json:"min_failures,omitempty" unset:"login_followup.min_failures と同じ" minimum:"1" desc:"この行の after_failures を、失敗が何回から付けるか。操作との組の判定は変えない"`
	Severity    string   `yaml:"severity" json:"severity" jsonschema:"required,enum=@UserWatchSeverities" desc:"報告の重大度 (medium・high)"`
}

// Name は組の名前 (印を LoginFollowupMarks の順に + でつなぐ)。data と証拠に使う。
func (a FollowupAlone) Name() string {
	var out []string
	for _, m := range LoginFollowupMarks {
		if slices.Contains(a.Marks, m) {
			out = append(out, m)
		}
	}
	return strings.Join(out, "+")
}

// FollowupRow は login_followup.light の行。
type FollowupRow struct {
	Use         Names  `yaml:"use" json:"use" jsonschema:"required" desc:"口 (endpoints:) か束 (endpoint_groups:) の名前。finding の操作の名前になる"`
	MinCount    int    `yaml:"min_count,omitempty" json:"min_count,omitempty" jsonschema:"required" minimum:"1" desc:"ログインの後の窓の中の、この行の口への通った書き込みがこの数以上なら、軽い操作として数える"`
	KnownSource string `yaml:"known_source,omitempty" json:"known_source,omitempty" jsonschema:"required,enum=@LoginFollowupKnownSource" desc:"いつもの送り元 (new_source も foreign も付かないログイン) の後の扱い。count は数える、skip は数えない (正規の一括の片付けがよくある口)"`
}

// UnmarshalYAML は行を読む。
func (r *FollowupRow) UnmarshalYAML(v *yaml.Node) error { return unmarshalRow(v, r) }

// MarshalYAML は行を書き出す。
func (r FollowupRow) MarshalYAML() (any, error) { return marshalRow(r) }

// LoginFollowupLight は軽い操作の口 1 つ (行を開いた形)。
type LoginFollowupLight struct {
	Name      string
	Path      string
	Methods   []string
	MinCount  int
	SkipKnown bool
}

// 印の名前 (ADR 0163 の 1 節の表)。
const (
	MarkForeign       = "foreign"
	MarkNewSource     = "new_source"
	MarkDormant       = "dormant"
	MarkAfterFailures = "after_failures"
	MarkLeaked        = "leaked"
	MarkSharedLogin   = "shared_login"
	MarkNewDevice     = "new_device"
	MarkHosting       = "hosting"
	MarkProxyLabel    = "proxy_label"
)

// LoginFollowupMarks は marks に書ける名前 (強 → 中 → 弱の順。data の marks もこの順)。
var LoginFollowupMarks = []string{MarkForeign, MarkNewSource, MarkDormant, MarkAfterFailures, MarkLeaked, MarkSharedLogin, MarkNewDevice, MarkHosting, MarkProxyLabel}

// LoginFollowupKnownSource は light の known_source に書ける値。
var LoginFollowupKnownSource = []string{"count", "skip"}

const (
	// MaxLoginFollowupHistoryDays は min_history_days の上限。
	MaxLoginFollowupHistoryDays = 90
	// DefaultLoginFollowupSourcesPerUser・MaxLoginFollowupSourcesPerUser は max_sources_per_user の既定と上限 (ストアの行の数)。
	DefaultLoginFollowupSourcesPerUser = 32
	MaxLoginFollowupSourcesPerUser     = 256
	// LoginFollowupSharedWindow・LoginFollowupSharedUsers は shared_login の線 (同じ IP から 10 分に 3 人以上。ADR 0163 の 1 節)。
	LoginFollowupSharedWindow = 10 * time.Minute
	LoginFollowupSharedUsers  = 3
	// MaxFollowupLight は light の行を開いた口の数の上限。
	MaxFollowupLight = 64
	// MaxFollowupAlone は alone の行の数の上限。
	MaxFollowupAlone = 16
	// MaxFollowupProxyLabels は proxy_labels の数の上限 (クエリの長さ)。
	MaxFollowupProxyLabels = 20
)

// Enabled は数えるソースが書いてあるか。
func (l LoginFollowup) Enabled() bool { return len(l.Sources) > 0 }

// Covers はソース id が sources にあるか。
func (l LoginFollowup) Covers(id string) bool { return containsString(l.Sources, id) }

// Has は印 mark を見るか。
func (l LoginFollowup) Has(mark string) bool { return containsString(l.Marks, mark) }

// Proxy は踏み台の回線の印 (WAF のラベル) を読むか。true のとき signup_waf の文が変わる (ADR 0177)。
func (l LoginFollowup) Proxy() bool {
	return l.Enabled() && l.Has(MarkProxyLabel) && len(l.ProxyLabels) > 0
}

// Device は端末の形 (WAF の JA4) を読むか。true のとき signup_waf の文が変わる。
func (l LoginFollowup) Device() bool { return l.Enabled() && l.Has(MarkNewDevice) }

// NeedsWAF は WAF のログを読み終えるのを待つ印 (leaked・new_device・proxy_label) を見るか。
func (l LoginFollowup) NeedsWAF() bool {
	return l.Enabled() && (l.Has(MarkLeaked) || l.Has(MarkNewDevice) || l.Has(MarkProxyLabel))
}

// FollowWindowDuration・KnownAfterDuration・FailureWindowDuration は期間 (検証済みの前提。解釈できなければ 0)。
func (l LoginFollowup) FollowWindowDuration() time.Duration {
	d, _ := ParseDuration(l.FollowWindow)
	return d
}
func (l LoginFollowup) KnownAfterDuration() time.Duration {
	d, _ := ParseDuration(l.KnownAfter)
	return d
}
func (l LoginFollowup) FailureWindowDuration() time.Duration {
	d, _ := ParseDuration(l.FailureWindow)
	return d
}

// LightOf は、口 endpoint ("<メソッド> <形を整えたパス>") が当たる軽い操作 (上から最初の 1 つ)。
func (l LoginFollowup) LightOf(endpoint string) (LoginFollowupLight, bool) {
	method, path, ok := strings.Cut(endpoint, " ")
	if !ok || method == "" || !strings.HasPrefix(path, "/") {
		return LoginFollowupLight{}, false
	}
	for _, o := range l.Light {
		if (len(o.Methods) == 0 || containsString(o.Methods, method)) && matchWriteGlob(o.Path, path) {
			return o, true
		}
	}
	return LoginFollowupLight{}, false
}

// LightNames は軽い操作の名前 (行の順。重なりなし)。
func (l LoginFollowup) LightNames() []string {
	var out []string
	for _, o := range l.Light {
		if !slices.Contains(out, o.Name) {
			out = append(out, o.Name)
		}
	}
	return out
}

func (l *LoginFollowup) applyDefaults() {
	if l.FollowWindow == "" {
		l.FollowWindow = "60m"
	}
	if l.KnownAfter == "" {
		l.KnownAfter = "24h"
	}
	setInt(&l.MinHistoryDays, 7)
	setInt(&l.DormantDays, 30)
	setInt(&l.MaxLoginsPerDay, 5000)
	setInt(&l.MaxSourcesPerUser, DefaultLoginFollowupSourcesPerUser)
}

// validate は行を確かめる。marks は login_followup.marks に書いた印。
func (a FollowupAlone) validate(marks map[string]bool) error {
	seen := map[string]bool{}
	for _, m := range a.Marks {
		switch {
		case !marks[m]:
			return fmt.Errorf("marks: %q must be listed in login_followup.marks", m)
		case seen[m]:
			return fmt.Errorf("marks: %q is listed twice", m)
		}
		seen[m] = true
	}
	switch {
	case len(a.Marks) < 2:
		return fmt.Errorf("marks: list two or more marks (one mark alone is common for legitimate users)")
	case a.MinFailures < 0:
		return fmt.Errorf("min_failures must be 1 or more (got %d)", a.MinFailures)
	case a.MinFailures > 0 && !seen[MarkAfterFailures]:
		return fmt.Errorf("min_failures needs after_failures in the marks of the same row")
	case !containsString(UserWatchSeverities, a.Severity):
		return fmt.Errorf("severity %q must be one of %s", a.Severity, strings.Join(UserWatchSeverities, ", "))
	}
	return nil
}

func (l LoginFollowup) validate() error {
	seen := map[string]bool{}
	for _, id := range l.Sources {
		if seen[id] {
			return fmt.Errorf("sources: %q is listed twice", id)
		}
		seen[id] = true
	}
	marks := map[string]bool{}
	for _, m := range l.Marks {
		if !containsString(LoginFollowupMarks, m) {
			return fmt.Errorf("marks: %q must be one of %s", m, strings.Join(LoginFollowupMarks, ", "))
		}
		if marks[m] {
			return fmt.Errorf("marks: %q is listed twice", m)
		}
		marks[m] = true
	}
	countries := map[string]bool{}
	for _, c := range l.Countries {
		if !userWatchCountry.MatchString(c) {
			return fmt.Errorf("countries: %q must be a two-letter country code in upper case (e.g. JP)", c)
		}
		if countries[c] {
			return fmt.Errorf("countries: %q is listed twice", c)
		}
		countries[c] = true
	}
	if len(l.Countries) > MaxUserWatchCountries {
		return fmt.Errorf("countries: up to %d (got %d)", MaxUserWatchCountries, len(l.Countries))
	}
	follow, err := ParseDuration(l.FollowWindow)
	if err != nil || follow < time.Minute || follow > MaxLoginFollowWindow || follow%time.Minute != 0 {
		return fmt.Errorf("follow_window %q must be whole minutes between 1m and %dm", l.FollowWindow, int(MaxLoginFollowWindow/time.Minute))
	}
	if known, err := ParseDuration(l.KnownAfter); err != nil || known < follow || known%time.Hour != 0 {
		return fmt.Errorf("known_after %q must be whole hours, not shorter than follow_window (%s)", l.KnownAfter, l.FollowWindow)
	}
	switch {
	case l.MinHistoryDays < 1 || l.MinHistoryDays > MaxLoginFollowupHistoryDays:
		return fmt.Errorf("min_history_days must be 1 to %d (got %d)", MaxLoginFollowupHistoryDays, l.MinHistoryDays)
	case l.DormantDays < 1 || l.DormantDays > MaxDormantDays:
		return fmt.Errorf("dormant_days must be 1 to %d (got %d)", MaxDormantDays, l.DormantDays)
	case l.MaxLoginsPerDay < 1 || l.MaxLoginsPerDay > MaxLoginsPerDayLimit:
		return fmt.Errorf("max_logins_per_day must be 1 to %d (got %d)", MaxLoginsPerDayLimit, l.MaxLoginsPerDay)
	case l.MaxSourcesPerUser < 4 || l.MaxSourcesPerUser > MaxLoginFollowupSourcesPerUser:
		return fmt.Errorf("max_sources_per_user must be 4 to %d (got %d)", MaxLoginFollowupSourcesPerUser, l.MaxSourcesPerUser)
	case l.MinFailures < 0:
		return fmt.Errorf("min_failures must be 1 or more (got %d)", l.MinFailures)
	}
	if l.FailureWindow != "" {
		if d, err := ParseDuration(l.FailureWindow); err != nil || d < time.Minute || d > 24*time.Hour || d%time.Minute != 0 {
			return fmt.Errorf("failure_window %q must be whole minutes between 1m and 1440m", l.FailureWindow)
		}
	}
	heavy := map[string]bool{}
	for _, k := range l.Heavy {
		if !containsString(AfterResetKinds, k) {
			return fmt.Errorf("heavy: %q must be one of %s", k, strings.Join(AfterResetKinds, ", "))
		}
		if heavy[k] {
			return fmt.Errorf("heavy: %q is listed twice", k)
		}
		heavy[k] = true
	}
	if len(l.Light) > MaxFollowupLight {
		return fmt.Errorf("light: up to %d paths in all the rows (got %d)", MaxFollowupLight, len(l.Light))
	}
	for _, o := range l.Light {
		if !userWatchActionName.MatchString(o.Name) {
			return fmt.Errorf("light: name %q must be 1 to 32 lower-case letters and _ (it becomes a key of the daily values)", o.Name)
		}
		if !ValidWAFPath(o.Path) {
			return fmt.Errorf("light: %s: path %q must start with / and use only letters, digits and /_.~%%:@*- (up to 200)", o.Name, o.Path)
		}
		if why := writeGlobUnmatchable(o.Path); why != "" {
			return fmt.Errorf("light: %s: path %q can never match an endpoint: %s", o.Name, o.Path, why)
		}
		if o.MinCount < 1 {
			return fmt.Errorf("light: %s: min_count is required (1 or more)", o.Name)
		}
	}
	if len(l.Alone) > MaxFollowupAlone {
		return fmt.Errorf("alone: up to %d rows (got %d)", MaxFollowupAlone, len(l.Alone))
	}
	if err := validateProxyLabels(l.ProxyLabels); err != nil {
		return fmt.Errorf("proxy_labels: %w", err)
	}
	groups := map[string]bool{}
	for i, a := range l.Alone {
		if err := a.validate(marks); err != nil {
			return fmt.Errorf("alone[%d]: %w", i, err)
		}
		if groups[a.Name()] {
			return fmt.Errorf("alone[%d]: the marks %s are listed twice", i, a.Name())
		}
		groups[a.Name()] = true
	}
	if !l.Enabled() {
		return nil
	}
	switch {
	case len(l.Marks) == 0:
		return fmt.Errorf("marks is empty (list the marks to look at, e.g. [foreign, new_source, dormant]; nothing is looked at by default)")
	case len(l.Heavy) == 0 && len(l.Light) == 0:
		return fmt.Errorf("heavy and light are both empty (list the operations to look for after a sign-in)")
	case marks[MarkForeign] && len(l.Countries) == 0:
		return fmt.Errorf("countries is required for the foreign mark (e.g. [JP])")
	case marks[MarkAfterFailures] && (l.MinFailures < 1 || l.FailureWindow == ""):
		return fmt.Errorf("min_failures and failure_window are required for the after_failures mark (no default)")
	case marks[MarkProxyLabel] && len(l.ProxyLabels) == 0:
		return fmt.Errorf("proxy_labels is required for the proxy_label mark (the labels your WAF rule group adds to requests from proxy networks; no default)")
	case !marks[MarkProxyLabel] && (len(l.ProxyLabels) > 0 || l.ResetUse != nil):
		return fmt.Errorf("proxy_labels and reset_endpoints are read only for the proxy_label mark (add proxy_label to marks, or remove them)")
	case l.ResetUse != nil && !l.Reset:
		return fmt.Errorf("reset_endpoints needs reset: true (a password reset is not a starting point without it)")
	}
	return nil
}

// validateProxyLabels は proxy_labels の行を確かめる。
//
// 決定 (ADR 0177): ":" で終わる行は前の部分の一致。名前空間が広すぎると、漏れたパスワードなどの別のラベルまで踏み台の印として数えるので、
// ルールグループの名前までを必須にする。aws のグループは 1 つの中に違う種類の印を持つ (ATP の signal と aggregate など) ので、もう 1 段を必須にする。
func validateProxyLabels(labels []string) error {
	if len(labels) > MaxFollowupProxyLabels {
		return fmt.Errorf("up to %d (got %d)", MaxFollowupProxyLabels, len(labels))
	}
	seen := map[string]bool{}
	for _, s := range labels {
		name, prefix := strings.CutSuffix(s, ":")
		parts := strings.Split(name, ":")
		if !ValidWAFManagedLabel(s) || slices.Contains(parts, "") {
			return fmt.Errorf("%q must be a full label name starting with awswaf: (letters, digits, _, - and :)", s)
		}
		need := 4 // awswaf:managed:<vendor>:<group>: か awswaf:<account>:webacl:<name>:
		if strings.HasPrefix(s, "awswaf:managed:aws:") {
			need = 5
		}
		if prefix && len(parts) < need {
			return fmt.Errorf("%q is too wide (a name ending with \":\" matches every label under it, and it would count labels that are not about proxies): write the namespace down to the rule group (awswaf:managed:<vendor>:<group>:), and one level more for the groups of aws", s)
		}
		if seen[s] {
			return fmt.Errorf("%q is listed twice", s)
		}
		seen[s] = true
	}
	return nil
}

// ProxyLabelMatches は、proxy_labels の行 row がラベル label に当たるか (":" で終わる行は前の部分の一致、ほかは完全一致)。
func ProxyLabelMatches(row, label string) bool {
	return row == label || strings.HasSuffix(row, ":") && strings.HasPrefix(label, row)
}

// LoginFollowupUserSourcesDays は retention.user_sources の日数。
func (c *Config) LoginFollowupUserSourcesDays() int {
	return int(c.Retention.UserSources / (24 * time.Hour))
}

// validateLoginFollowup は login_followup の値と、書いた印・操作の材料を集める設定があるかを確かめる (クエリ A の文を変えないので、材料の無い物は誤り)。
func (c *Config) validateLoginFollowup() error {
	l := c.Checks.LoginFollowup
	if err := l.validate(); err != nil {
		return fmt.Errorf("login_followup: %w", err)
	}
	if r := c.Retention; r.UserSources%(24*time.Hour) != 0 || r.UserSources < 24*time.Hour {
		return fmt.Errorf("config: retention.user_sources must be whole days, 1d or more (got %q)", r.UserSourcesRaw)
	}
	if !l.Enabled() {
		return nil
	}
	if days := c.LoginFollowupUserSourcesDays(); days < l.MinHistoryDays || c.Retention.UserSources < 2*l.KnownAfterDuration() {
		return fmt.Errorf("login_followup: retention.user_sources (%s) must not be shorter than min_history_days (%d) or twice known_after (%s)", c.Retention.UserSourcesRaw, l.MinHistoryDays, l.KnownAfter)
	}
	byID := map[string]Source{}
	for _, s := range c.Sources {
		byID[s.ID] = s
	}
	ch, u := c.Checks, c.Checks.UserInactiveAccess
	for _, id := range l.Sources {
		s, ok := byID[id]
		if !ok {
			return fmt.Errorf("login_followup: sources: source %q is not defined", id)
		}
		if !ch.ActivitySource(id) || s.Request == nil {
			return fmt.Errorf("login_followup: sources: source %q must be in user_inactive_access.sources (or user_multi_source.sources, trap_hit.sources): the sign-ins are read by the user_activity query; no query is added", id)
		}
		users, uerr := s.Request.UserGroups()
		auth, aerr := s.Request.AuthGroups()
		if uerr != nil || aerr != nil || !containsString(users, "user_state") || !containsString(auth, "auth_kind") || !containsString(auth, "auth_id") {
			return fmt.Errorf("login_followup: sources: source %q must capture user_state in request.user_id and auth_kind and auth_id in request.auth (the successful sign-ins)", id)
		}
		if l.Reset && !containsString(auth, "auth_via") {
			return fmt.Errorf("login_followup: reset: source %q must capture auth_via in request.auth (a password reset is the value reset)", id)
		}
		if len(l.Heavy) > 0 && !ch.UserWatchCountsWrites(id) {
			return fmt.Errorf("login_followup: heavy: source %q must be in user_inactive_access.sources with user_inactive_access.after_reset (only then the user_activity query counts these writes; login_followup adds nothing to the query)", id)
		}
		if len(l.Light) > 0 && !ch.WriteRepeat.Covers(id) {
			return fmt.Errorf("login_followup: light: source %q must be in write_repeat.sources (only then the user_activity query collects the write endpoints; login_followup adds nothing to the query)", id)
		}
		if l.Has(MarkDormant) && !u.Covers(id) {
			return fmt.Errorf("login_followup: marks: dormant: source %q must be in user_inactive_access.sources (the last-seen days are kept for those sources only)", id)
		}
		if l.Has(MarkAfterFailures) && !(u.Covers(id) && u.Contention.Enabled()) {
			return fmt.Errorf("login_followup: marks: after_failures: source %q must be in user_inactive_access.sources with user_inactive_access.contention (only then the user_activity query reads the failed sign-ins; login_followup adds nothing to the query)", id)
		}
	}
	for _, k := range l.Heavy {
		if len(u.AfterReset.Endpoints(k)) == 0 {
			return fmt.Errorf("login_followup: heavy: %q has no endpoint in user_inactive_access.after_reset", k)
		}
	}
	if l.Has(MarkDormant) && time.Duration(l.DormantDays)*24*time.Hour > c.Retention.UserLastSeen {
		return fmt.Errorf("login_followup: dormant_days (%d) must not be longer than retention.user_last_seen (%s)", l.DormantDays, c.Retention.UserLastSeenRaw)
	}
	for _, m := range []string{MarkForeign, MarkNewSource, MarkNewDevice} {
		if l.Has(m) && c.IPOrgs == "" {
			return fmt.Errorf("login_followup: marks: %s needs ip_orgs (the table of organizations and countries; see `arata help ai ip_orgs`)", m)
		}
	}
	if l.Has(MarkHosting) && c.IPRanges == "" {
		return fmt.Errorf("login_followup: marks: hosting needs ip_ranges (the ranges of cloud providers and anonymous exits)")
	}
	for _, m := range []string{MarkLeaked, MarkNewDevice, MarkProxyLabel} {
		if l.Has(m) && !(ch.LoginWAFRisk.Enabled() && len(ch.SignupWAF.Sources) > 0) {
			return fmt.Errorf("login_followup: marks: %s needs login_waf_risk (endpoints and labels) and signup_waf.sources: the sign-in requests in the WAF log are read by the signup_waf query with the paths written there", m)
		}
	}
	for _, row := range l.ProxyLabels {
		for _, label := range ch.LoginWAFRisk.Labels {
			if ProxyLabelMatches(row, label) {
				return fmt.Errorf("login_followup: proxy_labels: %q also matches %q of login_waf_risk.labels (one label would count as two marks)", row, label)
			}
		}
	}
	return nil
}

// resolveLoginFollowup は light の行を、軽い操作の口に開く (ADR 0153)。口の当て方は write_repeat と同じ (アプリのログのメソッド、形を整えたパス)。
func (c *Config) resolveLoginFollowup() error {
	l := &c.Checks.LoginFollowup
	if err := c.resolveFollowupResets(); err != nil {
		return err
	}
	const where = "checks.login_followup.light"
	if l.Use == nil {
		return nil
	}
	uses := make([]Names, len(l.Use))
	for i, r := range l.Use {
		uses[i] = r.Use
	}
	targets, err := c.resolveRows(where, uses)
	if err != nil {
		return err
	}
	l.Light = nil
	for _, t := range targets {
		row := l.Use[t.Row]
		if row.MinCount < 1 {
			return fmt.Errorf("%s: %q: min_count is required (1 or more; no default)", where, t.Name)
		}
		if !containsString(LoginFollowupKnownSource, row.KnownSource) {
			return fmt.Errorf("%s: %q: known_source is required (count or skip; no default)", where, t.Name)
		}
		for _, d := range t.Defs {
			var methods []string
			for _, m := range d.Methods {
				if slices.Contains(WriteRepeatMethods, m) {
					methods = append(methods, m)
				}
			}
			if len(d.Methods) > 0 && len(methods) == 0 {
				return fmt.Errorf("%s: %q: methods %v has none of %v (login_followup counts writes only; the row would never match)", where, t.Name, d.Methods, WriteRepeatMethods)
			}
			for _, p := range d.Paths {
				paths := []string{p}
				if d.AnyExtension {
					paths = append(paths, p+".*")
				}
				for _, p := range paths {
					l.Light = append(l.Light, LoginFollowupLight{Name: t.Name, Path: p, Methods: methods, MinCount: row.MinCount, SkipKnown: row.KnownSource == "skip"})
				}
			}
		}
	}
	return nil
}

// followupResetMethods は、再設定の要求として結ぶ WAF のログのメソッド (ADR 0177)。
var followupResetMethods = []string{"POST", "PUT", "PATCH"}

// resolveFollowupResets は reset_endpoints の行を、WAF のログに当てる口に開く。メソッドは口の定義に依らず followupResetMethods の全部
// (アプリのログの PUT が、フォームの _method で WAF には POST に見える)。新しいパスワードを送れない口 (GET だけなど) は誤り。
func (c *Config) resolveFollowupResets() error {
	l := &c.Checks.LoginFollowup
	const where = "checks.login_followup.reset_endpoints"
	if l.ResetUse == nil {
		return nil
	}
	targets, err := c.resolveRows(where, useRows(l.ResetUse))
	if err != nil {
		return err
	}
	l.ResetEntries = nil
	for _, t := range targets {
		for _, d := range t.Defs {
			if m := d.MethodsSeen(true); len(m) > 0 && !slices.ContainsFunc(m, func(s string) bool { return slices.Contains(followupResetMethods, s) }) {
				return fmt.Errorf("%s: %q: the endpoint matches only %v (write the endpoint that receives the new password: POST, PUT or PATCH)", where, t.Name, m)
			}
			for _, p := range d.Paths {
				l.ResetEntries = append(l.ResetEntries, Endpoint{Methods: followupResetMethods, Path: p, AnyExtension: d.AnyExtension})
			}
		}
	}
	return nil
}
