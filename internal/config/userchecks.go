package config

import (
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"
)

// 利用者ごとのチェック (user_denied・user_id_enumeration・user_path_breadth。ADR 0071・0087) の、日の値を作る集計の条件。
// どれも集計の条件 (日の値の形を決め、全プロファイルで共有する) なので、周期ごとには変えられない。
// 判定の閾値 (min_*・平常帯・窓。ADR 0071 の 11 節の案で、仮の値。実データで見直す) は判定だけの値。
//
// 決定 (ADR 0087 の実装。開発リードの判断、2026-11-26):
//   - U1・U2 のクエリは、3 つのどれかの sources に書いたソースだけで流す (暗黙の既定を持たない。ADR 0014)。sources は既定で空
//   - 3xx は user_id_enumeration.denied_statuses にだけ書ける (GET と HEAD の 3xx だけを拒否に数える)。user_denied.statuses には書けない (0087 の 7 節)

// UserDenied は user_denied の集計の条件。
type UserDenied struct {
	// Sources は数える cloudwatch-logs のソース (request_lines で request.user_id のあるもの)。空なら数えない。
	Sources []string `yaml:"sources" unset:"数えない (チェックは何も報告しない)" desc:"数えるソースの id (request_lines で request.user_id のあるもの)。空なら数えない (Logs Insights も流さない)。集計条件"`
	// Statuses は拒否として数えるステータス (4xx・5xx)。
	Statuses []int `yaml:"statuses" default:"401|403" minimum:"400" maximum:"599" desc:"拒否として数えるステータス (4xx・5xx。3xx は書けない)。集計条件"`
	// StoreMin はストアに残す日の値の下限。StoreTop は日ごとに残す key の数 (値の大きい順)。
	StoreMin int `yaml:"store_min" default:"3" minimum:"1" desc:"ストアに残す利用者の日の件数の下限。集計条件"`
	StoreTop int `yaml:"store_top" default:"200" minimum:"1" maximum:"@MaxUserStoreTop" desc:"日ごとに残す利用者の数 (件数の多い順)。集計条件"`
	// MinCount は 1 日の拒否の件数の下限。
	MinCount   float64 `yaml:"min_count" default:"30" minimum:"1" desc:"1 日の拒否の件数の下限 (仮の値。実データで見直す)"`
	UserBands  `yaml:",inline" desc.baseline_days:"平常帯 = 直近 baseline_days 日の日の値の中央値" desc.min_baseline_days:"アプリの記録のある日がこれに満たない間は判定しない。本人の値の残った日がこれに満たない利用者は、本人の帯を使わない" desc.factor:"本人の平常帯の倍率" desc.app_factor:"アプリの平常帯 (ふだんの日の、いちばん多い利用者の値の中央値) の倍率"`
	UserWindow `yaml:",inline" desc.window:"ゆっくりした試しを見る窓 (日の値を足し上げる日数)" default.min_count_window:"100" desc.min_count_window:"窓の和の下限 (仮の値)" desc.min_days:"窓の中で値のあった日の数の下限"`
}

// UserBands は利用者の平常帯 (直近 baseline_days 日の日の値の中央値 × factor) とアプリの平常帯
// (同じ日々の「その日いちばん多かった利用者の値」の中央値 × app_factor) の指定。min_baseline_days は、アプリの記録のある日がこれに満たない間は判定しない日数。
type UserBands struct {
	BaselineDays    int     `yaml:"baseline_days" default:"14" minimum:"1" desc:"平常帯に使う過去の日数"`
	MinBaselineDays int     `yaml:"min_baseline_days" default:"7" minimum:"1" desc:"判定に要る過去の日数"`
	Factor          float64 `yaml:"factor" default:"3" exclusiveMinimum:"0" desc:"本人の平常帯の倍率"`
	AppFactor       float64 `yaml:"app_factor" default:"2" exclusiveMinimum:"0" desc:"アプリの平常帯の倍率"`
}

// UserWindow はゆっくりした試しを見る窓 (ADR 0071 の 5 節)。window の日の値の和が min_count_window 以上、値のあった日が min_days 以上で、平常帯 (窓の日数倍) も超えたもの。
type UserWindow struct {
	Window         string  `yaml:"window" default:"7d" pattern:"@duration" desc:"ゆっくりした試しを見る窓 (日の単位で 1d〜31d)"`
	MinCountWindow float64 `yaml:"min_count_window" minimum:"1" desc:"窓の和の下限"`
	MinDays        int     `yaml:"min_days" default:"3" minimum:"1" maximum:"@MaxUserWindowDays" desc:"窓の中で値のあった日の数の下限"`
}

// WindowDays は window の日の数 (検証済みの値を前提にする)。
func (w UserWindow) WindowDays() int {
	d, err := ParseDuration(w.Window)
	if err != nil {
		return 0
	}
	return int(d / (24 * time.Hour))
}

// MaxUserWindowDays は window の上限の日数。
const MaxUserWindowDays = 31

// UserIDEnumeration は user_id_enumeration の集計の条件。
type UserIDEnumeration struct {
	Sources []string `yaml:"sources" unset:"数えない (チェックは何も報告しない)" desc:"数えるソースの id (path_ids も要る)。空なら数えない。集計条件"`
	// SuccessStatuses は成功として数えるステータス。DeniedStatuses は拒否として数えるステータス (4xx・5xx と、GET・HEAD のときだけの 3xx)。
	SuccessStatuses []int `yaml:"success_statuses" default:"200" minimum:"200" maximum:"399" desc:"成功として数えるステータス。集計条件"`
	DeniedStatuses  []int `yaml:"denied_statuses" default:"401|403|404" minimum:"301" maximum:"599" desc:"拒否として数えるステータス。拒否を転送で返すアプリは 302 などを足せる (GET と HEAD だけ数える)。集計条件"`
	StoreMin        int   `yaml:"store_min" default:"5" minimum:"1" desc:"ストアに残す (利用者, 型) の日の異なる ID の数の下限。集計条件"`
	StoreTop        int   `yaml:"store_top" default:"200" minimum:"1" maximum:"@MaxUserStoreTop" desc:"日ごとに残す (利用者, 型) の数 (異なる ID の多い順)。集計条件"`
	// MinDistinct は (利用者, 型) の 1 日の異なる ID の数の下限。HighMinDenied は high にする拒否のあった異なる ID の数の下限 (成功も 1 つ以上あるとき)。
	MinDistinct   float64 `yaml:"min_distinct" default:"50" minimum:"1" desc:"(利用者, 型) の 1 日の異なる ID の数の下限 (仮の値)"`
	HighMinDenied float64 `yaml:"high_min_denied" default:"10" minimum:"1" desc:"拒否のあった ID がこれ以上で、成功が 1 つ以上あれば high"`
	// ExcludeTemplates は数えない型 (glob。`*` は 1 区間。だれでも見られる公開の画面など)。
	ExcludeTemplates []string `yaml:"exclude_templates" unset:"何も外さない" pattern:"^/" desc:"数えない型 (glob。* は 1 区間。例 [/courses/*])。だれでも見られる公開の画面"`
	// Hourly は時の部品で読んで 60 分の窓でも判定する条件 (ADR 0164)。空 (ゼロ値) なら日次の U2 のまま。
	Hourly UserIDHourly `yaml:"hourly" unset:"毎時の判定をしない (日次の U2 のまま)" desc:"(利用者, 型) の異なる ID の数を時の部品で読み、60 分の窓でも判定する (例 { min_distinct: 40 })。日次の U2 の代わりに流し、読む量は 1 日分 + 部品ごとの余白 (max_duration ÷ 部品の長さ。1 時間の部品で約 2%、15 分で約 7%)。書くと日の値は部品の和 (本当の数より大きくなりうる) になり、ゆっくりした試しに鈍くなる。書いた後 min_baseline_days の間は日の判定が止まる。毎時に知らせるには、毎時のプロファイルの checks にも user_id_enumeration を書く。空なら見ない。集計条件 (ADR 0164)"`
	// QueryEndpoints は query_ids を開いたもの (読み込みが作る。ADR 0169)。
	QueryEndpoints []QueryIDEndpoint `yaml:"-" unset:"数えない (クエリ signup_waf の文も変わらない)" maxItems:"@MaxQueryIDs" desc:"query の番号を数える口"`
	// QueryIDs は query の番号を数える口の行 (ADR 0169)。
	QueryIDs   []QueryIDRow `yaml:"query_ids" unset:"数えない (クエリ signup_waf の文も変わらない)" maxItems:"@MaxQueryIDs" desc:"番号がパスでなく query にある口 (?recipient_id=42 など) を、WAF のログから送り元ごとに 60 分の窓で数える (例 [{ use: message_new, param: recipient_id, min_distinct: 20 }])。重大度は medium。signup_waf.sources が要る (その問い合わせに列を足すだけで、本数も範囲も増えない。ただし signup_waf を読む検査がほかに 1 つも動いていなければ、WAF のログ 1 日分の読みが始まる)。読むのは書いた口の、書いた名前の値だけで、値は保存も報告もしない。sources と hourly を書かなくても使える。毎時のプロファイルの checks にも user_id_enumeration を書く。集計条件 (ADR 0169)"`
	UserBands  `yaml:",inline" desc.baseline_days:"平常帯 = 直近 baseline_days 日の日の値の中央値" desc.min_baseline_days:"アプリの記録のある日がこれに満たない間は判定しない" desc.factor:"本人の平常帯の倍率" desc.app_factor:"アプリの平常帯 (その型の、ふだんの日のいちばん多い利用者の値の中央値) の倍率"`
	UserWindow `yaml:",inline" desc.window:"ゆっくりした試しを見る窓" default.min_count_window:"150" desc.min_count_window:"窓の和の下限 (仮の値)" desc.min_days:"窓の中で値のあった日の数の下限"`
}

// UserIDHourly は user_id_enumeration.hourly (毎時の判定。ADR 0164 の 1 節)。
//
// 決定 (ADR 0164): 暗黙の既定を持たない (ADR 0014)。min_distinct は必須で、新しい利用者の線は 2 つの項目を揃えて書いたときだけ当てる。
// 数えない型は user_id_enumeration.exclude_templates を日の判定と共有する (ここに別の一覧を持たない)。
type UserIDHourly struct {
	// MinDistinct は 60 分の窓の異なる ID の数の線。
	MinDistinct float64 `yaml:"min_distinct,omitempty" unset:"hourly のほかの項目を書いたら誤り (必須)" minimum:"1" desc:"60 分の窓の、(利用者, 型) の異なる ID の数の線。窓に掛かる部品の最大 (下限) か和 (上限) がこれ以上なら報告する"`
	// NewUserMinDistinct は登録から NewUserWithin の中の利用者に当てる線。
	NewUserMinDistinct float64 `yaml:"new_user_min_distinct,omitempty" unset:"新しい利用者にも min_distinct を当てる" minimum:"1" desc:"登録から new_user_within の中の利用者に当てる線 (min_distinct より小さい値)。sources のソースに request.signup があり、signup_burst.sources にも書いてあること (登録の時刻を貯まった値から読む)"`
	NewUserWithin      string  `yaml:"new_user_within,omitempty" unset:"new_user_min_distinct を書いたら誤り (必須)" pattern:"@duration" desc:"新しい利用者とみなす、登録からの長さ (日の単位で 1d〜14d)。長いほど retention.user_ip_days が要る"`
}

// MaxNewUserWithin は hourly.new_user_within の上限 (登録の ID は利用者と IP の組の表に、既定で 15 日だけ残る。ADR 0131)。
const MaxNewUserWithin = 14 * 24 * time.Hour

// IsZero は hourly を書いていないか。
func (h UserIDHourly) IsZero() bool { return h == UserIDHourly{} }

// Enabled は毎時の判定をするか (検証済みなら、書いたときは min_distinct がある)。
func (h UserIDHourly) Enabled() bool { return h.MinDistinct > 0 }

// ReadsSignups は登録の時刻を読むか (新しい利用者の線を書いたか)。
func (h UserIDHourly) ReadsSignups() bool { return h.Enabled() && h.NewUserMinDistinct > 0 }

// Line は部品の値を残す線 (min_distinct と new_user_min_distinct の小さいほう)。
func (h UserIDHourly) Line() float64 {
	if h.ReadsSignups() {
		return min(h.MinDistinct, h.NewUserMinDistinct)
	}
	return h.MinDistinct
}

// NewUserWithinDuration は new_user_within の長さ (検証済みの前提。解釈できなければ 0)。
func (h UserIDHourly) NewUserWithinDuration() time.Duration {
	d, _ := ParseDuration(h.NewUserWithin)
	return d
}

func (h UserIDHourly) validate(sources int) error {
	if h.IsZero() {
		return nil
	}
	if h.MinDistinct < 1 {
		return fmt.Errorf("min_distinct is required (>= 1)")
	}
	if sources == 0 {
		return fmt.Errorf("user_id_enumeration.sources is empty (nothing to read hourly)")
	}
	if h.NewUserMinDistinct == 0 && h.NewUserWithin == "" {
		return nil
	}
	if h.NewUserMinDistinct == 0 || h.NewUserWithin == "" {
		return fmt.Errorf("new_user_min_distinct and new_user_within must be written together")
	}
	if h.NewUserMinDistinct < 1 || h.NewUserMinDistinct >= h.MinDistinct {
		return fmt.Errorf("new_user_min_distinct must be from 1 to less than min_distinct (%g)", h.MinDistinct)
	}
	d, err := ParseDuration(h.NewUserWithin)
	if err != nil || d < 24*time.Hour || d%(24*time.Hour) != 0 || d > MaxNewUserWithin {
		return fmt.Errorf("new_user_within %q must be whole days from 1d to %dd", h.NewUserWithin, MaxNewUserWithin/(24*time.Hour))
	}
	return nil
}

// CountsUserIDHours は、ソース src の U2 を時の部品で読むか (hourly を書き、sources にあり、利用者と型を読めるソース)。
func (c Checks) CountsUserIDHours(src Source) bool {
	return c.UserIDEnumeration.Hourly.Enabled() && containsString(c.UserIDEnumeration.Sources, src.ID) && src.UserIDFrom() != UserIDFromNone && src.PathRules() != nil
}

// CountsSignupIDs は、ソース id の登録の成功の ID と時刻 (signup_ids) を日の値に残すか
// (signup_waf_risk の突き合わせか、user_id_enumeration.hourly の新しい利用者の線)。A の本数と文は変えない。
func (c Checks) CountsSignupIDs(id string) bool {
	return c.SignupWAFRisk.Enabled() || c.UserIDEnumeration.Hourly.ReadsSignups() && containsString(c.UserIDEnumeration.Sources, id)
}

// UserPathBreadth は user_path_breadth の集計の条件。
type UserPathBreadth struct {
	Sources  []string `yaml:"sources" unset:"数えない (チェックは何も報告しない)" desc:"数えるソースの id (path_ids も要る)。空なら数えない。集計条件"`
	StoreMin int      `yaml:"store_min" default:"20" minimum:"1" desc:"ストアに残す利用者の日の型の数の下限。集計条件"`
	StoreTop int      `yaml:"store_top" default:"200" minimum:"1" maximum:"@MaxUserStoreTop" desc:"日ごとに残す利用者の数 (型の多い順)。集計条件"`
	// MinTemplates は 1 日に触った型の異なりの数の下限。
	MinTemplates float64 `yaml:"min_templates" default:"50" minimum:"1" desc:"1 日に触った型の数の下限 (仮の値)"`
	UserBands    `yaml:",inline" desc.baseline_days:"平常帯 = 直近 baseline_days 日の日の値の中央値" desc.min_baseline_days:"アプリの記録のある日がこれに満たない間は判定しない" desc.factor:"本人の平常帯の倍率" desc.app_factor:"アプリの平常帯の倍率"`
}

// MaxUserStoreTop は store_top の上限 (Insights の 1 回の結果の行の数)。
const MaxUserStoreTop = 10000

// redirectStatuses は denied_statuses に書ける 3xx。
var redirectStatuses = map[int]bool{301: true, 302: true, 303: true, 307: true, 308: true}

// IsRedirect は s が拒否に数えられる 3xx か。
func IsRedirect(s int) bool { return redirectStatuses[s] }

// CountsRedirects は denied_statuses に 3xx があるか。
func (u UserIDEnumeration) CountsRedirects() bool {
	for _, s := range u.DeniedStatuses {
		if IsRedirect(s) {
			return true
		}
	}
	return false
}

// UserSourceChecks は、あるソースを sources に書いたチェック。
type UserSourceChecks struct {
	Denied, IDs, Breadth bool
}

// Any は 3 つのどれかがそのソースを数えるか。
func (u UserSourceChecks) Any() bool { return u.Denied || u.IDs || u.Breadth }

// UserSources は、ソース id を sources に書いた利用者ごとのチェック。
func (c Checks) UserSources(id string) UserSourceChecks {
	return UserSourceChecks{
		Denied:  containsString(c.UserDenied.Sources, id),
		IDs:     containsString(c.UserIDEnumeration.Sources, id),
		Breadth: containsString(c.UserPathBreadth.Sources, id),
	}
}

func containsString(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}

func (c *Checks) applyUserDefaults() {
	ud, ue, ub := &c.UserDenied, &c.UserIDEnumeration, &c.UserPathBreadth
	if ud.Statuses == nil {
		ud.Statuses = []int{401, 403}
	}
	setInt(&ud.StoreMin, 3)
	setInt(&ud.StoreTop, 200)
	if ue.SuccessStatuses == nil {
		ue.SuccessStatuses = []int{200}
	}
	if ue.DeniedStatuses == nil {
		ue.DeniedStatuses = []int{401, 403, 404}
	}
	setInt(&ue.StoreMin, 5)
	setInt(&ue.StoreTop, 200)
	setInt(&ub.StoreMin, 20)
	setInt(&ub.StoreTop, 200)
	setFloat(&ud.MinCount, 30)
	setFloat(&ue.MinDistinct, 50)
	setFloat(&ue.HighMinDenied, 10)
	setFloat(&ub.MinTemplates, 50)
	for _, b := range []*UserBands{&ud.UserBands, &ue.UserBands, &ub.UserBands} {
		setInt(&b.BaselineDays, 14)
		setInt(&b.MinBaselineDays, 7)
		setFloat(&b.Factor, 3)
		setFloat(&b.AppFactor, 2)
	}
	for _, x := range []struct {
		w   *UserWindow
		min float64
	}{{&ud.UserWindow, 100}, {&ue.UserWindow, 150}} {
		if x.w.Window == "" {
			x.w.Window = "7d"
		}
		setFloat(&x.w.MinCountWindow, x.min)
		setInt(&x.w.MinDays, 3)
	}
}

func (b UserBands) validate() error {
	if b.BaselineDays < 1 || b.MinBaselineDays < 1 || b.MinBaselineDays > b.BaselineDays || b.Factor <= 0 || b.AppFactor <= 0 {
		return fmt.Errorf("baseline_days >= 1, 1 <= min_baseline_days <= baseline_days, factor > 0, app_factor > 0")
	}
	return nil
}

func (w UserWindow) validate() error {
	d, err := ParseDuration(w.Window)
	if err != nil || d <= 0 || d%(24*time.Hour) != 0 || d > MaxUserWindowDays*24*time.Hour {
		return fmt.Errorf("window %q must be whole days from 1d to %dd (e.g. 7d)", w.Window, MaxUserWindowDays)
	}
	if w.MinCountWindow < 1 || w.MinDays < 1 || w.MinDays > w.WindowDays() {
		return fmt.Errorf("min_count_window >= 1, 1 <= min_days <= window days")
	}
	return nil
}

// validateGlob は exclude_templates の 1 つを確かめる (/ で始まり、path.Match の書式)。
func validateGlob(g string) error {
	if !strings.HasPrefix(g, "/") {
		return fmt.Errorf("%q must start with /", g)
	}
	if _, err := path.Match(g, "/"); err != nil {
		return fmt.Errorf("%q: %w", g, err)
	}
	return nil
}

func (c Checks) validateUser() error {
	ud, ue, ub := c.UserDenied, c.UserIDEnumeration, c.UserPathBreadth
	if err := validateStatuses(ud.Statuses, func(s int) bool { return s >= 400 && s <= 599 }); err != nil {
		return fmt.Errorf("user_denied: statuses: %w (400-599; 3xx are not denials here: a redirect after a form post is a normal success, ADR 0087)", err)
	}
	if err := validateStatuses(ue.SuccessStatuses, func(s int) bool { return s >= 200 && s <= 399 }); err != nil {
		return fmt.Errorf("user_id_enumeration: success_statuses: %w (200-399)", err)
	}
	if err := validateStatuses(ue.DeniedStatuses, func(s int) bool { return s >= 400 && s <= 599 || IsRedirect(s) }); err != nil {
		return fmt.Errorf("user_id_enumeration: denied_statuses: %w (400-599, or 301, 302, 303, 307, 308 counted for GET and HEAD only)", err)
	}
	for _, s := range ue.SuccessStatuses {
		for _, d := range ue.DeniedStatuses {
			if s == d {
				return fmt.Errorf("user_id_enumeration: %d is in both success_statuses and denied_statuses", s)
			}
		}
	}
	if ud.MinCount < 1 {
		return fmt.Errorf("user_denied: min_count >= 1")
	}
	if ue.MinDistinct < 1 || ue.HighMinDenied < 1 {
		return fmt.Errorf("user_id_enumeration: min_distinct >= 1, high_min_denied >= 1")
	}
	if err := ue.Hourly.validate(len(ue.Sources)); err != nil {
		return fmt.Errorf("user_id_enumeration: hourly: %w", err)
	}
	if ub.MinTemplates < 1 {
		return fmt.Errorf("user_path_breadth: min_templates >= 1")
	}
	for _, x := range []struct {
		name string
		b    UserBands
	}{{"user_denied", ud.UserBands}, {"user_id_enumeration", ue.UserBands}, {"user_path_breadth", ub.UserBands}} {
		if err := x.b.validate(); err != nil {
			return fmt.Errorf("%s: %w", x.name, err)
		}
	}
	if err := ud.UserWindow.validate(); err != nil {
		return fmt.Errorf("user_denied: %w", err)
	}
	if err := ue.UserWindow.validate(); err != nil {
		return fmt.Errorf("user_id_enumeration: %w", err)
	}
	for _, g := range ue.ExcludeTemplates {
		if err := validateGlob(g); err != nil {
			return fmt.Errorf("user_id_enumeration: exclude_templates: %w", err)
		}
	}
	for _, x := range []struct {
		name     string
		min, top int
	}{{"user_denied", ud.StoreMin, ud.StoreTop}, {"user_id_enumeration", ue.StoreMin, ue.StoreTop}, {"user_path_breadth", ub.StoreMin, ub.StoreTop}} {
		if x.min < 1 || x.top < 1 || x.top > MaxUserStoreTop {
			return fmt.Errorf("%s: store_min >= 1, 1 <= store_top <= %d", x.name, MaxUserStoreTop)
		}
	}
	return nil
}

func validateStatuses(l []int, ok func(int) bool) error {
	if len(l) == 0 {
		return fmt.Errorf("at least one status")
	}
	seen := map[int]bool{}
	for _, s := range l {
		if !ok(s) {
			return fmt.Errorf("%d is not allowed", s)
		}
		if seen[s] {
			return fmt.Errorf("%d is listed twice", s)
		}
		seen[s] = true
	}
	return nil
}

// validateUserSources は 3 つのチェックの sources が、ユーザー ID を読む request_lines の cloudwatch-logs のソースかを確かめる。
func (c *Config) validateUserSources() error {
	byID := map[string]Source{}
	for _, s := range c.Sources {
		byID[s.ID] = s
	}
	for _, x := range []struct {
		name string
		ids  []string
	}{{"user_denied", c.Checks.UserDenied.Sources}, {"user_id_enumeration", c.Checks.UserIDEnumeration.Sources}, {"user_path_breadth", c.Checks.UserPathBreadth.Sources}} {
		seen := map[string]bool{}
		for _, id := range x.ids {
			if seen[id] {
				return fmt.Errorf("%s: sources: %q is listed twice", x.name, id)
			}
			seen[id] = true
			s, ok := byID[id]
			if !ok {
				return fmt.Errorf("%s: sources: source %q is not defined", x.name, id)
			}
			if s.Kind != KindCloudWatchLogs || s.UserIDFrom() == UserIDFromNone {
				return fmt.Errorf("%s: sources: source %q must be a cloudwatch-logs request_lines source with request.user_id (from: %s)",
					x.name, id, strings.Join([]string{UserIDFromAppLine, UserIDFromDebugSQL}, " or "))
			}
			// 決定 (レビューの指摘): 3xx は GET と HEAD のときだけ拒否に数えるので、メソッドを取り出さないソースでは 1 件も数えられない。黙って 0 にせず誤りにする
			if ue := c.Checks.UserIDEnumeration; x.name == "user_id_enumeration" && ue.CountsRedirects() && !s.extractsMethod() {
				return fmt.Errorf("%s: denied_statuses has %s, which counts only for GET and HEAD, but source %q does not extract the method: "+
					"add (?P<method>...) to one of its request.lines regexes, or remove the 3xx from denied_statuses", x.name, redirectList(ue.DeniedStatuses), id)
			}
			// 決定 (ADR 0164 の 1 節): 登録の時刻を読めないソースでは新しい利用者の線を当てられない。黙ってふつうの線にせず誤りにする
			if x.name == "user_id_enumeration" && c.Checks.UserIDEnumeration.Hourly.ReadsSignups() && (s.Request.Signup == nil || !c.Checks.SignupBurst.CountsLines(id)) {
				return fmt.Errorf("%s: hourly: new_user_min_distinct needs the signup time, but source %q does not keep it: "+
					"write request.signup in the source and add it to checks.signup_burst.sources, or remove new_user_min_distinct and new_user_within", x.name, id)
			}
		}
	}
	return nil
}

// redirectList は l の中の 3xx (書いた順)。
func redirectList(l []int) string {
	var out []string
	for _, v := range l {
		if IsRedirect(v) {
			out = append(out, strconv.Itoa(v))
		}
	}
	return strings.Join(out, ", ")
}

// extractsMethod は request_lines のソースが、どれかの行の種類でメソッドを取り出すか。
func (s Source) extractsMethod() bool { return s.extractsField("method") }

// extractsField は request_lines のソースが、どれかの行の種類で項目 field を取り出すか。
func (s Source) extractsField(field string) bool {
	if s.Request == nil {
		return false
	}
	groups, err := s.Request.Groups()
	if err != nil {
		return false
	}
	for _, g := range groups {
		if containsString(g, field) {
			return true
		}
	}
	return false
}
