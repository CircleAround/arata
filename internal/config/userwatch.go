package config

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// UserWatch は user_watch (決めた利用者の要求を時ごとに見張る。ADR 0144) の設定。
//
// 決定 (ADR 0144 の 1 節・2 節):
//   - 見る利用者も、閾値も、重大度も、国も暗黙の既定を持たない (ADR 0014)。users が空なら判定せず、クエリ A の文も変わらない
//   - users は収集の条件 (A の印と日の値の key を決める) なので、周期ごとには変えられない。ほかの項目は判定だけ
//   - 材料はクエリ A の部品の行だけ (クエリを増やさない)。A を流すソースの無い設定は誤りにする
//   - max_writes は、書かない (数えるだけ) と 0 (1 件でも知らせる) を分ける。A が書き込みを数えない設定 (after_reset が無い) に書いたら誤り (鳴らない閾値を黙って受け取らない)
//
// 決定 (ADR 0146 の 1 節・2 節):
//   - waf_actions は名前を付けた操作の種類と、その入口 (WAF で見えるメソッドとパス)。材料はクエリ signup_waf に足す列なので、signup_waf.sources が要る。
//     種類の名前は日の値の key と知らせに出るので、小文字と _ だけ。入口の書き方は login_waf_risk.waf_paths と同じ (user_in_path は無い)。
//     種類の名前の空間は login_waf_risk.waf_paths と別で、同じ入口を両方に書いてもよい (login_waf_risk の判定は変えない)
//   - waf_actions は収集の条件 (signup_waf の列と日の値の key を決める) なので、周期ごとには変えられない。users が空なら判定しないので、waf_actions だけを書くのは誤り
//   - max_actions は種類ごとの閾値で、書かない種類は数えるだけ。0 は 1 件でも知らせる。知らない種類の名前は誤り (鳴らない閾値を黙って受け取らない)
type UserWatch struct {
	Users           []UserWatchUser `yaml:"users" unset:"判定しない" maxItems:"@MaxUserWatchUsers" desc:"見張る利用者 (例 [{ user: 'admin:1001', max_requests: 2000 }])。クエリ A を流すソース (user_inactive_access・user_multi_source・trap_hit の sources で、request.user_id に user_state を書いたもの) が要る。空なら判定しない。集計条件"`
	Severity        string          `yaml:"severity" unset:"users を書いたら誤り (必須)" template:"high" jsonschema:"enum=@UserWatchSeverities" desc:"max_requests・max_writes・max_actions・waf_actions の max_total を超えたときの重大度 (medium・high)。上げも下げもしない (同じ送り元にほかの利用者がいても下げない)"`
	Countries       []string        `yaml:"countries" unset:"users を書いたら誤り (必須)" pattern:"@userWatchCountry" maxItems:"@MaxUserWatchCountries" desc:"ふだんの国 (2 文字の大文字。例 [JP])。送り元の国がこれ以外なら国外として、1 件から知らせる。国を引けない送り元は国外にせず、分からない数として出す。国は ip_orgs の表で引く"`
	ForeignSeverity string          `yaml:"foreign_severity" unset:"users を書いたら誤り (必須)" template:"high" jsonschema:"enum=@UserWatchSeverities" desc:"国外の送り元からの要求の重大度 (medium・high)"`
	// WAFActions は WAF のログで数える操作の種類 (ADR 0146)。
	WAFActions []UserWatchWAFAction `yaml:"-" unset:"数えない (クエリ signup_waf の文も変わらない)" maxItems:"@MaxUserWatchWAFActions" desc:"WAF のログの入口の数で数える操作の種類 (例 [{ name: deletes, entries: [{ methods: [POST], path: '/admin/members/:id/close' }] }])。同じ時・同じ送り元の見張る利用者の数として数える。signup_waf.sources が要る。集計条件"`
	// WAFUse は WAF のログで数える操作の種類の行 (ADR 0153)。読み込みが WAFActions に開く。
	WAFUse []WatchActionRow `yaml:"waf_actions" unset:"数えない (クエリ signup_waf の文も変わらない)" maxItems:"@MaxUserWatchWAFActions" desc:"WAF のログの口の数で数える操作の種類 (口か束の名前か、{ use: 名前, max_total }。例 [exports, { use: member_delete, max_total: 5 }])。名前 (小文字と _ の 1〜32 字) が種類の名前になり、日の値の key と知らせに出て、users[].max_actions の key になる。WAF のログで見えるメソッドで当てる"`
}

// UserWatchWAFAction は user_watch.waf_actions の 1 つ (名前を付けた操作の種類。ADR 0146 の 1 節)。
type UserWatchWAFAction struct {
	Name    string     `yaml:"name" jsonschema:"required" pattern:"@userWatchActionName" desc:"種類の名前 (小文字と _ の 1〜32 字。例 deletes)。日の値の key と知らせに出る。users[].max_actions の key"`
	Entries []Endpoint `yaml:"entries" jsonschema:"required" maxItems:"@MaxResetEndpoints" desc:"入口 ([{ method か methods, path, any_extension }]。login_waf_risk.waf_paths と同じ書き方)。メソッドは WAF で見えるものを書く (画面のフォームを POST で送り _method で読み替えるアプリの削除は、WAF では POST)"`
	// MaxTotal は見張る利用者と結ばずに、1 時間の入口の全体の数で判定する閾値。
	MaxTotal *int `yaml:"max_total,omitempty" unset:"全体の数では知らせない" minimum:"0" desc:"見張る利用者と結ばずに、1 時間のこの種類の全体の数 (WAF が通した要求) がこれを超えたら知らせる (0 なら 1 件でも)。見張る人以外のアカウントの乗っ取りも拾うため"`
}

// UserWatchUser は user_watch.users の 1 行。
type UserWatchUser struct {
	User        string `yaml:"user" jsonschema:"required" pattern:"@userWatchUser" desc:"利用者 (<種類>:<ID>。例 admin:1001)。アプリの actor の行の kind と id"`
	MaxRequests int    `yaml:"max_requests" jsonschema:"required" minimum:"1" desc:"1 時間の要求の数がこれを超えたら知らせる。普段の量を数えて、利用者ごとに書く"`
	MaxWrites   *int   `yaml:"max_writes,omitempty" unset:"数えるだけで知らせない" minimum:"0" desc:"1 時間の通った書き込み (POST・PUT・PATCH・DELETE の 2xx・3xx) の数がこれを超えたら知らせる (0 なら 1 件でも)。user_inactive_access.after_reset を書いたソースが要る"`
	// MaxActions は waf_actions の種類 → 1 時間の閾値 (ADR 0146 の 1 節)。
	MaxActions map[string]*int `yaml:"max_actions,omitempty" unset:"数えるだけで知らせない" minimum:"0" desc:"waf_actions の種類ごとの、1 時間の数の閾値 (例 { deletes: 3, exports: 0 })。0 なら 1 件でも知らせる。書かない種類は数えるだけ"`
}

// MaxUserWatchUsers は users の数の上限 (ID がクエリ A の文に入るので、多すぎると文の長さの上限を超える)。MaxUserWatchCountries は countries の数の上限。
const (
	MaxUserWatchUsers     = 20
	MaxUserWatchCountries = 50
	// MaxUserWatchWAFActions は waf_actions の種類の数の上限 (種類ごとに signup_waf の列が 1 つ増える)。
	MaxUserWatchWAFActions = 10
)

// UserWatchSeverities は severity・foreign_severity に書ける値。
var UserWatchSeverities = []string{"medium", "high"}

var (
	// userWatchUser は <種類>:<ID> の形 (cwlogs の ValidUserKind・ValidUserID と同じ)。正規表現の特別な文字も、日の値の key の区切り (|) も含まない。
	userWatchUser    = regexp.MustCompile(`^[a-z_]{1,32}:[A-Za-z0-9_-]{1,64}$`)
	userWatchCountry = regexp.MustCompile(`^[A-Z]{2}$`)
	// userWatchActionName は waf_actions の名前 (クエリの列の名前と日の値の key に入る)。
	userWatchActionName = regexp.MustCompile(`^[a-z_]{1,32}$`)
)

// CountsWAF は waf_actions を数えるか (利用者と種類を書いたとき)。
func (u UserWatch) CountsWAF() bool { return u.Enabled() && len(u.WAFActions) > 0 }

// WAFAction は名前 name の種類 (無ければ ok = false)。
func (u UserWatch) WAFAction(name string) (UserWatchWAFAction, bool) {
	for _, a := range u.WAFActions {
		if a.Name == name {
			return a, true
		}
	}
	return UserWatchWAFAction{}, false
}

// Enabled は user_watch を判定するか (利用者を書いたとき)。
func (u UserWatch) Enabled() bool { return len(u.Users) > 0 }

// IDs は見張る利用者の ID (種類を除く。設定の順で重なりを除く)。クエリ A の印に使う。
func (u UserWatch) IDs() []string {
	var out []string
	for _, x := range u.Users {
		if _, id, ok := strings.Cut(x.User, ":"); ok && !contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

func (u UserWatch) validate() error {
	if len(u.Users) > MaxUserWatchUsers {
		return fmt.Errorf("users: up to %d (got %d)", MaxUserWatchUsers, len(u.Users))
	}
	seen := map[string]int{}
	for i, x := range u.Users {
		if !userWatchUser.MatchString(x.User) {
			return fmt.Errorf("users[%d]: user %q must be <kind>:<id> (e.g. admin:1001; kind is 1-32 of a-z and _, id is 1-64 letters, digits, _ and -)", i, x.User)
		}
		if j, ok := seen[x.User]; ok {
			return fmt.Errorf("users[%d]: %s is already in users[%d]", i, x.User, j)
		}
		seen[x.User] = i
		if x.MaxRequests < 1 {
			return fmt.Errorf("users[%d]: max_requests must be 1 or more (required; there is no default) (got %d)", i, x.MaxRequests)
		}
		if x.MaxWrites != nil && *x.MaxWrites < 0 {
			return fmt.Errorf("users[%d]: max_writes must be 0 or more (got %d)", i, *x.MaxWrites)
		}
		names := make([]string, 0, len(x.MaxActions))
		for name := range x.MaxActions {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if _, ok := u.WAFAction(name); !ok {
				return fmt.Errorf("users[%d]: max_actions: %q is not a name in waf_actions", i, name)
			}
			if v := x.MaxActions[name]; v == nil || *v < 0 {
				return fmt.Errorf("users[%d]: max_actions: %s must be a number of 0 or more", i, name)
			}
		}
	}
	if err := u.validateWAFActions(); err != nil {
		return err
	}
	if err := validateCountries(u.Countries); err != nil {
		return err
	}
	for _, x := range []struct{ name, v string }{{"severity", u.Severity}, {"foreign_severity", u.ForeignSeverity}} {
		if (x.v != "" || u.Enabled()) && !contains(UserWatchSeverities, x.v) {
			return fmt.Errorf("%s %q must be medium or high (required; there is no default)", x.name, x.v)
		}
	}
	if u.Enabled() && len(u.Countries) == 0 {
		return fmt.Errorf("countries is required (the usual countries of the watched users, e.g. [JP]; there is no default)")
	}
	return nil
}

// validateCountries は、ふだんの国の並び (user_watch と signup_burst.total_surge) の形を確かめる。
func validateCountries(list []string) error {
	if len(list) > MaxUserWatchCountries {
		return fmt.Errorf("countries: up to %d (got %d)", MaxUserWatchCountries, len(list))
	}
	seen := map[string]bool{}
	for _, c := range list {
		if !userWatchCountry.MatchString(c) {
			return fmt.Errorf("countries: %q must be a two-letter country code in upper case (e.g. JP)", c)
		}
		if seen[c] {
			return fmt.Errorf("countries: %q is listed twice", c)
		}
		seen[c] = true
	}
	return nil
}

func (u UserWatch) validateWAFActions() error {
	if len(u.WAFActions) > MaxUserWatchWAFActions {
		return fmt.Errorf("waf_actions: up to %d (got %d)", MaxUserWatchWAFActions, len(u.WAFActions))
	}
	if len(u.WAFActions) > 0 && !u.Enabled() {
		return fmt.Errorf("waf_actions needs users (the actions are counted for the watched users)")
	}
	names := map[string]int{}
	var seen []endpointIn
	for i, a := range u.WAFActions {
		if !userWatchActionName.MatchString(a.Name) {
			return fmt.Errorf("waf_actions[%d]: name %q must be 1-32 of a-z and _ (e.g. deletes)", i, a.Name)
		}
		if j, ok := names[a.Name]; ok {
			return fmt.Errorf("waf_actions[%d]: name %s is already in waf_actions[%d]", i, a.Name, j)
		}
		names[a.Name] = i
		if len(a.Entries) == 0 {
			return fmt.Errorf("waf_actions[%d]: entries is required (the method and path of each entry as WAF sees them)", i)
		}
		var err error
		if seen, err = validateEndpoints(fmt.Sprintf("waf_actions[%d].entries", i), a.Entries, seen, a.Name, true); err != nil {
			return err
		}
		if a.MaxTotal != nil && *a.MaxTotal < 0 {
			return fmt.Errorf("waf_actions[%d]: max_total must be 0 or more (got %d)", i, *a.MaxTotal)
		}
	}
	return nil
}

// UserWatchSources は user_watch の材料 (クエリ A の利用者の行) を出すソースの ID (設定順)。
func (c *Config) UserWatchSources() []string {
	var out []string
	for _, s := range c.Sources {
		if s.Request == nil || !c.Checks.ActivitySource(s.ID) {
			continue
		}
		if users, err := s.Request.UserGroups(); err == nil && contains(users, "user_state") {
			out = append(out, s.ID)
		}
	}
	return out
}

// validateUserWatch は、材料のクエリ A を流すソースがあるか、max_writes を書いたなら A が書き込みを数えるかを確かめる。
func (c *Config) validateUserWatch() error {
	u := c.Checks.UserWatch
	if !u.Enabled() {
		return nil
	}
	srcs := c.UserWatchSources()
	if len(srcs) == 0 {
		return fmt.Errorf("user_watch: needs a source in user_inactive_access.sources, user_multi_source.sources or trap_hit.sources that captures user_state in request.user_id (the requests are read by the user_activity query; no query is added)")
	}
	if len(u.WAFActions) > 0 && len(c.Checks.SignupWAF.Sources) == 0 {
		return fmt.Errorf("user_watch: waf_actions needs signup_waf.sources (the entries are counted by the signup_waf query; no query is added)")
	}
	for i, x := range u.Users {
		if x.MaxWrites == nil {
			continue
		}
		for _, s := range srcs {
			if c.Checks.UserWatchCountsWrites(s) {
				return nil
			}
		}
		return fmt.Errorf("user_watch: users[%d]: max_writes needs user_inactive_access.after_reset and a source in user_inactive_access.sources (without it the user_activity query does not count writes)", i)
	}
	return nil
}

// UserWatchCountsWrites は、ソース id のクエリ A が通った書き込みを数えるか (after_reset を書いた user_inactive_access のソースだけ。ADR 0107 の 7 節)。
func (c Checks) UserWatchCountsWrites(id string) bool {
	return c.UserInactiveAccess.Covers(id) && !c.UserInactiveAccess.AfterReset.IsZero()
}
