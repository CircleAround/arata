package config

import (
	"fmt"
	"regexp"
	"strings"
)

// UserWatch は user_watch (決めた利用者の要求を時ごとに見張る。ADR 0144) の設定。
//
// 決定 (ADR 0144 の 1 節・2 節):
//   - 見る利用者も、閾値も、重大度も、国も暗黙の既定を持たない (ADR 0014)。users が空なら判定せず、クエリ A の文も変わらない
//   - users は収集の条件 (A の印と日の値の key を決める。CollectionParams) なので、overrides では変えられない。ほかの項目は判定だけ
//   - 材料はクエリ A の部品の行だけ (クエリを増やさない)。A を流すソースの無い設定は誤りにする
//   - max_writes は、書かない (数えるだけ) と 0 (1 件でも知らせる) を分ける。A が書き込みを数えない設定 (after_reset が無い) に書いたら誤り (鳴らない閾値を黙って受け取らない)
type UserWatch struct {
	Users           []UserWatchUser `yaml:"users" unset:"判定しない" maxItems:"@MaxUserWatchUsers" desc:"見張る利用者 (例 [{ user: 'admin:1001', max_requests: 2000 }])。クエリ A を流すソース (user_inactive_access・user_multi_source・trap_hit の sources で、request.user_id に user_state を書いたもの) が要る。空なら判定しない。集計条件"`
	Severity        string          `yaml:"severity" unset:"users を書いたら誤り (必須)" template:"high" jsonschema:"enum=@UserWatchSeverities" desc:"max_requests・max_writes を超えたときの重大度 (medium・high)。上げも下げもしない"`
	Countries       []string        `yaml:"countries" unset:"users を書いたら誤り (必須)" pattern:"@userWatchCountry" maxItems:"@MaxUserWatchCountries" desc:"ふだんの国 (2 文字の大文字。例 [JP])。送り元の国がこれ以外なら国外として、1 件から知らせる。国を引けない送り元は国外にせず、分からない数として出す。国は ip_orgs の表で引く"`
	ForeignSeverity string          `yaml:"foreign_severity" unset:"users を書いたら誤り (必須)" template:"high" jsonschema:"enum=@UserWatchSeverities" desc:"国外の送り元からの要求の重大度 (medium・high)"`
}

// UserWatchUser は user_watch.users の 1 行。
type UserWatchUser struct {
	User        string `yaml:"user" jsonschema:"required" pattern:"@userWatchUser" desc:"利用者 (<種類>:<ID>。例 admin:1001)。アプリの actor の行の kind と id"`
	MaxRequests int    `yaml:"max_requests" jsonschema:"required" minimum:"1" desc:"1 時間の要求の数がこれを超えたら知らせる。普段の量を数えて、利用者ごとに書く"`
	MaxWrites   *int   `yaml:"max_writes,omitempty" unset:"数えるだけで知らせない" minimum:"0" desc:"1 時間の通った書き込み (POST・PUT・PATCH・DELETE の 2xx・3xx) の数がこれを超えたら知らせる (0 なら 1 件でも)。user_inactive_access.after_reset を書いたソースが要る"`
}

// MaxUserWatchUsers は users の数の上限 (ID がクエリ A の文に入るので、多すぎると文の長さの上限を超える)。MaxUserWatchCountries は countries の数の上限。
const (
	MaxUserWatchUsers     = 20
	MaxUserWatchCountries = 50
)

// UserWatchSeverities は severity・foreign_severity に書ける値。
var UserWatchSeverities = []string{"medium", "high"}

var (
	// userWatchUser は <種類>:<ID> の形 (cwlogs の ValidUserKind・ValidUserID と同じ)。正規表現の特別な文字も、日の値の key の区切り (|) も含まない。
	userWatchUser    = regexp.MustCompile(`^[a-z_]{1,32}:[A-Za-z0-9_-]{1,64}$`)
	userWatchCountry = regexp.MustCompile(`^[A-Z]{2}$`)
)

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
	}
	if len(u.Countries) > MaxUserWatchCountries {
		return fmt.Errorf("countries: up to %d (got %d)", MaxUserWatchCountries, len(u.Countries))
	}
	countries := map[string]bool{}
	for _, c := range u.Countries {
		if !userWatchCountry.MatchString(c) {
			return fmt.Errorf("countries: %q must be a two-letter country code in upper case (e.g. JP)", c)
		}
		if countries[c] {
			return fmt.Errorf("countries: %q is listed twice", c)
		}
		countries[c] = true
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
