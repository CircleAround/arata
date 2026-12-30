package config

import "fmt"

// LongActivity は long_activity (人には続けられない長さの連続した書き込み。ADR 0152) のパラメータ。
//
// 決定 (ADR 0152):
//   - 稼働した時 = 1 利用者が UTC の 1 時間に active_writes 回以上書き込んだ時。それが min_hours 以上続いたら high (medium の段は無い。1 日の合計の線も無い)
//   - 書き込みの数は、クエリ A が今も数えている通った書き込み (a_n_w)。A の文は変えない。A が書き込みを数えるのは after_reset を書いた
//     user_inactive_access のソースだけなので、sources に書けるのはそのソースだけ (ほかは設定の誤り。書いたのに黙って動かない、を作らない)
//   - sources が空なら数えない・判定しない (ADR 0014)
//   - active_writes・exempt_users・sources は日の値の形を決める集計条件 (プロファイルの overrides では変えられない)。min_hours は判定だけ
type LongActivity struct {
	Sources      []string     `yaml:"sources" unset:"数えない (チェックは skip)" desc:"連続した書き込みを数えるソースの id。クエリ A が通った書き込みを数えるソース (user_inactive_access.sources に書き、user_inactive_access.after_reset を書いたもの) だけ。空なら数えない。集計条件"`
	ActiveWrites int          `yaml:"active_writes" default:"@DefaultLongActivityActiveWrites" minimum:"1" desc:"稼働した時とみなす、1 利用者・1 時間 (UTC) の通った書き込み (POST・PUT・PATCH・DELETE) の数の下限。これ以上の時だけ日の値に残す。集計条件"`
	MinHours     int          `yaml:"min_hours" default:"@DefaultLongActivityMinHours" minimum:"2" maximum:"@MaxLongActivityMinHours" desc:"稼働した時がこれ以上続いたら high (日をまたいでも 1 つの連続に数える)"`
	ExemptUsers  []UserExempt `yaml:"exempt_users" unset:"除外しない" maxItems:"@MaxWriteRepeatExempt" desc:"数えない利用者 (連携のアカウントなど。例 [{ user: 'user:42', reason: '在庫の連携', expires: '2027-03-31' }])。理由と期限が必須。期限の日の終わり (UTC) まで、日の値に入れない。集計条件"`
}

// 既定値 (実データで確かめた。ADR 0152)。変えるのはここだけ。
const (
	DefaultLongActivityActiveWrites = 20
	DefaultLongActivityMinHours     = 6
	// MaxLongActivityMinHours は min_hours の上限 (連続をさかのぼる日数 LongActivityLookbackDays の中に収まる長さ)。
	MaxLongActivityMinHours = 72
	// LongActivityLookbackDays は、連続の始まりをさかのぼって探す日数の上限。これより長く続く連続は、始まりをこの日数の前の日の頭で切る
	// (Key が日ごとに変わり、1 日に 1 つの新しい finding になる)。
	LongActivityLookbackDays = 31
)

func (l *LongActivity) applyDefaults() {
	if l.ActiveWrites == 0 {
		l.ActiveWrites = DefaultLongActivityActiveWrites
	}
	if l.MinHours == 0 {
		l.MinHours = DefaultLongActivityMinHours
	}
}

// Enabled は数えるソースが書いてあるか。
func (l LongActivity) Enabled() bool { return len(l.Sources) > 0 }

// Covers はソース id が sources にあるか。
func (l LongActivity) Covers(id string) bool { return containsString(l.Sources, id) }

// Exempt は利用者 user (<種類>:<ID>) を、日 date (YYYY-MM-DD) に数えないか (期限の日まで)。
func (l LongActivity) Exempt(user, date string) bool { return userExempt(l.ExemptUsers, user, date) }

func (l LongActivity) validate() error {
	seen := map[string]bool{}
	for _, id := range l.Sources {
		if seen[id] {
			return fmt.Errorf("sources: %q is listed twice", id)
		}
		seen[id] = true
	}
	switch {
	case l.ActiveWrites < 1:
		return fmt.Errorf("active_writes >= 1")
	case l.MinHours < 2 || l.MinHours > MaxLongActivityMinHours:
		return fmt.Errorf("min_hours must be between 2 and %d", MaxLongActivityMinHours)
	}
	return validateUserExempts(l.ExemptUsers)
}

// LongActivitySources は long_activity が数えるソースの id (sources に書かれ、クエリ A が通った書き込みを数えるもの)。
func (c *Config) LongActivitySources() []string {
	var out []string
	for _, id := range c.UserWatchSources() {
		if c.Checks.LongActivity.Covers(id) && c.Checks.UserWatchCountsWrites(id) {
			out = append(out, id)
		}
	}
	return out
}

// validateLongActivity は、sources が、クエリ A が通った書き込みを数えるソースかを確かめる (A の文を変えないので、数えないソースは誤り)。
func (c *Config) validateLongActivity() error {
	l := c.Checks.LongActivity
	if !l.Enabled() {
		return nil
	}
	defined := map[string]bool{}
	for _, s := range c.Sources {
		defined[s.ID] = true
	}
	ok := c.LongActivitySources()
	for _, id := range l.Sources {
		if !defined[id] {
			return fmt.Errorf("long_activity: sources: source %q is not defined", id)
		}
		if !contains(ok, id) {
			return fmt.Errorf("long_activity: sources: source %q must be in user_inactive_access.sources with user_inactive_access.after_reset and capture user_state in request.user_id (only then the user_activity query counts passed writes; long_activity adds nothing to the query)", id)
		}
	}
	return nil
}
