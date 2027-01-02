package config

import "fmt"

// LongActivity は long_activity (人には続けられない長さの連続した書き込み。ADR 0152) のパラメータ。
//
// 決定 (ADR 0152):
//   - 稼働した時 = 1 利用者が UTC の 1 時間に active_writes 回以上書き込んだ時。それが min_hours 以上続いたら high (medium の段は無い。1 日の合計の線も無い)
//   - 書き込みの数は、クエリ A が今も数えている通った書き込み (a_n_w)。A の文は変えない。A が書き込みを数えるのは after_reset を書いた
//     user_inactive_access のソースだけなので、sources に書けるのはそのソースだけ (ほかは設定の誤り。書いたのに黙って動かない、を作らない)
//   - sources が空なら数えない・判定しない (ADR 0014)
//   - active_writes・exempt_users・sources は日の値の形を決める集計条件 (プロファイルの 周期ごとには変えられない)。min_hours は判定だけ
type LongActivity struct {
	Sources      []string `yaml:"sources" unset:"数えない (チェックは skip)" desc:"連続した書き込みを数えるソースの id。クエリ A が通った書き込みを数えるソース (user_inactive_access.sources に書き、user_inactive_access.after_reset を書いたもの) だけ。空なら数えない。集計条件"`
	ActiveWrites int      `yaml:"active_writes" default:"@DefaultLongActivityActiveWrites" minimum:"1" desc:"稼働した時とみなす、1 利用者・1 時間 (UTC) の通った書き込み (POST・PUT・PATCH・DELETE) の数の下限。これ以上の時だけ日の値に残す。集計条件"`
	MinHours     int      `yaml:"min_hours" default:"@DefaultLongActivityMinHours" minimum:"2" maximum:"@MaxLongActivityMinHours" desc:"稼働した時がこれ以上続いたら high (日をまたいでも 1 つの連続に数える)"`
	Subjects     []string `yaml:"subjects" default:"@DefaultWriteSubjects" jsonschema:"enum=@WriteSubjects" desc:"数える単位。user は利用者、ip は送り元 (利用者の番号の無い、通った書き込みだけを IP で数える。IPv6 は /64)。線は同じ。利用者を読まないソース (request.user_id の無い request_lines) は [ip] だけ。集計条件なので 周期ごとには変えられない"`
	// Excludes は、送り元の単位で数えない口 (読み込みが endpoints の行から開く。ADR 0154)。
	Excludes []WriteRepeatOverride `yaml:"-"`
	// Use は、送り元の単位で数えない口の行 (ADR 0153・0154)。
	Use         []LongRow    `yaml:"endpoints" unset:"どの口も数える" maxItems:"@MaxWriteRepeatOverrides" desc:"数えない口の行 (例 [{ use: payment_notify, exclude: true }])。書けるのは exclude だけ。送り元の単位 (subjects の ip。番号の無い書き込み) にだけ効く (利用者の単位は口を分けずに数える。外すのは exempt_users)。外のサービスからの通知の受け口など、同じ送り元から続くのが正常な口を外す。集計条件なので 周期ごとには変えられない"`
	ExemptUsers []UserExempt `yaml:"exempt_users" unset:"除外しない" maxItems:"@MaxWriteRepeatExempt" desc:"数えない利用者 (連携のアカウントなど。例 [{ user: 'user:42', reason: '在庫の連携', expires: '2027-03-31' }])。理由と期限が必須。期限の日の終わり (UTC) まで、日の値に入れない。集計条件"`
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

// WriteIPSource は、ソース src が、番号の無い書き込みを送り元で数える毎時の問い合わせ (write_ip) を流すか
// (利用者を読まないソースで、write_repeat か long_activity が送り元の単位で数える。ADR 0154 の (b))。
func (c Checks) WriteIPSource(src Source) bool {
	return src.ReadsNoUser() && (c.WriteRepeat.Covers(src.ID) && c.WriteRepeat.Uses(WriteSubjectIP) || c.LongActivity.Covers(src.ID) && c.LongActivity.Uses(WriteSubjectIP))
}

// Uses は、単位 subject で数えるか。
func (l LongActivity) Uses(subject string) bool { return containsString(l.Subjects, subject) }

// Excluded は、口 endpoint ("<メソッド> <パス>") を送り元の単位で数えないか (endpoints の exclude の行に当たる)。
func (l LongActivity) Excluded(endpoint string) bool {
	_, ok := WriteRepeat{Overrides: l.Excludes}.Override(endpoint)
	return ok
}

func (l *LongActivity) applyDefaults() {
	if l.Subjects == nil {
		l.Subjects = append([]string(nil), DefaultWriteSubjects...)
	}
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
	if err := validateSubjects("subjects", l.Subjects); err != nil {
		return err
	}
	if len(l.Excludes) > MaxWriteRepeatOverrides {
		return fmt.Errorf("endpoints: up to %d paths in all the rows (got %d)", MaxWriteRepeatOverrides, len(l.Excludes))
	}
	for _, o := range l.Excludes {
		if !ValidWAFPath(o.Path) {
			return fmt.Errorf("endpoints: path %q must start with / and use only letters, digits and /_.~%%:@*- (up to 200)", o.Path)
		}
		if why := writeGlobUnmatchable(o.Path); why != "" {
			return fmt.Errorf("endpoints: path %q can never match an endpoint: %s", o.Path, why)
		}
	}
	if len(l.Excludes) > 0 && !l.Uses(WriteSubjectIP) {
		return fmt.Errorf("endpoints: the rows apply to the ip subject only; add ip to subjects, or remove the rows (users are excluded by exempt_users)")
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
	byID := map[string]Source{}
	for _, s := range c.Sources {
		defined[s.ID] = true
		byID[s.ID] = s
	}
	ok := c.LongActivitySources()
	for _, id := range l.Sources {
		if !defined[id] {
			return fmt.Errorf("long_activity: sources: source %q is not defined", id)
		}
		if s := byID[id]; s.ReadsNoUser() {
			// 利用者を読まないソース (ADR 0154 の (b)): 送り元の単位だけ
			if l.Uses(WriteSubjectUser) {
				return fmt.Errorf("long_activity: sources: source %q does not read users (no request.user_id), so long_activity can count it by ip only: write subjects: [ip]", id)
			}
			for _, f := range []string{"ip", "method", "path", "status"} {
				if !s.providesField(f) {
					return fmt.Errorf("long_activity: sources: source %q does not extract %s (subjects: [ip] counts passed writes by source address)", id, f)
				}
			}
			continue
		}
		if !contains(ok, id) {
			return fmt.Errorf("long_activity: sources: source %q must be in user_inactive_access.sources with user_inactive_access.after_reset and capture user_state in request.user_id (only then the user_activity query counts passed writes; long_activity adds nothing to the query)", id)
		}
	}
	return nil
}
