package config

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// NewAccountActivity は new_account_activity (登録したての利用者の、早すぎる動き。ADR 0174) の設定。
//
// 決定 (ADR 0174):
//   - 材料は、クエリ A の部品の行 (signup の行と、write_repeat が足す口の軸)。文・本数・読む範囲は変えない。どちらかを集めていないソースを書いたら設定の誤りにする
//   - 見るのは actions に書いた口だけ (ADR 0014)。時間 (within)・回数・重大度は操作ごとに必須で、既定を持たない
//   - 1 日に開く指摘の数には上限を置く (max_findings_per_day)。重大度ごとに別に数え、軽い物で重い物を押し出せないようにする
type NewAccountActivity struct {
	Sources           []string        `yaml:"sources" unset:"見ない (チェックは skip)" desc:"見るソースの id。signup_burst.sources (登録の行) と write_repeat.sources (口ごとの行) の両方に書いたソースだけ (読む量は増えない)。空なら見ない。集計条件"`
	Actions           []NewAccountRow `yaml:"actions" unset:"誤り (sources を書いたら必須)" maxItems:"@MaxNewAccountRows" desc:"見る操作の行 (例 [{ use: payout_request, within: 24h, min_count: 1, severity: high }])"`
	MaxFindingsPerDay int             `yaml:"max_findings_per_day" default:"@DefaultNewAccountFindings" minimum:"1" maximum:"@MaxNewAccountFindings" desc:"1 つのソースで、1 日 (回数に届いた日。UTC) に開く指摘の数の上限。重大度ごとに別に数え、早く届いた順に残す。high が超えた時は、残りの数を 1 件の指摘にまとめて出す。medium の残りの数は coverage.notes に出す"`

	// 読み込みが行から開いた内部の形 (名前ごとの口の当て方と線)。
	Matches []PaymentMatch   `yaml:"-"`
	Rows    []NewAccountLine `yaml:"-"`
	// NoSignupBy は、signup の行から「だれが作ったか」を読まないソース (担当が作った登録と本人の登録を見分けられない)。
	NoSignupBy []string `yaml:"-"`
}

// NewAccountRow は actions の行。
type NewAccountRow struct {
	Use      Names  `yaml:"use" json:"use" jsonschema:"required" desc:"書き込みの口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、名前ごとに 1 行ずつ書いたのと同じ (回数は名前ごとに数える)"`
	Within   string `yaml:"within" json:"within" jsonschema:"required" pattern:"@duration" desc:"登録からこの時間の中の操作を数える (分の単位で 15m〜24h)"`
	MinCount int    `yaml:"min_count" json:"min_count" jsonschema:"required" minimum:"1" maximum:"@MaxNewAccountCount" desc:"通った要求が確かにこの回数以上なら知らせる"`
	Severity string `yaml:"severity" json:"severity" jsonschema:"required,enum=@UserWatchSeverities" desc:"報告の重大度 (medium・high)"`
}

// NewAccountLine は、actions の行を名前ごとに開いた物。
type NewAccountLine struct {
	Name     string
	Within   time.Duration
	MinCount int
	Severity string
	Sig      string // 口の中身・within・min_count の要約。変わったら、別の値として数え直す
}

const (
	// MaxNewAccountRows は actions の行を名前ごとに開いた数の上限。
	MaxNewAccountRows = 20
	// MaxNewAccountCount は min_count の上限。
	MaxNewAccountCount = 10000
	// DefaultNewAccountFindings・MaxNewAccountFindings は max_findings_per_day の既定と上限。
	DefaultNewAccountFindings = 50
	MaxNewAccountFindings     = 200
	// MinNewAccountWithin・MaxNewAccountWithin は within の幅。上限は、登録の日の次の日までに答えが決まるようにする。
	MinNewAccountWithin = 15 * time.Minute
	MaxNewAccountWithin = 24 * time.Hour
)

// Enabled は見るソースが書いてあるか。
func (a NewAccountActivity) Enabled() bool { return len(a.Sources) > 0 }

// Covers はソース id が sources にあるか。
func (a NewAccountActivity) Covers(id string) bool { return containsString(a.Sources, id) }

// ActionOf は、口 endpoint ("<メソッド> <形を整えたパス>") を数える行の名前 (無ければ空)。
func (a NewAccountActivity) ActionOf(endpoint string) string { return firstMatch(a.Matches, endpoint) }

// MaxWithin は、いちばん長い within。
func (a NewAccountActivity) MaxWithin() time.Duration {
	var out time.Duration
	for _, r := range a.Rows {
		out = max(out, r.Within)
	}
	return out
}

func (a *NewAccountActivity) applyDefaults() {
	setInt(&a.MaxFindingsPerDay, DefaultNewAccountFindings)
}

func (a NewAccountActivity) validate() error {
	if a.MaxFindingsPerDay < 1 || a.MaxFindingsPerDay > MaxNewAccountFindings {
		return fmt.Errorf("max_findings_per_day must be 1 to %d (got %d)", MaxNewAccountFindings, a.MaxFindingsPerDay)
	}
	if !a.Enabled() {
		if len(a.Actions) > 0 {
			return fmt.Errorf("sources is required (actions count nothing without it)")
		}
		return nil
	}
	seen := map[string]bool{}
	for _, id := range a.Sources {
		if seen[id] {
			return fmt.Errorf("sources: %q is listed twice", id)
		}
		seen[id] = true
	}
	if len(a.Actions) == 0 {
		return fmt.Errorf("actions is required (only the endpoints written there are counted)")
	}
	names := 0
	for i, r := range a.Actions {
		names += len(r.Use)
		d, err := ParseDuration(r.Within)
		switch {
		case err != nil || d < MinNewAccountWithin || d > MaxNewAccountWithin || d%time.Minute != 0:
			return fmt.Errorf("actions[%d]: within is required, between 15m and 24h in whole minutes (got %q)", i, r.Within)
		case r.MinCount < 1 || r.MinCount > MaxNewAccountCount:
			return fmt.Errorf("actions[%d]: min_count is required (1 to %d; got %d)", i, MaxNewAccountCount, r.MinCount)
		case !containsString(UserWatchSeverities, r.Severity):
			return fmt.Errorf("actions[%d]: severity is required, one of %s (got %q)", i, strings.Join(UserWatchSeverities, ", "), r.Severity)
		}
	}
	if names > MaxNewAccountRows {
		return fmt.Errorf("actions: at most %d names in all the rows (got %d)", MaxNewAccountRows, names)
	}
	return nil
}

// validateNewAccount は、sources が、登録の行と口ごとの行の両方を集めるソースかを確かめる (クエリ A の文を変えないので、集めないソースは誤り)。
func (c *Config) validateNewAccount() error {
	a := &c.Checks.NewAccountActivity
	a.NoSignupBy = nil
	for _, id := range a.Sources {
		i := slices.IndexFunc(c.Sources, func(s Source) bool { return s.ID == id })
		if i < 0 {
			return fmt.Errorf("new_account_activity: sources: source %q is not defined", id)
		}
		s := c.Sources[i]
		if !c.Checks.WriteRepeat.Covers(id) || s.ReadsNoUser() {
			return fmt.Errorf("new_account_activity: sources: source %q must be in write_repeat.sources and read users (request.user_id); the requests per endpoint are collected there, and new_account_activity adds nothing to the query", id)
		}
		if !c.Checks.SignupBurst.CountsLines(id) || s.Request == nil {
			return fmt.Errorf("new_account_activity: sources: source %q must be in signup_burst.sources (request.signup); the signups are collected there, and new_account_activity adds nothing to the query", id)
		}
		groups, err := s.Request.SignupGroups()
		if err != nil {
			return fmt.Errorf("new_account_activity: sources: source %q: %w", id, err)
		}
		if !containsString(groups, "signup_by_id") {
			a.NoSignupBy = append(a.NoSignupBy, id)
		}
	}
	return nil
}

// resolveNewAccount は actions の名前を、当てる口と線に開く。
func (c *Config) resolveNewAccount() error {
	a := &c.Checks.NewAccountActivity
	a.Matches, a.Rows = nil, nil
	if a.Actions == nil {
		return nil
	}
	const where = "checks.new_account_activity.actions"
	uses := make([]Names, len(a.Actions))
	for i, r := range a.Actions {
		uses[i] = r.Use
	}
	targets, err := c.resolveRows(where, uses)
	if err != nil {
		return err
	}
	for _, t := range targets {
		at, err := writeMatches(where, t)
		if err != nil {
			return err
		}
		r := a.Actions[t.Row]
		d, _ := ParseDuration(r.Within)
		a.Matches = append(a.Matches, PaymentMatch{t.Name, at})
		a.Rows = append(a.Rows, NewAccountLine{Name: t.Name, Within: d, MinCount: r.MinCount, Severity: r.Severity,
			Sig: fmt.Sprintf("%s-%dm-%d", matchSig(at), int(d/time.Minute), r.MinCount)})
	}
	return nil
}
