package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ActionSurge は action_surge (同じ重い操作をした利用者の数が増えた。ADR 0170) の設定。
//
// 決定 (ADR 0170):
//   - 材料は、write_repeat がクエリ A に足す口の軸の部品の行。文・本数・読む範囲は変えない。口を集めていないソースを書いたら設定の誤りにする
//   - 見るのは actions に書いた口だけ (ADR 0014)。窓・線・重大度・平常帯の日数に既定は持たない。sources を書いたら全部が必須
//   - 線を超える = 異なる利用者が min_users 以上で、平常帯の factor 倍より多い
//   - exempt_users は、人数と平常帯の両方から除く。除いた人数は報告に出す
type ActionSurge struct {
	Sources         []string     `yaml:"sources" unset:"数えない (チェックは skip)" desc:"数えるソースの id。write_repeat.sources にも書いたソースだけ (口ごとの行は、そこに書いたソースで集める。読む量は増えない)。空なら数えない。集計条件"`
	BaselineDays    int          `yaml:"baseline_days" unset:"誤り (sources を書いたら必須)" minimum:"0" maximum:"@MaxActionSurgeBaselineDays" desc:"平常帯 (1 日の窓の最大の人数) に使う過去の日数 (1〜60)"`
	MinBaselineDays int          `yaml:"min_baseline_days" unset:"誤り (sources を書いたら必須)" minimum:"0" maximum:"@MaxActionSurgeBaselineDays" desc:"平常帯を使い始めるのに要る、読んだ日数 (1〜baseline_days)。これに届くまでは min_users だけで知らせる"`
	Actions         []SurgeRow   `yaml:"actions" unset:"誤り (sources を書いたら必須)" maxItems:"@MaxActionSurgeRows" desc:"見る操作の行 (例 [{ use: account_close, window: 60m, min_users: 5, factor: 3, severity: high }])"`
	ExemptUsers     []UserExempt `yaml:"exempt_users" unset:"除外しない" maxItems:"@MaxWriteRepeatExempt" desc:"数えない利用者 (一括の処理・運営のアカウントなど。例 [{ user: 'user:42', reason: '月末の一括の処理', expires: '2027-03-31' }])。理由と期限が必須。期限の日の終わり (UTC) まで数えない。除いた人数は報告に出す"`

	// 読み込みが行から開いた内部の形 (名前ごとの口の当て方と線)。
	Matches []PaymentMatch    `yaml:"-"`
	Rows    []ActionSurgeLine `yaml:"-"`
}

// SurgeRow は actions の行。
type SurgeRow struct {
	Use      Names   `yaml:"use" json:"use" jsonschema:"required" desc:"書き込みの口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、名前ごとに 1 行ずつ書いたのと同じ (人数は名前ごとに数える)"`
	Window   string  `yaml:"window" json:"window" jsonschema:"required" pattern:"@duration" desc:"利用者の数を数える窓の長さ (分の単位で 15m〜24h)"`
	MinUsers int     `yaml:"min_users" json:"min_users" jsonschema:"required" minimum:"2" desc:"窓の中で、通った要求をした異なる利用者がこの数以上なら知らせる (平常帯があれば factor も要る)。同じ人は何度でも 1 人"`
	Factor   float64 `yaml:"factor" json:"factor" jsonschema:"required" minimum:"1" desc:"平常帯 (過去の日の、同じ長さの窓の最大の人数) の何倍より多ければ知らせるか"`
	Severity string  `yaml:"severity" json:"severity" jsonschema:"required,enum=@UserWatchSeverities" desc:"報告の重大度 (medium・high)"`
}

// ActionSurgeLine は、actions の行を名前ごとに開いた物。
type ActionSurgeLine struct {
	Name     string
	Window   time.Duration
	MinUsers int
	Factor   float64
	Severity string
	Sig      string // 口の中身の要約。変わったら、人ごとの時刻と平常帯を別の値として貯め直す
}

// WindowKey は、平常帯の key に入れる窓の長さ (1h と 60m は同じ)。
func (l ActionSurgeLine) WindowKey() string { return fmt.Sprintf("%dm", int(l.Window/time.Minute)) }

const (
	// MaxActionSurgeRows は actions の行を名前ごとに開いた数の上限。
	MaxActionSurgeRows = 20
	// MaxActionSurgeBaselineDays は baseline_days の上限。
	MaxActionSurgeBaselineDays = 60
	// MinActionSurgeWindow・MaxActionSurgeWindow は window の幅。上限は、さかのぼって読む手元の部品を 1 日に収める。
	MinActionSurgeWindow = 15 * time.Minute
	MaxActionSurgeWindow = 24 * time.Hour
	// ActionSurgeLookDays は、判定が続きの始まりを探してさかのぼる日数。
	ActionSurgeLookDays = 7
)

// Enabled は数えるソースが書いてあるか。
func (a ActionSurge) Enabled() bool { return len(a.Sources) > 0 }

// Covers はソース id が sources にあるか。
func (a ActionSurge) Covers(id string) bool { return containsString(a.Sources, id) }

// Exempt は利用者 user (<種類>:<ID>) を、日 date (YYYY-MM-DD) に数えないか (期限の日まで)。
func (a ActionSurge) Exempt(user, date string) bool { return userExempt(a.ExemptUsers, user, date) }

// ActionOf は、口 endpoint ("<メソッド> <形を整えたパス>") を数える行の名前 (無ければ空)。
func (a ActionSurge) ActionOf(endpoint string) string { return firstMatch(a.Matches, endpoint) }

// MaxWindow は、いちばん長い窓。
func (a ActionSurge) MaxWindow() time.Duration {
	var out time.Duration
	for _, r := range a.Rows {
		out = max(out, r.Window)
	}
	return out
}

func (a ActionSurge) validate() error {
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
	if a.BaselineDays < 1 || a.BaselineDays > MaxActionSurgeBaselineDays {
		return fmt.Errorf("baseline_days is required (1 to %d; got %d)", MaxActionSurgeBaselineDays, a.BaselineDays)
	}
	if a.MinBaselineDays < 1 || a.MinBaselineDays > a.BaselineDays {
		return fmt.Errorf("min_baseline_days is required (1 to baseline_days; got %d)", a.MinBaselineDays)
	}
	if len(a.Actions) == 0 {
		return fmt.Errorf("actions is required (only the endpoints written there are counted)")
	}
	names := 0
	for i, r := range a.Actions {
		names += len(r.Use)
		d, err := ParseDuration(r.Window)
		switch {
		case err != nil || d < MinActionSurgeWindow || d > MaxActionSurgeWindow || d%time.Minute != 0:
			return fmt.Errorf("actions[%d]: window is required, between 15m and 24h in whole minutes (got %q)", i, r.Window)
		case r.MinUsers < 2:
			return fmt.Errorf("actions[%d]: min_users >= 2 is required (the number of different users in the window)", i)
		case !(r.Factor >= 1) || r.Factor > 1e6:
			return fmt.Errorf("actions[%d]: factor >= 1 is required (how many times the usual number of users)", i)
		case !containsString(UserWatchSeverities, r.Severity):
			return fmt.Errorf("actions[%d]: severity is required, one of %s (got %q)", i, strings.Join(UserWatchSeverities, ", "), r.Severity)
		}
	}
	if names > MaxActionSurgeRows {
		return fmt.Errorf("actions: at most %d names in all the rows (got %d)", MaxActionSurgeRows, names)
	}
	return validateUserExempts(a.ExemptUsers)
}

// validateActionSurge は、sources が、口ごとの行を集めるソースかを確かめる (クエリ A の文を変えないので、集めないソースは誤り)。
func (c *Config) validateActionSurge() error {
	for _, id := range c.Checks.ActionSurge.Sources {
		i := slices.IndexFunc(c.Sources, func(s Source) bool { return s.ID == id })
		if i < 0 {
			return fmt.Errorf("action_surge: sources: source %q is not defined", id)
		}
		if !c.Checks.WriteRepeat.Covers(id) || c.Sources[i].ReadsNoUser() {
			return fmt.Errorf("action_surge: sources: source %q must be in write_repeat.sources and read users (request.user_id); the requests per endpoint are collected there, and action_surge adds nothing to the query", id)
		}
	}
	return nil
}

// resolveActionSurge は actions の名前を、当てる口と線に開く。
func (c *Config) resolveActionSurge() error {
	a := &c.Checks.ActionSurge
	a.Matches, a.Rows = nil, nil
	if a.Actions == nil {
		return nil
	}
	const where = "checks.action_surge.actions"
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
		d, _ := ParseDuration(r.Window)
		a.Matches = append(a.Matches, PaymentMatch{t.Name, at})
		a.Rows = append(a.Rows, ActionSurgeLine{Name: t.Name, Window: d, MinUsers: r.MinUsers, Factor: r.Factor, Severity: r.Severity, Sig: matchSig(at)})
	}
	return nil
}

// matchSig は口の当て方 at の要約 (並びに依らない)。
func matchSig(at []WriteRepeatOverride) string {
	var l []string
	for _, o := range at {
		m := append([]string(nil), o.Methods...)
		slices.Sort(m)
		l = append(l, strings.Join(m, ",")+" "+o.Path)
	}
	slices.Sort(l)
	sum := sha256.Sum256([]byte(strings.Join(slices.Compact(l), "\n")))
	return hex.EncodeToString(sum[:4])
}
