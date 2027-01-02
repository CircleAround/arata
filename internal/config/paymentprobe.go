package config

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// PaymentProbe は payment_probe (カード・支払いの試しを、確定へ進まないくり返しで見る。ADR 0165) の設定。
//
// 決定 (ADR 0165):
//   - 材料は、write_repeat がクエリ A に足す口の軸の部品の行。文・本数・読む範囲は変えない。口を集めていないソースを書いたら設定の誤りにする
//     (書いたのに黙って動かない、を作らない)
//   - 見るのは flows・repeats・direct に書いた口だけ (ADR 0014)。write_repeat.endpoints の exclude と exempt_users は、この検査に効かない
//   - 線を超える = 書いた数より多い (max_…)。線に既定は持たない
//   - sources・window・flows・repeats・direct・exempt_users は日の値に残す人を決める集計条件。completed_factor と severity は判定だけ
type PaymentProbe struct {
	Sources         []string        `yaml:"sources" unset:"数えない (チェックは skip)" desc:"数えるソースの id。write_repeat.sources にも書いたソースだけ (口ごとの件数は、そこに書いたソースで集める。読む量は増えない)。空なら数えない。集計条件"`
	Window          string          `yaml:"window" default:"10m" pattern:"@duration" desc:"回数を数える窓の長さ (分の単位で 1m〜60m)。集計条件"`
	Flows           []PaymentFlow   `yaml:"flows" unset:"見ない" maxItems:"@MaxPaymentRows" desc:"登録をくり返して確定へ進まない動きの行 (例 [{ register: card_register, complete: payment_charge, max_without_complete: 4 }])"`
	CompletedFactor float64         `yaml:"completed_factor" default:"@DefaultPaymentCompletedFactor" minimum:"1" desc:"確定に進んだ利用者の線を、max_without_complete の何倍にするか (少額を 1 度通してから試しを続ける形を落とさないため、外さずに線を上げる)"`
	Repeats         []PaymentRepeat `yaml:"repeats" unset:"見ない" maxItems:"@MaxPaymentRows" desc:"1 人が同じ口をくり返す動きの行 (例 [{ use: payment_charge, max_per_user: 4, severity: medium }])"`
	Direct          []PaymentDirect `yaml:"direct" unset:"見ない" maxItems:"@MaxPaymentRows" desc:"ログインの無い要求が来てはいけない口の行 (例 [{ use: payment_failure_callback, severity: medium }])。利用者の番号の無い書き込みが 1 件でも来れば知らせる。write_repeat か long_activity の subjects に ip のあるソースだけ"`
	ExemptUsers     []UserExempt    `yaml:"exempt_users" unset:"除外しない" maxItems:"@MaxWriteRepeatExempt" desc:"数えない利用者 (正規の連携・運営のアカウントなど。例 [{ user: 'user:42', reason: '決済の確かめ', expires: '2027-03-31' }])。理由と期限が必須。期限の日の終わり (UTC) まで数えない。集計条件"`

	// 読み込みが行から開いた内部の形 (Registers・Completes・RepeatMatches・DirectMatches は口の当て方、RepeatRows・DirectRows は名前ごとの線と重大度)。
	Registers     []PaymentMatch     `yaml:"-"`
	Completes     []PaymentMatch     `yaml:"-"`
	RepeatMatches []PaymentMatch     `yaml:"-"`
	RepeatRows    []PaymentRepeatRow `yaml:"-"`
	DirectMatches []PaymentMatch     `yaml:"-"`
	DirectRows    []PaymentDirectRow `yaml:"-"`
}

// PaymentFlow は flows の行。
type PaymentFlow struct {
	Register           string `yaml:"register" json:"register" jsonschema:"required" pattern:"@endpointDefName" desc:"登録の口 (endpoints:) か束 (endpoint_groups:) の名前。失敗した要求も数える (試しの多くは失敗する)。流れの名前にもなる"`
	Complete           string `yaml:"complete" json:"complete" jsonschema:"required" pattern:"@endpointDefName" desc:"確定の口か束の名前。通った要求 (2xx と、転送の 3xx) だけを「進んだ」と数える。断りも転送で返すアプリでは、ソースの request.rejected_paths に断りの転送先を書く (書かないと、失敗した確定も「進んだ」と数える)"`
	MaxWithoutComplete int    `yaml:"max_without_complete" json:"max_without_complete" jsonschema:"required" minimum:"1" desc:"確定に進まないまま、窓 window の中で登録してよい回数。これより多ければ知らせる"`
}

// PaymentRepeat は repeats の行。
type PaymentRepeat struct {
	Use        Names  `yaml:"use" json:"use" jsonschema:"required" desc:"口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、名前ごとに 1 行ずつ書いたのと同じ"`
	MaxPerUser int    `yaml:"max_per_user" json:"max_per_user" jsonschema:"required" minimum:"1" desc:"1 人が窓 window の中で呼んでよい回数 (失敗も数える)。確かにこれより多い時だけ知らせる"`
	Severity   string `yaml:"severity" json:"severity,omitempty" jsonschema:"enum=@UserWatchSeverities" unset:"medium" desc:"報告の重大度 (medium・high)"`
}

// PaymentDirect は direct の行。
type PaymentDirect struct {
	Use      Names  `yaml:"use" json:"use" jsonschema:"required" desc:"口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、名前ごとに 1 行ずつ書いたのと同じ"`
	Severity string `yaml:"severity" json:"severity,omitempty" jsonschema:"enum=@UserWatchSeverities" unset:"medium" desc:"報告の重大度 (medium・high)"`
}

// PaymentDirectRow は、direct の行を名前ごとに開いた物。
type PaymentDirectRow struct{ Name, Severity string }

// PaymentRepeatRow は、repeats の行を名前ごとに開いた物。
type PaymentRepeatRow struct {
	Name       string
	MaxPerUser int
	Severity   string
}

// PaymentMatch は、名前 Name に数える口。
type PaymentMatch struct {
	Name string
	At   []WriteRepeatOverride
}

const (
	// DefaultPaymentCompletedFactor は completed_factor の既定 (ADR 0165)。
	DefaultPaymentCompletedFactor = 3.0
	// MaxPaymentRows は flows・repeats・direct の行の数の上限。
	MaxPaymentRows = 20
	// MaxPaymentWindow は window の上限。判定が前後の日から読む範囲を 1 日に収める。
	MaxPaymentWindow = time.Hour
	// PaymentFlowForm・PaymentRepeatForm・PaymentDirectForm は形の名前 (日の値の key と finding の Key の頭)。
	PaymentFlowForm   = "flows"
	PaymentRepeatForm = "repeats"
	PaymentDirectForm = "direct"
)

// Enabled は数えるソースが書いてあるか。
func (p PaymentProbe) Enabled() bool { return len(p.Sources) > 0 }

// Covers はソース id が sources にあるか。
func (p PaymentProbe) Covers(id string) bool { return containsString(p.Sources, id) }

// WindowDuration は窓の長さ (検証済みの前提。解釈できなければ 0)。
func (p PaymentProbe) WindowDuration() time.Duration {
	d, _ := ParseDuration(p.Window)
	return d
}

// Exempt は利用者 user (<種類>:<ID>) を、日 date (YYYY-MM-DD) に数えないか (期限の日まで)。
func (p PaymentProbe) Exempt(user, date string) bool { return userExempt(p.ExemptUsers, user, date) }

func (m PaymentMatch) hit(endpoint string) bool {
	_, ok := WriteRepeat{Overrides: m.At}.Override(endpoint)
	return ok
}

// firstMatch は、口 endpoint が当たる最初の行の名前 (無ければ空)。
func firstMatch(l []PaymentMatch, endpoint string) string {
	for _, m := range l {
		if m.hit(endpoint) {
			return m.Name
		}
	}
	return ""
}

// RegisterOf は、口 endpoint ("<メソッド> <形を整えたパス>") を登録に数える流れの名前 (無ければ空)。
func (p PaymentProbe) RegisterOf(endpoint string) string { return firstMatch(p.Registers, endpoint) }

// RepeatOf は、口 endpoint を数える repeats の行の名前 (無ければ空)。
func (p PaymentProbe) RepeatOf(endpoint string) string { return firstMatch(p.RepeatMatches, endpoint) }

// DirectOf は、口 endpoint を数える direct の行の名前 (無ければ空)。
func (p PaymentProbe) DirectOf(endpoint string) string { return firstMatch(p.DirectMatches, endpoint) }

// DirectSeverity は、direct の行 name の重大度 (書いていない名前は空)。
func (p PaymentProbe) DirectSeverity(name string) string {
	for _, r := range p.DirectRows {
		if r.Name == name {
			return r.Severity
		}
	}
	return ""
}

// CompletesOf は、口 endpoint を確定に数える流れの名前 (1 つの確定の口を、いくつもの流れが使える)。
func (p PaymentProbe) CompletesOf(endpoint string) []string {
	var out []string
	for _, f := range p.Flows {
		for _, m := range p.Completes {
			if m.Name == f.Complete && m.hit(endpoint) {
				out = append(out, f.Register)
			}
		}
	}
	return out
}

// Line は、形 form の名前 name の線 (これより多ければ超える)。書いていない名前は false。
func (p PaymentProbe) Line(form, name string) (float64, bool) {
	switch form {
	case PaymentFlowForm:
		for _, f := range p.Flows {
			if f.Register == name {
				return float64(f.MaxWithoutComplete), true
			}
		}
	case PaymentRepeatForm:
		for _, r := range p.RepeatRows {
			if r.Name == name {
				return float64(r.MaxPerUser), true
			}
		}
	}
	return 0, false
}

func (p *PaymentProbe) applyDefaults() {
	if p.Window == "" {
		p.Window = "10m"
	}
	setFloat(&p.CompletedFactor, DefaultPaymentCompletedFactor)
}

func (p PaymentProbe) validate() error {
	seen := map[string]bool{}
	for _, id := range p.Sources {
		if seen[id] {
			return fmt.Errorf("sources: %q is listed twice", id)
		}
		seen[id] = true
	}
	d, err := ParseDuration(p.Window)
	if err != nil || d < time.Minute || d > MaxPaymentWindow || d%time.Minute != 0 {
		return fmt.Errorf("window must be between 1m and %s in whole minutes (got %q)", "60m", p.Window)
	}
	if !(p.CompletedFactor >= 1) {
		return fmt.Errorf("completed_factor >= 1")
	}
	for name, n := range map[string]int{"flows": len(p.Flows), "repeats": len(p.Repeats), "direct": len(p.Direct)} {
		if n > MaxPaymentRows {
			return fmt.Errorf("%s: at most %d rows (got %d)", name, MaxPaymentRows, n)
		}
	}
	for i, f := range p.Flows {
		if f.MaxWithoutComplete < 1 {
			return fmt.Errorf("flows[%d]: max_without_complete >= 1 is required (the number of registrations allowed in the window)", i)
		}
	}
	for i, r := range p.Repeats {
		if r.MaxPerUser < 1 {
			return fmt.Errorf("repeats[%d]: max_per_user >= 1 is required (the number of requests allowed in the window)", i)
		}
		if r.Severity != "" && !containsString(UserWatchSeverities, r.Severity) {
			return fmt.Errorf("repeats[%d]: severity %q must be one of %s", i, r.Severity, strings.Join(UserWatchSeverities, ", "))
		}
	}
	for i, r := range p.Direct {
		if r.Severity != "" && !containsString(UserWatchSeverities, r.Severity) {
			return fmt.Errorf("direct[%d]: severity %q must be one of %s", i, r.Severity, strings.Join(UserWatchSeverities, ", "))
		}
	}
	rows := len(p.Flows) + len(p.Repeats) + len(p.Direct)
	switch {
	case p.Enabled() && rows == 0:
		return fmt.Errorf("write flows or repeats or direct (only the endpoints written there are counted)")
	case !p.Enabled() && rows > 0:
		return fmt.Errorf("sources is required (flows, repeats and direct count nothing without it)")
	}
	return validateUserExempts(p.ExemptUsers)
}

// validatePaymentProbe は、sources が、口ごとの件数を集めるソースかを確かめる (クエリ A の文を変えないので、集めないソースは誤り)。
func (c *Config) validatePaymentProbe() error {
	p := c.Checks.PaymentProbe
	byID := map[string]Source{}
	for _, s := range c.Sources {
		byID[s.ID] = s
	}
	for _, id := range p.Sources {
		s, ok := byID[id]
		if !ok {
			return fmt.Errorf("payment_probe: sources: source %q is not defined", id)
		}
		if !c.Checks.WriteRepeat.Covers(id) || s.ReadsNoUser() {
			return fmt.Errorf("payment_probe: sources: source %q must be in write_repeat.sources and read users (request.user_id); the requests per endpoint are collected there, and payment_probe adds nothing to the query", id)
		}
		ip := c.Checks.WriteRepeat.Uses(WriteSubjectIP) || c.Checks.LongActivity.Covers(id) && c.Checks.LongActivity.Uses(WriteSubjectIP)
		if len(p.Direct) > 0 && !ip {
			return fmt.Errorf("payment_probe: direct: source %q does not collect writes without a user: add ip to subjects of write_repeat or long_activity (that check then also counts source addresses and reports more findings)", id)
		}
	}
	return nil
}

// writeMatches は、行の先 t が当たる書き込みの口 (当て方は write_repeat の行と同じ)。
func writeMatches(where string, t RowTarget) ([]WriteRepeatOverride, error) {
	var out []WriteRepeatOverride
	for _, d := range t.Defs {
		var methods []string
		for _, m := range d.Methods {
			if slices.Contains(WriteRepeatMethods, m) {
				methods = append(methods, m)
			}
		}
		if len(d.Methods) > 0 && len(methods) == 0 {
			return nil, fmt.Errorf("%s: %q: methods %v has none of %v (payment_probe counts writes only; the row would never match)", where, t.Name, d.Methods, WriteRepeatMethods)
		}
		for _, p := range d.Paths {
			paths := []string{p}
			if d.AnyExtension {
				paths = append(paths, p+".*")
			}
			for _, p := range paths {
				if why := writeGlobUnmatchable(p); why != "" {
					return nil, fmt.Errorf("%s: %q: path %q can never match an endpoint: %s", where, t.Name, p, why)
				}
				out = append(out, WriteRepeatOverride{Path: p, Methods: methods})
			}
		}
	}
	return out, nil
}

// resolvePaymentProbe は flows・repeats・direct の名前を、当てる口に開く。
func (c *Config) resolvePaymentProbe() error {
	p := &c.Checks.PaymentProbe
	p.Registers, p.Completes, p.RepeatMatches, p.RepeatRows, p.DirectMatches, p.DirectRows = nil, nil, nil, nil, nil, nil
	if p.Flows != nil {
		where := "checks.payment_probe.flows.register"
		var regs []Names
		for i, f := range p.Flows {
			if f.Register == "" || f.Complete == "" {
				return fmt.Errorf("checks.payment_probe.flows[%d]: register and complete are required (names under endpoints: or endpoint_groups:)", i)
			}
			regs = append(regs, Names{f.Register})
		}
		registers, err := c.resolveRows(where, regs)
		if err != nil {
			return err
		}
		for _, t := range registers {
			at, err := writeMatches(where, t)
			if err != nil {
				return err
			}
			p.Registers = append(p.Registers, PaymentMatch{t.Name, at})
		}
		// 確定は、いくつもの流れが同じ口を使える。上から最初の 1 行に数える決まりを当てないよう、名前ごとに開いて 1 つの組にまとめる
		where = "checks.payment_probe.flows.complete"
		set := endpointRowSet{where: where}
		for i, f := range p.Flows {
			if slices.ContainsFunc(p.Completes, func(m PaymentMatch) bool { return m.Name == f.Complete }) {
				continue
			}
			ts, err := c.resolveRows(where, []Names{{f.Complete}})
			if err != nil {
				return err
			}
			c.endpointRows = c.endpointRows[:len(c.endpointRows)-1]
			ts[0].Row = i
			set.targets = append(set.targets, ts[0])
			at, err := writeMatches(where, ts[0])
			if err != nil {
				return err
			}
			p.Completes = append(p.Completes, PaymentMatch{f.Complete, at})
		}
		c.endpointRows = append(c.endpointRows, set)
		for i, f := range p.Flows {
			for _, t := range set.targets {
				if t.Name != f.Complete {
					continue
				}
				for _, m := range registers[i].Members {
					if slices.Contains(t.Members, m) {
						return fmt.Errorf("checks.payment_probe.flows[%d]: register %q and complete %q include the same endpoint %q (a registration would count as completed)", i, f.Register, f.Complete, m)
					}
				}
			}
		}
	}
	if p.Repeats != nil {
		const where = "checks.payment_probe.repeats"
		uses := make([]Names, len(p.Repeats))
		for i, r := range p.Repeats {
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
			row := p.Repeats[t.Row]
			if row.Severity == "" {
				row.Severity = "medium"
			}
			p.RepeatMatches = append(p.RepeatMatches, PaymentMatch{t.Name, at})
			p.RepeatRows = append(p.RepeatRows, PaymentRepeatRow{Name: t.Name, MaxPerUser: row.MaxPerUser, Severity: row.Severity})
		}
	}
	if p.Direct != nil {
		const where = "checks.payment_probe.direct"
		uses := make([]Names, len(p.Direct))
		for i, r := range p.Direct {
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
			severity := p.Direct[t.Row].Severity
			if severity == "" {
				severity = "medium"
			}
			p.DirectMatches = append(p.DirectMatches, PaymentMatch{t.Name, at})
			p.DirectRows = append(p.DirectRows, PaymentDirectRow{t.Name, severity})
		}
	}
	return nil
}
