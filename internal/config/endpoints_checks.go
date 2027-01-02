package config

import (
	"fmt"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// 検査ごとの行の型と、行を内部の形に開く処理 (ADR 0153)。

// 行の数の上限 (上書きの無い行の一覧)。
const (
	MaxSimpleRows = 20
	MaxAbuseRows  = 30
)

// AbuseRow は endpoint_abuse の行。
type AbuseRow struct {
	Use Names `yaml:"use" json:"use" jsonschema:"required" desc:"口 (endpoints:) か束 (endpoint_groups:) の名前。並びで書くと、同じ扱いの行を名前ごとに 1 つずつ書いたのと同じ"`
	// MinCount・MinDistinctIPs は、この行の線 (書かなければ検査の値)。
	MinCount       *float64 `yaml:"min_count,omitempty" json:"min_count,omitempty" unset:"endpoint_abuse.min_count" minimum:"1" desc:"この行の、時間幅ごとの件数の下限"`
	MinDistinctIPs *float64 `yaml:"min_distinct_ips,omitempty" json:"min_distinct_ips,omitempty" unset:"endpoint_abuse.min_distinct_ips" minimum:"1" desc:"この行の、時間幅ごとの異なり IP 数の下限"`
	Statuses       []int    `yaml:"statuses,omitempty" json:"statuses,omitempty" unset:"すべてのステータス" desc:"この行で数えるステータス。集計条件"`
}

// UnmarshalYAML は行を読む。
func (r *AbuseRow) UnmarshalYAML(v *yaml.Node) error { return unmarshalRow(v, r) }

// MarshalYAML は行を書き出す。
func (r AbuseRow) MarshalYAML() (any, error) { return marshalRow(r) }

// ErrorRow は endpoint_error_spike の行。
type ErrorRow struct {
	Use      Names   `yaml:"use" json:"use" jsonschema:"required" desc:"endpoint_denied_spike.endpoints の行に書いた名前 (口か束)"`
	MinCount float64 `yaml:"min_count,omitempty" json:"min_count,omitempty" unset:"全体の min_count" minimum:"1" desc:"この行の 60 分の窓の件数の下限。書いた行では平常帯の 1 の下支えを外す (平常帯が 0 なら、この件数だけで鳴る)"`
	Severity string  `yaml:"severity,omitempty" json:"severity,omitempty" jsonschema:"enum=@ErrorSpikeSeverities" unset:"件数だけなら medium、送り元の数も超えれば high" desc:"この行の窓の件数が条件を満たしたときの重大度 (medium・high)。送り元の数を問わない"`
}

// UnmarshalYAML は行を読む。
func (r *ErrorRow) UnmarshalYAML(v *yaml.Node) error { return unmarshalRow(v, r) }

// MarshalYAML は行を書き出す。
func (r ErrorRow) MarshalYAML() (any, error) { return marshalRow(r) }

// LongRow は long_activity の行 (書けるのは exclude だけ。ADR 0154)。
type LongRow struct {
	Use     Names `yaml:"use" json:"use" jsonschema:"required" desc:"口 (endpoints:) か束 (endpoint_groups:) の名前"`
	Exclude bool  `yaml:"exclude,omitempty" json:"exclude,omitempty" unset:"誤り (この行に書けるのは exclude: true だけ)" desc:"この口を、送り元の単位では数えない"`
}

// UnmarshalYAML は行を読む。
func (r *LongRow) UnmarshalYAML(v *yaml.Node) error { return unmarshalRow(v, r) }

// MarshalYAML は行を書き出す。
func (r LongRow) MarshalYAML() (any, error) { return marshalRow(r) }

// WriteRow は write_repeat の行。
type WriteRow struct {
	Use         Names    `yaml:"use" json:"use" jsonschema:"required" desc:"口 (endpoints:) か束 (endpoint_groups:) の名前。並びでも束でも、当たる口に同じ扱いをする (日の値の鍵は、ログから作った口のまま)"`
	Exclude     bool     `yaml:"exclude,omitempty" json:"exclude,omitempty" unset:"除外しない" desc:"この口を判定しない (日の値には残る)。線の上書きと一緒には書けない"`
	MinCount    *float64 `yaml:"min_count,omitempty" json:"min_count,omitempty" unset:"write_repeat.min_count" minimum:"1" desc:"この口の one_subject の件数の下限"`
	HighCount   *float64 `yaml:"high_count,omitempty" json:"high_count,omitempty" unset:"write_repeat.high_count" minimum:"1" desc:"この口の one_subject を high にする件数"`
	Subjects    []string `yaml:"subjects,omitempty" json:"subjects,omitempty" unset:"write_repeat.subjects" jsonschema:"enum=@WriteSubjects" desc:"この口を数える単位 (user・ip。例 [ip])。subjects だけの行も書ける。行にだけ ip を書いても、番号の無い書き込みを集める (数えるのは、ip を選んだ口だけ)"`
	MinSubjects *int     `yaml:"min_subjects,omitempty" json:"min_subjects,omitempty" unset:"write_repeat.min_subjects (平常帯が貯まるまで、この口の many_subjects は判定しない)" minimum:"2" desc:"この口の many_subjects の利用者の数の下限。書いた口は、平常帯が貯まる前もこの線で判定する"`
}

// UnmarshalYAML は行を読む。
func (r *WriteRow) UnmarshalYAML(v *yaml.Node) error { return unmarshalRow(v, r) }

// MarshalYAML は行を書き出す。
func (r WriteRow) MarshalYAML() (any, error) { return marshalRow(r) }

// LoginWAFRow は login_waf_risk.waf_paths の行。
type LoginWAFRow struct {
	Use        Names `yaml:"use" json:"use" jsonschema:"required" desc:"口 (endpoints:) か束 (endpoint_groups:) の名前"`
	UserInPath bool  `yaml:"user_in_path,omitempty" json:"user_in_path,omitempty" unset:"比べない" desc:"パスの :id (1 つだけ書く) が利用者の ID か。ログインした利用者と同じかを data の path_user_match に出す (重大度は変えない)"`
}

// UnmarshalYAML は行を読む。
func (r *LoginWAFRow) UnmarshalYAML(v *yaml.Node) error { return unmarshalRow(v, r) }

// MarshalYAML は行を書き出す。
func (r LoginWAFRow) MarshalYAML() (any, error) { return marshalRow(r) }

// LoginWAFUse は login_waf_risk.waf_paths の種類ごとの行。
type LoginWAFUse struct {
	AccountUpdate []LoginWAFRow `yaml:"account_update,omitempty" json:"account_update,omitempty" unset:"数えない" maxItems:"@MaxSimpleRows" desc:"メール・パスワード・名前などを同じ入口で変えるアカウントの更新の口"`
	AccountChange []LoginWAFRow `yaml:"account_change,omitempty" json:"account_change,omitempty" unset:"数えない" maxItems:"@MaxSimpleRows" desc:"振込の口座などの変更の口 (high)"`
	Withdraw      []LoginWAFRow `yaml:"withdraw,omitempty" json:"withdraw,omitempty" unset:"数えない" maxItems:"@MaxSimpleRows" desc:"退会の口"`
	EmailConfirm  []LoginWAFRow `yaml:"email_confirm,omitempty" json:"email_confirm,omitempty" unset:"数えない" maxItems:"@MaxSimpleRows" desc:"メールの確かめのリンクの口。アカウントの変更の後に来たときだけ印にする"`
}

// WatchActionRow は user_watch.waf_actions の行。
type WatchActionRow struct {
	Use      Names `yaml:"use" json:"use" jsonschema:"required" desc:"口 (endpoints:) か束 (endpoint_groups:) の名前。種類の名前になる (小文字と _ の 1〜32 字)"`
	MaxTotal *int  `yaml:"max_total,omitempty" json:"max_total,omitempty" unset:"全体の数では知らせない" minimum:"0" desc:"見張る利用者と結ばずに、1 時間のこの種類の全体の数 (WAF が通した要求) がこれを超えたら知らせる (0 なら 1 件でも)"`
}

// UnmarshalYAML は行を読む。
func (r *WatchActionRow) UnmarshalYAML(v *yaml.Node) error { return unmarshalRow(v, r) }

// MarshalYAML は行を書き出す。
func (r WatchActionRow) MarshalYAML() (any, error) { return marshalRow(r) }

// CollateralRow は waf_collateral.endpoints の行。
type CollateralRow struct {
	Use      Names  `yaml:"use" json:"use" jsonschema:"required" desc:"口 (endpoints:) の名前。パス 1 つ・メソッドの組 1 つの口だけ"`
	Severity string `yaml:"severity,omitempty" json:"severity,omitempty" jsonschema:"required,enum=@WAFCollateralSeverities" desc:"報告の重大度 (medium・high)。上げも下げもしない"`
}

// UnmarshalYAML は行を読む。
func (r *CollateralRow) UnmarshalYAML(v *yaml.Node) error { return unmarshalRow(v, r) }

// MarshalYAML は行を書き出す。
func (r CollateralRow) MarshalYAML() (any, error) { return marshalRow(r) }

// ExemptRow は user_inactive_access.passed_exempt の行。
type ExemptRow struct {
	Use    Names    `yaml:"use" json:"use" jsonschema:"required" desc:"口 (endpoints:) か束 (endpoint_groups:) の名前"`
	States []string `yaml:"states" json:"states,omitempty" jsonschema:"required" pattern:"@stateValue" desc:"この入口を通してよい状態。user_inactive_access.states に書いたもの"`
}

// UnmarshalYAML は行を読む。
func (r *ExemptRow) UnmarshalYAML(v *yaml.Node) error { return unmarshalRow(v, r) }

// MarshalYAML は行を書き出す。
func (r ExemptRow) MarshalYAML() (any, error) { return marshalRow(r) }

// メソッドの見え方 (sources[].method_view)。
const (
	MethodViewFront = "front" // アプリの手前のログ (nginx・ALB・WAF)。_method 付きのフォームの送信は POST に見える
	MethodViewApp   = "app"   // アプリのログ。フレームワークが読み替えた後のメソッド (PUT・PATCH・DELETE) が出る
)

// MethodViews は method_view に書ける値。
var MethodViews = []string{MethodViewFront, MethodViewApp}

// methodView は、ソースのログに出るメソッドの見え方 (分からなければ空)。
// 決定 (ADR 0153): 形式で決まる物は書かせない。json・regex は、手前のログにもアプリのログにも使うので、front_methods のある口を当てるときだけ method_view を求める。
func (s Source) methodView() string {
	switch s.Format {
	case FormatNginxAccess, FormatALBAccess, FormatWAFv2:
		return MethodViewFront
	case FormatRequestLines:
		return MethodViewApp
	}
	return s.MethodView
}

// frontFor は、ソース ids を読む検査が、口の定義 targets を手前のメソッド (methods + front_methods) で当てるか。
// front_methods を書いた口が無ければ、どちらでも同じなので false。見え方の違うソースが混ざる・分からないときは誤り。
func (c *Config) frontFor(where string, ids []string, targets []RowTarget) (bool, error) {
	needs := false
	for _, t := range targets {
		for _, d := range t.Defs {
			needs = needs || len(d.FrontMethods) > 0
		}
	}
	if !needs {
		return false, nil
	}
	view, from := "", ""
	for _, id := range ids {
		for _, s := range c.Sources {
			if s.ID != id {
				continue
			}
			v := s.methodView()
			switch {
			case v == "":
				return false, fmt.Errorf("%s: an endpoint with front_methods is matched on source %s (format %s): write method_view: front (a log in front of the app, e.g. a proxy) or app (the app's own log) on the source", where, id, s.Format)
			case view != "" && v != view:
				return false, fmt.Errorf("%s: an endpoint with front_methods is matched on sources that see different methods (%s is %s, %s is %s): the check has one set of methods; read one kind of source here", where, from, view, id, v)
			}
			view, from = v, id
		}
	}
	return view == MethodViewFront, nil
}

// httpAccessSources は http_access を出す cloudwatch-logs のソースの id (既定値を埋める前でも答えが同じになるよう、形式からも決める)。
func (c *Config) httpAccessSources() []string {
	var out []string
	for _, s := range c.Sources {
		if s.Kind != KindCloudWatchLogs {
			continue
		}
		y := s.Yields
		if y == "" {
			if l := formatYields[s.Format]; len(l) > 0 {
				y = l[0]
			}
		}
		if y == YieldsHTTPAccess {
			out = append(out, s.ID)
		}
	}
	return out
}

// resolveEndpoints は、検査の行に書いた名前を、内部の形に開く (Load が、既定値を埋める前に呼ぶ)。
// 行を書いていない検査の内部の形には触らない (Go から直接作った設定は、そのまま通る)。
func (c *Config) resolveEndpoints() error {
	if err := c.validateEndpointDefs(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	c.endpointUse, c.endpointRows = nil, nil
	ch := &c.Checks
	steps := []func() error{
		c.resolveAbuse, c.resolveDenied, c.resolveErrorSpike, c.resolveWriteRepeat, c.resolveLongActivity, c.resolveLoginFollowup, c.resolveSignup, c.resolveLogin,
		c.resolveLoginWAF, c.resolveUserWatch, c.resolveQueryIDs, c.resolveCollateral, c.resolveWAFRuleExpect, c.resolveInactive, c.resolvePaymentProbe, c.resolveActionSurge, c.resolveNewAccount, c.resolvePageHarvest, c.resolveWatchlist, c.resolveBenignWrites,
	}
	_ = ch
	for _, f := range steps {
		if err := f(); err != nil {
			return fmt.Errorf("config: %w", err)
		}
	}
	if err := c.unusedEndpoints(); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

func (c *Config) resolveAbuse() error {
	ea := &c.Checks.EndpointAbuse
	const where = "checks.endpoint_abuse.endpoints"
	if len(ea.Use) > MaxAbuseRows {
		return fmt.Errorf("%s: at most %d rows (got %d)", where, MaxAbuseRows, len(ea.Use))
	}
	if ea.Use == nil {
		if len(ea.Sources) > 0 {
			return fmt.Errorf("checks.endpoint_abuse: sources needs endpoints (nothing is counted without it)")
		}
		return nil
	}
	uses := make([]Names, len(ea.Use))
	for i, r := range ea.Use {
		uses[i] = r.Use
	}
	targets, err := c.resolveRows(where, uses)
	if err != nil {
		return err
	}
	ids := ea.Sources
	if len(ids) == 0 {
		ids = c.httpAccessSources()
	}
	front, err := c.frontFor(where, ids, targets)
	if err != nil {
		return err
	}
	// 1 つの要求は、上から最初に当たった 1 行だけ (収集が、結果の行を設定の順に振り分ける)。重なる 2 行は誤りにしない。
	// 1 度も当たらない行 (前の行に全部隠れた行) は、ほかの検査と同じく resolveRows が誤りにする
	ea.Endpoints = nil
	for _, t := range targets {
		row := ea.Use[t.Row]
		paths, methods, more := single(t.parts(front))
		for name, v := range map[string]*float64{"min_count": row.MinCount, "min_distinct_ips": row.MinDistinctIPs} {
			if v != nil && *v < 1 {
				return fmt.Errorf("%s: %q: %s >= 1", where, t.Name, name)
			}
		}
		ea.Endpoints = append(ea.Endpoints, AbuseEndpoint{Name: t.Name, Paths: paths, Methods: methods, Parts: more, Statuses: slices.Clone(row.Statuses),
			Sources: slices.Clone(ea.Sources), MinCount: row.MinCount, MinDistinctIPs: row.MinDistinctIPs})
	}
	return nil
}

func (c *Config) resolveDenied() error {
	d := &c.Checks.EndpointDeniedSpike
	const where = "checks.endpoint_denied_spike.endpoints"
	if d.Use == nil {
		return nil
	}
	targets, err := c.resolveRows(where, useRows(d.Use))
	if err != nil {
		return err
	}
	front, err := c.frontFor(where, d.Sources, targets)
	if err != nil {
		return err
	}
	d.Groups = nil
	for _, t := range targets {
		if !deniedGroupName.MatchString(t.Name) {
			return fmt.Errorf("%s: name %q must be 1-32 of a-z, 0-9 and _ here (it becomes a key of the stored values)", where, t.Name)
		}
		paths, methods, more := single(t.parts(front))
		d.Groups = append(d.Groups, DeniedGroup{Name: t.Name, Paths: paths, Methods: methods, Parts: more})
	}
	return nil
}

func (c *Config) resolveErrorSpike() error {
	e := &c.Checks.EndpointErrorSpike
	if e.Use == nil {
		return nil
	}
	e.GroupOverrides = nil
	for i, r := range e.Use {
		if len(r.Use) == 0 {
			return fmt.Errorf("checks.endpoint_error_spike.endpoints[%d]: use is required (a name listed in checks.endpoint_denied_spike.endpoints)", i)
		}
		for _, name := range r.Use {
			e.GroupOverrides = append(e.GroupOverrides, ErrorGroupOverride{Group: name, MinCount: r.MinCount, Severity: r.Severity})
		}
	}
	return nil
}

func (c *Config) resolveWriteRepeat() error {
	w := &c.Checks.WriteRepeat
	const where = "checks.write_repeat.endpoints"
	if w.Use == nil {
		return nil
	}
	uses := make([]Names, len(w.Use))
	for i, r := range w.Use {
		uses[i] = r.Use
	}
	targets, err := c.resolveRows(where, uses)
	if err != nil {
		return err
	}
	w.Overrides = nil
	for _, t := range targets {
		row := w.Use[t.Row]
		for _, d := range t.Defs {
			// アプリのログのメソッドで当てる (front_methods は使わない)。数えるのは書き込みのメソッドだけ
			var methods []string
			for _, m := range d.Methods {
				if slices.Contains(WriteRepeatMethods, m) {
					methods = append(methods, m)
				}
			}
			if len(d.Methods) > 0 && len(methods) == 0 {
				return fmt.Errorf("%s: %q: methods %v has none of %v (write_repeat counts writes only; the row would never match)", where, t.Name, d.Methods, WriteRepeatMethods)
			}
			for _, p := range d.Paths {
				paths := []string{p}
				if d.AnyExtension {
					paths = append(paths, p+".*")
				}
				for _, p := range paths {
					w.Overrides = append(w.Overrides, WriteRepeatOverride{Path: p, Methods: methods, Exclude: row.Exclude,
						MinCount: row.MinCount, HighCount: row.HighCount, MinSubjects: row.MinSubjects, Subjects: slices.Clone(row.Subjects)})
				}
			}
		}
	}
	return nil
}

// resolveLongActivity は long_activity の行 (書けるのは exclude だけ) を、送り元の単位で数えない口に開く (ADR 0154)。口の当て方は write_repeat と同じ。
func (c *Config) resolveLongActivity() error {
	l := &c.Checks.LongActivity
	const where = "checks.long_activity.endpoints"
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
	l.Excludes = nil
	for _, t := range targets {
		if !l.Use[t.Row].Exclude {
			return fmt.Errorf("%s: %q: a row of long_activity can only exclude an endpoint: write { use: %s, exclude: true }", where, t.Name, t.Name)
		}
		for _, d := range t.Defs {
			var methods []string
			for _, m := range d.Methods {
				if slices.Contains(WriteRepeatMethods, m) {
					methods = append(methods, m)
				}
			}
			if len(d.Methods) > 0 && len(methods) == 0 {
				return fmt.Errorf("%s: %q: methods %v has none of %v (long_activity counts writes only; the row would never match)", where, t.Name, d.Methods, WriteRepeatMethods)
			}
			for _, p := range d.Paths {
				paths := []string{p}
				if d.AnyExtension {
					paths = append(paths, p+".*")
				}
				for _, p := range paths {
					l.Excludes = append(l.Excludes, WriteRepeatOverride{Path: p, Methods: methods, Exclude: true})
				}
			}
		}
	}
	return nil
}

// postPaths は、WAF のログの POST だけを数える検査のパス (口のメソッドに、WAF で見える POST が要る)。
func postPaths(where string, targets []RowTarget) ([]string, error) {
	return frontPaths(where, targets, "POST")
}

// frontPaths は、WAF のログのメソッド 1 つだけを数える検査のパス。
func frontPaths(where string, targets []RowTarget, method string) ([]string, error) {
	var out []string
	for _, t := range targets {
		for _, d := range t.Defs {
			if m := d.MethodsSeen(true); len(m) > 0 && !slices.Contains(m, method) {
				hint := ""
				if method == "POST" {
					hint = " (add front_methods: [POST] if the form is sent with POST and _method)"
				}
				return nil, fmt.Errorf("%s: %q: this check counts %s in the WAF log, but the endpoint matches %v there%s", where, t.Name, method, m, hint)
			}
			if d.AnyExtension {
				return nil, fmt.Errorf("%s: %q: any_extension cannot be used by this check", where, t.Name)
			}
			for _, p := range d.Paths {
				if !slices.Contains(out, p) {
					out = append(out, p)
				}
			}
		}
	}
	return out, nil
}

func (c *Config) resolveSignup() error {
	sb := &c.Checks.SignupBurst
	if sb.Use != nil {
		const where = "checks.signup_burst.endpoints"
		targets, err := c.resolveRows(where, useRows(sb.Use))
		if err != nil {
			return err
		}
		front, err := c.frontFor(where, sb.PathSources, targets)
		if err != nil {
			return err
		}
		sb.Paths, sb.Methods = nil, nil
		for i, t := range targets {
			methods, paths, err := t.flatten(front)
			if err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			if len(methods) == 0 {
				return fmt.Errorf("%s: %q: methods is required for this check", where, t.Name)
			}
			if i > 0 && !sameMethodSet(sb.Methods, methods) {
				return fmt.Errorf("%s: %q: signup_burst has one set of methods for all rows (got %v and %v)", where, t.Name, sb.Methods, methods)
			}
			sb.Methods = methods
			sb.Paths = append(sb.Paths, paths...)
		}
	}
	sw := &c.Checks.SignupWAF
	if sw.Use != nil {
		const where = "checks.signup_waf.endpoints"
		targets, err := c.resolveRows(where, useRows(sw.Use))
		if err != nil {
			return err
		}
		if sw.CreationPaths, err = postPaths(where, targets); err != nil {
			return err
		}
	}
	return nil
}

func (c *Config) resolveLogin() error {
	lb := &c.Checks.LoginBruteforce
	const where = "checks.login_bruteforce.endpoints"
	ids := c.httpAccessSources()
	// 決定 (ADR 0153): 既定のパスを持たない (ADR 0014)。書かなければ sign-in を数えず、login_bruteforce は判定しない (Disabled)
	if lb.Use == nil {
		return nil
	}
	targets, err := c.resolveRows(where, useRows(lb.Use))
	if err != nil {
		return err
	}
	front, err := c.frontFor(where, ids, targets)
	if err != nil {
		return err
	}
	lb.Paths, lb.Methods = nil, nil
	for i, t := range targets {
		methods, paths, err := t.flatten(front)
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if len(methods) == 0 {
			return fmt.Errorf("%s: %q: methods is required for this check", where, t.Name)
		}
		if i > 0 && !sameMethodSet(lb.Methods, methods) {
			return fmt.Errorf("%s: %q: login_bruteforce has one set of methods for all rows (got %v and %v)", where, t.Name, lb.Methods, methods)
		}
		for _, p := range paths {
			if strings.ContainsAny(p, "*:") {
				return fmt.Errorf("%s: %q: path %q must be written out (login_bruteforce compares the whole path exactly; no *, ** or :id)", where, t.Name, p)
			}
		}
		lb.Methods = methods
		lb.Paths = append(lb.Paths, paths...)
	}
	return nil
}

func (c *Config) resolveLoginWAF() error {
	l := &c.Checks.LoginWAFRisk
	if l.Use != nil {
		const where = "checks.login_waf_risk.endpoints"
		targets, err := c.resolveRows(where, useRows(l.Use))
		if err != nil {
			return err
		}
		if l.LoginPaths, err = postPaths(where, targets); err != nil {
			return err
		}
	}
	for _, k := range []struct {
		kind string
		rows []LoginWAFRow
		out  *[]LoginWAFEntry
	}{{"account_update", l.WAFUse.AccountUpdate, &l.WAFPaths.AccountUpdate}, {"account_change", l.WAFUse.AccountChange, &l.WAFPaths.AccountChange},
		{"withdraw", l.WAFUse.Withdraw, &l.WAFPaths.Withdraw}, {"email_confirm", l.WAFUse.EmailConfirm, &l.WAFPaths.EmailConfirm}} {
		if k.rows == nil {
			continue
		}
		where := "checks.login_waf_risk.waf_paths." + k.kind
		uses := make([]Names, len(k.rows))
		for i, r := range k.rows {
			uses[i] = r.Use
		}
		targets, err := c.resolveRows(where, uses)
		if err != nil {
			return err
		}
		*k.out = nil
		for _, t := range targets {
			eps, err := t.entries(true, false)
			if err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			for _, e := range eps {
				*k.out = append(*k.out, LoginWAFEntry{Endpoint: e, UserInPath: k.rows[t.Row].UserInPath})
			}
		}
	}
	return nil
}

func (c *Config) resolveUserWatch() error {
	u := &c.Checks.UserWatch
	const where = "checks.user_watch.waf_actions"
	if u.WAFUse == nil {
		return nil
	}
	uses := make([]Names, len(u.WAFUse))
	for i, r := range u.WAFUse {
		uses[i] = r.Use
	}
	targets, err := c.resolveRows(where, uses)
	if err != nil {
		return err
	}
	u.WAFActions = nil
	for _, t := range targets {
		if !userWatchActionName.MatchString(t.Name) {
			return fmt.Errorf("%s: name %q must be 1-32 of a-z and _ here (it becomes a column of the query)", where, t.Name)
		}
		eps, err := t.entries(true, false)
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		u.WAFActions = append(u.WAFActions, UserWatchWAFAction{Name: t.Name, Entries: eps, MaxTotal: u.WAFUse[t.Row].MaxTotal})
	}
	return nil
}

func (c *Config) resolveCollateral() error {
	w := &c.Checks.WAFCollateral
	const where = "checks.waf_collateral.endpoints"
	if w.Use == nil {
		return nil
	}
	uses := make([]Names, len(w.Use))
	for i, r := range w.Use {
		uses[i] = r.Use
	}
	targets, err := c.resolveRows(where, uses)
	if err != nil {
		return err
	}
	w.Endpoints = nil
	for _, t := range targets {
		eps, err := t.entries(true, false)
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		// 決定 (ADR 0153): この検査は名前ごとに入口 1 つ (時の値の key と報告の Key が名前)。パスやメソッドの組が 2 つ以上の口・束は、口を分けて行を分ける
		if len(eps) != 1 || eps[0].AnyExtension {
			return fmt.Errorf("%s: %q: this check needs an endpoint with one path and one set of methods, without any_extension (define one endpoint per path and list each as a row)", where, t.Name)
		}
		w.Endpoints = append(w.Endpoints, WAFCollateralEndpoint{Name: t.Name, Method: eps[0].Method, Methods: eps[0].Methods, Path: eps[0].Path, Severity: w.Use[t.Row].Severity})
	}
	return nil
}

func (c *Config) resolveInactive() error {
	u := &c.Checks.UserInactiveAccess
	// flow の段: 申し込みとリンクは、広げると本人の形が増えて見逃すので、メソッド 1 つずつ・拡張子は落とさない (内部の検査が any_extension を断る)
	for _, s := range []struct {
		name   string
		rows   []UseRow
		out    *[]Endpoint
		single bool
	}{{"request", u.Flow.RequestUse, &u.Flow.Request, true}, {"link", u.Flow.LinkUse, &u.Flow.Link, true}, {"update", u.Flow.UpdateUse, &u.Flow.Update, false}} {
		if s.rows == nil {
			continue
		}
		where := "checks.user_inactive_access.flow." + s.name
		eps, err := c.resolveEntries(where, useRows(s.rows), u.Flow.Sources, s.single)
		if err != nil {
			return err
		}
		*s.out = eps
	}
	a := &u.AfterReset
	for i, k := range []struct {
		rows []UseRow
		out  *[]Endpoint
	}{{a.OutboundUse, &a.Outbound}, {a.EmailChangeUse, &a.EmailChange}, {a.PasswordChangeUse, &a.PasswordChange}, {a.LinkChangeUse, &a.LinkChange},
		{a.AccountUpdateUse, &a.AccountUpdate}, {a.PayoutChangeUse, &a.PayoutChange}, {a.AccountCloseUse, &a.AccountClose}} {
		if k.rows == nil {
			continue
		}
		where := "checks.user_inactive_access.after_reset." + AfterResetKinds[i]
		eps, err := c.resolveEntries(where, useRows(k.rows), c.activitySourceIDs(), false)
		if err != nil {
			return err
		}
		*k.out = eps
	}
	if u.ExemptUse != nil {
		const where = "checks.user_inactive_access.passed_exempt"
		uses := make([]Names, len(u.ExemptUse))
		for i, r := range u.ExemptUse {
			uses[i] = r.Use
		}
		targets, err := c.resolveRows(where, uses)
		if err != nil {
			return err
		}
		front, err := c.frontFor(where, c.activitySourceIDs(), targets)
		if err != nil {
			return err
		}
		u.PassedExempt = nil
		for _, t := range targets {
			eps, err := t.entries(front, true)
			if err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
			for _, e := range eps {
				if e.AnyExtension {
					return fmt.Errorf("%s: %q: any_extension cannot be used here (matching more would hide a request that should count)", where, t.Name)
				}
				u.PassedExempt = append(u.PassedExempt, PassedExempt{States: slices.Clone(u.ExemptUse[t.Row].States), Method: e.Method, Path: e.Path})
			}
		}
	}
	return nil
}

// resolveEntries は、上書きの無い行を、入口の並びに開く。
func (c *Config) resolveEntries(where string, uses []Names, sources []string, single bool) ([]Endpoint, error) {
	targets, err := c.resolveRows(where, uses)
	if err != nil {
		return nil, err
	}
	front, err := c.frontFor(where, sources, targets)
	if err != nil {
		return nil, err
	}
	var out []Endpoint
	for _, t := range targets {
		eps, err := t.entries(front, single)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		out = append(out, eps...)
	}
	return out, nil
}

// activitySourceIDs は、クエリ A (user_activity) を流しうるソースの id (after_reset と passed_exempt を当てるログ)。
func (c *Config) activitySourceIDs() []string {
	ch := c.Checks
	var out []string
	for _, l := range [][]string{ch.UserInactiveAccess.Sources, ch.UserMultiSource.Sources, ch.TrapHit.Sources} {
		for _, id := range l {
			if !slices.Contains(out, id) {
				out = append(out, id)
			}
		}
	}
	return out
}
