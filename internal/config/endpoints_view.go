package config

import (
	"reflect"
	"slices"
	"strings"
)

// config show endpoints --format json のスキーマの名前と版 (ADR 0054・0153)。名前は `arata schema <名前>` の名前。
const (
	EndpointsViewSchema        = "arata-config-endpoints"
	EndpointsViewSchemaVersion = 1
)

// 値を書いた場所 (RowValue.Origin)。
const (
	OriginEndpointRow = "endpoint" // 口の名前を書いた行
	OriginGroupRow    = "group"    // 束の名前を書いた行
)

// どの行にも書いていない口の扱い (CheckRows.Unlisted)。
const (
	UnlistedCheckValues = "check_values" // 検査の値 (checks: か既定) で数える
	UnlistedNotCounted  = "not_counted"  // その検査は数えない (見ない)
)

// endpointRowSet は、検査の行の並び 1 つを開いた結果。
type endpointRowSet struct {
	where   string
	targets []RowTarget
}

// EndpointsView は、名前付きの口と、検査ごとの行・最終の値・値を書いた場所 (`arata config show endpoints`。ADR 0153)。
type EndpointsView struct {
	// Schema と SchemaVersion はスキーマの名前と版 (ADR 0054)。
	Schema        string         `json:"schema" jsonschema:"const=arata-config-endpoints"`
	SchemaVersion int            `json:"schema_version" jsonschema:"const=1"`
	Endpoints     []EndpointInfo `json:"endpoints" desc:"口 (設定の endpoints:)。名前の順"`
	Groups        []GroupInfo    `json:"groups" desc:"束 (設定の endpoint_groups:)。名前の順"`
	Checks        []CheckRows    `json:"checks" desc:"口の行を書いた場所 (検査の項目) ごとの、行と最終の値。設定を読む順"`
	CheckSources  []CheckSources `json:"check_sources" desc:"口を引く検査ごとの、読むソース。ソースは何を出せるか (yields) だけを書き、どのソースを読むかは検査が決める (sources か、自動)。読むソースの無い検査は出さない"`
}

// CheckSources は、検査 1 つが読むソース (ADR 0154)。
type CheckSources struct {
	Check   string       `json:"check"`
	Auto    bool         `json:"auto" desc:"検査に sources を書いていず、出す種類から自動で選ばれたか (false なら、検査の sources などに書いたソース)"`
	Sources []SourceRead `json:"sources" desc:"読むソース (設定に書いた順)"`
}

// SourceRead は、読むソース 1 つと、そのソースが出す記録の種類。
type SourceRead struct {
	ID     string   `json:"id"`
	Yields []string `json:"yields" desc:"ソースが出す記録の種類 (sources[].yields と、ユーザー ID を読む http_access のソースの http_user)。1 つなら、その種類だけを出す"`
}

// checkSources は、口を引く検査ごとの、読むソース。
func (c *Config) checkSources() []CheckSources {
	byID := map[string]Source{}
	for _, s := range c.Sources {
		byID[s.ID] = s
	}
	ch := c.Checks
	type entry struct {
		check string
		ids   []string
		auto  bool
	}
	abuse := entry{"endpoint_abuse", ch.EndpointAbuse.Sources, false}
	if len(abuse.ids) == 0 && len(ch.EndpointAbuse.Endpoints) > 0 {
		abuse.ids, abuse.auto = c.httpAccessSources(), true
	}
	login := entry{check: "login_bruteforce"}
	if len(ch.LoginBruteforce.Paths) > 0 {
		login.ids, login.auto = c.httpAccessSources(), true
	}
	watch := entry{check: "user_watch"}
	if ch.UserWatch.Enabled() {
		watch.ids, watch.auto = c.UserWatchSources(), true
	}
	queryIDs := entry{check: "user_id_enumeration"}
	if ch.UserIDEnumeration.CountsQueryIDs() {
		queryIDs.ids, queryIDs.auto = ch.SignupWAF.Sources, true
	}
	var errorSpike []string
	if len(ch.EndpointErrorSpike.ErrorStatuses) > 0 {
		errorSpike = ch.EndpointDeniedSpike.Sources
	}
	signup := slices.Clone(ch.SignupBurst.Sources)
	for _, id := range ch.SignupBurst.PathSources {
		if !slices.Contains(signup, id) {
			signup = append(signup, id)
		}
	}
	// login_waf_risk は、signup_waf のソース (WAF のログ) と、利用者の要求を読むソース (クエリ A) を読む。waf_collateral は時の単位で読む WAF のログ
	loginWAF := entry{check: "login_waf_risk"}
	if ch.LoginWAFRisk.Enabled() {
		loginWAF.ids, loginWAF.auto = slices.Clone(ch.SignupWAF.Sources), true
		for _, s := range c.Sources {
			if ch.ActivitySource(s.ID) && !slices.Contains(loginWAF.ids, s.ID) {
				loginWAF.ids = append(loginWAF.ids, s.ID)
			}
		}
	}
	collateral := entry{check: "waf_collateral"}
	if ch.WAFCollateral.Enabled() {
		collateral.ids, collateral.auto = c.HourlyWAFSources(), true
	}
	expect := entry{check: "waf_rule_expect"}
	if slices.ContainsFunc(ch.WAFRuleExpect.Rules, func(r WAFRuleExpectRule) bool { return len(r.MayStop.Entries) > 0 }) ||
		slices.ContainsFunc(ch.WAFRuleExpect.MustStop, func(r WAFRuleExpectMustRow) bool { return len(r.Match.Entries) > 0 }) {
		expect.ids, expect.auto = c.HourlyWAFSources(), true
	}
	out := []CheckSources{}
	for _, e := range []entry{abuse, {"endpoint_denied_spike", ch.EndpointDeniedSpike.Sources, false}, {"endpoint_error_spike", errorSpike, false},
		{"write_repeat", ch.WriteRepeat.Sources, false}, {"long_activity", ch.LongActivity.Sources, false}, {"login_followup", ch.LoginFollowup.Sources, false}, {"payment_probe", ch.PaymentProbe.Sources, false}, {"action_surge", ch.ActionSurge.Sources, false}, {"new_account_activity", ch.NewAccountActivity.Sources, false}, {"page_harvest", ch.PageHarvest.Sources, false}, {"signup_burst", signup, false},
		{"signup_waf", ch.SignupWAF.Sources, false}, login, loginWAF, collateral, expect, {"user_inactive_access", ch.UserInactiveAccess.Sources, false}, watch, queryIDs} {
		if len(e.ids) == 0 {
			continue
		}
		cs := CheckSources{Check: e.check, Auto: e.auto, Sources: []SourceRead{}}
		for _, id := range e.ids {
			s := byID[id]
			y := []string{}
			if s.Yields != "" {
				y = append(y, s.Yields)
			}
			if s.Yields == YieldsHTTPAccess && s.UserIDFrom() != UserIDFromNone {
				y = append(y, YieldsHTTPUser)
			}
			cs.Sources = append(cs.Sources, SourceRead{ID: id, Yields: y})
		}
		out = append(out, cs)
	}
	return out
}

// EndpointInfo は口 1 つ。
type EndpointInfo struct {
	Name   string            `json:"name"`
	Defs   []EndpointDefView `json:"defs" desc:"口の定義 (設定に書いたまま)"`
	Groups []string          `json:"groups" desc:"この口が入っている束"`
	Uses   []EndpointUse     `json:"uses" desc:"この口が当たる行 (場所ごとに 1 つ。上から最初に当たる行)。どの行にも当たらない場所は checks[].unlisted_endpoints に出る"`
}

// EndpointDefView は口の定義 1 つ。
type EndpointDefView struct {
	Methods      []string `json:"methods" desc:"アプリのログに出るメソッド。空ならメソッドを問わない"`
	FrontMethods []string `json:"front_methods,omitempty" desc:"アプリの手前のログ (nginx・ALB・WAF) で見えるメソッド (methods に足して当てる)"`
	Paths        []string `json:"paths"`
	AnyExtension bool     `json:"any_extension,omitempty"`
}

// EndpointUse は、口が当たる行 1 つ。
type EndpointUse struct {
	Check  string     `json:"check"`
	Where  string     `json:"where" desc:"行を書いた設定の場所 (例 checks.write_repeat.endpoints)"`
	Row    string     `json:"row" desc:"行に書いた名前 (この口か、この口の入った束)"`
	Values []RowValue `json:"values" desc:"この口に効く値"`
	ByPath bool       `json:"by_path,omitempty" desc:"行に名前は書いていないが、この口のパスとメソッドが、行の口 (広い口) に丸ごと入る (rows[].covers)"`
}

// GroupInfo は束 1 つ。
type GroupInfo struct {
	Name    string   `json:"name"`
	Members []string `json:"members" desc:"束の口 (設定に書いた順)"`
}

// CheckRows は、口の行を書いた場所 1 つ。
type CheckRows struct {
	Check             string    `json:"check"`
	Where             string    `json:"where" desc:"行を書いた設定の場所 (例 checks.write_repeat.endpoints)"`
	Rows              []RowView `json:"rows" desc:"行 (設定に書いた順。1 つの要求は、上から最初に当たった 1 行だけ)。use に名前を並べた行は、名前ごとに 1 つ"`
	Unlisted          string    `json:"unlisted" jsonschema:"enum=check_values|not_counted" desc:"どの行にも当たらない要求の扱い。check_values = 検査の値 (checks: か既定) で数える、not_counted = この検査は数えない"`
	UnlistedEndpoints []string  `json:"unlisted_endpoints" desc:"どの行にも書いていず、行の口に丸ごと入るとも言い切れない口 (名前の順)。扱いは unlisted。パスの一部が広い行に当たることはある (行はパスで当てる)"`
}

// RowView は行 1 つ (行に書いた名前 1 つ)。
type RowView struct {
	Name    string     `json:"name" desc:"行に書いた名前 (口か束)。貯めた値の鍵と表示に使う"`
	Kind    string     `json:"kind" jsonschema:"enum=endpoint|group"`
	Members []string   `json:"members" desc:"この行で当てる口 (束なら、上の行で使った口を除いた残り)"`
	Values  []RowValue `json:"values" desc:"この行に効く値 (行に書ける項目だけ)"`
	Covers  []string   `json:"covers" desc:"行に名前は書いていないが、パスとメソッドがこの行の口に丸ごと入る口 (全部に当たる口を最後の行に置いたときなど)。言い切れる形 (同じ書き方、<決まった文字>/** の下) だけを出す。一部だけ重なる口は出ない"`
}

// RowValue は行に効く値 1 つと、書いた場所。
type RowValue struct {
	Key    string `json:"key"`
	Value  any    `json:"value"`
	Origin string `json:"origin" jsonschema:"enum=endpoint|group|checks|default" desc:"値を書いた場所。endpoint = 口の名前を書いた行、group = 束の名前を書いた行、checks = 検査の値 (checks: に書いた値)、default = 検査の既定値"`
}

// rowsAt は、場所 where の行の並び (上書きを書ける行だけ。書けない行は無効な値)。
func (c *Config) rowsAt(where string) reflect.Value {
	ch := &c.Checks
	var rows any
	switch where {
	case "checks.endpoint_abuse.endpoints":
		rows = ch.EndpointAbuse.Use
	case "checks.endpoint_error_spike.endpoints":
		rows = ch.EndpointErrorSpike.Use
	case "checks.write_repeat.endpoints":
		rows = ch.WriteRepeat.Use
	case "checks.long_activity.endpoints":
		rows = ch.LongActivity.Use
	case "checks.login_followup.light":
		rows = ch.LoginFollowup.Use
	case "checks.payment_probe.flows.register", "checks.payment_probe.flows.complete":
		rows = ch.PaymentProbe.Flows
	case "checks.payment_probe.repeats":
		rows = ch.PaymentProbe.Repeats
	case "checks.payment_probe.direct":
		rows = ch.PaymentProbe.Direct
	case "checks.action_surge.actions":
		rows = ch.ActionSurge.Actions
	case "checks.new_account_activity.actions":
		rows = ch.NewAccountActivity.Actions
	case "checks.user_watch.waf_actions":
		rows = ch.UserWatch.WAFUse
	case "checks.user_id_enumeration.query_ids":
		rows = ch.UserIDEnumeration.QueryIDs
	case "checks.waf_collateral.endpoints":
		rows = ch.WAFCollateral.Use
	case "checks.user_inactive_access.passed_exempt":
		rows = ch.UserInactiveAccess.ExemptUse
	case "checks.login_waf_risk.waf_paths.account_update":
		rows = ch.LoginWAFRisk.WAFUse.AccountUpdate
	case "checks.login_waf_risk.waf_paths.account_change":
		rows = ch.LoginWAFRisk.WAFUse.AccountChange
	case "checks.login_waf_risk.waf_paths.withdraw":
		rows = ch.LoginWAFRisk.WAFUse.Withdraw
	case "checks.login_waf_risk.waf_paths.email_confirm":
		rows = ch.LoginWAFRisk.WAFUse.EmailConfirm
	default:
		return reflect.Value{}
	}
	return reflect.ValueOf(rows)
}

// EndpointsView は、設定の口と、検査ごとの行・最終の値を返す (Load した設定で呼ぶ)。
func (c *Config) EndpointsView() EndpointsView {
	v := EndpointsView{Schema: EndpointsViewSchema, SchemaVersion: EndpointsViewSchemaVersion, Endpoints: []EndpointInfo{}, Groups: []GroupInfo{}, Checks: []CheckRows{}, CheckSources: c.checkSources()}
	params := map[string]Param{}
	for _, p := range c.ParamsFor("") {
		params[p.Check+"."+p.Key] = p
	}
	sets := slices.Clone(c.endpointRows)
	// endpoint_error_spike の行は endpoint_denied_spike の行の名前を引く (口を自分では開かない)。同じ形にそろえて出す
	if e := c.Checks.EndpointErrorSpike; e.Use != nil {
		set := endpointRowSet{where: "checks.endpoint_error_spike.endpoints"}
		for i, r := range e.Use {
			for _, name := range r.Use {
				t := RowTarget{Name: name, Row: i}
				for _, s := range c.endpointRows {
					for _, d := range s.targets {
						if s.where == "checks.endpoint_denied_spike.endpoints" && d.Name == name {
							t.Group, t.Members = d.Group, d.Members
						}
					}
				}
				set.targets = append(set.targets, t)
			}
		}
		sets = append(sets, set)
	}
	uses := map[string][]EndpointUse{}
	for _, s := range sets {
		check := strings.Split(s.where, ".")[1]
		cr := CheckRows{Check: check, Where: s.where, Rows: []RowView{}, Unlisted: UnlistedNotCounted, UnlistedEndpoints: []string{}}
		// 決定 (ADR 0153): 行に書いていない口も数えるのは write_repeat だけ (全部の書き込みを数え、行は既定と違う口だけ)。ほかの検査は、行に書いた口だけを見る
		if s.where == "checks.write_repeat.endpoints" || s.where == "checks.long_activity.endpoints" {
			cr.Unlisted = UnlistedCheckValues
		}
		rows := c.rowsAt(s.where)
		listed := map[string]bool{}
		for _, t := range s.targets {
			rv := RowView{Name: t.Name, Kind: OriginEndpointRow, Members: append([]string{}, t.Members...), Values: []RowValue{}, Covers: []string{}}
			if t.Group {
				rv.Kind = OriginGroupRow
			}
			if rows.IsValid() && t.Row < rows.Len() {
				rv.Values = rowValues(rows.Index(t.Row), rv.Kind, check, params)
			}
			cr.Rows = append(cr.Rows, rv)
			for _, m := range t.Members {
				listed[m] = true
				uses[m] = append(uses[m], EndpointUse{Check: check, Where: s.where, Row: t.Name, Values: rv.Values})
			}
		}
		for _, name := range sortedKeys(c.Endpoints) {
			if listed[name] {
				continue
			}
			// 名前は書いていないが、パスが丸ごと行の口に入る口 (上から最初の行)
			if by, ok := hiddenBy(s.targets, RowTarget{Defs: c.Endpoints[name]}); ok && len(by.Defs) > 0 {
				for i := range cr.Rows {
					if cr.Rows[i].Name == by.Name {
						cr.Rows[i].Covers = append(cr.Rows[i].Covers, name)
						uses[name] = append(uses[name], EndpointUse{Check: check, Where: s.where, Row: by.Name, Values: cr.Rows[i].Values, ByPath: true})
					}
				}
				continue
			}
			cr.UnlistedEndpoints = append(cr.UnlistedEndpoints, name)
		}
		v.Checks = append(v.Checks, cr)
	}
	for _, name := range sortedKeys(c.Endpoints) {
		e := EndpointInfo{Name: name, Defs: []EndpointDefView{}, Groups: []string{}, Uses: uses[name]}
		if e.Uses == nil {
			e.Uses = []EndpointUse{}
		}
		for _, d := range c.Endpoints[name] {
			e.Defs = append(e.Defs, EndpointDefView{Methods: append([]string{}, d.Methods...), FrontMethods: d.FrontMethods, Paths: append([]string{}, d.Paths...), AnyExtension: d.AnyExtension})
		}
		for _, g := range sortedKeys(c.EndpointGroups) {
			if slices.Contains(c.EndpointGroups[g], name) {
				e.Groups = append(e.Groups, g)
			}
		}
		v.Endpoints = append(v.Endpoints, e)
	}
	for _, g := range sortedKeys(c.EndpointGroups) {
		v.Groups = append(v.Groups, GroupInfo{Name: g, Members: append([]string{}, c.EndpointGroups[g]...)})
	}
	return v
}

// rowValues は、行 row に効く値。行に書いた項目は行 (kind = endpoint か group)、書いていない項目は、同じ名前の検査の値 (checks: か既定)。
// 行にしか無い項目 (exclude など) は、書いたときだけ出す。
func rowValues(row reflect.Value, kind, check string, params map[string]Param) []RowValue {
	out := []RowValue{}
	for i := 0; i < row.NumField(); i++ {
		key := yamlName(row.Type().Field(i))
		if key == "" || key == "-" || key == "use" {
			continue
		}
		f := row.Field(i)
		if !f.IsZero() {
			if f.Kind() == reflect.Pointer {
				f = f.Elem()
			}
			out = append(out, RowValue{Key: key, Value: f.Interface(), Origin: kind})
		} else if p, ok := params[check+"."+key]; ok {
			out = append(out, RowValue{Key: key, Value: p.Value, Origin: p.Origin})
		}
	}
	return out
}
