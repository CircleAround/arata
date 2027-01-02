package checks

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/CircleAround/arata/internal/record"
)

// Evidence は finding の 1 回の観測の「証拠」(ADR 0103 の 1 節)。重大度・名前付きの文字列の集合・名前付きの整数の段からなる。
//
// 決まり:
//   - 量そのもの (件数・IP の数) は入れない。回ごとに増えて「増えた」が毎回起きるため。段 (閾値の何段目か)・最後の記録の時刻・成功の有無だけ
//   - 「覆われている」(CoveredBy) は、重大度が重くなく、どの集合も部分集合で、どの段も前の値以下 (前に無い段は覆われない)
//   - 集合は maxEvidenceMembers で切り詰め、切り詰めたら Truncated を立てる。切り詰めた証拠は何にも覆われない (見落とさない向き)
//   - 文字列にする (String) ときは、集合を並べて重複を除き、名前の順に出す。同じ証拠は同じ文字列になる
type Evidence struct {
	Sev       string              `json:"sev"`
	Sets      map[string][]string `json:"sets,omitempty"`
	Levels    map[string]int64    `json:"levels,omitempty"`
	Truncated bool                `json:"truncated,omitempty"`
}

// maxEvidenceMembers は 1 つの集合に持つ数の上限。
const maxEvidenceMembers = 256

// maxEvidenceMemberLen は集合の 1 つの値の長さの上限 (超えたら切る。ログ由来の長い値でストアを膨らませない)。
const maxEvidenceMemberLen = 200

// normalize は集合を並べて重複と空を除き、長すぎる値を切り、上限で切り詰めた複製を返す。空の集合・段は除く。
func (e Evidence) normalize() Evidence {
	out := Evidence{Sev: e.Sev, Truncated: e.Truncated}
	for name, l := range e.Sets {
		seen := map[string]bool{}
		var vs []string
		for _, v := range l {
			// JSON は正規でない UTF-8 を置き換えるので、並べる前にそろえる (読み直しても同じ並び。ファズで見つけた)。
			// そろえた後に、文字の境目で上限の長さに切る
			v = strings.ToValidUTF8(v, "\uFFFD")
			if len(v) > maxEvidenceMemberLen {
				cut := maxEvidenceMemberLen
				for cut > 0 && !utf8.RuneStart(v[cut]) {
					cut--
				}
				v = v[:cut]
			}
			if v == "" || seen[v] {
				continue
			}
			seen[v] = true
			vs = append(vs, v)
		}
		if len(vs) == 0 {
			continue
		}
		sort.Strings(vs)
		if len(vs) > maxEvidenceMembers {
			vs, out.Truncated = vs[:maxEvidenceMembers], true
		}
		if out.Sets == nil {
			out.Sets = map[string][]string{}
		}
		out.Sets[name] = vs
	}
	for name, v := range e.Levels {
		if out.Levels == nil {
			out.Levels = map[string]int64{}
		}
		out.Levels[name] = v
	}
	return out
}

// String は正規の JSON (ストアに書く形)。
func (e Evidence) String() string {
	b, err := json.Marshal(e.normalize())
	if err != nil {
		return ""
	}
	return string(b)
}

// ParseEvidence はストアの文字列を読む。空・壊れた値は ok=false (証拠なし。何も覆わない)。
func ParseEvidence(s string) (Evidence, bool) {
	if s == "" {
		return Evidence{}, false
	}
	var e Evidence
	if err := json.Unmarshal([]byte(s), &e); err != nil {
		return Evidence{}, false
	}
	return e.normalize(), true
}

// CoveredBy は e が p に覆われているか (p が nil なら覆われない)。
func (e Evidence) CoveredBy(p *Evidence) bool {
	if p == nil || e.Truncated || p.Truncated {
		return false
	}
	if Severity(e.Sev).Rank() > Severity(p.Sev).Rank() {
		return false
	}
	for name, l := range e.Sets {
		have := p.Sets[name]
		for _, v := range l {
			if !slices.Contains(have, v) {
				return false
			}
		}
	}
	for name, v := range e.Levels {
		pv, ok := p.Levels[name]
		if !ok || v > pv {
			return false
		}
	}
	return true
}

// Union は e と o の和 (重い重大度、集合の和、段の大きいほう)。
func (e Evidence) Union(o Evidence) Evidence {
	out := Evidence{Sev: e.Sev, Truncated: e.Truncated || o.Truncated, Sets: map[string][]string{}, Levels: map[string]int64{}}
	if Severity(o.Sev).Rank() > Severity(e.Sev).Rank() {
		out.Sev = o.Sev
	}
	for _, src := range []Evidence{e, o} {
		for name, l := range src.Sets {
			out.Sets[name] = append(out.Sets[name], l...)
		}
		for name, v := range src.Levels {
			if cur, ok := out.Levels[name]; !ok || v > cur {
				out.Levels[name] = v
			}
		}
	}
	return out.normalize()
}

// NewAgainst は e のうち p に無い部分 (data の new_evidence に載せる形)。重い重大度・p に無い集合の値・p より大きい段。
// p が nil なら e 全体。
func (e Evidence) NewAgainst(p *Evidence) map[string]any {
	if p == nil {
		p = &Evidence{}
	}
	out := map[string]any{}
	if Severity(e.Sev).Rank() > Severity(p.Sev).Rank() {
		out["severity"] = e.Sev
	}
	sets := map[string][]string{}
	for _, name := range slices.Sorted(maps.Keys(e.Sets)) {
		for _, v := range e.Sets[name] {
			if !slices.Contains(p.Sets[name], v) {
				sets[name] = append(sets[name], v)
			}
		}
	}
	if len(sets) > 0 {
		out["sets"] = sets
	}
	levels := map[string]int64{}
	for name, v := range e.Levels {
		if pv, ok := p.Levels[name]; !ok || v > pv {
			levels[name] = v
		}
	}
	if len(levels) > 0 {
		out["levels"] = levels
	}
	if e.Truncated {
		out["truncated"] = true
	}
	return out
}

// evidenceSpec はチェックごとの証拠の作り方 (ADR 0103 の 1 節の表)。
type evidenceSpec struct {
	// names は extra が足す集合と段の名前 (playbook の「片付け」の証拠の文に書く。テストが突き合わせる)。
	names []string
	// noFingerprint は Fingerprint の部分を集合に入れない (Fingerprint が回の窓に依る要約を含むチェック)。
	noFingerprint bool
	// extra は data から集合と段を足す。
	extra func(d map[string]any, e *Evidence)
}

var evidenceSpecs = map[string]evidenceSpec{
	// 時・その時の広い送り元 (中継をまとめたときは事業者の 1 つ。ADR 0104)・critical の理由 (ADR 0099)
	"user_multi_source": {names: []string{"hours", "sources", "reasons"}, noFingerprint: true, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "hours", evStr(d, "hour"))
		_, grouped := d["relay_sources"]
		for _, s := range evMaps(d["sources"]) {
			if r, ok := s["relay"].(map[string]any); ok && grouped {
				if p := evStr(r, "provider"); p != "" {
					addSet(e, "sources", "relay:"+p)
					continue
				}
			}
			addSet(e, "sources", evStr(s, "wide"))
		}
		// 重大度を決めた窓は、見出しの窓と違うことがある (隠れた時間。ADR 0129 の 4 節)
		if o, ok := d["origin"].(map[string]any); ok {
			addSet(e, "hours", evStr(o, "hour"))
			addSet(e, "sources", evStrings(o["sources"])...)
		}
		addSet(e, "reasons", evStrings(d["reasons"])...)
	}},
	// state・印 (R・N・D・X・S)・送り元・X の理由。通ったか (すべて拒まれた 0 / 通った 1。ADR 0098)
	"user_inactive_access": {names: []string{"states", "signals", "sources", "x_reasons", "shapes", "passed"}, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "states", evStrings(d["states"])...)
		addSet(e, "states", evStr(d, "state"))
		addSet(e, "signals", evStrings(d["signals"])...)
		addSet(e, "sources", evStr(d, "first_ip"), evStr(d, "reset_ip"), evStr(d, "use_ip"))
		addSet(e, "x_reasons", evStrings(d["x_reasons"])...)
		// 取り合いの見方の形 (ADR 0150)。同じ重さのまま別の形が足されたら、片付けた後でも知らせ直す
		if ct, ok := d["contention"].(map[string]any); ok {
			addSet(e, "shapes", evStrings(ct["shapes"])...)
		}
		if n, ok := evNum(d["passed"]); ok {
			setLevel(e, "passed", min(n, 1))
		}
	}},
	// 当たった罠・種類・結果・利用者の ID (ADR 0106 の 6 節)。数 (lock・record) は入れない
	"trap_hit": {names: []string{"names", "kinds", "results", "ids"}, extra: func(d map[string]any, e *Evidence) {
		for _, k := range []string{"names", "kinds", "results", "ids"} {
			addSet(e, k, evStrings(d[k])...)
		}
	}},
	// 凍結の急増は平常帯を超えた時、API の鍵は凍結のあった時と、日の数がしきい値の何段目か (ADR 0106 の 6 節)。数は入れない
	// ラベルの急増は平常帯を超えた時 (ADR 0106 の 6 節)
	// 付いていた危険のラベルと後の動きの印 (ADR 0106 の 5 節の表)。Fingerprint の部分と同じものなので、集合に二重に入れない
	"signup_waf_risk": {names: []string{"labels", "later"}, noFingerprint: true, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "labels", evStrings(d["labels"])...)
		addSet(e, "later", evStrings(d["later"])...)
	}},
	"login_waf_risk": {names: []string{"labels", "later"}, noFingerprint: true, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "labels", evStrings(d["labels"])...)
		addSet(e, "later", evStrings(d["later"])...)
	}},
	"waf_label_spike": {names: []string{"hours"}, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "hours", evStrings(d["hours"])...)
	}},
	// ルールの数の増え・減りは平常を超えた時 (ADR 0141)。向きは Key に入る
	"waf_rule_shift": {names: []string{"hours"}, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "hours", evStrings(d["hours"])...)
	}},
	// 想定と違う止め方・すり抜けは線を超えた時 (ADR 0178)。種類と名前は Key に入る
	"waf_rule_expect": {names: []string{"hours"}, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "hours", evStrings(d["hours"])...)
	}},
	// 巻き添えは鳴らした時 (ADR 0142)。種類と名前は Key に入る。送り元の値は持たない
	"waf_collateral": {names: []string{"hours"}, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "hours", evStrings(d["hours"])...)
	}},
	// 見張る利用者は知らせた時と、国外の国 (ADR 0144)。利用者・日・種類は Key に入る。送り元の値は持たない
	"user_watch": {names: []string{"hours", "countries"}, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "hours", evStrings(d["hours"])...)
		addSet(e, "countries", evStrings(d["foreign_countries"])...)
	}},
	// 口のくり返しは知らせた時と理由 (ADR 0151)。利用者・日・口は Key に入る。件数は data にだけ置く
	"write_repeat": {names: []string{"hours", "reasons"}, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "hours", evStrings(d["hours"])...)
		addSet(e, "reasons", evStr(d, "reason"))
	}},
	// 長い連続は、連続の終わり (through。data の last_time) だけ (ADR 0152)。利用者と始まりは Key に入る。伸びた連続は新しい証拠になる
	"long_activity": {},
	// 部品の欠けは、欠けた時 (ADR 0162)。ソースと欠けの始まりは Key に入る。Fingerprint (最後の部品と数) は data を置き換える合図なので、集合に入れない
	"source_hour_gap": {names: []string{"hours"}, noFingerprint: true, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "hours", evStrings(d["hours"])...)
	}},
	// 怪しいログインの後の操作は、印と操作の名前 (ADR 0163)。利用者とログインの日は Key に入る。件数と送り元は data にだけ置く
	// 印だけの指摘 (ADR 0171。Key の末尾が |alone) は、当たった組だけ。操作は、もう一方の指摘が持つ
	"login_followup": {names: []string{"marks", "actions", "alone"}, noFingerprint: true, extra: func(d map[string]any, e *Evidence) {
		if groups := evStrings(d["alone"]); len(groups) > 0 {
			addSet(e, "alone", groups...)
			return
		}
		addSet(e, "marks", evStrings(d["marks"])...)
		addSet(e, "actions", evStrings(d["actions"])...)
	}},
	// カードの試しは、確定に進んだか (ADR 0165)。利用者・日・流れの名前は Key に入る。回数は data にだけ置く (後から足された登録は through で分かる)
	"payment_probe": {names: []string{"completed"}, noFingerprint: true, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "completed", evStr(d, "completed"))
	}},
	// 操作をした人の急増は、人数が線に届いた時刻 (ADR 0170)。ソース・操作・日は Key に入る。人が増えただけでは新しい証拠にしない
	"action_surge": {names: []string{"crossed_at"}, noFingerprint: true, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "crossed_at", evStrings(d["crossed_at"])...)
	}},
	// 登録したての利用者の操作は、重大度と登録の日だけ (ADR 0174)。利用者・日・操作は Key に入り、1 つの Key は 1 度しか届かないので、片付けた後に出直さない。
	// 枠を超えた分のまとめ (Key の末尾が |more) だけは、残りの数が枠の何杯分か (片付けた後に、もう 1 杯増えたら出直す)
	"new_account_activity": {names: []string{"more_step"}, noFingerprint: true, extra: func(d map[string]any, e *Evidence) {
		switch v := d["more_step"].(type) {
		case int:
			setLevel(e, "more_step", int64(v))
		case float64: // ストアから読み戻した値
			setLevel(e, "more_step", int64(v))
		}
	}},
	// 見張りの対象の動きは、最後の時刻 (through) だけ (ADR 0166)。行の id・日・語は Key に入る。件数は data にだけ置く
	"watchlist": {noFingerprint: true},
	// 入口の拒否の急増は平常帯を超えた窓の始まりと理由 (ADR 0112 の 4 節)。件数と送り元の数は data にだけ置く
	"endpoint_denied_spike": {names: []string{"hours", "reasons"}, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "hours", evStrings(d["hours"])...)
		addSet(e, "reasons", evStrings(d["reasons"])...)
	}},
	// 入口の 5xx の急増も同じ (ADR 0145)。まとめ (<ソース>:*) は束ごとの窓の始まりの和集合
	"endpoint_error_spike": {names: []string{"hours", "reasons"}, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "hours", evStrings(d["hours"])...)
		addSet(e, "reasons", evStrings(d["reasons"])...)
	}},
	// 毎時の判定 (ADR 0164): 線を超えた窓に掛かる部品の始まりと理由。日の判定は data に hours を持たない (今までどおり Fingerprint と日)
	"user_id_enumeration": {names: []string{"hours", "reasons"}, extra: func(d map[string]any, e *Evidence) {
		if hs := evStrings(d["hours"]); len(hs) > 0 {
			addSet(e, "hours", hs...)
			addSet(e, "reasons", evStrings(d["reasons"])...)
		}
	}},
	// 送り元ごとの宛先の数は理由と、窓の最大の段 (min_dests の何倍か。ADR 0117 の 6 節)。宛先の数そのものは data にだけ置く
	"dest_fanout": {names: []string{"reasons", "dest_steps"}, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "reasons", evStrings(d["reasons"])...)
		if mx, ok := evNum(d["max_dests"]); ok {
			if mn, ok := evNum(d["min_dests"]); ok && mn > 0 {
				setLevel(e, "dest_steps", mx/mn)
			}
		}
	}},
	"account_suspension": {names: []string{"hours", "count"}, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "hours", evStrings(d["hours"])...) // 急増は超えた時、API の鍵は凍結のあった時
		if n, ok := evNum(d["count_steps"]); ok {
			setLevel(e, "count", n)
		}
	}},
	// 印の付いた作られた ID と、窓の中の最多の段 (min_count の何倍か。ADR 0098)
	// 束は重なった印 (with)、方法の偏りと全体の増えは平常を超えた時 (hours。ADR 0106 の 6 節・0176)
	"signup_burst": {names: []string{"ids_marked", "window_steps", "with", "hours"}, extra: func(d map[string]any, e *Evidence) {
		addSet(e, "ids_marked", evStrings(d["related_users"])...)
		addSet(e, "with", evStrings(d["with"])...)
		addSet(e, "hours", evStrings(d["hours"])...)
		if mx, ok := evNum(d["max_count"]); ok {
			if mn, ok := evNum(d["min_count"]); ok && mn > 0 {
				setLevel(e, "window_steps", mx/mn)
			}
		}
	}},
	// サービスリンクロールの、読み取りでない最後の記録の時刻 (ADR 0149)。読み取り (low) が進めた through に、遅れて届いた書き込みを埋もれさせない。
	// 段が無い前の証拠 (読み取りだけ・この版より前) には覆われない
	"unused_region_activity": {names: []string{"write_through"}, extra: func(d map[string]any, e *Evidence) {
		if t, err := time.Parse(time.RFC3339, evStr(d, "last_write_time")); err == nil {
			setLevel(e, "write_through", t.Unix())
		}
	}},
	// 成功の応答を返した探索 (ADR 0181) だけ、当たったパスと日で見る (同じパスの件数が増えただけでは出直さない)。ほかは既定のまま
	"probe_paths": {names: []string{"hit_paths"}, extra: func(d map[string]any, e *Evidence) {
		if evStr(d, "kind") != "hit" {
			return
		}
		for k := range e.Sets {
			if k != "dates" {
				delete(e.Sets, k)
			}
		}
		addSet(e, "hit_paths", evStrings(d["hit_paths"])...)
	}},
	// WAF の中身の変更 (ADR 0180) だけ、Fingerprint を使わない。弱めた・外した操作は最後の時刻 (through) と弱めた中身、
	// ふつうの変更と IP の一覧は日だけ (片付けた後、同じ日には出直さない)。ほかの操作は既定のまま
	"defense_evasion": {names: []string{"weakened"}, extra: func(d map[string]any, e *Evidence) {
		kind := evStr(d, "waf_kind")
		if kind == "" {
			return
		}
		for k := range e.Sets {
			if k != "dates" {
				delete(e.Sets, k)
			}
		}
		if kind == wafChanged || kind == wafIPSets {
			delete(e.Levels, "through")
		}
		addSet(e, "weakened", evStrings(d["weakened"])...)
	}},
	// 最後の記録の時刻と成功の有無 (ADR 0103 の 4 節の線)。Fingerprint のセッションの要約は回の窓に依るので使わない
	"ecs_exec": {names: []string{"through", "succeeded"}, noFingerprint: true, extra: func(d map[string]any, e *Evidence) {
		succeeded := int64(1)
		if b, _ := d["denied"].(bool); b {
			succeeded = 0
		}
		setLevel(e, "succeeded", succeeded)
	}},
}

// EvidenceOf は観測の証拠。観測だけから決める (評価した窓・間隔に依らない)。
//
// 既定 (表に無いチェック): Fingerprint の重大度より後の部分を、位置ごとの集合 (fp1, fp2, …。`,` で分ける) にする。
// data の last_time (窓の中の記録を集めるチェック) は段 through (最後の記録の時刻、秒) に、記録の日は集合 dates にする
// (data の date か day、無ければ first_time から last_time までの日。どれも無ければ dates を持たない)。
// 決定 (ADR 0103 の追記): 窓の中の記録だけを見る event 型は、ADR の表の records (記録の識別子) の代わりに through を使う。
// 同じ記録を別の窓 (hourly と daily) で評価し直しても through は変わらず、片付けの後の新しい記録は through を進める。
func EvidenceOf(o Observation) Evidence {
	e := Evidence{Sev: string(o.Severity), Sets: map[string][]string{}, Levels: map[string]int64{}}
	spec := evidenceSpecs[o.Check]
	if !spec.noFingerprint {
		parts := strings.Split(o.Fingerprint, "|")
		for i, p := range parts {
			if i == 0 && Severity(p).Rank() > 0 {
				continue
			}
			addSet(&e, fmt.Sprintf("fp%d", i), strings.Split(p, ",")...)
		}
	}
	last, lerr := time.Parse(time.RFC3339, evStr(o.Data, "last_time"))
	if lerr == nil {
		setLevel(&e, "through", last.Unix())
	}
	first, ferr := time.Parse(time.RFC3339, evStr(o.Data, "first_time"))
	switch {
	case evStr(o.Data, "date") != "":
		addSet(&e, "dates", evStr(o.Data, "date"))
	case evStr(o.Data, "day") != "": // 利用者ごとの総当たり (ADR 0071)
		addSet(&e, "dates", evStr(o.Data, "day"))
	case lerr == nil && ferr == nil && !last.Before(first) && last.Sub(first) <= 31*24*time.Hour:
		// 窓の中の記録を集めるチェック: 記録のある日 (窓の切り方に依らない)
		for d := dayOf(first); !d.After(last); d = d.AddDate(0, 0, 1) {
			addSet(&e, "dates", d.Format(record.DateLayout))
		}
	}
	// 日の分からない観測 (principal_new_source・cost_anomaly): dates を持たない。評価した窓の日は間隔で変わる (daily の窓は 2 日にかかりうる) ので入れず、
	// 覆いは重大度と日以外の集合で決め、recurred は今までどおり last_seen と窓で決める (ADR 0103 の追記)
	if spec.extra != nil && o.Data != nil {
		spec.extra(o.Data, &e)
	}
	return e.normalize()
}

func addSet(e *Evidence, name string, vs ...string) {
	for _, v := range vs {
		if v != "" {
			e.Sets[name] = append(e.Sets[name], v)
		}
	}
}

func setLevel(e *Evidence, name string, v int64) { e.Levels[name] = v }

func evStr(d map[string]any, k string) string {
	s, _ := d[k].(string)
	return s
}

// dataStrings は []string か []any の文字列を返す (ストアから読み戻すと []any になる)。
func evStrings(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		var out []string
		for _, y := range x {
			if s, ok := y.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func evMaps(v any) []map[string]any {
	switch x := v.(type) {
	case []map[string]any:
		return x
	case []any:
		var out []map[string]any
		for _, y := range x {
			if m, ok := y.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

func evNum(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case float64:
		if x != x || x > 1e18 || x < -1e18 {
			return 0, false
		}
		return int64(x), true
	}
	return 0, false
}
