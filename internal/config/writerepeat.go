package config

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// WriteRepeat は write_repeat (ログインした利用者が同じ書き込みの口をくり返す動き。ADR 0151) の設定。
//
// 決定 (ADR 0151):
//   - sources を書かなければ動かない (ADR 0014・0118)。クエリ A (user_activity) の文も、ほかのチェックの結果も 1 文字も変わらない
//   - 材料はクエリ A の行に足す口の軸と列だけ (クエリを増やさない)。A を流していないソース、user_state を読まないソースを書いたら誤りにする
//   - sources・subject_min・store_min・exempt_users は集計の条件 (日の値の中身を決める)。ほかは判定だけで
//   - 線の既定値は、実データで確かめた値。変える所は下の Default… の定数だけ
//   - 利用者の除外は理由と期限が必須 (期限の無い除外は、乗っ取られた後も見えないまま残る)
type WriteRepeat struct {
	Sources     []string     `yaml:"sources" unset:"数えない (クエリ A の文も変わらない)" desc:"口ごとのくり返しを数えるソースの id。クエリ A を流すソース (user_inactive_access・user_multi_source・trap_hit の sources で、request.user_id に user_state を書いたもの) だけ。空なら数えない。集計条件"`
	SubjectMin  int          `yaml:"subject_min" default:"@DefaultWriteRepeatSubjectMin" minimum:"1" desc:"many_subjects で「くり返した利用者」に数える、1 利用者・1 時間・1 つの口の件数の下限。変えると、口ごとの利用者の数の平常帯は貯め直しになる。集計条件"`
	StoreMin    int          `yaml:"store_min" default:"@DefaultWriteRepeatStoreMin" minimum:"1" desc:"日の値に残す口の下限 (1 利用者・1 時間の件数の最大がこれ以上の口だけ残す)。残っていない日の口は、0 でなくこの値とみなす。subject_min と min_count 以下。集計条件"`
	ExemptUsers []UserExempt `yaml:"exempt_users" unset:"除外しない" maxItems:"@MaxWriteRepeatExempt" desc:"数えない利用者 (連携のアカウント・代行など。例 [{ user: 'user:42', reason: '在庫の連携', expires: '2027-03-31' }])。理由と期限が必須。期限の日の終わり (UTC) まで、日の値にも平常帯にも入れない。集計条件"`

	BaselineDays    int `yaml:"baseline_days" default:"@DefaultWriteRepeatBaselineDays" minimum:"1" maximum:"@MaxWriteRepeatBaselineDays" desc:"口ごとの平常帯 (1 利用者・1 時間の件数の最大) に使う過去の日数。線を超えた日を外すのに 2 倍の日を読む"`
	MinBaselineDays int `yaml:"min_baseline_days" default:"@DefaultWriteRepeatMinBaselineDays" minimum:"0" desc:"平常帯を使うのに要る、過去の読んだ日数。満たない間は、one_subject は件数の線だけで判定し (根拠に平常帯なしと出す)、many_subjects は endpoints の行に min_subjects を書いた口だけ判定する"`
	// MinCount・HighCount・Factor・HighFactor は one_subject (1 人が 1 つの口を 1 時間にくり返した) の線。
	MinCount     float64  `yaml:"min_count" default:"@DefaultWriteRepeatMinCount" minimum:"1" desc:"one_subject の件数の下限 (1 利用者・1 時間・1 つの口。これ以上かつ平常帯の factor 倍を超えたら medium)"`
	HighCount    float64  `yaml:"high_count" default:"@DefaultWriteRepeatHighCount" minimum:"1" desc:"one_subject を high にする件数 (これ以上かつ平常帯の factor 倍を超えたら high)。min_count 以上"`
	Factor       float64  `yaml:"factor" default:"@DefaultWriteRepeatFactor" exclusiveMinimum:"0" desc:"平常帯 (件数にも、利用者の数にも) に掛ける倍率。これを超えたら、ふだんと違うとみなす"`
	HighFactor   *float64 `yaml:"high_factor" default:"@DefaultWriteRepeatHighFactor" minimum:"0" desc:"one_subject を、件数が high_count に届かなくても high にする倍率 (min_count 以上かつ平常帯のこの倍以上)。0 なら使わない。factor より大きい値"`
	ScatterRatio *float64 `yaml:"scatter_ratio" default:"@DefaultWriteRepeatScatterRatio" minimum:"0" desc:"対象が散った一括作業とみなす線。件数 ÷ 異なる実パスの数がこれ未満なら one_subject を low にする (many_subjects は下げない)。0 なら下げない。1 以上"`
	// MinSubjects は many_subjects (同じ口で多くの利用者がそれぞれくり返した) の線。
	MinSubjects int `yaml:"min_subjects" default:"@DefaultWriteRepeatMinSubjects" minimum:"2" desc:"many_subjects の利用者の数の下限 (同じ時・同じ口で subject_min 以上くり返した利用者がこれ以上、かつ、その口のふだんの数の factor 倍を超えたら high)"`
	// Subjects は数える単位 (ADR 0154)。行 (endpoints) に書かない口の単位。
	Subjects []string `yaml:"subjects" default:"@DefaultWriteSubjects" jsonschema:"enum=@WriteSubjects" desc:"数える単位。user は利用者 (アプリの actor の行の番号)、ip は送り元 (利用者の番号の無い書き込みだけを、IP で数える。ログインの前の口・番号を出さないアプリ用。IPv6 は /64)。線は同じで、平常帯は単位ごとに別に持つ。ip を足すと、番号の無い書き込みも集める (クエリ A の条件が少し広がる)。利用者を読まないソース (request.user_id の無い request_lines) は [ip] だけ。ログの源ごとにメソッドの見え方が違う (口の methods はアプリのログのメソッド)。集計条件なので 周期ごとには変えられない"`
	// Overrides は口ごとの除外と線の上書き。
	Overrides []WriteRepeatOverride `yaml:"-" unset:"どの口も同じ線で見る" maxItems:"@MaxWriteRepeatOverrides" desc:"口ごとの除外と線の上書き (例 [{ path: '/orders/:id/cancel', methods: [POST], min_count: 500, high_count: 900 }])。設定の順で最初に当たったものを使う"`
	// Use は口ごとの除外と線の上書きの行 (ADR 0153)。読み込みが Overrides に開く。
	Use []WriteRow `yaml:"endpoints" unset:"どの口も同じ線で見る" maxItems:"@MaxWriteRepeatOverrides" desc:"既定と違う扱いの口の行 (例 [{ use: payment_notify, exclude: true }, { use: card_register, min_count: 30, high_count: 100 }])。上から最初に当たった 1 行を使う (全部に当たる口は最後に書く)。どの行にも当たらない口は、検査の既定の線で見る。パスは finding の endpoint の形 (ID は :id) に当てる。アプリのログのメソッド (methods) で当て、front_methods は使わない"`
}

// 既定値 (実データで確かめた。ADR 0151)。変えるのはここだけ。
const (
	DefaultWriteRepeatSubjectMin      = 20
	DefaultWriteRepeatStoreMin        = 10
	DefaultWriteRepeatBaselineDays    = 14
	DefaultWriteRepeatMinBaselineDays = 7
	DefaultWriteRepeatMinCount        = 100.0
	DefaultWriteRepeatHighCount       = 300.0
	DefaultWriteRepeatFactor          = 3.0
	DefaultWriteRepeatHighFactor      = 10.0
	DefaultWriteRepeatScatterRatio    = 2.0
	DefaultWriteRepeatMinSubjects     = 3
)

// 上限。
const (
	MaxWriteRepeatBaselineDays = 60
	MaxWriteRepeatOverrides    = 50
	MaxWriteRepeatExempt       = 50
	maxWriteRepeatReason       = 200
)

// 数える単位 (write_repeat・long_activity。ADR 0154)。
const (
	// WriteSubjectUser は利用者 (アプリの actor の行の番号)。
	WriteSubjectUser = "user"
	// WriteSubjectIP は送り元 (利用者の番号の無い書き込みだけを、IP で数える)。
	WriteSubjectIP = "ip"
)

// WriteSubjects は subjects に書ける値。DefaultWriteSubjects は書かないときの値 (今までと同じ。クエリの文も日の値も結果も変わらない)。
var (
	WriteSubjects        = []string{WriteSubjectUser, WriteSubjectIP}
	DefaultWriteSubjects = []string{WriteSubjectUser}
)

// validateSubjects は subjects の値を確かめる (空・知らない値・重なりは誤り)。
func validateSubjects(where string, l []string) error {
	if len(l) == 0 {
		return fmt.Errorf("%s must list user, ip or both", where)
	}
	seen := map[string]bool{}
	for _, s := range l {
		if !containsString(WriteSubjects, s) {
			return fmt.Errorf("%s: %q must be one of %s", where, s, strings.Join(WriteSubjects, ", "))
		}
		if seen[s] {
			return fmt.Errorf("%s: %q is listed twice", where, s)
		}
		seen[s] = true
	}
	return nil
}

// SubjectsOf は、上書き o を重ねた、口を数える単位 (行に書かなければ検査の値)。
func (w WriteRepeat) SubjectsOf(o WriteRepeatOverride) []string {
	if len(o.Subjects) > 0 {
		return o.Subjects
	}
	return w.Subjects
}

// Counts は、口 endpoint を単位 subject で数えるか (除外した口と、その単位を選んでいない口は数えない)。
func (w WriteRepeat) Counts(subject, endpoint string) bool {
	o, _ := w.Override(endpoint)
	return !o.Exclude && containsString(w.SubjectsOf(o), subject)
}

// Uses は、単位 subject で数える口がありうるか (検査の値か、どれかの行に書いてある)。
func (w WriteRepeat) Uses(subject string) bool {
	if containsString(w.Subjects, subject) {
		return true
	}
	for _, o := range w.Overrides {
		if !o.Exclude && containsString(o.Subjects, subject) {
			return true
		}
	}
	return false
}

// SubjectUnits は見る単位 (user・ip の順。どの口にも選ばれていない単位は入れない)。
func (w WriteRepeat) SubjectUnits() []string {
	var out []string
	for _, s := range WriteSubjects {
		if w.Uses(s) {
			out = append(out, s)
		}
	}
	return out
}

// WriteRepeatMethods は口に数えるメソッド (クエリ A の文に並べるもの。ADR 0151)。
var WriteRepeatMethods = []string{"POST", "PUT", "PATCH", "DELETE"}

// WriteRepeatOverride は、write_repeat.endpoints の行を開いた内部の形の 1 つ (パス 1 つ。ADR 0153)。
type WriteRepeatOverride struct {
	Path        string   `yaml:"path" jsonschema:"required" pattern:"@wafPathPattern" desc:"口のパスの glob (全体一致。* は 1 区間、** は 0 区間以上、:id は ID の区間)。finding の endpoint のパスの形で書く。数字は口と同じに落として比べる (/api/v1 と書いてよい)。どの口にも当たりえない区間 (数字だけ、口では :id や :x になる値) は誤り"`
	Methods     []string `yaml:"methods,omitempty" unset:"メソッドを問わない" jsonschema:"enum=@WriteRepeatMethods" desc:"口のメソッド (POST・PUT・PATCH・DELETE)"`
	Exclude     bool     `yaml:"exclude,omitempty" unset:"除外しない" desc:"この口を判定しない (日の値には残る)。線の上書きと一緒には書けない"`
	MinCount    *float64 `yaml:"min_count,omitempty" unset:"write_repeat.min_count" minimum:"1" desc:"この口の one_subject の件数の下限"`
	HighCount   *float64 `yaml:"high_count,omitempty" unset:"write_repeat.high_count" minimum:"1" desc:"この口の one_subject を high にする件数"`
	Subjects    []string `yaml:"subjects,omitempty" unset:"write_repeat.subjects" jsonschema:"enum=@WriteSubjects" desc:"この口を数える単位 (ADR 0154)"`
	MinSubjects *int     `yaml:"min_subjects,omitempty" unset:"write_repeat.min_subjects (平常帯が貯まるまで、この口の many_subjects は判定しない)" minimum:"2" desc:"この口の many_subjects の利用者の数の下限。書いた口は、平常帯が貯まる前もこの線で判定する"`
}

// UserExempt は exempt_users (write_repeat・long_activity) の 1 つ。理由と期限が必須。
type UserExempt struct {
	User    string `yaml:"user" jsonschema:"required" pattern:"@userWatchUser" desc:"利用者 (<種類>:<ID>。例 user:42)。アプリの actor の行の kind と id"`
	Reason  string `yaml:"reason" jsonschema:"required" desc:"除外する理由 (200 文字まで。個人を特定できる値を書かない)"`
	Expires string `yaml:"expires" jsonschema:"required" desc:"除外の期限 (YYYY-MM-DD。UTC のその日の終わりまで有効)。過ぎたら、また数える"`
}

func (w *WriteRepeat) applyDefaults() {
	setInt(&w.SubjectMin, DefaultWriteRepeatSubjectMin)
	setInt(&w.StoreMin, DefaultWriteRepeatStoreMin)
	setInt(&w.BaselineDays, DefaultWriteRepeatBaselineDays)
	setInt(&w.MinBaselineDays, DefaultWriteRepeatMinBaselineDays)
	setFloat(&w.MinCount, DefaultWriteRepeatMinCount)
	setFloat(&w.HighCount, DefaultWriteRepeatHighCount)
	setFloat(&w.Factor, DefaultWriteRepeatFactor)
	setInt(&w.MinSubjects, DefaultWriteRepeatMinSubjects)
	if w.Subjects == nil {
		w.Subjects = append([]string(nil), DefaultWriteSubjects...)
	}
	// 0 (使わない) と書かない (既定) を分けるので、書かないときだけ既定を入れる
	if w.HighFactor == nil {
		v := DefaultWriteRepeatHighFactor
		w.HighFactor = &v
	}
	if w.ScatterRatio == nil {
		v := DefaultWriteRepeatScatterRatio
		w.ScatterRatio = &v
	}
}

// Enabled は write_repeat を数えるか (sources を書いたとき)。
func (w WriteRepeat) Enabled() bool { return len(w.Sources) > 0 }

// Covers はソース id で数えるか。
func (w WriteRepeat) Covers(id string) bool { return containsString(w.Sources, id) }

// HighBandFactor は「平常帯のこの倍以上で high」の倍率 (0 なら使わない)。
func (w WriteRepeat) HighBandFactor() float64 {
	if w.HighFactor == nil {
		return DefaultWriteRepeatHighFactor
	}
	return *w.HighFactor
}

// Scatter は対象が散った形とみなす線 (0 なら下げない)。
func (w WriteRepeat) Scatter() float64 {
	if w.ScatterRatio == nil {
		return DefaultWriteRepeatScatterRatio
	}
	return *w.ScatterRatio
}

// RebuildDays は、線を超えた日の印を作り直すのに読む過去の日数 (平常帯の 2 倍。ADR 0112 の追記と同じ)。
func (w WriteRepeat) RebuildDays() int { return 2 * w.BaselineDays }

// Exempt は利用者 user (<種類>:<ID>) を、日 date (YYYY-MM-DD) に数えないか (期限の日まで)。
func (w WriteRepeat) Exempt(user, date string) bool { return userExempt(w.ExemptUsers, user, date) }

// userExempt は、利用者 user を日 date (YYYY-MM-DD、UTC) に数えないか (期限の日まで)。
func userExempt(list []UserExempt, user, date string) bool {
	for _, e := range list {
		if e.User == user && date <= e.Expires {
			return true
		}
	}
	return false
}

// validateUserExempts は exempt_users の検査 (数、利用者の形、重なり、理由、期限)。
func validateUserExempts(list []UserExempt) error {
	if len(list) > MaxWriteRepeatExempt {
		return fmt.Errorf("exempt_users: up to %d (got %d)", MaxWriteRepeatExempt, len(list))
	}
	users := map[string]int{}
	for i, e := range list {
		if !userWatchUser.MatchString(e.User) {
			return fmt.Errorf("exempt_users[%d]: user %q must be <kind>:<id> (e.g. user:42)", i, e.User)
		}
		if j, ok := users[e.User]; ok {
			return fmt.Errorf("exempt_users[%d]: %s is already in exempt_users[%d]", i, e.User, j)
		}
		users[e.User] = i
		if r := strings.TrimSpace(e.Reason); r == "" || len(e.Reason) > maxWriteRepeatReason {
			return fmt.Errorf("exempt_users[%d]: reason is required (up to %d characters)", i, maxWriteRepeatReason)
		}
		if t, err := time.Parse("2006-01-02", e.Expires); err != nil || t.Year() < 2000 {
			return fmt.Errorf("exempt_users[%d]: expires %q must be a date (YYYY-MM-DD; required, an exemption without an end hides a taken-over account for good)", i, e.Expires)
		}
	}
	return nil
}

// Override は口 endpoint ("<メソッド> <パス>") に当たる最初の上書き (無ければ ok = false)。口の形でない値には当てない。
func (w WriteRepeat) Override(endpoint string) (WriteRepeatOverride, bool) {
	method, path, ok := strings.Cut(endpoint, " ")
	if !ok || method == "" || !strings.HasPrefix(path, "/") {
		return WriteRepeatOverride{}, false
	}
	for _, o := range w.Overrides {
		if (len(o.Methods) == 0 || containsString(o.Methods, method)) && matchWriteGlob(o.Path, path) {
			return o, true
		}
	}
	return WriteRepeatOverride{}, false
}

// MinCountOf・HighCountOf は上書き o を重ねた one_subject の線。
func (w WriteRepeat) MinCountOf(o WriteRepeatOverride) float64 {
	if o.MinCount != nil {
		return *o.MinCount
	}
	return w.MinCount
}

func (w WriteRepeat) HighCountOf(o WriteRepeatOverride) float64 {
	if o.HighCount != nil {
		return *o.HighCount
	}
	return w.HighCount
}

// MinSubjectsOf は上書き o を重ねた many_subjects の線。
func (w WriteRepeat) MinSubjectsOf(o WriteRepeatOverride) int {
	if o.MinSubjects != nil {
		return *o.MinSubjects
	}
	return w.MinSubjects
}

// CandidateMin は、(利用者, 口, 時) の値を日の値に残す件数の下限: subject_min と、min_count (上書きを含む) の最小。
// これより少ない組は、どの線にも届かないので残さない。
func (w WriteRepeat) CandidateMin() float64 {
	m := min(float64(w.SubjectMin), w.MinCount)
	for _, o := range w.Overrides {
		if o.MinCount != nil {
			m = min(m, *o.MinCount)
		}
	}
	return m
}

// dropDigits は s から数字を落とす (クエリ A が口の軸を作るのと同じ)。
// 口の区間の形 (ADR 0151)。収集 (cwlogs.WriteEndpoint) と、行のパスの検査が同じ関数を使う。
const (
	WriteRepeatID = ":id" // ID の区間 (空・数字だけ・UUID・長い 16 進)
	WriteRepeatX  = ":x"  // 伏せた区間 (パスに使わない文字、長い値)
	// WriteRepeatMaxLiteral より長い区間は伏せる。ただし、英小文字の語を _ でつないだ名前は WriteRepeatMaxName まで残す。
	WriteRepeatMaxLiteral = 24
	WriteRepeatMaxName    = 64 // _ でつないだ名前の全体の長さ
	WriteRepeatMaxWord    = 20 // その 1 語の長さ
)

var (
	writeRepeatUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	// writeRepeatName は、英小文字の語を _ でつないだ名前 (2 語以上)。画面や操作の名前の形で、トークンや slug と見分けられる。
	writeRepeatName = regexp.MustCompile(`^[a-z]{1,20}(?:_[a-z]{1,20})+$`)
)

// WriteRepeatSegment は、パスの 1 つの区間 (数字を落とす前でも後でもよい) を口の区間の形にする。規則は上から:
//  1. 空・数字だけ・UUID・数字を含む 16 文字以上の 16 進 → :id
//  2. 数字を落とした残りが、16 進の英字と - だけで - が 4 つ (数字を落とした UUID)、または 16 進の英字だけで 8 文字以上 → :id
//  3. パスに使わない文字 (英字と . _ ~ - の外) を含む、. か .. → :x
//  4. WriteRepeatMaxLiteral より長い → :x。ただし、英小文字の語を _ でつないだ名前 (各語 WriteRepeatMaxWord 以下、全体 WriteRepeatMaxName 以下) は残す
//  5. ほかは、数字を落とした文字のまま
//
// 決定 (ADR 0151 の追記): 長い名前を残すのは _ つなぎの英小文字だけ。大文字の混ざる値・- つなぎの slug・長い 1 語は、利用者の入れた値やトークンと
// 見分けられないので伏せる。伏せると、同じ階層の別々の口が 1 つに混ざって件数と平常帯が足され、行のパスも当たらない。
func WriteRepeatSegment(s string) string {
	if s == "" || writeRepeatUUID.MatchString(s) {
		return WriteRepeatID
	}
	d := dropDigits(s)
	hex, dashes, plain := true, 0, true
	for _, r := range d {
		switch {
		case r == '-':
			dashes++
		case r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F':
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '.' || r == '_' || r == '~':
			hex = false
		default:
			hex, plain = false, false
		}
	}
	switch {
	case d == "":
		return WriteRepeatID // 数字だけ
	case hex && dashes == 4:
		return WriteRepeatID // 数字を落とした UUID
	case hex && dashes == 0 && (len(d) >= 8 || len(s) >= 16 && len(d) < len(s)):
		return WriteRepeatID // 長い 16 進
	case !plain || d == "." || d == "..":
		return WriteRepeatX
	case len(d) > WriteRepeatMaxLiteral && !(len(d) <= WriteRepeatMaxName && writeRepeatName.MatchString(d)):
		return WriteRepeatX
	}
	return d
}

func dropDigits(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return -1
		}
		return r
	}, s)
}

// matchWriteGlob は口のパス path が glob の全体に当たるか。区間ごとに比べる: * は 1 区間、** は 0 区間以上、ほかは同じ文字。
// glob の数字は、口と同じに落としてから比べる。区間の数は wafPathPattern の長さ (200) までなので、** の戻りは覚えて抑える。
func matchWriteGlob(glob, path string) bool {
	g, p := strings.Split(dropDigits(glob), "/"), strings.Split(path, "/")
	memo := map[[2]int]bool{}
	var match func(i, j int) bool
	match = func(i, j int) bool {
		if i == len(g) {
			return j == len(p)
		}
		k := [2]int{i, j}
		if v, ok := memo[k]; ok {
			return v
		}
		var out bool
		switch {
		case g[i] == "**":
			out = match(i+1, j) || j < len(p) && match(i, j+1)
		case j < len(p) && (g[i] == "*" && p[j] != "" || g[i] == p[j] || partStar(g[i], p[j])):
			out = match(i+1, j+1)
		}
		memo[k] = out
		return out
	}
	return match(0, 0)
}

// partStar は、区間の一部に * のある glob の区間 g (例 cards*) が、口の区間 seg に当たるか。* は 0 文字以上。
// 伏せた区間 (:id・:x) には当てない (元の文字が分からない。そういう口は、区間を * か :id で書く)。
func partStar(g, seg string) bool {
	if !strings.Contains(g, "*") || g == "*" || seg == "" || seg == WriteRepeatID || seg == WriteRepeatX {
		return false
	}
	parts := strings.Split(g, "*")
	if !strings.HasPrefix(seg, parts[0]) {
		return false
	}
	rest := seg[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(rest, p)
		if i < 0 {
			return false
		}
		rest = rest[i+len(p):]
	}
	return strings.HasSuffix(rest, parts[len(parts)-1])
}

// WriteRepeatMaxSegments は口に残す区間の数 (これより深い所は … にまとめる)。
const WriteRepeatMaxSegments = 12

// writeGlobUnmatchable は、行のパス path がどの口にも当たりえない理由 (当たりうるなら空)。
// 区間 (*・**・:id・:x のほか) が、口の形にしたときに別の文字になる (伏せられる、:id になる) なら、黙って当たらない上書きになる。
// 数字は口と同じに落として比べる (/api/v1 は書いてよい)。
func writeGlobUnmatchable(path string) string {
	if path == "/" {
		return ""
	}
	segs := strings.Split(strings.TrimPrefix(path, "/"), "/")
	deep := true
	for _, seg := range segs {
		switch seg {
		case "**":
			deep = false
			continue
		case "*", WriteRepeatID, WriteRepeatX:
			continue
		}
		if strings.Contains(seg, "*") {
			continue // 区間の一部の * (cards* など): 決まった文字の部分だけでは、口の形を言い切れない
		}
		if got := WriteRepeatSegment(seg); got != dropDigits(seg) {
			return fmt.Sprintf("segment %q becomes %s in an endpoint (write %s, * or **; see the endpoint of a finding for the exact form)", seg, got, got)
		}
	}
	if deep && len(segs) > WriteRepeatMaxSegments {
		return fmt.Sprintf("an endpoint keeps only the first %d segments (write ** after them)", WriteRepeatMaxSegments)
	}
	return ""
}

func (w WriteRepeat) validate() error {
	seen := map[string]bool{}
	for _, id := range w.Sources {
		if seen[id] {
			return fmt.Errorf("sources: %q is listed twice", id)
		}
		seen[id] = true
	}
	switch {
	case w.BaselineDays < 1 || w.BaselineDays > MaxWriteRepeatBaselineDays:
		return fmt.Errorf("baseline_days must be between 1 and %d", MaxWriteRepeatBaselineDays)
	case w.MinBaselineDays < 0 || w.MinBaselineDays > w.BaselineDays:
		return fmt.Errorf("0 <= min_baseline_days <= baseline_days")
	case w.SubjectMin < 1:
		return fmt.Errorf("subject_min >= 1")
	case w.MinCount < 1:
		return fmt.Errorf("min_count >= 1")
	case w.HighCount < w.MinCount:
		return fmt.Errorf("high_count must be min_count (%v) or more", w.MinCount)
	case w.Factor <= 0:
		return fmt.Errorf("factor > 0")
	case w.HighBandFactor() != 0 && w.HighBandFactor() <= w.Factor:
		return fmt.Errorf("high_factor must be 0 (off) or more than factor (%v)", w.Factor)
	case w.Scatter() != 0 && w.Scatter() < 1:
		return fmt.Errorf("scatter_ratio must be 0 (off) or 1 or more")
	case w.MinSubjects < 2:
		return fmt.Errorf("min_subjects >= 2")
	}
	if err := validateSubjects("subjects", w.Subjects); err != nil {
		return err
	}
	if len(w.Overrides) > MaxWriteRepeatOverrides {
		return fmt.Errorf("endpoints: up to %d paths in all the rows (got %d)", MaxWriteRepeatOverrides, len(w.Overrides))
	}
	for _, o := range w.Overrides {
		if !ValidWAFPath(o.Path) {
			return fmt.Errorf("endpoints: path %q must start with / and use only letters, digits and /_.~%%:@*- (up to 200)", o.Path)
		}
		if why := writeGlobUnmatchable(o.Path); why != "" {
			return fmt.Errorf("endpoints: path %q can never match an endpoint: %s", o.Path, why)
		}
		for _, m := range o.Methods {
			if !containsString(WriteRepeatMethods, m) {
				return fmt.Errorf("endpoints: %s %s: methods: %q must be one of %s", strings.Join(o.Methods, ","), o.Path, m, strings.Join(WriteRepeatMethods, ", "))
			}
		}
		change := o.MinCount != nil || o.HighCount != nil || o.MinSubjects != nil || o.Subjects != nil
		if o.Subjects != nil {
			if err := validateSubjects("endpoints: "+strings.Join(o.Methods, ",")+" "+o.Path+": subjects", o.Subjects); err != nil {
				return err
			}
		}
		switch {
		case o.Exclude && change:
			return fmt.Errorf("endpoints: %s %s: exclude cannot be written with min_count, high_count, min_subjects or subjects", strings.Join(o.Methods, ","), o.Path)
		// 決定 (ADR 0153): 何も変えない行も書ける。1 つの要求は上から最初の 1 行だけなので、検査の値のままにしたい口を、下の広い行 (全部に当たる口など) より上に置く使い方がある
		case o.MinCount != nil && *o.MinCount < 1, o.HighCount != nil && *o.HighCount < 1:
			return fmt.Errorf("endpoints: %s %s: min_count and high_count must be 1 or more", strings.Join(o.Methods, ","), o.Path)
		case w.HighCountOf(o) < w.MinCountOf(o):
			return fmt.Errorf("endpoints: %s %s: high_count (%v) must be min_count (%v) or more", strings.Join(o.Methods, ","), o.Path, w.HighCountOf(o), w.MinCountOf(o))
		case o.MinSubjects != nil && *o.MinSubjects < 2:
			return fmt.Errorf("endpoints: %s %s: min_subjects >= 2", strings.Join(o.Methods, ","), o.Path)
		}
	}
	if w.StoreMin < 1 || float64(w.StoreMin) > w.CandidateMin() {
		return fmt.Errorf("store_min must be between 1 and the smallest of subject_min and min_count (%v)", w.CandidateMin())
	}
	if err := validateUserExempts(w.ExemptUsers); err != nil {
		return err
	}
	return nil
}

// WriteRepeatSources は write_repeat の材料 (クエリ A の口の軸と列) を出すソースの ID (sources のうち、A を流し user_state を読むもの)。
func (c *Config) WriteRepeatSources() []string {
	var out []string
	for _, id := range c.UserWatchSources() {
		if c.Checks.WriteRepeat.Covers(id) {
			out = append(out, id)
		}
	}
	return out
}

// validateWriteRepeat は、sources がクエリ A を流し、利用者・メソッド・パス・ステータスを読むソースかを確かめる (クエリを足さないため、A の無いソースは誤り)。
// 線を超えた日の印を作り直す日数が、日の値の保持に収まることも確かめる。
func (c *Config) validateWriteRepeat() error {
	w := c.Checks.WriteRepeat
	if !w.Enabled() {
		return nil
	}
	byID := map[string]Source{}
	for _, s := range c.Sources {
		byID[s.ID] = s
	}
	ok := c.UserWatchSources()
	for _, id := range w.Sources {
		s, defined := byID[id]
		if !defined {
			return fmt.Errorf("write_repeat: sources: source %q is not defined", id)
		}
		if s.ReadsNoUser() {
			// 利用者を読まないソース (ADR 0154 の (b)): 送り元の単位だけ。毎時の短い問い合わせを 1 本足す
			if w.Uses(WriteSubjectUser) {
				return fmt.Errorf("write_repeat: sources: source %q does not read users (no request.user_id), so write_repeat can count it by ip only: write subjects: [ip] (and no user in the rows' subjects)", id)
			}
			if !s.providesField("ip") {
				return fmt.Errorf("write_repeat: sources: source %q does not extract ip (subjects: [ip] counts requests by source address)", id)
			}
		} else if !contains(ok, id) {
			return fmt.Errorf("write_repeat: sources: source %q must be in user_inactive_access.sources, user_multi_source.sources or trap_hit.sources and capture user_state in request.user_id (the endpoints are read by the user_activity query; no query is added), or be a request_lines source without request.user_id counted by subjects: [ip]", id)
		}
		for _, f := range []string{"method", "path", "status"} {
			if !s.providesField(f) {
				return fmt.Errorf("write_repeat: sources: source %q does not extract %s (write_repeat counts requests by method, path and status)", id, f)
			}
		}
	}
	need := time.Duration(w.RebuildDays()+2) * 24 * time.Hour
	if c.Retention.Metrics > 0 && c.Retention.Metrics < need {
		return fmt.Errorf("write_repeat: retention.metrics must be at least %dd (2 x baseline_days + 2) to rebuild the over-line marks (got %s)", w.RebuildDays()+2, c.Retention.MetricsRaw)
	}
	return nil
}
