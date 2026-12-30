package cwlogs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
)

// endpoint_abuse (画面への分散した集中と「A のあと B」の連鎖) の日次集計 (ADR 0030)。key は `|` 区切り、時刻は UTC の HH:MM (時間幅の始まり)。
//
// 決定:
//   - Insights のクエリは endpoint ごとに 1 本。`(時間幅, IP, UA)` ごとの件数と最初・最後の時刻を返させ、件数・異なり IP・UA の広がり・連鎖を
//     Go で数える。指標ごとに分けると endpoint × 3 回スキャンするうえ、Insights の count_distinct は概数のため
//   - UA は結果を受け取った直後に sha256 の先頭 8 文字にし、原文は保存・ログ出力しない。UA が無い ("" / "-") 行は UA を数えない
//   - IP は保存しない (件数だけ)。リクエストの本文・クエリ・ヘッダーは引かない
//   - 1 回の結果は 10000 行まで。UTC の 1 日ずつ流し、上限に当たればその範囲を時間幅に揃えて半分に分けて引き直す (1h まで)。
//     それでも当たれば WARN と run の stats (truncated) に残す (件数の多い組が残り、1 件ずつの分散した集中は少なめに数える)
//   - パスの照合は glob を正規表現にして Insights で行う。Insights に正規表現の置換が無いので、NormalizePath と同じ意味の正規表現にする
//     (`:id` と数字だけの区間は数字か UUID、`*` は 1 区間、`**` は 0 区間以上。クエリ文字列は無視する)
//   - 連鎖は、from の画面の (時間幅, IP) の最初の時刻 f に対し、同じ IP の to の行で最後 > f かつ最初 <= f + within のものがあれば 1 と数える
//     (行は時間幅ごとにまとまっているので近似)。その IP の from の時間幅に数える。同じ問い合わせの範囲の中だけで突き合わせる
//   - 拡張: 集計の軸 (endpointGroupFields) にフィールドを足せば、行ごとの値として Go に渡る (メールのドメインなど。今は ip / ua だけ)
const (
	MetricEndpointCount  = "endpoint_abuse_count"  // key = <endpoint>|<HH:MM> (件数)
	MetricEndpointIPs    = "endpoint_abuse_ips"    // key = <endpoint>|<HH:MM> (異なり IP 数)
	MetricEndpointUAIPs  = "endpoint_abuse_ua_ips" // key = <endpoint>|<HH:MM>|<UA のハッシュ> (その幅で最も多くの IP にまたがった UA 1 つ。2 IP 以上のときだけ)
	MetricEndpointFollow = "endpoint_abuse_follow" // key = <from>><to>|<HH:MM> (from の幅のうち within 以内に to に来た異なり IP 数。1 以上のときだけ)
)

// endpointHits はクエリの件数の列名 (フェイクの振り分けにも使う)。
const endpointHits = "endpoint_hits"

// endpointTruncatedPrefix は行数の上限に当たった endpoint を FormatStats.Truncated に残すときの接頭辞。
const endpointTruncatedPrefix = "endpoint_abuse:"

// minSplit は上限に当たったときに分ける範囲の下限。
const minSplit = time.Hour

// idSegment は glob の :id の区間 (数字か UUID)。
//
// 決定 (2026-12-23): UUID を [0-9a-fA-F-]{36} と短く書く (区切りの位置を見ない)。:id は 1 つのクエリに何度も出て (after_reset・passed_exempt の入口ごと)、
// 正確な形 (8-4-4-4-12) は 1 回 75 字、短い形は 26 字。クエリ A の文の長さの上限 (UserQueryLen) に入口を 1 つ多く収めるため。
// 区切りの位置の違う 36 字の 16 進と - の並びも :id に数えるが、パスの区間にそれが来るのはほぼ UUID だけで、数え漏れの向きにはならない
const idSegment = `([0-9]+|[0-9a-fA-F-]{36})`

// EndpointPathRegex は glob を、Insights の /.../ にそのまま入れられ Go の regexp でも同じ意味になる正規表現にする。
// prefix (strip_path_prefix) はパターンの前に必須で付く。
func EndpointPathRegex(prefix, glob string) string {
	return "^" + regexLiteral(prefix) + strings.Join(globParts(glob), "") + globTrailing(glob) + endpointSuffix
}

// pathRegexExt は EndpointPathRegex に、最後の区間の後ろの拡張子 1 つ (extensionRegex) を足したもの (any_extension の口の filter の条件)。
// 印の側 (flagBodyExt) と同じ行に当たる: `**` だけの glob には足さない (もともと拡張子にも当たる)。Go の照合は matchGlob の ext (FuzzWatchedEndpoint で固定する)。
func pathRegexExt(prefix, glob string) string {
	parts := globParts(glob)
	ext := extensionRegex
	if prefix == "" && !slices.ContainsFunc(parts, func(p string) bool { return !strings.HasPrefix(p, "(") }) {
		ext = ""
	}
	return "^" + regexLiteral(prefix) + strings.Join(parts, "") + ext + globTrailing(glob) + endpointSuffix
}

// partPathRegex は、部分 (config.PathPart) のパス glob の filter 用の正規表現。
func partPathRegex(prefix, glob string, ext bool) string {
	if ext {
		return pathRegexExt(prefix, glob)
	}
	return EndpointPathRegex(prefix, glob)
}

// endpointSuffix はクエリ文字列とフラグメントを無視する末尾。
const endpointSuffix = `([?#].*)?$`

// globTrailing はパスの末尾の "/" を 1 つだけ無視する正規表現 (ADR 0112 の追記 2 節)。
// 決定: Rails などは末尾の "/" を同じ経路として受けるので、同じ経路への要求として数える。glob で全体一致を取る所 (endpoint_abuse・
// signup_burst の paths・signup_waf・trap_hit の waf_paths・passed_exempt など、globParts を使う所すべて) でそろえる。
// "/" で終わる glob (根の "/" を含む) は、書いた "/" をそのまま要り、さらに足さない。2 つ以上の "/" は無視しない (普通でない要求)。
func globTrailing(glob string) string {
	if strings.HasSuffix(glob, "/") {
		return ""
	}
	return `\/?`
}

// MatchGlob は glob の全体一致の Go の照合。EndpointPathRegex(prefix, glob) と同じ意味 (FuzzMatchGlob で固定する)。
// Insights の外で同じ規則を使う所 (束の振り分けなど。ADR 0112) が使う。正規表現を組み立てずに区間ごとに比べる。
func MatchGlob(prefix, glob, path string) bool { return matchGlob(prefix, glob, path, false) }

// matchGlob は MatchGlob に、拡張子を落とす照合 (ext。endpointFlag の any_extension と同じ意味。FuzzWatchedEndpoint で固定する) を足したもの。
func matchGlob(prefix, glob, path string, ext bool) bool {
	// 問い合わせとフラグメント ([?#] から後ろ) は見ない。正規表現の末尾 ([?#].*)?$ と同じく、どの [?#] で切ってもよい。
	// ただし "." は改行に当たらないので、切った後ろに改行があれば当たらない (正規表現と同じ意味にする)
	for i := 0; i <= len(path); i++ {
		if i < len(path) && (path[i] != '?' && path[i] != '#' || strings.ContainsRune(path[i:], '\n')) {
			continue
		}
		s := path[:i]
		if !strings.HasPrefix(s, prefix) {
			continue
		}
		r := s[len(prefix):]
		segs := strings.Split(glob, "/")[1:]
		ends := []string{r}
		if globTrailing(glob) != "" && strings.HasSuffix(r, "/") {
			ends = append(ends, r[:len(r)-1])
		}
		for _, e := range ends {
			if matchGlobSegs(segs, e) {
				return true
			}
			if j := strings.LastIndexByte(e, '.'); ext && j >= 0 && j < len(e)-1 && !strings.ContainsAny(e[j:], "/?#") && matchGlobSegs(segs, e[:j]) {
				return true
			}
		}
	}
	return false
}

// matchGlobSegs は glob の区間の並びが、残りのパス r ("/" で始まる区間の連なり) の全体に当たるか (globParts と同じ意味)。
// 決定: (残りの glob の区間, 残りのパス) の組ごとに答えを覚える。覚えないと "**" の並び (`/**/**/…`) で指数時間になる (ファズで見つけた)。
func matchGlobSegs(g []string, r string) bool {
	memo := map[[2]int]bool{}
	var rec func(g []string, r string) bool
	rec = func(g []string, r string) bool {
		k := [2]int{len(g), len(r)}
		if v, ok := memo[k]; ok {
			return v
		}
		v := matchGlobStep(g, r, rec)
		memo[k] = v
		return v
	}
	return rec(g, r)
}

func matchGlobStep(g []string, r string, rec func(g []string, r string) bool) bool {
	if len(g) == 0 {
		return r == ""
	}
	if g[0] == "**" {
		// 0 個以上の "/<空でない区間>"
		if rec(g[1:], r) {
			return true
		}
		seg, rest, ok := nextSegment(r)
		return ok && seg != "" && plainSegment(seg) && rec(g, rest)
	}
	seg, rest, ok := nextSegment(r)
	if !ok {
		return false
	}
	switch s := g[0]; {
	case s == "*":
		if seg == "" || !plainSegment(seg) {
			return false
		}
	case s == ":id" || numRe.MatchString(s) || uuidRe.MatchString(s):
		if !numRe.MatchString(seg) && !idLooseRe.MatchString(seg) {
			return false
		}
	default:
		if !matchWild(strings.Split(s, "*"), seg) {
			return false
		}
	}
	return rec(g[1:], rest)
}

// nextSegment は "/" で始まる r の最初の区間と残り。r が "/" で始まらなければ ok = false。
func nextSegment(r string) (seg, rest string, ok bool) {
	if !strings.HasPrefix(r, "/") {
		return "", "", false
	}
	if j := strings.IndexByte(r[1:], '/'); j >= 0 {
		return r[1 : j+1], r[j+1:], true
	}
	return r[1:], "", true
}

// plainSegment は区間がワイルドカード ([^\/?#]) だけで書けるか。
func plainSegment(seg string) bool { return !strings.ContainsAny(seg, "?#") }

// matchWild は "*" で分けた文字どおりの部品の並びが区間の全体に当たるか ("*" は [^\/?#]*)。
// (残りの部品, 残りの区間) の組ごとに答えを覚える (多くの "*" を並べた glob で指数時間にしない)。
func matchWild(pieces []string, seg string) bool {
	memo := map[[2]int]bool{}
	var rec func(pieces []string, seg string) bool
	rec = func(pieces []string, seg string) bool {
		k := [2]int{len(pieces), len(seg)}
		if v, ok := memo[k]; ok {
			return v
		}
		v := false
		if strings.HasPrefix(seg, pieces[0]) {
			rest := seg[len(pieces[0]):]
			if len(pieces) == 1 {
				v = rest == ""
			} else {
				for i := 0; i <= len(rest); i++ {
					if i > 0 && !plainSegment(rest[i-1:i]) {
						break
					}
					if rec(pieces[1:], rest[i:]) {
						v = true
						break
					}
				}
			}
		}
		memo[k] = v
		return v
	}
	return rec(pieces, seg)
}

// globParts は glob の区間ごとの正規表現。`**` 以外は必ず `\/` で始まる。
func globParts(glob string) []string {
	var out []string
	for _, s := range strings.Split(glob, "/")[1:] { // 先頭の空を除く
		switch {
		case s == "**":
			out = append(out, `(\/[^\/?#]+)*`)
		case s == "*":
			out = append(out, `\/[^\/?#]+`)
		case s == ":id" || numRe.MatchString(s) || uuidRe.MatchString(s):
			out = append(out, `\/`+idSegment)
		default:
			parts := strings.Split(s, "*")
			for i, p := range parts {
				parts[i] = regexLiteral(p)
			}
			out = append(out, `\/`+strings.Join(parts, `[^\/?#]*`))
		}
	}
	return out
}

// methodRegex は入口 e のメソッドの正規表現 (1 つならそのまま。複数なら名前の順の和。値は config が大文字だけと確かめている)。
func methodRegex(e config.Endpoint) string {
	l := e.MethodList()
	if len(l) == 1 {
		return l[0]
	}
	return "(?:" + strings.Join(l, "|") + ")"
}

// endpointGroupFields は集計の軸 (時間幅の後ろ)。ip は必須、ua は形式が出すときだけ。
func endpointGroupFields(p Profile) []string {
	out := []string{"ip"}
	if p.Has("ua") {
		out = append(out, "ua")
	}
	return out
}

// endpointAbuse はまとめた endpoint のクエリの名前。
const endpointAbuse = "endpoint_abuse"

// endpointSpec はソースが数える画面 1 つと、その部分ごとの、パスの glob の印のフィールド (parse の名前付き捕獲)。
type endpointSpec struct {
	ep    config.AbuseEndpoint
	parts []endpointPart
}

// endpointPart は画面の部分 1 つ (メソッドの組と、パスの glob ごとの印。ADR 0153 の 5 節)。
type endpointPart struct {
	part  config.PathPart
	flags []string
}

// usesMethods は、メソッドを書いた部分があるか。
func (s endpointSpec) usesMethods() bool {
	return slices.ContainsFunc(s.parts, func(p endpointPart) bool { return len(p.part.Methods) > 0 })
}

// endpointSpecs はソース srcID が数える画面 (設定順)。http_access 以外・endpoints が空なら空。
func endpointSpecs(p Profile, srcID string, ea config.EndpointAbuse) []endpointSpec {
	if p.Yields != record.KindHTTPAccess {
		return nil
	}
	var out []endpointSpec
	// 同じ glob (と同じ拡張子の扱い) の印は 1 つを使い回す: 名前だけが違う同じ正規表現の parse を 2 度当てるクエリを、Insights は断る。
	// 同じパスをメソッド違いで持つ部分や、重なる 2 行 (上から最初の 1 行に数える) で要る。重なりの無い設定では、印の名前は前と同じ
	seen := map[string]string{}
	for i, ep := range ea.Endpoints {
		if len(ep.Sources) > 0 && !containsStr(ep.Sources, srcID) {
			continue
		}
		s := endpointSpec{ep: ep}
		j := 0
		for _, part := range ep.PathParts() {
			p := endpointPart{part: part}
			for _, g := range part.Paths {
				k := g
				if part.AnyExtension {
					k += "\next"
				}
				name, ok := seen[k]
				if !ok {
					name = "ep" + strconv.Itoa(i) + "_" + strconv.Itoa(j)
					seen[k] = name
				}
				p.flags = append(p.flags, name)
				j++
			}
			s.parts = append(s.parts, p)
		}
		out = append(out, s)
	}
	return out
}

// flagRegex は glob に一致したときだけ flag に先頭の "/" を捕獲する parse 用の正規表現 (EndpointPathRegex と同じ行に一致する)。
// 捕獲は常に "/" なので group by の行は増えない。中のグループは名前付きにする (parse は名前付きの捕獲をフィールドにする。
// 名前の無いグループを parse に入れたときの扱いに頼らない)。
// 先頭の "/" を捕獲に回すため、先頭の `**` (`(\/s)*\/next`) は同じ意味の `\/(s\/)*next` に書き換える (空のパスには一致しない)。
func flagRegex(flag, prefix, glob string) string {
	return "^(?<" + flag + `>\/)` + nameGroups(flag, flagBody(prefix, glob))
}

// flagRegexExt は flagRegex に、ext なら最後の区間の後ろの拡張子 1 つを足したもの (any_extension の口。ext が false なら flagRegex と同じ文)。
func flagRegexExt(flag, prefix, glob string, ext bool) string {
	if !ext {
		return flagRegex(flag, prefix, glob)
	}
	return "^(?<" + flag + `>\/)` + nameGroups(flag, flagBodyExt(prefix, glob, extensionRegex))
}

// flagRegexShort は flagRegex と同じ行に一致する短い形。中のグループに名前を付けず、捕獲しないグループにする (ADR 0122。FuzzMatchGlob で同じ答えを固定する)。
func flagRegexShort(flag, prefix, glob string) string {
	return "^(?<" + flag + `>\/)` + uncaptureGroups(flagBody(prefix, glob))
}

// extensionRegex は最後の区間の後ろの拡張子 1 つ (ADR 0124)。末尾の "/" (globTrailing) の前に置く。
// 決定: 文字の種類と長さを絞らない (Rails の :format の既定 [^.\/?]+ から、パスに含めない "#" を除いた形)。絞ると、長い拡張子を付けて見張りを外せる。
const extensionRegex = `(?:\.[^\/.?#]+)?`

// endpointFlag は見張る入口 e のパスの印 (flagRegex か、short なら flagRegexShort)。any_extension の行だけ、拡張子を落としても当てる。
func endpointFlag(flag, prefix string, e config.Endpoint, short bool) string {
	ext := ""
	if e.AnyExtension {
		ext = extensionRegex
	}
	body := flagBodyExt(prefix, e.Path, ext)
	if short {
		return "^(?<" + flag + `>\/)` + uncaptureGroups(body)
	}
	return "^(?<" + flag + `>\/)` + nameGroups(flag, body)
}

// flagRegexAny は globs のどれかに一致したときだけ flag に先頭の "/" を捕獲する (入口の束の印。denied.go)。
func flagRegexAny(flag, prefix string, globs []string) string {
	return flagRegexAnyExt(flag, prefix, globs, false)
}

// flagRegexAnyExt は flagRegexAny に、ext なら各 glob の最後の区間の後ろの拡張子 1 つを足したもの (any_extension の口の部分)。
func flagRegexAnyExt(flag, prefix string, globs []string, ext bool) string {
	if len(globs) == 1 {
		return flagRegexExt(flag, prefix, globs[0], ext)
	}
	e := ""
	if ext {
		e = extensionRegex
	}
	bodies := make([]string, len(globs))
	for i, g := range globs {
		bodies[i] = flagBodyExt(prefix, g, e)
	}
	return "^(?<" + flag + `>\/)` + nameGroups(flag, "(?:"+strings.Join(bodies, "|")+")")
}

// flagBody は flagRegex の、先頭の "/" の後ろ (末尾の問い合わせまで)。
func flagBody(prefix, glob string) string { return flagBodyExt(prefix, glob, "") }

// flagBodyExt は flagBody の最後の区間の後ろに ext を足したもの (`**` だけの glob には足さない。もともと拡張子にも当たる)。
func flagBodyExt(prefix, glob, ext string) string {
	parts := globParts(glob)
	var body string
	switch {
	case prefix != "":
		body = strings.TrimPrefix(regexLiteral(prefix), `\/`) + strings.Join(parts, "") + ext + globTrailing(glob)
	default:
		k := 0
		for k < len(parts) && strings.HasPrefix(parts[k], "(") {
			k++
		}
		if k == len(parts) {
			// `**` だけの glob: 先頭の "/" の後ろに、0 個以上の区間と末尾の "/" 1 つ ("/" だけにも当たり、"//" には当たらない)
			body = `([^\/?#]+(\/[^\/?#]+)*\/?)?`
		} else {
			body = strings.Repeat(`([^\/?#]+\/)*`, k) + strings.TrimPrefix(parts[k], `\/`) + strings.Join(parts[k+1:], "") + ext + globTrailing(glob)
		}
	}
	return body + endpointSuffix
}

// nameGroups は body の名前の無いグループを <flag>_g<N> の名前付きにする (parse は名前付きの捕獲をフィールドにする。
// 名前の無いグループを parse に入れたときの扱いに頼らない)。(?: … ) と (?<name> … ) はそのまま。
func nameGroups(flag, body string) string {
	g := 0
	return openGroups(body, func() string {
		g++
		return "(?<" + flag + "_g" + strconv.Itoa(g) + ">"
	})
}

// uncaptureGroups は body の名前の無いグループを捕獲しないグループ (?: … ) にする。
func uncaptureGroups(body string) string { return openGroups(body, func() string { return "(?:" }) }

// openGroups は body の名前の無いグループの開きを open() に置き換える。(?: … ) と (?<name> … ) はそのまま。
func openGroups(body string, open func() string) string {
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		switch {
		case body[i] == '\\' && i+1 < len(body):
			b.WriteString(body[i : i+2])
			i++
		case body[i] == '(' && (i+1 >= len(body) || body[i+1] != '?'):
			b.WriteString(open())
		default:
			b.WriteByte(body[i])
		}
	}
	return b.String()
}

// EndpointsQuery はソース srcID が数える全画面のクエリ (1 本)。endpoints が空なら ok = false。
//
// 決定 (ADR 0031): 画面ごとに 1 本流すと画面の数だけ範囲を読むので、1 本にまとめる。filter は画面ごとの条件の和、
// group by は (時間幅, IP, UA) に、method・status (条件に使う画面があるとき) と glob ごとの印を足し、Go で画面に振り分ける。
// 除外のパスは全画面に共通なので filter だけで外す。
func EndpointsQuery(p Profile, srcID string, ea config.EndpointAbuse) (MergedQuery, bool) {
	specs := endpointSpecs(p, srcID, ea)
	if len(specs) == 0 {
		return MergedQuery{}, false
	}
	bin := strconv.Itoa(int(ea.WindowDuration()/time.Minute)) + "m"
	var exclude string
	if len(ea.ExcludePaths) > 0 {
		exclude = "path not like /" + pathAlternation(p.StripPrefix, ea.ExcludePaths) + "/"
	}
	var conds, metrics []string
	var marks []mark
	group := endpointGroupFields(p)
	methods, statuses := false, false
	var flags []string
	marked := map[string]bool{}
	for _, s := range specs {
		var partConds []string
		for _, pt := range s.parts {
			var paths []string
			for j, g := range pt.part.Paths {
				paths = append(paths, "path like /"+partPathRegex(p.StripPrefix, g, pt.part.AnyExtension)+"/")
				if f := pt.flags[j]; !marked[f] {
					marked[f] = true
					g, ext := g, pt.part.AnyExtension
					marks = append(marks, mark{f, func(name string) string { return flagRegexExt(name, p.StripPrefix, g, ext) }})
					flags = append(flags, f)
				}
			}
			partConds = append(partConds, and("("+strings.Join(paths, " or ")+")", inList("method", quoteAll(pt.part.Methods))))
		}
		status := inList("status", intsToStrings(s.ep.Statuses))
		if len(partConds) == 1 {
			// 部分が 1 つの画面は、前と同じ文 (パス・メソッド・ステータスの and)
			conds = append(conds, "("+and(partConds[0], status)+")")
		} else {
			// 部分ごとの条件の or。ステータスは画面の全体に掛ける
			for i, c := range partConds {
				partConds[i] = "(" + c + ")"
			}
			conds = append(conds, "("+and("("+strings.Join(partConds, " or ")+")", status)+")")
		}
		methods = methods || s.usesMethods()
		statuses = statuses || len(s.ep.Statuses) > 0
		metrics = append(metrics, endpointTruncatedPrefix+s.ep.Name)
	}
	if methods {
		group = append(group, "method")
	}
	if statuses {
		group = append(group, "status")
	}
	group = append(group, flags...)
	cond := strings.Join(conds, " or ")
	if exclude != "" {
		cond = "(" + cond + ") and " + exclude
	}
	// request_lines では、リクエストの時刻は最初の行の時刻 (1 段目の rl_first)
	seen := "@timestamp"
	if p.req != nil {
		seen = rlFirst
	}
	q := p.head(bin, "t", cond, marks, false, true, false, noPaths) +
		"\n| stats " + p.count() + " as " + endpointHits + ", min(" + seen + ") as first_seen, max(" + seen + ") as last_seen by " + p.binBy(bin, "t") + ", " +
		strings.Join(group, ", ") +
		"\n| sort " + endpointHits + " desc\n| limit " + strconv.Itoa(MaxRows)
	return MergedQuery{Name: endpointAbuse, Query: q, Metrics: metrics, Bin: p.binName("t"), Def: endpointDef(p.StripPrefix, specs),
		misread: func(rows []map[string]string) []string { return endpointUAKeys(specs, rows) }}, true
}

// matches は結果の行がこの画面の条件 (どれかの部分の glob の印があり、その部分の method に当たる。status は画面の全体) に当たるか。
func (s endpointSpec) matches(r map[string]string) bool {
	hit := false
	for _, p := range s.parts {
		if len(p.part.Methods) > 0 && !containsStr(p.part.Methods, r["method"]) {
			continue
		}
		for _, f := range p.flags {
			hit = hit || r[f] != ""
		}
	}
	return hit && statusIn(r["status"], s.ep.Statuses)
}

func pathAlternation(prefix string, globs []string) string {
	parts := make([]string, len(globs))
	for i, g := range globs {
		parts[i] = EndpointPathRegex(prefix, g)
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return "(" + strings.Join(parts, "|") + ")"
}

func containsStr(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}

// UAHash は User-Agent のハッシュ (sha256 の先頭 8 文字)。原文は残さない。
func UAHash(ua string) string {
	sum := sha256.Sum256([]byte(ua))
	return hex.EncodeToString(sum[:])[:8]
}

// endpointHit は結果の 1 行 (UA はハッシュにしたもの)。
type endpointHit struct {
	bin         time.Time
	ip, ua      string
	n           float64
	first, last time.Time
}

// collectEndpoints は endpoint_abuse 用の集計 (EndpointsQuery) を流して metric を出す。
func (c *Collector) collectEndpoints(ctx context.Context, q MergedQuery, from, to time.Time, sink collect.RecordSink) error {
	ea := c.checks.EndpointAbuse
	specs := endpointSpecs(c.prof, c.src.ID, ea)
	rows, err := c.fetch(ctx, q, from, to, ea.WindowDuration(), true)
	if err != nil {
		return err
	}
	hits := endpointHitsOf(specs, rows)
	redo, err := c.endpointRedo(ctx, q, from, to)
	if err != nil {
		return err
	}
	out := newSeenSink(sink)
	for _, s := range specs {
		if err := c.emitEndpoint(ctx, out, s.ep.Name, hits[s.ep.Name]); err != nil {
			return err
		}
	}
	for _, f := range ea.FollowUps {
		_, okFrom := hits[f.From]
		_, okTo := hits[f.To]
		if !okFrom || !okTo {
			continue
		}
		if err := c.emitFollow(ctx, out, f, hits[f.From], hits[f.To]); err != nil {
			return err
		}
	}
	return c.zeroEndpoints(ctx, q, specs, redo, from, to, out)
}

// endpointHitsOf は結果の行を画面ごとに分ける (画面ごとの空の一覧も入れる)。
func endpointHitsOf(specs []endpointSpec, rows []map[string]string) map[string][]endpointHit {
	hits := map[string][]endpointHit{}
	for _, s := range specs {
		hits[s.ep.Name] = nil
	}
	for _, r := range rows {
		t, ok := parseTime(r["t"])
		if !ok || r["ip"] == "" {
			continue
		}
		h := endpointHit{bin: t, ip: r["ip"], n: num(r[endpointHits])}
		h.first, _ = parseTime(r["first_seen"])
		h.last, _ = parseTime(r["last_seen"])
		if ua := r["ua"]; ua != "" && ua != "-" {
			h.ua = UAHash(ua)
		}
		// 1 つの要求は、設定の順で最初に当たった 1 行だけに数える (ADR 0153 の 5 節)
		for _, s := range specs {
			if s.matches(r) {
				hits[s.ep.Name] = append(hits[s.ep.Name], h)
				break
			}
		}
	}
	return hits
}

// endpointDef は画面の印の定義 (印の番号ごとの glob と、部分のメソッド)。画面の名前は入れない。
func endpointDef(prefix string, specs []endpointSpec) string {
	parts := []string{"endpoint", prefix}
	for _, s := range specs {
		for _, p := range s.parts {
			parts = append(parts, strings.Join(p.flags, ","), strings.Join(p.part.Paths, "\n"), strconv.FormatBool(p.part.AnyExtension), strings.Join(p.part.Methods, ","))
		}
		parts = append(parts, strings.Join(intsToStrings(s.ep.Statuses), ","))
	}
	return defOf(parts)
}

// endpointUAKeys は rows を specs で数えたときの、同じ UA の値の key (UA のハッシュが入るので、格子からは作れない)。
func endpointUAKeys(specs []endpointSpec, rows []map[string]string) []string {
	var out []string
	hits := endpointHitsOf(specs, rows)
	for _, s := range specs {
		bins := endpointBins(hits[s.ep.Name])
		for _, t := range sortedTimes(bins) {
			if top, n := bins[t].topUA(); n >= 2 {
				_, hm := binKey(t)
				out = append(out, s.ep.Name+"|"+hm+"|"+top)
			}
		}
	}
	return out
}

// endpointRedo は読み直した部品のある日 → 印の値。
func (c *Collector) endpointRedo(ctx context.Context, q MergedQuery, from, to time.Time) (map[string][]string, error) {
	if !c.hourly() {
		return nil, nil
	}
	spans, err := c.Parts.PartSpans(ctx, c.src.ID, q.Name, DayStart(from), to)
	if err != nil {
		return nil, err
	}
	return redoDays(spans), nil
}

// zeroEndpoints は、読み直した日の、値の無い幅に 0 を書き、読み直しの印を外す (ADR 0155)。
func (c *Collector) zeroEndpoints(ctx context.Context, q MergedQuery, specs []endpointSpec, redo map[string][]string, from, to time.Time, out *seenSink) error {
	if len(redo) == 0 {
		return nil
	}
	ea := c.checks.EndpointAbuse
	for _, day := range sortedKeys(redo) {
		for _, hm := range clockGrid(ea.WindowDuration()) {
			for _, s := range specs {
				for _, name := range []string{MetricEndpointCount, MetricEndpointIPs} {
					if err := out.zero(ctx, c.metric(day, name, s.ep.Name+"|"+hm, 0)); err != nil {
						return err
					}
				}
			}
			for _, f := range ea.FollowUps {
				if err := out.zero(ctx, c.metric(day, MetricEndpointFollow, f.From+">"+f.To+"|"+hm, 0)); err != nil {
					return err
				}
			}
		}
		for _, v := range redo[day] {
			for _, key := range strings.Split(v, "\n")[1:] {
				if err := out.zero(ctx, c.metric(day, MetricEndpointUAIPs, key, 0)); err != nil {
					return err
				}
			}
		}
	}
	return c.clearRedo(ctx, q.Name, DayStart(from), to)
}

func parseTime(s string) (time.Time, bool) {
	for _, layout := range []string{"2006-01-02 15:04:05.000", "2006-01-02 15:04:05", time.RFC3339Nano} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return epochMillis(s)
}

func binKey(t time.Time) (day, hm string) {
	return t.Format(record.DateLayout), t.Format("15:04")
}

type binAgg struct {
	n   float64
	ips map[string]bool
	ua  map[string]map[string]bool
}

// endpointBins は時間幅ごとの件数・異なる IP・UA ごとの IP。
func endpointBins(hits []endpointHit) map[time.Time]*binAgg {
	bins := map[time.Time]*binAgg{}
	for _, h := range hits {
		a := bins[h.bin]
		if a == nil {
			a = &binAgg{ips: map[string]bool{}, ua: map[string]map[string]bool{}}
			bins[h.bin] = a
		}
		a.n += h.n
		a.ips[h.ip] = true
		if h.ua != "" {
			if a.ua[h.ua] == nil {
				a.ua[h.ua] = map[string]bool{}
			}
			a.ua[h.ua][h.ip] = true
		}
	}
	return bins
}

// topUA は最も多くの IP にまたがる UA のハッシュと、その IP の数。
func (a *binAgg) topUA() (top string, n int) {
	for ua, ips := range a.ua {
		if len(ips) > n || (len(ips) == n && ua < top) {
			top, n = ua, len(ips)
		}
	}
	return top, n
}

func (c *Collector) emitEndpoint(ctx context.Context, sink collect.RecordSink, name string, hits []endpointHit) error {
	bins := endpointBins(hits)
	for _, t := range sortedTimes(bins) {
		a := bins[t]
		day, hm := binKey(t)
		key := name + "|" + hm
		if err := sink.Emit(ctx, c.metric(day, MetricEndpointCount, key, a.n)); err != nil {
			return err
		}
		if err := sink.Emit(ctx, c.metric(day, MetricEndpointIPs, key, float64(len(a.ips)))); err != nil {
			return err
		}
		top, topN := a.topUA()
		if topN >= 2 {
			if err := sink.Emit(ctx, c.metric(day, MetricEndpointUAIPs, key+"|"+top, float64(topN))); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *Collector) emitFollow(ctx context.Context, sink collect.RecordSink, f config.FollowUp, from, to []endpointHit) error {
	within := f.WithinDuration()
	type span struct{ first, last time.Time }
	toByIP := map[string][]span{}
	for _, h := range to {
		toByIP[h.ip] = append(toByIP[h.ip], span{h.first, h.last})
	}
	// (時間幅, IP) ごとの from の最初の時刻
	type binIP struct {
		bin time.Time
		ip  string
	}
	firsts := map[binIP]time.Time{}
	for _, h := range from {
		k := binIP{h.bin, h.ip}
		if cur, ok := firsts[k]; !ok || h.first.Before(cur) {
			firsts[k] = h.first
		}
	}
	counts := map[time.Time]float64{}
	for k, first := range firsts {
		for _, s := range toByIP[k.ip] {
			if s.last.After(first) && !s.first.After(first.Add(within)) {
				counts[k.bin]++
				break
			}
		}
	}
	for _, t := range sortedTimes(counts) {
		day, hm := binKey(t)
		if err := sink.Emit(ctx, c.metric(day, MetricEndpointFollow, f.From+">"+f.To+"|"+hm, counts[t])); err != nil {
			return err
		}
	}
	return nil
}

func sortedTimes[T any](m map[time.Time]T) []time.Time {
	out := make([]time.Time, 0, len(m))
	for t := range m {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Before(out[j]) })
	return out
}
