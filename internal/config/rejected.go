package config

import (
	"fmt"
	"regexp"
	"strings"
)

// MaxRejectedPaths は request.rejected_paths の数の上限 (クエリ A の長さのため)。
const MaxRejectedPaths = 5

// idSegment は glob で ID の区間と読む書き方 (:id・数字だけ・UUID。cwlogs の globParts と同じ)。
var idSegment = regexp.MustCompile(`^(:id|[0-9]+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$`)

// idValue は、ID の区間 (idSegment) が当たる値 (cwlogs の idSegment の正規表現と同じ意味。UUID は区切りの位置を見ない形)。
var idValue = regexp.MustCompile(`^([0-9]+|[0-9a-fA-F-]{36})$`)

// ValidateRejectedPaths は request.rejected_paths (アプリが弾いた要求のパス。ADR 0122) の形を確かめる。
//
// 決定 (ADR 0122): 照合は passed_exempt と同じ glob だが、最後の区間は決まった文字 (`*`・`:id`・数字・UUID でない) に限る。
// 当たった 3xx は「通った」から外れるので、`/**` や `/api/**` のように広く当たるものを書くと、本当に通った書き込みが見えなくなる。
func ValidateRejectedPaths(paths []string) error {
	if len(paths) > MaxRejectedPaths {
		return fmt.Errorf("request.rejected_paths: at most %d paths (got %d)", MaxRejectedPaths, len(paths))
	}
	seen := map[string]bool{}
	for i, p := range paths {
		if err := validateGlobPath(p); err != nil {
			return fmt.Errorf("request.rejected_paths[%d]: %w", i, err)
		}
		if last := p[strings.LastIndexByte(p, '/')+1:]; last == "" || strings.Contains(last, "*") || idSegment.MatchString(last) {
			return fmt.Errorf("request.rejected_paths[%d]: the last segment of %q must be fixed text (no *, :id, number, UUID or trailing /): a 3xx that matches no longer counts as passed, so write only the path your app logs for a request it turned away (e.g. /unauthenticated)", i, p)
		}
		if seen[p] {
			return fmt.Errorf("request.rejected_paths[%d]: %q is listed twice", i, p)
		}
		seen[p] = true
	}
	return nil
}

// validateRejectedPaths は request.rejected_paths と、それを使うのに要る項目 (クエリ A の「通った」は state・メソッド・ステータスを読むソースだけ) を確かめる。
func (s *Source) validateRejectedPaths() error {
	if len(s.Request.RejectedPaths) == 0 {
		return nil
	}
	if err := ValidateRejectedPaths(s.Request.RejectedPaths); err != nil {
		return err
	}
	if g, _ := s.Request.UserGroups(); !containsString(g, "user_state") {
		return fmt.Errorf("request.rejected_paths needs user_state in request.user_id.regex (passed requests are counted only for sources that read it)")
	}
	for _, f := range []string{"method", "status"} {
		if !s.extractsField(f) {
			return fmt.Errorf("request.rejected_paths needs request.lines to capture %s", f)
		}
	}
	return nil
}

// rejectedConflict は、弾いたパスと重なる passed_exempt・after_reset の入口があれば誤りを返す。
// 決定 (ADR 0122): 「アプリが弾いた印」と「通すと決めた入口・見張る書き込みの入口」は両立しない。重なると、見張る入口の 3xx が黙って数から消える。
func (u UserInactiveAccess) rejectedConflict(paths []string) error {
	for _, p := range paths {
		for i, e := range u.PassedExempt {
			if GlobsOverlap(p, e.Path) {
				return fmt.Errorf("request.rejected_paths: %q overlaps checks.user_inactive_access.passed_exempt[%d] (%s %s): keep it in only one (rejected_paths when the app turned the request away)", p, i, e.Method, e.Path)
			}
		}
		for _, kind := range u.AfterReset.Kinds() {
			for i, e := range u.AfterReset.Endpoints(kind) {
				if e.Overlaps(p) {
					return fmt.Errorf("request.rejected_paths: %q overlaps checks.user_inactive_access.after_reset.%s[%d] (%s): its 3xx would no longer be counted", p, kind, i, e)
				}
			}
		}
	}
	return nil
}

// GlobsOverlap は 2 つの glob (passed_exempt と同じ書き方) の両方に当たるパスがありうるか。
// 見落とさない向きの近似: 区間の一部に `*` のある区間どうしは、重なるとみなす。空の区間 (末尾の "/"・"//") は無いものとして比べる。
func GlobsOverlap(a, b string) bool {
	split := func(g string) []string { return strings.FieldsFunc(g, func(r rune) bool { return r == '/' }) }
	x, y := split(a), split(b)
	// ok[i][j] は x[i:] と y[j:] が重なりうるか (後ろから埋める。"**" の並びで指数時間にしない)
	ok := make([][]bool, len(x)+1)
	for i := range ok {
		ok[i] = make([]bool, len(y)+1)
	}
	for i := len(x); i >= 0; i-- {
		for j := len(y); j >= 0; j-- {
			switch {
			case i == len(x) && j == len(y):
				ok[i][j] = true
			case i < len(x) && anySegments(x[i]):
				ok[i][j] = ok[i+1][j] || j < len(y) && ok[i][j+1]
			case j < len(y) && anySegments(y[j]):
				ok[i][j] = ok[i][j+1] || i < len(x) && ok[i+1][j]
			case i < len(x) && j < len(y):
				ok[i][j] = segmentsOverlap(x[i], y[j]) && ok[i+1][j+1]
			}
		}
	}
	return ok[0][0]
}

// anySegments は 0 個以上の区間に当たりうる区間か (`**`。`***` のような並びは空の区間に当たるので、同じに見る)。
func anySegments(s string) bool { return len(s) > 1 && strings.Trim(s, "*") == "" }

func segmentsOverlap(a, b string) bool {
	idA, idB := idSegment.MatchString(a), idSegment.MatchString(b)
	wildA, wildB := strings.Contains(a, "*"), strings.Contains(b, "*")
	switch {
	case wildA && (wildB || idB), wildB && idA, idA && idB:
		return true
	case idA:
		return idValue.MatchString(b) // ID の区間は、ID の形の文字どおりの区間に当たる (36 字の 16 進と - の並びなど)
	case idB:
		return idValue.MatchString(a)
	case wildA:
		return matchStars(a, b)
	case wildB:
		return matchStars(b, a)
	}
	return a == b
}

// matchStars は `*` を含む区間 g が文字どおりの区間 s に当たるか。
func matchStars(g, s string) bool {
	parts := strings.Split(g, "*")
	first, last := parts[0], parts[len(parts)-1]
	if len(s) < len(first)+len(last) || !strings.HasPrefix(s, first) || !strings.HasSuffix(s, last) {
		return false
	}
	s = s[len(first) : len(s)-len(last)]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return true
}
