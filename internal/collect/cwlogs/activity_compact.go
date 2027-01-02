package cwlogs

import (
	"regexp"
	"strings"
)

// クエリ A の短い形 (ADR 0150)。取り合いの見方を選んだときだけ使う。

var (
	aggAlias  = regexp.MustCompile(`^.* as (\w+)$`)
	soloParse = regexp.MustCompile(`^\| parse \w+ /\^\(\?<(\w+)>[^()<]*\)\$/$`)
)

// nameCount は q の中に name が語として出る回数。
func nameCount(q, name string) int {
	return len(regexp.MustCompile(`\b`+name+`\b`).FindAllStringIndex(q, -1))
}

// dropUnused は、後ろの段で 1 度も使わない 1 段目の集計と、名前付きの捕獲が 1 つで、それをどこでも使わない parse の行を落とす。
// 結果の行の列は最後の stats だけが決めるので、どこからも読まれない名前を落としても結果は変わらない (TestCompactActivityQuerySameRows)。
// 行の順は、後ろから見る (後ろの行を落として使われなくなった名前も落とす)。
func dropUnused(q string) string {
	i := strings.Index(q, "\n| stats ")
	j := i + 1 + strings.Index(q[i+1:], "\n")
	line := q[i+len("\n| stats ") : j]
	by := strings.LastIndex(line, " by ")
	var keep []string
	for _, a := range strings.Split(line[:by], ", ") {
		if m := aggAlias.FindStringSubmatch(a); m != nil && nameCount(q, m[1]) == 1 {
			continue
		}
		keep = append(keep, a)
	}
	q = q[:i] + "\n| stats " + strings.Join(keep, ", ") + line[by:] + q[j:]
	lines := strings.Split(q, "\n")
	for n := len(lines) - 1; n >= 0; n-- {
		if m := soloParse.FindStringSubmatch(lines[n]); m != nil && nameCount(strings.Join(lines, "\n"), m[1]) == 1 {
			lines = append(lines[:n], lines[n+1:]...)
		}
	}
	return strings.Join(lines, "\n")
}
