package checks

import (
	"slices"
	"strings"

	"github.com/CircleAround/arata/internal/config"
)

// LoginMarkNames は、観測の data にあるログインの印の名前 (marks) と、当たった印の組 (alone。印の名前を + でつないだもの) を返す。
// 決定 (#416): 印の語彙 (config.LoginFollowupMarks) に無い値と、語彙だけでできていない組は落とす (data の値をそのまま外に出さない)。無ければ nil。
func LoginMarkNames(o Observation) (marks, alone []string) {
	known := func(s string) bool { return slices.Contains(config.LoginFollowupMarks, s) }
	for _, m := range evStrings(o.Data["marks"]) {
		if known(m) {
			marks = append(marks, m)
		}
	}
	for _, g := range evStrings(o.Data["alone"]) {
		if names := strings.Split(g, "+"); !slices.ContainsFunc(names, func(s string) bool { return !known(s) }) {
			alone = append(alone, g)
		}
	}
	return marks, alone
}
