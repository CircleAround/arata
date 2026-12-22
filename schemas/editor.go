package schemas

import (
	"regexp"
	"strings"
)

// 人が書くファイルの雛形 (arata.yaml・allowlist.yaml・aratam.yaml) の先頭の、エディタ (yaml-language-server) がスキーマを見つける行。
//
// 決定: URL は、書き出した版のタグのファイルを指す。版とスキーマが揃い、後からリポジトリの main が進んでも変わらない。
// 版の付かないビルド (dev、git describe の形、-dirty) には対応するタグが無いので、main を指す。
// 行はコメントで、arata も aratam も読まない。取りに行くのはエディタだけで、設定の値は送られない。
const editorURL = "https://raw.githubusercontent.com/CircleAround/arata/"

var (
	releaseRE = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`) // release.yml が通すタグの形
	refRE     = regexp.MustCompile(`(?m)^#[ \t]*yaml-language-server:[ \t]*\$schema=` + regexp.QuoteMeta(editorURL) +
		`([A-Za-z0-9._-]{1,100})/schemas/([a-z-]{1,40})` + regexp.QuoteMeta(suffix) + `[ \t]*\r?$`)
)

// Released は version がリリースのタグの形か。長さの上限は、読む側 (refRE) と揃える。
func Released(version string) bool {
	return len(version) <= 100 && releaseRE.MatchString(version) && !strings.HasSuffix(version, "-dirty")
}

// EditorLine は、版 version の、スキーマ name を指す行 (改行つき)。
func EditorLine(version, name string) string {
	ref := "main"
	if Released(version) {
		ref = version
	}
	return "# yaml-language-server: $schema=" + editorURL + ref + "/schemas/" + name + suffix + "\n"
}

// EditorRef は、body にある EditorLine の形の行の版 (タグか main)。name のスキーマを指す行が無ければ空。
// ほかの場所を指す行 (手元のファイル、別の URL) は、利用者が選んだものなので読まない。
func EditorRef(body []byte, name string) string {
	for _, m := range refRE.FindAllSubmatch(body, -1) {
		if string(m[2]) == name {
			return string(m[1])
		}
	}
	return ""
}
