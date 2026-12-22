package ai

import "strings"

// 設定 (arata.yaml) のほかに人が書くファイルの、項目の一覧。`arata help ai <名前>` と docs/ のファイルを、config と同じ部品で、埋め込んだスキーマから作る。
//
// 決定: どちらも 1 トピック 150 行に収まるので、節ごとに分けない。名前はスキーマ (`arata schema <名前>`) と同じにする。
// docs/ のファイルも名前ごとに分ける (書く人も、書く時期も違う)。
type fileDoc struct {
	name, file string // スキーマの名前、書くファイル
	what       string // 見出し
	check      string // 確かめるコマンド
	intro      string // 使い方に足す箇条
	source     string // 作り直しの 1 つ目 (型のパッケージとテスト)
}

var fileDocs = []fileDoc{
	{name: "allowlist", file: "allowlist.yaml", what: "既知リスト", check: "arata config check", source: "./internal/allowlist -run TestAllowlistSchema",
		intro: "- 人が承認したものだけを書く。承認の判断と `arata approve` の使い方は `arata help ai approve`。approve が書かない節 (assume_pairs・oidc_subjects など) は、人が直接書く\n"},
	{name: "aratam-config", file: "aratam.yaml", what: "aratam の設定", check: "aratam config check", source: "./internal/notify -run TestConfigSchema",
		intro: "- 雛形は `aratam config init`。トークンと Webhook の URL は秘密なので、値でなく環境変数の名前を書く\n"},
}

func fileDocOf(name string) fileDoc {
	for _, f := range fileDocs {
		if f.name == name {
			return f
		}
	}
	panic("no file doc named " + name)
}

func fileTopic(name string) Topic {
	return Topic{Name: "ai " + name, gen: func() string {
		f := fileDocOf(name)
		return "# " + f.what + " (" + f.file + ") の項目\n\n## 使い方\n\n" +
			"- 表は、この版の arata のスキーマ (`arata schema " + f.name + "`) から作っている。エディタの補完にはスキーマを使う\n" +
			"- 書いた後は `" + f.check + "` で確かめる\n" + f.intro + "\n" + f.body(cell)
	}}
}

// FileDoc は docs/<name>.md の本文。
func FileDoc(name string) string {
	f := fileDocOf(name)
	return "# " + f.what + " (" + f.file + ") の項目の一覧\n\n" +
		"<!-- 手で直さない。型のタグ → schemas/" + f.name + ".schema.json から作る。\n" +
		"     作り直し: go test " + f.source + " -update の後に go test ./docs/ai -run TestFileDocsAreGenerated -update -->\n\n" +
		"同じ内容を、使っている版の arata から引ける (`arata help ai " + f.name + "`)。エディタの補完には JSON Schema (`arata schema " + f.name + "`) を使う。\n" +
		"書いた後は `" + f.check + "` で確かめる。\n\n" + f.intro + "\n" + f.body(docCell)
}

func (f fileDoc) body(esc func(string) string) string {
	root := schemaRoot(f.name)
	var tables strings.Builder
	for _, s := range sectionsOf(root) {
		tables.WriteString("\n## " + s.name + "\n\n" + s.table(esc))
	}
	template := strings.Contains(tables.String(), configTemplateLabel)
	return "## 表の読み方\n\n" + configReading(f.check, template, "") + "\n## 最上位の項目\n\n" + configTop(root, esc) + tables.String()
}
