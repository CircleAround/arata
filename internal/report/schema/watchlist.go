package schema

import (
	"fmt"
	"strings"
)

// 見張りの一覧の状態 (Watchlist.State)。
const (
	WatchlistOK       = "ok"       // 今のファイルを使った
	WatchlistPrevious = "previous" // ファイルを読めず、前に読めた内容を使った
	WatchlistNone     = "none"     // 読めず、前に読めた内容も無い (見ていない)
)

// MaxWatchUnseen は報告に載せる「見えていない」の行の上限。
const MaxWatchUnseen = 200

// Watchlist は、人が置いた見張りの一覧 (ADR 0166) の、この回の状態。チェック watchlist か、例外 (except) の在る検査の走った報告にだけ付く。
// 対象と ref の値は持たない (行は id で指す)。
type Watchlist struct {
	State string `json:"state" jsonschema:"enum=ok|previous|none" desc:"ok = 今のファイルを使った、previous = 読めないので前に読めた内容を使った、none = 前に読めた内容も無く、何も見ていない"`
	// Version は使った一覧の版 (S3 の版の ID か、中身の sha256 の先頭 12 桁)。none なら無い。
	Version string `json:"version,omitempty"`
	// Rows は使った行の数 (期限を過ぎた行・まだ始まっていない行も含む)。
	Rows int `json:"rows"`
	// Expiring は 24 時間以内に期限が来る行 (見張りと例外。期限の早い順)。
	Expiring []WatchExpiring `json:"expiring,omitempty"`
	// Unseen は、行が見る期間のうち、見えていない所。ここに在る時間は「何も無かった」を意味しない。無ければ出さない。
	Unseen []WatchUnseen `json:"unseen,omitempty"`
	// UnseenDropped は MaxWatchUnseen を超えて載せなかった数。
	UnseenDropped int `json:"unseen_dropped,omitempty"`
	// Excepted は、この回に走った検査の例外の行。
	Excepted []WatchExcepted `json:"excepted,omitempty" desc:"この回に走った検査の、期間が掛かる例外 (一覧の except) の行。何も外さなかった行も出す。一覧を読めない回は効かせないので、無い"`
}

// 例外を効かせなかった訳 (WatchExcepted.Overridden)。
const (
	ExceptWatched     = "watch"
	ExceptBadWatchRow = "bad_watch_row"
)

// WatchExcepted は、例外の 1 行の、この回の働き。
type WatchExcepted struct {
	ID    string `json:"id"`
	Check string `json:"check"`
	// Operations は外した操作の数。
	Operations float64 `json:"operations" desc:"外した操作 (要求) の数。前の日の頭からこの回までの数なので、回をまたいで足さない"`
	Findings   int     `json:"findings" desc:"この例外が無ければ出ていて、消えたか軽くなった指摘の数。複数の例外が同じ指摘に効けば、それぞれに数える"`
	// UnknownHours は long_activity だけ。
	UnknownHours int    `json:"unknown_hours,omitempty" desc:"long_activity だけ。口の内訳に全部は残っておらず、例外の操作が在っても引けなかったかもしれない時の数。operations が 0 でこれも無ければ、当たる操作が無かった"`
	Overridden   string `json:"overridden,omitempty" desc:"効かせなかった訳。watch = 同じ操作を見る見張りと期間が重なる (重なる所だけ効かせない)、bad_watch_row = 同じ対象の見張りの行に誤りがある (全部効かせない)。開いた語彙"`
}

// WatchExpiring は、もうすぐ期限の来る行。
type WatchExpiring struct {
	ID      string `json:"id"`
	Expires string `json:"expires"`
}

// WatchUnseen は、見えていない所 1 つ。同じ所の行は IDs にまとめる。
type WatchUnseen struct {
	IDs    []string `json:"ids"`
	Source string   `json:"source,omitempty" desc:"ソースの id。no_material では無い (どのソースにも材料が無い)"`
	Reason string   `json:"reason" desc:"not_read = その時のログをまだ読んでいない、not_built = 行を足す前で、対象の分を作っていない、truncated = 行の上限で切れた、no_endpoints = 口を読む前の部品、no_anonymous = 番号の無い書き込みを読んでいない、no_material = 材料を出すソースが設定に無い、mark_unknown = ログインの印を決められない。開いた語彙"`
	// From と To は見えていない時間 (RFC 3339、UTC。To は含まない)。no_material と、設定のせいの no_anonymous では無い。
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	// Operations は、見えていない語 (全部の語なら無い)。
	Operations []string `json:"operations,omitempty"`
}

func (w *Watchlist) markdown(b *strings.Builder) {
	if w == nil {
		return
	}
	state := map[string]string{WatchlistOK: "今のファイル", WatchlistPrevious: "ファイルを読めず、前に読めた内容", WatchlistNone: "読めず、前に読めた内容も無い (何も見ていない)"}[w.State]
	fmt.Fprintf(b, "- 見張りの一覧 (watchlist): %s。%d 行", state, w.Rows)
	if w.Version != "" {
		fmt.Fprintf(b, " (版 %s)", w.Version)
	}
	b.WriteString("\n")
	for _, e := range w.Expiring {
		fmt.Fprintf(b, "  - もうすぐ期限: %s (%s)\n", e.ID, e.Expires)
	}
	for _, u := range w.Unseen {
		fmt.Fprintf(b, "  - 見えていない: %s", idsText(u.IDs))
		if u.Source != "" {
			fmt.Fprintf(b, " %s", u.Source)
		}
		if u.From != "" {
			fmt.Fprintf(b, " %s 〜 %s", u.From, u.To)
		}
		fmt.Fprintf(b, " (%s", u.Reason)
		if len(u.Operations) > 0 {
			fmt.Fprintf(b, ": %s", strings.Join(u.Operations, ", "))
		}
		b.WriteString(")\n")
	}
	if w.UnseenDropped > 0 {
		fmt.Fprintf(b, "  - 見えていない所は、ほかに %d\n", w.UnseenDropped)
	}
	for _, x := range w.Excepted {
		fmt.Fprintf(b, "  - 例外: %s (%s) 外した操作 %.0f、消えたか軽くなった指摘 %d", x.ID, x.Check, x.Operations, x.Findings)
		if x.UnknownHours > 0 {
			fmt.Fprintf(b, "、引けなかったかもしれない時 %d", x.UnknownHours)
		}
		switch x.Overridden {
		case ExceptWatched:
			b.WriteString("。見張りと重なる所は効かせていない")
		case ExceptBadWatchRow:
			b.WriteString("。同じ対象の見張りの行に誤りがあるので、効かせていない")
		}
		b.WriteString("\n")
	}
}

func idsText(ids []string) string {
	const show = 5
	if len(ids) <= show {
		return strings.Join(ids, ", ")
	}
	return fmt.Sprintf("%s ほか %d", strings.Join(ids[:show], ", "), len(ids)-show)
}
