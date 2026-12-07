# 0108. 禁止語の検査 (words) も、PR ではその PR のコミットと枝の名前だけを読み、手元では push の前に送るコミットを読む (0088 の「禁止語の範囲は変えない」を置き換え)

- 日付: 2026-12-07
- 状態: 採用

## 背景

ADR 0088 は gitleaks の PR の検査をその PR のコミット (`base..head`) に絞り、禁止語 (`words` ジョブ、`tools/wordscan -mode history`) は全履歴のままにした。
`-mode history` は全部の参照から届くオブジェクトと、全部の参照の名前を読む。PR の CI は全部の枝を fetch するので、ある枝の 1 件 (ファイル・メッセージ・枝の名前) で、関係のないほかの PR まで落ちる (Issue #175)。
手元の `make scan-sensitive-push` は gitleaks だけで、コミットした禁止語は push の後の CI まで見つからなかった。

## 決定

- `wordscan -mode history` に `-range <base>..<head>` を足す。範囲のコミットから届き base から届かないオブジェクト (ファイル・削除したファイル・tree のファイル名・コミットメッセージ) だけを読み、参照の名前は読まない
- `words` ジョブは、PR では `-range base..head`、それ以外 (main への push・定期実行・手動) は今までどおり全履歴と全部の参照の名前
- PR の枝の名前は、範囲では読まないので、タイトル・本文と同じファイルに書いて読む
- 範囲が読めないとき (存在しないコミットなど) と、`-` で始まる範囲は入力のエラー (終了コード 2)。黙って通さない
- 手元の `make scan-sensitive-push` も、gitleaks と同じ範囲 (上流があれば `上流..HEAD`、無ければ `origin/main..HEAD`) の禁止語を読む。語の一覧のファイルは `make scan-sensitive` と同じものを使う

## 検討した選択肢

- **PR でも全履歴のまま、手元の手順だけ足す**: 0088 と同じ理由で、手順を忘れた 1 件でほかの PR が止まることは変わらない
- **`wordscan` を使わず、`git log -p base..head` の文字列を `-mode dir` で読む**: 削除したファイルの名前やバイナリの扱いが `-mode history` と変わり、読み方が 2 つになる
- **範囲でも参照の名前を全部読む**: ほかの枝の名前で関係のない PR が落ちる。この PR の枝の名前だけを読めば足りる
- **手元の push の前は禁止語を読まない (今まで)**: 語の一覧は `make scan-sensitive` で既に手元にあり、読む量も送るコミットだけなので、読まない理由が無い

## 結果 (良い点・引き受けるコスト)

- 良い点: ある枝の禁止語で、ほかの PR は落ちない。gitleaks と CI・手元の範囲がそろう。push の前に禁止語の入ったコミットを止められる
- 引き受けるコスト
  - PR を出していない枝は、main への push か定期実行まで CI で読まれない (0088 と同じ)
  - main への push と定期実行は全履歴なので、残っている枝の検出で main の CI は落ちる (意図した動き。公開されている枝は読み続ける)
  - pre-push のフック (`tools/scan-commits.sh --pre-push`) は gitleaks だけのまま。禁止語は `make scan-sensitive-push` で読む
  - 語の一覧のファイルが無い手元では `make scan-sensitive-push` が失敗する (`make scan-sensitive` と同じ。黙って通さない)
