# 0118. 設定上は動くことになっているが何も見ていないチェック (idle) を、設定の段と実行の段で知らせる

- 日付: 2026-12-09
- 状態: 採用 (2026-12-09、オーナーの了承のもと開発リードの判断)
- 関係する判断: ADR 0014 (暗黙の既定を持たない・CHECK_UNUSED)・0015 (取れない種類は skip)・0018 (arata と aratam は出力だけで連携)・0030 (`endpoint_abuse`)・
  0050 (`log_hygiene` の Disabler)・0054 (機械が読む出力と code)・0087 (設定が空のチェックは要る記録も引かない)・0094 (`rate_limited_ip`)

例の値はすべて架空。

## 背景

実際の監査で、`profiles` に入れたチェックが毎回 0 件のまま、何も見ていなかった。利用者は「平常で 0」と区別できなかった。形は 3 つあった。

1. **設定が空**: `endpoint_abuse` の `endpoints` が空 (既定) のとき、Evaluate は何もせずに 0 件を返していた。skip にもならず、WARN も report の印も無い
2. **要る記録を出すソースが無い**: `login_bruteforce` などは `http_access`、`waf_block_trend` などは wafv2 のソースが要る (`docs/ai/logs.md` の表)。
   そのソースが設定に 1 つも無い
3. **設定は正しいが材料が 0**: `rate_limited_ip` は 429 の行を数えるが、アプリが 429 を一度も返さないなら材料は 0

2026-12-09 の main で読んだ事実:

- 2 は run で skip され、`coverage.checks_skipped` に理由 (`no http_access source`) が出ていた。doctor も warn の行を出していた。
  要る記録はチェックの `Needs()` の 1 か所で持ち、logs.md の表もそこから作ってテストで固定している
- ただし run のログ (WARN) は出ず、`config check` は見ず、`checks_skipped` は「設定のせいで動かない」と「この回だけソースが失敗した」を機械で区別できない。
  aratam は両方を「スキップしたチェック」として毎回 (hourly も) 同じ形で出していた
- 1 は `log_hygiene` などと同じ `Disabler` (ADR 0050) になっていなかった
- 3 は、どの出力にも現れない
- 既存の `CHECK_UNUSED` は「どのプロファイルにも入っていないチェック」で、向きが逆

## 決定

### 1. 設定の段で分かる idle (1 と 2)

- 定義: プロファイルに入っているチェックで、(a) 設定が空で何も見ない (`checks.Disabler`。`endpoint_abuse` の `endpoints` が空を足す)、
  または (b) 要る記録 (`Needs()`、保存済みの集計だけを読むものは `StoredNeeds()`) を出すソースが設定に 1 つも無いもの。
  設定だけで決まり、AWS にもストアにも繋がずに分かる。判定は engine の 1 つの関数 (`IdleChecks`) にし、doctor・`config check`・run が同じものを使う
- `config check`: idle のチェックを `warn` の行 (item `check`) で出す。終了コードは変えない (意図して雛形のまま置いている設定もある)
- `doctor`: 今の warn の行に code `CHECK_IDLE` を付ける (文言は変えない)
- run / evaluate: 実行したプロファイルに idle のチェックがあれば、WARN を 1 行 (code `CHECK_IDLE`、`profile`、`checks` に名前の並び)。理由は report に書く
- report.json: `coverage.checks_skipped[]` に `cause` を足す (互換。項目を足すだけ)。値は
  - `idle`: 設定のせいで動かない (上の (a)(b))。設定を直すまで毎回同じ
  - `failed`: 要る記録を出すソースがこの回の収集で失敗した
  - `unavailable`: collector が「取れない」と報告した (GuardDuty が無効、ID の付いた行が 0 件など。ADR 0015)
  - `not_collected`: 要る記録を出すソースは設定にあるが、この回の run では読まなかった
  古い版が書いた報告には `cause` が無い (読む側は区別なしとして扱う)

### 2. 実行して分かる「材料が 0」(3)

- 指摘が 0 なのは普通。区別したいのは「材料 (そのチェックが判定に使う行) が 0」で、これは指摘の数からは分からない
- 材料を数えられるチェックは、窓の中で読んだ材料の数を返す (任意の interface。チェックごとに「何を数えるか」を決め、設計書に書く。
  例: `rate_limited_ip` は 429 の行、利用者ごとのチェックは ID の付いた行)。report.json の `coverage` にチェックごとの数を出す (項目を足すだけ)。
  数えないチェック (CloudTrail の注目イベントのように、0 が平常そのもののもの) は出さない
- WARN は、材料が**続けて 0** のときだけにする。1 回 (1 日) の 0 は平常でありうる (`rate_limited_ip` の 429 は、出ない日もある)。
  決め方: そのチェックの材料が、窓の終わりから遡った**収集した UTC の日の 7 日すべてで 0** なら WARN (新しい code)。収集した日が 7 日に満たない間は出さない。
  日数は規則で固定する (設定にしない。チェックごとの平常帯の日数と別の値を利用者に持たせない。ADR 0014 の「暗黙の既定」は、動くチェックの選び方の話で、規則の定数は当たらない)
- aratam は段 2 の数を通知に出さない (WARN と report の値で足りる。要るなら別に決める)
- 実装は別の PR (段 2)

### 3. aratam の規則 (docs/aratam.md 2 章)

- aratam は判定を LLM に任せない。`checks_skipped` の `cause: idle` は、規則で次のように扱う
  - 「スキップしたチェック」の行には出さない。idle は「今回取れなかった」ではなく設定の状態で、hourly のたびに同じ行が出ると読み飛ばされる
  - 窓が 6 日以上と読める報告 (weekly のプロファイル) にだけ、「設定上動いていないチェック N 個 (0 件は平常ではなく、何も見ていない。理由は `arata doctor`): 名前」を
    1 行出す (取れていないものの欄。静かな通知 on_quiet: short にも添える。静かな週ほど気づきにくいため)。理由はチェックごとに長いので出さない
  - 静かの判定は変えない (idle だけで毎週の通知が「静かでない」にならない)
- `failed`・`unavailable`・`not_collected` と、`cause` の無い (古い版の) 報告は、今までどおり「スキップしたチェック」に出す

## 検討した選択肢

- **新しい code だけを足し、report は変えない**: aratam が idle と失敗を区別できず、hourly のたびに同じ行が出る今の問題が残る。却下
- **idle のチェックを `checks_run` に入れて 0 件として扱う**: 何も見ていないのに「実行した」と書くことになる。却下
- **report に `checks` (チェックごとの status) の新しい節を作る**: `checks_run` / `checks_skipped` と重なる。既存の節に `cause` を足すほうが読む側の直しが小さい
- **idle を `config check` の ng にする**: 雛形のまま `default-daily` を使う設定は、endpoints を書くまで必ず ng になる。動かないこと自体は誤りではないので warn
- **aratam で idle を毎回出す**: 今の形。毎時同じ行が出て読まれなくなった。週次の 1 行にした
- **aratam で idle を daily にも出す**: daily も毎日同じ行になる。設定の段の警告 (doctor・config check・run の WARN) があるので、通知は週次に絞った
- **材料が 0 の WARN を 1 回の 0 で出す**: 429 のように、ふだん出ない日がある材料で毎日 WARN になる。7 日続けて 0 にした
- **材料が 0 の日数を設定にする**: 利用者が値を決める材料が無い。規則で固定した

## 結果

- 良い点: 「平常で 0」と「何も見ていない」を、設定の段 (config check・doctor) と実行の段 (WARN・report) の両方で区別できる。通知は週に 1 行で、毎時の雑音にならない
- 引き受けるコスト: 雛形のまま `endpoint_abuse` を入れている設定では、`endpoints` を書くか profiles から外すまで、run のたびに `CHECK_IDLE` の WARN が出る
  (`CHECK_UNUSED` と同じく終了コードは変えない)。材料の数 (段 2) はチェックごとに数え方を書く手間がある
