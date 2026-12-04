# 0097. stream_prefix の外のストリームに出た形式の行を、解釈率のクエリの中で数えて知らせる

- 日付: 2026-12-04
- 状態: 採用 (2026-12-04、開発リードの判断)

## 背景

`stream_prefix` を持つ `cloudwatch-logs` のソースは、前処理の先頭に `filter @logStream like /^<接頭辞>/` を置き、接頭辞に当たるストリームだけを集計する (設計書 2 章)。
送る側でストリームの名前が変わると (例: 実行環境の移行で `web/` に加えて `web-arm64/` にも出るようになった)、移った行は黙って集計から落ちる。
これまで気づく手がかりは、探索パスなどの metric が減ることと、解釈率が下がること (ADR 0096) だけで、全部の行が移るまで、あるいは移った割合が大きくなるまで気づけなかった。

確かめた事実 (AWS の文書。2026-12-04 に読んだ):

- 「CloudWatch Logs Insights queries incur charges based on the amount of uncompressed log data scanned」
  (https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AnalyzingLogData.html)
- `@logStream` は既定の field index に入っているが、索引を使えるのは `filter <項目> =` と `filter <項目> IN` だけ。
  「Queries with `filter fieldName like` don't use indexes and always scan all log events in the selected log groups.」
  (https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_QuerySyntax-Filter.html。既定の索引の一覧は CloudWatchLogs-Field-Indexing-Syntax.html)

つまり今の `like` の filter は読む量を減らしていない。filter をやめても、読む量は変わらない見込み (実データの BytesScanned では確かめていない)。

## 決定

### 1. collect で毎回数える (クエリの本数も読む量も変えない)

- `stream_prefix` のあるソースは、解釈率のクエリ (ほかの集計とまとめた先頭の 1 本。ADR 0031) だけ、filter の代わりに
  `parse @logStream /^(?<arata_stream><接頭辞>)/` で接頭辞に当たる行に印を付け、集計の軸に `arata_stream` を足す (パスの印と同じ、parse の名前付き捕獲)。
  `request_lines` は 1 段目の group by にも足す (外の行で、中のリクエストに混ざった組を作らない)
- Go は結果の行を、印が接頭辞の行 (中。印の列を除く) と印の無い行 (外) に分ける。今までの処理 (解釈率・metric・部分の行から作る日の値) には中だけを渡す。
  中の行は filter で絞った今のクエリの結果と同じになる (シミュレーターの等価テストで、nginx・WAF・request_lines と、日の単位・時の単位で固定)
- 外の行は、形式に合った行 (`lines_matched`) の数を UTC の日ごとに数えるだけに使う
- 同じロググループ (同じリージョン) のほかのソースの `stream_prefix` に当たるストリームは外に数えない
  (`filter ispresent(arata_stream) or @logStream not like /^(<ほかの接頭辞>)/`)。接頭辞の無いソースが同じロググループにあれば (全部を読む)、印を付けない
- ほかの集計のクエリ、doctor の解釈率のクエリ、log_hygiene のクエリは filter のまま。`stream_prefix` の無いソースのクエリは 1 バイトも変えない (ゴールデンで固定)
- 時の単位で読むソース (ADR 0065) は、部分の行に中と外を分けずに残し、読み出してから分ける。印を付けたクエリは名前に `_stream` を付け、
  前の版が残した印の無い部分の行 (中の行だけ) を外の行と取り違えないようにする (名前が変わるので、版を上げた日に 1 度だけ日の頭から読み直す)。その日の頭から読んだ所までの行で数えるので、
  毎時の回は新しい時だけを読み、小さな漏れも日の値が積み上がって下限に届く
- ADR 0096 の held (FORMAT_MISMATCH で止めた日) にも外の数を出す。行が外に移ったことが崩れの原因なら、そこで分かる。
  崩れが続く間に新しい時だけを読む回は、ストアに残した部分の行 (その日の頭から) で数える (Insights は読まない)

### 2. 知らせ方

- 下限: 日ごとに、外の形式に合う行が 10 行以上で、かつ中の形式に合う行の 1% 以上 (中が 0 行なら 10 行以上だけ)。移行は少しの割合から始まることが多いので、割合は低めにした。
  値は実例 1 件からの案で、固定の値にする (設定にしない。チェックでなく警告なので、`NO_LOG_LINES` と同じ扱い)
- 下限を超えた日ごとに WARN のログ (code `STREAM_PREFIX_OUTSIDE`。`day`・`outside_matched`・`inside_matched`・`stream_prefix`) を出す
- report.json の `coverage.formats[]` に `outside_matched` (数。0 なら出さない) と `outside_code` (下限を超えたら `STREAM_PREFIX_OUTSIDE`) を足す (互換)。
  解釈率の `code` とは別の項目にする (行が外に移ると FORMAT_MISMATCH と同時に起きるので、両方を出せるように)
- aratam は `outside_code` があれば、「形式の解釈率の警告」に外の行の数の 1 行を規則で足す。送り先と静かの判定は変えない (FORMAT_DRIFT と同じ)
- `arata doctor` は、ストリームの名前の接頭辞ごとに形式に合う行を 1 本で数え、外の接頭辞を名前で示す (`stream_prefix` の行)。
  接頭辞を取る深さは、自分とほかのソースの `stream_prefix` の `/` の数 (末尾の `/` を除く) + 1 段の最大 (`web/` なら最初の `/` まで、`app/web/` なら 2 段目の `/` まで)。
  浅いと `app/web-x/…` も `app/api/…` も `app/` になり、外を見落とす (最初の版は 1 段で、実データの doctor が外の行を見落として ok と出した)。
  名前が `stream_prefix` の途中で終わる接頭辞 (`app`) は外か判別できないので、「無い」(ok) と言わず、判別できないと warn で出す。
  名前はログを送る側が決める値なので、制御文字を書き換えて 140 文字で切る

## 検討した選択肢

- **doctor だけで見る**: 定時の実行で気づけない (人が doctor を回すまで黙って落ちる)。doctor の名前の内訳は、collect の警告の後に原因を調べる道具として残した
- **日に 1 回、外を数えるクエリを別に流す**: 日の単位で読むソースで、読み取りが 1 本分増える (今の 2〜4 本に対して 25〜50%)。1 の方法なら増えない
- **collect でストリームの接頭辞ごとに数える**: 結果の行が、接頭辞の数の分だけ増える (Lambda などは名前に日付が入り、接頭辞が多い)。行数の上限 (10,000) に当たる危険があるので、
  collect は中と外の 2 値にとどめ、名前は doctor で示す
- **下限を設定にする**: 既定値が必要になり、`config init --diff` に出す値が増える。実例が少ないうちは固定の値で始め、誤報が出たら見直す

## 結果 (良い点・引き受けるコスト)

- 良い点: ストリームの名前が変わって行が外に移ったことに、全部が移る前に、定時の実行で気づける。費用は増えない見込み
- コスト: 外の行も parse の段を通るので、Insights の処理時間が少し延びるかもしれない (読む量は同じ)
- コスト: 解釈率のクエリの結果の行が、多くても 2 倍になる (中と外)。行数の上限に近いソースは `AGGREGATE_TRUNCATED` に当たりやすくなる
- 確かめたこと (2026-12-04、実 AWS のロググループ 1 つで): 印を付けたクエリと doctor のクエリを Insights が受理した。外の行で WARN と report.json の項目が出た。
  中の値は前の版と同じだった。BytesScanned は前の版との差が 0.02% (実行の時刻のずれの分) で、読む量は変わらない
