# source_volume_drop: ソースの日の行の数の急落

## この指摘の意味

cloudwatch-logs のソースの、ある日の行の数が平常から大きく減った (daily、状態型。ADR 0109)。ログの出力の停止・形式の変更・書く側の権限の外れ・
ロググループの付け替えで、**ほかのチェックが黙って何も見なくなる**形を拾う。`rise_ratio` を書けば、大きく増えた日も medium で知らせる (ADR 0138)。

- Key はソースの id (ソースごとに 1 件)。急増は `rise:<ソースの id>` (別に開く)。重大度:
  - high: 行の数が平常帯の `stop_ratio` (既定 5%) 以下 (止まった。行が 1 本も無い日を含む)
  - medium: 行の数が平常帯の `drop_ratio` (既定 30%) 以下 (大きく減った)
  - medium (`rise:`): 行の数が、直近と同じ曜日の中央値の**大きいほう** (`baseline`) の `rise_ratio` 倍以上 (急増。書かなければ見ない。雛形は 5)。
    平常帯が 7 日に満たない間と、`min_lines` 未満のソースは見ない。high にはしない (攻撃・ボット・消し忘れたデバッグのログの疑い。費用にも効く)
- 止まった (high) の指摘には、**引っ越しの見込み** (`successor_candidates`。ADR 0138) を添えることがある: 止まったロググループと名前が似ていて
  (最後の区間 (`/` `-` `_` `.` で区切る) だけ違う、または元の名前の後に続く)、平常帯の始まりより後に作られたロググループ (5 つまで)。
  `log_group`・`created`・`incoming_events` (その日に届いた行の数。読めたときだけ)。規則で選んだ候補で、引っ越したとは限らない。run (AWS に繋ぐ回) だけが探す
- 平常帯 (`base`) は、直近 `baseline_days` (既定 14) 日の中央値 (`baseline_14d`) と、同じ曜日の前の `weekday_weeks` (既定 4) 週の中央値 (`baseline_weekday`) の**小さいほう**。
  どちらも読み終えた日 (`lines_hours` が 24) だけで取る。週末に少ないアプリで週末に鳴らさない代わりに、見落とす向きに倒れる
- data: `source`、`date` (評価した日。UTC)、`direction` (`drop` / `rise`)、`lines`、`baseline` (急増だけ。比べた平常帯)、`baseline_14d`、`baseline_weekday` (同じ曜日の点が足りなければ null)、`ratio` (lines ÷ base)、
  `collected_days` (平常帯に使った読み終えた日の数)、`weekday` (同じ曜日の中央値と比べたか)、`basis` (`lines` = 日の行の数、`incoming_events` = ロググループに届いた行の数。ADR 0136)
- 初めの日: 読み終えた日が 3 日未満は判定しない (coverage.notes に「あと N 日」)。3〜6 日は high だけ。7 日からは medium も
- 平常帯が `min_lines` (既定 1000) 行未満のソースは判定しない (少ないソースの割合は揺れで大きく動く。coverage.notes に出る)
- **このチェックはログを引かない。** ほかのチェックが形式の集計を流したときに残る日の値 (`lines_total`・`lines_hours`) を読む。
  どのチェックも読まないソースは、読み終えた日が無いと coverage.notes に出る。窓が 24h 以下のどのプロファイルも形式を読まないソース
  (週次の `log_hygiene` だけが読むソース・形式 `text` のソースなど) は、CloudWatch の `IncomingLogEvents` (ロググループに届いた行の数) で同じ判定をする
  (data の `basis` が `incoming_events`。見出しは「届いた行の数」。ADR 0136)。読み取りのロールに `cloudwatch:GetMetricData` が無いと読めず、run が `VOLUME_UNJUDGED` で知らせ、
  report.json の `coverage.sources_unjudged` に出る (このソースは止まっても指摘にならない。ADR 0135)。同じロググループを `stream_prefix` で分けたソースは、ロググループ全体の数で見る
- `sources: all` は、設定の cloudwatch-logs のソースを全部見る (雛形が書く値。ADR 0135)
- 判定できない日 (読み終えていない・平常帯が足りない・少ない) は、開いている指摘を保つ (読めなかったことを「戻った」と誤らない)。
  解消するのは、読み終えた日の行の数が平常帯の `drop_ratio` を超えたときだけ
- 範囲の外: CloudTrail (証跡の停止は posture と defense_evasion の `StopLogging`)、読んだバイト、時の単位の停止の速報

## まず確かめること

確かめる順 (ADR 0109 の 8 節): ロググループの最新の行の時刻 → ストリームの一覧 → アプリと配信の設定の変更の履歴 → 権限。どれも読み取りだけ。

1. **ロググループの最新の行の時刻**: `aws logs describe-log-streams --log-group-name <ロググループ> --order-by LastEventTime --descending --max-items 5`
   (最後に書かれた時)。ログを読む権限のある人が、自分のコンソールで時ごとの行の数も見る (arata の数と比べる):

   ```
   stats count(*) as lines by bin(1h)
   | sort bin(1h) asc
   ```

   ある時から 0 なら止まった、全体に少ないなら流入が減った。その時刻が以下の調べの起点になる
2. **ストリームの一覧**: 同じ結果で、ストリームの名前の変わり方 (新しいホスト・タスクのストリームが出ていない、別のロググループに書き始めた) を見る。
   `aws logs describe-log-groups --log-group-name-prefix <接頭辞>` で、似た名前の新しいロググループが無いかも見る (data の `successor_candidates` があれば、まずそれ)
3. **アプリと配信の設定の変更の履歴**: 同じ時刻のデプロイ (出力先・形式・ロググループの名前)、エージェント・サイドカーの設定。
   `arata review --format json` で、同じソースの run の記録 (`sources_failed`、`FORMAT_MISMATCH`・`FORMAT_DRIFT`・`NO_LOG_LINES`) も見る。
   形式が変わって解釈できなくなった (`FORMAT_MISMATCH`) なら、行は出ていて arata が読めないだけのことがある
4. **権限**: 書く側のロールから `logs:PutLogEvents` が外れていないか (iam_changes の指摘)。CloudTrail で `DeleteLogGroup`・`DeleteLogStream`・
   `PutRetentionPolicy`・`DeleteSubscriptionFilter` を探す (defense_evasion の指摘も)
5. アプリへの流入そのものが減っていないかを、ほかの数 (ALB のリクエストの数、利用者の数) と比べる

## 判断の分かれ目

- **急がなくてよい**: 意図した減り (ログの量を減らした、デバッグの出力を止めた、サービスを畳んだ・移した)。祝日・連休・障害でアプリの利用が減った。
  ほかの数も同じように減っている
- **誤検知のことがある**: 平常帯の期間に一時的な増え (攻撃・バッチ・障害の大量のエラー) があって中央値が高い。曜日の差が大きいのに同じ曜日の点が足りない
  (`weekday` が false)
- **急増 (`rise:`)**: 同じ日の攻撃の指摘 (`probe_paths`・`login_bruteforce`・`rate_limited_ip`・`waf_block_trend`) があれば、その量。
  無ければ、行の中身の偏り (同じパス・同じ送り元・同じエラー) をコンソールで見る。デバッグの出力の消し忘れ・ループするエラーは、費用にも効くので直す。
  意図した増え (新しい機能、キャンペーン) なら snooze して平常帯が追いつくのを待つ
- **要対応**: 止まった (high) のに、意図した変更が見当たらない。書く側の権限の外れ・ロググループの削除・付け替えが CloudTrail にある。
  止まっている間は、そのソースを読むほかのチェックが**何も見ていない** (検出の穴)

## 対処の選択肢

緊急度の順。設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **止まった・意図しない減り**: ログの出力を戻す (エージェントの再起動、権限の付け直し、出力先の修正)。戻るまでの間に起きたことは、ほかの記録
   (CloudTrail、ALB のアクセスログ、WAF) で見る
2. **ロググループが変わった**: arata の設定のソース (`log_group`) を新しいロググループに直す。直した後は平常帯が貯まるまで判定が遅れる
3. **形式が変わった**: `FORMAT_MISMATCH` の対処 (`arata help ai logs`) で、ソースの `format` を直す
4. **意図した減り**: snooze で平常帯が追いつくのを待つ (`baseline_days` の半分ほど。既定なら 7〜14 日)。ずっと少ないままのソースは `min_lines`・`drop_ratio` を
   `checks.source_volume_drop` で変えるか (全部のソースに効く。どのプロファイルでも同じ)、`sources` から外す
5. **片付け**: 片付けは下の「片付け」の節

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high | なし | snooze・resolve |
| medium (`rise:`) | なし | snooze・resolve |
| medium | あり | snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは state 型 (観測されなくなれば解消になる)。 証拠 (ADR 0103): state 型なので今までどおり (解消・resolve の後に再び観測されれば新規として出直す)。
medium は上がる余地があるが ack を許さない: 意図した減りは、平常帯が追いつくまでの期限のある snooze で表す (ack は期限が無く、減ったことを確かめずに残りやすい。ADR 0109 の 5 節)。

- snooze: 意図した減り (量を減らした・止めた・移した)。平常帯が追いつくまで (`baseline_days` の半分ほど)
- resolve: 戻したとき。戻っていなければ次の run で新規として出直す
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 止まったソースを「攻撃がなかった」と書かない (見ていないだけ)。止まっている間の期間を、ほかのチェックの 0 件の根拠にしない
- 確かめずに `sources` から外すことを勧めない (検出の穴が見えなくなる)
- ログの本文・利用者の値を要約や通知に書かない (行の数だけ)
- LLM がログの設定・権限・エージェントを変更しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
