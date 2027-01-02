# account_suspension: 凍結の急増と、API の鍵による凍結

## この指摘の意味

アプリが利用者のアカウントを凍結した数が、ふだんより多い (hourly と daily。ADR 0106 の 2 節)。
凍結は正規の利用者を締め出す操作なので、急増は、担当の取り違え・誤った自動処理・漏れた API の鍵や管理者の権限による締め出しの材料になる。

- 材料はアプリが凍結・解除に**成功したときだけ**出す 1 行 `suspension action=<lock|release> id=<対象の利用者の ID> by=<admin|api_key|system>:<操作者の ID>` (ソースの `request.suspension`。
  書き方は `arata help ai user_id`)。`system` は罠による凍結 (`trap_hit`)。判定するソースは `checks.account_suspension.sources` (既定は空で、書かなければ判定しない)
- 判定は 2 つ。数えるのは凍結 (`lock`) だけ (解除は数えない)。複数のソースの値は足す
  - **急増 (medium)**: by の種類 (`admin`・`api_key`・`system`) ごとの、ある時 (UTC の 1 時間) の凍結の数が、直近 `baseline_days` 日のうち凍結の行を読んだ日の、
    同じ時の値の中央値 × `factor` (下限 `min_count`) を超えた。Key は `spike|<種類>|<日>`。読んだ日が `min_baseline_days` に満たない間は判定せず、`coverage.notes` に残りの日数を出す
  - **API の鍵 (high)**: 鍵ごとの日の凍結の数がその鍵の平常帯 (日の値の中央値 × `factor`、下限 `min_count`) を超えたか、時の数がその鍵の同じ時の平常帯を超えた。
    直近 `baseline_days` 日に凍結の無い鍵 (平常の無い鍵) は、日の数が `api_key_min_count` 以上のとき。Key は `api_key|<鍵の ID>|<日>`
- 「凍結の行を読んだ日」は、ソースのログを読んだ日のうち、凍結の表を作り始めた日 (data の `since` は account_suspension_open) 以後。凍結の無い日は 0 として数える
- 時は、凍結の行のある要求の最初の時刻。凍結の数は解釈率のクエリの行の上限 (1 本 10000 行) で落ちることがあり、そのときは下限 (`coverage.formats[].truncated`)
- data (急増): `by_kind`・`date`・`hours` (平常帯を超えた時)・`by_hour` (時ごとの `count`・`baseline_median`・`threshold`)・`count` (その日の凍結の数)・
  `operators` (その日の操作者の ID ごとの数。上位 10)・`open_ids` (その日に凍結して、まだ解除されていない対象の ID。最大 20)・
  `related: [trap_hit]` (`system` の急増で、同じ日に罠の lock の当たりがあるとき)
- data (API の鍵): `by_id` (鍵の ID)・`date`・`count`・`threshold`・`baseline_median`・`reason` (`above_baseline`・`above_hour_baseline`・`new_operator`)・
  `hours` (凍結のあった時)・`by_hour`・`over_hours` (時の平常帯を超えた時)・`count_steps` (日の数がしきい値の何段目か)
- 未対応のままでも片付けた後でも、同じ日の凍結が増えれば、見出しと data は新しい数に変わる (知らせは増えない。ADR 0185)
- 凍結の数そのものは report の `coverage.formats[].requests.suspensions` と、日の値 `suspension_events`・`suspension_events_hour`・`suspension_by_operator` に出る
- 解除されないまま残る凍結は、別のチェック `account_suspension_open` (state 型) が見る

## まず確かめること

1. 急増の `hours` の時に、誰が (`operators`) 何件凍結したかを見る。CloudWatch Logs Insights で、その時間に絞って凍結の行を見る。
   例 `fields @timestamp, @message | filter @message like "suspension action=lock" | sort @timestamp asc | limit 200` (Insights はスキャン量で課金されるので期間を絞る)
2. その凍結をアプリの運用者に確かめる。担当の一括の対処 (不正の摘発・規約違反の整理)・自動処理の予定があったか
3. API の鍵なら、その鍵の持ち主 (連携先・社内の仕組み) と、ふだんの使い方をアプリの運用者に確かめる。`new_operator` は直近に凍結をしていない鍵
4. `system` の急増なら、同じ日の trap_hit を `arata review --format json` で見る (罠に当たった送り元と利用者)。正規の利用者が罠を踏んでいないか
5. `open_ids` の対象が、凍結されたままで正しいかをアプリの管理者に確かめてもらう。利用者の特定はアプリの側で行い、レポートや通知に個人を書かない

## 判断の分かれ目

- **正規の可能性が高い**: 担当の一括の対処や自動処理の予定があった。操作者が決まった担当で、対象が摘発の対象と合う
- **要対応**: 担当に心当たりが無い。API の鍵が、ふだんと違う時間・数で凍結した。正規の利用者からの問い合わせが増えている。`system` の急増で、罠の当たりが正規の利用者のもの
- 導入の直後は平常帯が短いので、ふだんの対処でも鳴りやすい (`baseline_days` の間は様子を見る)

## 対処の選択肢

緊急度の順。鍵の失効・凍結の解除・設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: 心当たりの無い API の鍵の凍結なら、その鍵の失効と、誤って凍結された対象の解除を人に提案する。管理者の権限なら、その担当のアカウントの確認を提案する
2. **承認**: 予定の一括の対処なら、片付けて終わる (下の「片付け」)
3. **expected_denied**: 対象外
4. **片付け**: 下の「片付け」の節
5. **設定の修正**: ふだんの量に合わないなら `factor`・`min_count`・`api_key_min_count` を見直す (値は `checks:` に書く。どのプロファイルでも同じ)。`system` の急増が続くなら、罠の置き方を見直す (trap_hit)

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high・medium | なし | snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・平常帯を超えた時か凍結のあった時 (`hours`)・日の数がしきい値の何段目か (`count`。API の鍵だけ)・日 (数は入れない)。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。

- resolve: 確かめて片付いた (予定の対処だった、鍵を失効した)。Key に日が入るので、次の日の急増は新規として報告される。同じ日に別の時が超えれば出直す
- snooze: 鍵の入れ替え・アプリの側の対処を入れるまで
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 凍結された利用者のメールアドレス・氏名・利用者名を要約や通知に書かない (件数・内部の ID だけ)
- API の鍵そのもの (秘密の値) を書かない。`by_id` は鍵の内部の ID
- アカウントの凍結・解除、鍵の失効を LLM が実行しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
