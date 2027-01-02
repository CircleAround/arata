# waf_label_spike: WAF のマネージドのラベルの急増

## この指摘の意味

WAF のマネージドのルールグループ (ATP・ACFP など) が要求に付けたラベルの数が、ある時 (UTC の 1 時間) に、ふだんの同じ時より多い (hourly と daily、medium。ADR 0106 の 3 節の 2 段目)。
ラベルは Count で入れた守りが「何かに当たった」印。急増は、ログインの総当たり (ATP)・機械的なアカウントの作成 (ACFP) が始まった合図のことがある。

- 材料は `checks.waf_managed_labels` が数えるラベルの時の値 (`waf_label_hour`。key は `<WebACL>|<ラベル>|<時>`)。時の値は `collect: hourly` のソースだけにある
- 判定するラベルは `checks.waf_label_spike.labels` (`waf_managed_labels.labels` の部分集合。既定は空で、書かなければ判定しない)
- ラベルごとに、時の数 (WebACL をまたいで足す) を、直近 `baseline_days` (既定 14) 日のうち平常帯に数える日の、同じ時の中央値 × `factor` (既定 3。下限 `min_count` 既定 20) と比べ、
  超えた時があれば報告する。Key は `<ラベル>|<日>`
- 平常帯に数える日は、ソースを読んだ日のうち、そのソースが時の値を書き始めた日以後で、かつラベルの名前空間 (`atp`・`acfp`) のどれかのラベルが初めて付いた日 (`baseline_start`) 以後
  (ルールグループを入れる前の 0 で平常を下げない)。数えた日が `min_baseline_days` (既定 7) に満たない間は判定せず、`coverage.notes` に残りの日数を出す
- data: `label`・`namespace`・`date`・`hours` (平常帯を超えた時)・`by_hour` (時ごとの `count`・`baseline_median`・`threshold`)・`baseline_start`・
  `related: [signup_burst]` (同じ日に登録の集中があるとき)・`with_signup_burst` (ACFP のラベルで、同じ日に登録の集中があるとき)。未対応のまま同じ日の別の時が増えると、`hours`・`by_hour`・見出しにその時が足される (知らせは増えず、前から在る時の数は変わらない。ADR 0161)。ソースに `parts: 15m` を書いた時は、読み終えていない時に `partial` と読んだ分 `minutes` が付き、見出しに「途中」と出る。その数は、読み終えるまで新しくなる (ADR 0187・0190)
- ACFP のラベルは登録のページの GET にも作成の POST にも付く。急増は「登録の数」ではない。`signal:registration_page`・`signal:creation_page` の数で、どちらの要求かを読む
- **Web だけが見える**。アプリの登録はふつう ACFP の範囲の外で、ラベルが付かない。アプリの登録は signup_burst の登録の方法 (`via=app`) で見る

## まず確かめること

1. `hours` の時に、そのラベルの付いた要求を WAF のログで見る。CloudWatch Logs Insights で、その時間に絞る。
   例 `fields @timestamp, httpRequest.clientIp, httpRequest.uri | filter @message like '"name":"<ラベル>"' | sort @timestamp asc | limit 200` (Insights はスキャン量で課金されるので期間を絞る)
2. 送り元が少数か多数かを見る。少数の送り元なら probe_paths・login_bruteforce・rate_limited_ip を `arata review --format json` で探す
3. `related` に signup_burst があれば、その finding を先に見る (同じ日の登録の集中)。ATP のラベルなら、同じ日の login_bruteforce と user_id_enumeration を見る
4. その時にアプリの公開・宣伝・連携の変更・負荷試験が無かったかを運用者に確かめる (正規の要求の増加でもラベルは増える)

## 判断の分かれ目

- **正規の可能性が高い**: 宣伝や公開で登録・ログインのページの要求が増えた。`signal:registration_page` だけが増え、危険のラベル (`risk_score:high`・`signal:automated_browser` など) は増えていない
- **要対応**: 危険のラベルや `aggregate:volumetric:*` が増えた。同じ日に signup_burst・login_bruteforce が並ぶ。送り元が少数に偏る
- 導入の直後は平常帯が短いので、ふだんの揺れでも鳴りやすい (`baseline_days` の間は様子を見る)

## 対処の選択肢

緊急度の順。WAF の設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: 危険のラベルが増え、攻撃だと確かめたなら、そのラベルを使う後ろのルール (Block・CAPTCHA) か、ルールグループの対象のルールを Count から Block に変えることを人に提案する
2. **承認**: 正規の増加なら、片付けて終わる (下の「片付け」)
3. **expected_denied**: 対象外
4. **片付け**: 下の「片付け」の節
5. **設定の修正**: ふだんの量に合わないなら `factor`・`min_count` を見直す (値は `checks:` に書く。どのプロファイルでも同じ)。見るラベルの選び直しは `labels` (集計の条件)

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| medium | なし | snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・平常帯を超えた時 (`hours`)・日 (数は入れない)。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。

- resolve: 確かめて片付いた (正規の増加だった、守りを強めた)。Key に日が入るので、次の日の急増は新規として報告される。同じ日に別の時が超えれば出直す
- snooze: WAF の設定の変更を入れるまで
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- ラベルの急増だけで攻撃と決めない。Count で入れた直後のラベルの数は、アプリの作り (ページの GET、token の無いクライアント) で大きく揺れる
- 送り元の IP を外部の検索・評判のサービスに送らない (利用者の IP を外に出す)
- WAF のルールの変更を LLM が実行しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
