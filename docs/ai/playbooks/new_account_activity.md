# new_account_activity: 登録したての利用者が、早すぎる時期に重い操作をした

## この指摘の意味

### 始め方 (まず試しの検査にする)
ふつうの人が登録の後にどれだけ早く動くかは、サービスで違う。**設定に書いたら、プロファイルの `trial` にも書いて始める** (ADR 0168)。記録も通知もせず、数だけが報告の `deferred_items` (`trial: true`) と `summary.trial` に出る。行の `values` に、回数 (`count_min`・`count_max`)・線 (`line`)・登録から何分後か (`minutes_after_signup`)・集まりの人数 (`cluster_signups`) が付くので、`min_count` を上げるか `within` を短くした時に何行に減るかを数えられる。上限を超えた分のまとめの行 (`more`) には `more_findings` が付く。同じ Key は回ごとに出るので、最後の行だけを数える。無い項目は「分からない」(0 ではない)。
1. 下の「設定の書き方」で `checks.new_account_activity` を書き、`arata config check` を通す
2. `profiles.<名前>.checks` と `profiles.<名前>.trial` の両方に `new_account_activity` を書く
3. 1〜2 週間見て、ふつうの人で鳴るなら `within` を短くするか `min_count` を上げ、`trial` から外す。外した後の最初の回は、前の日の分を拾うことがある
### 見ている事
使い捨てのアカウントで、登録してすぐに出金の申し込み・大量の送信・カードの登録をする形を、1 人ずつ見る (hourly。ADR 0174)。

- 数えるのは、**登録の時刻から `within` の中**の、その口に**通った要求** (2xx・3xx)。登録の要求そのものは数えない
- 回数は幅で出る (`count_min`〜`count_max`)。**確かな数 (`count_min`) が `min_count` に届いた時だけ知らせる**。重大度は設定の `severity` のまま
- Key は `<利用者>|<登録の日>|<操作の名前>`。同じ人の別の操作は別の指摘。回数が増えても知らせ直さない
- data: `signup_at`・`ip` (登録の送り元)・`reached_at` (線に届いた時刻)・`minutes_after_signup`・`within`・`min_count`。回数の多い行は、2 回目からの時刻が行の最後の時刻になるので、`reached_at` は本当より遅いことがある (早いことは無い)
- `related`: `signup_waf_risk` も動いていれば、同じ人の同じ登録の Key。**そちらにも指摘があれば、1 つの出来事として扱う** (2 件出てよい)
- **登録の集まり** (`signup_cluster`。書いた時だけ。ADR 0175): 同じ送り元 (IPv4 は 1 つの番地、IPv6 は /64) から `window` の中に `min_signups` 人以上が登録していれば、その人たちには `min_count` の代わりに、行に書いた `cluster_min_count` を使う。**先に操作した人も、後から人数がそろった時にさかのぼって出る**ので、`reached_at` は操作より後になることがある
  - data: `by_cluster: true`・`cluster_source`・`cluster_signups` (人数)・`cluster_at` (人数がそろった時刻)・`line` (実際に使った線)。`min_count_reached_at` があれば、ふだんの線にも後で届いた
- **1 日に開く数には上限がある** (`max_findings_per_day`。既定 50)。線に届いた日 (UTC) とソースで数え、**high と medium は別の枠**。早く届いた順に残すので、先に出た人は入れ替わらない
- **`<ソース>|<日>|more` の指摘**: high が枠を超えた。「ほかに n 件 (m 人)」と、操作ごとの数 (`more_actions`)。利用者の ID は無いので、下の「まず確かめること」の 5 で一覧を作る。medium が超えた分は `coverage.notes` にだけ出る

### 見えないもの (coverage.notes に出る)
- **登録の時間を読んでいない・行の上限で切れた**: その間に登録した人は見ていない。出ないことを「無かった」と読まない
- 「届いたかもしれないが、確かには言えない」: 行には最初と最後の時刻しか無いので、`within` の終わりが行の途中にかかると決められない。部品を 15 分にすると減る (`within` が 2 時間より短いなら勧める)
- 「担当が作った登録と本人の登録を見分けていない」: `signup` の行に `by_kind`・`by_id` が無い (data にも `signup_by_unknown`)。有れば、担当が作った登録は初めから数えない
- `source_ips` (allowlist) からの登録は見ない。外した人数だけが出る。断られた要求・GET も数えない
- 「登録の集まりの線を使っていない」: 中継の出口か、allowlist の `shared_sources`・`source_ips` にかかる送り元。ふだんの線では見ている。中継の出口の一覧 (`ip_ranges` の `icloud_relay`) が無ければ、見分けていないと出る
- `within` を過ぎるまで待ってから動く形、送り元も変えて何人にも分ける形は見えない (`signup_burst`・`action_surge` を併せて見る)

## まず確かめること

1. `by_cluster: true` なら、`cluster_source` から `cluster_at` の前後に登録した人を全員並べ、名前・メールの形・操作が似ているかを見る。学校・会場・携帯の回線なら、正規の人の集まりのこともある
2. `minutes_after_signup` と `count_min` を見る。登録から数分で出金や送信なら、機械の操作を疑う
3. 同じ `ip` からの登録がほかに無いかを見る: `signup_burst`・`signup_waf_risk` の finding (`arata report --from <日付> --to <日付>`)
4. その利用者のアプリのログを、`signup_at` から `reached_at` の後 1 時間まで見る: 操作の間隔・送った相手の数・カードの登録の失敗 (Insights はスキャン量で課金されるので、時間と利用者の ID で絞る)
5. `more` の指摘なら、その日の登録の行とその口の要求を突き合わせて、全員の一覧を作る。キャンペーンや一括の登録が無かったかを、サービスの担当に聞く

## 判断の分かれ目

- **正規の可能性が高い**: 登録の直後にその操作をするのが、サービスのふつうの使い方 (招待された人がすぐに返事をする、など)。キャンペーンの日。担当が代わりに作った登録
- **要対応**: 同じ送り元・近い時刻に何人も登録し、同じ操作をしている。登録から数分で出金の申し込み。相手の違う送信が短い間隔で並ぶ。カードの登録を何枚もくり返す (`payment_probe`)

## 対処の選択肢

緊急度の順。アカウントの停止・設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: 出金なら、支払いの確定を止めて確かめることを人に提案する。送信なら、送った相手への知らせと、その利用者の送信の停止を提案する
2. **被害の確かめ**: 同じ送り元・同じ時間に登録したほかの利用者と、その操作を洗い出す
3. **続かないようにする**: 登録の後しばらくは、出金・大量の送信・カードの登録に制限や本人の確かめを入れる (アプリの側)。登録の口の WAF の守り
4. **承認**: 社内の試しの登録は、allowlist の `source_ips` に送り元を書く (**ほかの検査でも、その送り元を見なくなる**)。**expected_denied**: 対象外
5. **設定の修正**: ふつうの人で鳴るなら `within` を短くするか `min_count` を上げる。人の多い送り元 (学校・会場) の集まりで鳴るなら、allowlist の `shared_sources` に書く (ふだんの線は残る)

### 設定の書き方
```yaml
endpoints:                           # 口の定義。設定の最上位に、名前を付けて書く (例は架空)
  payout_request: [{ methods: [POST], paths: [/payouts] }]
  message_send: [{ methods: [POST], paths: ["/rooms/:id/messages"] }]
checks:
  signup_burst: { sources: [app] }   # 登録の行は、ここに書いたソースで集める (必須)
  write_repeat: { sources: [app] }   # 口ごとの行は、ここに書いたソースで集める (必須)
  new_account_activity:
    sources: [app]
    signup_cluster: { window: 60m, min_signups: 3 }    # 任意。書いたら、下げる行に cluster_min_count が要る
    actions:                         # within (15m〜24h)・min_count・severity は全部書く (既定は無い)
      - { use: payout_request, within: 24h, min_count: 1, severity: high }
      - { use: message_send, within: 60m, min_count: 5, cluster_min_count: 2, severity: high }    # 集まりの人だけ 2 回で知らせる
    max_findings_per_day: 50         # 1〜200。重大度ごと
profiles:
  hourly: { window: 1h, checks: [new_account_activity], trial: [new_account_activity] }    # 始めは trial にも書く
```

- クエリは足さず、文も変えない (読む量は増えない)。どちらかの `sources` に無いソースを書くと `arata config check` が止める。数えるのは書き込み (POST・PUT・PATCH・DELETE) だけで、GET だけの口は誤り
- `cluster_min_count` は 1 以上 `min_count` 未満。**登録した人がみんな 1 回はする操作 (最初のあいさつの送信など) では 1 にしない** (正規の集まりが全員鳴る)
- 口の中身・`within`・`min_count`・集まりの条件を変えると、変える前に読んだ日は新しい線で数えない (注記に出る。次の回から、前の日の分も数え直す)
- 利用者と登録の送り元は、期限のある表に置く。`retention.user_ip_days` の要る日数が 1 日増える (短い値を書いていれば `arata config check` が止める)。利用者の ID と口のパスは、監査を回すリポジトリの設定にだけ書く

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high・medium | なし | snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・登録の日。片付けの後に出直すのは、片付けた時点に無い証拠でだけ。1 つの Key は 1 度しか届かないので、1 人ずつの指摘は出直さない。`more` の指摘は、残りの数が枠の何杯分か (`more_step`) が増えた時に出直す

- resolve: 確かめて片付いた (正規だった、止めた)。snooze: サービスの担当の返事を待つ間
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 早いというだけで不正と決めて、利用者を止めない
- 指摘が無いことを「早すぎる動きは無かった」と読まない。coverage.notes を見る
- アカウントの停止・支払いの取り消しを LLM が実行しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
