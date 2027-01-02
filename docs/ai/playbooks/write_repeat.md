# write_repeat: 同じ書き込みの口のくり返し

## この指摘の意味

ログインした利用者が、同じ書き込みの口を短い時間に大量にくり返した。口を先に設定に書かなくても拾う (hourly と daily。ADR 0151)。
盗んだカードの番号を 1 つずつ試す、予約や申し込みを機械で取り続ける、1 つの入口に総当たりをする、乗っ取ったアカウントで一括の操作をする、といった動きがこの形になる。

- **口**: POST・PUT・PATCH・DELETE のメソッドと、形を整えたパス (例 `POST /orders/:id/pay`)。数字は落とし、UUID・長い 16 進は `:id` に、パスに使わない文字や 24 文字より長い値の区間は `:x` に畳む (英小文字の語を `_` でつないだ名前は、各語 20 文字・全体 64 文字まで残す)。
  数字だけが違う口 (`/api/v1/…` と `/api/v2/…`) は 1 つの口 (`/api/v/…`) になる。GET・HEAD・OPTIONS と、そのほかのメソッドは数えない
- **1 人のくり返し (`one_subject`)**: 1 人の利用者が、1 時間 (UTC の時) に 1 つの口へ送った件数が `min_count` (100) 以上、かつ、その口の平常帯の `factor` (3) 倍を超えた → **medium**。
  件数が `high_count` (300) 以上、または平常帯の `high_factor` (10) 倍以上 → **high**。
  件数 ÷ 異なる実パスの数が `scatter_ratio` (2) 未満 (対象が散っている。一括の取り消しのような形) → **low**
- **多くの利用者のくり返し (`many_subjects`)**: 同じ時・同じ口で、`subject_min` (20) 回以上くり返した利用者が `min_subjects` (3) 人以上、かつ、その口のふだんの人数の `factor` 倍を超えた → **high**。
  対象が散っていても下げない (ID を替えながら多くのアカウントで叩く相手を、一括の作業と見分けられないため)
- **平常帯**: その口の、直近 `baseline_days` (14) 日の「1 人・1 時間の件数の最大」(many_subjects は「`subject_min` 以上の利用者の数の、時ごとの最大」)。
  線を超えた日は平常帯から外す (攻撃が帯を上げない)。外す日が半分以上になった口は、新しいふだんとみなして入れる (毎日大量に使う正規の口が鳴り続けない)。
  日の値に残っていない口は、0 でなく `store_min` (10) とみなす
- **平常帯が貯まる前** (口を読んだ日が `min_baseline_days` (7) に満たない): `one_subject` は件数の線だけで判定し、根拠に `baseline.none` (平常帯なし) と出す。
  `many_subjects` は `checks.write_repeat.endpoints` の行に `min_subjects` を書いた口だけ判定し、残りの日数を `coverage.notes` に出す
- 材料は、クエリ A (`user_activity`) の結果に足す口の軸と列から作る日の値 `write_repeat_peak` (key は口)・`write_repeat_subjects` (key は口)・`write_repeat_floor`・
  `write_repeat_hour` (key は `<利用者>|<時>|<n・paths・s4・s5>|<口>`)・`write_repeat_hours_read` (key は `<時>`、行の上限で切れた時は 1)・`write_repeat_dropped`。Logs Insights の読みは増えない
- Key は `one_subject|<ソース>|<利用者>|<日>|<口>` と `many_subjects|<ソース>|<日>|<口>`。同じ日の時は 1 つにまとまる
- data: `reason`・`source`・`date`・`user` (one_subject)・`endpoint`・`hours` (知らせた時)・`by_hour` (時ごとの `count`・`distinct_paths` (異なる実パスの数)・`per_path` (件数 ÷ 異なる実パスの数)・
  `status_4xx`・`status_5xx`・`status_other`・`severity`・`scattered`・`lower_bound`。many_subjects は `subjects` (人数)・`users` (件数の多い順に 20 人まで) も)・
  `baseline` (`max`・`days`・`over_days` (線を超えた印のある日)。平常帯を使っていなければ `none`)・使った線 (`min_count`・`high_count`・`factor`・`high_factor`、`subject_min`・`min_subjects`)。
  **送り元の IP は残さない**。未対応のまま同じ日の別の時が増えると、`hours`・`by_hour`・見出しにその時が足される (知らせは増えず、前から在る時の数は変わらない。ADR 0161)。15 分の部品で読む設定では、読み終えていない時に `partial` と読んだ分 `minutes` が付き、見出しに「途中」と出る。数は下限で、読み終えるまで新しくなる (ADR 0187)
- 代わりの操作 (アプリの行に `by=` の付いた要求) は数えない。`exempt_users` に書いた利用者は、期限の日まで数えない

### 見えないもの (coverage.notes に出る)

- 単位は UTC の 1 時間。時をまたぐ集中は 2 つに割れ、線に届かないことがある。知らせは、その時を読み終えてから
- 1 人が 1 時間に `subject_min` (20) 回に届かないように散らした相手は拾えない
- 対象の ID が本文や問い合わせにある口 (同じパスに何度も送る形) は、同じ対象のくり返しと一括の作業を件数と平常帯でしか分けられない。`distinct_paths` は 1 になる
- 異なる実パスの数は下限 (送り元をまたいで足せないため)。「散っている」と見て low にする向きには倒れない
- 英字だけの短いトークンやスラッグの ID は語と見分けられないので、口が対象ごとに分かれる (その口のくり返しは拾えるが、口をまたぐ一括の動きは 1 つに見えない)
- 行の上限で切れた時は、件数が下限になる。知らせていない組は「分からない」で、「無かった」ではない
- `write_repeat` を設定に書く前に読んだ時は、口を数えていない (読み直さない)

## まず確かめること

1. `by_hour` の `count`・`distinct_paths`・`per_path` を見る。`per_path` が大きい (同じ対象に何十回・何百回) なら、試し続ける動きの疑いが強い。1 に近ければ、別々の対象への一括の作業の形
2. ステータスの内訳を見る。4xx が大半なら、断られながら試し続けている。ただし、断ったことを 200 や 302 で返す画面もあるので、2xx・3xx だけでも正規とは言えない
3. `baseline` を見る。`none` (平常帯なし) なら、その口のふだんの量をまだ知らない。`max` があれば、ふだんの最大の何倍かを見る
4. その時間のアプリのログを、その利用者の ID と口のパスで絞って見る (期間を絞る。Insights はスキャン量で課金される)。送り元の IP、対象、本文の中身に当たる記録を確かめる。IP は finding に無いので、ここで初めて分かる
5. `many_subjects` なら、`users` の利用者が同じ送り元・同じ時期に作られたアカウントかを見る (`signup_burst`・`user_multi_source` の finding と合わせる)
6. 同じ利用者の `user_inactive_access`・`user_multi_source`・`login_waf_risk`・`user_denied` の finding を見る (`arata report --from <日付> --to <日付>`)

## 判断の分かれ目

- **正規の可能性が高い**: 運営や事業者の一括の作業 (日程の一括の取り消し・一括の登録) で、本人に覚えがある。連携やバッチのアカウントで、毎日同じ時間に同じ量が出る。`per_path` が 1 に近く、ステータスが成功
- **要対応**: 同じ対象に何十回以上 (`per_path` が大きい) で 4xx が多い。支払い・カードの登録・クーポン・予約の確定・認証の入口。作られたばかりのアカウント。多くの利用者が同じ時に同じ口をくり返している
- 重大度が low (対象が散っている) でも、本人に覚えが無ければ乗っ取りの後の一括の操作でありうる

## 対処の選択肢

緊急度の順。アカウントの停止・設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: 試し続けている動きなら、その利用者のセッションを切る・アカウントを一時的に止める・その口に回数の制限を入れることを人に提案する。多くのアカウントなら WAF の規則も
2. **被害の確かめ**: 通った書き込み (2xx・3xx) を一覧にし、成立した支払い・予約・変更を確かめる。カードの試しなら、決済の事業者の記録と合わせる
3. **承認**: 正規だった場合。このチェックに既知リストの項目は無い。続けて出る正規の口は、その口の行 (`checks.write_repeat.endpoints` の `{ use: 名前, min_count: … }`) で線を上げ、連携のアカウントは `exempt_users` に理由と期限を付けて書く。確かめた 1 人の操作 1 つを 14 日まで数えないなら、見張りの一覧の `except` (`arata help ai playbook watchlist`)
4. **expected_denied**: 対象外
5. **片付け**: 下の「片付け」の節
6. **設定の修正**: 日の値 `write_repeat_peak`・`write_repeat_subjects` で口ごとのふだんの値を見て、その口の行 (`checks.write_repeat.endpoints`) を直す。口に効いている値と書いた場所は `arata config show endpoints` で見る

### 設定の書き方

```yaml
endpoints:                           # 口の定義 (メソッドとパス)。設定の最上位に、名前を付けて 1 回だけ書く
  order_cancel:  [{ methods: [POST], paths: ['/orders/:id/cancel'] }]
  sync_api:      [{ paths: ['/api/v1/sync/**'] }]          # methods を書かなければメソッドを問わない
  card_register: [{ methods: [POST], paths: [/cards] }]
checks:
  write_repeat:
    sources: [app]                   # クエリ A を流すソース (user_inactive_access などの sources で、user_state を読むもの) だけ。例は架空
    endpoints:                       # 既定と違う扱いの口の行 (除外と線)。上から最初に当たった 1 行
      - { use: order_cancel, min_count: 500, high_count: 900 }   # 一括の取り消しが多い口
      - { use: sync_api, exclude: true }                         # 連携が書き込む口
      - { use: card_register, min_subjects: 5 }                  # 書いた口は、平常帯が貯まる前も many_subjects を判定する
    exempt_users:
      - { user: "user:42", reason: "在庫の連携のアカウント", expires: "2027-03-31" }      # 理由と期限が必須
```

- 線と除外は行に書き、パスとメソッドは口の定義に書く。行に書かない線は、検査の値 (`checks.write_repeat.min_count` など) を継ぐ。どの行にも当たらない口は、検査の値で見る。
  同じ口をほかの検査でも使うなら、同じ名前をそちらの行にも書く (同じメソッドとパスを 2 つの口に定義しない)
- 口の `paths` は、finding の `endpoint` のパスの形で書く (`:id` は ID の区間、`*` は 1 区間か区間の一部 (`/cards*`。伏せた区間 `:id`・`:x` には当たらない)、`**` は 0 区間以上)。数字は口と同じに落として比べるので、`/api/v1/…` と書いてよい
- アプリのログのメソッド (`methods`) で当てる (`front_methods` は使わない)。どの口にも当たりえないパス (数字だけの区間、末尾の `/`、伏せられて `:x` になる区間など) は、`arata config check` が区間を示して止める。数字の ID の所は `:id` か `*` を書く
- 線の値 (`min_count`・`high_count`・`factor`・`high_factor`・`scatter_ratio`・`subject_min`・`min_subjects`) は書かなければ既定の値。`high_factor: 0` で「平常帯の 10 倍以上で high」を切り、`scatter_ratio: 0` で low に下げるのを切る
- `subject_min`・`store_min`・`exempt_users`・`sources` は集計の条件。変えると、その後に読んだ時から日の値が変わり、口ごとの人数の平常帯は貯め直しになる
- 利用者の ID と口のパスは、監査を回すリポジトリの設定にだけ書く。カードの登録・支払いの口を `payment_probe` にも書いていれば、同じ口で両方が出ることがある (見ている事が違う。利用者と日が同じなら 1 つの出来事として扱う)
- **送り元の単位** (`subjects: [ip]`。ADR 0154): 利用者の番号の無い書き込み (ログインの前の口、番号をログに出さないアプリ) を、送り元ごとに同じ線で数える (書かなければ `[user]`。行にも書ける: `{ use: password_reset, subjects: [ip] }`)。finding は `subject: ip` と `ip` を持ち (`user` は無い)、Key は `one_subject|<ソース>|ip:<送り元>|<日>|<口>`・`many_subjects|<ソース>|ip|<日>|<口>` (IPv6 は /64)。平常帯は単位ごとに別 (`write_repeat_ip_*`)。外のサービスからの通知の受け口 (webhook) は `exclude: true` の行で外す。ログの源ごとにメソッドの見え方が違う (フォームの `_method` の PUT・DELETE は、手前のログでは POST) ので、口は読むソースのログで見えるメソッドで書く。詳しくは `arata help ai playbook long_activity` の「送り元の単位」
- **利用者を読まないソース** (`request.user_id` などの無い `request_lines`) は `subjects: [ip]` だけ。`sources[].yields: http_user_activity` を書くと、番号の無い書き込みを数える問い合わせ 1 本だけを流す (ソースは出す種類だけを書く。どの検査が読むかは検査の `sources` で決まり、`arata config show endpoints` の「検査が読むソース」で見える)。**このソースは解釈率を測らない** (ログの形が変わって読めなくなると 0 件に見える)。設定した後と、アプリのログの形を変えた後は、最初に `arata doctor` を流し、そのソースの `match_rate`・`requests` の行が ok で、`write_ip_cost` の行に読むプロファイルが出ることを確かめる
- 口の軸と列でクエリ A の文が約 400 文字増える。文の長さが上限を超えれば `arata config check` と doctor が止める

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high | なし | snooze・resolve |
| medium・low | あり | ack・snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・知らせた時 (`hours`)・理由 (`reasons`)・日 (件数は入れない)。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。

- resolve: 確かめて片付いた (本人の作業だった、アカウントを守り終えた)。Key に日が入るので、次の日も続けば新規として報告される。同じ日に別の時が出れば出直す
- ack: medium・low を、正規の作業と確かめたとき。同じ日に件数が増えて重大度が上がれば出直す
- snooze: 本人や担当の返事を待つ間
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- ステータスが 2xx・3xx だから正規、と決めない (断ったことを 200 や 302 で返す画面がある)
- 重大度が low だから正規の一括作業、と決めない (乗っ取った後の一括の操作も同じ形になる)。本人に確かめる
- 鳴るのを止めるために、確かめずに口の行の `exclude: true` で除外しない・`exempt_users` に足さない。期限の無い除外は書けない
- 口のパスに、名前やトークンの区間が残ることがある (形で決まる区間だけを伏せるため。ふつうの語と見分けられない短い値は残る)。finding の `endpoint` を、公開の場所や arata のリポジトリに書き写さない
- 送り元の IP を外部の検索・評判のサービスに送らない (利用者の IP を外に出す)
- 利用者の ID・氏名・送り元の IP を、公開の場所や arata のリポジトリに書かない
- アカウントの停止・取引の取り消しを LLM が実行しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
