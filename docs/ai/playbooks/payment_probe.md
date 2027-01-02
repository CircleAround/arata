# payment_probe: カード・支払いの試しと見える、くり返し

## この指摘の意味

### 始め方 (まず試しの検査にする)
線 (回数) がそのサービスの入れ直しに合うかは、動かしてみないと分からない。**設定に書いたら、プロファイルの `trial` にも書いて始める** (ADR 0168)。記録も通知もせず、数だけが報告の `deferred_items` (`trial: true`) と `summary.trial` に出る。行の `values` に、回数の下限と上限 (`count_min`・`count_max`) と線 (`line`) が付くので、線をいくつに上げれば何行に減るかを数えられる。同じ Key は回ごとに出るので、最後の行だけを数える。線より下は出ないので、下げた時の数は分からない (利用者の番号の無い書き込み `direct` の行は、線が無いので付かない)。
1. 下の「設定の書き方」で `checks.payment_probe` を書き、`arata config check` を通す
2. `profiles.<名前>.checks` と `profiles.<名前>.trial` の両方に `payment_probe` を書く
3. 1〜2 週間、出た Key の利用者を確かめ (正規の入れ直しなら線を上げる)、`trial` から外す。外した後の最初の回は、窓に残っている過去の分を拾うことがある
### 見ている事
盗んだカードの番号を試す人は、カードの登録をくり返し、支払いの確定へ進まない (hourly。ADR 0165)。数回で終えるので、`write_repeat` (1 時間に 100 回から) の線には届かない。

| 形 | 見る物 | 重大度 |
|---|---|---|
| `flows` | 登録 (`register`) を `window` の中で `max_without_complete` 回より多くくり返し、確定 (`complete`) に進まない利用者 | 下の表 |
| `direct` | ログインの無い要求が来てはいけない口に、利用者の番号の無い書き込みが 1 件でも来た | 通れば設定の `severity` (既定 medium)、断られただけなら medium |
| `repeats` | 1 人が同じ口を `window` の中で `max_per_user` 回より多くくり返す | 設定の `severity` (既定 medium)。確かに超えた時だけ |

| `flows` の確定 (`completed`) | 下限 (`count_min`) が線を超えた | 上限 (`count_max`) だけが線を超えた |
|---|---|---|
| `none`: 確かに無い | high | medium |
| `maybe`: 在るかもしれない | medium (線の 3 倍を超えれば high) | medium |
| `yes`: 確かに在る | 線の 3 倍 (`completed_factor`) を超えた時だけ high | 線の 3 倍を超えた時だけ medium |

- **回数は幅で出る** (`count_min`〜`count_max`)。クエリが返すのは、部品 (1 時間か 15 分) ごとの件数と、最初と最後の時刻だけなので、短い窓の中の回数は幅でしか分からない。部品を 15 分にすると狭くなる
- **登録は失敗も数え、確定は通った要求 (2xx・3xx) だけを数える。** 確定を見る範囲は、数えた登録の最初から最後までの、前後 `window`
- `maybe` は、確定の行の幅が範囲に重なるだけ・ステータスの分からない確定だけ・範囲の中に読んでいない穴か行の上限で切れた部品がある、のどれか
- **`direct` は口ごと・日ごとに最大 5 件。** 通った送り元は早い順に 3 つまで 1 件ずつ (`ip:<送り元>`)、4 つ目からは 1 件 (`others`)。断られただけの送り元は全部で 1 件 (`refused`)。 data は `requests`・`passed`・`status_4xx`・`status_5xx` と、1 件なら `ip`、まとめなら `ips` (送り元の数)・`top_ips` (多い順の 5 つ)。`shared` は allowlist の `shared_sources` の印。Key は `direct|<ソース>|<ip:… か others か refused>|<日>|<口の名前>`
- `flows`・`repeats` の Key は `<flows か repeats>|<ソース>|<利用者>|<日>|<登録の口かくり返しの口の名前>`。同じ日は 1 つ。日をまたぐ窓は始まりの日。data の `first_time`・`last_time` は数えた要求の最初と最後で、窓の長さより広いことがある
- `flows`・`repeats` の data: `form`・`endpoint`・`user`・`date`・`count_min`・`count_max`・`line`・`window`。`flows` は `complete`・`completed`・`completed_requests` (範囲に重なる部品の、通った確定の数)・`completed_factor` も。送り元は持たない
- **同じ口で `write_repeat` が high を出す時も、両方が出る。** `write_repeat` は「機械のような多さ」、こちらは「確定へ進まないこと」を見ている。利用者と日が同じなら、1 つの出来事として扱う

### 見えないもの (coverage.notes に出る)
- **`direct` のまとめの 1 件は、知らせた後に送り元が増えても、もう一度は知らせない** (data だけが新しくなる)。開いている間は `top_ips` と `ips` を見直す
- `direct` で「ステータスが分からないので知らせていない」「部品の境をまたいだ番号ありの要求とみて引いた」件数: 番号の在る要求の見間違いを避けるために外した数。多ければログを見る
- 「その後の 10m をまだ読み終えていない」: 登録の後に確定へ進んだかを、まだ言えない人の数。次の部品を読んだ回で決まる (長くても半日で `maybe` として決める) 「repeats の回数が線を超えうる人」: 確かに超えたと言えないので、知らせていない人の数
- 読んでいない時間・行の上限で切れた部品: 回数は下限。出ない人を「無かった」と読まない
- **アカウントを替えながら、1 人数回ずつ試す形は見えない。** 送り元の側は `signup_burst`・`endpoint_abuse`・`user_multi_source` で見る。利用者の番号の無い要求も見ない
- 確定の口が、断りも 2xx で返すアプリでは、失敗した確定を「進んだ」と数える (`completed: yes`)。断りを転送で返すアプリでは、断りの転送先をソースの `request.rejected_paths` に書く。**書かないと、失敗した確定を「進んだ」と数え、線が 3 倍になる**

## まず確かめること

1. `direct` なら、`passed` を見る。通った要求があれば、その口が番号なしで処理を進めたかをアプリのログで確かめる。番号が在るのに「番号なし」と出ていないかも見る (下の「設定の書き方」)。 `flows` なら、`completed` と `count_min` を見る。`none` で `count_min` が線を超えていれば、確かにくり返して進んでいない
2. 決済の会社の管理画面で、同じ利用者・同じ時間の登録と与信の結果を見る。**違うカードの番号 (下 4 桁・発行元) が並ぶか、同じカードの入れ直しか**。カードの番号は、報告や Issue に書き写さない
3. `first_time`〜`last_time` の、その利用者のアプリのログを見る (Insights はスキャン量で課金されるので、期間と利用者の ID で絞る)
4. その利用者の登録の日と、ふだんの使い方を見る。作ったばかりのアカウントか。同じ頃に作られた、同じ形のアカウントが無いか
5. 同じ利用者の `write_repeat`・`signup_burst`・`user_multi_source`・`login_followup` の finding を見る (`arata report --from <日付> --to <日付>`)

## 判断の分かれ目

- **正規の可能性が高い** (`direct`): ログインの切れた人の送信 (断られる)、無差別の走査 (多くの送り元から 4xx)、外のサービスからの通知の受け口を書いた設定の誤り。**通った要求は、まず要対応とみる**
- **正規の可能性が高い**: 同じカードを入れ直した (期限や番号の打ち間違い、本人の確かめの失敗)。画面の不具合で、何度押しても進まなかった (同じ時に何人も出る)。運営や連携の、動作の確かめ
- **要対応**: 違うカードの番号が続く。作ったばかりのアカウント。断られた理由が「盗難・紛失・番号違い」に寄る。少額を 1 度通した後に、別のカードの登録が続く (`completed: yes`)。同じ形のアカウントがいくつもある。medium は「確かめる価値がある」まで。high でも、カードの試しと決めるのは、決済の会社の側の結果を見てから

## 対処の選択肢

緊急度の順。アカウントの停止・返金・設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: 試しなら、その利用者の支払いとカードの登録を止めることを人に提案する。同じ形のアカウントも一覧にする
2. **被害の確かめ**: 通った支払いを一覧にし、決済の会社に知らせて取り消し・返金を相談する (後から異議の申し立てで戻ると、手数料がかかる)
3. **続かないようにする**: 登録の回数の上限 (利用者ごと・送り元ごと)、本人の確かめ (3D セキュア)、失敗が続いた時の待ち時間を、アプリに入れる
4. **承認**: 正規の連携・運営のアカウントは `exempt_users` に、理由と期限を付けて書く (`write_repeat` の `exempt_users` とは別)。確かめた 1 人の操作 1 つを 14 日まで数えないなら、見張りの一覧の `except` (`arata help ai playbook watchlist`)。送り元 (`ip:`) の例外は `direct` にだけ効く。通った分だけを外した送り元は、断られた分で medium のまま残る **expected_denied**: 対象外
5. **設定の修正**: 正規の入れ直しで鳴るなら `max_without_complete` を上げる。幅が広くて medium が多いなら、ソースの `parts` を 15 分にする

### 設定の書き方
```yaml
endpoints:                           # 口の定義。設定の最上位に、名前を付けて書く (例は架空)
  card_register: [{ methods: [POST], paths: [/cards] }]
  payment_charge: [{ methods: [POST], paths: ["/orders/:id/pay"] }]
checks:
  write_repeat: { sources: [app] }   # 口ごとの件数は、ここに書いたソースで集める (必須)
  payment_probe:
    sources: [app]
    window: 10m                      # 1m〜60m
    flows:
      - { register: card_register, complete: payment_charge, max_without_complete: 4 }   # 5 回目から
    completed_factor: 3              # 確定に進んだ人の線を、何倍にするか
    repeats:
      - { use: payment_charge, max_per_user: 4, severity: medium }
    direct:                          # write_repeat か long_activity の subjects に ip が要る
      - { use: payment_charge, severity: medium }
    exempt_users:
      - { user: "user:42", reason: "決済の動作の確かめ", expires: "2027-03-31" }          # 理由と期限が必須
profiles:
  hourly: { window: 1h, checks: [payment_probe], trial: [payment_probe] }                 # 始めは trial にも書く
```

- `direct` を始める前に: (1) `arata doctor` で、利用者の行の形に合わない数が 0 か (ID が英数字・`_`・`-` の 64 字までに合わない利用者は、全部の要求が「番号なし」に見える)。 (2) 利用者の行が `request.max_duration` (既定 60s) より遅れて出るアプリなら延ばす。(3) `subjects` に `ip` を足すと、`write_repeat`・`long_activity` の指摘も増える
- クエリは足さず、文も変えない (読む量は増えない)。`write_repeat.sources` に無いソースを書くと `arata config check` が止める。数えるのは書き込み (POST・PUT・PATCH・DELETE) だけで、GET だけの口は誤り
- `arata config check` が「最後の時刻の列が無い」と知らせるソース (`request.auth` も `request.trap` も読まない) では、部品の端まで続いたとみなすので、high になりにくく medium が増える
- `write_repeat` の行の `exclude` と `exempt_users` は、この検査に効かない。口のパスの書き方は `write_repeat` と同じ (`arata help ai playbook write_repeat`)
- `sources`・`window`・`flows`・`repeats`・`exempt_users` は、日の値に残す人を決める。変えると、次の回が前の日の頭から作り直す (ログは読み直さない)
- 利用者の ID と口のパスは、監査を回すリポジトリの設定にだけ書く

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high・medium (`repeats`) | なし | snooze・resolve |
| high・medium (`direct`) | なし | snooze・resolve |
| high | なし | snooze・resolve |
| medium | あり | ack・snooze・resolve |

`repeats`・`direct` は、Key がその語で始まる finding。上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・確定に進んだか (`completed`)・数えた要求の最後の時刻 (`through`)・日 (回数は入れない)。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。

- ack: medium を確かめたが、同じ日に登録が増えたら知りたいとき (同じ Key のまま high に上がれば出直す)
- resolve: 確かめて片付いた (入れ直しだった、止めた)。snooze: 本人や決済の会社の返事を待つ間
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- カードの番号・名義・決済の会社の取引の番号を、報告・Issue・arata のリポジトリに書かない
- 指摘が無いことを「カードの試しは無かった」と読まない。coverage.notes を見る
- 確かめずに試しと決めて、利用者を止めない (入れ直しの多い本人は、いちばん困っている客である)
- 鳴るのを止めるために、確かめずに線を上げない・`exempt_users` に足さない
- アカウントの停止・返金・支払いの取り消しを LLM が実行しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
