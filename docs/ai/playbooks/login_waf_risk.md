# login_waf_risk: 漏れたパスワードの印の付いたログインの成功と、その後の書き込み

## この指摘の意味

WAF のマネージドのルールグループ (ATP) が、漏れたパスワードの印 (例 `signal:credential_compromised`) を付けたログインの POST と、
同じ送り元・近い時刻のアプリのログインの成功を結んだ (hourly と daily。ADR 0140)。
印だけでは、本人か他人かは分からない (ほかのサービスで漏れたパスワードを、本人が使い回していることも多い)。そのため結べただけなら low で、乗っ取った者がする動きが重なったときに上げる。

- 結び方: 同じ送り元で、ログインの時刻が印の付いた POST の分の前後 `join_window` (既定 1 分) の中。Key は `<kind>:<id>|<ログインの日>`。同じ日のログインはまとめ、いちばん重いものを取る
- **推定**: WAF のログに request_id は無いので、鍵は送り元と時刻だけ (data の `estimated: true`)。同じ分に印の付いた POST が 2 件以上か、結んだ利用者が 2 人以上なら `ambiguous: true` (重大度は下げない)
- 重大度 (ログインの後 `follow_window` (既定 60 分) の中の動き。`later` の名前):

| 動き (`later`) | 重大度 |
|---|---|
| 無い。または、同じ送り元からのパスワードの変更だけ、少ない退会の要求だけ | low |
| `account_update`: 項目の分からないアカウントの変更だけ | `account_update_severity` に書いた値 (low・medium・high) |
| `email_change`・`link_change`: 同じ利用者のメール・外部の連携の変更 | high |
| `change_elsewhere`: パスワードかアカウントの変更が、ログインと別の送り元から来た | high |
| `email_confirm`: アカウントの変更の後に、同じ送り元から確かめのリンクが来た (メールの変更の強めの印) | high |
| `outbound`: `outbound_window` (既定 30 分) の中の送信が `outbound_min` (既定 5) 件以上 | high |
| `account_change`: 同じ送り元の口座などの変更 (WAF) | high |
| `withdraw`: 同じ送り元の退会の要求が `withdraw_min` (既定 4) 件以上 (WAF。人の数でなく要求の数) | high |
| `withdraw_other_logins`: 退会の要求があり、同じ送り元でほかの利用者もログインした | high |

- 確かめのリンクは、ログインの後 `follow_window` の中で、アカウントの変更より後のものだけを数える。単独では印にしない (新規登録の確かめでも同じ入口が来る)
- data: `user`・`date`・`ips`・`login_at`・`gap_seconds` (ログインの時刻 − WAF の要求の分の頭)・`logins`・`labels`・`risky_posts`・`ambiguous`・`estimated`・`later`・
  `counts` (動きの種類ごとの数。`waf_` の付いたものは WAF のログの、送り元ごとの数)・`account_update_ambiguous` (どの項目を変えたか、ログからは分からない変更がある)
  - `path_user_match`: WAF で数えた入口のパスの利用者の ID が、ログインした利用者と同じか。1 つでも違えば false。比べる値が無い (`user_in_path` を書いていない、期限で消えた) ときは出さない。重大度は変えない
  - `relay`: 送り元が中継の出口 (多くの利用者が共有する) なので、`unmarked` の印を外した。アプリの行の印は外さない
  - `later_unknown`: 分からないこと。`kinds` (数えていない種類。`user_inactive_access.after_reset` に無い)・`dates` (記録の無い日)・`login_ids_dropped` (ログインの数が上限を超えた日)。「後の動きが無い」という意味ではない
- 時刻は分の単位で、書き込みの数は時の行の幅が窓に重なれば全部足した概数 (見落とさない向き)

### 設定の注意

- クエリは増えない。WAF の側は `signup_waf` のクエリに列を足し、アプリの側は `user_activity` のクエリの行から作る。`signup_waf.sources` と、`user_inactive_access.sources` などのソースが要る
- 入口 (メソッドとパス) は、設定の最上位の `endpoints:` に名前を付けて定義した口。ログインの口は `checks.login_waf_risk.endpoints` に名前で書く (例 `[login]`。WAF のログで見えるメソッドに POST がある口だけ)
- 送信とアカウントの変更の入口は `user_inactive_access.after_reset` に書いたものを使う。そこに入らない入口は `waf_paths` に種類ごとに口の名前で書き (名前だけか `{ use: 名前, user_in_path: true }`)、WAF のログで送り元ごとに数える (WAF が通した要求だけ。アプリが断ったかは分からない)
- **`waf_paths` の口は、WAF で見えるメソッドで当てる。** WAF はブラウザーが送ったとおりのメソッドを記録する。画面のフォームを `POST` で送り、`_method` の値で `PATCH`・`PUT`・`DELETE` に読み替えるアプリでは、
  同じ要求が WAF では `POST`、アプリの行では `PATCH` に見える。口の定義の `methods` にアプリのログのメソッド、`front_methods` に手前 (WAF) で見えるメソッドを書く
  (例 `profile_update: [{ methods: [PATCH], front_methods: [POST], paths: ['/users/:id'] }]`)。WAF のログを読む検査は `methods` と `front_methods` の両方で当てる
- メール・パスワード・名前を同じ入口で変えるアプリの入口は、`email_change` でなく `account_update` に書く
- **ストアに残るもの**: ログインの成功 (`login_ids`。利用者の ID・送り元・分。1 日 `max_logins_per_day` まで)、その後の書き込み (`login_writes`)、パスの利用者の ID (`login_waf_path_users`)。
  `retention.user_ip_days` で消え、原本 (raw) には書かない (ADR 0131)。このチェックを書いたときだけ残す

## まず確かめること

1. `later` を見る。`email_change`・`link_change`・`change_elsewhere`・`email_confirm` は、本人が取り戻せなくなる変更なので先に見る
2. `user` の利用者を、アプリの管理画面で確かめる (変えた項目・変えた後のメールのドメイン・送ったメッセージ)。ID は arata の外で引く
3. いつもの送り元か。`ips` を、同じ利用者のこれまでのログインの送り元と比べる
4. `ambiguous` か、`path_user_match` が false なら、同じ送り元のほかの利用者の動きを取り違えていないかを見る。false は、他人の ID への書き込みそのものの可能性もある
5. `later_unknown` があれば、その分をアプリのログで直接確かめる

## 判断の分かれ目

- **正規の可能性が高い**: low で、いつもの送り元。パスワードの変更だけ (印の付いた本人に変更を案内するアプリでは、案内どおりに変えた人がここに入る)
- **要対応**: high。とくに、初めての送り元からのログインの直後の、メール・連携・口座の変更や、続けて送ったメッセージ。同じ送り元から複数の利用者がログインしている

## 対処の選択肢

緊急度の順。アカウントの停止・セッションの切断・WAF の設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: 乗っ取りなら、アプリの側でセッションを切り、アカウントを止め、変えられたメール・口座・連携を戻す。振込があれば止める
2. **本人への連絡**: 変えられる前の連絡先に知らせ、パスワードの変更を求める
3. **承認**: 正規のログインなら、片付けて終わる (下の「片付け」)
4. **expected_denied**: 対象外
5. **片付け**: 下の「片付け」の節
6. **設定の修正**: 項目の分からない変更で鳴りすぎるなら `account_update_severity` を下げる。結びすぎるなら `join_window` を短くする。
   入口のパスやメソッドが実際と違うなら、最上位の `endpoints:` の口の定義を直す。どの口がどの種類に入っているかは `arata config show endpoints` で見る。
   印の付いたログインに、パスワードの変更や追加の認証を求める作りを人に提案する

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high | なし | snooze・resolve |
| medium・low | あり | ack・snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・付いていたラベル (`labels`)・後の動きの印 (`later`)・日 (数は入れない)。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。

- ack: low か medium を確かめたが、`follow_window` の間に後の動きが出たら知りたいとき (同じ Key のまま high に上がれば出直す)
- resolve: 確かめて片付いた (本人だった、アカウントを取り戻した)
- snooze: アプリの側の対処を入れるまで
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 推定の結びつきだけで乗っ取りと決めない (`estimated`。とくに `ambiguous`)
- 変えられた後のメールアドレスにだけ連絡しない (乗っ取った者に届く)
- 利用者の ID・送り元の IP を外部の検索・評判のサービスに送らない
- アカウントの停止や WAF のルールの変更を LLM が実行しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
