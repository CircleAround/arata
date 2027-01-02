# waf_collateral: WAF の巻き添え (止めてはいけない要求を止めた)

## この指摘の意味

WAF が、止めてはいけないと設定に書いた要求を止めた (`BLOCK`)、または CAPTCHA・Challenge を出して解けなかった (hourly と daily。重大度は設定に書いた medium か high。ADR 0142)。
攻撃ではなく、**守りの側が正規の利用者や相手を止めている**疑いの指摘。止めた側のログは「止めた」としか言わないので、止めてはいけない物と突き合わせて初めて分かる。

- 種類は 3 つ。Key は `<種類>|<名前>|<日>` で、同じ日の時は 1 つにまとめる
  - `endpoint`: 止めてはいけない入口 (`checks.waf_collateral.endpoints` の行 `{ use: 名前, severity }` に書いた口の名前。口のメソッドとパスは設定の最上位の `endpoints:` に定義する。例 外部のサービスからの支払いの通知、QR の画面)。メソッドとパスの両方が当たった要求だけ (同じパスへの別のメソッドは探りのことがあるので数えない)
  - `label`: 止めてはいけない要求に付くラベル (`labels` に書いたラベル。例 確かめ済みのクローラーのラベル)
  - `session`: ログイン中らしい要求 (`session.lines` の名前)。止めた・出した要求そのものが、セッションの Cookie を持っていたかで推定する (`estimated: true`)
- 時の数: `BLOCK` は止めた要求の数。CAPTCHA・Challenge は、`endpoint` と `session` では**出した送り元のうち、同じ日・同じ WebACL・同じメソッドとパス・同じ種類のトークンが、次の時の終わりまでに受理されなかった送り元の数**
  (解いて通った人は巻き添えと言えない)。`label` では**出した数** (送り元の軸が無く、解いたかを結べない。確かめ済みのクローラーは CAPTCHA を解かない)。`COUNT` と `ALLOW` は数えない
- `session` は、さらに 2 つの形を数えない (ADR 0157)。どちらも除いた数を残し、除かなければ鳴っていた時は、鳴らなくても coverage の注記に出す
  - `session.exclude_paths` のパス (既定 `/favicon.ico`・`/apple-touch-icon*`・`/.well-known/*`): 画面ではなく、ブラウザーや端末が自動で取りに行く要求。`BLOCK` も CAPTCHA・Challenge も数えず、`excluded` (要求)・`excluded_ips` (送り元) に出す
  - **別のパスで解いた送り元**: 出した時か次の時に、同じ WebACL・同じ種類のトークンがどこかのパスで受理された送り元。画像に出た Challenge は、その画像では解けないため。`solved_elsewhere_ips` に出し、鳴ったときは報告の文にも書く。
    **解いたのは、同じ送り元の別の人かもしれない** (携帯の回線などは 1 つの IP を多くの人が分け合う)。`endpoint` は今までどおり同じメソッドとパスだけで見る
- `session.signed_in` を書くと、**止めた送り元にログイン中の人がいたか**を添える (ADR 0158)。止めた要求が Cookie を付けた自動の読み取りだったのか、人だったのかを見分ける手がかり
  - いた (`signed_in_ips`): その送り元から、その日 (UTC) か前の `lookback_days` 日に、ログイン中の利用者の通った要求がある。うち、前の日にはいたと分からず、その日だけにいた数が `signed_in_today_only_ips`
  - いなかった (`no_user_ips`): 1 つも無く、アプリのログを止めた時まで全部読み終えている
  - 分からない (`unknown_ips`): アプリのログを読み終えていない・行の上限で切れた・利用者が 1 人もいない日がある。**いなかったとは数えない。** 鳴った時は coverage の注記に出す
  - `absent: lower` なら、いなかった送り元を除くと行の線を超えない時だけ (`below_line_without_no_user: true`)、重大度を 1 段下げる (high → medium、medium → low)。同じ日に線を超える時が 1 つでもあれば下げない。既定の `keep` は数を添えるだけ
  - **「いなかった」は、人が止まっていない証拠ではない。** しばらく来ていなかった人が、新しい送り元で、最初の要求から止められると、アプリに届かないのでこう見える。1 つの送り元を分け合う別の人がいれば「いた」になる
  - アプリのログが、WAF の見た利用者の IP を書いていることが前提。手前のプロキシの IP を書いていると、全部が「いなかった」になる。`lower` にする前に `keep` で動かし、`signed_in_ips` が出る日があることを確かめる
- `label` の行に `exclude_rules` (終了ルールの名前の完全一致。最大 10) を書けば、そのルールで止めた・出した要求はそのラベルの数に入れない (ADR 0142 の追記)。
  わざと制限をかけている確かめ済みのクローラーなどを巻き添えに数えないため。名前は WebACL をまたいで当てる。除いた数は `excluded` に出し、見えなくはしない
- 鳴らす線: `endpoint` と `label` は時の数が `min_count` (既定 1) 以上。`session` の行は `min_count` (要求の数) か `min_ips` (止めた送り元と解けなかった送り元を合わせた異なりの数) のどちらかを超えたら
- CAPTCHA・Challenge は、解くのを待つため**次の時を読み終えてから**数える (知らせは `BLOCK` より 1 時間遅い)。待つ間は `BLOCK` だけで判定し、`by_hour` に `challenge_pending: true` が付く。
  その後に解いた送り元は取り消さず、`solved_later_ips` に出す。23 時はその日のうちに次の時が無いので待たない (日をまたいだ受理は結ばない)
- 材料は、時の単位で読む (`collect: hourly`) wafv2 のソースの日の値 `waf_collateral_endpoint*`・`waf_collateral_session*` (key は `<名前>|<action>|<終了ルール>|<時>`)、
  `waf_collateral_session_hour_ips`・`_block_ips` (key は `<行>|<時>`)、`waf_label_action_hour` (key は `<WebACL>|<ラベル>|<action>|<時>`)、`exclude_rules` の除く分の `waf_label_rule_hour` (key は `<WebACL>|<ラベル>|<action>|<終了ルール>|<時>`。この値の無い日は除かずに数える)、読み終えた時の印 `waf_collateral_hours_read`。
  Logs Insights の本数と範囲は変わらない (`session` を書くと、`waf_blocks`・`waf_challenges` に印の列が 1 つ増える)
- data: `kind`・`name`・`date`・`hours` (鳴らした時)・`by_hour` (時ごとの `count` (判定に使った数)・`blocked`・`blocked_ips`・`issued`・`issued_ips`・`solved_ips`・`unsolved_ips`・`solved_later_ips`・`ips` (session)・`actions`・`rules` (終了ルール)・`challenge_pending`・`lower_bound` (行数の上限で切れた時。数は下限)・`solved_elsewhere_ips`・`excluded_ips` (session)・`excluded` (label は `exclude_rules`、session は `exclude_paths` で除いた数。`count` には入っていない))。
  `endpoint` は `methods`・`path`、`label` は `counted: issued` と、`exclude_rules` を書いたときは `exclude_rules`・`excluded` (鳴らした時に除いた数の和)、`session` は `estimated: true`・`match`・`countries`・`exclude_paths`・`excluded`・`signed_in` (設定)・`rules`・`min_count`・`min_ips`。送り元の値は出さない (件数だけ)
- 未対応のまま同じ日の別の時が鳴ると、`hours`・`by_hour`・見出しにその時が足される (知らせは増えない。ADR 0159)。前から在る時の数は、最初に知らせたときのまま変わらない (`challenge_pending` や `unknown_ips` も)。ソースに `parts: 15m` を書いた時は、読み終えていない時に `partial` と読んだ分 `minutes` が付き、見出しに「途中」と出る。その数は、読み終えるまで新しくなる (ADR 0187・0190)
- `session` の見方 (`match`):
  - `cookie_name`: 要求の Cookie のヘッダーに `<cookie>=` があるか。ログイン中らしい要求の推定
  - `cookie_header`: Cookie のヘッダーがあるかだけ。WAF のログの設定で Cookie の値を伏せているログ用 (値を伏せても項目は残る)。「前に来たことのあるブラウザーらしい」という**弱い推定**で、ログイン中とは言えない
  - どちらも Cookie の値もほかの Cookie も結果に出さない (当たったかの印だけ)。`countries` を書けば、WAF のログの国がそのどれかの要求だけを数える (海外からの収集の要求を混ぜない)
  - Cookie は、期限の切れたセッションでも、攻撃の側が付け足しても送られてくる。利用者は特定しない (利用者の ID は結ばない)

## まず確かめること

1. `by_hour` の `rules` と `actions` を見て、どのルールが止めたかを確かめる。ルールグループで止めたときは `<グループ>/<中のルール>` の形
2. その時の前後に WAF の設定が変わっていないかを見る。CloudTrail のイベント履歴の `wafv2.amazonaws.com` の `UpdateWebACL`・`UpdateRuleGroup`・`UpdateIPSet`
   (CloudFront の WebACL の変更は us-east-1 に残る) と、設定をコードで管理しているなら、そのマージの記録。同じルールの増え (`waf_rule_shift`) や、同じ日のほかの指摘が出ていないかを `arata review --format json` で見る
3. CloudWatch Logs Insights で、その時間と入口に絞って、止めた要求の形を見る (Insights はスキャン量で課金されるので期間を絞る)。
   例 `fields @timestamp, terminatingRuleId, action, httpRequest.httpMethod, httpRequest.uri, httpRequest.country | filter action != "ALLOW" and httpRequest.uri like /^\/webhooks\/payment/ | limit 50`
   (例のパスは架空。その口の定義 (`endpoints:`) のパスに読み替える)。ヘッダーの値やクエリ文字列を報告や外部に写さない
4. `endpoint` なら、相手の側 (外部のサービスの管理画面の送信の記録、アプリのログ) で、同じ時間に失敗・再送が起きていないかを見る。止めた要求が正規の送り元 (相手が公開している範囲) から来ているかを確かめる
5. `label` なら、ラベルの付いた要求に、ほかのルールが当たっていないかを見る (確かめ済みのラベルを付けたうえで、後ろのルールが止めている)。
   `exclude_rules` を書いているなら、`excluded` と coverage の注記を見る。「除かなければ鳴っていた」の注記が続くなら、除いたルールが、わざと制限をかけた相手のほかにも当たっていないかを確かめる
6. `session` なら、`ips` と `count` を見る。少数の送り元が多く開いて量のルールに当たったのか、多くの送り元が少しずつ当たったのかで、意味が違う。
   `solved_elsewhere_ips` や coverage の注記の「別のパスで解いた」が多い時は、解けなかった人が隠れていることがある。問い合わせが来ていないかも見る。
   `signed_in_ips` があれば、本物の利用者が止まった見込みが高い。全部が `no_user_ips` なら自動の読み取りの見込みがあるが、`rules` と止めた要求の形も見てから決める。
   アプリのログで、同じ時間にその画面のエラーや問い合わせが増えていないかを見る。`cookie_header` の指摘は、ログイン中の人とは限らない

## 判断の分かれ目

- **正規の可能性が高い (止めたのが正しい)**: 止めた要求の形が攻撃 (探りのパス、偽の通知、Cookie を付けた自動化の要求) で、送り元が正規の相手の範囲に無い。
  `session` で、1 つの送り元が短い時間に多く開いて量のルールに当たった (`min_ips` を超えないはず。`min_count` の行なら線を見直す)
- **要対応 (巻き添え)**: 止めた要求の送り元が正規の相手の範囲にある、相手の側で失敗・再送が起きている。確かめ済みのクローラーが止まっている。
  `session` で、国が当たり、多くの送り元が少しずつ止まっている (利用者が画面を開けていない)
- 設定の変更の直後に始まったなら、変更が原因の見込みが高い

## 対処の選択肢

緊急度の順。WAF の設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: 巻き添えなら、止めたルールの範囲を狭める (止めてはいけない入口を scope-down の文で外す、正規の相手の送り元の範囲や検証済みのラベルを先に許す、量のルールの上限を上げる・集計の鍵を変える) ことを人に提案する。
   変更の直後なら、前の版のルールに戻すことを提案する
2. **承認**: 止めたのが正しかったなら resolve する。同じ形が続くなら、その入口や行を設定から外すのではなく、ルールの側で止める形を確かめる
3. **expected_denied**: 対象外
4. **片付け**: 下の「片付け」の節
5. **設定の修正**: 入口のメソッドやパスが広すぎる (探りまで数える) なら、最上位の `endpoints:` の口の定義を狭める (この検査で使う口は、パス 1 つ・メソッドの組 1 つ。WAF で見えるメソッドで当てるので、
   `_method` で読み替えるフォームの入口は `front_methods` も書く)。重大度は検査の行 (例 `checks.waf_collateral.endpoints: [{ use: payment_notify, severity: high }]`) に書く。効いている値は `arata config show endpoints` で見る。`session` の量のルールの行は `min_ips` を使い、`rules` を巻き添えが起きやすいルールに絞る。
   `countries` で国を絞る。画面ではない要求 (アイコン・端末の自動の要求) で鳴るなら、そのパスを `session.exclude_paths` に足す (書いた並びが既定を置き換えるので、既定の 3 つも書く)。画面のパスは書かない。Cookie の値を伏せているログでは `cookie_name` が当たらない (doctor が warn を出す) ので `cookie_header` にする。
   パスの glob の `:id` と `*` は、正規化で `:id` にした区間 (数字・UUID) にも当たる。数字の区間を `1*` のような glob で書くと当たらない。
   `label` で、わざと制限をかけている相手 (確かめ済みのクローラーに量のルールをかけているなど) を数えたくないなら、そのルールの名前を `exclude_rules` に書く
   (例 `labels: [{ label: awswaf:managed:aws:bot-control:bot:verified, severity: medium, exclude_rules: [crawler-limit-example] }]`。名前は架空)。
   名前は WebACL に置いたルールの名前 (ルールグループなら WebACL に置いたグループの名前) を書く。`arata doctor` が WebACL の設定と突き合わせ (無ければ warn `waf_collateral_rules`)、
   `run` は評価した範囲のログに 1 度も出ていない名前を coverage の注記に出す (めったに当たらないルールなら正しいこともある)

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high・medium・low | なし | snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・鳴らした時 (`hours`)。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。
`signed_in` の `absent: lower` で下げた指摘は、同じ日の後の時にログイン中の人がいた送り元が止まると、同じ Key のまま元の重大度に上がる。一部だけなので、表は上がらない側に倒してある。

- resolve: 確かめて片付いた (ルールを直した、止めたのが正しかった)。Key に日が入るので、次の日も続けば新規として報告される。同じ日に別の時が鳴れば出直す
- snooze: ルールの直しを入れるまで
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 鳴るのを止めるために、確かめずに入口・ラベル・行を設定から外さない (巻き添えを見なくなる)。`exclude_rules` や `session.exclude_paths` に、巻き添えを起こしているルールや、画面のパスを書かない (直すべき巻き添えを数えなくなる)
- `session` の指摘を「ログイン中の利用者が止まった」と言い切らない (推定。Cookie は攻撃の側も付けられる。`cookie_header` はさらに弱い)
- Cookie の値・ヘッダーの値・送り元の IP を報告や外部の検索・評判のサービスに写さない
- WAF のルールの変更を LLM が実行しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
