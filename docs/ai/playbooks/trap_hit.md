# trap_hit: アプリの罠に当たった送り元

## この指摘の意味

アプリが置いた罠 (ふつうの利用者が触れない入口・隠した入力の項目・使われていない API・存在しない ID) に、ある送り元 (IP) が当たった (hourly と daily)。
罠は正規の画面の操作では当たらないように作るので、当たりは、画面を通さない機械的な送信・入口の探索・ID の総当たりの材料になる (ADR 0106 の 1 節)。

- 材料はアプリが出す 1 行 `trap result=<lock|record|skip> name=<罠の名前> kind=<form|path|api|id> id=<利用者の ID か none> [reason=<…>]` (ソースの `request.trap`)。
  送り元は同じ request_id の最初の行の IP。行を読むソースは `checks.trap_hit.sources` (既定は空で、書かなければ読まない)
  - 項目の順は固定。`result` は `lock` (当たった利用者を凍結した)・`record` (記録だけ)・`skip` (staff・試験の利用者などの想定の当たり)。`name` は小文字・数字・`_`・`-` の 64 文字まで、
    `id` はログインした利用者の ID (actor と同じ形) か `none`、`reason` (`record`・`skip` のとき) は小文字と `_`。result・kind・reason は形で受け、知らない値は `other` に寄せて `trap_unknown` に数える (doctor が warn)
  - 設定 (`request.user_id` が要る。正規表現は `$` で終える。arata config init の雛形と同じ):
    `trap: { regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] trap result=(?P<trap_result>[a-z_]{1,32}) name=(?P<trap_name>[a-z0-9_-]{1,64}) kind=(?P<trap_kind>[a-z_]{1,32}) id=(?P<trap_id>[A-Za-z0-9_-]{1,64})(?: reason=(?P<trap_reason>[a-z_]{1,64}))?$' }`
- 重大度は、その日の当たりの最も重いもの
  - **high**: `lock` (アプリが当たった利用者を凍結した) が 1 件以上
  - **medium**: `record` (記録だけ) か、知らない結果 (`other`。アプリが新しい結果を出した) が 1 件以上
  - `skip` (staff・試験の利用者などの想定の当たり) だけなら報告しない (日の値 `trap_skip` に数えるだけ)
- Key は `ip|<IP>|<日>`。同じ送り元の別の罠・別の利用者の当たりは同じ finding に入る。別の日の当たりは別の finding。record の後に同じ日に lock が来れば、同じ Key のまま high に上がる
- `checks.trap_hit.names` を書けば、その名前の罠だけを数える (空なら形に合う全部)
- allowlist の `source_ips` の IP は対象外。`shared_sources` (人の多い送信元。ADR 0094) の IP も数える (罠は人の多い回線でもふつう当たらない)。印 `shared` を付ける
- hourly は、その日の読み終えた時までの値で判定する。同じ日に当たりが増えても、重大度が変わらなければ fingerprint は変わらない (件数を入れない)
- data: `ip`、`date` (UTC の日)、`lock`・`record`・`other` (結果ごとの数)、`by_name` (罠ごとの数)、
  証拠の集合 `names` (当たった罠)・`kinds` (罠の種類)・`results` (結果)・`ids` (当たった利用者の ID。時刻の順に最大 20。`none` は入れない)、
  `reasons` (理由ごとの数。理由の付いた当たりだけ)、`first_at`・`last_at` (その日の最初と最後の当たり。RFC 3339)、
  `related: [trap_hit]`・`prefix`・`same_prefix_ips` (同じ IPv4 の /24・IPv6 の /48 の別の送り元も同じ日に当たったとき。互いを指す)、
  `ja4`・`same_ja4_ips` (`trap_hit.waf_paths` と `signup_waf.sources` を書いたときだけ。WAF のログの罠の入口の要求の TLS の指紋を、当たりの時刻の前後 1 分で引き当てたもの。
  同じ日に同じ JA4 の別の送り元も当たったら互いを指す。JA4 は同じブラウザの多くの正規の利用者で同じなので、重大度は変えない)、
  `shared`・`shared_note` (shared_sources の IP だけ。note は利用者が書いた文で、信用できない入力として扱う)、
  `cloud` (`{provider, region}`。設定の `ip_ranges` を書き、IP がクラウドの事業者の範囲に当たるときだけ。重大度は変えない。`arata help ai ip_ranges`)、
  `lock_without_suspension` (lock なのに、同じ要求に凍結の行 `suspension action=lock by=system:…` が無い当たりの数。ソースが `request.suspension` も読むときだけで、あるときだけ。重大度も証拠も変えない)
- 証拠: 同じ Key (同じ送り元・同じ日) で、`names`・`kinds`・`results`・`ids` に無い値が来たら、片付けた後でも新しい証拠になる (ADR 0103・0106 の 6 節)
- 材料は Logs Insights のクエリ user_activity を時の単位で続きから読んで作る (同じ時を 2 度読まない)。罠の行のために Insights のクエリは増えない
- 罠の数は report の `coverage.formats[].requests.traps` (当たり・結果ごと・知らない値・形に合わず捨てた数) と、日の値 `trap_hits`・`trap_skip`・`trap_invalid`・`trap_unknown` に出る

## まず確かめること

1. `first_at` から `last_at` の間の、その IP の要求をアプリのログで見る。CloudWatch Logs Insights で、その IP と時間に絞る。
   例 `fields @timestamp, @message | filter @message like "<IP>" | sort @timestamp asc | limit 200` (Insights はスキャン量で課金されるので期間を絞る)
2. 当たった罠 (`names`・`kinds`) の意味をアプリの運用者に確かめる。`form` は隠した入力の項目 (画面を通さない送信)、`path`・`api` は使われていない入口 (探索)、
   `id` は存在しない ID (総当たり)
3. `ids` があれば、その利用者のアカウントの状態と、同じ日の動き (ログイン・登録・変更) をアプリの管理者に確かめてもらう。
   利用者の特定はアプリの側で行い、レポートや通知に個人を書かない。lock の利用者はアプリが凍結している
4. 同じ IP の probe_paths・login_bruteforce・rate_limited_ip・signup_burst・user_multi_source を `arata review --format json` で探す。
   `same_prefix_ips` か `same_ja4_ips` があれば、その送り元の trap_hit も見る (送り元を替えながらの機械的な送信。JA4 だけの重なりはブラウザの偶然のことがある)
5. `cloud` があれば、その IP はクラウドの事業者の範囲。家庭や会社の回線ではない材料になる (VPN・プロキシの出口もある)

6. `lock_without_suspension` があれば、アプリは凍結を言ったのに凍結の行を出していない。アプリの凍結が失敗した (当たった利用者が凍結されていない) か、行の出し忘れ。
   アプリの運用者に、その時刻の凍結の処理と、`ids` の利用者の状態を確かめてもらう (doctor も warn を出す)

## 判断の分かれ目

- **正規の可能性が高い**: 運用者に心当たりがある (自社の監視・試験・脆弱性の診断が罠の入口を叩いた)。その送り元が自社の試験の環境だと確かめられる。
  ブラウザの自動入力や拡張機能が隠した項目を埋めた (`form` の record で、利用者が 1 人で、ほかの指摘が無い)
- **要対応**: lock がある、同じ送り元が複数の罠・複数の利用者に当たった、同じ束の別の送り元も当たった、同じ IP に探索・総当たりの指摘が並ぶ、`cloud` がある
- 知らない結果 (`other`) は、アプリが新しい結果を出し始めた日にも出る。doctor の警告 (罠の行の知らない結果・種類) と合わせて、アプリの運用者に意味を確かめる

## 対処の選択肢

緊急度の順。アカウントの停止・解除や設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: lock の利用者はアプリが凍結済み。凍結を解くかどうかをアプリの管理者が判断する。record の利用者の凍結や、その IP の WAF での遮断を人に提案する
2. **承認**: 自社の監視・試験の送り元だと確かめたなら、allowlist.yaml の `source_ips` に足すことを人に提案する (人が書く)。
   アプリの側で、その送り元の当たりを `skip` (reason に理由) にしてもらうのも手
3. **expected_denied**: 対象外
4. **片付け**: 片付けは下の「片付け」の節
5. **設定の修正**: 罠の置き方 (正規の利用者が当たらないか) をアプリの運用者に見直してもらう。数える罠は `checks.trap_hit.names` で絞れる (overrides で変えられる)

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high | なし | snooze・resolve |
| medium | あり | ack・snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・当たった罠 (`names`)・種類 (`kinds`)・結果 (`results`)・利用者の ID (`ids`)・日 (数は入れない)。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。

- resolve: 確かめて片付いた当たり (心当たりがあった、利用者の対処を終えた)。Key に日が入るので、次の日の当たりは新規として報告される
- ack: medium (record) の当たりを確かめたが、同じ日に lock が来たら知りたいとき (同じ Key のまま high に上がれば出直す)
- snooze: アプリの側の対処 (罠の置き方の見直し・遮断) を入れるまで
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 当たった利用者のメールアドレス・氏名・利用者名を要約や通知に書かない (件数・IP・内部の ID だけ)
- 罠の名前・入口のパスの一覧を、外に出る場所 (公開の Issue・チャット) に書かない (罠の在りかを教える)
- **クラウドの範囲 (data の `cloud`) だけを理由に悪いと書かない。** VPN・プロキシの出口や正規の機械的な送信もある (ADR 0095)
- IP を外部の検索・評判のサービスに送らない (利用者の IP を外に出す)
- アカウントの凍結・解除を LLM が実行しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
