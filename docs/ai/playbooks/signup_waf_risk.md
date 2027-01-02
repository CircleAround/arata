# signup_waf_risk: 危険のラベルの付いた作成の要求に結べた登録

## この指摘の意味

WAF のマネージドのルールグループ (ACFP) が危険のラベル (例 `risk_score:high`・`signal:automated_browser`) を付けた作成の POST と、
同じ送り元・近い時刻のアプリの登録の成功を結んだ (hourly と daily、medium。後の動きがあれば high。ADR 0106 の 3 節の 3 段目)。
ラベルだけでは、その要求が本当に利用者を作ったかが分からない。登録の成功と結ぶと、作られた利用者の ID が分かる。

- 材料は 2 つの日の値:
  - WAF の側: `checks.signup_waf` のクエリが数える、危険のラベルの付いた作成の POST の (送り元, 分)。`signup_waf_risk_posts` ほか
  - 登録の側: signup の行で数えるソースの、その日の登録の成功のすべて (`signup_ids`)
- 判定するラベルは `checks.signup_waf_risk.labels`。既定は空で、書かなければ判定しない。`signup_waf.sources` も要る
- 結び方: 同じ送り元で、登録の時刻が危険な POST の分の前後 `join_window` (既定 2 分) の中。Key は `<kind>:<id>|<登録の日>`
- **推定**: WAF のログに request_id は無いので、鍵は送り元と時刻だけ。NAT の後ろの別の人の登録と取り違えうる (data の `estimated: true`)。
  同じ分に同じ送り元の作成の POST が 2 件以上か、結んだ登録が 2 つ以上なら `ambiguous: true`
- **high (後の動き)**: 登録の日から `follow_days` (既定 3) 日の間に、その利用者に次のどれかがあれば high。
  - trap_hit の当たり
  - user_multi_source の finding
  - user_inactive_access の finding (`contention` を書いた設定では、件数の側に入った再設定も、今までの見方で指摘になる形なら数える。finding が無くても `later` に出る。ADR 0150)

  同じ Key のまま上がる。finding は前の run までに記録されたものを見るので、1 回遅れて上がることがある
- data: `user`・`date`・`ip`・`signup_at`・`gap_seconds` (登録の時刻 − WAF の要求の分の頭。負は登録が先)・`labels`・`ja4`・`risky_posts`・`ambiguous`・`estimated`・
  `later` (後の動きの印)・`related` (後の動きのチェック)
  `later_unknown` は、罠の当たりの記録が無い日 (期限を過ぎた・`rebuild --from-scratch` の後など)。重大度は medium のままで、「後の動きが無い」という意味ではない。
  `later_unknown_inactive` は同じ意味で、user_inactive_access を読み切れていない日の一覧 (`contention` を書いた設定だけ)
- **Web だけが見える**。アプリの登録はふつう ACFP の範囲の外で、ラベルが付かない
- **ストアに残るもの**: この判定のために、signup の行で数えるソースのその日の登録の成功が、すべて日の値 `signup_ids` に残る。
  中身は利用者の ID・送り元・時刻で、1 日 5000 件まで。`retention.user_ip_days` (既定 15 日) で消え、原本 (raw) には書かない (ADR 0131)。`signup_waf_risk.labels` を書いたときだけ残す

## まず確かめること

1. `user` の利用者を、アプリの管理画面で確かめる (登録の内容・その後の操作)。ID は arata の外で引く
2. `ambiguous` なら、同じ送り元から同じ時刻に別の登録が無いかを見る。`arata review --format json` で、同じ日の signup_burst の finding (`ip` の送り元) を探す
3. `later` があれば、そのチェックの finding を先に見る (罠の当たり・広い送り元・無効な利用者の要求)
4. `labels` の意味を確かめる。`risk_score:high` は送り元の評判、`signal:automated_browser` は自動化されたブラウザ、
   `aggregate:volumetric:*` は同じ送り元・同じ token の多数の作成

## 判断の分かれ目

- **正規の可能性が高い**: medium だけで、`ambiguous` が true。送り元が会社や携帯の回線で、利用者の後の動きもふつう
- **要対応**: high (後の動きがある)。同じ日に signup_burst の束・JA4 の束ねが並ぶ。`signal:automated_browser` や `aggregate:volumetric:*` のラベル

## 対処の選択肢

緊急度の順。アカウントの停止と WAF の設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: 作られたアカウントが不正なら、アプリの側で停止する (`later` の利用者を先に)。ラベルを使う後ろのルール (Block・CAPTCHA) を Count から変えることを人に提案する
2. **承認**: 正規の登録なら、片付けて終わる (下の「片付け」)
3. **expected_denied**: 対象外
4. **片付け**: 下の「片付け」の節
5. **設定の修正**: 結びすぎるなら `join_window` を短くする。見るラベルの選び直しは `labels` (クエリの形を決める)。作成の口は `checks.signup_waf.endpoints` に口の名前で書く (口のパスとメソッドは最上位の `endpoints:` に定義する。WAF のログで見えるメソッドに POST が要る。効いている値は `arata config show endpoints`)

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high | なし | snooze・resolve |
| medium | あり | ack・snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・付いていたラベル (`labels`)・後の動きの印 (`later`)・日 (数は入れない)。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。

- ack: medium を確かめたが、`follow_days` の間に後の動きが出たら知りたいとき (同じ Key のまま high に上がれば出直す)
- resolve: 確かめて片付いた (正規の登録だった、アカウントを止めた)
- snooze: アプリの側の対処 (アカウントの停止・登録の制限) を入れるまで
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 推定の結びつきだけで利用者を不正と決めない (`estimated`。とくに `ambiguous`)
- 利用者の ID・送り元の IP を外部の検索・評判のサービスに送らない
- アカウントの停止や WAF のルールの変更を LLM が実行しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
