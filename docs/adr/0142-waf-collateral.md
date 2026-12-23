# 0142. WAF の巻き添えを数える (`waf_collateral`)

- 日付: 2026-12-23
- 状態: 提案

## 背景

WAF のルールは、攻撃を止めるのと同時に、止めてはいけない要求も止めることがある。量のルールが画面の読み込みを止める、
形のルールが外部のサービスからの通知 (支払いの通知など) を止める、確かめ済みのクローラーに CAPTCHA を出す、ログイン中の利用者を止める、など。
止めた側のログは「止めた」としか言わないので、巻き添えかどうかは、止めてはいけないと分かっている物と突き合わせないと分からない。

今の仕組みの事実 (コードで確かめた):

- wafv2 のクエリ 2' (`waf_blocks`) は、BLOCK の行を (時, WebACL, 終了ルール, action, method, パス, 送り元, …) で数える。`collect: hourly` のソースでは時の部品の行になる (0065)。
  日の値は `waf_block_path` (`<WebACL>|<ルール>|<method>|<正規化パス>`) など
- クエリ 3' (`waf_challenges`) は、CAPTCHA・Challenge を出した行と、トークンが受理された行を、(時, …, method, パス, 送り元) で数える。
  日の値 `waf_challenge_issued`・`_issued_ips`・`_solved_ips` (同じ日・同じ method とパス・同じ種類のトークンが、同じ送り元で受理された送り元の数。0028)
- クエリ 1' (`waf_lines`) は全行を (時, WebACL, 終了ルール, action) で数え、`waf_managed_labels.labels` のラベルごとの列を持つ (0106)。
  日の値 `waf_label` の key は `<WebACL>|<ラベル>|<action>` で、時の値 `waf_label_hour` には action が無い
- WAF のログに利用者は無い。設計書 2 章の決定で、ヘッダー・Cookie・User-Agent の原文は引かない。例外は client_mix (0100) で、UA を Insights の中で設定の正規表現に当て、当たったかだけを数える

## 決定

### 1. 新しいチェック `waf_collateral` (hourly、ModeEvent)。種類は 3 つ

```yaml
checks:
  waf_collateral:
    endpoints:                  # 止めてはいけない入口
      - name: payment-notify    # 名前 (Key と報告に出る)
        method: POST            # method か methods。パスだけでなくメソッドで分ける (同じパスへの GET は探りのことがある)
        path: /webhooks/payment
        severity: high          # medium / high。必須
      - name: qr
        methods: [GET]
        path: /qr/*
        severity: medium
    labels:                     # 止めてはいけない要求に付くラベル (waf_managed_labels.labels にあるもの)
      - label: awswaf:managed:aws:bot-control:bot:verified
        severity: medium
    session:                    # ログイン中らしい要求 (下の 4 節)
      cookie: _example_session  # セッションの Cookie の名前
      rules: [block-example]    # この終了ルールで止まったときだけ。空ならどのルールでも
      severity: medium
    min_count: 1                # 時の数 (下の 2 節の数え方) がこれ以上で鳴らす
```

- 止めた (BLOCK) と、出した (CAPTCHA・Challenge) を数える。COUNT と ALLOW は数えない
- Key は `<種類>|<名前>|<日>` (種類は endpoint・label・session。label の名前はラベル、session は `session`)。同じ日の時は 1 つにまとめ、data の `by_hour` に
  時ごとの数・action ごとの数・終了ルール・送り元の数を残す。送り元の値そのものは data に出さない (件数だけ)
- 重大度は設定に書いた値のまま。毎時を high だけ知らせる設定 (`min_severity: high`) では、至急のものは high に書く
- いずれも空なら判定しない (既定は空。ADR 0014)

### 2. CAPTCHA・Challenge は「解けなかった送り元」で数える

出しただけでは巻き添えと言えない (解いて通った人がいる)。そこで、入口 (endpoints) と session では、出した送り元のうち、
**同じ日・同じ method とパス・同じ種類のトークンが、同じ送り元で受理されなかった送り元**の数を数える (今の `_solved_ips` と同じ結び方)。

- BLOCK は、止めた要求の数を数える
- 解くのを待つため、CAPTCHA・Challenge の時は、**次の時を読み終えてから**判定する (知らせは BLOCK より 1 時間遅い)。その後に解いた送り元は、取り消さない (data に「その日に後で解いた」の数を出す)
- ラベル (labels) は、クエリ 1' に送り元の軸が無いので、解いたかを結べない。**出した数**を数え、data と文書にそう書く
  (確かめ済みのクローラーは CAPTCHA を解かないので、出した数で巻き添えと見てよい)
- data に、出した数・出した送り元の数・解いた送り元の数・解けなかった送り元の数を並べる

### 3. 材料は、今のクエリの部品の行から作る (読みを増やさない)

- 入口: クエリ 2' と 3' の時の部品の行の (method, パス) を、設定の入口に Go で当てる (`after_reset` と同じ glob。`:id` も使える)。
  当たった行だけを、時の値 `waf_collateral_endpoint` (key `<名前>|<action>|<終了ルール>|<時>`) と、送り元の数・解けなかった送り元の数にする
- ラベル: クエリ 1' の時の部品の行の、ラベルの列と action から、時の値 `waf_label_action_hour` (key `<WebACL>|<ラベル>|<action>|<時>`) を作る。
  ラベルは `waf_managed_labels.labels` に無ければ config check の誤り (列が無い)
- session: クエリ 2' と 3' に、セッションの Cookie を持つかの印の列を 1 つ足す (下の 4 節)。軸が 1 つ増えるだけで、読む範囲は変わらない
- クエリの本数と時間の範囲は変えない。Logs Insights の読む量は増えない (読む量はロググループと時間の範囲で決まる)。
  2' と 3' は行が最大 2 倍に増えうるので、行数の上限 (1 時間の範囲で 10,000) に近いソースは、doctor と `coverage.formats[].truncated` で見る
- `collect: hourly` でない wafv2 のソースは、時の値を作らない。config check が、そのソースだけの設定を誤りにする

### 4. 「ログイン中の人が止まった」は、セッションの Cookie で推定する

WAF のログに利用者は無い。アプリのログと送り元・時刻で結ぶ案は、同じ回線 (家族・会社・携帯の共有の出口) の別の人を取り違えるうえ、
利用者 × 送り元 × 時の組を新しく貯める必要がある (下の検討した選択肢)。そこで、**止めた要求そのものが、セッションの Cookie を持っていたか**で推定する。

- クエリで、要求の Cookie のヘッダーに `<cookie の名前>=` があるかを `parse @message` の正規表現で印にし、印の有無を stats の軸に入れる。
  **Cookie の値も、ほかの Cookie も結果に出さない** (当たったかだけ。client_mix の UA と同じ扱いで、設計書 2 章の「Cookie を引かない」の例外として書き足す)
- 名前は形を限る (`[A-Za-z0-9_.-]{1,64}`)。クエリの正規表現から抜け出せない (ファズで固定する)
- 推定であることを data (`estimated: true`) と文書に書く。Cookie は、期限の切れたセッションでも、攻撃側が付け足しても、送られてくる。
  「ログイン中の利用者らしい要求が止まった」であって、利用者を特定しない (利用者の ID は結ばない)
- 同じ回線の別の人を取り違えることはない (送り元でなく、その要求の Cookie で見る)。ただし、Cookie を付けた攻撃の要求は数えてしまう。
  `rules` を書けば、巻き添えが起きやすいルールに絞れる
- WAF のログの設定で Cookie のヘッダーを伏せている (redacted fields) と、印はいつも無い。doctor が、直近の行に Cookie のヘッダーが 1 つも無ければ warn にする

### 5. 知らせるまでの遅れ

時を読み終えてから判定するので、BLOCK は早くて次の毎時の run、CAPTCHA・Challenge はその次の run になる。分の単位で見る見張りより遅い。

## 検討した選択肢

- **ログイン中の人を、アプリのログと送り元・時刻で結ぶ**: 同じ回線の別の人を取り違える。結ぶには、利用者 × 送り元 × 時の組を毎日すべて貯める必要があり
  (クエリ A の部品の行から作れるが、1 日に数万の組になりうる)、利用者の ID と IP の組を増やす (0131)。却下。Cookie の印で足りなければ、
  止めた送り元の分だけを残してアプリの側と結ぶ形を、別に検討する
- **CAPTCHA・Challenge を出した数で数える**: 解いて通った人を巻き添えと数える。入口と session は解けなかった送り元にする。ラベルだけは送り元の軸が無いので出した数
- **ラベルの列をクエリ 2' と 3' にも足し、ラベルでも解いたかを結ぶ**: 列と行が増え、2' の行数の上限に近づく。確かめ済みのクローラーは CAPTCHA を解かないので、出した数で足りる
- **既存の `waf_review` の誤検知の疑い (週次、多数の送り元) を毎時にする**: 「止めてはいけない」と分かっている物と突き合わせないので、巻き添えか攻撃かを決められない。別のチェックにする

## 結果

- 良い点: 止めてはいけない入口・クローラー・ログイン中らしい要求の巻き添えを、毎時に知らせられる。Logs Insights の読みは増えない
- 引き受けるコスト: CAPTCHA・Challenge の判定は 1 時間遅い。session は推定で、Cookie を付けた攻撃も数える。
  クエリ 2' と 3' に Cookie の印の軸が増え、行数の上限に近いソースでは切れやすくなる
