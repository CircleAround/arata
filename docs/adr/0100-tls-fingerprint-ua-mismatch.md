# 0100. TLS の指紋 (JA4) と User-Agent の名乗りの食い違いを見る (`client_mismatch`)。wafv2 のソースに、許可した要求の (時, JA4, UA の系統, 形) を数えるクエリを 1 本足し、時の単位で続きから読む。本物のアプリの UA の形と JA4 は利用者の設定に持ち、UA の原文は Insights の外に出さない

- 日付: 2026-12-05
- 状態: 採用 (2026-12-05、開発リードの判断)

例の値はすべて架空 (JA4 は `t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb` のように b・c 部を同じ文字で埋めたもの、アプリの UA は `ExampleApp/4.2.0 (ios; ja_JP)`、送り元は `203.0.113.x`)。

関係する箇所: ADR 0014 (暗黙の既定を持たない)・0023・0028・0067 (wafv2 の集計)・0030 (endpoint_abuse。UA はハッシュだけ)・0037 (信用できない入力)・0065 (時の部品)・
0082 (hourly の通知)・0094 (`shared_sources`)・0098 (クエリごとに時の単位で続きから読む。5 節)・0099 (`user_multi_source`・`ip_user_days`)。

## 背景

### 起きたこと (特定できない形にしたもの)

- あるアプリへの攻撃で、要求の **TLS の指紋 (WAF のログの JA4) は curl などの道具**なのに、**UA はブラウザや本物のアプリを名乗っていた**
- 名乗りの UA には、本物のアプリの UA と形の違うものがあった (locale の部分が無い、版の数の形が違う)
- arata は拾えず、5 分ごとの人手の見張りだけが拾った。arata は WAF のログの UA も JA4 も読んでいない

### 実データで分かったこと (1 つのアプリの本番の WAF の ALLOW の 7 日)

- 本物のブラウザ・本物のアプリの JA4 は、それぞれ**少数の決まった値**で、件数も IP も多い。**本物のアプリの JA4 は、iOS と Android で 1 つずつ**
- **iOS の Chrome は、Safari と同じ JA4 になる**。UA の系統と JA4 の系統は 1 対 1 でない。「Chrome の UA なのに Safari の JA4」は正規の形
- ブラウザを名乗る大規模なスクレイパーが、**末尾 (c 部) の違う JA4 を 15 種以上**使い、各 9〜10 万件・約 320 IP。ALPN が `00` (h2 も http/1.1 も送らない)
- 道具の JA4 (ALPN が `h1`、またはブラウザでない暗号の並び) が、ブラウザ・本物のアプリの UA を名乗って、数千件・数百 IP で以前から使われていた。正規の利用者は混ざっていない見立て
- 本物のアプリの UA には決まった形がある。偽物は項目が欠ける (locale が無い、版の形が違う)

### 今の仕組みの事実

- wafv2 の集計は 4 本 (解釈率と `waf_rule_action`・止めた・出した系・カウントの一致・レート。0065・0067)。**ヘッダー・User-Agent は引かない**と決めている (`internal/collect/cwlogs/waf.go` の冒頭の決定。ADR 0023)
- endpoint_abuse (0030) は http_access の UA を Go で受け取り、sha256 の先頭 8 文字にして原文を保存しない。WAF のログは「UA はヘッダーの配列の中」なので次の段階とした (0030 の決定)
- 0098 の 3 節は、`signup_burst` を JA4 で束ねる案を見送った (WAF のログとアプリのログを結ぶ鍵が無い・JA4 は多くの正規の利用者で同じ値)。この ADR は束ねるのではなく、**JA4 と UA の名乗りの組み合わせの食い違い**を見る
- 0098 の 5 節は、クエリごとに時の単位で続きから読む形 (`metric_parts` に (source, query, hour)) を作った

### JA4 と AWS WAF のログで確かめたこと (2026-12-05 に読んだ)

- JA4 の仕様 (<https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md>):
  - 形は `a_b_c`。a 部は 10 文字で、1 文字目はプロトコル (`t` TCP の上の TLS・`q` QUIC・`d` DTLS)、2〜3 文字目は TLS の版 (supported_versions の最高。`13`・`12`)、
    4 文字目は SNI の有無 (`d` ある・`i` 無い)、5〜6 文字目は暗号スイートの数、7〜8 文字目は拡張の数 (どちらも GREASE を除く 2 桁)、
    9〜10 文字目は ALPN の最初の値の最初と最後の英数字 (`h2`・`http/1.1` なら `h1`。無ければ `00`)
  - b 部は暗号スイートを 16 進で**並べ替えた**一覧の sha256 の先頭 12 文字。c 部は拡張を並べ替えた一覧 (SNI と ALPN を除く) と署名アルゴリズム (元の順) の sha256 の先頭 12 文字
  - 仕様の Q&A は「JA4 fingerprints will change as application TLS libraries are updated, about once a year.」と書く
- 使用許諾 (<https://github.com/FoxIO-LLC/ja4> の README・LICENSE・License FAQ):
  - **JA4 (TLS のクライアントの指紋) は BSD 3-Clause** (「JA4: TLS Client Fingerprinting is open-source, BSD 3-Clause」)。README は JA4 について「FoxIO does not have patent claims and is not planning to pursue patent coverage」と書く
  - **JA4+ のほかの指紋** (JA4S・JA4H・JA4L・JA4X・JA4SSH・JA4T など) は **FoxIO License 1.1**。非商用の目的だけを許し、
    「Providing the software on a hosted or managed service basis to others is not a non-commercial purpose.」と書く。License FAQ は「All JA4+ methods and associated detection logic are patent pending.」と書く
  - JA4・JA4+ は FoxIO の商標と書かれている
- AWS WAF のログの項目 (<https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html>):
  - `ja4Fingerprint`: 「The JA4 fingerprint of the request.」(36 文字)。CloudFront・ALB・Envoy の保護のときだけで、Envoy の HTTP/3 には付かない。
    「for each request that has enough TLS Client Hello information for the calculation」と書き、足りないときに項目がどうなるかは書かれていない
  - `httpRequest.headers`: 「The list of headers.」とだけ書かれ、形 (name と value の配列か)・全部のヘッダーが残るかは、この頁に書かれていない
- WAF のルールは要求の JA4 を一致の対象にできる (<https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-fields-list.html> の「JA4 fingerprint」。string match・regex match などで使え、計算できないときの扱い (fallback) を指定する)

## 決定

### 1. 材料: wafv2 のソースに、クエリを 1 本足す (`client_mix`)

```
filter action = "ALLOW" and ispresent(ja4Fingerprint) and <trusted_cidrs・source_ips の外>
| parse @message /"name":"[Uu][Ss][Ee][Rr]-[Aa][Gg][Ee][Nn][Tt]","value":"(?<ua>[^"]{0,512})"/
| parse ua /(?<c_1>^<系統 1 の名乗り>)/ | parse ua /(?<s_1>^<系統 1 の形>$)/        (系統ごと。設定の正規表現。2 節)
| …
| stats count(*) as n, count_distinct(httpRequest.clientIp) as ips
        by bin(1h) as hour, ja4Fingerprint as ja4, ispresent(c_1) as c1, ispresent(s_1) as s1, …, ispresent(ua) as has_ua
| limit 10000
```

- 行は (時, JA4, 名乗った系統, 形に合うか)。**UA の原文は Insights の外に出さない**。Insights の中で設定の正規表現に当てた結果 (当たったか) だけを返す。
  `waf.go` の「User-Agent は引かない」は、このクエリについて「UA の原文を結果に出さない」と読み替える (この ADR で置き換える。0023 は書き換えない)
- 許可した要求 (`ALLOW`) だけ。止めた要求は既に止まっている。COUNT のルールで一致しただけの要求も `ALLOW` に入る
- JA4 は Go で形 (`^[tqd][0-9a-z]{2}[di][0-9]{4}[0-9a-z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`) を確かめてから key に置く。合わない値は捨てて数を stats に残す (ADR 0037)。ファズテストに守る規則を書く (0041)
- 時の単位で、クエリごとに続きから読む (0098 の 5 節の形をそのまま使う。`metric_parts` に (source, `client_mix`, hour))。行の上限に当たれば、時を半分ずつ 15 分まで分けて引き直す (0065)
- 日の値: `client_mix` (key = `<系統>|<JA4>|<形>`。形は `ok`・`ng`・`-` (形を書いていない系統))・`client_mix_ips` (同じ key の異なり IP。日の中の時の最大。概数)・
  `client_mix_unclaimed` (どの系統も名乗らない要求の数。key = `<JA4>`。上位 200 まで)・`client_mix_no_ua` (UA の無い要求の数)

#### どこに足すか

- `internal/collect/cwlogs/waf.go` の wafv2 のプロファイルの 5 本目のクエリとして足す。今の 4 本の軸に足さない (「検討した選択肢」)
- `collect: hourly` のソース (0065) か否かを問わず、このクエリは 0098 の 5 節のクエリごとの位置で読む (ソースの位置に乗せると、今の 4 本と読み残しの扱いが混ざる)
- このクエリは `checks.client_mismatch.sources` に書いたソースでだけ流す (書かなければ読まない。0014)

### 2. 本物のアプリの UA の形と JA4 を、利用者の設定に持つ

```yaml
checks:
  client_mismatch:
    sources: []                       # wafv2 のソース。空なら流さない
    families:                         # 名乗りの系統。8 つまで。先に書いたものから当てる
      - name: app_ios
        kind: app
        claim: 'ExampleApp/[^ ]* \([^)]*ios'                 # この系統を名乗っている (UA の頭からの正規表現)
        shape: 'ExampleApp/[0-9]+\.[0-9]+\.[0-9]+ \(ios; [a-z]{2}_[A-Z]{2}\)'   # 本物の形 (UA の全体)
        ja4: [t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb]           # 本物のアプリの JA4 (完全一致)
      - name: app_android
        kind: app
        claim: 'ExampleApp/[^ ]* \([^)]*android'
        shape: 'ExampleApp/[0-9]+\.[0-9]+\.[0-9]+ \(android; [a-z]{2}_[A-Z]{2}\)'
        ja4: [t13d1713h2_cccccccccccc_dddddddddddd]
      - name: browser
        kind: browser
        claim: 'Mozilla/5\.0 '
```

- `kind: app` は `claim`・`shape`・`ja4` の 3 つが必須。`kind: browser` は `claim` だけ (ブラウザの UA の形と JA4 は版・OS で広く、iOS の Chrome のように UA の系統と JA4 の系統が 1 対 1 でない。背景)
- **arata は既定を持たない** (0014)。雛形は `families: []` を書き出し、playbook に、実データの日の値 (`client_mix`) から本物のアプリの JA4 を選ぶ手順を書く
  (形が `ok` で件数と IP の多い JA4。アプリの新しい版で TLS のライブラリが変わると JA4 が変わる。仕様の Q&A)
- 正規表現は設定 (利用者のファイル) 由来で、Insights の文に入れる。`config check` が、RE2 で読めること・`/` と `"` を含まないこと (クエリの文を壊さない)・長さ (256 文字まで)・系統の数 (8 まで) を確かめる。
  文全体は 10,000 文字に収める (0069 の前提の確かめ)。`ja4` は 1 節の形を確かめる
- UA の扱いは 0030 に合わせる: **原文を保存しない・ログに出さない**。この ADR では Go にも渡さない (Insights の中で当てる)
- 系統に当たらない要求 (`client_mix_unclaimed`) は判定しない。正直な道具 (自分の名前を UA に書く監視・webhook・バッチ) はここに入る

### 3. 印と重大度

| 印 | 中身 | 重大度 |
|---|---|---|
| **A** (アプリの名乗りの食い違い。強い) | `kind: app` の `claim` に当たり、**形が `shape` に合わない**か、**JA4 が `ja4` の一覧に無い** | **high** |
| **B** (ブラウザの名乗りと道具の a 部) | `kind: browser` の `claim` に当たり、JA4 の a 部の ALPN が `00` か `h1` | **medium** |

- (系統, JA4) ごと・1 時間ごとに、件数 `n` と異なり IP `ips` を見る。件数が `min_count` (仮 20) 未満の組は判定しない (数は日の値に残る)
- 決定 (**A は形の崩れと JA4 の外れを同じ印にする**): 本物のアプリは、形と JA4 がどちらも決まっている (背景。iOS と Android で JA4 が 1 つずつ)。偽物は、形が崩れるか (locale が無い・版の形が違う)、形を真似ても道具の JA4 になる。
  どちらも「本物のアプリを名乗るのに本物でない」で、正規の利用者が当たるのは、アプリの新しい版で TLS のライブラリか UA の形が変わった日だけ (そのときは設定の一覧と形を直す)
- 決定 (**B は ALPN が `00` か `h1`**): 今のブラウザは TLS で ALPN の最初に `h2` を送る。背景のスクレイパー (15 種以上の JA4、`00`) と道具 (`h1`) は、どちらもブラウザを名乗って a 部の ALPN が違った。
  TLS を終端し直す会社のプロキシ・古い端末が `h1` になりうるので medium から始める。実データで正規の利用が混ざらないと分かれば、新しい ADR で上げる
- **B は (系統, JA4 の a 部と b 部) ごとに束ねる**: 背景のスクレイパーは c 部 (拡張と署名アルゴリズム) だけの違う JA4 を 15 種以上使った。c 部ごとに 1 つの finding にすると 15 件以上の同じ話が並ぶ。
  a 部と b 部 (TLS の版・暗号スイートの数と並び・拡張の数・ALPN) が同じなら同じ実装の群とみなし、1 つの finding に、束ねた JA4 の数・件数・異なり IP の数 (時の最大)・JA4 ごとの内訳 (上位 20) を添える
- 決定 (critical にしない): 名乗りの食い違いは「道具で来た」ことで、何が起きたか (乗っ取り・登録・収集) は別のチェックが言う。同じ送り元・同じ日の `user_multi_source` (0099)・`signup_burst` (0098) と `related` で指し合う
- finding は A なら (系統, JA4, 日)、B なら (系統, JA4 の a_b, 日) ごとに 1 つ。data: 印、その日の件数・異なり IP・時ごとの件数、形の `ok`・`ng` の内訳 (A)、
  JA4 の a 部の読み (`proto`・`tls`・`sni`・`ciphers`・`extensions`・`alpn`)、止める案と巻き添えの根拠 (5 節)
- 人向けの見出しは「アプリ (iOS) を名乗る要求 312 件 (IP 41) が、設定の JA4 の一覧に無い指紋」「ブラウザを名乗る要求 9.5 万件 (IP 320、指紋 16 種) が、ALPN を送らない TLS」のように事実を書く
- 片付け: high 以上の ack は止める (0068)。medium は ack できる (B は数が多く、以前から続く群がある。背景)
- hourly のプロファイル (0082) と daily の両方に入れる。B の medium は daily に残る

### 4. 正規の道具の除外

- **UA が系統を名乗らない道具は判定の外** (2 節)。監視・webhook・自社のバッチの多くは自分の名前の UA を出すので、ここで外れる
- ブラウザ・アプリの UA を名乗る正規の道具 (表示の確かめの監視・社内の自動化) は、allowlist に足す:

```yaml
client_fingerprints:
  - ja4: t13d311100_eeeeeeeeeeee_ffffffffffff
    families: [browser]          # 省くと全部の系統
    note: 表示の監視 (外形監視の事業者)
    approved_by: alice
    approved_at: 2026-12-05
    expires: 2027-06-05          # 任意
```

- `source_ips` (allowlist) と `checks.waf_review.trusted_cidrs` の送り元は数えない (クエリの中で外す。今の wafv2 の集計と同じ)
- `shared_sources` (0094) は外さない

### 5. 止める案と巻き添えの根拠

```json
"block_hint": {
  "rule": {"ja4": "t13i311000_aaaaaaaaaaaa_bbbbbbbbbbbb", "ua_claim_family": "app_ios"},
  "rule_matches_14d": 5120,
  "rule_legit_requests_14d": 0,
  "ips": [
    {"ip": "203.0.113.7/32", "requests": 120, "other_users_14d": 0},
    {"ip": "198.51.100.23/32", "requests": 48, "other_users_14d": null}
  ],
  "basis_days": 14
}
```

- **規則の案**: 「JA4 がこの値 (B は a 部と b 部の頭の一致)、**かつ** UA がこの系統を名乗る」の組。WAF のルールは JA4 を一致の対象にできる (背景)。組にするのは、同じ JA4 の正直な道具 (監視) を巻き込まないため
- 根拠:
  - `rule_matches_14d`: 評価する日の前の 14 日の日の値 `client_mix` で、規則に当たったはずの要求の数
  - `rule_legit_requests_14d`: そのうち本物に見える要求の数。A は形が `ok` で JA4 が一覧にある要求 (規則の JA4 が一覧にあることは無いので、ふつう 0。一覧を直し忘れた日の確かめ)。
    B はブラウザに本物の形を持たないので `null` (分からない)。0 か `null` かで、人が規則の巻き添えを判断する
- **IP の案は /32 (IPv6 は /128) だけ**。範囲は出さない (0099 の 7 節と同じ理由)
- IP を知るクエリ: 判定のクエリは IP を返さない (行が IP の数だけ増える)。finding の (JA4, 時) についてだけ、その時の範囲を `filter ja4Fingerprint = "<JA4>"` (B は束ねた JA4 の集合) で引き直し、IP ごとの件数の上位 20 を取る。
  JA4 は 1 節の形を確かめた値だけを文に入れる。1 日に引くのは `max_ip_lookups` (仮 6) 時まで、high を先に (費用の上限。超えたら data に「引いていない」と書く)
- IP ごとの巻き添えの根拠 (`other_users_14d`): 同じアプリの `request_lines` のソースで 0099 の `ip_user_days` があるときだけ、その 14 日の和。無ければ `null` (分からない)。
  WAF のログからは「その IP の正規の利用者の数」を数えられない (利用者が分からない)

### 6. 使用許諾

- arata が使うのは、**AWS WAF がログに書いた JA4 の値**と、**公開の仕様 (BSD 3-Clause の JA4) の a 部の読み方**だけ。JA4 の計算の実装は持たない
- JA4+ のほかの指紋 (JA4H・JA4S・JA4T など) は使わない。FoxIO License 1.1 は非商用の目的だけを許し、他者へのホスト型・マネージド型の提供を非商用としない。arata は MIT で公開し、
  利用者の仕事の監査にも使われるので、条件に合うと言い切れない。特許の出願中とも書かれている。法的な判断はせず、許すと読めないものは使わない側に倒す (0095 と同じ考え方)
- 文書 (`docs/ai/playbooks/client_mismatch.md`) に仕様の URL を書き、「JA4 は FoxIO の仕様 (BSD 3-Clause)」と出典を示す

### 7. 費用

- WAF のログを読むクエリが **1 本増える** (wafv2 は 4 本 → 5 本。0065 の 1 節のとおり、1 本は時の単位で 1 日に 1 日分 + 余白を読む)。Insights は読んだ量で課金し、`filter action = "ALLOW"` で読む量は減らない (0031)
- 例 (架空の量): WAF のログが 1 日 2 GB なら、1 日約 2 GB、30 日で約 60 GB、東京の単価 (0.0076 USD/GB) で**月に約 0.46 USD**。wafv2 の今の 4 本の約 25% 増し
- IP を知るクエリ (5 節) は 1 時間分ずつ、1 日に最大 `max_ip_lookups` 回で、上の例なら 1 日最大 0.5 GB (最大で 25% 増し。finding のある日だけ)
- `max_scan_gb` (1 回の上限) はこのクエリの量も数える。doctor の費用の見積もり (0028) にこのクエリを足す
- ストア: 日の値 4 つ。1 日の行は (系統の数 × JA4 の数 × 形) で、数百〜数千の見込み

### 8. 実データで決める数 (仮の値の一覧)

| 項目 | 仮の値 | 決めるのに見る数 |
|---|---|---|
| `min_count` (1 時間の (系統, JA4) の件数) | 20 | A・B の組の 1 時間の件数の分布 (背景の道具は数千件 / 7 日) |
| B の ALPN の `h1` | medium | ブラウザを名乗り `h1` の要求のうち、正規の利用 (会社のプロキシ・古い端末) の割合 |
| B の束ね方 (a 部と b 部) | — | 背景のスクレイパーの 15 種以上の JA4 が、a 部と b 部で 1 つにまとまるか |
| `max_ip_lookups` | 6 | finding の出る時の数 |
| WAF のログの量 | — | 1 日の GB (費用の見積もり) |
| `httpRequest.headers` の形 | — | 実際のログで、name と value の配列か、UA の名前の大文字・小文字 (1 節の `parse` の書き方) |

### 9. 実装の順・別の ADR にすること

- 0099 の後に、1 つの PR で: クエリ・日の値・チェック・allowlist の `client_fingerprints`・IP を知るクエリ・playbook (ADR 0025)・threats (0058。確かめた公開の事例が無ければ「対応する公開の事例はまだ無い」)・doctor (`ja4Fingerprint` の無い割合・費用)
- 数分ごとに動かす仕組みは別の ADR で決める。この ADR では「hourly で届く」(0098 の 5 節の時の読み方。最大で約 2 時間の遅れ) まで

## 検討した選択肢

- **UA の系統ごとの平常の JA4 の集合を学び、そこからの外れを印にする**: 設定が少なくて済む。iOS の Chrome は Safari と同じ JA4 になり (背景)、UA の系統と JA4 の系統が 1 対 1 でない。
  ブラウザの新しい版の公開の日にも一斉に外れる。誤りやすいので**見送り**。本物のアプリだけを設定の一覧で決める (2 節)。日の値 `client_mix` は残すので、後で学習を足すかは実データで決められる
- **道具の JA4 の一覧を持ち、一覧に当たったら印にする**: 分かりやすい。道具の版と TLS のライブラリで値が変わり (仕様の Q&A)、背景のスクレイパーは 15 種以上を使った。一覧を書き続けることになる。
  arata が既定の一覧を持つのは暗黙の既定 (0014)。却下。本物の側 (アプリの JA4) を一覧にし、ブラウザは a 部の規則で見る
- **ブラウザの a 部の SNI が無い (`i`) も B に入れる**: 道具の印になりうる。CloudFront・ALB の前では名前で来るのがふつうで、IP 直の要求は既に探索として見ている。実データの道具は ALPN で分かれた。最初の版では入れない
- **B を c 部ごとの JA4 で finding にする**: 実装が単純。背景のスクレイパーで 15 件以上の同じ話が並ぶ。却下。a 部と b 部で束ねる (3 節)
- **今の 4 本のクエリの軸に JA4 と系統を足す**: 本数が増えず、費用も増えない。止めた・出した系 (2) は既に行が多く (0067)、軸を足すと 10,000 行の上限に当たる。
  解釈率 (1) は全部の要求を読むが、軸 (WebACL・ルール・action) に JA4 を掛けると行が JA4 の数倍になる。却下。1 本足す
- **UA の原文 (かハッシュ) を Go に返し、Go で系統と形を決める**: 設定の正規表現を Insights の文に入れずに済む。UA の異なりは多く (版・端末)、行が上限に当たる。原文が Go のメモリとログの経路に出る (0030 の方針)。却下
- **JA4H (HTTP の指紋) も使う**: ヘッダーの順で道具を見分けられる。FoxIO License 1.1 の条件 (6 節)。AWS WAF のログにも無い。却下
- **JA3 を使う**: AWS WAF のログにある。JA4 は拡張を並べ替えてから hash を取り (仕様の c 部)、a 部が読める形 (ALPN・SNI) で B が書ける。JA4 にした
- **WAF のログとアプリのログを結び、利用者の単位で見る**: 0099 の使い回しと名乗りを 1 つの finding にできる。結ぶ鍵が無い (WAF のログに request_id が無い。0098 の 3 節)。却下。送り元 IP と日で `related` にする
- **判定のクエリに IP の軸を入れ、止める案の IP をすぐ出す**: 引き直しが要らない。行が (系統, JA4, IP) に増え、上限に当たる。却下。finding のときだけ 1 時間分を引き直す
- **止める案に範囲を出す**: 0099 と同じ理由で却下

## 結果 (良い点・引き受けるコスト)

- 良い点: 背景の名乗りの食い違いのうち、本物のアプリを名乗る偽物 (形の崩れ・道具の JA4) が high で、時の単位で (最大で約 2 時間の遅れで) 届く。ブラウザを名乗る道具 (ALPN なし・http/1.1) は、群ごとに束ねた medium で daily に残る
- 良い点: UA の原文は Insights の外に出ない。保存するのは系統の名前・形の当否・JA4 だけ
- 良い点: 止める案が「JA4 と名乗りの組」と /32 で、14 日の当たりの数を添える
- 引き受けるコスト: WAF のログを読む量が約 25% 増える (finding のある日は IP を知るクエリでさらに最大 25%)
- 引き受けるコスト: JA4 は CloudFront・ALB・Envoy の保護のときだけログに付く。ほかの資源 (API Gateway など) の WebACL では、このチェックは何も見ない (doctor が `ja4Fingerprint` の無い割合を出す)
- 引き受けるコスト: 利用者が本物のアプリの UA の形と JA4 を書く手間。アプリの新しい版で TLS のライブラリか UA の形が変わった日は、A の high が出る (設定を直す。playbook に書く)
- 引き受けるコスト: ブラウザを名乗り、ブラウザと同じ TLS (h2 を送る) で来る道具 (本物のブラウザを自動で動かすもの) は見えない。ブラウザの平常の JA4 は学習しない (見送り) ので、ブラウザの JA4 を真似た道具も見えない

## 手間の見積もり

- クエリ (UA の取り出し・系統ごとの parse・設定の正規表現の確かめ)・日の値・時の部品: 1.5 日
- チェック (A・B・束ね方と重大度)・allowlist の `client_fingerprints`・IP を知るクエリ: 1.5 日
- doctor (JA4 の無い割合・費用)・playbook・threats・ゴールデン・ファズ (JA4 の形と a 部の読み): 1 日
- 合計 約 4 日

## 未確認の点 (実装の前に sandbox で)

- WAF のログの `httpRequest.headers` の形と、Insights の `parse @message` で UA を取れるか (ヘッダーの名前の大文字・小文字、値の中の `\"`)
- Insights の `parse` の正規表現で、設定の `claim`・`shape` の書き方 (RE2 との違い) と、`ispresent(<parse の名前>)` を stats の軸にできるか
- `ja4Fingerprint` が無い要求の割合 (HTTP の要求・計算できない要求)
- 系統を 8 つ書いたとき、クエリの文の長さと 1 時間の行の数

## 追記

- 2026-12-05 (実装の PR で決めた。開発リードの了承): 2 節の正規表現は、**`/` を書ける**ようにする (2 節の例の `ExampleApp/...` が `/` を含み、UA の名乗りに `/` は欠かせない)。
  クエリに入れるときに `/` を `\/` に直し、`(?:…)` で包む。`config check` は `"`・`\/`・`\Q`・名前付きの捕捉 (`(?<`・`(?P<`)・制御文字 (改行など) を拒み、包んだ形でも RE2 で読めることを確かめる。
  クエリの `/.../` から抜け出せないことはファズテスト (`FuzzClientRegexLiteral`) が確かめる
- 2026-12-05 (同じ。開発リードの了承): 3 節の「medium は ack できる」は、片付けの規則 (ack は同じ Key で重い重大度に上がりうる行だけ。0068) に合わない。B の Key (系統, a 部と b 部, 日) は high にならないので、
  **B の medium も snooze・resolve だけ**にする。続く正規の道具は allowlist の `client_fingerprints` に書く (playbook の片付けの手順の先頭に書く)
- 2026-12-05 (実装での追補。決定の形は変わらないので新しい ADR は作らない):
  - min_count は、A は (系統, JA4) の、B は束 (系統, a 部と b 部) の 1 時間の件数で見る。c 部だけ違う JA4 を多く使う道具は、JA4 ごとには下限に届かないことがあるため。
    `client_fingerprints` で外す JA4 は、束に足す前に外す
  - クエリは系統の当たりを `| fields ispresent(cm_<系統>) as c_<系統>, …` で作ってから stats の軸にする (1 節の例の `by ispresent(…)` の形ではなく、ほかのクエリで使っている形)。
    列の名前は系統の名前から作る (位置ではなく)。系統を並べ替えても、残した時の部品を別の系統と取り違えない
  - 日の値に、印の候補 (A・B の条件に当たる組。allowlist は見ない) の時ごとの件数 `client_mix_hour` (key `<系統>|<JA4>|<形>|<時>`)、読んだ時の数 `client_mix_hours`、
    JA4 の形でない要求の数 `client_mix_invalid`、行の上限に当たった時の数 `client_mix_truncated` を足す。判定の下限は `client_mix_hour` で見る
  - 行の上限に当たった時を分けて引き直すこと (1 節) は、この PR では入れない。当たった時は少なめに数え、coverage.notes に出す。実データで当たるかを見てから足す
  - allowlist の `source_ips` は、クエリの中では外さない (収集は allowlist を知らない。allowlist を直すと日の値の形が変わるのを避ける)。`trusted_cidrs` は外す。
    判定のクエリは IP を返さないので、判定の側でも外せない。IP を知るクエリ (5 節) を入れるときに、止める案の IP から外す
  - 5 節の止める案 (`block_hint`)・IP を知るクエリ (`max_ip_lookups`)・`related` は、次の PR で入れる。この PR の設定は `max_ip_lookups` を持たない
  - doctor は、`client_cost` (時の部品のクエリの費用) と、wafv2 の `cost` の行に client_mix の 1 日分を出し、`client_ja4` の行に直近 1 時間の通した要求のうち JA4 のある割合を出す
- 2026-12-05 (実データを見て決めた。開発リードの指示。決定の形 (名乗りと指紋の食い違いを A・B で見る) は変わらないので新しい ADR は作らない):
  - **何を**: 2 節の `ja4` の一覧と、4 節の allowlist の `client_fingerprints` の `ja4` に、JA4 の全体 (完全一致) のほか、**a 部と b 部** (`t13d1516h2_aaaaaaaaaaaa`。頭の 23 文字の一致) と
    **b 部だけ** (`'*_aaaaaaaaaaaa'`。12〜23 文字目の一致) を書けるようにする。どの書き方も `config check` が形を確かめる (`internal/ja4` の `ValidPattern`・`MatchPattern`。ファズ `FuzzMatchPattern`)。
    3 節の **A も B と同じく (系統, JA4 の a 部と b 部) で束ね**、finding の Key を `<系統>|<a 部と b 部>|<日>` にし、`min_count` を束の 1 時間の件数で見る。
    一覧に当たるかは JA4 ごとに見て、束の中で一覧に当たらない JA4 (と形の崩れた要求) だけを数える。data に束の中の JA4 の上位 (`ja4s`) と数 (`ja4_count`) を添える
  - **なぜ**: 本番の WAF のログで、同じアプリでも、版や端末によって a 部 (暗号・拡張の数) と c 部が何種類にも分かれ、変わらないのは b 部 (暗号スイートの並びのハッシュ) で、
    OS ごとに少数にまとまった (背景の「iOS と Android で JA4 が 1 つずつ」は、短い期間の見え方だった)。全体の JA4 を並べる形では、アプリの版が上がるか新しい端末が出るたびに high が出る。
    また c 部が毎回変わる道具 (ALPN `00`) が実際にいて、A を (系統, JA4 の全体) で数えると JA4 ごとの件数が `min_count` に届かず、すり抜けた
  - **却下した案**: 全体の JA4 を一覧に並べ続ける (版や端末のたびに設定を直す運用になり、直すまでの間は本物のアプリが high になる)
  - playbook の「一覧の選び方」は b 部で書くのを先に勧め、同じ b 部を使う道具が多いときだけ a 部と b 部に絞る、とする
- 2026-12-05 (同じ実データ。開発リードの指示): **B を、新しく現れた束を強く見る形**にする
  - **何を**: B の束 (系統, a 部と b 部) が、前の `baseline_days` (既定 14) 日の日の値 `client_mix_hour` に、束の 1 時間の件数が `min_count` 以上の時を 1 度でも持てば**常連で low**、
    無ければ**新顔で medium** (data の `regular`)。前の日のうち記録のある日 (`client_mix_hours` のある日) が `min_baseline_days` (既定 7) 日に満たない間は、新顔か分からないので low にし、
    coverage.notes に残りの日数を出す (0098 の D と同じ考え)。**A は変えない** (本物のアプリの名乗りで一覧に無い束は、続いていても high)。
    片付けの表は high・medium・low のどれも snooze・resolve (Key に日が入るので上がる余地が無い)。`baseline_days`・`min_baseline_days` は判定だけの値 (overrides で変えられる)
  - **なぜ**: 本番では、1 時間に `min_count` を大きく超える B の束が毎日いくつもあり、顔ぶれは日によってほとんど変わらなかった。今の形では毎日同じ medium が並び、新しく現れた束が埋もれる
  - **却下した案**: `min_count` を上げるだけ (大きな新顔も落ちうる)。常連を毎回 allowlist に書く (運用が重く、顔ぶれが変わると漏れる)
- 2026-12-05 (5 節と 3 節の related の実装。決定の形は変わらないので新しい ADR は作らない):
  - 規則の案 (`block_hint.rule`) は、A も束 (系統, a 部と b 部) になったので、どちらも `ja4_prefix` (a 部と b 部の頭の一致) と `ua_claim_family` にする (5 節の例の `ja4` (全体) は使わない)。
    `rule_legit_requests_14d` は、A では束の中で一覧に当たり形が `ok` の要求の数 (b 部で一覧を書いたときは 0 でないことがある。そのときは規則が本物のアプリに当たる)
  - IP を知るクエリは**収集の側**で流す (判定は AWS に触れない)。結果は時の部品 (`client_ip`) に置き、引いた束は引き直さない (結果が 0 行でも)。判定に届くかは収集の側でも、
    全体の checks: の `min_count` と allowlist の `client_fingerprints` で見る (届かない束・外す JA4 には費用をかけない。overrides で `min_count` を上げたプロファイルの分も引くことがある)
  - 引き直しは JA4 だけでなく、**系統の名乗り** (`claim`) でも絞る (5 節は `filter ja4Fingerprint = …` だけ)。規則の案と同じ組にし、同じ JA4 の正直な道具 (系統を名乗らない) の IP を混ぜないため
  - `max_ip_lookups` (仮 6) は集計条件 (1〜24)。上限を超えた束は引かず `ip_lookup: skipped` にする。まだ引いていない束は `not_looked_up`
  - `other_users_14d` は、WAF のソースとアプリのソースの対応を設定に持たないので、記録のある全部のソースの `ip_user_days` の、日ごとのソースの最大の和にする。どのソースにも 14 日の記録が無ければ `null`。
    allowlist の `source_ips` の IP は `ips` に出さない
  - `related`: 引いた IP が同じ日の signup_burst (`signup_window_max` の送り元) か user_multi_source (`multi_source_ips` の送り元) にあれば、client_mismatch の finding に `related` と `related_ips` を付け、
    signup_burst・user_multi_source の finding の `related` に `client_mismatch` を足す (同じ送り元・同じ日)
- 2026-12-07 (実データを見て決めた。開発リードの指示。決定の形は変わらないので新しい ADR は作らない): **WAF が検証済みのボットとして通した要求を B から外せる**ようにする
  - **何を**: `checks.client_mismatch` に `exclude_waf_labels` (WAF のラベルの完全な名前の一覧) と `exclude_waf_rules` (`terminatingRuleId` の一覧) を足す。既定はどちらも空で、クエリは変わらない (0014)。
    書くと、client_mix が `@message` の `"labels":[…]` の中の `"name":"<ラベル>"` と `"terminatingRuleId":"<規則>"` を正規表現で見て、当たった印 (`x_label`・`x_rule`) を stats の軸に足す。
    B の候補 (ブラウザの名乗りで ALPN が `00`・`h1`) で印のある要求は、`client_mix`・`client_mix_hour` に入れず、新しい日の値 `client_mix_excluded` (key `<系統>|<JA4>`) に数える。
    判定は、外した数を束の finding の data の `waf_excluded_requests` と、ソース・日ごとの coverage.notes に出す (見えないところで消さない)。
    IP を知るクエリ (5 節) も、ブラウザの束では同じ要求を除く (検証済みのボットの IP を止める案に入れない)。B の規則の案 (`block_hint.rule`) には、
    `except_labels` (外したラベルの要求に当てない) と `after_rules` (外した規則の後ろに置く) を添える (規則が検証済みのボットを止めないように。`rule_matches_14d` もそれらを数えていない)。
    どちらも集計条件 (クエリの形と日の値を決める)
  - **なぜ**: 本番の WAF のログで、B の low の大きい束が、WAF の Bot Control が検証済みのボット (`awswaf:managed:aws:bot-control:bot:verified`) と認め、利用者の規則で ALLOW した要求だった。
    検索エンジンなどのボットはブラウザ (`Mozilla/5.0 (compatible; …)`) を名乗り、ALPN が `h1` などになりうる。毎日 B に出ると雑音になり、新顔が埋もれる。
    Bot Control は、身元を確かめられたボットにこのラベルを付け、既定では止めない
    (<https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-bot.html>。2026-12-07 に読んだ。`bot:user_triggered:verified`・`bot:developer_platform:verified` は
    利用者が直接動かせるボットで、Bot Control も検証できないボットと同じに扱う、と同じ文書にある)
  - **対象は B だけ**: A はアプリの名乗り (`kind: app`) で、検証済みのボットはアプリを名乗らない。A で外すと、アプリを名乗る道具が、利用者の規則の名前 (例 `allow-good-bots`) で
    通った要求を、気付かずに外すことになる。B の候補でないブラウザの名乗り (ALPN `h2`) と、どの系統も名乗らない要求も、今までどおり数える (日の値の意味を変えない)
  - **ラベルの読み方**: Insights は JSON の配列を `labels.0.name`・`labels.1.name` … に平坦化するが (<https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/CWL_AnalyzeLogData-discoverable-fields.html>)、
    ラベルの位置は要求ごとに違い、WAF は最初の 100 個まで書く (<https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html>)。位置を並べると文が長くなるので、
    `@message` を `"labels":\[[^\]]*"name":"(?:…)"` で見る。ラベルの名前は英数字・`_`・`-`・`:` だけ (API の `Label.Name`) で `]` を含まないので、配列の外に出ない。
    名前の後ろの `"` まで当てて完全一致にする。要求の側 (ヘッダー・URI) の値は JSON の文字列の中で `"` が `\"` になるので、偽りの UA で `"labels":` や `"terminatingRuleId":` に当たらない
    (テストで確かめる)。WAF のログは空白の無い JSON として読む (User-Agent の parse と同じ前提。実データで確かめる)
  - `config check` は、ラベルを `^[0-9A-Za-z_:-]+$` (1024 文字まで)、規則を `^[0-9A-Za-z_-]+$` (128 文字まで。API の `Rule.Name`) で確かめ、それぞれ 20 個まで・名前の長さの和を 1,000 文字までにする
    (クエリの文を Insights の上限に収める)。クエリの `/.../` から抜け出せないことはファズ (`FuzzClientExcludeLiteral`) が確かめる
  - **却下した案**: (1) allowlist の `client_fingerprints` に検証済みのボットの JA4 を書く (ボットの JA4 は道具と同じ値になりうるので、JA4 で外すと同じ JA4 の道具も外れる。WAF が身元を確かめた印のほうが強い)。
    (2) ラベルの前方一致 (`bot:verified` を頭に持つ物を全部外す。`bot:verified` の後ろに名前が続く別のラベルを気付かずに外す)。(3) 外した数を残さない (雑音は減るが、外す設定の誤りに気付けない)
