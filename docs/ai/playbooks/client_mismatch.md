# client_mismatch: TLS の指紋 (JA4) と User-Agent の名乗りが食い違う

## この指摘の意味

WAF が通した要求 (`ALLOW`) のうち、User-Agent (UA) でアプリやブラウザを名乗るのに、TLS の指紋 (JA4) か UA の形が名乗りと合わないものがあった (hourly と daily)。
アプリやブラウザのふりをした道具 (スクレイパー・登録や乗っ取りの自動化) の疑いとして扱う。何をしたか (乗っ取り・登録・収集) は別のチェックが言う (ADR 0100)。

- **A (high)**: `kind: app` の系統を名乗り、UA の形が `shape` に合わない (`shape_mismatch`) か、JA4 が `ja4` の一覧に無い (`ja4_not_listed`)。finding は (系統, JA4, 日) ごとに 1 つ
- **B (medium)**: `kind: browser` の系統を名乗り、JA4 の a 部の ALPN が `00` (送らない) か `h1` (http/1.1 だけ)。今のブラウザは `h2` を送る。
  TLS を終端し直す会社のプロキシや古い端末も `h1` になりうるので medium。finding は (系統, JA4 の a 部と b 部, 日) ごとに 1 つに束ねる
  (c 部だけ違う JA4 を多く使う道具を 1 つの話にする)
- 判定の下限: A は (系統, JA4)、B は束の、1 時間の件数がどの時も `checks.client_mismatch.min_count` (仮 20) 未満なら報告しない (数は日の値に残る)
- どの系統も名乗らない要求 (自分の名前の UA を出す監視・webhook・バッチ) は判定しない。日の値 `client_mix_unclaimed` に残るだけ
- allowlist の `client_fingerprints` の (JA4, 系統) は外す。`checks.waf_review.trusted_cidrs` の送り元は数えない
- 見るのは `checks.client_mismatch.sources` に書いた wafv2 のソースで、`families` を書いたときだけ。既定はどちらも空で、書かなければ読まない (WAF のログのクエリが 1 本増える)
- Key は A が `<系統>|<JA4>|<日>`、B が `<系統>|<JA4 の a 部と b 部>|<日>`。複数のソースに出た組は足す
- data: `mark` (`A`・`B`)、`family`、`date`、`requests` (その日の件数)、`ips` (時の異なり IP の最大。概数)、`hours` (時ごとの件数。`"02"` のような UTC の時)、`peak_hour_requests`、
  `ja4_a` (JA4 の a 部の読み: `proto`・`tls`・`sni`・`ciphers`・`extensions`・`alpn`)。
  A は `ja4`・`reasons`・`shapes` (UA の形の `ok`・`ng` ごとの件数)。B は `ja4_ab`・`ja4_count` (束ねた JA4 の数)・`ja4s` (JA4 ごとの `requests`・`ips`。件数の多い順に 20 まで)
- UA の原文は arata に入らない (WAF のログの中で設定の正規表現に当てた結果だけを数える)。IP は data に無い (送り元を知るのは WAF のログを引き直す。下の 3)

JA4 は FoxIO の仕様 (BSD 3-Clause。<https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md>)。arata は AWS WAF がログに書いた値 (`ja4Fingerprint`) と、仕様の a 部の読み方だけを使う。
JA4+ のほかの指紋 (JA4H・JA4S など) は使わない。

## まず確かめること

1. A なら、アプリの新しい版が出た日かを確かめる。新しい版で TLS のライブラリや UA の形が変わると、本物のアプリが A に当たる。
   `shapes` の `ok` が多く、`ips` が普段のアプリの利用者と同じくらい多いなら、その疑いが強い (下の「設定の修正」)
2. `hours` を見る。限られた時に集中し、`ips` が少ないなら道具の形。1 日中まんべんなく、`ips` が多いなら正規の利用の可能性を考える
3. 送り元を知るには、WAF のログを時間を絞って引く。例
   `fields @timestamp, httpRequest.clientIp, httpRequest.uri, httpRequest.httpMethod | filter ja4Fingerprint = "<JA4>" | sort @timestamp asc | limit 200`
   (finding の `hours` の 1 時間だけ。Insights はスキャン量で課金される)。B は `ja4s` の上位の JA4 で引く
4. 同じ日の user_multi_source・signup_burst・login_bruteforce・rate_limited_ip を `arata review --format json` で探す (同じ送り元なら、何をしたかがそちらに出る)
5. B は、会社のプロキシ・古い端末かを考える。`ja4_count` が多い (c 部だけ違う JA4 を多く使う)・`ips` が少ない・`alpn` が `00` なら道具の形

## 判断の分かれ目

- **要対応**: A で、`ja4_not_listed` かつ `shapes` の `ok` が多い (形を真似た道具)。A・B で、同じ日に登録・ログインの指摘が同じ送り元から出ている
- **正規の利用の可能性**: アプリの新しい版の日の A、表示の確かめの監視・社内の自動化がブラウザの UA を名乗る B、会社のプロキシの `h1`
- **数の見直し**: `min_count` は日の値 `client_mix_hour` (印の候補の組の時ごとの件数) の分布を見て決める (`arata metrics`)

## 対処の選択肢

緊急度の順。WAF の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: WAF のルールで「JA4 がこの値 (B は a 部と b 部の頭の一致)、**かつ** UA がこの系統を名乗る」組を止める (JA4 は WAF のルールの一致の対象にできる)。
   JA4 だけで止めない (同じ JA4 の正直な道具を巻き込む)。まず COUNT で入れて当たる数を確かめてから BLOCK にする
2. **承認**: 正規の道具なら allowlist の `client_fingerprints` に `ja4`・`families`・`note`・`approved_by`・`approved_at`・`expires` を書く (人が書く。approve は書かない)
3. **expected_denied**: 対象外
4. **片付け**: 片付けは下の「片付け」の節
5. **設定の修正**: 本物のアプリの JA4 と形は `checks.client_mismatch.families` に書く。
   選び方: 日の値 `client_mix` (key `<系統>|<JA4>|<形>`) で、形が `ok` で件数と `client_mix_ips` の多い JA4 が本物のアプリ。アプリの新しい版で JA4 が変わったら一覧に足す。
   `min_count` は判定だけ (overrides で変えられる)。`sources`・`families` は全体の checks: でだけ変えられる

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high・medium | なし | snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。

- **続く正規の道具は、allowlist の `client_fingerprints` に書く** (上の 2)。Key に日が入るので、snooze・resolve は次の日の同じ道具に効かない
- resolve: 確かめて片付いた (止めた、正規の利用と確かめた)。次の日の同じ組は新規として報告される
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。どうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- UA の原文・利用者のメールアドレス・氏名を要約や通知に書かない (arata は UA の原文を持たない。WAF のログから引いたときも書き写さない)
- JA4 だけで止める案を出さない (UA の名乗りとの組で止める)。IP の範囲 (/24・/16) を止める案を出さない
- IP や JA4 を外部の検索・評判のサービスに送らない
- WAF の変更を LLM が実行しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
