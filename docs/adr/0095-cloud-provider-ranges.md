# 0095. クラウドの事業者の IP の範囲 (AWS・Google Cloud・Azure・OCI) は、公開の一覧を加工してバイナリに同梱し、`rate_limited_ip`・`login_bruteforce` の data に事業者とリージョンを添える。重大度は変えない

- 日付: 2026-11-29
- 状態: 提案

## 背景

ADR 0094 の 3 節 (a) は、「学校の回線」と「クラウドからの総当たり」を通知を見ただけで分けるために、IP がクラウドの事業者のものかを添えると決め、
同梱のしかた (出どころ・版の固定・入れ替え・どこに出すか) は実装の前に別の ADR で決めるとした。この ADR がそれである。

ADR 0091 (提案。ecs_exec のいつもの形) の 6 節は、AWS の一覧 (`ip-ranges.json`) を加工して同梱し、実行中に取りに行かないと決めた。
0091 はまだ採用されていないので、この ADR が同梱の仕組みを AWS 以外の事業者を含めて決め、0091 はこの仕組みを使う側になる。

### 判別に使う理由 (ADR 0094 の背景の要約)

- 事業者が公開する範囲は、持ち主の自己申告 (逆引きの名前) ではない。クラウドの範囲は、学校・会場の回線ではありえないことの強い材料になる
- ただし、クラウドの範囲は「誰かの利用者の VM」でもある (Azure の文書は「IPs used by other Azure customers are included as part of the service tag.」と書く)。
  クラウドの範囲だから悪い、とは言えない。VPN・プロキシの出口がクラウドに置かれていることもある

### 公式の一覧で確かめたこと (2026-11-29 に開発リードが読み、一覧を取って形を確かめた)

| 事業者 | 一覧の場所 | 形 | 更新 | 取った版の大きさ |
|---|---|---|---|---|
| AWS | `https://ip-ranges.amazonaws.com/ip-ranges.json` (VPC のユーザーガイド「AWS IP address ranges」) | 上の段に `syncToken`・`createDate`。`prefixes[]` (`ip_prefix`)・`ipv6_prefixes[]` (`ipv6_prefix`)。各行に `region`・`service` | 決まった周期は書かれていない。変わったら SNS で知らせる (ADR 0091 の背景) | `service: AMAZON` の行が 9407、隣り合う範囲をまとめて 4120 |
| Google Cloud | `https://www.gstatic.com/ipranges/cloud.json` (Compute Engine の FAQ「customer-usable global and regional external IP address ranges in cloud.json」) | 上の段に `syncToken`・`creationTime`。`prefixes[]` の各行に `ipv4Prefix` か `ipv6Prefix`、`service` (`Google Cloud`)、`scope` (リージョン) | 書かれていない | 1153 行、まとめて 495 |
| Azure | ダウンロードセンターの頁 (`https://www.microsoft.com/download/details.aspx?id=56519`) から、`ServiceTags_Public_<日付>.json` (service tags の概要の頁) | 上の段に `changeNumber`・`cloud`・`values[]`。各値に `name` と `properties` (`region`・`addressPrefixes`・`systemService` など) | 「These lists are updated and published weekly.」。**ファイルの URL は版ごとに変わる** (頁から辿る)。API は認証が要る | `AzureCloud` の範囲が 8245 (うち IPv6 が 5409)、まとめて 8190。リージョン別の `AzureCloud.<region>` が 79 |
| OCI | `https://docs.oracle.com/iaas/tools/public_ip_ranges.json` (「IP Address Ranges」の頁) | `last_updated_timestamp`・`regions[]` の各行に `region`・`cidrs[]` (`cidr`・`tags`: `OCI`・`OSN`・`OBJECT_STORAGE`) | 「as frequently as every 24 hours. We recommend that you poll the published file at least weekly.」 | 1121 行、まとめて 812 |

- Azure の概要の頁は `AzureCloud` を「This tag doesn't include IPv6.」と書くが、取った版 (`ServiceTags_Public_20261123.json`) の `AzureCloud` には IPv6 の範囲があった。文書と一覧が違う。一覧を正とする
- OCI の `OCI` のタグは「The VCN CIDR blocks」(利用者のネットワーク)、`OSN` は Oracle のサービスの範囲
- Google Cloud の `cloud.json` は利用者が使える範囲だけで、Google 自身のサービス (`goog.json`) とは別である (`goog.json` は FAQ の頁に書かれていない)
- **4 つとも、一覧の再配布の条件 (利用の規約) は、読んだ頁に書かれていない** (下の未確認の点 1)

## 決定

### 1. 対象の事業者と、取り出す範囲

- AWS・Google Cloud・Azure・OCI の 4 つ。一覧を機械で読める形で公開していて、URL が公式の文書に書かれているもの
- 取り出す範囲は「その事業者の利用者が使える範囲」に寄せる:
  - AWS: `service: AMAZON` (全部を含む。ADR 0091 の 6 節と同じ)。リージョンは `region` (`GLOBAL` はそのまま)
  - Google Cloud: `cloud.json` の全部。リージョンは `scope`
  - Azure: `AzureCloud` の範囲。リージョンは、その範囲を含む `AzureCloud.<region>` の `properties.region` (無ければ空)
  - OCI: タグ `OCI` の範囲だけ。リージョンは `region`
- ほかの事業者 (CDN・VPS など) は、この ADR では足さない。足すときは、同じ条件 (公式の文書に機械で読める一覧の URL がある) を確かめて、この ADR の形のまま追加の PR にする

### 2. 同梱の形と版

- `tools/ipranges` (標準ライブラリだけ) が、**手元に取った一覧のファイル**を読み、`<事業者>\t<リージョン>\t<CIDR>` の行を、事業者ごとに隣り合う範囲をまとめて書き出す。
  出力は `internal/iprange/data/` に置き、`go:embed` で同梱する
- 書き出すファイルの頭に、事業者ごとに元の版 (AWS は `syncToken`・`createDate`、Google Cloud は `syncToken`・`creationTime`、Azure は `changeNumber` とファイルの名前、
  OCI は `last_updated_timestamp`) と、元のファイルの SHA-256 を残す
- 版は `arata --version` と run の記録に出す (どの一覧で判定したかを後から分かるように)
- 道具は一覧を取りに行かない。取るのは人が `curl` で行い、手順を `docs/` に書く (Azure は URL が版ごとに変わるので、頁から辿る手順も書く)。
  道具をネットワークから切り離すことで、テストと同じ入力から同じ出力を作れる

### 3. 入れ替え

- 一覧を取り直して道具を流し、差分を PR で見て入れる。Dependabot のような自動の更新は作らない
- **リリースの前に取り直す** (決まった周期は持たない。Azure は毎週、OCI は少なくとも毎週の確認を勧めているが、arata の判定は重大度を変えないので、数週の遅れは害が小さい)
- `arata doctor` は、同梱の一覧のうち一番古い版が、その run の時点で 90 日より前なら warn にする (古い版のバイナリを使い続けていることに気づけるように)。90 日は仮の値
- 取りこぼし (一覧にまだ無い新しい範囲) は「クラウドではない」と出る。添える情報が欠けるだけで、重大度や報告の有無は変わらない

### 4. 引き方と出し方

- IP を、同梱の範囲のうち最も狭く当たるもので引く。複数の事業者に当たるとき (一覧どうしの重なり) は、最も狭いものを使い、同じ広さなら事業者の名前の順で先のもの
- `rate_limited_ip` と `login_bruteforce` の finding の data に、当たったときだけ `cloud: {"provider": "aws" | "gcp" | "azure" | "oci", "region": "<リージョン>"}` を足す (互換の追加。ADR 0054)。
  当たらないときは `cloud` を書かない (「クラウドではない」と「引いていない」を分けるため、run の記録に一覧の版を残す)
- 人向けの見出しには「(クラウド: <事業者> <リージョン>)」を添える。機械が読むのは data の `cloud` だけ (見出しを読ませない)
- **重大度・理由・報告の有無は変えない** (ADR 0094 の 3 節 (a) のとおり、添えるだけ)
- 設定は足さない。実行するチェックが data に添えるだけで、収集・権限・AWS の API の呼び出しは増えない

### 5. 人の多い送信元との関係

- `config check` は、`shared_sources` の範囲がクラウドの範囲と重なれば warn にする (学校・会場の NAT として登録した範囲が、実はクラウドの範囲だった、に気づけるように)
- `arata approve <id> --shared` は、その IP がクラウドの範囲なら、足す前に「クラウドの範囲である」と表示し、`--allow-cloud` を付けたときだけ足す。
  VPN・プロキシの出口がクラウドにある場合があるので、禁止はしない。足すかどうかは人が決める (ADR 0094 の 1 節)

### 6. 実行中に一覧を取りに行かない・利用者が差し替えない

- ADR 0091 の 6 節の理由をそのまま引き継ぐ: 署名の無い外の取得が増える、同じストアから同じ結果を出せなくなる、一覧の中身の改ざんを守る手が TLS だけになる
- 利用者が一覧を設定で差し替える道も作らない。この ADR では重大度を変えないが、ADR 0091 が採用されれば一覧が重大度を下げる材料になる

## 検討した選択肢

- **実行中に各事業者の一覧を取る**: 却下 (6 節)
- **AWS だけにする** (ADR 0091 のまま): 却下。総当たりや機械的な送信の多くは、AWS 以外のクラウドからも来る。4 つは同じ形で引ける
- **Azure を Service Tag Discovery API で取る**: 却下。購読の認証が要り、文書は API の結果がダウンロードのファイルと違うことがあると書く。arata の監査の資格を Azure に広げることになる
- **Google の `goog.json` も入れる**: 却下。Google 自身のサービスの範囲で、利用者の VM ではない。クローラーなどの判別は別の話として扱う
- **OCI の `OSN` も入れる**: 却下に寄せた。Oracle のサービスの範囲で、利用者の VM からの送信の判別には要らない
- **クラウドの範囲なら重大度を上げる・`suggest_shared` を出さない**: 却下 (今は)。VPN・プロキシの出口や、正規の利用者の機械的な送信がクラウドから来ることがある。
  まず添えて、実データで判断の材料になるかを見てから、別の ADR で決める
- **一覧をそのまま (加工せずに) 同梱する**: 却下。Azure だけで 4.9MB あり、使わない値 (サービスごとのタグ) がほとんど。まとめた範囲だけなら 4 つで 1 万 4 千行ほど

## 結果 (良い点・引き受けるコスト)

- 通知を見ただけで、429 やログインの失敗の集まった IP がクラウドの事業者のものかが分かる。shared_sources の登録の誤りにも気づける
- 収集・権限・設定は増えない。同梱するデータのぶんだけバイナリが大きくなる (まとめた範囲で数百 KB の見込み。実装の PR で測る)
- 引き受けるコスト:
  - 一覧を取り直して PR にする作業が、リリースのたびに増える (道具と手順で小さくする)
  - 古い版のバイナリでは、新しい範囲が「クラウドではない」と出る (添える情報が欠けるだけ)
  - クラウドの範囲には他人の VM も入る。`cloud` を「攻撃者」と読ませないよう、playbook に書く
- 影響する文書 (実装の PR で直す):
  - `docs/ai/playbooks/rate_limited_ip.md`・`login_bruteforce.md`: data の `cloud` と、「クラウドの範囲だけを理由に悪いと書かない。VPN・プロキシの出口がある」
  - `docs/ai/approve.md`: `--allow-cloud`
  - `docs/design.md`: 同梱のデータと版の出し方、doctor の warn
  - ADR 0091: 書き換えない (提案のまま)。採用するときは、6 節の同梱をこの ADR の仕組みで行う
- `docs/roadmap.md`: ADR 0094 の行の次の手順をこの ADR にする (この PR)

## 未確認の点

1. **4 つの一覧の再配布の条件**。arata のリポジトリは公開 (MIT) で、加工した範囲をリポジトリとバイナリに入れる。読んだ頁には条件が書かれていない。
   **実装の前に、各事業者の利用規約 (AWS のサイトの規約、Google の規約、Microsoft のダウンロードセンターの条件、Oracle の規約) を読んで確かめる**。
   再配布に問題がある事業者は同梱から外し、外した事業者は「利用者が手元で道具を流して同梱する」かどうかを別に決める
2. Azure のダウンロードセンターの頁の形 (ファイルの URL の辿り方) が変わらないか。変わったら手順を直す
3. 同梱したときのバイナリの大きさと、引く速さ (1 万 4 千の範囲。範囲の木か、並べた配列の二分探索で足りる見込み)
4. 90 日の warn の値は仮。リリースの間隔を見て直す
