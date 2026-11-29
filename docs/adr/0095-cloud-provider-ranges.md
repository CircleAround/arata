# 0095. クラウドの事業者の IP の範囲 (AWS・Google Cloud・Azure・OCI) は、利用者が公開の一覧を取り、`arata ipranges build` でまとめたファイルを監査のリポジトリに置いて読ませ (arata には同梱しない)、`rate_limited_ip`・`login_bruteforce` の data に事業者とリージョンを添える。重大度は変えない

- 日付: 2026-11-29
- 状態: 提案

## 背景

ADR 0094 の 3 節 (a) は、「学校の回線」と「クラウドからの総当たり」を通知を見ただけで分けるために、IP がクラウドの事業者のものかを添えると決め、
範囲の一覧の持ち方 (出どころ・版の固定・入れ替え・どこに出すか) は実装の前に別の ADR で決めるとした (ADR 0094 は「同梱」と書いた)。この ADR がそれである。

ADR 0091 (提案。ecs_exec のいつもの形) の 6 節は、AWS の一覧 (`ip-ranges.json`) を加工して同梱し、実行中に取りに行かないと決めた。
0091 はまだ採用されていない。この ADR は、範囲の一覧の持ち方を AWS 以外の事業者を含めて決める。**規約を読んだ結果、arata への同梱はやめ、利用者の側に置く** (下の「規約で確かめたこと」)。
0091 の 6 節の「同梱」は、0091 を採用するときにこの ADR の形に直す。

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
- Azure のダウンロードの頁は「This file currently includes only IPv4 address ranges.」とも書くが、取った版には IPv6 があった

### 規約で確かめたこと (2026-11-29 に読んだ)

- 4 つとも、一覧の頁そのものには、ファイルの利用・再配布の条件が書かれていない
- AWS: 一覧は AWS のサイトから取る。AWS Site Terms (<https://aws.amazon.com/terms/>、「LICENSE AND SITE ACCESS」) は、サイトから取る「software, data, documentation or other materials」の利用を Site Terms に従わせ、
  許可に「any derivative use of the AWS Site or its contents」を含めないと書く。「COPYRIGHT」は「data compilations」を AWS かその供給者の物とする。
  文書を CC-BY-SA-4.0 とする文は、docs.aws.amazon.com の文書についてであり、`ip-ranges.json` に及ぶかは書かれていない
- Google Cloud・Azure・OCI: 頁の脚にある規約の頁は、まだ読んでいない
- **公開のリポジトリ (MIT) とバイナリに、加工した一覧を入れて配ることは、少なくとも AWS について、規約が許すと読めない**。
  法的な判断はしない。許すと読めないものは配らない側に倒す

## 決定

### 1. 対象の事業者と、取り出す範囲

- AWS・Google Cloud・Azure・OCI の 4 つ。一覧を機械で読める形で公開していて、URL が公式の文書に書かれているもの
- 取り出す範囲は「その事業者の利用者が使える範囲」に寄せる:
  - AWS: `service: AMAZON` (全部を含む。ADR 0091 の 6 節と同じ)。リージョンは `region` (`GLOBAL` はそのまま)
  - Google Cloud: `cloud.json` の全部。リージョンは `scope`
  - Azure: `AzureCloud` の範囲。リージョンは、その範囲を含む `AzureCloud.<region>` の `properties.region` (無ければ空)
  - OCI: タグ `OCI` の範囲だけ。リージョンは `region`
- ほかの事業者 (CDN・VPS など) は、この ADR では足さない。足すときは、同じ条件 (公式の文書に機械で読める一覧の URL がある) を確かめて、この ADR の形のまま追加の PR にする

### 2. 一覧は利用者が取り、監査のリポジトリに置く (arata には同梱しない)

- arata のリポジトリにもバイナリにも、範囲の一覧を入れない (背景の「規約で確かめたこと」)
- `arata ipranges build` (新しいサブコマンド。標準ライブラリだけ) が、**利用者が手元に取った一覧のファイル**を読み、`<事業者>\t<リージョン>\t<CIDR>` の行を、
  事業者ごとに隣り合う範囲をまとめて 1 つのファイルに書き出す。取るのは利用者 (人か、監査のリポジトリのワークフロー) で、arata は取りに行かない
- 書き出すファイルの頭に、事業者ごとに元の版 (AWS は `syncToken`・`createDate`、Google Cloud は `syncToken`・`creationTime`、Azure は `changeNumber` とファイルの名前、
  OCI は `last_updated_timestamp`) と、元のファイルの SHA-256 を残す
- 設定に `ip_ranges: <パス>` (設定のファイルからの相対) を足す。書かなければ引かない (ADR 0014。雛形には書かず、コメントで手順を示す)。
  `config check` はファイルの形を確かめ、読めなければ error にする
- 版は run の記録に出す (どの一覧で判定したかを後から分かるように)
- 監査のリポジトリに置くので、入れ替えは git の差分として PR で人が見る (同梱と同じく、取得の経路で書き換えられても差分で気づける)。
  同じストアと同じファイルから、同じ結果が出る (`arata rebuild`・`run --dry-run`)

### 3. 入れ替え

- 利用者が一覧を取り直して `arata ipranges build` を流し、差分を PR で入れる。手順と `curl` の例を `docs/` に書く (Azure は URL が版ごとに変わるので、頁から辿る手順も書く)
- `arata repo init` の雛形に、月に 1 度この PR を作るワークフローを足すかは、実装の PR で決める (GitHub Actions の時間の費用と、Azure の URL の辿り方の壊れやすさを見て)
- `arata doctor` は、ファイルの中で一番古い版が、その run の時点で 90 日より前なら warn にする (取り直しを忘れていることに気づけるように)。90 日は仮の値
- 取りこぼし (一覧にまだ無い新しい範囲) は「クラウドではない」と出る。添える情報が欠けるだけで、重大度や報告の有無は変わらない

### 4. 引き方と出し方

- IP を、`ip_ranges` のファイルの範囲のうち最も狭く当たるもので引く。複数の事業者に当たるとき (一覧どうしの重なり) は、最も狭いものを使い、同じ広さなら事業者の名前の順で先のもの
- `rate_limited_ip` と `login_bruteforce` の finding の data に、当たったときだけ `cloud: {"provider": "aws" | "gcp" | "azure" | "oci", "region": "<リージョン>"}` を足す (互換の追加。ADR 0054)。
  当たらないときは `cloud` を書かない (「クラウドではない」と「引いていない」を分けるため、run の記録に一覧の版を残す)
- 人向けの見出しには「(クラウド: <事業者> <リージョン>)」を添える。機械が読むのは data の `cloud` だけ (見出しを読ませない)
- **重大度・理由・報告の有無は変えない** (ADR 0094 の 3 節 (a) のとおり、添えるだけ)
- `ip_ranges` を書いたときだけ引く。収集・権限・AWS の API の呼び出しは増えない

### 5. 人の多い送信元との関係

- `config check` は、`shared_sources` の範囲がクラウドの範囲と重なれば warn にする (学校・会場の NAT として登録した範囲が、実はクラウドの範囲だった、に気づけるように)
- `arata approve <id> --shared` は、その IP がクラウドの範囲なら、足す前に「クラウドの範囲である」と表示し、`--allow-cloud` を付けたときだけ足す。
  VPN・プロキシの出口がクラウドにある場合があるので、禁止はしない。足すかどうかは人が決める (ADR 0094 の 1 節)

### 6. 実行中に一覧を取りに行かない

- ADR 0091 の 6 節の理由をそのまま引き継ぐ: 署名の無い外の取得が増える、同じストアから同じ結果を出せなくなる、一覧の中身の改ざんを守る手が TLS だけになる
- ADR 0091 の 6 節は「利用者が設定で一覧を差し替える道は作らない」とした (書き換えた一覧が、そのまま重大度を下げる範囲になるため)。
  この ADR は重大度を変えないので、利用者の側のファイルを読む形にする。0091 を採用するときに、一覧が重大度を下げる材料になることをどう守るか (監査のリポジトリの PR の見方) を決め直す

## 検討した選択肢

- **加工した一覧を arata に同梱する** (最初の案、ADR 0091 の 6 節): 却下。AWS の Site Terms が派生の利用を許可に含めておらず、公開のリポジトリとバイナリで配ることを規約が許すと読めない。
  利用者の側に置いても、同梱の良さ (PR の差分で見る、同じ入力から同じ結果) は監査のリポジトリで保てる
- **事業者ごとに規約を確かめ、許す事業者だけ同梱する**: 却下に寄せた。事業者によって置き場所が分かれ、規約が変わるたびに見直しが要る。全部を利用者の側に置けば 1 つの形で済む
- **実行中に各事業者の一覧を取る**: 却下 (6 節)
- **AWS だけにする** (ADR 0091 のまま): 却下。総当たりや機械的な送信の多くは、AWS 以外のクラウドからも来る。4 つは同じ形で引ける
- **Azure を Service Tag Discovery API で取る**: 却下。購読の認証が要り、文書は API の結果がダウンロードのファイルと違うことがあると書く。arata の監査の資格を Azure に広げることになる
- **Google の `goog.json` も入れる**: 却下。Google 自身のサービスの範囲で、利用者の VM ではない。クローラーなどの判別は別の話として扱う
- **OCI の `OSN` も入れる**: 却下に寄せた。Oracle のサービスの範囲で、利用者の VM からの送信の判別には要らない
- **クラウドの範囲なら重大度を上げる・`suggest_shared` を出さない**: 却下 (今は)。VPN・プロキシの出口や、正規の利用者の機械的な送信がクラウドから来ることがある。
  まず添えて、実データで判断の材料になるかを見てから、別の ADR で決める
- **一覧をそのまま (加工せずに) 監査のリポジトリに置いて読ませる**: 却下。Azure だけで 4.9MB あり、使わない値 (サービスごとのタグ) がほとんど。まとめた範囲だけなら 4 つで 1 万 4 千行ほど

## 結果 (良い点・引き受けるコスト)

- 通知を見ただけで、429 やログインの失敗の集まった IP がクラウドの事業者のものかが分かる。shared_sources の登録の誤りにも気づける
- 収集・権限は増えない。arata は一覧を配らない。設定は `ip_ranges` の 1 つ
- 引き受けるコスト:
  - 利用者が一覧を取り直して PR にする作業が増える (`arata ipranges build` と手順で小さくする)
  - 取り直さなければ、新しい範囲が「クラウドではない」と出る (添える情報が欠けるだけ。doctor の warn で気づける)
  - 利用者 (と、そのワークフロー) が一覧を取ることになる。その利用が各事業者の規約に沿うかは、利用者の側の話になる
  - クラウドの範囲には他人の VM も入る。`cloud` を「攻撃者」と読ませないよう、playbook に書く
- 影響する文書 (実装の PR で直す):
  - `docs/ai/playbooks/rate_limited_ip.md`・`login_bruteforce.md`: data の `cloud` と、「クラウドの範囲だけを理由に悪いと書かない。VPN・プロキシの出口がある」
  - `docs/ai/approve.md`: `--allow-cloud`
  - `docs/design.md`: `ip_ranges` の設定、`arata ipranges build`、版の出し方、doctor の warn
  - `docs/ai/` に、一覧を取って置く手順 (事業者ごとの URL と `curl` の例)
  - ADR 0091: 書き換えない (提案のまま)。採用するときは、6 節の同梱をこの ADR の形 (利用者の側のファイル) に直す
- `docs/roadmap.md`: ADR 0094 の行の次の手順をこの ADR にする (この PR)

## 未確認の点

1. Google Cloud・Azure・OCI の規約の頁 (頁の脚の「Terms of use」など) は読んでいない。arata は配らないので実装を止める理由ではないが、手順の文書に各社の規約へのリンクを置く
2. Azure のダウンロードセンターの頁の形 (ファイルの URL の辿り方) が変わらないか。変わったら手順を直す
3. まとめたファイルの大きさ (取った版で 1 万 4 千行ほど) と、引く速さ (並べた配列の二分探索で足りる見込み)
4. 90 日の warn の値は仮。利用者が取り直す間隔を見て直す
