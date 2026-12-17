# クラウドの事業者の IP の範囲と中継・匿名のネットワークの出口 (ip_ranges)

## 使い方

`rate_limited_ip`・`login_bruteforce`・`signup_burst` の指摘に、その IP がクラウドの事業者 (AWS・Google Cloud・Azure・OCI) の範囲かを添え (ADR 0095)、
`user_multi_source`・`user_inactive_access` で中継の出口 (iCloud プライベートリレー) を共有の出口として扱い (ADR 0104)、
`user_inactive_access` で匿名のネットワークの出口 (Tor の出口) を強い「怪しい送り元」として扱う (ADR 0107) ための一覧の、取り方・置き方・読み方。

- arata は一覧を同梱せず、実行中に取りにも行かない。利用者 (人か、監査のリポジトリのワークフロー) が公開の一覧を取り、`arata ipranges build` で 1 つのファイルにまとめ、設定の `ip_ranges` で読ませる
- 書かなければ引かない (`cloud` を添えない)。クラウドの範囲は添えるだけで、重大度を変えない。例外は `user_multi_source` の会社と国で絞る判定 (ADR 0129。`arata help ai ip_orgs`):
  クラウドの 4 社と `tor_exit` がそろい、Tor の一覧が期限の内でなければ、high を絞らない
- 一覧の利用が各事業者の規約に沿うかは、取る側 (利用者) の判断になる。規約は各一覧の頁の脚から辿る (AWS は <https://aws.amazon.com/terms/>)

## 取る一覧と取り出す範囲

| 事業者 | 一覧 (公式の文書に書かれた URL) | 取り出す範囲 | リージョン | 版 |
|---|---|---|---|---|
| `aws` | `https://ip-ranges.amazonaws.com/ip-ranges.json` | `service: AMAZON` の行 (IPv4・IPv6) | `region` (`GLOBAL` はそのまま) | `syncToken`・`createDate` |
| `gcp` | `https://www.gstatic.com/ipranges/cloud.json` | 全部 (利用者が使える範囲。Google 自身のサービスの `goog.json` は入れない) | `scope` | `syncToken`・`creationTime` |
| `azure` | `https://www.microsoft.com/download/details.aspx?id=56519` の頁から辿る `ServiceTags_Public_YYYYMMDD.json` | `AzureCloud` の範囲 | 含む `AzureCloud.<region>` の `region` (無ければ空) | `changeNumber` と、ファイルの名前の日付 |
| `oci` | `https://docs.oracle.com/iaas/tools/public_ip_ranges.json` | タグ `OCI` (利用者の VCN) の範囲だけ | `region` | `last_updated_timestamp` |
| `icloud_relay` (中継) | `https://mask-api.icloud.com/egress-ip-ranges.csv` (Apple の「Prepare your network or web server for iCloud Private Relay」の頁に書かれたもの) | 全部 (出口) | 国 (2 つ目の欄。空もある) | 取った日 (一覧に版が無い。`--icloud-relay-fetched` で渡す) |
| `tor_exit` (匿名) | `https://check.torproject.org/torbulkexitlist` (Tor Project の出口の一覧のサービス TorDNSEL。1 行に 1 つの IP) | 全部 (出口。/32・/128) | 無し | 取った日 (一覧に版が無い。`--tor-exit-fetched` で渡す) |

- Azure のファイルの URL は版ごとに変わる (週に 1 度ほど)。ファイルは**配布の名前のまま**置く (`arata ipranges build` が名前から版の日付を取る。名前が違えば止まる)
- 範囲は (事業者, リージョン) ごとに、含まれる範囲を落とし、隣り合う範囲をまとめる。クラウドの 4 つで 1 万 6 千行・600KB ほど、中継で 2 万 8 千行・1MB ほど
- 中継の出口は、クラウドの範囲とは別に引く (`cloud` に中継の出口は出ず、中継の出口を見る所にクラウドの範囲は出ない)。匿名のネットワークの出口も同じく別に引く
- Tor の出口は入れ替わる (一覧は 1 時間ほどで更新される)。月に 1 度の取り直しでは、月の終わりほど新しい出口が抜ける (抜けた出口は「匿名ではない」と出る。見落とす向き)。
  一覧のデータは metrics.torproject.org で CC0 と書かれている (サイト全体の記述)。規約の判断は、ほかの一覧と同じく取る側 (利用者)
- Cloudflare WARP の出口の一覧は公式には出ていないので、入れられない (ADR 0104 の 5 節)。`https://www.cloudflare.com/ips/` は Cloudflare の範囲 (CDN を含む) で、WARP の出口の一覧ではない

## 手で取る

```sh
mkdir -p ipranges && cd ipranges
get() { curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$1" "$2"; }
get ip-ranges.json https://ip-ranges.amazonaws.com/ip-ranges.json
get cloud.json https://www.gstatic.com/ipranges/cloud.json
get public_ip_ranges.json https://docs.oracle.com/iaas/tools/public_ip_ranges.json
get azure-page.html 'https://www.microsoft.com/download/details.aspx?id=56519'
url=$(grep -oE 'https://download\.microsoft\.com/download/[A-Za-z0-9/._-]+/ServiceTags_Public_[0-9]{8}\.json' azure-page.html | sort -u)
echo "$url"        # 1 つだけであること (0 個・2 個以上なら頁の形が変わった。頁を開いて URL を確かめる)
get "${url##*/}" "$url"
get egress-ip-ranges.csv https://mask-api.icloud.com/egress-ip-ranges.csv    # 約 12MB
get torbulkexitlist https://check.torproject.org/torbulkexitlist
cd ..
arata ipranges build --aws ipranges/ip-ranges.json --gcp ipranges/cloud.json \
  --azure ipranges/ServiceTags_Public_*.json --oci ipranges/public_ip_ranges.json \
  --icloud-relay ipranges/egress-ip-ranges.csv --icloud-relay-fetched "$(date -u +%Y-%m-%d)" \
  --tor-exit ipranges/torbulkexitlist --tor-exit-fetched "$(date -u +%Y-%m-%d)" --out ip-ranges.tsv
```

- どの事業者も省略できる (省いた事業者の IP は「クラウドではない」と出る)。読めない一覧が 1 つでもあれば、何も書かずに止まる (前のファイルはそのまま)
- 同じ一覧からは同じファイルになる (build の時刻を書かない)。取り直して差分が無ければ、入れ替えの PR は要らない。
  中継と Tor の出口の一覧は取った日が版なので、別の日に取り直せば差分になる
- 取った元の一覧 (`ipranges/`) はリポジトリに入れない。入れるのはまとめた `ip-ranges.tsv` だけ

## 監査のリポジトリで取り直す

`arata repo init` の一式には `.github/workflows/arata-ipranges.yml` が入っている。

- 毎月 1 日の 03:17 UTC (と手で動かしたとき) に上の手順を流し、差分があれば枝 `arata-ipranges/update` に push する
- 題「[arata-ipranges] IP の範囲の一覧の更新」・ラベル `arata-ipranges` の Issue に、PR を作る URL を書く (同じ題の Issue が開いていればコメントを足す)。
  開いている Issue は `gh issue list --label arata-ipranges --state open` で拾える。
  リポジトリの Issue が無効なら、push の後に、PR を作る URL をエラーに書いて失敗にする (Actions の画面で赤になる。知らせが届かないまま成功にしない)
- PR は人が作り、差分 (事業者ごとの版と範囲の増減) を見てマージする。Actions に PR を作らせない (`GITHUB_TOKEN` が作った PR では必須のチェックが動かず、作らせる設定は承認も許す)
- 取れない事業者があれば、何も push せずに失敗する (Actions の画面で赤になる)。Azure の頁の形が変わったときも止まる。そのときは手で取って確かめる
- 始めるときは、手で 1 度動かして最初の PR をマージしてから、`aws/<アカウント>/arata.yaml` の `# ip_ranges: ../../ip-ranges.tsv` のコメントを外す

## 設定の書き方

```yaml
ip_ranges: ip-ranges.tsv        # 設定のファイルからの相対 (監査のリポジトリでは ../../ip-ranges.tsv)
```

- 書いたファイルが無い・形が違えば、`config check` が `ng` を出し、run・doctor も止まる (CONFIG_INVALID)。ファイルは手で直さず、build し直す
- `config check` は事業者ごとの版の日と範囲の数を `ok` の行に出す。`shared_sources` の範囲がクラウドの範囲と重なれば `warn` を出す
  (学校・会場の回線がクラウドの範囲にあることはまず無い。VPN・プロキシの出口なら残してよい)

## 読み方

- finding の data に `cloud: {"provider": "aws" | "gcp" | "azure" | "oci", "region": "<リージョン。空もある>"}` があれば、その IP はその事業者の範囲。見出しにも「(クラウド: <事業者> <リージョン>)」と添える
- 機械が読むのは data の `cloud` だけ (見出しの文は人向けで、文言は変わる)。最も狭く当たる範囲で引き、同じ広さなら事業者の名前の順で先のもの
- `cloud` が無いときは、「その版の一覧に無い」か「引いていない」。どちらかは report.json の `coverage.ip_ranges` (この run が読んだ一覧の事業者ごとの版) で分かる。項目が無ければ引いていない
- **クラウドの範囲だけを理由に悪いと書かない。** クラウドの範囲は誰かの利用者の VM でもあり、VPN・プロキシの出口・正規の機械的な送信 (監視・連携の SaaS) もある。
  判断は、ログインできた利用者の数 (`ip_users`)・失敗の件数・`shared_sources` と並べて行う (`arata help ai playbook rate_limited_ip`・`login_bruteforce`)
- 一覧はふだんの範囲の自己申告ではなく事業者の公開の一覧なので、「学校・会場の回線ではない」の材料にはなる
- 中継の出口は data の `relay: {"provider": "icloud_relay", "region": "<国>"}` (user_multi_source の `sources`、user_inactive_access の `relay`)。
  Apple は、1 つの出口を多数の利用者が共有することがあり、大きな NAT のように扱うよう勧めている。出口が怪しい IP の一覧に載っていても、その利用者の振る舞いとは限らない
- `checks.user_multi_source.relay_ranges`・`checks.user_inactive_access.relay_ranges` (雛形は `true`。書かなければ今までどおり) が、中継の出口をまとめて数える・X にしないを決める
  (`arata help ai playbook user_multi_source`・`user_inactive_access`)。中継の一覧が無いのに書けば、coverage.notes に出る
- user_inactive_access の怪しい送り元 (X) の強さは、`relay_ranges` によらず、中継の出口なら弱い (ADR 0107)
- 匿名のネットワークの出口は data の `anonymous: {"provider": "tor_exit"}` (user_inactive_access の再設定と利用の送り元ごと)。
  `checks.user_inactive_access.anonymous` (雛形は `true`) を書くと、強い X になる (書かなければ弱い X)。一覧が無いのに書けば、coverage.notes に出る

## 確かめ方と古さ

- `arata doctor` は `ip_ranges` の行に事業者ごとの版の日を出し、一番古い版が 90 日より前なら `warn` にする (取り直しを忘れている。新しい範囲は「クラウドではない」と出る)
- 書いていないときは、`rate_limited_ip`・`login_bruteforce` が動く設定でだけ、その旨と、この頁を `ok` の行で示す
- `arata approve <id> --shared` は、足す範囲がクラウドの範囲と重なれば、それを示して止める。VPN・プロキシの出口と確かめたら `--allow-cloud` を付けて足す (`arata help ai approve`)
