# 0104. 中継の出口 (iCloud プライベートリレー) の範囲を `ip_ranges` に足し (種類「中継」。クラウドとは別に引く)、`user_multi_source` は同じ中継の事業者の出口を 1 つの広い送り元として数え、0098 の X は中継の出口を `ip_list`・`cloud` の理由にしない (どちらも `relay_ranges` で切り替え、雛形が書く)。Cloudflare WARP は公式の出口の一覧が無いので足さない

- 日付: 2026-12-07
- 状態: 採用 (2026-12-07)

## 背景

実運用で、正規の利用者が中継の出口から来るために、次の 2 つが誤って high になった (値は書かない)。

- `user_multi_source` (ADR 0099): 1 時間の広い送り元 (IPv4 の /16) が 5 つで high になった。5 つのうち 4 つが iCloud プライベートリレーの出口だった。
  リレーは接続ごとに出口を変えることがあり、出口は事業者の広い範囲に散らばるので、1 人の利用者でも 1 時間に多くの /16 から来る
- `user_inactive_access` の 0098 の印 X (怪しい送り元): パスワードの再設定の直後に、リレーの出口から使われた (R)。その出口は怪しい IP の一覧
  (`suspect_ip_reasons` の理由。WAF が止めた・probe など) に載っていた。出口は多数の利用者が共有するので、誰か 1 人の振る舞いで一覧に載り、
  同じ出口を使うほかの正規の利用者の X になる

### 公式の一覧で確かめたこと (2026-12-07 に読み、一覧を取って形を確かめた)

- Apple の「Prepare your network or web server for iCloud Private Relay」(<https://developer.apple.com/support/prepare-your-network-for-icloud-private-relay/>) は、
  「Access IP geolocation feeds」で出口の一覧 (`https://mask-api.icloud.com/egress-ip-ranges.csv`) を示す。頁の言葉:
  - 「The assigned relay IP address may be shared among more than one Private Relay user in the same area.」
  - 「Consider treating these addresses like larger carrier-grade NAT or enterprise IP addresses ... since many Private Relay users may be assigned to a single relay IP address.」
  - 「Private Relay enforces several anti-abuse and anti-fraud techniques, such as single-use authentication tokens and rate limiting.」
  - サーバーはリレーの通信を、この一覧か、geo IP の事業者の分類で見分けられる、とも書く
  - 一覧の形・更新の周期・利用の条件は、頁に書かれていない (頁の脚の Apple の Terms of Use だけ)
- 取った版 (2026-12-07): 約 12MB、28 万 5 千行。行は `<CIDR>,<国>,<地域>,<都市>,` の CSV で、見出しの行は無い。IPv6 が 24 万行、IPv4 が 4 万行。
  **一覧の中に版も日付も無い** (応答にも Last-Modified が無い)。国ごとにまとめると 2 万 8 千範囲・約 1MB になり、build は 3 秒ほど
- Cloudflare WARP (1.1.1.1 with WARP): 消費者向けの WARP の出口の一覧は、公式の文書に見つからなかった。
  - Zero Trust の文書 (<https://developers.cloudflare.com/cloudflare-one/policies/gateway/egress-policies/>) は「Cloudflare does not publish Cloudflare One Client egress IP ranges.」
    「Cloudflare One Client egress IPs are not listed at Cloudflare's IP Ranges.」と書く (既定では出口の IP をほかの利用者と共有する、とも書く)
  - 消費者向けの WARP の文書 (<https://developers.cloudflare.com/warp-client/>) に出口の IP の記述は無い
  - <https://www.cloudflare.com/ips/> の一覧は Cloudflare の範囲 (CDN を含む) で、WARP の出口については書かれていない

## 決定

### 1. 範囲の持ち方: ADR 0095 の `ip_ranges` に種類「中継」を足す (別にしない)

- 事業者 `icloud_relay` を `ip_ranges` のファイルに足す。行の形 (`<事業者><TAB><リージョン><TAB><CIDR>`)・版の行・設定 (`ip_ranges`)・`config check`・`doctor` の古さの warn・
  run の記録 (`coverage.ip_ranges`) は 0095 のまま使う。ファイルの形の版 (`# arata ip_ranges 1`) は上げない (行の形は同じ。前の版の arata は知らない事業者として読まずに止まる)
- **引くときは、クラウドと中継を分ける。** クラウドの範囲を引く所 (`rate_limited_ip`・`login_bruteforce`・`signup_burst` の `cloud`、X の `cloud`、`shared_sources` の重なりの warn) は
  中継の出口を見ず、中継の出口を引く所はクラウドの範囲を見ない。出口がクラウドの範囲の中にあっても、両方の答えが出る
- リージョンは国 (一覧の 2 つ目の欄)。地域と都市は使わない (同じ国の隣り合う範囲はまとめる)
- 一覧に版が無いので、版は**取った日** (`fetched=YYYY-MM-DD`)、版の日も取った日にする。取った日は利用者が渡す (`--icloud-relay-fetched`)。
  build の時刻は書かない (0095 のまま。同じ一覧と同じ日からは同じファイル)
- 配り方は 0095 のまま: arata には同梱せず、実行中に取りにも行かない。利用者 (人か、監査のリポジトリのワークフロー) が公式の URL から取り、`arata ipranges build --icloud-relay F --icloud-relay-fetched D` でまとめる。依存は増えない (CSV は標準ライブラリで読む)
- 取り直し: `arata repo init` の `arata-ipranges.yml` が、ほかの 4 つと同じ月に 1 度、同じ `curl` の条件 (https だけ・TLS 1.2 以上・64MB まで) で取る。
  取れなければ、ほかと同じく何も push せずに失敗する。取った日が版なので、取り直すたびに差分になり、毎月 Issue が立つ (引き受けるコスト)

### 2. 名前と範囲の種類

- 事業者の名前は `icloud_relay` (data の `relay.provider`)。`coverage.ip_ranges[].provider` の enum に足す (値を足すのは互換。ADR 0054)
- 今は Apple だけ。ほかの中継を足すのは、公式の文書に機械で読める出口の一覧の URL があるときだけ (0095 の 1 節と同じ条件)。足すときは、この ADR の形のまま追加の PR にする

### 3. `user_multi_source`: 同じ中継の事業者の出口を、まとめて 1 つの広い送り元として数える

- 設定 `checks.user_multi_source.relay_ranges` (真偽。判定だけ。overrides で変えられる)。**既定を持たない** (書かなければ false で、今までどおり。ADR 0014)。雛形は `true` を書く
- 数え方: 収集の値 (その時の広い送り元の数) を、チェックの側で数え直す。収集は変えない (日の値の形は同じ。中継の一覧を入れ替えても作り直しが要らない)
  - 収集が残した IP (その時の、最初の時刻の順に 20 まで) が全部なら、中継の出口は「事業者」を 1 つの送り元に、ほかは広い送り元 (/16・/32) にして数え直す
  - 全部は残していなければ、収集の値から「残した IP のうち中継の出口だけがいる広い送り元の数」を引き、中継の事業者の数を足す。
    残さなかった IP の中の中継の出口は引けないので、多めに数える向き (見落とさない向き)
- data に `relay_sources` (事業者ごとの `ips` (残した IP のうち中継の出口の数)・`wide` (その広い送り元の数)) と、まとめる前の数 `wide_sources_raw` を足す (まとめたときだけ)。
  送り元ごとに、中継の出口なら `relay: {provider, region}` を添える (`relay_ranges` を書かなくても添える。`cloud` と同じく添えるだけ)
- `relay_ranges` を書いたのに `ip_ranges` に中継の一覧が無ければ、何もせず、`coverage.notes` に出す
- Fingerprint は変えない (まとめた数は重大度を通して効く)

### 4. 0098 の X: 中継の出口は `ip_list`・`cloud` の理由にしない

- 設定 `checks.user_inactive_access.relay_ranges` (真偽。判定だけ)。**既定を持たない** (書かなければ false で、今までどおり)。雛形は `true` を書く
- 書けば、再設定と利用の送り元が中継の出口のとき、怪しい IP の一覧 (`ip_list`) に当たっても、クラウドの範囲 (`cloud`) に当たっても、X の理由にしない。
  - 理由: 一覧に載るのは出口を共有する誰かの振る舞いで、その利用者の振る舞いではない。Apple もこの出口を大きな NAT のように扱うよう勧めている
- ほかの理由 (`reset_many`・`signup_burst`・`multi_source`) は今までどおり X にする (その利用者の再設定・登録の流れに関わる値で、出口の共有だけでは説明できない。実データで見直す)
- data の `relay` に、再設定と利用の送り元のうち中継の出口のものを `{送り元: {provider, region, not_x}}` で残す (`not_x` は外した理由。外さなければ無い)。
  X を強い印・弱い印に分ける ADR (0107。並行) が、これを「弱い印」として使えるようにするため。外した組は、`coverage.notes` の組の数でも X の無い組として数える
- 「弱い印として分ける」はこの ADR ではしない (0107 が X の強さを決める)。この ADR は「中継の出口に当たったことを X にしない」と「その事実を data に残す」まで

### 5. Cloudflare WARP は足さない

- 公式の出口の一覧が無い (背景)。<https://www.cloudflare.com/ips/> の一覧は CDN を含む Cloudflare の範囲で、WARP の出口とは書かれていない。
  それを中継として使うと、Cloudflare を経由する正規でない送信まで「中継」にしてしまう
- 公式の一覧が出たら、2 節の条件で足す

## 検討した選択肢

- **中継の一覧を別の設定 (`relay_ranges: <パス>`) と別のファイルにする**: 却下。版の行・古さの warn・取り直しのワークフロー・`coverage.ip_ranges` を二重に持つことになる。
  1 つのファイルに入れ、引くときに種類で分ければ、0095 の仕組みをそのまま使える
- **中継の出口をクラウドの範囲として引く (同じ索引)**: 却下。`rate_limited_ip` などの `cloud` に「中継」が混ざり、「クラウドの VM か」という 0095 の問いに答えられなくなる
- **`user_multi_source` で中継の出口を数えない (0 にする)**: 却下。中継の出口だけから多数の送り元で使われることも見えなくなる。事業者ごとに 1 つと数えれば、中継の他に送り元が多いときは今までどおり鳴る
- **収集の側でまとめる (日の値を中継の一覧で作る)**: 却下。一覧を入れ替えるたびに日の値の意味が変わり、作り直しが要る。収集に `ip_ranges` を持ち込むことにもなる。チェックの側なら、評価のたびに引ける (0098 の X と同じ考え)
- **X で中継の出口を一律に X にしない (`reset_many` なども外す)**: 今は採らない。2 つ以上の id を同じ出口から再設定したことは、共有の出口でも偶然とは言い切れない。実データで見て、0107 で決める
- **中継の出口を `allowlist` の `shared_sources` に足すよう案内する**: 却下。2 万 8 千範囲を人が持つことになり、毎月変わる
- **Cloudflare の ips の一覧を WARP の出口として使う**: 却下 (5 節)
- **geo IP の事業者のデータ (組織の欄が「iCloud Private Relay」) を使う**: 却下。依存とライセンスが増える。Apple が公式の一覧を出している
- **取った日でなく一覧の SHA-256 を版にして、中身が同じなら差分を出さない**: 今は採らない。古さの warn に日付が要る。一覧は地理の割り当ての一覧で、月の単位では毎回変わると見ている (実際の差分の出方を見て直す)

## 結果 (良い点・引き受けるコスト)

- 背景の 2 つの誤報が消える: 5 つのうち 4 つが中継の出口なら、まとめて 2 で、high にならない。中継の出口が一覧に当たっても、再設定の後の利用は X にならない
- 中継の出口であることが data に残るので、playbook と 0107 が「共有の出口」として扱える
- 引き受けるコスト:
  - `ip-ranges.tsv` が約 1MB 増える (0095 の 4 つで約 600KB)。監査のリポジトリの PR の差分が大きくなる
  - 取った日が版なので、取り直すたびに差分になり、毎月 Issue と PR が要る
  - 中継の出口を X から外すので、攻撃者がリレーを使えば、その分だけ X が弱くなる。R+D、N+D+X の組と、`reset_many`・`signup_burst`・`multi_source` の X は残る。
    `user_multi_source` も、中継の他に多数の送り元があれば今までどおり鳴る
  - Apple の一覧の利用が規約に沿うかは、取る側 (利用者) の判断になる (0095 と同じ)
  - WARP の出口は、引き続き誤報になりうる (公式の一覧が無い)
- 影響する文書 (この PR で直す): `docs/ai/ip_ranges.md`、`docs/ai/playbooks/user_multi_source.md`・`user_inactive_access.md`、`docs/design.md` の 2-9 節、`docs/threats.md` (対応する公開の事例はまだ無い)

## 未確認の点

1. Apple の一覧の更新の周期 (頁に書かれていない)。取り直しで差分の出方を見る
2. 中継の出口のために X を外した数・まとめた数が、実データでどれだけ誤報を減らすか (`coverage.notes` の組の数で見る)
3. Apple の Terms of Use (<https://www.apple.com/legal/internet-services/terms/site.html>) は読んでいない。arata は配らないので実装を止める理由ではない (0095 の未確認の点 1 と同じ扱い)

## 追記

- 2026-12-17 (3 節の「収集は変えない」を改める。開発リードの判断): 時間の選び方で重い判定が落ちることがあるのを直すため、収集が日の値に残す窓を選ぶときにも、チェックと同じ関数 (`cwlogs.MultiCounter`) で数え直す。
  日の値の形 (まとめる前の数と IP) は変えず、判定の数え直しは今までどおりチェックがする。中継の一覧や allowlist を入れ替えると、窓の選び直しは次に日の値を作る時から効く。
  日の値は全プロファイルで共有するので、選ぶときの `relay_ranges` は全体の `checks:` の値を使う (overrides でプロファイルごとに変えると、そのプロファイルの数え方とは合わないことがある。変えないことを勧める)。過ぎた日の値は自動では直らない。新しい版で日の値を作り直した日から効く
- 2026-12-17 (上の直しの、詳しい条件): v0.44.0 から v0.59.0 では、中継の出口の多い窓が、まとめる前の数で選ばれて残り、チェックがまとめると閾値を下回ることがあった。同じ日に中継でない送り元の多い窓があっても、残っていないので判定されない。
  中継を普段使う利用者の乗っ取りが隠れる向きだった。ほかの条件は ADR 0099 の追記
- 2026-12-17 (ADR 0129): 会社と国で絞る判定では、`relay_ranges` の値に依らず、中継の出口を全部で 1 つの会社と数え、国にもクラウドにも数えない。広い送り元の数え方 (3 節) は変わらない
