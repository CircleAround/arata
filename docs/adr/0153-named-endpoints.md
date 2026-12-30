# 0153. アプリの口に名前を付けて 1 回だけ書き、検査は名前で引く (`endpoints`・`endpoint_groups`)。値を継ぐ層は「検査の値 → 検査の行」の 2 つだけにする

- 日付: 2026-12-30
- 状態: 提案

設定の書き方を変える。**古い書き方の設定は読めなくなる** (誤りの文に、新しい書き方を短く出す)。設定のスキーマの版と、`arata profiles --format json` の版を 2 に上げる。
収集のクエリの文と、貯めた値の鍵と、判定は変えない (変える 3 点は 9 節)。

例の値はすべて架空。

関係する箇所: ADR 0014 (暗黙の既定を持たない)・0030 (`endpoint_abuse`)・0054 (機械が読む出力)・0098 と 0105 (`user_inactive_access`)・0112 (`endpoint_denied_spike`)・
0137 (設定のスキーマ)・0140 (`login_waf_risk`)・0142 (`waf_collateral`)・0144 (`user_watch`)・0145 (`endpoint_error_spike`)・0151 (`write_repeat`)。

## 背景

アプリの口 (メソッドとパス) を書く検査が 12 個に増え、同じ口を検査ごとに別の書き方で書いていた。

- 同じログインの口を、`login_bruteforce.paths`・`endpoint_denied_spike.groups`・`login_waf_risk.login_paths`・`endpoint_abuse.endpoints` に 4 回書く。パスが変わると 4 か所を直す
- 書き方が検査ごとに違う: `method` か `methods`、`path` か `paths`、glob の `*` を区間の一部に書けるか、拡張子の扱い
- 値を継ぐ層が 3 つある所があった: 検査の値 → 周期ごとの上書き (`profiles.<周期>.overrides`) → 口ごとの上書き。どの値が効くかを設定から読み取りにくい
- 口ごとに線を変えたい (決済の口は少ない回数で知らせる、通知を受ける口は数えない) が、書ける検査と書けない検査があった

## 決定

### 1. 口の定義は、最上位に 1 回だけ

```yaml
endpoints:
  login:              [{ methods: [POST], paths: [/sign_in] }]
  password_reset_web: [{ methods: [POST], paths: [/password] }]
  password_reset_app: [{ methods: [POST], paths: [/api/app/password] }]
  profile_update:     [{ methods: [PUT, PATCH], front_methods: [POST], paths: ['/users/:id'], any_extension: true }]
  card_register:      [{ methods: [POST], paths: ['/cards*', '/payments/*/card'] }]
  payment_notify:     [{ methods: [POST], paths: [/webhooks/pay] }]
  all_writes:         [{ methods: [POST, PUT, PATCH, DELETE], paths: ['/**'] }]
endpoint_groups:
  password_reset: [password_reset_web, password_reset_app]
```

- 口の定義に書けるのは `methods`・`front_methods`・`paths`・`any_extension` だけ。線・数える単位・除外・重大度・ソースは書けない (検査の行に書く)
- 1 つの口に、メソッドの違う定義を 2 つ以上書ける
- `methods` を書かない口は、全部のメソッドに当たる
- 束 (`endpoint_groups`) は口の名前の一覧。束の中に束は書けない。1 つの口を 2 つ以上の束に入れてよい
- パスの書き方は 1 つ: glob の全体一致。`*` は 1 区間か区間の一部、`**` は 0 区間以上、`:id` は数字か UUID の 1 区間

### 2. 口の粒度: 扱いを変えうる一番細かい単位で分ける

- 後から線・重大度・除外を変えたくなる単位で、口を分けておく。まとめて数えたいときは束にする (束は後から作れるが、1 つの口は後から割れない)
- **Web とアプリ (API) の口は分ける。** パスもメソッドの見え方も、攻撃の形も違う
- 機械では止めない。どこまで分けるのが正しいかは、アプリの作りと運用で決まり、arata には分からない。雛形と `docs/config.md` に書くだけにする

### 3. 検査の行: 継ぐのは 2 層だけ

```yaml
checks:
  write_repeat:
    sources: [app]
    endpoints:                  # 既定と違う扱いの口だけ
      - { use: payment_notify, exclude: true }
      - { use: card_register, min_count: 30, high_count: 100, min_subjects: 3 }
      - { use: password_reset_app, min_count: 50 }
      - { use: password_reset }
      - { use: all_writes, min_subjects: 3 }
  endpoint_abuse:
    sources: [web]
    endpoints: [login, password_reset, { use: card_register, min_count: 40 }]
  endpoint_denied_spike: { sources: [web], endpoints: [login, password_reset] }
  endpoint_error_spike: { endpoints: [{ use: login, min_count: 5, severity: high }] }
  login_bruteforce: { endpoints: [login] }
```

- 値を継ぐ層は **検査の値 (`checks:` に書いた値か既定値) → その検査の行** の 2 つだけ
- 行は、名前だけか `{ use: 名前か名前の並び, 上書き… }`
- `use: [a, b]` は「別々に、同じ扱いで」(名前ごとに 1 行を書いたのと同じ)。束は「まとめて 1 つ」
- 貯めた値の鍵と表示は、行に書いた名前 (口か束)
- **1 つの要求は、上から最初に当たった 1 行だけ。** 上の行で使った口は、下の束から除いて渡す
- 全部に当たる口 (`/**`) を最後の行に置ける。広い口と細かい口を並べられる (細かい方を上に)。口どうしの glob が重なるのは誤りにしない
- 同じ口を、ある検査では口の名前で、別の検査では束の名前で引ける
- 行に書ける上書きは検査ごとに決まっている (`docs/config.md`)。書けない上書きは誤り

### 4. 周期ごとの上書き (`profiles.<周期>.overrides`) を無くす

- 理由: 値を継ぐ層を 2 つだけにするため。層が 3 つあると、ある口の線が「検査の値・周期の上書き・口の上書き」のどれで決まったかを追えない
- 周期ごとに**集計条件**を変えられないのは、今までどおり。理由も同じ: 日の値と時の値は全部の周期で共有するので、周期ごとに数え方を変えると、同じ日の値が実行の順で変わる
- 無くなるのは、周期ごとに**判定の値**を変える書き方。要るときの代わり: 検査の値は 1 つにし、周期では重大度の下限 (`profiles.<周期>.min_severity`。ADR 0082) で絞る
- `overrides` を書いた設定は誤りにし、「検査の値は `checks:` に書く。周期で変えられるのは checks・window・min_severity など」と出す
- `arata profiles` の「どこに書いた値か」から `overrides` が無くなる。機械が読む出力の互換を壊すので、`profiles` のスキーマの版を 2 に上げる (ADR 0054)

### 5. 誤りにする物

知らない鍵、無い名前、口と束の名前の重なり、束の中の束、同じ「メソッド + パス」の二重の定義 (`any_extension` で同じになる物も)、前の行に全部隠れた行、
その検査に書けない上書き、どこからも使われない口・束、古い書き方。古い書き方の誤りの文には、新しい書き方を短く出す。

- 「二重の定義」は、メソッドとパスの書き方が同じときだけ。glob が重なるだけなら誤りにしない (3 節の広い口のため)
- **`methods` を書かない口と、同じパスのメソッド付きの口は、両方書ける。** 重なりとして許し、行の順で決める (上から最初の 1 行)
- 「隠れた行」は、言い切れる形だけを誤りにする: 同じ名前、口が 1 つも残らない束、前の行と同じ書き方のパス、前の行の `<記号の無い接頭辞>/**` の下のパス。
  分からない重なりは誤りにしない (正しい設定を止めない向き)
- `endpoint_abuse` も同じ決まり: 重なる 2 行は誤りにせず、上から最初の 1 行に数える。今までは両方の行で数えていた。**これからは 1 行だけに数える**。
  クエリの結果の行には全部の行の印が付き、行への振り分けは収集の側 (Go) がするので、設定の順で最初に当たった行で止めれば決まる。
  glob の上では重なっても実際の要求は重ならない 2 行 (`/a/*/*set_x*` と `/a/*/charge*` など) を止めないため。まとめて数えたいなら束にする。
  「隠れた行」の検査は、ほかの検査と同じ物を使う

### 6. メソッドの見え方: `front_methods` と `sources[].method_view`

ログの源ごとに、同じ要求のメソッドの見え方が違う。

- Rails などのフォームは、更新・削除を `POST` と隠し項目 (`_method`) で送る。アプリが読み替えた後のログ (アプリのログ) には `PUT`・`PATCH`・`DELETE` が出るが、
  **アプリの手前のログ (nginx・ALB・WAF) には `POST` が出る**
- `methods` にはアプリのログに出るメソッドを書き、手前で見えるメソッドは `front_methods` に書く
- 手前のソースを読む検査では、`methods` に `front_methods` を足して当てる。アプリのログを読む検査 (`write_repeat`・`after_reset`・`passed_exempt`) では `front_methods` を使わない
- **自動では足さない。** 同じパスの `POST` が、別の操作のことがある (`POST /users/:id` が別の口)。同じパスの別の口の `methods` とぶつかる `front_methods` は誤り
- 形式から見え方が決まるソース (`nginx_access`・`alb_access`・`wafv2` は手前、`request_lines` はアプリ) は、何も書かない。
  決まらない形式 (`json`・`regex`) は、`front_methods` のある口を当てるときだけ、`sources[].method_view: front | app` が要る (無ければ誤り)。
  1 つの検査が読むソースの見え方が混ざるときも誤り (どちらのメソッドで当てるかを決められない)

### 7. 見逃す側に広げない

- `any_extension` の口は、広げると見逃す側 (`flow.request`・`flow.link`・`passed_exempt`) では使えない。今の守りを 1 つも減らさない
- `write_repeat` は、形を整えた口 (`:id`・`:x` に伏せたパス) に当てる。伏せた後には当たりえない書き方は、今までどおり誤り。
  区間の一部の `*` (`/cards*`) は、伏せた区間 (`:id`・`:x`) には当てない (限界。playbook に書く)

### 8. 既定のパスを持たない (ADR 0014)

- `login_bruteforce` の sign-in のパスの既定 (3 つのよくあるパス) を無くす。`checks.login_bruteforce.endpoints` を書かなければ、sign-in を数えず、チェックは判定しない
  (coverage と `config check` に「口が無い」と出る)
- 雛形は、口 `login` (よくある 3 つのパス) と、その行を書く。設定に書いてあるから数える、という形にする
- `config init --diff` は、行が無い設定に、行と口の定義の足し方を出す

### 9. 作り方: 読み込みの段で、名前を今の内部の形に開く

- 数え方のコードは変えない。設定を読んだ直後に、行の名前を、今までの内部の形 (パスとメソッドの並び) に開く
- **同じ意味の新旧の設定から、収集のクエリの文が 1 文字も変わらない**ことをテストで固定する。前の版のコードで、前の書き方の設定から作った文を testdata に残し、
  今の版が、同じ意味の新しい書き方の設定から作る文と比べる
- 変える判定は 3 つだけ:
  1. `endpoint_abuse` の行に、口ごとの線 (`min_count`・`min_distinct_ips`) を書ける
  2. `endpoint_abuse` は、重なる 2 行に当たる要求を、上から最初の 1 行だけに数える (5 節)。口ごとの `sources` は無くし、検査の `sources` 1 つにする
  3. sign-in の口を書かない設定では、`login_bruteforce` が判定しない (8 節)
- **`endpoint_abuse`・`endpoint_denied_spike` の 1 行には、メソッドの組の違う口と `any_extension` の口を入れられる。**
  束 `password_reset` = 申し込み (POST) + 更新 (PUT・PATCH) + 画面の表示 (GET) のような行を、口を定義し直さずに書くため (「口は 1 回だけ」を守る)。
  - 内部の形は、行を「部分 (同じメソッドの組・同じ拡張子の扱いの、パスの一覧) の並び」で持つ。クエリの条件は部分ごとの or、
    振り分けは「どれかの部分の印が付き、その部分のメソッドに当たる」。貯める鍵は行の名前のまま。送り元の異なり数は、行の全体で 1 回だけ数える
  - 印は、同じパス (と同じ拡張子の扱い) なら 1 つを使い回す。名前だけが違う同じ正規表現の parse を 2 度当てるクエリを、Insights は断る
  - `any_extension` の口は、filter の条件と印の両方で、最後の区間の後ろに拡張子 1 つ (ADR 0124 と同じ正規表現) を足す。
    見える範囲が広がる向きなので、見逃しは増えない。拡張子つきの要求は、広い行より上に書けば、その行に入る
  - **部分が 1 つで拡張子も無い行は、クエリの文が前と 1 文字も変わらない** (前からのゴールデンと、新旧の比べのテストがそのまま通る)
- 行ごとにメソッドの組が 1 つだけの検査が残る (内部の形の制約): `signup_burst`・`login_bruteforce`。
  1 行にメソッドの違う口をまとめると誤り。`any_extension` の口も使えない (`signup_waf`・`login_waf_risk` の `endpoints` も同じ)。
  `waf_collateral` は、名前ごとにパス 1 つ・メソッドの組 1 つ
- `write_repeat` の行は、束でも並びでも同じ扱い (日の値の鍵は、ログから作った口のまま。名前ではまとめない)

### 10. 対象と対象外

- 対象: `endpoint_abuse` (`follow_ups` の from・to も行の名前)、`endpoint_denied_spike`、`endpoint_error_spike`、`write_repeat`、`signup_burst`、`signup_waf`、`login_bruteforce`、
  `login_waf_risk`、`user_watch`、`waf_collateral`、`user_inactive_access` (`flow`・`after_reset`・`passed_exempt`)
- 対象外 (今の書き方のまま): `probe_paths`、`waf_review`、WAF のルール名、CloudTrail・IAM の検査、allowlist。
  アプリのパスを書くが口ではない物も対象外: `sources[].request.rejected_paths`、`sources[].path_ids`、`trap_hit.waf_paths`、`rate_limited_ip.paths`、
  `user_id_enumeration.exclude_templates`、`endpoint_abuse.exclude_paths` (接頭辞やテンプレートで、口の名前で引く形に合わない)
- `long_activity` は口の行を持たない (利用者ごとの量で見て、口では分けない)

### 11. 効いている値を見る: `arata config show endpoints`

- 口ごと・検査ごとに、行と最終の値と、値を書いた場所 (`endpoint` = 口の名前を書いた行、`group` = 束の名前を書いた行、`checks` = 検査の値、`default` = 既定値) を出す
- どの行にも書いていない口の扱いも出す: `write_repeat` は検査の値で数える、ほかの検査は数えない。
  名前は書いていなくても、パスが広い行に丸ごと入る口は、その行に出す
- `--format json` はスキーマ `arata-config-endpoints` で固定する (ADR 0054)。AWS にもストアにも繋がない

### 12. 口を後から分けたときの平常帯

`endpoint_abuse`・`endpoint_denied_spike`・`endpoint_error_spike` の貯めた値の鍵は、行に書いた名前。

- 行の名前を変える・口を束にまとめる・束から口を行に出すと、**その名前の平常帯は 0 から始まる** (前の名前の値は引き継がない)
- 平常帯が貯まるまでは、絶対の線 (`min_count` など) だけで判定する。分ける前に線を確かめる
- 設定の検査 (`config check`) はストアを読まないので、個別の警告は出さない。`arata config show endpoints` の help と playbook に、一般の注意として書く
- `write_repeat` の日の値の鍵は、ログから作った口 (メソッド + 形を整えたパス) のまま。行を書き換えても平常帯は続く

## 検討した選択肢

- **口の定義の下に、検査ごとの扱いを書く** (`endpoints.login.checks.endpoint_abuse.min_count` の形): 却下。
  「上から最初に当たった 1 行」の順を書く場所が無い (口は名前の対応表で、順が無い)。1 つの検査の全体 (どの口を、どの順で、どの線で見るか) が口の数だけ散らばり、
  検査を 1 つ読むのに設定の全部を読むことになる
- **周期ごとの上書きを残し、層を 3 つにする**: 却下 (4 節)。使われていなかった。要るときは重大度の下限で足りる
- **`front_methods` を持たず、手前のソースでは PUT・PATCH・DELETE に POST を自動で足す**: 却下 (6 節)。同じパスの POST が別の操作のときに、黙って別の口を数える
- **古い書き方も読み続ける (両方を受ける)**: 却下。同じ口を新旧の 2 つの書き方で書けると、どちらが効くかの決まりが要り、値を継ぐ層が増える。
  誤りの文に新しい書き方を出して、1 回で書き直す
- **重なる口を全部誤りにする**: 却下。全部に当たる口を最後に置く形と、広い口の上に細かい口を置く形が書けなくなる
- **数え方のコードを名前で引く形に書き直す**: 却下。クエリの文と貯めた値の鍵が変わり、平常帯が全部 0 から始まる。読み込みの段で開けば、どちらも変わらない

## 結果 (良い点・引き受けるコスト)

- 口は 1 か所。パスが変われば 1 か所を直す。どの検査がその口を見ているかは `arata config show endpoints` で分かる
- 値を継ぐ層が 2 つになり、効いている値と、その値を書いた場所を、1 つのコマンドで出せる
- 引き受けるコスト:
  - 設定の書き直しが要る (古い書き方は読めない)。書き直しの間違いは、クエリの文が変わらないことでは確かめられない (設定ごとに `config show endpoints` で見る)
  - 周期ごとに判定の値を変えられなくなる
  - sign-in の口を書かない設定では、`login_bruteforce` が判定しなくなる (`config check` が知らせる)
  - `endpoint_abuse` で、重なる口を両方の行で数えていた設定は、上の行だけに数えるようになる (下の行の件数と平常帯が下がる。誤りにはならない)。
    重なりを設定の段では止めないので、意図しない重なりは `config show endpoints` と行の順で見る
  - `endpoint_abuse`・`endpoint_denied_spike` で、メソッドの組の違う口を 1 行に入れると、部分の数だけクエリの条件が増える (文の長さの上限に近づく)
  - 行ごとにメソッドの組が 1 つだけの検査が残る (`signup_burst`・`login_bruteforce`。9 節)
  - 「隠れた行」の検査は近似。言い切れない重なりは、誤りにも警告にもならない
