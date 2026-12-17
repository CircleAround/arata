# 0098. 有効でない利用者の要求・パスワードの再設定の後の利用・登録の集中を見る (`user_inactive_access`・`signup_burst`)。アプリの行に `state=`・`via` の 7 つの値・`signup` の行を足し (ADR 0052 の追補)、利用者の最後の活動の日をストアに持ち、この 2 つのクエリだけを時の単位で続きから読む

- 日付: 2026-12-04
- 状態: 採用 (2026-12-04、開発リードの判断)

ADR 0052 の追補。0052 は書き換えない。0052 の 1 節は「項目を足すときは、この ADR を置き換える」と決めているので、**0052 の 1 節の行の形 (actor の項目と auth の `via` の値) と 4 節の値の表は、この ADR の 1 節で置き換える**。0052 のほかの節はそのまま。
例の値はすべて架空 (利用者は `user:42`、パスは `/api/password_reset`・`/users`、送り元は `203.0.113.x`)。

関係する箇所: ADR 0051 (request_lines)・0052 (actor と auth の行)・0065 (時の部品)・0069 (怪しい IP の一覧)・0071 と 0087 (利用者ごとのチェック、日の単位)・0075 (`yields: http_user`)・
0082 (hourly の通知)・0089 (`user_kind_mismatch`)・0094 (`shared_sources`)・0095 (クラウドの事業者の範囲)・0014 (暗黙の既定を持たない)・0037 (信用できない入力)。

## 背景

### 起きたこと (特定できない形にしたもの)

- あるアプリで、**退会済みのアカウント**が、パスワードの再設定の API の穴で乗っ取られ、その名前でメッセージが送られた
- 同じ送り元から、**30 秒に 4 件の登録**が通った
- arata は何も出さなかった。actor と auth の行 (ADR 0052) は本番に出ていたが、次の理由で見えなかった
  - 退会済みかどうかは actor の行に無い。そのアプリは、認証を拒む利用者 (Devise の `active_for_authentication?` が false) を、セッションの経路では actor に出さず、
    トークンの API の経路ではエンドポイントが置いた利用者をそのまま出していた。どちらでも「退会した人の身元で要求が通った」とは読めない
  - 乗っ取りに使われた API の再設定の経路は、auth の行を書かない作りだった (画面の再設定だけが `via=reset` を出す)。**token を出すのに auth の行の無い経路**があった
  - arata は `via` を `password`・`remember` 以外を捨てる (`internal/collect/cwlogs/user.go` の `validAuthVia`)。画面の再設定の `via=reset` も手段なしの成功として数えていた
  - 登録の成功を数える仕組みが無い

### 実データで分かったこと (どれも 1 つのアプリ。数は 7 日の観測)

- auth の成功の `via` は、`password` が最多で、`oauth`・`otp`・`reset`・`remember`・`other` が続く。アプリは `password`・`remember`・`otp`・`oauth`・`app`・`reset`・`other` の 7 つを出し、知らない値は `other` に丸めている
- `reset` (正規のパスワードの再設定) は**ふだんから 1 日 10 件台**ある。「再設定の後に使われた」だけで high にすると毎日鳴る
- 「前日まで actor の無かった id が、パスワードの成功なしに戻る」は **1 日に数百〜数千件**あり、ふつうの形 (アプリの token・ログインの保持)。休眠からの復帰だけで high にすると誤報だらけになる
- 監査の行 (actor・auth) は、Rails のふだんのログとは別の info の logger で、**リクエストの終わりにまとめて**出る。request_id のタグが付くのはこの行だけ

### 今の仕組みの事実

- `request_lines` のソースには `collect: hourly` を書けない (`internal/config/collect_hourly.go`。ADR 0065 の対象外)。日の頭から読み直し、利用者ごとの 3 つのチェック (0071) も daily で流す (0087)
- 時の部品の表 `metric_parts` は (source, query, hour) を主キーに持つ (0065)。クエリの名前ごとに時の行を置ける
- 1 行ずつ読むときの境目の扱い: 要求は最初の行の時刻に数え、範囲の後ろに `request.max_duration` (既定 60s) の余白を足し、余白の中で始まった要求は捨てる (設計書 2-4)。
  0071 の 6 節が「時に下げても、日の境目と同じ理由で二重に数えない」と書いている
- hourly のプロファイルは `min_severity: high` で判定し、high 以上だけを記録して通知する (0082)
- 利用者ごとの最後の活動の日を持つ表は無い。ストアに置く利用者の値は、0071・0089・0094 の日の値 (下限・上位で絞ったもの) だけ

## 決定

### 1. アプリに足してもらう行 (0052 の 1 節・4 節の置き換え)

```
actor kind=user id=42
actor kind=user id=42 state=withdrawn
actor kind=user id=42 by=staff:5
auth result=success kind=user id=42 via=reset
auth result=success kind=user id=42 via=otp
signup result=success kind=user id=43 via=form
signup result=success kind=user id=44 via=staff by=staff:5
```

#### actor の `state=` (任意)

- 項目の順は `kind` → `id` → `state` → `by`。`state` は**ふつうに使える状態でないときだけ**付ける (無いことが「ふつう」)。値は小文字と `_` の 32 文字まで。`state=active` は無いのと同じに読む
- 勧める値: `withdrawn` (退会)・`suspended` (停止)・`deleted` (削除済み・削除待ち)。アプリに別の状態 (確認待ちなど) があれば、その名前をそのまま出してよい (どう扱うかは arata の設定で決める。2 節)
- **認証を拒んだ利用者を actor から黙って落とさず、`state=` を付けて出す**。拒んだことは、その要求のステータスから読む (2 節)。落とすと「退会した人の身元で要求が来た」こと自体が消える (背景)
- **どの経路でも同じに出す** (セッション・ログインの保持・API の token・OAuth)。経路ごとに認可の作りが違い、穴は片方の経路にだけあることが多い
- `state` は**要求の始まりの時点の状態**を出す (around_action の yield の前に、副作用なしに読んでおく)。退会の操作そのものの要求で、終わりの状態 (`withdrawn`) が出て誤報にならないように
- 0052 の「actor = その要求が認可に使った身元」の例外: `state` の付いた行は、認可を拒んだ身元でも出る。arata は `state` の付いた要求を、**このチェックの外の利用者ごとのチェック** (0071・0089・0094 の `ip_users`) **に数えない** (`by` と同じ扱い)。
  数は日の値 `user_requests_state` (key = state) に別に残す

#### auth の `via` の値

- `via` に `password`・`remember`・`otp`・`oauth`・`app`・`reset`・`other` の **7 つ**を受ける。アプリは知らない手段を `other` に丸める。arata は、形 (`[a-z_]{1,32}`) に合うが 7 つに無い値 (アプリが 8 つ目の値を足した日など) を、`other` の key に寄せて数え、数を `auth_via_unknown` にも残す (doctor が warn)。行ごと落とさない (下の「設定」)。key の数の上限 (`maxUserKeys`) は今のまま
- 意味: `otp` (1 回だけのコード・マジックリンク)・`oauth` (外部の ID で入った)・`app` (アプリの token を新しく出した。モバイルのアプリのログインなど)・`reset` (パスワードの再設定の token を受け付けた)
- 決定 (**`reset` は、再設定の token を受け付けてパスワードを変えた要求で 1 行出す**。その後にログインさせるかどうかを問わない): 再設定の token はメールを読めることの証明で、それ自体が資格情報。
  再設定の後に自動でログインさせない作りでも、乗っ取る側は続けて `via=password` でログインする。どちらも「再設定の後の利用」として 2 節で拾える。
  自動でログインさせる作りでは、`reset` の 1 行だけを出し、別の `success` を出さない (0052 の「再設定の直後の自動のログインは success にしない」はそのまま。数を二重にしない)
- **アプリへの求め: token やセッションを出すすべての経路で auth の行を出す** (画面・API・モバイル・OAuth のコールバック・再設定)。背景の穴は、行の無い経路で起きた。
  `docs/ai/user_id.md` に、経路の一覧を作って確かめる手順と一緒に書く
- `via` ごとの重大度の扱いは、`reset` だけを特別にする (2 節)。ほかの値は数えるだけ (`auth_success` の key)

#### `signup` の行 (新しい 3 つ目の種類)

- `signup result=success kind=<種類> id=<作った ID> via=<経路> [by=<kind>:<id>]`。**作成が確定した後** (コミットの後) に 1 行。項目の順は固定
  - `via`: 登録の経路。小文字と `_` の 32 文字まで (勧める値: `form` (自分で入力)・`oauth` (外部の ID)・`invite` (招待)・`staff` (担当が作った))
  - `by`: 担当が作ったときだけ。`by` の付いた登録は 3 節の集中に数えない
  - `result` は今は `success` だけ。失敗 (入力の誤り・重複) は出さない (要るときにこの行の形を足す ADR で)
  - 出さないもの: メールアドレス・名前・招待の token。0052 の 1 節と同じ
- 決定 (auth の行に `result=signup` を足さない): auth の `success` は「その身元として認証した」数で、0052 で数え方を守っている。登録は「身元を作った」で、意味が違う。却下の理由は「検討した選択肢」

#### 設定

```yaml
    request:
      user_id:
        from: app_line
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] actor kind=(?P<user_kind>[a-z_]{1,32}) id=(?P<user_id>[A-Za-z0-9_-]{1,64})(?: state=(?P<user_state>[a-z_]{1,32}))?(?: by=(?P<by_kind>[a-z_]{1,32}):(?P<by_id>[A-Za-z0-9_-]{1,64}))?$'
      auth:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] auth result=(?P<auth_result>success|failure|impersonate) kind=(?P<auth_kind>[a-z_]{1,32}) id=(?P<auth_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<auth_via>[a-z_]{1,32}))?(?: by=(?P<auth_by_kind>[a-z_]{1,32}):(?P<auth_by_id>[A-Za-z0-9_-]{1,64}))?(?: reason=(?P<auth_reason>[a-z_]{1,64}))?$'
      signup:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] signup result=(?P<signup_result>success) kind=(?P<signup_kind>[a-z_]{1,32}) id=(?P<signup_id>[A-Za-z0-9_-]{1,64})(?: via=(?P<signup_via>[a-z_]{1,32}))?(?: by=(?P<signup_by_kind>[a-z_]{1,32}):(?P<signup_by_id>[A-Za-z0-9_-]{1,64}))?$'
```

- 0052 の 4 節の規則をそのまま当てる: **`$` で終える** (`config check`)、**前の区切りから書く** (見本と `arata help ai` はこの形だけ)、名前付きキャプチャの名前は決まったものだけ (ほかは `CONFIG_INVALID`)、
  値の形は arata が規則で絞る (クエリの中で捨て、Go でもう一度確かめる)
- 名前付きキャプチャ: `user_id` に `user_state` (任意) を足す。`signup` は `signup_result` (必須)・`signup_kind`・`signup_id` (どちらも必須。登録の集中は ID の異なりで数える)・`signup_via`・`signup_by_kind` と `signup_by_id` (2 つとも書くか、書かないか)
- 値の表 (0052 の 4 節の表に足す):

  | 項目 | 形 |
  |---|---|
  | `user_state`・`signup_via` | `[a-z_]{1,32}` |
  | `auth_via` | 形は `[a-z_]{1,32}`。数えるときの key は `password`・`remember`・`otp`・`oauth`・`app`・`reset`・`other` の 7 つで、形に合うがほかの値は `other` に寄せる |
  | `signup_result` | `success` |
  | `signup_kind`・`signup_by_kind` | `[a-z_]{1,32}` |
  | `signup_id`・`signup_by_id` | `[A-Za-z0-9_-]{1,64}` |

  合わない値は捨てて数だけ残す (`user_id_invalid`・`auth_invalid` に並べて `signup_invalid`)。守る規則はテストとファズテストに書く (ADR 0041。今の `FuzzUserValues` に足す)
- 決定 (**`via` は、見本の正規表現でもクエリの中の突き合わせでも、値の一覧ではなく形で受ける**): 正規表現は `$` まで固定しているので、見本に値の一覧 (`password|remember|…`) を書くと、
  アプリが一覧に無い値を出した日に auth の行が丸ごと当たらなくなり、捨てた数にも入らない (1 節の `state` で避けたのと同じ「新しい値の日に黙って見えなくなる」穴)。
  クエリの中の突き合わせ (`valuePatterns` の `auth_via`。今は `password|remember`) も `[a-z_]{1,32}` に変え、形に合う値はすべて 1 段目より後ろに渡す。
  7 つへの寄せ (ほかは `other`、数を `auth_via_unknown`) は、結果を読む Go の側 (`readUserRow`) で行う。形に合わない値 (大文字・記号) は今のとおり手段なしの成功に数える
- **入れる順番は arata の設定が先、アプリが後**。今の正規表現は `state=` の付いた actor の行にも、`via=reset` などの auth の行にも当たらない (`$` まで固定しているので、行ごと読まれず、捨てた数にも入らない)。
  アプリが先に出すと、いちばん見たい行 (退会した人・再設定) だけが消える。`docs/ai/user_id.md` と導入の手順に書く
- **今の設定の直し方**: 0052 の見本 (`via=(?P<auth_via>password|remember)`) をそのまま使っている設定は、アプリが `reset` などを出すと、その auth の行を丸ごと落とす (実データのアプリで既に起きていた)。
  `(?: via=(?P<auth_via>[a-z_]{1,32}))?` に直す。`docs/ai/user_id.md` の見本も同じ形に直し、直す前後の doctor の「行の種類」の auth の数で確かめる手順を書く
- 取り違えの備え: 解釈率のクエリ (本数を増やさない) で、`actor kind=`・`auth result=`・`signup result=` を含む行の数を緩い形で数え、設定の正規表現に当たった数と並べて doctor の「行の種類」に出す。
  緩い形の数が当たった数より目立って多い日は warn (行の形が変わったのに設定が追いついていない)。緩い形は利用者の入力にも当たるので、数を出すだけで判定には使わない
- 日の値 (From は `http_user`。解釈率のクエリの 2 段目の軸に足す。0052 の 6 節と同じ流し方): `user_requests_state` (key = state)、`signup_success` (key = via)、`signup_by`、`signup_invalid`。`auth_success` の key に 7 つの手段が並ぶ

### 2. 新しいチェック `user_inactive_access`

利用者 1 人の要求を、次の 4 つの**印**で見る。印は `by` の付いた要求を数えない (0052 の 3 節)。

| 印 | 中身 |
|---|---|
| **S** (有効でない) | `state` が `states` (設定) にある actor の行の付いた要求があった |
| **R** (再設定の後の利用) | その id の `auth result=success via=reset` の後、`reset_window` (既定 1h) の中に、その id の actor の付いた要求があった (再設定の要求そのものは数えない) |
| **N** (認証の行なしの復帰) | その id の要求が `return_gap` (既定 1 日) 以上の間を空けて始まり、その前の `reset_window` の中に、その id の auth の成功 (手段を問わない) が無い |
| **D** (休眠) | その id の前回の活動の日が `dormant_days` (既定 90) より前か、記録が無い (4 節の表。記録が `dormant_days` 分たまるまでは「分からない」で、印にしない) |
| **X** (怪しい送り元) | その要求 (再設定の要求か、利用の要求) の送り元が、怪しい IP の一覧 (0069。使う理由は `suspect_ip_list.reasons`) にある、クラウドの事業者の範囲 (0095) にある、`reset_window` の中で 2 つ以上の id の再設定の送り元になった、同じ窓の `signup_burst` の送り元である、のどれか |

重大度 (学習はしない。平常帯を持たない):

- **critical**: S で、**通った要求**が 1 件以上。通った = 2xx、または GET・HEAD 以外の 3xx (送信の後の転送。0087 の 7 節の裏返し)
- **medium**: S で、要求がすべて拒まれた (401・403・GET の 3xx・ほかの 4xx)。「アプリは拒めている。ただし退会した人の cookie や token がまだ使われている」の記録
- **high**: R と、D か X のどちらか
- **high**: N と D と X
- 報告しない (数だけ残す): R だけ、N だけ、D だけ、N と D だけ。数は日の値 `inactive_signals` (key = 印の組。例 `R`・`N+D`) に残し、doctor と coverage に出す。
  実データでこの数を見てから、組み合わせを足すかを決める (新しい ADR で)

- 決定 (S は学習なしで critical): 有効でない身元で要求が通ることは、アプリの作りとして起きてはいけない。誤報になるのは、アプリが `states` に書いた状態の利用者にも通す作り (停止しても閲覧だけ許す、など) のとき。
  そのときは、その状態を `states` から外して `ignore_states` に書く
- 決定 (`state` の値の扱い): `states` (critical / medium の対象) と `ignore_states` (数えるだけ) に書く。**どちらにも無い値**は、その値ごと・日ごとに 1 つの **medium** (`unknown_state`) にする。
  黙って捨てると、アプリが新しい状態を足した日に S が見えなくなる。暗黙の既定は持たない (0014): 雛形 (`config init`) は `states: [withdrawn, suspended, deleted]`・`ignore_states: []` を書き出し、`--diff` で見える
- 決定 (R だけは報告しない): 正規の再設定は 1 日 10 件台あり (背景)、そのたびに high では毎日鳴る。乗っ取りに特有なのは、長く使われていなかったアカウント (D) か、怪しい送り元 (X) との組み合わせ
- 決定 (N は D と X の両方がそろったときだけ): 長く使える token の正規の利用者は、ふつう N の形で戻る (背景の数百〜数千件)。N は「token を出すのに auth の行の無い経路」(背景) への備えで、
  アプリへの求め (1 節) が守られていれば要らない。守られていないアプリでも、休眠のアカウントが怪しい送り元から auth の行なしに戻った形だけは拾う
- 決定 (「新しい送り元」は X で表し、利用者ごとの送り元の履歴は持たない): その利用者の初めての送り元を知るには、利用者と IP の組を長く持つことになる (4 節の方針に反する)。
  利用者ごとの送り元は `user_multi_source` (段 1 の残り) の担当で、そのときに X に「その利用者の知らない /24」を足すかを決める
- finding は (利用者, 日) ごとに 1 つ。key は `<kind>:<id>` と日。data に、印の組、`state`、再設定の時刻と送り元、利用の最初の時刻と送り元、要求の数 (通った・拒まれた)、前回の活動の日 (D のとき)、X の理由を書く。
  個人を特定できる値は書かない (ID と IP だけ。0051 の 3 節)
- 片付け: high 以上の ack は止める (0068)。medium (S の拒まれた分・`unknown_state`) は ack できる。自動の利用者は 0071 の 10 節と同じ allowlist の形で除く
- hourly のプロファイル (0082) にも daily にも入れる。hourly は high 以上だけを記録・通知し、medium は daily に残る (0082 のまま)

### 3. 新しいチェック `signup_burst`

同じ送り元 (IP) から、`window` (既定 10m) の中に `min_count` (既定 3) 件以上の**登録の成功** → **high**。

- 数え方は 2 つ。ソースごとに設定で選ぶ (暗黙の既定を持たない)
  - **signup の行で数える** (`sources`): `signup result=success` の要求を、送り元ごとに数える。`by` の付いた登録は数えない。異なる `signup_id` の数で数える (同じ要求の行が 2 つ出ても 1 件)
  - **パスとステータスで数える** (`path_sources`): signup の行が無いアプリ用。`paths` (登録のパス。glob。例 `/users`)・`methods` (既定なし。例 `[POST]`)・`success_statuses` (既定なし。例 `[302]`) に当たる要求を送り元ごとに数える。
    `http_access` を出すソース (ALB・nginx・`request_lines`) ならどれでも書ける。成功のステータスはアプリによって違う (201・302・200) ので、既定を持たず、`config check` は書かれていないと誤りにする
- 窓は**滑る窓**にする。クエリは (1 分, 送り元) の件数を返し、Go で連続する `window` の和を取る。固定の 10 分の枠は、境目をまたぐ集中を 2 つに割る (30 秒の 4 件でも、境目なら 2 件と 2 件)
- `shared_sources` (0094) の送り元は、下限を `shared_min_count` (既定 `min_count` の 5 倍) にする。`source_ips` の送り元は数えない (0094 の 1 節と同じ)
- finding は (送り元, 日) ごとに 1 つ。data に、窓の中の最大の件数とその時刻、その日の件数、`signup_via` の内訳 (signup の行のとき)、作られた ID (signup の行のとき。最大 20 件)、`shared_sources` に当たるか、X の理由 (2 節)
- 作られた ID が同じ日に `user_inactive_access` の印 (R・S) を持てば `related` で指し合う
- hourly と daily の両方に入れる (high なので hourly で届く)
- 決定 (ja4 で束ねるのは見送り): WAF のログの ja4 (TLS の指紋) は、送り元の IP を変えて登録を分ける手口を束ねられる。見送る理由:
  WAF のログとアプリのログを要求ごとに結ぶ鍵が無い (WAF のログに request_id が無い)。ja4 は同じ道具・同じブラウザの多くの正規の利用者で同じ値になり、それだけで束ねると誤報が多い。
  将来の案: WAF のソースで、登録のパスへの ALLOW を (1 分, ja4) で数え、IP の異なりの数と並べる。`signup_burst` の別の数え方として、実データ (ja4 の値の散らばり) を見てから別の ADR で決める

### 4. ストア: 利用者の最後の活動の日

```sql
-- 利用者の最後の活動の日 (ADR 0098)。時の部品 (user_activity) が確定した時から作る派生の表。raw には書かない (rebuild は既存の SQLite から引き継ぐ)。
CREATE TABLE IF NOT EXISTS user_last_seen (
  source     TEXT NOT NULL,
  kind       TEXT NOT NULL,
  id         TEXT NOT NULL,
  first_date TEXT NOT NULL,   -- この表で最初に見た日
  last_date  TEXT NOT NULL,   -- 最後に見た日 (by の付いた要求・state の付いた要求は数えない)
  PRIMARY KEY (source, kind, id)
);
```

- 持つのは**種類・内部の ID・日だけ**。時刻・送り元・パスは持たない (個人を特定できる値を持たない。利用者と IP の組を長く持たない)。ID は 0052 の値の規則に合ったものだけ
- 決定 (日の単位): 休眠は `dormant_days` (日) で判定するので、時刻は要らない。行は利用者ごとに 1 つで、毎日の活動は `last_date` の置き換えになる
- 決定 (`state` と `by` の要求は活動に数えない): 退会した人の身元で来た要求で `last_date` を進めると、休眠が消える。代わりのログインは本人の活動ではない
- 始まりの日 (`meta` の `user_last_seen_since`) を持つ。`since` から `dormant_days` が過ぎるまで、D は「分からない」で印にしない (`coverage.notes` に残りの日数)。記録が無い id は、`since` がそれより前なら休眠とみなす
- 保持: `retention.user_last_seen` (雛形 400 日。`dormant_days` より短いと `config check` の誤り)。`last_date` が保持より古い行は消す。消えた id は「記録なし」(休眠) になる
- 大きさ: 保持の間に活動した利用者の数だけの行 (100 万人で数十 MB の見込み)。行を作る時の部品が上限に当たって切れた時は、その時に見えなかった利用者の `last_date` が進まない。
  休眠の誤り (本当は使っていた) の向きなので、切れた時がある日は coverage に出し、その日を含む D は根拠に「時の部品が切れた日を含む」と添える
- 評価の順: 時ごとに「前の状態で印を判定する → `last_date` を進める」。同じ時の中では、その時より前の状態を使う
- rebuild (0033): raw から作れないので既存の SQLite から引き継ぐ (`ip_list_days`・`metric_parts` と同じ)。S3 ストア (0034) は SQLite ごと出し入れするので変えない

### 5. 時の単位で読む: この 2 つのクエリだけを、時の部品として続きから読む

- **ソース全体は時の単位にしない**。`collect_hourly.go` の制限 (`request_lines` に `collect: hourly` を書けない) はそのまま。解釈率・U1・U2・0089・0094 のクエリは日の頭から日の単位のまま (0087 の約束)
- この ADR の 2 本 (下の A と B) だけを、**クエリごとに時の単位で続きから**読む。時ごとの結果の行は `metric_parts` に (source, query, hour) で置く (0065 の表。クエリの名前ごとに行が分かれる)。
  読み終えた位置は、そのクエリの `metric_parts` のいちばん新しい時 (空の時も `[]` の行を置く)。新しい位置の表は作らない
- 時 H を読むのは、`今 − ingest_delay` が `H + 1h + request.max_duration` を過ぎてから。範囲は [H, H + 1h + `max_duration`)。要求は最初の行の時刻の時に数え、余白の中で始まった要求は捨てる (設計書 2-4 の扱いを時に下げる。0071 の 6 節の見込みのとおり)
- 決定 (境目で割れる要求の扱い): 余白が `max_duration` を覆う限り割れない。監査の行がリクエストの終わりにまとめて出るアプリ (背景) では、1 つの要求の行の時刻の幅はほぼ 0 なので、`max_duration` は小さくてよい (例 5s)。
  `max_duration` より長い要求は、後ろの行 (actor・auth・signup) が欠け、その要求は印を持たない (見落とす向き)。数は今の `requests_complete` に出る
- 決定 (費用): Insights の費用はスキャン量で決まり、本数や `filter` では減らない (0028・0031)。
  - 時の単位で続きから読むと、1 本が 1 日に読む量は **1 日分 + 余白** (各時を 1 回)。日の頭から読み直す形 (1 日分〜最大で約 2 日分。0087 の 3 節) より少ない。重大度が critical・high なので、時の単位の価値が大きく、費用も増えない
  - ソースのクエリは A の 1 本が増える (`signup_burst` を signup の行で数えるなら A に入る)。パスで数えるソースは B の 1 本が増える
  - 例 (架空の量): アプリのログが 1 日 1 GB なら、A で 1 日約 1 GB、30 日で約 30 GB、東京の単価 (0.0076 USD/GB) で月に約 0.23 USD
  - **監査の行だけを別のロググループに出せるアプリでは、それを別のソース (`yields: http_user`) にすると、読む量が監査の行の量だけになる** (`docs/ai/user_id.md` で勧める)。同じロググループのままでは、`filter` で行を絞っても費用は変わらない
- 決定 (ほかの時の単位の決まりは 0065 のまま): 行の上限 (10,000) に当たれば、時を半分ずつ 15 分まで分けて引き直し、それでも当たれば `truncated`。部品は確定した日から `retention.metric_parts` (既定 3 日) で消す
- 取得の回 (0078 の `collect --incremental`) と hourly のプロファイル (0082) は、このチェックを入れたプロファイルがあるとき A・B を読む。daily の run も読み残した時を読む (同じ時を 2 度読まない)

#### クエリ A (`user_activity`。利用者ごと。2 節と、signup の行で数える 3 節)

```
<1 段目 (request_id のまとめ)。最初の行の時刻を bin(1h)・bin(1m) にする。actor・auth・signup の値は形に合ったものだけ>
| filter not ispresent(by_id) and not ispresent(signup_by_id)
| fields coalesce(user_id, auth_success_id, signup_id) as u_id, …     (利用者の key: actor、無ければ auth の成功の相手、無ければ作った ID)
| stats count(*) as n, count(通った印) as n_ok, latest(user_state) as state, count(user_state) as n_state,
        min(再設定の時刻) as reset_at, earliest(再設定の送り元) as reset_ip, count(auth の成功) as n_auth,
        min(最初の時刻) as first_at, earliest(ip) as first_ip,
        min(登録の時刻) as signup_at, earliest(登録の送り元) as signup_ip, latest(signup_via) as signup_via
        by hour, u_kind, u_id
| sort (n_state > 0, reset_at, signup_at の有るもの) を先に | limit 10000
```

- 行は (時, 利用者)。ふつうの利用者の行も `user_last_seen` のために要る。上限に当たったとき落ちるのは sort の下の側 (印の無い利用者) で、印のある行は残る
- 「再設定の時刻」「再設定の送り元」は、`via=reset` の要求の値だけを取る項目を 1 段目で作る (`fields` の条件の書き方は 0087 の未確認の点と同じ。動かなければ、`parse` で印を作る形にする)
- N (認証の行なしの復帰) は、時の行の `first_at` と `n_auth` と、前の時の部品・`user_last_seen` から Go で組み立てる
- 3 節の signup の行の数え方は、A の行の `signup_at`・`signup_ip` を Go で (1 分, 送り元) に並べ替えて数える (クエリを足さない)

#### クエリ B (`signup_paths`。3 節のパスで数えるソースだけ)

```
<段 0 の要求の行 (http_access と同じ取り出し)> | filter method in methods and status in success_statuses and path の glob に当たる
| stats count(*) as n by bin(1m) as minute, ip | limit 10000
```

### 6. playbook・threats

- playbook を 2 つ足す (`docs/ai/playbooks/user_inactive_access.md`・`signup_burst.md`。ADR 0025。無ければテストが落ちる)。書くこと:
  - `user_inactive_access`: 印ごとの読み方、critical のときにまずすること (その利用者のセッション・token を失効させる、再設定の経路と token を出す経路の auth の行の有無を確かめる)、
    Insights で要求の一覧を引くクエリ、`unknown_state` の片付け (`states` か `ignore_states` に書く)、N を見たときの「auth の行の無い経路」の探し方
  - `signup_burst`: 作られた ID の後の活動の見方 (同じ ID の `user_inactive_access`、送られた内容はアプリの側で)、`shared_sources` に足す判断、パスで数えるときの成功のステータスの選び方
- threats (`docs/threats.md` と `docs/ai/threats/<id>.md`。ADR 0058): 実装の PR で、**出典を自分で読んで確かめた公開の事例**だけを足す
  (パスワードの再設定の穴によるアカウントの乗っ取り、登録の自動化)。確かめた事例が無ければ、各 playbook の「関連する事例」に「対応する公開の事例はまだ無い」と書く
- この ADR の背景の出来事は公開の事例ではない。threats にも playbook にも事例として書かない

### 7. 設定の形 (案)

```yaml
checks:
  user_inactive_access:
    sources: []                          # A を流すソース。空なら流さない (Logs Insights も読まない)
    states: [withdrawn, suspended, deleted]
    ignore_states: []
    reset_window: 1h                     # R と N の窓 (5m〜24h)
    return_gap: 24h                      # N の「間を空けて」
    dormant_days: 90                     # D
    suspect_ip_list:
      reasons: [sign_in_failure]         # X に使う怪しい IP の一覧の理由 (0069)。空なら使わない
    cloud_ranges: true                   # X にクラウドの事業者の範囲 (0095) を使う。ファイルが無ければ使わない (doctor が warn)
  signup_burst:
    sources: []                          # signup の行で数えるソース (A を使う)
    path_sources: []                     # パスで数えるソース (B を流す)
    paths: []                            # path_sources のとき必須。例 ['/users']
    methods: []                          # path_sources のとき必須。例 [POST]
    success_statuses: []                 # path_sources のとき必須。例 [302]
    window: 10m                          # 1m〜1h。1 分の倍数
    min_count: 3                         # 仮の値
    shared_min_count: 15
retention:
  user_last_seen: 400d
```

- 閾値と窓はすべて仮の値。`inactive_signals` と `signup_success` の日の値を見て見直す

## 検討した選択肢

- **休眠 (D) だけで high にする**: 乗っ取りの多くは使われていないアカウントで起きる。休眠からの復帰は 1 日に数百〜数千件あり (背景)、ほぼ正規の利用。却下。根拠の 1 つにだけ使う
- **再設定の後の利用 (R) だけで high にする**: 正規の再設定が 1 日 10 件台あり、毎日鳴る。却下。D か X と組み合わせる
- **N (認証の行なしの復帰) を休眠と組み合わせただけで high にする**: 長く使える token を持つ正規の利用者は、休眠の後もこの形で戻る。X も要るとした
- **`state` の値を arata が固定の一覧で決め、知らない値は捨てる**: 設定が要らない。アプリが新しい状態を足した日に S が黙って見えなくなる。却下。知らない値は medium で知らせる
- **`state` の付いた要求をすべて critical にする**: 規則が単純。認証を拒んだ利用者も出す (1 節) と、正しく拒んだ要求 (古い cookie) まで critical になる。却下。通った要求だけ critical
- **認証を拒んだ利用者は actor に出さない (今のアプリの作り)**: 0052 の「認可に使った身元」に合う。退会した人の身元が来たこと自体が消え、経路ごとの作りの違い (背景) が見えない。却下
- **状態を別の行 (`account state=… id=…`) にする**: actor の行の形を変えずに済む。行が 2 つになり、同じ要求の身元と状態を組で読む規則が増える。actor の 1 行に任意の項目として足すほうが、0052 の読み方 (最後の行の組) にそのまま乗る。却下
- **登録を auth の `result=signup` にする**: 行の種類が増えない。auth の `success` の数 (本人の認証の数) と登録が同じ行の種類に混ざり、名前付きキャプチャの規則 (`auth_id` は「認証の相手」) も変わる。却下
- **`via` は `reset` だけを足す**: 変更が小さい。実データのアプリは 7 つを出しており、ほかの 5 つは「手段なしの成功」になって数が読めない。7 つにした
- **利用者ごとの送り元の履歴をストアに持ち、「その利用者の初めての送り元」を X にする**: 乗っ取りの強い根拠になる。利用者と IP の組を長く持つことになり、`user_multi_source` の担当とも重なる。この ADR では持たない
- **最後の活動の日を時刻・送り元つきで持つ**: 調べるときに便利。休眠の判定は日で足り、利用者の動きを細かく残すことになる。却下
- **`request_lines` のソース全体を時の単位にする**: ほかのクエリも hourly にそろう。土台 (`source_multi_user`) の範囲で、0087 の約束 (異なりの列は日の単位) とも絡む。却下。この 2 本だけを時の部品にする
- **A・B を日の頭から日の単位で流す (最初は daily だけ)**: 実装が小さい (0087 と同じ流し方)。critical・high が最大で 1 日遅れ、読む量は 1 日分〜約 2 日分で時の単位より多い。却下
- **監査の行を `filter` で絞って安く読む**: Insights はスキャン量で課金し、`filter` は読む量を減らさない。却下。別のロググループを勧める
- **登録の集中を固定の 10 分の枠で数える**: クエリだけで済む。境目で集中が割れる (30 秒の 4 件が 2 件と 2 件になる)。却下。1 分の箱と滑る窓
- **登録の集中を ja4 で束ねる**: 3 節のとおり見送り。将来の案として残す
- **登録の集中を endpoint_abuse で見る**: 既にある。endpoint_abuse は「分散した集中」(全 IP の和と異なり IP の数) を見る作りで、1 つの送り元の少ない件数 (3 件) は平常帯の p99 に埋もれる。却下

## 結果 (良い点・引き受けるコスト)

- 良い点: 背景の 2 つ (退会済みのアカウントの利用、同じ送り元からの登録の集中) が、アプリが行を出していれば critical・high で、時の単位で (最大で約 2 時間の遅れで) 届く
- **アプリの変更が無ければ、背景の乗っ取りで出るのは `signup_burst` (パスで数える形) だけ**。再設定の API の経路が auth の行を書かず、actor に `state` も無いので、S も R も出ない。
  D も導入から `dormant_days` が過ぎるまでは分からない。乗っ取りそのものを見るには、1 節のアプリの変更 (`state=` を全経路で、token を出す全経路の auth の行) が前提
- 良い点: 再設定・休眠・認証の行なしの復帰は単独では鳴らさず、数を日の値に残すので、実データを見て組み合わせを決め直せる
- 良い点: 時の単位で続きから読むので、日の頭から読み直す形より読む量が少ない。監査の行を別のロググループに出せば、さらに小さい
- 引き受けるコスト: アプリの変更が要る (`state=` を全経路で、認証を拒んだ利用者にも。token を出す全経路の auth の行。`signup` の行)。arata の設定を先に直す順番の手間
- 引き受けるコスト: `request_lines` のソースに、クエリが 1 本 (A。パスで数えるなら B も) 増える。この 2 本だけが時の部品で、ほかのクエリと読み方が違う (設計書に書く)
- 引き受けるコスト: `user_last_seen` が利用者の数だけ大きくなる
- 引き受けるコスト: 導入から `dormant_days` (雛形 90 日) の間は D が「分からない」で、**R+D と N+D+X は出ない** (R+X と S は出る)。`user_last_seen` は raw や過ぎた日の部品から作り直せないので、さかのぼってためることもできない。
  雛形の値を 30 日などに短くしないのは、月に 1 度ほど使う正規の利用者が休眠に入り、その人たちの正規の再設定 (1 日 10 件台) が R+D の high になるため。休眠の長さの散らばりは `user_last_seen` がたまってから見直す
- 引き受けるコスト: アプリが `states` の状態の利用者にも通す作りなら、critical の誤報が出る (`ignore_states` に移す手間)
- 引き受けるコスト: `state` の付いた要求を 0071・0089・0094 の利用者の数から外す (それらの数がわずかに変わる)

## 実装の順番

段ごとに PR を分ける。

1. **`signup_burst` のパスで数える形 (B) と、クエリごとの時の部品の仕組み** (5 節)。アプリの変更なしに、背景の「30 秒に 4 件の登録」を拾える。いちばん早く効く
2. **行の拡張 (`state`・`via`・`signup`。1 節) と `user_inactive_access` の S**。アプリが `state` を出せば critical が届く。signup の行で数える `signup_burst` (A の上) もこの段
3. **`user_last_seen` (4 節) と R・N・D・X**。D は導入から `dormant_days` の後に働き始める

## 手間の見積もり

- 行の拡張 (`state`・`via` の 7 つ・`signup`。設定・`config check`・値の規則・緩い形の数・日の値・doctor・ファズ・文書): 2 日
- クエリ A・B を時の部品として続きから読む仕組み (クエリごとの位置、取得の回と hourly との組み合わせ、シミュレーターでの同値の確かめ): 3 日
- `user_last_seen` (表・schema の版・保持・rebuild の引き継ぎ・始まりの日): 1 日
- 2 つのチェック・playbook 2 つ・threats の確かめ・ゴールデン: 3 日
- 合計 約 9 日

## 未確認の点 (実装の前に sandbox で)

- 1 段目で `via=reset` の要求だけの時刻・送り元を取る `fields` の条件の書き方 (0087 の未確認の点と同じ。`coalesce` も)
- A の行の上限: 1 時間に活動する利用者の数 (アプリごと)。上限に当たる時がある日の、`user_last_seen` への影響の大きさ
- `max_duration` を小さくしたとき (5s)、監査の行がまとめて出るアプリで、余白の中で始まった要求の数が 0 に近いこと (行の時刻の幅)
- `state=` を出すアプリの、`state` の付いた要求の 1 日の数と、通った・拒まれたの内訳 (critical の誤報の見込み)
- `inactive_signals` の組ごとの 1 日の数 (R・N+D などの組み合わせを決め直す材料)

## 追記

- 2026-12-04 (1 節の表への追補): auth の `via` の数える key に `signup` (登録の直後に token を出した) と `confirm` (メールの確認で token を出した) を足し、7 つから **9 つ** (`password`・`remember`・`otp`・`oauth`・`app`・`reset`・`signup`・`confirm`・`other`) にする。形で受けて Go の側で寄せる作りは変えない。新しい ADR は作らない (値を足すだけで、決定の形は変わらない)
- 2026-12-04 (2 段目の後半の実装での追補): `unknown_state` の行 (medium) は ack を許さない (snooze・resolve だけ)。片付けの表の規則 (ack を許すのは、同じ Key のまま重い重大度で観測されうる行だけ。ack 中に出直すのは重大度が上がったときだけ) に合わせた。`unknown_state` は上がらないので、ack するとその日の要求が増えても出直さない。片付けは `states` か `ignore_states` に書いてから resolve する。S の拒まれた分 (medium) は通った要求で critical に上がるので、ack できるまま。新しい ADR は作らない (片付けの表の既存の規則を当てただけ)
- 2026-12-04 (3 段目の前半の実装での追補): 4 節の表 `user_last_seen` に `prev_date` (last_date の前の活動の日) を足す。時ごとに「前の状態で判定 → 進める」と、同じ日の 2 つ目の時では last_date がその日になっていて、その日より前の日を返せないため。読み残した前の日を後で読んだときは last_date を戻さず、その日より前と分かる日が無ければ「分からない」にする (休眠と取り違えない向き)。判定に使う前の日は、時を読んだときに部分の行へ書き添え、日の値を作り直しても変わらないようにする。5 節の A の形は、2 段目の stats で `earliest`・`latest` が使えない (`min`・`max` は数でない値で null) ことに合わせ、送り元を軸に入れ (時, 送り元, 利用者, …) とし、最初の時刻は 1 段目の `min(@timestamp)` (ミリ秒) の `min` で取る。並べ替えは印のある要求 (state・登録) の数の多い順。始まりの日はソースごとに `meta` に置く。決定の形は変わらないので新しい ADR は作らない
- 2026-12-05 (3 段目の後半の実装での追補): R・N は収集の側で A の部分の行から、X はチェックの側で決める。X の材料 (怪しい IP の一覧・クラウドの範囲・signup_burst) は収集の後に変わるので、評価のたびに引けば日の値を作り直さずに済む。そのため 2 節の `inactive_signals` の key は R・N・D の組だけにし、X を足した組の数は coverage.notes に出す。「`reset_window` の中で 2 つ以上の id を再設定した送り元」は A の行にしか無いので、収集が日の値に出す。5 節の A に成功の auth の相手・手段 (`a_akind`・`a_aid`・`a_avia`) と最後の要求の分 (`max(rl_first)`) を足す。行の中の要求の時刻は最初と最後しか無いので、R は見落とさない向きに取る (R だけでは報告しない)。N は `user_last_seen` の日の単位で決め、`return_gap` は日の単位にする。読んだ行の中で登録された ID は、記録が無くても D・N にしない。7 節の案の `suspect_ip_list.reasons` は 1 段の `suspect_ip_reasons` にし、`cloud_ranges` とともに既定を持たない (雛形が書く)。3 節の data に、作った ID ごとの同じ日の登録の後の最初の利用の送り元 (`first_use`。`same_ip` 付き) を足す。決定の形は変わらないので新しい ADR は作らない
- 2026-12-17 (ADR 0131): 利用者の ID と IP の組を持つ日の値 (`inactive_first`・`inactive_signal_ips` など) は、`metrics` と raw でなく期限のある表 `user_ip_metrics` に置く。名前・key・判定は変えない。組の無い日は X を「分からない」として注記と警告を出す
