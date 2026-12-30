# 0154. `write_repeat`・`long_activity` を、送り元 (IP) の単位でも数える (`subjects`)

- 日付: 2026-12-30
- 状態: 提案

**`subjects` を書かない設定は、クエリの文も、日の値も、結果も 1 つも変わらない** (テストで固定)。

例の値はすべて架空 (利用者は `user:42`、送り元は `198.51.100.x`・`2001:db8::/32`)。

関係する箇所: ADR 0014 (暗黙の既定を持たない)・0037 と 0041 (信用できない入力)・0050 (`format: text` のソース)・0075 (`yields`)・0094 (`shared_sources`)・
0098 の 5 節 (時の部品)・0099 (クエリ A)・0131 (利用者と IP の組の保持)・0135 と 0136 (量の急落)・0151 (`write_repeat`)・0152 (`long_activity`)・0153 (名前付きの口)。

## 背景

`write_repeat` と `long_activity` は、利用者の番号 (`request.user_id` で読む `user_id`) のある要求だけを数える。次の 2 つが見えない。

- **ログインの前の口** (パスワードの再設定、問い合わせ、登録の手前): 番号が無いので、どれだけくり返しても数えない
- **利用者の番号をログに出さないアプリ**: 最初と最後の行だけを出すアプリのログでは、どちらのチェックも動かせない

送り元ごとの回数は `rate_limited_ip`・`login_bruteforce` も見るが、前者は断られた要求、後者はログインの口だけを見る。番号の無い**書き込み**のくり返しと、休みなく続く書き込みは、どれも見ていない。

## 決定

### 1. 数える単位 `subjects` (既定 `[user]`)

```yaml
checks:
  write_repeat:
    sources: [app]
    subjects: [user, ip]        # 検査の値。書かなければ [user]
    endpoints:
      - { use: payment_notify, exclude: true }
      - { use: card_register, subjects: [user], min_count: 30 }
      - { use: password_reset, subjects: [ip], min_count: 50 }
  long_activity:
    sources: [app]
    subjects: [user, ip]
    endpoints: [{ use: payment_notify, exclude: true }]
```

- 値は `user` (利用者。今まで) と `ip` (送り元)。空・知らない値・同じ値の重なりは設定の誤り
- **`ip` で数えるのは、利用者の番号の無い書き込み (POST・PUT・PATCH・DELETE) だけ**。番号のある要求は、送り元では数えない
  (同じ要求を 2 つの単位で知らせない。共有の回線にいるログイン済みの人を足し算しない)。auth・signup の行だけがある要求は、番号の無い側
- 線と重大度は、利用者の単位と同じ。**平常帯と日の値は単位ごとに別に持つ** (混ぜると、どちらかの線が甘くなる)
- `write_repeat` は、行にも `subjects` を書ける (その口だけ単位を変える。`subjects` だけの行も書ける)。検査の値に `ip` が無くても、どれかの行にあれば、
  番号の無い行を集める。**`ip` を選んでいない口は、判定しないだけでなく、IP の付いた日の値にも残さない**。`exclude` と `subjects` は同じ行に書けない
- `long_activity` の行に書けるのは `exclude` だけで、**送り元の単位にだけ効く** (利用者の単位の材料 `a_n_w` は口を持たない。ADR 0152 の 5 節)。
  `subjects` に `ip` が無いのに行を書いたら設定の誤り (書いたのに効かない、を作らない)
- `write_repeat` はステータスの無い要求 (最後の行が無い) も数える (送った回数)。`long_activity` は通った書き込み (2xx・3xx) だけ

### 2. finding と通知

- 送り元の finding は **IP をそのまま出す** (IPv6 は /64)。Key は単位の値の所が `ip:<送り元>` (例 `one_subject|app|ip:198.51.100.7|2026-10-21|POST /password`、
  `app|ip:198.51.100.7|2026-10-20T22`)。`many_subjects` は Key のソースの後に `|ip` が入る。data に `subject: ip` と `ip` を出し、`user` は出さない
- **利用者の番号と IP の組は作らない** (どの finding にも、どの日の値にも)
- 通知は `signup_burst`・`login_bruteforce` と同じ扱い (finding の `ip` をそのまま渡す)

### 3. 送り元の形と、数えない送り元

- 送り元は `netip` の正規の形。IPv4 を写した IPv6 は IPv4 に戻す。**IPv6 は /64 でまとめる** (1 つの回線が持つ範囲。アドレスを変えながらのくり返しを 1 つに数える)。
  ゾーンの付いた値・解釈できない値は数えない
- allowlist の `source_ips` の送り元は数えない。**収集の側で外す** (平常帯の値に IP を残さないので、後から外せない)。判定の側でも、IPv4 は後から足した項目を当てる
- `shared_sources` (人の多い送信元。ADR 0094) は、今の検査と同じ扱いに合わせる:
  - `write_repeat` の `one_subject`: `dest_fanout` と同じ。下限を `high_count` に上げ、medium より上げない
  - `long_activity`: `login_bruteforce` の `new_top_ip` と同じ。知らせず、数を `coverage.notes` に出す
  - `many_subjects`: 送り元を 1 つと数えるだけなので、変えない

### 4. 材料 (a): 利用者を読むソース — クエリ A の filter を広げる

- `ip` を選んだソースだけ、A の filter を `| filter ispresent(a_any) or method in ["POST","PUT","PATCH","DELETE"]` に広げる。**問い合わせは増やさない**。
  口の軸と列は `write_repeat` と共有する。A の文は上限に近いので、**条件はこれより伸ばさない**
- 足した「番号も auth・signup・罠の行も無い行」は、今までの読み手 (`user_inactive_access`・`user_multi_source`・`signup_burst`・`login_waf_risk`・`user_watch`・`trap_hit`) に
  **渡す前に外す**。番号の無い行が、今までの読み手の値を 1 つも変えないことをテストで固定する
- A の並べ替えは変えない。行の上限で切れた時は、印の無いふつうの利用者の行と、番号の無い行が、同じ順位で残りを分け合う (5 節の「切れた時」になる)
- 口の軸を持たない旧い部品 (この設定の前に読んだ時) は、送り元の単位では「読んでいない時」として扱う

### 5. 材料 (b): 利用者を読まないソース — 毎時の短い問い合わせを 1 本

`request.user_id`・`auth`・`signup`・`trap`・`suspension` のどれも書いていない `request_lines` のソースを、**利用者を読まないソース**と呼ぶ。

```yaml
sources:
  - id: app_writes
    kind: cloudwatch-logs
    log_group: prod-app
    format: request_lines
    yields: http_user_activity
    request:
      id: '\[(?P<request_id>[0-9a-f-]+)\]'
      lines:
        - { name: started, regex: 'Started (?P<method>[A-Z]+) "(?P<path>[^"]+)" for (?P<ip>\S+)' }
        - { name: completed, regex: 'Completed (?P<status>\d+)' }
checks:
  write_repeat: { sources: [app_writes], subjects: [ip] }
```

- このソースを `sources` に書いた検査は、**`subjects` (検査の値と、どの行も) が `[ip]` だけ**。`user` があれば設定の誤り (読めない単位を、黙って 0 件にしない)。
  `ip`・`method`・`path`・`status` を取り出していなければ誤り
- 問い合わせ `write_ip` を 1 本足す。書き込みのメソッドの要求だけを、時・送り元・口ごとに数える。部品の行の形は (a) と同じで、時の部品で続きから読む
  (ADR 0098 の 5 節。**毎時の実行で流れるのは 1 本**。初めての実行だけ、窓の始まりの日の頭から 1 時間に 1 本ずつ読む)
- **`sources[].yields: http_user_activity`**: このソースが出すのは、番号の無い書き込みの集計だけ。`http_access` を出さないので、形式の集計 (解釈率) も、
  ソースを自動で拾う検査 (`sources` を書かなければ `http_access` のソース全部、の検査) の問い合わせも流れない。位置も追いつきも使わない (`format: text` のソースと同じ扱い)
  - 書けるのは `request_lines` の、利用者を読まないソースだけ。ほかの形式・利用者を読むソースでは設定の誤り
  - **ソースは「何を出せるか」だけを書く。どのソースを読むかは、検査の `sources` が決める**。取り違えないよう、`arata config show endpoints` に
    検査ごとの「読むソースと、そのソースが出す種類」を出す (`check_sources`。自動で選ばれたかも)
  - 書かなければ、今までどおり `http_access` も出す (すでに読んでいるソースに、そのまま `subjects: [ip]` を足せる)
- 1 つのロググループを、`format: text` のソース (`log_hygiene` 用) と、この `request_lines` のソースの 2 つで書ける

### 6. 日の値と保持

From は `http_user_activity`。`<送り元>` は 3 節の形。

| 名前 | key | 置き場 |
|---|---|---|
| `write_repeat_ip_peak`・`_subjects`・`_floor`・`_hours_read`・`_dropped` | 利用者の単位の同じ名前の値と同じ形 (**IP は無い**) | 日の値 (平常帯) |
| `write_repeat_ip_hour` | `<送り元>\|<時>\|<n・paths・s4・s5>\|<口>` | 期限のある表 |
| `long_activity_ip_hour` | `<送り元>\|<時>` | 期限のある表 |
| `long_activity_ip_hours_read`・`_dropped` | 利用者の単位と同じ形 | 日の値 |

- **平常帯の値に IP を残さない**。線に届きうる (送り元, 口, 時) の組と、稼働した (送り元, 時) の組だけを、期限のある表 (`retention.user_ip_days`。ADR 0131) に置く
- `long_activity` が連続の始まりをさかのぼるのは、送り元の単位では **7 日まで** (IP の付いた値は期限で消えるので、利用者の単位の 31 日より短い)。
  これより長い連続は始まりを切り、Key が日ごとに変わる (ADR 0152 の 3 節と同じ)。外す口に書くか、allowlist に書く

### 7. 量の急落 (`source_volume_drop`) との関係

- `yields: http_user_activity` のソースは、日の行の数を残さない。`source_volume_drop` が見るソースなら、CloudWatch の `IncomingLogEvents` で量を見る (ADR 0136。`format: text` のソースと同じ)
- **同じロググループ (同じリージョン) を `IncomingLogEvents` で見るソースが 2 つ以上あれば、指標を読むのも知らせるのも、設定の順で最初の 1 つだけ**。
  残りは `arata config check` に「<ソース> と同じロググループなので、そちらで見る」と出し、run は `coverage.notes` に出す。同じ急落を 2 件にしない
- 日の行の数が残る形式のソースの扱いは変えない

### 8. 限界 (playbook と coverage に書く)

- **`yields: http_user_activity` のソースは、解釈率を測らない**。ログの形が変わって行が読めなくなると、エラーにならず 0 件に見える。形は `arata doctor` で確かめる
  (`match_rate`・`requests` の行)。ログが届かなくなったことは、7 節の量の急落で見る
- **ログの源ごとにメソッドの見え方が違う**。フォームの `_method` で PUT・DELETE を送るアプリは、手前のログ (WAF・ロードバランサー) では POST に見え、アプリのログでは
  書き換えた後のメソッドに見える。口の定義は、読むソースのログで見えるメソッドに合わせる
- 番号のある要求は送り元では数えない。ログインした後に 1 つの送り元から多くのアカウントで書き込む形は、利用者の単位と `user_multi_source` の側
- 外のサービスからの通知の受け口 (webhook) は、番号が無く、決まった送り元から多く届く。`exclude` の行に書くまで鳴る
- 行の上限で切れた時は、番号の無い行も残りを分け合う (4 節)。切れた時は「分からない」として注記する (ADR 0151・0152 と同じ)
- **最後の行 (ステータス) の出ない書き込み**は、`write_repeat` では送った回数に入り、`long_activity` (通った書き込み) には入らない。
  経路の無い要求で、最初の行だけが出て、例外の行も出ないアプリがある
- **`request_id` が要求ごとに違わない行** (例: 固定の `0`) は、要求に分けられない。`request.id` の正規表現に当たらなければ数えず、当たれば別々の要求が 1 つにまとまる
- 設定に書く前に読んだ時は数えていない (読み直さない)

## 検討した選択肢

- **IP を HMAC にして残す**: 却下。(1) 対処 (WAF で止める、`source_ips`・`shared_sources` に書く) に IP そのものが要り、finding から戻せない値では手が打てない。
  (2) IPv4 の空間は小さく、鍵が漏れれば総当たりで戻る。守りの強さは鍵の管理しだいで、その鍵を置く場所が新しく要る (arata は秘密を持たない)。
  (3) `signup_burst`・`login_bruteforce`・`probe_paths` は IP をそのまま出していて、そろえないと通知と片付けの扱いが 2 通りになる。
  (4) allowlist の範囲 (CIDR) と比べられなくなる。代わりに、平常帯には残さず、線に届きうる組だけを期限のある表に置く
- **番号のある要求も送り元で数える**: 学校や会場の回線にいるログイン済みの人を足し算して鳴る。同じ要求を 2 つの単位で知らせる。却下
- **新しいチェックに分ける** (`write_repeat_ip` など): 線・平常帯の作り方・片付けが同じで、設定と文書が 2 倍になる。却下 (単位を 1 つの項目にする)
- **(b) のソースに、検査の名前を書く** (`sources[].for: write_repeat`): ソースが検査を知る向きになり、どのソースを読むかを 2 か所で決めることになる。却下 (`yields` で出す種類だけを書く)
- **(b) のソースでも形式の集計を流す**: 解釈率は測れるが、毎時の問い合わせが増え、`http_access` を自動で拾う検査が動き出す。却下 (`yields` を書かなければ、今までどおり流れる)
- **A の filter に口の条件も足す**: 文が上限を超える。却下 (口は、読んだ後に当てる)
- **IPv6 をアドレスごとに数える**: 1 つの回線がアドレスを変えるだけで線をくぐれる。却下 (/64)
- **同じロググループの 2 つのソースの両方で量を知らせる**: 同じ急落が 2 件になる。却下

## 結果 (良い点・引き受けるコスト)

- ログインの前の口と、利用者の番号を出さないアプリで、書き込みのくり返しと、休みなく続く書き込みが見える
- 引き受けるコスト: (a) は問い合わせを増やさないが、A の読む行が増える (番号の無い書き込みの行)。(b) は 1 時間に 1 本の短い問い合わせが増える。
  IP の付いた日の値が、期限のある表に増える。8 節の限界
- A の文は上限に近い。文の中で長いのは、口の軸を作る `replace` の重ね (数字を消す 10 段) と、項目ごとの `parse`。次に条件を足すときは、ここを短くする手を先に確かめる
- 確かめたこと: 収集・日の値・判定は、偽の Insights (`cwlogstest`) と固定の値のテストで確かめた。収集から finding までを engine を通して確かめた。
  送り元の値と口を読む所はファズで確かめた (ADR 0041)
