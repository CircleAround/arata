# 0148. ログイン・登録が止まったことを知らせる (`login_signup_stop`)

- 日付: 2026-12-24
- 状態: 採用 (2027-01-02。段 1 (値を残すだけ) から。判定は段 2 で、貯めた値を見てから)
- 関係する判断: ADR 0014 (暗黙の既定を持たない)・0065 と 0101 (時の部品・15 分の部品)・0082 (hourly の重大度の下限)・0098 (クエリ A・B)・0109 と 0136 (`source_volume_drop`)・
  0112 と 0145 (入口の束の拒否・5xx)・0140 (`login_ids`)・0147 (前の日も評価する)・0162 (`source_hour_gap`。部品ごとの要求の数)

例の値はすべて架空 (ソースは `prod-app`、利用者は `user:42`、送り元は `203.0.113.x`)。

## 背景

利用者のアプリでログインや登録が止まる (成功が 0 になる、急に減る) と、利用者は入れず、登録もできない。今は人が毎時に見張っている。これを hourly の run で知らせたい。
今のチェックは、どれもこの形を見ない。

| 今のチェック | 見るもの | 止まりを見落とす理由 |
|---|---|---|
| `endpoint_error_spike` (0145)・`endpoint_denied_spike` (0112) | 入口の 5xx・4xx の増え | 失敗が記録に出ない止まり (画面の不具合でボタンが動かない、外部の認証から戻らない、手前で切れる) では増えない |
| `source_volume_drop` (0109) | ソースの日の行の数の減り | 日の単位。ほかの要求が流れていれば、ログインだけの停止では減らない |
| `signup_burst`・`login_waf_risk` など | 成功の増え・怪しい成功 | 減るほうを見ない |

### 既に読んでいる行から取れる物 (2026-12-24 の main のコードで確かめた)

| 値 | 取れるか | どこから |
|---|---|---|
| ログインの成功 (時ごと・手段ごと) | **取れる** | クエリ A (`user_activity`) の部品の行。成功の auth の相手 (`a_akind`・`a_aid`)・手段 (`a_avia`)・送り元・件数を持つ。`request_lines` で、`user_state` と auth の種類・ID を読むソースだけ (`activityAuth`) |
| 登録の成功 (signup の行) | **取れる** | 同じクエリ A の行の、作った ID (`a_sid`) と方法 (`signup_via`)。日の値 `signup_via_hour` もあるが、方法の無い登録を数えず、読んだ時の 0 も残さない |
| 登録の成功 (パスとステータス) | **取れる** | クエリ B (`signup_paths`) の (1 分, 送り元) の行。方法は分からない |
| ログインした利用者の活動の量 | 下限なら取れる | クエリ A の利用者の行の件数。行の上限 (10,000) に当たると、ふつうの利用者の行から落ちる |
| ログインの失敗 (時ごと) | **A からは取れない** | A は `success` の auth だけを取り出す。`auth_failures` は日の値。`sign_in_failures_hourly` は `collect: hourly` のソースだけで、`request_lines` には書けない |
| 入口の束の 4xx・5xx | 束を書いていれば取れる | 0112・0145 の窓の値 (`endpoint_denied_window`・`endpoint_error_window`)。ログインの失敗そのものではない |
| ALB・nginx のログだけのソースのログインの成功 | **取れない** | B は、登録の成功と、束の 4xx・5xx だけを残す |

部品は 3 日で消えるので、平常帯の材料には、時ごとの数を日の値として残す必要がある。

## 決定

### 1. 数える物と材料 (Logs Insights の読みも権限も増やさない)

クエリの文は 1 文字も変えない。A・B の部品の行から、Go で次の日の値を作る。

| 日の値 | key | 値 |
|---|---|---|
| `login_ok_part` | `<手段>\|<部品の始まり HH:MM>\|<部品の分 60 か 15>` | ログインに成功した異なる (利用者, 送り元) の組の数 |
| `signup_ok_part` | 同じ | 作られた異なる ID の数 (B のソースは成功の要求の数) |

- **読み終えた部品ごとに、全体の行 (手段 `*`) を 0 でも必ず書く**。「読んで 0」と「まだ読んでいない」を分けるため。手段ごとの行は 1 以上のときだけ書き、`*` があって手段の行が無ければ 0 と読む。手段の無い成功は `-`
- 組の数で数えるのは、1 つの監視用の利用者や道具がログインを繰り返しても、止まりを隠さないため
- 送り元が読めない成功も数える (送り元は `-`)。IP の取り出し方が変わっただけで 0 にしない。再設定 (`via=reset`) と代わりの操作 (`by`) は今の A と同じく数えない
- **時刻は部品の始まりで決める** (行の中の時刻では決めない)。部品の行は読んだ後に変わらないので、回す間隔を変えても (毎時・数時間まとめて・同じ時を 2 度) 同じ値になる。
  境目をまたぐ要求は、最初の行のある部品に 1 度だけ入る。異なりは部品の中で数えるので、15 分の部品の和は 1 時間の部品の値より多くなりうる (定義は同じで、刻みが違うだけ)
- **行の上限 (10,000) で切れた部品には、印の行 (key `!|<HH:MM>|<分>`、値 1) を足す**。数は下限としてそのまま残す。
  A も B も、ログイン・登録の成功の行をほかの行より先に並べる。ほかの行が残っていれば、落ちたのはほかの行だけで数は正しいので、印を付けない (並べ方が変わればテストが落ちる)。
  手段の名前は `[a-z_]` だけなので `*`・`-`・`!` と重ならない。読む側は、印の行を数に足さない 1 つの関数 (`ReadOKParts`) を使う
- **利用者の活動の量は、ここでは残さない**。段 2 の知らせに添えるときは、0162 の `activity_part_requests` (同じクエリ A の部品ごとの、利用者の番号のある要求の数) を読む。同じ値を 2 度残さないため。
  0162 は切れた部品の数を書かないので、その時刻は「活動は分からない」と添える。活動の数は知らせに添えるだけなので、欠けても判定には影響しない。段 1 は 0162 に依存しない
- 数だけを持ち、利用者の ID と IP は残さない (0131 の期限の対象にならない)
- A・B を流していないソースを書いたら `config check` で誤りにする。黙ってクエリを 1 本増やさないため (0140 と同じ)

### 2. 平常の作り方

部品ごとに、平常の数 `base` を次の 2 つの**小さいほう**とする。どちらも読み終えた部品だけで取る。

- 同じ時刻の、直近 `baseline_days` (14) 日の中央値。7 点に満たなければ判定しない
- 同じ曜日・同じ時刻の、前の `weekday_weeks` (4) 週の中央値。2 点に満たなければ使わない

時刻と曜日の波はこれで入る (UTC で数えても、夏時間の無い地域では同じ曜日・同じ時刻がそろう。夏時間のある地域では、切り替えの後の 1〜2 週は 1 時間ずれる)。

- **学習**: 値を書き始めて 7 日は判定しない。7 日から 14 日までは曜日の波が入らず、休みの日に鳴りうるので、data に `weekday: false` を残す
- 止まったと判定した部品は平常に入れない。入れない部品が半分以上になったら入れる (0112 と同じ。新しい平常に追いつく)
- **休日・祝日**: 既定では平日として比べる。`holidays` に日付を書いた日は、`base` を「上の値」と「直近 4 週の日曜の同じ時刻の中央値」の小さいほうにする。祝日の一覧は持たず、取りにも行かない (0014)。
  盆や年末年始など、アプリごとの休みも書ける。**判定は止めない**。比べる相手を下げるだけなので、その日に本当に止まれば知らせる

### 3. 判定: 少ない時刻は、足してから比べる

最後に読み終えた部品で終わる窓を、**平常の合計 `E` が下限に届くまで前に延ばす** (最長 `max_window`、24h)。その窓の成功の数 `n` と比べる。

| 判定 | 条件 | 重大度 |
|---|---|---|
| 止まった (`stop`) | `E` ≥ `min_expected` (20) の窓で、`n` ≤ `stop_ratio` (0.05) × `E` | **high** |
| 急に減った (`drop`) | `E` ≥ `drop_min_expected` (100) の窓で、`n` ≤ `drop_ratio` (0.3) × `E` | medium。3 時間 (`drop_high_after`) 続けば **high** |

- 深夜を判定から外さず、窓を延ばす。平常が 1 時間に 4 人の時刻なら 5 時間分を足して比べる。誤報を抑える代わりに、気づくのが遅れる (5 節)
- 途中に読んでいない部品がある窓は使わない。`max_window` でも `E` が届かないソース・手段は「少なくて判定できない」と `coverage.notes` に出す (黙って見ていないことにしない)
- 15 分の部品のソースは、窓を 15 分ずつ延ばす。短い再起動で鳴らさないよう、窓は `min_window` (30m) 以上にする
- 系列は、ソースごとの全体と、**手段ごと** (`password`・`google` など)。1 つの手段だけの停止は、全体では薄まって見えない。全体も当たったら 1 つにまとめ、手段は data に並べる
- 下限の根拠 (成功がばらばらに起きる = ポアソン分布と仮定した計算。1 系列を毎時に 1 年見たときの誤報の数):

| `stop` の下限 `E` | 実際が平常どおり | 実際が平常の半分 (祝日など) | 実際が平常の 3 割 |
|---|---|---|---|
| 5 | 59 回 | 719 回 | 1,950 回 |
| 10 | 0.4 回 | 59 回 | 436 回 |
| **20** | **0.0004 回** | **4.4 回** | 152 回 |
| 30 | ほぼ 0 | 0.04 回 | 11 回 |

  表の右の 2 列は、1 年ずっとその状態だった場合の数で、祝日が年に 20 日なら約 18 分の 1 になる。実際の数はまとまって動くので、これより多い。**値は 6 節の手順で、実際の数から決め直す**

### 4. 知らせ方

- event 型、hourly・fast・daily。`min_severity` を書いたプロファイルには event 型しか入れられない (0082)。hourly の下限は high なので、**毎時に届くのは high だけ**で、medium は daily で届く
- 評価する日は `hourlyDates` (0147)。run が飛んでも、前の日の止まりを次の run が知らせる。既に戻った止まりも知らせ、`recovered: true` を添える
- Key は `<ソース>:<login か signup>:<手段か *>|<最初に当たった部品の始まり>`。続く間は still_open で、鳴り続けない。当たった部品の間が 2 時間以内なら同じ止まり、それより空けば別の Key にする
  (日を Key にすると、同じ日の 2 度目の止まりが知らされない)。日をまたぐ止まりは、始まりまで遡って同じ Key にする
- data: 窓の始まりと終わり、`n`、`E`、比、最後に平常だった部品、手段ごとの数、利用者の活動の比 (0162 の `activity_part_requests` から。無い時刻は「活動は分からない」)、分かれば同じ窓の束の 4xx・5xx の数
- 見出しで 2 つを分ける。重大度は変えない:
  - 利用者の活動はある: 「ログインだけが止まった」
  - 活動も無い: 「ログインも利用者の活動も無い (アプリ全体の停止か、ログが届いていない)」
- **`source_volume_drop` との重なり**: ログが止まると、このチェックが数時間のうちに、`source_volume_drop` が次の daily に、それぞれ知らせる。どちらも消さない。
  ログの停止とアプリの停止は、この材料では見分けられず、片方に任せると本物を遅らせるため。playbook に、両方出たらまずログの出力を見ると書く
- ソースの問い合わせの失敗 (`coverage.sources_failed`) では部品が読まれないので、このチェックは鳴らない。今までどおり失敗として届く

**下げる・外す条件と、それでも本物を知らせる理由**

| 条件 | 本当に止まったとき |
|---|---|
| 少ない時刻は 1 時間で判定しない | 窓を延ばして知らせる。朝に平常が増えれば、短い窓で早く当たる |
| `drop` は medium | 3 時間続けば high。5% 以下になれば `stop` の high。1 つの手段だけの停止は、手段の系列が high |
| `holidays` の日は比べる相手を下げる | 判定は続く。日曜の量でも足りなければ窓を延ばす |
| 学習の 7 日は判定しない | **知らせない**。人の見張りを続ける (7 節) |
| `max_window` でも足りない系列は判定しない | **知らせない**。`coverage.notes` に毎回出す。人の見張りか、外からの試しのログインで補う |
| 行の上限に当たった部品 (印 `!`。数は下限) | 下げない。`truncated: true` を添えてそのまま知らせる |

### 5. 気づくまでの遅れ

部品 `[P, P + 長さ)` は、終わりから `ingest_delay` (既定 5 分) と `request.max_duration` (既定 60 秒) が過ぎた後の run が読む。評価は同じ run の中で行う。
見本の定時は、1 時間の部品なら毎時 25 分、15 分の部品なら 10・25・40・55 分。

止まった時刻を含む部品には、止まる前の成功が残るので、ふつうは**その次の部品から**数えて当たる。

| 形 | 窓 | 最長の遅れ (これに、定時の遅れと run の長さが加わる) |
|---|---|---|
| 1 時間の部品 (`hourly`) | 1 時間 (平常 20 人/時 以上) | 60 + 60 + 25 分 = **約 2 時間 25 分** (最短は約 1 時間 25 分) |
| 1 時間の部品、少ない時刻 | k 時間 | 約 (k + 1) 時間 25 分。平常 4 人/時 なら約 6 時間 25 分 |
| 15 分の部品 (`parts: 15m` と `fast`) | 30 分 (平常 40 人/時 以上) | 15 + 30 + 10 分 = **約 55 分** |
| 15 分の部品 | 1 時間 (平常 20 人/時 以上) | 15 + 60 + 10 分 = 約 1 時間 25 分 |

- 定時の遅れは、0082 の実測で 3〜19 分、0147 では 1 時間以上のこともある。定時が 1 回飛べば、間隔の分 (1 時間か 15 分) 延びる
- `medium` の `drop` は次の daily まで届かない (最長で約 1 日)。3 時間続いて high になれば、最長で約 4 時間 25 分
- 15 分の部品は、定時の回数が増えるため、監査の実行の場所を移すまで入れない (「決めたこと」の 2)
- **人の見張りとの差**: 例えば 30 分ごとに次を見る人の見張りなら、日中のログインの停止に 20〜50 分ほどで気づく (直近 20 分が 0 になるまでの 20 分と、次の回までの最長 30 分)。
  - 登録の成功が 120 分 0 (日中は 60 分 0)
  - 外部の認証の開始が 5 回以上あって、戻りが 0
  - ログインの成功が、直近 20 分で前の時間帯の 1/3 未満 (前が 20 分あたり 9 以上のとき)。日中は 20 分 0 でも
  - ログイン・登録の POST が、手前の WAF で止められた数の急な増え
- この見張りと比べると、1 時間の部品では**最長で 1 時間半以上遅い**。15 分の部品でも、最長では 5〜35 分ほど遅い。
  登録は 60 分・120 分の 0 で見るので、登録の少ないアプリでは差がさらに開き、arata では判定できないこともある (3 節)。
  外部の認証の戻りと WAF で止められた数は、この ADR では見ない (「後の段」)。**1 時間の部品のままでは、この見張りの代わりにならない**

### 6. 誤報の見積もり (依頼者が流す)

下の SQL は、同じ判定 (1 時間の部品、全体の系列) を過去の日に当て、知らせになった一続きを並べる。ストアの `audit.sqlite` の**写し**に、読み取り専用で流す。出力は時刻と数だけで、利用者の ID と IP は出ない。

```bash
# 写しは利用者の ID と IP を含むので、自分だけが読めるディレクトリに置き、終わったら消す (S3 ストアなら、取り出した audit.sqlite から)
dir=$(mktemp -d)
sqlite3 'file:audit.sqlite?mode=ro' ".backup '$dir/estimate.sqlite'"
sqlite3 "file:$dir/estimate.sqlite?mode=ro" < estimate.sql
```

1. 1 つ目の表で、`unjudged` (少なくて判定できない時) と、窓の長さの分布を見る
2. 2 つ目の表の行を、実際の障害・メンテナンスの記録と突き合わせる。**記録に無い行が誤報**、**記録にあるのに無い行が見落とし**
3. `min_expected` を 10・20・30、`stop_ratio` を 0・0.05・0.1 に変えて流し直し (`drop` は `drop_min_expected`・`drop_ratio`)、見落としを増やさずに誤報が月に 1 件以下になる値を選ぶ

材料の限り:

- ログインは `login_ids` から数える。`login_waf_risk` を有効にしたソースにだけあり、`retention.user_ip_days` (既定 15 日) で消える。**既定のままでは 7 日ほどしか判定できず、曜日の波も確かめられない**
- 登録は `signup_via_hour` から数えるので長く遡れるが、方法の無い登録は入らない。B で数えるソースは、時ごとの値が無いので見積もれない
- 祝日の設定、手段ごとの系列、止まった時を平常から外すことは入れていない
- そのため、7 節の段 1 (値を残すだけ) を先に入れ、貯めた値で同じ手順を流して決める。`stop` は 2 週間ほど、`drop` は 4 週以上貯めてから。
  学習に 7 日使うので、2 週間なら判定できるのは後ろの 7 日ほどになる

段 1 の値で流すときは、SQL の `d` と `c` の 2 つの表を次に置き換える (ほかは同じ。`login_ids` も期限も要らない)。

```sql
CREATE TEMP TABLE d AS
  SELECT source, substr(metric, 1, instr(metric, '_ok_part') - 1) AS kind, date FROM metrics
   WHERE metric IN ('login_ok_part', 'signup_ok_part') AND key LIKE '*|%|60' GROUP BY 1, 2, 3 HAVING count(*) = 24;
CREATE TEMP TABLE c AS
  SELECT source, substr(metric, 1, instr(metric, '_ok_part') - 1) AS kind, CAST(strftime('%s', date) AS INTEGER) / 3600 + CAST(substr(key, 3, 2) AS INTEGER) AS h, value AS n
    FROM metrics WHERE metric IN ('login_ok_part', 'signup_ok_part') AND key LIKE '*|%|60';
```

<details>
<summary>estimate.sql</summary>

```sql
-- 値を変えて流し直す
CREATE TEMP TABLE p AS SELECT 20 AS min_expected, 0.05 AS stop_ratio, 100 AS drop_min_expected, 0.3 AS drop_ratio,
  24 AS max_hours, 14 AS baseline_days, 7 AS min_points, 4 AS weeks, 2 AS min_week_points;
-- 全部の時を読み終えた日だけ (login_ids の上限に当たった日は、遅い時の分が落ちているので外す)
CREATE TEMP TABLE d AS
  SELECT source, 'login' AS kind, date FROM metrics m WHERE metric = 'login_hours' AND value >= 24
    AND EXISTS (SELECT 1 FROM user_ip_metrics r WHERE r.metric = 'user_ip_recorded' AND r."from" = 'http_user_activity' AND r.source = m.source AND r.date = m.date)
    AND NOT EXISTS (SELECT 1 FROM metrics x WHERE x.metric = 'login_ids_dropped' AND x.value > 0 AND x.source = m.source AND x.date = m.date)
  UNION ALL
  SELECT source, 'signup', date FROM metrics WHERE metric = 'signup_hours' AND value >= 24;
-- 時ごとの成功の数 (h は UNIX 時刻 / 3600)
CREATE TEMP TABLE c AS
  SELECT source, 'login' AS kind, CAST(substr(r, instr(r, '|') + 1) AS INTEGER) / 3600 AS h, count(DISTINCT substr(key, 1, length(key) - length(r)) || substr(r, 1, instr(r, '|'))) AS n
    FROM (SELECT source, key, substr(key, instr(key, '|') + 1) AS r FROM user_ip_metrics WHERE metric = 'login_ids') GROUP BY 1, 2, 3
  UNION ALL
  SELECT source, 'signup', CAST(strftime('%s', date) AS INTEGER) / 3600 + CAST(substr(key, -2) AS INTEGER), sum(value)
    FROM metrics WHERE metric = 'signup_via_hour' GROUP BY 1, 2, 3;
CREATE TEMP TABLE v AS
  WITH RECURSIVE hh(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM hh WHERE i < 23)
  SELECT d.source, d.kind, CAST(strftime('%s', d.date) AS INTEGER) / 3600 + i AS h, 0.0 AS n FROM d, hh;
CREATE INDEX temp.vi ON v(source, kind, h);
CREATE INDEX temp.ci ON c(source, kind, h);
UPDATE v SET n = coalesce((SELECT c.n FROM c WHERE c.source = v.source AND c.kind = v.kind AND c.h = v.h), 0);
-- 平常: 同じ時の直近 14 日の中央値 (m14) と、同じ曜日・同じ時の 4 週の中央値 (mw) の小さいほう
CREATE TEMP TABLE pts AS
  WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM s WHERE i < 60)
  SELECT v.source, v.kind, v.h, 'd' AS g, b.n FROM p JOIN s ON i <= p.baseline_days CROSS JOIN v
    JOIN v b ON b.source = v.source AND b.kind = v.kind AND b.h = v.h - 24 * i
  UNION ALL
  SELECT v.source, v.kind, v.h, 'w', b.n FROM p JOIN s ON i <= p.weeks CROSS JOIN v
    JOIN v b ON b.source = v.source AND b.kind = v.kind AND b.h = v.h - 168 * i;
CREATE TEMP TABLE med AS
  SELECT source, kind, h, g, max(k) AS k, avg(n) FILTER (WHERE i IN ((k + 1) / 2, (k + 2) / 2)) AS m FROM (
    SELECT *, row_number() OVER (PARTITION BY source, kind, h, g ORDER BY n) AS i, count(*) OVER (PARTITION BY source, kind, h, g) AS k FROM pts)
  GROUP BY 1, 2, 3, 4;
CREATE INDEX temp.mi ON med(source, kind, h, g);
CREATE TEMP TABLE e AS
  SELECT v.source, v.kind, v.h, v.n, CASE WHEN w.k >= p.min_week_points THEN min(a.m, w.m) ELSE a.m END AS base
    FROM p CROSS JOIN v JOIN med a ON a.source = v.source AND a.kind = v.kind AND a.h = v.h AND a.g = 'd' AND a.k >= p.min_points
    LEFT JOIN med w ON w.source = v.source AND w.kind = v.kind AND w.h = v.h AND w.g = 'w';
-- 時 h で終わる窓を、平常の合計が下限に届くまで前に延ばす (途中に読んでいない時があれば、その窓は使わない)
CREATE TEMP TABLE q AS
  SELECT source, kind, h, n, base, sum(n) OVER o AS cn, sum(base) OVER o AS cx, h - row_number() OVER o AS isl
    FROM e WINDOW o AS (PARTITION BY source, kind ORDER BY h);
CREATE INDEX temp.qi ON q(source, kind, h);
CREATE TEMP TABLE w AS
  SELECT a.source, a.kind, a.h, a.h - b.h + 1 AS k, a.cn - b.cn + b.n AS n, a.cx - b.cx + b.base AS x
    FROM p CROSS JOIN q a JOIN q b ON b.source = a.source AND b.kind = a.kind AND b.h BETWEEN a.h - p.max_hours + 1 AND a.h AND b.isl = a.isl;
CREATE TEMP TABLE hit AS
  SELECT w.source, w.kind, w.h, 'stop' AS what, min(k) AS k, n, x FROM w, p WHERE x >= min_expected GROUP BY 1, 2, 3 HAVING n <= stop_ratio * x
  UNION ALL
  SELECT w.source, w.kind, w.h, 'drop', min(k), n, x FROM w, p WHERE x >= drop_min_expected GROUP BY 1, 2, 3 HAVING n <= drop_ratio * x;
.headers on
.mode column
-- 1. 判定できた時の数と、窓の長さ (unjudged は、窓を最長まで延ばしても平常の合計が下限に届かない時)
SELECT e.source, e.kind, count(*) AS hours, sum(j.k IS NULL) AS unjudged, sum(j.k = 1) AS win_1h, sum(j.k BETWEEN 2 AND 6) AS win_2_6h, sum(j.k > 6) AS win_7h_over
  FROM e LEFT JOIN (SELECT source, kind, h, min(k) AS k FROM w, p WHERE x >= min_expected GROUP BY 1, 2, 3) j
    ON j.source = e.source AND j.kind = e.kind AND j.h = e.h GROUP BY 1, 2;
-- 2. 知らせになる一続き (UTC)。間が 2 時間以内なら 1 つ
SELECT source, kind, what, datetime(min(h - k + 1) * 3600, 'unixepoch') AS start_utc, datetime((max(h) + 1) * 3600, 'unixepoch') AS end_utc,
       count(*) AS hit_hours, max(k) AS max_win, min(n) AS min_n, round(max(x), 1) AS max_expected
  FROM (SELECT *, sum(gap) OVER (PARTITION BY source, kind, what ORDER BY h) AS run FROM (
    SELECT *, coalesce(h - lag(h) OVER (PARTITION BY source, kind, what ORDER BY h) > 3, 1) AS gap FROM hit))
 GROUP BY source, kind, what, run ORDER BY start_utc, kind, what;
```

</details>

架空の値で作った 56 日分のストア (昼に 3 時間、夜に 7 時間の停止を入れたもの) 3 つで動きを確かめた。ログインの 2 つの停止はどれも出て、ほかの行は出なかった。
登録も同じ昼の 3 時間止めたが、平常が 1 時間に数件なので出なかった (4 節の「足りない系列」の例)。

### 7. 入れる順

1. **段 1: 値を残すだけ** (`login_ok_part`・`signup_ok_part`。知らせない)。1 時間の部品のまま。人の見張りは続ける
2. **段 2 の stop**: 段 1 の値を 2 週間ほど貯め、6 節の SQL で値を決めて有効にする。平常の合計 20 以上で 5% 以下という条件は、曜日の波の影響が小さいので、4 週を待たない
3. **段 2 の drop**: 4 週以上貯め、曜日の平常がそろってから値を決めて有効にする。年末年始のように平常と違う期間を平常にどう扱うか (`holidays` に書く、平常から外すなど) も、この前に決める
4. 人の見張りと並べて動かし、両方の気づきを比べる。人の見張りをやめるかは、見落としが無いこと、15 分の部品にしたこと、遅れを受け入れられることがそろってから決める

### 8. 設定

段 1 で足すのは日の値 2 つと `login_sources`・`signup_sources`・`judge` だけ。`judge` は `false` だけを受け、ほかの項目は段 2 で足すまで置かない (書いても効かない項目を作らない)。段 1 ではチェックとして登録しないので、プロファイルの `checks` にも書かない。値は、A・B を読む回 (`user_inactive_access`・`signup_burst` などを入れたプロファイル) が残す。
下は段 2 までの形の案。

```yaml
checks:
  login_signup_stop:
    login_sources: [prod-app]      # クエリ A を流し、auth の行を読むソース。空なら動かない
    signup_sources: [prod-app]     # 登録を数えるソース (signup の行か、signup_burst のパス)
    judge: false                   # false なら値を残すだけ。段 1 はここまで
    baseline_days: 14
    min_baseline_points: 7
    weekday_weeks: 4
    min_weekday_points: 2
    min_expected: 20
    stop_ratio: 0.05
    drop_min_expected: 100
    drop_ratio: 0.3
    drop_high_after: 3h
    min_window: 30m
    max_window: 24h
    holidays:                      # 任意。日曜の量とも比べる日
      utc_offset: '+09:00'
      dates: ['2027-01-01']
```

暗黙の既定を持たない (0014)。`login_sources` と `signup_sources` が空なら動かない。雛形は空で書き、`config init --diff` で見えるようにする。
段 2 では、`hourly` か `fast` のプロファイルの `checks` にも書く (書かなければ daily でだけ届く)。

## 検討した選択肢

- **専用のクエリを足す**: **読みが増える** (ソースの範囲をもう 1 回読む)。A と B で足りる。却下
- **クエリ B に、ログインの成功の行を足す** (ALB・nginx だけのソース用): 読む量は増えないが、結果の行が増え、上限で登録や拒否の行を落としうる。画面のログインは、成功も失敗も 302 や 200 で返すアプリがあり、ステータスだけでは成功と言えない。別の ADR に送る
- **CloudWatch の指標 (ALB の要求の数など) で見る**: 指標は無料でも、読むのに `cloudwatch:GetMetricData` が要る。0136 でロールの雛形に入ったが、更新していないロールでは**権限が増える**。パスごとの数も無く、ログインだけの停止は見えない。却下
- **`IncomingLogEvents` の時の値で、ログの停止とアプリの停止を分ける**: 見分けには効くが、同じく更新していないロールで**権限が増える**。後の段の候補にする。採っても、重大度は下げず添えるだけにする
- **0 件が N 時間続いたら知らせる (平常と比べない)**: 深夜に毎晩鳴るか、昼に遅れる。却下
- **少ない時刻は判定しない**: 深夜の本物の停止を朝まで見落とす。窓を延ばす形にした
- **平常を直近 14 日の最小にする**: 過去に 1 度でも 0 の時があると、二度と鳴らない。中央値にした
- **利用者の活動も減っていたら重大度を下げる**: 休日とアプリ全体の停止が同じ形に見え、いちばん重い停止を下げてしまう。見出しに添えるだけにした
- **state 型 (戻ったら resolved)**: 戻ったことも分かるが、`min_severity` のある hourly に入れられず、run が飛んだ間に戻った止まりを知らせられない。却下
- **`source_volume_drop` を時の単位にする**: ソース全体の量なので、ログインだけの停止は見えない

## 結果

- 良い点: 失敗が記録に出ない止まりも、成功の数から分かる。1 つの手段だけの停止も分かる
- 良い点: Logs Insights の読みも、権限も、クエリの字数も増えない
- 引き受けるコスト: 1 時間の部品では、30 分ごとの人の見張りより遅い (5 節)。早めるには `parts: 15m` と `fast` が要る (クエリの本数は増えるが、読む量はほとんど増えない。0101)
- 引き受けるコスト: 成功の少ないアプリ・手段は判定できない。ALB・nginx だけのソースではログインを見られない
- 引き受けるコスト: 3 割より多く残る減り (例: 半分になる) は、1 つの手段が止まった形でなければ知らせない (祝日や曜日の揺れと見分けられない)
- 引き受けるコスト: ログの形が変わって auth の行が読めなくなったときも「止まった」と出る (見えなくなったこと自体は知らせる値打ちがある。playbook に見分け方を書く)
- 引き受けるコスト: `ingest_delay` より遅れて届いた行は数えないので (0065)、ログの配信が大きく遅れると誤報になる
- 引き受けるコスト: `request.auth` や `request.signup` を書き足した直後は、書き足す前に読んだ部品 (長くて 3 日分) が 0 で残りうる (部品の行だけでは「読んでいない」と見分けられない)。平常は中央値なので、数日の 0 では動かない
- 引き受けるコスト: 日の値が、ソースと手段ごとに 1 日 24 行 (15 分の部品なら 96 行) まで増える

## 決めたこと (2027-01-02)

1. 段 1 (値を残すだけ) から始める。有効にするのは `stop` (2 週間ほど貯めた後) と `drop` (4 週以上貯めた後) に分ける
2. 段 1 は 1 時間の部品のまま。15 分の部品は、監査の実行の場所を移すまで入れない (定時の回数が増えるため)。人の見張りをやめる条件の 1 つに残す
3. `drop` は medium で、3 時間続けば high

## 後の段 (今は作らない)

- **外部の認証の開始はあるのに、戻りが 0**: 成功の数だけでは、使う人の少ない手段で気づくのが遅い。戻りの成功はクエリ A の手段ごとの成功で分かるが、開始は今の行に無い
  (A は利用者か成功の auth・登録などのある要求だけ、B は登録の成功と束の 4xx・5xx だけ、`signup_waf` は設定した入口だけを残す)。`signup_waf` に開始と戻りの入口の印を足せば取れる (`login_waf_risk.waf_paths` と同じ作り。文は長くなるが、読む量は増えない)
- **ログイン・登録の POST が、手前の WAF で止められた数の増え**: `waf_collateral` (0142) の `endpoints` に入口を書けば、止めた数は時ごとに残り (`waf_collateral_endpoint`)、固定の数 (`min_count`。入口とラベルに共通) を超えれば今でも知らせられる。
  平常と比べた増えは見ない。`waf_rule_shift` (0141) は平常と比べるが、ルールごとの数で、入口では分けられない。残っている時の値を平常と比べる判定を足せば、読みを増やさずに拾える

## 未確認

- 実際の数での誤報と見落とし (6 節を依頼者が流す)
