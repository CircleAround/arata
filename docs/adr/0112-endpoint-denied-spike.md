# 0112. 入口の束ごとの拒否の急増を、件数と異なる送り元の数で、時間帯ごとの平常帯と比べて見る (`endpoint_denied_spike`)。登録のパスのクエリ B (ADR 0098) に列を足して部品で続きから読み、15 分の `fast` に入れられる形にする

- 日付: 2026-12-08
- 状態: 提案
- 関係する判断: ADR 0014 (暗黙の既定を持たない)・0028 と 0031 (Insights の読み取り量・クエリをまとめる)・0030 (`endpoint_abuse`)・0046 (ALB のアクセスログ)・
  0054 (機械が読む出力)・0065 (時の部品)・0066 (時間帯ごとの平常帯の速報)・0071 と 0087 (`user_denied`)・0090 (収集した日だけで平常帯を取る)・
  0098 (クエリ B `signup_paths`)・0101 (15 分の部品と `fast`)・0103 (finding の一生)・0106 (クエリに列を足して合図を増やす)

例の値はすべて架空 (ソースは `prod-nginx-access`・`prod-alb-access`・`prod-app`、パスは `/users/sign_in`・`/api/v1/**`、送り元は `203.0.113.x`・`198.51.100.x`)。

## 背景

### 起きたこと (特定できない形にしたもの)

- ある攻撃で、送り元の IP を次々に替え、1 つの送り元からは少しずつ、ログイン・登録・パスワードの再設定・アプリの API に要求が来た。アプリは 400・401・403・422 で拒み続けた
- arata は気づけなかった。今のチェックは、拒否を **IP ごと**か**利用者ごと**にしか数えていない
  - `probe_paths`・`rate_limited_ip`・`login_bruteforce`: 送り元の IP ごと。1 つの IP からは少ないので閾値に届かない
  - `user_denied` (ADR 0071): ログインした利用者ごと。ログインの前の入口 (ログイン・登録・再設定) の拒否は actor の行が無いので入らない
  - `sign_in_failure_spike` (ADR 0066): ソースごとに IP をまたいで足すが、ログインのパスと失敗のステータスだけ。登録・再設定・API は見ない
  - `endpoint_abuse` (ADR 0030): 画面ごとの異なり IP の集中を見るが、日の判定で重大度は medium まで、平常帯は 1 日の全部の時間幅の p99
- 入口ごとに「拒んだ数」を束ねて数え、ふだんの同じ時間帯と比べる物が無い
- ソース全体の 4xx は使わない。巡回・探りの 404 で日ごとに大きく揺れ、入口への攻撃が埋もれる (オーナーの判断)

### 今の仕組みの事実 (2026-12-08 の main で読んだもの)

- クエリ B (`signup_paths`。ADR 0098 の 5 節) は、`http_access` を出すソース (ALB・nginx・`request_lines`) なら書けて、`collect: hourly` の有無によらず**部品として続きから読む** (`internal/collect/cwlogs/signup.go`。
  部品の長さはソースの `parts` で 1 時間か 15 分。ADR 0101 の 1 節)。行は `(1 分, 送り元)` の件数。`signup_burst.path_sources` に書いたソースだけで流れる
- `http_lines` (解釈率 + `probe_paths`) と `http_hits` (`sign_in_failures`・`probe_hits`・`rate_limited`) は、`collect: hourly` を書いたソースだけ時の部品で読み、ほかは日の頭から読み直す。
  `request_lines` のソースには `collect: hourly` を書けない (`internal/config/collect_hourly.go`)
- 部品が行の上限 (10,000) に当たると、`AGGREGATE_TRUNCATED` を残して少なめに数える (`partHour`)。A (`user_activity`) は印のある行を先に並べ (`sort a_mark desc`)、落ちるのを印の無い行にしている
- ALB のアクセスログは、CloudWatch Logs への配信 (plain) を `alb_access` で読む (ADR 0046 の c1)。S3 を直接読むソースは無い (0046 の a は「次の段」のまま)。
  `alb_access` の `status` は ALB の応答のステータス (`elb_status_code`) で、ターゲットのステータスは取り出していない
- 時ごとの値を平常帯のために長く残す仕組みは `metrics_hourly` (ADR 0064・0066 の `sign_in_failures_hourly`)。部品の行は確定した日から `retention.metric_parts` (既定 3 日) で消える

## 決定

### 1. 新しいチェック `endpoint_denied_spike` (`endpoint_abuse` の拡張にしない)

- 設定に書いた**入口の束** (`groups`。ログイン・登録・再設定・アプリの API・決済など) ごとに、拒否のステータスの**件数**と**異なる送り元の数**を数え、ふだんの同じ時間帯と比べる
- event 型 (ADR 0005)。daily と `fast` (ADR 0101) の両方に入れられる。新しい playbook (`docs/ai/playbooks/endpoint_denied_spike.md`) を書く (ADR 0025)
- 決定: 新しいチェックにする。却下した案と理由:
  - **`endpoint_abuse` の拡張 (画面の `statuses` に拒否を書く・理由を足す)**: 採らない
    - `endpoint_abuse` は「拒否か通ったか」を問わない集中を見るチェックで、重大度は medium まで、「事実の報告で遮断の提案ではない」と決めている (ADR 0030)。拒否の急増で high を出すと、採用済みの意味が変わる
    - 平常帯が「1 日の全部の時間幅の p99」で、時間帯の差を均す。夜の急増を見落とし、昼の山で鳴る (ADR 0066 の背景と同じ理由)
    - クエリの軸が `(10 分, IP, UA)` で、UA の分だけ行が増える。拒否の数には UA が要らない
    - 片付け (ack・snooze) はチェックの単位で効く。登録の集中 (確認・保留の運用) と入口への拒否の急増 (攻撃の進み) は、片付けの判断が違う
  - **`sign_in_failure_spike` (ADR 0066) を束に広げる**: 採らない。Key が `<ソース>|<日>` で、束を足すと Key と意味が変わる (互換を壊す)。材料が `http_hits` (`collect: hourly` のソースだけ) で、
    `request_lines` を読めない。ただし**平常帯の形 (同じ時の最大) と `metrics_hourly` に時の値を残す作りは 0066 から借りる** (3 節)
  - **ソース全体の 4xx を数える**: 採らない (背景)。404 が日ごとに大きく揺れる
  - **IP ごと・利用者ごとのチェックの閾値を下げる**: 採らない。1 つの送り元から 1〜数件の形は、どこまで下げても正規の失敗と見分けられない
- 束ごとの拒否の数を見る点で、0066 の `sign_in_failure_spike` とログインの束が重なる (8 節)

### 2. 読み方: クエリ B に列を足し、部品で続きから読む (読み取り量を増やさない作り)

- 決定: **クエリ B (`signup_paths`) に、束の拒否の行を足す**。名前は変えない (`metric_parts` の (source, query, 部品) の鍵を保つ)。B は「要求の行を (1 分, 送り元) で数える部品のクエリ」になり、
  `signup_burst.path_sources` か `endpoint_denied_spike.sources` のどちらかに書いたソースで流れる
  ```
  <段 0 の要求の行 (http_access と同じ取り出し)>
  | filter (<登録の成功の条件。今の B>) or (status in [<statuses>] and (<束 1 の glob と methods> or <束 2 …>))
  | parse path /^(?<ep_1>\/)<束 1 の glob の正規表現>$/      (束ごとに 1 本。一致したときだけ "/" を捕獲する。ADR 0031 の endpoint の印と同じ)
  | fields if(<登録の成功の条件>, 1, 0) as s_mark
  | stats count(*) as n by bin(1m) as t, ip, status, s_mark, ep_1, ep_2, …  [, method (束に methods があるとき)]
  | sort s_mark desc, n desc | limit 10000
  ```
  - 登録の行 (`s_mark = 1`) を先に並べる。上限に当たったとき落ちるのは束の拒否の行で、`signup_burst` (high) の材料を守る (A の `a_mark` と同じ考え)
  - 束の判定 (どの束か、methods) は Go でもう一度行う。束が重なるパスは**設定の順で最初の束**に入れる (二重に数えない)。glob は `endpoint_abuse`・`signup_burst` と同じ全体一致 (`*`・`**`・`:id`、大小文字を問わない。ADR 0106 の追記)
  - 異なる送り元の数は、窓の中の (1 分, 送り元) の行の送り元の和集合で数える (正確。Insights の `count_distinct` は概数で、部品をまたいで足せないので使わない)
- **読み取り量**:
  - `signup_burst` をパスで数えているソース (B が既に流れている): **増えない**。filter と group by を広げるだけで、Insights の費用はスキャン量で決まる (ADR 0028・0031)
  - それ以外のソース: B の 1 本が増え、**1 日に 1 日分 + 余白** (部品は同じ時間を 2 度読まない。15 分の部品で余白 60 秒なら約 7%) を読む。
    例 (架空の量): 1 日 4 GB の ALB のログで、1 日約 4.3 GB、30 日で約 128 GB、東京の単価 (0.0076 USD/GB) で月に約 1 USD。1 日 1 GB のアプリのログなら月に約 0.25 USD
  - doctor の `cost` の行に、B が増えたソースを `endpoint_denied_cost` として別に出す (実装の段)
- **行の数**: 束の拒否の行は (1 分, 送り元, ステータス, 印) ごと。ふだんは 15 分の部品で数十〜数百行の見込み (推測。6 節で実データを見る)。
  送り元を替える攻撃では送り元の数だけ増える (15 分に 3,000 の送り元なら約 3,000 行)。上限に当たった部品は、件数も送り元の数も**少なめ (下限)** になる。
  下限が閾値を超えれば鳴るので、上限は見落としの向きにだけ効く。日の値 `endpoint_denied_truncated` と finding の data に残す
- 却下した読み方:
  - **`http_hits` に列を足す**: `collect: hourly` のソースでは読む量が増えないが、`request_lines` を読めず、hourly でないソースでは部品にならない (fast に入れられない)。
    IP ごとの行が `login_bruteforce`・`probe_hits`・`rate_limited` と上限を共有し、当たると 3 つの集計がまとめて `truncated` になる (ADR 0031 のコスト)。採らない
  - **`http_lines` に束の印を足し、件数を `(時, status, 印)` で数える**: 行は少ないが、送り元の数が取れない (取るなら `count_distinct` の概数で、ステータスをまたいで足せない)。採らない
  - **束ごと・ソースごとに専用のクエリを足す**: B が既に流れるソースでも読む量が倍になる。B の無いソースでは、B に足すのと同じ量になる。採らない

### 3. ALB のアクセスログ

- **CloudWatch Logs への配信 (`alb_access`) なら、同じ B で取れる**。ただし ALB の `status` は ALB の応答なので、**WAF が BLOCK した 403 と、ALB 自身が返した 400 (形の崩れた要求) を含む**。
  「アプリが拒んだ」数にするため、`alb_access` の parse でターゲットのステータス (`target_status_code`) を名前付きで取り出し (`app_status`)、このチェックでは
  `app_status` を使い、`-` (ターゲットに届いていない) の行は数えない。名前付きの捕獲を 1 つ足すだけで、解釈率と既存の集計は変わらない (シミュレーターのゴールデンで確かめる)
  - WAF の BLOCK の急増は `waf_block_trend` と `waf_label_spike` が見る。このチェックは「WAF を越えてアプリまで届いた拒否」を見る (ADR 0066 の「壁を越えたもの」と同じ考え)
- **S3 にしか無い ALB のログは、今は取れない。段を分ける**: S3 を直接読むソース (ADR 0046 の a) ができてから、そのソースの日の集計にこのチェックの値を足す。
  0046 の a は「どのファイルまで読んだか」の位置を持たず日を読み直す作りなので、その段では daily だけ (fast には入れない)。15 分で読むなら位置を持つ作りが要り、別の ADR で決める
- **同じ要求を 2 つのソースで数えない**: ALB と nginx (またはアプリのログ) は同じ要求を見る。系列は (ソース, 束) ごとにし、ソースをまたいで足さない (ADR 0031 の別件と同じ理由)。
  雛形と playbook は「束ごとに 1 つのソース」を勧める (ステータスとパスの取れるアプリのログがあればそれ、無ければ ALB)。両方を書いた利用者には、同じ出来事が 2 つの finding になる (`related` で指し合う)

### 4. 判定

#### 系列と値

- 系列は (ソース, 束)。値は 2 つ: 件数 `n` (束の拒否の要求の数) と送り元の数 `s` (異なる送り元の IP の数)
- 窓は **15 分の格子の上の 60 分の滑る窓** (ADR 0101 の 2 節と同じ。格子は使っている部品の最も短い長さ。1 時間の部品のソースでは正時の 1 時間)。daily も同じ窓の集まりで判定する (0103 の 5 節)
- `allowlist` の `source_ips` の送り元は数えない (`signup_burst` と同じ)。`shared_sources` (ADR 0094) は 1 つの送り元として数える

#### 平常帯 (時間帯ごと)

- 決定: **時間帯ごと**にする。`B_n(h)` は同じ UTC の時 h の、直近 `baseline_days` (既定 14) 日の時の値の**最大**、`B_s(h)` は送り元の数の同じ最大。正時をまたぐ窓は、またいだ 2 つの時の大きいほうと比べる
  (ADR 0066 の 2 節・0106 の 6 節と同じ)
  - 日ごとにしない理由: 日の平常帯は昼と夜を均す。15 分〜60 分の窓と比べる値にならない
  - 中央値でなく最大にする理由: 1 つの時に 14 点しかなく、中央値とばらつきは荒い。最大との比は「この 2 週間のこの時間帯で一度も無かった量」と説明でき、誤りが少ない (見落とした分は 5 節の日の判定が拾う)
  - 曜日は分けない (14 点が 2 点になる)。最大は週末と平日の両方を含むので、曜日の差の大きいアプリでも鳴りすぎない向き
- 平常帯の日数は、そのソースの B を読んだ日 (部品のある日) だけで数える (ADR 0090)。`min_baseline_days` (既定 7) 日にそろうまで判定しない (`coverage.notes` に残りの日数)
- 時の値は `metrics_hourly` に残す (部品は 3 日で消えるため。ADR 0066 の `sign_in_failures_hourly` と同じ)。4 つの時の部品から時の値を作り直すので、15 分の部品でも 1 時間の部品でも同じ値

#### 重大度

| 重大度 | 条件 (窓の値。すべて) | 理由 (`reasons`) |
|---|---|---|
| medium | `n ≥ min_count` (既定 50) かつ `n ≥ band_factor` (既定 3) × max(`B_n`, 1) | `volume` |
| high | medium の条件に加え、`s ≥ min_sources` (既定 20) かつ `s ≥ sources_factor` (既定 3) × max(`B_s`, 1) | `volume`・`many_sources` |

- 決定: **送り元の数が同時に増えたときだけ high** (IP を替える形)。件数だけの増加は、正規の不具合 (リリースの後の 422 の増加、トークンの期限切れの一斉の 401) でも起きるので medium に留める。
  件数がふだんでも送り元だけが増える形は、正規の利用者の増加と見分けにくいので鳴らさない
- 窓の中で 1 つの送り元からの最大の件数 (`max_per_source`) と、送り元あたりの件数 (`n / s`) を data に添える (根拠。判定には使わない)。替える形では `n / s` が 1〜数件になる
- `fast` (`min_severity: high`) では high の窓だけを記録する (ADR 0082 の 1 節のまま)。medium は daily が新規として報告する
- 既定値は暫定。6 節の実データで決め直してから雛形に書く

#### 日の判定 (ゆっくり続く形)

- 1 つの窓では平常帯の 3 倍に届かず、1 日じゅう少しずつ続く形を拾うため、日の合計も見る: その日の `n` の合計が `min_day_count` (既定 300) 以上かつ、
  直近 `baseline_days` 日の日の合計の**中央値** × `day_factor` (既定 2) を超えたら **medium** (`day_total`)。日の値は 14 点あるので外れの日に強い中央値にする (ADR 0109 と同じ考え)
- daily だけで判定する (日の途中の値は fast では比べない)

#### Key・証拠・片付け (ADR 0103)

- Key は `<ソース>:<束>|<日>`。窓は始点の日に属し、超えた窓の一続きは最初に超えた窓の日の Key に入れる (0103 の 5 節)
- 証拠: 重大度・`sets.hours` (平常帯を超えた窓の始まりの時)・`sets.reasons`。件数と送り元の数は data にだけ置く (0103 の経路 b)
- 片付け: medium は同じ Key のまま high に上がりうるので ack を許す。high は snooze・resolve だけ

### 5. 日の値・時の値に残すもの (IP の一覧は残さない)

| 置き場所 | 名前 | key | 値 |
|---|---|---|---|
| `metrics_hourly` | `endpoint_denied_hourly` | `<束>` | その時の件数 |
| `metrics_hourly` | `endpoint_denied_sources_hourly` | `<束>` | その時の異なる送り元の数 |
| 日の値 | `endpoint_denied_day` | `<束>` | その日の件数 |
| 日の値 | `endpoint_denied_sources_day` | `<束>` | その日の異なる送り元の数 |
| 日の値 | `endpoint_denied_window_max` | `<束>` | その日の 60 分の窓の最大の件数 (data に始点の時刻) |
| 日の値 | `endpoint_denied_status` | `<束>\|<ステータス>` | ステータスごとの件数 |
| 日の値 | `endpoint_denied_truncated` | (なし) | 上限に当たった部品の数 |

- **IP の一覧は日の値にも時の値にも finding にも残さない** (数だけ)。送り元の IP は部品の行 (`metric_parts`、既定 3 日で消える) にだけある。調べるときは playbook のクエリで、窓に絞って Insights を引く
- finding の data: `window_start`・`window_end` (UTC)・`count`・`sources`・`band_count`・`band_sources`・`band_days`・`max_per_source`・`statuses` (ステータスごとの件数)・`truncated`・`baseline_used`
- 機械が読む出力 (report.json の finding の data) は項目を足すだけで、`schema_version` は変えない (ADR 0054)
- **playbook**: 意味・まず確かめること (同じ時の `user_denied`・`login_bruteforce`・`rate_limited_ip`・`waf_block_trend`・`signup_burst` を見る。リリースの直後の 422 か、トークンの期限切れの 401 かを先に確かめる)・
  判断の分かれ目・対処 (WAF のレートベースのルールを束のパスに絞る・Bot Control / ATP を COUNT で試す、など人が判断するもの。多数の IP の一律の拒否は勧めない)・片付けの表・調べるクエリの例
- **threats**: 背景の出来事は公開の事例ではないので載せない。実装の PR で、出典を自分で読んで確かめた公開の事例が見つかれば足し、無ければ playbook の「関連する事例」に「対応する公開の事例はまだ無い」と書く (ADR 0058)

### 6. 入れる前の確かめ (実データ)

実装の前に、利用者のログで「当たり」と「14 日の平常の外れ」を確かめる。**開発の担当は利用者の AWS に触れない。** 下のクエリを、ログの読み取りを手伝える担当に流してもらい、
**結果の数 (時ごと・束ごとの件数と送り元の数) だけ**を受け取る。結果も、束の実際のパスも、このリポジトリに書かない。

読む量: 1 本が問い合わせる期間のログ全部 (Insights の課金)。14 日分は 1 日の量 × 14 になる。先に 1 日で流して行の形を確かめる。

**Q1. 攻撃の日の当たり** (攻撃のあった日の前後 1 日。15 分ごと)

```
<そのロググループの要求の行の取り出し (nginx・ALB・アプリのログのどれか)>
| filter status in [400, 401, 403, 422]
| fields case(path like /<束 1 の正規表現>/, "<束 1>", path like /<束 2 の正規表現>/, "<束 2>", …, "") as grp      (case が使えなければ束ごとに 1 本)
| filter grp != ""
| stats count(*) as n, count_distinct(ip) as ips by bin(15m) as t, grp
| sort t asc
```

ALB では `status` を `target_status_code` にし、`-` を除く。`count_distinct` は概数でよい (形を見るため)。

**Q2. 14 日の平常** (攻撃の前の 14 日。時ごと。Q1 と同じ filter で `bin(1h)`)

見たい数 (Q2 の時ごとの表から、Go か表計算で出す):

1. 束ごとに、Q1 の攻撃の時間帯の 60 分の窓の `n` と `ips` が、4 節の medium と high の条件を満たすか (平常帯は Q2 の同じ時の最大)。満たさないなら、どの既定値なら満たすか
2. 14 日のそれぞれの日を「評価する日」とし、その前の日を平常帯にして 4 節の条件で数えたとき、medium と high が鳴る窓の数 (1 日あたり)。**high が 14 日で 0〜1 回、medium が 1 日 1 回未満**なら既定値として採る
3. 束ごとの、時の `n` の最大と中央値、`ips` の最大 (行の数の見込みと `min_count`・`min_sources` を決めるため)
4. 日の合計の 14 日の中央値と最大 (`min_day_count`・`day_factor` を決めるため)
5. ALB では、`elb_status_code` と `target_status_code` で数えた拒否の差 (WAF・ALB 自身の 403・400 の量)

結果で既定値を決め直し、この ADR の追記に「決めた値と、根拠の数の形 (どの量の利用者で何回鳴ったか。利用者を特定しない形)」を書いてから実装する。

### 7. 設定の形 (案)

```yaml
checks:
  endpoint_denied_spike:
    sources: [prod-nginx-access]        # 束ごとに 1 つのソースを勧める (3 節)
    statuses: [400, 401, 403, 422]      # 既定を持たない (ADR 0014)。雛形がこの 4 つを書く
    groups:                             # 既定を持たない。書いた束だけを数える (設定の順で最初に当たった束に入れる)
      - name: login
        paths: ['/users/sign_in', '/api/v1/sessions']
        methods: [POST]
      - name: signup
        paths: ['/users']
        methods: [POST]
      - name: password_reset
        paths: ['/users/password', '/api/v1/password_resets']
      - name: app_api
        paths: ['/api/v1/**']
      - name: payment
        paths: ['/payments/**']
    baseline_days: 14
    min_baseline_days: 7
    min_count: 50
    band_factor: 3
    min_sources: 20
    sources_factor: 3
    min_day_count: 300
    day_factor: 2
profiles:
  fast:
    checks: [..., endpoint_denied_spike]   # high (送り元の数も増えた形) だけが 15 分で届く
```

- `config check`: `statuses` は 400〜499 だけ。**404 と 429 は誤り**にする (404 は巡回・探りで揺れる。429 は `rate_limited_ip` が受け持つ)。認可の拒否を 404 で返すアプリの利用者ごとの見方は `user_denied` の `statuses` で書ける
- 束の名前は `[a-z0-9_]{1,32}`。束は 8 つまで、束ごとのパスは 10 個まで (クエリの文の長さ 10,000 文字に収める。`config check` が確かめる)
- ソースは `http_access` を出し、`ip`・`path`・`method`・`status` を取り出す形式だけ (ALB は 3 節の `app_status`)。そうでなければ `config check` の誤り
- 雛形 (`config init`) に、束を空にした形で書き出す (`config init --diff` で見える)。`groups` が空なら何もしない (B も足さない)

### 8. ほかのチェックとの関係

- `sign_in_failure_spike` (ADR 0066): ログインの束と重なる。0066 はソースの合計 (IP をまたぐ) の件数だけで、送り元の数を見ない。
  **このチェックを実データで確かめた後、0066 を置き換えるか (ログインの束で足りるか) を別の ADR で決める**。それまでは両方を入れてよく、同じ時なら `related` で指し合う
- `endpoint_abuse` (ADR 0030): 通った要求も含む集中。このチェックは拒否だけ。同じ入口に両方を書いてよい
- `user_denied` (ADR 0071): ログインした利用者ごと。このチェックはログインの前後を問わない束の合計。トークンの API の 401 は両方に出うる
- `login_bruteforce`・`rate_limited_ip`・`probe_paths`: IP ごと。このチェックの finding の data にある窓で、同じ時の IP ごとの finding を `related` で指す (送り元の IP を data に書かずに結ぶ)

## 検討した選択肢

1 節 (チェックの分け方)・2 節 (読み方)・3 節 (ALB) に、却下した案と理由を書いた。ほかに:

- **平常帯を日ごとにする**: 窓 (60 分) と比べる値にならず、夜の急増を見落とす。日ごとは 4 節の「日の判定」(ゆっくり続く形) にだけ使う
- **送り元の数を /24・/48 の束で数える**: 替える IP が同じ事業者の範囲に集まる形では束の数が少なくなり、high に届かない。IP の数で数え、束の数は後で data に添えるかを 6 節の結果で決める
- **送り元の数だけで high**: 件数がふだんどおりで送り元だけが増える形は、正規の利用者の増加 (告知の後) と見分けにくい。件数と両方にした
- **直前 6 時間の中央値とも比べる (ADR 0066 の `recent_factor`)**: 背景の攻撃は長く続いた。直前の値と比べると、続いた後の時が鳴らない。0103 で開いている間は知らせないので、要らない
- **IP の一覧を日の値に残し、`ip_list` (ADR 0069) に入れる**: 替える形の IP は 1 回ずつで、一覧の価値が低い。保存の方針 (IP の一覧を長く持たない) とも合わない。見送る

## 結果 (良い点・引き受けるコスト)

- 良い点: IP を替えて少しずつ来る入口への攻撃を、入口の束ごとに、ふだんの同じ時間帯と比べて 15 分の単位で知らせられる。送り元の数で重くするので、正規の不具合の拒否の増加は medium に留まる
- 良い点: `signup_burst` をパスで数えているソースでは、Insights の読み取り量が増えない。ALB (CloudWatch Logs)・nginx・アプリのログを同じクエリで読む
- コスト: B の無いソースでは、そのソースの 1 日分を毎日もう 1 回読む (2 節の見積もり)。B の行が増え、上限に当たると束の値が下限になる
- コスト: `alb_access` の parse に捕獲を 1 つ足す (ゴールデンの確かめが要る)。`metrics_hourly` に束ごとの 2 系列が増える
- コスト: 平常帯がそろうまで (7 日) 判定しない。過去の日を埋めるには `arata backfill` (ADR 0106) を B に広げる必要があり、その分を読む (後の段)
- S3 にしか無い ALB のログは、この ADR の範囲では見えない (3 節)

## 実装の段 (リードの OK の後)

1. 6 節の確かめ (クエリを渡し、数を受けて既定値を決め、この ADR に追記する)
2. B に列を足す・`alb_access` の `app_status`・日の値と時の値・シミュレーターのゴールデン (登録の行の値が変わらないこと)・ファズ (束の名前・パス)
3. チェック・playbook・雛形・`fast`・doctor の `endpoint_denied_cost`・`docs/design.md` と `docs/ai/index.md`
4. (後の段) S3 の ALB のソース (0046 の a) への対応・`backfill` を B に広げる・0066 の置き換えの判断

## 未確認の点 (実装の前に sandbox で)

- B の `sort s_mark desc, n desc` (2 つの並べ替えのキー) を Insights が受けるか。受けなければ `s_mark` を件数に混ぜた 1 つのキーにする
- ALB の CloudWatch Logs への配信の行で、`target_status_code` の位置が従来のログと同じか (ADR 0046 の注意点と同じく doctor の解釈率で確かめる)
- `request_lines` のソースで、拒否の要求のステータスが段 0 の行から取れるか (Devise のログの 401 と実際の応答の食い違い。ADR 0051)
