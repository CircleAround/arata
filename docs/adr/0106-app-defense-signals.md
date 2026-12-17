# 0106. アプリと WAF に入る新しい守り (罠・凍結・WAF の ATP と ACFP のラベル) を読んで合図にし、`signup_burst` を送り元の束・JA4・登録の方法で強める。4 つを 1 本にし、罠を最初の段、ラベルの件数の記録をできるだけ早い段にする

- 日付: 2026-12-07
- 状態: 採用

例の値はすべて架空 (利用者は `user:42`、送り元は `203.0.113.x`・`198.51.100.x`・`2001:db8::/48`、パスは `/users`・`/login`、罠の名前は `fake_admin`、JA4 は `t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb`)。

関係する箇所: ADR 0014 (暗黙の既定を持たない)・0023 と 0070 (WAF の修正提案と目印のルール)・0037 と 0041 (信用できない入力とファズ)・0051 と 0052 (request_lines、アプリの行)・
0065 (時の部品)・0066 (時間帯ごとの平常帯)・0067 (WAF のクエリの組み方)・0068 (片付けの守り)・0090 (平常帯は収集した日だけ)・0094 と 0095 (送り元の素性)・
0098 (`user_inactive_access`・`signup_burst`・signup の行・クエリ A)・0099 (`user_multi_source`)・0100 (`client_mismatch`、JA4)。
並行して書かれている 0101 (15 分の実行)・0105 (`passed_exempt`) は、この文書を書いた時点で案。0103 (finding の一生) の証拠の形 (`sev`・`sets`・`levels`) に合わせた。合わせ方は 6 節。

## 背景

- 新規の利用者の大量登録 (自動化された登録) と、アカウントの乗っ取りへの守りが、アプリと WAF の両方に入る。どちらも「止める」より先に「印を付ける・記録する」形で入る
  - **WAF**: AWS のマネージドのルールグループ ATP (ログイン。`AWSManagedRulesATPRuleSet`) と ACFP (アカウントの作成。`AWSManagedRulesACFPRuleSet`) を **Count** で入れ、付いたラベルを見る
  - **アプリの罠**: ふつうの利用者が触らない入口 (隠したフォームの項目、使われないパス、API、ID) に当たった要求を、監査の行 `trap` に出す。設定によって、当たった利用者を凍結する (lock) か、記録だけにする (record)
  - **アプリの凍結**: 担当 (admin)・API の鍵 (api_key)・罠 (system) による凍結と解除を、監査の行 `suspension` に出す。凍結された利用者の要求には、actor の行に `state=suspended` が付く (ADR 0098 の 1 節)
- 優先は大量登録、次が乗っ取り。arata の今の材料は `signup_burst` (同じ IP の滑る窓) だけで、IP を散らす手口・同じ道具の束・登録の経路の偏りは見えない
- 守りを入れた側が知りたいのは「守りが当たっているか、いつもより多いか、当たった相手がその後どう動いたか」。止めるかどうかは人が決める (arata は読み取り専用。ADR 0001)

### 公式文書で確かめたこと (2026-12-07 に読んだ)

| 項目 | 内容 | 出典 |
|---|---|---|
| ATP のラベル | 名前空間は `awswaf:managed:aws:atp:`。ルールごとに 2 つ (意味のラベルとルール名のラベル。例 `awswaf:managed:aws:atp:signal:missing_credential` と `awswaf:managed:aws:atp:SignalMissingCredential`)。action の無いラベルもある (`aggregate:volumetric:ip:medium`・`:low`、`signal:credential_compromised`、`aggregate:volumetric:session:token_reuse:ip`、`aggregate:attribute:suspicious_tls_fingerprint` (CloudFront だけ)) | [1] |
| ATP の応答の検査 | ログインの応答を見るルール (`VolumetricIpFailedLoginResponseHigh` など) とラベル (`aggregate:volumetric:ip:failed_login_response:{high,medium,low}`・`successful_login_response:…`、session も同じ) は **CloudFront に付けた WebACL だけ** | [1] |
| ACFP のラベル | 名前空間は `awswaf:managed:aws:acfp:`。例 `risk_score:{high,medium,low}`・`risk_score:evaluation_failed`・`risk_score:contributor:…`・`signal:credential_compromised`・`signal:missing_credential`・`signal:automated_browser`・`signal:browser_inconsistency`・`signal:client:human_interactivity:{low,medium,high,insufficient_data}`・`signal:form_detected`・`aggregate:volumetric:ip:creation:{high,medium,low}`・`aggregate:volumetric:session:creation:{…}`・`aggregate:attribute:username_traversal:creation:{…}`・`aggregate:volumetric:phone_number:{…}`・`aggregate:volumetric:address:{…}`・`aggregate:volumetric:session:creation:token_reuse:ip`。ルール名のラベル (`…:acfp:RiskScoreHigh` など) も付く。1 つの要求に複数のラベルが付きうる。全部は `DescribeManagedRuleGroup` の `AvailableLabels` | [2] |
| ACFP の応答の検査 | `aggregate:volumetric:ip:successful_creation_response:{…}`・`failed_creation_response:{…}` (session も) は **CloudFront に付けた WebACL だけ** | [2] [3] |
| ACFP の 2 つのパス | 登録のページのパス (registration page path) は **GET の text/html** だけを検査し、`AllRequests` が token の無い要求に Challenge をかける (ラベルは付けない)。アカウントの作成のパス (account creation path) は **POST**。「注記の無いルールは両方のパスへの要求を検査する」。パスは大小文字を問わない前方一致 | [3] |
| token のラベル | `awswaf:managed:token:{accepted,rejected,absent}` (rejected には `:not_solved` などの下位)、`awswaf:managed:token:id:<識別子>`・`awswaf:managed:token:fingerprint:<識別子>`。CAPTCHA は `awswaf:managed:captcha:` | [1] [2] |
| アプリ (モバイル) | `SignalClientHumanInteractivityAbsentLow` はアプリの統合の SDK が入っているときだけ評価する。モバイルの SDK (iOS 13 以降・Android 6 以降) は token を扱えるが、使うには AWS への問い合わせが要る。Challenge と CAPTCHA は HTTPS のブラウザの安全な文脈でだけ動く | [4] [5] [6] |
| Count とラベル | Count は止めず、規則のラベルを付けて後ろのルールに渡せる (ADR 0070 で確かめたとおり) | [6] |
| ログの `labels` | 「要求に付いたラベル。評価に使ったルールが付けたもの。最初の 100 個を記録する」。例は `"labels": [ { "name": "value" } ]` の形。**Count のルールが付けたラベルがこの項目に載ると明言した文と例は見つからなかった** (実運用のログで確かめた。下の表) | [7] [8] |
| JA4 | `ja4Fingerprint` は CloudFront・ALB・Envoy の ELB だけ (ADR 0100 のとおり) | [7] |
| 版 | 文書は最新の静的な版を書く。版ごとの違いは変更履歴と `DescribeManagedRuleGroup` | [2] |

[1] https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-atp.html
[2] https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-acfp.html
[3] https://docs.aws.amazon.com/waf/latest/developerguide/waf-acfp-rg-using.html
[4] https://docs.aws.amazon.com/waf/latest/developerguide/waf-acfp-with-tokens.html
[5] https://docs.aws.amazon.com/waf/latest/developerguide/waf-mobile-sdk.html
[6] https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-action.html
[7] https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html
[8] https://docs.aws.amazon.com/waf/latest/developerguide/logging-examples.html

### 実運用のログで確かめたこと (2026-12-07)

ATP と ACFP を Count で入れて動いている環境の WAF のログで、載っているかの有無と名前の形だけを確かめた (件数は書かない)。

- **Count のルールグループが付けたラベルは、ログの `labels` に載る**。終わりの action は `ALLOW` のままで、ラベルだけが付く
- 見えた名前 (どれも `awswaf:managed:aws:` の後ろ):
  - 登録: `acfp:signal:registration_page`・`acfp:signal:creation_page`・`acfp:signal:missing_credential`・`acfp:risk_score:high`・`acfp:risk_score:contributor:ip_reputation:low`・`…:medium`・`acfp:signal:client:human_interactivity:insufficient_data`・`acfp:aggregate:volumetric:session:creation:low`
  - ログイン: `atp:signal:missing_credential`・`atp:signal:credential_compromised`・`atp:aggregate:volumetric:session:creation:low`
- `acfp:signal:registration_page` と `acfp:signal:creation_page` は、上の公式文書の一覧に無かったが付いている。登録のページ (GET) と作成のパス (POST) の要求を見分ける印に使える (3 節)
- `signal:missing_credential` は、ルールグループの設定にある利用者名・パスワードの項目の名前が実際のフォームと合っていないときに付く。多ければ、資格の検査 (`signal:credential_compromised` など) が効いていない合図 (3 節の「守りの設定のずれ」)
- ただし、**設定の項目の名前がフォームと合っていても、`signal:missing_credential` は多く付いていた**。理由の一部は、Rails などのメソッドの上書き (`_method=put`): ログイン中のアカウントの編集が WAF からは作成のパスへの POST に見え、編集のフォームにはパスワードの欄が無い。
  ほかに、ソーシャルの登録の続きのように、パスワードの無い送信もある見込み

### 今の仕組みの事実 (コードで確かめた)

- WAF のログのラベルは、**どのクエリも読んでいない**。`internal/checks/waf_labels.go` (ADR 0070) は waf-config のスナップショット (設定) から「後ろのルールが使うラベルを付ける COUNT のルール」を見分けるだけで、ログの `labels` は見ない。
  0070 は「ログの `labels` を Insights で数える」を、クエリが 1 本増えるとして見送った
- `internal/checks/waf_block_trend.go` は BLOCK のルール (`waf_block`) と BLOCK の上位の IP の新顔を見る (low)。Count のルールは数えない。ATP と ACFP を Count で入れている間は何も出さない
- wafv2 の 1 本目のクエリ (`wafLines`。解釈率 + (日, WebACL, ルール, action) の件数) は全行を読む。行は数十で、列を足しても行は増えない。
  `collect: hourly` のソースでは時の部品として読む (ADR 0065)
- `signup_burst` は IP ごとの滑る窓だけ。材料は B (パスで数える。(1 分, IP)) か A の登録の行 (時, 送り元, 利用者, …)。どちらも分の時刻と IP を持つ (ADR 0098 の 5 節)
- **過去の日を埋め直す仕組みは、特定のクエリについては無い**。`arata init --window` は全ソース・全クエリを日ごとに読み直すが、新しく見つけた主体を `baseline` にするので、動いているストアに流すと new_principal を黙らせる (使えない)。
  時の部品で続きから読むクエリ (`readPartHours`) は窓の頭の日から読むだけで、`client_mix` (ADR 0100) は init でも collect でも流さない。部品の保持は `retention.metric_parts` (既定 3 日)
- 監査の行 (actor・auth・signup) は request_id のタグ付きでリクエストの終わりにまとめて出る。送り元の IP は同じ request_id の request の行から取る (1 段目のまとめ。ADR 0051)。
  `coverage.formats[].requests.users.with_state`・`.signups` のように、行の種類ごとの数を coverage と doctor に出して、アプリが行を出し始めたかを report だけで確かめられる (ADR 0098 の 1 節)
- ASN (AS 番号) の表は arata に無い。ADR 0094 の 3 節 (b) が「別の ADR で決める」とし、0095 はクラウドの事業者の範囲を規約の理由で同梱せず利用者の側に置いた

## 決定

### 0. 共通の決まり

- **どれも設定に書いたものだけが動く** (ADR 0014)。ソース・ラベル・行の正規表現・しきい値は既定を持たず、雛形 (`config init`) が推奨を書き出し、`config init --diff` で見える
- 新しいチェックは 4 つ: `trap_hit` (b)・`account_suspension` (c)・`waf_label_spike` (a の 2 段目)・`signup_waf_risk` (a の 3 段目)。`signup_burst` (d) は理由 (`reason`) を足す。
  どれも playbook を書く (ADR 0025)。攻撃の事例の対応表 (ADR 0058) は、実装の PR で出典を自分で読んで確かめた公開の事例だけを足し、無ければ「対応する公開の事例はまだ無い」と書く
- **Key に実行の窓・時・間隔を入れない**。finding は (主体, UTC の日) を単位にし、Key は `<種類>|<主体>|<日>` の形。data は「その日のここまでの値」(件数・窓の最大とその時刻・上位の一覧) で、
  時の部品 (と 0101 の 15 分の部品) から作り直す日の値から決める。同じ日の値なら、何度・どの間隔で評価しても同じ観測になる。通知を決める証拠は 0103 の形 (重大度・集合・段) で、量そのものは入れない (6 節)
- 個人を特定できる値は書かない。主体は内部の ID・送り元の IP・JA4 だけ (ADR 0051 の 3 節)。罠の名前とラベルは設定とアプリが決める短い識別子
- 行の値はログ由来で信用しない (ADR 0037)。正規表現は `$` で終え、値の形は Go でもう一度確かめ、合わない値は捨てて数だけ残す。読む関数にはファズテストを足す (ADR 0041)
- **値の一覧ではなく形で受ける** (ADR 0098 の 1 節の教訓): `result`・`kind`・`reason`・`action`・`by` の種類は、正規表現では `[a-z_]{1,32}` の形で受け、知らない値は Go で `other` に寄せて数え (`*_unknown`)、行ごと落とさない

### 1. b: 罠の当たり (`trap_hit`)。最初の段

#### アプリの行

```
I, [2026-12-07T01:02:03.456789 #1]  INFO -- : [0f2c…] trap result=lock name=fake_admin kind=path id=42
I, [2026-12-07T01:02:03.456789 #1]  INFO -- : [0f2c…] trap result=record name=hidden_field kind=form id=none reason=mode
I, [2026-12-07T01:02:03.456789 #1]  INFO -- : [0f2c…] trap result=skip name=fake_admin kind=path id=5 reason=staff
```

- 形は `trap result=<lock|record|skip> name=<罠の名前> kind=<form|path|api|id> id=<利用者の ID か none> [reason=<…>]`。項目の順は固定。`reason` は `record`・`skip` のときだけ
  (値の例: `mode` (記録だけの設定)・`switch_off`・`no_user`・`staff`・`dummy_login`・`already`・`error`)
- IP は同じ行に無い。**同じ request_id の request の行の送り元**を使う (actor・auth・signup と同じ 1 段目のまとめ)。利用者の種類は同じ要求の actor の行の `kind` (無ければ `-`)
- `lock` の要求では、同じ request_id に `suspension action=lock by=system:<…>` の行が出る (2 節)

#### 設定

```yaml
    request:
      trap:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] trap result=(?P<trap_result>[a-z_]{1,32}) name=(?P<trap_name>[a-z0-9_-]{1,64}) kind=(?P<trap_kind>[a-z_]{1,32}) id=(?P<trap_id>[A-Za-z0-9_-]{1,64})(?: reason=(?P<trap_reason>[a-z_]{1,64}))?$'
checks:
  trap_hit:
    sources: []            # 罠の行を読むソース (request_lines)。空なら動かない
    names: []              # 数える罠の名前。空なら形に合う全部 (名前の数は 50 まで。超えた分は other)
```

- 名前付きキャプチャは上の 5 つだけ (ほかは `CONFIG_INVALID`)。値の表: `trap_result`・`trap_kind`・`trap_reason` は `[a-z_]`、`trap_name` は `[a-z0-9_-]{1,64}`、`trap_id` は `none` か 0052 の ID の形
- `result` は `lock`・`record`・`skip` に、`kind` は `form`・`path`・`api`・`id` に寄せ、ほかは `other` (`trap_unknown` に数える)。`id=none` は利用者なし
- 日の値 (From は `http_user`): `trap_hits` (key = `<result>|<name>`)、`trap_skip` (key = `<name>|<reason>`)、`trap_invalid`、`trap_unknown`。coverage は `requests.traps` (`hits`・`by_result`・`invalid`)、doctor の「行の種類」に `trap` の数と緩い形の数 (`trap result=` を含む行。ADR 0098 の取り違えの備えと同じ)

#### クエリ: A に混ぜる (Insights を増やさない)

- 罠の行は request_lines のソースの監査の行で、ADR 0098 の A (`user_activity`。時の単位で続きから読む) と同じ 1 段目で request_id ごとにまとまる。**A の 2 段目の軸に `trap_result`・`trap_name`・`trap_kind`・`trap_reason`・`trap_id` を足す**
  (ふつうの要求ではどれも null で、行は増えない。当たった要求の分だけ行が増える)。罠の当たった要求は印 (`a_mark`) に数え、並べ替えの上に置く (行の上限で落ちない)
- 決定 (A に混ぜる): 送り元を取るには request の行とのまとめが要り、別のクエリにすると同じロググループをもう 1 度全部読む (費用は読む量で決まり、`filter` では減らない。ADR 0028・0031)。
  A は `trap_hit` だけを入れたプロファイルでも流す (A を流す条件に `trap_hit.sources` を足す)
- 未確認 (2 節の凍結の行も同じ): null の軸が group by で行を落とさないこと。A の 2 段目は今も null になりうる軸 (state・作った ID) を持つので同じ扱いのはずだが、sandbox で確かめる

#### 判定

| 当たり | 重大度 |
|---|---|
| `lock` が 1 件以上 | **high** |
| `record` が 1 件以上 (`lock` なし) | **medium** |
| `skip` だけ | 報告しない (日の値 `trap_skip` に数えるだけ。`staff`・`dummy_login` などの想定の当たり) |

- **束ね方: finding は (送り元, 日) ごとに 1 つ**。Key は `ip|<送り元>|<日>`。同じ送り元の別の罠・別の利用者の当たりは同じ finding の証拠に入る。重大度はその日の当たりの最も重いもの (record の後に lock が来れば high に上がる)
- 送り元の束: 同じ IPv4 の /24・IPv6 の /48 から 2 つ以上の送り元が当たった日は、それぞれの finding の `related` で指し合う (Key は送り元のまま。束を Key にすると、片付けた後に同じ束の新しい IP が来ても新規にならない)
- **同じ指紋 (JA4) での束ね**は 4 節の WAF の突き合わせのクエリができてから (6 段目)。罠の入口のパス (`trap_hit.waf_paths`) をそのクエリに足し、(1 分, 送り元) で JA4 を引き当て、
  同じ JA4 の別の送り元の finding を `related` で指す。JA4 は同じブラウザの多くの正規の利用者で同じ値になる (ADR 0098 の 3 節) ので、JA4 を Key にも重大度にも使わない
- 証拠 (data): 当たりの数 (`lock`・`record`)、罠ごとの数、最初と最後の時刻、当たった利用者の ID (最大 20。`none` を除く)、`record` の `reason` の内訳、`lock` に対する凍結の行の有無 (下)、送り元の素性 (クラウドの事業者。ADR 0095)
- `lock` なのに同じ request_id に `suspension action=lock by=system` の行が無い要求は、data の `lock_without_suspension` に数え、日の値にも残す (doctor が warn。罠が凍結を言ったのに凍結の行が無いのは、アプリの側の失敗か行の出し忘れ)
- `source_ips` (allowlist) の送り元は数えない。`shared_sources` (ADR 0094) でも数える (罠は人の多い回線でもふつう当たらない)
- 片付け: high の ack は止める (ADR 0068)。medium (`record`) は ack できる (同じ Key のまま `lock` で high に上がりうる。0098 の追記の片付けの表の規則)
- hourly (0082) と daily に入れる。high だけが速く届く

### 2. c: 凍結の見張り (`account_suspension`)

#### アプリの行

```
I, [...]  INFO -- : [9a1e…] suspension action=lock id=42 by=admin:7
I, [...]  INFO -- : [9a1e…] suspension action=lock id=43 by=api_key:3
I, [...]  INFO -- : [0f2c…] suspension action=lock id=42 by=system:fake_admin
I, [...]  INFO -- : [77d0…] suspension action=release id=42 by=admin:7
```

- 形は `suspension action=<lock|release> id=<対象の利用者の ID> by=<admin|api_key|system>:<操作者の ID>`。**成功したときだけ**出る。`system` は罠による凍結で、`trap` の行と同じ request_id
- 設定は `request.suspension.regex` (名前付きキャプチャ `susp_action`・`susp_id`・`susp_by_kind`・`susp_by_id`)。形で受け、`action` は `lock`・`release`、`by` の種類は `admin`・`api_key`・`system` に寄せ、ほかは `other`
- クエリは A に混ぜる (1 節と同じ理由)。軸に `susp_action`・`susp_id`・`susp_by_kind`・`susp_by_id` を足し、印に数える
- 日の値: `suspension_events` (key = `<action>|<by_kind>`)、`suspension_events_hour` (key = `<action>|<by_kind>|<時 00〜23>`。0066 の時間帯ごとの平常帯の材料)、
  `suspension_by_operator` (key = `<by_kind>:<by_id>`。凍結の数)、`suspension_invalid`・`suspension_unknown`。coverage は `requests.suspensions`

#### ストア: 解除されていない凍結

```sql
-- 解除されていない凍結 (ADR 0106)。A の時の部品から作る派生の表。raw には書かない (rebuild は既存の SQLite から引き継ぐ。user_last_seen と同じ)。
CREATE TABLE IF NOT EXISTS suspension_open (
  source     TEXT NOT NULL,
  id         TEXT NOT NULL,   -- 対象の利用者の ID
  by_kind    TEXT NOT NULL,   -- admin・api_key・system・other
  locked_at  INTEGER NOT NULL, -- 最初の lock の時刻 (UNIX 秒)
  PRIMARY KEY (source, id)
);
```

- `lock` で行を作り (既にあれば `locked_at` を変えない)、`release` で消す。持つのは ID・種類・時刻だけ (操作者の ID は日の値だけに残す)
- 始まりの日 (`meta` の `suspension_open_since`) を持つ。表を作る前からの凍結は見えないので、数は「始まりの日からの凍結のうち解除されていないもの」と書く
- 保持: `retention.suspension_open` (雛形 400 日)。古い行は消し、消した数を日の値に残す

#### 判定 (3 つ。どれも Key に窓を入れない)

| 見るもの | Key | 重大度 |
|---|---|---|
| **凍結の急増**: 種類 (`admin`・`api_key`・`system`) ごとの時の数が、時間帯ごとの平常帯 (0066 の形。直近 `baseline_days` の同じ時の中央値 × `factor`、下限 `min_count`) を超えた | `spike|<by_kind>|<日>` | medium |
| **API の鍵による凍結**: `api_key` の凍結の日の数か時の数が、その操作者の平常帯を超えた。または平常の無い操作者 (`baseline_days` に凍結の無い鍵) が `min_count` 以上 | `api_key|<by_id>|<日>` | **high** |
| **解除されないまま残る凍結**: `suspension_open` のうち `open_days` を過ぎたものの数が `max_open` を超えた (種類ごと) | `open|<by_kind>` (state 型。ADR 0005) | low (`system` は medium) |

- 決定 (API の鍵は high): 鍵が漏れると、正規の利用者を大量に凍結できる (締め出し)。担当の操作より速く大量に起きうる。鍵ごとに見るので、正規の連携の鍵の平常は学習される
- 決定 (`system` の残りは medium): 罠の凍結は、罠を設計どおりに当てた機械の相手なら残ってよい。罠を誤って踏んだ正規の利用者は、問い合わせが来るまで締め出されたまま。数が増えていくなら罠の見直しの材料
- data: 時の数と平常帯、上位の操作者 (`by_id`。最大 10)、対象の ID (最大 20)、同じ日の `trap_hit` の finding (`system` のとき `related`)
- 平常帯は ADR 0090 のとおり、行を読んだ日 (A を読み終えた時のある日) だけで取る。`min_baseline_days` に満たない間は急増を判定しない (coverage.notes に残りの日数)

#### ほかのチェックとの関係

- **`user_inactive_access` (ADR 0098)**: 凍結の後の要求は actor に `state=suspended` が付き、S の印になる (通れば critical、拒まれれば medium)。この ADR は S の重さを変えない。
  罠で凍結した (`by=system`) 利用者の S には data に `suspended_by: system` と `trap_hit` の finding を `related` で添える (罠に当たった機械が凍結の後も叩き続けている、と読める)
- **`passed_exempt` (ADR 0105、案)**: 凍結中でもアプリが通す入口 (版の確認・サインアウト) への要求を passed に数えない。凍結の見張りはその入口を問わない (凍結そのものの数を見る) ので、互いに影響しない

### 3. a: WAF の ATP と ACFP のラベル

#### 1 段目: ラベルごとの件数を日と時で記録する (`waf_labels` の日の値。できるだけ早い段)

```yaml
checks:
  waf_managed_labels:
    sources: []          # wafv2 のソース。空なら数えない
    labels: []           # 数えるラベルの完全な名前 (awswaf: から。60 個まで)。雛形が ATP と ACFP の推奨を書き出す
```

- **wafv2 の 1 本目のクエリ (`wafLines`) に列を足す**。ラベルごとに `strcontains(@message, '"name":"<ラベル>"') as l_<番号>` を作り、`sum(l_<番号>)` を stats に足す。
  行の軸は変えない ((日, WebACL, ルール, action))。**読む量も本数も増えない** (このクエリは今も全行を読む)
- ラベルの名前は設定で `awswaf:[A-Za-z0-9_:-]{1,200}` に絞る (`"`・`\`・`'` を入れない。クエリの文字列から抜け出せない。ファズで確かめる)。番号の列名は位置ではなくラベルの名前の順で決め、部品の行の取り違えを防ぐ (ADR 0100 の系統の列と同じ考え)
- 日の値: `waf_label` (key = `<WebACL>|<ラベル>|<action>`。action は終わりの action。Count のラベルは多くが `ALLOW`)、`waf_label_hour` (key = `<WebACL>|<ラベル>|<時 00〜23>`。2 段目の平常帯の材料)。
  `collect: hourly` のソースは時の部品から作り直し、日の頭から読むソースは日の値だけ (時の値は作らない。2 段目は `collect: hourly` を要る)
- 決定 (`labels` の項目の形を使う): ログの `labels` は配列で、Insights は `labels.0.name` のように位置で平坦化する (最初の 100 個)。位置を軸にすると行が爆発し、`parse` は最初の一致しか取れない。
  ラベルは設定に書いた完全な名前なので、行の文字列に名前の項目があるかで足りる。ほかの項目 (要求の本文・ヘッダー) にたまたま同じ文字列があれば数え過ぎる向き (2 段目の急増を見るだけなので許す。ルールのラベルは `awswaf:` で始まり、利用者の入力に出にくい)
- doctor: 設定のラベルが、そのソースの WebACL のマネージドのグループの `AvailableLabels` (`DescribeManagedRuleGroup`。ADR 0070 で既に読む。権限は増えない) に無ければ warn (版で名前が変わった、綴りの誤り)。
  応答の検査のラベル (`successful_login_response`・`failed_login_response`・`successful_creation_response`・`failed_creation_response`) を、CloudFront でない WebACL のソースに書いたら warn (付かない)
- coverage: `waf_labels.days_with_any` (どれかのラベルが付いた日の数)。全部 0 の日が続けば doctor が warn (グループが外れた、ログの形が変わった)
- **守りの設定のずれ** (段 2 に入れる): `signal:missing_credential` は、ルールグループの設定の利用者名・パスワードの項目の名前が実際のフォームと合わないときに付く (上の「実運用のログで確かめたこと」)。
  多いと、ACFP・ATP の資格の検査 (`signal:credential_compromised` など) が効いていない。
  - 名前空間 (`atp`・`acfp`) ごとに、分母として「その名前空間のどれかのラベルが付いた要求」を数える (`strcontains(@message, '"name":"awswaf:managed:aws:<atp|acfp>:')`。列が 2 本増えるだけ。設定にその名前空間のラベルがあるときだけ)。
    ACFP は作成のパスの要求 (`signal:creation_page`) を設定に書いていれば、それを分母にする (登録のページの GET を混ぜない)
  - 日の値 `waf_label_ns` (key = `<WebACL>|<名前空間>`) を足し、coverage に `waf_labels.missing_credential_share` (WebACL と名前空間ごとの、`signal:missing_credential` の割合) を出す
  - **割合は coverage に出すだけ**にする。doctor の warn と report の `proposals` の observation (`about: label_config_drift`、`reason: informational`。ADR 0023・0070 と同じ置き場所) は、
    **ほぼ全部** (割合が `missing_credential_share` (雛形 0.95) 以上、分母が `missing_credential_min` (雛形 20) 以上) の日だけにする。設定が全く合っていないときだけ鳴らす。
    本文は「<WebACL> の <ATP|ACFP>: 要求の N% に missing_credential が付いた。ルールグループの設定の利用者名・パスワードの項目の名前が、フォームと合っていない疑い (資格の検査が効いていない)」。finding にはしない (守りの設定の点検の材料で、攻撃の合図ではない)
  - 決定 (ほぼ全部のときだけ鳴らす): 設定が正しくても、パスワードの無い正規の送信に `signal:missing_credential` が付く。メソッドの上書き (`_method=put`) で、ログイン中のアカウントの編集が作成のパスへの POST に見える。
    ソーシャルの登録の続きのように、パスワードを送らない登録もある。WAF のログからは、本文の `_method` もログイン中かどうかも確かには分からないので、半分ほどの割合では設定のずれと区別できない (実運用のログで、合った設定のまま多く付いていた)。
    設定の名前がずれていれば、ほぼ全部の要求に付く。割合は coverage で傾きを見る材料に留める
  - 決定 (info に留める): 機械の探りや壊れたクライアントにも付く。片付けは設定を直すことで済む (片付けの操作が要らない置き場所にする)
- 雛形の推奨 (ATP): `signal:credential_compromised`・`signal:missing_credential`・`aggregate:volumetric:session:creation:low`・`aggregate:attribute:compromised_credentials`・`aggregate:attribute:username_traversal`・`aggregate:attribute:password_traversal`・`aggregate:volumetric:ip:high`・`aggregate:volumetric:session`・`aggregate:volumetric:session:token_reuse:ip`
  (ACFP): `signal:registration_page`・`signal:creation_page`・`signal:missing_credential`・`risk_score:high`・`risk_score:medium`・`signal:automated_browser`・`signal:browser_inconsistency`・`signal:credential_compromised`・`aggregate:volumetric:ip:creation:high`・`aggregate:volumetric:session:creation:high`・`aggregate:volumetric:session:creation:token_reuse:ip`・`aggregate:attribute:username_traversal:creation:high`。
  CloudFront のときだけ応答の検査のラベルを足す。どれも `awswaf:managed:aws:<atp|acfp>:` を前に付けた完全な名前で書く

#### ACFP の 2 つのパスと、見えないもの

- ACFP は登録のページの GET と作成の POST の**両方**の要求を検査し、ラベルはどちらにも付きうる (`AllRequests` の Challenge はラベルを付けない)。1 本目のクエリにメソッドの軸は無いが、
  実運用のログでは登録のページの要求に `signal:registration_page`、作成のパスの要求に `signal:creation_page` が付いていた。この 2 つを数えれば、どちらのパスの要求かの数が分かる。
  ほかのラベルの数は GET と POST を分けないので、急増は自分の平常と比べて読み、「登録の数」とは読まない。登録そのものとの突き合わせは 3 段目 (作成のパスの POST だけ)
- **Web だけが見える**。モバイルのアプリの登録は、モバイルの SDK を入れない限り token が無く、作成のパスに入れると `AllRequests` の Challenge で通らない。ふつうはアプリの登録の API を ACFP の範囲 (パスか scope-down) の外に置くので、
  アプリの登録には ACFP のラベルが付かない。アプリの登録は 4 節の登録の方法 (`signup` の行の `via=app`) で見る。playbook に書く
- ATP も同じで、ログインのパス (と CloudFront なら応答) だけを見る

#### 2 段目: 平常と比べた急増 (`waf_label_spike`)

- ラベルごとに、時の数を時間帯ごとの平常帯 (0066 の形。`baseline_days` の同じ時の中央値 × `factor`、下限 `min_count`) と比べ、超えた → **medium**。Key は `<ラベル>|<日>` (WebACL をまたいで足す)
- `signup_burst` か `signup_waf_risk` の finding が同じ日にあれば `related` で指す。ACFP の作成のラベルの急増と登録の集中が同じ日に重なれば、data に `with_signup_burst: true`
- **平常帯の日**: ADR 0090 のとおり収集した日だけ。加えて、そのラベルの名前空間 (`atp`・`acfp`) のどれかのラベルが初めて付いた日より前は数えない (グループを入れる前の 0 で平常を下げない)。`min_baseline_days` (雛形 7) に満たない間は判定しない
- 重大度を high にしない理由: Count で入れた直後のラベルの数は、アプリの作り (ページの GET、token の無いクライアント) で大きく揺れる。急増は「守りが何かに当たり始めた」合図で、まず 3 段目と並べて読む

#### 3 段目: 危険のラベルの付いた登録の要求と、登録の成功を結ぶ (`signup_waf_risk`)

- wafv2 のソースに**時の単位で続きから読むクエリを 1 本足す** (`signup_waf`。0098 の 5 節の `readPartHours`。4 節の JA4 と共用)。読む量は WAF のログ 1 日分 (+余白) が増える
  ```
  <wafHead> | filter httpRequest.httpMethod = "POST" and <作成のパス (signup_waf.creation_paths。前方一致・大小文字を問わない。ACFP と同じ)>
  | fields <危険のラベルごとの印 (strcontains)> , <罠の入口のパスの印 (1 節の waf_paths)>
  | stats count(*) as n by bin(1m) as t, ip, ja4Fingerprint as ja4, action, <印の列>
  | sort <印のある行> desc | limit 10000
  ```
- 突き合わせ: その時の `signup` の行 (A の行の `signup_at`・`signup_ip`) と、**同じ送り元で、時刻の差が `join_window` (雛形 2 分) の中**の作成の POST を結ぶ。WAF のログに request_id は無いので、鍵は送り元と時刻だけ
  (NAT の後ろの別の人の登録と取り違えうる。data に「同じ送り元・時刻での推定」と書き、同じ分に同じ送り元の作成の POST が複数あれば `ambiguous` を付ける)
- 判定: 危険のラベル (`signup_waf_risk.labels`。雛形 `risk_score:high`・`signal:automated_browser`・`signal:credential_compromised`・`aggregate:volumetric:session:creation:token_reuse:ip`) の付いた作成の要求が、登録の成功に結べた → **medium**。
  その利用者の**後の動き**に印があれば **high**: 同じ日の `trap_hit` の当たり、`user_inactive_access` の印 (S・R)、`user_multi_source`、`client_mismatch` の high、ほかの利用者の登録と同じ送り元からの最初の利用 (0098 の `first_use`)
- Key は `<kind>:<id>|<日>` (作られた利用者ごと。日は登録の日)。後の動きは登録の日から `follow_days` (雛形 3) の間に見る。後の日に印が出れば、同じ Key のまま high に上がる (0103 の「重さが上がった」で通知)
- data: 結んだラベル、JA4、送り元、登録の時刻と WAF の要求の時刻の差、`ambiguous`、後の動きの印と finding の `related`

#### 既存の `waf_labels.go`・`waf_block_trend.go`・ADR 0070 との関係

- **0070 (`waf_labels.go`) は変えない**。0070 は設定から「目印のルール」を見分けて BLOCK の材料から外す。この ADR はログのラベルの数を見る。見るものが違う。
  ATP と ACFP を Count で入れ、後ろのルールがそのラベルを使えば、0070 が目印のルールとして出す (今のまま)。使っていなければ `count_rule_status` に BLOCK の候補として出る (今のまま。Count で様子を見ている守りなので、候補として出るのは正しい)。
  0070 が見送った「ログのラベルを数える」は、1 本目のクエリに列を足す形で本数を増やさずにできるので、この ADR で行う。0070 の observation の evidence に `waf_label` の数を添えるのは、要ると分かってから
- **`waf_block_trend` は変えない**。BLOCK の新しいルールと IP の新顔を見る (low)。ATP と ACFP を Block に切り替えた日は、`waf_block_trend` が「新たに BLOCK し始めたルール」を出し、この ADR のラベルの数はそのまま続く (Block でもラベルは付く)

#### 過去の日を埋めて、平常を早くそろえる (`arata backfill`。1 段目の後の小さな段)

- 今の arata には、特定のクエリだけを過去の日について流す仕組みが無い (背景)。2 段目は平常が `min_baseline_days` (雛形 7 日) たまるまで動かない
- **足す**: `arata backfill --source <id> --query wafLines --days <N>` (N は 1〜30)。そのソースの 1 本目のクエリだけを、過去の UTC の日ごとに流して日の値 (時の値も) を置き換える。finding は作らない。
  主体・events・時の部品の位置には触らない。run は `profile=backfill` で残し、日ごとの進捗で再開できる (ADR 0011 と同じ)
- 決定 (1 本目のクエリだけ): 1 本目の日の値 (`waf_rule_action` など) は同じログから同じ値になるので、置き換えても変わらない (同じ値の確かめをテストに書く)。ほかのクエリ・ソースは対象にしない (使い道が出たら足す)
- **価値**: 平常帯が初日からそろう。ただし価値があるのは、**ATP・ACFP を Count で入れた日が arata の 1 段目より前**のときだけ (グループを入れる前の日は 0 で、平常に数えない。上の 2 段目の決まり)。
  守りを入れてから arata の段が出るまでの日数分を埋める使い方になる
- **費用**: Insights は読む量で課金する (東京は 0.0076 USD/GB。ADR 0098 の 5 節)。例 (架空の量): WAF のログが 1 日 2 GB なら 14 日で 28 GB、約 0.21 USD。ログの保持より前の日は読めない (範囲外は空として進む。設計書の `logs_out_of_range`)
- doctor の費用の見積もり (ADR 0028) に backfill の量を出す (`--dry-run` で日数と量の見込みだけを出す)

### 4. d: `signup_burst` を強める

#### 送り元の束 (/24・/48)

- 同じ IPv4 の /24・IPv6 の /48 からの登録を、送り元の IP と別に滑る窓で数える。下限は `prefix_min_count` (雛形 6。IP の `min_count` の 2 倍)
- 重大度: 束だけなら **medium**。同じ日に、その束の登録に次のどれかが重なれば **high**:
  同じ JA4 の束ね (下の `ja4` の理由で、その束の送り元を含むもの)、登録の方法の偏り (下の `via` の理由で、その束の登録の方法が偏った方法と同じもの)、その束の送り元の `trap_hit` の当たり (1 節)。
  重なったものを data の `with` に書き、その finding を `related` で指す。後から重なったときは、同じ Key のまま high に上がる (0103 の「重さが上がった」)
- 決定 (束だけは medium): 携帯の回線は CGNAT で多数の利用者が同じ /24 を共有する。宣伝の直後のような賑わう時間には、正規の登録が 1 つの /24 から 10 分に 6 件を超えうる。束だけで high にすると毎日鳴る恐れがある。
  同じ道具 (JA4)・同じ入口 (方法)・罠への当たりは、正規の利用者の偶然の集まりでは重なりにくい
- Key は `prefix|<束>|<日>` (例 `prefix|203.0.113.0/24|2026-12-07`)。同じ束の中の IP の finding があれば `related`。data に束の中の IP ごとの数 (上位 20)
- 材料は今の (1 分, 送り元) の行 (B と A の登録)。**クエリを変えない**。収集が日の値 `signup_prefix_window_max`・`…_at`・`…_count` を作る
- `shared_sources` (ADR 0094) の範囲に覆われる束は、0094 の下限に従う (`shared_min_count`。IP の判定と同じ。0094 の 1 節)。`source_ips` の送り元は数えない

#### JA4 (WAF のログとの結び方)

- 3 節の `signup_waf` のクエリの (1 分, 送り元, JA4) の行から、作成の POST を **JA4 ごとに**滑る窓で数え、**異なる送り元の数**と並べる
- 判定: 同じ JA4 の作成の POST が `window` の中で `ja4_min_count` 以上、異なる送り元が `ja4_min_ips` 以上、かつその JA4 が平常の登録で珍しい (直近 `baseline_days` の作成の POST のうちその JA4 の割合が `ja4_common_share` (雛形 5%) 未満) → **medium**。
  Key は `ja4|<JA4>|<日>`。data に送り元の数と上位 20、登録の行と結べた作られた ID (3 節の突き合わせ)
- 決定 (珍しい JA4 だけ): ふつうのブラウザの JA4 は多くの正規の利用者で同じ (ADR 0098 の 3 節)。平常の割合の大きい JA4 で束ねると、登録の多い時間に必ず鳴る
- 決定 (medium): 同じ道具で IP を散らす手口の合図だが、JA4 だけでは同じ版のブラウザの偶然と区別しきれない。送り元の束と ACFP のラベルが重なれば `related` で並べて読む
- アプリの登録 (`via=app`) は WAF の作成のパスを通らないことがある (3 節)。JA4 で束ねられるのは Web の登録だけ

#### 登録の方法の偏り

- `signup` の行の `via` (雛形の推奨に `app` を足す: `form`・`oauth`・`app`・`invite`・`staff`) ごとの時の数を、時間帯ごとの平常帯と比べ、超えた → **medium**。Key は `via|<via>|<日>`
- 材料は A の登録の行。収集が日の値 `signup_via_hour` (key = `<via>|<時>`) を作る。クエリを変えない。`by` の付いた登録 (担当が作った) は数えない (今のまま)
- 決定 (方法ごとに見る): 大量登録は 1 つの方法に寄る (フォームの自動化、アプリの API の直叩き)。全体の数の急増より早く、少ない数で見える。ACFP の見えないアプリの登録も、ここで見える

#### ASN (AS 番号)

- **足さない (却下)**。AS の表を持つには、データの出どころ・規約・大きさ・更新を決める ADR (0094 の 3 節 (b)) が要り、0095 と同じく規約で同梱できない見込みが高い。依存の追加 (ADR 0017・0019) も要る。
  /24・/48 の束と、クラウドの事業者の範囲 (0095) で、手口の多く (同じ事業者・同じ回線から散らす) は見える。AS が要る事例が出たら 0094 の 3 節 (b) の ADR で決める

### 5. 実装の段 (PR の単位)・順番・日数

段ごとに 1 つの PR。順番は合意のとおり、罠を最初に、ラベルの件数の記録をできるだけ早くする。1 と 2 は触る場所が違う (request_lines の A と wafv2 の 1 本目) ので並行できる。

| 段 | 中身 | 日数 |
|---|---|---|
| 1 | **b `trap_hit`**: `trap` の行 (設定・`config check`・値の規則・ファズ)、A の軸と印、日の値・coverage・doctor、チェック、playbook・threats、`help ai` の行の見本 | 3 |
| 2 | **a の 1 段目**: `waf_managed_labels` の設定と雛形、1 本目のクエリの列、`waf_label`・`waf_label_hour`、doctor (`AvailableLabels`・応答の検査のラベル・全部 0 の日)、coverage、守りの設定のずれ (`missing_credential` の割合は coverage。ほぼ全部のときだけ doctor・`label_config_drift` の observation) | 2 |
| 2b | **`arata backfill`** (1 本目のクエリだけ。再開・費用の見込み・同じ値の確かめ) | 1.5 |
| 3 | **c `account_suspension`**: `suspension` の行、A の軸、`suspension_open` の表 (schema の版・保持・rebuild の引き継ぎ)、3 つの判定、`user_inactive_access` と `trap_hit` の `related`、`lock_without_suspension`、playbook | 3 |
| 4 | **d の送り元の束と登録の方法**: `signup_prefix_*`・`signup_via_hour`、`signup_burst` の理由 2 つ、雛形、playbook の追記 | 1.5 |
| 5 | **a の 2 段目 `waf_label_spike`**: 時間帯ごとの平常帯 (名前空間の始まりの日)、playbook | 1.5 |
| 6 | **WAF との突き合わせ**: `signup_waf` のクエリ (時の部品)、d の JA4、a の 3 段目 `signup_waf_risk` (後の動き)、`trap_hit` の JA4 の `related`、doctor の費用、playbook | 4 |
|  | 合計 | 約 16.5 日 |

- 段 4 の束の high への上げ (4 節) は、そのとき既にある重なり (罠の当たり・方法の偏り) で始め、JA4 の重なりは段 6 で足す
- 段 5 は、段 2 の後に平常 (雛形 7 日。段 2b があれば埋めた日数) がたまる時間があるので、段 3・4 の後に置く
- 段 6 は Insights の読む量が増える唯一の段。段 2 の数 (`waf_label`) と段 4 の結果を見てから、作成のパスとラベルを決めて入れる

### 6. 15 分の実行 (ADR 0101、案) と finding の一生 (ADR 0103) に合わせる

- **Key**: どのチェックも Key に実行の窓・時・間隔を入れない (`ip|<送り元>|<日>`・`spike|<by_kind>|<日>`・`api_key|<by_id>|<日>`・`<ラベル>|<日>`・`<kind>:<id>|<日>`・`prefix|<束>|<日>`・`ja4|<JA4>|<日>`・`via|<via>|<日>`、state 型の `open|<by_kind>`)
- **証拠 (0103 の 1 節の形)**: 重大度 (`sev`)・名前付きの集合 (`sets`)・名前付きの段 (`levels`)。件数・IP の数・窓の最大などの量は data にだけ置き、証拠に入れない (0103 の経路 b)。
  証拠は時の部品 (0101 では 15 分の部品も) から作り直す日の値から決めるので、評価の間隔によらず同じで、後の評価の証拠は前の証拠を覆う

| チェック (Key) | sets | levels |
|---|---|---|
| `trap_hit` (`ip\|<送り元>\|<日>`) | `names` (当たった罠)、`kinds`、`results` (`lock`・`record`)、`ids` (当たった利用者の ID の要約。0103 の `records` と同じく上限を超えたら「超えた」印) | — |
| `account_suspension` 急増 (`spike\|<by_kind>\|<日>`) | `hours` (平常帯を超えた時) | — |
| `account_suspension` API の鍵 (`api_key\|<by_id>\|<日>`) | `hours` (凍結のあった時) | `count` の段 (設定の閾値の何段目か) |
| `account_suspension` 解除されない (`open\|<by_kind>`、state 型) | 0103 の state 型と同じ (今の Fingerprint。開いている凍結の ID の要約) | — |
| `waf_label_spike` (`<ラベル>\|<日>`) | `hours` (平常帯を超えた時) | — |
| `signup_waf_risk` (`<kind>:<id>\|<日>`) | `labels` (付いていた危険のラベル)、`later` (後の動きの印。罠・凍結・`user_multi_source` など) | — |
| `signup_burst` の束 (`prefix\|<束>\|<日>`) | `with` (重なった印: `ja4`・`via`・`trap`)、`ids_marked` | `window_max` の段 (0103 の表と同じ) |
| `signup_burst` の JA4・方法 (`ja4\|<JA4>\|<日>`・`via\|<via>\|<日>`) | `hours`、`ids_marked` | `window_max` の段 |

- **通知**: 0103 の 4 節の表のまま。開いている間に集合が増えるだけ (同じ送り元が別の罠・別の利用者に当たった、急増の時が増えた) は `evidence_grown` で通知しない。
  重大度が上がった (`trap_hit` の record → lock、`signup_waf_risk` の後の動き、束の重なり) は changed で通知する。resolve の後は、片付け済みの証拠に無い罠・利用者・時・印が来たときだけ new (`reopened`) で開き直す
- **日をまたぐ**: `trap_hit`・`account_suspension`・`waf_label_spike`・`signup_waf_risk` は日の数で決め、窓の一続きを持たない。日が変われば別の Key (別の日の新しい証拠)。
  `signup_burst` の 10 分の窓の判定 (束・JA4・方法) は、0103 の 5 節に従う (窓は格子の上に並べて始点の日に属し、日をまたいで続く一続きは最初に超えた窓の日の Key に入れる)
- **滑る 60 分の窓 (0101)**: 時間帯ごとの平常帯を使う判定 (`account_suspension` の急増、`waf_label_spike`、登録の方法の偏り) は時の値と比べる。0101 が滑る窓の値を足したら、
  比べる値を「直近 60 分」にし、平常帯は同じ時の値のまま (時の境目をまたぐ 60 分は、またいだ 2 つの時の平常の大きいほうと比べる)。窓は 0103 の 5 節の格子 (部品の長さの刻み) に並べる
- 0101 の fast のプロファイル (min_severity high) に入れる候補は `trap_hit` (lock)・`account_suspension` (api_key)・`signup_burst` (束)。0101 が決まってから、その ADR か追記で決める
- 実装の段では、各チェックの証拠の表を 0103 の実装 (`Evidence` と playbook の「証拠」の 1 行) に足す。0103 の実装より先に入る段 (罠など) は、data に表の集合を入れておき、0103 の実装で表に写す

### 7. 設定の形 (案)

```yaml
checks:
  trap_hit:
    sources: []
    names: []
    waf_paths: []                  # 段 6。罠の入口のパス (JA4 の突き合わせ)
  account_suspension:
    sources: []
    baseline_days: 14
    min_baseline_days: 7
    factor: 3
    min_count: 5
    api_key_min_count: 20          # 平常の無い鍵の下限
    open_days: 30
    max_open: { admin: 50, api_key: 50, system: 200 }
  waf_managed_labels:
    sources: []
    labels: []
    missing_credential_share: 0.95 # 守りの設定のずれ (この割合以上で doctor の warn と observation。下は coverage だけ)
    missing_credential_min: 20     # 割合を見る分母の下限
  waf_label_spike:
    labels: []                     # 急増を見るラベル (waf_managed_labels.labels の部分集合)
    baseline_days: 14
    min_baseline_days: 7
    factor: 3
    min_count: 20
  signup_waf:
    sources: []                    # 段 6。wafv2 のソース
    creation_paths: []             # ACFP の作成のパスと同じ値
  signup_waf_risk:
    labels: []
    join_window: 2m
    follow_days: 3
  signup_burst:
    prefix_min_count: 6
    ja4_min_count: 5
    ja4_min_ips: 3
    ja4_common_share: 0.05
    via_baseline_days: 14
    via_factor: 3
    via_min_count: 10
retention:
  suspension_open: 400d
```

- 閾値はすべて仮の値。段ごとの日の値を見て見直す

## 検討した選択肢

- **4 つを別々の ADR にする**: 1 本ずつは小さい。罠の行と凍結の行は同じ A に混ぜ、罠と凍結と登録は `related` で指し合い、JA4 の突き合わせは d と a の 3 段目で共用する。分けると、クエリと Key の決まりが ADR ごとにずれる。却下
- **罠と凍結の行を別のクエリで読む**: クエリが単純。同じロググループをもう 1 度全部読む (送り元を取るには request の行とのまとめが要り、`filter` で減らない)。却下。A に混ぜる
- **罠の当たりを Key = 罠の名前にする**: 罠ごとの数が分かる。同じ相手が 5 つの罠を踏むと 5 件になり、片付けの単位 (相手) と合わない。却下。送り元で束ね、罠ごとの数は data に
- **罠の当たりを JA4 で束ねて Key にする**: IP を変える相手を 1 件にできる。JA4 は多くの正規の利用者で同じで、ほかの人の当たりと混ざる。却下。`related` に留める
- **`skip` も low で報告する**: 罠の設定の誤り (担当が毎日踏む) に気づける。`staff`・`dummy_login` は想定の当たりで、毎日鳴る。却下。日の値と doctor に出す
- **ラベルを数える専用のクエリを足す (ADR 0070 で見送った形)**: (時, ラベル) の軸で素直に書ける。WAF のログをもう 1 度全部読む。却下。1 本目に列を足す
- **ラベルを `parse` で取り出して軸にする**: 設定に書かなくても全部のラベルが見える。`parse` は最初の一致しか取れず、ラベルは 1 つの要求に複数付く。位置で平坦化した項目を軸にすると行が爆発する。却下。名前を設定に書く (ADR 0014 にも合う)
- **ACFP のラベルの急増を high にする**: 大量登録の主な合図。Count で入れた直後は数がアプリの作りで揺れ、平常もまだ短い。却下。登録との突き合わせと後の動きで high にする
- **ACFP のラベルと登録を、WAF のログの token の識別子 (`awswaf:managed:token:id:…`) で結ぶ**: 送り元より確か。token の識別子はアプリのログに無く、アプリに出してもらう値が増える (Web の SDK の値をサーバーで読む作り)。今回は見送り。送り元と時刻で始め、取り違え (`ambiguous`) の数を見てから決める
- **過去の日を `init` で埋める**: 仕組みがある。動いているストアでは主体を `baseline` にして new_principal を黙らせ、全ソースを読み直す (CloudTrail の LookupEvents は遅い)。却下。1 本目のクエリだけの backfill を足す
- **過去の日を埋めない**: 仕組みが増えない。平常が 7 日たまるまで 2 段目が動かない。守りを Count で入れてから arata の段が出るまでの日数分を、少ない費用 (数十 GB で 1 USD 未満の見込み) で埋められる。却下
- **ASN の表を同梱して登録を AS で束ねる**: 4 節のとおり却下
- **送り元の束 (/24・/48) だけで high にする**: IP を少しずつ変える手口を速く届けられる。携帯の回線の CGNAT では正規の登録が同じ /24 に集まり、賑わう時間に毎日鳴る恐れがある。却下。束だけは medium、JA4・方法の偏り・罠が重なれば high
- **凍結の数を平常帯なしの固定の下限で見る**: 単純。正規の一括の処理 (担当の月末の片付け、連携の鍵) で毎回鳴る。却下。時間帯ごとの平常帯と、鍵ごとの平常
- **解除されない凍結を利用者ごとの finding にする**: 誰が残っているかが分かる。凍結の多いアプリで finding が数千になる。却下。種類ごとの数 (state 型) にし、ID は data に上位だけ

## 結果 (良い点・引き受けるコスト)

- 良い点: 罠・凍結・WAF のラベル・登録の集中が、同じ送り元・利用者・日で `related` によりつながり、「守りが当たった相手がその後どう動いたか」を 1 つの流れで読める
- 良い点: 段 1〜5 は Insights の読む量を増やさない (A と 1 本目のクエリに混ぜる、今の行から Go で作る)。増えるのは段 6 の 1 本 (WAF のログ 1 日分) と、使うときの backfill だけ
- 良い点: ラベルの件数を段 2 で早く記録し始めるので、急増の平常と、段 6 で結ぶラベルの選び方を実データで決められる
- 引き受けるコスト: アプリに `trap` と `suspension` の行を出してもらう (形は 1・2 節)。0098 と同じく **arata の設定を先に入れ、アプリが後** (`$` で固定した正規表現は、設定が無ければ行を読まず、捨てた数にも入らない)
- 引き受けるコスト: A の 2 段目の軸が増える。当たり・凍結の多い時は A の行が増え、印の無い利用者の行が上限で落ちやすくなる (`user_last_seen` が進まない向き。`activity_truncated_hours` に出る)
- 引き受けるコスト: `suspension_open` の表 (凍結の数だけの行)
- 引き受けるコスト: 登録と WAF の要求を送り元と時刻で結ぶので、NAT の後ろでは取り違えうる (`ambiguous`。重さは後の動きで決め、結びだけでは high にしない)
- 引き受けるコスト: ACFP と JA4 で見えるのは Web の登録だけ。アプリの登録は `via` の偏りでしか見えない
- 引き受けるコスト: 新しいチェック 4 つの playbook と、`backfill` という新しいコマンド

## 確かめた点

- Count のルールグループが付けたラベルが、WAF のログの `labels` に載るか: **載る** (確かめた。2026-12-07、実運用のログ。背景の「実運用のログで確かめたこと」)

## 未確認の点 (実装の前に sandbox で)

- `strcontains(@message, …)` を `sum` する列を 60 本足したときの、1 本目のクエリの時間と、`"name":"<ラベル>"` の形が実際のログの書き方 (空白の有無) と合うか
- A の 2 段目に null になりうる軸 (罠・凍結の 9 つ) を足しても、ふつうの要求の行が落ちず増えないこと
- ACFP を登録のページと作成のパスに入れたとき、GET と POST のそれぞれに付くラベルの内訳 (1 段目の数の読み方)
- 作成の POST と `signup` の行の時刻の差の散らばり (`join_window` の値)、同じ送り元・同じ分の作成の POST の重なり (`ambiguous` の割合)
- `backfill` で 1 本目のクエリを過去の日に流したとき、今の日の値と同じ値になること (テストのシミュレーターと sandbox の両方で)

## 追記

### 段 1 (罠) の実装で決めたこと (2026-12-07)

- **`lock_without_suspension` は段 3 (凍結) で足す**: lock の要求に同じ request_id の凍結の行があるかは、凍結の行の設定 (`request.suspension`。2 節) が無いと決められない。
  段 1 では数えず、段 3 で A の同じ行に凍結の行の印を足して数える (開発リードの判断)。1 節の data の「`lock` に対する凍結の行の有無」と、doctor の warn も段 3 で入る
- **知らない結果 (`other`) は record と同じ medium**: 0 節の「知らない値は `other` に寄せて数え、行ごと落とさない」に従い、報告もする (見落とさない向き)。
  doctor が「罠の行の知らない結果・種類」を warn に出すので、アプリの新しい値はそこで気付く
- **当たった利用者の ID は罠の行の `id` だけ**: 1 節の「利用者の種類は同じ要求の actor の行の `kind`」は使わない。罠だけを読むソース (state も signup も読まない) では A の軸に actor の種類が無く、
  種類のために軸を足すと行が利用者ごとに割れる。data の `ids` は ID だけを並べる
- **送り元ごとの日の値の名前**: 1 節の判定の材料は `trap_ip_hits`・`trap_ip_ids`・`trap_ip_reasons`・`trap_ip_first`・`trap_ip_last`・`trap_ip_dropped`・`trap_ip_hours`
  (From は `http_user_activity`。設計書 2-14)。日の値 `trap_hits`・`trap_skip`・`trap_invalid`・`trap_unknown` (From は `http_user`) は 1 節のとおり
- **送り元の束の `related`**: data の `related: [trap_hit]` と `prefix`・`same_prefix_ips` で指し合う (Key は送り元のまま)。JA4 の束ねは 1 節のとおり 6 段目
- **証拠**: 6 節の集合 `names`・`kinds`・`results`・`ids` を data に置く。0103 の実装で証拠の表に写す

### 段 2 (ラベルの件数の記録) の実装で決めたこと (2026-12-07)

- **`waf_managed_labels` はチェックではない**: finding を出さず、日の値・coverage・doctor・observation だけ。`checks:` の下に置くが、プロファイルには入れない
  (waf_review の `trusted_cidrs` と同じ、収集の条件の置き場所)。`sources`・`labels` は集計条件 (overrides で変えられない)
- **列の名前はラベルの名前のハッシュから作る**: 3 節の「ラベルの名前の順で番号を決める」は、ラベルを足すと後ろの番号がずれ、同じ日の時の部品の行の列を別のラベルと取り違える。
  名前の SHA-256 の頭 12 桁にする (ADR 0100 の系統の列の「位置でなく名前から」と同じ考えを、名前に使えない文字 `:`・`-` を避けて実現する)
- **doctor の「全部 0 の日が続けば warn」は直近 24h で見る**: doctor はストアを開かない。費用の実測で既に直近 24h を読む 1 本に、ラベルの列を足して流す (読む量は同じ)。
  日ごとの材料は run の coverage (`days_with_any` / `days`)。`--no-measure-scan` は数を見ない
- **`AvailableLabels` は doctor だけが読む**: 名前空間と同じ `DescribeManagedRuleGroup` の応答にあり、権限は増えない。run の snapshot (waf_config) には書かない
  (全部のルールの項目が増えて「変わった」にならないように)。名前空間の後ろだけの名前が返っても比べられるよう、完全な名前にそろえる
- **observation (`label_config_drift`) は waf_review (weekly) が出す**: proposals は waf_review の置き場所なので、週の窓のうち「ほぼ全部」の日を WebACL と名前空間ごとに 1 つにまとめる
- **長さ**: 60 個の長い名前では `waf_lines` が上限 (9000 文字) を超えうる。超えれば `config check`・doctor が ng、run はそのソースを誤りにする。雛形の推奨 (21 個) は収まる

### 段 3 の前半 (凍結の行の読み取り) の実装で決めたこと (2026-12-07)

- **段 3 を 2 つの PR に分ける**: 前半は凍結の行の読み取り・日の値・coverage・doctor・`lock_without_suspension`。後半は凍結の対象と操作者を A の軸に足し、
  時ごと・操作者ごとの日の値、表 `suspension_open`、チェック `account_suspension` の 3 つの判定、`trap_hit`・`user_inactive_access` の `related`
- **日の値の数は解釈率のクエリで数える**: 2 節は「クエリは A に混ぜる」と書くが、`suspension_events`・`suspension_invalid`・`suspension_unknown` は罠の `trap_hits` と同じく
  解釈率のクエリの 2 段目の軸 (`susp_action`・`susp_by_kind`。ID は軸にしない) で数える。A は時の単位で続きから読むので、日の合計を作り直せる場所が解釈率のクエリにある。
  時ごと・操作者ごとの数 (後半) は A の軸から作る
- **`lock_without_suspension` の日の値の名前は `trap_lock_without_suspension`**: 罠の日の値 (`trap_*`) と並べる。送り元ごとは `trap_ip_lock_without_suspension` (A)
- **凍結の行が形に合わない lock は数えない**: 凍結の行はあったので、「行が無い」ではない (`suspension_invalid` に数える)
- **A の旧い部品は数えない**: A の時の部品は残る。凍結の行の数の列 (`a_susp_lines`) の無い部品の行は、凍結の行を読んでいないので「無い」と読まない
- **重大度も証拠も変えない**: `lock_without_suspension` は trap_hit の data と summary に添えるだけ。罠が凍結を言ったのに行が無いのはアプリの側の問題で、送り元の怪しさは変わらない (doctor の warn で知らせる)。
  数なので、0103 の証拠 (集合) にも入れない
- **A の長さ**: 凍結の行は値ごとの突き合わせを置かず、つないだ組に形を 1 度だけ当てる (4 つとも必須で、どの値も空白を含まないので同じものを受ける)。それでも A に約 780 文字を足す
  (罠は約 1230 文字)。actor (state・by)・auth・signup を全部読む設定では、罠と凍結に passed_exempt 2・after_reset 2 までなら上限 (9000 文字) に収まり、after_reset を 3 つにすると超える。
  超える組み合わせは、ほかの行と同じく LongQueries が返し、config check と doctor が止める (`TestActivityQueryLengthCombinations`)。段 3 の後半は凍結の対象と操作者を A の軸に足すので、さらに長くなる。
  A の長さの余白の作り方 (上限の見直し、罠と凍結の A を分けるかどうか) は後半の前に決める

### 段 3 の後半の前半 (凍結の対象と操作者・表 suspension_open) の実装で決めたこと (2026-12-07)

- **後半も 2 つの PR に分ける**: この PR は凍結の対象と操作者の軸・時ごと・操作者ごとの日の値・表 `suspension_open`。次の PR がチェック `account_suspension` と related
- **対象と操作者の軸は A でなく解釈率のクエリに足す (案 C)**: 2 節は「クエリは A に混ぜる」と書くが、A は passed_exempt・after_reset・罠・凍結を重ねると長さの上限 (9000 文字) に近い。
  解釈率のクエリは凍結の行を既に数えていて、どの組み合わせでも収まる。凍結の無い要求ではどれも null なので、行が割れるのは凍結の要求だけ。同じロググループをもう 1 本読む費用も出ない。
  却下した案: 上限 9000 を上げる (余白の理由を確かめていない)、罠と凍結の A を分ける (費用が増える)
- **行の上限**: 解釈率のクエリは `lines_total` の多い順に 10000 行まで残す。1 時間 (hourly のソース) に数千件を超える凍結では、凍結の行から落ちる。並べ方は変えない (変えると解釈率が崩れる)。
  そのときの数は下限 (truncated に出る) で、急増と API の鍵の判定はその数でも鳴る。表に入らない対象が出るので、「残る凍結」は少なめになる
- **時は凍結の行のある要求の最初の時刻**: 行に要求の最初の時刻の最も早いものと遅いもの (`rl_susp_t0`・`rl_susp_t1`) を持たせる。hourly のソースは部品が 1 時間なので正確。
  日の頭から読むソースでは、同じ日に同じ操作者が同じ対象に同じ action を 2 度したときだけ、時の値が概数になる
- **`suspension_by_operator_hour` を足す**: 2 節の判定「API の鍵の凍結の日の数か時の数が、その操作者の平常帯を超えた」の時の数の材料。2 節の日の値の表には無かった
- **表に `last_lock`・`last_release` を足す**: 2 節の表は lock で作り release で消す形。時ごとの回は同じ日を何度も作り直し、読み残した前の日を後から当てることもある。
  行を消さずに最後の lock と release の大きい方を残し、開いているかを「最後の lock が最後の release より後」で決めれば、どの順に当てても結果が変わらない。
  `locked_at` は閉じていた行が開くときだけ決める (2 節の「既にあれば locked_at を変えない」)。保持で消すのは最後の動きが古い行で、開いていたものの数を `suspension_open_dropped` に残す
- **表を持つソース**: `request.suspension` を書いたソース (チェックの設定ではなく、行を読む設定で決める。日の値と同じ)
- **前半の版の部品**: ID の列の無い部品の行は数 (と時の値) だけを数え、操作者の値と表には入れない (捨てた行にしない)

### 段 3 の後半の後半 (判定と related) の実装で決めたこと (2026-12-07)

- **残る凍結は別のチェック `account_suspension_open` にする**: 2 節は 3 つの判定を 1 つのチェックに置くが、finding の Mode (event・state) はチェックの単位で決まる
  (checks.Diff・engine の min_severity・doctor・プロファイルがどれもチェックの Mode を読む)。急増と API の鍵 (event 型) は `account_suspension`、残る凍結 (state 型) は
  `account_suspension_open` (daily)。設定は `checks.account_suspension` の 1 つのまま (7 節の形)。却下した案: Diff に Key ごとの Mode を足す (finding の一生 (ADR 0103) に触れる)
- **急増は lock だけを数える**: 解除 (release) の急増は締め出しではない。`other` の種類は急増を見ない (種類が分からない)
- **「凍結の行を読んだ日」**: ソースの `lines_total` のある日のうち、表の始まりの日 (`suspension_open_since`。時ごとの値を書き始めた日) 以後。2 節の「A を読み終えた時のある日」は、
  案 C で材料が解釈率のクエリに移ったので、その行を読んだ日にした。読んで凍結の無い日は 0 (ADR 0090)
- **API の鍵の平常帯**: `baseline_days` に凍結のある鍵は、日の数が日の平常帯 (中央値 × `factor`、下限 `min_count`) を超えたか、時の数が同じ時の平常帯を超えたら high。
  凍結の無い鍵は `api_key_min_count` 以上。読んだ日が `min_baseline_days` に満たない間も、平常の有無で判定する (急増と違い止めない。鍵の判定は high で、平常の無い鍵の下限が高い)。
  証拠の段 `count` は、日の数がしきい値の何倍か (1 以上)
- **data の対象の ID**: 急増の `open_ids` は、その日に凍結してまだ解除されていない対象 (表から。最大 20)。解除済みの対象は日の値に ID を残さないので出せない
- **残る凍結の Fingerprint は重大度だけ**: 2 節の表は「開いている凍結の ID の要約」だが、ID の出入りのたびに changed で通知することになる。数と ID は data に置く
- **`max_open` に `other` を足す**: 知らない種類の上限 (既定 50)。7 節の 3 つの種類の既定は変えない
- **`user_inactive_access` の related**: S の利用者の ID (`<種類>:<ID>` の ID) に、`system` の開いている凍結があれば `suspended_by: system`・`suspended_at` と `related` に `trap_hit` を添える。
  表 `suspension_open` は開いている凍結だけを持つので、解除された後の S には添えない

### fast のプロファイルに入れるもの (2026-12-07、開発リードの判断)

- 6 節の候補のうち、`trap_hit` (lock) と `account_suspension` (api_key) を 0101 の `fast` に入れた (雛形の `fast` は hourly と同じ周期のチェック。`min_severity: high` なので、届くのは lock・API の鍵の high だけで、record・急増の medium は daily のまま)。
  入れないと、15 分の取得の一式 (hourly を回さない) では、これらの high が daily まで遅れる。`signup_burst` の束は段 4 の後に決める

### 段 4 (送り元の束と登録の方法) の実装で決めたこと (2026-12-07)

- **JA4 は段 6 に送る**: 5 節の表のとおり、段 4 は束と方法の偏り。束の high への上げは、方法の偏りと罠の当たりで始める (JA4 は段 6 で足す)
- **束は 2 つ以上の送り元のときだけ**: その日に 1 つの送り元からしか登録の無い束は日の値に残さず、窓の送り元が 1 つの最大の窓は判定しない。
  1 つの送り元の集中は送り元の判定 (high) が受け持ち、同じ集中を束 (medium) で 2 度報告しない。窓の最大が同じなら、送り元の多い窓を取る
- **`source_ips` の送り元は引く**: 束の窓の中の送り元ごとの数は持たない (日の値が増える) ので、その送り元のその日の数を窓の最大から引き、窓の送り元の数からも 1 引く (少なめに数える向き)
- **`shared_sources` は束を丸ごと覆う項目だけ**: shared_sources の項目は /24・/48 より狭くできないので、束と同じ広さの項目だけが効く。束の一部の送り元の項目では、束の下限を上げない
- **方法の偏りの Key は `via=<方法>|<日>`**: 6 節の `via|<via>|<日>` は、片付けの表で Key の接頭辞を書く形 (`|` が表の区切りになる) に合わないので、`unknown_state=` と同じく `=` で区切った
- **方法の偏りに `via_min_baseline_days` を足す** (既定 7): 7 節に無い。急増と同じく、平常の短い間は判定しない。「登録を読んだ日」は、signup の行で数えるソースの `signup_hours` のある日。
  方法の無い登録は数えない。読んだ日が足りない間の注記は出さない (signup_burst は注記を出す仕組みを持たない。後で要れば足す)
- **束の medium は ack できる**: 同じ日に方法の偏りか罠の当たりが重なれば、同じ Key のまま high に上がる。方法の偏りの medium は上がらないので ack できない
- **罠は trap_hit の設定に従う**: 束に重ねる罠の当たりは、`trap_hit.sources` のソースと `names` の罠だけ (`skip` は日の値に送り元が無いので重ならない)

### 段 5 (ラベルの急増 `waf_label_spike`) の実装で決めたこと (2026-12-07)

- **`signup_burst` は 0101 の雛形で既に `fast` にある**: 「fast に入れるもの」の残り (`signup_burst` の束) は、雛形の `fast` が hourly と同じ周期のチェックなので既に入っている。束の high (方法の偏り・罠が重なったもの) も 15 分で届く
- **`waf_label_spike` は `fast` にも入る** (hourly と同じ周期): medium だけなので、`min_severity: high` の `fast` からは届かず、daily が報告する
- **ソースは `waf_managed_labels.sources`**: 急増のチェックにソースを持たせない (同じソースを 2 か所に書かせない)。時の値は `collect: hourly` のソースにしか無いので、`labels` を書いたら、
  その中に `collect: hourly` のソースが 1 つは要る (`config check` が止める)。`labels` は `waf_managed_labels.labels` の部分集合で、overrides で変えられない (数えていないラベルを書けば黙って鳴らなくなる)
- **平常帯に数える日**: ソースを読んだ日 (`lines_total`) のうち、そのソースが時の値を書き始めた日 (どれかのラベルの `waf_label_hour` の最初の日) 以後。日の頭から読んでいた間の日 (時の値が無い) を 0 と数えない。
  加えて 3 節のとおり名前空間の始まりの日以後。名前空間の無いラベル (`awswaf:managed:token:` など) は、数えるどれかのラベルが初めて付いた日から (そのラベル自身の初めての日にすると、まれなラベルの初めての急増の日に平常帯が無くなる)
- **蓄積待ちの注記**: `account_suspension` と同じく `coverage.notes` に出す。ただし下限 (`min_count`) を超える時がある日だけ (ふだんの少しのラベルで毎日注記を出さない)
- **`related` は signup_burst だけ**: `signup_waf_risk` は段 6 で足す。3 節のとおり、`signup_burst` の finding が同じ日にあれば、ラベルの名前空間によらず `related` で指し、ACFP のラベルなら `with_signup_burst: true`。重大度は上げない
- **片付けは snooze・resolve だけ**: medium のまま上がらないので ack は許さない (0068)

### 段 6 の最初の PR (WAF のログとの突き合わせのクエリと JA4 の束ね) の実装で決めたこと (2026-12-08)

- **段 6 を 3 つの PR に分ける** (開発リードの了承): 6a はクエリ `signup_waf` と日の値、signup_burst の JA4 の束ね。6b は `signup_waf_risk`。6c は trap_hit の JA4 の `related`。
  クエリの形は 6a で決め切る (作成の POST・罠の入口・危険のラベルの印を全部入れる)。6b・6c は部分の行から日の値を足すだけで、クエリを変えない
- **罠の入口はメソッドを問わない** (開発リードの判断): 罠は GET でも踏まれる。作成は POST だけ。メソッドは stats の軸に置く。終わりの action は問わない (止めた作成の POST も同じ道具の試み)
- **読む量**: wafv2 のソースに 1 本足し、時の単位で続きから読む。何回 run しても 1 日に WAF のログ 1 日分 (client_mix と同じ増え方)。`checks.signup_waf.sources` に書いたソースだけ。
  doctor の `cost` の行と `signup_waf_cost` の行に別に出す
- **パス**: `creation_paths` と `trap_hit.waf_paths` は前方一致・大小文字を問わない (ACFP の作成のパスと同じ)。`/` で始まり英数字と `/_.~%:@-` だけ (クエリから抜け出せない)。
  `strip_path_prefix` は付けない。`trap_hit.waf_paths` と `signup_waf_risk.labels` は `signup_waf.sources` が要る
- **行の上限**: 並べ替えない。上限に当たった時は少なめに数え、日の値 `signup_waf_truncated` に残す (client_mix と同じ)
- **JA4 の束ね** (4 節): 窓の中の作成の POST の最大が `ja4_min_count` (既定 5) 以上、その窓の送り元が `ja4_min_ips` (既定 3) 以上、平常の割合が `ja4_common_share` (既定 5%) 未満 → medium。
  平常の割合は、直近 `ja4_baseline_days` (既定 14) 日のうち signup_waf を読んだ日 (`signup_waf_hours`) の作成の POST に占めるその JA4 の割合。読んだ日が `ja4_min_baseline_days` (既定 7) に
  満たない間は判定しない。日の値に残すのは、その日に 2 つ以上の送り元から作成の POST のあった JA4 だけ (1 つの送り元は送り元の判定が受け持つ)
- **Key は `ja4=<JA4>|<日>`**: 片付けの表の接頭辞に `|` を書けないので `via=` と同じ形。medium のまま上がらないので ack は許さない
- **束との重なり**: 束の送り元を含む JA4 の束ねが同じ日にあれば、束の finding を high にする (`with: ja4`、`related_ja4`)
- **signup_burst は `OptionalNeeds` で `waf_signup` を引かせる**: signup_waf を書かなければ引かず、取れなくても signup_burst を skip しない

### 作成のパスと罠の入口のパスを全体一致に直す (2026-12-08、開発リードの指摘)

- 段 6 の最初の PR (上の「パス」) は前方一致にしていたが、作成のパスが `/users` なら `/users/sign_in`・`/users/password` (パスワードの再設定) の POST まで作成に数えてしまう。
  ほかのクエリの paths と同じく、**glob の全体一致** (`*`・`**`・`:id`。問い合わせとフラグメントは見ない) に直す。大小文字を問わないのはそのまま
- 却下: 前方一致のまま、利用者に除くパスを書かせる案。書き漏れると数えすぎになり、ほかのクエリと書き方が食い違う

### 段 6 の 2 つ目の PR (`signup_waf_risk`) の実装で決めたこと (2026-12-08)

- **突き合わせはチェックの側で行う** (開発リードの了承): WAF と登録は別のソースで、続きから読む位置が別々に進む。収集の時にソースをまたいで結ぶと、片方だけ読み進んだ日を作り直せない。
  両方を日の値にして、チェックで結ぶ
- **WAF の側の日の値**: 危険のラベルの付いた作成の POST の (送り元, 分) だけを残す (`signup_waf_risk_posts` ほか)。1 日 500 組まで。クエリは変えない (6a で決め切った形)
- **登録の側の日の値 `signup_ids`**: その日の登録の成功のすべて (利用者の ID・送り元・時刻)。`signup_waf_risk.labels` を書いたときだけ (opt-in)、1 日 5000 件まで、超えた数は dropped。
  保持はほかの日の値と同じ。利用者の ID と送り元がストアに残ることを playbook に書く (開発リードの了承)。却下: 危険な POST のあった送り元の登録だけを残す案 (収集の時にソースをまたぐので、上と同じ理由で壊れやすい)
- **結び方**: 同じ送り元で、登録の時刻が危険な POST の分の [始まり − `join_window`, 終わり + `join_window`] の中。同じ分に同じ送り元の作成の POST が 2 件以上か、結んだ登録が 2 つ以上なら `ambiguous`。
  allowlist の source_ips の送り元は結ばない (signup_burst と同じ)
- **後の動き (high)**: 登録の日から `follow_days` 日の間の、その利用者の trap_hit の当たり (`trap_ip_ids`。ID の `<kind>:` の後で比べる)・user_multi_source と user_inactive_access の finding。
  finding はストアに記録したもの (前の run まで) を見るので、1 回遅れて上がることがある。上げるために、評価する日の `follow_days` − 1 日前の登録から見直す
- **後の段に回すもの** (開発リードの了承): `client_mismatch` の high (利用者でなく JA4 の系統の単位で、利用者に結ぶ材料が無い) と、`first_use` (今は束の送り元の ID にしか無い)
- **片付け**: medium は同じ Key のまま high に上がるので ack できる。high は ack を止める

### 段 6 の 3 つ目の PR (trap_hit の JA4 の related) の実装で決めたこと (2026-12-08)

- **材料**: signup_waf の部分の行の罠の入口の印 (tp) から、(送り元, 分, JA4) ごとの数を日の値 `signup_waf_trap_ja4` に残す。メソッドは問わない。1 日 500 組まで。クエリは変えない (6a で決め切った形)
- **引き当て**: WAF のログに request_id は無いので、アプリの当たりの最初と最後の時刻 (`trap_ip_first`・`trap_ip_last`) の前後 1 分の、同じ送り元の JA4 を引き当てる
- **related だけ**: 同じ日に同じ JA4 の別の送り元の finding があれば、互いを `related: [trap_hit]` と `same_ja4_ips` で指す。JA4 は Key にも重大度にも使わない (1 節のとおり)。
  ふつうのブラウザの JA4 で偶然重なることがあるので、playbook に書く。平常の割合で珍しい JA4 に絞る (signup_burst の `ja4_common_share`) のは、実データで重なりが多ければ後で足す
- trap_hit は `OptionalNeeds` で waf_signup を引かせる (`trap_hit.waf_paths` と `signup_waf.sources` を書いたときだけ。取れなくても skip しない)

### A の旧い部品の見分けを直す (2026-12-10)

- **誤り**: 段 3 の前半では、凍結の行の数の列 (`a_susp_lines`) の無い行を旧い部品とみなした。実際の Insights は、0 件の `count(<列>)` と、値のある行の無い `sum` を `"0"` でなく列なしで返す。
  そのため、凍結の行の無い罠の lock がどれも旧い部品に見え、送り元ごとの `trap_ip_lock_without_suspension` (trap_hit の `lock_without_suspension`) に数えられなかった。
  日の値 `trap_lock_without_suspension` は解釈率のクエリから作り、列の有無を見ないので、この誤りは無い
- **直し方**: 凍結の行を読んだ部品の、罠の当たりの行に、置く前に印 `a_susp_read` を書き添える。印のある行は、列なしを 0 件と読む。印も列も無い行は、今までどおり数えない
- **影響**: この版より前に置いた部品には印が無い。部品が入れ替わるまで (既定で 3 日)、その分は数えない
- テストの模擬 (`cwlogstest.Sim`) も `"0"` を返していたので見つからなかった。本物に合わせた
- 2026-12-17 (ADR 0131): `signup_ids`・`trap_ip_ids` は、`metrics` と raw でなく期限のある表 `user_ip_metrics` に置く。`signup_waf_risk` は、罠の当たりの記録が無い日があれば medium のまま data の `later_unknown` に日を書く
