# user_inactive_access: 有効でない利用者の身元で来た要求

## この指摘の意味

アプリが actor の行に `state=` を付けた利用者 (退会した・止められた、など。ふつうに使える状態でない身元) の要求があった (hourly と daily)。
平常帯は持たない。有効でない身元で要求が**通る**ことは、アプリの作りとして起きてはいけない。乗っ取られたアカウントの古い cookie・token が使われている、
退会や停止の処理がセッションを失効させていない、の疑いとして扱う (ADR 0098 の 2 節)。

- **critical**: `checks.user_inactive_access.states` にある状態で、**通った要求**が 1 件以上。通った = 2xx、または GET・HEAD 以外の 3xx (送信の後の転送)
- **medium**: 同じ状態の要求が、その日はすべて拒まれた (401・403・GET の 3xx など)。アプリは拒めているが、古い cookie や token がまだ使われている記録。
  同じ日に通った要求が来れば、同じ Key のまま critical に上がる
- **passed_exempt (除外の入口)**: `checks.user_inactive_access.passed_exempt` に書いた (状態, メソッド, パス) の入口に当たって通った要求は、通った数に数えない (ADR 0105)。
  凍結などの状態でもアプリが通す作りの入口 (サインアウト、アプリの版の確認など) のため。件数は data の `passed_exempt` と summary に残る。
  除外の分しか通っていない組は medium (すべて拒まれたのと同じ)。除外の外で 1 件でも通れば critical
- **medium (`unknown_state=`)**: `states` にも `ignore_states` にも無い state の値の要求。値ごと・日ごとに 1 つ。アプリが新しい状態を出している
- **high・medium (乗っ取りの兆候)**: パスワードの再設定の後の利用 (R) などに添えた印の**強さ**で重さを決める (ADR 0107)。アカウントの乗っ取り (パスワードの再設定の穴、外に出た token) の疑いとして扱う
  - **R** (再設定の後の利用): パスワードの再設定 (auth の行の `via=reset`) の後 `reset_window` (既定 1h) の中に、その利用者の要求があった。R だけでは報告しない (正規の再設定は毎日ある)
  - **high**: R と**強い印** 1 つ以上、または R と**弱い印** 2 つ以上。**medium**: R と弱い印 1 つ (hourly では鳴らず daily に残る。同じ日に印が増えれば同じ Key で high に上がる)
  - **N+D** (休眠のアカウントが、`return_gap` (既定 1 日) 以上空けて、直前の `reset_window` に auth の成功の行なしに戻った): 強い X と重なれば high、弱い X と重なれば medium
  - 強い印: **強い X** (下)、**有効でない状態のアカウント** (`inactive_state`。同じ日に `states` の状態の actor の行を持つ。退会・停止のアカウントの再設定)
  - 弱い印: **弱い X**、**休眠** (`dormant`。D。休眠の後に戻る正規の利用者は、パスワードを忘れていて再設定から戻ることが多い)
  - **X (怪しい送り元)** は、再設定か利用の送り元が、次のどれかに当たるとき。allowlist の `source_ips` の送り元は X にしない
    - 匿名のネットワークの出口 (`anonymous`。`ip_ranges` の `tor_exit`): `checks.user_inactive_access.anonymous: true` (雛形の値) なら**強い**、書かなければ弱い。中継・共有でも強い
    - 怪しい IP の一覧 (`ip_list`。`suspect_ip_reasons` の理由): 理由が `strong_ip_reasons` (雛形は `[waf_block, probe]`) なら**強い**、ほか (雛形では `sign_in_failure`) は弱い
    - その日に `reset_window` の中で 2 つ以上の id を再設定した送り元 (`reset_many`)・その日の `signup_burst` の送り元・
      その送り元の時にその利用者が `user_multi_source.critical_wide` 以上の広い送り元から使われた (`multi_source`。user_multi_source も同じソースを読むときだけ): **強い**
    - クラウドの事業者の範囲 (`cloud`。`cloud_ranges`): 弱い
    - **送り元が中継の出口 (`ip_ranges` の `icloud_relay`) か `shared_sources` なら、匿名のネットワークを除き、どの理由でも弱い** (共有の出口で、一覧に載るのは出口を共有する誰かの振る舞い)。
      `relay_ranges` の値によらない。`relay_ranges: true` (雛形の値。ADR 0104) なら、中継の出口の `ip_list`・`cloud` は `x_reasons` に入れず `relay` の `not_x` に残す (弱い X に数える)
    - 弱い X は、理由と送り元がいくつあっても 1 つ (中継の出口はクラウドの範囲にも一覧にも同時に当たりやすい)
  - 報告しない組 (R だけ・N だけ・D だけ・N+D など) の数は report の coverage.notes に「報告しない印の組」(R・N・D の組) と「X を足した組」として出る。
    報告した組の印ごとの数 (`x=strong` など) も「報告した組の印」として出る (強弱を実データで見直す材料)
  - 同じ利用者・同じ日に S (有効でない状態の要求) があれば 1 つの finding にまとめる (重大度は重い方。`signals` に `S` も並ぶ)
  - R・N は、auth の相手 (`auth_kind`・`auth_id`) を読むソースでだけ決まる。auth の行を出さない経路 (再設定の API など) の再設定は見えない (`arata help ai user_id`)
- 数えるのは `checks.user_inactive_access.sources` に書いた request_lines のソース (request.user_id に `user_state` を書いたもの)。既定は空で、書かなければ読まない。
  `ignore_states` の状態 (例 `unconfirmed`: メールの確認の前でも使える作り) は数えるだけで指摘にしない。`state=active` は state なしと同じ
- 代わりにログインした操作 (`by` の付いた要求) は数えない
- Key は `<kind>:<id>|<日>` (利用者ごと・日ごとに 1 つ。同じ日の複数のソース・複数の state は 1 つにまとめる)。`unknown_state` は `unknown_state=<値>|<日>`
- 材料は Logs Insights のクエリ (user_activity) を時の単位で続きから読んで作る (同じ時を 2 度読まない)。1 日に読む量は、そのソースの 1 日分
- data: `user` (`<kind>:<id>`)、`date` (UTC の日)、`states`、`requests`・`passed`・`rejected` (要求の数。`passed` は除外の入口の外で通った数)、
  `passed_exempt` (除外の入口に当たって通った数。1 以上のときだけ)、`first_at` (その日の最初の要求の時刻。RFC 3339)、
  `first_ip` (その送り元。読めなければ無い)、`signals` (印の組。`S`・`R`・`N`・`D`・`X` の順)。`unknown_state` は `state`・`date`・`requests`・`unknown_state: true`。
  印の組 (high・medium) は `marks` (印の並び。`[{"name": "x" | "inactive_state" | "dormant", "strength": "strong" | "weak"}]`、名前の順)、
  `r_severity` (R の組の重大度。S と重なって critical になっても読める)、`reset_at`・`reset_ip` (R の再設定の時刻と送り元)、`use_at`・`use_ip` (利用の最初の時刻と送り元)、`prev_date` (D のとき。前回の活動の日。記録なしは `none`)、
  `x_reasons` (X のとき。送り元 → 理由の一覧: `anonymous`・`ip_list`・`cloud`・`reset_many`・`signup_burst`・`multi_source`)、
  `anonymous` (再設定と利用の送り元のうち匿名のネットワークの出口のもの。送り元 → `{provider}`)、
  `relay` (再設定と利用の送り元のうち中継の出口のもの。送り元 → `{provider, region, not_x}`。`not_x` は中継の出口のために X にしなかった理由で、外さなければ無い)。
  作られた ID が同じ日の `signup_burst` の送り元のものなら `related: [signup_burst]` と `signup_ip`
- **D (休眠)** は、前回の活動の日が `dormant_days` (既定 90) より前か、記録の無い利用者。arata は利用者ごとの最後の活動の日 (種類・ID・日だけ) をストアに持つ。
  D だけでは報告しない。数は report の coverage.notes に「報告しない印の組」として出る。始まりの日から `dormant_days` が過ぎるまでは「分からない」で、残りの日数が notes に出る

## まず確かめること

1. **critical なら、先にその利用者のセッションと token を失効させることをアプリの管理者に提案する** (確かめるより先に止める)。人が判断して実行する
2. `first_at` からのその利用者の要求をアプリのログで見る。CloudWatch Logs Insights で、時間を絞り、actor の行の ID で引く。
   例 `fields @timestamp, @message | filter @message like "actor kind=user id=<ID> " | sort @timestamp asc | limit 200` (Insights はスキャン量で課金されるので期間を絞る)。
   同じ request_id の行で、パス・メソッド・ステータスを見る
3. 通った要求が何をしたか (読んだだけか、送信・変更があったか) をアプリの管理者に確かめてもらう。利用者の特定はアプリの側で行い、レポートや通知に個人を書かない
4. 退会・停止の処理が、その利用者のセッションと「ログインの保持」の token を失効させているかを確かめる。再設定の経路や API の経路も含めて、
   token を出す全部の経路が auth の行を出しているか (`arata help ai user_id`)
5. `first_ip` の IP の、ほかの指摘 (login_bruteforce・probe_paths・rate_limited_ip・signup_burst) を `arata review --format json` で探す
6. 印の組 (high・medium) なら、まず `marks` と `r_severity` を見る (どの印で上がったか)。`reset_at` の前後のその利用者の要求を引く。再設定の依頼のメールがどこに送られたか (メールアドレスの変更が先にあったか) をアプリの管理者に確かめてもらう。
   `x_reasons` に `reset_many` があれば、同じ送り元が再設定したほかの id も同じ日の finding か coverage.notes で探す。
   `multi_source` があれば、同じ利用者・同じ日の user_multi_source の finding の `sources` と `block_hint` を見る。
   `relay` があれば、その送り元は中継の出口 (多数の利用者が共有する)。止める案にその IP を入れると、同じ出口のほかの正規の利用者も止まる。`not_x` の理由は弱い材料として見る。
   `anonymous` があれば、匿名のネットワーク (Tor の出口) から再設定か利用があった。正規の利用者が使うことの少ない形として、ほかの印と並べて見る。
   medium (弱い印 1 つ) で、再設定が数分の内に同じ送り元から順に進んだ (申し込み → メールのリンク → 更新) なら、本人の再設定のことが多い
   N があれば、その利用者に token を出した経路で auth の行の無いもの (再設定の API、メールの確認のリンク、モバイルの token の出し直しなど) を探す (`arata help ai user_id`)

## 判断の分かれ目

- **アプリの作りによる誤報**: その状態の利用者にもアプリが通す作り (停止しても閲覧だけ許す、確認の前でも使える) なら、その状態を `states` から外して `ignore_states` に書く
- **少数の入口だけを通す作り** (凍結中もサインアウト・版の確認だけは 2xx): 状態は `states` に残したまま、その入口を `passed_exempt` に書く。
  例 `passed_exempt: [{ states: [suspended], method: GET, path: /api/app/version }]`。`path` は glob (`*` は 1 区間、`**` は 0 区間以上、`:id` は数字か UUID) で、
  常に全体一致。問い合わせ (`?…`) は書かない (照合で見ない)。`method` は必須で、メソッドごとに 1 行。書く入口は、凍結した利用者に何も渡さない入口に限る
  (除外は本文や問い合わせを見ない)。どの入口が通っているかは「まず確かめること」の 2 のクエリで、そのパスとステータスを見て決める
- `passed_exempt` があっても critical なら、除外の外の入口で通っている。除外を広げる前に、その入口が本当に凍結した利用者に通してよい入口かをアプリの管理者に確かめる
- **要対応**: 退会・停止の後に通った要求がある。とくに送信・変更の要求、心当たりのない送り元、同じ日に複数の利用者
- medium (すべて拒まれた) は、ブラウザに残った古い cookie の再送のことが多い。件数が続く・送り元が変わるなら、token が外に出ている疑いとして critical と同じに見る
- `unknown_state`: アプリの側に、その値の意味を確かめる。有効でない状態なら `states`、通す作りなら `ignore_states` に書く

## 対処の選択肢

緊急度の順。セッションの失効や設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: その利用者のセッション・token の失効。退会・停止の処理にセッションの失効が無ければ、アプリの修正を提案する
2. **承認**: 対象外 (有効でない身元の要求は承認しない)
3. **expected_denied**: 対象外
4. **片付け**: 片付けは下の「片付け」の節
5. **設定の修正**: 状態の分け方は `checks.user_inactive_access.states`・`ignore_states`、通す作りの入口は `passed_exempt` (全体の checks: でだけ変えられる。overrides では変えられない。
   変えた後に読んだ時から効く。既に読んだ時の数は変わらない)

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| critical・high | なし | snooze・resolve |
| medium (`unknown_state=`) | なし | snooze・resolve |
| medium | あり | ack・snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか (medium は、すべて拒まれた S・弱い印 1 つの R・N+D と弱い X。どれも同じ日に通った要求や印が増えれば上がる)。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・Fingerprint の部分・state (`states`)・印 (`signals`)・送り元 (`sources`)・X の理由 (`x_reasons`)・通ったか (`passed`)・日。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。

- resolve: 確かめて片付いた (セッションを失効させた、アプリを直した)。Key に日が入るので、次の日の要求は新規として報告される
- ack (medium): すべて拒まれた要求だと確かめた。同じ日に通った要求が来れば critical として出直す。
  弱い印 1 つの R は、本人の再設定だと確かめた (アプリの側で利用者に確かめた、流れが本人の形)。同じ日に印が増えて high になれば出直す
- `unknown_state`: `states` か `ignore_states` に書いてから resolve する
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 利用者のメールアドレス・氏名・利用者名を要約や通知に書かない (`<kind>:<id>` と IP だけ)
- critical を「アプリが拒めているはず」と推測して片付けない (通った要求の数が根拠)
- IP を外部の検索・評判のサービスに送らない (利用者の IP を外に出す)
- セッションの失効やアカウントの操作を LLM が実行しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
