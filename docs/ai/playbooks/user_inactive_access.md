# user_inactive_access: 有効でない利用者の身元で来た要求

## この指摘の意味

アプリが actor の行に `state=` を付けた利用者 (退会した・止められた、など) の要求があった (hourly と daily)。
有効でない身元で要求が**通る**ことは、アプリの作りとして起きてはいけない。乗っ取られたアカウントの古い cookie・token の利用か、退会や停止の処理がセッションを失効させていない疑い (ADR 0098 の 2 節)。

- **critical**: `checks.user_inactive_access.states` にある状態で、**通った要求**が 1 件以上。通った = 2xx、または GET・HEAD 以外の 3xx (送信の後の転送。`request.rejected_paths` を除く)
- **medium**: 同じ状態の要求が、その日はすべて拒まれた (401・403・GET の 3xx など)。古い cookie や token がまだ使われている記録。同じ日に通った要求が来れば critical に上がる
- **passed_exempt (除外の入口)**: `checks.user_inactive_access.passed_exempt` の入口 (凍結中もアプリが通すサインアウトなど) で通った要求は、通った数に数えない (ADR 0105)。件数は data に残る。除外の分しか通っていない組は medium
- **relogin (入り直しの後)**: ロック中に外部の ID の連携 (`via=oauth`) で入り直した後の要求も、`relogin` に書いた状態なら通った数に数えない (同じ利用者・同じ IP・`window` の中で、前の 24h に `link_change` が無いとき。ADR 0123)。件数は `passed_relogin`。除外と入り直しの後のほかに 1 件でも通れば critical。入り直しの前に拒まれた要求 (アプリが古い token で送った 401 など) があっても下がる。入り直しの前に**通った**要求が同じ時・同じ IP に 1 件でもあれば、その時の分は下げない (ADR 0160)
- **medium (`unknown_state=`)**: `states` にも `ignore_states` にも無い state の値の要求。値ごと・日ごとに 1 つ
- **取り合いの見方** (`contention` を書いた設定だけ。ADR 0150): 再設定 (R) の重さを、下の印の強弱でなく、再設定の成功の後 24 時間の出来事で決める。匿名のネットワークの出口と `reset_many` の組だけは、下の印の強弱のまま出る
  - **high**: **取り合い** (再設定と別の場所からの、同じ利用者の、後 24 時間のログインの失敗か、前後 24 時間の別の再設定の成功) とアカウントの変更か退会 (`contention_change`・`contention_close`)、または**別の場所**からのアカウントの変更 (`change_elsewhere`)。**medium**: 取り合いと他人に届く書き込みだけ (`contention_outbound`。変更が続けば high に上がる)。**ほかは 1 件ずつ出さず**、日次の coverage.notes の 1 行と `coverage.resets` の一覧に出る **medium (`reset_surge=`)**: 件数の側の `no_link` か `update_repeat` が、過去の日の最大に比べて急に増えた。再設定の流れを迂回する攻撃か、アプリの入口の変更 **失敗した側が本人か相手かは、ログからは分からない。** どちらかに決めて書かない (追い出された本人の失敗も、相手が元のパスワードで試した失敗もある)
  - data の `contention`: `shapes` (上の形)・`reset_at`・`reset_group`・`other_groups` (別の場所。5 つまで)・`failures_elsewhere`・`resets_elsewhere_before`・`resets_elsewhere_after`・`changes`・`changes_elsewhere`・`account_close`・`outbound`。`previous_reset_only: true` は前の別の再設定だけで成り立つ取り合い、`cross_family: true` は IPv4 と IPv6 のまたぎ (回線を切り替えた本人のことがある)、`unknown_source` は読めない送り元の数、`unknown_hours` は失敗と変更を読んでいない時の数 (0 件ではなく分からない)
- **high・medium (乗っ取りの兆候)**: パスワードの再設定の後の利用 (R) などに添えた印の**強さ**で重さを決める (ADR 0107)。再設定の穴や外に出た token の疑い
  - **R** (再設定の後の利用): パスワードの再設定 (auth の行の `via=reset`) の後 `reset_window` (既定 1h) の中に、その利用者の要求があった。R だけでは報告しない (正規の再設定は毎日ある)
  - **high**: R と**強い印** 1 つ以上、または R と**弱い印** 2 つ以上。**medium**: R と弱い印 1 つ (hourly では鳴らず daily に残る。同じ日に印が増えれば high に上がる)
  - **N+D** (休眠のアカウントが、`return_gap` (既定 1 日) 以上空けて、直前の `reset_window` に auth の成功の行なしに戻った): 強い X と重なれば high、弱い X と重なれば medium
  - 強い印: **強い X** (下)、**有効でない状態のアカウント** (`inactive_state`。同じ日に `states` の状態の actor の行を持つ)、**リンクを開かない再設定** (`no_link`)・**更新の繰り返し** (`update_repeat`。中継・共有のまとまりでは見ない) (この 2 つは `flow` を書いたときだけ)、**再設定の後の危ない書き込み** (`sensitive_after`。`after_reset` に書いた入口への、再設定の後 `reset_window` の中の通った要求。本人の形 (`owner_shape: yes`) なら**弱い**。ただしアカウントの変更 (`email_change`・`password_change`・`link_change`・`account_update`・`payout_change`) が再設定と**別のまとまり** (/24・/64・中継の事業者) から来たら強いまま。ADR 0115)
  - 弱い印: **弱い X**、**休眠** (`dormant`。休眠の後に戻る本人は再設定から戻ることが多い)、**別の送り元からの申し込み** (`request_elsewhere`。リンクはあるが同じまとまりからの申し込みが無い。別の端末でメールを開く本人も多い)。再設定の送り元が中継の出口 (`icloud_relay`) なら印にしない (メールのアプリから中継を使うブラウザに移れば送り元が変わる。ADR 0119)。そのときも `flow.request_elsewhere: true` と `flow.request_elsewhere_unmarked: relay` が残り、本人の形にはならない (中継の弱い X は残る)、**別の送り元で開いたリンク** (`link_elsewhere`。`flow.link_elsewhere_window` を書いたときだけ。再設定と同じまとまりにリンクが無いが、`link_elsewhere_window` の中に、別のまとまりのリンクと、その前の (再設定かリンクと同じまとまりからの) 申し込みがある。携帯の回線やメールのアプリとブラウザの行き来で、リンクの前後に送り元が変わる本人が多い。`no_link` (強い) の代わりに付き、本人の形にはならない (X は下がらない)。指摘の文に「リンクは別の送り元で開かれている (リンクから再設定まで N 秒)」が出る。無関係な他人の申し込み → リンクと重なった本物の `no_link` もこの印になりうるので、ほかの印が無いかと、本人の後の動きを見る。ADR 0134)
  - **X (怪しい送り元)** は、再設定か利用の送り元が、次のどれかに当たるとき。allowlist の `source_ips` の送り元は X にしない
    - 匿名のネットワークの出口 (`anonymous`。`ip_ranges` の `tor_exit`): `checks.user_inactive_access.anonymous: true` (雛形の値) なら**強い**、書かなければ弱い。中継・共有でも強い
    - 怪しい IP の一覧 (`ip_list`。`suspect_ip_reasons` の理由): 理由が `strong_ip_reasons` (雛形は `[waf_block, probe]`) なら**強い**、ほか (雛形では `sign_in_failure`) は弱い
    - `reset_window` の中で 2 つ以上の id を再設定した送り元 (`reset_many`)・その日の `signup_burst` の送り元・その時にその利用者が `critical_wide` 以上の広い送り元から使われた (`multi_source`): **強い**
    - クラウドの事業者の範囲 (`cloud`。`cloud_ranges`): 弱い
    - **送り元が中継の出口 (`ip_ranges` の `icloud_relay`) か `shared_sources` なら、匿名のネットワークを除き、どの理由でも弱い** (共有の出口で、一覧に載るのは出口を共有する誰かの振る舞い)。`relay_ranges` の値によらない。`relay_ranges: true` (雛形の値。ADR 0104) なら、中継の出口の `ip_list`・`cloud` は `x_reasons` に入れず `relay` の `not_x` に残す (弱い X に数える)
    - 弱い X は、理由と送り元がいくつあっても 1 つ (中継の出口はクラウドの範囲にも一覧にも同時に当たりやすい)
  - coverage.notes に、報告しない組 (R だけ・N+D など) の数、「X を足した組」、報告した組の印ごとの数 (`x=strong` など)、再設定の流れの形ごとの数が出る (強弱を実データで見直す材料)
  - **再設定の流れ** (`flow`): 再設定の前の窓の中の、再設定の送り元と同じまとまり (/24・/64・中継の同じ事業者) からの段 (`request` 申し込み・`link` メールのリンク・`update` 更新。失敗も数える) の数。更新は `flow.window` の中、申し込みとリンクは `flow.link_window` の中を数える (書かなければ `window` と同じ。ADR 0113)。申し込みとリンクは actor の行が無いので送り元と時刻で結ぶ。本人の形は「リンクがあり、その前に申し込みがあり、更新が `max_update_attempts` 未満で、X と `sensitive_after` を除く強い印が無い」。
    **本人の形では送り元の疑い (X) を 1 段下げ**(強い X は弱い X に、弱い X は無しに)、`sensitive_after` を弱くする (上の例外を除く)。D・状態・流れの印は下げない。
    窓の日に段のクエリ (`reset_flow`) を読んでいない時があれば `owner_shape: unknown` (流れの印にせず X も下げない)
  - 同じ利用者・同じ日に S (有効でない状態の要求) があれば 1 つの finding にまとめる (重大度は重い方。`signals` に `S` も並ぶ)
  - R・N は、auth の相手 (`auth_kind`・`auth_id`) を読むソースでだけ決まる。auth の行を出さない経路 (再設定の API など) の再設定は見えない (`arata help ai user_id`)
- 数えるのは `checks.user_inactive_access.sources` に書いた request_lines のソース (request.user_id に `user_state` を書いたもの)。既定は空 (読まない)。
  `ignore_states` の状態 (例 `unconfirmed`: メールの確認の前でも使える作り) は数えるだけで指摘にしない。`state=active` は state なしと同じ。代わりにログインした操作 (`by` の付いた要求) は数えない
- Key は `<kind>:<id>|<日>` (利用者ごと・日ごとに 1 つ。同じ日の複数のソース・複数の state は 1 つにまとめる)。`unknown_state` は `unknown_state=<値>|<日>`
- 材料は Logs Insights のクエリ (user_activity)。1 日に読む量は、そのソースの 1 日分
- data: `user` (`<kind>:<id>`)、`date` (UTC の日)、`states`、`requests`・`passed`・`rejected` (要求の数。`passed` は除外の入口と入り直しの後を除く)、
  `passed_exempt`・`passed_relogin` (除外の入口・入り直しの後に通った数。1 以上のときだけ)、`first_at` (その日の最初の要求の時刻。RFC 3339)、
  `first_ip` (その送り元。読めなければ無い)、`signals` (印の組。`S`・`R`・`N`・`D`・`X` の順)。`unknown_state` は `state`・`date`・`requests`・`unknown_state: true`。
  印の組 (high・medium) は `marks` (印の並び。`[{"name": "x", "strength": "strong" | "weak"}, …]`、名前の順)、
  `r_severity` (R の組の重大度。S と重なって critical になっても読める)、`owner_shape` (本人の形か。`yes`・`no`・`unknown`)、
  `flow` (`flow` を書いて読めたとき。`window` (更新を数えた窓)・`link_window` (申し込みとリンクを遡った窓)・`link_elsewhere`・`link_elsewhere_window`・`link_elsewhere_lag_seconds` (`link_elsewhere` のとき。別のまとまりの、申し込みと対になるリンクの数・探した窓・最後のそのリンクから再設定までの秒。別のまとまりの送り元は出さない)・`group` (送り元のまとまり)・`shared` (中継・共有のまとまり)・`request`・`link`・`update` (段ごとの数)・`link_lag_seconds` (最後のリンクから再設定までの秒))、
  `after_reset` (書いたとき。`window`・`writes` (通った書き込みの数)・`kinds` (種類ごとの数)・`approx: true`。中身・宛先は出さない。再設定の前の書き込みを含みうる概数)、`reset_at`・`reset_ip` (R の再設定の時刻と送り元)、`use_at`・`use_ip` (利用の最初の時刻と送り元)、`prev_date` (D のとき。前回の活動の日。記録なしは `none`)、
  `x_reasons` (X のとき。送り元 → 理由: `anonymous`・`ip_list`・`cloud`・`reset_many`・`signup_burst`・`multi_source`)、`anonymous` (匿名のネットワークの出口の送り元 → `{provider}`)、
  `relay` (再設定と利用の送り元のうち中継の出口のもの。送り元 → `{provider, region, not_x}`。`not_x` は中継の出口のために X にしなかった理由で、外さなければ無い)。
  作られた ID が同じ日の `signup_burst` の送り元のものなら `related: [signup_burst]` と `signup_ip`。S の利用者が罠で凍結されている (`request.suspension` の行で `by=system`。解除されていない) なら `suspended_by: system`・`suspended_at` と `related` に `trap_hit` (罠に当たった機械が凍結の後も叩いている。重大度は変えない)
- **D (休眠)** は、前回の活動の日が `dormant_days` (既定 90) より前か、記録の無い利用者。arata は利用者ごとの最後の活動の日 (種類・ID・日だけ) をストアに持つ。
  D だけでは報告しない。数は report の coverage.notes に「報告しない印の組」として出る。始まりから `dormant_days` の間は「分からない」(残りの日数も notes に)

## まず確かめること

1. **critical なら、先にその利用者のセッションと token を失効させることをアプリの管理者に提案する** (確かめるより先に止める)。人が判断して実行する
2. `first_at` からのその利用者の要求をアプリのログで見る。CloudWatch Logs Insights で、時間を絞り、actor の行の ID で引く。
   例 `fields @timestamp, @message | filter @message like "actor kind=user id=<ID> " | sort @timestamp asc | limit 200` (Insights はスキャン量で課金されるので期間を絞る)。
   同じ request_id の行で、パス・メソッド・ステータスを見る
3. 通った要求が何をしたか (読んだだけか、送信・変更があったか) をアプリの管理者に確かめてもらう。利用者の特定はアプリの側で行い、レポートや通知に個人を書かない `contention` のある指摘は、再設定・別の場所の出来事・変更の 3 つの時刻と送り元を並べ、アプリの管理者に、変更の前の値 (メール・受け取り先) と、利用者からの問い合わせの有無を確かめてもらう。本人と確かめられるまで、受け取り先への支払いを止めることを提案する
4. 退会・停止の処理が、その利用者のセッションと「ログインの保持」の token を失効させているかを確かめる。再設定の経路や API の経路も含めて、
   token を出す全部の経路が auth の行を出しているか (`arata help ai user_id`)
5. `first_ip` の IP の、ほかの指摘 (login_bruteforce・probe_paths・rate_limited_ip・signup_burst) を `arata review --format json` で探す
6. 印の組 (high・medium) なら、まず `marks` と `r_severity` を見る (どの印で上がったか)。`reset_at` の前後のその利用者の要求を引く。再設定のメールの宛先 (メールアドレスの変更が先にあったか) をアプリの管理者に確かめてもらう。
   `reset_many` があれば同じ送り元が再設定したほかの id を、`multi_source` があれば同じ利用者・同じ日の user_multi_source の `sources` と `block_hint` を見る。
   `relay` があれば、その送り元は中継の出口 (止めると、同じ出口の正規の利用者も止まる)。`not_x` の理由は弱い材料として見る。
   `anonymous` は匿名のネットワーク (Tor の出口) からの再設定か利用。`no_link` は、メールのリンクを開かずに更新が通っている (token を別の手で得たか、再設定の API の穴を疑う)。
   `sensitive_after` があれば、`after_reset.kinds` のどの種類かを見て、送った宛先・変えたメールアドレスをアプリの側で確かめてもらう (arata は値を持たない。`after_reset` は時の単位の概数で、同じ時の再設定の前の書き込みも数えうるので、2. のクエリで前後を見る)。`owner_shape: yes` で `sensitive_after=strong` は、メール・パスワード・連携の変更が再設定と別の場所から来た形 (再設定のメールを開いた端末と、奪い切る端末が別)。変えたメールアドレスが本人のものかを先に確かめてもらう。`account_update` (アカウントの情報の更新) は、どの項目を変えたかを示さない。メールやパスワードを変えたかは、アプリの側の記録で確かめてもらう
   `owner_shape: unknown` の medium は、同じ送り元から数分で申し込み → リンク → 更新と進んだかを 2. のクエリで見る (そうなら本人のことが多い)
   N があれば、その利用者に token を出した経路で auth の行の無いもの (再設定の API、メールの確認のリンク、モバイルの token の出し直しなど) を探す (`arata help ai user_id`)

## 判断の分かれ目

- **アプリの作りによる誤報**: その状態の利用者にもアプリが通す作り (停止しても閲覧だけ許す) なら、その状態を `states` から外して `ignore_states` に書く
- **少数の入口だけを通す作り** (凍結中もサインアウト・版の確認だけは 2xx): 状態は `states` に残したまま、その入口を `passed_exempt` に書く。
  入口は設定の最上位の `endpoints:` に口として定義し、行は口の名前で引く。例 `endpoints: { app_version: [{ methods: [GET], paths: [/api/app/version] }] }` と
  `passed_exempt: [{ use: app_version, states: [suspended] }]`。口の `paths` は glob (`*` は 1 区間、`**` は 0 区間以上、`:id` は数字か UUID) で常に全体一致、問い合わせ (`?…`) は書かない。口の `methods` は必須。凍結した利用者に何も渡さない入口に限る。通っている入口は「まず確かめること」の 2 のクエリで見る
- **弾いたのに 3xx**: 行のパスがアプリの弾いた印 (Devise の `/unauthenticated` など) なら、ソースの `request.rejected_paths` に書く (2xx は通ったまま。ADR 0122)
- **自動のロックの後、連携で入り直した本人**: `relogin: { states: [locked], via: [oauth], window: 1h }` を書く。`after_reset.link_change` も書く (連携を始める POST。GET のコールバックの 302 は「通った」に数えない)。`passed_relogin` の medium は、連携先ごとの乗っ取りとは見分けられない。送り元に見覚えが無ければ本人に確かめてもらう **一時ロックと運営の停止の違い**: 一時ロック (`locked`。Devise の lockable など) は、パスワードの失敗が続いたときにアプリが自動でかけ、時間で解ける。アプリによってはパスワードのログインだけを止め、連携のログインとその後の要求は通す。退会・停止 (`withdrawn`・`suspended`) は本人か運営が止めた状態で、通る要求があればアプリの穴。`relogin.states` に書いてよいのは一時ロックの状態だけ **一時ロックで critical のとき**は、下がらなかった理由を順に見る。(1) 連携のログイン (`via=oauth`) が無い → 古い cookie か token の利用。乗っ取りを疑う (2) ログインと要求の IP が違う (回線の切り替えか、別の人) (3) ログインの前に通った要求がある (4) 前の 24h に連携の変更がある (5) 前の 24h のログに、読めていない時か、行の上限に当たった時がある (6) ログインから `window` を過ぎている
- `passed_exempt` があっても critical なら除外の外で通っている。広げる前に、通してよい入口かをアプリの管理者に確かめる
- **要対応**: 退会・停止の後に通った要求がある。とくに送信・変更、心当たりのない送り元、同じ日に複数の利用者
- medium (すべて拒まれた) は、ブラウザに残った古い cookie の再送のことが多い。件数が続く・送り元が変わるなら、token が外に出た疑いとして critical と同じに見る
- `unknown_state`: 値の意味をアプリの側に確かめ、有効でない状態なら `states`、通す作りなら `ignore_states` に書く

## 対処の選択肢

緊急度の順。セッションの失効や設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: その利用者のセッション・token の失効。退会・停止の処理にセッションの失効が無ければ、アプリの修正を提案する
2. **承認**: 対象外 (有効でない身元の要求は承認しない)
3. **expected_denied**: 対象外
4. **片付け**: 片付けは下の「片付け」の節
5. **設定の修正**: 状態の分け方は `checks.user_inactive_access.states`・`ignore_states`、通す作りの入口は `passed_exempt` (どれも `checks:` に書く。どのプロファイルでも同じ。
   変えた後に読んだ時から効く)。再設定の流れと書き込みの入口 (`flow`・`after_reset`。既定なし) は、アプリのルーティングから**画面と API の両方**の入口
   (申し込み・リンクの着地・新しいパスワードの送信、他人に届く書き込み・メール/パスワードの変更・連携の付け外し) を、設定の最上位の `endpoints:` に口 (`名前: [{ methods, paths }]`) として定義して、`flow.request`・`after_reset.outbound` などに口の名前で書き (どの口がどこに入っているかは `arata config show endpoints`)、名前・メール・パスワードなどを 1 つの入口でまとめて更新するアプリは、その入口を `email_change` でなく `account_update` に書き、お金の受け取り先の変更は `payout_change`、退会は `account_close` に書き、自分の再設定が当たるかを 2. のクエリで確かめる。`after_reset` と `flow.update` は、`/account.json` や PUT と PATCH の違いで見張りから外れないよう、口を `account_update: [{ methods: [PUT, PATCH], paths: [/account], any_extension: true }]` と定義できる (ADR 0124)。`_method=put` で更新を送るアプリ (Rails など) は、nginx の行では申し込みと同じ POST に見えるので、`flow.sources` にアプリの行のソース (`request_lines`) を書く。`flow.link_window` (`window` 以上 24h 以下。値の例 `1h`) は、アプリの再設定トークンの有効時間 (例: Devise の `reset_password_within`) と再設定のメールに書かれた有効時間の短い方以下にする。本人の遅い更新の `no_link` は `link_window` で直し、`window` は広げない (ADR 0113)。リンクの前後で送り元が変わる本人の `no_link` は、`flow.link_elsewhere_window` (1m〜15m、`link_window` 以下。値の例 `5m`) で `link_elsewhere` (弱い) に下げられる。長くするほど他人の申し込み → リンクと重なって本物の `no_link` が下がるので、本人の切り替わりを覆う短い値にする (ADR 0134)

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| critical・high | なし | snooze・resolve |
| medium (`unknown_state=`) | なし | snooze・resolve |
| medium (`reset_surge=`) | なし | snooze・resolve |
| medium | あり | ack・snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか (medium は、すべて拒まれた S・弱い印 1 つの R・N+D と弱い X。どれも同じ日に通った要求や印が増えれば上がる)。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・Fingerprint の部分・state (`states`)・印 (`signals`)・送り元 (`sources`)・X の理由 (`x_reasons`)・取り合いの見方の形 (`shapes`)・通ったか (`passed`)・日。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。

- resolve: 確かめて片付いた (セッションを失効させた、アプリを直した)。Key に日が入るので、次の日の要求は新規として報告される
- ack (medium): すべて拒まれた要求だと確かめた (同じ日に通った要求が来れば critical で出直す)。弱い印 1 つの R は本人の再設定だと確かめた (印が増えて high になれば出直す)
- `unknown_state`: `states` か `ignore_states` に書いてから resolve する
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 利用者のメールアドレス・氏名・利用者名を要約や通知に書かない (`<kind>:<id>` と IP だけ)
- critical を「アプリが拒めているはず」と推測して片付けない (通った要求の数が根拠)
- IP を外部の検索・評判のサービスに送らない (利用者の IP を外に出す)
- セッションの失効やアカウントの操作を LLM が実行しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
