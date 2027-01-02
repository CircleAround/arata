# endpoint_error_spike: 入口の束ごとの 5xx の急増

## この指摘の意味

設定に書いた入口の束 (ログイン・登録・アプリの API など) で、5xx (サーバーの失敗) が、ふだんの同じ時間帯より大きく増えたか、平常に無いステータスが出た (hourly・fast・daily。ADR 0145)。
障害か、攻撃が失敗を起こしているかの印。どちらでも、利用者がその入口を使えていない。

- ソースと束は `checks.endpoint_denied_spike` の `sources`・`endpoints` (行に書いた口か束の名前。口のメソッドとパスは設定の最上位の `endpoints:` に定義する)。数えるステータスは `checks.endpoint_error_spike.error_statuses` (500〜599。既定は空で、書かなければ判定しない)
- 材料は、クエリ B が数える束の 5xx の行から作った日の値 (`endpoint_error_window` など。From は `http_denied`)。拒否 (4xx) とは別の系列。
  alb_access はターゲットのステータスで数える。`alb_own_errors: true` なら、ターゲットに届いていない 502・503・504 (ALB 自身の応答) も数える
- 窓・平常帯・平常帯を超えた時の扱い・日の判定は `endpoint_denied_spike` と同じ (`arata help ai playbook endpoint_denied_spike`)。平常帯に数える日は、5xx を数えて B を読んだ日だけ
- **medium** (`volume`): 60 分の窓の件数が `min_count` (既定 30) 以上かつ平常帯 (1 で下支え) の `band_factor` (既定 3) 倍以上
- **high** (`many_sources`): medium に加え、窓の異なる送り元の数が `min_sources` (既定 20) 以上かつ平常帯の `sources_factor` (既定 3) 倍以上。多くの利用者に及ぶ失敗
- **束の上書き** (`checks.endpoint_error_spike.endpoints` の行 `{ use: 名前, min_count, severity }`。`use` は `endpoint_denied_spike.endpoints` の行に書いた名前): `severity` を書いた束は、件数の条件だけでその重大度になる (送り元の数を問わない)。
  `min_count` を書いた束では、平常帯の 1 の下支えを外す (平常帯が 0 なら、`min_count: 1` で 1 件から鳴る)
- **medium** (`new_status`): 平常帯の日に 1 度も出ていないステータスが、窓に `new_status_min_count` (既定 5) 件以上出た。
  そのステータスを数えて読んだ日が `min_baseline_days` (既定 7) に満たない間は鳴らさない (後から `error_statuses` に足したステータスも、足した日から数える)
- **medium** (`day_total`): 読み終えた日の件数が `min_day_count` (既定 100) 以上かつ、平常の日の中央値の `day_factor` (既定 2) 倍を超えた
- **まとめ**: 同じソースの同じ窓で `merge_min_groups` (既定 3) 以上の束が超えたら、束ごとに出さず 1 つにする。重大度は束の中でいちばん重いもの
- Key は `<ソース>:<束>|<日>`、まとめは `<ソース>:*|<日>`
- data: `source`・`group`・`date`・`reasons`・`hours`・`window_start`・`window_end`・`count` (件数)・`sources` (異なる送り元の数)・`max_per_source` (1 つの送り元の最大)・`per_source`・
  `band_count`・`band_sources`・`band_days`・`band_over_days`・`statuses`・`new_statuses`・`day_count`・`day_sources`・`day_median`・`truncated`
  未対応のままでも片付けた後でも、同じ日にもっと重い窓が出れば、見出しと data はその窓の数に変わる (知らせは増えない。ADR 0185)
- まとめの data: `groups` に束ごとの `count`・`sources`・`max_per_source`・`severity`・`window_start` など (その束の最も重い窓)。上の `count` は最も多い窓の束の合計、
  `sources` は束の中の最大 (束をまたいだ異なる数は分からないので下限)
- **IP は残さない**。数だけが入る

## まず確かめること

1. `count` と `sources` と `max_per_source` を並べて見る。`sources` が 1〜2 で `max_per_source` が `count` に近いなら、1 つの送り元の再試行。`sources` が多ければ多くの利用者の失敗
2. 同じ時のリリース・設定の変更・データベースや外部の連携の障害を運用者に確かめる。アプリの例外の記録・ヘルスチェック・ALB のターゲットの状態を見る
3. `statuses` を見る。500 はアプリの例外、502・504 はアプリの停止・時間切れ、503 は過負荷・メンテナンスを先に疑う
4. 同じ日の `endpoint_denied_spike`・`login_bruteforce`・`rate_limited_ip`・`probe_paths`・`waf_block_trend` を `arata review --format json` で見る。拒否も同時に増えていれば、攻撃が失敗を起こしている疑い
5. 送り元やパスを確かめるときは、`window_start`〜`window_end` に絞って Insights を引く (スキャン量で課金される)。例 (nginx_access。パスとステータスは設定に合わせる):
   `parse @message /^(?<ip>\S+) \S+ \S+ \[[^\]]*\] "(?<method>[A-Z]+) (?<path>[^ ?"]*)/ | parse @message /" (?<status>\d{3}) / | filter path like /^\/users\/sign_in\/?$/ and status in [500, 503] | stats count(*) as n by path, status, ip | sort n desc | limit 100`

## 判断の分かれ目

- **障害**: `sources` が多い、多くの束が同時 (まとめ)、リリースや基盤の変更の時刻と重なる。拒否は増えていない
- **攻撃の疑い**: 少数の束 (ログイン・登録・API) だけで、拒否の急増・探り・WAF の BLOCK が同じ時に増えている。変わった入力で 500 が続く
- **1 つの送り元の再試行**: `sources` が 1〜2。連携先や監視の作りを確かめる
- `truncated` があるときは、件数も送り元の数も実際より少ない (下限)。障害で 5xx の行が多いと当たりやすい。拒否と登録の行は先に残る

## 対処の選択肢

緊急度の順。設定・アプリ・WAF の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: 障害ならリリースの巻き戻し・切り離しを運用者に提案する。攻撃なら、WAF のレートベースのルールを束のパスに絞って試すことを提案する
2. **承認**: 原因が分かって直した失敗なら片付ける (下の「片付け」)
3. **expected_denied**: 対象外
4. **片付け**: 下の「片付け」の節
5. **設定の修正**: ふだんの量に合わないなら `min_count`・`band_factor`・`min_sources`・`sources_factor`・`new_status_min_count`・`min_day_count`・`day_factor`・`merge_min_groups` を見直す
   (値は `checks:` に書く。どのプロファイルでも同じ)。1 件でも急ぐ束は、普段の件数を数えてから、その束の行を `checks.endpoint_error_spike.endpoints` に書く
   (例 `endpoints: [{ use: login, min_count: 1, severity: high }]`)。束ごとに効いている値と書いた場所は `arata config show endpoints` で見る。`error_statuses`・`alb_own_errors` は集計の条件。
   束の分け方は `checks.endpoint_denied_spike.endpoints` と同じ。**平常帯は行に書いた名前ごとに貯まる。名前を変える・口を束にまとめる・束から口を出すと、その名前の平常帯は 0 から始まる** (貯まるまでの扱いは「この指摘の意味」)

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high | なし | snooze・resolve |
| medium | あり | ack・snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・平常帯を超えた窓の始まり (`hours`)・理由 (`reasons`)・日 (数は入れない)。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。

- ack: medium を確かめたが、同じ日に送り元の数も増えたら知りたいとき (同じ Key のまま high に上がれば出直す)
- resolve: 障害が直った、原因を確かめた。Key に日が入るので、次の日の急増は新規として報告される
- snooze: 直すまでの間
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 5xx の増加だけで攻撃と決めない。攻撃でないとも決めない (拒否の急増と並べて見る)
- 件数だけで影響の広さを言わない。送り元の数を必ず並べる
- 確かめるために、失敗している入口へ要求を繰り返し送らない
- 送り元の IP を外部の検索・評判のサービスに送らない (利用者の IP を外に出す)

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
