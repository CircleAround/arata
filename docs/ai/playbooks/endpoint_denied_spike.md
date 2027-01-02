# endpoint_denied_spike: 入口の束ごとの拒否の急増

## この指摘の意味

設定に書いた入口の束 (ログイン・登録・再設定・アプリの API など) への拒否 (401・403・422 など) の数が、ふだんの同じ時間帯より大きく増えた (hourly・fast・daily。ADR 0112)。
1 つの送り元からは 1〜数件ずつで、IP を替えながら来る攻撃 (資格情報の詰め込み・総当たり・API の探り) は、IP ごとのチェック (login_bruteforce・rate_limited_ip) の閾値に届かない。
このチェックは束の合計の件数と、異なる送り元の数で見る。

- 材料は、クエリ B が数える束の拒否の行から作った日の値 (`endpoint_denied_window` など。From は `http_denied`)。束・数えるステータス・ソースは `checks.endpoint_denied_spike` の
  `endpoints`・`statuses`・`sources` (既定は空で、書かなければ判定しない)。`endpoints` の行は、設定の最上位の `endpoints:` に定義した口 (メソッドとパス) か、
  口をまとめた束 (`endpoint_groups:`) の名前。行ごとに 1 つの束として数える (下の「束」は、この行のこと)。1 つの要求は、上から最初に当たった 1 行にだけ数える。1 行 (束) に、メソッドの違う口や `any_extension` の口も入れられる。alb_access はターゲットのステータスで数える (WAF の BLOCK と ALB 自身の 400 は数えない)
- 窓は 60 分で、部品の格子 (1 時間か 15 分) の上を滑らせる。平常帯は、直近 `baseline_days` (既定 14) 日のうち B を読んだ日の、同じ UTC の時の値の**最大**
  (正時をまたぐ窓は 2 つの時の大きいほう)
- **medium** (`volume`): 窓の件数が `min_count` (既定 30) 以上かつ平常帯の `band_factor` (既定 3) 倍以上
- **high** (`many_sources`): medium に加え、窓の異なる送り元の数が `min_sources` (既定 20) 以上かつ平常帯の `sources_factor` (既定 3) 倍以上。送り元を替える形
- **medium** (`day_total`): 読み終えた日の件数が `min_day_count` (既定 100) 以上かつ、平常帯の日の件数の中央値の `day_factor` (既定 2) 倍を超えた (1 日じゅう少しずつ続く形)
- 平常帯を超えた時は、後の日の平常帯から外す (繰り返しの攻撃で帯が上がったままにならない)。ただし同じ時に超えた日が平常帯の日の半分以上なら入れる (新しいふだん。data の `band_over_days`)。
  **半分の日を超えて続く攻撃は帯に吸われる**。`day_total` と日の値 `endpoint_denied_day` の推移を見る
- allowlist の `source_ips` の送り元は数えず、`shared_sources` は 1 つの送り元として数える
- Key は `<ソース>:<束>|<日>`。日をまたいで続く超えた窓の一続きは、最初の窓の日の Key に入る
- data: `source`・`group`・`date`・`reasons`・`hours` (平常帯を超えた窓の始まり。別の日の窓は日付付き)・`window_start`・`window_end` (最も重い窓)・`count`・`sources`・
  `max_per_source` (窓で 1 つの送り元からの最大)・`per_source` (送り元あたりの件数。替える形では 1〜数件)・`band_count`・`band_sources`・`band_days`・`band_over_days`・
  `statuses` (その日のステータスごとの件数)・`truncated` (行の上限に当たった部品があった。件数も送り元の数も少なめ)・`day_count`・`day_median`
  未対応のままでも片付けた後でも、同じ日にもっと重い窓が出れば、見出しと data はその窓の数に変わる (知らせは増えない。ADR 0185)
- 平常帯の日が `min_baseline_days` (既定 7) に満たない間は判定せず、`coverage.notes` に残りの日数を出す
- **IP の一覧は残さない**。送り元の IP は部品の行 (既定 3 日で消える) にだけあり、finding には数だけが入る

## まず確かめること

1. 同じ時に、アプリのリリース・設定の変更・トークンの期限切れ (一斉の 401)・外部の連携の不具合が無かったかを運用者に確かめる。正規の不具合でも件数は増える (だから件数だけなら medium)
2. `statuses` を見る。422 だけが増えたならリリースの後の入力の検査の変更、401 だけならトークン・セッションの失効を先に疑う
3. 同じ日の `login_bruteforce`・`rate_limited_ip`・`probe_paths`・`waf_block_trend`・`signup_burst`・`user_denied` を `arata review --format json` で見る。IP ごとの finding があれば、どの送り元が窓の中にいたかが分かる
4. 送り元を確かめるときは、`window_start`〜`window_end` に絞って Insights を引く (Insights はスキャン量で課金されるので期間を絞る)。例 (nginx_access。束のパスとステータスは設定に合わせる):
   `parse @message /^(?<ip>\S+) \S+ \S+ \[[^\]]*\] "(?<method>[A-Z]+) (?<path>[^ ?"]*)/ | parse @message /" (?<status>\d{3}) / | filter path like /^\/users\/sign_in\/?$/ and status in [401, 422] | stats count(*) as n by ip | sort n desc | limit 100`
5. `per_source` が 1〜数件で `sources` が多いなら、IP を替える形。`max_per_source` が大きく `sources` が少ないなら、少数の送り元からの集中 (IP ごとのチェックも見る)

## 判断の分かれ目

- **正規の可能性が高い**: リリース・失効の時刻と重なる。ステータスが 1 つに偏る。送り元の数はふだんどおり (medium の `volume` だけ)。翌日以降に収まる
- **要対応**: `many_sources` (high)。送り元あたりの件数が 1〜数件。ログイン・再設定・トークンの束に集中する。同じ時に WAF の ATP のラベル・`waf_block_trend` が増える
- `truncated` があるときは、件数も送り元の数も実際より少ない (下限)

## 対処の選択肢

緊急度の順。WAF・アプリの設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め**: 攻撃だと確かめたなら、WAF のレートベースのルールを束のパスに絞って入れる、Bot Control・ATP を COUNT で試してから BLOCK にする、ログインに CAPTCHA・段階の遅延を入れる、を人に提案する。
   **多数の IP の一律の拒否は勧めない** (替える IP は使い捨てで、正規の利用者を巻き込む)
2. **承認**: 正規の増加 (リリースの不具合・失効) なら、原因を直して片付ける (下の「片付け」)
3. **expected_denied**: 対象外
4. **片付け**: 下の「片付け」の節
5. **設定の修正**: ふだんの量に合わないなら `min_count`・`band_factor`・`min_sources`・`sources_factor`・`min_day_count`・`day_factor` を見直す (値は `checks:` に書く。どのプロファイルでも同じ)。
   束の分け方・数えるステータス・ソースは `endpoints`・`statuses`・`sources` (集計の条件)。束に入るパスとメソッドは最上位の `endpoints:` の口の定義で、束にまとめるなら `endpoint_groups:` に書く
   (例: `endpoints: { login: [{ methods: [POST], paths: [/sign_in] }] }` と `checks.endpoint_denied_spike.endpoints: [login, password_reset]`)。どの口がどの行に入っているかは `arata config show endpoints` で見る。
   **平常帯は行に書いた名前ごとに貯まる。名前を変える・口を束にまとめる・束から口を出すと、その名前の平常帯は 0 から始まり、`min_baseline_days` が貯まるまで判定しない。**口のパス・メソッド・並びを変えた後の最初の回は、貯めた分を読み直す (収集の窓の前の日の頭から。日次と毎時を続けて流すと、多くて 3 日分。ADR 0155)。404 と 429 は書けない (404 は巡回・探りで揺れ、429 は rate_limited_ip が見る)

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high | なし | snooze・resolve |
| medium | あり | ack・snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・平常帯を超えた窓の始まり (`hours`)・理由 (`reasons`)・日 (数は入れない)。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。開いている間の同じ重大度での増加は通知しない。

- ack: medium (件数だけの増加) を確かめたが、同じ日に送り元の数も増えたら知りたいとき (同じ Key のまま high に上がれば出直す)
- resolve: 確かめて片付いた (正規の不具合だった、守りを入れた)。Key に日が入るので、次の日の急増は新規として報告される
- snooze: WAF・アプリの変更を入れるまで
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- 件数の増加だけで攻撃と決めない。リリースの後の 422、トークンの失効の 401 でも増える
- 窓の中の多数の IP を一律に allowlist・拒否の一覧に入れない
- 送り元の IP を外部の検索・評判のサービスに送らない (利用者の IP を外に出す)
- WAF のルールの変更を LLM が実行しない

## 関連する事例

対応する公開の事例はまだ無い (`arata help ai threats`)。
