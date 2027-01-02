# probe_paths: 機密パスの探索

## この指摘の意味

`/.env`・`/.git/`・`/wp-login.php` のような機密のファイルや管理画面のパスへの 403 / 404 が、ある IP から平常帯を超えた、またはその日の最多 IP が初出だった (daily、low)。
自動化された探索で、多くはインターネットの雑音。危ないのは探索が**当たった** (200 で返った) とき。パスは設定 `checks.probe_paths`。

設定 `probe_paths.hits` を書いた監査では、**当たった事** (アプリ・Web サーバー・ロードバランサーのログの成功の応答) も 1 件から知らせる (ADR 0181。重大度は設定の値)。Key は `hit|<ソース>|<接頭辞>|<日 (UTC)>`。
data は `kind: hit`、`source`、`path_prefix`、`count`、`statuses`、`hit_paths` (当たったパス。名前の順に 20 まで。種類の数は `hit_paths_total`)、`denied_count` (同じ接頭辞で断った探索の数)、`maybe_catch_all` (断りが 0 で、違うパスが 5 種類以上当たった。どのパスにも成功を返すアプリかもしれない)、
`lower_bound` (行数の上限で切れた日。数は少なくともの値)。送り元・メソッド・応答の大きさは分からない。中身の無い HEAD の 200 も数える。CDN やバケットからの直接の応答は見えない

- 403 / 404 の指摘の Key は IP。allowlist の `source_ips` の IP は対象外
- data: `ip`、`date`、`count`、`baseline_median`、`threshold`、`reason` (`above_baseline` / `new_top_ip`)、`baseline_days_collected` (中央値に入れた、ログを収集した日の数。ADR 0090)、`top_paths_of_day` (その日の全 IP 合計で多かったパスと件数)

早く知るには、`collect: hourly` のソースにして、`min_severity: high` のある hourly のプロファイルの `checks` にも `probe_paths` を足す (読む量は増えない。下限が無いと、403 / 404 の low も毎時に出る)。書かなければ日次だけ。

## まず確かめること

1. `arata review --format json` で同じ IP の login_bruteforce・waf_block_trend を探す
2. **探索が当たっていないか**: `hits` を書いていない監査では、403 / 404 だけを数えている。同じパスへの 200 (や 3xx) をアプリのログか WAF のログ (CloudWatch Logs Insights) で探す。
   例 `fields @timestamp, @message | filter @message like "/.env" | sort @timestamp desc | limit 100` (期間を絞る)
   - **当たりの指摘 (`kind: hit`) では、誰に・何が返ったかを先に見る**。その日に絞り、送り元・メソッド・応答の大きさを並べる。nginx の combined 形式の例 (ALB なら、応答の大きさは `sent_bytes` の列):
     `parse @message /^(?<ip>\S+) \S+ \S+ \[[^\]]*\] "(?<method>[A-Z]+) (?<path>[^ ?"]*)[^"]*" (?<status>\d{3}) (?<bytes>\d+|-)/ | filter path like /^\/\.env/ and status in [200, 206] | stats count(*) as n, min(@timestamp) as first by ip, method, path, status, bytes | sort n desc`
   - `HEAD` だけなら中身は返っていない (ファイルはある)。どのパスでも `bytes` が同じなら、共通の画面を返しているだけの疑い。違えば中身が返った前提で扱う
3. 公開しているファイル: Web のドキュメントルートや配信元の S3 バケットに `.env`・`.git`・バックアップのファイルが置かれていないか
4. WAF の proposals に `probe_allowed` (すり抜けている探索) があるか (`arata help ai playbook waf_review`)
5. 正規の管理画面のパスが探索のパスと重なっていないか (重なるなら `probe_paths.exclude_paths`)

## 判断の分かれ目

- **記録でよい**: 403 / 404 だけで、当たった形跡が無い (ほとんどの場合)。当たりの指摘でも、同じパスを開いて、機密でない共通の画面だと人が確かめた物
- **要対応**: 機密のパスが 200 で返っている (秘匿値の漏洩の疑い)、同じ IP が sign-in の総当たりもしている

## 対処の選択肢

緊急度の順。封じ込めと設定の変更は**人が判断して実行する**。LLM は提案まで。

1. **封じ込め** (当たっていた): 公開されていたファイルを消し、そのファイルにあった秘匿値 (DB のパスワード・API キーなど) をすべて取り替える。漏れた前提で扱う
2. **承認**: 対象外。自社の脆弱性診断の送信元なら `source_ips` に足すことを人に提案する
3. **expected_denied**: 対象外
4. **片付け**: 片付けは下の「片付け」の節。当たっていない探索は resolve
5. **誤報を止める** (正規に 200 を返すパス): `hits.paths` に、見たい接頭辞だけを書く (`exclude_paths` に書くと、403 / 404 の探索も数えなくなる)
6. **設定の修正**: 機密のファイルを配信しない設定 (Web サーバーでドットファイルを拒否する)、WAF の managed rule group (例 Known bad inputs) の利用。WAF の変更はまず COUNT で

## 片付け

| 重大度 | 上がる余地 | 許す操作 |
|---|---|---|
| high・medium・low | なし | snooze・resolve |

上がる余地は、同じ Key のまま、より重い重大度で観測されうるか。ack を許すのは余地のある行だけ (ack 中に出直すのは重大度が上がったときだけ)。このチェックは event 型 (観測されなくても解消にならない)。 証拠 (ADR 0103): 重大度・Fingerprint の部分・日。片付けの後は、片付けた時点に無い証拠でだけ新規として出直す。当たりの指摘は Fingerprint を使わず、当たったパス (`hit_paths`) と日で見る (同じパスの件数が増えただけでは出直さず、新しいパスが当たれば出直す)。開いている間の同じ重大度での増加は通知しない。

- resolve: 当たりの指摘は、公開を止めて秘匿値を取り替えた (または機密でない画面だと確かめた) 後に。残っていれば次の日に新しい 1 件が出る。当たっていない探索は、そのまま。途切れた後に再び来れば新規として報告される
- snooze: 対処を入れるまで
- 表で許さない ack は arata が止める (`ACK_REFUSED`)。終わった出来事だと確かめたうえでどうしても ack するなら、人が `--force --reason "<理由>"` を付ける (記録に force が残り、週次の報告に出る)。LLM は `--force` を提案しない

## やってはいけないこと

- low だからと「当たっていないか」を確かめずに無害と書かない
- 探索の IP の拒否を対処の中心にしない (IP は入れ替わる)。当たらない設定にすることを優先する

## 関連する事例

公開の事例で、このチェックが当たる段階 (一覧と読み方は `arata help ai threats`)。指摘がその攻撃だと断定する材料ではない。

- `arata help ai threats artex-2026-10`: エージェントが Web のディレクトリを 500 回以上試して開けるものを探す段階 (決まった探索パスへの 403 / 404 だけ)
- `arata help ai threats env-extortion-2024-08`: 公開された `.env` を大量に探す段階 (当たった取得は `hits` を書いた時だけ知らせる)
