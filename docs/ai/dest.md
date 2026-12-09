# 宛先の行をアプリに足して読む (request.dest。送り元ごとの宛先の数)

## 使い方

1 つの送り元が短い時間に多くの別の宛先 (メールアドレス) へ、再設定の申し込み・確認メールの再送・ログインを送る形 (アカウントの列挙・乗っ取りの前の下調べ) を見るための行。
**メールアドレスはログに出さない**。アプリが鍵付きのハッシュの先頭 16 ビットだけを出し、arata はアドレスも鍵も持たない。チェック (`dest_fanout`) の判定と片付けは `arata help ai playbook dest_fanout` (ADR 0117)。

- arata は読み取り専用で、LLM を呼ばない。アプリへ行を足すのは利用者の開発の作業。この文書は、その形と出し方の勧めと、読む側の設定
- `format: request_lines` のソースが要る (`arata help ai request_lines`)。actor・auth の行 (`arata help ai user_id`) は要らない。例の値はすべて架空

## アプリに足す行

```
I, [2026-11-01T01:02:03.010000 #1]  INFO -- : [5b0c1d2e-7a3f-4c1b-9e2d-0a1b2c3d4e5f] dest op=reset_request h=3fa9
```

- 出すとき: 再設定の申し込み (`reset_request`)・確認メールの再送 (`confirm_resend`)・ログインの失敗 (`login_failure`) を受けたとき、**宛先の登録の有無に依らず** 1 回 (列挙の本体は登録の無いアドレス)。ログインの成功には出さない (auth の行がある)。入口の名前は小文字と `_` の 32 文字までで、ほかの入口を足してもよい (数えるのは `checks.dest_fanout.ops` に書いた入口だけ)
- `h` は `HMAC-SHA256(鍵, 正規化したアドレス)` の 16 進の**先頭 4 桁**。正規化は前後の空白を除いて小文字にする (`+` の部分は落とさない)。鍵はアプリの秘密の置き場所に置き、arata には渡さない (等しいかどうかしか比べない)
- 16 ビットにするのは、数えるには足り (宛先 8 つで値が重なる確率は約 0.04%)、鍵が漏れても 1 人に結び付かないため (1 つの値にアドレスの 65,536 分の 1 が当たる)。長くしない。鍵が漏れたらアプリが鍵を替える (比べるのは 60 分の窓の中だけなので、arata の側の作業は要らない)
- 出す処理で応答の時間を登録の有無で変えない (登録の無いアドレスでも同じ計算をする)。出すための処理で応答を壊さない

```ruby
# Rails の例。鍵は環境変数などアプリの秘密の置き場所から読む (名前は例)
def log_dest(op, email)
  norm = email.to_s.strip.downcase
  h = OpenSSL::HMAC.hexdigest("SHA256", ENV.fetch("DEST_HASH_KEY"), norm)[0, 4]
  logger.info("dest op=#{op} h=#{h}")
rescue StandardError
  # ログのための処理で応答を壊さない
end
```

## 設定の書き方

`request:` の下と `checks:` に足す (`request.user_id` は要らない)。

```yaml
    request:
      dest:
        regex: ' -- : \[[A-Za-z0-9_@-]{1,255}\] dest op=(?P<dest_op>[a-z_]{1,32}) h=(?P<dest_h>[0-9a-f]{4})$'
checks:
  dest_fanout:
    sources: [app_log]                                       # request.dest を書いた request_lines のソース
    ops: [reset_request, confirm_resend, login_failure]      # 数える入口 (既定は無い)
    min_dests: 3                                             # IP の 60 分の窓の宛先の数がこれ以上で medium (以下は雛形の案の値)
    high_dests: 6                                            # これ以上で high
    group_min_dests: 8                                       # /24・/64 のまとまり (IP が 2 つ以上) で medium
    shared_min_dests: 15                                     # shared_sources の IP の下限 (medium。上げない)
    strong_ip_reasons: [waf_block, probe]                    # この ip_list の理由の IP は min_dests で high
    anonymous: true                                          # Tor の出口 (ip_ranges の tor_exit) は min_dests で high
```

- 名前付きキャプチャは `dest_op`・`dest_h` (どちらも必須)。`$` で終える (actor・auth と同じ規則)。値の形 (入口は小文字と `_` の 32 文字まで、宛先は 16 進の小文字 4 桁) は arata が絞り、合わない行は `dest_invalid`、1 つの要求に 2 行あれば `dest_multi`、`ops` に無い入口は `dest_other_op` に数だけ残す
- クエリが 1 本増える (D。時の部品で続きから読み、1 日に読むのは 1 日分。doctor の `dest_cost`)。宛先の値は部品の行 (既定 3 日で消える) にだけ残り、日の値・レポートには出ない
- 日の値 `dest_requests` (入口ごと。0 も出る) で、行を出し忘れた入口に気づける

## 確かめ方

- `arata config check` (オフライン。キャプチャの名前、`$` で終わるか、`dest_fanout.sources` が request.dest を書いた request_lines のソースか、`ops` の形)
- `arata doctor` の queries の行に D (`dest_rows`) の構文の検査、`dest_cost` の行に読むプロファイル。`dest_fanout` をどのプロファイルにも入れていなければ「読まれない」と出る
- 行が当たっているかは、CloudWatch Logs で `dest op=` を含む行を探し、設定の正規表現と見比べる
