# aratam の設定 (aratam.yaml) の項目の一覧

<!-- 手で直さない。型のタグ → schemas/aratam-config.schema.json から作る。
     作り直し: go test ./internal/notify -run TestConfigSchema -update の後に go test ./docs/ai -run TestFileDocsAreGenerated -update -->

同じ内容を、使っている版の arata から引ける (`arata help ai aratam-config`)。エディタの補完には JSON Schema (`arata schema aratam-config`) を使う。
書いた後は `aratam config check` で確かめる。

- 雛形は `aratam config init`。トークンと Webhook の URL は秘密なので、値でなく環境変数の名前を書く

## 表の読み方

| 列 | 意味 |
|---|---|
| 項目 | `親.子` は入れ子、`親[].子` は並びの 1 つずつ、`親.<名前>.子` は自分で付ける名前ごと |
| 型と範囲 | 受け取る値。期間は `7d`・`24h`・`1h30m` の形 (取れる幅と、項目どうしの決まりは `aratam config check` が確かめる) |
| 書かないとき | **必須**: 書かなければ誤り (入れ子の中なら、親を書いたとき)。既定: 書かなくても効く値。ほかの文: 既定の値は無く、書かないときの動き (見ない・skip する・ほかの項目から決まる、など) |
| 説明 | 何を決める項目か。「雛形 (config init) が書く値」とあるのは勧める値で、**既定ではない** (書かなければ効かない) |

- 0・空文字・null を書くのは、多くの項目で「書かない」のと同じ

## 最上位の項目

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `name` | 文字列 | **必須** | 通知に出す監査対象の名前 (report.json の name と違えば警告) |
| `max_age` | 期間 | **必須** | report.json がこれより古ければ「実行されていない」と緊急用に通知する。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `26h` |
| `urgent_severity` | `critical` / `high` / `medium` / `low` | **必須** | この重大度以上 (critical \| high \| medium \| low) の新規・変化・再発は緊急用に送る。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `high` |
| `on_quiet` | `short` / `silent` | **必須** | 新規・変化・再発が無く、取れなかったソースも無いとき。short = 1 行だけ送る \| silent = 送らない。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `short` |
| `timezone` | 文字列 (形 `^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9][A-Za-z0-9_+-]*)*$`) | 既定 `UTC` | 通知に出す時刻のタイムゾーン (IANA 名。例 Asia/Tokyo)。表示だけを変える。日付だけの値 (日次集計の日、期間レポートの期間) は UTC の日のまま |
| `llm` | 節 | **必須** | 要約に使う LLM |
| `slack` | 節 | **必須** | 通知先の Slack。送り方は bot トークンか、非推奨の Incoming Webhook のどちらか 1 つ |

## llm

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `llm.provider` | `bedrock` / `claude-cli` / `none` | **必須** | bedrock \| claude-cli \| none (後続で openai-api)。none は LLM を呼ばず report.md を整形して送る。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `none` |
| `llm.model` | 文字列 | bedrock では誤り (必須)。claude-cli では claude の既定のモデル | bedrock: 推論プロファイル ID (必須)。claude-cli: 空なら claude の既定のモデル |
| `llm.region` | 文字列 | bedrock では誤り (必須) | bedrock: リージョン (必須。例 us-east-1) |
| `llm.profile` | 文字列 | 標準の認証チェーンを使う | bedrock: AWS の名前付きプロファイル。空なら標準の認証チェーン |
| `llm.timeout` | 文字列 | provider が none のほかは誤り (必須) | LLM 呼び出し 1 回の時間切れ。失敗時の再試行は 1 回まで。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `120s` |
| `llm.command` | 文字列 | PATH の claude を使う | claude-cli: claude の実行ファイル。空なら PATH から探す (cron の PATH が狭いなら絶対パスで書く) |
| `llm.context_file` | 文字列 | 前提を渡さない | この監査対象の前提 (Markdown。決済画面はリクエストが多い、など) のパス。LLM に参考として渡す。空なら使わない。相対パスは設定ファイル基準。16 KiB まで |

## slack

| 項目 | 型と範囲 | 書かないとき | 説明 |
|---|---|---|---|
| `slack.webhook_env` | 文字列 (形 `^[A-Za-z_][A-Za-z0-9_]*$`) | bot の方式を使う (bot_token_env と channel を書く) | 通常用の Webhook URL を入れる環境変数の名前 |
| `slack.urgent_webhook_env` | 文字列 (形 `^[A-Za-z_][A-Za-z0-9_]*$`) | 緊急の通知も webhook_env に送り、冒頭に urgent_mention を付ける | 緊急用の Webhook URL を入れる環境変数の名前 |
| `slack.bot_token_env` | 文字列 (形 `^[A-Za-z_][A-Za-z0-9_]*$`) | Webhook の方式を使う (webhook_env が要る) | bot トークン (xoxb-...) を入れる環境変数の名前。トークンは設定ファイルに書かない。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `ARATAM_SLACK_BOT_TOKEN` |
| `slack.channel` | 文字列 (形 `^[CGD][A-Z0-9]{8,20}$`) | bot の方式では誤り (必須) | 必須。通常用のチャンネル ID (例 C0123456789。名前ではなく ID) |
| `slack.urgent_channel` | 文字列 (形 `^[CGD][A-Z0-9]{8,20}$`) | 緊急の通知も channel に送り、冒頭に urgent_mention を付ける | 緊急用のチャンネル ID。空にすると channel に送り、冒頭に urgent_mention を付ける |
| `slack.urgent_mention` | 文字列 | メンションを付けない | 緊急用を通常用に送るときのメンション (空なら付けない)。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `<!channel>` |
| `slack.format` | `blocks` / `text` | **必須** | blocks = Block Kit (見出し・件数・まず対応・まとめて確認) \| text = mrkdwn の本文だけ (v0.3.0 までの書式)。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `blocks` |
| `slack.details` | `inline` / `thread` | 既定 `inline` | thread = 1 通目にまず対応と確認推奨の概要、詳細は 1 通目のスレッドへの返信 (3 通まで。bot の方式だけ) \| inline = 1 通にまとめる (書かなければ inline)。雛形 (config init) が書く値 (既定ではない。書かなければ効かない): `thread` |
