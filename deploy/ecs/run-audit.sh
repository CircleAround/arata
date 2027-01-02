#!/bin/bash
# arata を ECS の定時のタスクで 1 回流す (ADR 0156・0167)。決まった間隔 (1 時間や 15 分) で起こされ、次を順に行う。
#   0. 先に始まった同じ family のタスクが残っていれば、何もせずに終わる (飛んだ分は、次の回が続きから読む)
#   1. 設定を S3 から取る
#   2. hourly を判定して知らせる → 続きの記録を集める (collect --incremental)
#   3. その日・その週の分がまだなら、daily・weekly を判定して知らせる
# 1 つのタスクの中で順に流すので、自分どうしでストアを取り合わない。
#
# ログには、段階・終了コード・code・件数だけを出す (指摘の中身、ARN、ログの文は出さない)。
# 合図 (SQS) にも指摘の文は入れない。ログ由来の文字列で、読む側の AI への指示が混ざりうる。
set -euo pipefail
umask 077

die() {
  echo "設定の誤り: $1" >&2
  exit 2
}

# 値は環境変数で受ける。暗黙の既定は持たない (ADR 0014)。無い・形に合わないなら、何もせずに止める
need() {
  local name="$1" re="$2"
  [[ "${!name-}" =~ $re ]] || die "$name が無いか、形に合わない"
}
s3_url='^s3://[a-z0-9][a-z0-9.-]{1,61}[a-z0-9](/[A-Za-z0-9_-][A-Za-z0-9._-]*)+$'
need ARATA_ACCOUNT '^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$'
need ARATA_CONFIG_URL "$s3_url"
need ARATA_CONFIG_DIR '^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*$'
need ARATA_OUTBOX_URL "$s3_url"
need ARATA_AUDIT_ROLE_ARN '^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9_+=.@/-]+$'
need ARATA_PROFILES '^(hourly|daily|weekly)( (hourly|daily|weekly))*$'
need ARATA_COLLECT '^(true|false)$'
need ARATA_DAILY_HOUR_UTC '^([0-9]|1[0-9]|2[0-3])$'
need ARATA_WEEKLY_DAY '^[1-7]$'
need ARATA_NOTIFY '^(true|false)$'
need ARATA_DRY_RUN '^(true|false)$'
need ARATA_SIGNAL_QUEUE_URL '^(none|https://sqs\.[a-z0-9-]+\.amazonaws\.com(\.cn)?/[0-9]{12}/[A-Za-z0-9_-]{1,80})$'
need ARATA_TIME_LIMIT '^[1-9][0-9]{2,4}$'
need ARATA_SKIP_ALERT_COUNT '^[1-9][0-9]{0,2}$'
need AWS_REGION '^[a-z]{2}(-[a-z]+)+-[0-9]$'

# Slack のトークンは aratam にだけ渡す (arata と aws の環境から外す)
slack_token="${ARATAM_SLACK_BOT_TOKEN-}"
unset ARATAM_SLACK_BOT_TOKEN
if [ "$ARATA_NOTIFY" = true ] && [ "$ARATA_DRY_RUN" = false ] && [ -z "$slack_token" ]; then
  die "ARATAM_SLACK_BOT_TOKEN が無い"
fi

work="$(mktemp -d)"
child=0
stopping=false
failed=false

# ECS の停止 (SIGTERM) を子に伝える。arata は途中で止まると何も確定しない (次の回が同じ期間から読み直す)
on_term() {
  stopping=true
  if [ "$child" != 0 ]; then kill -TERM "$child" 2>/dev/null || true; fi
}
trap on_term TERM INT
trap 'rm -rf "$work"' EXIT

# run_for <秒> <出力先> <コマンド...>: 時間を切って流し、終了コードを返す。ECS のタスクに時間の上限は無いので、ここで切る
run_for() {
  local seconds="$1" out="$2" rc=0
  shift 2
  if [ "$stopping" = true ] || [ "$seconds" -le 0 ]; then return 124; fi
  timeout --signal=TERM --kill-after=30 "$seconds" "$@" >"$out" 2>&1 &
  child=$!
  wait "$child" || rc=$?
  # 合図で wait が先に戻ったら、子が終わるまで待ち直す
  while kill -0 "$child" 2>/dev/null; do
    rc=0
    wait "$child" || rc=$?
  done
  child=0
  return "$rc"
}
left() { echo $((ARATA_TIME_LIMIT - SECONDS)); }

codes() { jq -Rc 'fromjson? | objects | select(.level != "INFO") | {level, code, source}' "$1" || true; }
has_code() { jq -Re --arg code "$2" 'fromjson? | objects | select(.code == $code)' "$1" >/dev/null 2>&1; }

put() { aws s3 cp "$1" "$ARATA_OUTBOX_URL/$2" --only-show-errors >/dev/null 2>&1; }

# signal <JSON のファイル>: 合図を 1 通送る
signal() {
  if [ "$ARATA_SIGNAL_QUEUE_URL" = none ]; then return 0; fi
  if ! aws sqs send-message --queue-url "$ARATA_SIGNAL_QUEUE_URL" --message-body "file://$1" >/dev/null 2>&1; then
    echo "合図を送れなかった"
    failed=true
  fi
}

# report_failure <プロファイル (無ければ -)> <段階> <終了コード> [ログ]: 動かなかったことを、置き場と合図に残す
report_failure() {
  local profile="$1" stage="$2" rc="$3" log="${4-}" file="$work/failed.json" list='[]'
  failed=true
  echo "失敗 profile=$profile stage=$stage exit=$rc"
  if [ "$ARATA_DRY_RUN" = true ]; then return 0; fi
  if [ -n "$log" ] && [ -f "$log" ]; then
    list="$(jq -Rn '[inputs | fromjson? | objects | select(.level == "ERROR") | .code | strings | select(test("^[A-Z_]{1,64}$"))] | unique' "$log" 2>/dev/null)" || list='[]'
  fi
  jq -n --arg account "$ARATA_ACCOUNT" --arg profile "$profile" --arg stage "$stage" --argjson exit "$rc" --argjson codes "$list" --arg at "$(now)" \
    '{schema: "arata-task-signal", schema_version: 1, kind: "failed", account: $account, profile: $profile, stage: $stage, exit: $exit, codes: $codes, at: $at}' >"$file"
  put "$file" "failed/$(date -u +%Y%m%dT%H%M%SZ)-$stage.json" || echo "失敗の記録を置けなかった"
  signal "$file"
}
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# ---- 0. 重なり ----
# overlap: 先に始まった同じ family のタスクがあれば yes、無ければ no、調べられなければ unknown を出す。
# 順番は、createdAt (PENDING に入った時刻。起動待ちのタスクにもある) と、同時刻なら ARN で決める。どのタスクから見ても同じ順なので、
# 先頭の 1 つは必ず残り、全部が飛ぶことは無い。起動待ちも、一覧では desired-status RUNNING に入る
overlap() {
  local meta self cluster family list tasks arns
  meta="$(curl --silent --fail --noproxy '*' --max-time 5 "${ECS_CONTAINER_METADATA_URI_V4-}/task" 2>/dev/null)" || { echo unknown; return 0; }
  self="$(jq -r '.TaskARN | strings' <<<"$meta" 2>/dev/null)" || self=""
  cluster="$(jq -r '.Cluster | strings' <<<"$meta" 2>/dev/null)" || cluster=""
  family="$(jq -r '.Family | strings' <<<"$meta" 2>/dev/null)" || family=""
  if [ -z "$self" ] || [ -z "$cluster" ] || [ -z "$family" ]; then echo unknown; return 0; fi
  list="$(timeout 30 aws ecs list-tasks --cluster "$cluster" --family "$family" --desired-status RUNNING --query taskArns --output json 2>/dev/null)" || { echo unknown; return 0; }
  # 自分が一覧にまだ出ていなくても比べられるように、足してから詳細を取る
  list="$(jq -r --arg self "$self" '(. // []) + [$self] | unique | .[] | strings' <<<"$list" 2>/dev/null)" || { echo unknown; return 0; }
  mapfile -t arns <<<"$list"
  tasks="$(timeout 30 aws ecs describe-tasks --cluster "$cluster" --tasks "${arns[@]}" --output json 2>/dev/null)" || { echo unknown; return 0; }
  # 1 つでも順を比べられない物があれば、調べられないとみなす。一覧には止まった直後のタスクも出るので、残る予定の物だけを見る
  jq -r --arg self "$self" '
    [.tasks[] | select(.desiredStatus == "RUNNING") | {at: .createdAt, arn: .taskArn}]
    | if any(.[]; .arn == $self) and all(.[]; .at | type == "string" and test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}([.][0-9]+)?[+]00:00$"))
      then (if min_by([.at, .arn]).arn == $self then "no" else "yes" end)
      else "unknown" end' <<<"$tasks" 2>/dev/null || echo unknown
}

# 続けて飛んだ回数 (status/skipped.json)。無い・壊れているなら 0 と読む
skipped="$work/skipped.json"
skipped_before() {
  aws s3 cp "$ARATA_OUTBOX_URL/status/skipped.json" - 2>/dev/null |
    jq -ec 'select(.count | type == "number" and . >= 1 and . < 1000000 and floor == .) | {count, first_at: (.first_at | if type == "string" and test("^[0-9T:Z-]{20}$") then . else null end)}' 2>/dev/null ||
    echo '{"count":0,"first_at":null}'
}

case "$(overlap)" in
  yes)
    if [ "$ARATA_DRY_RUN" = true ]; then
      echo "前の回がまだ動いているので、この回は飛ばす (試し)"
      exit 0
    fi
    skipped_before | jq -c --arg at "$(now)" '{count: (.count + 1), first_at: (.first_at // $at), last_at: $at}' >"$skipped"
    count="$(jq -r .count "$skipped")"
    echo "前の回がまだ動いているので、この回は飛ばす (続けて $count 回目)"
    if ! put "$skipped" status/skipped.json; then
      echo "飛びの記録を置けなかった"
      failed=true
    fi
    if [ $((count % ARATA_SKIP_ALERT_COUNT)) = 0 ]; then report_failure - skipped 1; fi
    if [ "$failed" = true ]; then exit 1; fi
    exit 0
    ;;
  no) ;;
  # 監査が止まるより、重なるほうがよい。ストアは、ぶつかったほうがやり直す (STORE_CONFLICT)
  *) echo "先に動いている回があるかを調べられないので、飛ばさずに流す" ;;
esac
if [ "$ARATA_DRY_RUN" = false ] && [ "$(skipped_before | jq -r .count)" != 0 ]; then
  echo '{"count":0,"first_at":null,"last_at":null}' >"$skipped"
  put "$skipped" status/skipped.json || echo "飛びの記録を 0 に戻せなかった"
fi

# ---- 1. 設定 ----
# current は、置き終えた設定の置き場 (コミットの SHA) の名前。書きかけの設定を読まないために、置き場ごと切り替える
config="$work/config"
revision="$(aws s3 cp "$ARATA_CONFIG_URL/current" - 2>/dev/null | head -c 64 | tr -d '[:space:]')" || revision=""
if ! [[ "$revision" =~ ^[0-9a-f]{40}$ ]] ||
  ! aws s3 cp "$ARATA_CONFIG_URL/$revision/" "$config/" --recursive --only-show-errors >/dev/null 2>&1 ||
  ! [ -f "$config/$ARATA_CONFIG_DIR/arata.yaml" ]; then
  report_failure - config 1
  exit 1
fi
echo "設定 revision=$revision"
cd "$config"

# 監査の読み取りは、タスクのロールから読み取り専用ロールを引き受けて行う。ストアは、タスクのロールのまま読み書きする
cat >"$work/aws-config" <<CONFIG
[profile arata-audit]
role_arn = $ARATA_AUDIT_ROLE_ARN
credential_source = EcsContainer
role_session_name = arata-audit
CONFIG

arata_run() { run_for "$(left)" "$1" env AWS_CONFIG_FILE="$work/aws-config" arata "${@:2}"; }

# ---- 2・3. 判定と通知 ----
counts='
  def count: if type == "number" then . else null end;
  def stamp: if type == "string" and test("^[0-9T:Z.+-]{1,40}$") then . else null end;
  def severity: if . == "critical" or . == "high" or . == "medium" or . == "low" then . else null end;
  {run_id: (.run_id | if type == "string" and test("^[A-Za-z0-9_-]{1,64}$") then . else null end), generated_at: (.generated_at | stamp),
   new: (.summary.new | count), changed: (.summary.changed | count), recurred: (.summary.recurred | count),
   max_severity: (.summary.max_severity | severity),
   sources_failed: (.coverage.sources_failed | length), checks_skipped: (.coverage.checks_skipped | length)}'

audit() {
  local profile="$1" log="$work/arata-$1.log" out="$work/out-$1" facts="$work/facts-$1.json" started rc=0 nrc=0 run_id args
  started="$(now)"
  args=(run -c "$ARATA_CONFIG_DIR/arata.yaml" --profile "$profile" --out "$out")
  if [ "$ARATA_DRY_RUN" = true ]; then args+=(--dry-run); fi
  arata_run "$log" "${args[@]}" || rc=$?
  # 片付けなどが同じストアを先に書いた。何も上書きしていないので、もう一度だけ流す
  if [ "$rc" = 2 ] && has_code "$log" STORE_CONFLICT; then
    echo "ストアを別の実行が先に書いたので、もう一度流す profile=$profile"
    rc=0
    arata_run "$log" "${args[@]}" || rc=$?
  fi
  codes "$log"
  echo "arata run profile=$profile exit=$rc"
  if [ "$stopping" = true ]; then
    report_failure "$profile" stopped "$rc" "$log"
    return 0
  fi

  if [ "$rc" = 0 ] || [ "$rc" = 3 ]; then
    if ! jq -c "$counts" "$out/report.json" >"$facts" 2>/dev/null || [ "$(jq -r .run_id "$facts")" = null ]; then
      report_failure "$profile" report "$rc"
      return 0
    fi
    cat "$facts"
  fi
  if [ "$ARATA_DRY_RUN" = true ]; then
    if [ "$rc" != 0 ] && [ "$rc" != 3 ]; then failed=true; fi
    return 0
  fi

  # 知らせる。arata が動かなかったとき (report.json が無い) も、aratam が「実行されていない」と知らせる。
  # 終了コード 0・3・4 は届いた (3 は要約なし、4 は「実行されていない」の知らせ)
  if [ "$ARATA_NOTIFY" = true ]; then
    mkdir -p "$out"
    local grace
    grace="$(left)"
    if [ "$grace" -lt 300 ]; then grace=300; fi
    ARATAM_SLACK_BOT_TOKEN="$slack_token" run_for "$grace" "$work/aratam.log" aratam notify -c "$ARATA_CONFIG_DIR/aratam.yaml" --in "$out" || nrc=$?
    codes "$work/aratam.log"
    echo "aratam notify profile=$profile exit=$nrc"
  fi
  if [ "$rc" != 0 ] && [ "$rc" != 3 ]; then
    report_failure "$profile" run "$rc" "$log"
    return 0
  fi

  # 報告を、実行の番号ごとの名前で置く。ストアの reports/ は最新の 1 つだけで、確定の前に書かれるので、読む側に見せない
  run_id="$(jq -r .run_id "$facts")"
  local key="reports/$profile/$run_id.json"
  if ! put "$out/report.json" "$key"; then
    report_failure "$profile" outbox 1
    return 0
  fi
  if [ -f "$out/waf-proposals.md" ]; then put "$out/waf-proposals.md" "reports/$profile/$run_id-waf-proposals.md" || echo "WAF の提案を置けなかった"; fi

  jq -c --arg account "$ARATA_ACCOUNT" --arg profile "$profile" --argjson exit "$rc" --arg report "$key" \
    '{schema: "arata-task-signal", schema_version: 1, kind: "report", account: $account, profile: $profile, exit: $exit, report: $report} + .' "$facts" >"$work/signal.json"
  if [ "$rc" = 3 ] || jq -e '(.new // 0) + (.changed // 0) + (.recurred // 0) > 0' "$work/signal.json" >/dev/null; then
    signal "$work/signal.json"
  fi

  case "$nrc" in
    0 | 3 | 4) ;;
    *)
      report_failure "$profile" notify "$nrc" "$work/aratam.log"
      # 判定は済んでいるので、次の回に同じプロファイルを流し直さない。届かなかったことは notified で分かる
      ;;
  esac

  # 印: この回の判定が済んだ。次の回が「今日の分はまだか」を見るのと、外からの気づき (workflows/ecs-heartbeat.yml) が読む
  local notified=false
  if [ "$ARATA_NOTIFY" = true ]; then case "$nrc" in 0 | 3) notified=true ;; esac; fi
  jq -c --arg started "$started" --argjson notified "$notified" '. + {started_at: $started, notified: $notified}' "$work/signal.json" >"$work/status.json"
  put "$work/status.json" "status/$profile.json" || report_failure "$profile" status 1
}

# 前に済んだ日 (UTC)。無ければ空
last_day() {
  aws s3 cp "$ARATA_OUTBOX_URL/status/$1.json" - 2>/dev/null | jq -r '.started_at | strings | select(test("^[0-9]{4}-[0-9]{2}-[0-9]{2}T")) | .[0:10]' 2>/dev/null || true
}
# 決まった時刻を過ぎていて、その日・その週の分がまだなら流す。回が飛んでも、次の回が拾う
due() {
  local profile="$1" today hour last day
  today="$(date -u +%Y-%m-%d)"
  hour="$(date -u +%-H)"
  last="$(last_day "$profile")"
  case "$profile" in
    hourly) return 0 ;;
    daily) day="$today" ;;
    weekly)
      day="$(date -u -d "$today - $(((7 + $(date -u +%u) - ARATA_WEEKLY_DAY) % 7)) days" +%Y-%m-%d)"
      # 1 度も流していないなら、決めた曜日まで待つ
      if [ -z "$last" ] && [ "$day" != "$today" ]; then return 1; fi
      ;;
  esac
  if [ "$day" = "$today" ] && [ "$hour" -lt "$ARATA_DAILY_HOUR_UTC" ]; then return 1; fi
  [[ "$last" < "$day" ]]
}
has() { [[ " $ARATA_PROFILES " == *" $1 "* ]]; }

if [ "$ARATA_DRY_RUN" = true ]; then
  # 試し: ストア・置き場・合図・Slack のどれにも書かない。件数だけをログに出す
  for profile in $ARATA_PROFILES; do audit "$profile"; done
else
  if has hourly; then audit hourly; fi
  if [ "$ARATA_COLLECT" = true ] && [ "$stopping" = false ]; then
    rc=0
    arata_run "$work/collect.log" collect --incremental -c "$ARATA_CONFIG_DIR/arata.yaml" || rc=$?
    if [ "$rc" = 2 ] && has_code "$work/collect.log" STORE_CONFLICT; then
      rc=0
      arata_run "$work/collect.log" collect --incremental -c "$ARATA_CONFIG_DIR/arata.yaml" || rc=$?
    fi
    codes "$work/collect.log"
    echo "arata collect exit=$rc"
    # 3 は、一部が取れなかったか 1 回の上限に当たった。続きは次の回が集める
    if [ "$rc" != 0 ] && [ "$rc" != 3 ]; then report_failure - collect "$rc" "$work/collect.log"; fi
  fi
  for profile in daily weekly; do
    if [ "$stopping" = false ] && has "$profile" && due "$profile"; then audit "$profile"; fi
  done
fi

# 要るメモリを決めるための実測。cgroup v2 は memory.peak、v1 (Fargate) は memory.max_usage_in_bytes。読めないことも黙らない
# (ARATA_CGROUP_DIR はテスト用)
memory_peak() {
  local dir="${ARATA_CGROUP_DIR:-/sys/fs/cgroup}" file value
  for file in "$dir/memory.peak" "$dir/memory/memory.max_usage_in_bytes"; do
    value="$(cat "$file" 2>/dev/null)" || continue
    if [[ "$value" =~ ^[0-9]{1,18}$ ]]; then
      echo "$((value / 1048576)) MiB"
      return 0
    fi
  done
  echo 不明
}
echo "メモリの最大 $(memory_peak)"
echo "時間 ${SECONDS} 秒"
if [ "$failed" = true ]; then exit 1; fi
