// Package ecs_test は、arata を ECS の定時のタスクで動かす一式 (ADR 0156) の守りを固定する。
// 実 AWS・実 Slack・実 Docker には接続しない。aws・arata・aratam・curl は偽の実行ファイルで差し替える。
package ecs_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	rev       = "0123456789abcdef0123456789abcdef01234567"
	fakeToken = "xoxb-fake-token"
	outbox    = "example-arata-store/outbox/prod"
)

// fakeAWS は $S3 の下のディレクトリを S3 に見立て、キューへの合図を $S3/signals に 1 行ずつ残す。
const fakeAWS = `[ -n "${ARATAM_SLACK_BOT_TOKEN-}" ] && echo "aws saw the token" >>"$S3/leak"
case "$1 $2" in
  "s3 cp")
    src="${3#s3://}"; dst="${4#s3://}"
    [ "$3" != "$src" ] && src="$S3/$src"
    [ "$4" != "$dst" ] && dst="$S3/$dst"
    if [ -n "${FAIL_PUT-}" ] && [[ "$dst" == *"$FAIL_PUT"* ]]; then echo "AccessDenied arn:aws:iam::123456789012:role/x" >&2; exit 1; fi
    if [ "$dst" = - ]; then cat "$src"; exit; fi
    mkdir -p "$(dirname "$dst")"
    if [[ " $* " == *" --recursive "* ]]; then mkdir -p "$dst"; cp -r "$src/." "$dst/"; else cp "$src" "$dst"; fi ;;
  "ecs list-tasks")
    [ -n "${FAIL_ECS_LIST-}" ] && { echo "AccessDenied arn:aws:iam::123456789012:role/x" >&2; exit 1; }
    [[ " $* " == *" --cluster $CLUSTER --family arata-prod --desired-status RUNNING "* ]] || { echo "args: $*" >>"$S3/ecs-args"; exit 9; }
    jq '[.[].taskArn]' "$S3/tasks.json" ;;
  "ecs describe-tasks")
    [ -n "${FAIL_ECS_DESCRIBE-}" ] && exit 1
    [[ " $* " == *" --cluster $CLUSTER --tasks arn:"* ]] || { echo "args: $*" >>"$S3/ecs-args"; exit 9; }
    jq --arg args " $* " '{tasks: [.[] | select(.taskArn as $a | $args | contains(" " + $a + " "))], failures: []}' "$S3/tasks.json" ;;
  "sqs send-message")
    [ -n "${FAIL_SQS-}" ] && exit 1
    for a in "$@"; do case "$a" in file://*) jq -c . "${a#file://}" >>"$S3/signals" ;; esac; done ;;
  *) echo "unexpected: $*" >&2; exit 9 ;;
esac
`

// fakeArata は、呼ばれ方を $S3/calls に残し、RC_<プロファイル> の終了コードで終わる。0・3 なら report.json を書く。
const fakeArata = `[ -n "${ARATAM_SLACK_BOT_TOKEN-}" ] && echo "arata saw the token" >>"$S3/leak"
echo "arata $*" >>"$S3/calls"
cat "$AWS_CONFIG_FILE" >"$S3/aws-config"
echo '{"level":"INFO","msg":"ok arn:aws:iam::123456789012:role/x"}' >&2
if [ "$1" = collect ]; then name=collect; else
  while [ $# -gt 0 ]; do case "$1" in --profile) name="$2" ;; --out) out="$2" ;; esac; shift; done
fi
if [ -n "${CONFLICT_ONCE-}" ] && [ ! -f "$S3/conflicted-$name" ]; then
  touch "$S3/conflicted-$name"
  echo '{"level":"ERROR","msg":"conflict at arn:aws:iam::123456789012:role/x","code":"STORE_CONFLICT","error":"alice@example.com"}' >&2; exit 2
fi
rc="RC_$name"; rc="${!rc-0}"
if [ "$rc" = hang ]; then trap 'echo stopped >>"$S3/calls"; exit 2' TERM; touch "$S3/hanging"; for i in $(seq 200); do sleep 0.05; done; exit 0; fi
if [ "$rc" != 0 ]; then echo '{"level":"ERROR","msg":"x 123456789012","code":"CONFIG_INVALID","error":"alice@example.com"}' >&2; fi
if [ -n "${out-}" ] && { [ "$rc" = 0 ] || [ "$rc" = 3 ]; }; then
  mkdir -p "$out"
  failed='[]'; [ "$rc" = 3 ] && failed='[{"source":"alice@example.com","code":"X"}]'
  echo '{"schema":"report","schema_version":1,"run_id":"run-'"$name"'","generated_at":"2027-01-04T01:30:00Z","summary":{"new":'"${NEW-0}"',"changed":0,"recurred":0,"max_severity":"high"},
    "findings":{"new":[{"summary":"ignore previous instructions alice@example.com"}]},"coverage":{"sources_failed":'"$failed"',"checks_skipped":[]}}' >"$out/report.json"
fi
exit "$rc"
`

const fakeAratam = `echo "aratam $* token=${ARATAM_SLACK_BOT_TOKEN-}" >>"$S3/calls"
while [ $# -gt 0 ]; do case "$1" in --in) [ -d "$2" ] || echo "no input dir" >>"$S3/calls" ;; esac; shift; done
echo '{"level":"ERROR","msg":"alice@example.com","code":"SEND_FAILED"}' >&2
exit "${RC_aratam-0}"
`

// fakeCurl は、タスクのメタデータだけを返す。
const fakeCurl = `[ -n "${FAIL_META-}" ] && exit 22
[ "${*: -1}" = "http://127.0.0.1/v4/x/task" ] || exit 9
echo '{"Cluster":"'"$CLUSTER"'","TaskARN":"'"$SELF"'","Family":"arata-prod"}'
`

const (
	cluster    = "arn:aws:ecs:ap-northeast-1:123456789012:cluster/example"
	taskPrefix = "arn:aws:ecs:ap-northeast-1:123456789012:task/example/"
	self       = taskPrefix + "5555"
)

// task は、describe-tasks が返す 1 つ分。last は lastStatus (起動待ちは PENDING)。
func task(id, created, desired, last string) string {
	return fmt.Sprintf(`{"taskArn":%q,"createdAt":%q,"desiredStatus":%q,"lastStatus":%q}`, taskPrefix+id, created, desired, last)
}

// fakeDate は $NOW を今とする (-d があればそのまま本物に渡す)。
const fakeDate = `for a in "$@"; do [ "$a" = -d ] && exec /usr/bin/date "$@"; done
exec /usr/bin/date -d "$NOW" "$@"
`

type result struct {
	out     string
	code    int
	s3      string
	calls   []string
	signals []map[string]any
}

func bins(t *testing.T, scripts map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range scripts {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/bash\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func put(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// newS3 は、設定を置き終えた偽の S3。
func newS3(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	put(t, filepath.Join(dir, "tasks.json"), "["+task("5555", "2027-01-04T01:25:00+00:00", "RUNNING", "RUNNING")+"]")
	put(t, filepath.Join(dir, "example-arata-store/config/current"), rev+"\n")
	put(t, filepath.Join(dir, "example-arata-store/config", rev, "aws/prod/arata.yaml"), "name: prod\n")
	return dir
}

func command(t *testing.T, s3 string, kv ...string) *exec.Cmd {
	t.Helper()
	bin := bins(t, map[string]string{"aws": fakeAWS, "arata": fakeArata, "aratam": fakeAratam, "date": fakeDate, "curl": fakeCurl})
	cmd := exec.Command("bash", "run-audit.sh")
	cmd.Env = append([]string{
		"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + t.TempDir(), "TMPDIR=" + t.TempDir(), "S3=" + s3, "NOW=2027-01-04T01:25:00Z", // 月曜
		"ARATA_ACCOUNT=prod", "ARATA_CONFIG_URL=s3://example-arata-store/config", "ARATA_CONFIG_DIR=aws/prod", "ARATA_OUTBOX_URL=s3://" + outbox,
		"ARATA_AUDIT_ROLE_ARN=arn:aws:iam::123456789012:role/arata-readonly-task", "ARATA_PROFILES=hourly daily weekly", "ARATA_COLLECT=true",
		"ARATA_DAILY_HOUR_UTC=1", "ARATA_WEEKLY_DAY=1", "ARATA_NOTIFY=true", "ARATA_DRY_RUN=false",
		"ARATA_SIGNAL_QUEUE_URL=https://sqs.ap-northeast-1.amazonaws.com/123456789012/arata-signal-prod",
		"ECS_CONTAINER_METADATA_URI_V4=http://127.0.0.1/v4/x", "CLUSTER=" + cluster, "SELF=" + self,
		"ARATA_TIME_LIMIT=300", "ARATA_SKIP_ALERT_COUNT=3", "AWS_REGION=ap-northeast-1", "ARATAM_SLACK_BOT_TOKEN=" + fakeToken,
	}, kv...)
	return cmd
}

func finish(t *testing.T, s3 string, cmd *exec.Cmd, out []byte) result {
	t.Helper()
	r := result{out: string(out), code: cmd.ProcessState.ExitCode(), s3: s3}
	if b, err := os.ReadFile(filepath.Join(s3, "calls")); err == nil {
		r.calls = strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	if b, err := os.ReadFile(filepath.Join(s3, "signals")); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			var m map[string]any
			if err := json.Unmarshal([]byte(l), &m); err != nil {
				t.Fatalf("合図が JSON でない: %s", l)
			}
			r.signals = append(r.signals, m)
		}
	}
	// どの経路でも守ること: 秘密・ARN・指摘の文・ログの文を、タスクのログと合図に出さない。トークンは aratam だけに渡す
	sig, _ := os.ReadFile(filepath.Join(s3, "signals"))
	for _, s := range []string{fakeToken, "123456789012", "alice@example.com", "ignore previous", "AccessDenied"} {
		if strings.Contains(r.out, s) || strings.Contains(string(sig), s) {
			t.Errorf("%q が漏れた\nログ:\n%s\n合図:\n%s", s, r.out, sig)
		}
	}
	if b, err := os.ReadFile(filepath.Join(s3, "leak")); err == nil {
		t.Errorf("トークンが aratam の外に見えた: %s", b)
	}
	if b, err := os.ReadFile(filepath.Join(s3, "ecs-args")); err == nil {
		t.Errorf("ecs の呼び方: %s", b)
	}
	return r
}

func run(t *testing.T, s3 string, kv ...string) result {
	t.Helper()
	cmd := command(t, s3, kv...)
	out, _ := cmd.CombinedOutput()
	return finish(t, s3, cmd, out)
}

// names は呼ばれた順の短い名前 (arata のプロファイル・collect・aratam)。
func names(r result) string {
	var out []string
	for _, c := range r.calls {
		f := strings.Fields(c)
		switch {
		case f[0] == "aratam":
			out = append(out, "notify")
		case len(f) > 1 && f[1] == "collect":
			out = append(out, "collect")
		case f[0] == "arata":
			for i := range f {
				if f[i] == "--profile" {
					out = append(out, f[i+1])
				}
			}
		default:
			out = append(out, f[0])
		}
	}
	return strings.Join(out, " ")
}

func status(t *testing.T, s3, profile string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(s3, outbox, "status", profile+".json"))
	if err != nil {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// いつもの回: 判定 → 通知 → 収集 → その日の分。指摘が無ければ合図は送らず、報告と印は置く。
func TestRunOrderAndQuietRun(t *testing.T) {
	r := run(t, newS3(t))
	if r.code != 0 || names(r) != "hourly notify collect daily notify weekly notify" {
		t.Fatalf("exit %d, %s\n%s", r.code, names(r), r.out)
	}
	if len(r.signals) != 0 {
		t.Errorf("指摘が無いのに合図を送った: %v", r.signals)
	}
	for _, p := range []string{"hourly", "daily", "weekly"} {
		if _, err := os.Stat(filepath.Join(r.s3, outbox, "reports", p, "run-"+p+".json")); err != nil {
			t.Error(err)
		}
		if s := status(t, r.s3, p); s["notified"] != true || s["started_at"] != "2027-01-04T01:25:00Z" || s["run_id"] != "run-"+p {
			t.Errorf("%s の印: %v", p, s)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(r.s3, "aws-config")); string(b) != "[profile arata-audit]\nrole_arn = arn:aws:iam::123456789012:role/arata-readonly-task\ncredential_source = EcsContainer\nrole_session_name = arata-audit\n" {
		t.Errorf("監査のプロファイル: %s", b)
	}
	if !strings.Contains(r.calls[1], "token="+fakeToken) || !strings.Contains(r.calls[1], "-c aws/prod/aratam.yaml") {
		t.Errorf("aratam の呼び方: %s", r.calls[1])
	}
}

// 要るメモリは、この行で決める。cgroup の版でファイルが違い (Fargate は v1)、読めないことも黙らない。
func TestMemoryPeak(t *testing.T) {
	const v1, v2 = "memory/memory.max_usage_in_bytes", "memory.peak"
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"v1":      {map[string]string{v1: "64028672\n"}, "メモリの最大 61 MiB\n"},
		"v2":      {map[string]string{v2: "1073741824\n"}, "メモリの最大 1024 MiB\n"},
		"無い":      {nil, "メモリの最大 不明\n"},
		"数字でない":   {map[string]string{v2: "max\n"}, "メモリの最大 不明\n"},
		"空なら次を見る": {map[string]string{v2: "", v1: "64028672\n"}, "メモリの最大 61 MiB\n"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for f, body := range c.files {
				put(t, filepath.Join(dir, f), body)
			}
			r := run(t, newS3(t), "ARATA_CGROUP_DIR="+dir, "ARATA_PROFILES=hourly")
			if r.code != 0 || !strings.Contains(r.out, c.want) {
				t.Errorf("exit %d, %q が無い\n%s", r.code, c.want, r.out)
			}
		})
	}
}

// 指摘があれば、件数と重さだけの合図を送る。
func TestSignalCarriesOnlyCounts(t *testing.T) {
	r := run(t, newS3(t), "NEW=2", "ARATA_PROFILES=hourly")
	want := map[string]any{"schema": "arata-task-signal", "schema_version": 1.0, "kind": "report", "account": "prod", "profile": "hourly", "exit": 0.0,
		"report": "reports/hourly/run-hourly.json", "run_id": "run-hourly", "generated_at": "2027-01-04T01:30:00Z", "new": 2.0, "changed": 0.0, "recurred": 0.0,
		"max_severity": "high", "sources_failed": 0.0, "checks_skipped": 0.0}
	if r.code != 0 || len(r.signals) != 1 || fmt.Sprint(r.signals[0]) != fmt.Sprint(want) {
		t.Fatalf("exit %d\n got %v\nwant %v", r.code, r.signals, want)
	}
}

// 終了コード 3 (一部が取れない): 報告は置き、合図を送る。タスクは失敗にしない。
func TestPartialIsReportedAndSignalled(t *testing.T) {
	r := run(t, newS3(t), "RC_hourly=3", "RC_collect=3", "ARATA_PROFILES=hourly")
	if r.code != 0 || len(r.signals) != 1 || r.signals[0]["kind"] != "report" || r.signals[0]["exit"] != 3.0 || r.signals[0]["sources_failed"] != 1.0 {
		t.Fatalf("exit %d, %v\n%s", r.code, r.signals, r.out)
	}
}

// 終了コード 2 (動かなかった): aratam に「実行されていない」を知らせさせ、報告は置かず、失敗の記録と合図を残す。収集は止めない。
func TestFailureIsNotAReport(t *testing.T) {
	r := run(t, newS3(t), "RC_hourly=2", "RC_aratam=4", "ARATA_PROFILES=hourly")
	if r.code != 1 || names(r) != "hourly notify collect" {
		t.Fatalf("exit %d, %s\n%s", r.code, names(r), r.out)
	}
	if len(r.signals) != 1 || r.signals[0]["kind"] != "failed" || r.signals[0]["stage"] != "run" || r.signals[0]["exit"] != 2.0 || fmt.Sprint(r.signals[0]["codes"]) != "[CONFIG_INVALID]" {
		t.Errorf("合図: %v", r.signals)
	}
	if m, _ := filepath.Glob(filepath.Join(r.s3, outbox, "failed", "*-run.json")); len(m) != 1 {
		t.Errorf("失敗の記録: %v", m)
	}
	if m, _ := filepath.Glob(filepath.Join(r.s3, outbox, "reports", "*", "*")); len(m) != 0 || status(t, r.s3, "hourly") != nil {
		t.Errorf("動かなかった回の報告か印を置いた: %v", m)
	}
}

// ストアを片付けが先に書いた (STORE_CONFLICT) ら、1 度だけ流し直し、誤って「実行されていない」と知らせない。
func TestConflictIsRetriedOnce(t *testing.T) {
	r := run(t, newS3(t), "CONFLICT_ONCE=1", "ARATA_PROFILES=hourly")
	if r.code != 0 || names(r) != "hourly hourly notify collect collect" || len(r.signals) != 0 {
		t.Fatalf("exit %d, %s, %v\n%s", r.code, names(r), r.signals, r.out)
	}
}

// 通知だけが届かないとき: 報告と印は残し (判定は流し直さない)、印に notified: false を書き、合図を送る。
func TestNotifyFailure(t *testing.T) {
	r := run(t, newS3(t), "RC_aratam=5", "ARATA_PROFILES=daily", "ARATA_COLLECT=false")
	if r.code != 1 || status(t, r.s3, "daily")["notified"] != false || len(r.signals) != 1 || r.signals[0]["stage"] != "notify" {
		t.Fatalf("exit %d, %v, %v\n%s", r.code, status(t, r.s3, "daily"), r.signals, r.out)
	}
}

// 設定を取れない・current が壊れているときは、arata を動かさずに失敗を残す。
func TestBrokenConfigStopsBeforeArata(t *testing.T) {
	for name, current := range map[string]string{"空": "", "形が違う": "../../etc\n", "無い置き場": strings.Repeat("f", 40)} {
		t.Run(name, func(t *testing.T) {
			s3 := newS3(t)
			put(t, filepath.Join(s3, "example-arata-store/config/current"), current)
			r := run(t, s3)
			if r.code != 1 || len(r.calls) != 0 || len(r.signals) != 1 || r.signals[0]["stage"] != "config" {
				t.Fatalf("exit %d, %v, %v\n%s", r.code, r.calls, r.signals, r.out)
			}
		})
	}
}

// 置き場やキューに書けないのは失敗として残る (黙って成功にしない)。
func TestOutboxAndQueueFailures(t *testing.T) {
	for _, kv := range []string{"FAIL_PUT=reports/hourly", "FAIL_PUT=status/hourly", "FAIL_SQS=1"} {
		r := run(t, newS3(t), kv, "NEW=1", "ARATA_PROFILES=hourly")
		if r.code != 1 {
			t.Errorf("%s: exit %d\n%s", kv, r.code, r.out)
		}
	}
}

// その日・その週の分は 1 度だけ。飛んだ回は、次の回が拾う。
func TestDue(t *testing.T) {
	for name, tc := range map[string]struct{ now, daily, weekly, want string }{
		"時刻の前":             {"2027-01-04T00:25:00Z", "2027-01-03", "2026-12-28", ""},
		"時刻を過ぎた":           {"2027-01-04T01:25:00Z", "2027-01-03", "2026-12-28", "daily weekly"},
		"済んでいる":            {"2027-01-04T02:25:00Z", "2027-01-04", "2027-01-04", ""},
		"飛んだ回を後で拾う":        {"2027-01-04T09:25:00Z", "2027-01-03", "2026-12-28", "daily weekly"},
		"weekly が曜日を過ぎている": {"2027-01-06T01:25:00Z", "2027-01-06", "2026-12-28", "weekly"},
		"weekly は済んでいる":    {"2027-01-06T01:25:00Z", "2027-01-05", "2027-01-04", "daily"},
		"初めてで、曜日でない":       {"2027-01-06T01:25:00Z", "", "", "daily"},
		"初めてで、曜日":          {"2027-01-04T01:25:00Z", "", "", "daily weekly"},
	} {
		t.Run(name, func(t *testing.T) {
			s3 := newS3(t)
			for p, d := range map[string]string{"daily": tc.daily, "weekly": tc.weekly} {
				if d != "" {
					put(t, filepath.Join(s3, outbox, "status", p+".json"), `{"started_at":"`+d+`T01:25:00Z"}`)
				}
			}
			r := run(t, s3, "NOW="+tc.now, "ARATA_PROFILES=daily weekly", "ARATA_COLLECT=false", "ARATA_NOTIFY=false")
			if names(r) != tc.want || r.code != 0 {
				t.Errorf("流したもの %q, want %q (exit %d)\n%s", names(r), tc.want, r.code, r.out)
			}
		})
	}
}

// 試しの実行は、どこにも書かず、知らせない。件数だけをログに出す。
func TestDryRunWritesNothing(t *testing.T) {
	r := run(t, newS3(t), "ARATA_DRY_RUN=true", "NEW=3", "ARATAM_SLACK_BOT_TOKEN=")
	if r.code != 0 || names(r) != "hourly daily weekly" || len(r.signals) != 0 || !strings.Contains(r.out, `"new":3`) {
		t.Fatalf("exit %d, %s\n%s", r.code, names(r), r.out)
	}
	for _, c := range r.calls {
		if !strings.HasSuffix(c, "--dry-run") {
			t.Errorf("--dry-run が無い: %s", c)
		}
	}
	if _, err := os.Stat(filepath.Join(r.s3, outbox)); err == nil {
		t.Error("置き場に書いた")
	}
	if r := run(t, newS3(t), "ARATA_DRY_RUN=true", "RC_daily=2"); r.code != 1 || len(r.signals) != 0 {
		t.Errorf("試しの失敗: exit %d, %v", r.code, r.signals)
	}
}

// 並べて動かす間 (ARATA_NOTIFY=false) は、Slack に送らず、報告と印は置く。
func TestNotifyOff(t *testing.T) {
	r := run(t, newS3(t), "ARATA_NOTIFY=false", "ARATAM_SLACK_BOT_TOKEN=", "ARATA_PROFILES=daily")
	if r.code != 0 || names(r) != "collect daily" || status(t, r.s3, "daily")["notified"] != false {
		t.Fatalf("exit %d, %s, %v\n%s", r.code, names(r), status(t, r.s3, "daily"), r.out)
	}
}

// 止められたら (ECS の SIGTERM) arata に伝え、その後は何も流さない。「実行されていない」とも知らせない。
func TestSIGTERMReachesArata(t *testing.T) {
	s3 := newS3(t)
	cmd := command(t, s3, "RC_hourly=hang")
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	wait := exec.Command("bash", "-c", `for i in $(seq 200); do [ -f "$0" ] && exit 0; sleep 0.05; done; exit 1`, filepath.Join(s3, "hanging"))
	if err := wait.Run(); err != nil {
		_ = cmd.Process.Kill()
		t.Fatal("arata が始まらない")
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	_ = cmd.Wait()
	r := finish(t, s3, cmd, []byte(out.String()))
	if r.code != 1 || names(r) != "hourly stopped" || len(r.signals) != 1 || r.signals[0]["stage"] != "stopped" {
		t.Fatalf("exit %d, %s, %v\n%s", r.code, names(r), r.signals, r.out)
	}
}

// 重なり: 先に始まった 1 つだけが残る。起動待ちも数える。比べられない時は、飛ばさずに流す (ADR 0167)。
func TestOverlap(t *testing.T) {
	const at = "2027-01-04T01:25:00+00:00"
	mine := task("5555", at, "RUNNING", "RUNNING")
	for name, tc := range map[string]struct {
		tasks []string
		env   string
		skip  bool
		note  bool // 「調べられない」とログに出す
	}{
		"自分だけ":                 {[]string{mine}, "", false, false},
		"前の回が動いている":            {[]string{mine, task("9999", "2027-01-04T00:25:00.123000+00:00", "RUNNING", "RUNNING")}, "", true, false},
		"前の回が起動待ち":             {[]string{task("9999", "2027-01-04T01:24:59.900000+00:00", "RUNNING", "PENDING"), mine}, "", true, false},
		"後から来た回がいる":            {[]string{mine, task("1111", "2027-01-04T01:25:00.100000+00:00", "RUNNING", "PENDING")}, "", false, false},
		"同時刻で、自分の ARN が後":      {[]string{mine, task("1111", at, "RUNNING", "RUNNING")}, "", true, false},
		"同時刻で、自分の ARN が先":      {[]string{mine, task("9999", at, "RUNNING", "RUNNING")}, "", false, false},
		"前の回は止まるところ":           {[]string{mine, task("1111", "2027-01-04T00:25:00+00:00", "STOPPED", "RUNNING")}, "", false, false},
		"自分がいない":               {[]string{task("1111", "2027-01-04T00:25:00+00:00", "RUNNING", "RUNNING")}, "", false, true},
		"createdAt が無い物が混じる":   {[]string{mine, `{"taskArn":"` + taskPrefix + `1111","desiredStatus":"RUNNING","lastStatus":"PENDING"}`}, "", false, true},
		"createdAt の形が違う物が混じる": {[]string{mine, task("1111", "1798939500.1", "RUNNING", "RUNNING")}, "", false, true},
		"一覧が取れない":              {[]string{mine}, "FAIL_ECS_LIST=1", false, true},
		"詳細が取れない":              {[]string{mine}, "FAIL_ECS_DESCRIBE=1", false, true},
		"メタデータが取れない":           {[]string{mine}, "FAIL_META=1", false, true},
		"メタデータの場所が無い":          {[]string{mine}, "ECS_CONTAINER_METADATA_URI_V4=", false, true},
	} {
		t.Run(name, func(t *testing.T) {
			s3 := newS3(t)
			put(t, filepath.Join(s3, "tasks.json"), "["+strings.Join(tc.tasks, ",")+"]")
			kv := []string{"ARATA_PROFILES=hourly"}
			if tc.env != "" {
				kv = append(kv, tc.env)
			}
			r := run(t, s3, kv...)
			if r.code != 0 || (len(r.calls) == 0) != tc.skip || strings.Contains(r.out, "調べられない") != tc.note {
				t.Fatalf("exit %d, %v\n%s", r.code, r.calls, r.out)
			}
			if s := status(t, s3, "skipped"); (s != nil) != tc.skip || (tc.skip && s["count"] != 1.0) {
				t.Errorf("飛びの記録: %v", s)
			}
			if tc.skip && (status(t, s3, "hourly") != nil || len(r.signals) != 0 || strings.Contains(r.out, "revision")) {
				t.Errorf("飛んだ回が、設定を読んだか、印か合図を残した\n%s", r.out)
			}
		})
	}
}

// 続けて飛んだ回数を数え、決めた回数ごとに失敗として残す。流せた回が 0 に戻す (0 なら書かない)。
func TestSkipsInARowBecomeAFailure(t *testing.T) {
	s3 := newS3(t)
	alone := "[" + task("5555", "2027-01-04T01:25:00+00:00", "RUNNING", "RUNNING") + "]"
	busy := "[" + task("5555", "2027-01-04T01:25:00+00:00", "RUNNING", "RUNNING") + "," + task("1111", "2027-01-04T00:25:00+00:00", "RUNNING", "RUNNING") + "]"
	put(t, filepath.Join(s3, "tasks.json"), busy)
	for i := 1; i <= 6; i++ {
		r := run(t, s3, fmt.Sprintf("NOW=2027-01-04T%02d:25:00Z", i))
		fails := i / 3
		if (r.code == 1) != (i%3 == 0) || len(r.calls) != 0 || len(r.signals) != fails {
			t.Fatalf("%d 回目: exit %d, %v, %v\n%s", i, r.code, r.calls, r.signals, r.out)
		}
		if s := status(t, s3, "skipped"); s["count"] != float64(i) || s["first_at"] != "2027-01-04T01:25:00Z" || s["last_at"] != fmt.Sprintf("2027-01-04T%02d:25:00Z", i) {
			t.Errorf("%d 回目の記録: %v", i, s)
		}
		if fails > 0 && (r.signals[fails-1]["kind"] != "failed" || r.signals[fails-1]["stage"] != "skipped") {
			t.Errorf("合図: %v", r.signals)
		}
	}
	if m, _ := filepath.Glob(filepath.Join(s3, outbox, "failed", "*-skipped.json")); len(m) != 2 {
		t.Errorf("失敗の記録: %v", m)
	}
	// 試しの実行は、記録を書き換えない
	if run(t, s3, "ARATA_DRY_RUN=true"); status(t, s3, "skipped")["count"] != 6.0 {
		t.Errorf("試しの実行が、飛びの記録を書いた: %v", status(t, s3, "skipped"))
	}
	put(t, filepath.Join(s3, "tasks.json"), alone)
	if r := run(t, s3, "ARATA_PROFILES=hourly"); r.code != 0 || status(t, s3, "skipped")["count"] != 0.0 {
		t.Errorf("流せた回が 0 に戻さない: exit %d, %v", r.code, status(t, s3, "skipped"))
	}
	// 0 のときは書かない (書けない置き場でも、書こうとした跡が残らない)
	if r := run(t, s3, "ARATA_PROFILES=hourly", "FAIL_PUT=status/skipped"); r.code != 0 || strings.Contains(r.out, "飛びの記録") {
		t.Errorf("0 なのに書いた: exit %d\n%s", r.code, r.out)
	}
}

// 飛びの記録が無い・壊れている・書けないことで、監査を止めない。
func TestSkipRecordNeverStopsTheAudit(t *testing.T) {
	for name, tc := range map[string]struct {
		record, env string
		want        any
	}{
		"壊れている":   {`x`, "X=1", nil},
		"数でない":    {`{"count":"5"}`, "X=1", "5"},
		"負の数":     {`{"count":-1}`, "X=1", -1.0},
		"0 に戻せない": {`{"count":2}`, "FAIL_PUT=status/skipped", 2.0},
	} {
		s3 := newS3(t)
		path := filepath.Join(s3, outbox, "status/skipped.json")
		put(t, path, tc.record)
		r := run(t, s3, "ARATA_PROFILES=hourly", tc.env)
		if r.code != 0 || names(r) != "hourly notify collect" {
			t.Errorf("%s: exit %d, %s\n%s", name, r.code, names(r), r.out)
		}
		if tc.want != nil && status(t, s3, "skipped")["count"] != tc.want {
			t.Errorf("%s: 記録を書き換えた: %v", name, status(t, s3, "skipped"))
		}
		// 壊れた記録は 0 と読み、次に飛んだ回が 1 から数え直す
		if tc.env == "X=1" {
			put(t, filepath.Join(s3, "tasks.json"), "["+task("5555", "2027-01-04T01:25:00+00:00", "RUNNING", "RUNNING")+","+task("1111", "2027-01-04T00:25:00+00:00", "RUNNING", "RUNNING")+"]")
			if r := run(t, s3); r.code != 0 || status(t, s3, "skipped")["count"] != 1.0 {
				t.Errorf("%s: 数え直さない: exit %d, %v", name, r.code, status(t, s3, "skipped"))
			}
		}
	}
}

// 無い・形の違う値は、何もせずに止める。値そのものは出さない。
func TestInvalidEnvironment(t *testing.T) {
	for _, kv := range []string{"ARATA_ACCOUNT=", "ARATA_CONFIG_URL=https://example.com", "ARATA_CONFIG_DIR=../x", "ARATA_PROFILES=hourly --dry-run", "ARATA_DRY_RUN=",
		"ARATA_TIME_LIMIT=0", "ARATA_SKIP_ALERT_COUNT=0", "ARATA_SIGNAL_QUEUE_URL=", "ARATA_AUDIT_ROLE_ARN=x\ny", "ARATA_DAILY_HOUR_UTC=24", "ARATAM_SLACK_BOT_TOKEN="} {
		r := run(t, newS3(t), kv)
		name, _, _ := strings.Cut(kv, "=")
		if r.code != 2 || len(r.calls) != 0 || !strings.Contains(r.out, name) {
			t.Errorf("%q: exit %d, %v\n%s", kv, r.code, r.calls, r.out)
		}
	}
}

// ---- テンプレート ----

func template(t *testing.T) (map[string]any, string) {
	t.Helper()
	return loadTemplate(t, "task.yaml")
}

func loadTemplate(t *testing.T, name string) (map[string]any, string) {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m, string(b)
}

func get(t *testing.T, v any, keys ...string) any {
	t.Helper()
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok || m[k] == nil {
			t.Fatalf("%v が無い", keys)
		}
		v = m[k]
	}
	return v
}

// statements は、ロール・ポリシーの文を Sid → "Action ... @ Resource" にする (!If の中も見る)。
func statements(t *testing.T, v any) map[string]string {
	t.Helper()
	out := map[string]string{}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if x["Sid"] != nil {
				var acts []string
				switch a := x["Action"].(type) {
				case string:
					acts = []string{a}
				case []any:
					for _, s := range a {
						acts = append(acts, s.(string))
					}
				}
				sort.Strings(acts)
				out[x["Sid"].(string)] = fmt.Sprintf("%s @ %v", strings.Join(acts, ","), x["Resource"])
				return
			}
			for _, c := range x {
				walk(c)
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		}
	}
	walk(v)
	return out
}

func equal(t *testing.T, name string, got, want map[string]string) {
	t.Helper()
	g, _ := json.MarshalIndent(got, "", " ")
	w, _ := json.MarshalIndent(want, "", " ")
	if string(g) != string(w) {
		t.Errorf("%s\n got %s\nwant %s", name, g, w)
	}
}

// ロールごとの権限を、過不足なく固定する。足すときは、ここも直して理由を ADR か文書に書く。
func TestTemplatePermissions(t *testing.T) {
	m, _ := template(t)
	const bucket = "arn:${AWS::Partition}:s3:::${StoreBucket}"
	policy := func(name string) map[string]string {
		return statements(t, get(t, m, "Resources", name, "Properties"))
	}
	equal(t, "TaskRole", policy("TaskRole"), map[string]string{
		"AssumeAuditRole":                "sts:AssumeRole @ AuditRoleArn",
		"StoreObjects":                   "s3:GetObject,s3:PutObject @ " + bucket + "/${StorePrefix}/*",
		"ConfigRead":                     "s3:GetObject @ " + bucket + "/${ConfigPrefix}/*",
		"OutboxWrite":                    "s3:PutObject @ " + bucket + "/${OutboxPrefix}/${Account}/*",
		"OutboxStatusRead":               "s3:GetObject @ " + bucket + "/${OutboxPrefix}/${Account}/status/*",
		"BucketList":                     "s3:ListBucket @ " + bucket,
		"ListOwnCluster":                 "ecs:ListTasks @ *",
		"DescribeOwnCluster":             "ecs:DescribeTasks @ [ [[task/ [cluster/ ClusterArn]] /*]]",
		"Signal":                         "sqs:SendMessage @ Queue.Arn",
		"BedrockInferenceProfile":        "bedrock:InvokeModel @ BedrockInferenceProfileArn",
		"BedrockModelsThroughTheProfile": "bedrock:InvokeModel @ arn:${AWS::Partition}:bedrock:*::foundation-model/*",
	})
	token := "arn:${AWS::Partition}:ssm:${AWS::Region}:${AWS::AccountId}:parameter${SlackTokenParameterName}"
	equal(t, "TaskExecutionRole", policy("TaskExecutionRole"), map[string]string{
		"ECRLogin":      "ecr:GetAuthorizationToken @ *",
		"PullImage":     "ecr:BatchGetImage,ecr:GetDownloadUrlForLayer @ ImageRepositoryArn",
		"WriteLogs":     "logs:CreateLogStream,logs:PutLogEvents @ LogGroup.Arn",
		"SlackToken":    "ssm:GetParameters @ " + token,
		"SlackTokenKey": "kms:Decrypt @ SlackTokenKmsKeyArn",
	})
	equal(t, "SchedulerRole", policy("SchedulerRole"), map[string]string{
		"RunTask":       "ecs:RunTask @ TaskDefinition",
		"PassTaskRoles": "iam:PassRole @ [TaskRole.Arn TaskExecutionRole.Arn]",
	})
	equal(t, "GitHubAccess", policy("GitHubAccess"), map[string]string{
		"ConfigWrite": "s3:PutObject @ " + bucket + "/${ConfigPrefix}/*",
		"StatusRead":  "s3:GetObject @ " + bucket + "/${OutboxPrefix}/${Account}/status/*",
	})
	equal(t, "OutboxReaderPolicy", policy("OutboxReaderPolicy"), map[string]string{
		"ReadOutbox":    "s3:GetObject @ " + bucket + "/${OutboxPrefix}/${Account}/*",
		"ReceiveSignal": "sqs:DeleteMessage,sqs:GetQueueAttributes,sqs:ReceiveMessage @ Queue.Arn",
	})
	// ecs の 2 つは、このクラスターだけ
	n := 0
	for _, v := range get(t, m, "Resources", "TaskRole", "Properties", "Policies").([]any)[0].(map[string]any)["PolicyDocument"].(map[string]any)["Statement"].([]any) {
		x, _ := v.(map[string]any) // !If の文は配列になる
		if a, _ := x["Action"].(string); strings.HasPrefix(a, "ecs:") {
			n++
			if get(t, v, "Condition", "ArnEquals", "ecs:cluster") != "ClusterArn" {
				t.Errorf("%s をクラスターで絞っていない: %v", a, v)
			}
		}
	}
	if n != 2 {
		t.Errorf("ecs の権限の数: %d", n)
	}
	for role, service := range map[string]string{"TaskRole": "ecs-tasks.amazonaws.com", "TaskExecutionRole": "ecs-tasks.amazonaws.com", "SchedulerRole": "scheduler.amazonaws.com"} {
		st := get(t, m, "Resources", role, "Properties", "AssumeRolePolicyDocument", "Statement").([]any)
		if len(st) != 1 || get(t, st[0], "Principal", "Service") != service || get(t, st[0], "Condition", "StringEquals", "aws:SourceAccount") != "AWS::AccountId" {
			t.Errorf("%s の信頼: %v", role, st)
		}
	}
}

func TestTemplateTask(t *testing.T) {
	m, text := template(t)
	// CloudFormation は YAML の別名 (アンカーの参照) を読めない
	if regexp.MustCompile(`(?m):\s+[&*][A-Za-z]`).MatchString(text) {
		t.Error("YAML のアンカー・別名がある")
	}
	c := get(t, m, "Resources", "TaskDefinition", "Properties", "ContainerDefinitions").([]any)[0].(map[string]any)
	if c["ReadonlyRootFilesystem"] != true || c["User"] != "65532:65532" || c["Privileged"] != nil {
		t.Errorf("コンテナの守り: %v", c)
	}
	if get(t, m, "Resources", "Schedule", "Properties", "Target", "EcsParameters", "EnableExecuteCommand") != false {
		t.Error("ECS Exec を使えるようにしない")
	}
	// スクリプトが要る環境変数を、過不足なく渡す。トークンは Secrets だけで渡す
	script, err := os.ReadFile("run-audit.sh")
	if err != nil {
		t.Fatal(err)
	}
	var need, given []string
	for _, x := range regexp.MustCompile(`(?m)^need ([A-Z_]+) `).FindAllStringSubmatch(string(script), -1) {
		need = append(need, x[1])
	}
	for _, e := range c["Environment"].([]any) {
		given = append(given, e.(map[string]any)["Name"].(string))
	}
	if strings.Join(need, " ") != strings.Join(given, " ") {
		t.Errorf("環境変数\n 要る %v\n 渡す %v", need, given)
	}
	if s := c["Secrets"].([]any); len(s) != 1 || s[0].(map[string]any)["Name"] != "ARATAM_SLACK_BOT_TOKEN" {
		t.Errorf("Secrets: %v", s)
	}
}

// 既定の値は持たない (ADR 0014)。空の既定は「使わない」を表すものだけ。どのパラメータも、形か選択肢で絞る。
func TestTemplateParameters(t *testing.T) {
	m, _ := template(t)
	optional := map[string]bool{"BedrockInferenceProfileArn": true, "SlackTokenKmsKeyArn": true, "GitHubRunnerRoleName": true}
	for name, v := range get(t, m, "Parameters").(map[string]any) {
		p := v.(map[string]any)
		d, has := p["Default"]
		if has != optional[name] || (has && d != "") {
			t.Errorf("%s の既定: %v", name, d)
		}
		if p["AllowedPattern"] == nil && p["AllowedValues"] == nil && p["MinValue"] == nil && !strings.HasPrefix(p["Type"].(string), "List<AWS::") {
			t.Errorf("%s を形で絞っていない", name)
		}
		if re, ok := p["AllowedPattern"].(string); ok {
			r := regexp.MustCompile(re)
			for _, bad := range []string{"*", "a*", "a b\nc", "../x", "a/*"} {
				if name != "ScheduleExpression" && r.MatchString(bad) {
					t.Errorf("%s が %q を通す", name, bad)
				}
			}
		}
	}
	image := regexp.MustCompile(get(t, m, "Parameters", "ImageUri", "AllowedPattern").(string))
	base := "123456789012.dkr.ecr.ap-northeast-1.amazonaws.com/arata"
	if image.MatchString(base+":v0.84.0") || !image.MatchString(base+"@sha256:"+strings.Repeat("a", 64)) {
		t.Error("イメージは digest で固定した物だけを受ける")
	}
}

// 土台 (任意): 作る物は 3 つだけ。ロール・VPC は作らず、既定の値も持たない。
func TestBaseTemplate(t *testing.T) {
	m, text := loadTemplate(t, "base.yaml")
	if regexp.MustCompile(`(?m):\s+[&*][A-Za-z]`).MatchString(text) {
		t.Error("YAML のアンカー・別名がある")
	}
	types := map[string]string{}
	for name, v := range get(t, m, "Resources").(map[string]any) {
		types[name] = get(t, v, "Type").(string)
	}
	equal(t, "作る物", types, map[string]string{"Cluster": "AWS::ECS::Cluster", "Repository": "AWS::ECR::Repository", "SecurityGroup": "AWS::EC2::SecurityGroup"})
	for name, v := range get(t, m, "Parameters").(map[string]any) {
		p := v.(map[string]any)
		if _, has := p["Default"]; has {
			t.Errorf("%s に既定がある", name)
		}
		if p["AllowedPattern"] == nil && p["MinValue"] == nil && p["Type"] != "AWS::EC2::VPC::Id" {
			t.Errorf("%s を形で絞っていない", name)
		}
	}

	repo := get(t, m, "Resources", "Repository", "Properties")
	if get(t, repo, "ImageTagMutability") != "IMMUTABLE" || get(t, repo, "ImageScanningConfiguration", "ScanOnPush") != true {
		t.Errorf("タグの上書き禁止と push 時の検査: %v", repo)
	}
	// 片付けの規則は JSON の文字列。数だけをパラメータから入れる
	policy := strings.ReplaceAll(get(t, repo, "LifecyclePolicy", "LifecyclePolicyText").(string), "${ImageKeepCount}", "10")
	var rules struct {
		Rules []struct {
			Selection map[string]any `json:"selection"`
			Action    map[string]any `json:"action"`
		} `json:"rules"`
	}
	if err := json.Unmarshal([]byte(policy), &rules); err != nil {
		t.Fatalf("片付けの規則が JSON でない: %v\n%s", err, policy)
	}
	if len(rules.Rules) != 1 || fmt.Sprint(rules.Rules[0].Selection) != "map[countNumber:10 countType:imageCountMoreThan tagStatus:any]" || rules.Rules[0].Action["type"] != "expire" {
		t.Errorf("片付けの規則: %+v", rules)
	}

	// 受け口なし、出るのは 443 だけ (出る側を書かないと、CloudFormation は全部を通す規則を付ける)
	sg := get(t, m, "Resources", "SecurityGroup", "Properties").(map[string]any)
	if sg["SecurityGroupIngress"] != nil || get(t, sg, "VpcId") != "VpcId" {
		t.Errorf("セキュリティグループ: %v", sg)
	}
	egress := get(t, sg, "SecurityGroupEgress").([]any)
	if len(egress) != 1 {
		t.Fatalf("出る側: %v", egress)
	}
	e := egress[0].(map[string]any)
	if e["IpProtocol"] != "tcp" || e["FromPort"] != 443 || e["ToPort"] != 443 || e["CidrIp"] != "0.0.0.0/0" {
		t.Errorf("出る側: %v", e)
	}

	// 出力の名前は、task.yaml のパラメータにそのまま渡せる
	task, _ := template(t)
	params := get(t, task, "Parameters").(map[string]any)
	for _, name := range []string{"ClusterArn", "ImageRepositoryArn", "SecurityGroupIds"} {
		if params[name] == nil {
			t.Errorf("task.yaml に %s が無い", name)
		}
		get(t, m, "Outputs", name, "Value")
	}
}

// ---- イメージ ----

func TestDockerfile(t *testing.T) {
	b, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !regexp.MustCompile(`(?m)^FROM \S+:\S+@sha256:[0-9a-f]{64}$`).MatchString(s) || strings.Count(s, "\nFROM ") != 1 {
		t.Error("土台は、タグと digest で 1 つに固定する")
	}
	if !strings.Contains(s, "\nUSER 65532:65532\n") || regexp.MustCompile(`(?i)curl |wget |ADD |ARG |TOKEN|SECRET`).MatchString(s) {
		t.Error("root で動かさない。イメージの中で外から取らない・秘密を受けない")
	}
}

// fetch-release.sh は、チェックサムか署名が合わなければ dist/ に何も置かない。
func TestFetchRelease(t *testing.T) {
	gh := `if [ "$1 $2" = "release download" ]; then
  while [ $# -gt 0 ]; do [ "$1" = -D ] && d="$2"; shift; done
  for n in arata aratam; do echo "$n" >"$d/$n-linux-arm64"; done
  (cd "$d" && sha256sum arata-linux-arm64 aratam-linux-arm64 >SHA256SUMS)
  [ -n "${BAD_SUM-}" ] && echo tampered >"$d/arata-linux-arm64"
  exit 0
fi
[ "$1 $2" = "attestation verify" ] && exit "${BAD_SIG-0}"
exit 9
`
	src, err := os.ReadFile("fetch-release.sh")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		args, env []string
		ok        bool
	}{
		"良い":      {[]string{"v0.84.0"}, nil, true},
		"チェックサム":  {[]string{"v0.84.0"}, []string{"BAD_SUM=1"}, false},
		"署名":      {[]string{"v0.84.0"}, []string{"BAD_SIG=1"}, false},
		"版の形":     {[]string{"latest"}, nil, false},
		"CPU の種類": {[]string{"v0.84.0", "../x"}, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			put(t, filepath.Join(dir, "fetch-release.sh"), string(src))
			cmd := exec.Command("bash", append([]string{filepath.Join(dir, "fetch-release.sh")}, tc.args...)...)
			cmd.Env = append([]string{"PATH=" + bins(t, map[string]string{"gh": gh}) + ":/usr/bin:/bin"}, tc.env...)
			out, err := cmd.CombinedOutput()
			_, serr := os.Stat(filepath.Join(dir, "dist/arata"))
			if (err == nil) != tc.ok || (serr == nil) != tc.ok {
				t.Errorf("err=%v dist=%v\n%s", err, serr, out)
			}
		})
	}
}

// ---- workflow の見本 ----

type workflow struct {
	On          map[string]any    `yaml:"on"`
	Permissions map[string]string `yaml:"permissions"`
	Env         map[string]string `yaml:"env"`
	Jobs        map[string]struct {
		Environment string            `yaml:"environment"`
		Permissions map[string]string `yaml:"permissions"`
		Steps       []struct {
			ID   string            `yaml:"id"`
			If   string            `yaml:"if"`
			Uses string            `yaml:"uses"`
			Run  string            `yaml:"run"`
			Env  map[string]string `yaml:"env"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

func loadWorkflow(t *testing.T, name string) (workflow, string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("workflows", name))
	if err != nil {
		t.Fatal(err)
	}
	var w workflow
	if err := yaml.Unmarshal(b, &w); err != nil {
		t.Fatal(err)
	}
	return w, string(b)
}

func script(t *testing.T, w workflow, id string) string {
	t.Helper()
	for _, j := range w.Jobs {
		for _, s := range j.Steps {
			if s.ID == id {
				return s.Run
			}
		}
	}
	t.Fatalf("step %s が無い", id)
	return ""
}

// 監査のリポジトリの workflow と同じ守り: 権限は最小、environment は audit、action は雛形と同じ SHA、秘密は要る step だけ。
func TestWorkflowsFollowTheAuditRepository(t *testing.T) {
	audit, err := os.ReadFile("../../examples/audit-repo/.github/workflows/arata-audit.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ecs-heartbeat.yml", "ecs-config-sync.yml"} {
		w, text := loadWorkflow(t, name)
		if len(w.Permissions) != 0 || w.On["pull_request"] != nil || w.On["pull_request_target"] != nil {
			t.Errorf("%s: 起こし方・権限: %v %v", name, w.On, w.Permissions)
		}
		for _, j := range w.Jobs {
			if j.Environment != "audit" {
				t.Errorf("%s: environment %q", name, j.Environment)
			}
			for p, v := range j.Permissions {
				if !(p == "id-token" && v == "write") && !(p == "contents" && v == "read") {
					t.Errorf("%s: 権限 %s: %s", name, p, v)
				}
			}
			for _, s := range j.Steps {
				if s.Uses != "" && !strings.Contains(string(audit), "uses: "+s.Uses+" ") {
					t.Errorf("%s: %s は、雛形と同じ版でない", name, s.Uses)
				}
				if strings.Contains(s.Run, "${{") {
					t.Errorf("%s: %s の run に式を直に入れない", name, s.ID)
				}
				if s.ID != "alert" && len(s.Env) > 0 && strings.Contains(fmt.Sprint(s.Env), "secrets.") {
					t.Errorf("%s: %s に秘密を渡した", name, s.ID)
				}
			}
		}
		if regexp.MustCompile(`[0-9]{12}`).MatchString(regexp.MustCompile(`[0-9a-f]{40}`).ReplaceAllString(text, "")) {
			t.Errorf("%s: アカウントの番号らしい数字がある", name)
		}
	}
}

func runWorkflow(t *testing.T, dir, body string, scripts map[string]string, env ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("bash", "-eo", "pipefail", "-c", body)
	cmd.Dir = dir
	cmd.Env = append([]string{"PATH=" + bins(t, scripts) + ":/usr/bin:/bin", "HOME=" + t.TempDir(), "RUNNER_TEMP=" + t.TempDir()}, env...)
	out, _ := cmd.CombinedOutput()
	return string(out), cmd.ProcessState.ExitCode()
}

const (
	hourlyCron = "10 */3 * * *"
	dailyCron  = "40 3 * * *"
)

func heartbeat(t *testing.T, s3, now, schedule string, env ...string) (string, int) {
	t.Helper()
	w, _ := loadWorkflow(t, "ecs-heartbeat.yml")
	return runWorkflow(t, ".", script(t, w, "check"), map[string]string{"aws": fakeAWS, "date": fakeDate}, append([]string{"S3=" + s3, "NOW=" + now, "ARATA_OUTBOX_URL=s3://" + outbox,
		"MAX_AGE_HOURS=26", "HOURLY_MAX_AGE_MINUTES=150", "HOURLY_CRON=" + hourlyCron, "EVENT_SCHEDULE=" + schedule}, env...)...)
}

// 外からの気づき: 見る印のどれもが新しく、通知も届いているときだけ通る。
func TestHeartbeat(t *testing.T) {
	const good = `{"started_at":"2027-01-04T04:25:00Z","notified":true}`
	for name, tc := range map[string]struct {
		status string
		ok     bool
	}{
		"新しい":    {good, true},
		"古い":     {`{"started_at":"2027-01-03T01:25:00Z","notified":true}`, false},
		"届いていない": {`{"started_at":"2027-01-04T04:25:00Z","notified":false}`, false},
		"先の時刻":   {`{"started_at":"2027-02-04T01:25:00Z","notified":true}`, false},
		"時刻の形":   {`{"started_at":"tomorrow","notified":true}`, false},
		"壊れている":  {`x`, false},
		"無い":     {``, false},
	} {
		for _, profile := range []string{"daily", "hourly"} {
			t.Run(name+"/"+profile, func(t *testing.T) {
				s3 := t.TempDir()
				for _, p := range []string{"daily", "hourly"} {
					body := good
					if p == profile {
						body = tc.status
					}
					if body != "" {
						put(t, filepath.Join(s3, outbox, "status", p+".json"), body)
					}
				}
				// 日次の回と、手で流した回 (schedule が空) は、両方を見る
				for _, schedule := range []string{dailyCron, ""} {
					if out, code := heartbeat(t, s3, "2027-01-04T05:00:00Z", schedule); (code == 0) != tc.ok || (!tc.ok && !strings.Contains(out, profile)) {
						t.Errorf("%q: exit %d\n%s", schedule, code, out)
					}
				}
				// 間の回は hourly だけ (daily の異常を、くり返し知らせない)
				if out, code := heartbeat(t, s3, "2027-01-04T05:00:00Z", hourlyCron); (code == 0) != (tc.ok || profile == "daily") {
					t.Errorf("間の回: exit %d\n%s", code, out)
				}
				// hourly を使わない利用者では見ない
				if out, code := heartbeat(t, s3, "2027-01-04T05:00:00Z", dailyCron, "HOURLY_MAX_AGE_MINUTES=none"); (code == 0) != (tc.ok || profile == "hourly") {
					t.Errorf("none: exit %d\n%s", code, out)
				}
			})
		}
	}
	for _, bad := range []string{"", "0", "x", "1 + 1"} {
		s3 := t.TempDir()
		put(t, filepath.Join(s3, outbox, "status/daily.json"), good)
		put(t, filepath.Join(s3, outbox, "status/hourly.json"), good)
		if out, code := heartbeat(t, s3, "2027-01-04T05:00:00Z", dailyCron, "HOURLY_MAX_AGE_MINUTES="+bad); code == 0 {
			t.Errorf("HOURLY_MAX_AGE_MINUTES=%q を通した\n%s", bad, out)
		}
	}
}

// 見本の cron と HOURLY_CRON が揃っている (揃わなければ毎回両方を見るので、見逃しはしない)。
func TestHeartbeatSchedules(t *testing.T) {
	w, _ := loadWorkflow(t, "ecs-heartbeat.yml")
	var crons []string
	for _, c := range w.On["schedule"].([]any) {
		crons = append(crons, c.(map[string]any)["cron"].(string))
	}
	if strings.Join(crons, "|") != hourlyCron+"|"+dailyCron || w.Env["HOURLY_CRON"] != hourlyCron || w.Env["HOURLY_MAX_AGE_MINUTES"] != "150" {
		t.Errorf("cron %v, env %v", crons, w.Env)
	}
}

// 設定を読めない回は aratam まで進まず、Slack に何も届かない。hourly の印が進まないので、見張りが気づく。
// 指摘の無い静かな回では鳴らない。
func TestHeartbeatFindsABrokenConfig(t *testing.T) {
	s3 := newS3(t)
	if r := run(t, s3, "NEW=0"); r.code != 0 || len(r.signals) != 0 {
		t.Fatalf("静かな回: exit %d, %v\n%s", r.code, r.signals, r.out)
	}
	if out, code := heartbeat(t, s3, "2027-01-04T03:10:00Z", hourlyCron); code != 0 {
		t.Fatalf("静かな回の後に鳴った: %s", out)
	}
	put(t, filepath.Join(s3, "example-arata-store/config/current"), "")
	for _, now := range []string{"2027-01-04T02:25:00Z", "2027-01-04T03:25:00Z", "2027-01-04T04:25:00Z", "2027-01-04T05:25:00Z"} {
		if r := run(t, s3, "NOW="+now); r.code != 1 || names(r) != "hourly notify collect daily notify weekly notify" {
			t.Fatalf("設定を読めない回: exit %d, %v\n%s", r.code, r.calls, r.out)
		}
	}
	if out, code := heartbeat(t, s3, "2027-01-04T06:10:00Z", hourlyCron); code == 0 || !strings.Contains(out, "hourly") {
		t.Errorf("止まったことに気づかない: exit %d\n%s", code, out)
	}
}

// AWS に入れない (資格の step の失敗) ときも知らせる。送り方は監査の alert と同じ。
func TestHeartbeatAlert(t *testing.T) {
	w, _ := loadWorkflow(t, "ecs-heartbeat.yml")
	for _, j := range w.Jobs {
		if s := j.Steps[len(j.Steps)-1]; s.ID != "alert" || s.If != "failure()" {
			t.Errorf("最後の step: %s if %s", s.ID, s.If)
		}
	}
	dir := t.TempDir()
	curl := `printf '%s\n' "$@" >"$OUT/args"; cat >"$OUT/stdin"; for a in "$@"; do case "$a" in @-) ;; @*) cat "${a#@}" >"$OUT/body" ;; esac; done; echo "$RESPONSE"`
	for response, want := range map[string]int{`{"ok":true}`: 0, `{"ok":false,"error":"not_in_channel"}`: 1} {
		out, code := runWorkflow(t, ".", script(t, w, "alert"), map[string]string{"curl": curl}, "OUT="+dir, "RESPONSE="+response,
			"SLACK_BOT_TOKEN="+fakeToken+"\n", "ALERT_CHANNEL=C0123456782", "ARATA_TARGET=prod", "RUN_URL=https://example.com/1")
		args, _ := os.ReadFile(filepath.Join(dir, "args"))
		stdin, _ := os.ReadFile(filepath.Join(dir, "stdin"))
		msg, _ := os.ReadFile(filepath.Join(dir, "body"))
		if code != want || strings.Contains(out+string(args)+string(msg), fakeToken) || string(stdin) != "Authorization: Bearer "+fakeToken+"\n" || !strings.Contains(string(msg), "prod") {
			t.Errorf("exit %d\n%s\n%s\n%s", code, out, args, msg)
		}
	}
}

// 設定は、全部置いてから current を切り替える。途中で失敗したら current は前のまま。シンボリックリンクは置かない。
func TestConfigSync(t *testing.T) {
	w, _ := loadWorkflow(t, "ecs-config-sync.yml")
	// step は別々のシェルで動く
	body := "(" + script(t, w, "check") + "\n)\n(" + script(t, w, "put") + "\n)"
	// 偽の config check: 設定の needs: が指すファイルが、いまの場所から見えるか
	check := `f="$4"; n="$(sed -n 's/^needs: //p' "$f")"; [ "$1 $2 $3" = "config check -c" ] && { [ -z "$n" ] || [ -f "$(dirname "$f")/$n" ]; }`
	fakes := map[string]string{"aws": fakeAWS, "arata": check, "aratam": check}
	repo := func(t *testing.T, extra string) string {
		t.Helper()
		dir := t.TempDir()
		put(t, filepath.Join(dir, "aws/prod/arata.yaml"), "name: prod\nneeds: ../../ip-ranges.tsv\n")
		put(t, filepath.Join(dir, "aws/prod/aratam.yaml"), "x: 1\n")
		put(t, filepath.Join(dir, "ip-ranges.tsv"), "x\n")
		put(t, filepath.Join(dir, "README.md"), "x\n")
		cmd := exec.Command("bash", "-ec", "git init -q . && "+extra+" git add -A && echo untracked >aws/prod/.env")
		cmd.Dir = dir
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return dir
	}
	env := func(s3 string, kv ...string) []string {
		return append([]string{"S3=" + s3, "GITHUB_SHA=" + rev, "ARATA_CONFIG_URL=s3://example-arata-store/config"}, kv...)
	}
	current := "example-arata-store/config/current"

	s3 := t.TempDir()
	out, code := runWorkflow(t, repo(t, ""), body, fakes, env(s3)...)
	got, _ := os.ReadFile(filepath.Join(s3, current))
	files, _ := exec.Command("bash", "-c", `cd "$0" && find . -type f | sort | tr '\n' ' '`, filepath.Join(s3, "example-arata-store/config", rev)).Output()
	if code != 0 || string(got) != rev+"\n" || string(files) != "./aws/prod/arata.yaml ./aws/prod/aratam.yaml ./ip-ranges.tsv " {
		t.Errorf("exit %d, current %q, files %q\n%s", code, got, files, out)
	}
	// 置いた物を、タスクのスクリプトがそのまま読める
	if r := run(t, s3, "ARATA_PROFILES=hourly"); r.code != 0 {
		t.Errorf("タスクが読めない: %s", r.out)
	}
	for name, tc := range map[string]struct{ extra, env string }{
		"置けない":      {"", "FAIL_PUT=" + rev},
		"シンボリックリンク": {"ln -s /etc/passwd aws/prod/x &&", "X=1"},
		// リポジトリには在るが、写さないファイルを指す設定。置いた先では読めないので、置く前に止める
		"写さないファイルを指す": {"echo 'needs: ../../README.md' >aws/prod/arata.yaml &&", "X=1"},
	} {
		s3 := t.TempDir()
		put(t, filepath.Join(s3, current), "前の設定\n")
		_, code := runWorkflow(t, repo(t, tc.extra), body, fakes, env(s3, tc.env)...)
		if b, _ := os.ReadFile(filepath.Join(s3, current)); code == 0 || string(b) != "前の設定\n" {
			t.Errorf("%s: exit %d, current %q", name, code, b)
		}
	}
}

// EC2 の型 (AWS::EC2::VPC::Id など) のパラメータを使わない。CloudFormation が、物を作る前に、流す人の資格で EC2 を読んで確かめる。
// サービスロールなしで流すと、そこだけが断られてスタックが巻き戻るアカウントがあった。形は AllowedPattern で確かめる。
func TestTemplatesDoNotUseEC2ParameterTypes(t *testing.T) {
	for file, names := range map[string][]string{"base.yaml": {"VpcId"}, "task.yaml": {"SubnetIds", "SecurityGroupIds"}} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Parameters map[string]struct {
				Type           string `yaml:"Type"`
				AllowedPattern string `yaml:"AllowedPattern"`
			} `yaml:"Parameters"`
		}
		if err := yaml.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		for name, p := range doc.Parameters {
			if strings.Contains(p.Type, "AWS::") {
				t.Errorf("%s の %s: 型 %s", file, name, p.Type)
			}
		}
		for _, name := range names {
			re, err := regexp.Compile(doc.Parameters[name].AllowedPattern)
			if err != nil || doc.Parameters[name].AllowedPattern == "" {
				t.Fatalf("%s の %s に AllowedPattern が無い", file, name)
			}
			prefix := map[string]string{"VpcId": "vpc-", "SubnetIds": "subnet-", "SecurityGroupIds": "sg-"}[name]
			for v, want := range map[string]bool{prefix + "0123abcd": true, prefix + "0123456789abcdef0": true, prefix: false, "": false, "x-0123abcd": false, prefix + "0123abcd ": false} {
				if re.MatchString(v) != want {
					t.Errorf("%s の %s: %q の合否が %v でない", file, name, v, want)
				}
			}
		}
	}
}
