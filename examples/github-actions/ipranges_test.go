package githubactions_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// arata-ipranges.yml (ADR 0095・0104): クラウドの事業者の範囲と中継の出口の一覧を月に 1 度取り直し、差分があれば枝に push して Issue で知らせる。
// 実際の事業者の一覧・GitHub には繋がない (偽の curl・gh と、架空の一覧)。
const iprangesFile = "arata-ipranges.yml"

func TestIPRangesTriggerAndPermissions(t *testing.T) {
	w, text := load(t, iprangesFile)
	got := triggers(t, iprangesFile)
	if len(got) != 2 || len(w.On.Schedule) != 1 || w.On.Schedule[0].Cron != "17 3 1 * *" {
		t.Fatalf("schedule must be the 1st of every month in the UTC morning, and workflow_dispatch: %v %+v", got, w.On.Schedule)
	}
	if len(w.On.WorkflowDispatch.Inputs) != 0 {
		t.Fatalf("no inputs: %+v", w.On.WorkflowDispatch.Inputs)
	}
	p := w.Jobs["update"].Permissions
	if len(p) != 2 || p["contents"] != "write" || p["issues"] != "write" {
		t.Fatalf("permissions must be contents: write and issues: write only: %v", p)
	}
	for _, bad := range []string{"secrets.", "id-token", "gh pr create", "aws-actions/"} {
		if strings.Contains(text, bad) {
			t.Errorf("must not use %s (no secrets, no OIDC, the PR is made by a person)", bad)
		}
	}
	c := w.Jobs["update"].Concurrency
	if c.Group == "" || c.CancelInProgress == nil || *c.CancelInProgress {
		t.Errorf("concurrency must queue: %+v", c)
	}
	if w.Env["ISSUE_TITLE"] != "[arata-ipranges] IP の範囲の一覧の更新" || w.Env["ISSUE_LABEL"] != "arata-ipranges" || w.Env["RANGES_FILE"] != "ip-ranges.tsv" {
		t.Fatalf("env: %v", w.Env)
	}
	// push と Issue は差分があるときだけ
	for _, id := range []string{"push", "issue"} {
		if s := stepByID(t, w, id); s.If != "steps.build.outputs.changed == 'true'" {
			t.Errorf("%s: if %q", id, s.If)
		}
	}
	order := map[string]int{}
	for i, s := range steps(t, w) {
		order[s.ID] = i
	}
	if !(order["validate"] < order["checkout"] && order["checkout"] < order["install"] && order["install"] < order["fetch"] &&
		order["fetch"] < order["build"] && order["build"] < order["push"] && order["push"] < order["issue"]) {
		t.Errorf("step order: %v", order)
	}
}

func TestIPRangesSharesStepsWithAudit(t *testing.T) {
	audit, _ := load(t, multiFile)
	w, _ := load(t, iprangesFile)
	x, _ := yaml.Marshal(stepByID(t, audit, "checkout"))
	y, _ := yaml.Marshal(stepByID(t, w, "checkout"))
	if string(x) != string(y) {
		t.Errorf("step checkout differs from %s", multiFile)
	}
	// install は監査の見本と同じ再試行と照合 (TestInstallRetriesTheDownload) で、arata だけを取る (要らない物を取らない)
	script := stepByID(t, w, "install").Run
	if strings.Contains(script, "aratam") {
		t.Fatalf("install must not fetch aratam:\n%s", script)
	}
	out, code, tmp := runStep(t, script, fakeGH(t, sumLine("fake-arata", "arata-linux-amd64")))
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if st, err := os.Stat(filepath.Join(tmp, "arata-bin", "arata")); err != nil || st.Mode()&0o100 == 0 {
		t.Fatalf("arata must be installed and executable: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmp, "arata-bin", "aratam")); err == nil {
		t.Fatal("aratam must not be installed")
	}
	for name, sums := range map[string]string{"tampered": sumLine("evil", "arata-linux-amd64"), "missing line": sumLine("other", "arata-linux-arm64")} {
		if out, code, _ := runStep(t, script, fakeGH(t, sums)); code == 0 {
			t.Errorf("%s: must fail\n%s", name, out)
		}
	}
}

func TestIPRangesRunsOnlyOnTheDefaultBranch(t *testing.T) {
	w, _ := load(t, iprangesFile)
	script := stepByID(t, w, "validate").Run
	gh := func(name string) string { return fakeBin(t, "gh", "printf '%s\\n' "+name+"\n") }
	out, code, tmp := runStep(t, script, gh("main"), "GITHUB_REF=refs/heads/main", "GITHUB_REPOSITORY=example-org/example-audit")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if b, _ := os.ReadFile(filepath.Join(tmp, "github_env")); string(b) != "DEFAULT_BRANCH=main\n" {
		t.Fatalf("github_env: %q", b)
	}
	for name, tc := range map[string]struct{ ref, def string }{
		"other branch":   {"refs/heads/topic", "main"},
		"tag":            {"refs/tags/v1", "main"},
		"odd name":       {"refs/heads/main", "'main x'"},
		"newline inject": {"refs/heads/main", "'main\nGH_TOKEN=x'"},
		"empty":          {"refs/heads/main", "''"},
	} {
		out, code, tmp := runStep(t, script, gh(tc.def), "GITHUB_REF="+tc.ref, "GITHUB_REPOSITORY=example-org/example-audit")
		if code != 1 || !strings.Contains(out, "::error::") {
			t.Errorf("%s: must fail: exit %d\n%s", name, code, out)
		}
		if b, _ := os.ReadFile(filepath.Join(tmp, "github_env")); len(b) != 0 {
			t.Errorf("%s: must not write github_env: %q", name, b)
		}
	}
}

// azurePage は、ダウンロードセンターの頁の架空の抜き書き (ファイルの URL が 1 つ)。
const azurePage = `<html><script>{"url":"https://download.microsoft.com/download/0/0/0/00000000-0000-0000-0000-000000000000/ServiceTags_Public_20261116.json"}</script>` +
	`<a href="https://download.microsoft.com/download/0/0/0/00000000-0000-0000-0000-000000000000/ServiceTags_Public_20261116.json">Download</a></html>`

// fakeFetch は URL ごとに testdata の架空の一覧を返す curl。fail の URL は失敗する。
func fakeFetch(t *testing.T, page, fail string) string {
	t.Helper()
	td, err := filepath.Abs("../../internal/ipranges/testdata")
	if err != nil {
		t.Fatal(err)
	}
	pageFile := filepath.Join(t.TempDir(), "page.html")
	if err := os.WriteFile(pageFile, []byte(page), 0o600); err != nil {
		t.Fatal(err)
	}
	return fakeBin(t, "curl", `out=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift ;;
    --proto|--proto-redir|--retry|--retry-delay|--max-time|--max-filesize) shift ;;
    -*) ;;
    *) url="$1" ;;
  esac
  shift
done
echo "$url" >>"$RUNNER_TEMP/curl-urls"
case "$url" in
  `+fail+`) echo "curl: (22) The requested URL returned error: 503" >&2; exit 22 ;;
  https://ip-ranges.amazonaws.com/ip-ranges.json) cp `+td+`/ip-ranges.json "$out" ;;
  https://www.gstatic.com/ipranges/cloud.json) cp `+td+`/cloud.json "$out" ;;
  https://docs.oracle.com/iaas/tools/public_ip_ranges.json) cp `+td+`/public_ip_ranges.json "$out" ;;
  'https://www.microsoft.com/download/details.aspx?id=56519') cp `+pageFile+` "$out" ;;
  https://download.microsoft.com/download/*/ServiceTags_Public_20261116.json) cp `+td+`/ServiceTags_Public_20261116.json "$out" ;;
  https://mask-api.icloud.com/egress-ip-ranges.csv) cp `+td+`/egress-ip-ranges.csv "$out" ;;
  https://check.torproject.org/torbulkexitlist) cp `+td+`/torbulkexitlist "$out" ;;
  *) echo "unexpected $url" >&2; exit 99 ;;
esac
`)
}

func outputsOf(t *testing.T, tmp string) map[string]string {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(tmp, "github_output"))
	out := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			out[k] = v
		}
	}
	return out
}

func TestIPRangesFetch(t *testing.T) {
	w, _ := load(t, iprangesFile)
	script := stepByID(t, w, "fetch").Run
	for _, want := range []string{"--proto '=https'", "--proto-redir '=https'", "--tlsv1.2", "--fail", "--max-filesize"} {
		if !strings.Contains(script, want) {
			t.Errorf("curl must use %s", want)
		}
	}
	out, code, tmp := runStep(t, script, fakeFetch(t, azurePage, "none"))
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	o := outputsOf(t, tmp)
	if filepath.Base(o["azure"]) != "ServiceTags_Public_20261116.json" || o["dir"] == "" || len(o["fetched"]) != len("2026-12-01") {
		t.Fatalf("outputs: %v", o)
	}
	for name, tc := range map[string]struct{ page, fail, want string }{
		"aws fails":            {azurePage, "https://ip-ranges.amazonaws.com/ip-ranges.json", "AWS の一覧を取れない"},
		"gcp fails":            {azurePage, "https://www.gstatic.com/ipranges/cloud.json", "Google Cloud の一覧を取れない"},
		"oci fails":            {azurePage, "https://docs.oracle.com/iaas/tools/public_ip_ranges.json", "OCI の一覧を取れない"},
		"azure page fails":     {azurePage, "'https://www.microsoft.com/download/details.aspx?id=56519'", "Azure のダウンロードの頁を取れない"},
		"azure file fails":     {azurePage, "https://download.microsoft.com/*", "Azure の一覧を取れない"},
		"relay fails":          {azurePage, "https://mask-api.icloud.com/egress-ip-ranges.csv", "iCloud プライベートリレーの出口の一覧を取れない"},
		"tor fails":            {azurePage, "https://check.torproject.org/torbulkexitlist", "Tor の出口の一覧を取れない"},
		"no azure url":         {"<html>moved</html>", "none", "1 つに決められない (0 個"},
		"two azure urls":       {azurePage + `https://download.microsoft.com/download/1/ServiceTags_Public_20261117.json`, "none", "1 つに決められない (2 個"},
		"not https azure url":  {`http://download.microsoft.com/download/0/ServiceTags_Public_20261116.json`, "none", "0 個"},
		"other host azure url": {`https://example.com/download/0/ServiceTags_Public_20261116.json`, "none", "0 個"},
	} {
		t.Run(name, func(t *testing.T) {
			out, code, tmp := runStep(t, script, fakeFetch(t, tc.page, tc.fail))
			if code != 1 || !strings.Contains(out, "::error::") || !strings.Contains(out, tc.want) {
				t.Fatalf("exit %d, want %q\n%s", code, tc.want, out)
			}
			if outputsOf(t, tmp)["dir"] != "" {
				t.Fatal("a failed fetch must not hand the files to build")
			}
		})
	}
}

// build: 本物の arata ipranges build で架空の一覧をまとめ、差分の有無を出力に書く。
func TestIPRangesBuildDetectsChanges(t *testing.T) {
	w, _ := load(t, iprangesFile)
	fetch, build := stepByID(t, w, "fetch").Run, stepByID(t, w, "build").Run
	repo := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=alice", "-c", "user.email=alice@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "--quiet", "-b", "main")
	git("commit", "--quiet", "--allow-empty", "-m", "init")
	bin := realBins(t) + ":" + fakeFetch(t, azurePage, "none")
	run := func() map[string]string {
		t.Helper()
		out, code, tmp := runStepIn(t, repo, fetch, bin)
		if code != 0 {
			t.Fatalf("fetch: exit %d\n%s", code, out)
		}
		o := outputsOf(t, tmp)
		// 取った日は決まった値にする (同じ一覧からは同じファイル)
		out, code, tmp2 := runStepIn(t, repo, build, bin, "RANGES_FILE=ip-ranges.tsv", "DIR="+o["dir"], "AZURE="+o["azure"], "FETCHED=2026-12-01")
		if code != 0 {
			t.Fatalf("build: exit %d\n%s", code, out)
		}
		return outputsOf(t, tmp2)
	}
	if o := run(); o["changed"] != "true" {
		t.Fatalf("a new file is a change: %v", o)
	}
	b, err := os.ReadFile(filepath.Join(repo, "ip-ranges.tsv"))
	if err != nil || !strings.HasPrefix(string(b), "# arata ip_ranges 1\n") || !strings.Contains(string(b), "#source\ticloud_relay\tfetched=2026-12-01\t") ||
		!strings.Contains(string(b), "#source\ttor_exit\tfetched=2026-12-01\t") {
		t.Fatalf("file: %v\n%s", err, b)
	}
	git("add", "ip-ranges.tsv")
	git("commit", "--quiet", "-m", "ranges")
	if o := run(); o["changed"] != "false" {
		t.Fatalf("the same lists must not be a change: %v", o)
	}
	// 読めない一覧なら止まり、前のファイルは変わらない
	out, code, _ := runStepIn(t, repo, build, bin, "RANGES_FILE=ip-ranges.tsv", "DIR="+t.TempDir(), "AZURE=/nonexistent/ServiceTags_Public_20261116.json", "FETCHED=2026-12-01")
	if code == 0 {
		t.Fatalf("broken input must fail\n%s", out)
	}
	if b2, _ := os.ReadFile(filepath.Join(repo, "ip-ranges.tsv")); string(b2) != string(b) {
		t.Fatal("the old file was changed")
	}
}

// issue: 同じ題の開いた Issue があればコメント、無ければ label を付けて作る。label が無ければ作る。
// リポジトリの Issue が無効なら、label も Issue も触らずに、PR を作る URL を書いて失敗にする (知らせが届かないまま成功にしない)。
func TestIPRangesIssue(t *testing.T) {
	w, _ := load(t, iprangesFile)
	script := stepByID(t, w, "issue").Run
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "ip-ranges.tsv"), []byte("# arata ip_ranges 1\n#source\taws\tsyncToken=1\t2026-11-20\tip-ranges.json\t"+strings.Repeat("a", 64)+"\naws\tx\t192.0.2.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := []string{"RANGES_FILE=ip-ranges.tsv", "BRANCH=arata-ipranges/update", "DEFAULT_BRANCH=main", "GITHUB_REPOSITORY=example-org/example-audit",
		"GITHUB_SERVER_URL=https://github.com", "GITHUB_RUN_ID=1", "ISSUE_TITLE=[arata-ipranges] IP の範囲の一覧の更新", "ISSUE_LABEL=arata-ipranges", "GH_TOKEN=fake"}
	// 偽の gh: 呼ばれた引数を記録し、label list と issue list は環境変数の値を返す
	gh := fakeBin(t, "gh", `printf '%s\n' "$*" >>"$RUNNER_TEMP/gh-calls"
case "$1 $2" in
  "api repos/example-org/example-audit") printf '%s\n' "$FAKE_HAS_ISSUES" ;;
  "label list") printf '%s' "$FAKE_LABELS" ;;
  "issue list") printf '%s' "$FAKE_ISSUE" ;;
  "issue create"|"issue comment") for a in "$@"; do [ -f "$a" ] && cp "$a" "$RUNNER_TEMP/issue-body-copy"; done ;;
esac
`)
	calls := func(tmp string) string {
		b, _ := os.ReadFile(filepath.Join(tmp, "gh-calls"))
		return string(b)
	}
	// 開いた Issue も label も無い
	out, code, tmp := runStepIn(t, repo, script, gh, append(env, "FAKE_HAS_ISSUES=true", "FAKE_LABELS=security\n", "FAKE_ISSUE=")...)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	c := calls(tmp)
	if !strings.Contains(c, "label create arata-ipranges") || !strings.Contains(c, "issue create --title [arata-ipranges] IP の範囲の一覧の更新 --label arata-ipranges") || strings.Contains(c, "issue comment") {
		t.Fatalf("calls:\n%s", c)
	}
	body, _ := os.ReadFile(filepath.Join(tmp, "issue-body-copy"))
	for _, want := range []string{"https://github.com/example-org/example-audit/compare/main...arata-ipranges/update?expand=1", "aws\tsyncToken=1\t2026-11-20", "arata help ai ip_ranges"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("body must contain %q:\n%s", want, body)
		}
	}
	// 開いた Issue があればコメント。label があれば作らない
	out, code, tmp = runStepIn(t, repo, script, gh, append(env, "FAKE_HAS_ISSUES=true", "FAKE_LABELS=arata-ipranges\n", "FAKE_ISSUE=12")...)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	c = calls(tmp)
	if !strings.Contains(c, "issue comment 12 --body-file") || strings.Contains(c, "issue create") || strings.Contains(c, "label create") {
		t.Fatalf("calls:\n%s", c)
	}
	if !strings.Contains(script, "map(select(.title == env.ISSUE_TITLE))") {
		t.Fatal("the open issue must be matched by the exact title")
	}
	// Issue が無効: 失敗にし、PR を作る URL を出す。label・Issue には触らない
	out, code, tmp = runStepIn(t, repo, script, gh, append(env, "FAKE_HAS_ISSUES=false", "FAKE_LABELS=", "FAKE_ISSUE=")...)
	if code == 0 {
		t.Fatalf("must fail when issues are disabled\n%s", out)
	}
	if !strings.Contains(out, "::error::") || !strings.Contains(out, "https://github.com/example-org/example-audit/compare/main...arata-ipranges/update?expand=1") {
		t.Fatalf("must print an error with the compare URL:\n%s", out)
	}
	c = calls(tmp)
	if strings.Contains(c, "label ") || strings.Contains(c, "issue ") {
		t.Fatalf("must not touch labels or issues:\n%s", c)
	}
}

func TestIPRangesPushOnlyTheBranch(t *testing.T) {
	w, _ := load(t, iprangesFile)
	script := stepByID(t, w, "push").Run
	if !strings.Contains(script, `push --force --quiet origin "HEAD:refs/heads/$BRANCH"`) || strings.Contains(script, "DEFAULT_BRANCH") {
		t.Fatalf("push must go only to the update branch:\n%s", script)
	}
	if !strings.Contains(script, `git add -- "$RANGES_FILE"`) {
		t.Fatal("commit only the ranges file")
	}
}
