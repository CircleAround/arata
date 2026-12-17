package githubactions_test

import (
	"bytes"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// arata-iporgs.yml (ADR 0129): IP の組織と国の表を月に 1 度取り直し、差分があれば枝に push して Issue で知らせる。
// 実際の DB-IP・GitHub には繋がない (偽の curl・gh・date と、架空の一覧)。
const iporgsFile = "arata-iporgs.yml"

func TestIPOrgsTriggerAndPermissions(t *testing.T) {
	w, text := load(t, iporgsFile)
	got := triggers(t, iporgsFile)
	if len(got) != 2 || len(w.On.Schedule) != 1 || w.On.Schedule[0].Cron != "17 4 3,10 * *" || len(w.On.WorkflowDispatch.Inputs) != 0 {
		t.Fatalf("triggers: %v %+v", got, w.On)
	}
	p := w.Jobs["update"].Permissions
	if len(p) != 2 || p["contents"] != "write" || p["issues"] != "write" {
		t.Fatalf("permissions: %v", p)
	}
	for _, bad := range []string{"secrets.", "id-token", "gh pr create", "aws-actions/", "--force \"", "ipranges/update"} {
		if strings.Contains(text, bad) {
			t.Errorf("must not use %s", bad)
		}
	}
	if w.Env["ISSUE_TITLE"] != "[arata-iporgs] IP の組織と国の表の更新" || w.Env["ISSUE_LABEL"] != "arata-iporgs" || w.Env["ORGS_FILE"] != "ip-orgs.tsv" || w.Env["BRANCH"] != "arata-iporgs/update" {
		t.Fatalf("env: %v", w.Env)
	}
	for _, id := range []string{"push", "issue"} {
		if s := stepByID(t, w, id); s.If != "steps.build.outputs.changed == 'true'" {
			t.Errorf("%s: if %q", id, s.If)
		}
	}
	// 表は 25MB あるので、どの見本も浅い checkout のまま (履歴を取らない)
	for _, f := range allFiles {
		if _, text := load(t, f); strings.Contains(text, "fetch-depth") {
			t.Errorf("%s: 履歴を取ると、表の履歴まで毎回取る", f)
		}
	}
}

// 準備の 3 つの step は arata-ipranges.yml と同じ (そちらのテストが中身を確かめる)。
func TestIPOrgsSharesStepsWithIPRanges(t *testing.T) {
	a, _ := load(t, iprangesFile)
	w, _ := load(t, iporgsFile)
	for _, id := range []string{"validate", "checkout", "install"} {
		x, _ := yaml.Marshal(stepByID(t, a, id))
		y, _ := yaml.Marshal(stepByID(t, w, id))
		if string(x) != string(y) {
			t.Errorf("step %s differs from %s", id, iprangesFile)
		}
	}
}

// 架空の一覧。答えの分かっている IP (公開の DNS と NIST) だけは、build の確かめを通るように本物の AS 番号にする (会社名は架空)。
const (
	orgsASNCSV = `1.1.1.1,1.1.1.1,13335,Example DNS A
8.8.8.8,8.8.8.8,15169,Example DNS B
9.9.9.9,9.9.9.9,19281,Example DNS C
129.6.15.28,129.6.15.28,49,Example Clock
2001:4860::,2001:4860:ffff:ffff:ffff:ffff:ffff:ffff,15169,Example DNS B
2606:4700::,2606:4700:ffff:ffff:ffff:ffff:ffff:ffff,13335,Example DNS A
2610:20::,2610:20:ffff:ffff:ffff:ffff:ffff:ffff,49,Example Clock
2620:fe::,2620:fe:ffff:ffff:ffff:ffff:ffff:ffff,19281,Example DNS C
`
	orgsCountryCSV = `1.1.1.1,1.1.1.1,JP
129.6.15.28,129.6.15.28,US
2610:20::,2610:20:ffff:ffff:ffff:ffff:ffff:ffff,US
`
)

// fakeDBIP は DB-IP の代わりの curl と date。have の月の一覧だけがあり、ほかは 404。broken の URL の型は 503。
func fakeDBIP(t *testing.T, today, asn, have, broken string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{"asn.gz": asn, "country.gz": orgsCountryCSV} {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		_, _ = z.Write([]byte(body))
		_ = z.Close()
		if err := os.WriteFile(filepath.Join(dir, name), b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	curl := fakeBin(t, "curl", `out=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift ;;
    --proto|--proto-redir|--retry|--retry-delay|--max-time|--max-filesize|--write-out) shift ;;
    -*) ;;
    *) url="$1" ;;
  esac
  shift
done
echo "$url" >>"$RUNNER_TEMP/curl-urls"
case "$url" in
  `+broken+`) printf 503; echo "curl: (22) The requested URL returned error: 503" >&2; exit 22 ;;
  https://download.db-ip.com/free/dbip-asn-lite-`+have+`.csv.gz) cp `+dir+`/asn.gz "$out"; printf 200 ;;
  https://download.db-ip.com/free/dbip-country-lite-`+have+`.csv.gz) cp `+dir+`/country.gz "$out"; printf 200 ;;
  https://download.db-ip.com/free/dbip-*-lite-*.csv.gz) printf 404; echo "curl: (22) The requested URL returned error: 404" >&2; exit 22 ;;
  *) echo "unexpected $url" >&2; exit 99 ;;
esac
`)
	return curl + ":" + fakeBin(t, "date", "echo "+today+"\n")
}

func TestIPOrgsFetch(t *testing.T) {
	w, _ := load(t, iporgsFile)
	script := stepByID(t, w, "fetch").Run
	for _, want := range []string{"--proto '=https'", "--proto-redir '=https'", "--tlsv1.2", "--fail", "--max-filesize"} {
		if !strings.Contains(script, want) {
			t.Errorf("curl must use %s", want)
		}
	}
	for name, tc := range map[string]struct {
		today, have, broken string
		month               string // 空なら失敗
		want                string
	}{
		"this month":            {"2026-12-03", "2026-12", "none", "2026-12", ""},
		"not yet":               {"2026-12-03", "2026-11", "none", "2026-11", "::warning::"},
		"not yet in January":    {"2027-01-09", "2026-12", "none", "2026-12", "::warning::"},
		"August, leading zero":  {"2026-09-03", "2026-08", "none", "2026-08", "::warning::"},
		"still not on the 10th": {"2026-12-10", "2026-11", "none", "", "10 日を過ぎた"},
		"both months are 404":   {"2026-12-03", "2026-01", "none", "", "2026-11 の一覧を取れない"},
		"a failure is not 404":  {"2026-12-03", "2026-11", "*country-lite-2026-12*", "2026-11", "::warning::"}, // ASN が先に 404
		"503":                   {"2026-12-03", "2026-12", "*country-lite-2026-12*", "", "2026-12 の一覧を取れない"},
		"503 on the 10th":       {"2026-12-10", "2026-12", "*asn-lite-2026-12*", "", "2026-12 の一覧を取れない"},
	} {
		t.Run(name, func(t *testing.T) {
			out, code, tmp := runStep(t, script, fakeDBIP(t, tc.today, orgsASNCSV, tc.have, tc.broken))
			o := outputsOf(t, tmp)
			if (code == 0) != (tc.month != "") || o["month"] != tc.month || !strings.Contains(out, tc.want) {
				t.Fatalf("exit %d %v, want %q %q\n%s", code, o, tc.month, tc.want, out)
			}
			if code != 0 && !strings.Contains(out, "::error::") {
				t.Fatalf("no ::error::\n%s", out)
			}
			if code == 0 {
				for _, f := range []string{"dbip-asn-lite-", "dbip-country-lite-"} {
					if _, err := os.Stat(filepath.Join(o["dir"], f+tc.month+".csv.gz")); err != nil {
						t.Error(err)
					}
				}
			}
		})
	}
}

// build と issue: 本物の arata iporgs build でまとめ、確かめの結果を Issue の本文に書く。確かめに外れたら止まり、前のファイルは変わらない。
func TestIPOrgsBuildAndIssue(t *testing.T) {
	w, _ := load(t, iporgsFile)
	fetch, build, issue := stepByID(t, w, "fetch").Run, stepByID(t, w, "build").Run, stepByID(t, w, "issue").Run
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
	real := realBins(t)
	run := func(asn string) (string, int, string) {
		t.Helper()
		bin := real + ":" + fakeDBIP(t, "2026-12-03", asn, "2026-12", "none")
		out, code, tmp := runStepIn(t, repo, fetch, bin)
		if code != 0 {
			t.Fatalf("fetch: exit %d\n%s", code, out)
		}
		o := outputsOf(t, tmp)
		return runStepIn(t, repo, build, bin, "ORGS_FILE=ip-orgs.tsv", "DIR="+o["dir"], "MONTH="+o["month"])
	}
	out, code, tmp := run(orgsASNCSV)
	if code != 0 || outputsOf(t, tmp)["changed"] != "true" {
		t.Fatalf("exit %d\n%s", code, out)
	}
	before, err := os.ReadFile(filepath.Join(repo, "ip-orgs.tsv"))
	if err != nil || !strings.HasPrefix(string(before), "# arata ip_orgs 1\n") {
		t.Fatal(err)
	}
	result, err := os.ReadFile(filepath.Join(tmp, "iporgs-build.txt"))
	if err != nil {
		t.Fatal(err)
	}
	git("add", "ip-orgs.tsv")
	git("commit", "--quiet", "-m", "orgs")
	if out, code, tmp := run(orgsASNCSV); code != 0 || outputsOf(t, tmp)["changed"] != "false" {
		t.Fatalf("同じ一覧は差分にならない: exit %d\n%s", code, out)
	}
	// 答えの分かっている IP の AS が違う: tee の後でも失敗にし、書き換えない
	if out, code, tmp := run(strings.Replace(orgsASNCSV, "28,49,", "28,64500,", 1)); code == 0 || outputsOf(t, tmp)["changed"] != "" || !strings.Contains(out, "NG  129.6.15.28") {
		t.Fatalf("must fail: exit %d\n%s", code, out)
	}
	if b, _ := os.ReadFile(filepath.Join(repo, "ip-orgs.tsv")); !bytes.Equal(b, before) {
		t.Fatal("the old file was changed")
	}

	gh := fakeBin(t, "gh", `case "$1 $2" in
  "api repos/example-org/example-audit") echo true ;;
  "issue create") for a in "$@"; do [ -f "$a" ] && cp "$a" "$RUNNER_TEMP/issue-body-copy"; done; printf '%s\n' "$*" >>"$RUNNER_TEMP/gh-calls" ;;
esac
`)
	out, code, tmp = runStepIn(t, repo, `cp "$RESULT" "$RUNNER_TEMP/iporgs-build.txt"`+"\n"+issue, gh, "RESULT="+writeTemp(t, result), "ORGS_FILE=ip-orgs.tsv", "BRANCH=arata-iporgs/update", "DEFAULT_BRANCH=main",
		"GITHUB_REPOSITORY=example-org/example-audit", "GITHUB_SERVER_URL=https://github.com", "GITHUB_RUN_ID=1", "ISSUE_TITLE=[arata-iporgs] IP の組織と国の表の更新", "ISSUE_LABEL=arata-iporgs", "GH_TOKEN=fake")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	body, _ := os.ReadFile(filepath.Join(tmp, "issue-body-copy"))
	for _, want := range []string{"compare/main...arata-iporgs/update?expand=1", "dbip-asn-lite 2026-12 sha256 ", "ok  129.6.15.28", "no previous file", "https://db-ip.com", "arata help ai ip_orgs"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("Issue の本文に %q が無い:\n%s", want, body)
		}
	}
	if strings.Contains(string(body), "Example DNS") {
		t.Errorf("外から来る会社名を Issue に書かない:\n%s", body)
	}
}

func writeTemp(t *testing.T, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "result.txt")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
