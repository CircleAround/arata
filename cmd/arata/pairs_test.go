package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 自アカウントの中の「呼び出し元 × ロール」の組 (assume_pairs。ADR 0120)。例のロールは CDK の bootstrap の既定の名前。
// 組に当たる引き受けは出ない (呼び出し元ごとの info の 1 行に残る)。組に無いロールは high のまま。呼び出し元は主体として承認されない。
// 既に ack 済みの finding は、人が既知リストに組を足すと次の run で解消する。期限が切れると info の行は解消し、次の引き受けは high に戻る。
func TestKnownAssumePairs(t *testing.T) {
	const deployRole = "cdk-hnb659fds-deploy-role-" + acct + "-ap-northeast-1"
	const lookupRole = "cdk-hnb659fds-lookup-role-" + acct + "-ap-northeast-1"
	c := newCLI(t)
	if code := c.run("init", "--config", c.cfg, "--window", "1d"); code != 0 {
		t.Fatalf("init exit %d: %s", code, c.stderr)
	}
	c.now = c.now.Add(24 * time.Hour)
	c.fake.Add(switchRole("p1", c.now.Add(-3*time.Hour), "alice", acct, deployRole, false))
	if code := c.run("run", "--config", c.cfg, "--profile", "daily"); code != 0 {
		t.Fatalf("run exit %d: %s", code, c.stderr)
	}
	first := destReview(t, c)[uarKey("alice", acct, deployRole)]
	if first.Severity != "high" || !strings.HasSuffix(first.Summary, "(内部、MFA 不明)") {
		t.Fatalf("組が無ければ今までどおり high: %+v", first)
	}
	if code := c.run("ack", first.ID, "--config", c.cfg, "--force", "--reason", "cdk deploy"); code != 0 {
		t.Fatalf("ack exit %d: %s", code, c.stderr)
	}

	// 人が既知リストに組を足す (PR の運用)。期限は 2 日後まで
	appendAllowlist(t, c, "assume_pairs:\n  - caller: arn:aws:iam::"+acct+":user/alice\n    roles: [\"cdk-hnb659fds-deploy-role-"+acct+"-*\", \"cdk-hnb659fds-lookup-role-"+acct+"-*\"]\n"+
		"    require_mfa: false\n    note: cdk deploy のたびに bootstrap のロールを引き受ける\n    approved_by: alice\n    expires: 2026-10-24\n")
	if code := c.run("config", "check", "--config", c.cfg); code != 0 || !strings.Contains(c.stdout.String(), "assume_pairs 1") {
		t.Fatalf("config check exit %d:\n%s", code, c.stdout)
	}
	c.now = c.now.Add(24 * time.Hour)
	c.fake.Add(
		switchRole("p2", c.now.Add(-3*time.Hour), "alice", acct, deployRole, false),
		switchRole("p3", c.now.Add(-2*time.Hour), "alice", acct, lookupRole, false),
		switchRole("p4", c.now.Add(-1*time.Hour), "alice", acct, "Admin", true),
	)
	if code := c.run("run", "--config", c.cfg, "--profile", "daily"); code != 0 {
		t.Fatalf("run exit %d: %s", code, c.stderr)
	}
	var rep struct {
		Findings struct {
			Resolved []struct {
				Check, Key string
				Data       map[string]any
			}
		}
	}
	if err := json.Unmarshal(c.stdout.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings.Resolved) != 1 || rep.Findings.Resolved[0].Key != first.Key || rep.Findings.Resolved[0].Data["resolved_reason"] != "known_pair" ||
		!strings.HasPrefix(rep.Findings.Resolved[0].Data["allowlist_subject"].(string), "assume_pair:arn:aws:iam::"+acct+":user/alice roles:") {
		t.Fatalf("ack 済みの finding は組で解消する: %+v", rep.Findings.Resolved)
	}
	items := destReview(t, c)
	infoKey := "known-pair:arn:aws:iam::" + acct + ":user/alice"
	info := items[infoKey]
	if info.Severity != "info" || info.Summary != "既知の組 (assume_pairs) に当たる、自アカウントの user/alice の引き受け 2 回は報告していない (ロール 2)" {
		t.Fatalf("報告しなかった分は info に残す: %+v", items)
	}
	if admin := items[uarKey("alice", acct, "Admin")]; admin.Severity != "high" || len(items) != 2 {
		t.Fatalf("組に無いロールは high のまま: %+v", items)
	}
	// 組は呼び出し元を主体として承認しない (new_principal などは今までどおり)。info の行は approve できない
	before, _ := os.ReadFile(filepath.Join(c.dir, "allowlist.yaml"))
	if code := c.run("approve", info.ID, "--config", c.cfg, "--note", "x"); code != 2 || !strings.Contains(c.stderr.String(), "assume_pairs") {
		t.Fatalf("approve the info line exit %d: %s", code, c.stderr)
	}
	if after, _ := os.ReadFile(filepath.Join(c.dir, "allowlist.yaml")); string(after) != string(before) {
		t.Fatalf("断ったのに既知リストが変わった:\n%s", after)
	}

	// 期限が切れた後の引き受けは、新規の high として報告される (組の承認は期限切れ)。info の行は解消する
	c.now = time.Date(2026, 10, 26, 9, 0, 0, 0, time.UTC)
	c.fake.Add(switchRole("p5", c.now.Add(-time.Hour), "alice", acct, deployRole, false))
	if code := c.run("run", "--config", c.cfg, "--profile", "daily"); code != 0 {
		t.Fatalf("run exit %d: %s", code, c.stderr)
	}
	all := destReview(t, c, "--status", "open,acked,resolved")
	again := all[first.Key]
	if again.Status != "open" || again.Severity != "high" || !strings.HasSuffix(again.Summary, "(内部、MFA 不明。呼び出し元とロールの組の承認は期限切れ)") || again.Data["pair_status"] != "expired" {
		t.Fatalf("期限切れの後: %+v", again)
	}
	if all[infoKey].Status != "resolved" || all[infoKey].Data["resolved_reason"] != "pair_removed" {
		t.Fatalf("info の行: %+v", all[infoKey])
	}
	if code := c.run("config", "check", "--config", c.cfg); code != 0 || !strings.Contains(c.stdout.String(), "assume_pairs[0]: expired on 2026-10-24") {
		t.Fatalf("config check は期限切れを warn で知らせる (exit %d):\n%s", code, c.stdout)
	}
	c.assertCodesInVocabulary()
}
