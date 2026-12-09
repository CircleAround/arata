package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect/cloudtrail/cloudtrailtest"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
)

// partnerAcct は内向きの組 (assume_pairs の caller_account。ADR 0121) に書く外部アカウント (架空)。
const partnerAcct = "111122223333"

// partnerSwitch は、外部アカウントの主体が自アカウントのロールを引き受けた記録 (ロール側の CloudTrail の形。呼び出した主体は残らない)。
func partnerSwitch(id string, at time.Time, from, role string) types.Event {
	return cloudtrailtest.Event(id, at, cloudtrailtest.Identity{"type": "AWSAccount", "principalId": "AIDAEXAMPLEPARTNER", "accountId": from},
		"sts.amazonaws.com", "AssumeRole", "ap-northeast-1", "198.51.100.30", true, map[string]any{"roleArn": "arn:aws:iam::" + acct + ":role/" + role})
}

// 内向きの組: 外部アカウントからの、組に書いたロールへの引き受けは出ない (外部アカウントごとの info の 1 行に残る)。組に無いロールは high のまま。
// 外部アカウントは主体として承認されない。既に ack 済みの finding は、人が既知リストに組を足すと次の run で解消する。
// 期限が切れると info の行は解消し、次の引き受けは high に戻る。
func TestKnownInboundAssumePairs(t *testing.T) {
	root := "arn:aws:iam::" + partnerAcct + ":root"
	devKey := root + "->arn:aws:iam::" + acct + ":role/partner-developers"
	c := newCLI(t)
	if code := c.run("init", "--config", c.cfg, "--window", "1d"); code != 0 {
		t.Fatalf("init exit %d: %s", code, c.stderr)
	}
	c.now = c.now.Add(24 * time.Hour)
	c.fake.Add(partnerSwitch("q1", c.now.Add(-3*time.Hour), partnerAcct, "partner-developers"))
	if code := c.run("run", "--config", c.cfg, "--profile", "daily"); code != 0 {
		t.Fatalf("run exit %d: %s", code, c.stderr)
	}
	first := destReview(t, c)[devKey]
	if first.Severity != "high" || !strings.HasSuffix(first.Summary, "(内向き、MFA 不明)") {
		t.Fatalf("組が無ければ今までどおり high: %+v", first)
	}
	if code := c.run("ack", first.ID, "--config", c.cfg, "--force", "--reason", "取引先のスイッチロール"); code != 0 {
		t.Fatalf("ack exit %d: %s", code, c.stderr)
	}

	// 人が既知リストに組を足す (PR の運用)。期限は 2 日後まで
	appendAllowlist(t, c, "assume_pairs:\n  - caller_account: \""+partnerAcct+"\"\n    roles: [partner-developers]\n    require_mfa: false\n"+
		"    note: 取引先の社員がコンソールからスイッチロールする。信頼ポリシーで MFA を求めている\n    approved_by: alice\n    expires: 2026-10-24\n")
	if code := c.run("config", "check", "--config", c.cfg); code != 0 || !strings.Contains(c.stdout.String(), "assume_pairs 1") {
		t.Fatalf("config check exit %d:\n%s", code, c.stdout)
	}
	c.now = c.now.Add(24 * time.Hour)
	c.fake.Add(
		partnerSwitch("q2", c.now.Add(-3*time.Hour), partnerAcct, "partner-developers"),
		partnerSwitch("q3", c.now.Add(-2*time.Hour), partnerAcct, "partner-developers"),
		partnerSwitch("q4", c.now.Add(-1*time.Hour), partnerAcct, "Admin"),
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
	if len(rep.Findings.Resolved) != 1 || rep.Findings.Resolved[0].Key != devKey || rep.Findings.Resolved[0].Data["resolved_reason"] != "known_pair" ||
		rep.Findings.Resolved[0].Data["allowlist_subject"] != "assume_pair:account:"+partnerAcct+" roles:partner-developers" {
		t.Fatalf("ack 済みの finding は組で解消する: %+v", rep.Findings.Resolved)
	}
	items := destReview(t, c)
	infoKey := "known-inbound-pair:" + partnerAcct
	info := items[infoKey]
	if info.Severity != "info" || info.Summary != "既知の組 (assume_pairs) に当たる、外部アカウント "+partnerAcct+" からの引き受け 2 回は報告していない (ロール 1)" {
		t.Fatalf("報告しなかった分は info に残す: %+v", items)
	}
	if admin := items[root+"->arn:aws:iam::"+acct+":role/Admin"]; admin.Severity != "high" || len(items) != 2 {
		t.Fatalf("組に無いロールは high のまま: %+v", items)
	}
	// 組は外部アカウントを主体として承認しない。info の行は approve できない
	before, _ := os.ReadFile(filepath.Join(c.dir, "allowlist.yaml"))
	if code := c.run("approve", info.ID, "--config", c.cfg, "--note", "x"); code != 2 || !strings.Contains(c.stderr.String(), "assume_pairs") {
		t.Fatalf("approve the info line exit %d: %s", code, c.stderr)
	}
	if after, _ := os.ReadFile(filepath.Join(c.dir, "allowlist.yaml")); string(after) != string(before) {
		t.Fatalf("断ったのに既知リストが変わった:\n%s", after)
	}

	// 期限が切れた後の引き受けは、新規の high として報告される (組の承認は期限切れ)。info の行は解消する
	c.now = time.Date(2026, 10, 26, 9, 0, 0, 0, time.UTC)
	c.fake.Add(partnerSwitch("q5", c.now.Add(-time.Hour), partnerAcct, "partner-developers"))
	if code := c.run("run", "--config", c.cfg, "--profile", "daily"); code != 0 {
		t.Fatalf("run exit %d: %s", code, c.stderr)
	}
	all := destReview(t, c, "--status", "open,acked,resolved")
	again := all[devKey]
	if again.Status != "open" || again.Severity != "high" || !strings.HasSuffix(again.Summary, "(内向き、MFA 不明。呼び出し元とロールの組の承認は期限切れ)") || again.Data["pair_status"] != "expired" {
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
