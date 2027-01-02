package checks

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/config"
	"github.com/CircleAround/arata/internal/record"
	"github.com/CircleAround/arata/internal/store"
)

// 片付けの表 (TriageRows) で「上がる余地あり」とした行は、同じ Key のまま、より重い重大度で観測されうること (ADR 0068 の 6 節)。
// ack 中に出直すのは重大度が上がったときだけ (ADR 0022) なので、上がる余地の無い行の ack は最後になる。ここでは、余地ありの行ごとに、
// 同じ Key で軽い観測と重い観測を作って確かめる。余地ありの行を足したら、ここにも足す (TestTriageEscalationCovered が確かめる)。
var escalationCases = map[string]map[Severity]func(t *testing.T) (key string, light, heavy Observation){
	"payment_probe": {
		Medium: func(t *testing.T) (string, Observation, Observation) {
			m := metricSeed{newStore(t), t}
			m.payRead(payAt(21, 0, 0, 0), payAt(21, 8, 0, 0))
			m.payCell("flows", "card", "user:42", 9, 2, 9, payAt(21, 5, 0, 0), payAt(21, 5, 59, 0))
			_, _, light := runPay(t, m, payCheck(), payAt(21, 6, 0, 0), payAt(21, 7, 0, 0))
			m.payCell("flows", "card", "user:42", 9, 9, 9, payAt(21, 6, 20, 0), payAt(21, 6, 25, 0)) // 後の部品で、確かに超えた
			_, _, heavy := runPay(t, m, payCheck(), payAt(21, 7, 0, 0), payAt(21, 8, 0, 0))
			const key = "flows|web|user:42|2026-10-21|card"
			return key, light[key], heavy[key]
		},
	},
	"access_denied": {
		Medium: func(t *testing.T) (string, Observation, Observation) {
			const p = "arn:aws:iam::123456789012:role/example-scanner"
			light := deniedObs(t, p, 6)
			heavy := deniedObs(t, p, 20)
			return p, light[p], heavy[p]
		},
	},
	"secret_access": {
		Low: func(t *testing.T) (string, Observation, Observation) {
			light := secretObs(t, secApp, 1)
			heavy := secretObs(t, secApp, 13)
			return secApp, light[secApp], heavy[secApp]
		},
		Medium: func(t *testing.T) (string, Observation, Observation) {
			light := secretObs(t, secWorker, 1) // 秘匿値を読むのが初めて
			heavy := secretObs(t, secWorker, 13)
			return secWorker, light[secWorker], heavy[secWorker]
		},
	},
	"principal_new_source": {
		Low: func(t *testing.T) (string, Observation, Observation) {
			const p = "arn:aws:iam::123456789012:user/alice"
			light := newSourceObs(t, p, 1, false)
			heavy := newSourceObs(t, p, 1, true) // 新しい送信元 + 同じ窓の拒否の急増
			return p, light[p], heavy[p]
		},
		Medium: func(t *testing.T) (string, Observation, Observation) {
			const p = "arn:aws:iam::123456789012:user/alice"
			light := newSourceObs(t, p, 6, false) // 新しい送信元からの書き込みが min_writes 以上
			heavy := newSourceObs(t, p, 6, true)
			return p, light[p], heavy[p]
		},
	},
	"unknown_assume_role": {
		Medium: func(t *testing.T) (string, Observation, Observation) {
			light := assumeDeniedObs(t, "AccessDenied")     // 全部が断られた引き受け
			heavy := assumeDeniedObs(t, "AccessDenied", "") // 同じ組の成功が加わる
			return assumeDeniedKey, light[assumeDeniedKey], heavy[assumeDeniedKey]
		},
	},
	"source_volume_drop": {
		Medium: func(t *testing.T) (string, Observation, Observation) {
			light := volumeObs(t, 2500) // 平常の 25% (大きく減った)
			heavy := volumeObs(t, -1)   // 行が無い (止まった)
			return "web", light["web"], heavy["web"]
		},
	},
	"source_hour_gap": {
		Medium: func(t *testing.T) (string, Observation, Observation) {
			const key = "web|2026-10-21T02:00Z"
			obs := func(frac float64) Observation {
				in := gapHistory("web")
				in.scale("web", gapAt(21, 2, 0), gapAt(21, 3, 0), frac)
				got, _ := gapEval(t, gapConfig("web"), in)
				return got[key]
			}
			return key, obs(0.2), obs(0) // 平常の 2 割 (欠けた) → 0 (止まった)
		},
	},
	"unused_region_activity": {
		Medium: func(t *testing.T) (string, Observation, Observation) {
			key := "eu-west-1|" + secUser
			light := unusedRegionObs(t, "AccessDeniedException") // 計算資源の作成の試行 (拒否)
			heavy := unusedRegionObs(t, "")                      // 作成の成功
			return key, light[key], heavy[key]
		},
		Low: func(t *testing.T) (string, Observation, Observation) {
			key := "eu-west-1|" + slrArn
			light := slrObs(t, slrCheck(slrPrefixes), &allowlist.List{}, slrEv{name: "ListMlflowApps"}) // サービスリンクロールの読み取り (ADR 0149)
			heavy := slrObs(t, slrCheck(slrPrefixes), &allowlist.List{}, slrEv{name: "ListMlflowApps"}, slrEv{name: "CreateApp"})
			return key, light[key], heavy[key]
		},
	},
	"defense_evasion": {
		Low: func(t *testing.T) (string, Observation, Observation) {
			c := defenseConfig()
			c.Config.ExpectedLogRetention = expectedItems()
			key := retKey(expDeploy, expStaging)
			light := evalDefense(t, c, nil, retEv("1", expDeploy, expStaging, 30)) // 想定済みの保持期間 (ADR 0026 の追記)
			heavy := evalDefense(t, c, nil, retEv("1", expDeploy, expStaging, 1))  // 同じ群に、書いた下限より短い保持
			return key, light[key], heavy[key]
		},
	},
	"endpoint_abuse": {
		Low: func(t *testing.T) (string, Observation, Observation) {
			light := abuseObs(t, 1)  // 1 IP から多数 (量だけ)
			heavy := abuseObs(t, 25) // 多数の IP に分散
			return "search", light["search"], heavy["search"]
		},
	},
	"signin_session": {
		Low: func(t *testing.T) (string, Observation, Observation) {
			key := siAlice + "|" + siUUID("bbbbbbbb") + "|" + signinFormNewPrefix
			st := seedSigninScenario(t, 14)
			c := signinCheck("3d")
			light, err := c.Evaluate(context.Background(), st, appWindow, &allowlist.List{})
			if err != nil {
				t.Fatal(err)
			}
			s := &signinSeed{t: t, st: st, n: 100}
			s.token(at(21, 1), siAlice, siSession("bbbbbbbb"), record.GrantRefreshToken, "192.0.2.99", "true", "") // 平常帯の外の /24 に移った
			heavy, err := c.Evaluate(context.Background(), st, appWindow, &allowlist.List{})
			if err != nil {
				t.Fatal(err)
			}
			return key, obsByKey(light)[key], obsByKey(heavy)[key]
		},
	},
	"ecs_exec": {
		Medium: func(t *testing.T) (string, Observation, Observation) {
			light := ecsExecObs(t, "principals:\n  - arn: "+execAlice+"\n", "")                          // 承認済みの主体
			heavy := ecsExecObs(t, "principals:\n  - arn: "+execAlice+"\n    expires: 2026-10-01\n", "") // 承認の期限が切れた
			return execKeyAlice, light[execKeyAlice], heavy[execKeyAlice]
		},
		Low: func(t *testing.T) (string, Observation, Observation) {
			light := ecsExecObs(t, "principals:\n  - arn: "+execAlice+"\n", "TargetNotConnectedException") // 全部失敗した試行
			heavy := ecsExecObs(t, "principals:\n  - arn: "+execAlice+"\n", "")                            // 同じ日に成功
			return execKeyAlice, light[execKeyAlice], heavy[execKeyAlice]
		},
	},
	"user_inactive_access": {
		Medium: func(t *testing.T) (string, Observation, Observation) {
			obs := func(passed float64) Observation {
				st := newStore(t)
				m := metricSeed{st, t}
				putInactive(m, "2026-10-21", "app", "user:50", "withdrawn", "198.51.100.7", 3, passed, time.Date(2026, 10, 21, 2, 0, 0, 0, time.UTC))
				return evaluate(t, UserInactiveAccess{Config: inactiveConfig("app")}, st, appAllowlist(t))["user:50|2026-10-21"]
			}
			// すべて拒まれていた利用者に、同じ日に通った要求が来た
			return "user:50|2026-10-21", obs(0), obs(1)
		},
	},
	"signup_burst": {
		Medium: func(t *testing.T) (string, Observation, Observation) {
			obs := func(trap bool) Observation {
				st := newStore(t)
				m := metricSeed{st, t}
				putPrefix(m, "2026-10-21", "nginx", "198.51.100.0/24", 6, 2, time.Date(2026, 10, 21, 2, 0, 0, 0, time.UTC),
					map[string]float64{"198.51.100.1": 3, "198.51.100.2": 3}, nil)
				if trap {
					m.put("2026-10-21", "app", cwlogs.MetricTrapIPHits, "198.51.100.1|record|fake_admin|path", 1)
				}
				c := SignupBurst{Config: signupConfig("nginx"), Trap: config.TrapHit{Sources: []string{"app"}}}
				return evaluate(t, c, st, appAllowlist(t))["prefix|198.51.100.0/24|2026-10-21"]
			}
			// 束だけの集中に、同じ日に束の送り元の罠の当たりが重なった
			return "prefix|198.51.100.0/24|2026-10-21", obs(false), obs(true)
		},
	},
	"user_id_enumeration": {
		Medium: func(t *testing.T) (string, Observation, Observation) {
			light := enumObs(t, 0) // 拒否だけの総当たり
			heavy := enumObs(t, 3) // 拒否に混ざる成功
			return "user:42", light["user:42"], heavy["user:42"]
		},
	},
	"oidc_assume_role": {
		Low: func(t *testing.T) (string, Observation, Observation) {
			light := oidcUnknownObs(t, "AccessDenied") // 全部が拒否された引き受け
			heavy := oidcUnknownObs(t, "")             // 成功した引き受け
			return oidcUnknownKey, light[oidcUnknownKey], heavy[oidcUnknownKey]
		},
	},
	// 危険な作成の要求に結べた登録 (medium) は、その利用者の罠の当たりで同じ Key のまま high
	// 件数だけの増加 (medium) が、同じ日に送り元の数も増えれば同じ Key のまま high (ADR 0112 の 4 節)
	"endpoint_denied_spike": {
		Medium: func(t *testing.T) (string, Observation, Observation) {
			const key = "web:login|2026-10-21"
			light := spikeEscalationObs(t, 3)
			heavy := spikeEscalationObs(t, 25)
			return key, light[key], heavy[key]
		},
	},
	// 同じ利用者・同じ口・同じ日の Key に、後の時の件数が重なれば上がる (ADR 0151): medium → high、対象の散った low → medium
	"write_repeat": {
		Medium: func(t *testing.T) (string, Observation, Observation) {
			return wrOne("user:300", wrPay), writeEscalationObs(t, 120, 1, 0), writeEscalationObs(t, 120, 1, 400)
		},
		Low: func(t *testing.T) (string, Observation, Observation) {
			return wrOne("user:300", wrPay), writeEscalationObs(t, 120, 110, 0), writeEscalationObs(t, 120, 110, 150)
		},
	},
	// 件数だけの 5xx の増加 (medium) が、同じ日に送り元の数も増えれば同じ Key のまま high (ADR 0145 の 1 節)
	"endpoint_error_spike": {
		Medium: func(t *testing.T) (string, Observation, Observation) {
			const key = "web:login|2026-10-21"
			obs := func(sources float64) Observation {
				m := errSeed{metricSeed{newStore(t), t}}
				m.read(1, 21)
				m.win("2026-10-21", "login", "02:00", 40, sources, 3)
				got, _ := errObs(t, errorSpikeCheck(), m)
				return got[key]
			}
			return key, obs(3), obs(25)
		},
	},
	// 宛先の数が min_dests の IP (medium) は、同じ日に high_dests に届けば同じ Key のまま high (ADR 0117 の 6 節)
	"dest_fanout": {
		Medium: func(t *testing.T) (string, Observation, Observation) {
			const key = "192.0.2.200|2026-10-21"
			return key, destEscalationObs(t, 3)[key], destEscalationObs(t, 7)[key]
		},
	},
	// 国内の会社だけの 1 時間 (medium) の後に、同じ日に複数の国の 1 時間が来れば同じ Key のまま high (ADR 0129 の 4 節)
	"user_multi_source": {
		Medium: func(t *testing.T) (string, Observation, Observation) {
			const key = "user:1|" + originDay
			home, abroad := originWin{originAt(2), orgIPs(0, 1, 2, 3, 4, 5, 6)}, originWin{originAt(5), orgIPs(0, 1, 12, 13, 14)}
			obs := func(wins ...originWin) Observation {
				st := newStore(t)
				putOrigin(t, st, originDay, "app", "user:1", false, wins...)
				return evaluate(t, originCheck(t), st, nil)[key]
			}
			return key, obs(home), obs(home, abroad)
		},
	},
	"signup_waf_risk": {
		Medium: func(t *testing.T) (string, Observation, Observation) {
			return "user:1|2026-10-21", wafRiskObs(t, false), wafRiskObs(t, true)
		},
	},
	"login_waf_risk": {
		Low: func(t *testing.T) (string, Observation, Observation) {
			return loginKey, loginOne(t, loginCheck()), loginOne(t, loginCheck(), write(loginIP, "email_change", 10, 10, 1))
		},
		Medium: func(t *testing.T) (string, Observation, Observation) {
			u := write(loginIP, "account_update", 10, 10, 1)
			return loginKey, loginOne(t, loginCheck(), u), loginOne(t, loginCheck(), u, wafReq(loginIP, "email_confirm", 12, 1))
		},
	},
	"login_followup": {
		// 初めての会社 + 重い操作は medium。同じログインに 2 つ目の中の印 (漏れたパスワードの印) が結べれば、同じ Key のまま high
		Medium: func(t *testing.T) (string, Observation, Observation) {
			obs := func(seeds ...seed) Observation {
				st := followStore(t, append([]seed{flogin(followUser, newIP, 0), heavyOp("email_change", 300)}, seeds...)...)
				got, _, _ := followRun(t, followCheck(t), st, appWindow, noAllowlist(t))
				return got[followKey]
			}
			return followKey, obs(), obs(leak(newIP))
		},
	},
}

func TestTriageEscalation(t *testing.T) {
	for check, bySev := range escalationCases {
		for sev, f := range bySev {
			t.Run(fmt.Sprintf("%s/%s", check, sev), func(t *testing.T) {
				key, light, heavy := f(t)
				if light.Key != key || heavy.Key != key {
					t.Fatalf("both observations must have the key %q: %q / %q", key, light.Key, heavy.Key)
				}
				if light.Severity != sev || heavy.Severity.Rank() <= sev.Rank() {
					t.Fatalf("want %s then heavier, got %s then %s", sev, light.Severity, heavy.Severity)
				}
			})
		}
	}
}

// 表の「余地あり」の行と、上の確かめの組が一致する (片方だけを足させない)。
func TestTriageEscalationCovered(t *testing.T) {
	for _, check := range TriageChecks() {
		for _, r := range TriageRows(check) {
			if r.KeyPrefix != "" {
				continue // 接頭辞の行は上がる余地「なし」だけ (TestTriageTableRules)
			}
			for _, sev := range r.Severities {
				_, tested := escalationCases[check][sev]
				if r.Escalates != tested {
					t.Errorf("%s %s: escalates %v in the table, but tested %v", check, sev, r.Escalates, tested)
				}
			}
		}
	}
	for check, bySev := range escalationCases {
		for sev := range bySev {
			if r, ok := TriageRowOf(check, "", sev); !ok || !r.Escalates {
				t.Errorf("%s %s is tested as escalating but the table says otherwise", check, sev)
			}
		}
	}
}

func deniedObs(t *testing.T, p string, n int) map[string]Observation {
	st := newStore(t)
	d := &deniedSeed{st: st, t: t}
	d.put(p, record.PrincipalAssumedRole, now.Add(-3*time.Hour), "AccessDenied", "198.51.100.1", apis("iam", n)...)
	return evaluate(t, deniedCheck(), st, &allowlist.List{})
}

func secretObs(t *testing.T, p string, n int) map[string]Observation {
	st := newStore(t)
	s := &secretSeed{st: st, t: t}
	seedSecretHistory(s)
	coverage(t, st, 14)
	for i := 0; i < n; i++ {
		s.secret(p, record.PrincipalAssumedRole, now.Add(-3*time.Hour), fmt.Sprintf("prod/new%02d", i))
	}
	obs, err := secretCheck().Evaluate(context.Background(), st, collect.Window{From: now.Add(-24 * time.Hour), To: now}, &allowlist.List{})
	if err != nil {
		t.Fatal(err)
	}
	return obsByKey(obs)
}

func newSourceObs(t *testing.T, p string, writes float64, denied bool) map[string]Observation {
	st := newStore(t)
	a := activitySeed{st: st, t: t}
	coverage(t, st, 30)
	a.principal(p, record.PrincipalUser, time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC), store.PrincipalBaseline)
	a.history(p, "203.0.113.0/24", "ap-northeast-1", 30)
	a.source("2026-10-21", p, "198.51.100.0/24", 10, writes)
	if denied {
		d := &deniedSeed{st: st, t: t}
		d.put(p, record.PrincipalUser, now.Add(-2*time.Hour), "AccessDenied", "198.51.100.9", apis("iam", 6)...)
	}
	return evaluate(t, newSourceCheck(), st, &allowlist.List{})
}

func unusedRegionObs(t *testing.T, code string) map[string]Observation {
	st := newStore(t)
	e := record.TrailEvent{EventID: "run", Time: now.Add(-time.Hour), Source: "unused", Name: "RunInstances", EventSource: "ec2.amazonaws.com", Region: "eu-west-1",
		PrincipalARN: secUser, PrincipalKind: record.PrincipalUser, IP: "198.51.100.7", ErrorCode: code, Data: map[string]any{}}
	if err := st.InsertEvent(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	obs, err := unusedRegionCheck().Evaluate(context.Background(), st, collect.Window{From: now.Add(-24 * time.Hour), To: now}, &allowlist.List{})
	if err != nil {
		t.Fatal(err)
	}
	return byKeyObs(obs)
}

func abuseObs(t *testing.T, ips float64) map[string]Observation {
	st := newStore(t)
	m := metricSeed{st: st, t: t}
	collected(m, 14)
	m.put("2026-10-21", "web", cwlogs.MetricEndpointCount, "search|05:00", 100)
	m.put("2026-10-21", "web", cwlogs.MetricEndpointIPs, "search|05:00", ips)
	return evalAbuse(t, abuseCheck(), st)
}

// oidcUnknownKey は既知でない入り口 (refs の違うブランチ) から、oidc_subjects に無いロールへの引き受けの Key。
const oidcUnknownKey = oidcGH + "|repo:example-org/example-repo:ref:refs/heads/topic|" + oidcAdmin

func oidcUnknownObs(t *testing.T, code string) map[string]Observation {
	st := newStore(t)
	s := &oidcSeed{t: t, st: st}
	s.gh(time.Date(2026, 10, 20, 10, 0, 0, 0, time.UTC), oidcAdmin, "repo:example-org/example-repo:ref:refs/heads/topic", "203.0.113.5", code)
	return oidcEval(t, st, collect.Window{From: time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC), To: time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)}, oidcAllowlist)
}

// ecsExecObs は既知の人 (alice) の ExecuteCommand を 1 件 (code が空でなければ失敗) 置いて評価する。
func ecsExecObs(t *testing.T, yaml, code string) map[string]Observation {
	s := execSeed{t: t, st: newStore(t)}
	s.principal(execAlice, record.PrincipalUser, store.PrincipalUnknown)
	s.exec("e1", now.Add(-2*time.Hour), execAlice, record.PrincipalUser, code, execData("t1", "/bin/sh", ""))
	al, err := allowlist.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return execEval(t, s.st, al, execWindow)
}

// enumObs は user:42 が /orders/:id で 200 の異なる ID を開き、150 が拒否・ok が成功だった日の user_id_enumeration の観測。
func enumObs(t *testing.T, ok float64) map[string]Observation {
	st := newStore(t)
	m := metricSeed{st: st, t: t}
	userCollected(m, 14)
	d := "2026-10-21"
	m.put(d, "app", cwlogs.MetricUserIDs, "user:42|/orders/:id", 200)
	m.put(d, "app", cwlogs.MetricUserIDsOK, "user:42|/orders/:id", ok)
	m.put(d, "app", cwlogs.MetricUserIDsDenied, "user:42|/orders/:id", 150)
	obs, _ := evalProbe(t, "user_id_enumeration", probeConfig(), st)
	return obs
}

// spikeEscalationObs は endpoint_denied_spike の login の 02 時の窓 (40 件・送り元 sources) を置いて判定する。
func spikeEscalationObs(t *testing.T, sources float64) map[string]Observation {
	m := spikeSeed{metricSeed{newStore(t), t}}
	m.read(1, 21)
	m.win("2026-10-21", "login", "02:00", 40, sources, 3)
	got, _ := spikeObs(t, deniedSpikeCheck(), m)
	return got
}

// destEscalationObs は dest_fanout の 1 つの送り元の窓の最大 (dests) を置いて判定する。
func destEscalationObs(t *testing.T, dests float64) map[string]Observation {
	st := newStore(t)
	putDest(metricSeed{st, t}, "2026-10-21", "app", "192.0.2.200", dests, destAt(21, 1, 0), dests, nil)
	got, _ := evalDest(t, DestFanout{Config: destConfig("app")}, st)
	return got
}

// writeEscalationObs は write_repeat の 06 時 (n 件・異なる実パス paths) と、later が 0 でなければ 07 時 (同じ対象に later 件) を置いて判定する。
func writeEscalationObs(t *testing.T, n, paths, later float64) Observation {
	t.Helper()
	m := metricSeed{newStore(t), t}
	m.wrHistory(wrPay, 30)
	m.wrHour("user:300", wrPay, n, paths)
	if later > 0 {
		m.wrHourAt(wrDay, "07", "user:300", wrPay, later, 1)
	}
	got, _ := runWriteRepeat(t, m, writeRepeatCheck())
	return got[wrOne("user:300", wrPay)]
}
