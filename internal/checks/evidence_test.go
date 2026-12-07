package checks

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	ai "github.com/CircleAround/arata/docs/ai"
)

func ev(sev Severity, sets map[string][]string, levels map[string]int64) Evidence {
	return Evidence{Sev: string(sev), Sets: sets, Levels: levels}
}

func TestEvidenceCovered(t *testing.T) {
	base := ev(High, map[string][]string{"sources": {"a", "b"}, "hours": {"h1"}}, map[string]int64{"passed": 1})
	cases := []struct {
		name string
		e    Evidence
		want bool
	}{
		{"同じ", base, true},
		{"集合が部分", ev(High, map[string][]string{"sources": {"a"}}, nil), true},
		{"軽い重大度", ev(Medium, map[string][]string{"sources": {"b"}}, map[string]int64{"passed": 0}), true},
		{"重い重大度", ev(Critical, map[string][]string{"sources": {"a"}}, nil), false},
		{"新しい送り元", ev(High, map[string][]string{"sources": {"a", "c"}}, nil), false},
		{"新しい集合の名前", ev(High, map[string][]string{"reasons": {"x"}}, nil), false},
		{"段が上がった", ev(High, nil, map[string]int64{"passed": 2}), false},
		{"前に無い段", ev(High, nil, map[string]int64{"through": 1}), false},
		{"空の集合は覆われる", ev(High, map[string][]string{"reasons": {}}, nil), true},
		{"切り詰めた証拠は覆われない", Evidence{Sev: "high", Truncated: true}, false},
	}
	for _, c := range cases {
		if got := c.e.CoveredBy(&base); got != c.want {
			t.Errorf("%s: CoveredBy = %v, want %v", c.name, got, c.want)
		}
	}
	if base.CoveredBy(nil) {
		t.Error("片付け済みの証拠が無い (nil) なら何も覆わない")
	}
}

func TestEvidenceUnionAndNew(t *testing.T) {
	a := ev(Medium, map[string][]string{"sources": {"b", "a"}}, map[string]int64{"through": 10})
	b := ev(High, map[string][]string{"sources": {"c"}, "hours": {"h2"}}, map[string]int64{"through": 5, "passed": 1})
	u := a.Union(b)
	want := ev(High, map[string][]string{"sources": {"a", "b", "c"}, "hours": {"h2"}}, map[string]int64{"through": 10, "passed": 1})
	if !reflect.DeepEqual(u, want) {
		t.Fatalf("Union = %+v, want %+v", u, want)
	}
	if !a.CoveredBy(&u) || !b.CoveredBy(&u) {
		t.Fatal("和は両方を覆う")
	}
	n := b.NewAgainst(&a)
	wantN := map[string]any{"severity": "high", "sets": map[string][]string{"sources": {"c"}, "hours": {"h2"}}, "levels": map[string]int64{"passed": 1}}
	if !reflect.DeepEqual(n, wantN) {
		t.Fatalf("NewAgainst = %#v, want %#v", n, wantN)
	}
}

func TestEvidenceJSONRoundTrip(t *testing.T) {
	e := ev(High, map[string][]string{"sources": {"b", "a", "a"}}, map[string]int64{"through": 3})
	s := e.String()
	if s != `{"sev":"high","sets":{"sources":["a","b"]},"levels":{"through":3}}` {
		t.Fatalf("String = %s (並びを固定し、重複を除く)", s)
	}
	got, ok := ParseEvidence(s)
	if !ok || got.String() != s {
		t.Fatalf("ParseEvidence(%s) = %+v, %v", s, got, ok)
	}
	if _, ok := ParseEvidence(""); ok {
		t.Fatal("空は証拠なし")
	}
	if _, ok := ParseEvidence("{"); ok {
		t.Fatal("壊れた JSON は証拠なし")
	}
}

func TestEvidenceTruncates(t *testing.T) {
	var many []string
	for i := 0; i < maxEvidenceMembers+5; i++ {
		many = append(many, strings.Repeat("x", 1)+string(rune('a'+i%26))+time.Unix(int64(i), 0).UTC().Format("150405"))
	}
	e := ev(Low, map[string][]string{"ips": many}, nil).normalize()
	if !e.Truncated || len(e.Sets["ips"]) != maxEvidenceMembers {
		t.Fatalf("上限を超えた集合は切り詰めて印を付ける: truncated=%v len=%d", e.Truncated, len(e.Sets["ips"]))
	}
}

func TestEvidenceOfDefaultAndSpecs(t *testing.T) {
	dates := []string{"2026-01-02"}
	// 既定: Fingerprint の部分 (重大度を除く) を位置ごとの集合に、data の last_time を through に、日を dates に
	o := Observation{Check: "root_usage", Key: "k", Severity: Critical, Fingerprint: fingerprint(Critical, map[string]bool{"192.0.2.1": true, "192.0.2.2": true}, true),
		Data: map[string]any{"last_time": "2026-01-02T03:04:05Z"}}
	e := EvidenceOf(o, dates)
	want := ev(Critical, map[string][]string{"fp1": {"192.0.2.1", "192.0.2.2"}, "fp2": {"true"}, "dates": {"2026-01-02"}},
		map[string]int64{"through": time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).Unix()})
	if !reflect.DeepEqual(e, want) {
		t.Fatalf("既定 = %+v, want %+v", e, want)
	}
	// first_time から last_time までの日は、窓の日より先に使う (窓の切り方に依らない)
	o.Data["first_time"] = "2026-01-01T23:00:00Z"
	if got := EvidenceOf(o, dates).Sets["dates"]; !reflect.DeepEqual(got, []string{"2026-01-01", "2026-01-02"}) {
		t.Fatalf("dates from records = %v", got)
	}
	delete(o.Data, "first_time")
	// data の date は窓の日より先に使う
	o.Data["date"] = "2026-01-01"
	if got := EvidenceOf(o, dates).Sets["dates"]; !reflect.DeepEqual(got, []string{"2026-01-01"}) {
		t.Fatalf("dates = %v", got)
	}

	// user_multi_source: 時・広い送り元 (中継をまとめたときは事業者)・理由
	um := Observation{Check: "user_multi_source", Severity: High, Fingerprint: fingerprint(High, nil, ""),
		Data: map[string]any{"date": "2026-01-02", "hour": "2026-01-02T05:00:00Z", "relay_sources": map[string]any{"relay-a": 2},
			"sources": []any{map[string]any{"wide": "198.51.100.0/24"}, map[string]any{"wide": "203.0.113.0/24", "relay": map[string]any{"provider": "relay-a"}}}}}
	got := EvidenceOf(um, dates)
	wantUM := ev(High, map[string][]string{"dates": {"2026-01-02"}, "hours": {"2026-01-02T05:00:00Z"}, "sources": {"198.51.100.0/24", "relay:relay-a"}}, nil)
	if !reflect.DeepEqual(got, wantUM) {
		t.Fatalf("user_multi_source = %+v, want %+v", got, wantUM)
	}

	// ecs_exec: 最後の記録の時刻と、成功の有無の段 (Fingerprint のセッションの要約は使わない)
	ex := Observation{Check: "ecs_exec", Severity: Medium, Fingerprint: "medium||true|false|digest",
		Data: map[string]any{"date": "2026-01-02", "last_time": "2026-01-02T03:00:00Z"}}
	gotEx := EvidenceOf(ex, dates)
	wantEx := ev(Medium, map[string][]string{"dates": {"2026-01-02"}}, map[string]int64{"through": time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC).Unix(), "succeeded": 1})
	if !reflect.DeepEqual(gotEx, wantEx) {
		t.Fatalf("ecs_exec = %+v, want %+v", gotEx, wantEx)
	}
	ex.Data["denied"] = true
	if EvidenceOf(ex, dates).Levels["succeeded"] != 0 {
		t.Fatal("すべて失敗は succeeded 0")
	}
}

// FuzzEvidence はストアから読み戻した data・Fingerprint (ログ由来の値を含む) と、ストアの証拠の文字列を解釈する箇所 (ADR 0103・0041)。
// 規則: パニックしない。証拠は自分に覆われ、和は両方を覆う。片付け済みの証拠が無い (nil) と何も覆わない。重い重大度は覆われない。
// 文字列にして読み直すと同じ文字列。集合の数・値の長さは上限を超えない。切り詰めた証拠は何にも覆われない。
func FuzzEvidence(f *testing.F) {
	f.Add("user_multi_source", "high||", `{"date":"2026-10-21","hour":"2026-10-21T03:00:00Z","sources":[{"wide":"198.51.100.0/24"},{"wide":"x","relay":{"provider":"r"}}],"relay_sources":{}}`, `{"sev":"high","sets":{"a":["b"]}}`)
	f.Add("ecs_exec", "medium||true|false|d", `{"last_time":"2026-10-21T03:00:00Z","denied":true}`, `{"sev":"low","levels":{"through":5}}`)
	f.Add("user_inactive_access", "high||R,X", `{"states":["s"],"signals":["R"],"passed":3.5,"first_ip":"192.0.2.1"}`, ``)
	f.Add("signup_burst", "high||true", `{"max_count":1e30,"min_count":0,"related_users":["u",1]}`, `{`)
	f.Add("root_usage", "critical|192.0.2.1|true", `{"last_time":"not-a-time"}`, `{"sev":"critical","truncated":true}`)
	f.Fuzz(func(t *testing.T, check, fp, data, stored string) {
		var d map[string]any
		_ = json.Unmarshal([]byte(data), &d)
		for _, sev := range []Severity{Low, High} {
			e := EvidenceOf(Observation{Check: check, Severity: sev, Fingerprint: fp, Data: d}, []string{"2026-10-21"})
			for _, l := range e.Sets {
				if len(l) > maxEvidenceMembers {
					t.Fatalf("集合の数が上限を超えた: %d", len(l))
				}
				for _, v := range l {
					if len(v) > maxEvidenceMemberLen || v == "" {
						t.Fatalf("集合の値の長さ: %q", v)
					}
				}
			}
			if e.Truncated {
				if e.CoveredBy(&e) {
					t.Fatal("切り詰めた証拠は覆われない")
				}
			} else if !e.CoveredBy(&e) {
				t.Fatalf("自分に覆われない: %s", e.String())
			}
			if e.CoveredBy(nil) {
				t.Fatal("nil は何も覆わない")
			}
			s := e.String()
			back, ok := ParseEvidence(s)
			if !ok || back.String() != s {
				t.Fatalf("読み直すと違う: %s → %s", s, back.String())
			}
			p, ok := ParseEvidence(stored)
			if !ok {
				continue
			}
			u := p.Union(e)
			if !u.Truncated && (!e.CoveredBy(&u) || !p.CoveredBy(&u)) {
				t.Fatalf("和が両方を覆わない: %s ∪ %s = %s", p.String(), s, u.String())
			}
			heavier := e
			heavier.Sev = string(Critical)
			if Severity(p.Sev).Rank() < Critical.Rank() && heavier.CoveredBy(&p) {
				t.Fatalf("重い重大度が覆われた: %s by %s", heavier.String(), p.String())
			}
			_ = e.NewAgainst(&p)
		}
	})
}

// playbook の「片付け」の節に、何が増えたら出直すか (証拠) の文がある (ADR 0103 の 8 節)。表のあるチェックは集合と段の名前を書き、
// event 型は片付けの後の新しい証拠だけで出直すこと、state 型は今までどおりであることを書く。
func TestEvidenceDocumentedInPlaybooks(t *testing.T) {
	reg := NewRegistry()
	for _, check := range TriageChecks() {
		body, ok := ai.Playbook(check)
		if !ok {
			t.Fatalf("%s: no playbook", check)
		}
		i := strings.Index(body, "\n## 片付け\n")
		if i < 0 {
			t.Fatalf("%s: no 片付け section", check)
		}
		sec := body[i:]
		if j := strings.Index(sec[1:], "\n## "); j >= 0 {
			sec = sec[:j+1]
		}
		if !strings.Contains(sec, "証拠 (ADR 0103): ") {
			t.Errorf("%s: 片付け に証拠の文が無い", check)
			continue
		}
		for _, n := range evidenceSpecs[check].names {
			if !strings.Contains(sec, "`"+n+"`") {
				t.Errorf("%s: 証拠の文に `%s` が無い", check, n)
			}
		}
		c, ok := reg.Get(check)
		if !ok {
			t.Fatalf("%s: not registered", check)
		}
		switch c.Mode() {
		case ModeState:
			if !strings.Contains(sec, "state 型なので今までどおり") {
				t.Errorf("%s: state 型の証拠の文", check)
			}
		default:
			if !strings.Contains(sec, "片付けた時点に無い証拠でだけ") {
				t.Errorf("%s: event 型の証拠の文", check)
			}
		}
	}
}

// trap_hit は data の集合 (当たった罠・種類・結果・利用者の ID) を証拠に写す (ADR 0106 の 6 節)。数は入れない。
func TestEvidenceOfTrapHit(t *testing.T) {
	o := Observation{Check: "trap_hit", Key: "ip|192.0.2.1|2026-10-21", Severity: Medium, Fingerprint: fingerprint(Medium, nil, false),
		Data: map[string]any{"date": "2026-10-21", "names": []string{"admin_login"}, "kinds": []string{"path"}, "results": []string{"record"},
			"ids": []string{"u-1", "u-2"}, "record": 3.0}}
	e := EvidenceOf(o, nil)
	want := map[string][]string{"dates": {"2026-10-21"}, "fp2": {"false"}, "names": {"admin_login"}, "kinds": {"path"}, "results": {"record"}, "ids": {"u-1", "u-2"}}
	if !reflect.DeepEqual(e.Sets, want) || len(e.Levels) != 0 {
		t.Fatalf("%s", e.String())
	}
	// 同じ日に別の利用者が当たれば覆われない。数だけが増えても覆われる
	o2 := o
	o2.Data = map[string]any{"date": "2026-10-21", "names": []string{"admin_login"}, "kinds": []string{"path"}, "results": []string{"record"}, "ids": []string{"u-1"}, "record": 9.0}
	if e2 := EvidenceOf(o2, nil); !e2.CoveredBy(&e) {
		t.Fatal("数の増加は覆われる")
	}
	o2.Data["ids"] = []string{"u-3"}
	if e2 := EvidenceOf(o2, nil); e2.CoveredBy(&e) {
		t.Fatal("新しい利用者は覆われない")
	}
}
