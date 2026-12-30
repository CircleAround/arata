package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 数える単位 (write_repeat・long_activity の subjects。ADR 0154) と、利用者を読まないソースの設定。値はすべて架空。

// noUserSources は、利用者を読まない request_lines のソース app (request.user_id などを書かない) の設定。yields は "" か yields の行。
func noUserSources(yields string) string {
	return strings.Replace(loginSources(""), "    yields: http_user\n", yields, 1)
}

const (
	onlyWrites  = "    yields: http_user_activity\n"
	subjectDefs = "  cart: [{ methods: [POST], paths: [/carts] }]\n  hook: [{ methods: [POST], paths: [/hooks/pay] }]\n"
)

// defsFor は、checks の文が引く口だけの定義 (どこからも使われない口は誤りなので)。
func defsFor(checks string) string {
	var defs string
	for _, d := range strings.SplitAfter(subjectDefs, "\n") {
		if name := strings.TrimSpace(strings.Split(d, ":")[0]); name != "" && (strings.Contains(checks, "use: "+name) || strings.Contains(checks, "["+name+"]")) {
			defs += d
		}
	}
	return eps(defs)
}

func TestWriteSubjectsDefault(t *testing.T) {
	cfg, err := Load(write(t, loginSources(loginUserRegex)+watchBase+"  write_repeat: { sources: [app] }\n"))
	if err != nil {
		t.Fatal(err)
	}
	w, l := cfg.Checks.WriteRepeat, cfg.Checks.LongActivity
	// 書かなければ利用者だけ (今までと同じ)
	if fmt.Sprint(w.Subjects, l.Subjects, w.SubjectUnits()) != "[user] [user] [user]" || w.Uses(WriteSubjectIP) || l.Uses(WriteSubjectIP) ||
		!w.Counts(WriteSubjectUser, "POST /carts") || w.Counts(WriteSubjectIP, "POST /carts") {
		t.Fatalf("既定: %v %v", w.Subjects, l.Subjects)
	}
	for _, src := range cfg.Sources {
		if cfg.Checks.WriteIPSource(src) {
			t.Fatalf("%s: 送り元の単位を選んでいないのに write_ip を流す", src.ID)
		}
	}
}

func TestWriteSubjectsRows(t *testing.T) {
	body := "  write_repeat:\n    sources: [app]\n    endpoints:\n      - { use: hook, exclude: true }\n      - { use: cart, subjects: [ip] }\n"
	cfg, err := Load(write(t, eps(subjectDefs)+loginSources(loginUserRegex)+watchBase+body))
	if err != nil {
		t.Fatal(err)
	}
	w := cfg.Checks.WriteRepeat
	// 行にだけ ip があっても、送り元の単位を使う。数えるのは ip を選んだ口だけで、除外した口はどの単位でも数えない
	if fmt.Sprint(w.SubjectUnits()) != "[user ip]" || !w.Counts(WriteSubjectIP, "POST /carts") || w.Counts(WriteSubjectUser, "POST /carts") ||
		w.Counts(WriteSubjectIP, "POST /orders") || !w.Counts(WriteSubjectUser, "POST /orders") ||
		w.Counts(WriteSubjectIP, "POST /hooks/pay") || w.Counts(WriteSubjectUser, "POST /hooks/pay") {
		t.Fatalf("行の subjects: %+v", w.Overrides)
	}
	for name, tc := range map[string]struct{ checks, want string }{
		"知らない値":           {"  write_repeat: { sources: [app], subjects: [host] }\n", `"host" must be one of user, ip`},
		"同じ値が 2 つ":        {"  write_repeat: { sources: [app], subjects: [ip, ip] }\n", "listed twice"},
		"空":               {"  write_repeat: { sources: [app], subjects: [] }\n", "must list user, ip or both"},
		"行の知らない値":         {"  write_repeat: { sources: [app], endpoints: [{ use: cart, subjects: [host] }] }\n", `"host" must be one of user, ip`},
		"除外と subjects":    {"  write_repeat: { sources: [app], endpoints: [{ use: cart, exclude: true, subjects: [ip] }] }\n", "exclude cannot be written with"},
		"long の知らない値":     {"  long_activity: { subjects: [host] }\n", `"host" must be one of user, ip`},
		"long の行は除外だけ":    {"  long_activity: { subjects: [user, ip], endpoints: [{ use: cart }] }\n", "can only exclude an endpoint"},
		"long の行に線":       {"  long_activity: { subjects: [user, ip], endpoints: [{ use: cart, min_count: 5 }] }\n", `"min_count" cannot be written in this check's row (it accepts use, exclude)`},
		"long の行は ip にだけ": {"  long_activity: { endpoints: [{ use: cart, exclude: true }] }\n", "apply to the ip subject only"},
	} {
		if _, err := Load(write(t, defsFor(tc.checks)+loginSources(loginUserRegex)+watchBase+tc.checks)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
	// long_activity: 送り元の単位で数えない口 (利用者の単位には効かない)
	cfg, err = Load(write(t, eps(subjectDefs+watchDefs)+loginSources(loginUserRegex)+watchAfter+"  long_activity: { sources: [app], subjects: [user, ip], endpoints: [{ use: hook, exclude: true }] }\n  write_repeat: { sources: [app], endpoints: [cart] }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if l := cfg.Checks.LongActivity; !l.Excluded("POST /hooks/pay") || l.Excluded("GET /hooks/pay") || l.Excluded("POST /carts") || !l.Uses(WriteSubjectIP) || !l.Uses(WriteSubjectUser) {
		t.Fatalf("long_activity の除外: %+v", l.Excludes)
	}
}

// 利用者を読まないソース (ADR 0154 の (b)): 送り元の単位だけ。yields: http_user_activity なら、番号の無い書き込みの集計だけを出す。
func TestWriteSubjectsNoUserSource(t *testing.T) {
	ip := "  write_repeat: { sources: [app], subjects: [ip] }\n  long_activity: { sources: [app], subjects: [ip], endpoints: [{ use: hook, exclude: true }] }\n"
	for _, yields := range []string{"", onlyWrites} {
		// 同じロググループを format: text のソース (log_hygiene 用) でも読める
		text := "  log_hygiene: { sources: [applog] }\n"
		body := strings.Replace(noUserSources(yields), "  - id: app\n", "  - { id: applog, kind: cloudwatch-logs, log_group: prod-app, format: text }\n  - id: app\n", 1)
		cfg, err := Load(write(t, defsFor(ip)+body+ip+text+"  source_volume_drop: { sources: all }\n"))
		if err != nil {
			t.Fatalf("yields %q: %v", yields, err)
		}
		var app Source
		for _, s := range cfg.Sources {
			if s.ID == "app" {
				app = s
			}
		}
		want := YieldsHTTPAccess
		if yields != "" {
			want = YieldsHTTPUserActivity
		}
		if !app.ReadsNoUser() || app.Yields != want || !cfg.Checks.WriteIPSource(app) || len(cfg.WriteRepeatSources()) != 0 || len(cfg.LongActivitySources()) != 0 {
			t.Fatalf("yields %q: %+v", yields, app)
		}
		// ソースを自動で拾う検査 (量の急落) は、今までどおりこのソースも見る (CloudWatch の値を読む。Insights のクエリは足さない)
		if v := cfg.Checks.SourceVolumeDrop; !v.Covers("app") || !v.Covers("applog") {
			t.Fatalf("source_volume_drop: %v", v.Sources)
		}
	}
	for name, tc := range map[string]struct{ src, checks, want string }{
		"user を書いた":         {noUserSources(onlyWrites), "  write_repeat: { sources: [app] }\n", "does not read users"},
		"user と ip":         {noUserSources(""), "  write_repeat: { sources: [app], subjects: [user, ip] }\n", "does not read users"},
		"行に user":           {noUserSources(""), "  write_repeat: { sources: [app], subjects: [ip], endpoints: [{ use: cart, subjects: [user, ip] }] }\n", "does not read users"},
		"long に user":       {noUserSources(""), "  long_activity: { sources: [app] }\n", "does not read users"},
		"利用者を読むソースに yields": {strings.Replace(loginSources(loginUserRegex), "yields: http_user\n", "yields: http_user_activity\n", 1), watchBase, "yields http_user_activity is for a request_lines source without"},
		"ほかの形式に yields":     {strings.Replace(noUserSources(""), "format: wafv2,", "format: wafv2, yields: http_user_activity,", 1), "", "http_user_activity"},
		"知らない yields":       {noUserSources("    yields: http_write\n"), "", "http_write"},
		"利用者を読むが A の無いソース":  {loginSources(loginUserRegex), "  write_repeat: { sources: [app], subjects: [ip] }\n", "user_inactive_access.sources"},
	} {
		if _, err := Load(write(t, defsFor(tc.checks)+tc.src+tc.checks)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
}

// 数える単位と口の行は、利用者のファイルから読む値 (ADR 0041)。読み込みが通した設定は、次の規則を守る:
// 単位は user・ip だけで空でも重なりでもない / 除外の行は単位を持たない / long_activity の行は除外だけで、ip を選んだときだけ /
// 送り元で数える口は、除外していず、ip を選んだ口だけ。
func FuzzWriteSubjects(f *testing.F) {
	f.Add("[user, ip]", "[{ use: hook, exclude: true }, { use: cart, subjects: [ip], min_count: 50 }]", "[ip]", "[{ use: hook, exclude: true }]")
	f.Add("[ip]", "[cart]", "[user]", "[]")
	f.Add("[]", "[{ use: cart, subjects: [] }]", "[ip, ip]", "[cart]")
	f.Add("[host]", "[{ use: cart, exclude: true, subjects: [ip] }]", "user", "[{ use: hook }]")
	f.Add("~", "[{ use: [cart, hook], subjects: [user, ip] }]", "[user, ip]", "[{ use: [cart, hook], exclude: true }]")
	f.Fuzz(func(t *testing.T, subjects, rows, longSubjects, longRows string) {
		if len(subjects)+len(rows)+len(longSubjects)+len(longRows) > 2000 || strings.ContainsAny(subjects+rows+longSubjects+longRows, "\n\r") {
			return
		}
		body := eps(subjectDefs) + loginSources(loginUserRegex) + watchBase +
			"  write_repeat: { sources: [app], subjects: " + subjects + ", endpoints: " + rows + " }\n" +
			"  long_activity: { subjects: " + longSubjects + ", endpoints: " + longRows + " }\n"
		path := filepath.Join(t.TempDir(), "arata.yaml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			return
		}
		valid := func(where string, l []string) {
			if validateSubjects(where, l) != nil {
				t.Fatalf("%s: 読み込みが通した単位が規則に合わない: %q", where, l)
			}
		}
		w, l := cfg.Checks.WriteRepeat, cfg.Checks.LongActivity
		valid("write_repeat.subjects", w.Subjects)
		valid("long_activity.subjects", l.Subjects)
		for _, o := range w.Overrides {
			if o.Subjects != nil {
				valid("row", o.Subjects)
			}
			if o.Exclude && o.Subjects != nil {
				t.Fatalf("除外の行が単位を持つ: %+v", o)
			}
		}
		for _, o := range l.Excludes {
			if !o.Exclude || o.Subjects != nil || o.MinCount != nil || o.HighCount != nil || o.MinSubjects != nil {
				t.Fatalf("long_activity の行が除外だけでない: %+v", o)
			}
		}
		if len(l.Excludes) > 0 && !l.Uses(WriteSubjectIP) {
			t.Fatalf("ip を選んでいないのに、long_activity の行が通った: %q", longRows)
		}
		for _, ep := range []string{"POST /carts", "POST /hooks/pay", "POST /other"} {
			o, _ := w.Override(ep)
			if w.Counts(WriteSubjectIP, ep) && (o.Exclude || !containsString(w.SubjectsOf(o), WriteSubjectIP)) {
				t.Fatalf("%s: 除外したか ip を選んでいない口を、送り元で数える", ep)
			}
			if w.Counts(WriteSubjectIP, ep) && !w.Uses(WriteSubjectIP) {
				t.Fatalf("%s: 送り元で数える口があるのに、番号の無い行を集めない", ep)
			}
		}
	})
}
