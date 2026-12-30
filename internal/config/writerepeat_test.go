package config

import (
	"fmt"
	"strings"
	"testing"
)

// write_repeat (同じ書き込みの口のくり返し。ADR 0151) の設定。値はすべて架空。

func f64(v float64) *float64 { return &v }

func writeRepeatOK() WriteRepeat {
	w := WriteRepeat{Sources: []string{"app"}}
	w.applyDefaults()
	return w
}

func TestWriteRepeatDefaults(t *testing.T) {
	var zero WriteRepeat
	zero.applyDefaults()
	if zero.Enabled() || zero.Covers("app") {
		t.Fatal("sources を書かないのに動く (ADR 0014)")
	}
	if err := zero.validate(); err != nil {
		t.Fatalf("書かない設定が誤り: %v", err)
	}
	w := writeRepeatOK()
	if !w.Enabled() || !w.Covers("app") || w.Covers("web") {
		t.Fatal("sources の読みが違う")
	}
	if w.MinCount != DefaultWriteRepeatMinCount || w.HighCount != DefaultWriteRepeatHighCount || w.Factor != DefaultWriteRepeatFactor ||
		w.SubjectMin != DefaultWriteRepeatSubjectMin || w.MinSubjects != DefaultWriteRepeatMinSubjects || w.StoreMin != DefaultWriteRepeatStoreMin ||
		w.BaselineDays != DefaultWriteRepeatBaselineDays || w.MinBaselineDays != DefaultWriteRepeatMinBaselineDays {
		t.Fatalf("既定値が違う: %+v", w)
	}
	// 「平常帯の 10 倍以上で high」は既定で有効、0 で切れる。散った形の線も 0 で切れる
	if w.HighBandFactor() != DefaultWriteRepeatHighFactor || w.Scatter() != DefaultWriteRepeatScatterRatio {
		t.Fatalf("high_factor %v, scatter_ratio %v", w.HighBandFactor(), w.Scatter())
	}
	w.HighFactor, w.ScatterRatio = f64(0), f64(0)
	if err := w.validate(); err != nil || w.HighBandFactor() != 0 || w.Scatter() != 0 {
		t.Fatalf("0 で切れない: %v", err)
	}
}

func TestWriteRepeatValidate(t *testing.T) {
	n := 5
	for name, tc := range map[string]struct {
		mod  func(*WriteRepeat)
		want string
	}{
		"ok":            {func(*WriteRepeat) {}, ""},
		"min_count":     {func(w *WriteRepeat) { w.MinCount = -1 }, "min_count"},
		"high_count":    {func(w *WriteRepeat) { w.HighCount = 50 }, "high_count"},
		"factor":        {func(w *WriteRepeat) { w.Factor = -1 }, "factor"},
		"high_factor":   {func(w *WriteRepeat) { w.HighFactor = f64(2) }, "high_factor"},
		"scatter":       {func(w *WriteRepeat) { w.ScatterRatio = f64(0.5) }, "scatter_ratio"},
		"baseline":      {func(w *WriteRepeat) { w.BaselineDays = MaxWriteRepeatBaselineDays + 1 }, "baseline_days"},
		"min_baseline":  {func(w *WriteRepeat) { w.MinBaselineDays = 20 }, "min_baseline_days"},
		"store_min":     {func(w *WriteRepeat) { w.StoreMin = 50 }, "store_min"},
		"sources twice": {func(w *WriteRepeat) { w.Sources = []string{"app", "app"} }, "twice"},
		"override ok": {func(w *WriteRepeat) {
			w.Overrides = []WriteRepeatOverride{{Path: "/orders/:id/cancel", Methods: []string{"POST"}, MinCount: f64(500), HighCount: f64(900)}}
		}, ""},
		"override exclude": {func(w *WriteRepeat) { w.Overrides = []WriteRepeatOverride{{Path: "/api/**", Exclude: true}} }, ""},
		"override empty":   {func(w *WriteRepeat) { w.Overrides = []WriteRepeatOverride{{Path: "/orders"}} }, "nothing to change"},
		"override both": {func(w *WriteRepeat) {
			w.Overrides = []WriteRepeatOverride{{Path: "/orders", Exclude: true, MinCount: f64(5)}}
		}, "exclude"},
		"override path": {func(w *WriteRepeat) { w.Overrides = []WriteRepeatOverride{{Path: "orders", Exclude: true}} }, "path"},
		"override method": {func(w *WriteRepeat) {
			w.Overrides = []WriteRepeatOverride{{Path: "/orders", Methods: []string{"GET"}, Exclude: true}}
		}, "methods"},
		"override high":     {func(w *WriteRepeat) { w.Overrides = []WriteRepeatOverride{{Path: "/orders", MinCount: f64(500)}} }, "high_count"},
		"override subjects": {func(w *WriteRepeat) { w.Overrides = []WriteRepeatOverride{{Path: "/orders", MinSubjects: &n}} }, ""},
		"override too low": {func(w *WriteRepeat) {
			w.Overrides = []WriteRepeatOverride{{Path: "/orders", MinCount: f64(5), HighCount: f64(50)}}
		}, "store_min"},
		"exempt ok": {func(w *WriteRepeat) {
			w.ExemptUsers = []WriteRepeatExempt{{User: "user:42", Reason: "連携のアカウント", Expires: "2027-03-31"}}
		}, ""},
		"exempt no reason":  {func(w *WriteRepeat) { w.ExemptUsers = []WriteRepeatExempt{{User: "user:42", Expires: "2027-03-31"}} }, "reason"},
		"exempt no expires": {func(w *WriteRepeat) { w.ExemptUsers = []WriteRepeatExempt{{User: "user:42", Reason: "x"}} }, "expires"},
		"exempt bad expires": {func(w *WriteRepeat) {
			w.ExemptUsers = []WriteRepeatExempt{{User: "user:42", Reason: "x", Expires: "2027/03/31"}}
		}, "expires"},
		"exempt bad user": {func(w *WriteRepeat) {
			w.ExemptUsers = []WriteRepeatExempt{{User: "42", Reason: "x", Expires: "2027-03-31"}}
		}, "user"},
		"exempt twice": {func(w *WriteRepeat) {
			w.ExemptUsers = []WriteRepeatExempt{{User: "user:42", Reason: "x", Expires: "2027-03-31"}, {User: "user:42", Reason: "y", Expires: "2027-03-31"}}
		}, "already"},
	} {
		w := writeRepeatOK()
		tc.mod(&w)
		err := w.validate()
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: err %v, want %q", name, err, tc.want)
		}
	}
}

// 利用者の除外は、期限の日の終わり (UTC) まで効く。過ぎたら、また数える。
func TestWriteRepeatExempt(t *testing.T) {
	w := writeRepeatOK()
	w.ExemptUsers = []WriteRepeatExempt{{User: "user:42", Reason: "連携", Expires: "2027-03-31"}}
	for date, want := range map[string]bool{"2027-03-30": true, "2027-03-31": true, "2027-04-01": false} {
		if got := w.Exempt("user:42", date); got != want {
			t.Errorf("%s: %v, want %v", date, got, want)
		}
	}
	if w.Exempt("user:43", "2027-03-01") || w.Exempt("admin:42", "2027-03-01") {
		t.Error("書いていない利用者を除いた")
	}
}

// 口の上書きは、設定の順で最初に当たったもの。パスの glob は、口の形 (数字を落とし、ID を :id にしたもの) に当てる。
func TestWriteRepeatOverrideMatch(t *testing.T) {
	w := writeRepeatOK()
	w.Overrides = []WriteRepeatOverride{
		{Path: "/api/v1/orders/:id/cancel", Methods: []string{"POST"}, MinCount: f64(500), HighCount: f64(900)},
		{Path: "/api/**", Exclude: true},
		{Path: "/items/*", MinCount: f64(200), HighCount: f64(400)},
	}
	for _, tc := range []struct {
		endpoint string
		index    int
	}{
		{"POST /api/v/orders/:id/cancel", 0}, // 設定に書いた /api/v1 の数字は、口と同じに落として比べる
		{"DELETE /api/v/orders/:id/cancel", 1},
		{"POST /api/v/anything/deep/below", 1},
		{"PUT /items/:id", 2},
		{"PUT /items/:id/tags", -1},
		{"POST /orders", -1},
		{"POST", -1}, {"", -1}, {"POST orders", -1},
	} {
		o, ok := w.Override(tc.endpoint)
		got := -1
		for i := range w.Overrides {
			if ok && o.Path == w.Overrides[i].Path {
				got = i
			}
		}
		if got != tc.index {
			t.Errorf("%q: 上書き %d, want %d", tc.endpoint, got, tc.index)
		}
	}
	if got := w.CandidateMin(); got != DefaultWriteRepeatSubjectMin {
		t.Fatalf("候補の下限 %v", got)
	}
	w.SubjectMin = 400
	if got := w.CandidateMin(); got != 100 {
		t.Fatalf("候補の下限 %v (min_count の最小)", got)
	}
}

func FuzzWriteRepeatOverride(f *testing.F) {
	f.Add("/api/**", "POST /api/v/orders/:id")
	f.Add("/**/**/**/*", "DELETE /a/b/c/d/e/f")
	f.Add("/items/:id", "PUT /items/:x")
	f.Fuzz(func(t *testing.T, glob, endpoint string) {
		w := writeRepeatOK()
		w.Overrides = []WriteRepeatOverride{{Path: glob, Exclude: true}}
		if w.validate() != nil {
			return
		}
		// 守る規則: 口の形でない値 (メソッドとパスに分かれない、/ で始まらない) には当てない。** だけの glob はどの口にも当たる
		_, ok := w.Override(endpoint)
		method, path, cut := strings.Cut(endpoint, " ")
		if ok && (!cut || method == "" || !strings.HasPrefix(path, "/")) {
			t.Fatalf("口でない値 %q に当たった", endpoint)
		}
		if glob == "/**" && cut && method != "" && strings.HasPrefix(path, "/") && !ok {
			t.Fatalf("/** が %q に当たらない", endpoint)
		}
	})
}

// 「書かない」と「0 を書く」を分けるポインターの値は、パラメータの一覧 (arata profiles) に指す値で出る (アドレスを出さない)。
func TestWriteRepeatParamsShowValues(t *testing.T) {
	got := map[string]any{}
	for _, p := range DefaultChecks().Params() {
		if p.Check == "write_repeat" {
			got[p.Key] = p.Value
		}
	}
	if got["high_factor"] != DefaultWriteRepeatHighFactor || got["scatter_ratio"] != DefaultWriteRepeatScatterRatio {
		t.Fatalf("high_factor %v (%T) scatter_ratio %v (%T)", got["high_factor"], got["high_factor"], got["scatter_ratio"], got["scatter_ratio"])
	}
}

// 設定ファイルから読む: A を流すソースだけに書ける。口の上書きは導入の日から使うので 10 個以上書ける。集計条件は overrides (プロファイル) で変えられない。
func TestWriteRepeatLoad(t *testing.T) {
	src := loginSources(loginUserRegex)
	var ovs []string
	for i := 0; i < 12; i++ {
		ovs = append(ovs, fmt.Sprintf("      - { path: '/api/v1/items%d/:id/**', methods: [POST, DELETE], min_count: 500, high_count: 900, min_subjects: 5 }\n", i))
	}
	body := "  write_repeat:\n    sources: [app]\n    high_factor: 0\n    exempt_users: [{ user: 'user:42', reason: 'sync', expires: '2027-03-31' }]\n    overrides:\n" + strings.Join(ovs, "")
	cfg, err := Load(write(t, src+watchBase+body))
	if err != nil {
		t.Fatal(err)
	}
	w := cfg.Checks.WriteRepeat
	if !w.Enabled() || fmt.Sprint(cfg.WriteRepeatSources()) != "[app]" || len(w.Overrides) != 12 || w.HighBandFactor() != 0 || w.Scatter() != DefaultWriteRepeatScatterRatio || w.MinCount != DefaultWriteRepeatMinCount {
		t.Fatalf("%+v", w)
	}
	if o, ok := w.Override("DELETE /api/v/items/:id/seats"); !ok || w.MinCountOf(o) != 500 || w.HighCountOf(o) != 900 || w.MinSubjectsOf(o) != 5 {
		t.Fatalf("上書きが当たらない: %+v %v", o, ok)
	}
	if _, ok := w.Override("PUT /api/v/items/:id/seats"); ok {
		t.Fatal("メソッドの違う口に当たった")
	}
	// user_state を取り出さないソースは、A を流すチェック (user_multi_source など) の検証が先に止める
	one := "  write_repeat: { sources: [app] }\n"
	for _, x := range []struct{ name, src, checks, want string }{
		{"A を流すソースが無い", src, one, "user_inactive_access.sources"},
		{"signup の行だけで A を流す設定", src, "  signup_burst: { sources: [] }\n" + one, "user_inactive_access.sources"},
		{"定義の無いソース", src, watchBase + "  write_repeat: { sources: [nope] }\n", "not defined"},
		{"期限の無い除外", src, watchBase + "  write_repeat: { sources: [app], exempt_users: [{ user: 'user:42', reason: 'sync' }] }\n", "expires"},
		{"理由の無い除外", src, watchBase + "  write_repeat: { sources: [app], exempt_users: [{ user: 'user:42', expires: '2027-03-31' }] }\n", "reason"},
		{"知らないメソッド", src, watchBase + "  write_repeat: { sources: [app], overrides: [{ path: '/a', methods: [GET], exclude: true }] }\n", "methods"},
		{"sources が空でも値は確かめる", src, "  write_repeat: { min_count: -1 }\n", "min_count"},
		{"当たりえない上書き (数字の区間)", src, watchBase + "  write_repeat: { sources: [app], overrides: [{ path: '/orders/123/pay', exclude: true }] }\n", "never match"},
		{"当たりえない上書き (伏せられる区間)", src, watchBase + "  write_repeat: { sources: [app], overrides: [{ path: '/a/bulk-update-shipping-notes-now', exclude: true }] }\n", "never match"},
	} {
		if _, err := Load(write(t, x.src+x.checks)); err == nil || !strings.Contains(err.Error(), x.want) || !strings.Contains(err.Error(), "write_repeat") {
			t.Errorf("%s: got %v, want error containing %q", x.name, err, x.want)
		}
	}
	// 集計条件 (sources・subject_min・store_min・exempt_users) は、日の値の形を決めるのでプロファイルの overrides では変えられない。線は変えられる
	over := func(s string) string {
		return strings.Replace(src, "checks: [", "overrides: { write_repeat: "+s+" }\n    checks: [", 1) + watchBase + one
	}
	if _, err := Load(write(t, over("{ subject_min: 5 }"))); err == nil || !strings.Contains(err.Error(), "write_repeat.subject_min") {
		t.Fatalf("overrides の subject_min: %v", err)
	}
	cfg, err = Load(write(t, over("{ min_count: 50, scatter_ratio: 0 }")))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range cfg.ProfileNames() {
		w := cfg.ChecksFor(p).WriteRepeat
		if strings.Contains(src, p+":\n    overrides") && (w.MinCount != 50 || w.Scatter() != 0) {
			t.Fatalf("%s: %+v", p, w)
		}
	}
}

// 当たりえない overrides は誤りにする (ADR 0151 の追記): path の区間が、口の形にしたときに別の文字になる (伏せられる、:id になる) なら、
// その上書きは黙って当たらない。大きな口が鳴り続けるか、狙った線で見ていないことに誰も気づけない。名前はすべて架空。
func TestWriteRepeatOverrideUnmatchable(t *testing.T) {
	check := func(path string) error {
		w := writeRepeatOK()
		w.Overrides = []WriteRepeatOverride{{Path: path, Exclude: true}}
		return w.validate()
	}
	const long = "confirm_monthly_report_export_settings_change" // 45 文字
	for _, path := range []string{"/", "/orders", "/api/v1/orders/:id/pay", "/orders/*/pay", "/api/**", "/orders/:x/pay", "/admin/bulk_update_shipping_notes", "/admin/" + long + "/**",
		"/a.b/c~d/e-f", "/v2"} {
		if err := check(path); err != nil {
			t.Errorf("%q: %v", path, err)
		}
	}
	for path, want := range map[string]string{
		"/orders/123/pay": `"123"`, // 数字だけの区間は :id になる
		"/orders/":        `""`,    // 末尾の / も :id になる
		"/orders//pay":    `""`,    //
		"/orders/3f2a9c1e-7b4d-4e8a-9f10-0123456789ab": `:id`, // UUID
		"/files/deadbeefcafe":                          `:id`, // 長い 16 進
		"/users/a@b/invite":                            `:x`,  // パスに使わない文字
		"/items*":                                      `:x`,  // * は区間の全体にだけ書ける
		"/orders/:ID":                                  `:x`,  //
		"/a/" + strings.Repeat("longword", 4):          `:x`,  // 長い 1 語は伏せられる
		"/a/Bulk_Update_Shipping_Notes_Now":            `:x`,  // 大文字の混ざる長い値
		"/a/bulk-update-shipping-notes-now":            `:x`,  // 長い - つなぎ
		"/a/b/c/d/e/f/g/h/i/j/k/l/m":                   "12",  // 12 区間より深い所は … にまとまる
	} {
		err := check(path)
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "overrides[0]") || !strings.Contains(err.Error(), "never match") {
			t.Errorf("%q: got %v, want error containing %s", path, err, want)
		}
	}
	// 書ける path は、その名前の口に当たる (数字は落として比べる)
	w := writeRepeatOK()
	lo, hi := 500.0, 900.0
	w.Overrides = []WriteRepeatOverride{{Path: "/admin/v2/" + long, Methods: []string{"POST"}, MinCount: &lo, HighCount: &hi}}
	if err := w.validate(); err != nil {
		t.Fatal(err)
	}
	if o, ok := w.Override("POST /admin/v/" + long); !ok || w.MinCountOf(o) != 500 {
		t.Fatalf("長い名前の上書きが当たらない: %+v %v", o, ok)
	}
	if _, ok := w.Override("POST /admin/v/confirm_monthly_report_export_settings_cancel"); ok {
		t.Fatal("別の名前の口に当たった")
	}
}
