package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/report"
)

// coverage.formats の request_lines に、state の付いたリクエストと signup の行 (ADR 0098 の 1 節) の数を出す。
// アプリが actor の行に state= を付け、signup の行を出し始めたかを、report から確かめるため。値はすべて架空。

func TestRequestCoverageStatesAndSignups(t *testing.T) {
	h := newHarnessWith(t, activitySource, activityProfiles)
	ctx := context.Background()
	h.logs.On("as lines_total", userRows(
		userRow("900", "rl_kind_2", "1", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "900"),
		userRow("4", "rl_kind_2", "1", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "4", "user_state", "withdrawn"),
		userRow("2", "rl_kind_2", "1", "user_kind", "user", "rl_users", "1", "rl_user_lines", "1", "rl_kind_user", "2", "user_state", "locked"),
		userRow("3", "rl_signups", "1", "rl_signup_lines", "1", "signup_result", "success", "signup_via", "form"),
		userRow("1", "rl_signup_lines", "1", "signup_result", "bad value"),
	))
	e := h.open(t)
	r, err := e.Run(ctx, "sdaily")
	if err != nil {
		t.Fatal(err)
	}
	var fc *report.FormatCoverage
	for i := range r.Report.Coverage.Formats {
		if r.Report.Coverage.Formats[i].Source == "web" {
			fc = &r.Report.Coverage.Formats[i]
		}
	}
	if fc == nil || fc.Requests == nil || fc.Requests.Users == nil {
		t.Fatalf("%+v", r.Report.Coverage.Formats)
	}
	u := fc.Requests.Users
	if u.WithState == nil || *u.WithState != 6 || u.States["withdrawn"] != 4 || u.States["locked"] != 2 {
		t.Fatalf("users: %+v", u)
	}
	sg := fc.Requests.Signups
	if sg == nil || sg.Success != 3 || sg.Via["form"] != 3 || sg.Invalid != 1 {
		t.Fatalf("signups: %+v", sg)
	}
	md := r.Report.Markdown()
	for _, want := range []string{"有効でない利用者 (state) のリクエスト 6 (locked=2 withdrawn=4)", "登録 (signup): 成功 3 (form=3)"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
}
