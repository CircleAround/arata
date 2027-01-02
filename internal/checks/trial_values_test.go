package checks

import (
	"encoding/json"
	"math"
	"reflect"
	"testing"
)

// 試しの行に写す数 (#437): 表に書いた項目の、有限の数だけ。
func TestTrialValues(t *testing.T) {
	surge := func(data map[string]any) Observation { return Observation{Check: actionSurgeName, Data: data} }
	for name, x := range map[string]struct {
		o    Observation
		want map[string]float64
	}{
		"全部": {surge(map[string]any{"users_min": 7, "users_max": 9, "line": int64(3), "day_peak_users": 8.0, "baseline": map[string]any{"days": 14, "max_users": 2.0, "over_days": 1},
			"users": []string{"user:42"}, "source": "app", "min_users": 3, "window_start": "2026-10-21T00:00:00Z"}),
			map[string]float64{"users_min": 7, "users_max": 9, "line": 3, "day_peak_users": 8, "baseline_max_users": 2, "baseline_days": 14}},
		"平常帯が無い": {surge(map[string]any{"users_min": 7, "baseline": map[string]any{"days": 0, "none": true}}), map[string]float64{"users_min": 7, "baseline_days": 0}},
		"数でない値":  {surge(map[string]any{"users_min": "user:42", "users_max": true, "line": []int{3}, "day_peak_users": nil, "baseline": "203.0.113.5"}), nil},
		"有限でない数": {surge(map[string]any{"users_min": math.NaN(), "users_max": math.Inf(1), "line": 3}), map[string]float64{"line": 3}},
		"支払い":    {Observation{Check: paymentProbeName, Data: map[string]any{"count_min": 4.0, "count_max": 6.0, "line": 4.0, "user": "user:42", "completed_requests": 1.0}}, map[string]float64{"count_min": 4, "count_max": 6, "line": 4}},
		"ID の数日の窓": {Observation{Check: userIDEnumerationName, Data: map[string]any{"templates": []map[string]any{
			{"template": "/orders/:id", "ids": 30.0, "app_band": 0.0, "window": map[string]any{"sum": 180.0, "app_band": 120.0, "user_band": 60.0}}, {"ids": 9.0}}}},
			map[string]float64{"ids": 30, "window_sum": 180, "window_app_band": 120, "window_user_band": 60}},
		"ID の平常帯が 0": {Observation{Check: userIDEnumerationName, Data: map[string]any{"templates": []map[string]any{{"ids": 60.0, "app_band": 0.0, "user_band": 0.0}}}},
			map[string]float64{"ids": 60, "app_band": 0, "user_band": 0}},
		"型が無い":       {Observation{Check: userIDEnumerationName, Data: map[string]any{"templates": []map[string]any{}}}, nil},
		"時が無い":       {Observation{Check: userWatchName, Data: map[string]any{"by_hour": map[string]watchHour{}, "max_requests": 3}}, map[string]float64{"line": 3}},
		"写さないと書いた検査": {Observation{Check: writeRepeatName, Data: map[string]any{"line": 3, "count": 9}}, nil},
		"表に無い検査":     {Observation{Check: "no_such_check", Data: map[string]any{"line": 3}}, nil},
		"data が無い":   {surge(nil), nil},
	} {
		got := TrialValues(x.o)
		if !reflect.DeepEqual(got, x.want) {
			t.Errorf("%s: %v (期待 %v)", name, got, x.want)
		}
		if _, err := json.Marshal(got); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// 試しにできる検査 (event 型) は、全部を表に書く。写す数が無い検査も、無いと書く (書き忘れと見分ける)。
func TestTrialValuesCoversEveryCheck(t *testing.T) {
	r := NewRegistry()
	for _, n := range r.Names() {
		c, _ := r.Get(n)
		if _, ok := trialValues[n]; ok != (c.Mode() == ModeEvent) {
			t.Errorf("%s (%s): 表に在るか %v。試しの検査の報告に写す数を trialValues に書く。写さないなら nil と書く", n, c.Mode(), ok)
		}
	}
	for n := range trialValues {
		if _, ok := r.Get(n); !ok {
			t.Errorf("%s: 無い検査が表に在る", n)
		}
	}
}

// wantTrial は、検査が実際に出した観測から、want のとおりの数だけが写ることを確かめる。
func wantTrial(t *testing.T, o Observation, want map[string]float64) {
	t.Helper()
	if got := TrialValues(o); !reflect.DeepEqual(got, want) {
		t.Errorf("%s: %v (期待 %v)", o.Key, got, want)
	}
}
