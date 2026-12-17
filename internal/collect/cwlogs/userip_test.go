package cwlogs

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/CircleAround/arata/internal/record"
)

// 利用者の ID と IP の組を、保持の期限の無い metrics と raw に入れない (ADR 0131)。2 つの面から落とす:
//   - TestMetricNamesAreClassified: 日の値の名前を足したら、組を持つかどうかを必ず選ばせる
//   - checkUserIPKey: このパッケージのテストが出した日の値 (sinkRecorder) の key を、全部見る

var (
	metricConst = regexp.MustCompile(`(?m)^\s*(?:const )?(Metric[A-Z]\w*)\s*=\s*"([a-z0-9_]+)"`)
	userKeyPart = regexp.MustCompile(`^[a-z_]{1,32}:[A-Za-z0-9_-]{1,64}$`)
)

func TestMetricNamesAreClassified(t *testing.T) {
	var files []string
	for _, g := range []string{"*.go", "../../record/*.go", "../cloudtrail/*.go", "../account/*.go"} {
		m, err := filepath.Glob(g)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	defined := map[string]string{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range metricConst.FindAllStringSubmatch(string(b), -1) {
			defined[m[2]] = m[1]
		}
	}
	b, err := os.ReadFile("testdata/metrics_without_user_ip.txt")
	if err != nil {
		t.Fatal(err)
	}
	plain := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			plain[l] = true
		}
	}
	names := make([]string, 0, len(defined))
	for n := range defined {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if plain[n] == record.IsUserIPMetric(n) {
			t.Errorf("日の値 %s (%s) の分類が無い (か両方にある)。key に利用者の ID と IP (/24・/64 も) の両方が入るなら internal/record/userip.go の一覧に、"+
				"入らないなら testdata/metrics_without_user_ip.txt に足す (ADR 0131)", n, defined[n])
		}
	}
	for n := range plain {
		if defined[n] == "" {
			t.Errorf("testdata/metrics_without_user_ip.txt の %s は、もう無い日の値", n)
		}
	}
	for _, n := range record.UserIPMetrics() {
		if defined[n] == "" {
			t.Errorf("record.UserIPMetrics の %s は、もう無い日の値", n)
		}
	}
}

// checkUserIPKey は、組を持つ日の値の一覧に無い名前の key に、利用者 (<kind>:<id>) と IP か IP の範囲の両方があれば誤りを返す。
func checkUserIPKey(r record.Record) error {
	m, ok := r.(record.Metric)
	if !ok || record.IsUserIPMetric(m.Metric) {
		return nil
	}
	user, ip := false, false
	for _, p := range strings.Split(m.Key, "|") {
		_, aerr := netip.ParseAddr(p)
		_, perr := netip.ParsePrefix(p)
		switch {
		case aerr == nil || perr == nil || strings.HasPrefix(p, "relay:"):
			ip = true
		case userKeyPart.MatchString(p):
			user = true
		}
	}
	if user && ip {
		return fmt.Errorf("日の値 %s の key %q に利用者の ID と IP の両方がある。internal/record/userip.go の一覧に足す (ADR 0131)", m.Metric, m.Key)
	}
	return nil
}

func TestCheckUserIPKey(t *testing.T) {
	for _, c := range []struct {
		name, key string
		bad       bool
	}{
		{"new_metric", "user:42|198.51.100.7", true}, {"new_metric", "2001:db8::1|user:42", true}, {"new_metric", "user:42|use|198.51.100.0/24", true},
		{"new_metric", "user:42|relay:example/JP", true}, {"new_metric", "user:42|withdrawn", false}, {"new_metric", "198.51.100.7|form", false},
		{MetricMultiIPs, "user:42|198.51.100.7", false},
	} {
		if err := checkUserIPKey(record.Metric{Metric: c.name, Key: c.key}); (err != nil) != c.bad {
			t.Errorf("%s %s: %v", c.name, c.key, err)
		}
	}
}
