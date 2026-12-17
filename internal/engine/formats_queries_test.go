package engine

import (
	"reflect"
	"testing"

	"github.com/CircleAround/arata/internal/report"
)

// init は日ごとの結果を、クエリの名前ごとに足す (元の値は変えない)。
func TestAddQueryCoverage(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	a := []report.QueryCoverage{{Query: "waf_blocks", Runs: 1, RangeMinutes: 60, BytesScanned: 10, Seconds: 1.5, TruncatedMinutes: 60, TruncatedHours: 1, RecordsMatched: f(5), RecordsKept: f(4)}}
	b := []report.QueryCoverage{{Query: "waf_blocks", Runs: 2, RangeMinutes: 120, RereadMinutes: 60, BytesScanned: 20, Seconds: 2, LimitRetries: 1, RecordsMatched: f(6), RecordsKept: f(6)},
		{Query: "waf_ip_rate", Runs: 1}}
	got := addQueryCoverage(a, b)
	want := []report.QueryCoverage{{Query: "waf_blocks", Runs: 3, RangeMinutes: 180, RereadMinutes: 60, BytesScanned: 30, Seconds: 3.5, LimitRetries: 1,
		TruncatedMinutes: 60, TruncatedHours: 1, RecordsMatched: f(11), RecordsKept: f(10)}, {Query: "waf_ip_rate", Runs: 1}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if *a[0].RecordsMatched != 5 || a[0].Runs != 1 {
		t.Fatal("the input must not change")
	}
}
