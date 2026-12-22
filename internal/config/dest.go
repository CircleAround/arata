package config

import (
	"fmt"
	"regexp"
)

// 送り元ごとの宛先の数 (dest_fanout。ADR 0117)。アプリが足す dest の行 (`dest op=<入口> h=<鍵付きのハッシュの先頭 16 ビット>`) を、
// クエリ D で (1 分, 送り元, op, h) ごとに数える。arata はメールアドレスも鍵も持たない (ADR 0117 の 1 節・2 節)。

// RequestDestFields は request.dest.regex の名前付きキャプチャ (ADR 0117 の 2 節)。どちらも必須。
var RequestDestFields = []string{"dest_op", "dest_h"}

// RequestDest は request.dest (宛先の行)。
type RequestDest struct {
	Regex string `yaml:"regex" jsonschema:"required" desc:"行を読む正規表現 (RE2)。dest_op と dest_h を取り出し、$ で終える"`
}

// DestGroups は request.dest を検証し、正規表現の名前付きキャプチャを返す。書いていなければ nil。
// 決定 (ADR 0117 の 9 節): dest の行は利用者を読まないので、request.user_id を要らない。
func (r *Request) DestGroups() ([]string, error) {
	if r.Dest == nil {
		return nil, nil
	}
	return anchoredGroups("request.dest", r.Dest.Regex, RequestDestFields, RequestDestFields, "", "")
}

// MaxDestOps は dest_fanout.ops に書ける入口の数。
const MaxDestOps = 16

var destOpPattern = regexp.MustCompile(`^[a-z_]{1,32}$`)

// ValidDestOp は入口の名前の形 (小文字と _ の 32 文字まで) か。
func ValidDestOp(s string) bool { return destOpPattern.MatchString(s) }

// DestFanout は dest_fanout (送り元ごとの宛先の数。ADR 0117) の設定。
//
// 決定:
//   - sources・ops は既定を持たない (ADR 0014)。sources が空なら D を流さない
//   - sources と ops は収集の条件 (D の行と日の値の形を決める)。ops に無い入口の行は数えず、数を日の値 dest_other_op に残す (ADR 0117 の 6 節)
//   - 窓は 60 分に固定する (設定に書かない)。窓の始まりは部品の長さの格子で、格子と窓の長さの組み合わせを誤らせないため (0112 の束の窓と同じ)
//   - 閾値は固定 (平常帯を持たない。ADR 0117 の 6 節)。値は案で、雛形と config init --diff に出る。どれも 2 以上
//     (日の値は窓の最大が 2 以上の送り元だけを残す。cwlogs の destStoreMin)
//   - strong_ip_reasons・anonymous は既定を持たない (雛形が [waf_block, probe] と true を書く。user_inactive_access の X の強さと同じ。ADR 0107 の 2 節)
type DestFanout struct {
	// Sources は dest の行を読む request_lines のソース (request.dest を書いたもの。D を時の単位で続きから読む)。空なら読まない。
	Sources []string `yaml:"sources" unset:"読まない" desc:"送り元ごとの宛先の数を数えるソースの id (request_lines で request.dest を書き、ip を取り出すもの)。空なら読まない。宛先の値は部品の行にだけ残す。集計条件 (ADR 0117。arata help ai dest)"`
	// Ops は数える入口 (dest の行の op。例 reset_request・confirm_resend・login_failure)。sources を書いたら要る。
	Ops []string `yaml:"ops" unset:"sources を書いたら誤り (必須)" pattern:"@destOpPattern" maxItems:"@MaxDestOps" desc:"数える入口 (アプリの dest の行の op。例 [reset_request, confirm_resend, login_failure]。小文字と _ の 32 文字まで、16 まで)。sources を書いたら要る。集計条件"`
	// MinDests は IP の 60 分の窓の宛先の数の下限 (medium)。判定だけ。
	MinDests float64 `yaml:"min_dests" default:"3" minimum:"2" maximum:"@maxDestThreshold" desc:"IP の 60 分の窓の宛先の数がこれ以上で medium (ふつうの送り元は 2 まで。案の値)"`
	// HighDests は IP の窓の宛先の数がこれ以上で high。判定だけ。
	HighDests float64 `yaml:"high_dests" default:"6" minimum:"2" maximum:"@maxDestThreshold" desc:"IP の窓の宛先の数がこれ以上で high"`
	// GroupMinDests はまとまり (IPv4 の /24・IPv6 の /64。IP が 2 つ以上の窓) の宛先の数の下限 (medium)。判定だけ。
	GroupMinDests float64 `yaml:"group_min_dests" default:"8" minimum:"2" maximum:"@maxDestThreshold" desc:"まとまり (IPv4 の /24・IPv6 の /64。窓の IP が 2 つ以上) の宛先の数がこれ以上で medium (携帯の網は多くの利用者が同じ /24 にいるので高めに)。中継の出口・shared_sources はまとまりに入れない"`
	// SharedMinDests は shared_sources (人の多い送信元) の IP の下限 (medium。上げない)。判定だけ。
	SharedMinDests float64 `yaml:"shared_min_dests" default:"15" minimum:"2" maximum:"@maxDestThreshold" desc:"shared_sources (人の多い送信元) の IP の下限 (medium。上げない)"`
	// StrongIPReasons は、min_dests 以上の IP を high に上げる怪しい IP の一覧 (ip_list) の理由。ip_list.reasons に書いたものだけ。空なら使わない。判定だけ。
	StrongIPReasons []string `yaml:"strong_ip_reasons" jsonschema:"enum=@ipListReasons" unset:"怪しい IP の一覧では上げない" template:"waf_block|probe" desc:"min_dests 以上の IP を high に上げる、怪しい IP の一覧 (ip_list) の理由。ip_list.reasons に書いたものだけ。空なら使わない"`
	// Anonymous は、匿名のネットワークの出口 (ip_ranges の tor_exit) の min_dests 以上の IP を high に上げるか。判定だけ。
	Anonymous bool `yaml:"anonymous" unset:"匿名のネットワークの出口でも上げない" template:"true" desc:"匿名のネットワークの出口 (ip_ranges の tor_exit) の min_dests 以上の IP を high に上げる。中継の出口は上げない。一覧が無ければ使わない (coverage に出す)"`
}

// maxDestThreshold は閾値の上限 (1 つの送り元の 60 分の窓の宛先の数として、これより大きい値は誤り)。
const maxDestThreshold = 10000

func (d *DestFanout) applyDefaults() {
	setFloat(&d.MinDests, 3)
	setFloat(&d.HighDests, 6)
	setFloat(&d.GroupMinDests, 8)
	setFloat(&d.SharedMinDests, 15)
}

// StrongReason は ip_list の理由 r で min_dests 以上の IP を high に上げるか。
func (d DestFanout) StrongReason(r string) bool { return containsString(d.StrongIPReasons, r) }

// Covers はソース id で dest の行を読むか。
func (d DestFanout) Covers(id string) bool { return containsString(d.Sources, id) }

// Counts は入口 op を数えるか。
func (d DestFanout) Counts(op string) bool { return containsString(d.Ops, op) }

func (d DestFanout) validate() error {
	if len(d.Sources) > 0 && len(d.Ops) == 0 {
		return fmt.Errorf("ops: write the entries to count (e.g. [reset_request, confirm_resend, login_failure]); there is no default")
	}
	if len(d.Ops) > MaxDestOps {
		return fmt.Errorf("ops: at most %d entries (got %d)", MaxDestOps, len(d.Ops))
	}
	for _, t := range []struct {
		name string
		v    float64
	}{{"min_dests", d.MinDests}, {"high_dests", d.HighDests}, {"group_min_dests", d.GroupMinDests}, {"shared_min_dests", d.SharedMinDests}} {
		if t.v < 2 || t.v > maxDestThreshold || t.v != float64(int(t.v)) {
			return fmt.Errorf("%s: must be a whole number from 2 to %d (got %v)", t.name, maxDestThreshold, t.v)
		}
	}
	if d.HighDests < d.MinDests {
		return fmt.Errorf("high_dests (%v) must not be smaller than min_dests (%v)", d.HighDests, d.MinDests)
	}
	if d.SharedMinDests < d.MinDests {
		return fmt.Errorf("shared_min_dests (%v) must not be smaller than min_dests (%v): shared_sources are many people behind one address", d.SharedMinDests, d.MinDests)
	}
	seen := map[string]bool{}
	for _, op := range d.Ops {
		if !ValidDestOp(op) {
			return fmt.Errorf("ops: %q must be lower-case letters and _ (up to 32)", op)
		}
		if seen[op] {
			return fmt.Errorf("ops: %q is listed twice", op)
		}
		seen[op] = true
	}
	return nil
}

// validateDestSources は dest_fanout.sources が、D を流せる request_lines のソース (request.dest があり、ip を取り出す) かを確かめる。
func (c *Config) validateDestSources() error {
	byID := map[string]Source{}
	for _, s := range c.Sources {
		byID[s.ID] = s
	}
	var written []string
	if c.IPList != nil {
		written = c.IPList.written()
	}
	for _, r := range c.Checks.DestFanout.StrongIPReasons {
		if !containsString(written, r) {
			return fmt.Errorf("dest_fanout: strong_ip_reasons: %q is not a reason written in ip_list.reasons (%v)", r, written)
		}
	}
	seen := map[string]bool{}
	for _, id := range c.Checks.DestFanout.Sources {
		if seen[id] {
			return fmt.Errorf("dest_fanout: sources: %q is listed twice", id)
		}
		seen[id] = true
		s, ok := byID[id]
		if !ok {
			return fmt.Errorf("dest_fanout: sources: source %q is not defined", id)
		}
		if s.Kind != KindCloudWatchLogs || s.Format != FormatRequestLines || s.Request == nil {
			return fmt.Errorf("dest_fanout: sources: source %q must be a cloudwatch-logs request_lines source with request.dest", id)
		}
		if s.Request.Dest == nil {
			return fmt.Errorf("dest_fanout: sources: source %q has no request.dest (dest_fanout.sources reads the dest lines)", id)
		}
		if !s.extractsField("ip") {
			return fmt.Errorf("dest_fanout: sources: source %q does not extract ip", id)
		}
	}
	return nil
}
