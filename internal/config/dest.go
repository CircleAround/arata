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
	Regex string `yaml:"regex"`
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
type DestFanout struct {
	// Sources は dest の行を読む request_lines のソース (request.dest を書いたもの。D を時の単位で続きから読む)。空なら読まない。
	Sources []string `yaml:"sources"`
	// Ops は数える入口 (dest の行の op。例 reset_request・confirm_resend・login_failure)。sources を書いたら要る。
	Ops []string `yaml:"ops"`
}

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
