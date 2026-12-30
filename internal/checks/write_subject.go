package checks

import (
	"net/netip"
	"strings"
	"time"

	"github.com/CircleAround/arata/internal/allowlist"
	"github.com/CircleAround/arata/internal/collect/cwlogs"
	"github.com/CircleAround/arata/internal/record"
)

// 数える単位 (write_repeat・long_activity。ADR 0154)。
//
// 決定 (ADR 0154):
//   - 単位は利用者 (user。今まで) と送り元 (ip。番号の無い書き込みだけ)。線と重大度は同じで、平常帯と日の値は単位ごとに別に持つ (混ぜると、どちらかの線が甘くなる)
//   - 単位を書かないチェックは利用者だけを見る (結果は 1 つも変わらない)
//   - 送り元の finding は IP をそのまま出す (IPv6 は /64)。Key は <単位の値> の所を ip:<送り元> にし、data に subject: ip と ip を出す (user は出さない)。
//     利用者の番号と IP の組は作らない
//   - allowlist の source_ips の送り元は数えない (収集の側で外す。判定の側でも、IPv4 は後から足した項目を当てる)
//   - shared_sources (人の多い送信元) の扱い: write_repeat の one_subject は dest_fanout と同じ (下限を上げ、medium より上げない。下限は high_count)。
//     long_activity は login_bruteforce の new_top_ip と同じ (知らせず、数を coverage.notes に出す)。many_subjects は送り元を 1 つと数えるだけなので変えない
//   - 「この口は、どの単位で、どの線で見るか」は、設定の型から直接読まずに WriteRule で受け取る (設定の形に依らない)
const (
	WriteSubjectUser = "user"
	WriteSubjectIP   = "ip"
)

// WriteRule は、ある口を 1 つの単位で見るときの線 (write_repeat)。
type WriteRule struct {
	// Skip は、この口をこの単位では見ない (除外した口、その単位を選んでいない口)。
	Skip bool
	// MinCount・HighCount は one_subject の線。MinSubjects は many_subjects の線。
	MinCount, HighCount float64
	MinSubjects         int
	// MinSubjectsSet は、MinSubjects を口ごとに書いたか (書いた口は、平常帯が貯まる前もその線で判定する)。
	MinSubjectsSet bool
}

// writeSubjectKey は finding の Key と日の値の key に置く、単位の値 (利用者は <種類>:<ID>、送り元は ip:<送り元>)。
func writeSubjectKey(subject, value string) string {
	if subject == WriteSubjectIP {
		return "ip:" + value
	}
	return value
}

// writeSubjectWord は、人向けの文での単位の呼び方。
func writeSubjectWord(subject string) string {
	if subject == WriteSubjectIP {
		return "送り元"
	}
	return "利用者"
}

// validWriteSubject は v が単位 subject の値の形か (日の値の key はストアの値として読み直す)。
func validWriteSubject(subject, v string) bool {
	if subject == WriteSubjectIP {
		return cwlogs.ValidWriteIPSubject(v)
	}
	return validOperator(v)
}

// writeIPAllowed は、送り元 ip が allowlist の source_ips にあるか (IPv4 だけ。/64 にまとめた IPv6 は、収集の側で外したものに任せる)。
func writeIPAllowed(al *allowlist.List, ip string) bool {
	return al != nil && !strings.Contains(ip, "/") && al.SourceIPAllowed(ip)
}

// writeIPShared は、送り元 ip が日 date に期限内の shared_sources にあるか (/64 は、丸ごと含む項目だけ)。
func writeIPShared(al *allowlist.List, ip, date string) (*allowlist.SharedSourceEntry, bool) {
	if al == nil || !al.HasSharedSources() {
		return nil, false
	}
	at, err := time.Parse(record.DateLayout, date)
	if err != nil {
		return nil, false
	}
	if p, err := netip.ParsePrefix(ip); err == nil {
		return al.SharedSourceCovering(p, at)
	}
	return al.SharedSource(ip, at)
}
