package record

import (
	"net/netip"
	"strings"
	"testing"
	"unicode"
)

// ファズテスト (ADR 0041)。伏せ字はレポートと通知に個人を特定できる値を出さないための最後の守り (ADR 0037)。
// 架空のメールアドレス・セッション名を任意の文字列の間に置き、出力に元の形で残らないことを確かめる。
func FuzzMask(f *testing.F) {
	for _, s := range [][2]string{{"", ""}, {"user ", " logged in"}, {"/mail/", "/inbox?x=1"}, {"a@b.", ".c"}, {"x%40y.", "@z.io"}, {"q@", "%40"},
		{"arn:aws:sts::123456789012:assumed-role/", "/x"}, {"assumed-role/r/", ","}, {"\xff", "\xfe"}, {"<email>", "<session>"}} {
		f.Add(s[0], s[1])
	}
	const (
		email   = "alice@example.com"
		encoded = "alice%40example.com"
		session = "alice-session"
		arn     = "arn:aws:sts::123456789012:assumed-role/audit-role/" + session
	)
	f.Fuzz(func(t *testing.T, pre, post string) {
		for _, in := range []string{pre + email + post, pre + encoded + post, pre + post} {
			out := MaskEmail(in)
			if strings.Contains(out, email) || strings.Contains(out, encoded) {
				t.Fatalf("MaskEmail(%q) = %q: メールアドレスが残った", in, out)
			}
			if emailRe.MatchString(out) || encodedEmailRe.MatchString(out) {
				t.Fatalf("MaskEmail(%q) = %q: メールアドレスの形が残った", in, out)
			}
			if again := MaskEmail(out); again != out {
				t.Fatalf("MaskEmail が冪等でない: %q → %q → %q", in, out, again)
			}
		}
		for _, in := range []string{pre + arn + post, pre + arn + " " + email + post, pre + post} {
			out := MaskIdentity(in)
			if strings.Contains(out, "/audit-role/"+session) || strings.Contains(out, email) {
				t.Fatalf("MaskIdentity(%q) = %q: セッション名かメールアドレスが残った", in, out)
			}
			if emailRe.MatchString(out) || encodedEmailRe.MatchString(out) {
				t.Fatalf("MaskIdentity(%q) = %q: メールアドレスの形が残った", in, out)
			}
			if again := MaskIdentity(out); again != out {
				t.Fatalf("MaskIdentity が冪等でない: %q → %q → %q", in, out, again)
			}
		}
	})
}

// serviceNameSafe は ServiceName / ServiceLinkedRole が返してよい形か: "AWS Internal" か、小文字の英数字・`.`・`-` だけの `<名前>.amazonaws.com` (64 文字まで)。
func serviceNameSafe(s string, allowInternal bool) bool {
	if s == "AWS Internal" {
		return allowInternal
	}
	if len(s) > 64 || !strings.HasSuffix(s, ".amazonaws.com") || len(s) == len(".amazonaws.com") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	return s[0] != '.' && s[0] != '-'
}

// CloudTrail の sourceIPAddress・userIdentity.invokedBy・主体の ARN は、ログ由来の信用できない値。
// サービス名として見出しと data に出すのは、決まった形のものだけ (ADR 0037・0041):
//   - 受け入れた値は入力そのもので、"AWS Internal" か `<名前>.amazonaws.com` (小文字の英数字・`.`・`-`、64 文字まで)。
//     空白・改行・制御文字・Markdown や Slack の記法の文字 (`<>()[]|*_`) を含む値は受け入れない
//   - サービスリンクロールは `arn:<パーティション>:iam::<12 桁>:role/aws-service-role/<サービス名>/<ロール名>` の形だけ。
//     返すサービス名は ARN のその区間そのもので、同じ規則を満たす ("AWS Internal" は返さない)
func FuzzServiceName(f *testing.F) {
	for _, s := range []string{"sso.amazonaws.com", "AWS Internal", "", "198.51.100.7", ".amazonaws.com", "a b.amazonaws.com", "x\n.amazonaws.com", "<!here>.amazonaws.com",
		"ａ.amazonaws.com", "sso.amazonaws.com\x00", "arn:aws:iam::123456789012:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling",
		"arn:aws:iam::123456789012:role/aws-service-role/AWS Internal/x", "arn:aws:iam::123456789012:role/aws-service-role//x", "arn:aws:iam::123456789012:role/aws-service-role/a.amazonaws.com/x/y"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		name, ok := ServiceName(s)
		if ok != (name != "") || (ok && (name != s || !serviceNameSafe(name, true))) {
			t.Fatalf("ServiceName(%q) = %q, %v", s, name, ok)
		}
		if !ok && serviceNameSafe(s, true) {
			t.Fatalf("ServiceName(%q): 規則どおりの名前を捨てた", s)
		}
		svc, ok := ServiceLinkedRole(s)
		if ok != (svc != "") {
			t.Fatalf("ServiceLinkedRole(%q) = %q, %v", s, svc, ok)
		}
		if ok {
			if !serviceNameSafe(svc, false) {
				t.Fatalf("ServiceLinkedRole(%q) = %q: サービス名の形でない", s, svc)
			}
			i := strings.Index(s, ":role/aws-service-role/"+svc+"/")
			if !strings.HasPrefix(s, "arn:aws") || i < 0 || strings.ContainsAny(s, " \t\r\n") || strings.Count(s[i:], "/") != 3 {
				t.Fatalf("ServiceLinkedRole(%q) = %q: サービスリンクロールの ARN の形でない", s, svc)
			}
		}
		// 形が合う ARN を任意の値から作ったときは、サービス名が規則どおりのときだけ受け入れる
		arn := "arn:aws:iam::123456789012:role/aws-service-role/" + s + "/AWSServiceRoleForExample"
		if got, ok := ServiceLinkedRole(arn); ok != serviceNameSafe(s, false) || (ok && got != s) {
			t.Fatalf("ServiceLinkedRole(%q) = %q, %v", arn, got, ok)
		}
	})
}

// FuzzCleanECSCommand: ECS Exec のコマンド (利用者が書ける。ADR 0072) は、どんな入力でも
//   - 空か、CleanECSCommandOK の形 (1 行、上限以下、制御文字・書式の文字なし、前後に空白なし)
//   - 切ったのは、整えた文字が上限を超えたときだけ
//   - 整えた結果をもう一度整えても変わらない
func FuzzCleanECSCommand(f *testing.F) {
	for _, s := range []string{"/bin/sh", "sh -c 'id'\n", "\u202e\u200b\x00x", strings.Repeat("あ", 300), " \t ", "\xff\xfe", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out, cut := CleanECSCommand(s)
		if out != "" && !CleanECSCommandOK(out) {
			t.Fatalf("not clean: %q -> %q", s, out)
		}
		if again, cut2 := CleanECSCommand(out); again != out || cut2 {
			t.Fatalf("not idempotent: %q -> %q -> %q", s, out, again)
		}
		kept := 0
		for _, r := range strings.ToValidUTF8(s, " ") {
			if !unicode.Is(unicode.Cf, r) {
				kept++
			}
		}
		if cut != (kept > MaxECSCommandRunes) {
			t.Fatalf("truncated %v but %d runes kept: %q", cut, kept, s)
		}
	})
}

// FuzzECSNameOf: 名前・ARN から取り出す値は、決まった形 (ECSName) か、取り出さない。区切りの文字 (`|`・`/`) を含まない
func FuzzECSNameOf(f *testing.F) {
	for _, s := range []string{"prod-cluster", "arn:aws:ecs:ap-northeast-1:123456789012:cluster/prod-cluster", "arn:aws:ecs:x:1:task/c/0123", "a|b", "arn:aws:iam::1:role/x", "arn:aws:ecs:x:1:cluster/", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, ok := ECSNameOf(s)
		if !ok {
			if n != "" {
				t.Fatalf("value on failure: %q", n)
			}
			return
		}
		if _, valid := ECSName(n); !valid || strings.ContainsAny(n, "|/ \n") {
			t.Fatalf("bad name %q from %q", n, s)
		}
	})
}

// FuzzSessionKeyHash: ログ由来のキー (ADR 0076) は、どんな入力でも
//   - 形 (ASIA + 英大文字・数字 16 桁) に合うときだけハッシュになり、ハッシュは常に 16 進 32 桁
//   - ハッシュは入力の文字列を含まない (キーそのものを残さない)
//   - 同じ入力は同じハッシュ (突き合わせの前提)
func FuzzSessionKeyHash(f *testing.F) {
	for _, s := range []string{"", "ASIAEXAMPLE000000001", "AKIAEXAMPLE000000001", "ASIA", "ASIAEXAMPLE00000000\x00", "ASIAＥXAMPLE00000001", "0123456789abcdef0123456789abcdef"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		h, ok := SessionKeyHash(s)
		if ok != sessionKeyShape(s) || ok != (h != "") {
			t.Fatalf("SessionKeyHash(%q) = %q, %v", s, h, ok)
		}
		if !ok {
			return
		}
		if len(h) != 32 || strings.Trim(h, "0123456789abcdef") != "" || strings.Contains(h, s) {
			t.Fatalf("SessionKeyHash(%q) = %q: 16 進 32 桁でない・入力を含む", s, h)
		}
		if h2, _ := SessionKeyHash(s); h2 != h {
			t.Fatalf("SessionKeyHash(%q): 毎回違う", s)
		}
	})
}

// sessionKeyShape は規則をそのまま書いたもの (実装の正規表現と独立に比べる)。
func sessionKeyShape(s string) bool {
	if len(s) != 20 || !strings.HasPrefix(s, "ASIA") {
		return false
	}
	for _, c := range []byte(s[4:]) {
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// RuntimeWrite はログ由来の eventSource・eventName を読む。規則: 真になるのは固定の一覧 (ADR 0083) の組と完全に一致するときだけ
// (大文字小文字・前後の空白・接頭辞や接尾辞の違い、ほかのサービスの同じ名前は真にしない)。資格を持ち出した側が書き込みを下回りに見せかけられないため。
func FuzzRuntimeWrite(f *testing.F) {
	for _, s := range [][2]string{
		{"logs.amazonaws.com", "CreateLogStream"}, {"logs.amazonaws.com", "CreateLogGroup"}, {"logs.amazonaws.com", "createlogstream"},
		{"logs.amazonaws.com ", "CreateLogStream"}, {"logs.amazonaws.com", "CreateLogStreamX"}, {"example.amazonaws.com", "CreateLogStream"},
		{"logs.amazonaws.com", "PutLogEvents"}, {"", ""}, {"logs.amazonaws.com", "DeleteLogGroup"},
	} {
		f.Add(s[0], s[1])
	}
	want := map[[2]string]bool{{"logs.amazonaws.com", "CreateLogGroup"}: true, {"logs.amazonaws.com", "CreateLogStream"}: true}
	f.Fuzz(func(t *testing.T, source, name string) {
		if got := RuntimeWrite(source, name); got != want[[2]string{source, name}] {
			t.Fatalf("RuntimeWrite(%q, %q) = %v", source, name, got)
		}
	})
}

// FuzzSignin はログインのセッションの ARN と CLI の版の取り出し (ADR 0092)。どちらも呼ぶ側が書ける値。
// 規則: UUID は 36 文字の小文字の 16 進とハイフンだけで、元の ARN の末尾。CLI の版は aws-cli/ で始まり、空白・改行を含まず、元の値の先頭
func FuzzSignin(f *testing.F) {
	for _, s := range []string{"arn:aws:signin:ap-northeast-1:123456789012:session/11111111-2222-3333-4444-555555555555",
		"arn:aws:signin:ap-northeast-1:123456789012:session/11111111-2222-3333-4444-555555555555\n", "aws-cli/2.31.4 md/awscrt#0.27.6",
		"aws-cli/2.31.4", "aws-cli/2.31.4\n<!here>", "aws-cli/99999.1.1", "", "session/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if id, ok := SigninSessionUUID(s); ok {
			if len(id) != 36 || strings.Trim(id, "0123456789abcdef-") != "" || !strings.HasSuffix(s, ":session/"+id) || !strings.HasPrefix(s, "arn:aws:signin:") {
				t.Fatalf("UUID が規則に合わない: %q → %q", s, id)
			}
		}
		if v, ok := CLIVersion(s); ok {
			if !strings.HasPrefix(v, "aws-cli/") || !strings.HasPrefix(s, v) || strings.ContainsAny(v, " \t\r\n") || len(v) > len("aws-cli/")+14 {
				t.Fatalf("CLI の版が規則に合わない: %q → %q", s, v)
			}
		}
		for _, f := range []func(any) string{SigninGrant, SigninClient} {
			switch got := f(s); got {
			case GrantAuthorizationCode, GrantRefreshToken, SigninCrossDevice, SigninSameDevice, SigninOther:
			default:
				t.Fatalf("決まった値でない: %q → %q", s, got)
			}
		}
		if v, ok := SigninFlag(s); ok != (s == "true" || s == "false") || ok && v != (s == "true") {
			t.Fatalf("SigninFlag(%q) = %v, %v", s, v, ok)
		}
	})
}

// FuzzSourceWidePrefix は送り元の広い帯 (ADR 0126)。入力はストアの集計のキー (ログ由来の IP から作った /24・/48) と、ログの IP。
// 規則: (1) 通すのは SourcePrefix が出す形 (端数の無い IPv4 の /24・IPv6 の /48) だけで、ほかは false。
// (2) 出す値は端数の無い /16 (IPv4)・/32 (IPv6) で、元の範囲を含み、元より広い (重大度を下げる範囲を /16・/32 より広げない)。
// (3) IP として読める値は、SourcePrefix → SourceWidePrefix が必ず通り、その IP を含む。
func FuzzSourceWidePrefix(f *testing.F) {
	for _, s := range []string{"10.20.30.0/24", "10.20.30.7/24", "10.20.0.0/16", "10.0.0.0/8", "0.0.0.0/0", "2001:db8:1::/48", "2001:db8::/32", "::/0",
		"::ffff:10.20.30.0/24", "::ffff:10.20.30.7", "10.20.30.7", "2001:db8:1::5", "fe80::1%eth0", "fe80::1%eth0/48", "10.20.30.0/24\n", " 10.20.30.0/24",
		"10.20.30.0/024", "10.020.30.0/24", "10.20.30.0/-1", "AWS Internal", "ec2.amazonaws.com", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if w, ok := SourceWidePrefix(s); ok {
			in, err := netip.ParsePrefix(s)
			if err != nil || in.String() != s || in.Masked() != in {
				t.Fatalf("SourcePrefix の形でない値を通した: %q → %q", s, w)
			}
			out, err := netip.ParsePrefix(w)
			if err != nil || out.Masked() != out || out.String() != w {
				t.Fatalf("広い帯が範囲の形でない: %q → %q", s, w)
			}
			inBits, outBits := 48, 32
			if in.Addr().Is4() {
				inBits, outBits = 24, 16
			}
			if in.Bits() != inBits || out.Bits() != outBits || in.Addr().Is4() != out.Addr().Is4() || !out.Contains(in.Addr()) {
				t.Fatalf("広い帯が規則に合わない: %q → %q", s, w)
			}
			if p, ok := SourcePrefix(in.Addr().String()); !ok || p != s {
				t.Fatalf("SourcePrefix の値でない: %q (SourcePrefix は %q)", s, p)
			}
		} else if w != "" {
			t.Fatalf("false なのに値がある: %q → %q", s, w)
		}
		if p, ok := SourcePrefix(s); ok {
			a, err := netip.ParseAddr(s)
			w, wok := SourceWidePrefix(p)
			if err != nil || !wok {
				t.Fatalf("SourcePrefix の値を広い帯にできない: %q → %q", s, p)
			}
			if out, err := netip.ParsePrefix(w); err != nil || !out.Contains(a.Unmap().WithZone("")) {
				t.Fatalf("広い帯が元の IP を含まない: %q → %q", s, w)
			}
		}
	})
}
