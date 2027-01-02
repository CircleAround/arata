package cloudtrail

import (
	"encoding/json"
	"net/netip"
	"sort"
	"strings"

	"github.com/CircleAround/arata/internal/record"
)

// 決定 (ADR 0026): defense_evasion / public_exposure の判定に要る値だけを requestParameters から Data に取り出す。
// ポリシー全文・フィルタの条件などの大きな値は残さない (events は 90 日残り、report の根拠にもなるため)。
// 取り出すのは該当する操作だけ。形が想定と違えば取り出さない (判定は「分からない」側に倒れ、報告しないか重大度を上げない)。

const (
	maxDetailItems = 20 // 一覧の値 (公開した ingress・ステートメントなど) の上限
	maxActions     = 5  // ステートメント 1 つあたりに残す action の数
)

// detailSources は、要求の内容が空なら印を残すサービス (defense_evasion / public_exposure が、必ず送られる値を読む。ADR 0182)。
var detailSources = map[string]bool{
	"cloudtrail.amazonaws.com": true, "guardduty.amazonaws.com": true, "access-analyzer.amazonaws.com": true, "logs.amazonaws.com": true,
	"ec2.amazonaws.com": true, "config.amazonaws.com": true, "securityhub.amazonaws.com": true, "wafv2.amazonaws.com": true,
	"s3.amazonaws.com": true, "rds.amazonaws.com": true, "lambda.amazonaws.com": true,
}

func extractDetail(source, name string, rp map[string]any, d map[string]any) {
	if rp == nil {
		return
	}
	switch source {
	case "cloudtrail.amazonaws.com":
		cloudTrailDetail(name, rp, d)
	case "guardduty.amazonaws.com":
		putStr(d, "detector_id", rp["detectorId"])
		if v, ok := rp["enable"].(bool); ok {
			d["enable"] = v
		}
		var off []string
		for _, f := range objects(rp["features"]) {
			if s, _ := f["status"].(string); s == "DISABLED" {
				if n, _ := f["name"].(string); n != "" {
					off = append(off, n)
				}
			}
		}
		putList(d, "features_disabled", off)
		if name == "CreateFilter" || name == "UpdateFilter" {
			putStr(d, "filter_action", rp["action"])
		}
	case "access-analyzer.amazonaws.com":
		putStr(d, "analyzer", rp["analyzerName"])
		putStr(d, "rule", rp["ruleName"])
	case "logs.amazonaws.com":
		putStr(d, "log_group", rp["logGroupName"])
		putStr(d, "filter_name", rp["filterName"])
		if n, ok := num(rp["retentionInDays"]); ok {
			d["retention_days"] = n
		}
	case "ec2.amazonaws.com":
		ec2Detail(name, rp, d)
	case "config.amazonaws.com":
		putStr(d, "recorder", rp["configurationRecorderName"])
		putStr(d, "delivery_channel", rp["deliveryChannelName"])
	case "securityhub.amazonaws.com":
		putList(d, "standards", strs(rp["StandardsSubscriptionArns"]))
	case "wafv2.amazonaws.com":
		// 決定 (#423): 実物の記録の鍵は小文字始まり (loggingConfiguration・resourceArn)。API の文書の綴り (大文字始まり) でも読む。
		// 前の版は大文字だけを読み、フィルタの設定を 1 度も見つけられなかった (docs/cloudtrail-event-names.md)
		putStr(d, "resource_arn", eitherCase(rp, "resourceArn"))
		lc := objectOf(eitherCase(rp, "loggingConfiguration"))
		putStr(d, "resource_arn", eitherCase(lc, "resourceArn"))
		if eitherCase(lc, "loggingFilter") != nil {
			d["logging_filter"] = true
		}
	case "s3.amazonaws.com":
		s3Detail(name, rp, d)
	case "rds.amazonaws.com":
		putStr(d, "db_cluster", rp["dBClusterIdentifier"])
		putStr(d, "db_snapshot", rp["dBSnapshotIdentifier"])
		putStr(d, "db_cluster_snapshot", rp["dBClusterSnapshotIdentifier"])
		if v, ok := rp["publiclyAccessible"].(bool); ok {
			d["publicly_accessible"] = v
		}
		if a, _ := rp["attributeName"].(string); a == "restore" && contains(strs(rp["valuesToAdd"]), "all") {
			d["shared_public"] = true
		}
	case "secretsmanager.amazonaws.com":
		// 決定 (ADR 0027): 秘匿値の名前 / ARN だけ (値は CloudTrail に入らない)。secretId は normalize の共通の取り出しで secret_id になる
		if name == "BatchGetSecretValue" {
			putList(d, "secret_ids", strs(rp["secretIdList"]))
			if f, ok := rp["filters"].([]any); ok && len(f) > 0 {
				d["secret_filters"] = true
			}
		}
	case "ssm.amazonaws.com":
		switch name {
		case "GetParameter", "GetParameters", "GetParametersByPath":
			// 復号の有無は常に残す (無いのは以前の版で集めたもの、と見分けるため)
			v, _ := rp["withDecryption"].(bool)
			d["with_decryption"] = v
			putList(d, "names", strs(rp["names"]))
			putStr(d, "path", rp["path"])
			if r, ok := rp["recursive"].(bool); ok {
				d["recursive"] = r
			}
		}
	case "lambda.amazonaws.com":
		if !strings.HasPrefix(name, "AddPermission") {
			return
		}
		putStr(d, "function", rp["functionName"])
		putStr(d, "lambda_principal", rp["principal"])
		putStr(d, "function_url_auth_type", rp["functionUrlAuthType"])
		var conds []string
		for _, k := range []string{"principalOrgID", "sourceAccount", "sourceArn"} {
			if s, _ := rp[k].(string); s != "" {
				conds = append(conds, k)
			}
		}
		sort.Strings(conds)
		putList(d, "lambda_conditions", conds)
	}
}

func cloudTrailDetail(name string, rp map[string]any, d map[string]any) {
	putStr(d, "trail", rp["trailName"])
	switch name {
	case "CreateTrail", "UpdateTrail":
		if v, ok := rp["isMultiRegionTrail"].(bool); ok {
			d["multi_region"] = v
		}
		if v, ok := rp["enableLogFileValidation"].(bool); ok {
			d["log_validation"] = v
		}
		putStr(d, "s3_bucket", rp["s3BucketName"])
	case "PutEventSelectors":
		putList(d, "selectors_reduced", reducedSelectors(rp))
	case "PutInsightSelectors":
		if v, ok := rp["insightSelectors"].([]any); ok && len(v) == 0 {
			d["insights_cleared"] = true
		}
	}
}

// reducedSelectors は PutEventSelectors が管理イベントの記録を減らす点を返す (前の設定は分からないので、要求の内容だけで判断する)。
// データイベントの追加だけなら空。
func reducedSelectors(rp map[string]any) []string {
	var out []string
	if adv, ok := rp["advancedEventSelectors"].([]any); ok {
		mgmt := false
		for _, s := range adv {
			fs := objects(objectOf(s)["fieldSelectors"])
			isMgmt := false
			for _, f := range fs {
				if f["field"] == "eventCategory" && contains(strs(f["equals"]), "Management") {
					isMgmt = true
				}
			}
			if !isMgmt {
				continue
			}
			mgmt = true
			for _, f := range fs {
				if field, _ := f["field"].(string); field != "eventCategory" {
					out = append(out, "management_filtered="+field)
				}
			}
		}
		if !mgmt {
			out = append(out, "no_management_selector")
		}
		return dedupStrings(out)
	}
	sels := objects(rp["eventSelectors"])
	if len(sels) == 0 {
		return nil
	}
	var mgmt []map[string]any
	for _, s := range sels {
		if v, ok := s["includeManagementEvents"].(bool); ok && !v {
			continue
		}
		mgmt = append(mgmt, s)
	}
	if len(mgmt) == 0 {
		return []string{"include_management_events=false"}
	}
	for _, s := range mgmt {
		if rw, _ := s["readWriteType"].(string); rw != "" && rw != "All" {
			out = append(out, "read_write_type="+rw)
		}
		if ex := strs(s["excludeManagementEventSources"]); len(ex) > 0 {
			out = append(out, "exclude_management_event_sources="+strings.Join(ex, ","))
		}
	}
	return dedupStrings(out)
}

func ec2Detail(name string, rp map[string]any, d map[string]any) {
	switch name {
	case "AuthorizeSecurityGroupIngress":
		var rules []any
		for _, p := range items(rp["ipPermissions"]) {
			proto := protoOf(p["ipProtocol"])
			from, to := portOf(p["fromPort"]), portOf(p["toPort"])
			var cidrs []string
			for _, r := range items(p["ipRanges"]) {
				if s, _ := r["cidrIp"].(string); s != "" {
					cidrs = append(cidrs, s)
				}
			}
			for _, r := range items(p["ipv6Ranges"]) {
				if s, _ := r["cidrIpv6"].(string); s != "" {
					cidrs = append(cidrs, s)
				}
			}
			for _, c := range cidrs {
				if publicCIDR(c) && len(rules) < maxDetailItems {
					rules = append(rules, map[string]any{"protocol": proto, "from_port": from, "to_port": to, "cidr": c})
				}
			}
		}
		if len(rules) > 0 {
			d["public_ingress"] = rules
		}
	case "ModifySecurityGroupRules":
		req, _ := rp["ModifySecurityGroupRulesRequest"].(map[string]any)
		if req == nil {
			return
		}
		putStr(d, "group_id", req["GroupId"])
		var rules []any
		for _, r := range objects(req["SecurityGroupRule"]) {
			spec := objectOf(r["SecurityGroupRule"])
			for _, k := range []string{"CidrIpv4", "CidrIpv6"} {
				if c, _ := spec[k].(string); publicCIDR(c) && len(rules) < maxDetailItems {
					m := map[string]any{"protocol": protoOf(spec["IpProtocol"]), "from_port": portOf(spec["FromPort"]), "to_port": portOf(spec["ToPort"]), "cidr": c}
					putStr(m, "rule_id", r["SecurityGroupRuleId"])
					rules = append(rules, m)
				}
			}
		}
		if len(rules) > 0 {
			d["public_ingress"] = rules
		}
	case "ModifySnapshotAttribute":
		putStr(d, "snapshot_id", rp["snapshotId"])
		if addsAll(rp["createVolumePermission"]) {
			d["shared_public"] = true
		}
	case "ModifyImageAttribute":
		putStr(d, "image_id", rp["imageId"])
		if addsAll(rp["launchPermission"]) {
			d["shared_public"] = true
		}
	case "DeleteFlowLogs":
		req, _ := rp["DeleteFlowLogsRequest"].(map[string]any)
		var ids []string
		for _, f := range objects(req["FlowLogId"]) {
			if s, _ := f["content"].(string); s != "" {
				ids = append(ids, s)
			}
		}
		if s, ok := req["FlowLogId"].(string); ok && s != "" {
			ids = append(ids, s)
		}
		putList(d, "flow_log_ids", ids)
	}
}

// addsAll は {add: {items: [{group: all}]}} (全員への共有の追加) か。
func addsAll(v any) bool {
	for _, it := range items(objectOf(v)["add"]) {
		if g, _ := it["group"].(string); g == "all" {
			return true
		}
	}
	return false
}

func s3Detail(name string, rp map[string]any, d map[string]any) {
	putStr(d, "bucket", rp["bucketName"])
	switch name {
	case "PutBucketPolicy":
		public, sts := publicStatements(rp["bucketPolicy"])
		d["policy_public"] = public
		putList(d, "public_statements", sts)
	case "PutBucketAcl":
		putList(d, "acl_public_grants", publicGrants(rp))
	case "PutBucketPublicAccessBlock", "PutPublicAccessBlock", "PutAccountPublicAccessBlock":
		cfg, ok := rp["PublicAccessBlockConfiguration"].(map[string]any)
		if !ok {
			return
		}
		// 決定 (ADR 0086 の 3 節): 読めたこと (pab_parsed) と true の項目 (pab_enabled) も残す。前の状態として後の Put と比べるため
		// (false の項目だけでは、4 項目すべて true と読めなかったものとを見分けられない)
		var on, off []string
		for _, k := range []string{"BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"} {
			if v, _ := cfg[k].(bool); v {
				on = append(on, k)
			} else { // 省略は false (API の既定)
				off = append(off, k)
			}
		}
		d["pab_parsed"] = true
		putList(d, "pab_enabled", on)
		putList(d, "pab_disabled", off)
	case "PutBucketLifecycle":
		lc := objectOf(rp["LifecycleConfiguration"])
		min := -1
		for _, r := range objects(lc["Rule"]) {
			if n, ok := num(objectOf(r["Expiration"])["Days"]); ok && (min < 0 || n < min) {
				min = n
			}
		}
		if min >= 0 {
			d["lifecycle_expiration_days"] = min
		}
	}
}

// restrictingConditionKeys は、Principal が "*" でも送信元・組織・アカウントで絞る条件キー (小文字)。
// aws:SecureTransport のように通信路だけを縛る条件は公開を止めないので含めない。
var restrictingConditionKeys = map[string]bool{
	"aws:sourcevpce": true, "aws:sourcevpc": true, "aws:sourceip": true, "aws:principalorgid": true, "aws:principalorgpaths": true,
	"aws:principalaccount": true, "aws:principalarn": true, "aws:sourceaccount": true, "aws:sourcearn": true, "aws:sourceorgid": true, "aws:sourceorgpaths": true,
}

// publicStatements はバケットポリシーのうち、誰でも (Principal "*" / AWS "*") に条件なしで Allow するステートメントを "Sid: action,..." で返す。
func publicStatements(v any) (bool, []string) {
	pol := objectOf(v)
	if s, ok := v.(string); ok {
		_ = json.Unmarshal([]byte(s), &pol)
	}
	var out []string
	for i, st := range objects(pol["Statement"]) {
		// Allow + NotPrincipal は「挙げた主体以外の全員」(ADR 0037)
		everyone := publicPrincipal(st["Principal"]) || st["NotPrincipal"] != nil
		if e, _ := st["Effect"].(string); e != "Allow" || !everyone || restricted(st["Condition"]) {
			continue
		}
		sid, _ := st["Sid"].(string)
		if sid == "" {
			sid = "#" + itoa(i)
		}
		acts := strs(st["Action"])
		if len(acts) > maxActions {
			acts = append(acts[:maxActions], "...")
		}
		if len(out) < maxDetailItems {
			out = append(out, sid+": "+strings.Join(acts, ","))
		}
	}
	return len(out) > 0, out
}

func publicPrincipal(p any) bool {
	if s, ok := p.(string); ok {
		return s == "*"
	}
	return contains(strs(objectOf(p)["AWS"]), "*")
}

// restricted は条件が送信元・組織・アカウントを実際に絞っているか。
// 決定 (ADR 0037): 条件キーがあるだけでは絞り込みとみなさない。肯定の演算子 (StringEquals・StringLike・IpAddress・ArnEquals・ArnLike) で、
// 値が全部具体的なときだけ絞り込みとする。否定の演算子 (NotIpAddress など) は「それ以外の全員」を許す。IfExists はキーが無ければ通る。
func restricted(c any) bool {
	for op, kv := range objectOf(c) {
		if !restrictingOperator(op) {
			continue
		}
		for k, v := range objectOf(kv) {
			if restrictingConditionKeys[strings.ToLower(k)] && specificValues(strs(v)) {
				return true
			}
		}
	}
	return false
}

func restrictingOperator(op string) bool {
	op = strings.ToLower(strings.TrimPrefix(op, "ForAnyValue:"))
	if strings.HasSuffix(op, "ifexists") {
		return false
	}
	for _, p := range []string{"stringequals", "stringlike", "ipaddress", "arnequals", "arnlike"} {
		if strings.HasPrefix(op, p) {
			return true
		}
	}
	return false
}

// specificValues は条件の値が全部、誰でも一致する形でないか。
func specificValues(vs []string) bool {
	if len(vs) == 0 {
		return false
	}
	for _, v := range vs {
		if strings.Trim(v, "*?") == "" || publicCIDR(v) {
			return false
		}
		// ARN のアカウントの欄が固定されていないものは絞り込みにならない
		if parts := strings.SplitN(v, ":", 6); parts[0] == "arn" && (len(parts) < 6 || strings.ContainsAny(parts[4], "*?")) {
			return false
		}
	}
	return true
}

var publicGroups = []string{"AllUsers", "AuthenticatedUsers"}

// publicGrants は ACL のうち AllUsers / AuthenticatedUsers への付与を "AllUsers:READ"、公開の既定 ACL を "canned:public-read" で返す。
func publicGrants(rp map[string]any) []string {
	var out []string
	acl := objectOf(objectOf(rp["AccessControlPolicy"])["AccessControlList"])
	for _, g := range objects(acl["Grant"]) {
		uri, _ := objectOf(g["Grantee"])["URI"].(string)
		perm, _ := g["Permission"].(string)
		for _, grp := range publicGroups {
			if strings.HasSuffix(uri, "/"+grp) {
				out = append(out, grp+":"+perm)
			}
		}
	}
	for _, c := range strs(rp["x-amz-acl"]) {
		if c == "public-read" || c == "public-read-write" || c == "authenticated-read" {
			out = append(out, "canned:"+c)
		}
	}
	for _, h := range []string{"read", "write", "read-acp", "write-acp", "full-control"} {
		for _, v := range strs(rp["x-amz-grant-"+h]) {
			for _, grp := range publicGroups {
				if strings.Contains(v, "/"+grp) {
					out = append(out, grp+":"+strings.ToUpper(strings.ReplaceAll(h, "-", "_")))
				}
			}
		}
	}
	return dedupStrings(out)
}

// maxPublicBits は公開とみなす CIDR の長さの上限。IPv4 の /8 は 1,600 万アドレス、IPv6 の /16 はそれ以上に広い。
const (
	maxPublicBits4 = 8
	maxPublicBits6 = 16
)

// publicCIDR は誰でも届くとみなす広い範囲か。
// 決定 (ADR 0037): 完全一致 (0.0.0.0/0) だけを見ると 0.0.0.0/1 + 128.0.0.0/1 の 2 ルールで全開放を隠せる。
// 表記の揺れも含めて解析し、十分に広い範囲を公開とする。私設・リンクローカル・ループバックは公開ではない。
func publicCIDR(c string) bool {
	p, err := netip.ParsePrefix(c)
	if err != nil {
		return false
	}
	a := p.Masked().Addr()
	if p.Bits() > 0 && (a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLoopback()) {
		return false
	}
	if a.Is4() {
		return p.Bits() <= maxPublicBits4
	}
	return p.Bits() <= maxPublicBits6
}

func protoOf(v any) string {
	switch p := v.(type) {
	case string:
		return p
	case float64:
		return itoa(int(p))
	}
	return ""
}

func portOf(v any) int {
	if n, ok := num(v); ok {
		return n
	}
	return -1
}

// --- JSON の値の扱い (CloudTrail は 1 件のとき配列ではなくオブジェクトにすることがある) ---

// eitherCase は鍵 k (小文字始まり) の値。無ければ (null も)、頭だけを大文字にした鍵の値。
func eitherCase(m map[string]any, k string) any {
	if v := m[k]; v != nil {
		return v
	}
	return m[strings.ToUpper(k[:1])+k[1:]]
}

func objectOf(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// objects は配列か単独のオブジェクトをオブジェクトの列にする。
func objects(v any) []map[string]any {
	switch x := v.(type) {
	case map[string]any:
		return []map[string]any{x}
	case []any:
		out := make([]map[string]any, 0, len(x))
		for _, e := range x {
			if m, ok := e.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

// items は EC2 の {items: [...]} の中身。
func items(v any) []map[string]any { return objects(objectOf(v)["items"]) }

// strs は文字列か文字列の配列を列にする。
func strs(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func num(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case json.Number:
		i, err := n.Int64()
		return int(i), err == nil
	}
	return 0, false
}

func putStr(d map[string]any, k string, v any) {
	if s, ok := v.(string); ok && s != "" {
		d[k] = s
	}
}

func putList(d map[string]any, k string, l []string) {
	if len(l) > 0 {
		if len(l) > maxDetailItems {
			l = l[:maxDetailItems]
		}
		d[k] = l
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func dedupStrings(l []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range l {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

// ecsExecDetail は ECS Exec (ExecuteCommand) の記録から、ecs_exec が使う値だけを取り出す (ADR 0072)。
//
// 決定:
//   - クラスター・コンテナ・タスクは、応答 (clusterArn・containerName・taskArn) を要求 (cluster・container・task) より優先する。
//     ARN でも名前でも最後の部分の名前にし、決まった形 (record.ECSName) でなければ残さない (Key と見出しに使うため)
//   - コマンドは record.CleanECSCommand で 1 行にして上限で切る (切ったら ecs_command_truncated)。interactive は真偽のときだけ
//   - セッション ID は ECS Exec の形 (record.ECSSessionID) のときだけ。応答の session.tokenValue と session.streamUrl は取り出さない
//     (接続の認証に使う値。実際の記録では tokenValue は伏せられていたが、伏せられていない前提で扱う)。要求の dryrun も取り出さない
func ecsExecDetail(r rawEvent, d map[string]any) {
	if r.EventSource != "ecs.amazonaws.com" || r.EventName != "ExecuteCommand" {
		return
	}
	rq, rs := r.RequestParameters, r.ResponseElements
	first := func(d map[string]any, k string, vs ...any) {
		for _, v := range vs {
			if s, ok := v.(string); ok {
				if n, ok := record.ECSNameOf(s); ok {
					d[k] = n
					return
				}
			}
		}
	}
	first(d, "ecs_cluster", rs["clusterArn"], rq["cluster"])
	first(d, "ecs_container", rs["containerName"], rq["container"])
	first(d, "ecs_task", rs["taskArn"], rq["task"])
	if s, ok := rq["command"].(string); ok {
		if c, cut := record.CleanECSCommand(s); c != "" {
			d["ecs_command"] = c
			if cut {
				d["ecs_command_truncated"] = true
			}
		}
	}
	if v, ok := rq["interactive"].(bool); ok {
		d["ecs_interactive"] = v
	}
	if sess, ok := rs["session"].(map[string]any); ok {
		if s, ok := sess["sessionId"].(string); ok {
			if id, ok := record.ECSSessionID(s); ok {
				d["ecs_session_id"] = id
			}
		}
	}
}
