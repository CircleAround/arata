package cloudtrail

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	"github.com/CircleAround/arata/internal/collect/cloudtrail/cloudtrailtest"
	"github.com/CircleAround/arata/internal/record"
)

// ファズテスト (ADR 0041)。CloudTrail のイベントの本文 (JSON) は API を呼んだ側が書ける値 (requestParameters・userAgent・ポリシーの本文) を含む。
// 形が想定と違ってもパニックせず、取り出す値の上限と、公開の判定の規則 (ADR 0037) が保たれることを確かめる。

var fuzzEventTime = time.Date(2026, 10, 21, 1, 0, 0, 0, time.UTC)

func FuzzNormalizeEvent(f *testing.F) {
	for _, s := range []string{rootLogin, assumeRole, iamChange, readOnlyNoise, serviceEvent,
		`{"userIdentity":{"accountId":"123456789012"},"sourceIPAddress":"AWS Internal","userAgent":"AWS Internal","eventSource":"ecr.amazonaws.com"}`,
		`{"userIdentity":{"type":"AWSAccount","accountId":"111122223333","principalId":"AROAEXAMPLE"},"sourceIPAddress":"198.51.100.7","eventSource":"sts.amazonaws.com"}`,
		`{"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::123456789012:assumed-role/Admin/alice@example.com"},"eventTime":"2026-10-21T03:00:00Z","eventID":"e"}`,
		`{"eventSource":"ec2.amazonaws.com","eventName":"AuthorizeSecurityGroupIngress","requestParameters":{"groupId":"sg-1","ipPermissions":{"items":[{"ipProtocol":"tcp","fromPort":22,"toPort":22,"ipRanges":{"items":[{"cidrIp":"0.0.0.0/0"}]},"ipv6Ranges":{"items":[{"cidrIpv6":"::/0"}]}}]}}}`,
		`{"eventSource":"ec2.amazonaws.com","eventName":"ModifySecurityGroupRules","requestParameters":{"ModifySecurityGroupRulesRequest":{"GroupId":"sg-1","SecurityGroupRule":{"SecurityGroupRuleId":"sgr-1","SecurityGroupRule":{"CidrIpv4":"0.0.0.0/1","IpProtocol":-1,"FromPort":1e99,"ToPort":null}}}}}`,
		`{"eventSource":"ec2.amazonaws.com","eventName":"DeleteFlowLogs","requestParameters":{"DeleteFlowLogsRequest":{"FlowLogId":[{"content":"fl-1"},"x",1]}}}`,
		`{"eventSource":"ec2.amazonaws.com","eventName":"ModifySnapshotAttribute","requestParameters":{"snapshotId":"snap-1","createVolumePermission":{"add":{"items":[{"group":"all"}]}}}}`,
		`{"eventSource":"s3.amazonaws.com","eventName":"PutBucketPolicy","requestParameters":{"bucketName":"example-bucket","bucketPolicy":{"Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:GetObject","a","b","c","d","e"],"Resource":"*"}]}}}`,
		`{"eventSource":"s3.amazonaws.com","eventName":"PutBucketPolicy","requestParameters":{"bucketName":"example-bucket","bucketPolicy":"{\"Statement\":{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":[\"*\"]},\"Action\":\"s3:*\"}}"}}`,
		`{"eventSource":"s3.amazonaws.com","eventName":"PutBucketAcl","requestParameters":{"x-amz-acl":["public-read"],"x-amz-grant-read":"uri=http://acs.amazonaws.com/groups/global/AllUsers","AccessControlPolicy":{"AccessControlList":{"Grant":{"Grantee":{"URI":"http://acs.amazonaws.com/groups/global/AuthenticatedUsers"},"Permission":"READ"}}}}}`,
		`{"eventSource":"s3.amazonaws.com","eventName":"PutBucketPublicAccessBlock","requestParameters":{"PublicAccessBlockConfiguration":{"BlockPublicAcls":true,"IgnorePublicAcls":"x"}}}`,
		`{"eventSource":"s3.amazonaws.com","eventName":"PutAccountPublicAccessBlock","requestParameters":{"PublicAccessBlockConfiguration":{"BlockPublicAcls":true,"IgnorePublicAcls":true,"BlockPublicPolicy":true,"RestrictPublicBuckets":true}}}`,
		`{"eventSource":"s3.amazonaws.com","eventName":"PutPublicAccessBlock","requestParameters":{"bucketName":"example-bucket","PublicAccessBlockConfiguration":{"BlockPublicAcls":1,"BlockPublicPolicy":null,"RestrictPublicBuckets":"true","Extra":true}}}`,
		`{"eventSource":"s3.amazonaws.com","eventName":"PutBucketPublicAccessBlock","requestParameters":{"bucketName":"example-bucket","PublicAccessBlockConfiguration":[true]}}`,
		`{"eventSource":"s3.amazonaws.com","eventName":"PutBucketLifecycle","requestParameters":{"LifecycleConfiguration":{"Rule":[{"Expiration":{"Days":1}},{"Expiration":{"Days":-3}},{"Expiration":"x"}]}}}`,
		`{"eventSource":"guardduty.amazonaws.com","eventName":"UpdateDetector","requestParameters":{"detectorId":"d","enable":false,"features":[{"name":"S3_DATA_EVENTS","status":"DISABLED"},7]}}`,
		`{"eventSource":"cloudtrail.amazonaws.com","eventName":"PutEventSelectors","requestParameters":{"trailName":"main","eventSelectors":[{"readWriteType":"WriteOnly","includeManagementEvents":true,"excludeManagementEventSources":["kms.amazonaws.com"]}],"advancedEventSelectors":[{"fieldSelectors":[{"field":"eventCategory","equals":["Management"]}]}]}}`,
		`{"eventSource":"logs.amazonaws.com","eventName":"PutRetentionPolicy","requestParameters":{"logGroupName":"prod-nginx-access","retentionInDays":1}}`,
		`{"eventSource":"wafv2.amazonaws.com","eventName":"PutLoggingConfiguration","requestParameters":{"loggingConfiguration":{"resourceArn":"arn:x","loggingFilter":{"defaultBehavior":"DROP","filters":[]}},"LoggingConfiguration":"x"}}`,
		`{"eventSource":"secretsmanager.amazonaws.com","eventName":"BatchGetSecretValue","requestParameters":{"secretIdList":["prod/db",1,null],"filters":[{"key":"name","values":["prod/"]}]}}`,
		`{"eventSource":"ssm.amazonaws.com","eventName":"GetParameters","requestParameters":{"names":["/example/prod/a"],"withDecryption":"yes"}}`,
		`{"userIdentity":{"type":"Root","arn":"arn:aws:iam::123456789012:root","accountId":"123456789012","invokedBy":"sso.amazonaws.com"},"sourceIPAddress":"sso.amazonaws.com","eventSource":"sso.amazonaws.com"}`,
		`{"userIdentity":{"type":"Root","accountId":"123456789012","invokedBy":"x) <!here> (.amazonaws.com"},"sourceIPAddress":"a\nb.amazonaws.com"}`,
		`{"userIdentity":{"type":"FutureType","arn":"arn:aws:sts::123456789012:assumed-role/Admin/alice@example.com","accountId":"123456789012"}}`,
		`{"userIdentity":{"arn":"arn:aws:sts::123456789012:assumed-role/Admin/alice@example.com"}}`,
		`{"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::123456789012:user/alice","accountId":"123456789012"},"eventSource":"sts.amazonaws.com","eventName":"AssumeRole","requestParameters":{"roleArn":"arn:aws:iam::111122223333:role/partner-admin","serialNumber":"arn:aws:iam::123456789012:mfa/alice"},"recipientAccountId":"123456789012"}`,
		`{"eventSource":"sts.amazonaws.com","eventName":"AssumeRole","requestParameters":{"serialNumber":["x"]},"recipientAccountId":"123456789012\n<!here>"}`,
		deniedAssume(deniedCaller, deniedMsg(deniedCaller, "arn:aws:iam::111122223333:role/none")),
		deniedAssume(deniedCaller, deniedMsg(deniedCaller, "arn:aws:iam::111122223333:role/none <!here>")),
		deniedAssume(deniedCaller, `{"m":1}`),
		`{"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::123456789012:assumed-role/gha-deploy/s"},"eventSource":"iam.amazonaws.com","eventName":"UpdateAssumeRolePolicy","requestParameters":{"roleName":"app","policyDocument":"{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":[\"*\",\"111122223333\"]}}]}"}}`,
		`{"eventSource":"iam.amazonaws.com","eventName":"CreateRole","requestParameters":{"roleName":"app","assumeRolePolicyDocument":{"Statement":{"Effect":"Allow","Principal":{"Federated":["cognito-identity.amazonaws.com",1]}}}}}`,
		oidcBody(ghProvider, "repo:example-org@1234567/example-repo@7654321:ref:refs/heads/main", "arn:aws:iam::123456789012:role/gha-deploy", ghAgent),
		oidcBody("cognito-identity.amazonaws.com", "ap-northeast-1:00000000-0000-0000-0000-000000000000", "arn:aws:iam::123456789012:role/app", ""),
		`{"userIdentity":{"type":"WebIdentityUser","userName":["x"],"identityProvider":{"a":1}},"eventSource":"sts.amazonaws.com","eventName":"AssumeRoleWithWebIdentity","userAgent":"exec-env/GitHubActions md/run_id#1\n<!here>"}`,
		ecsExecOK, ecsTaskAssume, ecsStartupRead, ghaAssume, ghaChainedAssume, signinRefresh,
		`{"userIdentity":{"type":"IAMUser","sessionContext":{"signInSessionArn":["x"]}},"eventSource":"signin.amazonaws.com","eventName":"CreateOAuth2Token","userAgent":"aws-cli/2.31.4\n<!here>","requestParameters":{"client_id":{"a":1}},"additionalEventData":{"signInSessionArn":"arn:aws:signin:x:123456789012:session/11111111-2222-3333-4444-555555555555\n","grant_type":7,"success":"TRUE","SignInSessionExtended":"false"}}`,
		`{"userIdentity":{"type":"AssumedRole","sessionContext":{"signInSessionArn":"arn:aws:signin:us-east-1:123456789012:session/11111111-2222-3333-4444-555555555555"}},"eventSource":"iam.amazonaws.com","eventName":"UpdateLoginProfile","requestParameters":{"userName":"bob","maxSigninSessionDuration":-0.5}}`,
		`{"eventSource":"iam.amazonaws.com","eventName":"UpdateLoginProfile","requestParameters":{"maxSigninSessionDuration":43200}}`,
		`{"userIdentity":{"type":"AWSService","invokedBy":"ecs-tasks.amazonaws.com"},"eventSource":"sts.amazonaws.com","eventName":"AssumeRole","requestParameters":{"roleArn":"ASIAEXAMPLE000000001"},"responseElements":{"credentials":{"accessKeyId":["ASIAEXAMPLE000000001"]}}}`,
		`{"userIdentity":{"type":"AssumedRole","accessKeyId":7,"arn":"arn:aws:sts::123456789012:assumed-role/r/s"},"eventSource":"secretsmanager.amazonaws.com","eventName":"GetSecretValue","requestParameters":{"secretId":"ASIAEXAMPLE00000000"}}`,
		`{"eventSource":"ecs.amazonaws.com","eventName":"ExecuteCommand","requestParameters":{"cluster":"arn:aws:ecs:x:1:cluster/a|b","task":["t"],"container":"","command":"sh\u0000\u202e-c x","interactive":"true"},"responseElements":{"session":{"sessionId":"ecs-execute-command-AB","tokenValue":"not-a-real-token","streamUrl":"wss://example.invalid/s?x=1"},"clusterArn":1}}`,
		`{"eventSource":"ecs.amazonaws.com","eventName":"ExecuteCommand","requestParameters":{"command":"not-a-real-token"},"responseElements":{"session":"x"}}`,
		`{"requestParameters":[],"responseElements":"x","additionalEventData":1,"resources":{}}`, `{"userIdentity":null,"resources":[null,{"ARN":1}]}`, `[]`, `null`, ``,
	} {
		f.Add(s)
	}
	kinds := map[record.PrincipalKind]bool{record.PrincipalRoot: true, record.PrincipalUser: true, record.PrincipalAssumedRole: true, record.PrincipalRole: true,
		record.PrincipalService: true, record.PrincipalUnknown: true}
	c := New("trail")
	f.Fuzz(func(t *testing.T, body string) {
		// 時刻と ID を API が返さないとき (本文から読む) も通す
		if e, ok := c.normalize(types.Event{CloudTrailEvent: &body}); ok && (e.EventID == "" || e.Time.IsZero()) {
			t.Fatalf("ID か時刻の無いイベントを受け入れた: %+v", e)
		}
		e, ok := c.normalize(ev("e-fuzz", fuzzEventTime, body))
		if !ok {
			var v any
			if json.Unmarshal([]byte(body), &v) == nil {
				if _, isObj := v.(map[string]any); isObj {
					var r rawEvent
					if json.Unmarshal([]byte(body), &r) == nil {
						t.Fatalf("読める本文を捨てた: %q", body)
					}
				}
			}
			return
		}
		if e.EventID != "e-fuzz" || !e.Time.Equal(fuzzEventTime) || e.Source != "trail" || e.Data == nil {
			t.Fatalf("API の ID・時刻を使っていない: %+v", e)
		}
		if !kinds[e.PrincipalKind] {
			t.Fatalf("知らない主体の種類: %q", e.PrincipalKind)
		}
		if strings.HasSuffix(e.IP, ".amazonaws.com") || e.IP == "AWS Internal" {
			t.Fatalf("サービス名を IP に入れた: %q", e.IP)
		}
		// invoked_by は決まった形のサービス名だけ (ログ由来の値を見出しに出さない)。サービスの主体の記録には足さない
		if v, has := e.Data["invoked_by"]; has {
			name, _ := v.(string)
			if got, ok := record.ServiceName(name); !ok || got != name || e.PrincipalKind == record.PrincipalService || e.IP != "" && e.IP == name {
				t.Fatalf("data.invoked_by が規則に合わない: %q (kind %s)", v, e.PrincipalKind)
			}
		}
		// 受け取ったアカウントは 12 桁の数字だけ。serialNumber は有無 (true) だけで、AssumeRole* 以外には付けない
		if v, has := e.Data["recipient_account"]; has {
			if s, _ := v.(string); !recipientAccountRe.MatchString(s) || strings.ContainsAny(s, "\n\r ") {
				t.Fatalf("data.recipient_account が 12 桁の数字でない: %q", v)
			}
		}
		if v, has := e.Data["mfa_serial"]; has && (v != true || !strings.HasPrefix(e.Name, "AssumeRole")) {
			t.Fatalf("data.mfa_serial が規則に合わない: %v (%s)", v, e.Name)
		}
		// 断られた引き受けの引き受け先は、断られた sts の AssumeRole で roleArn が無い記録にだけ付き、ロールの ARN の形
		if v, has := e.Data["denied_role_arn"]; has {
			if s, _ := v.(string); !deniedRoleShape.MatchString(s) || e.Name != "AssumeRole" || e.EventSource != "sts.amazonaws.com" || e.ErrorCode == "" || e.Data["role_arn"] != nil {
				t.Fatalf("data.denied_role_arn が規則に合わない: %q (%s %s %q)", v, e.EventSource, e.Name, e.ErrorCode)
			}
		}
		// 信頼ポリシーから読んだ値 (ADR 0056): UpdateAssumeRolePolicy / CreateRole にだけ付き、trust_policy は ok か unreadable。
		// unreadable なら `*` 以外の値を持たない。アカウントは 12 桁の数字だけ
		_, trustOp := trustPolicyParams[e.Name]
		trustOp = trustOp && e.EventSource == "iam.amazonaws.com"
		tp, hasTP := e.Data["trust_policy"]
		if hasTP != trustOp || hasTP && tp != "ok" && tp != "unreadable" {
			t.Fatalf("data.trust_policy が規則に合わない: %v (%s %s)", tp, e.EventSource, e.Name)
		}
		for _, k := range []string{"trust_wildcard", "trust_has_condition", "trust_accounts", "trust_federated"} {
			if _, has := e.Data[k]; has && (!trustOp || tp != "ok" && k != "trust_wildcard") {
				t.Fatalf("data.%s が規則に合わない (trust_policy %v, %s)", k, tp, e.Name)
			}
		}
		if l, ok := e.Data["trust_accounts"].([]string); ok {
			for _, a := range l {
				if !trustAccountRe.MatchString(a) {
					t.Fatalf("data.trust_accounts に 12 桁の数字でない値: %q", a)
				}
			}
		}
		// OIDC の引き受けから読んだ値 (ADR 0055): AssumeRoleWithWebIdentity にだけ付く。プロバイダは決まった形か unparsed、
		// sub は読めた各部分だけ (決まった形)。GitHub 以外・読めない sub では各部分を持たない。run_id は数字だけ
		isOIDC := e.EventSource == "sts.amazonaws.com" && e.Name == "AssumeRoleWithWebIdentity"
		str := func(k string) string { s, _ := e.Data[k].(string); return s }
		for k := range e.Data {
			if (strings.HasPrefix(k, "oidc_") || k == "gha_run_id") && !isOIDC {
				t.Fatalf("data.%s が AssumeRoleWithWebIdentity でない記録にある (%s)", k, e.Name)
			}
		}
		if isOIDC {
			p, form := str("oidc_provider"), str("oidc_sub_form")
			if p != record.OIDCProviderUnparsed && !record.ValidOIDCProvider(p) {
				t.Fatalf("data.oidc_provider が決まった形でない: %q", p)
			}
			if a := str("oidc_provider_account"); a != "" && !recipientAccountRe.MatchString(a) {
				t.Fatalf("data.oidc_provider_account: %q", a)
			}
			switch form {
			case record.OIDCSubGitHub:
				sub := record.GitHubSub{Repo: str("oidc_repo"), OwnerID: str("oidc_owner_id"), RepoID: str("oidc_repo_id"), Kind: str("oidc_sub_kind"), Ref: str("oidc_ref"), Environment: str("oidc_environment")}
				want := sub
				want.OwnerID, want.RepoID = "", ""
				if got, ok := record.ParseGitHubSub(sub.Normalized()); !ok || got != want || p != record.GitHubOIDCProvider {
					t.Fatalf("data の sub の各部分が決まった形でない: %+v", sub)
				}
			case record.OIDCSubUnparsed, record.OIDCSubNotRead:
				for _, k := range []string{"oidc_repo", "oidc_owner_id", "oidc_repo_id", "oidc_sub_kind", "oidc_ref", "oidc_environment"} {
					if _, has := e.Data[k]; has {
						t.Fatalf("読んでいない sub の値がある: data.%s", k)
					}
				}
				if (form == record.OIDCSubUnparsed) != (p == record.GitHubOIDCProvider) {
					t.Fatalf("data.oidc_sub_form %q とプロバイダ %q が合わない", form, p)
				}
			default:
				t.Fatalf("data.oidc_sub_form: %q", form)
			}
			if id, has := e.Data["gha_run_id"]; has {
				if s, _ := id.(string); s == "" || len(s) > 20 || strings.Trim(s, "0123456789") != "" || p != record.GitHubOIDCProvider {
					t.Fatalf("data.gha_run_id: %v", id)
				}
			}
			if e.PrincipalARN != "" && r0(body).UserIdentity.ARN == "" && r0(body).UserIdentity.SessionContext.SessionIssuer.ARN == "" && r0(body).UserIdentity.Type == "WebIdentityUser" {
				t.Fatalf("OIDC の引き受けの sub を主体にした: %q", e.PrincipalARN)
			}
		}
		// Public Access Block の要求から読んだ値 (ADR 0086 の 3 節): Put*PublicAccessBlock にだけ付く。pab_parsed は true だけで、
		// あれば pab_enabled と pab_disabled は重ならず、合わせて 4 項目ちょうど。無ければどちらの一覧も無い
		isPABPut := e.EventSource == "s3.amazonaws.com" && pabPutNames[e.Name]
		enabled, _ := e.Data["pab_enabled"].([]string)
		disabled, _ := e.Data["pab_disabled"].([]string)
		parsed, hasParsed := e.Data["pab_parsed"]
		if (hasParsed || enabled != nil || disabled != nil) && !isPABPut {
			t.Fatalf("data.pab_* が Put*PublicAccessBlock でない記録にある (%s %s)", e.EventSource, e.Name)
		}
		if hasParsed && parsed != true || !hasParsed && (enabled != nil || disabled != nil) {
			t.Fatalf("data.pab_parsed が規則に合わない: %v (%v / %v)", parsed, enabled, disabled)
		}
		if hasParsed {
			seen := map[string]bool{}
			for _, n := range append(append([]string(nil), enabled...), disabled...) {
				if !pabNames[n] || seen[n] {
					t.Fatalf("pab_enabled %v と pab_disabled %v が重なるか、知らない名前がある", enabled, disabled)
				}
				seen[n] = true
			}
			if len(seen) != len(pabNames) {
				t.Fatalf("pab_enabled %v と pab_disabled %v が 4 項目にならない", enabled, disabled)
			}
		}
		if _, err := json.Marshal(e); err != nil {
			t.Fatalf("イベントを JSON にできない: %v", err)
		}
		// 一覧の値は上限まで。入れ子は public_ingress の 1 段だけ (ポリシー全文などの大きな値を残さない。ADR 0026)
		for k, v := range e.Data {
			switch x := v.(type) {
			case string, bool, int, float64:
			case []string:
				if len(x) == 0 || len(x) > maxDetailItems {
					t.Fatalf("data.%s が %d 個", k, len(x))
				}
			case []any:
				if len(x) == 0 || len(x) > maxDetailItems || k != "public_ingress" {
					t.Fatalf("data.%s が %d 個", k, len(x))
				}
				for _, it := range x {
					for kk, vv := range it.(map[string]any) {
						switch vv.(type) {
						case string, int:
						default:
							t.Fatalf("data.%s.%s が入れ子: %T", k, kk, vv)
						}
					}
				}
			default:
				t.Fatalf("data.%s が想定外の型 %T", k, v)
			}
		}
		// ECS Exec (ADR 0072): ecs_ の値は ExecuteCommand にだけ付き、決まった形だけ。接続の認証に使う値 (tokenValue・streamUrl) は残さない
		isExec := e.EventSource == "ecs.amazonaws.com" && e.Name == "ExecuteCommand"
		for k, v := range e.Data {
			if !strings.HasPrefix(k, "ecs_") {
				continue
			}
			if !isExec {
				t.Fatalf("data.%s が ExecuteCommand でない記録にある (%s)", k, e.Name)
			}
			s, _ := v.(string)
			switch k {
			case "ecs_cluster", "ecs_container", "ecs_task":
				if _, ok := record.ECSName(s); !ok {
					t.Fatalf("data.%s が決まった形でない: %q", k, v)
				}
			case "ecs_session_id":
				if _, ok := record.ECSSessionID(s); !ok {
					t.Fatalf("data.%s が決まった形でない: %q", k, v)
				}
			case "ecs_command":
				if !record.CleanECSCommandOK(s) {
					t.Fatalf("data.ecs_command が整っていない: %q", v)
				}
			case "ecs_command_truncated", "ecs_interactive":
				if _, ok := v.(bool); !ok || (k == "ecs_command_truncated" && v != true) {
					t.Fatalf("data.%s: %v", k, v)
				}
			default:
				t.Fatalf("知らない data.%s", k)
			}
		}
		if isExec {
			sess, _ := r0(body).ResponseElements["session"].(map[string]any)
			for _, sk := range []string{"tokenValue", "streamUrl"} {
				secret, _ := sess[sk].(string)
				if len(secret) < 8 {
					continue
				}
				for k, v := range e.Data {
					if s, ok := v.(string); ok && strings.Contains(s, secret) && k != "ecs_command" {
						t.Fatalf("session.%s が data.%s に残った: %q", sk, k, s)
					}
				}
			}
		}
		// aws login のログインのセッション (ADR 0092): signin_session は形の合う ARN だけ。出し直しの値は signin の CreateOAuth2Token にだけ、決まった値だけ。
		// サインインの長さは iam の UpdateLoginProfile にだけ、0 以上の整数だけ (あれば signin_duration_changed も)
		isSignin := e.EventSource == "signin.amazonaws.com" && e.Name == "CreateOAuth2Token"
		isLoginProfile := e.EventSource == "iam.amazonaws.com" && e.Name == "UpdateLoginProfile"
		for k, v := range e.Data {
			switch k {
			case "signin_session":
				if s, _ := v.(string); !record.ValidSigninSession(s) {
					t.Fatalf("data.signin_session が決まった形でない: %q", v)
				}
			case "grant_type", "signin_client", "signin_success", "signin_extended", "cli_version":
				if !isSignin {
					t.Fatalf("data.%s が CreateOAuth2Token でない記録にある (%s %s)", k, e.EventSource, e.Name)
				}
				s, _ := v.(string)
				switch k {
				case "grant_type":
					if s != record.GrantAuthorizationCode && s != record.GrantRefreshToken && s != record.SigninOther {
						t.Fatalf("data.grant_type: %q", v)
					}
				case "signin_client":
					if s != record.SigninCrossDevice && s != record.SigninSameDevice && s != record.SigninOther {
						t.Fatalf("data.signin_client: %q", v)
					}
				case "cli_version":
					if got, ok := record.CLIVersion(s); !ok || got != s {
						t.Fatalf("data.cli_version が決まった形でない: %q", v)
					}
				default:
					if _, ok := v.(bool); !ok {
						t.Fatalf("data.%s が真偽でない: %#v", k, v)
					}
				}
			case "max_signin_session_duration":
				if n, ok := v.(int); !ok || n < 0 || n > maxSigninDuration || !isLoginProfile || e.Data["signin_duration_changed"] != true {
					t.Fatalf("data.max_signin_session_duration が規則に合わない: %#v (%s)", v, e.Name)
				}
			case "signin_duration_changed":
				if v != true || !isLoginProfile {
					t.Fatalf("data.signin_duration_changed が規則に合わない: %#v (%s)", v, e.Name)
				}
			}
		}
		// 認証情報のキー (ADR 0076): ハッシュは決まった記録にだけ、形の合うキーのときだけ付く。キーそのものは data に残さない
		raw := r0(body)
		issuedKey := ""
		if cred, ok := raw.ResponseElements["credentials"].(map[string]any); ok {
			issuedKey, _ = cred["accessKeyId"].(string)
		}
		sessionKey, _ := raw.UserIdentity.AccessKeyID.(string)
		wantIssued, issuedOK := record.SessionKeyHash(issuedKey)
		// 決定 (ADR 0081): 発行は ECS の AssumeRole・役割の連鎖の AssumeRole (呼び出し側が AssumedRole)・AssumeRoleWithWebIdentity だけ
		issuedOK = issuedOK && raw.EventSource == "sts.amazonaws.com" && raw.ErrorCode == "" &&
			(raw.EventName == "AssumeRole" && (raw.UserIdentity.Type == "AWSService" && raw.UserIdentity.InvokedBy == ecsTasksService || raw.UserIdentity.Type == "AssumedRole") ||
				raw.EventName == "AssumeRoleWithWebIdentity")
		if v, has := e.Data["issued_key_hash"]; has != issuedOK || has && v != wantIssued {
			t.Fatalf("data.issued_key_hash が規則に合わない: %v (%s %s)", v, raw.EventSource, raw.EventName)
		}
		wantSession, sessionOK := record.SessionKeyHash(sessionKey)
		// 決定 (ADR 0081。0076 の 7 節の「秘匿値の読み取りにだけ」を置き換える): userIdentity.type が AssumedRole の記録の全部
		sessionOK = sessionOK && raw.UserIdentity.Type == "AssumedRole"
		if v, has := e.Data["session_key_hash"]; has != sessionOK || has && v != wantSession {
			t.Fatalf("data.session_key_hash が規則に合わない: %v (%s %s)", v, raw.EventSource, raw.EventName)
		}
		for _, key := range []string{issuedKey, sessionKey} {
			if len(key) < 8 || strings.Contains(fuzzRest(body), key) {
				continue // ほかの欄 (呼ぶ側が書ける値) にも同じ文字列があるときは、その欄から残りうる
			}
			for k, v := range e.Data {
				if s, ok := v.(string); ok && strings.Contains(s, key) {
					t.Fatalf("認証情報のキーが data.%s に残った: %q", k, s)
				}
			}
		}
		DefaultNotable(e)
		// セッション名には個人名やメールアドレスが入る。種類が AssumedRole のときも、知らない種類のときも、ロールに寄せる
		// (IAMUser・Role・Root は AWS が決める種類で、その ARN はセッションの形にならない)
		if k := e.PrincipalKind; k == record.PrincipalAssumedRole || k == record.PrincipalUnknown {
			if role := roleARNFromSession(e.PrincipalARN); role != "" {
				t.Fatalf("セッションの ARN が主体に残った (ロールに寄せられる形なのに): %q (%s)", e.PrincipalARN, k)
			}
		}
	})
}

// FuzzWAFLoggingDetail の性質: 鍵の綴り (小文字始まり・大文字始まり) で結果が変わらない。フィルタの値が null でなければ logging_filter が付き、
// それ以外では付かない。フィルタの中身は残さない。
func FuzzWAFLoggingDetail(f *testing.F) {
	for _, s := range []string{`null`, `{}`, `{"defaultBehavior":"DROP","filters":[]}`, `[]`, `"x"`, `0`, `false`} {
		f.Add("arn:x", s)
	}
	f.Add("", `{}`)
	f.Fuzz(func(t *testing.T, arn, filter string) {
		var v any
		if json.Unmarshal([]byte(filter), &v) != nil {
			return
		}
		lower, upper, del := map[string]any{}, map[string]any{}, map[string]any{}
		extractDetail("wafv2.amazonaws.com", "PutLoggingConfiguration", map[string]any{"loggingConfiguration": map[string]any{"resourceArn": arn, "loggingFilter": v}}, lower)
		extractDetail("wafv2.amazonaws.com", "PutLoggingConfiguration", map[string]any{"LoggingConfiguration": map[string]any{"ResourceArn": arn, "LoggingFilter": v}}, upper)
		extractDetail("wafv2.amazonaws.com", "DeleteLoggingConfiguration", map[string]any{"resourceArn": arn}, del)
		want := map[string]any{}
		if arn != "" {
			want["resource_arn"] = arn
		}
		if !reflect.DeepEqual(del, want) {
			t.Fatalf("delete: %v, want %v", del, want)
		}
		if v != nil {
			want["logging_filter"] = true
		}
		if !reflect.DeepEqual(lower, want) || !reflect.DeepEqual(upper, want) {
			t.Fatalf("lower %v, upper %v, want %v", lower, upper, want)
		}
	})
}

func FuzzRoleARNFromSession(f *testing.F) {
	for _, s := range []string{"arn:aws:sts::123456789012:assumed-role/Admin/alice@example.com", "arn:aws:sts::123456789012:assumed-role/Admin", "arn:aws:sts::123456789012:assumed-role//x",
		"arn:aws:iam::123456789012:role/Admin", "arn:aws:sts:::assumed-role/a/b/c", "x:assumed-role/a/b", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, arn string) {
		role := roleARNFromSession(arn)
		if role == "" {
			return
		}
		rest, ok := strings.CutPrefix(role, "arn:aws:iam::")
		acct, name, ok2 := strings.Cut(rest, ":role/")
		if !ok || !ok2 || name == "" || strings.Contains(name, "/") {
			t.Fatalf("roleARNFromSession(%q) = %q: ロールの ARN の形でない", arn, role)
		}
		// セッション名 (ロール名の次の区間) は結果に入らない
		if want := "arn:aws:sts::" + acct + ":assumed-role/" + name; arn != want && !strings.HasPrefix(arn, want+"/") {
			t.Fatalf("roleARNFromSession(%q) = %q: 元の ARN と対応しない", arn, role)
		}
	})
}

// バケットポリシーとセキュリティグループの公開の判定。見逃す側に倒れない性質を確かめる。
func FuzzPublicStatements(f *testing.F) {
	allow := `"Effect":"Allow","Action":"s3:GetObject","Resource":"*"`
	for _, s := range []string{
		`{` + allow + `,"Principal":"*"}`,
		`{` + allow + `,"Principal":"*","Condition":{"IpAddress":{"aws:SourceIp":"0.0.0.0/0"}}}`,
		`{` + allow + `,"Principal":"*","Condition":{"IpAddress":{"aws:SourceIp":["192.0.2.0/24","::/0"]}}}`,
		`{` + allow + `,"Principal":"*","Condition":{"NotIpAddress":{"aws:SourceIp":"192.0.2.1/32"}}}`,
		`{` + allow + `,"Principal":"*","Condition":{"StringLike":{"aws:PrincipalArn":"*"}}}`,
		`{` + allow + `,"Principal":"*","Condition":{"ArnLike":{"aws:PrincipalArn":"arn:aws:iam::*:role/x"}}}`,
		`{` + allow + `,"Principal":"*","Condition":{"StringEqualsIfExists":{"aws:SourceVpce":"vpce-1"}}}`,
		`{` + allow + `,"NotPrincipal":{"AWS":"arn:aws:iam::111122223333:root"}}`,
		`{` + allow + `,"Principal":"*","Condition":{"StringEquals":{"aws:SourceVpce":"vpce-1"}}}`,
		`{` + allow + `,"Principal":{"AWS":"arn:aws:iam::123456789012:root"}}`,
		`{"Effect":"Deny","Principal":"*","Action":"s3:*"}`, `{"Sid":"x","Effect":"Allow","Principal":{"AWS":["*"]},"Action":["a","b","c","d","e","f","g"],"Condition":{"ForAnyValue:StringLike":{"aws:PrincipalOrgPaths":["o-1/*"]}}}`,
		`{"Condition":[],"Principal":7,"Action":{}}`, `7`,
	} {
		f.Add(`{"Statement":[`+s+`]}`, "0.0.0.0/0")
	}
	for _, c := range []string{"::/0", "0.0.0.0/1", "128.0.0.0/1", "8000::/1", "1.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16", "203.0.113.0/24", "fc00::/7", "fe80::/10", "::ffff:0.0.0.0/96", "not-a-cidr", ""} {
		f.Add(`{"Statement":{"Effect":"Allow","Principal":"*"}}`, c)
	}
	open := map[string]any{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}
	f.Fuzz(func(t *testing.T, policy, cidr string) {
		var v any
		_ = json.Unmarshal([]byte(policy), &v)
		public, sts := publicStatements(v)
		if public != (len(sts) > 0) || len(sts) > maxDetailItems {
			t.Fatalf("public=%v、ステートメント %d 個", public, len(sts))
		}
		// CloudTrail は本文を文字列で持つこともある。同じ判定になる
		if _, isObj := v.(map[string]any); isObj {
			if p2, s2 := publicStatements(policy); p2 != public || strings.Join(s2, "\n") != strings.Join(sts, "\n") {
				t.Fatalf("文字列のポリシーで判定が変わった: %v %v / %v %v", public, sts, p2, s2)
			}
		}
		pol := objectOf(v)
		all := objects(pol["Statement"])
		// 条件を外すと公開の範囲は広がるだけ (公開だったものが公開でなくなることは無い)
		// 条件なしで誰にでも許可するステートメントを足せば、必ず公開
		var bare, plus []any
		for _, st := range all {
			c := map[string]any{}
			for k, x := range st {
				if k != "Condition" {
					c[k] = x
				}
			}
			bare = append(bare, c)
			plus = append(plus, st)
		}
		if p, _ := publicStatements(map[string]any{"Statement": bare}); public && !p {
			t.Fatalf("条件を外したら公開でなくなった: %s", policy)
		}
		if p, _ := publicStatements(map[string]any{"Statement": append(plus, open)}); !p {
			t.Fatalf("誰にでも許可するステートメントを足しても公開にならない: %s", policy)
		}

		// 広い CIDR は公開で、送信元の条件にしても絞り込みにならない
		if publicCIDR(cidr) {
			p, err := netip.ParsePrefix(cidr)
			if err != nil || (p.Addr().Is4() && p.Bits() > maxPublicBits4) || (!p.Addr().Is4() && p.Bits() > maxPublicBits6) {
				t.Fatalf("publicCIDR(%q) が広くない範囲を公開とした", cidr)
			}
			if restricted(map[string]any{"IpAddress": map[string]any{"aws:SourceIp": []any{"192.0.2.0/24", cidr}}}) {
				t.Fatalf("広い CIDR %q を絞り込みとみなした", cidr)
			}
		} else if p, err := netip.ParsePrefix(cidr); err == nil && p.Bits() == 0 {
			t.Fatalf("publicCIDR(%q) が全開放を公開としなかった", cidr)
		}
		// 条件の値が何であっても、否定の演算子と IfExists は絞り込みにならない
		for _, op := range []string{"NotIpAddress", "StringNotEquals", "StringEqualsIfExists", "Null", cidr} {
			if restricted(map[string]any{op: map[string]any{"aws:SourceIp": cidr}}) && !restrictingOperator(op) {
				t.Fatalf("演算子 %q を絞り込みとみなした", op)
			}
		}
	})
}

// r0 は本文を rawEvent として読む (読めなければゼロ値)。
// fuzzRest は本文から認証情報のキーの 2 つの欄を除いた残り (JSON)。
func fuzzRest(body string) string {
	var m map[string]any
	if json.Unmarshal([]byte(body), &m) != nil {
		return ""
	}
	if u, ok := m["userIdentity"].(map[string]any); ok {
		delete(u, "accessKeyId")
	}
	if re, ok := m["responseElements"].(map[string]any); ok {
		if c, ok := re["credentials"].(map[string]any); ok {
			delete(c, "accessKeyId")
		}
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(m)
	return b.String()
}

func r0(body string) rawEvent {
	var r rawEvent
	_ = json.Unmarshal([]byte(body), &r)
	return r
}

// FuzzReadTrailFile は trail の S3 のファイル (ADR 0063) を読む。ファイルはバケットに書ける者が置ける値で、信用できない (ADR 0037)。
// 規則: パニックしない。誤りは中身の誤り (ErrInvalidTrailFile) だけ (読み手は通信の失敗を起こさない)。解いた大きさの上限を超えて読まない。
// 返した記録のうち管理イベントでないもの (data event など) は、collector が trail_event・principal_seen にしない。
func FuzzReadTrailFile(f *testing.F) {
	for _, s := range []string{
		`{"Records":[]}`, `{"Records":null}`, `{"Records":[1,"x",null,{}]}`, `{}`, `[]`, `null`, ``,
		`{"Records":[` + rootLogin + `,` + iamChange + `]}`,
		`{"Records":[{"eventID":"d","eventTime":"2026-10-21T01:00:00Z","eventCategory":"Data","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::123456789012:user/alice"},"sourceIPAddress":"198.51.100.7"}]}`,
		`{"Records":[{"eventID":"n","eventTime":"2026-10-21T01:00:00Z","eventCategory":"NetworkActivity"}]}`,
		`{"Records":[{"eventID":"m","eventTime":"2026-10-21T01:00:00Z","eventCategory":"management"}]}`,
		`{"Records":[{"eventCategory":["Management"]},{"eventID":"x","eventTime":"2026-10-21T01:00:00Z"}]}`,
	} {
		f.Add([]byte(s), true)
	}
	f.Add([]byte("this file is plain text, not gzip"), false)
	const max = 1 << 16
	f.Fuzz(func(t *testing.T, body []byte, compress bool) {
		in := body
		if compress {
			in = cloudtrailtest.Gzip(body)
		}
		recs, n, err := ReadTrailFile(bytes.NewReader(in), max)
		if n > max+1 {
			t.Fatalf("read %d bytes, over the limit %d", n, max)
		}
		if err != nil {
			if !errors.Is(err, ErrInvalidTrailFile) && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("an error from a byte slice should be a content error: %v", err)
			}
			if recs != nil {
				t.Fatalf("records with an error: %+v", recs)
			}
			return
		}
		for _, r := range recs {
			if !managementEvent(r) && (r.EventCategory == "" || r.EventCategory == "Management") {
				t.Fatalf("managementEvent disagrees: %q", r.EventCategory)
			}
			if managementEvent(r) && r.EventCategory != "" && r.EventCategory != "Management" {
				t.Fatalf("non-management event accepted: %q", r.EventCategory)
			}
		}
	})
}

var (
	pabPutNames = map[string]bool{"PutBucketPublicAccessBlock": true, "PutPublicAccessBlock": true, "PutAccountPublicAccessBlock": true}
	pabNames    = map[string]bool{"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": true, "RestrictPublicBuckets": true}
)
