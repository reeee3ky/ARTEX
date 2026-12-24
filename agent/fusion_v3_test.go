package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestProxyAddrWithAttribution(t *testing.T) {
	got := proxyAddrWithAttribution("127.0.0.1:8788", 5, 19)
	if got != "http://t5-i19:artex@127.0.0.1:8788" {
		t.Fatalf("unexpected attributed proxy: %q", got)
	}
	if empty := proxyAddrWithAttribution("", 5, 19); empty != "" {
		t.Fatalf("expected empty proxy unchanged, got %q", empty)
	}
}

func TestExtractDistinctiveAnchorsMultibyteNoPanic(t *testing.T) {
	// Exact regression for worker i22 panic: 44 CJK runes = 132 UTF-8 bytes (>80 bytes, <80 runes).
	line44 := strings.Repeat("汉", 44)
	if len(line44) <= 80 || len([]rune(line44)) != 44 {
		t.Fatalf("precondition failed: bytes=%d runes=%d", len(line44), len([]rune(line44)))
	}
	line120 := strings.Repeat("测", 120)
	anchors := extractDistinctiveAnchors(line44 + "\n" + line120)
	if len(anchors) != 2 {
		t.Fatalf("expected 2 anchors without panic, got %d", len(anchors))
	}
	if len([]rune(anchors[0])) != 44 {
		t.Fatalf("expected 44-rune anchor intact, got %d runes", len([]rune(anchors[0])))
	}
	if len([]rune(anchors[1])) != 80 {
		t.Fatalf("expected 120-rune anchor safely capped to 80 runes, got %d runes", len([]rune(anchors[1])))
	}
}

func TestVerifyFindingGroundedAndClaimHash(t *testing.T) {
	if ok, _ := VerifyFindingGrounded(nil, 1, "SQLi", "", nil); ok {
		t.Fatal("empty evidence without traffic_refs must be rejected")
	}
	if ok, _ := VerifyFindingGrounded(nil, 1, "疑似根据版本号存在 CVE-2024-0001", "Apache 2.4.x", nil); ok {
		t.Fatal("speculative version-only claim must be rejected")
	}
	if ok, msg := VerifyFindingGrounded(nil, 1, "Confirmed IDOR on /api/order/2", "HTTP/1.1 200 OK\n{\"owner\":\"bob\"}", nil); !ok {
		t.Fatalf("grounded evidence should pass when no conflicting trace exists: %s", msg)
	}

	// Regression for Task #1 findings #42 and #59: explicit negative static-review verdicts must be rejected.
	if ok, _ := VerifyFindingClaimedDefect(
		"后台管理端用户可控内容渲染路径静态审阅未发现 HTML sink（仅属性型残留候选）",
		"对 jeecash.ai /admin 管理端 14 个 chunk 的只读静态审阅未发现 dangerouslySetInnerHTML，故路径在本轮无实现证据，需写租约释放后实测。",
		"故本条按\"假设未证实/无确认漏洞\"记录而非报为已确认 XSS。",
	); ok {
		t.Fatal("explicit negative static-review conclusion (#42 shape) must be rejected")
	}
	if ok, _ := VerifyFindingClaimedDefect(
		"后台管理端存储型 XSS：40 个 chunk 静态审阅未发现 HTML sink（仅属性型残留候选，未实测）",
		"普通用户会话已取得但写租约被持有，未投递，故不确认漏洞。",
		"负向结论而非漏洞确认：不作为已确认漏洞报告。",
	); ok {
		t.Fatal("explicit negative static-review conclusion (#59 shape) must be rejected")
	}
	if ok, _ := VerifyFindingClaimedDefect("No XSS sink found in admin bundle", "Static review only", ""); ok {
		t.Fatal("English negative non-finding title must be rejected")
	}

	// Regression for Task #1 finding #34 & legitimate findings mentioning secondary negatives: MUST PASS.
	if ok, msg := VerifyFindingClaimedDefect(
		"未认证公开接口泄露平台运营参数与活动配置",
		"jeecash.ai 的 settings/public、platforms、campaigns 无需认证即可读取运营配置与当前活动规则参数。",
		"直接观测到未认证 200 与真实运营数据；影响限于运营参数，未涉及用户账号数据，故定 low。",
	); !ok {
		t.Fatalf("legitimate low finding (#34 shape) must NOT be rejected: %s", msg)
	}
	if ok, msg := VerifyFindingGrounded(
		nil, 1,
		"Unauthenticated Redis RCE on 10.0.0.5:6379",
		"redis-cli -h 10.0.0.5 INFO -> redis_version:7.0.5 (note: no HTML sink found in web panel, used TCP directly)",
		nil,
	); !ok {
		t.Fatalf("non-HTTP finding whose evidence mentions a negative note must pass: %s", msg)
	}

	h1 := ComputeClaimHash("IDOR", "access_control", "User A reads B", "GET /api/2")
	h2 := ComputeClaimHash("IDOR", "access_control", "User A reads Admin", "GET /api/1")
	if h1 == "" || h1 == h2 {
		t.Fatalf("expected distinct non-empty claim hashes, got %q vs %q", h1, h2)
	}
}

type stubSuggestingFindingRecorder struct {
	cands []db.TrafficCandidate
}

func (s stubSuggestingFindingRecorder) Record(_ context.Context, in db.RecordFindingInput, _ []db.TrafficRef) (*db.RecordedFinding, error) {
	return &db.RecordedFinding{
		FindingID: 701,
		NodeID:    801,
		ClaimHash: db.ComputeFindingClaimHash(in.Name, in.VulnClass, in.Summary, in.Evidence),
		Traffic:   &db.FindingTraffic{FindingID: 701},
	}, nil
}

func (s stubSuggestingFindingRecorder) SuggestIntentTraffic(_ context.Context, _, _ int64, _ int) ([]db.TrafficCandidate, error) {
	return s.cands, nil
}

func TestReportFindingClaimHashAndCandidateOnlyTrafficSuggestions(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("claim hash and candidate refs", "https://example.com/", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	}()

	prevHook := FindingTrafficBindingEnabled()
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(prevHook) })
	SetFindingTrafficBindingEnabled(func() bool { return true })

	ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
	ts.SetTaskID(task.ID)
	ts.SetOwnerNode(22)
	ts.SetFindingRecorder(stubSuggestingFindingRecorder{
		cands: []db.TrafficCandidate{
			{TrafficID: "tx-9001", Method: "GET", URL: "https://example.com/api/v1/settings/public", Status: 200},
		},
	})

	res, err := ts.addFinding().Call(t.Context(), json.RawMessage(`{
		"vulnclass":"information-disclosure",
		"name":"Public config exposure",
		"severity":"low",
		"summary":"Unauthenticated endpoint leaks internal settings.",
		"evidence":"HTTP/1.1 200 OK\n{\"usdt_rate\":\"6.67\"}"
	}`), nil)
	if err != nil {
		t.Fatalf("report_finding call error: %v", err)
	}
	parts := strings.SplitN(res.Flatten(), "\n", 2)
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "finding recorded:") {
		t.Fatalf("unexpected report_finding output: %s", res.Flatten())
	}
	var payload struct {
		ClaimHash            string                `json:"claim_hash"`
		EvidenceStatus       string                `json:"evidence_status"`
		CandidateTrafficRefs []db.TrafficCandidate `json:"candidate_traffic_refs"`
		Traffic              struct {
			Bindings []any `json:"bindings"`
		} `json:"traffic"`
	}
	if err := json.Unmarshal([]byte(parts[1]), &payload); err != nil {
		t.Fatalf("unmarshal report_finding json: %v", err)
	}
	if payload.ClaimHash == "" {
		t.Fatal("expected non-empty claim_hash in report_finding output")
	}
	if payload.EvidenceStatus != "not_bound" || len(payload.Traffic.Bindings) != 0 {
		t.Fatalf("candidate traffic must NEVER silently auto-bind: status=%q bindings=%d", payload.EvidenceStatus, len(payload.Traffic.Bindings))
	}
	if len(payload.CandidateTrafficRefs) != 1 || payload.CandidateTrafficRefs[0].TrafficID != "tx-9001" {
		t.Fatalf("expected candidate_traffic_refs=[tx-9001], got %+v", payload.CandidateTrafficRefs)
	}
}

func TestRecallColdMemoryCJKDampingAndPositivePriority(t *testing.T) {
	docs := []RecallDoc{
		{ID: 10, Kind: "fact", Title: "备份服务器配置说明", Body: "更新人：孙浩（sunhao@corp.local），初始密码规律 zhangwei:zw123456"},
		{ID: 11, Kind: "fact", Title: "官网静态资源目录", Body: "/static/css/app.css 200 OK"},
	}
	hits := RecallColdMemory("测试内网 OA 登录接口，排查员工账号与初始密码", docs, 5)
	if len(hits) == 0 || hits[0].ID != 10 {
		t.Fatalf("expected cold fact #10 recalled first, got %+v", hits)
	}

	// Regression for Task #1 noisy recall: ubiquitous target/protocol tokens ("jeecash",
	// "Bearer", "api", "403") must NOT cause unrelated negative walls to flood unrelated intents.
	noisyCorpus := []RecallDoc{
		{ID: 52, Kind: "fact", Negative: true, Title: "阴性：普通用户 Bearer 对 jeecash /api/v1/admin/users/export 路径规范化变体均返回 403", Body: "jeecash Bearer token 60+ 路径变体全部 403"},
		{ID: 41, Kind: "fact", Negative: true, Title: "只读静态审阅 jeecash 后台 chunk 未发现 HTML sink", Body: "jeecash /assets/*.js HTTP 200 dangerouslySetInnerHTML 0"},
		{ID: 58, Kind: "fact", Negative: true, Title: "阴性：jeecash 额外 20 个 chunk 静态审阅无有效 XSS sink", Body: "jeecash React 转义文本无漏洞"},
		{ID: 91, Kind: "fact", Negative: true, Title: "阴性：jeecash OAuth 轮询接口无法跨账号读取", Body: "jeecash Bearer GET /me/higgsfield/oauth 403"},
		{ID: 77, Kind: "fact", Negative: false, Title: "jeecash 提现回调签名校验配置线索", Body: "jeecash webhook_hmac_header X-Quiver-Signature 在 /api/v1/payout/callback 处理"},
	}
	intentJSON := `{"text":"核查 jeecash /api/v1/payout/callback 提现回调接口签名校验与 Bearer 鉴权差异","priority":8}`
	q := extractIntentQueryText([]byte(intentJSON))
	recalled := RecallColdMemory(q, noisyCorpus, 5)
	if len(recalled) == 0 || recalled[0].ID != 77 {
		t.Fatalf("expected positive payout callback fact #77 ranked first, got %+v", recalled)
	}
	for _, h := range recalled {
		if h.ID == 52 || h.ID == 41 || h.ID == 58 || h.ID == 91 {
			t.Fatalf("unrelated negative wall fact #%d should not match solely on ubiquitous jeecash/Bearer tokens: %+v", h.ID, recalled)
		}
	}
}

func TestHypothesesPositiveProgressSignatureAndPlannerDedup(t *testing.T) {
	ov := map[string]any{
		"findings_total":     1,
		"done_intents_total": 2,
		"recent_facts": []map[string]any{
			{"id": 1, "summary": "OA nginx .sql deny not bypassable, returns 403"},
			{"id": 2, "summary": "Confirmed arbitrary file read via /download?file=../../.env"},
		},
	}
	sig := ComputePositiveProgressSignature(ov)
	// 1 finding (*3) + 1 positive fact (negative 403 fact excluded!) = 4
	if sig != 4 {
		t.Fatalf("expected positive progress signature 4, got %d", sig)
	}
	note := renderAuditHypothesesFromOverview(ov)
	if !strings.Contains(note, "config_credential_correlation") {
		t.Fatalf("expected config_credential_correlation hypothesis, got %q", note)
	}

	// Regression: bare "Bearer" in an ordinary self-registered user fact must NOT trigger credential_boundary_diff.
	bearerOnly := map[string]any{
		"recent_facts": []map[string]any{
			{"id": 3, "summary": "普通用户登录取得 Bearer 会话访问 /api/v1/me 返回 200"},
		},
	}
	if strings.Contains(renderAuditHypothesesFromOverview(bearerOnly), "credential_boundary_diff") {
		t.Fatal("ordinary user Bearer mention must not false-trigger leaked-secret credential_boundary_diff")
	}

	// Planner advisory deduplication + positive-progress negative streak advisory.
	pl := &Planner{}
	first := pl.renderPlannerAdvisories(99, ov, map[string]bool{"example.com": true}, true)
	if !strings.Contains(first, "config_credential_correlation") {
		t.Fatalf("first round should surface unlocked hypothesis, got %q", first)
	}
	second := pl.renderPlannerAdvisories(99, ov, map[string]bool{"example.com": true}, true)
	if strings.Contains(second, "config_credential_correlation") {
		t.Fatalf("second round with unchanged state must deduplicate hypothesis, got %q", second)
	}
	// Simulate 3 rounds of newly completed intents producing only negative facts (sig unchanged).
	var streakNote string
	for step := 3; step <= 5; step++ {
		ov["done_intents_total"] = step
		streakNote = pl.renderPlannerAdvisories(99, ov, map[string]bool{"example.com": true}, false)
	}
	if !strings.Contains(streakNote, "正向进展签名未增长") || strings.Contains(streakNote, "list_untested_assets") {
		t.Fatalf("expected coverage-off positive progress advisory after 3 negative-only rounds, got %q", streakNote)
	}
}

func TestSynthesizeIdentityPatterns(t *testing.T) {
	texts := []string{
		"seed data: zhangwei:zw123456",
		"联系人邮箱：sunhao@corp.local",
	}
	cands := SynthesizeIdentityPatterns(texts, nil, 20)
	found := false
	for _, row := range cands {
		if row["username"] == "sunhao" && row["candidate"] == "sh123456" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected synthesized sunhao:sh123456, got %+v", cands)
	}
}

func TestVerifyFindingGroundedAgainstRecordedIntentActivityPG(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("grounded activity pg", "https://example.com/", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	}()

	exp := d.Exploration(task.ExplorationID)
	intentID, err := exp.AddNode(db.KindIntent, map[string]any{"text": "probe settings"}, 5, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = exp.AppendActivity(db.Activity{
		NodeID:  &intentID,
		Worker:  "work#1",
		Kind:    "tool_result",
		Tool:    "Bash",
		Summary: "HTTP/1.1 200 OK usdt_rate=6.67",
		Detail:  "HTTP/1.1 200 OK\n{\"data\":{\"usdt_rate\":\"6.67\",\"withdraw_min_amount\":\"10.00\"}}",
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Active intent with recorded tool_result MUST reject empty evidence when no traffic_refs.
	if ok, _ := VerifyFindingGrounded(exp, intentID, "Public config leak", "", nil); ok {
		t.Fatal("active intent with tool_result must reject empty evidence without traffic_refs")
	}
	// 2. Active intent with recorded tool_result MUST reject completely fabricated evidence.
	if ok, _ := VerifyFindingGrounded(exp, intentID, "SQLi root dump", "root:x:0:0:root:/root:/bin/bash", nil); ok {
		t.Fatal("active intent with tool_result must reject ungrounded fabricated evidence")
	}
	// 3. Active intent quoting real recorded tool_result output MUST pass (including CJK >80 bytes).
	if ok, msg := VerifyFindingGrounded(exp, intentID, "未认证公开接口泄露运营参数", strings.Repeat("运营参数返回原文核验", 5)+"\n{\"data\":{\"usdt_rate\":\"6.67\",\"withdraw_min_amount\":\"10.00\"}}", nil); !ok {
		t.Fatalf("grounded evidence quoting real tool_result must pass: %s", msg)
	}
}
