package agent

import (
	"strings"
	"testing"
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
	h1 := ComputeClaimHash("IDOR", "access_control", "User A reads B", "GET /api/2")
	h2 := ComputeClaimHash("IDOR", "access_control", "User A reads Admin", "GET /api/1")
	if h1 == "" || h1 == h2 {
		t.Fatalf("expected distinct non-empty claim hashes, got %q vs %q", h1, h2)
	}
}

func TestRecallColdMemoryCJKAndTokens(t *testing.T) {
	docs := []RecallDoc{
		{ID: 10, Kind: "fact", Title: "备份服务器配置说明", Body: "更新人：孙浩（sunhao@corp.local），初始密码规律 zhangwei:zw123456"},
		{ID: 11, Kind: "fact", Title: "官网静态资源目录", Body: "/static/css/app.css 200 OK"},
	}
	hits := RecallColdMemory("测试内网 OA 登录接口，排查员工账号与初始密码", docs, 5)
	if len(hits) == 0 || hits[0].ID != 10 {
		t.Fatalf("expected cold fact #10 recalled first, got %+v", hits)
	}
}

func TestHypothesesAndPositiveProgressSignature(t *testing.T) {
	ov := map[string]any{
		"findings_total": 1,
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
