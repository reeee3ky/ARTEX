package server

import "testing"

func TestParseBatchTargetLinesAndHostRules(t *testing.T) {
	lines := parseBatchTargetLines([]string{
		"# comment line\nhttps://Portal.Example.com/login # portal\nhttp://10.20.30.40:8080/api\nhttps://portal.example.com/login\n\n  sub.corp.org  ",
	})
	if len(lines) != 3 {
		t.Fatalf("expected 3 deduplicated targets, got %d: %v", len(lines), lines)
	}

	k1, p1, l1 := targetHostRule(lines[0])
	if k1 != "exact_domain" || p1 != "portal.example.com" || l1 != "Portal.Example.com" {
		t.Fatalf("unexpected domain rule: kind=%q pattern=%q label=%q", k1, p1, l1)
	}

	k2, p2, l2 := targetHostRule(lines[1])
	if k2 != "exact_ip" || p2 != "10.20.30.40" || l2 != "10.20.30.40:8080" {
		t.Fatalf("unexpected ip rule: kind=%q pattern=%q label=%q", k2, p2, l2)
	}

	desc := formatBatchTaskDescription("重点核查越权与接口鉴权：{target}", "https://a.example.com")
	if desc != "重点核查越权与接口鉴权：https://a.example.com" {
		t.Fatalf("unexpected templated description: %q", desc)
	}

	shortGoal := normalizeOperatorGoal("挖掘漏洞", "测试 https://a.example.com", "", false)
	if err := goalGateCheck(shortGoal); err != nil {
		t.Fatalf("expected normalized concise Chinese goal to pass goalGateCheck, got %v (goal=%q)", err, shortGoal)
	}
	batchGoal := normalizeOperatorGoal("", "", "https://b.example.com", false)
	if err := goalGateCheck(batchGoal); err != nil {
		t.Fatalf("expected normalized batch goal to pass goalGateCheck, got %v (goal=%q)", err, batchGoal)
	}
}
