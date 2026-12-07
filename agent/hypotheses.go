package agent

import (
	"fmt"
	"regexp"
	"strings"
)

// AuditHypothesis is a deterministic, zero-LLM-cost second-order verification
// suggestion derived from facts/findings already recorded in the exploration graph.
type AuditHypothesis struct {
	Tactic    string
	Direction string
	Criterion string
}

var (
	reFileReadCue = regexp.MustCompile(`(?i)\b(lfi|arbitrary file read|path traversal|/etc/passwd|\.env|config\.php|application\.yml)\b|任意文件读|目录穿越|配置文件泄露`)
	reSecretCue   = regexp.MustCompile(`(?i)\b(api[_-]?key|jwt[_-]?secret|access[_-]?key|bearer|secret_key|ak/sk|private[_-]?key)\b|密钥泄露|签名密钥|令牌泄露`)
	reSSRFCue     = regexp.MustCompile(`(?i)\b(ssrf|server-side request|url fetch|proxy\.php)\b|服务端请求伪造`)
	reSessionCue  = regexp.MustCompile(`(?i)\b(login success|authenticated session|admin cookie|valid credential)\b|登录成功|获取会话|后台登录|有效凭据`)
	reSourceCue   = regexp.MustCompile(`(?i)\b(\.git|source leak|backup\.zip|www\.zip|init\.sql|jar|war)\b|源码泄露|备份包`)
)

// ComputePositiveProgressSignature counts substantive forward progress in the
// exploration overview, deliberately excluding negative/exclusion-only facts so
// negative findings never mask a planner stall.
func ComputePositiveProgressSignature(ov map[string]any) int {
	score := 0
	if ft, ok := ov["findings_total"].(int); ok {
		score += ft * 3
	}
	if facts, ok := ov["recent_facts"].([]map[string]any); ok {
		for _, f := range facts {
			sum := fmt.Sprint(f["summary"])
			if sum != "" && !IsNegativeConclusion(sum) {
				score++
			}
		}
	}
	return score
}

// DeriveAuditHypotheses inspects the graph overview and proposes deterministic
// second-order verification chains that models commonly overlook after point findings.
func DeriveAuditHypotheses(ov map[string]any, limit int) []AuditHypothesis {
	if limit <= 0 {
		limit = 3
	}
	var corpus strings.Builder
	if findings, ok := ov["finding_list"].([]map[string]any); ok {
		for _, f := range findings {
			corpus.WriteString(fmt.Sprint(f["summary"]))
			corpus.WriteByte('\n')
		}
	}
	if facts, ok := ov["recent_facts"].([]map[string]any); ok {
		for _, f := range facts {
			s := fmt.Sprint(f["summary"])
			if !IsNegativeConclusion(s) {
				corpus.WriteString(s)
				corpus.WriteByte('\n')
			}
		}
	}
	blob := corpus.String()
	if strings.TrimSpace(blob) == "" {
		return nil
	}

	var out []AuditHypothesis
	add := func(h AuditHypothesis) {
		if len(out) < limit {
			out = append(out, h)
		}
	}
	if reFileReadCue.MatchString(blob) {
		add(AuditHypothesis{
			Tactic:    "config_credential_correlation",
			Direction: "基于已确认的文件/配置读取能力，核查应用配置、环境变量及连接串在范围内关联服务上的认证边界",
			Criterion: "读取到可定位来源的配置项并在对应授权服务上完成有效性与权限边界核验",
		})
	}
	if reSecretCue.MatchString(blob) {
		add(AuditHypothesis{
			Tactic:    "credential_boundary_diff",
			Direction: "针对已发现的密钥/令牌，对比同一接口携带与不携带凭据时的 401/403/200 授权响应差异",
			Criterion: "获得可归因于该密钥的受保护接口访问控制差异证据",
		})
	}
	if reSSRFCue.MatchString(blob) {
		add(AuditHypothesis{
			Tactic:    "internal_reachability_audit",
			Direction: "通过已证实的服务端请求通道核实回环与内网可达服务指纹（严禁测试机直连越界地址）",
			Criterion: "响应报文证实请求经目标服务端到达内网/回环资产并取得协议或服务标识",
		})
	}
	if reSessionCue.MatchString(blob) {
		add(AuditHypothesis{
			Tactic:    "post_auth_access_control",
			Direction: "已有合法认证会话不等同测试完结：系统梳理后认证功能路由，核验水平越权与管理接口垂直权限边界",
			Criterion: "完成后认证核心接口清单盘点并得出明确的权限隔离或越权验证结论",
		})
	}
	if reSourceCue.MatchString(blob) {
		add(AuditHypothesis{
			Tactic:    "route_and_sink_inventory",
			Direction: "从已获取的源码/结构文件中提取路由表、鉴权中间件覆盖率及高风险参数处理点逐项核实",
			Criterion: "形成源码路由到实际运行端点的可复现验证结论",
		})
	}
	return out
}

func renderAuditHypothesesFromOverview(ov map[string]any) string {
	hyps := DeriveAuditHypotheses(ov, 3)
	if len(hyps) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【二阶纵深验证建议（系统由已有正向发现确定性推导，若尚无对应意图覆盖可择优派发）】：\n")
	for _, h := range hyps {
		b.WriteString(fmt.Sprintf("- [%s] %s（验收判据：%s）\n", h.Tactic, h.Direction, h.Criterion))
	}
	return b.String()
}
