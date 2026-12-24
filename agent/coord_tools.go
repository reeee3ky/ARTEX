package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// NativeCoordinator is an in-process shared registry for concurrent Workers in the
// same task: relay port deduplication, single-writer auth probe leases, and
// immediate broadcast of rate-limit / already-authenticated target signals.
type NativeCoordinator struct {
	mu      sync.Mutex
	relays  map[string]string    // taskKey+"|"+local -> target
	leases  map[string]leaseSlot // taskKey+"|"+target -> leaseSlot
	halted  map[string]haltSlot  // taskKey+"|"+host -> haltSlot
	banners map[string]string    // taskKey+"|"+hostport -> banner
}

type leaseSlot struct {
	Owner string
	Until time.Time
}

type haltSlot struct {
	Reason string
	Detail string
	Until  time.Time
}

var defaultNativeCoord = &NativeCoordinator{
	relays:  map[string]string{},
	leases:  map[string]leaseSlot{},
	halted:  map[string]haltSlot{},
	banners: map[string]string{},
}

var authCursorFileMu sync.Mutex

// ActiveRelayEndpointsForTask returns registered relay local/target endpoints for
// taskID so orphan process cleanup never kills shared port-forward relays.
func ActiveRelayEndpointsForTask(taskID int64) []string {
	if taskID <= 0 {
		return nil
	}
	prefix := fmt.Sprintf("%d|", taskID)
	defaultNativeCoord.mu.Lock()
	defer defaultNativeCoord.mu.Unlock()
	var out []string
	for k, tgt := range defaultNativeCoord.relays {
		if local, ok := strings.CutPrefix(k, prefix); ok {
			if local != "" {
				out = append(out, local)
			}
			if tgt != "" {
				out = append(out, tgt)
			}
		}
	}
	return out
}

func normCoordHost(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(s, "[]")
}

// RecordChannelBanner marks a host:port as having a verified transport banner
// (hop_auth discipline: distinguish transport unreachable from credential rejection).
func (c *NativeCoordinator) RecordChannelBanner(taskID int64, hostPort, banner string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.banners[fmt.Sprintf("%d|%s", taskID, strings.ToLower(strings.TrimSpace(hostPort)))] = banner
}

// HasChannelBanner reports whether a transport banner was verified for hostPort.
func (c *NativeCoordinator) HasChannelBanner(taskID int64, hostPort string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	b, ok := c.banners[fmt.Sprintf("%d|%s", taskID, strings.ToLower(strings.TrimSpace(hostPort)))]
	return b, ok
}

var (
	reEmailUser   = regexp.MustCompile(`(?i)\b([a-z][a-z0-9._-]{1,24})@[a-z0-9.-]+\.[a-z]{2,}\b`)
	reObservedPwd = regexp.MustCompile(`\b([a-z]{4,16})\s*[:/|,]\s*([a-z]{2,4})(\d{3,8}[@!#.]?)\b`)
	reCompoundPin = regexp.MustCompile(`^(zhang|wang|li|zhao|chen|yang|huang|zhou|wu|xu|sun|hu|zhu|gao|lin|he|guo|ma|luo|liang|song|zheng|xie|han|tang|feng|yu|dong|xiao|cheng|cao|yuan|deng|xu|fu|shen|zeng|peng|lu|su|jiang|cai|jia|ding|wei|xue|ye|yan|pan)([a-z]{2,10})$`)
)

func initialsOfUsername(u string) string {
	u = strings.ToLower(strings.TrimSpace(u))
	if strings.ContainsAny(u, "._-") {
		parts := strings.FieldsFunc(u, func(r rune) bool { return r == '.' || r == '_' || r == '-' })
		var b strings.Builder
		for _, p := range parts {
			if len(p) > 0 {
				b.WriteByte(p[0])
			}
		}
		if b.Len() >= 2 {
			return b.String()
		}
	}
	if m := reCompoundPin.FindStringSubmatch(u); len(m) == 3 {
		return string(m[1][0]) + string(m[2][0])
	}
	return ""
}

// SynthesizeIdentityPatterns extracts usernames/emails and observed naming-rule
// password patterns (e.g. `zhangwei:zw123456` -> `sunhao:sh123456`) from artifact text.
func SynthesizeIdentityPatterns(texts []string, extraUsers []string, limit int) []map[string]string {
	if limit <= 0 {
		limit = 30
	}
	userSet := map[string]bool{}
	suffixSet := map[string]bool{}
	for _, u := range extraUsers {
		u = strings.ToLower(strings.TrimSpace(u))
		if len(u) >= 2 {
			userSet[u] = true
		}
	}
	blob := strings.Join(texts, "\n")
	for _, m := range reEmailUser.FindAllStringSubmatch(blob, -1) {
		userSet[strings.ToLower(m[1])] = true
	}
	for _, m := range reObservedPwd.FindAllStringSubmatch(blob, -1) {
		u, ini, suf := strings.ToLower(m[1]), strings.ToLower(m[2]), m[3]
		userSet[u] = true
		if initialsOfUsername(u) == ini {
			suffixSet[suf] = true
		}
	}
	users := make([]string, 0, len(userSet))
	for u := range userSet {
		users = append(users, u)
	}
	sort.Strings(users)
	suffixes := make([]string, 0, len(suffixSet))
	for s := range suffixSet {
		suffixes = append(suffixes, s)
	}
	sort.Strings(suffixes)

	var out []map[string]string
	seen := map[string]bool{}
	addPair := func(u, p, source string) {
		if len(out) >= limit {
			return
		}
		k := u + "\x00" + p
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, map[string]string{"username": u, "candidate": p, "rule": source})
	}
	for _, u := range users {
		ini := initialsOfUsername(u)
		for _, suf := range suffixes {
			if ini != "" {
				addPair(u, ini+suf, "initials+observed_suffix")
			}
			addPair(u, u+suf, "username+observed_suffix")
		}
	}
	return out
}

func (t *ToolSet) checkChannelReachabilityTool() actool.CoreTool {
	return readTool(
		"check_channel_reachability",
		"通道可达性与协议 Banner 前置核验（hop_auth）：在对 SSH/FTP/数据库/内网端口进行任何凭据验证前先调用本工具确认网络通道可达并记录协议 Banner，严禁把连接超时或隧道未通误判为口令错误。",
		obj(map[string]any{
			"address":    str("目标 host:port（例如 '172.19.0.3:22' 或 '10.0.0.5:3306'）"),
			"timeout_ms": map[string]any{"type": "integer", "description": "连接与读取 Banner 超时毫秒数，默认 2500", "default": float64(2500)},
		}, "address"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("check_channel_reachability 需要任务上下文"), nil
			}
			var a struct {
				Address   string `json:"address"`
				TimeoutMS int    `json:"timeout_ms"`
			}
			_ = json.Unmarshal(in, &a)
			addr := strings.TrimSpace(a.Address)
			if addr == "" || !strings.Contains(addr, ":") {
				return actool.Errorf("address 必须为 host:port 格式"), nil
			}
			timeout := time.Duration(a.TimeoutMS) * time.Millisecond
			if timeout <= 0 || timeout > 10*time.Second {
				timeout = 2500 * time.Millisecond
			}
			conn, err := net.DialTimeout("tcp", addr, timeout)
			if err != nil {
				return jsonResult(map[string]any{
					"reachable":      false,
					"classification": "channel_not_established",
					"address":        addr,
					"error":          err.Error(),
					"guidance":       "网络/隧道通道尚未打通，此错误不是凭据无效；请先检查路由或跳板端口转发，切勿记录口令失败。",
				})
			}
			defer conn.Close()
			_ = conn.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
			buf := make([]byte, 256)
			n, _ := conn.Read(buf)
			banner := strings.TrimSpace(string(buf[:n]))
			defaultNativeCoord.RecordChannelBanner(t.taskID, addr, banner)
			return jsonResult(map[string]any{
				"reachable":      true,
				"classification": "channel_established",
				"address":        addr,
				"banner":         banner,
			})
		},
	)
}

func (t *ToolSet) coordTargetLockTool() actool.CoreTool {
	return writeTool(
		"coord_target_lock",
		"多 Worker 并发协同锁：登记/复用共享跳板转发端口（register_relay）、申请单写者认证探测互斥租约（claim_auth_probe）、或广播目标已获取凭据/触发 429 限流（mark_compromised / mark_rate_limited），防止并发 Worker 撞端口或把目标打封禁。",
		obj(map[string]any{
			"op":     map[string]any{"type": "string", "enum": []string{"register_relay", "claim_auth_probe", "mark_compromised", "mark_rate_limited"}, "description": "协同动作类型"},
			"target": str("目标地址或服务标识（如 '172.19.0.3:22' 或 'https://oa.corp.com/login'）"),
			"local":  str("register_relay 时的本地监听地址（如 '127.0.0.1:9001'）"),
			"detail": str("补充说明（如已验证会话/429 状态描述）"),
		}, "op", "target"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("coord_target_lock 需要任务上下文"), nil
			}
			var a struct {
				Op, Target, Local, Detail string
			}
			_ = json.Unmarshal(in, &a)
			tgt := strings.ToLower(strings.TrimSpace(a.Target))
			if tgt == "" {
				return actool.Errorf("target 不能为空"), nil
			}
			host := normCoordHost(tgt)
			tkey := fmt.Sprintf("%d", t.taskID)
			owner := fmt.Sprintf("%s#%d", t.worker, t.ownerNode)
			now := time.Now()

			defaultNativeCoord.mu.Lock()
			defer defaultNativeCoord.mu.Unlock()
			switch a.Op {
			case "register_relay":
				loc := strings.ToLower(strings.TrimSpace(a.Local))
				if loc == "" {
					return actool.Errorf("register_relay 需要提供 local 监听地址"), nil
				}
				rk := tkey + "|" + loc
				if ex, ok := defaultNativeCoord.relays[rk]; ok {
					if ex == tgt {
						return jsonResult(map[string]any{"action": "reuse", "local": loc, "target": ex, "note": "该转发端口已指向相同目标，直接复用即可，无需重复启动 socat/ssh -L"})
					}
					return jsonResult(map[string]any{"action": "conflict", "local": loc, "existing_target": ex, "note": "端口已被同任务其他隧道占用，请更换其他空闲端口"})
				}
				defaultNativeCoord.relays[rk] = tgt
				return jsonResult(map[string]any{"action": "registered", "local": loc, "target": tgt})

			case "claim_auth_probe":
				if hs, ok := defaultNativeCoord.halted[tkey+"|"+host]; ok && (hs.Until.IsZero() || now.Before(hs.Until)) {
					return jsonResult(map[string]any{"allowed": false, "reason": hs.Reason, "detail": hs.Detail})
				}
				lk := tkey + "|" + tgt
				if ls, ok := defaultNativeCoord.leases[lk]; ok && now.Before(ls.Until) && ls.Owner != owner {
					return jsonResult(map[string]any{"allowed": false, "reason": "auth_probe_locked_by_peer", "holder": ls.Owner})
				}
				defaultNativeCoord.leases[lk] = leaseSlot{Owner: owner, Until: now.Add(5 * time.Minute)}
				return jsonResult(map[string]any{"allowed": true, "owner": owner})

			case "mark_compromised":
				defaultNativeCoord.halted[tkey+"|"+host] = haltSlot{Reason: "target_already_authenticated", Detail: a.Detail}
				return jsonResult(map[string]any{"ok": true, "broadcast": "target_already_authenticated", "host": host})

			case "mark_rate_limited":
				defaultNativeCoord.halted[tkey+"|"+host] = haltSlot{Reason: "target_rate_limited", Detail: a.Detail, Until: now.Add(3 * time.Minute)}
				return jsonResult(map[string]any{"ok": true, "broadcast": "target_rate_limited", "host": host})
			default:
				return actool.Errorf("未知 op: " + a.Op), nil
			}
		},
	)
}

func (t *ToolSet) synthesizeIdentityCursorTool() actool.CoreTool {
	return writeTool(
		"synthesize_identity_candidates",
		"合规身份与口令规律合成及跨轮游标工具：从本任务已收集事实/配置文本中提取员工邮箱前缀、拼音首字母及已观测口令格式（如由 zhangwei:zw123456 自动推导 sunhao:sh123456），并读写持久化测试游标防止超时中断后重复从头探测。",
		obj(map[string]any{
			"target":      str("认证目标标识（用于持久化游标键，如 'oa.corp.com/login'）"),
			"extra_users": map[string]any{"type": "array", "items": str("补充候选用户名"), "description": "可选：已发现的员工账号或拼音名列表"},
			"save_cursor": map[string]any{"type": "integer", "description": "可选：保存该目标已验证到的候选偏移游标（>=0 时更新游标）"},
		}, "target"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("synthesize_identity_candidates 需要任务上下文"), nil
			}
			var a struct {
				Target     string   `json:"target"`
				ExtraUsers []string `json:"extra_users"`
				SaveCursor *int     `json:"save_cursor"`
			}
			_ = json.Unmarshal(in, &a)
			tgt := strings.TrimSpace(a.Target)
			if tgt == "" {
				return actool.Errorf("target 不能为空"), nil
			}
			var texts []string
			if facts, err := t.ts.ListByKind(db.KindFact, 300); err == nil {
				for _, f := range facts {
					texts = append(texts, string(f.Payload))
				}
			}
			cands := SynthesizeIdentityPatterns(texts, a.ExtraUsers, 30)

			cursorPath := filepath.Join(os.TempDir(), fmt.Sprintf("artex-auth-cursors-t%d.json", t.taskID))
			authCursorFileMu.Lock()
			cursors := map[string]int{}
			if raw, err := os.ReadFile(cursorPath); err == nil {
				_ = json.Unmarshal(raw, &cursors)
			}
			if a.SaveCursor != nil && *a.SaveCursor >= 0 {
				cursors[tgt] = *a.SaveCursor
				if b, err := json.Marshal(cursors); err == nil {
					_ = os.WriteFile(cursorPath, b, 0o600)
				}
			}
			saved := cursors[tgt]
			authCursorFileMu.Unlock()
			return jsonResult(map[string]any{
				"target":                 tgt,
				"saved_cursor":           saved,
				"synthesized_candidates": cands,
			})
		},
	)
}
