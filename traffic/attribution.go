package traffic

import (
	"context"
	"database/sql"
	"encoding/base64"
	"strings"
	"sync"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const (
	HeaderTaskID    = "X-Artex-Task-Id"
	HeaderIntentID  = "X-Artex-Intent-Id"
	HeaderProxyAuth = "Proxy-Authorization"
)

type flowAttribution struct {
	TaskID   string
	IntentID string
}

var (
	flowAttributions sync.Map // flow.Id.String() -> flowAttribution
	connAttributions sync.Map // ClientConn.Id.String() -> flowAttribution (for HTTPS CONNECT tunnels)
)

func parseTagPair(token string) (taskID, intentID string) {
	for _, part := range strings.Split(token, "-") {
		if strings.HasPrefix(part, "t") && len(part) > 1 {
			taskID = part[1:]
		} else if strings.HasPrefix(part, "i") && len(part) > 1 {
			intentID = part[1:]
		}
	}
	return taskID, intentID
}

// parseProxyAuthIdentity supports both `t<task>-i<intent>:artex` AND
// `artex-pace:t<task>-i<intent>` (preserving 0.7.1 egress.IsPaceMarker).
func parseProxyAuthIdentity(raw string) (taskID, intentID string) {
	scheme, enc, ok := strings.Cut(strings.TrimSpace(raw), " ")
	if !ok || !strings.EqualFold(scheme, "basic") {
		return "", ""
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return "", ""
	}
	user, pass, _ := strings.Cut(string(decoded), ":")
	t1, i1 := parseTagPair(user)
	if t1 != "" || i1 != "" {
		return t1, i1
	}
	return parseTagPair(pass)
}

func captureFlowAttribution(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.Request.Header == nil {
		return
	}
	taskID := strings.TrimSpace(f.Request.Header.Get(HeaderTaskID))
	intentID := strings.TrimSpace(f.Request.Header.Get(HeaderIntentID))
	if pTask, pIntent := parseProxyAuthIdentity(f.Request.Header.Get(HeaderProxyAuth)); pTask != "" || pIntent != "" {
		if taskID == "" {
			taskID = pTask
		}
		if intentID == "" {
			intentID = pIntent
		}
	}
	f.Request.Header.Del(HeaderTaskID)
	f.Request.Header.Del(HeaderIntentID)
	if taskID == "" && intentID == "" && f.ConnContext != nil && f.ConnContext.ClientConn != nil {
		if v, ok := connAttributions.Load(f.ConnContext.ClientConn.Id.String()); ok {
			ca := v.(flowAttribution)
			taskID, intentID = ca.TaskID, ca.IntentID
		}
	}
	if taskID != "" || intentID != "" {
		attr := flowAttribution{TaskID: taskID, IntentID: intentID}
		flowAttributions.Store(f.Id.String(), attr)
		if f.ConnContext != nil && f.ConnContext.ClientConn != nil {
			connAttributions.Store(f.ConnContext.ClientConn.Id.String(), attr)
		}
	}
}

func takeFlowAttribution(f *mproxy.Flow) flowAttribution {
	if f == nil {
		return flowAttribution{}
	}
	if v, ok := flowAttributions.LoadAndDelete(f.Id.String()); ok {
		return v.(flowAttribution)
	}
	if f.ConnContext != nil && f.ConnContext.ClientConn != nil {
		if v, ok := connAttributions.Load(f.ConnContext.ClientConn.Id.String()); ok {
			return v.(flowAttribution)
		}
	}
	return flowAttribution{}
}

func migrateAttributionColumns(ctx context.Context, conn *sql.Conn) error {
	for _, stmt := range []string{
		`ALTER TABLE exchanges ADD COLUMN task_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE exchanges ADD COLUMN intent_id TEXT NOT NULL DEFAULT ''`,
	} {
		if _, err := conn.ExecContext(ctx, stmt); err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
			return err
		}
	}
	_, err := conn.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS idx_ex_intent ON exchanges(intent_id)`)
	return err
}
