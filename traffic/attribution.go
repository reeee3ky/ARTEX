package traffic

import (
	"context"
	"database/sql"
	"encoding/base64"
	"net/http"
	"strings"
	"sync"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const (
	HeaderTaskID   = "X-Artex-Task-Id"
	HeaderIntentID = "X-Artex-Intent-Id"
	HeaderProxyAuth = "Proxy-Authorization"
)

func parseProxyAuthIdentity(raw string) (taskID, intentID string) {
	raw = strings.TrimSpace(raw)
	if len(raw) < 7 || !strings.EqualFold(raw[:6], "basic ") {
		return "", ""
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw[6:]))
	if err != nil {
		return "", ""
	}
	user, _, _ := strings.Cut(string(decoded), ":")
	// Format: t<taskID>-i<intentID>
	for _, part := range strings.Split(user, "-") {
		if strings.HasPrefix(part, "t") && len(part) > 1 {
			taskID = part[1:]
		} else if strings.HasPrefix(part, "i") && len(part) > 1 {
			intentID = part[1:]
		}
	}
	return taskID, intentID
}

type flowAttribution struct {
	TaskID   string
	IntentID string
}

var flowAttributions sync.Map // string(flow.Id) -> flowAttribution

// stripAndCaptureAttribution extracts internal task/intent attribution headers
// from req and removes them in-place so the target server never receives them.
func stripAndCaptureAttribution(req *http.Request) flowAttribution {
	if req == nil || req.Header == nil {
		return flowAttribution{}
	}
	attr := flowAttribution{
		TaskID:   strings.TrimSpace(req.Header.Get(HeaderTaskID)),
		IntentID: strings.TrimSpace(req.Header.Get(HeaderIntentID)),
	}
	req.Header.Del(HeaderTaskID)
	req.Header.Del(HeaderIntentID)
	return attr
}

func (s *sink) Requestheaders(f *mproxy.Flow) {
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
	f.Request.Header.Del(HeaderProxyAuth)
	if taskID != "" || intentID != "" {
		flowAttributions.Store(f.Id.String(), flowAttribution{TaskID: taskID, IntentID: intentID})
	}
}

func takeFlowAttribution(f *mproxy.Flow) flowAttribution {
	if f == nil {
		return flowAttribution{}
	}
	if v, ok := flowAttributions.LoadAndDelete(f.Id.String()); ok {
		return v.(flowAttribution)
	}
	if f.Request != nil && f.Request.Header != nil {
		taskID := strings.TrimSpace(f.Request.Header.Get(HeaderTaskID))
		intentID := strings.TrimSpace(f.Request.Header.Get(HeaderIntentID))
		f.Request.Header.Del(HeaderTaskID)
		f.Request.Header.Del(HeaderIntentID)
		return flowAttribution{TaskID: taskID, IntentID: intentID}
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
