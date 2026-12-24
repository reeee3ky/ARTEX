package server

import (
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

// RelayEntry records an active port forward established by a worker.
type RelayEntry struct {
	Local  string `json:"local"`
	Target string `json:"target"`
	Owner  string `json:"owner"`
	At     int64  `json:"at"`
}

// SprayDecision reports whether a worker may probe credentials on a target.
type SprayDecision struct {
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason,omitempty"`
	Holder  string `json:"holder,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

type sprayLease struct {
	Owner  string
	Until  time.Time
	Target string
}

type targetState struct {
	Reason string // "compromised" or "rate_limited"
	Owner  string
	Detail string
	Until  time.Time // zero = permanent (compromised)
}

// TargetCoordinator prevents concurrent workers on the same task from colliding
// on relay ports, running duplicate credential sprays, or hammering an already
// compromised / WAF-banned host.
type TargetCoordinator struct {
	mu      sync.Mutex
	relays  map[string]RelayEntry  // taskKey+"|"+local -> RelayEntry
	sprays  map[string]sprayLease  // taskKey+"|"+target -> sprayLease
	halted  map[string]targetState // taskKey+"|"+host -> targetState
}

func NewTargetCoordinator() *TargetCoordinator {
	return &TargetCoordinator{
		relays: map[string]RelayEntry{},
		sprays: map[string]sprayLease{},
		halted: map[string]targetState{},
	}
}

func normHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	if h, _, err := net.SplitHostPort(raw); err == nil {
		return strings.ToLower(strings.Trim(h, "[]"))
	}
	return strings.ToLower(strings.Trim(raw, "[]"))
}

func (c *TargetCoordinator) RegisterRelay(taskID, local, target, owner string) (action string, entry RelayEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := taskID + "|" + strings.ToLower(strings.TrimSpace(local))
	tgt := strings.ToLower(strings.TrimSpace(target))
	if ex, ok := c.relays[k]; ok {
		if ex.Target == tgt {
			return "reuse", ex
		}
		return "conflict", ex
	}
	e := RelayEntry{Local: strings.ToLower(strings.TrimSpace(local)), Target: tgt, Owner: owner, At: time.Now().Unix()}
	c.relays[k] = e
	return "registered", e
}

// ActiveRelayEndpoints returns registered local/target endpoints for taskID so
// intent process reaping preserves active relays across intents.
func (c *TargetCoordinator) ActiveRelayEndpoints(taskID string) []string {
	if c == nil || strings.TrimSpace(taskID) == "" {
		return nil
	}
	prefix := strings.TrimSpace(taskID) + "|"
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for k, e := range c.relays {
		if strings.HasPrefix(k, prefix) {
			if e.Local != "" {
				out = append(out, e.Local)
			}
			if e.Target != "" {
				out = append(out, e.Target)
			}
		}
	}
	return out
}

func (c *TargetCoordinator) ClaimSpray(taskID, target, owner string, ttl time.Duration) SprayDecision {
	now := time.Now()
	host := normHost(target)
	tgt := strings.ToLower(strings.TrimSpace(target))
	c.mu.Lock()
	defer c.mu.Unlock()
	hk := taskID + "|" + host
	if st, ok := c.halted[hk]; ok {
		if st.Until.IsZero() || now.Before(st.Until) {
			return SprayDecision{Allowed: false, Reason: st.Reason, Holder: st.Owner, Detail: st.Detail}
		}
		delete(c.halted, hk)
	}
	sk := taskID + "|" + tgt
	if lease, ok := c.sprays[sk]; ok && now.Before(lease.Until) && lease.Owner != owner {
		return SprayDecision{Allowed: false, Reason: "spray_lock_held", Holder: lease.Owner}
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	c.sprays[sk] = sprayLease{Owner: owner, Target: tgt, Until: now.Add(ttl)}
	return SprayDecision{Allowed: true, Holder: owner}
}

func (c *TargetCoordinator) MarkCompromised(taskID, target, owner, detail string) {
	host := normHost(target)
	if host == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.halted[taskID+"|"+host] = targetState{Reason: "target_already_compromised", Owner: owner, Detail: detail}
	for k := range c.sprays {
		if strings.HasPrefix(k, taskID+"|") && normHost(strings.TrimPrefix(k, taskID+"|")) == host {
			delete(c.sprays, k)
		}
	}
}

func (c *TargetCoordinator) MarkRateLimited(taskID, target, owner, detail string, cooldown time.Duration) {
	host := normHost(target)
	if host == "" {
		return
	}
	if cooldown <= 0 {
		cooldown = 2 * time.Minute
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.halted[taskID+"|"+host] = targetState{
		Reason: "target_rate_limited",
		Owner:  owner,
		Detail: detail,
		Until:  time.Now().Add(cooldown),
	}
}
