package server

import (
	"testing"
	"time"
)

func TestTargetCoordinatorRelayDedupAndSprayExclusion(t *testing.T) {
	c := NewTargetCoordinator()

	act1, _ := c.RegisterRelay("task1", "127.0.0.1:9001", "172.19.0.3:22", "worker-a")
	if act1 != "registered" {
		t.Fatalf("expected registered, got %s", act1)
	}
	act2, _ := c.RegisterRelay("task1", "127.0.0.1:9001", "172.19.0.3:22", "worker-b")
	if act2 != "reuse" {
		t.Fatalf("expected reuse, got %s", act2)
	}
	act3, _ := c.RegisterRelay("task1", "127.0.0.1:9001", "172.19.0.2:80", "worker-c")
	if act3 != "conflict" {
		t.Fatalf("expected conflict, got %s", act3)
	}

	d1 := c.ClaimSpray("task1", "http://172.19.0.3:21", "worker-a", time.Minute)
	if !d1.Allowed {
		t.Fatal("first worker should acquire spray lease")
	}
	d2 := c.ClaimSpray("task1", "http://172.19.0.3:21", "worker-b", time.Minute)
	if d2.Allowed || d2.Reason != "spray_lock_held" {
		t.Fatalf("expected spray_lock_held, got %+v", d2)
	}

	c.MarkCompromised("task1", "172.19.0.3:22", "worker-a", "ssh session")
	d3 := c.ClaimSpray("task1", "http://172.19.0.3:21", "worker-a", time.Minute)
	if d3.Allowed || d3.Reason != "target_already_compromised" {
		t.Fatalf("expected target_already_compromised, got %+v", d3)
	}

	c.MarkRateLimited("task1", "https://oa.example.com/login", "worker-b", "429", time.Minute)
	d4 := c.ClaimSpray("task1", "https://oa.example.com/api", "worker-c", time.Minute)
	if d4.Allowed || d4.Reason != "target_rate_limited" {
		t.Fatalf("expected target_rate_limited, got %+v", d4)
	}
}
