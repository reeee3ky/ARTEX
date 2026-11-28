package db

import "testing"

func TestEvidenceShardKeyDeterministicAndDistinct(t *testing.T) {
	k1 := EvidenceShardKey("finding:101")
	k1b := EvidenceShardKey("finding:101")
	k2 := EvidenceShardKey("finding:202")
	if k1 <= 0 || k1 != k1b {
		t.Fatalf("expected positive deterministic shard key, got %d vs %d", k1, k1b)
	}
	if k1 == k2 {
		t.Fatalf("expected distinct shard keys for different findings, both %d", k1)
	}
}
