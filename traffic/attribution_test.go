package traffic

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestAttributionHeadersStrippedBeforeTargetAndIndexedByIntent(t *testing.T) {
	var seenHeaders http.Header
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok-body-123"))
	}))
	defer target.Close()

	addr := freeLoopbackAddr(t)
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatalf("Open traffic: %v", err)
	}
	defer tr.Close()
	go func() { _ = tr.Start() }()
	for i := 0; i < 30; i++ {
		if c, err := net.DialTimeout("tcp", addr, 50*time.Millisecond); err == nil {
			_ = c.Close()
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	rawProxy := tr.ProxyAddr()
	if !strings.Contains(rawProxy, "://") {
		rawProxy = "http://" + rawProxy
	}
	proxyURL, err := url.Parse(rawProxy)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	req, _ := http.NewRequest("GET", target.URL+"/login?x=1", nil)
	req.Header.Set(HeaderTaskID, "task-42")
	req.Header.Set(HeaderIntentID, "intent-99")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxy request failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()

	if seenHeaders.Get(HeaderTaskID) != "" || seenHeaders.Get(HeaderIntentID) != "" {
		t.Fatalf("internal attribution headers leaked to target: %v", seenHeaders)
	}

	targetURL, _ := url.Parse(target.URL)
	matched, err := tr.QueryAttributed(targetURL.Host, "intent-99", "", "", 0, 5)
	if err != nil {
		t.Fatalf("QueryAttributed: %v", err)
	}
	if len(matched) != 1 {
		t.Fatalf("expected 1 exchange for intent-99, got %d", len(matched))
	}
	other, err := tr.QueryAttributed(targetURL.Host, "intent-other", "", "", 0, 5)
	if err != nil {
		t.Fatalf("QueryAttributed other: %v", err)
	}
	if len(other) != 0 {
		t.Fatalf("expected 0 exchanges for intent-other, got %d", len(other))
	}
}
