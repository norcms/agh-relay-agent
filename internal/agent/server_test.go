package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/norcms/agh-relay-agent/nginx"
	"github.com/norcms/agh-relay-agent/proto"
	"github.com/norcms/agh-relay-agent/sysmetrics"
)

type agentRunner struct{ calls int }

func (r *agentRunner) Run(context.Context, []string) (string, error) { r.calls++; return "", nil }
func (*agentRunner) MasterAlive() bool                               { return true }

func TestProductionControlAppliesRelayConfig(t *testing.T) {
	dir := t.TempDir()
	runner := &agentRunner{}
	manager, err := nginx.NewManager(dir, []string{"test"}, []string{"reload"}, runner)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Token: "aghrd_test", Version: "test", NginxVersion: "nginx/test", Manager: manager, Metrics: sysmetrics.New(t.TempDir()), Relay: &nginx.RelayCounter{}, IncludeDir: dir, StatsInterval: time.Hour, Check: func(context.Context, *proto.ConfigApply, netip.Addr) proto.SelfcheckResult {
		return proto.SelfcheckResult{}
	}})
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewTLSServer(s.Handler())
	defer httpServer.Close()
	url := "wss" + strings.TrimPrefix(httpServer.URL, "https") + "/control"
	header := map[string][]string{"Authorization": {"Bearer aghrd_test"}}
	conn, _, err := (&websocket.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}).Dial(url, header)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	hello, _ := proto.NewEnvelope("h", proto.TypeHello, proto.Hello{PlatformID: "test", ProtoVersion: proto.ProtoVersion})
	if err = conn.WriteJSON(hello); err != nil {
		t.Fatal(err)
	}
	var response proto.Envelope
	if err = conn.ReadJSON(&response); err != nil {
		t.Fatal(err)
	}
	if response.Type != proto.TypeHelloAck {
		t.Fatalf("unexpected hello response: %+v", response)
	}
	var helloAck proto.HelloAck
	if err = json.Unmarshal(response.Data, &helloAck); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(helloAck.Capabilities, "nginx-http") {
		t.Fatalf("HTTP capability missing: %+v", helloAck.Capabilities)
	}
	c := proto.ConfigApply{Generation: 1, Listen: proto.Listen{HTTPSPort: 443, HTTPPort: 18080}, ClientAllowlist: []string{"127.0.0.1/32"}, DomainAllowlist: []string{"example.com"}, Resolver: []string{"1.1.1.1"}, Timeouts: proto.Timeouts{ConnectSeconds: 5, SessionSeconds: 60}, Limits: proto.Limits{MaxConnsPerIP: 10}}
	apply, _ := proto.NewEnvelope("c", proto.TypeConfigApply, c)
	if err = conn.WriteJSON(apply); err != nil {
		t.Fatal(err)
	}
	if err = conn.ReadJSON(&response); err != nil {
		t.Fatal(err)
	}
	var ack proto.ConfigAck
	if err = json.Unmarshal(response.Data, &ack); err != nil {
		t.Fatal(err)
	}
	if !ack.OK {
		t.Fatalf("apply failed: %+v", ack)
	}
	httpConfig, err := os.ReadFile(filepath.Join(dir, "http.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(httpConfig), "listen 18080 default_server;") {
		t.Fatalf("HTTP config missing: %s", httpConfig)
	}
}

func TestLearnedSourceExpiry(t *testing.T) {
	s := &Server{learned: netip.MustParseAddr("192.0.2.1"), learnedExpires: time.Now().Add(-time.Second)}
	if !s.learnedSourceExpired() {
		t.Fatal("expired source not detected")
	}
	s.clearLearnedSource()
	if s.learned.IsValid() || !s.learnedExpires.IsZero() {
		t.Fatal("expired source not cleared")
	}
}

func TestReadStreamAndHTTPLogs(t *testing.T) {
	dir := t.TempDir()
	streamLine := "203.0.113.1|2026-07-16T12:00:00+00:00|TCP|200|20|10|0.5|example.com|93.184.216.34:443\n"
	httpLine := "203.0.113.1|2026-07-16T12:00:01+00:00|301|30|0.1|example.com|93.184.216.34:80\n"
	if err := os.WriteFile(filepath.Join(dir, "stream-access.log"), []byte(streamLine), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "http-access.log"), []byte(httpLine), 0o600); err != nil {
		t.Fatal(err)
	}
	applied := &proto.ConfigApply{Listen: proto.Listen{HTTPSPort: 443, HTTPPort: 80}}
	counter := &nginx.RelayCounter{}
	s := &Server{includeDir: dir, relay: counter, applied: applied, logCursors: map[string]*logCursor{}}
	if err := s.readNewLogs(); err != nil {
		t.Fatal(err)
	}
	snapshot := counter.Snapshot()
	if snapshot.SessionsTotal != 2 || snapshot.BytesOut != 50 {
		t.Fatalf("unexpected combined logs: %+v", snapshot)
	}
	if err := s.readNewLogs(); err != nil {
		t.Fatal(err)
	}
	if counter.Snapshot().SessionsTotal != 2 {
		t.Fatal("logs were read twice")
	}
}
