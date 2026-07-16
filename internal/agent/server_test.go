package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"net/netip"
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

func TestProductionControlAppliesStreamConfig(t *testing.T) {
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
	c := proto.ConfigApply{Generation: 1, Listen: proto.Listen{HTTPSPort: 443}, ClientAllowlist: []string{"127.0.0.1/32"}, DomainAllowlist: []string{"example.com"}, Resolver: []string{"1.1.1.1"}, Timeouts: proto.Timeouts{ConnectSeconds: 5, SessionSeconds: 60}, Limits: proto.Limits{MaxConnsPerIP: 10}}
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
