package mocknode_test

import (
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/norcms/agh-relay-agent/internal/mocknode"
	"github.com/norcms/agh-relay-agent/proto"
)

const testToken = "aghrd_test-token"

func TestControl(t *testing.T) {
	s := newServer(t)
	httpServer := httptest.NewTLSServer(s.Handler())
	t.Cleanup(httpServer.Close)

	wsURL := "wss" + strings.TrimPrefix(httpServer.URL, "https") + "/control"
	dialer := websocket.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // #nosec G402 -- test server.
	header := http.Header{"Authorization": []string{"Bearer " + testToken}}
	conn, resp, err := dialer.Dial(wsURL, header)
	if err != nil {
		t.Fatalf("dial: %v (response: %v)", err, resp)
	}
	t.Cleanup(func() { _ = conn.Close() })

	hello, err := proto.NewEnvelope("hello-1", proto.TypeHello, proto.Hello{
		ProtoVersion: proto.ProtoVersion,
		PlatformID:   "platform-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = conn.WriteJSON(hello); err != nil {
		t.Fatal(err)
	}

	ack := readType(t, conn, proto.TypeHelloAck)
	var ackData proto.HelloAck
	if err = proto.DecodeData(ack, &ackData); err != nil {
		t.Fatal(err)
	}
	if ackData.ProtoVersion != proto.ProtoVersion || ackData.NginxVersion != "mock" {
		t.Fatalf("unexpected hello ack: %+v", ackData)
	}

	ping, err := proto.NewEnvelope("ping-1", proto.TypePing, proto.Ping{TS: 1234})
	if err != nil {
		t.Fatal(err)
	}
	if err = conn.WriteJSON(ping); err != nil {
		t.Fatal(err)
	}

	pong := readType(t, conn, proto.TypePong)
	var pongData proto.Pong
	if err = proto.DecodeData(pong, &pongData); err != nil {
		t.Fatal(err)
	}
	if pongData.TS != 1234 || pong.ID != ping.ID {
		t.Fatalf("unexpected pong: envelope=%+v data=%+v", pong, pongData)
	}

	stats := readType(t, conn, proto.TypeStatsPush)
	var statsData proto.StatsPush
	if err = proto.DecodeData(stats, &statsData); err != nil {
		t.Fatal(err)
	}
	if !statsData.Nginx.Up || statsData.Relay.SessionsTotal == 0 {
		t.Fatalf("unexpected fake stats: %+v", statsData)
	}
}

func TestControlRejectsUnauthorized(t *testing.T) {
	s := newServer(t)
	httpServer := httptest.NewTLSServer(s.Handler())
	t.Cleanup(httpServer.Close)

	wsURL := "wss" + strings.TrimPrefix(httpServer.URL, "https") + "/control"
	dialer := websocket.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // #nosec G402 -- test server.
	_, resp, err := dialer.Dial(wsURL, nil)
	if err == nil {
		t.Fatal("expected unauthorized dial error")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unexpected status: %d", resp.StatusCode)
	}
}

func TestProtocolMismatch(t *testing.T) {
	s := newServer(t)
	httpServer := httptest.NewTLSServer(s.Handler())
	t.Cleanup(httpServer.Close)

	wsURL := "wss" + strings.TrimPrefix(httpServer.URL, "https") + "/control"
	dialer := websocket.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} // #nosec G402 -- test server.
	header := http.Header{"Authorization": []string{"Bearer " + testToken}}
	conn, _, err := dialer.Dial(wsURL, header)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	request, err := proto.NewEnvelope("hello-bad", proto.TypeHello, proto.Hello{
		ProtoVersion: proto.ProtoVersion + 1,
		PlatformID:   "platform-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = conn.WriteJSON(request); err != nil {
		t.Fatal(err)
	}

	response := readType(t, conn, proto.TypeHelloAck)
	if response.Err == "" {
		t.Fatalf("expected version error: %+v", response)
	}
}

func TestSelfSignedCertificate(t *testing.T) {
	cert, fingerprint, err := mocknode.SelfSignedCertificate("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.Certificate) != 1 || len(fingerprint) != 64 {
		t.Fatalf("unexpected certificate or fingerprint: certs=%d fingerprint=%q", len(cert.Certificate), fingerprint)
	}
}

func newServer(t *testing.T) *mocknode.Server {
	t.Helper()

	s, err := mocknode.New(mocknode.Config{
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		Token:         testToken,
		AgentVersion:  "test",
		StatsInterval: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	return s
}

func readType(t *testing.T, conn *websocket.Conn, want string) (e proto.Envelope) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))

	for {
		err := conn.ReadJSON(&e)
		if err != nil {
			t.Fatal(err)
		}
		if e.Type == want {
			return e
		}
	}
}
