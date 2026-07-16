// Package mocknode implements the M4a WSS mock relay node.  It intentionally
// does not configure or inspect nginx.
package mocknode

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/norcms/agh-relay-agent/proto"
)

const maxMessageSize = 1024 * 1024

// Config contains mock server settings.
type Config struct {
	Logger        *slog.Logger
	Token         string
	AgentVersion  string
	StatsInterval time.Duration
}

// Server is a mock relay node control server.
type Server struct {
	logger        *slog.Logger
	token         string
	agentVersion  string
	statsInterval time.Duration
	sequence      atomic.Uint64
}

// New returns a mock node server.
func New(c Config) (s *Server, err error) {
	if c.Logger == nil {
		return nil, errors.New("logger is required")
	} else if c.Token == "" {
		return nil, errors.New("token is required")
	} else if c.StatsInterval <= 0 {
		return nil, errors.New("stats interval must be positive")
	}

	return &Server{
		logger:        c.Logger,
		token:         c.Token,
		agentVersion:  c.AgentVersion,
		statsInterval: c.StatsInterval,
	}, nil
}

// Handler returns the mock node HTTP handler.  The WSS endpoint is /control.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/control", s.handleControl)

	return mux
}

// handleControl authenticates and upgrades a control connection.
func (s *Server) handleControl(w http.ResponseWriter, r *http.Request) {
	if !s.authenticated(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)

		return
	}

	upgrader := websocket.Upgrader{
		CheckOrigin: func(_ *http.Request) bool { return true },
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		s.logger.WarnContext(r.Context(), "websocket upgrade failed", "error", err)

		return
	}
	defer func() {
		err = conn.Close()
		if err != nil {
			s.logger.DebugContext(r.Context(), "websocket close failed", "error", err)
		}
	}()

	conn.SetReadLimit(maxMessageSize)
	err = s.serve(conn)
	if err != nil && !websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
		s.logger.DebugContext(r.Context(), "control connection closed", "error", err)
	}
}

// authenticated reports whether r carries the configured bearer token.
func (s *Server) authenticated(r *http.Request) (ok bool) {
	want := []byte("Bearer " + s.token)
	got := []byte(r.Header.Get("Authorization"))

	return len(got) == len(want) && subtle.ConstantTimeCompare(got, want) == 1
}

// serve performs the handshake and then serves ping and fake stats messages.
func (s *Server) serve(conn *websocket.Conn) (err error) {
	request, err := readEnvelope(conn)
	if err != nil {
		return err
	}

	err = s.handleHello(conn, request)
	if err != nil {
		return err
	}

	incoming := make(chan proto.Envelope)
	readErrors := make(chan error, 1)
	go readLoop(conn, incoming, readErrors)

	ticker := time.NewTicker(s.statsInterval)
	defer ticker.Stop()

	for {
		select {
		case request = <-incoming:
			err = s.handleRequest(conn, request)
		case err = <-readErrors:
			return err
		case now := <-ticker.C:
			err = writeData(conn, "", proto.TypeStatsPush, s.fakeStats(now))
		}

		if err != nil {
			return err
		}
	}
}

// handleHello validates the initial request and responds with node metadata.
func (s *Server) handleHello(conn *websocket.Conn, request proto.Envelope) (err error) {
	if request.V != proto.ProtoVersion || request.Type != proto.TypeHello {
		err = fmt.Errorf("protocol version mismatch: expected %d", proto.ProtoVersion)
		_ = conn.WriteJSON(proto.NewError(request.ID, proto.TypeHelloAck, err))

		return err
	}

	var hello proto.Hello
	err = proto.DecodeData(request, &hello)
	if err != nil {
		_ = conn.WriteJSON(proto.NewError(request.ID, proto.TypeHelloAck, err))

		return err
	} else if hello.ProtoVersion != proto.ProtoVersion {
		err = fmt.Errorf("protocol version mismatch: expected %d, got %d", proto.ProtoVersion, hello.ProtoVersion)
		_ = conn.WriteJSON(proto.NewError(request.ID, proto.TypeHelloAck, err))

		return err
	}

	return writeData(conn, request.ID, proto.TypeHelloAck, proto.HelloAck{
		AgentVersion: s.agentVersion,
		NginxVersion: "mock",
		OS:           runtime.GOOS,
		Capabilities: []string{"mock-stats"},
		ProtoVersion: proto.ProtoVersion,
	})
}

// handleRequest handles the only post-handshake request supported in M4a.
func (s *Server) handleRequest(conn *websocket.Conn, request proto.Envelope) (err error) {
	if request.V != proto.ProtoVersion {
		return conn.WriteJSON(proto.NewError(request.ID, request.Type, errors.New("protocol version mismatch")))
	}

	if request.Type != proto.TypePing {
		return conn.WriteJSON(proto.NewError(request.ID, request.Type, errors.New("unknown message type")))
	}

	var ping proto.Ping
	err = proto.DecodeData(request, &ping)
	if err != nil {
		return conn.WriteJSON(proto.NewError(request.ID, proto.TypePong, err))
	}

	return writeData(conn, request.ID, proto.TypePong, proto.Pong{TS: ping.TS})
}

// fakeStats returns deterministic-looking fake metrics for integration tests.
func (s *Server) fakeStats(now time.Time) (stats proto.StatsPush) {
	seq := s.sequence.Add(1)

	return proto.StatsPush{
		TS: now.Unix(),
		Sys: proto.SystemStats{
			CPUPct:        12.5,
			MemUsed:       384 * 1024 * 1024,
			MemTotal:      1024 * 1024 * 1024,
			Load1:         0.25,
			UptimeSeconds: 86400 + seq,
		},
		Net: proto.NetworkStats{
			RXBytes: 10_000_000 + seq*1024,
			TXBytes: 8_000_000 + seq*512,
		},
		Nginx: proto.NginxStats{Up: true, ActiveConns: 3, ReloadOK: true},
		Relay: proto.RelayStats{
			SessionsTotal:  100 + seq,
			SessionsActive: 3,
			BytesIn:        1024 * seq,
			BytesOut:       2048 * seq,
			TopSNI: []proto.TopSNI{{
				Name:     "example.com",
				Sessions: 42,
				Bytes:    4096,
			}},
		},
	}
}

// readLoop is the connection's sole reader after the handshake.
func readLoop(conn *websocket.Conn, incoming chan<- proto.Envelope, readErrors chan<- error) {
	for {
		e, err := readEnvelope(conn)
		if err != nil {
			readErrors <- err

			return
		}

		incoming <- e
	}
}

// readEnvelope reads one text JSON message.
func readEnvelope(conn *websocket.Conn) (e proto.Envelope, err error) {
	messageType, data, err := conn.ReadMessage()
	if err != nil {
		return e, err
	} else if messageType != websocket.TextMessage {
		return e, errors.New("control message must be text JSON")
	}

	err = json.Unmarshal(data, &e)
	if err != nil {
		return e, fmt.Errorf("decode envelope: %w", err)
	}

	return e, nil
}

// writeData marshals and writes one envelope.
func writeData(conn *websocket.Conn, id, messageType string, data any) (err error) {
	e, err := proto.NewEnvelope(id, messageType, data)
	if err != nil {
		return err
	}

	return conn.WriteJSON(e)
}
