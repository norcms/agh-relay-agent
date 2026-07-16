// Package agent implements the production node control server.
package agent

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/norcms/agh-relay-agent/nginx"
	"github.com/norcms/agh-relay-agent/proto"
	"github.com/norcms/agh-relay-agent/selfcheck"
	"github.com/norcms/agh-relay-agent/sysmetrics"
)

const (
	maxMessageSize = 1024 * 1024
	maxRecentLogs  = 1000
	maxTailLimit   = 500
)

type Config struct {
	Logger         *slog.Logger
	Token, Version string
	NginxVersion   string
	Manager        *nginx.Manager
	Metrics        *sysmetrics.Collector
	Relay          *nginx.RelayCounter
	IncludeDir     string
	StatsInterval  time.Duration
	Check          func(context.Context, *proto.ConfigApply, netip.Addr) proto.SelfcheckResult
}
type Server struct {
	logger                                   *slog.Logger
	token, version, nginxVersion, includeDir string
	manager                                  *nginx.Manager
	metrics                                  *sysmetrics.Collector
	relay                                    *nginx.RelayCounter
	statsInterval                            time.Duration
	mu                                       sync.RWMutex
	applied                                  *proto.ConfigApply
	learned                                  netip.Addr
	logCursors                               map[string]*logCursor
	check                                    func(context.Context, *proto.ConfigApply, netip.Addr) proto.SelfcheckResult
	clockSkew                                time.Duration
	hasPlatformTime                          bool
	learnedExpires                           time.Time
	logMu                                    sync.Mutex
	recentLogs                               []proto.LogEntry
	logSubscribers                           map[chan proto.LogEntry]struct{}
}

type logCursor struct {
	offset int64
	info   os.FileInfo
}

// RunBackground tails privacy-limited relay logs and performs the hourly
// safety check.  A critical result disables both nginx includes.
func (s *Server) RunBackground(ctx context.Context) {
	logTicker := time.NewTicker(time.Second)
	checkTicker := time.NewTicker(time.Hour)
	defer logTicker.Stop()
	defer checkTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-logTicker.C:
			if s.learnedSourceExpired() {
				s.logger.Warn("auto-allowed control source expired; disabling relay")
				if err := s.manager.Disable(context.WithoutCancel(ctx), "auto-allowed control source expired"); err != nil {
					s.logger.Error("disabling relay after learned-source expiry", "error", err)
				} else {
					s.clearLearnedSource()
				}
			}
			if err := s.readNewLogs(); err != nil && !errors.Is(err, os.ErrNotExist) {
				s.logger.Warn("reading relay access log", "error", err)
			}
		case <-checkTicker.C:
			result := s.runSelfcheck(ctx)
			if result.Critical {
				s.logger.Error("critical relay selfcheck; disabling relay")
				if err := s.manager.Disable(context.WithoutCancel(ctx), "critical selfcheck"); err != nil {
					s.logger.Error("disabling relay after critical selfcheck", "error", err)
				}
			}
		}
	}
}

func (s *Server) readNewLogs() error {
	s.mu.RLock()
	httpsPort := uint16(443)
	httpPort := uint16(0)
	if s.applied != nil {
		httpsPort = s.applied.Listen.HTTPSPort
		httpPort = s.applied.Listen.HTTPPort
	}
	s.mu.RUnlock()
	streamErr := s.readLog(filepath.Join(s.includeDir, "stream-access.log"), httpsPort, nginx.ParseStreamLogs)
	if errors.Is(streamErr, os.ErrNotExist) {
		streamErr = nil
	}
	var httpErr error
	if httpPort != 0 {
		httpErr = s.readLog(filepath.Join(s.includeDir, "http-access.log"), httpPort, nginx.ParseHTTPLogs)
		if errors.Is(httpErr, os.ErrNotExist) {
			httpErr = nil
		}
	}

	return errors.Join(streamErr, httpErr)
}

type logParser func(io.Reader, uint16, func(proto.LogEntry)) error

func (s *Server) readLog(path string, port uint16, parse logParser) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if s.logCursors == nil {
		s.logCursors = map[string]*logCursor{}
	}
	cursor := s.logCursors[path]
	if cursor == nil {
		cursor = &logCursor{}
		s.logCursors[path] = cursor
	}
	if cursor.info == nil || !os.SameFile(cursor.info, info) || info.Size() < cursor.offset {
		cursor.offset = 0
	}
	cursor.info = info
	if _, err = f.Seek(cursor.offset, 0); err != nil {
		return err
	}
	parseErr := parse(f, port, s.recordRelayEntry)
	cursor.offset, err = f.Seek(0, 1)

	return errors.Join(parseErr, err)
}

func (s *Server) learnedSourceExpired() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return !s.learnedExpires.IsZero() && !time.Now().Before(s.learnedExpires)
}

func (s *Server) clearLearnedSource() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.learned = netip.Addr{}
	s.learnedExpires = time.Time{}
}

func New(c Config) (*Server, error) {
	if c.Logger == nil || c.Manager == nil || c.Metrics == nil || c.Relay == nil {
		return nil, errors.New("logger, nginx manager, metrics collector, and relay counter are required")
	}
	if c.Token == "" || c.StatsInterval <= 0 {
		return nil, errors.New("token and positive stats interval are required")
	}

	s := &Server{logger: c.Logger, token: c.Token, version: c.Version, nginxVersion: c.NginxVersion, includeDir: c.IncludeDir, manager: c.Manager, metrics: c.Metrics, relay: c.Relay, statsInterval: c.StatsInterval, check: c.Check, logCursors: map[string]*logCursor{}, logSubscribers: map[chan proto.LogEntry]struct{}{}}
	if s.check == nil {
		s.check = s.defaultCheck
	}

	return s, nil
}
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/control", s.handleControl)
	return mux
}
func (s *Server) handleControl(w http.ResponseWriter, r *http.Request) {
	want, got := []byte("Bearer "+s.token), []byte(r.Header.Get("Authorization"))
	if len(want) != len(got) || subtle.ConstantTimeCompare(want, got) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	conn, err := (&websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}).Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(maxMessageSize)
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	peer, _, _ := net.SplitHostPort(r.RemoteAddr)
	source, _ := netip.ParseAddr(peer)
	if err = s.serve(r.Context(), conn, source.Unmap()); err != nil && !websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
		s.logger.Debug("control connection closed", "error", err)
	}
}
func (s *Server) serve(ctx context.Context, conn *websocket.Conn, source netip.Addr) error {
	request, err := readEnvelope(conn)
	if err != nil {
		return err
	}
	if request.V != proto.ProtoVersion || request.Type != proto.TypeHello {
		return writeAndFail(conn, request, "protocol version mismatch")
	}
	var hello proto.Hello
	if err = proto.DecodeData(request, &hello); err != nil {
		return writeAndFail(conn, request, err.Error())
	}
	if hello.ProtoVersion != proto.ProtoVersion {
		return writeAndFail(conn, request, fmt.Sprintf("protocol version mismatch: agent=%d platform=%d", proto.ProtoVersion, hello.ProtoVersion))
	}
	if err = writeData(conn, request.ID, proto.TypeHelloAck, proto.HelloAck{AgentVersion: s.version, NginxVersion: s.nginxVersion, OS: runtime.GOOS, Capabilities: []string{"nginx-stream", "nginx-http", "stats", "per-port-stats", "selfcheck", "log-tail"}, ProtoVersion: proto.ProtoVersion}); err != nil {
		return err
	}
	_ = conn.SetReadDeadline(time.Time{})
	incoming := make(chan proto.Envelope)
	readErr := make(chan error, 1)
	readCtx, cancelRead := context.WithCancel(ctx)
	defer cancelRead()
	go readLoop(readCtx, conn, incoming, readErr)
	ticker := time.NewTicker(s.statsInterval)
	defer ticker.Stop()
	var logEntries <-chan proto.LogEntry
	var logSubscription chan proto.LogEntry
	defer func() { s.unsubscribeLogs(logSubscription) }()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err = <-readErr:
			return err
		case request = <-incoming:
			if request.Type == proto.TypeLogTail {
				var tail proto.LogTail
				err = proto.DecodeData(request, &tail)
				if err == nil && tail.Follow && logSubscription == nil {
					var recent []proto.LogEntry
					logSubscription, recent = s.subscribeLogs(tail.Limit)
					logEntries = logSubscription
					for _, entry := range recent {
						if err = writeData(conn, "", proto.TypeLogEntry, entry); err != nil {
							break
						}
					}
				} else if err == nil && !tail.Follow && logSubscription != nil {
					s.unsubscribeLogs(logSubscription)
					logSubscription = nil
					logEntries = nil
				}
			} else {
				err = s.handle(conn, request, source)
			}
		case now := <-ticker.C:
			err = s.writeStats(conn, now)
		case entry := <-logEntries:
			err = writeData(conn, "", proto.TypeLogEntry, entry)
		}
		if err != nil {
			return err
		}
	}
}

func (s *Server) recordRelayEntry(entry proto.LogEntry) {
	s.relay.Add(entry)
	s.logMu.Lock()
	defer s.logMu.Unlock()

	if len(s.recentLogs) == maxRecentLogs {
		copy(s.recentLogs, s.recentLogs[1:])
		s.recentLogs[len(s.recentLogs)-1] = entry
	} else {
		s.recentLogs = append(s.recentLogs, entry)
	}
	for subscriber := range s.logSubscribers {
		select {
		case subscriber <- entry:
		default:
		}
	}
}

func (s *Server) subscribeLogs(limit int) (subscription chan proto.LogEntry, recent []proto.LogEntry) {
	if limit <= 0 || limit > maxTailLimit {
		limit = maxTailLimit
	}

	s.logMu.Lock()
	defer s.logMu.Unlock()

	start := max(0, len(s.recentLogs)-limit)
	recent = append([]proto.LogEntry(nil), s.recentLogs[start:]...)
	subscription = make(chan proto.LogEntry, 64)
	s.logSubscribers[subscription] = struct{}{}

	return subscription, recent
}

func (s *Server) unsubscribeLogs(subscription chan proto.LogEntry) {
	if subscription == nil {
		return
	}

	s.logMu.Lock()
	defer s.logMu.Unlock()
	delete(s.logSubscribers, subscription)
}
func (s *Server) handle(conn *websocket.Conn, e proto.Envelope, source netip.Addr) error {
	if e.V != proto.ProtoVersion {
		return conn.WriteJSON(proto.NewError(e.ID, e.Type, errors.New("protocol version mismatch")))
	}
	switch e.Type {
	case proto.TypePing:
		var v proto.Ping
		if err := proto.DecodeData(e, &v); err != nil {
			return conn.WriteJSON(proto.NewError(e.ID, proto.TypePong, err))
		}
		s.mu.Lock()
		s.clockSkew = time.Since(time.UnixMilli(v.TS))
		s.hasPlatformTime = true
		s.mu.Unlock()
		return writeData(conn, e.ID, proto.TypePong, proto.Pong(v))
	case proto.TypeConfigApply:
		var c proto.ConfigApply
		if err := proto.DecodeData(e, &c); err != nil {
			return conn.WriteJSON(proto.NewError(e.ID, proto.TypeConfigAck, err))
		}
		if result := s.checkConfig(context.Background(), &c, source); result.Critical {
			ack := proto.ConfigAck{Generation: c.Generation, Stderr: criticalMessages(result)}

			return writeData(conn, e.ID, proto.TypeConfigAck, ack)
		}
		ack := s.manager.Apply(context.Background(), c, source)
		if ack.OK {
			s.mu.Lock()
			clone := c
			s.applied = &clone
			s.learned = source
			if len(c.ClientAllowlist) == 0 && c.AutoAllowControlSource {
				s.learnedExpires = time.Now().Add(time.Duration(c.AutoAllowTTLSeconds) * time.Second)
			} else {
				s.learnedExpires = time.Time{}
			}
			s.mu.Unlock()
		}
		return writeData(conn, e.ID, proto.TypeConfigAck, ack)
	case proto.TypeSelfcheckRun:
		return writeData(conn, e.ID, proto.TypeSelfcheckResult, s.runSelfcheck(context.Background()))
	default:
		return conn.WriteJSON(proto.NewError(e.ID, e.Type, errors.New("unknown message type")))
	}
}

func (s *Server) checkConfig(ctx context.Context, applied *proto.ConfigApply, learned netip.Addr) proto.SelfcheckResult {
	return s.check(ctx, applied, learned)
}

func (s *Server) defaultCheck(ctx context.Context, applied *proto.ConfigApply, learned netip.Addr) proto.SelfcheckResult {
	s.mu.RLock()
	skew, hasPlatformTime := s.clockSkew, s.hasPlatformTime
	s.mu.RUnlock()
	var skewPointer *time.Duration
	if hasPlatformTime {
		skewPointer = &skew
	}

	return selfcheck.Run(ctx, selfcheck.Inputs{Applied: applied, LearnedSource: learned, LocalAddrs: selfcheck.LocalAddresses(), StreamInclude: s.includeDir, ClockSkew: skewPointer})
}

func criticalMessages(result proto.SelfcheckResult) string {
	var messages []string
	for _, check := range result.Checks {
		if check.Status == selfcheck.StatusCritical {
			messages = append(messages, check.Name+": "+check.Message)
		}
	}

	return strings.Join(messages, "\n")
}
func (s *Server) writeStats(conn *websocket.Conn, now time.Time) error {
	sys, network, err := s.metrics.Collect()
	if err != nil {
		s.logger.Warn("collecting metrics", "error", err)
	}
	_, reloadOK := s.manager.Status()
	stats := proto.StatsPush{TS: now.Unix(), Sys: sys, Net: network, Nginx: proto.NginxStats{Up: nginx.ExecRunner{}.MasterAlive(), ReloadOK: reloadOK}, Relay: s.relay.Snapshot()}
	return writeData(conn, "", proto.TypeStatsPush, stats)
}
func (s *Server) runSelfcheck(ctx context.Context) proto.SelfcheckResult {
	s.mu.RLock()
	applied := s.applied
	learned := s.learned
	if !s.learnedExpires.IsZero() && time.Now().After(s.learnedExpires) {
		learned = netip.Addr{}
	}
	s.mu.RUnlock()
	return s.checkConfig(ctx, applied, learned)
}
func readLoop(ctx context.Context, conn *websocket.Conn, in chan<- proto.Envelope, errs chan<- error) {
	for {
		e, err := readEnvelope(conn)
		if err != nil {
			errs <- err
			return
		}
		select {
		case in <- e:
		case <-ctx.Done():
			return
		}
	}
}
func readEnvelope(conn *websocket.Conn) (e proto.Envelope, err error) {
	kind, b, err := conn.ReadMessage()
	if err != nil {
		return e, err
	}
	if kind != websocket.TextMessage {
		return e, errors.New("control message must be text JSON")
	}
	err = json.Unmarshal(b, &e)
	return e, err
}
func writeData(conn *websocket.Conn, id, kind string, data any) error {
	e, err := proto.NewEnvelope(id, kind, data)
	if err != nil {
		return err
	}
	return conn.WriteJSON(e)
}
func writeAndFail(conn *websocket.Conn, e proto.Envelope, message string) error {
	err := errors.New(message)
	_ = conn.WriteJSON(proto.NewError(e.ID, proto.TypeHelloAck, err))
	return err
}
