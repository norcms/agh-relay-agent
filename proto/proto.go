// Package proto defines the versioned wire protocol shared by AdGuard Home
// and agh-relay-agent.  It deliberately depends only on the Go standard
// library so importing it never pulls the agent's dependency tree into
// AdGuard Home.
package proto

import (
	"encoding/json"
	"fmt"
)

// ProtoVersion is the current control-channel protocol version.
const ProtoVersion = 1

// Message types.
const (
	TypeHello           = "hello"
	TypeHelloAck        = "hello.ack"
	TypePing            = "ping"
	TypePong            = "pong"
	TypeConfigApply     = "config.apply"
	TypeConfigAck       = "config.ack"
	TypeTokenRotate     = "token.rotate"
	TypeTokenRotateAck  = "token.rotate.ack"
	TypeTokenCommit     = "token.commit"
	TypeTokenRollback   = "token.rollback"
	TypeStatsPush       = "stats.push"
	TypeSelfcheckRun    = "selfcheck.run"
	TypeSelfcheckResult = "selfcheck.result"
	TypeLogTail         = "log.tail"
	TypeLogEntry        = "log.entry"
)

// Envelope is one JSON WebSocket message.
type Envelope struct {
	Data json.RawMessage `json:"data,omitempty"`
	Err  string          `json:"err,omitempty"`
	ID   string          `json:"id"`
	Type string          `json:"type"`
	V    int             `json:"v"`
}

// NewEnvelope marshals data into a current-version envelope.
func NewEnvelope(id, messageType string, data any) (e Envelope, err error) {
	e = Envelope{
		ID:   id,
		Type: messageType,
		V:    ProtoVersion,
	}
	if data == nil {
		return e, nil
	}

	e.Data, err = json.Marshal(data)
	if err != nil {
		return Envelope{}, fmt.Errorf("marshal %s data: %w", messageType, err)
	}

	return e, nil
}

// NewError returns a current-version error envelope.
func NewError(id, messageType string, err error) (e Envelope) {
	return Envelope{
		Err:  err.Error(),
		ID:   id,
		Type: messageType,
		V:    ProtoVersion,
	}
}

// DecodeData strictly decodes an envelope's data into dst.
func DecodeData(e Envelope, dst any) (err error) {
	if len(e.Data) == 0 {
		return fmt.Errorf("%s message has no data", e.Type)
	}

	err = json.Unmarshal(e.Data, dst)
	if err != nil {
		return fmt.Errorf("decode %s data: %w", e.Type, err)
	}

	return nil
}

// Hello starts a connection and identifies the platform protocol version.
type Hello struct {
	PlatformID   string `json:"platform_id"`
	ProtoVersion int    `json:"proto_version"`
}

// HelloAck identifies the node and its supported capabilities.
type HelloAck struct {
	AgentVersion string   `json:"agent_version"`
	NginxVersion string   `json:"nginx_version"`
	OS           string   `json:"os"`
	Capabilities []string `json:"capabilities"`
	ProtoVersion int      `json:"proto_version"`
}

// Ping and Pong carry the sender's Unix timestamp in milliseconds.
type Ping struct {
	TS int64 `json:"ts"`
}

// Pong is the response to Ping.
type Pong struct {
	TS int64 `json:"ts"`
}

// ConfigApply is a complete desired relay configuration.
type ConfigApply struct {
	Generation             uint64   `json:"generation"`
	Listen                 Listen   `json:"listen"`
	ClientAllowlist        []string `json:"client_allowlist"`
	AutoAllowControlSource bool     `json:"auto_allow_control_source"`
	AutoAllowTTLSeconds    uint64   `json:"auto_allow_ttl_seconds"`
	DomainAllowlist        []string `json:"domain_allowlist"`
	Resolver               []string `json:"resolver"`
	Timeouts               Timeouts `json:"timeouts"`
	Limits                 Limits   `json:"limits"`
}

// Listen contains relay listener ports.  An HTTP port of zero disables it.
type Listen struct {
	HTTPSPort uint16 `json:"https_port"`
	HTTPPort  uint16 `json:"http_port"`
}

// Timeouts contains relay timeout values in seconds.
type Timeouts struct {
	ConnectSeconds uint64 `json:"connect_seconds"`
	SessionSeconds uint64 `json:"session_seconds"`
}

// Limits contains relay resource limits.
type Limits struct {
	MaxConnsPerIP uint64 `json:"max_conns_per_ip"`
}

// ConfigAck reports whether a configuration generation was applied.
type ConfigAck struct {
	Generation uint64 `json:"generation"`
	OK         bool   `json:"ok"`
	Stderr     string `json:"stderr,omitempty"`
}

// TokenRotate asks the node to persist a pending token.
type TokenRotate struct {
	Token        string `json:"token"`
	PendingSince int64  `json:"pending_since"`
	GraceSeconds int64  `json:"grace_seconds"`
}

// TokenRotateAck reports whether a pending token was persisted.
type TokenRotateAck struct {
	OK     bool   `json:"ok"`
	Reason string `json:"reason,omitempty"`
}

// TokenCommit promotes a previously rotated pending token.
type TokenCommit struct{}

// TokenRollback discards a previously rotated pending token.
type TokenRollback struct{}

// StatsPush is one node metrics sample.
type StatsPush struct {
	TS    int64        `json:"ts"`
	Sys   SystemStats  `json:"sys"`
	Net   NetworkStats `json:"net"`
	Nginx NginxStats   `json:"nginx"`
	Relay RelayStats   `json:"relay"`
}

// SystemStats contains host metrics.
type SystemStats struct {
	CPUPct        float64 `json:"cpu_pct"`
	MemUsed       uint64  `json:"mem_used"`
	MemTotal      uint64  `json:"mem_total"`
	Load1         float64 `json:"load1"`
	UptimeSeconds uint64  `json:"uptime_seconds"`
}

// NetworkStats contains aggregate host network counters.
type NetworkStats struct {
	RXBytes uint64 `json:"rx_bytes"`
	TXBytes uint64 `json:"tx_bytes"`
}

// NginxStats contains nginx process metrics.
type NginxStats struct {
	Up          bool   `json:"up"`
	ActiveConns uint64 `json:"active_conns"`
	ReloadOK    bool   `json:"reload_ok"`
}

// RelayStats contains relay traffic metrics.
type RelayStats struct {
	SessionsTotal  uint64                    `json:"sessions_total"`
	SessionsActive uint64                    `json:"sessions_active"`
	BytesIn        uint64                    `json:"bytes_in"`
	BytesOut       uint64                    `json:"bytes_out"`
	DeniedIP       uint64                    `json:"denied_ip"`
	DeniedSNI      uint64                    `json:"denied_sni"`
	TopSNI         []TopSNI                  `json:"top_sni"`
	Ports          map[string]RelayPortStats `json:"ports,omitempty"`
}

// RelayPortStats contains cumulative metrics for one relay listener.  The map
// key in [RelayStats.Ports] is the decimal listener port, for example "443"
// or "80".  Keeping this field optional preserves compatibility with v1.0
// peers that only report aggregate relay counters.
type RelayPortStats struct {
	SessionsTotal  uint64   `json:"sessions_total"`
	SessionsActive uint64   `json:"sessions_active"`
	BytesIn        uint64   `json:"bytes_in"`
	BytesOut       uint64   `json:"bytes_out"`
	DeniedIP       uint64   `json:"denied_ip"`
	DeniedHost     uint64   `json:"denied_host"`
	TopHosts       []TopSNI `json:"top_hosts"`
}

// TopSNI is one aggregate destination entry.
type TopSNI struct {
	Name     string `json:"name"`
	Sessions uint64 `json:"sessions"`
	Bytes    uint64 `json:"bytes"`
}

// SelfcheckRun requests an immediate self-check.
type SelfcheckRun struct{}

// SelfcheckResult contains all self-check outcomes.
type SelfcheckResult struct {
	Critical bool             `json:"critical"`
	Checks   []SelfcheckCheck `json:"checks"`
}

// SelfcheckCheck is one self-check outcome.
type SelfcheckCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

// LogTail subscribes or unsubscribes from recent relay sessions.
type LogTail struct {
	Follow bool `json:"follow"`
	Limit  int  `json:"limit,omitempty"`
}

// LogEntry is one privacy-limited relay session.  It deliberately contains no
// URL or query-string field.
type LogEntry struct {
	TS         int64  `json:"ts"`
	Client     string `json:"client"`
	Port       uint16 `json:"port"`
	Host       string `json:"host"`
	BytesIn    uint64 `json:"bytes_in"`
	BytesOut   uint64 `json:"bytes_out"`
	DurationMS uint64 `json:"duration_ms"`
	Status     string `json:"status"`
}
