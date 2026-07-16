package nginx

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/norcms/agh-relay-agent/proto"
)

// ParseStreamLog parses one privacy-limited stream access-log line.
func ParseStreamLog(line string, port uint16) (entry proto.LogEntry, err error) {
	fields := strings.Split(strings.TrimSpace(line), "|")
	if len(fields) != 9 {
		return entry, fmt.Errorf("stream log: expected 9 fields, got %d", len(fields))
	}
	ts, err := time.Parse(time.RFC3339, fields[1])
	if err != nil {
		return entry, fmt.Errorf("stream log timestamp: %w", err)
	}
	bytesOut, err := strconv.ParseUint(fields[4], 10, 64)
	if err != nil {
		return entry, fmt.Errorf("stream log bytes sent: %w", err)
	}
	bytesIn, err := strconv.ParseUint(fields[5], 10, 64)
	if err != nil {
		return entry, fmt.Errorf("stream log bytes received: %w", err)
	}
	duration, err := strconv.ParseFloat(fields[6], 64)
	if err != nil || duration < 0 {
		return entry, fmt.Errorf("stream log duration %q is invalid", fields[6])
	}

	host, err := normalizeLogHost(fields[7])
	if err != nil {
		return entry, fmt.Errorf("stream log host: %w", err)
	}
	entry = proto.LogEntry{
		TS:         ts.Unix(),
		Client:     fields[0],
		Port:       port,
		Host:       host,
		BytesIn:    bytesIn,
		BytesOut:   bytesOut,
		DurationMS: uint64(duration * 1000),
		Status:     fields[3],
	}
	if strings.HasPrefix(fields[8], "127.0.0.1:1") || strings.TrimSpace(fields[7]) == "" {
		entry.Status = "denied_sni"
	} else if fields[3] == "403" {
		entry.Status = "denied_ip"
	}

	return entry, nil
}

// ParseStreamLogs parses newline-delimited stream access logs.
func ParseStreamLogs(r io.Reader, port uint16, handle func(proto.LogEntry)) error {
	return parseLogs(r, port, ParseStreamLog, handle)
}

// ParseHTTPLog parses one privacy-limited HTTP access-log line.  The format
// contains no URI, query string, headers, cookies, or body data.
func ParseHTTPLog(line string, port uint16) (entry proto.LogEntry, err error) {
	fields := strings.Split(strings.TrimSpace(line), "|")
	if len(fields) != 7 {
		return entry, fmt.Errorf("http log: expected 7 fields, got %d", len(fields))
	}
	ts, err := time.Parse(time.RFC3339, fields[1])
	if err != nil {
		return entry, fmt.Errorf("http log timestamp: %w", err)
	}
	bytesOut, err := strconv.ParseUint(fields[3], 10, 64)
	if err != nil {
		return entry, fmt.Errorf("http log bytes sent: %w", err)
	}
	duration, err := strconv.ParseFloat(fields[4], 64)
	if err != nil || duration < 0 {
		return entry, fmt.Errorf("http log duration %q is invalid", fields[4])
	}
	host, err := normalizeLogHost(fields[5])
	if err != nil {
		return entry, fmt.Errorf("http log host: %w", err)
	}
	entry = proto.LogEntry{TS: ts.Unix(), Client: fields[0], Port: port, Host: host, BytesOut: bytesOut, DurationMS: uint64(duration * 1000), Status: fields[2]}
	if fields[2] == "403" {
		entry.Status = "denied_ip"
	} else if fields[2] == "444" || strings.TrimSpace(fields[5]) == "" {
		entry.Status = "denied_host"
	}

	return entry, nil
}

func normalizeLogHost(host string) (normalized string, err error) {
	normalized = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if normalized == "" {
		return "-", nil
	} else if len(normalized) > 253 || strings.ContainsAny(normalized, "/?#@") ||
		strings.ContainsFunc(normalized, unicode.IsControl) {
		return "", errors.New("unsafe or empty host")
	}

	return normalized, nil
}

// ParseHTTPLogs parses newline-delimited HTTP relay logs.
func ParseHTTPLogs(r io.Reader, port uint16, handle func(proto.LogEntry)) error {
	return parseLogs(r, port, ParseHTTPLog, handle)
}

type lineParser func(string, uint16) (proto.LogEntry, error)

func parseLogs(r io.Reader, port uint16, parse lineParser, handle func(proto.LogEntry)) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	var parseErrors []error
	for scanner.Scan() {
		entry, err := parse(scanner.Text(), port)
		if err != nil {
			parseErrors = append(parseErrors, err)
			continue
		}
		handle(entry)
	}

	return errors.Join(append(parseErrors, scanner.Err())...)
}

// RelayCounter aggregates completed relay sessions without retaining URLs or
// payloads.
type RelayCounter struct {
	mu        sync.Mutex
	total     uint64
	bytesIn   uint64
	bytesOut  uint64
	deniedIP  uint64
	deniedSNI uint64
	byHost    map[string]proto.TopSNI
	ports     map[uint16]*portCounter
}

type portCounter struct {
	total      uint64
	bytesIn    uint64
	bytesOut   uint64
	deniedIP   uint64
	deniedHost uint64
	byHost     map[string]proto.TopSNI
}

// Add records a parsed session.
func (c *RelayCounter) Add(entry proto.LogEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byHost == nil {
		c.byHost = map[string]proto.TopSNI{}
	}
	if c.ports == nil {
		c.ports = map[uint16]*portCounter{}
	}
	port := c.ports[entry.Port]
	if port == nil {
		port = &portCounter{byHost: map[string]proto.TopSNI{}}
		c.ports[entry.Port] = port
	}
	c.total++
	c.bytesIn += entry.BytesIn
	c.bytesOut += entry.BytesOut
	port.total++
	port.bytesIn += entry.BytesIn
	port.bytesOut += entry.BytesOut
	if entry.Status == "denied_ip" {
		c.deniedIP++
		port.deniedIP++
	}
	if entry.Status == "denied_sni" {
		c.deniedSNI++
	}
	if strings.HasPrefix(entry.Status, "denied_") {
		if entry.Status != "denied_ip" {
			port.deniedHost++
		}

		return
	}
	item := c.byHost[entry.Host]
	item.Name = entry.Host
	item.Sessions++
	item.Bytes += entry.BytesIn + entry.BytesOut
	c.byHost[entry.Host] = item
	portItem := port.byHost[entry.Host]
	portItem.Name = entry.Host
	portItem.Sessions++
	portItem.Bytes += entry.BytesIn + entry.BytesOut
	port.byHost[entry.Host] = portItem
}

// Snapshot returns cumulative relay metrics with the ten busiest SNIs.
func (c *RelayCounter) Snapshot() proto.RelayStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	ports := make(map[string]proto.RelayPortStats, len(c.ports))
	for port, counters := range c.ports {
		ports[strconv.FormatUint(uint64(port), 10)] = proto.RelayPortStats{
			SessionsTotal: counters.total,
			BytesIn:       counters.bytesIn,
			BytesOut:      counters.bytesOut,
			DeniedIP:      counters.deniedIP,
			DeniedHost:    counters.deniedHost,
			TopHosts:      busiestHosts(counters.byHost),
		}
	}

	return proto.RelayStats{
		SessionsTotal: c.total,
		BytesIn:       c.bytesIn,
		BytesOut:      c.bytesOut,
		DeniedIP:      c.deniedIP,
		DeniedSNI:     c.deniedSNI,
		TopSNI:        busiestHosts(c.byHost),
		Ports:         ports,
	}
}

func busiestHosts(byHost map[string]proto.TopSNI) (top []proto.TopSNI) {
	top = make([]proto.TopSNI, 0, len(byHost))
	for _, item := range byHost {
		top = append(top, item)
	}
	sort.Slice(top, func(i, j int) bool {
		if top[i].Bytes == top[j].Bytes {
			return top[i].Name < top[j].Name
		}

		return top[i].Bytes > top[j].Bytes
	})
	if len(top) > 10 {
		top = top[:10]
	}

	return top
}
