// Package sysmetrics reads Linux host metrics directly from procfs.
package sysmetrics

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/norcms/agh-relay-agent/proto"
)

// Collector reads cumulative metrics from a configurable procfs root.
type Collector struct {
	root          string
	mu            sync.Mutex
	previousIdle  uint64
	previousTotal uint64
}

// New returns a collector.  An empty root selects /proc.
func New(root string) *Collector {
	if root == "" {
		root = "/proc"
	}

	return &Collector{root: root}
}

// Collect reads one host sample.
func (c *Collector) Collect() (sys proto.SystemStats, network proto.NetworkStats, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err = c.cpu(&sys); err != nil {
		return sys, network, err
	}
	if err = c.memory(&sys); err != nil {
		return sys, network, err
	}
	if err = c.scalar("loadavg", func(fields []string) error {
		if len(fields) == 0 {
			return errors.New("empty loadavg")
		}
		sys.Load1, err = strconv.ParseFloat(fields[0], 64)
		return err
	}); err != nil {
		return sys, network, fmt.Errorf("loadavg: %w", err)
	}
	if err = c.scalar("uptime", func(fields []string) error {
		if len(fields) == 0 {
			return errors.New("empty uptime")
		}
		v, parseErr := strconv.ParseFloat(fields[0], 64)
		sys.UptimeSeconds = uint64(v)
		return parseErr
	}); err != nil {
		return sys, network, fmt.Errorf("uptime: %w", err)
	}
	err = c.network(&network)

	return sys, network, err
}

func (c *Collector) cpu(sys *proto.SystemStats) error {
	b, err := os.ReadFile(filepath.Join(c.root, "stat"))
	if err != nil {
		return fmt.Errorf("cpu: %w", err)
	}
	fields := strings.Fields(strings.SplitN(string(b), "\n", 2)[0])
	if len(fields) < 5 || fields[0] != "cpu" {
		return errors.New("cpu: malformed /proc/stat")
	}
	var total uint64
	values := make([]uint64, len(fields)-1)
	for i, field := range fields[1:] {
		values[i], err = strconv.ParseUint(field, 10, 64)
		if err != nil {
			return fmt.Errorf("cpu: %w", err)
		}
		total += values[i]
	}
	idle := values[3]
	if len(values) > 4 {
		idle += values[4]
	}
	if c.previousTotal != 0 && total > c.previousTotal && idle >= c.previousIdle {
		deltaTotal, deltaIdle := total-c.previousTotal, idle-c.previousIdle
		if deltaIdle <= deltaTotal {
			sys.CPUPct = 100 * float64(deltaTotal-deltaIdle) / float64(deltaTotal)
		}
	}
	c.previousTotal, c.previousIdle = total, idle

	return nil
}

func (c *Collector) memory(sys *proto.SystemStats) error {
	f, err := os.Open(filepath.Join(c.root, "meminfo"))
	if err != nil {
		return fmt.Errorf("memory: %w", err)
	}
	defer f.Close()
	values := map[string]uint64{}
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) >= 2 {
			values[strings.TrimSuffix(fields[0], ":")], _ = strconv.ParseUint(fields[1], 10, 64)
		}
	}
	if err = s.Err(); err != nil {
		return err
	}
	total := values["MemTotal"] * 1024
	if total == 0 {
		return errors.New("memory: MemTotal missing")
	}
	available := values["MemAvailable"] * 1024
	sys.MemTotal, sys.MemUsed = total, total-available

	return nil
}

func (c *Collector) network(out *proto.NetworkStats) error {
	f, err := os.Open(filepath.Join(c.root, "net", "dev"))
	if err != nil {
		return fmt.Errorf("network: %w", err)
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := s.Text()
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		fields := strings.Fields(line[idx+1:])
		if len(fields) < 16 {
			continue
		}
		rx, e1 := strconv.ParseUint(fields[0], 10, 64)
		tx, e2 := strconv.ParseUint(fields[8], 10, 64)
		if e1 != nil || e2 != nil {
			return errors.New("network: malformed counter")
		}
		out.RXBytes += rx
		out.TXBytes += tx
	}

	return s.Err()
}

func (c *Collector) scalar(name string, fn func([]string) error) error {
	b, err := os.ReadFile(filepath.Join(c.root, name))
	if err != nil {
		return err
	}

	return fn(strings.Fields(string(b)))
}
