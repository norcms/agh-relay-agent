package sysmetrics

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCollect(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "net"), 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"stat": "cpu  100 0 100 800 0 0 0 0 0 0\n", "meminfo": "MemTotal: 1000 kB\nMemAvailable: 400 kB\n", "loadavg": "0.25 0.10 0.05 1/100 1\n", "uptime": "123.50 0.0\n", "net/dev": "Inter-| Receive | Transmit\n eth0: 100 0 0 0 0 0 0 0 200 0 0 0 0 0 0 0\n"}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := New(root)
	sys, network, err := c.Collect()
	if err != nil {
		t.Fatal(err)
	}
	if sys.MemTotal != 1000*1024 || sys.MemUsed != 600*1024 || sys.UptimeSeconds != 123 || network.RXBytes != 100 || network.TXBytes != 200 {
		t.Fatalf("unexpected sample: %+v %+v", sys, network)
	}
}
