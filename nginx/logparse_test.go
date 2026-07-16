package nginx

import (
	"strings"
	"testing"
)

func TestParseStreamLogAndAggregate(t *testing.T) {
	line := "203.0.113.9|2026-07-16T12:34:56+00:00|TCP|200|2048|1024|1.250|Netflix.COM|203.0.113.20:443"
	entry, err := ParseStreamLog(line, 443)
	if err != nil {
		t.Fatal(err)
	}
	if entry.Host != "netflix.com" || entry.BytesIn != 1024 || entry.BytesOut != 2048 || entry.DurationMS != 1250 {
		t.Fatalf("unexpected entry: %+v", entry)
	}
	c := &RelayCounter{}
	c.Add(entry)
	stats := c.Snapshot()
	if stats.SessionsTotal != 1 || stats.BytesIn != 1024 || len(stats.TopSNI) != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}
func TestParseStreamLogRejectsExtraFields(t *testing.T) {
	if _, err := ParseStreamLog(strings.Repeat("x|", 9), 443); err == nil {
		t.Fatal("accepted malformed log")
	}
}

func TestParseStreamLogClassifiesDeniedSNI(t *testing.T) {
	entry, err := ParseStreamLog("203.0.113.9|2026-07-16T12:34:56+00:00|TCP|502|0|0|0.001|evil.example|127.0.0.1:1", 443)
	if err != nil {
		t.Fatal(err)
	}
	if entry.Status != "denied_sni" {
		t.Fatalf("status=%q", entry.Status)
	}
	counter := &RelayCounter{}
	counter.Add(entry)
	if counter.Snapshot().DeniedSNI != 1 {
		t.Fatal("denied SNI not counted")
	}
}
