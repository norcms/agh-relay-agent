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
	https := stats.Ports["443"]
	if https.SessionsTotal != 1 || https.BytesIn != 1024 || len(https.TopHosts) != 1 {
		t.Fatalf("unexpected HTTPS stats: %+v", https)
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

func TestParseHTTPLogAndDeniedHostPrivacy(t *testing.T) {
	entry, err := ParseHTTPLog("203.0.113.9|2026-07-16T12:34:56+00:00|301|512|0.025|Example.COM|93.184.216.34:80", 80)
	if err != nil {
		t.Fatal(err)
	}
	if entry.Host != "example.com" || entry.Port != 80 || entry.BytesOut != 512 || entry.BytesIn != 0 || entry.DurationMS != 25 || entry.Status != "301" {
		t.Fatalf("unexpected HTTP entry: %+v", entry)
	}
	denied, err := ParseHTTPLog("203.0.113.9|2026-07-16T12:34:57+00:00|444|0|0.001|evil.example|-", 80)
	if err != nil {
		t.Fatal(err)
	}
	if denied.Status != "denied_host" {
		t.Fatalf("status=%q", denied.Status)
	}
	counter := &RelayCounter{}
	counter.Add(entry)
	counter.Add(denied)
	snapshot := counter.Snapshot()
	if snapshot.SessionsTotal != 2 || len(snapshot.TopSNI) != 1 || snapshot.TopSNI[0].Name != "example.com" {
		t.Fatalf("denied Host polluted metrics: %+v", snapshot)
	}
	http := snapshot.Ports["80"]
	if http.SessionsTotal != 2 || http.DeniedHost != 1 || len(http.TopHosts) != 1 {
		t.Fatalf("unexpected HTTP stats: %+v", http)
	}
	if _, ok := snapshot.Ports["443"]; ok {
		t.Fatal("HTTP sessions leaked into HTTPS stats")
	}
}

func TestParseHTTPLogHasNoURIField(t *testing.T) {
	if _, err := ParseHTTPLog("client|2026-07-16T12:34:56+00:00|200|1|0.1|example.com|origin|/secret?token=x", 80); err == nil {
		t.Fatal("parser accepted a URI-bearing log format")
	}
	if _, err := ParseHTTPLog("client|2026-07-16T12:34:56+00:00|200|1|0.1|example.com?token=secret|origin", 80); err == nil {
		t.Fatal("parser accepted a query-like Host value")
	}
}
