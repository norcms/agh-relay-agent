package nginx

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/norcms/agh-relay-agent/proto"
)

func testConfig() proto.ConfigApply {
	return proto.ConfigApply{Generation: 7, Listen: proto.Listen{HTTPSPort: 443}, ClientAllowlist: []string{"10.0.0.0/24"}, DomainAllowlist: []string{"netflix.com", ".example.com"}, Resolver: []string{"8.8.8.8", "1.1.1.1"}, Timeouts: proto.Timeouts{ConnectSeconds: 5, SessionSeconds: 300}, Limits: proto.Limits{MaxConnsPerIP: 50}}
}

func TestRenderGolden(t *testing.T) {
	r, err := Render(testConfig(), netip.Addr{}, "/etc/nginx/agh-relay")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("testdata", "stream.golden"))
	if err != nil {
		t.Fatal(err)
	}
	if string(r.Stream) != string(want) {
		t.Fatalf("stream config mismatch\n--- got ---\n%s\n--- want ---\n%s", r.Stream, want)
	}
	if strings.Contains(string(r.HTTP), "listen 80") {
		t.Fatal("M5a must not enable HTTP relay")
	}
}

func TestRenderHTTPGoldenAndSecurityInvariants(t *testing.T) {
	c := testConfig()
	c.Listen.HTTPPort = 80
	r, err := Render(c, netip.Addr{}, "/etc/nginx/agh-relay", netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("2001:db8::1"))
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("testdata", "http.golden"))
	if err != nil {
		t.Fatal(err)
	}
	if string(r.HTTP) != string(want) {
		t.Fatalf("http config mismatch\n--- got ---\n%s\n--- want ---\n%s", r.HTTP, want)
	}
	output := string(r.HTTP)
	for _, forbidden := range []string{"X-Forwarded-For", "X-Real-IP"} {
		if strings.Contains(output, forbidden) {
			t.Fatalf("forbidden forwarding header %q present", forbidden)
		}
	}
	logEnd := strings.Index(output, "map $http_host")
	if logEnd < 0 || strings.Contains(output[:logEnd], "$request_uri") {
		t.Fatal("request URI appears in HTTP log configuration")
	}
	for _, required := range []string{"proxy_pass http://$agh_allowed_host$request_uri;", "proxy_buffering off;", "proxy_request_buffering off;", "listen 80 default_server;", "if ($agh_allowed_host = \"\") { return 444; }", "if ($http_host = \"127.0.0.1\") { return 444; }", "limit_conn agh_http_perip 50;"} {
		if !strings.Contains(output, required) {
			t.Fatalf("required HTTP protection missing: %s", required)
		}
	}
}

func TestRenderRejectsSharedHTTPAndHTTPSPort(t *testing.T) {
	c := testConfig()
	c.Listen.HTTPPort = c.Listen.HTTPSPort
	if _, err := Render(c, netip.Addr{}, t.TempDir(), netip.MustParseAddr("127.0.0.1")); err == nil || !strings.Contains(err.Error(), "must be different") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRenderFailClosed(t *testing.T) {
	c := testConfig()
	c.ClientAllowlist = nil
	if _, err := Render(c, netip.Addr{}, t.TempDir()); err == nil || !strings.Contains(err.Error(), "control source") {
		t.Fatalf("expected fail-closed error, got %v", err)
	}
	c.AutoAllowControlSource = true
	c.AutoAllowTTLSeconds = 60
	r, err := Render(c, netip.MustParseAddr("2001:db8::1"), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(r.Stream), "allow 2001:db8::1/128;") {
		t.Fatal("learned IPv6 source missing")
	}
}

func TestRenderNormalizesIPv6ResolverAndMappedAllowlist(t *testing.T) {
	c := testConfig()
	c.Resolver = []string{"2001:4860:4860::8888"}
	c.ClientAllowlist = []string{"::ffff:192.0.2.10/128"}
	r, err := Render(c, netip.Addr{}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	output := string(r.Stream)
	if !strings.Contains(output, "resolver [2001:4860:4860::8888]") || !strings.Contains(output, "allow 192.0.2.10/32;") || !strings.Contains(output, "listen [::]:443;") {
		t.Fatalf("unexpected normalized config:\n%s", output)
	}
}

type fakeRunner struct {
	results []error
	outputs []string
	calls   [][]string
	alive   bool
}

func (r *fakeRunner) Run(_ context.Context, cmd []string) (string, error) {
	r.calls = append(r.calls, append([]string(nil), cmd...))
	idx := len(r.calls) - 1
	var out string
	if idx < len(r.outputs) {
		out = r.outputs[idx]
	}
	if idx < len(r.results) {
		return out, r.results[idx]
	}
	return out, nil
}
func (r *fakeRunner) MasterAlive() bool { return r.alive }

func TestApplyValidationFailureKeepsBothOldFilesAndDoesNotReload(t *testing.T) {
	dir := t.TempDir()
	stream := filepath.Join(dir, "stream.conf")
	http := filepath.Join(dir, "http.conf")
	os.WriteFile(stream, []byte("old stream\n"), 0o640)
	os.WriteFile(http, []byte("old http\n"), 0o640)
	runner := &fakeRunner{results: []error{errors.New("invalid")}, outputs: []string{"nginx: [emerg] invalid directive"}}
	m, err := NewManager(dir, []string{"nginx", "-t"}, []string{"nginx", "-s", "reload"}, runner)
	if err != nil {
		t.Fatal(err)
	}
	m.postDelay = time.Millisecond
	ack := m.Apply(context.Background(), testConfig(), netip.Addr{})
	if ack.OK || !strings.Contains(ack.Stderr, "nginx: [emerg]") {
		t.Fatalf("unexpected ack: %+v", ack)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("expected test only, calls=%v", runner.calls)
	}
	gotStream, _ := os.ReadFile(stream)
	gotHTTP, _ := os.ReadFile(http)
	if string(gotStream) != "old stream\n" || string(gotHTTP) != "old http\n" {
		t.Fatalf("rollback failed: %q %q", gotStream, gotHTTP)
	}
}

func TestApplyHTTPValidationFailureKeepsBothOldFiles(t *testing.T) {
	dir := t.TempDir()
	streamPath, httpPath := filepath.Join(dir, "stream.conf"), filepath.Join(dir, "http.conf")
	if err := os.WriteFile(streamPath, []byte("old stream\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(httpPath, []byte("old http\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	runner := &fakeRunner{results: []error{errors.New("bad http")}, outputs: []string{"nginx: invalid http config"}}
	m, _ := NewManager(dir, []string{"test"}, []string{"reload"}, runner)
	m.postDelay = time.Millisecond
	c := testConfig()
	c.Listen.HTTPPort = 80
	ack := m.Apply(context.Background(), c, netip.Addr{})
	if ack.OK {
		t.Fatal("invalid HTTP config accepted")
	}
	stream, _ := os.ReadFile(streamPath)
	httpConfig, _ := os.ReadFile(httpPath)
	if string(stream) != "old stream\n" || string(httpConfig) != "old http\n" {
		t.Fatal("old pair not restored")
	}
	if len(runner.calls) != 1 {
		t.Fatalf("reload occurred: %v", runner.calls)
	}
}

func TestApplyPostcheckFailureRollsBackAndReloadsOldConfig(t *testing.T) {
	dir := t.TempDir()
	stream := filepath.Join(dir, "stream.conf")
	http := filepath.Join(dir, "http.conf")
	os.WriteFile(stream, []byte("old stream\n"), 0o640)
	os.WriteFile(http, []byte("old http\n"), 0o640)
	runner := &fakeRunner{results: []error{nil, nil, errors.New("postcheck failed"), nil}, alive: true}
	m, _ := NewManager(dir, []string{"test"}, []string{"reload"}, runner)
	m.postDelay = time.Millisecond
	ack := m.Apply(context.Background(), testConfig(), netip.Addr{})
	if ack.OK {
		t.Fatal("postcheck failure accepted")
	}
	if len(runner.calls) != 4 {
		t.Fatalf("expected validate,reload,postcheck,rollback reload; got %v", runner.calls)
	}
	gotStream, _ := os.ReadFile(stream)
	gotHTTP, _ := os.ReadFile(http)
	if string(gotStream) != "old stream\n" || string(gotHTTP) != "old http\n" {
		t.Fatal("old pair was not restored")
	}
}

func TestDisableClearsGenerationForSafeReapply(t *testing.T) {
	dir := t.TempDir()
	runner := &fakeRunner{alive: true}
	m, _ := NewManager(dir, []string{"test"}, []string{"reload"}, runner)
	m.postDelay = time.Millisecond
	ack := m.Apply(context.Background(), testConfig(), netip.Addr{})
	if !ack.OK {
		t.Fatalf("apply failed: %+v", ack)
	}
	if err := m.Disable(context.Background(), "DNS loop"); err != nil {
		t.Fatal(err)
	}
	generation, reloadOK := m.Status()
	if generation != 0 || reloadOK {
		t.Fatalf("status=%d,%v", generation, reloadOK)
	}
	stream, err := os.ReadFile(filepath.Join(dir, "stream.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stream), "Relay disabled") || strings.Contains(string(stream), "listen 443") {
		t.Fatalf("relay not disabled: %s", stream)
	}
}
